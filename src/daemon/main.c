/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* fphandlerd: root LaunchDaemon that verifies fingerprints for local clients.
 * A sensor session is opened per request, so nothing goes stale across sleep. */
#include <notify.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <unistd.h>

extern char **environ;

#include "daemon/server.h"
#include "hal/gx51_session.h"
#include "hal/gxfp_spi_io.h"
#include "ipc/fp_ipc.h"

static volatile bool g_stop = false;

static void on_term(int sig) {
    (void)sig;
    g_stop = true;
}

static void *sensor_open(void) {
    return gx51_session_open(NULL, false, false);
}

static int sensor_capture(void *s, uint32_t timeout_ms, volatile bool *cancel,
                          uint8_t gray[GX51_IMG_PIXELS]) {
    return gx51_session_capture_finger(s, timeout_ms, cancel, gray);
}

static int sensor_capture_if_present(void *s, uint8_t gray[GX51_IMG_PIXELS]) {
    return gx51_session_capture_if_present(s, gray);
}

static void sensor_wait_lift(void *s, uint32_t timeout_ms) {
    (void)gx51_session_wait_lift(s, timeout_ms);
}

static void sensor_close(void *s) {
    gx51_session_close(s);
}

static bool sensor_hid_type(const uint8_t *pairs, size_t key_count, bool wake_shift, bool press_enter) {
    fp_spi_handle_t *h = fp_spi_open();
    if (!h) return false;
    bool ok = true;
    /* Ensure Caps Lock is OFF while typing password, restore afterwards if it was on. */
    bool prev_caps = false;
    (void)fp_hid_set_caps_lock(false, &prev_caps);
    if (wake_shift) {
        /* Tap Left Shift (modifier 0x02, usage 0) to wake Lock Screen password field */
        if (fp_spi_send_hid_key(h, 0x02u, 0x00u) != 0) ok = false;
        usleep(110000);
    }
    for (size_t i = 0; ok && i < key_count; i++) {
        uint8_t mod = pairs[i * 2];
        uint8_t usage = pairs[i * 2 + 1];
        if (fp_spi_send_hid_key(h, mod, usage) != 0) {
            ok = false;
            break;
        }
        usleep(5000);
    }
    if (ok && press_enter) {
        usleep(12000);
        /* Press Return (HID usage 0x28) */
        if (fp_spi_send_hid_key(h, 0x00u, 0x28u) != 0) ok = false;
    }
    if (prev_caps) {
        (void)fp_hid_set_caps_lock(true, NULL);
    }
    fp_spi_close(h);
    return ok;
}

static bool sensor_hid_blink(uint32_t pattern) {
    /* 1 = MATCH (1 short pulse), 2 = NO_MATCH (2 crisp quick blinks), 3 = LOCKED_OUT (3 longer blinks) */
    if (pattern == 1u) return fp_hid_blink_caps(1, 90u, 60u);
    if (pattern == 3u) return fp_hid_blink_caps(3, 150u, 90u);
    return fp_hid_blink_caps(2, 85u, 65u);
}

static bool g_touch_led_enabled = false;
static bool g_touch_led_active = false;
static bool g_touch_led_prev_caps = false;
static int g_hud_notify_token = -1;
static bool g_hud_active = false;
static uint32_t g_hud_ctx = FP_HUD_CTX_GENERIC;

static void hud_post(uint32_t event, uint32_t ctx) {
    if (g_hud_notify_token < 0) {
        if (notify_register_check(FP_HUD_NOTIFY_NAME, &g_hud_notify_token) != NOTIFY_STATUS_OK) {
            g_hud_notify_token = -1;
            return;
        }
    }
    uint64_t state = ((uint64_t)(ctx & 0xFFu) << 8) | (uint64_t)(event & 0xFFu);
    (void)notify_set_state(g_hud_notify_token, state);
    (void)notify_post(FP_HUD_NOTIFY_NAME);
}

static void sensor_hud_event(uint32_t event, uint32_t ctx) {
    g_hud_ctx = ctx;
    g_hud_active = (event == FP_HUD_EV_WAITING || event == FP_HUD_EV_READING);
    hud_post(event, ctx);
}

static void play_sound_async(const char *path, const char *volume) {
    char *argv[] = { "/usr/bin/afplay", "-v", (char *)volume, (char *)path, NULL };
    pid_t pid = 0;
    (void)posix_spawn(&pid, "/usr/bin/afplay", NULL, NULL, argv, environ);
}

static void on_finger_touch_led(void *ctx) {
    (void)ctx;
    if (g_hud_active) {
        hud_post(FP_HUD_EV_READING, g_hud_ctx);
    }
    if (g_touch_led_enabled && !g_touch_led_active) {
        /* Instant tactile feedback: light Caps Lock LED + crisp soft touch click */
        play_sound_async("/System/Library/Sounds/Tink.aiff", "0.55");
        bool prev = false;
        if (fp_hid_set_caps_lock(true, &prev)) {
            g_touch_led_prev_caps = prev;
            if (prev) (void)fp_hid_set_caps_lock(false, NULL);
            g_touch_led_active = true;
        }
    }
}

static void sensor_set_touch_led(void *s, bool enable) {
    g_touch_led_enabled = enable;
    bool need_cb = enable || g_hud_active;
    gx51_session_set_touch_callback(s, need_cb ? on_finger_touch_led : NULL, NULL);
}

static void sensor_clear_touch_led(int result_code) {
    if (g_touch_led_active) {
        (void)fp_hid_set_caps_lock(g_touch_led_prev_caps, NULL);
        g_touch_led_active = false;
    }
    if (result_code == 1) {
        /* MATCH: crisp approval sound immediately (do not delay unlock) */
        play_sound_async("/System/Library/Sounds/Pop.aiff", "0.85");
    } else if (result_code == 2) {
        /* NO_MATCH: subtle error sound + 2 quick Caps Lock blinks */
        play_sound_async("/System/Library/Sounds/Basso.aiff", "0.75");
        usleep(45000);
        (void)fp_hid_blink_caps(2, 85u, 65u);
    } else if (result_code == 3) {
        /* LOCKED_OUT: error sound + 3 longer Caps Lock blinks */
        play_sound_async("/System/Library/Sounds/Basso.aiff", "0.85");
        usleep(45000);
        (void)fp_hid_blink_caps(3, 150u, 90u);
    }
}

int main(void) {
    if (geteuid() != 0) {
        fprintf(stderr, "fphandlerd must run as root\n");
        return 1;
    }
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    signal(SIGCHLD, SIG_IGN);

    fp_server_config_t cfg = {
        .socket_path = FP_SOCKET_PATH,
        .sensor = { sensor_open, sensor_capture, sensor_capture_if_present,
                    sensor_wait_lift, sensor_close,
                    sensor_hid_type, sensor_hid_blink,
                    sensor_set_touch_led, sensor_clear_touch_led,
                    sensor_hud_event },
        .stop = &g_stop,
        .auto_prewarm = true,
    };
    return fp_server_run(&cfg) == 0 ? 0 : 1;
}
