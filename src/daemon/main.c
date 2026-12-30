/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* fphandlerd: root LaunchDaemon that verifies fingerprints for local clients.
 * A sensor session is opened per request, so nothing goes stale across sleep. */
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

static bool sensor_hid_type(const uint8_t *pairs, size_t key_count, bool wake_shift) {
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
    if (ok) {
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

static bool g_touch_led_active = false;
static bool g_touch_led_prev_caps = false;

static void play_sound_async(const char *path, const char *volume) {
    char *argv[] = { "/usr/bin/afplay", "-v", (char *)volume, (char *)path, NULL };
    pid_t pid = 0;
    (void)posix_spawn(&pid, "/usr/bin/afplay", NULL, NULL, argv, environ);
}

static void on_finger_touch_led(void *ctx) {
    (void)ctx;
    if (!g_touch_led_active) {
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
    gx51_session_set_touch_callback(s, enable ? on_finger_touch_led : NULL, NULL);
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
                    sensor_set_touch_led, sensor_clear_touch_led },
        .stop = &g_stop,
        .auto_prewarm = true,
    };
    return fp_server_run(&cfg) == 0 ? 0 : 1;
}
