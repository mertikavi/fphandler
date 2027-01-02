/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef FPHANDLER_DAEMON_SERVER_H
#define FPHANDLER_DAEMON_SERVER_H

#include <stdbool.h>
#include <stdint.h>

#include "hal/gx51_image.h"

/* Sensor access, replaceable in tests. capture returns 0 ok, 1 timeout or
 * cancelled, <0 error. */
typedef struct {
    void *(*open)(void);
    int (*capture)(void *s, uint32_t timeout_ms, volatile bool *cancel,
                   uint8_t gray[GX51_IMG_PIXELS]);
    int (*capture_if_present)(void *s, uint8_t gray[GX51_IMG_PIXELS]);
    void (*wait_lift)(void *s, uint32_t timeout_ms);
    void (*close)(void *s);
    bool (*hid_type)(const uint8_t *pairs, size_t key_count, bool wake_shift, bool press_enter);
    bool (*hid_blink)(uint32_t pattern);
    void (*set_touch_led)(void *s, bool enable);
    void (*clear_touch_led)(int result_code); /* 0=cancel/timeout, 1=match, 2=no_match, 3=locked */
    void (*hud_event)(uint32_t event, uint32_t ctx);
} fp_sensor_ops_t;

typedef struct {
    const char *socket_path;
    const char *store_dir;   /* NULL = default */
    fp_sensor_ops_t sensor;
    volatile bool *stop;
    bool auto_prewarm;       /* Keep sensor warm across idle & auto-reopen after S3 wake */
} fp_server_config_t;

/* Serve until *stop. Returns 0 on clean stop, -1 if the socket can't be set up. */
int fp_server_run(const fp_server_config_t *cfg);

#endif
