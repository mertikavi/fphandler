/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef FPHANDLER_HAL_GX51_SESSION_H
#define FPHANDLER_HAL_GX51_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hal/gx51_image.h"

typedef struct gx51_session gx51_session_t;

typedef struct {
    char     fw_version[64];
    uint16_t chip_id;
    uint16_t dac_main;
    uint8_t  dac1;
    uint8_t  dac2;
    uint8_t  dac3;
    uint8_t  otp[64];
    bool     tls_active;
    bool     baseline_ready;
    char     cipher_name[64];
} gx51_session_info_t;

/* Open the kext handle, reset the sensor, run pre-TLS init, complete the TLS 1.2
 * PSK handshake and capture the T0 background frame.
 *
 * The TLS PSK is the sensor's 48-byte factory key. It is taken from the cache
 * at psk_path (default /var/db/fphandler/sensor.psk) when present, otherwise
 * recovered by reading and decrypting the sensor's flash and then cached. This
 * firmware cannot be re-keyed, so the sensor is never written. force_reextract
 * ignores the cache and reads the sensor again. */
gx51_session_t *gx51_session_open(const char *psk_path, bool force_reextract, bool verbose);

/* Report the sensor's key state (firmware, whether the factory key can be
 * recovered, whether a cached copy exists). Read-only. 0 if a key is available. */
int gx51_psk_status(const char *psk_path, bool verbose);

void gx51_session_close(gx51_session_t *s);

void gx51_session_get_info(const gx51_session_t *s, gx51_session_info_t *out);

/* Optional callback fired immediately when finger contact is detected, before image readout. */
typedef void (*gx51_touch_cb_t)(void *ctx);
void gx51_session_set_touch_callback(gx51_session_t *s, gx51_touch_cb_t cb, void *ctx);

/* Refresh T0 dark background frame (call when finger is NOT touching sensor). */
bool gx51_session_refresh_baseline(gx51_session_t *s);

/* Wait for finger press (up to timeout_ms), capture encrypted frame, decrypt,
 * decode, and normalize into an 80x64 8-bit grayscale image.
 * Returns: 0 on capture success, 1 on timeout/cancelled, <0 on hardware/TLS error. */
int gx51_session_capture_finger(gx51_session_t *s,
                                uint32_t timeout_ms,
                                volatile bool *cancel_flag,
                                uint8_t out_gray[GX51_IMG_PIXELS]);

/* Wait until the finger is lifted off the sensor (for multi-touch enrollment). */
bool gx51_session_wait_lift(gx51_session_t *s, uint32_t timeout_ms);

/* Capture one frame immediately without waiting for FDT-down (diagnostic helper). */
int gx51_session_capture_immediate(gx51_session_t *s,
                                   uint8_t out_gray[GX51_IMG_PIXELS]);

/* Grab a quick follow-up frame via cmd 0x20 if the finger is still resting on sensor. */
int gx51_session_capture_if_present(gx51_session_t *s,
                                    uint8_t out_gray[GX51_IMG_PIXELS]);

#endif /* FPHANDLER_HAL_GX51_SESSION_H */
