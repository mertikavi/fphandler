/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef FPHANDLER_HAL_GX51_IMAGE_H
#define FPHANDLER_HAL_GX51_IMAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GX51_IMG_WIDTH        80u
#define GX51_IMG_HEIGHT       64u
#define GX51_IMG_PIXELS       (GX51_IMG_WIDTH * GX51_IMG_HEIGHT) /* 5120 */
#define GX51_IMG_HEADER_LEN   8u
#define GX51_IMG_COMPACT_LEN  7680u  /* 64x80 * 1.5 bytes/px (HC460 compact) */
#define GX51_IMG_PADDED_LEN   10560u /* 88x80 * 1.5 bytes/px (ST411 padded) */

/* Decode a decrypted Goodix TLS image plaintext into a canonical 80x64 12-bit frame.
 * Automatically handles both compact (7680B) and padded (10560B) wire layouts. */
bool gx51_image_decode_plaintext(const uint8_t *plaintext, size_t plaintext_len,
                                 uint16_t out[GX51_IMG_PIXELS]);

/* Return true if decoded raw 12-bit frame has genuine sensor variation
 * (rejects flat/unprimed ADC frames before baseline subtraction). */
bool gx51_image_raw_has_signal(const uint16_t raw[GX51_IMG_PIXELS]);

/* Subtract background baseline (T0) from raw finger frame (T1) with adaptive
 * DC alignment, robust percentile scaling, and 3x3 ridge enhancement to produce
 * an 8-bit 80x64 grayscale image ready for sigfm_extract(). */
void gx51_image_normalize(const uint16_t raw[GX51_IMG_PIXELS],
                          const uint16_t baseline[GX51_IMG_PIXELS],
                          bool has_baseline,
                          uint8_t out_gray[GX51_IMG_PIXELS]);

/* Print a compact ASCII art visualization of the 80x64 fingerprint image. */
void gx51_image_print_ascii(const uint8_t gray[GX51_IMG_PIXELS]);

#endif /* FPHANDLER_HAL_GX51_IMAGE_H */
