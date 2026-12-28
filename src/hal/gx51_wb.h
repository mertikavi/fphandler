/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Goodix HC32F460 PSK white-box container (AES-256-GCM + HMAC-SHA256)
 * Derived from Berke Kabagöz / lexakimov Goodix SPI protocol work.
 */
#ifndef FPHANDLER_HAL_GX51_WB_H
#define FPHANDLER_HAL_GX51_WB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GX51_PSK_LEN         32u
#define GX51_WB_LEN          102u
#define GX51_WB_PROVISION_LEN 112u /* addr(4) + len(4) + wb(102) + pad(2) */
#define GX51_PSK_WB_ADDR     0xbb010003u
#define GX51_PSK_HASH_ADDR   0xbb020003u

bool gx51_wb_wrap(const uint8_t psk[GX51_PSK_LEN], uint8_t out_wb[GX51_WB_LEN]);
bool gx51_wb_unwrap(const uint8_t wb[GX51_WB_LEN], uint8_t out_psk[GX51_PSK_LEN]);
bool gx51_wb_sha256(const uint8_t wb[GX51_WB_LEN], uint8_t out_hash[32]);
bool gx51_wb_build_provision_payload(const uint8_t psk[GX51_PSK_LEN],
                                     uint8_t out_payload[GX51_WB_PROVISION_LEN]);
bool gx51_wb_selftest(void);

#endif /* FPHANDLER_HAL_GX51_WB_H */
