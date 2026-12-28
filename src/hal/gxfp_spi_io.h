/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef FPHANDLER_HAL_GXFP_SPI_IO_H
#define FPHANDLER_HAL_GXFP_SPI_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "GoodixSPIShared.h"

typedef struct fp_spi_handle fp_spi_handle_t;

fp_spi_handle_t *fp_spi_open(void);
void fp_spi_close(fp_spi_handle_t *h);

int fp_spi_get_info(fp_spi_handle_t *h, struct GoodixSPIInfo *out_info);
int fp_spi_set_reset(fp_spi_handle_t *h, bool high);
int fp_spi_get_irq(fp_spi_handle_t *h, uint8_t *out_level);
int fp_spi_wait_irq(fp_spi_handle_t *h, uint32_t timeout_ms, uint8_t target_level, uint8_t *out_level);
int fp_spi_set_cs(fp_spi_handle_t *h, bool high);
int fp_spi_send_hid_key(fp_spi_handle_t *h, uint8_t modifiers, uint8_t usage);

/* Blink macOS Caps Lock LED (and Lock Screen ⇪ indicator) via IOHIDSystem,
 * always restoring the original Caps Lock state afterwards. */
bool fp_hid_blink_caps(int count, uint32_t on_ms, uint32_t off_ms);
/* Read/set Caps Lock state so password typing is unaffected by Caps Lock. */
bool fp_hid_set_caps_lock(bool enabled, bool *prev_out);

int fp_spi_transfer(fp_spi_handle_t *h,
                    const uint8_t *tx, uint8_t *rx, size_t len,
                    uint32_t speed_hz, bool cs_high, uint32_t cs_pre_delay_us);

/* Run GXFP51A0 hardware diagnostic & first-contact probe (0xA8 firmware version + 0x82 chip ID). */
int fp_spi_probe_first_contact(bool verbose);

#endif /* FPHANDLER_HAL_GXFP_SPI_IO_H */
