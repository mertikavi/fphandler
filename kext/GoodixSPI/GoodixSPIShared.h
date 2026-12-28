/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef GOODIX_SPI_SHARED_H
#define GOODIX_SPI_SHARED_H

#include <stdint.h>

#define GOODIX_SPI_SERVICE_NAME "GoodixSPI"
#define GOODIX_SPI_MAX_XFER_LEN 3840u /* Keeps Req/Resp structs <= 4096-byte IOKit inline limit */
#define GOODIX_SPI_CRS_DUMP_MAX 256u

enum GoodixSPIMethod {
    kGoodixSPIMethodGetInfo     = 0,
    kGoodixSPIMethodSetReset    = 1,
    kGoodixSPIMethodGetIrq      = 2,
    kGoodixSPIMethodSpiTransfer = 3,
    kGoodixSPIMethodWaitIrq     = 4,
    kGoodixSPIMethodSetCs       = 5,
    kGoodixSPIMethodHidKey      = 6,
    kGoodixSPIMethodCount       = 7
};

struct GoodixSPIInfo {
    uint32_t abi_version;
    uint16_t pci_vendor;
    uint16_t pci_device;
    uint64_t spi_bar0_phys;
    uint32_t spi_bar0_len;
    uint32_t spi_lpss_caps;
    uint32_t spi_clk_params;
    uint32_t spi_cs_ctrl;

    int32_t  reset_acpi_pin;
    int32_t  irq_acpi_pin;
    uint64_t reset_padcfg0_phys;
    uint64_t irq_padcfg0_phys;
    uint32_t reset_padcfg0_val;
    uint32_t irq_padcfg0_val;
    uint8_t  reset_level;
    uint8_t  irq_level;
    uint8_t  has_acpi_fpnt;
    uint8_t  reserved0;

    uint32_t crs_len;
    uint8_t  crs_raw[GOODIX_SPI_CRS_DUMP_MAX];
    char     acpi_hid[32];
};

struct GoodixSPITransferReq {
    uint32_t length;
    uint32_t speed_hz;
    uint32_t cs_pre_delay_us;
    uint8_t  cs_high;       /* 1 = active-HIGH CS (SPI_CS_HIGH), 0 = active-LOW CS */
    uint8_t  spi_mode;      /* 0..3 (Goodix uses Mode 0) */
    uint8_t  keep_cs;       /* 1 = leave CS asserted after transfer */
    uint8_t  reserved;
    uint8_t  tx[GOODIX_SPI_MAX_XFER_LEN];
};

struct GoodixSPITransferResp {
    uint32_t length;
    uint32_t status;        /* 0 = ok, non-zero = timeout/error */
    uint32_t sssr;
    uint32_t reserved;
    uint8_t  rx[GOODIX_SPI_MAX_XFER_LEN];
};

#endif /* GOODIX_SPI_SHARED_H */
