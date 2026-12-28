/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "hal/gxfp_spi_io.h"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/hidsystem/IOHIDLib.h>
#include <IOKit/hidsystem/IOHIDParameter.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct fp_spi_handle {
    io_connect_t conn;
    io_service_t svc;
};

fp_spi_handle_t *fp_spi_open(void) {
    CFMutableDictionaryRef match = IOServiceMatching(GOODIX_SPI_SERVICE_NAME);
    if (!match) {
        return NULL;
    }
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, match);
    if (svc == MACH_PORT_NULL) {
        return NULL;
    }

    io_connect_t conn = MACH_PORT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "IOServiceOpen(%s) failed: 0x%x\n", GOODIX_SPI_SERVICE_NAME, kr);
        IOObjectRelease(svc);
        return NULL;
    }

    fp_spi_handle_t *h = (fp_spi_handle_t *)calloc(1, sizeof(*h));
    if (!h) {
        IOServiceClose(conn);
        IOObjectRelease(svc);
        return NULL;
    }
    h->conn = conn;
    h->svc = svc;
    return h;
}

void fp_spi_close(fp_spi_handle_t *h) {
    if (!h) {
        return;
    }
    if (h->conn != MACH_PORT_NULL) {
        IOServiceClose(h->conn);
    }
    if (h->svc != MACH_PORT_NULL) {
        IOObjectRelease(h->svc);
    }
    free(h);
}

int fp_spi_get_info(fp_spi_handle_t *h, struct GoodixSPIInfo *out_info) {
    if (!h || !out_info) {
        return -1;
    }
    size_t out_sz = sizeof(*out_info);
    kern_return_t kr = IOConnectCallStructMethod(
        h->conn, kGoodixSPIMethodGetInfo, NULL, 0, out_info, &out_sz);
    return (kr == KERN_SUCCESS && out_sz == sizeof(*out_info)) ? 0 : (int)kr;
}

int fp_spi_set_reset(fp_spi_handle_t *h, bool high) {
    if (!h) {
        return -1;
    }
    uint64_t in = high ? 1u : 0u;
    kern_return_t kr = IOConnectCallScalarMethod(
        h->conn, kGoodixSPIMethodSetReset, &in, 1, NULL, NULL);
    return (kr == KERN_SUCCESS) ? 0 : (int)kr;
}

int fp_spi_get_irq(fp_spi_handle_t *h, uint8_t *out_level) {
    if (!h || !out_level) {
        return -1;
    }
    uint64_t out = 0;
    uint32_t out_cnt = 1;
    kern_return_t kr = IOConnectCallScalarMethod(
        h->conn, kGoodixSPIMethodGetIrq, NULL, 0, &out, &out_cnt);
    if (kr != KERN_SUCCESS) {
        return (int)kr;
    }
    *out_level = (uint8_t)(out & 1u);
    return 0;
}

int fp_spi_wait_irq(fp_spi_handle_t *h, uint32_t timeout_ms, uint8_t target_level, uint8_t *out_level) {
    if (!h) {
        return -1;
    }
    uint64_t in[2] = { timeout_ms, target_level ? 1u : 0u };
    uint64_t out = 0;
    uint32_t out_cnt = 1;
    kern_return_t kr = IOConnectCallScalarMethod(
        h->conn, kGoodixSPIMethodWaitIrq, in, 2, &out, &out_cnt);
    if (out_level) {
        *out_level = (uint8_t)(out & 1u);
    }
    return (kr == KERN_SUCCESS) ? 0 : (int)kr;
}

int fp_spi_set_cs(fp_spi_handle_t *h, bool high) {
    if (!h) {
        return -1;
    }
    uint64_t in = high ? 1u : 0u;
    kern_return_t kr = IOConnectCallScalarMethod(
        h->conn, kGoodixSPIMethodSetCs, &in, 1, NULL, NULL);
    return (kr == KERN_SUCCESS) ? 0 : (int)kr;
}

int fp_spi_send_hid_key(fp_spi_handle_t *h, uint8_t modifiers, uint8_t usage) {
    if (!h) {
        return -1;
    }
    uint64_t in[2] = { modifiers, usage };
    kern_return_t kr = IOConnectCallScalarMethod(
        h->conn, kGoodixSPIMethodHidKey, in, 2, NULL, NULL);
    return (kr == KERN_SUCCESS) ? 0 : (int)kr;
}

static io_connect_t open_hid_system(void) {
    CFMutableDictionaryRef match = IOServiceMatching(kIOHIDSystemClass);
    if (!match) return MACH_PORT_NULL;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, match);
    if (svc == MACH_PORT_NULL) return MACH_PORT_NULL;
    io_connect_t conn = MACH_PORT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), kIOHIDParamConnectType, &conn);
    IOObjectRelease(svc);
    return (kr == KERN_SUCCESS) ? conn : MACH_PORT_NULL;
}

bool fp_hid_set_caps_lock(bool enabled, bool *prev_out) {
    io_connect_t conn = open_hid_system();
    if (conn == MACH_PORT_NULL) return false;
    bool cur = false;
    kern_return_t kr = IOHIDGetModifierLockState(conn, kIOHIDCapsLockState, &cur);
    if (prev_out) *prev_out = cur;
    if (kr == KERN_SUCCESS && cur != enabled) {
        kr = IOHIDSetModifierLockState(conn, kIOHIDCapsLockState, enabled);
    }
    IOServiceClose(conn);
    return kr == KERN_SUCCESS;
}

bool fp_hid_blink_caps(int count, uint32_t on_ms, uint32_t off_ms) {
    if (count < 1) count = 1;
    if (count > 5) count = 5;
    io_connect_t conn = open_hid_system();
    if (conn == MACH_PORT_NULL) return false;
    bool orig = false;
    if (IOHIDGetModifierLockState(conn, kIOHIDCapsLockState, &orig) != KERN_SUCCESS) {
        IOServiceClose(conn);
        return false;
    }
    for (int i = 0; i < count; i++) {
        (void)IOHIDSetModifierLockState(conn, kIOHIDCapsLockState, !orig);
        usleep(on_ms * 1000u);
        (void)IOHIDSetModifierLockState(conn, kIOHIDCapsLockState, orig);
        if (i + 1 < count) usleep(off_ms * 1000u);
    }
    IOServiceClose(conn);
    return true;
}

int fp_spi_transfer(fp_spi_handle_t *h,
                    const uint8_t *tx, uint8_t *rx, size_t len,
                    uint32_t speed_hz, bool cs_high, uint32_t cs_pre_delay_us) {
    if (!h || len > GOODIX_SPI_MAX_XFER_LEN) {
        return -1;
    }
    struct GoodixSPITransferReq *req = (struct GoodixSPITransferReq *)calloc(1, sizeof(*req));
    struct GoodixSPITransferResp *resp = (struct GoodixSPITransferResp *)calloc(1, sizeof(*resp));
    if (!req || !resp) {
        free(req);
        free(resp);
        return -1;
    }

    req->length = (uint32_t)len;
    req->speed_hz = speed_hz ? speed_hz : 1000000u;
    req->cs_pre_delay_us = cs_pre_delay_us;
    req->cs_high = cs_high ? 1u : 0u;
    req->spi_mode = 0;
    req->keep_cs = 0;
    if (tx && len > 0) {
        memcpy(req->tx, tx, len);
    }

    size_t resp_sz = sizeof(*resp);
    kern_return_t kr = IOConnectCallStructMethod(
        h->conn, kGoodixSPIMethodSpiTransfer, req, sizeof(*req), resp, &resp_sz);

    int rc = 0;
    if (kr != KERN_SUCCESS || resp->status != 0) {
        rc = (kr != KERN_SUCCESS) ? (int)kr : -2;
    } else if (rx && len > 0) {
        memcpy(rx, resp->rx, len);
    }

    free(req);
    free(resp);
    return rc;
}

static uint8_t gx51_body_cksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum += data[i];
    }
    return (uint8_t)((0xAAu - sum) & 0xFFu);
}

static int gx51_send_cmd(fp_spi_handle_t *h, uint8_t cmd, const uint8_t *payload, size_t plen, bool cs_high) {
    uint8_t body[256];
    if (plen + 4u > sizeof(body)) {
        return -1;
    }
    /* Inner frame: [cmd][len_lo][len_hi][payload...][cksum], where len = plen + 1 (includes cksum) */
    uint16_t inner_len = (uint16_t)(plen + 1u);
    body[0] = cmd;
    body[1] = (uint8_t)(inner_len & 0xFFu);
    body[2] = (uint8_t)((inner_len >> 8) & 0xFFu);
    if (plen > 0) {
        memcpy(&body[3], payload, plen);
    }
    body[3 + plen] = gx51_body_cksum(body, 3 + plen);
    size_t body_len = 4 + plen;

    /* Outer header: [0xA0][len_lo][len_hi][cksum = sum(0..2)] */
    uint8_t hdr[4];
    hdr[0] = 0xA0;
    hdr[1] = (uint8_t)(body_len & 0xFFu);
    hdr[2] = (uint8_t)((body_len >> 8) & 0xFFu);
    hdr[3] = (uint8_t)((hdr[0] + hdr[1] + hdr[2]) & 0xFFu);

    uint8_t rx_hdr[4] = {0};
    int rc = fp_spi_transfer(h, hdr, rx_hdr, sizeof(hdr), 1000000u, cs_high, 50);
    if (rc != 0) {
        return rc;
    }
    usleep(2000);
    uint8_t rx_body[256] = {0};
    rc = fp_spi_transfer(h, body, rx_body, body_len, 1000000u, cs_high, 50);
    return rc;
}

static void hexdump(const char *label, const uint8_t *buf, size_t len) {
    printf("%s (%zu bytes):\n", label, len);
    for (size_t i = 0; i < len; i += 16) {
        printf("  %04zx: ", i);
        for (size_t j = 0; j < 16; j++) {
            if (i + j < len) printf("%02x ", buf[i + j]);
            else printf("   ");
        }
        printf(" ");
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            uint8_t c = buf[i + j];
            printf("%c", (c >= 32 && c < 127) ? (char)c : '.');
        }
        printf("\n");
    }
}

int fp_spi_probe_first_contact(bool verbose) {
    fp_spi_handle_t *h = fp_spi_open();
    if (!h) {
        fprintf(stderr, "GoodixSPI service not found in IORegistry.\n");
        fprintf(stderr, "Load the kext first: sudo kmutil load -p build/GoodixSPI.kext\n");
        return -1;
    }

    struct GoodixSPIInfo info;
    int rc = fp_spi_get_info(h, &info);
    if (rc != 0) {
        fprintf(stderr, "fp_spi_get_info failed: 0x%x\n", rc);
        fp_spi_close(h);
        return -1;
    }

    printf("GoodixSPI Kext Info:\n");
    printf("  PCI Device     : %04x:%04x  BAR0=0x%llx (len=%u)\n",
           info.pci_vendor, info.pci_device, info.spi_bar0_phys, info.spi_bar0_len);
    printf("  LPSS Registers : CAPS=0x%08x CLKS=0x%08x CS_CTRL=0x%08x\n",
           info.spi_lpss_caps, info.spi_clk_params, info.spi_cs_ctrl);
    printf("  ACPI Device    : %s (present=%u, _CRS len=%u)\n",
           info.acpi_hid[0] ? info.acpi_hid : "<none>", info.has_acpi_fpnt, info.crs_len);
    printf("  Reset GPIO Pin : ACPI=%d  PADCFG0@0x%llx = 0x%08x (level=%u)\n",
           info.reset_acpi_pin, info.reset_padcfg0_phys, info.reset_padcfg0_val, info.reset_level);
    printf("  IRQ GPIO Pin   : ACPI=%d  PADCFG0@0x%llx = 0x%08x (level=%u)\n",
           info.irq_acpi_pin, info.irq_padcfg0_phys, info.irq_padcfg0_val, info.irq_level);

    if (verbose && info.crs_len > 0) {
        size_t dlen = info.crs_len > GOODIX_SPI_CRS_DUMP_MAX ? GOODIX_SPI_CRS_DUMP_MAX : info.crs_len;
        hexdump("  ACPI _CRS raw", info.crs_raw, dlen);
    }

    if (geteuid() != 0) {
        printf("\nRun with sudo to execute active SPI first-contact probe:\n");
        printf("  sudo ./build/fphandler spi-probe\n");
        fp_spi_close(h);
        return 0;
    }

    printf("\nRunning GXFP51A0 first-contact sequence (Reset HIGH 300ms -> LOW 600ms, SPI_CS_HIGH)...\n");
    if (fp_spi_set_reset(h, true) != 0) {
        fprintf(stderr, "Failed to drive reset HIGH\n");
        fp_spi_close(h);
        return -1;
    }
    usleep(300000);
    if (fp_spi_set_reset(h, false) != 0) {
        fprintf(stderr, "Failed to drive reset LOW\n");
        fp_spi_close(h);
        return -1;
    }
    usleep(600000);

    uint8_t irq_lvl = 0;
    fp_spi_get_irq(h, &irq_lvl);
    printf("  Post-reset IRQ level = %u\n", irq_lvl);

    /* Send NOP (0x00), firmware version (0xA8), chip ID (0x82) */
    uint8_t nop_pl[4] = {0, 0, 0, 0};
    gx51_send_cmd(h, 0x00, nop_pl, 4, true);
    usleep(10000);
    gx51_send_cmd(h, 0xA8, NULL, 0, true);
    usleep(20000);

    fp_spi_wait_irq(h, 500, 1, &irq_lvl);
    printf("  After 0xA8 IRQ level = %u\n", irq_lvl);

    uint8_t zeros[128] = {0};
    uint8_t reply[128] = {0};
    rc = fp_spi_transfer(h, zeros, reply, 64, 1000000u, true, 50);
    if (rc != 0) {
        fprintf(stderr, "SPI read failed: 0x%x\n", rc);
        fp_spi_close(h);
        return -1;
    }
    hexdump("  Reply 1 (after 0xA8)", reply, 64);

    /* Read a second frame (often ACK comes first, then FW version string) */
    usleep(20000);
    fp_spi_wait_irq(h, 500, 1, &irq_lvl);
    memset(reply, 0, sizeof(reply));
    fp_spi_transfer(h, zeros, reply, 64, 1000000u, true, 50);
    hexdump("  Reply 2 (after 0xA8)", reply, 64);

    /* Also query chip ID (0x82) */
    usleep(10000);
    gx51_send_cmd(h, 0x82, NULL, 0, true);
    usleep(20000);
    fp_spi_wait_irq(h, 500, 1, &irq_lvl);
    memset(reply, 0, sizeof(reply));
    fp_spi_transfer(h, zeros, reply, 64, 1000000u, true, 50);
    hexdump("  Reply 3 (after 0x82)", reply, 64);

    usleep(20000);
    memset(reply, 0, sizeof(reply));
    fp_spi_transfer(h, zeros, reply, 64, 1000000u, true, 50);
    hexdump("  Reply 4 (after 0x82)", reply, 64);

    fp_spi_close(h);
    return 0;
}
