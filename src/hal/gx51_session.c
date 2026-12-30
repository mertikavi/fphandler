/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Goodix GXFP51A0 (HC32F460 / GF_HC460SEC_APP_14103) macOS userspace driver.
 * Talks to GoodixSPI.kext (Intel LPSS GSPI1 + ACPI _CRS GPIO) via IOKit UserClient.
 *
 * Implements the exact BOHB-WAX9 / GF_HC460SEC_APP_14103 protocol (LGPL-2.1-or-later):
 *  - 0xF4 CRC-32/MPEG-2 one-time read-only oracle for flash 0x0000C008 (80B) -> 48B factory PMK
 *  - 256-byte ChicagoHS 0x90 sensor config + 0x80 DAC register writes (0x0220/0236/0238/023A)
 *  - EXTRA_ACKS handling in TLS BIO (drops firmware 0xB0 ACK to 0xD1)
 *  - SLOW_TURNAROUND gaps (2 ms read->write, 1 ms header->body, extended idle poll)
 *  - OpenSSL 3 TLS 1.2 PSK-AES128-GCM-SHA256 + malformed CCS patch
 *  - Dynamic FDT finger detection + 80x88 padded raw12 image capture & decode
 */
#include "hal/gx51_session.h"
#include "hal/gx51_factory.h"
#include "hal/gxfp_spi_io.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define GX51_SPI_SPEED_HZ       4000000u  /* 4 MHz Mode 0 + SPI_CS_HIGH */
#define GX51_SPI_INIT_SPEED_HZ  1000000u  /* 1 MHz for conservative init */
#define GX51_READ_CHUNK         2048u
#define GX51_PKT_WRITE          0xA0u
#define GX51_PKT_TLS            0xB0u
#define GX51_PSK_IDENTITY       "Client_identity"
#define GX51_LOCK_PATH          "/var/run/fphandler.lock"
#define GX51_DEFAULT_PSK_PATH   "/var/db/fphandler/sensor.psk"
#define GX51_T0_CACHE_PATH      "/var/db/fphandler/t0_baseline.bin"

#define GX51_FACTORY_PMK_ADDR   0x0000C000u
#define GX51_FACTORY_BODY_OFF   8u
#define GX51_TLS_PSK_LEN        GX51_FACTORY_PMK_LEN  /* 48 bytes */
#define GX51_PSK_HEX_CHARS      (GX51_TLS_PSK_LEN * 2u)

#define GX51_READ_TO_WRITE_US   2000u
#define GX51_HDR_TO_BODY_US     1000u
#define GX51_IDLE_POLL_US       5000u
#define GX51_IDLE_BUDGET_MS     1000u

struct gx51_session {
    int lock_fd;
    fp_spi_handle_t *spi;
    bool verbose;
    uint32_t spi_speed_hz;
    uint64_t last_read_end_us;
    char psk_path[256];

    gx51_session_info_t info;
    uint8_t psk[GX51_TLS_PSK_LEN];
    bool psk_from_cache;

    SSL_CTX *ssl_ctx;
    SSL *ssl;
    uint8_t *bio_rd_buf;
    size_t bio_rd_off;
    size_t bio_rd_len;
    bool saw_client_hello;
    bool saw_cke;
    bool saw_ccs;

    uint16_t fdt_baseline[6];
    bool fdt_baseline_valid;
    uint8_t fdt_down_regs[12];
    uint16_t t0_baseline[GX51_IMG_PIXELS];

    gx51_touch_cb_t touch_cb;
    void *touch_ctx;
};

static const uint8_t kDefaultFdtDownRegs[12] = {
    0x80, 0x95, 0x80, 0x95, 0x80, 0x95, 0x80, 0x95, 0x80, 0x95, 0x80, 0x95
};

/* Official ChicagoHS 256-byte sensor configuration (gfspi.dll 1.1.141.40). */
static const uint8_t kChicagoConfig256[256] = {
    0x70, 0x11, 0x60, 0x71, 0x2c, 0x9d, 0x2c, 0xc9, 0x1c, 0xe5, 0x18, 0xfd, 0x00, 0xfd, 0x00, 0xfd,
    0x03, 0xba, 0x00, 0x01, 0x80, 0xca, 0x00, 0x04, 0x00, 0x84, 0x00, 0x15, 0xb3, 0x86, 0x00, 0x00,
    0xc4, 0x88, 0x00, 0x00, 0xba, 0x8a, 0x00, 0x00, 0xb2, 0x8c, 0x00, 0x00, 0xaa, 0x8e, 0x00, 0x00,
    0xc1, 0x90, 0x00, 0xbb, 0xbb, 0x92, 0x00, 0xb1, 0xb1, 0x94, 0x00, 0x00, 0xa8, 0x96, 0x00, 0x00,
    0xb6, 0x98, 0x00, 0x00, 0x00, 0x9a, 0x00, 0x00, 0x00, 0xd2, 0x00, 0x00, 0x00, 0xd4, 0x00, 0x00,
    0x00, 0xd6, 0x00, 0x00, 0x00, 0xd8, 0x00, 0x00, 0x00, 0x50, 0x00, 0x01, 0x05, 0xd0, 0x00, 0x00,
    0x00, 0x70, 0x00, 0x00, 0x00, 0x72, 0x00, 0x78, 0x56, 0x74, 0x00, 0x34, 0x12, 0x20, 0x00, 0x10,
    0x40, 0x2a, 0x01, 0x02, 0x04, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x32, 0x00, 0x80, 0x00, 0x01,
    0x00, 0x5c, 0x00, 0x80, 0x00, 0x56, 0x00, 0x24, 0x20, 0x58, 0x00, 0x03, 0x02, 0x32, 0x00, 0x0c,
    0x02, 0x66, 0x00, 0x03, 0x00, 0x7c, 0x00, 0x00, 0x58, 0x82, 0x00, 0x80, 0x15, 0x2a, 0x01, 0x82,
    0x03, 0x22, 0x00, 0x01, 0x20, 0x24, 0x00, 0x14, 0x00, 0x80, 0x00, 0x01, 0x00, 0x5c, 0x00, 0x00,
    0x01, 0x56, 0x00, 0x04, 0x20, 0x58, 0x00, 0x03, 0x02, 0x32, 0x00, 0x0c, 0x02, 0x66, 0x00, 0x03,
    0x00, 0x7c, 0x00, 0x00, 0x58, 0x82, 0x00, 0x80, 0x15, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0x80,
    0x00, 0x54, 0x00, 0x10, 0x01, 0x62, 0x00, 0x04, 0x03, 0x64, 0x00, 0x19, 0x00, 0x66, 0x00, 0x03,
    0x00, 0x7c, 0x00, 0x01, 0x58, 0x2a, 0x01, 0x08, 0x00, 0x5c, 0x00, 0x00, 0x01, 0x52, 0x00, 0x08,
    0x00, 0x54, 0x00, 0x00, 0x01, 0x66, 0x00, 0x03, 0x00, 0x7c, 0x00, 0x01, 0x58, 0x00, 0xbc, 0xff,
};

static uint64_t monotonic_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static uint64_t monotonic_ms(void) {
    return monotonic_us() / 1000u;
}

static uint8_t payload_checksum(const uint8_t *buf, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum += buf[i];
    }
    return (uint8_t)((0xAAu - sum) & 0xFFu);
}

static bool outer_header_valid(const uint8_t hdr[4]) {
    return (uint8_t)((hdr[0] + hdr[1] + hdr[2]) & 0xFFu) == hdr[3];
}

static int spi_write_packet(gx51_session_t *s, uint8_t outer_type,
                            const uint8_t *payload, size_t len) {
    /* SLOW_TURNAROUND: enforce >= 2ms gap after the previous SPI read */
    uint64_t now = monotonic_us();
    if (s->last_read_end_us && now >= s->last_read_end_us) {
        uint64_t since = now - s->last_read_end_us;
        if (since < GX51_READ_TO_WRITE_US) {
            usleep((useconds_t)(GX51_READ_TO_WRITE_US - since));
        }
    }

    uint8_t hdr[4];
    hdr[0] = outer_type;
    hdr[1] = (uint8_t)(len & 0xFFu);
    hdr[2] = (uint8_t)((len >> 8) & 0xFFu);
    hdr[3] = (uint8_t)((hdr[0] + hdr[1] + hdr[2]) & 0xFFu);

    int rc = fp_spi_transfer(s->spi, hdr, NULL, 4, s->spi_speed_hz, true, 50);
    if (rc != 0) return rc;
    if (len == 0) return 0;

    /* HC32F460 needs header->body settle time before clocking body */
    usleep(GX51_HDR_TO_BODY_US);
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > GX51_READ_CHUNK) chunk = GX51_READ_CHUNK;
        rc = fp_spi_transfer(s->spi, payload + done, NULL, chunk, s->spi_speed_hz, true, 50);
        if (rc != 0) return rc;
        done += chunk;
    }
    return 0;
}

static int spi_xfer_read_ff(gx51_session_t *s, uint8_t *rx, size_t len) {
    uint8_t tx_ff[GX51_READ_CHUNK];
    memset(tx_ff, 0xFF, sizeof(tx_ff));
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
        if (chunk > GX51_READ_CHUNK) chunk = GX51_READ_CHUNK;
        int rc = fp_spi_transfer(s->spi, tx_ff, rx + done, chunk, s->spi_speed_hz, true, 50);
        if (rc != 0) return rc;
        done += chunk;
    }
    s->last_read_end_us = monotonic_us();
    return 0;
}

static void spi_drain_garbage(gx51_session_t *s) {
    uint8_t buf[64];
    for (int i = 0; i < 64; i++) {
        if (spi_xfer_read_ff(s, buf, sizeof(buf)) != 0) break;
        bool idle = true;
        for (size_t j = 0; j < sizeof(buf); j++) {
            if (buf[j] != buf[0] || (buf[0] != 0x00 && buf[0] != 0xFF)) {
                idle = false;
                break;
            }
        }
        if (idle) break;
    }
}

static uint8_t *spi_read_packet_budget(gx51_session_t *s, uint8_t *out_type,
                                       size_t *out_len, uint32_t idle_budget_ms) {
    uint8_t hdr[4] = {0};
    bool idle = true;
    uint64_t deadline = monotonic_ms() + idle_budget_ms;

    for (;;) {
        if (spi_xfer_read_ff(s, hdr, 4) != 0) return NULL;
        bool all0 = (hdr[0] == 0 && hdr[1] == 0 && hdr[2] == 0 && hdr[3] == 0);
        bool allf = (hdr[0] == 0xFF && hdr[1] == 0xFF && hdr[2] == 0xFF && hdr[3] == 0xFF);
        if (!all0 && !allf) {
            idle = false;
            break;
        }
        if (monotonic_ms() >= deadline) break;
        usleep(GX51_IDLE_POLL_US);
    }
    if (idle) return NULL;

    uint16_t length = (uint16_t)hdr[1] | ((uint16_t)hdr[2] << 8);
    if (!outer_header_valid(hdr) || length == 0 || length > 32768u) {
        if (s->verbose) {
            fprintf(stderr, "gx51: bad outer header %02x %02x %02x %02x\n",
                    hdr[0], hdr[1], hdr[2], hdr[3]);
        }
        spi_drain_garbage(s);
        return NULL;
    }

    uint8_t *buf = (uint8_t *)malloc(length);
    if (!buf) return NULL;
    if (spi_xfer_read_ff(s, buf, length) != 0) {
        free(buf);
        return NULL;
    }
    if (out_type) *out_type = hdr[0];
    if (out_len) *out_len = length;
    return buf;
}

static uint8_t *spi_read_packet(gx51_session_t *s, uint8_t *out_type, size_t *out_len) {
    return spi_read_packet_budget(s, out_type, out_len, GX51_IDLE_BUDGET_MS);
}

static uint8_t *build_cmd(uint8_t cmd, const uint8_t *data, size_t data_len, size_t *out_len) {
    size_t total = data_len + 4u;
    uint8_t *pkt = (uint8_t *)malloc(total);
    if (!pkt) return NULL;
    uint16_t inner_len = (uint16_t)(data_len + 1u);
    pkt[0] = cmd;
    pkt[1] = (uint8_t)(inner_len & 0xFFu);
    pkt[2] = (uint8_t)((inner_len >> 8) & 0xFFu);
    if (data_len > 0 && data) {
        memcpy(pkt + 3, data, data_len);
    }
    pkt[total - 1] = payload_checksum(pkt, total - 1);
    *out_len = total;
    return pkt;
}

static bool is_ack_for(const uint8_t *pkt, size_t len, uint8_t cmd, uint8_t *status_out) {
    if (!pkt || len < 6 || pkt[0] != 0xB0u) return false;
    if (pkt[len - 1] != payload_checksum(pkt, len - 1)) return false;
    if ((pkt[3] & 0xFEu) != (cmd & 0xFEu)) return false;
    if (status_out) *status_out = pkt[4];
    return (pkt[4] & 0x01u) != 0;
}

static bool wait_irq_high(gx51_session_t *s, uint32_t timeout_ms) {
    uint8_t lvl = 0;
    return fp_spi_wait_irq(s->spi, timeout_ms, 1, &lvl) == 0 && lvl == 1;
}

static void wait_irq_low(gx51_session_t *s, uint32_t timeout_ms) {
    uint8_t lvl = 1;
    (void)fp_spi_wait_irq(s->spi, timeout_ms, 0, &lvl);
}

static void trace_pkt(const gx51_session_t *s, const char *label, const char *what,
                      const uint8_t *pkt, size_t len) {
    if (!s->verbose) return;
    uint8_t irq = 0;
    (void)fp_spi_get_irq(s->spi, &irq);
    fprintf(stderr, "gx51: [%llu] %s: %s irq=%u", monotonic_ms() % 100000u, label, what, irq);
    if (pkt) {
        fprintf(stderr, " len=%zu", len);
        for (size_t i = 0; i < len && i < 6; i++) fprintf(stderr, " %02x", pkt[i]);
    }
    fputc('\n', stderr);
}

/* Commands whose response follows in the same IRQ-high cycle as the ACK. */
static bool responds_in_ack_cycle(uint8_t cmd) {
    return cmd == 0xA8u || cmd == 0x82u || cmd == 0x90u || cmd == 0xF4u;
}

static uint8_t *exec_cmd(gx51_session_t *s, const uint8_t *pkt, size_t pkt_len,
                         bool expect_ack, uint8_t resp_cmd,
                         uint32_t timeout_ms, size_t *out_len, const char *label) {
    uint8_t sent_cmd = pkt[0];
    for (int attempt = 0; attempt < 2; attempt++) {
        wait_irq_low(s, 300);
        uint8_t lvl = 0;
        if (fp_spi_get_irq(s->spi, &lvl) == 0 && lvl) {
            size_t n = 0;
            uint8_t *stale = spi_read_packet_budget(s, NULL, &n, 50);
            trace_pkt(s, label, "dropped stale packet", stale, n);
            free(stale);
        }
        if (spi_write_packet(s, GX51_PKT_WRITE, pkt, pkt_len) != 0) {
            if (s->verbose) fprintf(stderr, "gx51: %s: spi write failed\n", label);
            return NULL;
        }

        if (!expect_ack && resp_cmd == 0xFFu) {
            /* Absorb optional extra ACK if firmware raises IRQ briefly */
            if (wait_irq_high(s, 50)) {
                size_t n = 0;
                uint8_t *extra = spi_read_packet_budget(s, NULL, &n, 50);
                free(extra);
                wait_irq_low(s, 50);
            }
            return (uint8_t *)malloc(1);
        }

        uint64_t deadline = monotonic_ms() + timeout_ms;
        bool got_ack = !expect_ack;
        bool read_now = false;
        bool last_chance = false;

        for (;;) {
            uint64_t now = monotonic_ms();
            if (now >= deadline) {
                if (last_chance) break;
                last_chance = true;
            } else if (!read_now) {
                uint32_t rem = (uint32_t)(deadline - now);
                if (!wait_irq_high(s, rem > 200 ? 200 : rem)) continue;
            }
            read_now = false;

            size_t rlen = 0;
            uint8_t *rpkt = spi_read_packet(s, NULL, &rlen);
            trace_pkt(s, label, rpkt ? "read" : "read nothing", rpkt, rlen);
            if (!rpkt) {
                usleep(5000);
                continue;
            }

            if (!got_ack && is_ack_for(rpkt, rlen, sent_cmd, NULL)) {
                got_ack = true;
                free(rpkt);
                if (resp_cmd == 0xFFu) {
                    wait_irq_low(s, 300);
                    if (out_len) *out_len = 0;
                    return (uint8_t *)malloc(1);
                }
                read_now = responds_in_ack_cycle(sent_cmd);
                continue;
            }

            if (resp_cmd != 0xFFu && rlen >= 4 && rpkt[0] == resp_cmd) {
                wait_irq_low(s, 300);
                if (out_len) *out_len = rlen;
                return rpkt;
            }
            free(rpkt);
        }

        if (s->verbose) {
            fprintf(stderr, "gx51: %s: timeout on attempt %d (ack=%d)\n",
                    label, attempt + 1, got_ack);
        }
        usleep(20000);
    }
    return NULL;
}

static bool hard_reset(gx51_session_t *s) {
    if (fp_spi_set_reset(s->spi, true) != 0) return false;
    usleep(250000);
    if (fp_spi_set_reset(s->spi, false) != 0) return false;
    usleep(500000);
    wait_irq_low(s, 500);
    return true;
}

/* Write a single 16-bit sensor register via cmd 0x80 (ACK-only). */
static bool write_sensor_reg(gx51_session_t *s, uint16_t addr, uint16_t val) {
    uint8_t pkt[9] = {
        0x80, 0x06, 0x00, 0x00,
        (uint8_t)(addr & 0xFFu), (uint8_t)(addr >> 8),
        (uint8_t)(val & 0xFFu),  (uint8_t)(val >> 8),
        0x00
    };
    pkt[8] = payload_checksum(pkt, 8);
    uint8_t *r = exec_cmd(s, pkt, sizeof(pkt), true, 0xFFu, 1500, NULL, "write-reg");
    if (!r) return false;
    free(r);
    return true;
}

/* Setmode idle (0x70) + write the 4 DAC registers (0x0220, 0x0236, 0x0238, 0x023A). */
static bool set_dac_registers(gx51_session_t *s) {
    static const uint8_t idle_pkt[] = { 0x70, 0x03, 0x00, 0x14, 0x00, 0x23 };
    uint8_t *r = exec_cmd(s, idle_pkt, sizeof(idle_pkt), true, 0xFFu, 1500, NULL, "set-idle");
    if (!r) return false;
    free(r);

    const uint16_t regs[4] = { 0x0220u, 0x0236u, 0x0238u, 0x023Au };
    const uint16_t vals[4] = { s->info.dac_main, s->info.dac1, s->info.dac2, s->info.dac3 };
    for (int i = 0; i < 4; i++) {
        if (!write_sensor_reg(s, regs[i], vals[i])) {
            fprintf(stderr, "gx51: write DAC reg 0x%04x failed\n", regs[i]);
            return false;
        }
    }
    return true;
}

/* Upload the 256-byte ChicagoHS config (required by GF_HC460SEC_APP_14103). */
static bool upload_config_256(gx51_session_t *s) {
    uint8_t cfg[256];
    memcpy(cfg, kChicagoConfig256, sizeof(cfg));

    uint32_t sum = 0xA5A5u;
    for (size_t i = 0; i < sizeof(cfg) - 2u; i += 2u) {
        sum += (uint32_t)cfg[i] | ((uint32_t)cfg[i + 1] << 8);
    }
    uint16_t crc = (uint16_t)(0u - sum);
    cfg[254] = (uint8_t)(crc & 0xFFu);
    cfg[255] = (uint8_t)(crc >> 8);

    size_t pkt_len = 0, resp_len = 0;
    uint8_t *pkt = build_cmd(0x90u, cfg, sizeof(cfg), &pkt_len);
    if (!pkt) return false;

    uint8_t *resp = exec_cmd(s, pkt, pkt_len, true, 0x90u, 1500, &resp_len, "upload-config-256");
    free(pkt);
    if (!resp || resp_len < 4 || resp[3] != 1) {
        fprintf(stderr, "gx51: sensor rejected 256-byte config (len=%zu status=0x%02x)\n",
                resp_len, (resp && resp_len >= 4) ? resp[3] : 0);
        free(resp);
        return false;
    }
    free(resp);
    if (s->verbose) printf("gx51: 256-byte sensor configuration applied (status=1)\n");
    return true;
}

static bool pre_tls_init_once(gx51_session_t *s) {
    s->spi_speed_hz = GX51_SPI_INIT_SPEED_HZ;
    if (!hard_reset(s)) {
        fprintf(stderr, "gx51: hard reset failed\n");
        return false;
    }

    /* 1. NOP */
    static const uint8_t nop_pkt[] = { 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA5 };
    free(exec_cmd(s, nop_pkt, sizeof(nop_pkt), false, 0xFFu, 200, NULL, "nop"));
    usleep(10000);

    /* 2. Firmware version (0xA8) */
    size_t fw_pkt_len = 0, fw_resp_len = 0;
    uint8_t *fw_pkt = build_cmd(0xA8u, NULL, 0, &fw_pkt_len);
    uint8_t *fw_resp = exec_cmd(s, fw_pkt, fw_pkt_len, true, 0xA8u, 1500, &fw_resp_len, "fw-ver");
    free(fw_pkt);
    if (!fw_resp || fw_resp_len < 5) {
        fprintf(stderr, "gx51: firmware version query failed\n");
        free(fw_resp);
        return false;
    }
    size_t str_len = fw_resp_len - 4u;
    if (str_len >= sizeof(s->info.fw_version)) str_len = sizeof(s->info.fw_version) - 1u;
    memcpy(s->info.fw_version, fw_resp + 3, str_len);
    s->info.fw_version[str_len] = '\0';
    free(fw_resp);
    if (s->verbose) printf("gx51: firmware = %s\n", s->info.fw_version);

    /* 3. Soft reset (0xA2) */
    static const uint8_t a2_pkt[] = { 0xA2, 0x03, 0x00, 0x01, 0x14, 0xF0 };
    uint8_t *r = exec_cmd(s, a2_pkt, sizeof(a2_pkt), true, 0xA2u, 1500, NULL, "soft-reset-1");
    if (!r) return false;
    free(r);

    /* 4. Chip ID (0x82) */
    static const uint8_t chip_pkt[] = { 0x82, 0x06, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x1E };
    size_t chip_len = 0;
    uint8_t *chip_resp = exec_cmd(s, chip_pkt, sizeof(chip_pkt), true, 0x82u, 1500, &chip_len, "chip-id");
    if (!chip_resp || chip_len < 8) {
        fprintf(stderr, "gx51: chip ID query failed (len=%zu)\n", chip_len);
        free(chip_resp);
        return false;
    }
    s->info.chip_id = (uint16_t)chip_resp[4] | ((uint16_t)chip_resp[5] << 8);
    free(chip_resp);
    if (s->verbose) printf("gx51: chip_id = 0x%04x\n", s->info.chip_id);

    /* 5. Read 64-byte OTP (0xA6) */
    static const uint8_t otp_pkt[] = { 0xA6, 0x03, 0x00, 0x00, 0x00, 0x01 };
    size_t otp_len = 0;
    uint8_t *otp_resp = exec_cmd(s, otp_pkt, sizeof(otp_pkt), true, 0xA6u, 1500, &otp_len, "read-otp");
    if (!otp_resp || otp_len < 68) {
        fprintf(stderr, "gx51: OTP read failed (len=%zu)\n", otp_len);
        free(otp_resp);
        return false;
    }
    memcpy(s->info.otp, otp_resp + 3, 64);
    free(otp_resp);

    /* Derive per-unit DAC from OTP ft-dac [0x32..0x35] or mt-dac [0x2e..0x31] */
    s->info.dac_main = 0x0B38u;
    s->info.dac1 = 0xB5u;
    s->info.dac2 = 0xB3u;
    s->info.dac3 = 0xB3u;
    const uint8_t *ftd = s->info.otp + 0x32;
    const uint8_t *mtd = s->info.otp + 0x2E;
    const uint8_t *dac = NULL;
    if (ftd[0] && ftd[1] && ftd[2] && ftd[3]) dac = ftd;
    else if (mtd[0] && mtd[1] && mtd[2] && mtd[3]) dac = mtd;
    if (dac) {
        s->info.dac_main = (uint16_t)(((uint16_t)dac[0] << 4) | 8u);
        s->info.dac1 = dac[1];
        s->info.dac2 = dac[2];
        s->info.dac3 = dac[3];
    }
    if (s->verbose) {
        printf("gx51: OTP DAC main=0x%04x d1=0x%02x d2=0x%02x d3=0x%02x\n",
               s->info.dac_main, s->info.dac1, s->info.dac2, s->info.dac3);
    }

    /* 6. Soft reset #2 */
    r = exec_cmd(s, a2_pkt, sizeof(a2_pkt), true, 0xA2u, 1500, NULL, "soft-reset-2");
    if (!r) return false;
    free(r);

    /* 7. DAC regs -> 256-byte 0x90 config -> DAC regs again (exact 14103 flow) */
    if (!set_dac_registers(s)) return false;
    if (!upload_config_256(s)) return false;
    if (!set_dac_registers(s)) return false;

    usleep(200000);
    s->spi_speed_hz = GX51_SPI_SPEED_HZ;
    return true;
}

static bool run_pre_tls_init(gx51_session_t *s) {
    for (int attempt = 1; attempt <= 3; attempt++) {
        if (pre_tls_init_once(s)) return true;
        fprintf(stderr, "gx51: sensor init attempt %d/3 failed\n", attempt);
    }
    return false;
}

/* ==================== Factory PMK Cache + 0xF4 CRC Oracle ==================== */

static bool load_psk(const char *path, uint8_t psk[GX51_TLS_PSK_LEN]) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if ((st.st_mode & 0077) != 0) {
        fprintf(stderr, "gx51: ignoring PMK cache %s with unsafe mode 0%o\n",
                path, (unsigned)(st.st_mode & 0777));
        return false;
    }
    FILE *f = fopen(path, "r");
    if (!f) return false;
    char hex[160] = {0};
    bool ok = fgets(hex, sizeof(hex), f) != NULL &&
              strcspn(hex, " \r\n\t") == GX51_PSK_HEX_CHARS;
    fclose(f);
    for (size_t i = 0; ok && i < GX51_TLS_PSK_LEN; i++) {
        unsigned int b = 0;
        ok = sscanf(hex + 2 * i, "%2x", &b) == 1;
        psk[i] = (uint8_t)b;
    }
    OPENSSL_cleanse(hex, sizeof(hex));
    return ok;
}

static bool save_psk(const char *path, const uint8_t psk[GX51_TLS_PSK_LEN]) {
    char dir[256], tmp[300];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash && slash != dir) {
        *slash = '\0';
        if (mkdir(dir, 0700) != 0 && errno != EEXIST) return false;
    }
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    (void)unlink(tmp);
    int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW, 0600);
    if (fd < 0) return false;

    char hex[GX51_PSK_HEX_CHARS + 2u];
    for (size_t i = 0; i < GX51_TLS_PSK_LEN; i++) {
        snprintf(hex + 2 * i, 3, "%02x", psk[i]);
    }
    hex[GX51_PSK_HEX_CHARS] = '\n';
    ssize_t want = (ssize_t)GX51_PSK_HEX_CHARS + 1;
    bool ok = write(fd, hex, (size_t)want) == want && fsync(fd) == 0;
    ok = close(fd) == 0 && ok;
    OPENSSL_cleanse(hex, sizeof(hex));
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return false;
    }
    return true;
}

/* CRC-32/MPEG-2 (poly 0x04c11db7, init 0xffffffff, no xorout) of a single byte. */
static uint32_t crc_mpeg2_one_byte(uint8_t value) {
    uint32_t c = (uint32_t)(0xFFu ^ value) << 24;
    for (int i = 0; i < 8; i++) {
        c = (c & 0x80000000u) ? ((c << 1) ^ 0x04C11DB7u) : (c << 1);
    }
    return 0xFFFFFF00u ^ c;
}

static bool f4_crc_oracle_query(gx51_session_t *s, uint32_t addr, uint32_t crc, bool *equal_out) {
    uint8_t pkt[16] = {
        0xF4, 0x0D, 0x00,
        (uint8_t)(addr),       (uint8_t)(addr >> 8),
        (uint8_t)(addr >> 16), (uint8_t)(addr >> 24),
        0x01, 0x00, 0x00, 0x00,
        (uint8_t)(crc),       (uint8_t)(crc >> 8),
        (uint8_t)(crc >> 16), (uint8_t)(crc >> 24),
        0x00
    };
    pkt[15] = payload_checksum(pkt, 15);

    for (int attempt = 1; attempt <= 4; attempt++) {
        wait_irq_low(s, 100);
        if (spi_write_packet(s, GX51_PKT_WRITE, pkt, sizeof(pkt)) == 0 &&
            wait_irq_high(s, 1000)) {
            size_t ack_len = 0, resp_len = 0;
            uint8_t *ack = spi_read_packet_budget(s, NULL, &ack_len, 250);
            uint8_t *resp = ack ? spi_read_packet_budget(s, NULL, &resp_len, 250) : NULL;
            free(ack);
            if (resp && resp_len >= 4 && resp[0] == 0xF4u) {
                *equal_out = (resp[3] == 1);
                free(resp);
                wait_irq_low(s, 100);
                return true;
            }
            free(resp);
        }
        usleep((useconds_t)(50000 * attempt));
        spi_drain_garbage(s);
    }
    return false;
}

/* Recover the 80-byte factory PMK record at flash 0x0000C008 via read-only 0xF4 CRC oracle. */
static bool read_factory_pmk_via_f4(gx51_session_t *s, uint8_t pmk_out[GX51_TLS_PSK_LEN]) {
    uint8_t blob[GX51_FACTORY_READ_LEN];
    uint32_t base = GX51_FACTORY_PMK_ADDR + GX51_FACTORY_BODY_OFF;

    printf("gx51: reading 80-byte factory PMK record from flash 0x%08x via 0xF4 CRC oracle\n", base);
    printf("      (one-time read-only operation, ~30-60 seconds, then cached permanently)...\n");
    fflush(stdout);

    uint64_t t0 = monotonic_ms();
    for (size_t i = 0; i < sizeof(blob); i++) {
        bool found = false;
        for (uint32_t v = 0; v < 256u; v++) {
            bool eq = false;
            if (!f4_crc_oracle_query(s, base + (uint32_t)i, crc_mpeg2_one_byte((uint8_t)v), &eq)) {
                fprintf(stderr, "\ngx51: 0xF4 oracle SPI error at offset %zu\n", i);
                OPENSSL_cleanse(blob, sizeof(blob));
                return false;
            }
            if (eq) {
                blob[i] = (uint8_t)v;
                found = true;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "\ngx51: 0xF4 oracle found no match at 0x%08x\n", base + (uint32_t)i);
            OPENSSL_cleanse(blob, sizeof(blob));
            return false;
        }
        if (((i + 1) % 8 == 0) || (i + 1 == sizeof(blob))) {
            printf("\r  progress: %zu/%zu bytes (%.1fs)", i + 1, sizeof(blob),
                   (double)(monotonic_ms() - t0) / 1000.0);
            fflush(stdout);
        }
    }
    printf("\n");

    bool ok = gx51_factory_decrypt(blob, sizeof(blob), pmk_out);
    OPENSSL_cleanse(blob, sizeof(blob));
    if (!ok) {
        fprintf(stderr, "gx51: factory PMK blob at 0x%08x failed AES-128-CBC marker check\n", base);
        return false;
    }
    printf("gx51: 48-byte factory PMK decrypted and verified!\n");
    return true;
}

static bool read_mcu_psk_present(gx51_session_t *s, bool *has_hash) {
    *has_hash = false;
    static const uint8_t e4_pkt[] = {
        0xE4, 0x09, 0x00, 0x03, 0x00, 0x02, 0xBB, 0x00, 0x00, 0x00, 0x00, 0xFD
    };
    size_t rlen = 0;
    uint8_t *resp = exec_cmd(s, e4_pkt, sizeof(e4_pkt), true, 0xE4u, 1500, &rlen, "read-psk-hash");
    if (!resp) return false;
    if (rlen >= 45 && resp[3] == 0x00) *has_hash = true;
    free(resp);
    return true;
}

/* ==================== OpenSSL 3 TLS 1.2 Custom BIO ==================== */

static void patch_inbound_tls(uint8_t *buf, size_t len) {
    /* HC460 sends malformed empty ChangeCipherSpec: 14 03 03 00 00 00 -> 14 03 03 00 01 01 */
    if (len >= 6 && buf[0] == 0x14 && buf[1] == 0x03 && buf[2] == 0x03 &&
        buf[3] == 0x00 && buf[4] == 0x00 && buf[5] == 0x00) {
        buf[4] = 0x01;
        buf[5] = 0x01;
    }
    static const uint8_t cke_hdr[11] = {
        0x16, 0x03, 0x03, 0x00, 0x15, 0x10, 0x00, 0x00, 0x11, 0x00, 0x0F
    };
    if (len >= 26 && memcmp(buf, cke_hdr, 11) == 0 &&
        memcmp(buf + 11, GX51_PSK_IDENTITY, 15) != 0) {
        memcpy(buf + 11, GX51_PSK_IDENTITY, 15);
    }
}

static int tls_bio_write(BIO *b, const char *buf, int len) {
    gx51_session_t *s = (gx51_session_t *)BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!s || len < 0) return -1;
    if (spi_write_packet(s, GX51_PKT_TLS, (const uint8_t *)buf, (size_t)len) != 0) {
        return -1;
    }
    return len;
}

static int tls_bio_read(BIO *b, char *buf, int len) {
    gx51_session_t *s = (gx51_session_t *)BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!s || len <= 0) return -1;

    while (s->bio_rd_off >= s->bio_rd_len) {
        if (!wait_irq_high(s, 3000)) {
            if (s->verbose) fprintf(stderr, "gx51: tls bio read IRQ rise timeout\n");
            return -1;
        }
        size_t plen = 0;
        uint8_t *pkt = spi_read_packet(s, NULL, &plen);
        if (!pkt) {
            wait_irq_low(s, 500);
            if (!wait_irq_high(s, 2000)) return -1;
            pkt = spi_read_packet(s, NULL, &plen);
            if (!pkt) return -1;
        }

        /* EXTRA_ACKS quirk (fw 14103): drop firmware 0xB0 ACK to 0xD1 before TLS ClientHello */
        if (plen >= 4 && pkt[0] == 0xB0u) {
            trace_pkt(s, "tls-bio", "dropped extra 0xB0 ACK", pkt, plen);
            free(pkt);
            continue;
        }

        wait_irq_low(s, 1000);

        if (plen >= 6 && pkt[0] == 0x16 && pkt[5] == 0x01) s->saw_client_hello = true;
        if (plen >= 6 && pkt[0] == 0x16 && pkt[5] == 0x10) s->saw_cke = true;
        if (plen >= 5 && pkt[0] == 0x14) s->saw_ccs = true;
        patch_inbound_tls(pkt, plen);

        free(s->bio_rd_buf);
        s->bio_rd_buf = pkt;
        s->bio_rd_off = 0;
        s->bio_rd_len = plen;
    }

    size_t avail = s->bio_rd_len - s->bio_rd_off;
    size_t n = ((size_t)len < avail) ? (size_t)len : avail;
    memcpy(buf, s->bio_rd_buf + s->bio_rd_off, n);
    s->bio_rd_off += n;
    return (int)n;
}

static long tls_bio_ctrl(BIO *b, int cmd, long larg, void *parg) {
    (void)b; (void)larg; (void)parg;
    return (cmd == BIO_CTRL_FLUSH) ? 1 : 0;
}

static int tls_bio_create(BIO *b) {
    BIO_set_init(b, 1);
    BIO_set_data(b, NULL);
    return 1;
}

static int tls_bio_destroy(BIO *b) {
    return b ? 1 : 0;
}

static BIO_METHOD *get_spi_bio_method(void) {
    static BIO_METHOD *m = NULL;
    if (!m) {
        m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "gx51-spi-bio");
        BIO_meth_set_write(m, tls_bio_write);
        BIO_meth_set_read(m, tls_bio_read);
        BIO_meth_set_ctrl(m, tls_bio_ctrl);
        BIO_meth_set_create(m, tls_bio_create);
        BIO_meth_set_destroy(m, tls_bio_destroy);
    }
    return m;
}

static unsigned int psk_server_cb(SSL *ssl, const char *identity,
                                  unsigned char *psk, unsigned int max_psk_len) {
    gx51_session_t *s = (gx51_session_t *)SSL_get_app_data(ssl);
    if (!s || !identity || strcmp(identity, GX51_PSK_IDENTITY) != 0) return 0;
    if (GX51_TLS_PSK_LEN > max_psk_len) return 0;
    memcpy(psk, s->psk, GX51_TLS_PSK_LEN);
    return GX51_TLS_PSK_LEN;
}

static void tls_cleanup(gx51_session_t *s) {
    if (s->ssl) {
        SSL_free(s->ssl);
        s->ssl = NULL;
    }
    if (s->ssl_ctx) {
        SSL_CTX_free(s->ssl_ctx);
        s->ssl_ctx = NULL;
    }
    free(s->bio_rd_buf);
    s->bio_rd_buf = NULL;
    s->bio_rd_off = 0;
    s->bio_rd_len = 0;
    s->info.tls_active = false;
}

static bool tls_start_handshake(gx51_session_t *s) {
    tls_cleanup(s);

    s->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!s->ssl_ctx) return false;

    SSL_CTX_set_min_proto_version(s->ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(s->ssl_ctx, TLS1_2_VERSION);
    if (SSL_CTX_set_cipher_list(s->ssl_ctx, "PSK-AES128-GCM-SHA256") != 1) {
        tls_cleanup(s);
        return false;
    }
    SSL_CTX_set_verify(s->ssl_ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_psk_server_callback(s->ssl_ctx, psk_server_cb);
    SSL_CTX_use_psk_identity_hint(s->ssl_ctx, GX51_PSK_IDENTITY);

    s->ssl = SSL_new(s->ssl_ctx);
    if (!s->ssl) {
        tls_cleanup(s);
        return false;
    }
    SSL_set_app_data(s->ssl, s);

    BIO *bio = BIO_new(get_spi_bio_method());
    if (!bio) {
        tls_cleanup(s);
        return false;
    }
    BIO_set_data(bio, s);
    SSL_set_bio(s->ssl, bio, bio);
    SSL_set_accept_state(s->ssl);

    s->saw_client_hello = false;
    s->saw_cke = false;
    s->saw_ccs = false;

    wait_irq_low(s, 500);

    static const uint8_t d1_pkt[] = { 0xD1, 0x03, 0x00, 0x00, 0x00, 0xD7 };
    if (spi_write_packet(s, GX51_PKT_WRITE, d1_pkt, sizeof(d1_pkt)) != 0) {
        tls_cleanup(s);
        return false;
    }

    ERR_clear_error();
    int rc = SSL_accept(s->ssl);
    if (rc <= 0) {
        unsigned long err = ERR_get_error();
        char ebuf[256] = {0};
        if (err) ERR_error_string_n(err, ebuf, sizeof(ebuf));
        fprintf(stderr, "gx51: TLS SSL_accept failed rc=%d (%s) hello=%d cke=%d ccs=%d\n",
                rc, ebuf, s->saw_client_hello, s->saw_cke, s->saw_ccs);
        tls_cleanup(s);
        return false;
    }

    const char *cipher = SSL_get_cipher(s->ssl);
    snprintf(s->info.cipher_name, sizeof(s->info.cipher_name), "%s", cipher ? cipher : "unknown");
    if (s->verbose) printf("gx51: TLS 1.2 handshake COMPLETE (cipher=%s)\n", s->info.cipher_name);

    free(s->bio_rd_buf);
    s->bio_rd_buf = NULL;
    s->bio_rd_off = 0;
    s->bio_rd_len = 0;

    /* Mandatory post-TLS confirm: cmd 0xD4 */
    usleep(100000);
    static const uint8_t d4_pkt[] = { 0xD4, 0x03, 0x00, 0x00, 0x00, 0xD3 };
    uint8_t *ack = exec_cmd(s, d4_pkt, sizeof(d4_pkt), true, 0xFFu, 1500, NULL, "post-tls-d4");
    if (!ack) {
        fprintf(stderr, "gx51: mandatory post-TLS 0xD4 failed\n");
        tls_cleanup(s);
        return false;
    }
    free(ack);

    s->info.tls_active = true;
    return true;
}

static uint8_t *tls_decrypt_appdata(gx51_session_t *s, const uint8_t *rec,
                                    size_t rec_len, size_t *out_len) {
    if (!s->ssl || !rec || rec_len < 5 || rec[0] != 0x17 || rec[1] != 0x03) {
        return NULL;
    }
    free(s->bio_rd_buf);
    s->bio_rd_buf = (uint8_t *)malloc(rec_len);
    if (!s->bio_rd_buf) return NULL;
    memcpy(s->bio_rd_buf, rec, rec_len);
    s->bio_rd_off = 0;
    s->bio_rd_len = rec_len;

    uint8_t *plain = (uint8_t *)malloc(rec_len);
    if (!plain) return NULL;
    ERR_clear_error();
    int n = SSL_read(s->ssl, plain, (int)rec_len);
    if (n <= 0) {
        unsigned long err = ERR_get_error();
        char ebuf[256] = {0};
        if (err) ERR_error_string_n(err, ebuf, sizeof(ebuf));
        fprintf(stderr, "gx51: SSL_read image decrypt failed: %s\n", ebuf);
        free(plain);
        return NULL;
    }
    *out_len = (size_t)n;
    return plain;
}

/* ==================== FDT & Image Capture ==================== */

static void fdt_update_thresholds(gx51_session_t *s) {
    if (!s->fdt_baseline_valid) return;
    for (int i = 0; i < 6; i++) {
        int thr = (int)(s->fdt_baseline[i] / 2u);
        if (thr < 1) thr = 1;
        if (thr > 255) thr = 255;
        s->fdt_down_regs[i * 2]     = 0x80u;
        s->fdt_down_regs[i * 2 + 1] = (uint8_t)thr;
    }
}

static bool fdt_manual_read(gx51_session_t *s, uint8_t *touchflag_out, uint16_t sample_out[6]) {
    uint8_t data[14];
    data[0] = 0x09u;
    data[1] = 0x03u;
    memcpy(data + 2, s->fdt_down_regs, 12);
    size_t plen = 0, rlen = 0;
    uint8_t *pkt = build_cmd(0x36u, data, sizeof(data), &plen);
    uint8_t *resp = exec_cmd(s, pkt, plen, true, 0x36u, 2000, &rlen, "fdt-manual");
    free(pkt);
    if (!resp || rlen < 20) {
        free(resp);
        return false;
    }
    uint8_t tf = resp[5];
    if (touchflag_out) *touchflag_out = tf;
    if (sample_out) {
        for (int i = 0; i < 6; i++) {
            sample_out[i] = (uint16_t)resp[7 + i * 2] | ((uint16_t)resp[8 + i * 2] << 8);
        }
    }
    if ((tf & 0x3Fu) == 0 && sample_out) {
        memcpy(s->fdt_baseline, sample_out, sizeof(s->fdt_baseline));
        s->fdt_baseline_valid = true;
        fdt_update_thresholds(s);
    }
    free(resp);
    return true;
}

static void capture_nav_dummy(gx51_session_t *s) {
    static const uint8_t nav_data[2] = { 0x00, 0x00 };
    size_t plen = 0;
    uint8_t *pkt = build_cmd(0x50u, nav_data, sizeof(nav_data), &plen);
    uint8_t *resp = exec_cmd(s, pkt, plen, true, 0xFFu, 1000, NULL, "nav");
    free(pkt);
    free(resp);
    usleep(50000);
    if (wait_irq_high(s, 300)) {
        size_t rlen = 0;
        free(spi_read_packet_budget(s, NULL, &rlen, 100));
        wait_irq_low(s, 300);
    }
}

static bool capture_raw_frame(gx51_session_t *s, uint8_t cmd, uint16_t out[GX51_IMG_PIXELS]) {
    uint8_t img_pkt[6] = { cmd, 0x03, 0x00, 0x01, 0x00, 0x00 };
    img_pkt[5] = payload_checksum(img_pkt, 5);

    bool got_ack = false;
    for (int attempt = 0; attempt < 3 && !got_ack; attempt++) {
        usleep(attempt == 0 ? 10000 : 30000);
        wait_irq_low(s, 300);

        /* Drain any stale packet left over from asynchronous FDT-down */
        uint8_t lvl = 0;
        if (fp_spi_get_irq(s->spi, &lvl) == 0 && lvl) {
            size_t n = 0;
            uint8_t *stale = spi_read_packet_budget(s, NULL, &n, 50);
            trace_pkt(s, "img-drain", "dropped stale", stale, n);
            free(stale);
            wait_irq_low(s, 200);
        }

        if (spi_write_packet(s, GX51_PKT_WRITE, img_pkt, sizeof(img_pkt)) != 0) {
            return false;
        }

        uint64_t deadline = monotonic_ms() + 450;
        while (monotonic_ms() < deadline) {
            if (!wait_irq_high(s, 150)) continue;
            size_t rlen = 0;
            uint8_t *rpkt = spi_read_packet_budget(s, NULL, &rlen, 200);
            trace_pkt(s, "img-ack", rpkt ? "read" : "bad/empty", rpkt, rlen);
            if (!rpkt) {
                /* Bad outer header already drained garbage; resend promptly */
                wait_irq_low(s, 150);
                break;
            }
            if (is_ack_for(rpkt, rlen, cmd, NULL)) {
                got_ack = true;
                free(rpkt);
                break;
            }
            free(rpkt);
        }
    }
    if (!got_ack) {
        fprintf(stderr, "gx51: image cmd 0x%02x ACK timeout\n", cmd);
        return false;
    }

    /* Stay completely silent on SPI during analog readout (~73 ms) */
    usleep(76000);

    uint64_t deadline = monotonic_ms() + 2000;
    while (monotonic_ms() < deadline) {
        if (!wait_irq_high(s, 200)) continue;
        size_t rlen = 0;
        uint8_t otype = 0;
        uint8_t *rpkt = spi_read_packet(s, &otype, &rlen);
        wait_irq_low(s, 300);
        if (!rpkt) continue;

        if (rlen >= 5 && rpkt[0] == 0x17 && rpkt[1] == 0x03) {
            size_t plain_len = 0;
            uint8_t *plain = tls_decrypt_appdata(s, rpkt, rlen, &plain_len);
            free(rpkt);
            if (!plain) return false;
            if (s->verbose) {
                printf("gx51: decrypted image frame cmd=0x%02x plain_len=%zu\n", cmd, plain_len);
            }
            bool ok = gx51_image_decode_plaintext(plain, plain_len, out);
            free(plain);
            return ok;
        }
        free(rpkt);
    }
    fprintf(stderr, "gx51: image cmd 0x%02x data timeout\n", cmd);
    return false;
}

static bool load_t0_cache(uint16_t out[GX51_IMG_PIXELS]) {
    FILE *f = fopen(GX51_T0_CACHE_PATH, "rb");
    if (!f) return false;
    bool ok = (fread(out, sizeof(uint16_t), GX51_IMG_PIXELS, f) == GX51_IMG_PIXELS);
    fclose(f);
    return ok;
}

static void save_t0_cache(const uint16_t t0[GX51_IMG_PIXELS]) {
    int fd = open(GX51_T0_CACHE_PATH, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    (void)fchmod(fd, 0600);
    (void)write(fd, t0, GX51_IMG_PIXELS * sizeof(uint16_t));
    close(fd);
}

bool gx51_session_refresh_baseline(gx51_session_t *s) {
    if (!s || !s->info.tls_active) return false;
    uint8_t tf1 = 0xFF, tf2 = 0xFF, tf3 = 0xFF;
    uint16_t sample[6] = {0};

    /* Load cached clean T0 first so an early finger touch never poisons baseline. */
    if (!s->info.baseline_ready && load_t0_cache(s->t0_baseline)) {
        s->info.baseline_ready = true;
    }

    /* Always run the full cold priming pass (0x36 -> 0x50 -> 0x36 -> 0x20 -> 0x36)
     * so the ChicagoHS analog ADC array is properly primed after every session open. */
    fdt_manual_read(s, &tf1, sample);
    capture_nav_dummy(s);
    fdt_manual_read(s, &tf2, sample);

    uint16_t t0_tmp[GX51_IMG_PIXELS];
    bool got_t0 = capture_raw_frame(s, 0x20u, t0_tmp);
    fdt_manual_read(s, &tf3, sample);

    if (got_t0 && (tf2 & 0x3Fu) == 0 && (tf3 & 0x3Fu) == 0 &&
        gx51_image_raw_has_signal(t0_tmp)) {
        memcpy(s->t0_baseline, t0_tmp, sizeof(s->t0_baseline));
        s->info.baseline_ready = true;
        save_t0_cache(s->t0_baseline);
        return true;
    }
    return s->info.baseline_ready;
}

static int acquire_sensor_lock(void) {
    int fd = open(GX51_LOCK_PATH, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        fprintf(stderr, "gx51: cannot open %s: %s (root required)\n", GX51_LOCK_PATH, strerror(errno));
        return -1;
    }
    for (int i = 0; i < 30; i++) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
        usleep(100000);
    }
    fprintf(stderr, "gx51: sensor is in use by another process\n");
    close(fd);
    return -1;
}

static gx51_session_t *session_alloc(const char *psk_path, bool verbose) {
    int lock_fd = acquire_sensor_lock();
    if (lock_fd < 0) return NULL;
    fp_spi_handle_t *spi = fp_spi_open();
    if (!spi) {
        close(lock_fd);
        fprintf(stderr, "gx51: cannot open GoodixSPI kext service\n");
        return NULL;
    }
    gx51_session_t *s = (gx51_session_t *)calloc(1, sizeof(*s));
    if (!s) {
        fp_spi_close(spi);
        close(lock_fd);
        return NULL;
    }
    s->lock_fd = lock_fd;
    s->spi = spi;
    s->verbose = verbose;
    snprintf(s->psk_path, sizeof(s->psk_path), "%s",
             (psk_path && *psk_path) ? psk_path : GX51_DEFAULT_PSK_PATH);
    memcpy(s->fdt_down_regs, kDefaultFdtDownRegs, sizeof(s->fdt_down_regs));
    return s;
}

gx51_session_t *gx51_session_open(const char *psk_path, bool force_reextract, bool verbose) {
    gx51_session_t *s = session_alloc(psk_path, verbose);
    if (!s) return NULL;

    if (!run_pre_tls_init(s)) {
        gx51_session_close(s);
        return NULL;
    }

    s->psk_from_cache = (!force_reextract && load_psk(s->psk_path, s->psk));
    if (s->psk_from_cache) {
        if (s->verbose) printf("gx51: loaded cached 48-byte factory PMK from %s\n", s->psk_path);
    } else {
        if (!read_factory_pmk_via_f4(s, s->psk)) {
            gx51_session_close(s);
            return NULL;
        }
    }

    if (!tls_start_handshake(s)) {
        if (s->psk_from_cache && s->saw_client_hello && s->saw_cke && s->saw_ccs) {
            fprintf(stderr, "gx51: cached PMK rejected — re-reading from sensor via 0xF4...\n");
            (void)unlink(s->psk_path);
            s->psk_from_cache = false;
            if (run_pre_tls_init(s) && read_factory_pmk_via_f4(s, s->psk) &&
                tls_start_handshake(s)) {
                goto tls_ready;
            }
        } else if (run_pre_tls_init(s) && tls_start_handshake(s)) {
            goto tls_ready;
        }
        gx51_session_close(s);
        return NULL;
    }

tls_ready:
    if (!s->psk_from_cache) {
        if (save_psk(s->psk_path, s->psk)) {
            printf("gx51: factory PMK cached to %s (future startups will be instant)\n",
                   s->psk_path);
        } else {
            fprintf(stderr, "gx51: warning: could not cache PMK to %s\n", s->psk_path);
        }
    }

    if (!gx51_session_refresh_baseline(s)) {
        fprintf(stderr, "gx51: warning: initial T0 baseline capture failed\n");
    }
    return s;
}

int gx51_psk_status(const char *psk_path, bool verbose) {
    gx51_session_t *s = session_alloc(psk_path, verbose);
    if (!s) return -1;

    bool inited = run_pre_tls_init(s);
    bool has_hash = false;
    bool read_ok = inited && read_mcu_psk_present(s, &has_hash);
    bool file_ok = load_psk(s->psk_path, s->psk);

    printf("  Firmware            : %s\n", inited ? s->info.fw_version : "init failed");
    printf("  Chip ID             : 0x%04x\n", s->info.chip_id);
    printf("  OTP DAC             : main=0x%04x d1=0x%02x d2=0x%02x d3=0x%02x\n",
           s->info.dac_main, s->info.dac1, s->info.dac2, s->info.dac3);
    printf("  Stored hash register: %s\n", !read_ok ? "read failed" : has_hash ? "present" : "none");
    printf("  Cached PMK on Mac   : %s (%s)\n", file_ok ? "present" : "none", s->psk_path);

    /* Quick 1-byte sanity test of 0xF4 CRC oracle at 0x0000C008 */
    bool f4_ok = false;
    if (inited) {
        for (uint32_t v = 0; v < 256u; v++) {
            bool eq = false;
            if (!f4_crc_oracle_query(s, GX51_FACTORY_PMK_ADDR + GX51_FACTORY_BODY_OFF,
                                     crc_mpeg2_one_byte((uint8_t)v), &eq)) {
                break;
            }
            if (eq) { f4_ok = true; break; }
        }
    }
    printf("  0xF4 CRC oracle     : %s\n", f4_ok ? "WORKING (ready to extract PMK)" : "no reply");

    gx51_session_close(s);
    return (inited && (file_ok || f4_ok)) ? 0 : -1;
}

void gx51_session_close(gx51_session_t *s) {
    if (!s) return;
    tls_cleanup(s);
    if (s->spi) {
        (void)fp_spi_set_reset(s->spi, false);
        fp_spi_close(s->spi);
        s->spi = NULL;
    }
    OPENSSL_cleanse(s->psk, sizeof(s->psk));
    close(s->lock_fd);
    free(s);
}

void gx51_session_get_info(const gx51_session_t *s, gx51_session_info_t *out) {
    if (!s || !out) return;
    *out = s->info;
}

void gx51_session_set_touch_callback(gx51_session_t *s, gx51_touch_cb_t cb, void *ctx) {
    if (!s) return;
    s->touch_cb = cb;
    s->touch_ctx = ctx;
}

int gx51_session_capture_immediate(gx51_session_t *s, uint8_t out_gray[GX51_IMG_PIXELS]) {
    if (!s || !s->info.tls_active || !out_gray) return -1;
    uint16_t raw[GX51_IMG_PIXELS];
    /* Try official T1 finger capture (0x22), fall back to T0 (0x20) if needed. */
    if (!capture_raw_frame(s, 0x22u, raw) || !gx51_image_raw_has_signal(raw)) {
        if (!capture_raw_frame(s, 0x20u, raw) || !gx51_image_raw_has_signal(raw)) {
            return -2;
        }
    }
    gx51_image_normalize(raw, s->t0_baseline, s->info.baseline_ready, out_gray);
    return 0;
}

int gx51_session_capture_if_present(gx51_session_t *s, uint8_t out_gray[GX51_IMG_PIXELS]) {
    if (!s || !s->info.tls_active || !out_gray) return -1;
    uint8_t tf = 0;
    uint16_t sample[6] = {0};
    if (!fdt_manual_read(s, &tf, sample) || (tf & 0x3Fu) == 0) {
        return 1; /* Finger already lifted */
    }
    usleep(25000);
    uint16_t raw[GX51_IMG_PIXELS];
    if (!capture_raw_frame(s, 0x20u, raw) || !gx51_image_raw_has_signal(raw)) {
        return -2;
    }
    gx51_image_normalize(raw, s->t0_baseline, s->info.baseline_ready, out_gray);
    return 0;
}

int gx51_session_capture_finger(gx51_session_t *s,
                                uint32_t timeout_ms,
                                volatile bool *cancel_flag,
                                uint8_t out_gray[GX51_IMG_PIXELS]) {
    if (!s || !s->info.tls_active || !out_gray) return -1;

    /* Check if finger is already resting on the sensor (common when user touches immediately).
     * After synchronous FDT-manual (0x36), official firmware uses cmd 0x20 (not 0x22). */
    uint8_t init_tf = 0;
    uint16_t init_sample[6] = {0};
    if (fdt_manual_read(s, &init_tf, init_sample) && (init_tf & 0x3Fu) != 0) {
        if (s->verbose) printf("gx51: finger already present (touchflag=0x%02x)\n", init_tf);
        if (s->touch_cb) s->touch_cb(s->touch_ctx);
        usleep(55000);
        uint16_t raw[GX51_IMG_PIXELS];
        if (!capture_raw_frame(s, 0x20u, raw) || !gx51_image_raw_has_signal(raw)) {
            return -2;
        }
        gx51_image_normalize(raw, s->t0_baseline, s->info.baseline_ready, out_gray);
        return 0;
    }

    uint64_t deadline = monotonic_ms() + timeout_ms;
    bool armed = false;

    while (monotonic_ms() < deadline) {
        if (cancel_flag && *cancel_flag) return 1;

        if (!armed) {
            usleep(20000);
            uint8_t fdt_data[16];
            fdt_data[0] = 0x08u;
            fdt_data[1] = 0x01u;
            fdt_update_thresholds(s);
            memcpy(fdt_data + 2, s->fdt_down_regs, 12);
            uint16_t ts = (uint16_t)(monotonic_ms() & 0xFFFFu);
            fdt_data[14] = (uint8_t)(ts & 0xFFu);
            fdt_data[15] = (uint8_t)(ts >> 8);

            size_t plen = 0;
            uint8_t *pkt = build_cmd(0x32u, fdt_data, sizeof(fdt_data), &plen);
            uint8_t *ack = exec_cmd(s, pkt, plen, true, 0xFFu, 1500, NULL, "fdt-down-arm");
            free(pkt);
            if (!ack) return -2;
            free(ack);
            armed = true;
        }

        if (!wait_irq_high(s, 200)) {
            continue;
        }

        size_t rlen = 0;
        uint8_t *rpkt = spi_read_packet(s, NULL, &rlen);
        wait_irq_low(s, 300);
        if (!rpkt) {
            armed = false;
            continue;
        }

        if ((rpkt[0] == 0x32u || rpkt[0] == 0x36u) && rlen >= 6) {
            uint8_t tf = rpkt[5];
            free(rpkt);
            if ((tf & 0x3Fu) != 0) {
                if (s->verbose) printf("gx51: finger down detected (touchflag=0x%02x)\n", tf);
                if (s->touch_cb) s->touch_cb(s->touch_ctx);
                /* Allow finger pad ~55 ms to settle flat onto the capacitive array */
                usleep(55000);
                return gx51_session_capture_immediate(s, out_gray);
            }
            armed = false;
        } else {
            free(rpkt);
            armed = false;
        }
    }

    return 1;
}

bool gx51_session_wait_lift(gx51_session_t *s, uint32_t timeout_ms) {
    if (!s || !s->info.tls_active) return false;
    uint64_t deadline = monotonic_ms() + timeout_ms;
    while (monotonic_ms() < deadline) {
        uint8_t tf = 0xFF;
        uint16_t sample[6];
        if (fdt_manual_read(s, &tf, sample) && (tf & 0x3Fu) == 0) {
            return true;
        }
        usleep(120000);
    }
    return false;
}
