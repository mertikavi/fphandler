/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Goodix HC32F460 PSK white-box container (AES-256-GCM + HMAC-SHA256).
 * Derived from Berke Kabagöz <berkekbgz@gmail.com> and lexakimov.
 */
#include "hal/gx51_wb.h"

#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

/* We run as root; never let OpenSSL load a config (and through it, modules) from
 * Homebrew's user-writable /usr/local/etc. */
__attribute__((constructor)) static void disable_openssl_config(void) {
    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL);
}

static const uint8_t kWbKbuf[48] = {
    0x58, 0xf0, 0x13, 0xee, 0xb7, 0xe2, 0x16, 0xe2,
    0xc1, 0xcd, 0x0e, 0x8f, 0xff, 0xa7, 0xdb, 0xd6,
    0x79, 0x9c, 0xd9, 0x2a, 0xa1, 0x49, 0x01, 0x3e,
    0xa0, 0xe9, 0xf9, 0xfd, 0x7d, 0xc6, 0xd9, 0x4e,
    0x3e, 0xf6, 0x3a, 0x75, 0x98, 0xc2, 0xa4, 0x93,
    0x31, 0x29, 0xe8, 0x71, 0xea, 0x03, 0x04, 0x3b,
};

static const uint8_t kWbAad[16] = {
    0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07,
    0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
};

#define WB_KEY      (kWbKbuf)
#define WB_HMAC_KEY (kWbKbuf + 16)

#define WB_OFF_FRONT 0x00u
#define WB_OFF_HDR   0x20u
#define WB_OFF_LEN   0x22u
#define WB_OFF_H16   0x26u
#define WB_OFF_CT    0x36u
#define WB_OFF_TAG   0x56u

static bool sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    unsigned int outlen = 0;
    return EVP_Digest(data, len, out, &outlen, EVP_sha256(), NULL) == 1 && outlen == 32;
}

static bool compute_h16(const uint8_t hdr[2], const uint8_t len4[4],
                        const uint8_t psk_head[8], uint8_t out_h16[16]) {
    static const uint8_t pad4[4] = { 0x03, 0x00, 0x00, 0x00 };
    uint8_t buf[2 + 4 + 8 + 64];
    uint8_t digest[32];
    size_t p = 0;
    memcpy(buf + p, hdr, 2);      p += 2;
    memcpy(buf + p, len4, 4);     p += 4;
    memcpy(buf + p, psk_head, 8); p += 8;
    for (int i = 0; i < 16; i++) {
        memcpy(buf + p, pad4, 4);
        p += 4;
    }
    bool ok = sha256_bytes(buf, p, digest);
    if (ok) {
        memcpy(out_h16, digest, 16);
    }
    OPENSSL_cleanse(buf, sizeof(buf));
    OPENSSL_cleanse(digest, sizeof(digest));
    return ok;
}

bool gx51_wb_wrap(const uint8_t psk[GX51_PSK_LEN], uint8_t out_wb[GX51_WB_LEN]) {
    if (!psk || !out_wb) return false;

    uint8_t *hdr = out_wb + WB_OFF_HDR;
    uint8_t *len4 = out_wb + WB_OFF_LEN;
    hdr[0] = 0x02;
    hdr[1] = 0xff;
    len4[0] = (uint8_t)GX51_PSK_LEN;
    len4[1] = len4[2] = len4[3] = 0x00;

    if (!compute_h16(hdr, len4, psk, out_wb + WB_OFF_H16)) {
        return false;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;

    int outl = 0;
    bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) == 1 &&
               EVP_EncryptInit_ex(ctx, NULL, NULL, WB_KEY, out_wb + WB_OFF_H16) == 1 &&
               EVP_EncryptUpdate(ctx, NULL, &outl, kWbAad, 16) == 1 &&
               EVP_EncryptUpdate(ctx, out_wb + WB_OFF_CT, &outl, psk, (int)GX51_PSK_LEN) == 1 &&
               EVP_EncryptFinal_ex(ctx, out_wb + WB_OFF_CT + outl, &outl) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out_wb + WB_OFF_TAG) == 1);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return false;

    uint8_t mac_in[2 + 4 + 32 + 16];
    memcpy(mac_in + 0,  hdr, 2);
    memcpy(mac_in + 2,  len4, 4);
    memcpy(mac_in + 6,  out_wb + WB_OFF_CT, 32);
    memcpy(mac_in + 38, out_wb + WB_OFF_TAG, 16);

    unsigned int mac_len = 0;
    return HMAC(EVP_sha256(), WB_HMAC_KEY, 32, mac_in, sizeof(mac_in),
                out_wb + WB_OFF_FRONT, &mac_len) != NULL && mac_len == 32;
}

bool gx51_wb_unwrap(const uint8_t wb[GX51_WB_LEN], uint8_t out_psk[GX51_PSK_LEN]) {
    if (!wb || !out_psk) return false;
    const uint8_t *hdr = wb + WB_OFF_HDR;
    const uint8_t *len4 = wb + WB_OFF_LEN;
    if (hdr[0] != 0x02 || hdr[1] != 0xff || len4[0] != GX51_PSK_LEN ||
        len4[1] != 0 || len4[2] != 0 || len4[3] != 0) {
        return false;
    }

    uint8_t mac_in[2 + 4 + 32 + 16];
    uint8_t mac[32];
    unsigned int mac_len = 0;
    memcpy(mac_in + 0,  hdr, 2);
    memcpy(mac_in + 2,  len4, 4);
    memcpy(mac_in + 6,  wb + WB_OFF_CT, 32);
    memcpy(mac_in + 38, wb + WB_OFF_TAG, 16);
    if (!HMAC(EVP_sha256(), WB_HMAC_KEY, 32, mac_in, sizeof(mac_in), mac, &mac_len) ||
        mac_len != 32 || CRYPTO_memcmp(mac, wb + WB_OFF_FRONT, 32) != 0) {
        return false;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int outl = 0, finl = 0;
    bool ok = (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 16, NULL) == 1 &&
               EVP_DecryptInit_ex(ctx, NULL, NULL, WB_KEY, wb + WB_OFF_H16) == 1 &&
               EVP_DecryptUpdate(ctx, NULL, &outl, kWbAad, 16) == 1 &&
               EVP_DecryptUpdate(ctx, out_psk, &outl, wb + WB_OFF_CT, (int)GX51_PSK_LEN) == 1 &&
               EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(wb + WB_OFF_TAG)) == 1 &&
               EVP_DecryptFinal_ex(ctx, out_psk + outl, &finl) > 0);
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        OPENSSL_cleanse(out_psk, GX51_PSK_LEN);
        return false;
    }

    uint8_t h16[16];
    if (!compute_h16(hdr, len4, out_psk, h16) ||
        CRYPTO_memcmp(h16, wb + WB_OFF_H16, 16) != 0) {
        OPENSSL_cleanse(out_psk, GX51_PSK_LEN);
        return false;
    }
    return true;
}

bool gx51_wb_sha256(const uint8_t wb[GX51_WB_LEN], uint8_t out_hash[32]) {
    if (!wb || !out_hash) return false;
    return sha256_bytes(wb, GX51_WB_LEN, out_hash);
}

bool gx51_wb_build_provision_payload(const uint8_t psk[GX51_PSK_LEN],
                                     uint8_t out_payload[GX51_WB_PROVISION_LEN]) {
    if (!psk || !out_payload) return false;
    memset(out_payload, 0, GX51_WB_PROVISION_LEN);
    out_payload[0] = (uint8_t)(GX51_PSK_WB_ADDR & 0xffu);
    out_payload[1] = (uint8_t)((GX51_PSK_WB_ADDR >> 8) & 0xffu);
    out_payload[2] = (uint8_t)((GX51_PSK_WB_ADDR >> 16) & 0xffu);
    out_payload[3] = (uint8_t)((GX51_PSK_WB_ADDR >> 24) & 0xffu);
    out_payload[4] = (uint8_t)(GX51_WB_LEN & 0xffu);
    return gx51_wb_wrap(psk, out_payload + 8);
}

bool gx51_wb_selftest(void) {
    static const uint8_t sample_psk[GX51_PSK_LEN] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    static const uint8_t expected_wb[GX51_WB_LEN] = {
        0x45, 0xa3, 0x73, 0x2a, 0xcf, 0x29, 0x90, 0xf4,
        0xce, 0xb3, 0x0e, 0x89, 0x96, 0xe4, 0xad, 0xd1,
        0x2e, 0x88, 0x71, 0x60, 0xd6, 0xdc, 0xaa, 0x99,
        0xc8, 0xbc, 0xd8, 0x33, 0x8c, 0x77, 0x43, 0xf2,
        0x02, 0xff, 0x20, 0x00, 0x00, 0x00, 0xe7, 0xbc,
        0x09, 0x96, 0x2a, 0xed, 0xfb, 0x47, 0x0f, 0xac,
        0x38, 0x87, 0xde, 0x32, 0x46, 0x5c, 0x5a, 0x71,
        0xc8, 0x8f, 0xe0, 0x1d, 0xd7, 0x76, 0xcf, 0xa5,
        0x19, 0xe7, 0x0c, 0x63, 0xf8, 0x24, 0x01, 0xf8,
        0x24, 0x73, 0x24, 0xfd, 0xe9, 0xc6, 0x56, 0x23,
        0x21, 0xd4, 0xd8, 0x2b, 0x0d, 0xd5, 0x52, 0xc0,
        0xbf, 0x1f, 0x74, 0x71, 0x60, 0x85, 0xb8, 0x52,
        0x65, 0x8b, 0xfe, 0x77, 0x29, 0x64,
    };
    uint8_t wb[GX51_WB_LEN];
    uint8_t roundtrip[GX51_PSK_LEN];
    if (!gx51_wb_wrap(sample_psk, wb)) return false;
    if (memcmp(wb, expected_wb, GX51_WB_LEN) != 0) return false;
    if (!gx51_wb_unwrap(wb, roundtrip)) return false;
    return memcmp(roundtrip, sample_psk, GX51_PSK_LEN) == 0;
}
