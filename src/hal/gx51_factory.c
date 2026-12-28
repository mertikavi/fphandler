/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Goodix factory PMK extraction and decrypt.
 *
 * Port of the AES-128-CBC blob decrypt from
 * GodsQuantum/huawei-matebook-13-linux (gx51_factory_pmk.c), adapted to the
 * HC460 14103 firmware. The plaintext layout and the SHA-256 key derivation
 * (salt || 48 zero bytes || fallback seed) are documented in
 * szlukabence/goodix-fingerprint-spi-linux docs/PMK-AND-TLS.md.
 */
#include "gx51_factory.h"

#include <string.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

/* The 16-byte seed the factory firmware folds into the KDF when no
 * device-specific entropy is present. */
static const uint8_t k_fallback_seed[16] = {
    0x5c, 0xba, 0x6e, 0x25, 0x81, 0x95, 0x18, 0xde,
    0x2d, 0x53, 0xe9, 0x6d, 0xc0, 0x34, 0x7a, 0xb0,
};

/* key16 = SHA256( salt(16) || 48 zero bytes || fallback_seed(16) )[:16] */
static bool derive_factory_key(const uint8_t salt[GX51_FACTORY_SALT_LEN],
                               uint8_t key16[16])
{
    uint8_t input[GX51_FACTORY_SALT_LEN + 48 + sizeof(k_fallback_seed)];
    uint8_t digest[SHA256_DIGEST_LENGTH];

    memset(input, 0, sizeof(input));
    memcpy(input, salt, GX51_FACTORY_SALT_LEN);
    /* 48 zero bytes occupy input[16..63] already (memset). */
    memcpy(input + GX51_FACTORY_SALT_LEN + 48, k_fallback_seed,
           sizeof(k_fallback_seed));

    if (SHA256(input, sizeof(input), digest) == NULL)
        return false;
    memcpy(key16, digest, 16);
    return true;
}

/* AES-128-CBC, no padding. iv and key both 16 bytes. in_len must be a
 * nonzero multiple of 16. */
static bool aes128_cbc(const uint8_t key[16], const uint8_t iv[16],
                       const uint8_t *in, size_t in_len, uint8_t *out,
                       bool encrypt)
{
    EVP_CIPHER_CTX *ctx;
    int outl = 0, tmpl = 0;
    bool ok = false;

    if (in_len == 0 || (in_len % 16u) != 0)
        return false;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        return false;

    if (EVP_CipherInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv,
                          encrypt ? 1 : 0) != 1)
        goto out;
    if (EVP_CIPHER_CTX_set_padding(ctx, 0) != 1)
        goto out;
    if (EVP_CipherUpdate(ctx, out, &outl, in, (int)in_len) != 1)
        goto out;
    if (EVP_CipherFinal_ex(ctx, out + outl, &tmpl) != 1)
        goto out;
    ok = ((size_t)(outl + tmpl) == in_len);

out:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

bool gx51_factory_decrypt(const uint8_t *body, size_t body_len,
                          uint8_t pmk[GX51_FACTORY_PMK_LEN])
{
    uint8_t key[16];
    uint8_t plain[GX51_FACTORY_BODY_LEN];
    const uint8_t *salt = body;
    size_t ct_len;

    if (body == NULL || pmk == NULL)
        return false;
    if (body_len < GX51_FACTORY_READ_LEN || body_len > GX51_FACTORY_BODY_LEN)
        return false;
    ct_len = body_len - GX51_FACTORY_SALT_LEN;
    if (ct_len == 0 || (ct_len % 16u) != 0)
        return false;

    if (!derive_factory_key(salt, key))
        return false;
    /* iv = salt (body[0:16]). */
    if (!aes128_cbc(key, salt, body + GX51_FACTORY_SALT_LEN, ct_len, plain,
                    false))
        return false;

    /* plaintext: [u16 marker 0x000d][u32 len BE 0x30][48-byte PMK] */
    if (plain[0] != 0x00 || plain[1] != 0x0d)
        return false;
    if (plain[2] != 0x00 || plain[3] != 0x00 || plain[4] != 0x00 ||
        plain[5] != GX51_FACTORY_PMK_LEN)
        return false;
    if (ct_len < 6u + GX51_FACTORY_PMK_LEN)
        return false;

    memcpy(pmk, plain + 6, GX51_FACTORY_PMK_LEN);
    return true;
}

bool gx51_factory_recover(const uint8_t *damaged_body, size_t body_len,
                          uint8_t pmk[GX51_FACTORY_PMK_LEN])
{
    uint8_t trial[GX51_FACTORY_BODY_LEN];
    uint8_t found_pmk[GX51_FACTORY_PMK_LEN];
    unsigned matches = 0;
    int b;

    if (damaged_body == NULL || pmk == NULL)
        return false;
    if (body_len < GX51_FACTORY_READ_LEN || body_len > GX51_FACTORY_BODY_LEN)
        return false;

    memcpy(trial, damaged_body, body_len);
    for (b = 0; b < 256; b++) {
        uint8_t cand[GX51_FACTORY_PMK_LEN];
        trial[0] = (uint8_t)b;
        if (gx51_factory_decrypt(trial, body_len, cand)) {
            matches++;
            memcpy(found_pmk, cand, sizeof(found_pmk));
            if (matches > 1)
                return false; /* ambiguous: reject */
        }
    }
    if (matches != 1)
        return false;
    memcpy(pmk, found_pmk, GX51_FACTORY_PMK_LEN);
    return true;
}

bool gx51_factory_load_pmk(gx51_mem_read_fn mem_read, void *user,
                           uint8_t pmk[GX51_FACTORY_PMK_LEN])
{
    /* The firmware's own PMK loader decrypts from factory_base + 8. The blob is
     * mirrored at a few bases; read each and trust a PMK only when two agree. */
    static const uint32_t bases[] = {0x08004000u, 0x08008000u, 0x0800a000u};
    uint8_t body[GX51_FACTORY_READ_LEN];
    uint8_t cand[3][GX51_FACTORY_PMK_LEN];
    bool valid[3] = {false, false, false};
    bool ok = false;

    if (mem_read == NULL || pmk == NULL)
        return false;

    for (size_t i = 0; i < 3; i++) {
        memset(body, 0, sizeof(body));
        if (!mem_read(user, bases[i] + 8u, (uint32_t)sizeof(body), body))
            continue;
        valid[i] = gx51_factory_recover(body, sizeof(body), cand[i]);
    }

    for (size_t i = 0; i < 3 && !ok; i++) {
        for (size_t j = i + 1; j < 3 && !ok; j++) {
            if (valid[i] && valid[j] &&
                memcmp(cand[i], cand[j], GX51_FACTORY_PMK_LEN) == 0) {
                memcpy(pmk, cand[i], GX51_FACTORY_PMK_LEN);
                ok = true;
            }
        }
    }

    memset(cand, 0, sizeof(cand));
    memset(body, 0, sizeof(body));
    return ok;
}

bool gx51_factory_seal_for_test(const uint8_t pmk[GX51_FACTORY_PMK_LEN],
                                uint8_t *out, size_t out_len)
{
    uint8_t key[16];
    uint8_t plain[GX51_FACTORY_READ_LEN - GX51_FACTORY_SALT_LEN];
    static const uint8_t salt[GX51_FACTORY_SALT_LEN] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
    };

    if (out == NULL || pmk == NULL || out_len != GX51_FACTORY_READ_LEN)
        return false;

    memset(plain, 0, sizeof(plain));
    plain[0] = 0x00;
    plain[1] = 0x0d;
    plain[2] = 0x00;
    plain[3] = 0x00;
    plain[4] = 0x00;
    plain[5] = GX51_FACTORY_PMK_LEN;
    memcpy(plain + 6, pmk, GX51_FACTORY_PMK_LEN);

    if (!derive_factory_key(salt, key))
        return false;
    memcpy(out, salt, GX51_FACTORY_SALT_LEN);
    return aes128_cbc(key, salt, plain, sizeof(plain),
                      out + GX51_FACTORY_SALT_LEN, true);
}
