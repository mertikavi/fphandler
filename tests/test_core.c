/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "hal/gx51_image.h"
#include "hal/gx51_wb.h"
#include "hal/gx51_factory.h"
#include "matcher/sigfm.h"
#include "storage/template_store.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void make_synthetic_print(uint8_t img[GX51_IMG_PIXELS], double phase, double angle) {
    double ca = cos(angle);
    double sa = sin(angle);
    for (size_t y = 0; y < GX51_IMG_HEIGHT; y++) {
        for (size_t x = 0; x < GX51_IMG_WIDTH; x++) {
            double dx = (double)x - 40.0;
            double dy = (double)y - 32.0;
            double u = dx * ca - dy * sa;
            double v = dx * sa + dy * ca;
            double r = sqrt(u * u + v * v);
            double ridge = sin(r * 0.75 + phase) + 0.5 * sin(u * 0.6 + v * 0.35 + phase);
            /* Add local minutiae-like bifurcations/blobs */
            double dots = sin(u * 1.1) * cos(v * 0.9);
            int val = (int)(128.0 + 70.0 * ridge + 35.0 * dots);
            if (val < 0) val = 0;
            if (val > 255) val = 255;
            img[y * GX51_IMG_WIDTH + x] = (uint8_t)val;
        }
    }
}

static void test_wb_crypto(void) {
    assert(gx51_wb_selftest());
    uint8_t psk[GX51_PSK_LEN];
    for (size_t i = 0; i < GX51_PSK_LEN; i++) psk[i] = (uint8_t)(0xA0u + i);
    uint8_t prov[GX51_WB_PROVISION_LEN];
    assert(gx51_wb_build_provision_payload(psk, prov));
    uint8_t unwrapped[GX51_PSK_LEN] = {0};
    assert(gx51_wb_unwrap(prov + 8, unwrapped));
    assert(memcmp(psk, unwrapped, GX51_PSK_LEN) == 0);

    /* Tamper check */
    prov[12] ^= 0x01;
    assert(!gx51_wb_unwrap(prov + 8, unwrapped));
    printf("[PASS] test_wb_crypto\n");
}

static void test_image_decode_and_normalize(void) {
    /* Compact 7680-byte frame */
    uint8_t compact[GX51_IMG_HEADER_LEN + GX51_IMG_COMPACT_LEN];
    memset(compact, 0x5A, sizeof(compact));
    uint16_t raw[GX51_IMG_PIXELS];
    assert(gx51_image_decode_plaintext(compact, sizeof(compact), raw));

    /* Padded 10560-byte frame */
    uint8_t padded[GX51_IMG_HEADER_LEN + GX51_IMG_PADDED_LEN + 5];
    memset(padded, 0x3C, sizeof(padded));
    assert(gx51_image_decode_plaintext(padded, sizeof(padded), raw));

    /* Normalize with baseline */
    uint16_t base[GX51_IMG_PIXELS];
    for (size_t i = 0; i < GX51_IMG_PIXELS; i++) {
        base[i] = 2000;
        raw[i] = (uint16_t)(1000 + (i % 80) * 15);
    }
    uint8_t gray[GX51_IMG_PIXELS];
    gx51_image_normalize(raw, base, true, gray);
    uint8_t mn = 255, mx = 0;
    for (size_t i = 0; i < GX51_IMG_PIXELS; i++) {
        if (gray[i] < mn) mn = gray[i];
        if (gray[i] > mx) mx = gray[i];
    }
    assert(mx - mn > 200);
    printf("[PASS] test_image_decode_and_normalize\n");
}

static void test_sigfm_and_store(void) {
    uint8_t printA[GX51_IMG_PIXELS], printB[GX51_IMG_PIXELS];
    make_synthetic_print(printA, 0.0, 0.0);
    make_synthetic_print(printB, 2.5, 1.2);

    SigfmImgInfo *fA1 = sigfm_extract(printA, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
    SigfmImgInfo *fA2 = sigfm_extract(printA, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
    SigfmImgInfo *fB  = sigfm_extract(printB, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
    assert(fA1 && fA2 && fB);
    assert(sigfm_keypoints_count(fA1) > 20);

    int self_score = sigfm_match_score(fA1, fA2);
    int diff_score = sigfm_match_score(fA1, fB);
    printf("  sigfm synthetic scores: same=%d diff=%d\n", self_score, diff_score);
    assert(self_score > diff_score);
    assert(self_score >= FP_MATCH_THRESHOLD);

    char tmpdir[] = "/tmp/fphandler_test_XXXXXX";
    assert(mkdtemp(tmpdir) != NULL);

    fp_template_t tpl;
    memset(&tpl, 0, sizeof(tpl));
    snprintf(tpl.name, sizeof(tpl.name), "right-index");
    tpl.views[0] = fA1;
    tpl.view_count = 1;
    assert(fp_store_save(tmpdir, "testuser", &tpl));

    char names[4][64];
    assert(fp_store_list(tmpdir, "testuser", names, 4) == 1);
    assert(strcmp(names[0], "right-index") == 0);

    char matched[64] = {0};
    int score = 0;
    assert(fp_store_verify_probe(tmpdir, "testuser", fA2, FP_MATCH_THRESHOLD, matched, &score));
    assert(strcmp(matched, "right-index") == 0);

    assert(fp_store_delete(tmpdir, "testuser", "right-index"));
    assert(fp_store_list(tmpdir, "testuser", names, 4) == 0);

    sigfm_free_info(fA1);
    sigfm_free_info(fA2);
    sigfm_free_info(fB);
    printf("[PASS] test_sigfm_and_store\n");
}

static void test_factory_pmk(void) {
    /* Seal a known 48-byte PMK into a blob, then prove decrypt recovers it and
     * that the first-byte brute force survives the read corrupting byte 0. */
    uint8_t pmk[GX51_FACTORY_PMK_LEN];
    for (size_t i = 0; i < sizeof(pmk); i++) pmk[i] = (uint8_t)(0x30u + i);

    uint8_t blob[GX51_FACTORY_READ_LEN];
    assert(gx51_factory_seal_for_test(pmk, blob, sizeof(blob)));

    uint8_t got[GX51_FACTORY_PMK_LEN];
    assert(gx51_factory_decrypt(blob, sizeof(blob), got));
    assert(memcmp(pmk, got, sizeof(pmk)) == 0);

    /* Corrupt byte 0 (as the hardware read does) and recover it. */
    uint8_t damaged[GX51_FACTORY_READ_LEN];
    memcpy(damaged, blob, sizeof(damaged));
    damaged[0] ^= 0x5Au;
    memset(got, 0, sizeof(got));
    assert(gx51_factory_recover(damaged, sizeof(damaged), got));
    assert(memcmp(pmk, got, sizeof(pmk)) == 0);

    /* A blob that decrypts to no valid marker must be rejected. */
    uint8_t junk[GX51_FACTORY_READ_LEN];
    for (size_t i = 0; i < sizeof(junk); i++) junk[i] = (uint8_t)(i * 7u + 1u);
    assert(!gx51_factory_decrypt(junk, sizeof(junk), got));
    printf("[PASS] test_factory_pmk\n");
}

int main(void) {
    test_wb_crypto();
    test_factory_pmk();
    test_image_decode_and_normalize();
    test_sigfm_and_store();
    printf("All fphandler core tests PASSED.\n");
    return 0;
}
