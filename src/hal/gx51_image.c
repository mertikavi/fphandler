/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "hal/gx51_image.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void decode4_raw12(const uint8_t b[6], uint16_t p[4]) {
    p[0] = (uint16_t)(((b[0] & 0x0fu) << 8) | b[1]);
    p[1] = (uint16_t)(((uint16_t)b[3] << 4) | (b[0] >> 4));
    p[2] = (uint16_t)(((b[5] & 0x0fu) << 8) | b[2]);
    p[3] = (uint16_t)(((uint16_t)b[4] << 4) | (b[5] >> 4));
}

bool gx51_image_decode_plaintext(const uint8_t *plaintext, size_t plaintext_len,
                                 uint16_t out[GX51_IMG_PIXELS]) {
    if (!plaintext || !out || plaintext_len < GX51_IMG_HEADER_LEN + GX51_IMG_COMPACT_LEN) {
        return false;
    }

    const uint8_t *packed = plaintext + GX51_IMG_HEADER_LEN;
    size_t payload_len = plaintext_len - GX51_IMG_HEADER_LEN;

    if (payload_len >= GX51_IMG_PADDED_LEN) {
        /* Padded 88x80 wire layout (cols 0..63 active, 64..87 zero padding) */
        uint16_t wire[88u * 80u];
        size_t o = 0;
        for (size_t i = 0; i < GX51_IMG_PADDED_LEN; i += 6u) {
            uint16_t p[4];
            decode4_raw12(packed + i, p);
            wire[o++] = p[0];
            wire[o++] = p[1];
            wire[o++] = p[2];
            wire[o++] = p[3];
        }
        for (size_t y = 0; y < GX51_IMG_HEIGHT; y++) {
            for (size_t x = 0; x < GX51_IMG_WIDTH; x++) {
                out[y * GX51_IMG_WIDTH + x] = wire[x * 88u + y];
            }
        }
        return true;
    }

    /* Compact 64x80 wire layout (ChicagoHUDataRegroup) */
    uint16_t stream[GX51_IMG_PIXELS];
    size_t o = 0;
    for (size_t i = 0; i < GX51_IMG_COMPACT_LEN; i += 6u) {
        uint16_t p[4];
        decode4_raw12(packed + i, p);
        stream[o++] = p[0];
        stream[o++] = p[1];
        stream[o++] = p[2];
        stream[o++] = p[3];
    }
    for (size_t n = 0; n < GX51_IMG_PIXELS; n++) {
        size_t dst = (n % 64u) * 80u + (n / 64u);
        out[dst] = stream[n];
    }
    return true;
}

bool gx51_image_raw_has_signal(const uint16_t raw[GX51_IMG_PIXELS]) {
    if (!raw) return false;
    uint16_t mn = 0xFFFFu, mx = 0;
    for (size_t i = 0; i < GX51_IMG_PIXELS; i++) {
        if (raw[i] < mn) mn = raw[i];
        if (raw[i] > mx) mx = raw[i];
    }
    return (mx - mn) >= 24u;
}

static int cmp_f64(const void *a, const void *b) {
    double va = *(const double *)a;
    double vb = *(const double *)b;
    return (va > vb) - (va < vb);
}

void gx51_image_normalize(const uint16_t raw[GX51_IMG_PIXELS],
                          const uint16_t baseline[GX51_IMG_PIXELS],
                          bool has_baseline,
                          uint8_t out_gray[GX51_IMG_PIXELS]) {
    double diff[GX51_IMG_PIXELS];
    double gsum = 0.0;

    for (size_t i = 0; i < GX51_IMG_PIXELS; i++) {
        double v = (double)raw[i];
        if (has_baseline && baseline) {
            v -= (double)baseline[i];
        }
        diff[i] = v;
        gsum += v;
    }

    double gmean = gsum / (double)GX51_IMG_PIXELS;
    double gvar = 0.0;
    for (size_t i = 0; i < GX51_IMG_PIXELS; i++) {
        double d = diff[i] - gmean;
        gvar += d * d;
    }
    double gstd = sqrt(gvar / (double)GX51_IMG_PIXELS);
    if (gstd < 1e-6) {
        memset(out_gray, 128, GX51_IMG_PIXELS);
        return;
    }

    /* Local contrast normalization (11x11 window): strips low-frequency finger
     * tilt / uneven pressure gradients while preserving 4-6 px ridge/valley detail. */
    double min_std = gstd * 0.25;
    if (min_std < 4.0) min_std = 4.0;

    double norm[GX51_IMG_PIXELS];
    double sorted[GX51_IMG_PIXELS];
    const int rad = 5;

    for (int y = 0; y < (int)GX51_IMG_HEIGHT; y++) {
        int y0 = y - rad; if (y0 < 0) y0 = 0;
        int y1 = y + rad; if (y1 >= (int)GX51_IMG_HEIGHT) y1 = (int)GX51_IMG_HEIGHT - 1;
        for (int x = 0; x < (int)GX51_IMG_WIDTH; x++) {
            int x0 = x - rad; if (x0 < 0) x0 = 0;
            int x1 = x + rad; if (x1 >= (int)GX51_IMG_WIDTH) x1 = (int)GX51_IMG_WIDTH - 1;

            double sum = 0.0, sum2 = 0.0;
            int cnt = 0;
            for (int ny = y0; ny <= y1; ny++) {
                const double *row = diff + (size_t)ny * GX51_IMG_WIDTH;
                for (int nx = x0; nx <= x1; nx++) {
                    double pv = row[nx];
                    sum += pv;
                    sum2 += pv * pv;
                    cnt++;
                }
            }
            double mu = sum / (double)cnt;
            double var = (sum2 / (double)cnt) - (mu * mu);
            double lstd = var > 0.0 ? sqrt(var) : 0.0;
            double denom = lstd > min_std ? lstd : min_std;

            size_t idx = (size_t)y * GX51_IMG_WIDTH + (size_t)x;
            double nv = (diff[idx] - mu) / denom;
            norm[idx] = nv;
            sorted[idx] = nv;
        }
    }

    qsort(sorted, GX51_IMG_PIXELS, sizeof(double), cmp_f64);
    double lo = sorted[(GX51_IMG_PIXELS * 2u) / 100u];
    double hi = sorted[(GX51_IMG_PIXELS * 98u) / 100u];
    double span = hi - lo;
    if (span < 1e-6) {
        lo = sorted[0];
        hi = sorted[GX51_IMG_PIXELS - 1u];
        span = hi - lo;
    }
    if (span < 1e-6) {
        memset(out_gray, 128, GX51_IMG_PIXELS);
        return;
    }

    uint8_t stretched[GX51_IMG_PIXELS];
    for (size_t i = 0; i < GX51_IMG_PIXELS; i++) {
        double val = ((norm[i] - lo) * 255.0) / span;
        if (val < 0.0) val = 0.0;
        if (val > 255.0) val = 255.0;
        stretched[i] = (uint8_t)(val + 0.5);
    }

    /* Gentle 3x3 unsharp enhancement to sharpen ridges for FAST-9/BRIEF */
    for (size_t y = 0; y < GX51_IMG_HEIGHT; y++) {
        for (size_t x = 0; x < GX51_IMG_WIDTH; x++) {
            int32_t sum = 0;
            int32_t cnt = 0;
            for (int dy = -1; dy <= 1; dy++) {
                int ny = (int)y + dy;
                if (ny < 0 || ny >= (int)GX51_IMG_HEIGHT) continue;
                for (int dx = -1; dx <= 1; dx++) {
                    int nx = (int)x + dx;
                    if (nx < 0 || nx >= (int)GX51_IMG_WIDTH) continue;
                    sum += stretched[(size_t)ny * GX51_IMG_WIDTH + (size_t)nx];
                    cnt++;
                }
            }
            int32_t blur = sum / cnt;
            int32_t center = stretched[y * GX51_IMG_WIDTH + x];
            int32_t sharp = center + (center - blur) / 3;
            if (sharp < 0) sharp = 0;
            if (sharp > 255) sharp = 255;
            out_gray[y * GX51_IMG_WIDTH + x] = (uint8_t)sharp;
        }
    }
}

void gx51_image_print_ascii(const uint8_t gray[GX51_IMG_PIXELS]) {
    static const char ramp[] = " .:-=+*#%@";
    printf("Fingerprint preview (80x64 -> 40x16):\n");
    for (size_t y = 0; y < GX51_IMG_HEIGHT; y += 4) {
        printf("  |");
        for (size_t x = 0; x < GX51_IMG_WIDTH; x += 2) {
            uint32_t avg = ((uint32_t)gray[y * GX51_IMG_WIDTH + x] +
                            (uint32_t)gray[y * GX51_IMG_WIDTH + x + 1]) / 2u;
            size_t idx = (avg * (sizeof(ramp) - 2u)) / 255u;
            putchar(ramp[idx]);
        }
        printf("|\n");
    }
}
