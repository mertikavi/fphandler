/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Runs the real server loop with a fake sensor over a real socket. */
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "daemon/server.h"
#include "ipc/fp_ipc.h"
#include "storage/template_store.h"

static volatile bool g_stop;
static volatile enum { GOOD, BAD, NEVER, BROKEN } g_mode;
static volatile int g_captures, g_open;
static volatile bool g_saw_cancel;

/* Random blobs: distinct seeds give unrelated corner layouts. */
static void make_print(uint8_t img[GX51_IMG_PIXELS], unsigned seed) {
    double f[GX51_IMG_PIXELS] = {0};
    srandom(seed);
    for (int b = 0; b < 140; b++) {
        int cx = (int)(random() % GX51_IMG_WIDTH), cy = (int)(random() % GX51_IMG_HEIGHT);
        double a = (random() % 2) ? 110 : -110;
        for (int y = 0; y < (int)GX51_IMG_HEIGHT; y++)
            for (int x = 0; x < (int)GX51_IMG_WIDTH; x++)
                f[y * (int)GX51_IMG_WIDTH + x] +=
                    a * exp(-((x - cx) * (x - cx) + (y - cy) * (y - cy)) / 4.0);
    }
    for (size_t i = 0; i < GX51_IMG_PIXELS; i++)
        img[i] = (uint8_t)fmin(255, fmax(0, 128 + f[i]));
}

static void *s_open(void) {
    if (g_mode == BROKEN) return NULL;
    g_open++;
    return (void *)1;
}
static int s_capture(void *s, uint32_t timeout_ms, volatile bool *cancel, uint8_t *gray) {
    (void)s;
    if (g_mode == BROKEN) return -1;
    g_captures++;
    if (g_mode == NEVER) {
        for (uint32_t t = 0; t < timeout_ms; t += 10) {
            if (*cancel) {
                g_saw_cancel = true;
                return 1;
            }
            usleep(10000);
        }
        return 1;
    }
    make_print(gray, g_mode == GOOD ? 1 : 100 + (unsigned)g_captures);
    return 0;
}
static void s_lift(void *s, uint32_t t) { (void)s; (void)t; }
static void s_close(void *s) { (void)s; g_open--; }

static void *run(void *arg) {
    assert(fp_server_run(arg) == 0);
    return NULL;
}

int main(void) {
    char dir[] = "/tmp/fphd_XXXXXX", sock[64], finger[64] = {0};
    assert(mkdtemp(dir));
    snprintf(sock, sizeof(sock), "%s/s", dir);
    const char *me = getpwuid(getuid())->pw_name;

    /* Unreachable daemon must fail fast, so sudo falls back to the password. */
    uint64_t t0 = fp_now_ms();
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 10000, NULL, NULL) == FP_ERROR);
    assert(fp_now_ms() - t0 < 500);

    fp_server_config_t cfg = { sock, dir, { s_open, s_capture, NULL, s_lift, s_close, NULL, NULL, NULL, NULL, NULL }, &g_stop, false };
    pthread_t t;
    assert(pthread_create(&t, NULL, run, &cfg) == 0);
    for (int i = 0; i < 100 && fp_client_call(sock, FP_OP_PING, "", 500, NULL, NULL) != FP_OK; i++)
        usleep(10000);

    assert(fp_client_call(sock, FP_OP_STATUS, me, 1000, NULL, NULL) == FP_NOT_ENROLLED);
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 1000, NULL, NULL) == FP_NOT_ENROLLED);

    uint8_t img[GX51_IMG_PIXELS];
    make_print(img, 1);
    fp_template_t tpl = { .name = "right-index", .view_count = 1 };
    tpl.views[0] = sigfm_extract(img, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
    assert(tpl.views[0] && fp_store_save(dir, me, &tpl));
    fp_template_free(&tpl);

    char status_info[64] = {0};
    assert(fp_client_call(sock, FP_OP_STATUS, me, 1000, NULL, status_info) == FP_OK);
    assert(strcmp(status_info, "1:right-index") == 0);

    char listed[64] = {0};
    assert(fp_client_call(sock, FP_OP_LIST, me, 0, NULL, listed) == FP_OK);
    assert(strcmp(listed, "right-index") == 0);
    assert(fp_client_call(sock, FP_OP_LIST, me, 1, NULL, listed) == FP_NOT_ENROLLED);

    /* Test IPC delete + re-enroll via store */
    assert(fp_client_call_arg(sock, FP_OP_DELETE, me, "right-index", 1000, NULL, NULL) == FP_OK);
    assert(fp_client_call(sock, FP_OP_STATUS, me, 1000, NULL, NULL) == FP_NOT_ENROLLED);
    make_print(img, 1);
    fp_template_t tpl2 = { .name = "right-index", .view_count = 1 };
    tpl2.views[0] = sigfm_extract(img, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
    assert(tpl2.views[0] && fp_store_save(dir, me, &tpl2));
    fp_template_free(&tpl2);

    g_mode = GOOD;
    assert(fp_client_call(sock, FP_OP_PREWARM, me, 2000, NULL, NULL) == FP_OK);
    assert(g_open == 1);
    assert(fp_client_call(sock, FP_OP_RELEASE, me, 2000, NULL, NULL) == FP_OK);
    assert(g_open == 0);
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 2000, NULL, finger) == FP_OK);
    assert(strcmp(finger, "right-index") == 0);
    if (getuid() != 0)
        assert(fp_client_call(sock, FP_OP_VERIFY, "root", 1000, NULL, NULL) == FP_DENIED);
    assert(fp_client_call(sock, FP_OP_VERIFY, "../etc", 1000, NULL, NULL) != FP_OK);

    g_mode = BROKEN;
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 1000, NULL, NULL) == FP_ERROR);

    g_mode = NEVER;
    t0 = fp_now_ms();
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 500, NULL, NULL) == FP_TIMEOUT);
    assert(fp_now_ms() - t0 < 1500);

    /* Client Ctrl+C: returns at once and the daemon stops waiting for a finger. */
    volatile sig_atomic_t cancel = 1;
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 10000, &cancel, NULL) == FP_ERROR);
    for (int i = 0; i < 100 && !g_saw_cancel; i++) usleep(10000);
    assert(g_saw_cancel);

    /* 5 consecutive failed scans reach the 5-failure lockout; a good finger is refused. */
    g_mode = BAD;
    g_captures = 0;
    for (int i = 0; i < 4; i++) {
        assert(fp_client_call(sock, FP_OP_VERIFY, me, 5000, NULL, NULL) == FP_NO_MATCH);
    }
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 5000, NULL, NULL) == FP_LOCKED_OUT);
    assert(g_captures == 5);
    g_mode = GOOD;
    assert(fp_client_call(sock, FP_OP_VERIFY, me, 2000, NULL, NULL) == FP_LOCKED_OUT);

    g_stop = true;
    pthread_join(t, NULL);
    assert(g_open == 0);
    assert(access(sock, F_OK) != 0);
    assert(fp_store_delete(dir, me, "right-index"));
    char udir[128];
    snprintf(udir, sizeof(udir), "%s/%s", dir, me);
    rmdir(udir);
    rmdir(dir);
    printf("[PASS] daemon IPC, permissions, timeout, cancel, lockout\n");
    return 0;
}
