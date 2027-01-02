/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef FPHANDLER_IPC_H
#define FPHANDLER_IPC_H

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FP_SOCKET_PATH         "/var/run/fphandler.sock"
#define FP_IPC_MAGIC           0x46504832u /* "FPH2" */
#define FP_VERIFY_FLAG_LED     0x80000000u /* Light Caps Lock LED + sound feedback */
#define FP_VERIFY_FLAG_HUD     0x40000000u /* Broadcast Touch ID Glass HUD events */
#define FP_VERIFY_CTX_SHIFT    24u
#define FP_VERIFY_CTX_MASK     0x0F000000u
#define FP_VERIFY_TIMEOUT_MASK 0x00FFFFFFu
#define FP_VERIFY_CTX(c)       (((uint32_t)(c) & 0x0Fu) << FP_VERIFY_CTX_SHIFT)

#define FP_HUD_NOTIFY_NAME     "com.fphandler.hud"

enum {
    FP_HUD_CTX_GENERIC   = 0,
    FP_HUD_CTX_SUDO      = 1,
    FP_HUD_CTX_ADMIN     = 2,
    FP_HUD_CTX_QUICKFILL = 3,
    FP_HUD_CTX_TEST      = 4,
    FP_HUD_CTX_LOCK      = 5,
};

enum {
    FP_HUD_EV_DISMISS = 0,
    FP_HUD_EV_WAITING = 1,
    FP_HUD_EV_READING = 2,
    FP_HUD_EV_MATCH   = 3,
    FP_HUD_EV_NOMATCH = 4,
    FP_HUD_EV_LOCKED  = 5,
};

enum {
    FP_OP_PING        = 1,
    FP_OP_VERIFY      = 2,
    FP_OP_STATUS      = 3,
    FP_OP_LIST        = 4,
    FP_OP_DELETE      = 5,
    FP_OP_ENROLL      = 6,
    FP_OP_HID_TYPE    = 7,
    FP_OP_HID_BLINK   = 8,
    FP_OP_PREWARM     = 9,
    FP_OP_RELEASE     = 10,
    FP_OP_CHECK_TOKEN = 11, /* Root-only: consume recent biometric match token */
};

typedef enum {
    FP_OK = 0,          /* verify/delete/list/enroll/hid complete */
    FP_NO_MATCH,
    FP_TIMEOUT,
    FP_NOT_ENROLLED,
    FP_LOCKED_OUT,      /* too many consecutive failures */
    FP_DENIED,          /* caller may not act for this user */
    FP_ERROR,
    /* Streaming progress states emitted during FP_OP_ENROLL */
    FP_ENROLL_TOUCH = 10,
    FP_ENROLL_LIFT  = 11,
    FP_ENROLL_RETRY = 12,
    FP_ENROLL_SHIFT = 13, /* Duplicate spot detected: ask user to move finger slightly */
} fp_status_t;

typedef struct {
    uint32_t magic;
    uint32_t op;
    uint32_t timeout_ms;
    char user[64];
    char arg[128];
} fp_request_t;

typedef struct {
    uint32_t magic;
    uint32_t status;
    char finger[64];
} fp_response_t;

/* Transfer exactly len bytes or fail. deadline_ms is on the fp_now_ms() clock.
 * Stops early if *cancel becomes non-zero (cancel may be NULL). */
bool fp_read_full(int fd, void *buf, size_t len, uint64_t deadline_ms,
                  const volatile sig_atomic_t *cancel);
bool fp_write_full(int fd, const void *buf, size_t len);
uint64_t fp_now_ms(void);

/* Ask the daemon to run op. Returns FP_ERROR if it is unreachable. */
fp_status_t fp_client_call_arg(const char *socket_path, uint32_t op, const char *user,
                               const char *arg, uint32_t timeout_ms,
                               const volatile sig_atomic_t *cancel, char finger_out[64]);
fp_status_t fp_client_call(const char *socket_path, uint32_t op, const char *user,
                           uint32_t timeout_ms, const volatile sig_atomic_t *cancel,
                           char finger_out[64]);

#endif
