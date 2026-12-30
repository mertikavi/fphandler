/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* PAM module: success on a fingerprint match, otherwise PAM_IGNORE so the stack
 * falls through to the password. It never denies on its own. */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <security/pam_appl.h>
#include <security/pam_modules.h>

#include "ipc/fp_ipc.h"

#define VERIFY_TIMEOUT_MS 15000u

static volatile sig_atomic_t g_interrupted;

static void on_sigint(int sig) {
    (void)sig;
    g_interrupted = 1;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)argc;
    (void)argv;
    (void)flags;
    const char *user = NULL;
    const void *rhost = NULL;

    /* A remote user cannot touch the sensor, and whoever is at the Mac should
     * not be able to approve a remote session's request by accident. */
    if (getenv("SSH_CONNECTION") || getenv("SSH_TTY")) return PAM_IGNORE;
    if (pam_get_item(pamh, PAM_RHOST, &rhost) == PAM_SUCCESS && rhost &&
        *(const char *)rhost && strcmp(rhost, "localhost") != 0) {
        return PAM_IGNORE;
    }
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !*user) return PAM_IGNORE;
    if (fp_client_call(FP_SOCKET_PATH, FP_OP_STATUS, user, 1000, NULL, NULL) != FP_OK) {
        return PAM_IGNORE;
    }

    struct sigaction sa = { .sa_handler = on_sigint }, old;
    sigemptyset(&sa.sa_mask);
    g_interrupted = 0;
    sigaction(SIGINT, &sa, &old);

    int tty_fd = open("/dev/tty", O_WRONLY | O_NOCTTY);
    if (tty_fd >= 0) {
        static const char msg[] = "\rTouch the fingerprint sensor (Ctrl+C for password)... ";
        (void)write(tty_fd, msg, sizeof(msg) - 1);
    }
    fp_status_t st = fp_client_call(FP_SOCKET_PATH, FP_OP_VERIFY, user,
                                    VERIFY_TIMEOUT_MS | FP_VERIFY_FLAG_LED,
                                    &g_interrupted, NULL);
    if (tty_fd >= 0) {
        static const char clr[] = "\r\033[K";
        (void)write(tty_fd, clr, sizeof(clr) - 1);
        close(tty_fd);
    }
    sigaction(SIGINT, &old, NULL);
    return st == FP_OK && !g_interrupted ? PAM_SUCCESS : PAM_IGNORE;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_IGNORE;
}
