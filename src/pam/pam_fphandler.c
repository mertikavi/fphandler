/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* PAM module: success on a fingerprint match, otherwise PAM_IGNORE so the stack
 * falls through to the password. It never denies on its own. */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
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

typedef struct {
    int tty_fd;
    volatile bool done;
} tty_watch_t;

/* Reads Ctrl+C (0x03), Esc (0x1B), or Enter (\r/\n) directly from /dev/tty
 * while ISIG is temporarily cleared, so sudo never receives SIGINT and falls
 * through immediately to its Password: prompt.
 * Note: macOS XNU poll() returns POLLNVAL on /dev/tty; use select() + VMIN=0 read(). */
static void *watch_tty_cancel(void *arg) {
    tty_watch_t *w = arg;
    while (!w->done && !g_interrupted) {
        if (w->tty_fd >= 0 && w->tty_fd < FD_SETSIZE) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(w->tty_fd, &rfds);
            struct timeval tv = { .tv_sec = 0, .tv_usec = 30000 };
            int r = select(w->tty_fd + 1, &rfds, NULL, NULL, &tv);
            if (r < 0 && errno == EINTR) continue;
        } else {
            usleep(30000);
        }
        unsigned char ch = 0;
        if (read(w->tty_fd, &ch, 1) == 1) {
            if (ch == 0x03u || ch == 0x1Bu || ch == '\r' || ch == '\n') {
                g_interrupted = 1;
                break;
            }
        }
    }
    return NULL;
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

    int tty_fd = open("/dev/tty", O_RDWR | O_NOCTTY);
    bool tty_rw = (tty_fd >= 0);
    if (tty_fd < 0) tty_fd = open("/dev/tty", O_WRONLY | O_NOCTTY);

    struct termios orig_tio;
    bool have_tio = false;
    tty_watch_t tw = { .tty_fd = tty_fd, .done = false };
    pthread_t tw_thread;
    bool have_tw = false;

    if (tty_fd >= 0) {
        static const char msg[] = "\rTouch the fingerprint sensor (Ctrl+C or Enter for password)... ";
        (void)write(tty_fd, msg, sizeof(msg) - 1);
        if (tty_rw && tcgetattr(tty_fd, &orig_tio) == 0) {
            struct termios raw = orig_tio;
            raw.c_lflag &= (tcflag_t)~(ICANON | ECHO | ISIG);
            raw.c_cc[VMIN] = 0;
            raw.c_cc[VTIME] = 0;
            if (tcsetattr(tty_fd, TCSANOW, &raw) == 0) {
                have_tio = true;
                if (pthread_create(&tw_thread, NULL, watch_tty_cancel, &tw) == 0) {
                    have_tw = true;
                }
            }
        }
    }

    fp_status_t st = fp_client_call(
        FP_SOCKET_PATH, FP_OP_VERIFY, user,
        VERIFY_TIMEOUT_MS | FP_VERIFY_FLAG_LED | FP_VERIFY_FLAG_HUD | FP_VERIFY_CTX(FP_HUD_CTX_SUDO),
        &g_interrupted, NULL);

    if (have_tw) {
        tw.done = true;
        pthread_join(tw_thread, NULL);
    }
    if (have_tio) {
        (void)tcsetattr(tty_fd, TCSANOW, &orig_tio);
    }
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
