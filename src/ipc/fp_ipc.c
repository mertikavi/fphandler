/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "ipc/fp_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

uint64_t fp_now_ms(void) {
    return clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1000000u;
}

bool fp_read_full(int fd, void *buf, size_t len, uint64_t deadline_ms,
                  const volatile sig_atomic_t *cancel) {
    size_t done = 0;
    while (done < len) {
        uint64_t now = fp_now_ms();
        if ((cancel && *cancel) || now >= deadline_ms) return false;
        uint64_t left = deadline_ms - now;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int r = poll(&p, 1, left > 30 ? 30 : (int)left);
        if (r < 0 && errno != EINTR) return false;
        if (r <= 0) continue;
        ssize_t n = read(fd, (char *)buf + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += (size_t)n;
    }
    return true;
}

bool fp_write_full(int fd, const void *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, (const char *)buf + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += (size_t)n;
    }
    return true;
}

fp_status_t fp_client_call_arg(const char *socket_path, uint32_t op, const char *user,
                               const char *arg, uint32_t timeout_ms,
                               const volatile sig_atomic_t *cancel, char finger_out[64]) {
    fp_request_t req = { .magic = FP_IPC_MAGIC, .op = op, .timeout_ms = timeout_ms };
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    if (strlcpy(req.user, user ? user : "", sizeof(req.user)) >= sizeof(req.user) ||
        strlcpy(req.arg, arg ? arg : "", sizeof(req.arg)) >= sizeof(req.arg) ||
        strlcpy(sa.sun_path, socket_path, sizeof(sa.sun_path)) >= sizeof(sa.sun_path)) {
        return FP_ERROR;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return FP_ERROR;
    int one = 1;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));

    fp_status_t st = FP_ERROR;
    fp_response_t resp;
    uint32_t real_timeout = timeout_ms & FP_VERIFY_TIMEOUT_MASK;
    /* The daemon enforces timeout_ms; the margin only covers a hung daemon. */
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
        fp_write_full(fd, &req, sizeof(req)) &&
        fp_read_full(fd, &resp, sizeof(resp), fp_now_ms() + real_timeout + 2000, cancel) &&
        resp.magic == FP_IPC_MAGIC && resp.status <= FP_ERROR) {
        st = (fp_status_t)resp.status;
        if (finger_out) {
            resp.finger[sizeof(resp.finger) - 1] = '\0';
            memcpy(finger_out, resp.finger, sizeof(resp.finger));
        }
    }
    close(fd);
    return st;
}

fp_status_t fp_client_call(const char *socket_path, uint32_t op, const char *user,
                           uint32_t timeout_ms, const volatile sig_atomic_t *cancel,
                           char finger_out[64]) {
    return fp_client_call_arg(socket_path, op, user, NULL, timeout_ms, cancel, finger_out);
}
