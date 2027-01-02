/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "daemon/server.h"

#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <unistd.h>

#include "ipc/fp_ipc.h"
#include "matcher/sigfm.h"
#include "storage/template_store.h"

#include <openssl/crypto.h>

#define MAX_TIMEOUT_MS     30000u
#define TRIES_PER_CALL     1
#define HOLD_BURST_MAX     4   /* Up to 4 rapid frames while finger stays pressed (wet/partial prints) */
#define LOCKOUT_FAILURES   5
#define LOCKOUT_MS         (60u * 1000u)
#define HID_TOKEN_VALID_MS 5000u
#define PSK_CACHE_PATH     "/var/db/fphandler/sensor.psk"

/* Requests are handled one at a time on the accept thread, so no locking. The
 * lockout is global: one sensor, and usernames must not multiply attempts. */
static struct {
    int failures;
    uint64_t locked_until;
    uint64_t verified_until;
    uid_t verified_uid;
    int hid_chunks_used;
    char verified_user[64];
    char verified_finger[64];
    void *warm_session;
    uint64_t warm_last_used;
    uint64_t prewarm_at_ms;
} g_guard;

static uint64_t sleep_time_total_ms(void) {
    static mach_timebase_info_data_t tb = {0, 0};
    if (tb.denom == 0) mach_timebase_info(&tb);
    uint64_t cont = mach_continuous_time();
    uint64_t abst = mach_absolute_time();
    uint64_t diff = (cont > abst) ? (cont - abst) : 0;
    return (uint64_t)(((__uint128_t)diff * tb.numer) / ((__uint128_t)tb.denom * 1000000u));
}

static void warm_close(const fp_server_config_t *cfg) {
    if (g_guard.warm_session) {
        cfg->sensor.close(g_guard.warm_session);
        g_guard.warm_session = NULL;
    }
    g_guard.warm_last_used = 0;
}

static void *warm_acquire(const fp_server_config_t *cfg) {
    if (!g_guard.warm_session) {
        g_guard.warm_session = cfg->sensor.open();
    }
    if (g_guard.warm_session) {
        g_guard.warm_last_used = fp_now_ms();
    }
    return g_guard.warm_session;
}

typedef struct {
    int fd;
    volatile bool *stop;
    volatile bool cancel;
    volatile bool done;
} watcher_t;

/* Cancels the capture if the client hangs up or the daemon is stopping. */
static void *watch_client(void *arg) {
    watcher_t *w = arg;
    while (!w->done) {
        struct pollfd p = { .fd = w->fd, .events = POLLIN };
        char c;
        if (*w->stop ||
            (poll(&p, 1, 100) > 0 && recv(w->fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) <= 0)) {
            w->cancel = true;
            break;
        }
        if (p.revents) usleep(100000); /* unexpected extra bytes: don't spin */
    }
    return NULL;
}

static bool get_peer_uid(int fd, uid_t *uid_out) {
    struct xucred cr;
    socklen_t len = sizeof(cr);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cr, &len) != 0 ||
        cr.cr_version != XUCRED_VERSION) {
        return false;
    }
    *uid_out = cr.cr_uid;
    return true;
}

static bool is_security_agent_uid(uid_t uid) {
    struct passwd *sa = getpwnam("_securityagent");
    return sa && sa->pw_uid == uid;
}

static bool peer_may_act_for(int fd, const char *user) {
    uid_t uid = 0;
    if (!get_peer_uid(fd, &uid)) return false;
    if (uid == 0) return true;
    struct passwd *pw = getpwnam(user);
    return pw && pw->pw_uid == uid;
}

/* Status & Verify may also be called by Apple's SecurityAgent (_securityagent)
 * when our native AuthorizationPlugin (FphandlerAuth.bundle) runs inside it. */
static bool peer_may_verify_for(int fd, const char *user) {
    uid_t uid = 0;
    if (!get_peer_uid(fd, &uid)) return false;
    if (uid == 0 || is_security_agent_uid(uid)) return true;
    struct passwd *pw = getpwnam(user);
    return pw && pw->pw_uid == uid;
}

static fp_status_t verify(const fp_server_config_t *cfg, const char *user,
                          uint32_t raw_timeout_ms, volatile bool *cancel, char finger[64]) {
    bool use_led = (raw_timeout_ms & FP_VERIFY_FLAG_LED) != 0;
    bool use_hud = (raw_timeout_ms & FP_VERIFY_FLAG_HUD) != 0;
    uint32_t hud_ctx = (raw_timeout_ms & FP_VERIFY_CTX_MASK) >> FP_VERIFY_CTX_SHIFT;
    uint32_t timeout_ms = raw_timeout_ms & FP_VERIFY_TIMEOUT_MASK;
    uint64_t start = fp_now_ms();
    uint64_t deadline = start + (timeout_ms > MAX_TIMEOUT_MS ? MAX_TIMEOUT_MS : timeout_ms);
    if (start < g_guard.locked_until) {
        if (use_hud && cfg->sensor.hud_event) cfg->sensor.hud_event(FP_HUD_EV_LOCKED, hud_ctx);
        return FP_LOCKED_OUT;
    }

    char names[1][64];
    if (fp_store_list(cfg->store_dir, user, names, 1) == 0) return FP_NOT_ENROLLED;

    void *s = warm_acquire(cfg);
    if (!s) {
        fprintf(stderr, "fphandlerd: sensor open failed for user=%s\n", user);
        fflush(stderr);
        return FP_ERROR;
    }

    if (use_hud && cfg->sensor.hud_event) cfg->sensor.hud_event(FP_HUD_EV_WAITING, hud_ctx);
    if (cfg->sensor.set_touch_led) cfg->sensor.set_touch_led(s, use_led);

    fp_status_t st = FP_NO_MATCH;
    for (int attempt = 0; attempt < TRIES_PER_CALL; attempt++) {
        uint64_t now = fp_now_ms();
        if (now >= deadline) {
            st = FP_TIMEOUT;
            break;
        }
        uint8_t gray[GX51_IMG_PIXELS];
        int rc = cfg->sensor.capture(s, (uint32_t)(deadline - now), cancel, gray);
        if (rc < 0 && !*cancel) {
            /* Stale warm session (e.g. after S3 sleep): reopen cleanly once and retry */
            warm_close(cfg);
            s = warm_acquire(cfg);
            if (!s) {
                st = FP_ERROR;
                break;
            }
            if (cfg->sensor.set_touch_led) cfg->sensor.set_touch_led(s, use_led);
            now = fp_now_ms();
            if (now >= deadline) {
                st = FP_TIMEOUT;
                break;
            }
            rc = cfg->sensor.capture(s, (uint32_t)(deadline - now), cancel, gray);
        }
        if (rc != 0 || *cancel) {
            st = rc < 0 ? FP_ERROR : FP_TIMEOUT;
            if (rc < 0) warm_close(cfg);
            fprintf(stderr, "fphandlerd: capture user=%s rc=%d cancel=%d -> status=%d\n",
                    user, rc, (int)*cancel, (int)st);
            fflush(stderr);
            break;
        }

        uint64_t t_match = fp_now_ms();
        uint8_t prev_gray[GX51_IMG_PIXELS];
        memcpy(prev_gray, gray, sizeof(prev_gray));

        SigfmImgInfo *probe = sigfm_extract(gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
        int probe_kps = probe ? sigfm_keypoints_count(probe) : 0;
        fp_match_metrics_t m = {0};
        bool ok = probe && fp_store_verify_probe_ex(cfg->store_dir, user, probe,
                                                    FP_MATCH_THRESHOLD, finger, &m);
        int frames_used = 1;

        /* Hold-to-read burst (phone-style): while the finger stays resting on the
         * sensor, keep trying up to HOLD_BURST_MAX frames + 2-frame temporal blend
         * (clears wet-finger moisture noise). Stops IMMEDIATELY on match or lift! */
        for (int b = 1; !ok && !*cancel && b < HOLD_BURST_MAX && cfg->sensor.capture_if_present; b++) {
            uint8_t next_gray[GX51_IMG_PIXELS];
            if (cfg->sensor.capture_if_present(s, next_gray) != 0) {
                break; /* Finger lifted: return NO_MATCH immediately */
            }
            frames_used++;

            /* Try the fresh frame first */
            SigfmImgInfo *p2 = sigfm_extract(next_gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
            if (p2) {
                fp_match_metrics_t m2 = {0};
                char f2[64] = {0};
                bool ok2 = fp_store_verify_probe_ex(cfg->store_dir, user, p2,
                                                    FP_MATCH_THRESHOLD, f2, &m2);
                if (ok2 || m2.inliers > m.inliers ||
                    (m2.inliers == m.inliers && m2.zncc_milli > m.zncc_milli)) {
                    if (probe) sigfm_free_info(probe);
                    probe = p2;
                    probe_kps = sigfm_keypoints_count(p2);
                    m = m2;
                    ok = ok2;
                    if (ok2) strlcpy(finger, f2, 64);
                } else {
                    sigfm_free_info(p2);
                }
            }

            /* If still no match, try a temporal 2-frame average (helps wet/noisy ridges) */
            if (!ok && !*cancel) {
                uint8_t blend[GX51_IMG_PIXELS];
                for (size_t i = 0; i < GX51_IMG_PIXELS; i++) {
                    blend[i] = (uint8_t)(((unsigned)prev_gray[i] + (unsigned)next_gray[i]) >> 1);
                }
                SigfmImgInfo *pb = sigfm_extract(blend, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
                memset(blend, 0, sizeof(blend));
                if (pb) {
                    fp_match_metrics_t mb = {0};
                    char fb[64] = {0};
                    bool okb = fp_store_verify_probe_ex(cfg->store_dir, user, pb,
                                                        FP_MATCH_THRESHOLD, fb, &mb);
                    if (okb || mb.inliers > m.inliers ||
                        (mb.inliers == m.inliers && mb.zncc_milli > m.zncc_milli)) {
                        if (probe) sigfm_free_info(probe);
                        probe = pb;
                        probe_kps = sigfm_keypoints_count(pb);
                        m = mb;
                        ok = okb;
                        if (okb) strlcpy(finger, fb, 64);
                    } else {
                        sigfm_free_info(pb);
                    }
                }
            }
            memcpy(prev_gray, next_gray, sizeof(prev_gray));
            memset(next_gray, 0, sizeof(next_gray));
        }
        memset(gray, 0, sizeof(gray));
        memset(prev_gray, 0, sizeof(prev_gray));
        uint64_t match_ms = fp_now_ms() - t_match;

        const char *via = !ok ? "-" : m.direct_ncc_pass ? "ncc" : m.photometric_pass ? "photo" : "ransac";
        fprintf(stderr, "fphandlerd: verify user=%s result=%s via=%s frames=%d finger=%s "
                        "kps=%d inliers=%d zncc=%.3f overlap=%d agree=%.1f%% match_ms=%llu\n",
                user, ok ? "MATCH" : "NO_MATCH", via, frames_used,
                ok ? finger : "-", probe_kps, m.inliers, m.zncc_milli / 1000.0,
                m.overlap, m.agree_permille / 10.0, match_ms);
        fflush(stderr);

        if (ok) {
            /* Online template learning: only learn strictly verified genuine views */
            if (probe && m.inliers >= 6 && m.overlap >= 2000 && m.zncc_milli >= 760 &&
                m.zncc_milli < 880 && m.agree_permille >= 820) {
                if (fp_store_learn_view(cfg->store_dir, user, finger, probe)) {
                    fprintf(stderr, "fphandlerd: learned new view for %s/%s (zncc=%.3f)\n",
                            user, finger, m.zncc_milli / 1000.0);
                    fflush(stderr);
                }
            }
            if (probe) sigfm_free_info(probe);
            g_guard.failures = 0;
            st = FP_OK;
            break;
        }
        if (probe) sigfm_free_info(probe);
        finger[0] = '\0';
        st = FP_NO_MATCH;
        if (++g_guard.failures >= LOCKOUT_FAILURES) {
            g_guard.failures = 0;
            g_guard.locked_until = fp_now_ms() + LOCKOUT_MS;
            st = FP_LOCKED_OUT;
            break;
        }
        if (attempt + 1 < TRIES_PER_CALL) cfg->sensor.wait_lift(s, 2000);
    }
    if (use_hud && cfg->sensor.hud_event) {
        uint32_t ev = FP_HUD_EV_DISMISS;
        if (st == FP_OK) ev = FP_HUD_EV_MATCH;
        else if (st == FP_NO_MATCH) ev = FP_HUD_EV_NOMATCH;
        else if (st == FP_LOCKED_OUT) ev = FP_HUD_EV_LOCKED;
        cfg->sensor.hud_event(ev, hud_ctx);
    }
    if (cfg->sensor.set_touch_led && g_guard.warm_session) {
        cfg->sensor.set_touch_led(g_guard.warm_session, false);
    }
    if (cfg->sensor.clear_touch_led) {
        int code = 0;
        if (use_led) {
            if (st == FP_OK) code = 1;
            else if (st == FP_NO_MATCH) code = 2;
            else if (st == FP_LOCKED_OUT) code = 3;
        }
        cfg->sensor.clear_touch_led(code);
    }
    if (g_guard.warm_session) {
        g_guard.warm_last_used = fp_now_ms();
    }
    return st;
}

static bool send_stream_msg(int fd, fp_status_t st, const char *detail) {
    fp_response_t msg = { .magic = FP_IPC_MAGIC, .status = (uint32_t)st };
    if (detail) strlcpy(msg.finger, detail, sizeof(msg.finger));
    return fp_write_full(fd, &msg, sizeof(msg));
}

static bool valid_finger_arg(const char *s) {
    if (!s || !*s || strlen(s) >= 60) return false;
    for (const char *p = s; *p; p++) {
        char c = *p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static fp_status_t enroll_stream(const fp_server_config_t *cfg, int fd,
                                 const char *user, const char *finger,
                                 uint32_t target_views, volatile bool *cancel) {
    if (!valid_finger_arg(finger)) return FP_ERROR;
    if (target_views == 0) target_views = 12;
    if (target_views < 3) target_views = 3;
    if (target_views > FP_MAX_VIEWS_PER_PRINT) target_views = FP_MAX_VIEWS_PER_PRINT;

    /* Close any warm session so enrollment starts with a fresh T0 baseline */
    warm_close(cfg);
    void *s = cfg->sensor.open();
    if (!s) {
        fprintf(stderr, "fphandlerd: enroll sensor open failed for user=%s\n", user);
        fflush(stderr);
        return FP_ERROR;
    }

    fp_template_t tpl;
    memset(&tpl, 0, sizeof(tpl));
    strlcpy(tpl.name, finger, sizeof(tpl.name));

    fp_status_t final_st = FP_ERROR;
    int dup_nudges = 0;
    while (tpl.view_count < target_views && !*cancel) {
        char prog[64];
        snprintf(prog, sizeof(prog), "%zu/%u", tpl.view_count + 1, target_views);
        if (!send_stream_msg(fd, FP_ENROLL_TOUCH, prog)) {
            final_st = FP_ERROR;
            break;
        }

        uint8_t gray[GX51_IMG_PIXELS];
        int rc = cfg->sensor.capture(s, 20000u, cancel, gray);
        if (rc != 0 || *cancel) {
            final_st = rc < 0 ? FP_ERROR : FP_TIMEOUT;
            memset(gray, 0, sizeof(gray));
            break;
        }

        SigfmImgInfo *feat = sigfm_extract(gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
        memset(gray, 0, sizeof(gray));
        int kps = feat ? sigfm_keypoints_count(feat) : 0;
        if (!feat || kps < 60) {
            if (feat) sigfm_free_info(feat);
            snprintf(prog, sizeof(prog), "%zu/%u", tpl.view_count, target_views);
            if (!send_stream_msg(fd, FP_ENROLL_RETRY, prog)) break;
            cfg->sensor.wait_lift(s, 4000u);
            continue;
        }

        /* Encourage coverage diversity after the first 2 center views:
         * if this scan is nearly identical (zncc >= 0.89) to an existing view,
         * nudge the user to shift slightly (up to 2 nudges per step). */
        if (tpl.view_count >= 2 && dup_nudges < 2) {
            bool too_similar = false;
            for (size_t i = 0; i < tpl.view_count; i++) {
                int ovl = 0, zncc = 0, agr = 0;
                if (sigfm_direct_ncc_match(feat, tpl.views[i], &ovl, &zncc, &agr) &&
                    ovl >= 3800 && zncc >= 890) {
                    too_similar = true;
                    break;
                }
            }
            if (too_similar) {
                sigfm_free_info(feat);
                dup_nudges++;
                snprintf(prog, sizeof(prog), "%zu/%u", tpl.view_count + 1, target_views);
                if (!send_stream_msg(fd, FP_ENROLL_SHIFT, prog)) break;
                cfg->sensor.wait_lift(s, 5000u);
                continue;
            }
        }
        dup_nudges = 0;

        tpl.views[tpl.view_count++] = feat;
        fprintf(stderr, "fphandlerd: enroll view %zu/%u finger=%s kps=%d\n",
                tpl.view_count, target_views, finger, kps);
        fflush(stderr);
        snprintf(prog, sizeof(prog), "%zu/%u", tpl.view_count, target_views);
        if (tpl.view_count < target_views) {
            if (!send_stream_msg(fd, FP_ENROLL_LIFT, prog)) break;
            cfg->sensor.wait_lift(s, 8000u);
        }
    }

    cfg->sensor.close(s);
    if (cfg->auto_prewarm && access(PSK_CACHE_PATH, R_OK) == 0) {
        g_guard.prewarm_at_ms = fp_now_ms() + 500u;
    }

    if (tpl.view_count == target_views && !*cancel) {
        if (fp_store_save(cfg->store_dir, user, &tpl)) {
            g_guard.failures = 0;
            g_guard.locked_until = 0;
            fprintf(stderr, "fphandlerd: enrolled finger=%s user=%s views=%u\n",
                    finger, user, target_views);
            fflush(stderr);
            final_st = FP_OK;
        } else {
            final_st = FP_ERROR;
        }
    }
    fp_template_free(&tpl);
    return final_st;
}

static void serve_client(const fp_server_config_t *cfg, int fd) {
    fp_request_t req;
    fp_response_t resp = { .magic = FP_IPC_MAGIC, .status = FP_ERROR };
    if (!fp_read_full(fd, &req, sizeof(req), fp_now_ms() + 1000, NULL) ||
        req.magic != FP_IPC_MAGIC) {
        return;
    }
    req.user[sizeof(req.user) - 1] = '\0';
    req.arg[sizeof(req.arg) - 1] = '\0';

    if (req.op == FP_OP_PING) {
        resp.status = FP_OK;
    } else if (req.op == FP_OP_STATUS) {
        if (!peer_may_verify_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else if (fp_now_ms() < g_guard.locked_until) {
            resp.status = FP_LOCKED_OUT;
        } else {
            char names[16][64];
            size_t count = fp_store_list(cfg->store_dir, req.user, names, 16);
            if (count == 0) {
                resp.status = FP_NOT_ENROLLED;
            } else {
                resp.status = FP_OK;
                snprintf(resp.finger, sizeof(resp.finger), "%zu:%s", count, names[0]);
            }
        }
    } else if (req.op == FP_OP_LIST) {
        if (!peer_may_act_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else {
            char names[16][64];
            size_t count = fp_store_list(cfg->store_dir, req.user, names, 16);
            if (req.timeout_ms < count) {
                resp.status = FP_OK;
                strlcpy(resp.finger, names[req.timeout_ms], sizeof(resp.finger));
            } else {
                resp.status = FP_NOT_ENROLLED;
            }
        }
    } else if (req.op == FP_OP_DELETE) {
        if (!peer_may_act_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else if (fp_store_delete(cfg->store_dir, req.user, req.arg)) {
            fprintf(stderr, "fphandlerd: deleted finger=%s user=%s\n", req.arg, req.user);
            fflush(stderr);
            resp.status = FP_OK;
            strlcpy(resp.finger, req.arg, sizeof(resp.finger));
        } else {
            resp.status = FP_ERROR;
        }
    } else if (req.op == FP_OP_ENROLL) {
        if (!peer_may_act_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else {
            watcher_t w = { .fd = fd, .stop = cfg->stop };
            pthread_t t;
            if (pthread_create(&t, NULL, watch_client, &w) == 0) {
                resp.status = enroll_stream(cfg, fd, req.user, req.arg, req.timeout_ms, &w.cancel);
                if (resp.status == FP_OK) strlcpy(resp.finger, req.arg, sizeof(resp.finger));
                w.done = true;
                pthread_join(t, NULL);
            }
        }
    } else if (req.op == FP_OP_PREWARM) {
        if (!peer_may_act_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else {
            g_guard.prewarm_at_ms = 0;
            resp.status = warm_acquire(cfg) ? FP_OK : FP_ERROR;
        }
    } else if (req.op == FP_OP_RELEASE) {
        if (!peer_may_act_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else {
            g_guard.prewarm_at_ms = 0;
            warm_close(cfg);
            resp.status = FP_OK;
        }
    } else if (req.op == FP_OP_HID_BLINK) {
        if (!peer_may_act_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else if (!cfg->sensor.hid_blink) {
            resp.status = FP_ERROR;
        } else {
            resp.status = cfg->sensor.hid_blink(req.timeout_ms) ? FP_OK : FP_ERROR;
        }
    } else if (req.op == FP_OP_HID_TYPE) {
        uid_t peer_uid = (uid_t)-1;
        uint32_t count = req.timeout_ms & 0xFFu;
        bool wake_shift = (req.timeout_ms & 0x100u) != 0;
        bool more_chunks = (req.timeout_ms & 0x200u) != 0;
        if (!peer_may_act_for(fd, req.user) || !get_peer_uid(fd, &peer_uid) ||
            fp_now_ms() > g_guard.verified_until ||
            (peer_uid != 0 && peer_uid != g_guard.verified_uid)) {
            resp.status = FP_DENIED;
        } else if (count == 0 || count > 64u || !cfg->sensor.hid_type) {
            g_guard.verified_until = 0;
            g_guard.hid_chunks_used = 0;
            resp.status = FP_ERROR;
        } else {
            /* Allow up to 4 chunks (256 chars) for long master passwords within the 5s token window */
            bool press_enter = true;
            if (more_chunks && g_guard.hid_chunks_used < 3) {
                g_guard.hid_chunks_used++;
                press_enter = false;
            } else {
                g_guard.verified_until = 0;
                g_guard.hid_chunks_used = 0;
            }
            bool ok = cfg->sensor.hid_type((const uint8_t *)req.arg, count, wake_shift, press_enter);
            if (!ok) {
                g_guard.verified_until = 0;
                g_guard.hid_chunks_used = 0;
            }
            fprintf(stderr, "fphandlerd: hid_type user=%s keys=%u wake=%d enter=%d -> %s\n",
                    req.user, count, (int)wake_shift, (int)press_enter, ok ? "OK" : "ERR");
            fflush(stderr);
            resp.status = ok ? FP_OK : FP_ERROR;
        }
        OPENSSL_cleanse(req.arg, sizeof(req.arg));
    } else if (req.op == FP_OP_CHECK_TOKEN) {
        uid_t peer_uid = (uid_t)-1;
        if (!get_peer_uid(fd, &peer_uid) || peer_uid != 0) {
            resp.status = FP_DENIED;
        } else if (fp_now_ms() <= g_guard.verified_until &&
                   g_guard.verified_user[0] != '\0' &&
                   strcmp(g_guard.verified_user, req.user) == 0) {
            g_guard.verified_until = 0;
            g_guard.verified_user[0] = '\0';
            strlcpy(resp.finger, g_guard.verified_finger, sizeof(resp.finger));
            g_guard.verified_finger[0] = '\0';
            resp.status = FP_OK;
        } else {
            resp.status = FP_NO_MATCH;
        }
    } else if (req.op == FP_OP_VERIFY) {
        if (!peer_may_verify_for(fd, req.user)) {
            resp.status = FP_DENIED;
        } else {
            watcher_t w = { .fd = fd, .stop = cfg->stop };
            pthread_t t;
            if (pthread_create(&t, NULL, watch_client, &w) == 0) {
                resp.status = verify(cfg, req.user, req.timeout_ms, &w.cancel, resp.finger);
                w.done = true;
                pthread_join(t, NULL);
            }
            if (resp.status == FP_OK) {
                uid_t peer_uid = 0;
                if (get_peer_uid(fd, &peer_uid)) {
                    g_guard.verified_uid = peer_uid;
                    g_guard.verified_until = fp_now_ms() + HID_TOKEN_VALID_MS;
                    g_guard.hid_chunks_used = 0;
                    strlcpy(g_guard.verified_user, req.user, sizeof(g_guard.verified_user));
                    strlcpy(g_guard.verified_finger, resp.finger, sizeof(g_guard.verified_finger));
                }
            }
        }
    }
    (void)fp_write_full(fd, &resp, sizeof(resp));
}

int fp_server_run(const fp_server_config_t *cfg) {
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    if (strlcpy(sa.sun_path, cfg->socket_path, sizeof(sa.sun_path)) >= sizeof(sa.sun_path)) {
        return -1;
    }
    signal(SIGPIPE, SIG_IGN); /* clients may hang up before we reply */
    int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ls < 0) return -1;
    (void)fcntl(ls, F_SETFD, FD_CLOEXEC);
    (void)unlink(cfg->socket_path);
    /* Any local user may connect; peer_may_act_for() decides what they can do. */
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 ||
        chmod(cfg->socket_path, 0666) != 0 || listen(ls, 8) != 0) {
        fprintf(stderr, "fphandlerd: %s: %s\n", cfg->socket_path, strerror(errno));
        close(ls);
        return -1;
    }

    uint64_t last_sleep_ms = sleep_time_total_ms();
    if (cfg->auto_prewarm && access(PSK_CACHE_PATH, R_OK) == 0) {
        g_guard.prewarm_at_ms = fp_now_ms() + 1000u;
    }

    while (!*cfg->stop) {
        uint64_t cur_sleep_ms = sleep_time_total_ms();
        if (cur_sleep_ms > last_sleep_ms && cur_sleep_ms - last_sleep_ms >= 2000u) {
            fprintf(stderr, "fphandlerd: wake from sleep detected (+%llu ms), re-warming sensor\n",
                    cur_sleep_ms - last_sleep_ms);
            fflush(stderr);
            warm_close(cfg);
            if (cfg->auto_prewarm && access(PSK_CACHE_PATH, R_OK) == 0) {
                g_guard.prewarm_at_ms = fp_now_ms() + 300u;
            }
        }
        last_sleep_ms = cur_sleep_ms;

        if (g_guard.prewarm_at_ms && fp_now_ms() >= g_guard.prewarm_at_ms) {
            g_guard.prewarm_at_ms = 0;
            if (!g_guard.warm_session) {
                uint64_t t0 = fp_now_ms();
                if (warm_acquire(cfg)) {
                    fprintf(stderr, "fphandlerd: sensor pre-warmed and ready (%llu ms)\n",
                            fp_now_ms() - t0);
                } else {
                    fprintf(stderr, "fphandlerd: sensor pre-warm failed\n");
                }
                fflush(stderr);
            }
        }

        struct pollfd p = { .fd = ls, .events = POLLIN };
        if (poll(&p, 1, 200) <= 0) continue;
        int fd = accept(ls, NULL, NULL);
        if (fd < 0) continue;
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        serve_client(cfg, fd);
        close(fd);
    }
    warm_close(cfg);
    close(ls);
    (void)unlink(cfg->socket_path);
    return 0;
}
