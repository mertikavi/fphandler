/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "hal/gx51_image.h"
#include "hal/gx51_session.h"
#include "hal/gx51_wb.h"
#include "hal/gxfp_spi_io.h"
#include "hal/usb_probe.h"
#include "ipc/fp_ipc.h"
#include "matcher/sigfm.h"
#include "storage/template_store.h"

#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static volatile bool g_cancelled = false;

static void on_sigint(int sig) {
    (void)sig;
    g_cancelled = true;
}

static const char *resolve_target_user(void) {
    const char *u = getenv("SUDO_USER");
    if (u && *u) return u;
    struct passwd *pw = getpwuid(getuid());
    return pw ? pw->pw_name : "unknown";
}

static void print_usage(const char *prog) {
    printf("Usage: %s <command> [options]\n\n", prog);
    printf("Commands:\n");
    printf("  spi-probe [-v]            Inspect GoodixSPI kext & run 0xA8 first-contact test\n");
    printf("  psk-status [-v]           Show key state (read-only; recovers factory key from flash)\n");
    printf("  pair [-v]                 Re-read & cache the sensor's factory key (read-only)\n");
    printf("  init-test [-v]            TLS 1.2 handshake & live capture test\n");
    printf("  enroll [finger] [--views N]  Enroll a finger (default: right-index, 8 touches)\n");
    printf("  verify [timeout_sec]      Verify a live finger against enrolled templates\n");
    printf("  bench [N]                 Run N genuine + N impostor scans to calibrate thresholds\n");
    printf("  list                      List enrolled fingerprints for current user\n");
    printf("  delete <finger>           Delete an enrolled fingerprint\n");
    printf("  probe [-v]                Scan USB bus\n");
    printf("  help                      Show this help message\n");
}

static int cmd_init_test(bool verbose) {
    printf("Running full GXFP51A0 (HC460) session init + TLS 1.2 + live capture test...\n");
    gx51_session_t *s = gx51_session_open(NULL, false, true);
    if (!s) {
        fprintf(stderr, "FAILED: could not establish GXFP51A0 TLS session.\n");
        return 1;
    }

    gx51_session_info_t info;
    gx51_session_get_info(s, &info);
    printf("\nSession Established:\n");
    printf("  Firmware     : %s\n", info.fw_version);
    printf("  Chip ID      : 0x%04x\n", info.chip_id);
    printf("  OTP DAC      : main=0x%04x d1=0x%02x d2=0x%02x d3=0x%02x\n",
           info.dac_main, info.dac1, info.dac2, info.dac3);
    printf("  TLS 1.2      : %s (cipher=%s)\n", info.tls_active ? "ACTIVE" : "OFF", info.cipher_name);
    printf("  T0 Baseline  : %s\n", info.baseline_ready ? "CAPTURED" : "MISSING");

    printf("\nPlace your finger on the power button sensor within 15 seconds...\n");
    fflush(stdout);

    uint8_t gray[GX51_IMG_PIXELS];
    int rc = gx51_session_capture_finger(s, 15000, &g_cancelled, gray);
    if (rc == 0) {
        SigfmImgInfo *feat = sigfm_extract(gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
        int kps = feat ? sigfm_keypoints_count(feat) : 0;
        printf("CAPTURE SUCCESS! Extracted %d FAST-9/BRIEF keypoints.\n", kps);
        if (verbose || kps > 0) {
            gx51_image_print_ascii(gray);
        }
        if (feat) sigfm_free_info(feat);
    } else if (rc == 1) {
        printf("Timed out / cancelled waiting for finger.\n");
    } else {
        fprintf(stderr, "Capture failed (rc=%d).\n", rc);
    }

    gx51_session_close(s);
    return (rc == 0) ? 0 : 1;
}

static const char *enroll_step_hint(size_t step, size_t total) {
    if (step < 4) return "Place CENTER of finger flat on sensor";
    if (step < 6) return "Shift slightly UP (closer to fingertip)";
    if (step < 8) return "Shift slightly DOWN (lower pad)";
    if (step == 8) return "Rest LEFT edge of finger on sensor";
    if (step == 9) return "Rest RIGHT edge of finger on sensor";
    if (step + 1 < total) return "Touch at your natural everyday angle";
    return "One final touch at a slightly tilted angle";
}

static int cmd_enroll(const char *finger, size_t target_views, bool verbose) {
    const char *user = resolve_target_user();
    if (target_views < 3) target_views = 3;
    if (target_views > FP_MAX_VIEWS_PER_PRINT) target_views = FP_MAX_VIEWS_PER_PRINT;

    printf("Enrolling finger '%s' for user '%s' (%zu guided touches)...\n", finger, user, target_views);
    gx51_session_t *s = gx51_session_open(NULL, false, verbose);
    if (!s) {
        fprintf(stderr, "Failed to initialize fingerprint sensor.\n");
        return 1;
    }

    fp_template_t tpl;
    memset(&tpl, 0, sizeof(tpl));
    snprintf(tpl.name, sizeof(tpl.name), "%s", finger);

    int dup_nudges = 0;
    while (tpl.view_count < target_views && !g_cancelled) {
        printf("  [%zu/%zu] %s...\n", tpl.view_count + 1, target_views,
               enroll_step_hint(tpl.view_count, target_views));
        fflush(stdout);

        uint8_t gray[GX51_IMG_PIXELS];
        int rc = gx51_session_capture_finger(s, 20000, &g_cancelled, gray);
        if (rc != 0) {
            fprintf(stderr, "  Capture %s — aborting enrollment.\n",
                    rc == 1 ? "timed out/cancelled" : "failed");
            fp_template_free(&tpl);
            gx51_session_close(s);
            return 1;
        }

        SigfmImgInfo *feat = sigfm_extract(gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
        int kps = feat ? sigfm_keypoints_count(feat) : 0;
        if (!feat || kps < 60) {
            printf("  Low quality scan (%d keypoints) — press firmly and try again.\n", kps);
            if (feat) sigfm_free_info(feat);
        } else {
            bool too_similar = false;
            if (tpl.view_count >= 2 && dup_nudges < 2) {
                for (size_t i = 0; i < tpl.view_count; i++) {
                    int ovl = 0, zncc = 0, agr = 0;
                    if (sigfm_direct_ncc_match(feat, tpl.views[i], &ovl, &zncc, &agr) &&
                        ovl >= 3800 && zncc >= 890) {
                        too_similar = true;
                        break;
                    }
                }
            }
            if (too_similar) {
                printf("  Almost identical spot — lift and shift your finger slightly.\n");
                sigfm_free_info(feat);
                dup_nudges++;
            } else {
                dup_nudges = 0;
                tpl.views[tpl.view_count++] = feat;
                printf("  Captured view %zu/%zu (%d keypoints).\n", tpl.view_count, target_views, kps);
                if (verbose) gx51_image_print_ascii(gray);
            }
        }

        if (tpl.view_count < target_views) {
            printf("  Lift your finger...\n");
            fflush(stdout);
            (void)gx51_session_wait_lift(s, 5000);
        }
    }

    gx51_session_close(s);

    if (tpl.view_count < target_views) {
        fp_template_free(&tpl);
        return 1;
    }

    if (!fp_store_save(NULL, user, &tpl)) {
        fprintf(stderr, "Failed to save template for %s/%s.\n", user, finger);
        fp_template_free(&tpl);
        return 1;
    }
    fp_template_free(&tpl);
    printf("Enrollment complete! Saved '%s' for user '%s'.\n", finger, user);
    return 0;
}

static int cmd_verify(uint32_t timeout_sec, bool verbose) {
    const char *user = resolve_target_user();
    char names[16][64];
    if (fp_store_list(NULL, user, names, 16) == 0) {
        fprintf(stderr, "No enrolled fingerprints for user '%s'. Run 'fphandler enroll' first.\n", user);
        return 1;
    }

    gx51_session_t *s = gx51_session_open(NULL, false, verbose);
    if (!s) {
        fprintf(stderr, "Failed to initialize fingerprint sensor.\n");
        return 1;
    }

    printf("Touch the fingerprint sensor to verify (%u s timeout)...\n", timeout_sec);
    fflush(stdout);

    uint8_t gray[GX51_IMG_PIXELS];
    int rc = gx51_session_capture_finger(s, timeout_sec * 1000u, &g_cancelled, gray);
    gx51_session_close(s);

    if (rc != 0) {
        printf("%s\n", rc == 1 ? "TIMEOUT" : "ERROR");
        return 2;
    }

    SigfmImgInfo *probe = sigfm_extract(gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
    if (!probe) {
        printf("NO_MATCH (feature extraction failed)\n");
        return 1;
    }

    if (verbose) {
        printf("Probe keypoints=%d\n", sigfm_keypoints_count(probe));
        gx51_image_print_ascii(gray);
    }

    char matched[64] = {0};
    fp_match_metrics_t m = {0};
    bool ok = fp_store_verify_probe_ex(NULL, user, probe, FP_MATCH_THRESHOLD, matched, &m);
    sigfm_free_info(probe);

    if (ok) {
        const char *via = m.direct_ncc_pass ? "2d-ncc" : m.photometric_pass ? "photo+ransac" : "ransac";
        printf("MATCH finger=%s inliers=%d zncc=%.3f overlap=%d agree=%.1f%% (%s)\n",
               matched, m.inliers, m.zncc_milli / 1000.0, m.overlap,
               m.agree_permille / 10.0, via);
        return 0;
    }
    printf("NO_MATCH best_inliers=%d (threshold=%d) zncc=%.3f overlap=%d agree=%.1f%%\n",
           m.inliers, FP_MATCH_THRESHOLD, m.zncc_milli / 1000.0, m.overlap,
           m.agree_permille / 10.0);
    return 1;
}

static int cmd_bench(int rounds) {
    const char *user = resolve_target_user();
    char names[16][64];
    if (fp_store_list(NULL, user, names, 16) == 0) {
        fprintf(stderr, "No enrolled fingerprints for user '%s'. Run enroll first.\n", user);
        return 1;
    }
    if (rounds < 2) rounds = 2;
    if (rounds > 10) rounds = 10;

    gx51_session_t *s = gx51_session_open(NULL, false, false);
    if (!s) {
        fprintf(stderr, "Failed to initialize fingerprint sensor.\n");
        return 1;
    }

    int gen_min_inl = 9999, gen_min_zncc = 9999, gen_pass = 0;
    int imp_max_inl = 0, imp_max_zncc = 0, imp_fp = 0;

    printf("\n=== [1/2] GENUINE TEST: Touch with your ENROLLED finger %d times (vary angle/position!) ===\n", rounds);
    for (int i = 0; i < rounds && !g_cancelled; i++) {
        printf("  Genuine [%d/%d] Touch sensor... ", i + 1, rounds);
        fflush(stdout);
        uint8_t gray[GX51_IMG_PIXELS];
        if (gx51_session_capture_finger(s, 20000, &g_cancelled, gray) != 0) {
            printf("TIMEOUT/ERR\n");
            break;
        }
        SigfmImgInfo *probe = sigfm_extract(gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
        fp_match_metrics_t m = {0};
        char matched[64] = {0};
        bool ok = probe && fp_store_verify_probe_ex(NULL, user, probe, FP_MATCH_THRESHOLD, matched, &m);
        int kps = probe ? sigfm_keypoints_count(probe) : 0;
        if (probe) sigfm_free_info(probe);

        printf("%s  kps=%3d  inliers=%3d  zncc=%.3f  overlap=%4d  agree=%5.1f%%\n",
               ok ? "MATCH   " : "NO_MATCH", kps, m.inliers, m.zncc_milli / 1000.0,
               m.overlap, m.agree_permille / 10.0);
        if (ok) gen_pass++;
        if (m.inliers < gen_min_inl) gen_min_inl = m.inliers;
        if (m.zncc_milli < gen_min_zncc) gen_min_zncc = m.zncc_milli;
        if (i + 1 < rounds) {
            printf("    (lift finger...)\n");
            fflush(stdout);
            (void)gx51_session_wait_lift(s, 5000);
        }
    }

    printf("\n=== [2/2] IMPOSTOR TEST: Touch with a DIFFERENT (unenrolled) finger %d times ===\n", rounds);
    (void)gx51_session_wait_lift(s, 5000);
    for (int i = 0; i < rounds && !g_cancelled; i++) {
        printf("  Impostor [%d/%d] Touch with OTHER finger... ", i + 1, rounds);
        fflush(stdout);
        uint8_t gray[GX51_IMG_PIXELS];
        if (gx51_session_capture_finger(s, 20000, &g_cancelled, gray) != 0) {
            printf("TIMEOUT/ERR\n");
            break;
        }
        SigfmImgInfo *probe = sigfm_extract(gray, (int)GX51_IMG_WIDTH, (int)GX51_IMG_HEIGHT);
        fp_match_metrics_t m = {0};
        char matched[64] = {0};
        bool ok = probe && fp_store_verify_probe_ex(NULL, user, probe, FP_MATCH_THRESHOLD, matched, &m);
        int kps = probe ? sigfm_keypoints_count(probe) : 0;
        if (probe) sigfm_free_info(probe);

        printf("%s  kps=%3d  inliers=%3d  zncc=%.3f  overlap=%4d  agree=%5.1f%%\n",
               ok ? "FALSE_OK" : "REJECTED", kps, m.inliers, m.zncc_milli / 1000.0,
               m.overlap, m.agree_permille / 10.0);
        if (ok) imp_fp++;
        if (m.inliers > imp_max_inl) imp_max_inl = m.inliers;
        if (m.zncc_milli > imp_max_zncc) imp_max_zncc = m.zncc_milli;
        if (i + 1 < rounds) {
            printf("    (lift finger...)\n");
            fflush(stdout);
            (void)gx51_session_wait_lift(s, 5000);
        }
    }

    gx51_session_close(s);
    printf("\n=== CALIBRATION SUMMARY ===\n");
    printf("  Genuine  accepted : %d/%d  (min inliers=%d, min zncc=%.3f)\n",
           gen_pass, rounds, gen_min_inl == 9999 ? 0 : gen_min_inl,
           gen_min_zncc == 9999 ? 0.0 : gen_min_zncc / 1000.0);
    printf("  Impostor accepted : %d/%d  (max inliers=%d, max zncc=%.3f)\n",
           imp_fp, rounds, imp_max_inl, imp_max_zncc / 1000.0);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGINT, on_sigint);

    if (argc < 2 || strcmp(argv[1], "help") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage(argv[0]);
        return 0;
    }

    bool verbose = false;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
        }
    }

    if (strcmp(argv[1], "spi-probe") == 0) {
        (void)fp_client_call(FP_SOCKET_PATH, FP_OP_RELEASE, "", 500, NULL, NULL);
        return fp_spi_probe_first_contact(verbose) == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "psk-status") == 0) {
        (void)fp_client_call(FP_SOCKET_PATH, FP_OP_RELEASE, "", 500, NULL, NULL);
        return gx51_psk_status(NULL, verbose) == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "pair") == 0) {
        (void)fp_client_call(FP_SOCKET_PATH, FP_OP_RELEASE, "", 500, NULL, NULL);
        /* This firmware cannot be re-keyed; "pair" re-reads the sensor's own
         * factory key from flash and caches it. It never writes the sensor, so
         * no confirmation is needed. --replace-sensor-key is accepted but is a
         * no-op kept for backward compatibility. */
        gx51_session_t *s = gx51_session_open(NULL, true, verbose);
        if (!s) {
            fprintf(stderr, "Could not recover the sensor's factory key.\n");
            return 1;
        }
        gx51_session_close(s);
        printf("Factory key recovered and cached.\n");
        return 0;
    }
    if (strcmp(argv[1], "init-test") == 0) {
        (void)fp_client_call(FP_SOCKET_PATH, FP_OP_RELEASE, "", 500, NULL, NULL);
        return cmd_init_test(verbose);
    }
    if (strcmp(argv[1], "enroll") == 0) {
        (void)fp_client_call(FP_SOCKET_PATH, FP_OP_RELEASE, "", 500, NULL, NULL);
        const char *finger = "right-index";
        size_t views = 12;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--views") == 0 && i + 1 < argc) {
                views = (size_t)atoi(argv[++i]);
            } else if (argv[i][0] != '-') {
                finger = argv[i];
            }
        }
        return cmd_enroll(finger, views, verbose);
    }
    if (strcmp(argv[1], "verify") == 0) {
        (void)fp_client_call(FP_SOCKET_PATH, FP_OP_RELEASE, "", 500, NULL, NULL);
        uint32_t timeout_sec = 10;
        for (int i = 2; i < argc; i++) {
            if (argv[i][0] != '-') {
                timeout_sec = (uint32_t)atoi(argv[i]);
            }
        }
        return cmd_verify(timeout_sec ? timeout_sec : 10, verbose);
    }
    if (strcmp(argv[1], "bench") == 0) {
        (void)fp_client_call(FP_SOCKET_PATH, FP_OP_RELEASE, "", 500, NULL, NULL);
        int rounds = 5;
        for (int i = 2; i < argc; i++) {
            if (argv[i][0] != '-') {
                rounds = atoi(argv[i]);
            }
        }
        return cmd_bench(rounds);
    }
    if (strcmp(argv[1], "list") == 0) {
        const char *user = resolve_target_user();
        char names[16][64];
        size_t n = fp_store_list(NULL, user, names, 16);
        printf("Enrolled fingerprints for '%s' (%zu):\n", user, n);
        for (size_t i = 0; i < n; i++) {
            printf("  - %s\n", names[i]);
        }
        return 0;
    }
    if (strcmp(argv[1], "delete") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: %s delete <finger>\n", argv[0]);
            return 1;
        }
        const char *user = resolve_target_user();
        if (fp_store_delete(NULL, user, argv[2])) {
            printf("Deleted '%s' for user '%s'.\n", argv[2], user);
            return 0;
        }
        fprintf(stderr, "Failed to delete '%s' for user '%s'.\n", argv[2], user);
        return 1;
    }
    if (strcmp(argv[1], "probe") == 0) {
        return fp_usb_probe_all(verbose) < 0 ? 1 : 0;
    }

    fprintf(stderr, "Unknown command: %s\n", argv[1]);
    print_usage(argv[0]);
    return 1;
}
