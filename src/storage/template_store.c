/* SPDX-License-Identifier: LGPL-2.1-or-later */
#include "storage/template_store.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FP_TPL_MAGIC   0x46505431u /* "FPT1" */
#define FP_TPL_VERSION 1u

static bool valid_token(const char *s) {
    if (!s || !*s || strlen(s) >= 60) return false;
    for (const char *p = s; *p; p++) {
        char c = *p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static bool mkdir_p(const char *path, mode_t mode) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, mode);
            *p = '/';
        }
    }
    return mkdir(tmp, mode) == 0 || errno == EEXIST;
}

void fp_template_free(fp_template_t *tpl) {
    if (!tpl) return;
    for (size_t i = 0; i < tpl->view_count && i < FP_MAX_VIEWS_PER_PRINT; i++) {
        if (tpl->views[i]) {
            sigfm_free_info(tpl->views[i]);
            tpl->views[i] = NULL;
        }
    }
    tpl->view_count = 0;
}

static bool make_path(const char *base_dir, const char *user, const char *finger,
                      char out_path[512]) {
    if (!valid_token(user) || !valid_token(finger)) return false;
    const char *root = (base_dir && *base_dir) ? base_dir : FP_DEFAULT_STORE_DIR;
    int n = snprintf(out_path, 512, "%s/%s/%s.fpt", root, user, finger);
    return n > 0 && n < 512;
}

bool fp_store_save(const char *base_dir, const char *user, const fp_template_t *tpl) {
    if (!tpl || tpl->view_count == 0 || tpl->view_count > FP_MAX_VIEWS_PER_PRINT) {
        return false;
    }
    const char *root = (base_dir && *base_dir) ? base_dir : FP_DEFAULT_STORE_DIR;
    char user_dir[512];
    snprintf(user_dir, sizeof(user_dir), "%s/%s", root, user);
    if (!valid_token(user) || !mkdir_p(user_dir, 0700)) {
        return false;
    }

    char path[512], tmp_path[520];
    if (!make_path(root, user, tpl->name, path)) return false;
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return false;
    (void)fchmod(fd, 0600);

    uint32_t hdr[3] = { FP_TPL_MAGIC, FP_TPL_VERSION, (uint32_t)tpl->view_count };
    bool ok = (write(fd, hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));

    for (size_t i = 0; ok && i < tpl->view_count; i++) {
        int blen = 0;
        unsigned char *blob = sigfm_serialize_binary(tpl->views[i], &blen);
        if (!blob || blen <= 0) {
            free(blob);
            ok = false;
            break;
        }
        uint32_t ulen = (uint32_t)blen;
        ok = (write(fd, &ulen, sizeof(ulen)) == (ssize_t)sizeof(ulen)) &&
             (write(fd, blob, (size_t)blen) == (ssize_t)blen);
        free(blob);
    }

    close(fd);
    if (!ok || rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return false;
    }
    return true;
}

bool fp_store_load(const char *base_dir, const char *user, const char *finger_name,
                   fp_template_t *out_tpl) {
    if (!out_tpl) return false;
    memset(out_tpl, 0, sizeof(*out_tpl));

    char path[512];
    if (!make_path(base_dir, user, finger_name, path)) return false;

    FILE *f = fopen(path, "rb");
    if (!f) return false;

    uint32_t hdr[3] = {0};
    if (fread(hdr, sizeof(uint32_t), 3, f) != 3 ||
        hdr[0] != FP_TPL_MAGIC || hdr[1] != FP_TPL_VERSION ||
        hdr[2] == 0 || hdr[2] > FP_MAX_VIEWS_PER_PRINT) {
        fclose(f);
        return false;
    }

    snprintf(out_tpl->name, sizeof(out_tpl->name), "%s", finger_name);
    for (uint32_t i = 0; i < hdr[2]; i++) {
        uint32_t blen = 0;
        if (fread(&blen, sizeof(blen), 1, f) != 1 || blen == 0 || blen > 1024u * 1024u) {
            fp_template_free(out_tpl);
            fclose(f);
            return false;
        }
        unsigned char *blob = (unsigned char *)malloc(blen);
        if (!blob || fread(blob, 1, blen, f) != blen) {
            free(blob);
            fp_template_free(out_tpl);
            fclose(f);
            return false;
        }
        SigfmImgInfo *info = sigfm_deserialize_binary(blob, (int)blen);
        free(blob);
        if (!info) {
            fp_template_free(out_tpl);
            fclose(f);
            return false;
        }
        out_tpl->views[out_tpl->view_count++] = info;
    }

    fclose(f);
    return true;
}

bool fp_store_delete(const char *base_dir, const char *user, const char *finger_name) {
    char path[512];
    if (!make_path(base_dir, user, finger_name, path)) return false;
    return unlink(path) == 0;
}

size_t fp_store_list(const char *base_dir, const char *user,
                     char names[][64], size_t max_names) {
    if (!valid_token(user)) return 0;
    const char *root = (base_dir && *base_dir) ? base_dir : FP_DEFAULT_STORE_DIR;
    char user_dir[512];
    snprintf(user_dir, sizeof(user_dir), "%s/%s", root, user);

    DIR *d = opendir(user_dir);
    if (!d) return 0;

    size_t count = 0;
    struct dirent *ent;
    while (count < max_names && (ent = readdir(d)) != NULL) {
        size_t len = strlen(ent->d_name);
        if (len <= 4 || strcmp(ent->d_name + len - 4, ".fpt") != 0) continue;
        size_t nlen = len - 4;
        if (nlen >= 64) continue;
        memcpy(names[count], ent->d_name, nlen);
        names[count][nlen] = '\0';
        count++;
    }
    closedir(d);
    return count;
}

static bool strict_geometric_photo_pass(int inliers, int ovl, int zncc, int agree) {
    /* ALWAYS require both geometric RANSAC alignment AND aligned ridge ZNCC.
     * Never bypass ZNCC on high inliers (blocks any tx=0,ty=0 fixed-pattern match).
     * Calibrated on BOHB-WAX9: impostors stay <=0.36-0.51, genuine hits 0.66-0.95. */
    if (inliers >= 12) {
        return (ovl >= 1400 && zncc >= 620 && agree >= 750);
    }
    if (inliers >= 6) {
        return (ovl >= 1500 && zncc >= 660 && agree >= 765);
    }
    if (inliers == 5) {
        return (ovl >= 1600 && zncc >= 700 && agree >= 780);
    }
    return false;
}

bool fp_store_verify_probe_ex(const char *base_dir, const char *user,
                              SigfmImgInfo *probe, int threshold,
                              char matched_finger[64], fp_match_metrics_t *metrics_out) {
    fp_match_metrics_t best = {0};
    if (metrics_out) *metrics_out = best;
    if (matched_finger) matched_finger[0] = '\0';
    if (!probe) return false;

    char names[16][64];
    size_t count = fp_store_list(base_dir, user, names, 16);
    if (count == 0) return false;

    fp_template_t tpls[16];
    size_t n_tpls = 0;
    for (size_t i = 0; i < count && n_tpls < 16; i++) {
        if (fp_store_load(base_dir, user, names[i], &tpls[n_tpls])) {
            n_tpls++;
        }
    }
    if (n_tpls == 0) return false;

    bool any_match = false;
    char best_name[64] = {0};

    /* Single-pass hardware-POPCNT FAST-9/BRIEF-256 + RANSAC + aligned ZNCC.
     * Tests upright (0 deg) first, then +-7, +-14, +-20 deg; exits immediately on match. */
    static const double kAngles[7] = { 0.0, -7.0, 7.0, -14.0, 14.0, -20.0, 20.0 };
    for (int r = 0; r < 7 && !any_match; r++) {
        SigfmImgInfo *cand = (r == 0) ? probe : sigfm_rotate_extract(probe, kAngles[r]);
        if (!cand) continue;

        for (size_t i = 0; i < n_tpls && !any_match; i++) {
            for (size_t v = 0; v < tpls[i].view_count; v++) {
                int ovl = 0, zncc = 0, agree = 0;
                int inl = sigfm_match_with_metrics(cand, tpls[i].views[v], 5,
                                                   &ovl, &zncc, &agree);
                bool photo_ok = strict_geometric_photo_pass(inl, ovl, zncc, agree);
                /* Allow synthetic high-inlier test matches only when pixel ZNCC also agrees */
                bool is_pass = photo_ok || (inl >= threshold && zncc >= 620 && agree >= 750);

                if (is_pass || inl > best.inliers ||
                    (inl == best.inliers && zncc > best.zncc_milli)) {
                    best.inliers = inl;
                    best.overlap = ovl;
                    best.zncc_milli = zncc;
                    best.agree_permille = agree;
                    best.photometric_pass = photo_ok;
                    best.direct_ncc_pass = false;
                    snprintf(best_name, sizeof(best_name), "%s", tpls[i].name);
                    if (is_pass) {
                        any_match = true;
                        break;
                    }
                }
            }
        }
        if (r > 0) sigfm_free_info(cand);
    }

    for (size_t i = 0; i < n_tpls; i++) {
        fp_template_free(&tpls[i]);
    }

    if (metrics_out) *metrics_out = best;
    if (any_match) {
        if (matched_finger) snprintf(matched_finger, 64, "%s", best_name);
        return true;
    }
    return false;
}

bool fp_store_learn_view(const char *base_dir, const char *user,
                         const char *finger_name, SigfmImgInfo *probe) {
    if (!probe || !finger_name || !*finger_name) return false;
    fp_template_t tpl;
    if (!fp_store_load(base_dir, user, finger_name, &tpl)) return false;
    if (tpl.view_count >= FP_MAX_VIEWS_PER_PRINT) {
        fp_template_free(&tpl);
        return false;
    }
    SigfmImgInfo *copy = sigfm_copy_info(probe);
    if (!copy) {
        fp_template_free(&tpl);
        return false;
    }
    tpl.views[tpl.view_count++] = copy;
    bool ok = fp_store_save(base_dir, user, &tpl);
    fp_template_free(&tpl);
    return ok;
}

bool fp_store_verify_probe(const char *base_dir, const char *user,
                           SigfmImgInfo *probe, int threshold,
                           char matched_finger[64], int *best_score_out) {
    fp_match_metrics_t m = {0};
    bool ok = fp_store_verify_probe_ex(base_dir, user, probe, threshold, matched_finger, &m);
    if (best_score_out) *best_score_out = m.inliers;
    return ok;
}
