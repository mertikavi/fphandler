/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef FPHANDLER_STORAGE_TEMPLATE_STORE_H
#define FPHANDLER_STORAGE_TEMPLATE_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "matcher/sigfm.h"

#define FP_DEFAULT_STORE_DIR       "/var/db/fphandler/templates"
#define FP_MAX_VIEWS_PER_PRINT     24u
#define FP_MATCH_THRESHOLD         14   /* Direct RANSAC inlier threshold (impostor max=4) */
#define FP_PHOTOMETRIC_MIN_INLIERS 5
#define FP_PHOTOMETRIC_MIN_OVERLAP 1800
#define FP_PHOTOMETRIC_MIN_ZNCC    640  /* 0.640 ZNCC (genuine 0.781-0.951 vs impostor <=0.560) */
#define FP_PHOTOMETRIC_MIN_AGREE   755  /* 75.5% ridge agreement (genuine >=83.4% vs impostor <=71.0%) */
#define FP_DIRECT_NCC_MIN_OVERLAP  2000 /* >= 39% of 80x64 sensor area */
#define FP_DIRECT_NCC_MIN_ZNCC     650  /* 0.650 direct 2D ZNCC (translation + rotation) */
#define FP_DIRECT_NCC_MIN_AGREE    760  /* 76.0% ridge agreement */

typedef struct {
    int inliers;
    int overlap;
    int zncc_milli;
    int agree_permille;
    bool photometric_pass;
    bool direct_ncc_pass;
} fp_match_metrics_t;

typedef struct {
    char name[64];
    size_t view_count;
    SigfmImgInfo *views[FP_MAX_VIEWS_PER_PRINT];
} fp_template_t;

void fp_template_free(fp_template_t *tpl);

/* Save a multi-view enrolled template for `user`/`finger_name` with 0600 permissions. */
bool fp_store_save(const char *base_dir, const char *user, const fp_template_t *tpl);

/* Load a single template by finger name. */
bool fp_store_load(const char *base_dir, const char *user, const char *finger_name,
                   fp_template_t *out_tpl);

/* Delete a template by finger name. */
bool fp_store_delete(const char *base_dir, const char *user, const char *finger_name);

/* List enrolled finger names for `user`. Returns count written to names[]. */
size_t fp_store_list(const char *base_dir, const char *user,
                     char names[][64], size_t max_names);

/* Match a live probe against all enrolled templates for `user`.
 * Returns true if direct inlier threshold or photometric ZNCC gate passes. */
bool fp_store_verify_probe(const char *base_dir, const char *user,
                           SigfmImgInfo *probe, int threshold,
                           char matched_finger[64], int *best_score_out);

bool fp_store_verify_probe_ex(const char *base_dir, const char *user,
                              SigfmImgInfo *probe, int threshold,
                              char matched_finger[64], fp_match_metrics_t *metrics_out);

/* Append a newly verified high-confidence probe view to an existing template
 * (up to FP_MAX_VIEWS_PER_PRINT) so coverage improves naturally over time. */
bool fp_store_learn_view(const char *base_dir, const char *user,
                         const char *finger_name, SigfmImgInfo *probe);

#endif /* FPHANDLER_STORAGE_TEMPLATE_STORE_H */
