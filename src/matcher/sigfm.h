/*
 * SIGFM algorithm for libfprint
 *
 * Copyright (C) 2022 Matthieu CHARETTE <matthieu.charette@gmail.com>
 * Copyright (c) 2022 Natasha England-Elbro <ashenglandelbro@protonmail.com>
 * Copyright (c) 2022 Timur Mangliev <tigrmango@gmail.com>
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C"
{
#endif
  typedef unsigned char SigfmPix;

  /* Opaque handle for extracted fingerprint features.
   * Obtain via sigfm_extract(), free with sigfm_free_info(). */
  typedef struct SigfmImgInfo SigfmImgInfo;

  /* Extract FAST-9/BRIEF-256 features from a greyscale image.
   * Returns a newly-allocated SigfmImgInfo (free with sigfm_free_info()). */
  SigfmImgInfo *sigfm_extract(const SigfmPix *pix, int width, int height);

  /* Free an SigfmImgInfo.  Do not use plain free(). */
  void sigfm_free_info(SigfmImgInfo *info);

  /* Experimental rotation of in-memory normalized probe; never persists pixels. */
  SigfmImgInfo *sigfm_rotate_extract(const SigfmImgInfo *probe, double degrees);

  /* Score how closely frame matches enrolled.
   * Returns >=0 on success (higher = better match), <0 on error. */
  int sigfm_match_score(SigfmImgInfo *frame, SigfmImgInfo *enrolled);

  /* Same per-view score as sigfm_match_score(), additionally marking probe
   * keypoints that are inliers of the winning rigid transform. */
  int sigfm_match_score_mask(SigfmImgInfo *frame, SigfmImgInfo *enrolled,
                             uint8_t *query_mask);

  /* Serialize info into a byte array.  Caller frees the return value.
   * Sets *outlen to the length of the returned buffer. */
  unsigned char *sigfm_serialize_binary(SigfmImgInfo *info, int *outlen);

  /* Deserialize an SigfmImgInfo from bytes/len.
   * Returns NULL on failure. */
  SigfmImgInfo *sigfm_deserialize_binary(const unsigned char *bytes, int len);

  /* Number of keypoints in info.  Low counts indicate poor image quality. */
  int sigfm_keypoints_count(SigfmImgInfo *info);

  /* Return a deep copy of info. */
  SigfmImgInfo *sigfm_copy_info(SigfmImgInfo *info);

  int sigfm_pixel_overlap_metrics(SigfmImgInfo *probe, SigfmImgInfo *enrolled,
                                  int *out_inliers, int *out_overlap,
                                  int *out_zncc_milli,
                                  int *out_agree_permille);

  /* Single-pass combined RANSAC + pixel overlap metrics (avoids running KNN/RANSAC twice).
   * Only computes pixel overlap/ZNCC when inliers >= min_inliers_for_photo.
   * Returns RANSAC inlier count. */
  int sigfm_match_with_metrics(SigfmImgInfo *probe, SigfmImgInfo *enrolled,
                               int min_inliers_for_photo,
                               int *out_overlap, int *out_zncc_milli,
                               int *out_agree_permille);

  /* Precomputed multi-angle 2D NCC probe: builds rotated/downsampled pyramids
   * ONCE per scan and matches against many enrolled views ~20x faster. */
  typedef struct SigfmNccProbe SigfmNccProbe;
  SigfmNccProbe *sigfm_ncc_probe_create(const SigfmImgInfo *probe);
  void sigfm_ncc_probe_free(SigfmNccProbe *p);
  int sigfm_ncc_probe_match(const SigfmNccProbe *p, const SigfmImgInfo *enrolled,
                            int *out_overlap, int *out_zncc_milli,
                            int *out_agree_permille);

  /* Convenience single-pair wrapper around SigfmNccProbe. */
  int sigfm_direct_ncc_match(const SigfmImgInfo *probe, const SigfmImgInfo *enrolled,
                             int *out_overlap, int *out_zncc_milli,
                             int *out_agree_permille);

#ifdef __cplusplus
}
#endif
