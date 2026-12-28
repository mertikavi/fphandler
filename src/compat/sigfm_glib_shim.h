/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* The handful of glib helpers sigfm.c uses, so we do not link glib. Like glib,
 * allocation failure aborts. Everything is plain malloc, so free() is valid. */
#ifndef FPHANDLER_SIGFM_GLIB_SHIM_H
#define FPHANDLER_SIGFM_GLIB_SHIM_H

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

typedef size_t gsize;
typedef unsigned char guint8;
typedef int gboolean;

#define CLAMP(x, lo, hi) (((x) > (hi)) ? (hi) : (((x) < (lo)) ? (lo) : (x)))

static inline void *g_malloc(size_t n) {
    if (n == 0) return NULL;
    void *p = malloc(n);
    if (!p) abort();
    return p;
}

static inline void *g_malloc0(size_t n) {
    if (n == 0) return NULL;
    void *p = calloc(1, n);
    if (!p) abort();
    return p;
}

static inline void *g_memdup2(const void *src, size_t n) {
    if (!src || n == 0) return NULL;
    return memcpy(g_malloc(n), src, n);
}

static inline void *fp_shim_alloc_array(size_t n, size_t sz, int zero) {
    size_t total;
    if (__builtin_mul_overflow(n, sz, &total)) abort();
    return zero ? g_malloc0(total) : g_malloc(total);
}

#define g_free(p)      free(p)
#define g_new(T, n)    ((T *)fp_shim_alloc_array((size_t)(n), sizeof(T), 0))
#define g_new0(T, n)   ((T *)fp_shim_alloc_array((size_t)(n), sizeof(T), 1))

/* One-time init: the mutex is held from a successful enter until leave. */
static pthread_mutex_t fp_shim_once_lock = PTHREAD_MUTEX_INITIALIZER;

static inline int g_once_init_enter(gsize *flag) {
    if (__atomic_load_n(flag, __ATOMIC_ACQUIRE)) return 0;
    pthread_mutex_lock(&fp_shim_once_lock);
    if (*flag) {
        pthread_mutex_unlock(&fp_shim_once_lock);
        return 0;
    }
    return 1;
}

static inline void g_once_init_leave(gsize *flag, gsize value) {
    __atomic_store_n(flag, value, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&fp_shim_once_lock);
}

#endif
