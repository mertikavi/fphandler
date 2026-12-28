/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * Goodix factory PMK extraction and decrypt.
 *
 * On the HC460/ST411 Milan-SPI firmware the host cannot write a pairing key
 * (the 0xE0 slot is a no-op); the 48-byte PMK that keys the TLS channel is the
 * sensor's own factory key, carried encrypted in a flash blob and recovered by
 * reading it out and decrypting it offline.
 *
 * Method and constants from GodsQuantum/huawei-matebook-13-linux and
 * szlukabence/goodix-fingerprint-spi-linux (docs/PMK-AND-TLS.md).
 */
#ifndef FPHANDLER_HAL_GX51_FACTORY_H
#define FPHANDLER_HAL_GX51_FACTORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GX51_FACTORY_PMK_LEN   48u
#define GX51_FACTORY_SALT_LEN  16u
#define GX51_FACTORY_READ_LEN  80u  /* salt(16) + four 16-byte CBC blocks */
#define GX51_FACTORY_BODY_LEN  256u

/* Decrypt one factory blob body (>= GX51_FACTORY_READ_LEN bytes, salt-aligned)
 * into the 48-byte PMK. Returns false unless the plaintext carries the
 * 0x000d marker and 0x30 length. */
bool gx51_factory_decrypt(const uint8_t *body, size_t body_len,
                          uint8_t pmk[GX51_FACTORY_PMK_LEN]);

/* The read path corrupts byte 0 of the blob. Brute-force all 256 values and
 * accept the PMK only if exactly one decrypts to a valid blob. */
bool gx51_factory_recover(const uint8_t *damaged_body, size_t body_len,
                          uint8_t pmk[GX51_FACTORY_PMK_LEN]);

/* Read GX51_FACTORY_READ_LEN bytes of flash at `address` into `out`.
 * Returns false on any transport error. */
typedef bool (*gx51_mem_read_fn)(void *user, uint32_t address, uint32_t len,
                                 uint8_t *out);

/* Extract the 48-byte factory PMK by reading the encrypted blob from each of
 * the known factory bases and accepting a PMK only when two bases agree. This
 * reads flash; it never writes to the sensor. Returns false if no two reads
 * agree on a valid PMK. */
bool gx51_factory_load_pmk(gx51_mem_read_fn mem_read, void *user,
                           uint8_t pmk[GX51_FACTORY_PMK_LEN]);

/* Build a valid blob body from a known PMK (for tests only). out_len must be
 * GX51_FACTORY_READ_LEN. */
bool gx51_factory_seal_for_test(const uint8_t pmk[GX51_FACTORY_PMK_LEN],
                                uint8_t *out, size_t out_len);

#endif /* FPHANDLER_HAL_GX51_FACTORY_H */
