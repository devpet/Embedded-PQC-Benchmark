/*
 * ML-DSA (FIPS 204) cross-library interoperability check.
 *
 * Every library signs the same input (NIST ACVP KAT sk, fixed message
 * 0x00..0x1F, empty context, rnd = 32 zero bytes -> deterministic pure
 * ML-DSA). FIPS 204 makes that signature unique, so all signatures must be
 * byte-identical, and every library must accept every other library's
 * signature under the KAT pk.
 *
 * Adapter contract (implemented in each *_mldsa_bench.c):
 *   *_xc_sign()   : 0 on success, writes sig and *sig_len
 *   *_xc_verify() : 1 = accepted, 0 = rejected, < 0 = library error
 */
#ifndef MLDSA_XCHECK_H
#define MLDSA_XCHECK_H

#include <stddef.h>
#include <stdint.h>

int wolfssl_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len);
int wolfssl_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len);

int openssl_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len);
int openssl_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len);

int mldn_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len);
int mldn_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len);

int oberon_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len);
int oberon_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len);

int oberon_psa_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len);
int oberon_psa_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len);

/* Runs the full matrix for ML-DSA-44/65/87; returns number of failures. */
int mldsa_crosscheck_run_all(void);

#endif /* MLDSA_XCHECK_H */
