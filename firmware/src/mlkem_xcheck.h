/*
 * ML-KEM (FIPS 203) cross-library interoperability check.
 *
 * For each of ML-KEM-512 / ML-KEM-768 / ML-KEM-1024:
 *   1. Deterministic KeyGen(d, z) (or PSA export_public_key from d||z) ->
 *      verify every library reproduces the exact NIST KAT ek (and dk).
 *   2. Deterministic Encaps_internal(KAT ek, m = 0x00..0x1F) -> every
 *      encapsulator must produce byte-identical ciphertext ct and 32-byte
 *      shared secret ss; SHA-256(ct) and SHA-256(ss) are printed for
 *      cross-board comparison.
 *   3. N_enc x N_dec cross-decapsulation matrix -> every decapsulator
 *      (including PSA 1.4 psa_decapsulate from 64B d||z seed when available)
 *      must recover the exact 32-byte ss from every encapsulator's ct.
 *   4. Deterministic implicit rejection (ct_bad = ct_ref with ct_bad[0] ^= 1)
 *      -> under FIPS 203 J(z || c) = SHAKE256(z || c, 32), every decapsulator
 *      must derive the exact same 32-byte pseudorandom rejection secret ss_rej
 *      (distinct from ss), with SHA-256(ss_rej) printed.
 *
 * Adapter contract (0 on success, < 0 on error):
 *   *_xc_keygen() : writes pk (and sk if non-PSA) from KAT (d, z)
 *   *_xc_encaps() : deterministic encaps with m = 0x00..0x1F -> writes ct, ss
 *   *_xc_decaps() : decapsulates ct using KAT dk (or d||z seed) -> writes ss
 */
#ifndef MLKEM_XCHECK_H
#define MLKEM_XCHECK_H

#include <stddef.h>
#include <stdint.h>

int wolfssl_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk);
int wolfssl_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32]);
int wolfssl_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32]);

int openssl_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk);
int openssl_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32]);
int openssl_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32]);

int mlkn_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk);
int mlkn_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32]);
int mlkn_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32]);

int oberon_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk);
int oberon_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32]);
int oberon_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32]);

int oberon_psa_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk);
int oberon_psa_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32]);

/* Returns pointers/sizes for the shared KAT vector of a given level (0 = ok). */
int wolfssl_mlkem_xc_kat_info(int level, int *tc_id,
                              const uint8_t **ek, size_t *pk_sz,
                              const uint8_t **dk, size_t *sk_sz,
                              size_t *ct_sz);

/* Runs the full cross-check for ML-KEM-512/768/1024; returns failure count. */
int mlkem_crosscheck_run_all(void);

#endif /* MLKEM_XCHECK_H */
