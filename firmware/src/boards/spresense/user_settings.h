#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

#include <stddef.h>
#include <stdint.h>

/* Platform & RTOS Integration (NuttX on Sony Spresense CXD5602 Cortex-M4F) */
#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_IGNORE_FILE_WARN
#define NO_OLD_RNGNAME
#define WOLFSSL_NO_SOCK
#define NO_DEV_RANDOM

/* Math: Arm Cortex-M assembly (Cortex-M4F) */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_SP_ARM_CORTEX_M_ASM
#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING

/* Post-Quantum Cryptography (ML-KEM / FIPS 203, ML-DSA / FIPS 204 & SHA-3/SHAKE) */
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_WC_MLKEM
#define WOLFSSL_HAVE_MLDSA
#define WOLFSSL_MLDSA_NO_ASN1
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256

/* Classical Algorithms */
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_DES3

extern int spresense_rng_fill(uint8_t *buf, size_t len);

static inline int spresense_wolfssl_rng(unsigned char *output, unsigned int sz)
{
    return spresense_rng_fill(output, sz);
}

/*
 * Benchmark-only software seed (DWT CYCCNT + monotonic clock) for non-KAT
 * randomized API smoke tests. All measured operations use fixed NIST ACVP
 * deterministic seeds and messages.
 */
#define CUSTOM_RAND_GENERATE_SEED spresense_wolfssl_rng

#endif /* USER_SETTINGS_H */
