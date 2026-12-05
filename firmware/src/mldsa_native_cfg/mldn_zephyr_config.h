/*
 * Zephyr multilevel monolithic configuration for pq-code-package/mldsa-native.
 * Portable C90 backend (Cortex-M33 / Armv8-M Mainline), all three FIPS 204 levels.
 */
#ifndef MLD_CONFIG_H
#define MLD_CONFIG_H

#ifndef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 65
#endif

#define MLD_CONFIG_NAMESPACE_PREFIX mldn
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/* Use PSA Crypto / Zephyr entropy driver for randomized keypair() / signature() APIs */
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
extern int mlkn_zephyr_randombytes(uint8_t *out, size_t outlen);
static inline int mld_randombytes(uint8_t *ptr, size_t len)
{
    return mlkn_zephyr_randombytes(ptr, len);
}
#endif

/* Allocate large ML-DSA working buffers on Zephyr heap (160 KB pool) to keep stack small */
#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#if !defined(__ASSEMBLER__)
#include <stdlib.h>
#define MLD_CUSTOM_ALLOC(v, T, N) T *v = (T *)malloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N)  free(v)
#endif

#if defined(MLD_CONFIG_MULTILEVEL_BUILD)
#define MLD_DEFAULT_NAMESPACE_PREFIX PQCP_MLDSA_NATIVE_MLDSA
#elif MLD_CONFIG_PARAMETER_SET == 44
#define MLD_DEFAULT_NAMESPACE_PREFIX PQCP_MLDSA_NATIVE_MLDSA44
#elif MLD_CONFIG_PARAMETER_SET == 65
#define MLD_DEFAULT_NAMESPACE_PREFIX PQCP_MLDSA_NATIVE_MLDSA65
#elif MLD_CONFIG_PARAMETER_SET == 87
#define MLD_DEFAULT_NAMESPACE_PREFIX PQCP_MLDSA_NATIVE_MLDSA87
#endif

#endif /* !MLD_CONFIG_H */
