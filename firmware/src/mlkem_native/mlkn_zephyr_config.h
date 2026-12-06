/*
 * Zephyr multilevel monolithic configuration for pq-code-package/mlkem-native v2.1.0.
 * Portable C90 backend (Cortex-M33 / Armv8-M Mainline), all three FIPS 203 levels.
 */
#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

#ifndef MLK_CONFIG_PARAMETER_SET
#define MLK_CONFIG_PARAMETER_SET 768
#endif

#define MLK_CONFIG_NAMESPACE_PREFIX mlkn
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

/* Use PSA Crypto / Zephyr entropy driver for randomized keypair() / enc() APIs */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
extern int mlkn_zephyr_randombytes(uint8_t *out, size_t outlen);
static inline int mlk_randombytes(uint8_t *ptr, size_t len)
{
    return mlkn_zephyr_randombytes(ptr, len);
}
#endif

/* On 256 KB SRAM targets (nRF52840), allocate large ML-KEM working buffers on
 * picolibc heap so the main thread stack stays small (<12 KB) alongside ML-DSA-87. */
#if defined(CONFIG_SOC_NRF52840)
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#if !defined(__ASSEMBLER__)
#include <stdlib.h>
#define MLK_CUSTOM_ALLOC(v, T, N) T *v = (T *)malloc(sizeof(T) * (N))
#define MLK_CUSTOM_FREE(v, T, N)  free(v)
#endif
#endif

#if defined(MLK_CONFIG_MULTILEVEL_BUILD)
#define MLK_DEFAULT_NAMESPACE_PREFIX PQCP_MLKEM_NATIVE_MLKEM
#elif MLK_CONFIG_PARAMETER_SET == 512
#define MLK_DEFAULT_NAMESPACE_PREFIX PQCP_MLKEM_NATIVE_MLKEM512
#elif MLK_CONFIG_PARAMETER_SET == 768
#define MLK_DEFAULT_NAMESPACE_PREFIX PQCP_MLKEM_NATIVE_MLKEM768
#elif MLK_CONFIG_PARAMETER_SET == 1024
#define MLK_DEFAULT_NAMESPACE_PREFIX PQCP_MLKEM_NATIVE_MLKEM1024
#endif

#endif /* !MLK_CONFIG_H */
