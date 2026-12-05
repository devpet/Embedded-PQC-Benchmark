/*
 * Surgical compatibility header for NCS v3.4.2:
 *   1. nrf_security/cmake/psa_crypto_want_config.cmake omits the
 *      kconfig_check_and_set_base_to_one() calls for PSA_WANT_KEY_TYPE_ML_DSA_*
 *      and PSA_WANT_ML_DSA_KEY_SIZE_*, causing check_crypto_config.h to reject
 *      PSA_WANT_ALG_ML_DSA / PSA_WANT_ALG_DETERMINISTIC_ML_DSA.
 *   2. oberon-psa-crypto 2.1.0 defines oberon_encapsulate / oberon_decapsulate,
 *      while nrf_security/src/psa_crypto_driver_wrappers.c calls
 *      oberon_key_encapsulate / oberon_key_decapsulate without including
 *      oberon_key_encapsulation.h.
 */
#ifndef OBERON_PSA_COMPAT_H
#define OBERON_PSA_COMPAT_H

#ifdef CONFIG_PSA_WANT_ALG_ML_DSA
#define PSA_WANT_ALG_ML_DSA 1
#endif
#ifdef CONFIG_PSA_WANT_ALG_DETERMINISTIC_ML_DSA
#define PSA_WANT_ALG_DETERMINISTIC_ML_DSA 1
#endif
#ifdef CONFIG_PSA_WANT_ML_DSA_KEY_SIZE_44
#define PSA_WANT_ML_DSA_KEY_SIZE_44 1
#endif
#ifdef CONFIG_PSA_WANT_ML_DSA_KEY_SIZE_65
#define PSA_WANT_ML_DSA_KEY_SIZE_65 1
#endif
#ifdef CONFIG_PSA_WANT_ML_DSA_KEY_SIZE_87
#define PSA_WANT_ML_DSA_KEY_SIZE_87 1
#endif
#ifdef CONFIG_PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_BASIC
#define PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_BASIC 1
#endif
#ifdef CONFIG_PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_IMPORT
#define PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_IMPORT 1
#endif
#ifdef CONFIG_PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_EXPORT
#define PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_EXPORT 1
#endif
#ifdef CONFIG_PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_GENERATE
#define PSA_WANT_KEY_TYPE_ML_DSA_KEY_PAIR_GENERATE 1
#endif
#ifdef CONFIG_PSA_WANT_KEY_TYPE_ML_DSA_PUBLIC_KEY
#define PSA_WANT_KEY_TYPE_ML_DSA_PUBLIC_KEY 1
#endif

#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#if !defined(__ASSEMBLER__) && !defined(_ASMLANGUAGE)

#include <psa/crypto_driver_common.h>

psa_status_t oberon_encapsulate(
    const psa_key_attributes_t *attributes,
    const uint8_t *key, size_t key_length,
    psa_algorithm_t alg,
    const psa_key_attributes_t *output_attributes,
    uint8_t *output_key, size_t output_key_size, size_t *output_key_length,
    uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length);

psa_status_t oberon_decapsulate(
    const psa_key_attributes_t *attributes,
    const uint8_t *key, size_t key_length,
    psa_algorithm_t alg,
    const uint8_t *ciphertext, size_t ciphertext_length,
    const psa_key_attributes_t *output_attributes,
    uint8_t *output_key, size_t output_key_size, size_t *output_key_length);

#define oberon_key_encapsulate oberon_encapsulate
#define oberon_key_decapsulate oberon_decapsulate

#endif /* !__ASSEMBLER__ && !_ASMLANGUAGE */

#endif /* OBERON_PSA_COMPAT_H */
