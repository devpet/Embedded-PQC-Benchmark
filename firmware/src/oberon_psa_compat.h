/*
 * Surgical compatibility header for NCS v3.4.2 psa_crypto_driver_wrappers.c:
 * oberon-psa-crypto 2.1.0 defines oberon_encapsulate / oberon_decapsulate,
 * while nrf_security/src/psa_crypto_driver_wrappers.c calls
 * oberon_key_encapsulate / oberon_key_decapsulate without including
 * oberon_key_encapsulation.h.
 */
#ifndef OBERON_PSA_COMPAT_H
#define OBERON_PSA_COMPAT_H

#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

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

#endif /* OBERON_PSA_COMPAT_H */
