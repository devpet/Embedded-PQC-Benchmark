#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

#include <stddef.h>
#include <stdint.h>

/* Platform & RTOS Integration */
#define WOLFSSL_ZEPHYR
#define WOLFSSL_HAVE_MIN
#define WOLFSSL_HAVE_MAX
#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define WOLFSSL_SMALL_STACK
#define WOLFSSL_IGNORE_FILE_WARN
#define NO_OLD_RNGNAME

/* Math: Arm Cortex-M assembly (Cortex-M33) */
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

/*
 * Hardware seed for wolfSSL's Hash_DRBG, one branch per board:
 *   - Nordic nRF7002 DK (nRF5340): CryptoCell-312 via PSA Crypto
 *   - Raspberry Pi Pico 2 (RP2350): TrustZone HW TRNG via Zephyr entropy driver
 */
#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>

static inline int zephyr_wolfssl_rng(unsigned char *output, unsigned int sz) {
  return (psa_generate_random(output, sz) == PSA_SUCCESS) ? 0 : -1;
}

#elif defined(CONFIG_ENTROPY_RPI_PICO_RNG)
#include <zephyr/device.h>
#include <zephyr/drivers/entropy.h>

static inline int zephyr_wolfssl_rng(unsigned char *output, unsigned int sz) {
  const struct device *dev = DEVICE_DT_GET(DT_NODELABEL(rng));

  if (!device_is_ready(dev)) {
    return -1;
  }
  while (sz > 0) {
    uint16_t chunk = (sz > 0xFFFF) ? 0xFFFF : (uint16_t)sz;
    if (entropy_get_entropy(dev, output, chunk) != 0) {
      return -1;
    }
    output += chunk;
    sz -= chunk;
  }
  return 0;
}

#else
#error "No hardware RNG configured for this board: enable CONFIG_PSA_CRYPTO or CONFIG_ENTROPY_RPI_PICO_RNG"
#endif

/* Hardware seeds the DRBG; wolfSSL's Hash_DRBG produces the random bytes */
#define CUSTOM_RAND_GENERATE_SEED zephyr_wolfssl_rng

#endif /* USER_SETTINGS_H */
