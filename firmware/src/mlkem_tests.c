/*
 * ML-KEM-768 and ML-KEM-1024 (FIPS 203) correctness test suite for wolfSSL on Zephyr.
 *
 * ML-KEM-768 baseline ("ML-KEM-768 on Three Microcontrollers — Setup and Results"):
 *   1. FIPS 203 parameter size verification (ek=1184, dk=2400, ct=1088, ss=32)
 *   2. All 25 NIST ACVP ML-KEM-768 keyGen KATs (tc_id 26..50, seed = d || z)
 *   3. Deterministic encaps/decaps check on KAT tc_id 26 with fixed m (0x00..0x1F)
 *   4. Implicit rejection check with 1-bit corrupted ciphertext (ct[0] ^= 0x01)
 *   5. Random keygen/encaps/decaps round-trip exercising the board hardware TRNG
 *
 * ML-KEM-1024 extension:
 *   1. FIPS 203 parameter size verification (ek=1568, dk=3168, ct=1568, ss=32)
 *   2. FIPS 203 KeyGen + Encaps + Decaps KAT verification (ek, dk, ct, ss)
 *   3. Deterministic encaps/decaps with fixed m (0x00..0x1F) + implicit rejection
 *   4. Overflow edge-case vector round-trip
 *   5. Random keygen/encaps/decaps round-trip exercising the board hardware TRNG
 */

#include "mlkem_tests.h"

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <stdint.h>
#include <string.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/random.h>

#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>
#endif

#include "kat_mlkem512.h"
#include "kat_mlkem768.h"
#include "kat_mlkem1024.h"

/* Fixed 32-byte encapsulation input m = 0x00..0x1F (identical to benchmark setup). */
static const uint8_t test_fixed_m[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

/* Static buffers sized to WC_ML_KEM_MAX_* (covers both 768 and 1024) off the stack. */
static MlKemKey t_key;
static WC_RNG   t_rng;
static uint8_t  t_seed[64];
static uint8_t  t_ek[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE];
static uint8_t  t_dk[WC_ML_KEM_MAX_PRIVATE_KEY_SIZE];
static uint8_t  t_ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
static uint8_t  t_ct_bad[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
static uint8_t  t_ss_enc[WC_ML_KEM_SS_SZ];
static uint8_t  t_ss_dec[WC_ML_KEM_SS_SZ];
static uint8_t  t_ss_rej1[WC_ML_KEM_SS_SZ];
static uint8_t  t_ss_rej2[WC_ML_KEM_SS_SZ];

static int test_parameter_sizes_for(int key_type, const char *label,
                                    word32 exp_pk, word32 exp_sk, word32 exp_ct)
{
    word32 pk_sz = 0, sk_sz = 0, ct_sz = 0, ss_sz = 0;
    int ret;

    ret = wc_MlKemKey_Init(&t_key, key_type, NULL, INVALID_DEVID);
    if (ret != 0) {
        printk("  [FAIL] %s param_sizes: Init returned %d\n", label, ret);
        return 1;
    }

    ret = wc_MlKemKey_PublicKeySize(&t_key, &pk_sz);
    if (ret == 0) {
        ret = wc_MlKemKey_PrivateKeySize(&t_key, &sk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_CipherTextSize(&t_key, &ct_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(&t_key, &ss_sz);
    }
    wc_MlKemKey_Free(&t_key);

    if (ret != 0 ||
        pk_sz != exp_pk ||
        sk_sz != exp_sk ||
        ct_sz != exp_ct ||
        ss_sz != WC_ML_KEM_SS_SZ) {
        printk("  [FAIL] %s param_sizes: ret=%d pk=%u sk=%u ct=%u ss=%u\n",
               label, ret, (unsigned int)pk_sz, (unsigned int)sk_sz,
               (unsigned int)ct_sz, (unsigned int)ss_sz);
        return 1;
    }

    printk("  [PASS] %s param_sizes (ek=%u, dk=%u, ct=%u, ss=%u)\n",
           label, (unsigned int)pk_sz, (unsigned int)sk_sz,
           (unsigned int)ct_sz, (unsigned int)ss_sz);
    return 0;
}

static int test_random_roundtrip_for(int key_type, const char *label,
                                     word32 pk_sz, word32 sk_sz, word32 ct_sz)
{
    int ret;

#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
    psa_status_t psa_ret = psa_crypto_init();
    if (psa_ret != PSA_SUCCESS) {
        printk("  [FAIL] %s random_roundtrip: psa_crypto_init returned %d\n",
               label, (int)psa_ret);
        return 1;
    }
#endif

    ret = wc_InitRng(&t_rng);
    if (ret != 0) {
        printk("  [FAIL] %s random_roundtrip: wc_InitRng returned %d\n", label, ret);
        return 1;
    }

    /* Generate fresh keypair using hardware TRNG -> Hash_DRBG */
    ret = wc_MlKemKey_Init(&t_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKey(&t_key, &t_rng);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePublicKey(&t_key, t_ek, pk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePrivateKey(&t_key, t_dk, sk_sz);
    }
    wc_MlKemKey_Free(&t_key);

    /* Encapsulate to encoded ek with random message */
    if (ret == 0) {
        ret = wc_MlKemKey_Init(&t_key, key_type, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_MlKemKey_DecodePublicKey(&t_key, t_ek, pk_sz);
        }
        if (ret == 0) {
            ret = wc_MlKemKey_Encapsulate(&t_key, t_ct, t_ss_enc, &t_rng);
        }
        wc_MlKemKey_Free(&t_key);
    }

    /* Decapsulate with encoded dk */
    if (ret == 0) {
        ret = wc_MlKemKey_Init(&t_key, key_type, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_MlKemKey_DecodePrivateKey(&t_key, t_dk, sk_sz);
        }
        if (ret == 0) {
            ret = wc_MlKemKey_Decapsulate(&t_key, t_ss_dec, t_ct, ct_sz);
        }
        wc_MlKemKey_Free(&t_key);
    }

    wc_FreeRng(&t_rng);

    if (ret != 0) {
        printk("  [FAIL] %s random_roundtrip: wolfSSL error %d\n", label, ret);
        return 1;
    }
    if (memcmp(t_ss_dec, t_ss_enc, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] %s random_roundtrip: shared secret mismatch\n", label);
        return 1;
    }

    printk("  [PASS] %s random_roundtrip (HW TRNG keygen/encaps/decaps)\n", label);
    return 0;
}

static int test_fixed_m_and_rejection(int key_type, const char *label, int tc_id,
                                      const uint8_t *ek, word32 pk_sz,
                                      const uint8_t *dk, word32 sk_sz,
                                      word32 ct_sz)
{
    int ret;

    /* 1. Encapsulate using KAT ek and fixed m = 0x00..0x1F */
    ret = wc_MlKemKey_Init(&t_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePublicKey(&t_key, ek, pk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncapsulateWithRandom(&t_key, t_ct, t_ss_enc,
                                                test_fixed_m, sizeof(test_fixed_m));
    }
    wc_MlKemKey_Free(&t_key);
    if (ret != 0) {
        printk("  [FAIL] %s kat_encaps (tc_id=%d): error %d\n", label, tc_id, ret);
        return 1;
    }

    /* 2. Decapsulate valid ciphertext using KAT dk */
    ret = wc_MlKemKey_Init(&t_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePrivateKey(&t_key, dk, sk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&t_key, t_ss_dec, t_ct, ct_sz);
    }
    wc_MlKemKey_Free(&t_key);
    if (ret != 0 || memcmp(t_ss_dec, t_ss_enc, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] %s kat_decaps (tc_id=%d): ret=%d shared secret mismatch\n",
               label, tc_id, ret);
        return 1;
    }
    printk("  [PASS] %s kat_encaps_decaps (tc_id=%d, fixed m=0x00..0x1F)\n",
           label, tc_id);

    /* 3. Implicit rejection: flip 1 bit (ct[0] ^= 0x01) */
    memcpy(t_ct_bad, t_ct, ct_sz);
    t_ct_bad[0] ^= 0x01;

    ret = wc_MlKemKey_Init(&t_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePrivateKey(&t_key, dk, sk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&t_key, t_ss_rej1, t_ct_bad, ct_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&t_key, t_ss_rej2, t_ct_bad, ct_sz);
    }
    wc_MlKemKey_Free(&t_key);

    if (ret != 0) {
        printk("  [FAIL] %s implicit_rejection: decaps error %d\n", label, ret);
        return 1;
    }
    if (memcmp(t_ss_rej1, t_ss_enc, WC_ML_KEM_SS_SZ) == 0) {
        printk("  [FAIL] %s implicit_rejection: corrupted ct produced valid secret\n", label);
        return 1;
    }
    if (memcmp(t_ss_rej1, t_ss_rej2, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] %s implicit_rejection: rejection secret not deterministic\n", label);
        return 1;
    }

    printk("  [PASS] %s implicit_rejection (ct[0] ^= 0x01)\n", label);
    return 0;
}

/* ==================== ML-KEM-512 Tests ==================== */

static int test_512_full_kat(void)
{
    const mlkem512_kat_t *kat = &mlkem512_kat;
    int ret;

    memcpy(t_seed, kat->d, 32);
    memcpy(t_seed + 32, kat->z, 32);

    /* 1. KeyGen KAT */
    ret = wc_MlKemKey_Init(&t_key, WC_ML_KEM_512, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKeyWithRandom(&t_key, t_seed, sizeof(t_seed));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePublicKey(&t_key, t_ek,
                                          WC_ML_KEM_512_PUBLIC_KEY_SIZE);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePrivateKey(&t_key, t_dk,
                                           WC_ML_KEM_512_PRIVATE_KEY_SIZE);
    }
    if (ret != 0) {
        wc_MlKemKey_Free(&t_key);
        printk("  [FAIL] ML-KEM-512 full KAT keyGen: wolfSSL error %d\n", ret);
        return 1;
    }
    if (memcmp(t_ek, kat->ek, WC_ML_KEM_512_PUBLIC_KEY_SIZE) != 0 ||
        memcmp(t_dk, kat->dk, WC_ML_KEM_512_PRIVATE_KEY_SIZE) != 0) {
        wc_MlKemKey_Free(&t_key);
        printk("  [FAIL] ML-KEM-512 full KAT keyGen: ek/dk mismatch\n");
        return 1;
    }

    /* 2. Encaps KAT */
    ret = wc_MlKemKey_EncapsulateWithRandom(&t_key, t_ct, t_ss_enc,
                                            kat->m, sizeof(kat->m));
    if (ret != 0 ||
        memcmp(t_ct, kat->ct, WC_ML_KEM_512_CIPHER_TEXT_SIZE) != 0 ||
        memcmp(t_ss_enc, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        wc_MlKemKey_Free(&t_key);
        printk("  [FAIL] ML-KEM-512 full KAT encaps: ret=%d ct/ss mismatch\n", ret);
        return 1;
    }

    /* 3. Decaps KAT */
    ret = wc_MlKemKey_Decapsulate(&t_key, t_ss_dec, kat->ct,
                                  WC_ML_KEM_512_CIPHER_TEXT_SIZE);
    wc_MlKemKey_Free(&t_key);
    if (ret != 0 || memcmp(t_ss_dec, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] ML-KEM-512 full KAT decaps: ret=%d ss mismatch\n", ret);
        return 1;
    }

    printk("  [PASS] ML-KEM-512 full FIPS 203 KAT (keyGen + encaps + decaps)\n");
    return 0;
}

int mlkem512_run_all_tests(void)
{
    const mlkem512_kat_t *kat = &mlkem512_kat;
    int fails = 0;

    fails += test_parameter_sizes_for(WC_ML_KEM_512, "ML-KEM-512",
                                      WC_ML_KEM_512_PUBLIC_KEY_SIZE,
                                      WC_ML_KEM_512_PRIVATE_KEY_SIZE,
                                      WC_ML_KEM_512_CIPHER_TEXT_SIZE);
    fails += test_512_full_kat();
    fails += test_fixed_m_and_rejection(WC_ML_KEM_512, "ML-KEM-512", kat->tc_id,
                                        kat->ek, WC_ML_KEM_512_PUBLIC_KEY_SIZE,
                                        kat->dk, WC_ML_KEM_512_PRIVATE_KEY_SIZE,
                                        WC_ML_KEM_512_CIPHER_TEXT_SIZE);
    fails += test_random_roundtrip_for(WC_ML_KEM_512, "ML-KEM-512",
                                       WC_ML_KEM_512_PUBLIC_KEY_SIZE,
                                       WC_ML_KEM_512_PRIVATE_KEY_SIZE,
                                       WC_ML_KEM_512_CIPHER_TEXT_SIZE);

    printk("ML-KEM-512 test summary: %s (%d failures)\n",
           (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

/* ==================== ML-KEM-768 Tests ==================== */

static int test_768_acvp_keygen_kats(void)
{
    int fails = 0;
    unsigned int total = (unsigned int)MLKEM768_KEYGEN_KAT_COUNT;

    for (unsigned int i = 0; i < total; i++) {
        const mlkem768_keygen_kat_t *kat = &mlkem768_keygen_kats[i];
        int ret;

        memcpy(t_seed, kat->d, 32);
        memcpy(t_seed + 32, kat->z, 32);

        ret = wc_MlKemKey_Init(&t_key, WC_ML_KEM_768, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_MlKemKey_MakeKeyWithRandom(&t_key, t_seed, sizeof(t_seed));
        }
        if (ret == 0) {
            ret = wc_MlKemKey_EncodePublicKey(&t_key, t_ek,
                                              WC_ML_KEM_768_PUBLIC_KEY_SIZE);
        }
        if (ret == 0) {
            ret = wc_MlKemKey_EncodePrivateKey(&t_key, t_dk,
                                               WC_ML_KEM_768_PRIVATE_KEY_SIZE);
        }
        wc_MlKemKey_Free(&t_key);

        if (ret != 0) {
            printk("  [FAIL] ML-KEM-768 ACVP keyGen tc_id=%d: wolfSSL error %d\n",
                   kat->tc_id, ret);
            fails++;
            continue;
        }
        if (memcmp(t_ek, kat->ek, WC_ML_KEM_768_PUBLIC_KEY_SIZE) != 0) {
            printk("  [FAIL] ML-KEM-768 ACVP keyGen tc_id=%d: ek mismatch\n", kat->tc_id);
            fails++;
            continue;
        }
        if (memcmp(t_dk, kat->dk, WC_ML_KEM_768_PRIVATE_KEY_SIZE) != 0) {
            printk("  [FAIL] ML-KEM-768 ACVP keyGen tc_id=%d: dk mismatch\n", kat->tc_id);
            fails++;
            continue;
        }
    }

    if (fails == 0) {
        printk("  [PASS] ML-KEM-768 ACVP keyGen KATs (%u/%u vectors, tc_id %d..%d)\n",
               total, total,
               mlkem768_keygen_kats[0].tc_id,
               mlkem768_keygen_kats[total - 1].tc_id);
    }
    return fails;
}

int mlkem_run_all_tests(void)
{
    const mlkem768_keygen_kat_t *kat = &mlkem768_keygen_kats[0]; /* tc_id 26 */
    int fails = 0;

    fails += test_parameter_sizes_for(WC_ML_KEM_768, "ML-KEM-768",
                                      WC_ML_KEM_768_PUBLIC_KEY_SIZE,
                                      WC_ML_KEM_768_PRIVATE_KEY_SIZE,
                                      WC_ML_KEM_768_CIPHER_TEXT_SIZE);
    fails += test_768_acvp_keygen_kats();
    fails += test_fixed_m_and_rejection(WC_ML_KEM_768, "ML-KEM-768", kat->tc_id,
                                        kat->ek, WC_ML_KEM_768_PUBLIC_KEY_SIZE,
                                        kat->dk, WC_ML_KEM_768_PRIVATE_KEY_SIZE,
                                        WC_ML_KEM_768_CIPHER_TEXT_SIZE);
    fails += test_random_roundtrip_for(WC_ML_KEM_768, "ML-KEM-768",
                                       WC_ML_KEM_768_PUBLIC_KEY_SIZE,
                                       WC_ML_KEM_768_PRIVATE_KEY_SIZE,
                                       WC_ML_KEM_768_CIPHER_TEXT_SIZE);

    printk("ML-KEM-768 test summary: %s (%d failures)\n",
           (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

/* ==================== ML-KEM-1024 Tests ==================== */

static int test_1024_full_kat(void)
{
    const mlkem1024_kat_t *kat = &mlkem1024_kat;
    int ret;

    memcpy(t_seed, kat->d, 32);
    memcpy(t_seed + 32, kat->z, 32);

    /* 1. KeyGen KAT */
    ret = wc_MlKemKey_Init(&t_key, WC_ML_KEM_1024, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKeyWithRandom(&t_key, t_seed, sizeof(t_seed));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePublicKey(&t_key, t_ek,
                                          WC_ML_KEM_1024_PUBLIC_KEY_SIZE);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePrivateKey(&t_key, t_dk,
                                           WC_ML_KEM_1024_PRIVATE_KEY_SIZE);
    }
    if (ret != 0) {
        wc_MlKemKey_Free(&t_key);
        printk("  [FAIL] ML-KEM-1024 full KAT keyGen: wolfSSL error %d\n", ret);
        return 1;
    }
    if (memcmp(t_ek, kat->ek, WC_ML_KEM_1024_PUBLIC_KEY_SIZE) != 0 ||
        memcmp(t_dk, kat->dk, WC_ML_KEM_1024_PRIVATE_KEY_SIZE) != 0) {
        wc_MlKemKey_Free(&t_key);
        printk("  [FAIL] ML-KEM-1024 full KAT keyGen: ek/dk mismatch\n");
        return 1;
    }

    /* 2. Encaps KAT */
    ret = wc_MlKemKey_EncapsulateWithRandom(&t_key, t_ct, t_ss_enc,
                                            kat->m, sizeof(kat->m));
    if (ret != 0 ||
        memcmp(t_ct, kat->ct, WC_ML_KEM_1024_CIPHER_TEXT_SIZE) != 0 ||
        memcmp(t_ss_enc, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        wc_MlKemKey_Free(&t_key);
        printk("  [FAIL] ML-KEM-1024 full KAT encaps: ret=%d ct/ss mismatch\n", ret);
        return 1;
    }

    /* 3. Decaps KAT */
    ret = wc_MlKemKey_Decapsulate(&t_key, t_ss_dec, kat->ct,
                                  WC_ML_KEM_1024_CIPHER_TEXT_SIZE);
    wc_MlKemKey_Free(&t_key);
    if (ret != 0 || memcmp(t_ss_dec, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] ML-KEM-1024 full KAT decaps: ret=%d ss mismatch\n", ret);
        return 1;
    }

    printk("  [PASS] ML-KEM-1024 full FIPS 203 KAT (keyGen + encaps + decaps)\n");
    return 0;
}

static int test_1024_overflow_vector(void)
{
    int ret;

    ret = wc_MlKemKey_Init(&t_key, WC_ML_KEM_1024, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKeyWithRandom(&t_key, mlkem1024_overflow_seed,
                                            sizeof(mlkem1024_overflow_seed));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncapsulateWithRandom(&t_key, t_ct, t_ss_enc,
                                                mlkem1024_overflow_m,
                                                sizeof(mlkem1024_overflow_m));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&t_key, t_ss_dec, t_ct,
                                      WC_ML_KEM_1024_CIPHER_TEXT_SIZE);
    }
    wc_MlKemKey_Free(&t_key);

    if (ret != 0 || memcmp(t_ss_dec, t_ss_enc, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] ML-KEM-1024 overflow_vector: ret=%d ss mismatch\n", ret);
        return 1;
    }

    printk("  [PASS] ML-KEM-1024 overflow_vector round-trip\n");
    return 0;
}

int mlkem1024_run_all_tests(void)
{
    const mlkem1024_kat_t *kat = &mlkem1024_kat;
    int fails = 0;

    fails += test_parameter_sizes_for(WC_ML_KEM_1024, "ML-KEM-1024",
                                      WC_ML_KEM_1024_PUBLIC_KEY_SIZE,
                                      WC_ML_KEM_1024_PRIVATE_KEY_SIZE,
                                      WC_ML_KEM_1024_CIPHER_TEXT_SIZE);
    fails += test_1024_full_kat();
    fails += test_fixed_m_and_rejection(WC_ML_KEM_1024, "ML-KEM-1024", kat->tc_id,
                                        kat->ek, WC_ML_KEM_1024_PUBLIC_KEY_SIZE,
                                        kat->dk, WC_ML_KEM_1024_PRIVATE_KEY_SIZE,
                                        WC_ML_KEM_1024_CIPHER_TEXT_SIZE);
    fails += test_1024_overflow_vector();
    fails += test_random_roundtrip_for(WC_ML_KEM_1024, "ML-KEM-1024",
                                       WC_ML_KEM_1024_PUBLIC_KEY_SIZE,
                                       WC_ML_KEM_1024_PRIVATE_KEY_SIZE,
                                       WC_ML_KEM_1024_CIPHER_TEXT_SIZE);

    printk("ML-KEM-1024 test summary: %s (%d failures)\n",
           (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "mlkem_xcheck.h"

static int wolfssl_mlkem_params(int level, int *key_type,
                                word32 *pk_sz, word32 *sk_sz, word32 *ct_sz,
                                const uint8_t **d, const uint8_t **z,
                                const uint8_t **ek, const uint8_t **dk)
{
    switch (level) {
    case 512:
        *key_type = WC_ML_KEM_512;
        *pk_sz = WC_ML_KEM_512_PUBLIC_KEY_SIZE;
        *sk_sz = WC_ML_KEM_512_PRIVATE_KEY_SIZE;
        *ct_sz = WC_ML_KEM_512_CIPHER_TEXT_SIZE;
        *d = mlkem512_kat.d; *z = mlkem512_kat.z;
        *ek = mlkem512_kat.ek; *dk = mlkem512_kat.dk;
        return 0;
    case 768:
        *key_type = WC_ML_KEM_768;
        *pk_sz = WC_ML_KEM_768_PUBLIC_KEY_SIZE;
        *sk_sz = WC_ML_KEM_768_PRIVATE_KEY_SIZE;
        *ct_sz = WC_ML_KEM_768_CIPHER_TEXT_SIZE;
        *d = mlkem768_keygen_kats[0].d; *z = mlkem768_keygen_kats[0].z;
        *ek = mlkem768_keygen_kats[0].ek; *dk = mlkem768_keygen_kats[0].dk;
        return 0;
    case 1024:
        *key_type = WC_ML_KEM_1024;
        *pk_sz = WC_ML_KEM_1024_PUBLIC_KEY_SIZE;
        *sk_sz = WC_ML_KEM_1024_PRIVATE_KEY_SIZE;
        *ct_sz = WC_ML_KEM_1024_CIPHER_TEXT_SIZE;
        *d = mlkem1024_kat.d; *z = mlkem1024_kat.z;
        *ek = mlkem1024_kat.ek; *dk = mlkem1024_kat.dk;
        return 0;
    default:
        return -1;
    }
}

int wolfssl_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk)
{
    int kt, ret;
    word32 pk_sz, sk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (wolfssl_mlkem_params(level, &kt, &pk_sz, &sk_sz, &ct_sz, &d, &z, &ek, &dk) != 0) {
        return -1;
    }
    memcpy(t_seed, d, 32);
    memcpy(t_seed + 32, z, 32);
    ret = wc_MlKemKey_Init(&t_key, kt, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlKemKey_MakeKeyWithRandom(&t_key, t_seed, sizeof(t_seed));
    if (ret == 0) ret = wc_MlKemKey_EncodePublicKey(&t_key, pk, pk_sz);
    if (ret == 0) ret = wc_MlKemKey_EncodePrivateKey(&t_key, sk, sk_sz);
    wc_MlKemKey_Free(&t_key);
    return ret;
}

int wolfssl_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32])
{
    int kt, ret;
    word32 pk_sz, sk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (wolfssl_mlkem_params(level, &kt, &pk_sz, &sk_sz, &ct_sz, &d, &z, &ek, &dk) != 0) {
        return -1;
    }
    ret = wc_MlKemKey_Init(&t_key, kt, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlKemKey_DecodePublicKey(&t_key, ek, pk_sz);
    if (ret == 0) {
        ret = wc_MlKemKey_EncapsulateWithRandom(&t_key, ct, ss,
                                                test_fixed_m, sizeof(test_fixed_m));
    }
    wc_MlKemKey_Free(&t_key);
    *ct_len = (ret == 0) ? (size_t)ct_sz : 0;
    return ret;
}

int wolfssl_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32])
{
    int kt, ret;
    word32 pk_sz, sk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (wolfssl_mlkem_params(level, &kt, &pk_sz, &sk_sz, &ct_sz, &d, &z, &ek, &dk) != 0 ||
        ct_len != (size_t)ct_sz) {
        return -1;
    }
    ret = wc_MlKemKey_Init(&t_key, kt, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlKemKey_DecodePrivateKey(&t_key, dk, sk_sz);
    if (ret == 0) ret = wc_MlKemKey_Decapsulate(&t_key, ss, ct, ct_sz);
    wc_MlKemKey_Free(&t_key);
    return ret;
}

int wolfssl_mlkem_xc_kat_info(int level, int *tc_id,
                              const uint8_t **ek, size_t *pk_sz,
                              const uint8_t **dk, size_t *sk_sz,
                              size_t *ct_sz)
{
    int kt;
    word32 pk_w, sk_w, ct_w;
    const uint8_t *d, *z;

    if (wolfssl_mlkem_params(level, &kt, &pk_w, &sk_w, &ct_w, &d, &z, ek, dk) != 0) {
        return -1;
    }
    *tc_id = (level == 768) ? mlkem768_keygen_kats[0].tc_id
           : (level == 512) ? mlkem512_kat.tc_id : mlkem1024_kat.tc_id;
    *pk_sz = pk_w;
    *sk_sz = sk_w;
    *ct_sz = ct_w;
    return 0;
}
