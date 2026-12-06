/*
 * wolfSSL 5.9.4 ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 (FIPS 203) correctness
 * tests, DWT cycle measurement harness, and cross-library check adapters.
 *
 * Follows the exact methodology from:
 * "ML-KEM-768 on Three Microcontrollers — Setup and Results"
 *   - KAT Vectors : FIPS 203 ML-KEM-512/1024 KATs & 25 NIST ACVP ML-KEM-768 KATs
 *   - Encaps m    : Fixed 32-byte 0x00..0x1F
 *   - Rejection   : Ciphertext with 1 bit flipped (ct[0] ^= 0x01)
 *   - Counter     : Zephyr timing API on Arm 32-bit DWT cycle counter
 *   - Windows     : IRQ-locked single library call, split into init / prep / op
 *   - Repetitions : 3 cold + 20 warm runs per operation, every run checked
 */

#include "wolfssl_mlkem_bench.h"
#include "xcheck/mlkem_xcheck.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/random.h>

#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>
#endif

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include "KATs/kat_mlkem512.h"
#include "KATs/kat_mlkem768.h"
#include "KATs/kat_mlkem1024.h"

#define CYC_COLD_RUNS 3
#define CYC_WARM_RUNS 20

typedef struct {
    int            key_type;
    const char    *label;
    int            tc_id;
    word32         pk_sz;
    word32         sk_sz;
    word32         ct_sz;
    const uint8_t *d;
    const uint8_t *z;
    const uint8_t *ek;
    const uint8_t *dk;
} mlkem_profile_t;

typedef struct {
    const char *name;
    int         warm_n;
    int         fails;
    uint32_t    cold0_op;
    uint32_t    init_med;
    uint32_t    prep_med;
    uint32_t    op_min;
    uint32_t    op_med;
    uint32_t    op_max;
    uint64_t    med_us;
} op_stats_t;

/* Fixed 32-byte encapsulation input m = 0x00..0x1F. */
static const uint8_t wkem_fixed_m[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

#include "bench_scratch.h"

/* Shared static scratch arena keeps keys/ciphertexts off the stack and deduplicated across harnesses. */
static const mlkem_profile_t *cur_prof;
typedef struct {
    MlKemKey f_kem_key;
    WC_RNG   f_kem_rng;
    uint8_t  f_seed[64];
    uint8_t  f_ek[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE];
    uint8_t  f_dk[WC_ML_KEM_MAX_PRIVATE_KEY_SIZE];
    uint8_t  f_ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
    uint8_t  f_ct_bad[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
    uint8_t  f_ss_enc[WC_ML_KEM_SS_SZ];
    uint8_t  f_ss_dec[WC_ML_KEM_SS_SZ];
    uint8_t  f_ss_rej1[WC_ML_KEM_SS_SZ];
    uint8_t  f_ss_rej2[WC_ML_KEM_SS_SZ];
} wkem_ws_t;
BUILD_ASSERT(sizeof(wkem_ws_t) <= BENCH_SCRATCH_BYTES, "wkem_ws_t exceeds BENCH_SCRATCH_BYTES");

#define wkem_ws   (*(wkem_ws_t *)g_bench_scratch)
#define w_kem_key (wkem_ws.f_kem_key)
#define w_kem_rng (wkem_ws.f_kem_rng)
#define w_seed    (wkem_ws.f_seed)
#define w_ek      (wkem_ws.f_ek)
#define w_dk      (wkem_ws.f_dk)
#define w_ct      (wkem_ws.f_ct)
#define w_ct_bad  (wkem_ws.f_ct_bad)
#define w_ss_enc  (wkem_ws.f_ss_enc)
#define w_ss_dec  (wkem_ws.f_ss_dec)
#define w_ss_rej1 (wkem_ws.f_ss_rej1)
#define w_ss_rej2 (wkem_ws.f_ss_rej2)

static uint32_t w_init[CYC_WARM_RUNS];
static uint32_t w_prep[CYC_WARM_RUNS];
static uint32_t w_op[CYC_WARM_RUNS];

/* ==================== Correctness Tests ==================== */

static int test_parameter_sizes_for(int key_type, const char *label,
                                    word32 exp_pk, word32 exp_sk, word32 exp_ct)
{
    word32 pk_sz = 0, sk_sz = 0, ct_sz = 0, ss_sz = 0;
    int ret;

    ret = wc_MlKemKey_Init(&w_kem_key, key_type, NULL, INVALID_DEVID);
    if (ret != 0) {
        printk("  [FAIL] %s param_sizes: Init returned %d\n", label, ret);
        return 1;
    }

    ret = wc_MlKemKey_PublicKeySize(&w_kem_key, &pk_sz);
    if (ret == 0) {
        ret = wc_MlKemKey_PrivateKeySize(&w_kem_key, &sk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_CipherTextSize(&w_kem_key, &ct_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_SharedSecretSize(&w_kem_key, &ss_sz);
    }
    wc_MlKemKey_Free(&w_kem_key);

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

    ret = wc_InitRng(&w_kem_rng);
    if (ret != 0) {
        printk("  [FAIL] %s random_roundtrip: wc_InitRng returned %d\n", label, ret);
        return 1;
    }

    /* Generate fresh keypair using hardware TRNG -> Hash_DRBG */
    ret = wc_MlKemKey_Init(&w_kem_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKey(&w_kem_key, &w_kem_rng);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePublicKey(&w_kem_key, w_ek, pk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePrivateKey(&w_kem_key, w_dk, sk_sz);
    }
    wc_MlKemKey_Free(&w_kem_key);

    /* Encapsulate to encoded ek with random message */
    if (ret == 0) {
        ret = wc_MlKemKey_Init(&w_kem_key, key_type, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_MlKemKey_DecodePublicKey(&w_kem_key, w_ek, pk_sz);
        }
        if (ret == 0) {
            ret = wc_MlKemKey_Encapsulate(&w_kem_key, w_ct, w_ss_enc, &w_kem_rng);
        }
        wc_MlKemKey_Free(&w_kem_key);
    }

    /* Decapsulate with encoded dk */
    if (ret == 0) {
        ret = wc_MlKemKey_Init(&w_kem_key, key_type, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_MlKemKey_DecodePrivateKey(&w_kem_key, w_dk, sk_sz);
        }
        if (ret == 0) {
            ret = wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_dec, w_ct, ct_sz);
        }
        wc_MlKemKey_Free(&w_kem_key);
    }

    wc_FreeRng(&w_kem_rng);

    if (ret != 0) {
        printk("  [FAIL] %s random_roundtrip: wolfSSL error %d\n", label, ret);
        return 1;
    }
    if (memcmp(w_ss_dec, w_ss_enc, WC_ML_KEM_SS_SZ) != 0) {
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
    ret = wc_MlKemKey_Init(&w_kem_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePublicKey(&w_kem_key, ek, pk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncapsulateWithRandom(&w_kem_key, w_ct, w_ss_enc,
                                                wkem_fixed_m, sizeof(wkem_fixed_m));
    }
    wc_MlKemKey_Free(&w_kem_key);
    if (ret != 0) {
        printk("  [FAIL] %s kat_encaps (tc_id=%d): error %d\n", label, tc_id, ret);
        return 1;
    }

    /* 2. Decapsulate valid ciphertext using KAT dk */
    ret = wc_MlKemKey_Init(&w_kem_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePrivateKey(&w_kem_key, dk, sk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_dec, w_ct, ct_sz);
    }
    wc_MlKemKey_Free(&w_kem_key);
    if (ret != 0 || memcmp(w_ss_dec, w_ss_enc, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] %s kat_decaps (tc_id=%d): ret=%d shared secret mismatch\n",
               label, tc_id, ret);
        return 1;
    }
    printk("  [PASS] %s kat_encaps_decaps (tc_id=%d, fixed m=0x00..0x1F)\n",
           label, tc_id);

    /* 3. Implicit rejection: flip 1 bit (ct[0] ^= 0x01) */
    memcpy(w_ct_bad, w_ct, ct_sz);
    w_ct_bad[0] ^= 0x01;

    ret = wc_MlKemKey_Init(&w_kem_key, key_type, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePrivateKey(&w_kem_key, dk, sk_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_rej1, w_ct_bad, ct_sz);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_rej2, w_ct_bad, ct_sz);
    }
    wc_MlKemKey_Free(&w_kem_key);

    if (ret != 0) {
        printk("  [FAIL] %s implicit_rejection: decaps error %d\n", label, ret);
        return 1;
    }
    if (memcmp(w_ss_rej1, w_ss_enc, WC_ML_KEM_SS_SZ) == 0) {
        printk("  [FAIL] %s implicit_rejection: corrupted ct produced valid secret\n", label);
        return 1;
    }
    if (memcmp(w_ss_rej1, w_ss_rej2, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] %s implicit_rejection: rejection secret not deterministic\n", label);
        return 1;
    }

    printk("  [PASS] %s implicit_rejection (ct[0] ^= 0x01)\n", label);
    return 0;
}

/* ---------- ML-KEM-512 Tests ---------- */

static int test_512_full_kat(void)
{
    const mlkem512_kat_t *kat = &mlkem512_kat;
    int ret;

    memcpy(w_seed, kat->d, 32);
    memcpy(w_seed + 32, kat->z, 32);

    ret = wc_MlKemKey_Init(&w_kem_key, WC_ML_KEM_512, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKeyWithRandom(&w_kem_key, w_seed, sizeof(w_seed));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePublicKey(&w_kem_key, w_ek,
                                          WC_ML_KEM_512_PUBLIC_KEY_SIZE);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePrivateKey(&w_kem_key, w_dk,
                                           WC_ML_KEM_512_PRIVATE_KEY_SIZE);
    }
    if (ret != 0) {
        wc_MlKemKey_Free(&w_kem_key);
        printk("  [FAIL] ML-KEM-512 full KAT keyGen: wolfSSL error %d\n", ret);
        return 1;
    }
    if (memcmp(w_ek, kat->ek, WC_ML_KEM_512_PUBLIC_KEY_SIZE) != 0 ||
        memcmp(w_dk, kat->dk, WC_ML_KEM_512_PRIVATE_KEY_SIZE) != 0) {
        wc_MlKemKey_Free(&w_kem_key);
        printk("  [FAIL] ML-KEM-512 full KAT keyGen: ek/dk mismatch\n");
        return 1;
    }

    ret = wc_MlKemKey_EncapsulateWithRandom(&w_kem_key, w_ct, w_ss_enc,
                                            kat->m, sizeof(kat->m));
    if (ret != 0 ||
        memcmp(w_ct, kat->ct, WC_ML_KEM_512_CIPHER_TEXT_SIZE) != 0 ||
        memcmp(w_ss_enc, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        wc_MlKemKey_Free(&w_kem_key);
        printk("  [FAIL] ML-KEM-512 full KAT encaps: ret=%d ct/ss mismatch\n", ret);
        return 1;
    }

    ret = wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_dec, kat->ct,
                                  WC_ML_KEM_512_CIPHER_TEXT_SIZE);
    wc_MlKemKey_Free(&w_kem_key);
    if (ret != 0 || memcmp(w_ss_dec, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] ML-KEM-512 full KAT decaps: ret=%d ss mismatch\n", ret);
        return 1;
    }

    printk("  [PASS] ML-KEM-512 full FIPS 203 KAT (keyGen + encaps + decaps)\n");
    return 0;
}

int wolfssl_mlkem512_run_all_tests(void)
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

/* ---------- ML-KEM-768 Tests ---------- */

static int test_768_acvp_keygen_kats(void)
{
    int fails = 0;
    unsigned int total = (unsigned int)MLKEM768_KEYGEN_KAT_COUNT;

    for (unsigned int i = 0; i < total; i++) {
        const mlkem768_keygen_kat_t *kat = &mlkem768_keygen_kats[i];
        int ret;

        memcpy(w_seed, kat->d, 32);
        memcpy(w_seed + 32, kat->z, 32);

        ret = wc_MlKemKey_Init(&w_kem_key, WC_ML_KEM_768, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_MlKemKey_MakeKeyWithRandom(&w_kem_key, w_seed, sizeof(w_seed));
        }
        if (ret == 0) {
            ret = wc_MlKemKey_EncodePublicKey(&w_kem_key, w_ek,
                                              WC_ML_KEM_768_PUBLIC_KEY_SIZE);
        }
        if (ret == 0) {
            ret = wc_MlKemKey_EncodePrivateKey(&w_kem_key, w_dk,
                                               WC_ML_KEM_768_PRIVATE_KEY_SIZE);
        }
        wc_MlKemKey_Free(&w_kem_key);

        if (ret != 0) {
            printk("  [FAIL] ML-KEM-768 ACVP keyGen tc_id=%d: wolfSSL error %d\n",
                   kat->tc_id, ret);
            fails++;
            continue;
        }
        if (memcmp(w_ek, kat->ek, WC_ML_KEM_768_PUBLIC_KEY_SIZE) != 0) {
            printk("  [FAIL] ML-KEM-768 ACVP keyGen tc_id=%d: ek mismatch\n", kat->tc_id);
            fails++;
            continue;
        }
        if (memcmp(w_dk, kat->dk, WC_ML_KEM_768_PRIVATE_KEY_SIZE) != 0) {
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

int wolfssl_mlkem768_run_all_tests(void)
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

/* ---------- ML-KEM-1024 Tests ---------- */

static int test_1024_full_kat(void)
{
    const mlkem1024_kat_t *kat = &mlkem1024_kat;
    int ret;

    memcpy(w_seed, kat->d, 32);
    memcpy(w_seed + 32, kat->z, 32);

    ret = wc_MlKemKey_Init(&w_kem_key, WC_ML_KEM_1024, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKeyWithRandom(&w_kem_key, w_seed, sizeof(w_seed));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePublicKey(&w_kem_key, w_ek,
                                          WC_ML_KEM_1024_PUBLIC_KEY_SIZE);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePrivateKey(&w_kem_key, w_dk,
                                           WC_ML_KEM_1024_PRIVATE_KEY_SIZE);
    }
    if (ret != 0) {
        wc_MlKemKey_Free(&w_kem_key);
        printk("  [FAIL] ML-KEM-1024 full KAT keyGen: wolfSSL error %d\n", ret);
        return 1;
    }
    if (memcmp(w_ek, kat->ek, WC_ML_KEM_1024_PUBLIC_KEY_SIZE) != 0 ||
        memcmp(w_dk, kat->dk, WC_ML_KEM_1024_PRIVATE_KEY_SIZE) != 0) {
        wc_MlKemKey_Free(&w_kem_key);
        printk("  [FAIL] ML-KEM-1024 full KAT keyGen: ek/dk mismatch\n");
        return 1;
    }

    ret = wc_MlKemKey_EncapsulateWithRandom(&w_kem_key, w_ct, w_ss_enc,
                                            kat->m, sizeof(kat->m));
    if (ret != 0 ||
        memcmp(w_ct, kat->ct, WC_ML_KEM_1024_CIPHER_TEXT_SIZE) != 0 ||
        memcmp(w_ss_enc, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        wc_MlKemKey_Free(&w_kem_key);
        printk("  [FAIL] ML-KEM-1024 full KAT encaps: ret=%d ct/ss mismatch\n", ret);
        return 1;
    }

    ret = wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_dec, kat->ct,
                                  WC_ML_KEM_1024_CIPHER_TEXT_SIZE);
    wc_MlKemKey_Free(&w_kem_key);
    if (ret != 0 || memcmp(w_ss_dec, kat->ss, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] ML-KEM-1024 full KAT decaps: ret=%d ss mismatch\n", ret);
        return 1;
    }

    printk("  [PASS] ML-KEM-1024 full FIPS 203 KAT (keyGen + encaps + decaps)\n");
    return 0;
}

static int test_1024_overflow_vector(void)
{
    int ret;

    ret = wc_MlKemKey_Init(&w_kem_key, WC_ML_KEM_1024, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlKemKey_MakeKeyWithRandom(&w_kem_key, mlkem1024_overflow_seed,
                                            sizeof(mlkem1024_overflow_seed));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_EncapsulateWithRandom(&w_kem_key, w_ct, w_ss_enc,
                                                mlkem1024_overflow_m,
                                                sizeof(mlkem1024_overflow_m));
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_dec, w_ct,
                                      WC_ML_KEM_1024_CIPHER_TEXT_SIZE);
    }
    wc_MlKemKey_Free(&w_kem_key);

    if (ret != 0 || memcmp(w_ss_dec, w_ss_enc, WC_ML_KEM_SS_SZ) != 0) {
        printk("  [FAIL] ML-KEM-1024 overflow_vector: ret=%d ss mismatch\n", ret);
        return 1;
    }

    printk("  [PASS] ML-KEM-1024 overflow_vector round-trip\n");
    return 0;
}

int wolfssl_mlkem1024_run_all_tests(void)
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

/* ==================== DWT Cycle Benchmark ==================== */

static int call_init(void)
{
    return wc_MlKemKey_Init(&w_kem_key, cur_prof->key_type, NULL, INVALID_DEVID);
}

static int call_prep_encaps(void)
{
    return wc_MlKemKey_DecodePublicKey(&w_kem_key, cur_prof->ek, cur_prof->pk_sz);
}

static int call_prep_decaps(void)
{
    return wc_MlKemKey_DecodePrivateKey(&w_kem_key, cur_prof->dk, cur_prof->sk_sz);
}

static int call_keygen(void)
{
    return wc_MlKemKey_MakeKeyWithRandom(&w_kem_key, w_seed, sizeof(w_seed));
}

static int call_encaps(void)
{
    return wc_MlKemKey_EncapsulateWithRandom(&w_kem_key, w_ct, w_ss_enc,
                                             wkem_fixed_m, sizeof(wkem_fixed_m));
}

static int call_decaps(void)
{
    return wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_dec, w_ct, cur_prof->ct_sz);
}

static int call_decaps_rej(void)
{
    return wc_MlKemKey_Decapsulate(&w_kem_key, w_ss_dec, w_ct_bad, cur_prof->ct_sz);
}

static int verify_keygen(void)
{
    int ret = wc_MlKemKey_EncodePublicKey(&w_kem_key, w_ek, cur_prof->pk_sz);
    if (ret == 0) {
        ret = wc_MlKemKey_EncodePrivateKey(&w_kem_key, w_dk, cur_prof->sk_sz);
    }
    if (ret != 0) {
        return ret;
    }
    if (memcmp(w_ek, cur_prof->ek, cur_prof->pk_sz) != 0) {
        return -1;
    }
    if (memcmp(w_dk, cur_prof->dk, cur_prof->sk_sz) != 0) {
        return -2;
    }
    return 0;
}

static int verify_decaps(void)
{
    return (memcmp(w_ss_dec, w_ss_enc, WC_ML_KEM_SS_SZ) == 0) ? 0 : -3;
}

static int verify_decaps_rej(void)
{
    return (memcmp(w_ss_dec, w_ss_enc, WC_ML_KEM_SS_SZ) != 0) ? 0 : -4;
}

static uint32_t measure_window(int (*fn)(void), int *ret)
{
    timing_t t0, t1;
    unsigned int lock = irq_lock();

    t0 = timing_counter_get();
    *ret = fn();
    t1 = timing_counter_get();

    irq_unlock(lock);
    return (uint32_t)timing_cycles_get(&t0, &t1);
}

static void sort_u32(uint32_t *a, int n)
{
    for (int i = 1; i < n; i++) {
        uint32_t x = a[i];
        int j = i - 1;

        while (j >= 0 && a[j] > x) {
            a[j + 1] = a[j];
            j--;
        }
        a[j + 1] = x;
    }
}

static int benchmark_op(uint32_t round, const char *name, int (*prep)(void),
                        int (*op)(void), int (*check)(void), op_stats_t *out)
{
    int fails = 0;
    int n = 0;

    memset(out, 0, sizeof(*out));
    out->name = name;

    for (int i = 0; i < CYC_COLD_RUNS + CYC_WARM_RUNS; i++) {
        uint32_t c_init = 0, c_prep = 0, c_op = 0;
        int ret;

        c_init = measure_window(call_init, &ret);
        if (ret == 0 && prep != NULL) {
            c_prep = measure_window(prep, &ret);
        }
        if (ret == 0) {
            c_op = measure_window(op, &ret);
        }
        if (ret == 0 && check != NULL) {
            ret = check();
        }
        wc_MlKemKey_Free(&w_kem_key);

        printk("csv,%u,%s,%d,%s,%u,%u,%u,%s\n", round, name, i,
               (i < CYC_COLD_RUNS) ? "cold" : "warm", c_init, c_prep, c_op,
               (ret == 0) ? "ok" : "FAIL");

        if (ret != 0) {
            printk("  error %d\n", ret);
            fails++;
            continue;
        }
        if (i == 0) {
            out->cold0_op = c_op;
        }
        if (i >= CYC_COLD_RUNS) {
            w_init[n] = c_init;
            w_prep[n] = c_prep;
            w_op[n] = c_op;
            n++;
        }
    }

    out->warm_n = n;
    out->fails = fails;

    if (n > 0) {
        sort_u32(w_init, n);
        sort_u32(w_prep, n);
        sort_u32(w_op, n);

        out->init_med = w_init[n / 2];
        out->prep_med = w_prep[n / 2];
        out->op_min   = w_op[0];
        out->op_med   = w_op[n / 2];
        out->op_max   = w_op[n - 1];
        out->med_us   = timing_cycles_to_ns(out->op_med) / 1000;

        printk("sum,%u,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
               round, name, n, fails, out->op_min, out->op_med, out->op_max,
               (unsigned long long)out->med_us);
    }

    return fails;
}

static void print_characterization_report(const char *label, uint32_t mhz,
                                          const op_stats_t *st, int count)
{
    printk("\n--- %s Characterization Summary (clock=%u MHz, warm n=%d) ---\n",
           label, mhz, CYC_WARM_RUNS);

    for (int i = 0; i < count; i++) {
        uint32_t range = st[i].op_max - st[i].op_min;
        uint32_t ms_int = (uint32_t)(st[i].med_us / 1000);
        uint32_t ms_frac = (uint32_t)((st[i].med_us % 1000) / 10);
        int32_t cold_delta = (int32_t)st[i].cold0_op - (int32_t)st[i].op_med;
        uint32_t prep_pct =
            (st[i].op_med > 0)
                ? (uint32_t)(((uint64_t)st[i].prep_med * 100) / st[i].op_med)
                : 0;

        printk("  %-10s med=%u cyc (%u.%02u ms) | range=%u | cold0_delta=%d | "
               "init=%u | prep=%u (%u%%)\n",
               st[i].name, st[i].op_med, ms_int, ms_frac, range, cold_delta,
               st[i].init_med, st[i].prep_med, prep_pct);
    }

    if (st[0].op_med > 0 && st[2].op_med > 0) {
        uint32_t ratio_x100 =
            (uint32_t)(((uint64_t)st[2].op_med * 100) / st[0].op_med);
        printk("  decaps/keygen ratio: %u.%02ux\n", ratio_x100 / 100,
               ratio_x100 % 100);
    }

    if (st[2].op_med > 0 && st[3].op_med > 0) {
        int32_t rej_delta = (int32_t)st[3].op_med - (int32_t)st[2].op_med;
        printk("  decaps_rej - decaps median delta: %d cycles\n", rej_delta);
    }
}

static void configure_board_clock(void)
{
#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#if defined(NRF5340_USE_64MHZ)
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_2);
#else
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_1);
#endif
    SystemCoreClockUpdate();
#endif
}

static int run_profile_benchmark(const mlkem_profile_t *prof)
{
    op_stats_t stats[4];
    uint32_t round = 0;
    uint32_t mhz;
    int fails = 0;

    cur_prof = prof;
    configure_board_clock();

    timing_init();
    timing_start();
    mhz = timing_freq_get_mhz();

    memcpy(w_seed, prof->d, 32);
    memcpy(w_seed + 32, prof->z, 32);

    printk("\n[%s] round %u, KAT tc_id=%d, counter %u MHz\n", prof->label, round,
           prof->tc_id, mhz);
    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    fails += benchmark_op(round, "keygen", NULL, call_keygen, verify_keygen,
                          &stats[0]);
    fails += benchmark_op(round, "encaps", call_prep_encaps, call_encaps, NULL,
                          &stats[1]);
    fails += benchmark_op(round, "decaps", call_prep_decaps, call_decaps,
                          verify_decaps, &stats[2]);

    memcpy(w_ct_bad, w_ct, prof->ct_sz);
    w_ct_bad[0] ^= 0x01;
    fails += benchmark_op(round, "decaps_rej", call_prep_decaps, call_decaps_rej,
                          verify_decaps_rej, &stats[3]);

    printk("round %u fails=%d\n", round, fails);
    print_characterization_report(prof->label, mhz, stats, 4);

    return fails;
}

int wolfssl_mlkem512_measure_cycles(void)
{
    static const mlkem_profile_t prof_512 = {
        .key_type = WC_ML_KEM_512,
        .label    = "ML-KEM-512",
        .tc_id    = 1,
        .pk_sz    = WC_ML_KEM_512_PUBLIC_KEY_SIZE,
        .sk_sz    = WC_ML_KEM_512_PRIVATE_KEY_SIZE,
        .ct_sz    = WC_ML_KEM_512_CIPHER_TEXT_SIZE,
        .d        = mlkem512_kat.d,
        .z        = mlkem512_kat.z,
        .ek       = mlkem512_kat.ek,
        .dk       = mlkem512_kat.dk,
    };

    return run_profile_benchmark(&prof_512);
}

int wolfssl_mlkem768_measure_cycles(void)
{
    static const mlkem_profile_t prof_768 = {
        .key_type = WC_ML_KEM_768,
        .label    = "ML-KEM-768",
        .tc_id    = 26,
        .pk_sz    = WC_ML_KEM_768_PUBLIC_KEY_SIZE,
        .sk_sz    = WC_ML_KEM_768_PRIVATE_KEY_SIZE,
        .ct_sz    = WC_ML_KEM_768_CIPHER_TEXT_SIZE,
        .d        = mlkem768_keygen_kats[0].d,
        .z        = mlkem768_keygen_kats[0].z,
        .ek       = mlkem768_keygen_kats[0].ek,
        .dk       = mlkem768_keygen_kats[0].dk,
    };

    return run_profile_benchmark(&prof_768);
}

int wolfssl_mlkem1024_measure_cycles(void)
{
    static const mlkem_profile_t prof_1024 = {
        .key_type = WC_ML_KEM_1024,
        .label    = "ML-KEM-1024",
        .tc_id    = 1,
        .pk_sz    = WC_ML_KEM_1024_PUBLIC_KEY_SIZE,
        .sk_sz    = WC_ML_KEM_1024_PRIVATE_KEY_SIZE,
        .ct_sz    = WC_ML_KEM_1024_CIPHER_TEXT_SIZE,
        .d        = mlkem1024_kat.d,
        .z        = mlkem1024_kat.z,
        .ek       = mlkem1024_kat.ek,
        .dk       = mlkem1024_kat.dk,
    };

    return run_profile_benchmark(&prof_1024);
}

/* ==================== Cross-Library Check Adapters ==================== */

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
    memcpy(w_seed, d, 32);
    memcpy(w_seed + 32, z, 32);
    ret = wc_MlKemKey_Init(&w_kem_key, kt, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlKemKey_MakeKeyWithRandom(&w_kem_key, w_seed, sizeof(w_seed));
    if (ret == 0) ret = wc_MlKemKey_EncodePublicKey(&w_kem_key, pk, pk_sz);
    if (ret == 0) ret = wc_MlKemKey_EncodePrivateKey(&w_kem_key, sk, sk_sz);
    wc_MlKemKey_Free(&w_kem_key);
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
    ret = wc_MlKemKey_Init(&w_kem_key, kt, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlKemKey_DecodePublicKey(&w_kem_key, ek, pk_sz);
    if (ret == 0) {
        ret = wc_MlKemKey_EncapsulateWithRandom(&w_kem_key, ct, ss,
                                                wkem_fixed_m, sizeof(wkem_fixed_m));
    }
    wc_MlKemKey_Free(&w_kem_key);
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
    ret = wc_MlKemKey_Init(&w_kem_key, kt, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlKemKey_DecodePrivateKey(&w_kem_key, dk, sk_sz);
    if (ret == 0) ret = wc_MlKemKey_Decapsulate(&w_kem_key, ss, ct, ct_sz);
    wc_MlKemKey_Free(&w_kem_key);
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
