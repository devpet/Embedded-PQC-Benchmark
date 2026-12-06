/*
 * OpenSSL 3.5 ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 correctness tests and
 * DWT cycle measurement harness for Zephyr.
 *
 * Uses the exact same KAT vectors, fixed m = 0x00..0x1F, 1-bit rejection flip
 * (ct[0] ^= 0x01), 3 cold + 20 warm IRQ-locked DWT windows, and csv/sum format
 * as the wolfSSL harness for an apples-to-apples comparison on identical silicon.
 *
 * Note: OpenSSL 3.5 pre-computes and caches the k x k matrix A during key
 * parsing (prep_cyc), whereas plain wolfSSL re-expands A inside encaps/decaps.
 */

#include "openssl_mlkem_bench.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>
#endif

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include <crypto/ml_kem.h>

#include "KATs/kat_mlkem512.h"
#include "KATs/kat_mlkem768.h"
#include "KATs/kat_mlkem1024.h"

#define OSSL_COLD_RUNS 3
#define OSSL_WARM_RUNS 20

#define OSSL_MAX_PK_SZ 1568
#define OSSL_MAX_SK_SZ 3168
#define OSSL_MAX_CT_SZ 1568
#define OSSL_SS_SZ     ML_KEM_SHARED_SECRET_BYTES

typedef struct {
    int            evp_type;
    const char    *label;
    int            tc_id;
    size_t         pk_sz;
    size_t         sk_sz;
    size_t         ct_sz;
    const uint8_t *d;
    const uint8_t *z;
    const uint8_t *ek;
    const uint8_t *dk;
} openssl_profile_t;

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
} openssl_op_stats_t;

static const uint8_t openssl_fixed_m[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

#include "bench_scratch.h"

/* Shared static scratch arena keeps large ML-KEM buffers off the thread stack. */
static const openssl_profile_t *o_prof;
static ML_KEM_KEY *o_key;
typedef struct {
    uint8_t f_seed[ML_KEM_SEED_BYTES];
    uint8_t f_ek[OSSL_MAX_PK_SZ];
    uint8_t f_dk[OSSL_MAX_SK_SZ];
    uint8_t f_ct[OSSL_MAX_CT_SZ];
    uint8_t f_ct_bad[OSSL_MAX_CT_SZ];
    uint8_t f_ss_enc[OSSL_SS_SZ];
    uint8_t f_ss_dec[OSSL_SS_SZ];
    uint8_t f_ss_rej1[OSSL_SS_SZ];
    uint8_t f_ss_rej2[OSSL_SS_SZ];
} okem_ws_t;
BUILD_ASSERT(sizeof(okem_ws_t) <= BENCH_SCRATCH_BYTES, "okem_ws_t exceeds BENCH_SCRATCH_BYTES");

#define okem_ws   (*(okem_ws_t *)g_bench_scratch)
#define o_seed    (okem_ws.f_seed)
#define o_ek      (okem_ws.f_ek)
#define o_dk      (okem_ws.f_dk)
#define o_ct      (okem_ws.f_ct)
#define o_ct_bad  (okem_ws.f_ct_bad)
#define o_ss_enc  (okem_ws.f_ss_enc)
#define o_ss_dec  (okem_ws.f_ss_dec)
#define o_ss_rej1 (okem_ws.f_ss_rej1)
#define o_ss_rej2 (okem_ws.f_ss_rej2)

static uint32_t ow_init[OSSL_WARM_RUNS];
static uint32_t ow_prep[OSSL_WARM_RUNS];
static uint32_t ow_op[OSSL_WARM_RUNS];

/* ==================== Correctness Tests ==================== */

static int openssl_test_param_sizes(int evp_type, const char *label,
                                 size_t exp_pk, size_t exp_sk, size_t exp_ct)
{
    const ML_KEM_VINFO *vinfo = ossl_ml_kem_get_vinfo(evp_type);

    if (vinfo == NULL ||
        vinfo->pubkey_bytes != exp_pk ||
        vinfo->prvkey_bytes != exp_sk ||
        vinfo->ctext_bytes  != exp_ct) {
        printk("  [FAIL] OpenSSL %s param_sizes\n", label);
        return 1;
    }
    printk("  [PASS] OpenSSL %s param_sizes (ek=%u, dk=%u, ct=%u, ss=%u)\n",
           label, (unsigned int)vinfo->pubkey_bytes,
           (unsigned int)vinfo->prvkey_bytes,
           (unsigned int)vinfo->ctext_bytes,
           (unsigned int)OSSL_SS_SZ);
    return 0;
}

static int openssl_test_fixed_m_and_rejection(int evp_type, const char *label,
                                           int tc_id,
                                           const uint8_t *ek, size_t pk_sz,
                                           const uint8_t *dk, size_t sk_sz,
                                           size_t ct_sz)
{
    ML_KEM_KEY *key = NULL;
    int ok = 0;

    /* 1. Encapsulate using KAT ek and fixed m = 0x00..0x1F */
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_parse_public_key(ek, pk_sz, key) == 1 &&
        ossl_ml_kem_encap_seed(o_ct, ct_sz, o_ss_enc, OSSL_SS_SZ,
                               openssl_fixed_m, sizeof(openssl_fixed_m), key) == 1) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s kat_encaps (tc_id=%d)\n", label, tc_id);
        return 1;
    }

    /* 2. Decapsulate valid ciphertext using KAT dk */
    ok = 0;
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_parse_private_key(dk, sk_sz, key) == 1 &&
        ossl_ml_kem_decap(o_ss_dec, OSSL_SS_SZ, o_ct, ct_sz, key) == 1 &&
        memcmp(o_ss_dec, o_ss_enc, OSSL_SS_SZ) == 0) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s kat_decaps (tc_id=%d)\n", label, tc_id);
        return 1;
    }
    printk("  [PASS] OpenSSL %s kat_encaps_decaps (tc_id=%d, fixed m=0x00..0x1F)\n",
           label, tc_id);

    /* 3. Implicit rejection: flip 1 bit (ct[0] ^= 0x01) */
    memcpy(o_ct_bad, o_ct, ct_sz);
    o_ct_bad[0] ^= 0x01;

    ok = 0;
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_parse_private_key(dk, sk_sz, key) == 1 &&
        ossl_ml_kem_decap(o_ss_rej1, OSSL_SS_SZ, o_ct_bad, ct_sz, key) == 1 &&
        ossl_ml_kem_decap(o_ss_rej2, OSSL_SS_SZ, o_ct_bad, ct_sz, key) == 1 &&
        memcmp(o_ss_rej1, o_ss_enc, OSSL_SS_SZ) != 0 &&
        memcmp(o_ss_rej1, o_ss_rej2, OSSL_SS_SZ) == 0) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s implicit_rejection\n", label);
        return 1;
    }

    printk("  [PASS] OpenSSL %s implicit_rejection (ct[0] ^= 0x01)\n", label);
    return 0;
}

static int openssl_test_random_roundtrip(int evp_type, const char *label,
                                      size_t pk_sz, size_t sk_sz, size_t ct_sz)
{
    ML_KEM_KEY *key = NULL;
    int ok = 0;

#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
    if (psa_crypto_init() != PSA_SUCCESS) {
        printk("  [FAIL] OpenSSL %s random_roundtrip: psa_crypto_init failed\n", label);
        return 1;
    }
#endif

    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_genkey(o_ek, pk_sz, key) == 1 &&
        ossl_ml_kem_encode_private_key(o_dk, sk_sz, key) == 1) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s random_roundtrip: genkey failed\n", label);
        return 1;
    }

    ok = 0;
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_parse_public_key(o_ek, pk_sz, key) == 1 &&
        ossl_ml_kem_encap_rand(o_ct, ct_sz, o_ss_enc, OSSL_SS_SZ, key) == 1) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s random_roundtrip: encap_rand failed\n", label);
        return 1;
    }

    ok = 0;
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_parse_private_key(o_dk, sk_sz, key) == 1 &&
        ossl_ml_kem_decap(o_ss_dec, OSSL_SS_SZ, o_ct, ct_sz, key) == 1 &&
        memcmp(o_ss_dec, o_ss_enc, OSSL_SS_SZ) == 0) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s random_roundtrip: decap mismatch\n", label);
        return 1;
    }

    printk("  [PASS] OpenSSL %s random_roundtrip (HW TRNG keygen/encaps/decaps)\n", label);
    return 0;
}

static int openssl_test_full_kat(int evp_type, const char *label,
                              const uint8_t *d, const uint8_t *z,
                              const uint8_t *ek, size_t pk_sz,
                              const uint8_t *dk, size_t sk_sz,
                              const uint8_t *m, const uint8_t *ct, size_t ct_sz,
                              const uint8_t *ss)
{
    ML_KEM_KEY *key = NULL;
    int ok = 0;

    memcpy(o_seed, d, 32);
    memcpy(o_seed + 32, z, 32);

    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_set_seed(o_seed, sizeof(o_seed), key) != NULL &&
        ossl_ml_kem_genkey(o_ek, pk_sz, key) == 1 &&
        ossl_ml_kem_encode_private_key(o_dk, sk_sz, key) == 1 &&
        memcmp(o_ek, ek, pk_sz) == 0 &&
        memcmp(o_dk, dk, sk_sz) == 0 &&
        ossl_ml_kem_encap_seed(o_ct, ct_sz, o_ss_enc, OSSL_SS_SZ,
                               m, 32, key) == 1 &&
        memcmp(o_ct, ct, ct_sz) == 0 &&
        memcmp(o_ss_enc, ss, OSSL_SS_SZ) == 0 &&
        ossl_ml_kem_decap(o_ss_dec, OSSL_SS_SZ, ct, ct_sz, key) == 1 &&
        memcmp(o_ss_dec, ss, OSSL_SS_SZ) == 0) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);

    if (!ok) {
        printk("  [FAIL] OpenSSL %s full FIPS 203 KAT\n", label);
        return 1;
    }
    printk("  [PASS] OpenSSL %s full FIPS 203 KAT (keyGen + encaps + decaps)\n", label);
    return 0;
}

int openssl_mlkem512_run_all_tests(void)
{
    const mlkem512_kat_t *kat = &mlkem512_kat;
    int fails = 0;

    fails += openssl_test_param_sizes(EVP_PKEY_ML_KEM_512, "ML-KEM-512", 800, 1632, 768);
    fails += openssl_test_full_kat(EVP_PKEY_ML_KEM_512, "ML-KEM-512",
                                kat->d, kat->z,
                                kat->ek, sizeof(kat->ek),
                                kat->dk, sizeof(kat->dk),
                                kat->m, kat->ct, sizeof(kat->ct), kat->ss);
    fails += openssl_test_fixed_m_and_rejection(EVP_PKEY_ML_KEM_512, "ML-KEM-512",
                                             kat->tc_id,
                                             kat->ek, sizeof(kat->ek),
                                             kat->dk, sizeof(kat->dk),
                                             sizeof(kat->ct));
    fails += openssl_test_random_roundtrip(EVP_PKEY_ML_KEM_512, "ML-KEM-512",
                                        800, 1632, 768);

    printk("OpenSSL 3.5 ML-KEM-512 test summary: %s (%d failures)\n",
           (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

int openssl_mlkem768_run_all_tests(void)
{
    const mlkem768_keygen_kat_t *kat0 = &mlkem768_keygen_kats[0];
    unsigned int total = (unsigned int)MLKEM768_KEYGEN_KAT_COUNT;
    int fails = 0;
    int kat_fails = 0;

    fails += openssl_test_param_sizes(EVP_PKEY_ML_KEM_768, "ML-KEM-768", 1184, 2400, 1088);

    for (unsigned int i = 0; i < total; i++) {
        const mlkem768_keygen_kat_t *kat = &mlkem768_keygen_kats[i];
        ML_KEM_KEY *key = ossl_ml_kem_key_new(NULL, NULL, EVP_PKEY_ML_KEM_768);
        int ok = 0;

        memcpy(o_seed, kat->d, 32);
        memcpy(o_seed + 32, kat->z, 32);

        if (key != NULL &&
            ossl_ml_kem_set_seed(o_seed, sizeof(o_seed), key) != NULL &&
            ossl_ml_kem_genkey(o_ek, 1184, key) == 1 &&
            ossl_ml_kem_encode_private_key(o_dk, 2400, key) == 1 &&
            memcmp(o_ek, kat->ek, 1184) == 0 &&
            memcmp(o_dk, kat->dk, 2400) == 0) {
            ok = 1;
        }
        ossl_ml_kem_key_free(key);
        if (!ok) {
            printk("  [FAIL] OpenSSL ML-KEM-768 ACVP keyGen tc_id=%d\n", kat->tc_id);
            kat_fails++;
        }
    }
    if (kat_fails == 0) {
        printk("  [PASS] OpenSSL ML-KEM-768 ACVP keyGen KATs (%u/%u vectors, tc_id %d..%d)\n",
               total, total,
               mlkem768_keygen_kats[0].tc_id,
               mlkem768_keygen_kats[total - 1].tc_id);
    }
    fails += kat_fails;

    fails += openssl_test_fixed_m_and_rejection(EVP_PKEY_ML_KEM_768, "ML-KEM-768",
                                             kat0->tc_id,
                                             kat0->ek, 1184,
                                             kat0->dk, 2400, 1088);
    fails += openssl_test_random_roundtrip(EVP_PKEY_ML_KEM_768, "ML-KEM-768",
                                        1184, 2400, 1088);

    printk("OpenSSL 3.5 ML-KEM-768 test summary: %s (%d failures)\n",
           (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

int openssl_mlkem1024_run_all_tests(void)
{
    const mlkem1024_kat_t *kat = &mlkem1024_kat;
    ML_KEM_KEY *key = NULL;
    int fails = 0;
    int ok = 0;

    fails += openssl_test_param_sizes(EVP_PKEY_ML_KEM_1024, "ML-KEM-1024", 1568, 3168, 1568);
    fails += openssl_test_full_kat(EVP_PKEY_ML_KEM_1024, "ML-KEM-1024",
                                kat->d, kat->z,
                                kat->ek, sizeof(kat->ek),
                                kat->dk, sizeof(kat->dk),
                                kat->m, kat->ct, sizeof(kat->ct), kat->ss);
    fails += openssl_test_fixed_m_and_rejection(EVP_PKEY_ML_KEM_1024, "ML-KEM-1024",
                                             kat->tc_id,
                                             kat->ek, sizeof(kat->ek),
                                             kat->dk, sizeof(kat->dk),
                                             sizeof(kat->ct));

    /* Overflow edge-case vector */
    key = ossl_ml_kem_key_new(NULL, NULL, EVP_PKEY_ML_KEM_1024);
    if (key != NULL &&
        ossl_ml_kem_set_seed(mlkem1024_overflow_seed,
                             sizeof(mlkem1024_overflow_seed), key) != NULL &&
        ossl_ml_kem_genkey(NULL, 0, key) == 1 &&
        ossl_ml_kem_encap_seed(o_ct, 1568, o_ss_enc, OSSL_SS_SZ,
                               mlkem1024_overflow_m,
                               sizeof(mlkem1024_overflow_m), key) == 1 &&
        ossl_ml_kem_decap(o_ss_dec, OSSL_SS_SZ, o_ct, 1568, key) == 1 &&
        memcmp(o_ss_dec, o_ss_enc, OSSL_SS_SZ) == 0) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL ML-KEM-1024 overflow_vector\n");
        fails++;
    } else {
        printk("  [PASS] OpenSSL ML-KEM-1024 overflow_vector round-trip\n");
    }

    fails += openssl_test_random_roundtrip(EVP_PKEY_ML_KEM_1024, "ML-KEM-1024",
                                        1568, 3168, 1568);

    printk("OpenSSL 3.5 ML-KEM-1024 test summary: %s (%d failures)\n",
           (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

/* ==================== DWT Cycle Benchmark ==================== */

static int openssl_call_init(void)
{
    o_key = ossl_ml_kem_key_new(NULL, NULL, o_prof->evp_type);
    return (o_key != NULL) ? 0 : -1;
}

static int openssl_call_prep_keygen(void)
{
    return (ossl_ml_kem_set_seed(o_seed, sizeof(o_seed), o_key) != NULL) ? 0 : -1;
}

static int openssl_call_prep_encaps(void)
{
    return (ossl_ml_kem_parse_public_key(o_prof->ek, o_prof->pk_sz, o_key) == 1) ? 0 : -1;
}

static int openssl_call_prep_decaps(void)
{
    return (ossl_ml_kem_parse_private_key(o_prof->dk, o_prof->sk_sz, o_key) == 1) ? 0 : -1;
}

static int openssl_call_keygen(void)
{
    return (ossl_ml_kem_genkey(NULL, 0, o_key) == 1) ? 0 : -1;
}

static int openssl_call_encaps(void)
{
    return (ossl_ml_kem_encap_seed(o_ct, o_prof->ct_sz, o_ss_enc, OSSL_SS_SZ,
                                   openssl_fixed_m, sizeof(openssl_fixed_m), o_key) == 1) ? 0 : -1;
}

static int openssl_call_decaps(void)
{
    return (ossl_ml_kem_decap(o_ss_dec, OSSL_SS_SZ, o_ct, o_prof->ct_sz, o_key) == 1) ? 0 : -1;
}

static int openssl_call_decaps_rej(void)
{
    return (ossl_ml_kem_decap(o_ss_dec, OSSL_SS_SZ, o_ct_bad, o_prof->ct_sz, o_key) == 1) ? 0 : -1;
}

static int openssl_verify_keygen(void)
{
    if (ossl_ml_kem_encode_public_key(o_ek, o_prof->pk_sz, o_key) != 1 ||
        ossl_ml_kem_encode_private_key(o_dk, o_prof->sk_sz, o_key) != 1) {
        return -10;
    }
    if (memcmp(o_ek, o_prof->ek, o_prof->pk_sz) != 0) {
        return -1;
    }
    if (memcmp(o_dk, o_prof->dk, o_prof->sk_sz) != 0) {
        return -2;
    }
    return 0;
}

static int openssl_verify_decaps(void)
{
    return (memcmp(o_ss_dec, o_ss_enc, OSSL_SS_SZ) == 0) ? 0 : -3;
}

static int openssl_verify_decaps_rej(void)
{
    return (memcmp(o_ss_dec, o_ss_enc, OSSL_SS_SZ) != 0) ? 0 : -4;
}

static uint32_t openssl_measure_window(int (*fn)(void), int *ret)
{
    timing_t t0, t1;
    unsigned int lock = irq_lock();

    t0 = timing_counter_get();
    *ret = fn();
    t1 = timing_counter_get();

    irq_unlock(lock);
    return (uint32_t)timing_cycles_get(&t0, &t1);
}

static void openssl_sort_u32(uint32_t *a, int n)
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

static int openssl_benchmark_op(uint32_t round, const char *name,
                             int (*prep)(void), int (*op)(void),
                             int (*check)(void), openssl_op_stats_t *out)
{
    int fails = 0;
    int n = 0;

    memset(out, 0, sizeof(*out));
    out->name = name;

    for (int i = 0; i < OSSL_COLD_RUNS + OSSL_WARM_RUNS; i++) {
        uint32_t c_init = 0, c_prep = 0, c_op = 0;
        int ret;

        o_key = NULL;
        c_init = openssl_measure_window(openssl_call_init, &ret);
        if (ret == 0 && prep != NULL) {
            c_prep = openssl_measure_window(prep, &ret);
        }
        if (ret == 0) {
            c_op = openssl_measure_window(op, &ret);
        }
        if (ret == 0 && check != NULL) {
            ret = check();
        }
        ossl_ml_kem_key_free(o_key);
        o_key = NULL;

        printk("csv,%u,%s,%d,%s,%u,%u,%u,%s\n",
               round, name, i, (i < OSSL_COLD_RUNS) ? "cold" : "warm",
               c_init, c_prep, c_op, (ret == 0) ? "ok" : "FAIL");

        if (ret != 0) {
            printk("  error %d\n", ret);
            fails++;
            continue;
        }
        if (i == 0) {
            out->cold0_op = c_op;
        }
        if (i >= OSSL_COLD_RUNS) {
            ow_init[n] = c_init;
            ow_prep[n] = c_prep;
            ow_op[n]   = c_op;
            n++;
        }
    }

    out->warm_n = n;
    out->fails  = fails;

    if (n > 0) {
        openssl_sort_u32(ow_init, n);
        openssl_sort_u32(ow_prep, n);
        openssl_sort_u32(ow_op, n);

        out->init_med = ow_init[n / 2];
        out->prep_med = ow_prep[n / 2];
        out->op_min   = ow_op[0];
        out->op_med   = ow_op[n / 2];
        out->op_max   = ow_op[n - 1];
        out->med_us   = timing_cycles_to_ns(out->op_med) / 1000;

        printk("sum,%u,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
               round, name, n, fails,
               out->op_min, out->op_med, out->op_max,
               (unsigned long long)out->med_us);
    }

    return fails;
}

static void openssl_print_report(const char *label, uint32_t mhz,
                              const openssl_op_stats_t *st, int count)
{
    printk("\n--- OpenSSL 3.5 %s Summary (clock=%u MHz, warm n=%d) ---\n",
           label, mhz, OSSL_WARM_RUNS);

    for (int i = 0; i < count; i++) {
        uint32_t range = st[i].op_max - st[i].op_min;
        uint32_t ms_int = (uint32_t)(st[i].med_us / 1000);
        uint32_t ms_frac = (uint32_t)((st[i].med_us % 1000) / 10);
        int32_t cold_delta = (int32_t)st[i].cold0_op - (int32_t)st[i].op_med;
        uint32_t total = st[i].prep_med + st[i].op_med;

        printk("  %-10s op=%u (%u.%02u ms) | prep=%u | prep+op=%u | range=%u | cold0=%d | init=%u\n",
               st[i].name, st[i].op_med, ms_int, ms_frac,
               st[i].prep_med, total, range, cold_delta, st[i].init_med);
    }

    if (st[0].op_med > 0 && st[2].op_med > 0) {
        uint32_t ratio_x100 = (uint32_t)(((uint64_t)st[2].op_med * 100) / st[0].op_med);
        printk("  decaps/keygen ratio (op): %u.%02ux\n",
               ratio_x100 / 100, ratio_x100 % 100);
    }
    if (st[2].op_med > 0 && st[3].op_med > 0) {
        int32_t rej_delta = (int32_t)st[3].op_med - (int32_t)st[2].op_med;
        printk("  decaps_rej - decaps median delta: %d cycles\n", rej_delta);
    }
}

static void openssl_configure_clock(void)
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

static int openssl_run_benchmark(const openssl_profile_t *prof)
{
    openssl_op_stats_t stats[4];
    uint32_t round = 0;
    uint32_t mhz;
    int fails = 0;

    o_prof = prof;
    openssl_configure_clock();

    timing_init();
    timing_start();
    mhz = timing_freq_get_mhz();

    memcpy(o_seed, prof->d, 32);
    memcpy(o_seed + 32, prof->z, 32);

    printk("\n[OpenSSL 3.5 %s] round %u, KAT tc_id=%d, counter %u MHz\n",
           prof->label, round, prof->tc_id, mhz);
    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    fails += openssl_benchmark_op(round, "keygen", openssl_call_prep_keygen,
                               openssl_call_keygen, openssl_verify_keygen, &stats[0]);
    fails += openssl_benchmark_op(round, "encaps", openssl_call_prep_encaps,
                               openssl_call_encaps, NULL, &stats[1]);
    fails += openssl_benchmark_op(round, "decaps", openssl_call_prep_decaps,
                               openssl_call_decaps, openssl_verify_decaps, &stats[2]);

    memcpy(o_ct_bad, o_ct, prof->ct_sz);
    o_ct_bad[0] ^= 0x01;
    fails += openssl_benchmark_op(round, "decaps_rej", openssl_call_prep_decaps,
                               openssl_call_decaps_rej, openssl_verify_decaps_rej, &stats[3]);

    printk("round %u fails=%d\n", round, fails);
    openssl_print_report(prof->label, mhz, stats, 4);

    return fails;
}

int openssl_mlkem512_measure_cycles(void)
{
    static const openssl_profile_t prof_512 = {
        .evp_type = EVP_PKEY_ML_KEM_512,
        .label    = "ML-KEM-512",
        .tc_id    = 1,
        .pk_sz    = 800,
        .sk_sz    = 1632,
        .ct_sz    = 768,
        .d        = mlkem512_kat.d,
        .z        = mlkem512_kat.z,
        .ek       = mlkem512_kat.ek,
        .dk       = mlkem512_kat.dk,
    };
    return openssl_run_benchmark(&prof_512);
}

int openssl_mlkem768_measure_cycles(void)
{
    static const openssl_profile_t prof_768 = {
        .evp_type = EVP_PKEY_ML_KEM_768,
        .label    = "ML-KEM-768",
        .tc_id    = 26,
        .pk_sz    = 1184,
        .sk_sz    = 2400,
        .ct_sz    = 1088,
        .d        = mlkem768_keygen_kats[0].d,
        .z        = mlkem768_keygen_kats[0].z,
        .ek       = mlkem768_keygen_kats[0].ek,
        .dk       = mlkem768_keygen_kats[0].dk,
    };
    return openssl_run_benchmark(&prof_768);
}

int openssl_mlkem1024_measure_cycles(void)
{
    static const openssl_profile_t prof_1024 = {
        .evp_type = EVP_PKEY_ML_KEM_1024,
        .label    = "ML-KEM-1024",
        .tc_id    = 1,
        .pk_sz    = 1568,
        .sk_sz    = 3168,
        .ct_sz    = 1568,
        .d        = mlkem1024_kat.d,
        .z        = mlkem1024_kat.z,
        .ek       = mlkem1024_kat.ek,
        .dk       = mlkem1024_kat.dk,
    };
    return openssl_run_benchmark(&prof_1024);
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "xcheck/mlkem_xcheck.h"

static int openssl_mlkem_params(int level, int *evp_type,
                             size_t *pk_sz, size_t *sk_sz, size_t *ct_sz,
                             const uint8_t **d, const uint8_t **z,
                             const uint8_t **ek, const uint8_t **dk)
{
    switch (level) {
    case 512:
        *evp_type = EVP_PKEY_ML_KEM_512;
        *pk_sz = 800; *sk_sz = 1632; *ct_sz = 768;
        *d = mlkem512_kat.d; *z = mlkem512_kat.z;
        *ek = mlkem512_kat.ek; *dk = mlkem512_kat.dk;
        return 0;
    case 768:
        *evp_type = EVP_PKEY_ML_KEM_768;
        *pk_sz = 1184; *sk_sz = 2400; *ct_sz = 1088;
        *d = mlkem768_keygen_kats[0].d; *z = mlkem768_keygen_kats[0].z;
        *ek = mlkem768_keygen_kats[0].ek; *dk = mlkem768_keygen_kats[0].dk;
        return 0;
    case 1024:
        *evp_type = EVP_PKEY_ML_KEM_1024;
        *pk_sz = 1568; *sk_sz = 3168; *ct_sz = 1568;
        *d = mlkem1024_kat.d; *z = mlkem1024_kat.z;
        *ek = mlkem1024_kat.ek; *dk = mlkem1024_kat.dk;
        return 0;
    default:
        return -1;
    }
}

int openssl_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk)
{
    int evp_type, ok = 0;
    size_t pk_sz, sk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;
    uint8_t seed[64];
    ML_KEM_KEY *key;

    if (openssl_mlkem_params(level, &evp_type, &pk_sz, &sk_sz, &ct_sz, &d, &z, &ek, &dk) != 0) {
        return -1;
    }
    memcpy(seed, d, 32);
    memcpy(seed + 32, z, 32);
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_set_seed(seed, sizeof(seed), key) != NULL &&
        ossl_ml_kem_genkey(pk, pk_sz, key) == 1 &&
        ossl_ml_kem_encode_private_key(sk, sk_sz, key) == 1) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    return ok ? 0 : -1;
}

int openssl_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32])
{
    int evp_type, ok = 0;
    size_t pk_sz, sk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;
    ML_KEM_KEY *key;

    if (openssl_mlkem_params(level, &evp_type, &pk_sz, &sk_sz, &ct_sz, &d, &z, &ek, &dk) != 0) {
        return -1;
    }
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_parse_public_key(ek, pk_sz, key) == 1 &&
        ossl_ml_kem_encap_seed(ct, ct_sz, ss, OSSL_SS_SZ,
                               openssl_fixed_m, sizeof(openssl_fixed_m), key) == 1) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    *ct_len = ok ? ct_sz : 0;
    return ok ? 0 : -1;
}

int openssl_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32])
{
    int evp_type, ok = 0;
    size_t pk_sz, sk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;
    ML_KEM_KEY *key;

    if (openssl_mlkem_params(level, &evp_type, &pk_sz, &sk_sz, &ct_sz, &d, &z, &ek, &dk) != 0 ||
        ct_len != ct_sz) {
        return -1;
    }
    key = ossl_ml_kem_key_new(NULL, NULL, evp_type);
    if (key != NULL &&
        ossl_ml_kem_parse_private_key(dk, sk_sz, key) == 1 &&
        ossl_ml_kem_decap(ss, OSSL_SS_SZ, ct, ct_sz, key) == 1) {
        ok = 1;
    }
    ossl_ml_kem_key_free(key);
    return ok ? 0 : -1;
}
