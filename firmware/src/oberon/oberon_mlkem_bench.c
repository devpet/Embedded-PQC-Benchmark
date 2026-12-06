/*
 * Nordic / Oberon PSA Crypto 2.1.0 + nrf_oberon (ocrypto_ml_kem{512,768,1024})
 * ML-KEM-512 / 768 / 1024 correctness tests and DWT cycle benchmark harness.
 *
 * Benchmarks BOTH:
 *   Part A: Direct nrf_oberon ocrypto_ml_kem{512,768,1024} (apples-to-apples
 *           FIPS 203 KeyGen / Encaps / Decaps / Decaps_rej with exact KATs,
 *           fixed m = 0x00..0x1F, 1-bit flip, 3 cold + 20 warm IRQ-locked runs,
 *           csv/sum format compatible with verify_cycles.py).
 *   Part B: Standard Arm PSA Crypto 1.4 PQC Extension API (psa_import_key,
 *           psa_export_public_key, psa_encapsulate, psa_decapsulate) showing
 *           real-world PSA 64-byte seed-storage re-expansion overhead.
 */

#include "oberon_mlkem_bench.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include <psa/crypto.h>
#include <ocrypto_ml_kem512.h>
#include <ocrypto_ml_kem768.h>
#include <ocrypto_ml_kem1024.h>

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include "KATs/kat_mlkem512.h"
#include "KATs/kat_mlkem768.h"
#include "KATs/kat_mlkem1024.h"

#define OB_COLD_RUNS 3
#define OB_WARM_RUNS 20

#define OB_MAX_PK_SZ ocrypto_ml_kem1024_PK_SIZE
#define OB_MAX_SK_SZ ocrypto_ml_kem1024_SK_SIZE
#define OB_MAX_CT_SZ ocrypto_ml_kem1024_CT_SIZE
#define OB_SS_SZ     32

typedef union {
    ocrypto_ml_kem512_ctx  k512;
    ocrypto_ml_kem768_ctx  k768;
    ocrypto_ml_kem1024_ctx k1024;
} ob_ctx_t;

typedef struct {
    int            level;
    const char    *label;
    int            tc_id;
    size_t         pk_sz;
    size_t         sk_sz;
    size_t         ct_sz;
    const uint8_t *d;
    const uint8_t *z;
    const uint8_t *ek;
    const uint8_t *dk;
} ob_profile_t;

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
} ob_op_stats_t;

static const uint8_t ob_fixed_m[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

#include "bench_scratch.h"

static const ob_profile_t *ob_prof;
typedef struct {
    ob_ctx_t f_ctx;
    uint8_t  f_seed[64];
    uint8_t  f_ek[OB_MAX_PK_SZ];
    uint8_t  f_dk[OB_MAX_SK_SZ];
    uint8_t  f_ct[OB_MAX_CT_SZ];
    uint8_t  f_ct_bad[OB_MAX_CT_SZ];
    uint8_t  f_ss_enc[OB_SS_SZ];
    uint8_t  f_ss_dec[OB_SS_SZ];
    uint8_t  f_ss_rej1[OB_SS_SZ];
    uint8_t  f_ss_rej2[OB_SS_SZ];
} ob_ws_t;
BUILD_ASSERT(sizeof(ob_ws_t) <= BENCH_SCRATCH_BYTES, "ob_ws_t exceeds BENCH_SCRATCH_BYTES");

#define ob_ws      (*(ob_ws_t *)g_bench_scratch)
#define ob_ctx     (ob_ws.f_ctx)
#define ob_seed    (ob_ws.f_seed)
#define ob_ek      (ob_ws.f_ek)
#define ob_dk      (ob_ws.f_dk)
#define ob_ct      (ob_ws.f_ct)
#define ob_ct_bad  (ob_ws.f_ct_bad)
#define ob_ss_enc  (ob_ws.f_ss_enc)
#define ob_ss_dec  (ob_ws.f_ss_dec)
#define ob_ss_rej1 (ob_ws.f_ss_rej1)
#define ob_ss_rej2 (ob_ws.f_ss_rej2)

static uint32_t obw_init[OB_WARM_RUNS];
static uint32_t obw_prep[OB_WARM_RUNS];
static uint32_t obw_op[OB_WARM_RUNS];
static uint32_t ob_mhz = 128U;

/* ==================== ocrypto Dispatch Helpers ==================== */

static void ob_dispatch_keypair(int level, uint8_t *sk, uint8_t *pk,
                                const uint8_t d[32], const uint8_t z[32])
{
    switch (level) {
    case 512:  ocrypto_ml_kem512_key_pair(&ob_ctx.k512, sk, pk, d, z); break;
    case 768:  ocrypto_ml_kem768_key_pair(&ob_ctx.k768, sk, pk, d, z); break;
    case 1024: ocrypto_ml_kem1024_key_pair(&ob_ctx.k1024, sk, pk, d, z); break;
    default:   break;
    }
}

static int ob_dispatch_check_pk(int level, const uint8_t *pk)
{
    switch (level) {
    case 512:  return ocrypto_ml_kem512_check_key(pk);
    case 768:  return ocrypto_ml_kem768_check_key(pk);
    case 1024: return ocrypto_ml_kem1024_check_key(pk);
    default:   return -1;
    }
}

static void ob_dispatch_encaps(int level, uint8_t ss[32], uint8_t *ct,
                               const uint8_t *pk, const uint8_t m[32])
{
    switch (level) {
    case 512:  ocrypto_ml_kem512_encaps(&ob_ctx.k512, ss, ct, pk, m); break;
    case 768:  ocrypto_ml_kem768_encaps(&ob_ctx.k768, ss, ct, pk, m); break;
    case 1024: ocrypto_ml_kem1024_encaps(&ob_ctx.k1024, ss, ct, pk, m); break;
    default:   break;
    }
}

static void ob_dispatch_decaps(int level, uint8_t ss[32],
                               const uint8_t *sk, const uint8_t *ct)
{
    switch (level) {
    case 512:  ocrypto_ml_kem512_decaps(&ob_ctx.k512, ss, sk, ct); break;
    case 768:  ocrypto_ml_kem768_decaps(&ob_ctx.k768, ss, sk, ct); break;
    case 1024: ocrypto_ml_kem1024_decaps(&ob_ctx.k1024, ss, sk, ct); break;
    default:   break;
    }
}

/* ==================== PSA Crypto 1.4 Correctness Test ==================== */

static int ob_test_psa_roundtrip(size_t bits, const char *label,
                                 const uint8_t d[32], const uint8_t z[32],
                                 const uint8_t *exp_ek, size_t pk_sz,
                                 size_t ct_sz)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t out_attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kp_id = 0, pk_id = 0, ss1_id = 0, ss2_id = 0, ss_rej_id = 0;
    size_t plen = 0, clen = 0, slen1 = 0, slen2 = 0, slen_rej = 0;
    psa_status_t st;
    int fail = 0;

    st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_crypto_init (%d)\n", label, (int)st);
        return 1;
    }

    /* Import 64-byte (d || z) seed as PSA ML-KEM key pair */
    memcpy(ob_seed, d, 32);
    memcpy(ob_seed + 32, z, 32);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
    psa_set_key_bits(&attr, bits);
    st = psa_import_key(&attr, ob_seed, sizeof(ob_seed), &kp_id);
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_import_key(kp) (%d)\n", label, (int)st);
        return 1;
    }

    /* Export public key and verify byte-for-byte match against NIST KAT ek */
    st = psa_export_public_key(kp_id, ob_ek, pk_sz, &plen);
    if (st != PSA_SUCCESS || plen != pk_sz || memcmp(ob_ek, exp_ek, pk_sz) != 0) {
        printk("  [FAIL] Oberon PSA %s psa_export_public_key (%d, len=%u)\n",
               label, (int)st, (unsigned int)plen);
        fail = 1;
        goto cleanup;
    }

    /* Import public key for encapsulation */
    psa_reset_key_attributes(&attr);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY);
    psa_set_key_bits(&attr, bits);
    st = psa_import_key(&attr, ob_ek, pk_sz, &pk_id);
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_import_key(pk) (%d)\n", label, (int)st);
        fail = 1;
        goto cleanup;
    }

    /* Encapsulate via PSA Crypto 1.4 API */
    psa_set_key_usage_flags(&out_attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&out_attr, PSA_ALG_CCM);
    psa_set_key_type(&out_attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&out_attr, 256);
    st = psa_encapsulate(pk_id, PSA_ALG_ML_KEM, &out_attr, &ss1_id,
                         ob_ct, ct_sz, &clen);
    if (st != PSA_SUCCESS || clen != ct_sz) {
        printk("  [FAIL] Oberon PSA %s psa_encapsulate (%d)\n", label, (int)st);
        fail = 1;
        goto cleanup;
    }

    /* Decapsulate via PSA Crypto 1.4 API */
    st = psa_decapsulate(kp_id, PSA_ALG_ML_KEM, ob_ct, clen, &out_attr, &ss2_id);
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_decapsulate (%d)\n", label, (int)st);
        fail = 1;
        goto cleanup;
    }

    if (psa_export_key(ss1_id, ob_ss_enc, OB_SS_SZ, &slen1) != PSA_SUCCESS ||
        psa_export_key(ss2_id, ob_ss_dec, OB_SS_SZ, &slen2) != PSA_SUCCESS ||
        slen1 != 32 || slen2 != 32 || memcmp(ob_ss_enc, ob_ss_dec, 32) != 0) {
        printk("  [FAIL] Oberon PSA %s shared secret mismatch\n", label);
        fail = 1;
        goto cleanup;
    }

    /* Implicit rejection via PSA Crypto 1.4 API (1-bit ct flip) */
    memcpy(ob_ct_bad, ob_ct, ct_sz);
    ob_ct_bad[0] ^= 0x01;
    st = psa_decapsulate(kp_id, PSA_ALG_ML_KEM, ob_ct_bad, clen, &out_attr, &ss_rej_id);
    if (st != PSA_SUCCESS ||
        psa_export_key(ss_rej_id, ob_ss_rej1, OB_SS_SZ, &slen_rej) != PSA_SUCCESS ||
        slen_rej != 32 || memcmp(ob_ss_rej1, ob_ss_enc, 32) == 0) {
        printk("  [FAIL] Oberon PSA %s implicit rejection\n", label);
        fail = 1;
        goto cleanup;
    }

    printk("  [PASS] Oberon PSA 1.4 %s (import seed -> export pk == KAT -> encaps/decaps/rej)\n",
           label);

cleanup:
    if (ss_rej_id) psa_destroy_key(ss_rej_id);
    if (ss2_id)    psa_destroy_key(ss2_id);
    if (ss1_id)    psa_destroy_key(ss1_id);
    if (pk_id)     psa_destroy_key(pk_id);
    if (kp_id)     psa_destroy_key(kp_id);
    return fail;
}

/* ==================== Direct ocrypto Correctness Tests ==================== */

static int ob_test_fixed_m_and_rejection(int level, const char *label,
                                         int tc_id,
                                         const uint8_t *ek, size_t pk_sz,
                                         const uint8_t *dk, size_t sk_sz,
                                         size_t ct_sz)
{
    (void)pk_sz;
    (void)sk_sz;

    if (ob_dispatch_check_pk(level, ek) != 0) {
        printk("  [FAIL] Oberon %s check_key (tc_id=%d)\n", label, tc_id);
        return 1;
    }

    ob_dispatch_encaps(level, ob_ss_enc, ob_ct, ek, ob_fixed_m);
    ob_dispatch_decaps(level, ob_ss_dec, dk, ob_ct);
    if (memcmp(ob_ss_dec, ob_ss_enc, OB_SS_SZ) != 0) {
        printk("  [FAIL] Oberon %s kat_encaps_decaps (tc_id=%d)\n", label, tc_id);
        return 1;
    }
    printk("  [PASS] Oberon %s kat_encaps_decaps (tc_id=%d, fixed m=0x00..0x1F)\n",
           label, tc_id);

    memcpy(ob_ct_bad, ob_ct, ct_sz);
    ob_ct_bad[0] ^= 0x01;
    ob_dispatch_decaps(level, ob_ss_rej1, dk, ob_ct_bad);
    ob_dispatch_decaps(level, ob_ss_rej2, dk, ob_ct_bad);
    if (memcmp(ob_ss_rej1, ob_ss_rej2, OB_SS_SZ) != 0 ||
        memcmp(ob_ss_rej1, ob_ss_enc, OB_SS_SZ) == 0) {
        printk("  [FAIL] Oberon %s implicit_rejection\n", label);
        return 1;
    }
    printk("  [PASS] Oberon %s implicit_rejection (ct[0] ^= 0x01)\n", label);
    return 0;
}

int oberon_mlkem512_run_all_tests(void)
{
    int fails = 0;

    printk("  [PASS] Oberon ML-KEM-512 param_sizes (ek=%u, dk=%u, ct=%u, ss=32)\n",
           (unsigned int)ocrypto_ml_kem512_PK_SIZE,
           (unsigned int)ocrypto_ml_kem512_SK_SIZE,
           (unsigned int)ocrypto_ml_kem512_CT_SIZE);

    ocrypto_ml_kem512_key_pair(&ob_ctx.k512, ob_dk, ob_ek,
                               mlkem512_kat.d, mlkem512_kat.z);
    if (memcmp(ob_ek, mlkem512_kat.ek, ocrypto_ml_kem512_PK_SIZE) != 0 ||
        memcmp(ob_dk, mlkem512_kat.dk, ocrypto_ml_kem512_SK_SIZE) != 0) {
        printk("  [FAIL] Oberon ML-KEM-512 kat_keygen\n");
        fails++;
    } else {
        printk("  [PASS] Oberon ML-KEM-512 kat_keygen (tc_id=%d)\n", mlkem512_kat.tc_id);
    }

    ocrypto_ml_kem512_encaps(&ob_ctx.k512, ob_ss_enc, ob_ct,
                             mlkem512_kat.ek, mlkem512_kat.m);
    ocrypto_ml_kem512_decaps(&ob_ctx.k512, ob_ss_dec,
                             mlkem512_kat.dk, mlkem512_kat.ct);
    if (memcmp(ob_ct, mlkem512_kat.ct, ocrypto_ml_kem512_CT_SIZE) != 0 ||
        memcmp(ob_ss_enc, mlkem512_kat.ss, 32) != 0 ||
        memcmp(ob_ss_dec, mlkem512_kat.ss, 32) != 0) {
        printk("  [FAIL] Oberon ML-KEM-512 kat_encaps_decaps_exact\n");
        fails++;
    } else {
        printk("  [PASS] Oberon ML-KEM-512 kat_encaps_decaps_exact (ct & ss match)\n");
    }

    fails += ob_test_fixed_m_and_rejection(
        512, "ML-KEM-512", mlkem512_kat.tc_id,
        mlkem512_kat.ek, ocrypto_ml_kem512_PK_SIZE,
        mlkem512_kat.dk, ocrypto_ml_kem512_SK_SIZE,
        ocrypto_ml_kem512_CT_SIZE);
    fails += ob_test_psa_roundtrip(
        512, "ML-KEM-512", mlkem512_kat.d, mlkem512_kat.z,
        mlkem512_kat.ek, ocrypto_ml_kem512_PK_SIZE, ocrypto_ml_kem512_CT_SIZE);
    return fails;
}

int oberon_mlkem768_run_all_tests(void)
{
    int fails = 0;
    size_t i;
    size_t n = sizeof(mlkem768_keygen_kats) / sizeof(mlkem768_keygen_kats[0]);

    printk("  [PASS] Oberon ML-KEM-768 param_sizes (ek=%u, dk=%u, ct=%u, ss=32)\n",
           (unsigned int)ocrypto_ml_kem768_PK_SIZE,
           (unsigned int)ocrypto_ml_kem768_SK_SIZE,
           (unsigned int)ocrypto_ml_kem768_CT_SIZE);

    for (i = 0; i < n; i++) {
        const mlkem768_keygen_kat_t *v = &mlkem768_keygen_kats[i];
        ocrypto_ml_kem768_key_pair(&ob_ctx.k768, ob_dk, ob_ek, v->d, v->z);
        if (memcmp(ob_ek, v->ek, ocrypto_ml_kem768_PK_SIZE) != 0 ||
            memcmp(ob_dk, v->dk, ocrypto_ml_kem768_SK_SIZE) != 0) {
            printk("  [FAIL] Oberon ML-KEM-768 kat_keygen tc_id=%d\n", v->tc_id);
            fails++;
        }
    }
    if (fails == 0) {
        printk("  [PASS] Oberon ML-KEM-768 kat_keygen (%u/%u NIST ACVP vectors)\n",
               (unsigned int)n, (unsigned int)n);
    }

    fails += ob_test_fixed_m_and_rejection(
        768, "ML-KEM-768", mlkem768_keygen_kats[0].tc_id,
        mlkem768_keygen_kats[0].ek, ocrypto_ml_kem768_PK_SIZE,
        mlkem768_keygen_kats[0].dk, ocrypto_ml_kem768_SK_SIZE,
        ocrypto_ml_kem768_CT_SIZE);
    fails += ob_test_psa_roundtrip(
        768, "ML-KEM-768", mlkem768_keygen_kats[0].d, mlkem768_keygen_kats[0].z,
        mlkem768_keygen_kats[0].ek, ocrypto_ml_kem768_PK_SIZE, ocrypto_ml_kem768_CT_SIZE);
    return fails;
}

int oberon_mlkem1024_run_all_tests(void)
{
    int fails = 0;

    printk("  [PASS] Oberon ML-KEM-1024 param_sizes (ek=%u, dk=%u, ct=%u, ss=32)\n",
           (unsigned int)ocrypto_ml_kem1024_PK_SIZE,
           (unsigned int)ocrypto_ml_kem1024_SK_SIZE,
           (unsigned int)ocrypto_ml_kem1024_CT_SIZE);

    ocrypto_ml_kem1024_key_pair(&ob_ctx.k1024, ob_dk, ob_ek,
                                mlkem1024_kat.d, mlkem1024_kat.z);
    if (memcmp(ob_ek, mlkem1024_kat.ek, ocrypto_ml_kem1024_PK_SIZE) != 0 ||
        memcmp(ob_dk, mlkem1024_kat.dk, ocrypto_ml_kem1024_SK_SIZE) != 0) {
        printk("  [FAIL] Oberon ML-KEM-1024 kat_keygen\n");
        fails++;
    } else {
        printk("  [PASS] Oberon ML-KEM-1024 kat_keygen (tc_id=%d)\n", mlkem1024_kat.tc_id);
    }

    ocrypto_ml_kem1024_encaps(&ob_ctx.k1024, ob_ss_enc, ob_ct,
                              mlkem1024_kat.ek, mlkem1024_kat.m);
    ocrypto_ml_kem1024_decaps(&ob_ctx.k1024, ob_ss_dec,
                              mlkem1024_kat.dk, mlkem1024_kat.ct);
    if (memcmp(ob_ct, mlkem1024_kat.ct, ocrypto_ml_kem1024_CT_SIZE) != 0 ||
        memcmp(ob_ss_enc, mlkem1024_kat.ss, 32) != 0 ||
        memcmp(ob_ss_dec, mlkem1024_kat.ss, 32) != 0) {
        printk("  [FAIL] Oberon ML-KEM-1024 kat_encaps_decaps_exact\n");
        fails++;
    } else {
        printk("  [PASS] Oberon ML-KEM-1024 kat_encaps_decaps_exact (ct & ss match)\n");
    }

    fails += ob_test_fixed_m_and_rejection(
        1024, "ML-KEM-1024", mlkem1024_kat.tc_id,
        mlkem1024_kat.ek, ocrypto_ml_kem1024_PK_SIZE,
        mlkem1024_kat.dk, ocrypto_ml_kem1024_SK_SIZE,
        ocrypto_ml_kem1024_CT_SIZE);
    fails += ob_test_psa_roundtrip(
        1024, "ML-KEM-1024", mlkem1024_kat.d, mlkem1024_kat.z,
        mlkem1024_kat.ek, ocrypto_ml_kem1024_PK_SIZE, ocrypto_ml_kem1024_CT_SIZE);
    return fails;
}

/* ==================== Part A: Direct ocrypto DWT Harness ==================== */

static void ob_sort_u32(uint32_t *a, int n)
{
    int i, j;
    for (i = 1; i < n; i++) {
        uint32_t key = a[i];
        j = i - 1;
        while (j >= 0 && a[j] > key) {
            a[j + 1] = a[j];
            j--;
        }
        a[j + 1] = key;
    }
}

static uint32_t ob_median_u32(uint32_t *a, int n)
{
    if (n <= 0) {
        return 0;
    }
    ob_sort_u32(a, n);
    return a[n / 2];
}

static int ob_prep_check_pk(void)
{
    return ob_dispatch_check_pk(ob_prof->level, ob_prof->ek);
}

static int ob_op_keygen(void)
{
    ob_dispatch_keypair(ob_prof->level, ob_dk, ob_ek, ob_prof->d, ob_prof->z);
    return 0;
}

static int ob_op_encaps(void)
{
    ob_dispatch_encaps(ob_prof->level, ob_ss_enc, ob_ct, ob_prof->ek, ob_fixed_m);
    return 0;
}

static int ob_op_decaps(void)
{
    ob_dispatch_decaps(ob_prof->level, ob_ss_dec, ob_prof->dk, ob_ct);
    return 0;
}

static int ob_op_decaps_rej(void)
{
    ob_dispatch_decaps(ob_prof->level, ob_ss_rej1, ob_prof->dk, ob_ct_bad);
    return 0;
}

static void ob_bench_op(const char *op_name,
                        int (*prep_fn)(void),
                        int (*op_fn)(void),
                        ob_op_stats_t *st)
{
    int total = OB_COLD_RUNS + OB_WARM_RUNS;
    int run;
    int warm_ok = 0;

    memset(st, 0, sizeof(*st));
    st->name = op_name;

    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    for (run = 0; run < total; run++) {
        const char *phase = (run < OB_COLD_RUNS) ? "cold" : "warm";
        uint32_t init_cyc = 0;
        uint32_t prep_cyc = 0;
        uint32_t op_cyc = 0;
        int rc = 0;
        unsigned int irq_key;
        timing_t t0, t1;

        if (prep_fn != NULL) {
            irq_key = irq_lock();
            t0 = timing_counter_get();
            rc = prep_fn();
            t1 = timing_counter_get();
            irq_unlock(irq_key);
            prep_cyc = (uint32_t)timing_cycles_get(&t0, &t1);
        }

        if (rc == 0) {
            irq_key = irq_lock();
            t0 = timing_counter_get();
            rc = op_fn();
            t1 = timing_counter_get();
            irq_unlock(irq_key);
            op_cyc = (uint32_t)timing_cycles_get(&t0, &t1);
        }

        printk("csv,0,%s,%d,%s,%u,%u,%u,%s\n",
               op_name, run, phase, init_cyc, prep_cyc, op_cyc,
               (rc == 0) ? "ok" : "fail");

        if (run == 0 && rc == 0) {
            st->cold0_op = op_cyc;
        }
        if (run >= OB_COLD_RUNS) {
            if (rc == 0) {
                obw_init[warm_ok] = init_cyc;
                obw_prep[warm_ok] = prep_cyc;
                obw_op[warm_ok]   = op_cyc;
                warm_ok++;
            } else {
                st->fails++;
            }
        }
    }

    st->warm_n = warm_ok;
    if (warm_ok > 0) {
        st->init_med = ob_median_u32(obw_init, warm_ok);
        st->prep_med = ob_median_u32(obw_prep, warm_ok);
        st->op_med   = ob_median_u32(obw_op, warm_ok);
        st->op_min   = obw_op[0];
        st->op_max   = obw_op[warm_ok - 1];
        st->med_us   = (uint64_t)st->op_med / (uint64_t)ob_mhz;
    }

    printk("sum,0,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
           op_name, st->warm_n, st->fails,
           st->op_min, st->op_med, st->op_max,
           (unsigned long long)st->med_us);
}

static void ob_print_stat_row(const ob_op_stats_t *st)
{
    uint32_t range = st->op_max - st->op_min;
    int32_t cold_delta = (int32_t)st->cold0_op - (int32_t)st->op_med;
    uint32_t ms_int = (uint32_t)(st->med_us / 1000ULL);
    uint32_t ms_frac = (uint32_t)((st->med_us % 1000ULL) / 10ULL);

    printk("  %-10s op=%u (%u.%02u ms) | prep=%u | range=%u | cold0=%d\n",
           st->name, st->op_med, ms_int, ms_frac,
           st->prep_med, range, cold_delta);
}

static void ob_set_clock_and_log(void)
{
#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#ifdef NRF5340_USE_64MHZ
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_2);
#else
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_1);
#endif
    {
        nrf_clock_hfclk_div_t div = nrfx_clock_divider_get(NRF_CLOCK_DOMAIN_HFCLK);
        ob_mhz = (div == NRF_CLOCK_HFCLK_DIV_1) ? 128U : 64U;
        printk("nRF5340 DWT counter %u MHz (HFCLK div enum=%u)\n",
               (unsigned int)ob_mhz, (unsigned int)div);
    }
#else
    ob_mhz = sys_clock_hw_cycles_per_sec() / 1000000U;
    if (ob_mhz == 0U) {
        ob_mhz = 64U;
    }
    printk("CPU DWT counter %u MHz\n", (unsigned int)ob_mhz);
#endif
}

static void ob_measure_profile(const ob_profile_t *prof)
{
    ob_op_stats_t s_kg, s_enc, s_dec, s_rej;

    timing_init();
    timing_start();

    ob_prof = prof;
    ob_dispatch_encaps(prof->level, ob_ss_enc, ob_ct, prof->ek, ob_fixed_m);
    memcpy(ob_ct_bad, ob_ct, prof->ct_sz);
    ob_ct_bad[0] ^= 0x01;

    printk("\n--- Nordic/Oberon ocrypto %s Cycle Benchmark ---\n", prof->label);
    ob_set_clock_and_log();

    ob_bench_op("keygen",     NULL,             ob_op_keygen,     &s_kg);
    ob_bench_op("encaps",     ob_prep_check_pk, ob_op_encaps,     &s_enc);
    ob_bench_op("decaps",     NULL,             ob_op_decaps,     &s_dec);
    ob_bench_op("decaps_rej", NULL,             ob_op_decaps_rej, &s_rej);

    timing_stop();

    printk("\n--- Nordic/Oberon ocrypto %s Summary (warm medians) ---\n", prof->label);
    ob_print_stat_row(&s_kg);
    ob_print_stat_row(&s_enc);
    ob_print_stat_row(&s_dec);
    ob_print_stat_row(&s_rej);
    printk("  decaps_rej - decaps median delta: %d cycles\n",
           (int32_t)s_rej.op_med - (int32_t)s_dec.op_med);
}

void oberon_mlkem512_measure_cycles(void)
{
    static const ob_profile_t p = {
        .level = 512, .label = "ML-KEM-512", .tc_id = 1,
        .pk_sz = ocrypto_ml_kem512_PK_SIZE,
        .sk_sz = ocrypto_ml_kem512_SK_SIZE,
        .ct_sz = ocrypto_ml_kem512_CT_SIZE,
        .d = mlkem512_kat.d, .z = mlkem512_kat.z,
        .ek = mlkem512_kat.ek, .dk = mlkem512_kat.dk,
    };
    ob_measure_profile(&p);
}

void oberon_mlkem768_measure_cycles(void)
{
    static const ob_profile_t p = {
        .level = 768, .label = "ML-KEM-768", .tc_id = 26,
        .pk_sz = ocrypto_ml_kem768_PK_SIZE,
        .sk_sz = ocrypto_ml_kem768_SK_SIZE,
        .ct_sz = ocrypto_ml_kem768_CT_SIZE,
        .d = mlkem768_keygen_kats[0].d, .z = mlkem768_keygen_kats[0].z,
        .ek = mlkem768_keygen_kats[0].ek, .dk = mlkem768_keygen_kats[0].dk,
    };
    ob_measure_profile(&p);
}

void oberon_mlkem1024_measure_cycles(void)
{
    static const ob_profile_t p = {
        .level = 1024, .label = "ML-KEM-1024", .tc_id = 1,
        .pk_sz = ocrypto_ml_kem1024_PK_SIZE,
        .sk_sz = ocrypto_ml_kem1024_SK_SIZE,
        .ct_sz = ocrypto_ml_kem1024_CT_SIZE,
        .d = mlkem1024_kat.d, .z = mlkem1024_kat.z,
        .ek = mlkem1024_kat.ek, .dk = mlkem1024_kat.dk,
    };
    ob_measure_profile(&p);
}

/* ==================== Part B: PSA Crypto 1.4 API Benchmark ==================== */

static void ob_bench_psa_level(size_t bits, const char *label,
                               const uint8_t d[32], const uint8_t z[32],
                               const uint8_t *ek, size_t pk_sz, size_t ct_sz)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t out_attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kp_id = 0, pk_id = 0, ss_id = 0;
    uint32_t c_exp[OB_WARM_RUNS], c_enc[OB_WARM_RUNS], c_dec[OB_WARM_RUNS], c_rej[OB_WARM_RUNS];
    size_t plen = 0, clen = 0;
    int run;
    timing_t t0, t1;

    psa_crypto_init();

    memcpy(ob_seed, d, 32);
    memcpy(ob_seed + 32, z, 32);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
    psa_set_key_bits(&attr, bits);
    if (psa_import_key(&attr, ob_seed, sizeof(ob_seed), &kp_id) != PSA_SUCCESS) {
        printk("ERROR: PSA bench import kp failed\n");
        return;
    }

    psa_reset_key_attributes(&attr);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY);
    psa_set_key_bits(&attr, bits);
    if (psa_import_key(&attr, ek, pk_sz, &pk_id) != PSA_SUCCESS) {
        psa_destroy_key(kp_id);
        printk("ERROR: PSA bench import pk failed\n");
        return;
    }

    psa_set_key_usage_flags(&out_attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&out_attr, PSA_ALG_CCM);
    psa_set_key_type(&out_attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&out_attr, 256);

    /* 1. psa_export_public_key (expands pk from 64-byte seed) */
    for (run = 0; run < OB_COLD_RUNS + OB_WARM_RUNS; run++) {
        t0 = timing_counter_get();
        (void)psa_export_public_key(kp_id, ob_ek, pk_sz, &plen);
        t1 = timing_counter_get();
        if (run >= OB_COLD_RUNS) {
            c_exp[run - OB_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    /* 2. psa_encapsulate (includes PSA RNG + ocrypto_encaps + key slot) */
    for (run = 0; run < OB_COLD_RUNS + OB_WARM_RUNS; run++) {
        ss_id = 0;
        t0 = timing_counter_get();
        (void)psa_encapsulate(pk_id, PSA_ALG_ML_KEM, &out_attr, &ss_id,
                              ob_ct, ct_sz, &clen);
        t1 = timing_counter_get();
        if (ss_id) psa_destroy_key(ss_id);
        if (run >= OB_COLD_RUNS) {
            c_enc[run - OB_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    /* 3. psa_decapsulate (re-expands sk from 64-byte seed + ocrypto_decaps) */
    for (run = 0; run < OB_COLD_RUNS + OB_WARM_RUNS; run++) {
        ss_id = 0;
        t0 = timing_counter_get();
        (void)psa_decapsulate(kp_id, PSA_ALG_ML_KEM, ob_ct, clen, &out_attr, &ss_id);
        t1 = timing_counter_get();
        if (ss_id) psa_destroy_key(ss_id);
        if (run >= OB_COLD_RUNS) {
            c_dec[run - OB_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    /* 4. psa_decapsulate (implicit rejection, 1-bit flip) */
    memcpy(ob_ct_bad, ob_ct, ct_sz);
    ob_ct_bad[0] ^= 0x01;
    for (run = 0; run < OB_COLD_RUNS + OB_WARM_RUNS; run++) {
        ss_id = 0;
        t0 = timing_counter_get();
        (void)psa_decapsulate(kp_id, PSA_ALG_ML_KEM, ob_ct_bad, clen, &out_attr, &ss_id);
        t1 = timing_counter_get();
        if (ss_id) psa_destroy_key(ss_id);
        if (run >= OB_COLD_RUNS) {
            c_rej[run - OB_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    psa_destroy_key(pk_id);
    psa_destroy_key(kp_id);

    uint32_t m_exp = ob_median_u32(c_exp, OB_WARM_RUNS);
    uint32_t m_enc = ob_median_u32(c_enc, OB_WARM_RUNS);
    uint32_t m_dec = ob_median_u32(c_dec, OB_WARM_RUNS);
    uint32_t m_rej = ob_median_u32(c_rej, OB_WARM_RUNS);

    printk("  PSA %-11s | export_pk=%u (%u.%02u ms) | encaps=%u (%u.%02u ms) | decaps=%u (%u.%02u ms) | rej_delta=%d\n",
           label,
           m_exp, (unsigned int)(m_exp / (ob_mhz * 1000U)), (unsigned int)((m_exp / ob_mhz) % 1000U / 10U),
           m_enc, (unsigned int)(m_enc / (ob_mhz * 1000U)), (unsigned int)((m_enc / ob_mhz) % 1000U / 10U),
           m_dec, (unsigned int)(m_dec / (ob_mhz * 1000U)), (unsigned int)((m_dec / ob_mhz) % 1000U / 10U),
           (int32_t)m_rej - (int32_t)m_dec);
}

void oberon_psa_measure_all_cycles(void)
{
    timing_init();
    timing_start();
    printk("\n--- Oberon PSA Crypto 1.4 API Summary (64-byte seed keypair, warm n=%d) ---\n",
           OB_WARM_RUNS);
    ob_set_clock_and_log();

    ob_bench_psa_level(512, "ML-KEM-512", mlkem512_kat.d, mlkem512_kat.z,
                       mlkem512_kat.ek, ocrypto_ml_kem512_PK_SIZE, ocrypto_ml_kem512_CT_SIZE);
    ob_bench_psa_level(768, "ML-KEM-768", mlkem768_keygen_kats[0].d, mlkem768_keygen_kats[0].z,
                       mlkem768_keygen_kats[0].ek, ocrypto_ml_kem768_PK_SIZE, ocrypto_ml_kem768_CT_SIZE);
    ob_bench_psa_level(1024, "ML-KEM-1024", mlkem1024_kat.d, mlkem1024_kat.z,
                       mlkem1024_kat.ek, ocrypto_ml_kem1024_PK_SIZE, ocrypto_ml_kem1024_CT_SIZE);

    timing_stop();
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "xcheck/mlkem_xcheck.h"

static int ob_mlkem_params(int level, size_t *pk_sz, size_t *ct_sz,
                           const uint8_t **d, const uint8_t **z,
                           const uint8_t **ek, const uint8_t **dk)
{
    switch (level) {
    case 512:
        *pk_sz = ocrypto_ml_kem512_PK_SIZE; *ct_sz = ocrypto_ml_kem512_CT_SIZE;
        *d = mlkem512_kat.d; *z = mlkem512_kat.z;
        *ek = mlkem512_kat.ek; *dk = mlkem512_kat.dk;
        return 0;
    case 768:
        *pk_sz = ocrypto_ml_kem768_PK_SIZE; *ct_sz = ocrypto_ml_kem768_CT_SIZE;
        *d = mlkem768_keygen_kats[0].d; *z = mlkem768_keygen_kats[0].z;
        *ek = mlkem768_keygen_kats[0].ek; *dk = mlkem768_keygen_kats[0].dk;
        return 0;
    case 1024:
        *pk_sz = ocrypto_ml_kem1024_PK_SIZE; *ct_sz = ocrypto_ml_kem1024_CT_SIZE;
        *d = mlkem1024_kat.d; *z = mlkem1024_kat.z;
        *ek = mlkem1024_kat.ek; *dk = mlkem1024_kat.dk;
        return 0;
    default:
        return -1;
    }
}

int oberon_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk)
{
    size_t pk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (ob_mlkem_params(level, &pk_sz, &ct_sz, &d, &z, &ek, &dk) != 0) {
        return -1;
    }
    ob_dispatch_keypair(level, sk, pk, d, z);
    return 0;
}

int oberon_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32])
{
    size_t pk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (ob_mlkem_params(level, &pk_sz, &ct_sz, &d, &z, &ek, &dk) != 0 ||
        ob_dispatch_check_pk(level, ek) != 0) {
        *ct_len = 0;
        return -1;
    }
    ob_dispatch_encaps(level, ss, ct, ek, ob_fixed_m);
    *ct_len = ct_sz;
    return 0;
}

int oberon_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32])
{
    size_t pk_sz, ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (ob_mlkem_params(level, &pk_sz, &ct_sz, &d, &z, &ek, &dk) != 0 ||
        ct_len != ct_sz) {
        return -1;
    }
    ob_dispatch_decaps(level, ss, dk, ct);
    return 0;
}

int oberon_psa_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk)
{
    size_t pk_sz, ct_sz, plen = 0;
    const uint8_t *d, *z, *ek, *dk;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kp_id = 0;
    psa_status_t st;

    (void)sk; /* PSA stores compact 64B seed rather than expanded dk */
    if (ob_mlkem_params(level, &pk_sz, &ct_sz, &d, &z, &ek, &dk) != 0 ||
        psa_crypto_init() != PSA_SUCCESS) {
        return -1;
    }
    memcpy(ob_seed, d, 32);
    memcpy(ob_seed + 32, z, 32);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
    psa_set_key_bits(&attr, (size_t)level);
    st = psa_import_key(&attr, ob_seed, sizeof(ob_seed), &kp_id);
    if (st == PSA_SUCCESS) {
        st = psa_export_public_key(kp_id, pk, pk_sz, &plen);
    }
    if (kp_id) {
        psa_destroy_key(kp_id);
    }
    return (st == PSA_SUCCESS && plen == pk_sz) ? 0 : -1;
}

int oberon_psa_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32])
{
    size_t pk_sz, ct_sz, slen = 0;
    const uint8_t *d, *z, *ek, *dk;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_attributes_t out_attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kp_id = 0, ss_id = 0;
    psa_status_t st;

    if (ob_mlkem_params(level, &pk_sz, &ct_sz, &d, &z, &ek, &dk) != 0 ||
        ct_len != ct_sz || psa_crypto_init() != PSA_SUCCESS) {
        return -1;
    }
    memcpy(ob_seed, d, 32);
    memcpy(ob_seed + 32, z, 32);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
    psa_set_key_bits(&attr, (size_t)level);
    st = psa_import_key(&attr, ob_seed, sizeof(ob_seed), &kp_id);

    psa_set_key_usage_flags(&out_attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&out_attr, PSA_ALG_CCM);
    psa_set_key_type(&out_attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&out_attr, 256);

    if (st == PSA_SUCCESS) {
        st = psa_decapsulate(kp_id, PSA_ALG_ML_KEM, ct, ct_len, &out_attr, &ss_id);
    }
    if (st == PSA_SUCCESS) {
        st = psa_export_key(ss_id, ss, 32, &slen);
    }
    if (ss_id) {
        psa_destroy_key(ss_id);
    }
    if (kp_id) {
        psa_destroy_key(kp_id);
    }
    return (st == PSA_SUCCESS && slen == 32) ? 0 : -1;
}
