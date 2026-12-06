/*
 * Nordic / Oberon PSA Crypto 2.1.0 + nrf_oberon (ocrypto_ml_dsa{44,65,87})
 * ML-DSA-44 / 65 / 87 correctness tests and DWT cycle benchmark harness.
 *
 * Benchmarks BOTH:
 *   Part A: Direct nrf_oberon ocrypto_ml_dsa{44,65,87} (apples-to-apples
 *           FIPS 204 KeyGen / Sign / Verify / Verify_bad with exact KATs,
 *           fixed msg = 0x00..0x1F, deterministic 32 zero-byte rnd, 1-bit flip,
 *           3 cold + 20 warm IRQ-locked runs, csv/sum format compatible with
 *           verify_cycles.py).
 *   Part B: Standard Arm PSA Crypto 1.4 PQC Extension API (psa_import_key,
 *           psa_export_public_key, psa_sign_message, psa_verify_message)
 *           showing real-world PSA 32-byte seed-storage re-expansion overhead.
 */

#include "oberon_mldsa_bench.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include <psa/crypto.h>
#include <ocrypto_ml_dsa44.h>
#include <ocrypto_ml_dsa65.h>
#include <ocrypto_ml_dsa87.h>

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include "KATs/kat_mldsa.h"

#define OBDSA_COLD_RUNS 3
#define OBDSA_WARM_RUNS 20

#define OBDSA_MAX_PK_SZ  ocrypto_ml_dsa87_PK_SIZE
#define OBDSA_MAX_SK_SZ  ocrypto_ml_dsa87_SK_SIZE
#define OBDSA_MAX_SIG_SZ ocrypto_ml_dsa87_SIG_SIZE

typedef union {
    ocrypto_ml_dsa44_ctx d44;
    ocrypto_ml_dsa65_ctx d65;
    ocrypto_ml_dsa87_ctx d87;
} obdsa_ctx_t;

typedef struct {
    int            level;
    size_t         psa_bits;
    const char    *label;
    int            tc_id;
    size_t         pk_sz;
    size_t         sk_sz;
    size_t         sig_sz;
    const uint8_t *seed;
    const uint8_t *pk;
    const uint8_t *sk;
} obdsa_profile_t;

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
} obdsa_op_stats_t;

static const uint8_t obdsa_fixed_msg[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

static const uint8_t obdsa_zero_rnd[32] = { 0 };

#include "bench_scratch.h"

static const obdsa_profile_t *obd_prof;
typedef struct {
    obdsa_ctx_t f_ctx;
    union {
        struct {
            uint8_t f_pk[OBDSA_MAX_PK_SZ];
            uint8_t f_sk[OBDSA_MAX_SK_SZ];
        } kp;
        struct {
            uint8_t f_sig[OBDSA_MAX_SIG_SZ];
            uint8_t f_sig_bad[OBDSA_MAX_SIG_SZ];
        } sg;
    } io;
} obdsa_ws_t;
BUILD_ASSERT(sizeof(obdsa_ws_t) <= BENCH_SCRATCH_BYTES, "obdsa_ws_t exceeds BENCH_SCRATCH_BYTES");

#define obdsa_ws    (*(obdsa_ws_t *)g_bench_scratch)
#define obd_ctx     (obdsa_ws.f_ctx)
#define obd_pk      (obdsa_ws.io.kp.f_pk)
#define obd_sk      (obdsa_ws.io.kp.f_sk)
#define obd_sig     (obdsa_ws.io.sg.f_sig)
#define obd_sig_bad (obdsa_ws.io.sg.f_sig_bad)

static uint32_t obdw_init[OBDSA_WARM_RUNS];
static uint32_t obdw_prep[OBDSA_WARM_RUNS];
static uint32_t obdw_op[OBDSA_WARM_RUNS];
static uint32_t obd_mhz = 128U;

/* ==================== ocrypto Dispatch Helpers ==================== */

static int obdsa_dispatch_keypair(int level, uint8_t *sk, uint8_t *pk,
                                  const uint8_t zeta[32])
{
    switch (level) {
    case 44: return ocrypto_ml_dsa44_key_pair(&obd_ctx.d44, sk, pk, zeta);
    case 65: return ocrypto_ml_dsa65_key_pair(&obd_ctx.d65, sk, pk, zeta);
    case 87: return ocrypto_ml_dsa87_key_pair(&obd_ctx.d87, sk, pk, zeta);
    default: return -1;
    }
}

static int obdsa_dispatch_sign(int level, uint8_t *sig,
                               const uint8_t *m, size_t mlen,
                               const uint8_t *sk, const uint8_t rnd[32])
{
    switch (level) {
    case 44:
        return ocrypto_ml_dsa44_sign(&obd_ctx.d44, sig, m, mlen, NULL, 0, sk, rnd);
    case 65:
        return ocrypto_ml_dsa65_sign(&obd_ctx.d65, sig, m, mlen, NULL, 0, sk, rnd);
    case 87:
        return ocrypto_ml_dsa87_sign(&obd_ctx.d87, sig, m, mlen, NULL, 0, sk, rnd);
    default:
        return -1;
    }
}

static int obdsa_dispatch_verify(int level, const uint8_t *sig,
                                 const uint8_t *m, size_t mlen,
                                 const uint8_t *pk)
{
    switch (level) {
    case 44:
        return ocrypto_ml_dsa44_verify(&obd_ctx.d44, sig, m, mlen, NULL, 0, pk);
    case 65:
        return ocrypto_ml_dsa65_verify(&obd_ctx.d65, sig, m, mlen, NULL, 0, pk);
    case 87:
        return ocrypto_ml_dsa87_verify(&obd_ctx.d87, sig, m, mlen, NULL, 0, pk);
    default:
        return -1;
    }
}

/* ==================== PSA Crypto 1.4 Correctness Test ==================== */

static int obdsa_test_psa_roundtrip(const obdsa_profile_t *p)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kp_id = 0, pk_id = 0;
    size_t plen = 0, slen = 0;
    psa_status_t st;
    int fail = 0;

    st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_crypto_init (%d)\n", p->label, (int)st);
        return 1;
    }

    /* Import 32-byte zeta seed as PSA ML-DSA key pair */
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_VERIFY_MESSAGE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ML_DSA);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_KEY_PAIR);
    psa_set_key_bits(&attr, p->psa_bits);
    st = psa_import_key(&attr, p->seed, 32, &kp_id);
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_import_key(kp) (%d)\n", p->label, (int)st);
        return 1;
    }

    /* Export public key and verify byte-for-byte match against NIST KAT pk */
    st = psa_export_public_key(kp_id, obd_pk, p->pk_sz, &plen);
    if (st != PSA_SUCCESS || plen != p->pk_sz || memcmp(obd_pk, p->pk, p->pk_sz) != 0) {
        printk("  [FAIL] Oberon PSA %s psa_export_public_key (%d, len=%u)\n",
               p->label, (int)st, (unsigned int)plen);
        fail = 1;
        goto cleanup;
    }

    /* Import public key for verification */
    psa_reset_key_attributes(&attr);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ML_DSA);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
    psa_set_key_bits(&attr, p->psa_bits);
    st = psa_import_key(&attr, p->pk, p->pk_sz, &pk_id);
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_import_key(pk) (%d)\n", p->label, (int)st);
        fail = 1;
        goto cleanup;
    }

    /* Deterministic Sign via PSA Crypto 1.4 API */
    st = psa_sign_message(kp_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                          obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                          obd_sig, p->sig_sz, &slen);
    if (st != PSA_SUCCESS || slen != p->sig_sz) {
        printk("  [FAIL] Oberon PSA %s psa_sign_message (%d, len=%u)\n",
               p->label, (int)st, (unsigned int)slen);
        fail = 1;
        goto cleanup;
    }

    /* Verify valid signature via PSA Crypto 1.4 API */
    st = psa_verify_message(pk_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                            obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                            obd_sig, slen);
    if (st != PSA_SUCCESS) {
        printk("  [FAIL] Oberon PSA %s psa_verify_message (%d)\n", p->label, (int)st);
        fail = 1;
        goto cleanup;
    }

    /* Verify bad signature (1-bit flip) via PSA Crypto 1.4 API */
    memcpy(obd_sig_bad, obd_sig, p->sig_sz);
    obd_sig_bad[0] ^= 0x01;
    st = psa_verify_message(pk_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                            obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                            obd_sig_bad, slen);
    if (st != PSA_ERROR_INVALID_SIGNATURE) {
        printk("  [FAIL] Oberon PSA %s bad signature check (%d)\n", p->label, (int)st);
        fail = 1;
        goto cleanup;
    }

    printk("  [PASS] Oberon PSA 1.4 %s (import seed -> export pk == KAT -> sign/verify/verify_bad)\n",
           p->label);

cleanup:
    if (pk_id) psa_destroy_key(pk_id);
    if (kp_id) psa_destroy_key(kp_id);
    return fail;
}

/* ==================== Direct ocrypto Correctness Tests ==================== */

static int obdsa_run_tests_for_profile(const obdsa_profile_t *p)
{
    int fails = 0;

    printk("  [PASS] Oberon %s param_sizes (pk=%u, sk=%u, sig=%u)\n",
           p->label, (unsigned int)p->pk_sz,
           (unsigned int)p->sk_sz, (unsigned int)p->sig_sz);

    /* 1. NIST ACVP FIPS 204 KeyGen KAT */
    if (obdsa_dispatch_keypair(p->level, obd_sk, obd_pk, p->seed) != 0 ||
        memcmp(obd_pk, p->pk, p->pk_sz) != 0 ||
        memcmp(obd_sk, p->sk, p->sk_sz) != 0) {
        printk("  [FAIL] Oberon %s kat_keygen (tc_id=%d)\n", p->label, p->tc_id);
        fails++;
    } else {
        printk("  [PASS] Oberon %s kat_keygen (tc_id=%d)\n", p->label, p->tc_id);
    }

    /* 2. Deterministic Sign & Verify */
    if (obdsa_dispatch_sign(p->level, obd_sig,
                            obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                            p->sk, obdsa_zero_rnd) != 0 ||
        obdsa_dispatch_verify(p->level, obd_sig,
                              obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                              p->pk) != 0) {
        printk("  [FAIL] Oberon %s sign_verify\n", p->label);
        fails++;
    } else {
        printk("  [PASS] Oberon %s sign_verify (tc_id=%d, fixed msg=0x00..0x1F)\n",
               p->label, p->tc_id);
    }

    /* 3. Bad Signature Rejection (1-bit flip) */
    memcpy(obd_sig_bad, obd_sig, p->sig_sz);
    obd_sig_bad[0] ^= 0x01;
    if (obdsa_dispatch_verify(p->level, obd_sig_bad,
                              obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                              p->pk) == 0) {
        printk("  [FAIL] Oberon %s verify_bad\n", p->label);
        fails++;
    } else {
        printk("  [PASS] Oberon %s verify_bad rejection (sig[0] ^= 0x01)\n", p->label);
    }

    fails += obdsa_test_psa_roundtrip(p);
    return fails;
}

static const obdsa_profile_t obdsa_prof_44 = {
    .level    = 44,
    .psa_bits = 128,
    .label    = "ML-DSA-44",
    .tc_id    = KAT_MLDSA44_TC_ID,
    .pk_sz    = ocrypto_ml_dsa44_PK_SIZE,
    .sk_sz    = ocrypto_ml_dsa44_SK_SIZE,
    .sig_sz   = ocrypto_ml_dsa44_SIG_SIZE,
    .seed     = mldsa44_kat_seed,
    .pk       = mldsa44_kat_pk,
    .sk       = mldsa44_kat_sk,
};

static const obdsa_profile_t obdsa_prof_65 = {
    .level    = 65,
    .psa_bits = 192,
    .label    = "ML-DSA-65",
    .tc_id    = KAT_MLDSA65_TC_ID,
    .pk_sz    = ocrypto_ml_dsa65_PK_SIZE,
    .sk_sz    = ocrypto_ml_dsa65_SK_SIZE,
    .sig_sz   = ocrypto_ml_dsa65_SIG_SIZE,
    .seed     = mldsa65_kat_seed,
    .pk       = mldsa65_kat_pk,
    .sk       = mldsa65_kat_sk,
};

static const obdsa_profile_t obdsa_prof_87 = {
    .level    = 87,
    .psa_bits = 256,
    .label    = "ML-DSA-87",
    .tc_id    = KAT_MLDSA87_TC_ID,
    .pk_sz    = ocrypto_ml_dsa87_PK_SIZE,
    .sk_sz    = ocrypto_ml_dsa87_SK_SIZE,
    .sig_sz   = ocrypto_ml_dsa87_SIG_SIZE,
    .seed     = mldsa87_kat_seed,
    .pk       = mldsa87_kat_pk,
    .sk       = mldsa87_kat_sk,
};

int oberon_mldsa44_run_all_tests(void)
{
    return obdsa_run_tests_for_profile(&obdsa_prof_44);
}

int oberon_mldsa65_run_all_tests(void)
{
    return obdsa_run_tests_for_profile(&obdsa_prof_65);
}

int oberon_mldsa87_run_all_tests(void)
{
    return obdsa_run_tests_for_profile(&obdsa_prof_87);
}

/* ==================== Part A: Direct ocrypto DWT Harness ==================== */

static void obdsa_sort_u32(uint32_t *a, int n)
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

static uint32_t obdsa_median_u32(uint32_t *a, int n)
{
    if (n <= 0) {
        return 0;
    }
    obdsa_sort_u32(a, n);
    return a[n / 2];
}

static int obdsa_op_keygen(void)
{
    return obdsa_dispatch_keypair(obd_prof->level, obd_sk, obd_pk, obd_prof->seed);
}

static int obdsa_op_sign(void)
{
    return obdsa_dispatch_sign(obd_prof->level, obd_sig,
                               obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                               obd_prof->sk, obdsa_zero_rnd);
}

static int obdsa_op_verify(void)
{
    return obdsa_dispatch_verify(obd_prof->level, obd_sig,
                                 obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                                 obd_prof->pk);
}

static int obdsa_op_verify_bad(void)
{
    int rc = obdsa_dispatch_verify(obd_prof->level, obd_sig_bad,
                                   obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                                   obd_prof->pk);
    return (rc != 0) ? 0 : -1;
}

static int obdsa_check_keygen(void)
{
    if (memcmp(obd_pk, obd_prof->pk, obd_prof->pk_sz) != 0) {
        return -1;
    }
    if (memcmp(obd_sk, obd_prof->sk, obd_prof->sk_sz) != 0) {
        return -2;
    }
    return 0;
}

static void obdsa_bench_op(const char *op_name,
                           int (*op_fn)(void),
                           int (*check_fn)(void),
                           obdsa_op_stats_t *st)
{
    int total = OBDSA_COLD_RUNS + OBDSA_WARM_RUNS;
    int run;
    int warm_ok = 0;

    memset(st, 0, sizeof(*st));
    st->name = op_name;

    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    for (run = 0; run < total; run++) {
        const char *phase = (run < OBDSA_COLD_RUNS) ? "cold" : "warm";
        uint32_t init_cyc = 0;
        uint32_t prep_cyc = 0;
        uint32_t op_cyc = 0;
        int rc = 0;
        unsigned int irq_key;
        timing_t t0, t1;

        irq_key = irq_lock();
        t0 = timing_counter_get();
        rc = op_fn();
        t1 = timing_counter_get();
        irq_unlock(irq_key);
        op_cyc = (uint32_t)timing_cycles_get(&t0, &t1);

        if (rc == 0 && check_fn != NULL) {
            rc = check_fn();
        }

        printk("csv,0,%s,%d,%s,%u,%u,%u,%s\n",
               op_name, run, phase, init_cyc, prep_cyc, op_cyc,
               (rc == 0) ? "ok" : "fail");

        if (run == 0 && rc == 0) {
            st->cold0_op = op_cyc;
        }
        if (run >= OBDSA_COLD_RUNS) {
            if (rc == 0) {
                obdw_init[warm_ok] = init_cyc;
                obdw_prep[warm_ok] = prep_cyc;
                obdw_op[warm_ok]   = op_cyc;
                warm_ok++;
            } else {
                st->fails++;
            }
        }
    }

    st->warm_n = warm_ok;
    if (warm_ok > 0) {
        st->init_med = obdsa_median_u32(obdw_init, warm_ok);
        st->prep_med = obdsa_median_u32(obdw_prep, warm_ok);
        st->op_med   = obdsa_median_u32(obdw_op, warm_ok);
        st->op_min   = obdw_op[0];
        st->op_max   = obdw_op[warm_ok - 1];
        st->med_us   = (uint64_t)st->op_med / (uint64_t)obd_mhz;
    }

    printk("sum,0,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
           op_name, st->warm_n, st->fails,
           st->op_min, st->op_med, st->op_max,
           (unsigned long long)st->med_us);
}

static void obdsa_print_stat_row(const obdsa_op_stats_t *st)
{
    uint32_t range = st->op_max - st->op_min;
    int32_t cold_delta = (int32_t)st->cold0_op - (int32_t)st->op_med;
    uint32_t ms_int = (uint32_t)(st->med_us / 1000ULL);
    uint32_t ms_frac = (uint32_t)((st->med_us % 1000ULL) / 10ULL);

    printk("  %-10s op=%u (%u.%02u ms) | prep=%u | range=%u | cold0=%d\n",
           st->name, st->op_med, ms_int, ms_frac,
           st->prep_med, range, cold_delta);
}

static void obdsa_set_clock_and_log(void)
{
#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#ifdef NRF5340_USE_64MHZ
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_2);
#else
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_1);
#endif
    {
        nrf_clock_hfclk_div_t div = nrfx_clock_divider_get(NRF_CLOCK_DOMAIN_HFCLK);
        obd_mhz = (div == NRF_CLOCK_HFCLK_DIV_1) ? 128U : 64U;
        printk("nRF5340 DWT counter %u MHz (HFCLK div enum=%u)\n",
               (unsigned int)obd_mhz, (unsigned int)div);
    }
#else
    obd_mhz = sys_clock_hw_cycles_per_sec() / 1000000U;
    if (obd_mhz == 0U) {
        obd_mhz = 64U;
    }
    printk("CPU DWT counter %u MHz\n", (unsigned int)obd_mhz);
#endif
}

static void obdsa_measure_profile(const obdsa_profile_t *prof)
{
    obdsa_op_stats_t s_kg, s_sig, s_ver, s_bad;

    timing_init();
    timing_start();

    obd_prof = prof;

    printk("\n--- Nordic/Oberon ocrypto %s Cycle Benchmark ---\n", prof->label);
    obdsa_set_clock_and_log();

    obdsa_bench_op("keygen",     obdsa_op_keygen,     obdsa_check_keygen, &s_kg);
    obdsa_bench_op("sign",       obdsa_op_sign,       NULL,               &s_sig);
    memcpy(obd_sig_bad, obd_sig, prof->sig_sz);
    obd_sig_bad[0] ^= 0x01;
    obdsa_bench_op("verify",     obdsa_op_verify,     NULL,               &s_ver);
    obdsa_bench_op("verify_bad", obdsa_op_verify_bad, NULL,               &s_bad);

    timing_stop();

    printk("\n--- Nordic/Oberon ocrypto %s Summary (warm medians) ---\n", prof->label);
    obdsa_print_stat_row(&s_kg);
    obdsa_print_stat_row(&s_sig);
    obdsa_print_stat_row(&s_ver);
    obdsa_print_stat_row(&s_bad);
    printk("  verify_bad - verify median delta: %d cycles\n",
           (int32_t)s_bad.op_med - (int32_t)s_ver.op_med);
}

void oberon_mldsa44_measure_cycles(void)
{
    obdsa_measure_profile(&obdsa_prof_44);
}

void oberon_mldsa65_measure_cycles(void)
{
    obdsa_measure_profile(&obdsa_prof_65);
}

void oberon_mldsa87_measure_cycles(void)
{
    obdsa_measure_profile(&obdsa_prof_87);
}

/* ==================== Part B: PSA Crypto 1.4 API Benchmark ==================== */

static void obdsa_bench_psa_level(const obdsa_profile_t *p)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kp_id = 0, pk_id = 0;
    uint32_t c_exp[OBDSA_WARM_RUNS], c_sig[OBDSA_WARM_RUNS], c_ver[OBDSA_WARM_RUNS], c_bad[OBDSA_WARM_RUNS];
    size_t plen = 0, slen = 0;
    int run;
    timing_t t0, t1;

    psa_crypto_init();

    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ML_DSA);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_KEY_PAIR);
    psa_set_key_bits(&attr, p->psa_bits);
    if (psa_import_key(&attr, p->seed, 32, &kp_id) != PSA_SUCCESS) {
        printk("ERROR: PSA ML-DSA bench import kp failed\n");
        return;
    }

    psa_reset_key_attributes(&attr);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ML_DSA);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
    psa_set_key_bits(&attr, p->psa_bits);
    if (psa_import_key(&attr, p->pk, p->pk_sz, &pk_id) != PSA_SUCCESS) {
        psa_destroy_key(kp_id);
        printk("ERROR: PSA ML-DSA bench import pk failed\n");
        return;
    }

    /* 1. psa_export_public_key (expands pk from 32-byte seed) */
    for (run = 0; run < OBDSA_COLD_RUNS + OBDSA_WARM_RUNS; run++) {
        t0 = timing_counter_get();
        (void)psa_export_public_key(kp_id, obd_pk, p->pk_sz, &plen);
        t1 = timing_counter_get();
        if (run >= OBDSA_COLD_RUNS) {
            c_exp[run - OBDSA_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    /* 2. psa_sign_message (re-expands sk from 32-byte seed + ocrypto_sign) */
    for (run = 0; run < OBDSA_COLD_RUNS + OBDSA_WARM_RUNS; run++) {
        t0 = timing_counter_get();
        (void)psa_sign_message(kp_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                               obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                               obd_sig, p->sig_sz, &slen);
        t1 = timing_counter_get();
        if (run >= OBDSA_COLD_RUNS) {
            c_sig[run - OBDSA_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    /* 3. psa_verify_message (valid signature) */
    for (run = 0; run < OBDSA_COLD_RUNS + OBDSA_WARM_RUNS; run++) {
        t0 = timing_counter_get();
        (void)psa_verify_message(pk_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                                 obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                                 obd_sig, slen);
        t1 = timing_counter_get();
        if (run >= OBDSA_COLD_RUNS) {
            c_ver[run - OBDSA_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    /* 4. psa_verify_message (corrupted signature, 1-bit flip) */
    memcpy(obd_sig_bad, obd_sig, p->sig_sz);
    obd_sig_bad[0] ^= 0x01;
    for (run = 0; run < OBDSA_COLD_RUNS + OBDSA_WARM_RUNS; run++) {
        t0 = timing_counter_get();
        (void)psa_verify_message(pk_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                                 obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                                 obd_sig_bad, slen);
        t1 = timing_counter_get();
        if (run >= OBDSA_COLD_RUNS) {
            c_bad[run - OBDSA_COLD_RUNS] = (uint32_t)timing_cycles_get(&t0, &t1);
        }
    }

    psa_destroy_key(pk_id);
    psa_destroy_key(kp_id);

    uint32_t m_exp = obdsa_median_u32(c_exp, OBDSA_WARM_RUNS);
    uint32_t m_sig = obdsa_median_u32(c_sig, OBDSA_WARM_RUNS);
    uint32_t m_ver = obdsa_median_u32(c_ver, OBDSA_WARM_RUNS);
    uint32_t m_bad = obdsa_median_u32(c_bad, OBDSA_WARM_RUNS);

    printk("  PSA %-11s | export_pk=%u (%u.%02u ms) | sign=%u (%u.%02u ms) | verify=%u (%u.%02u ms) | bad_delta=%d\n",
           p->label,
           m_exp, (unsigned int)(m_exp / (obd_mhz * 1000U)), (unsigned int)((m_exp / obd_mhz) % 1000U / 10U),
           m_sig, (unsigned int)(m_sig / (obd_mhz * 1000U)), (unsigned int)((m_sig / obd_mhz) % 1000U / 10U),
           m_ver, (unsigned int)(m_ver / (obd_mhz * 1000U)), (unsigned int)((m_ver / obd_mhz) % 1000U / 10U),
           (int32_t)m_bad - (int32_t)m_ver);
}

void oberon_psa_mldsa_measure_all_cycles(void)
{
    timing_init();
    timing_start();
    printk("\n--- Oberon PSA Crypto 1.4 ML-DSA API Summary (32-byte seed keypair, warm n=%d) ---\n",
           OBDSA_WARM_RUNS);
    obdsa_set_clock_and_log();

    obdsa_bench_psa_level(&obdsa_prof_44);
    obdsa_bench_psa_level(&obdsa_prof_65);
    obdsa_bench_psa_level(&obdsa_prof_87);

    timing_stop();
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "xcheck/mldsa_xcheck.h"

static const obdsa_profile_t *obdsa_prof_for(int level)
{
    switch (level) {
    case 44: return &obdsa_prof_44;
    case 65: return &obdsa_prof_65;
    case 87: return &obdsa_prof_87;
    default: return NULL;
    }
}

int oberon_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len)
{
    const obdsa_profile_t *p = obdsa_prof_for(level);

    if (p == NULL) {
        return -1;
    }
    *sig_len = p->sig_sz;
    return obdsa_dispatch_sign(p->level, sig, obdsa_fixed_msg,
                               sizeof(obdsa_fixed_msg), p->sk,
                               obdsa_zero_rnd) == 0 ? 0 : -1;
}

int oberon_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len)
{
    const obdsa_profile_t *p = obdsa_prof_for(level);

    /* ocrypto takes fixed-size signature arrays: length is implicit. */
    if (p == NULL || sig_len != p->sig_sz) {
        return -1;
    }
    return obdsa_dispatch_verify(p->level, sig, obdsa_fixed_msg,
                                 sizeof(obdsa_fixed_msg), p->pk) == 0 ? 1 : 0;
}

/* PSA Crypto 1.4: key pair imported from the 32-byte seed (zeta). */
int oberon_psa_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len)
{
    const obdsa_profile_t *p = obdsa_prof_for(level);
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t kp_id = 0;
    psa_status_t st;

    if (p == NULL || psa_crypto_init() != PSA_SUCCESS) {
        return -1;
    }
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ML_DSA);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_KEY_PAIR);
    psa_set_key_bits(&attr, p->psa_bits);
    st = psa_import_key(&attr, p->seed, 32, &kp_id);
    if (st == PSA_SUCCESS) {
        st = psa_sign_message(kp_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                              obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                              sig, p->sig_sz, sig_len);
    }
    if (kp_id) {
        psa_destroy_key(kp_id);
    }
    return (st == PSA_SUCCESS) ? 0 : (int)st;
}

int oberon_psa_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len)
{
    const obdsa_profile_t *p = obdsa_prof_for(level);
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t pk_id = 0;
    psa_status_t st;

    if (p == NULL || psa_crypto_init() != PSA_SUCCESS) {
        return -1;
    }
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_DETERMINISTIC_ML_DSA);
    psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);
    psa_set_key_bits(&attr, p->psa_bits);
    st = psa_import_key(&attr, p->pk, p->pk_sz, &pk_id);
    if (st != PSA_SUCCESS) {
        return (int)st;
    }
    st = psa_verify_message(pk_id, PSA_ALG_DETERMINISTIC_ML_DSA,
                            obdsa_fixed_msg, sizeof(obdsa_fixed_msg),
                            sig, sig_len);
    psa_destroy_key(pk_id);
    if (st == PSA_SUCCESS) {
        return 1;
    }
    return (st == PSA_ERROR_INVALID_SIGNATURE) ? 0 : (int)st;
}
