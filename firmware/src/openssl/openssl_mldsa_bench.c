/*
 * OpenSSL 3.5 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204) correctness tests
 * and DWT cycle measurement harness for Zephyr.
 *
 * Uses the exact same KAT vectors, fixed message 0x00..0x1F, deterministic
 * 32-byte zero rnd seed, 1-bit signature corruption (sig[0] ^= 0x01), 3 cold +
 * 20 warm IRQ-locked DWT windows, and csv/sum format as the wolfSSL harness.
 */

#include "openssl_mldsa_bench.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include <crypto/evp.h>
#include <crypto/ml_dsa.h>

#include "KATs/kat_mldsa.h"

#define ODSA_COLD_RUNS 3
#define ODSA_WARM_RUNS 20

#define ODSA_MAX_PK_SZ  KAT_MLDSA87_PK_BYTES
#define ODSA_MAX_SK_SZ  KAT_MLDSA87_SK_BYTES
#define ODSA_MAX_SIG_SZ KAT_MLDSA87_SIG_BYTES

typedef struct {
    int            evp_type;
    const char    *label;
    int            tc_id;
    size_t         pk_sz;
    size_t         sk_sz;
    size_t         sig_sz;
    const uint8_t *seed;
    const uint8_t *pk;
    const uint8_t *sk;
} odsa_profile_t;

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
} odsa_op_stats_t;

static const uint8_t odsa_fixed_msg[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

static const uint8_t odsa_zero_rnd[32] = { 0 };

#include "bench_scratch.h"

static const odsa_profile_t *od_prof;
static ML_DSA_KEY *od_key;
typedef struct {
    uint8_t f_sig[ODSA_MAX_SIG_SZ];
    uint8_t f_sig_bad[ODSA_MAX_SIG_SZ];
} odsa_ws_t;
BUILD_ASSERT(sizeof(odsa_ws_t) <= BENCH_SCRATCH_BYTES, "odsa_ws_t exceeds BENCH_SCRATCH_BYTES");

#define odsa_ws    (*(odsa_ws_t *)g_bench_scratch)
#define od_sig     (odsa_ws.f_sig)
#define od_sig_bad (odsa_ws.f_sig_bad)
static size_t      od_sig_len;

static uint32_t odw_init[ODSA_WARM_RUNS];
static uint32_t odw_prep[ODSA_WARM_RUNS];
static uint32_t odw_op[ODSA_WARM_RUNS];

/* ==================== Correctness Tests ==================== */

static int odsa_run_tests_for_profile(const odsa_profile_t *p)
{
    int fails = 0;
    const ML_DSA_PARAMS *params;
    ML_DSA_KEY *key = NULL;
    size_t sig_len = 0;
    int ok;

    /* 1. Parameter sizes */
    params = ossl_ml_dsa_params_get(p->evp_type);
    if (params == NULL ||
        params->pk_len  != p->pk_sz ||
        params->sk_len  != p->sk_sz ||
        params->sig_len != p->sig_sz) {
        printk("  [FAIL] OpenSSL %s param_sizes\n", p->label);
        fails++;
    } else {
        printk("  [PASS] OpenSSL %s param_sizes (pk=%u, sk=%u, sig=%u)\n",
               p->label, (unsigned int)params->pk_len,
               (unsigned int)params->sk_len, (unsigned int)params->sig_len);
    }

    /* 2. NIST ACVP FIPS 204 KeyGen KAT */
    ok = 0;
    key = ossl_ml_dsa_key_new(NULL, NULL, p->evp_type);
    if (key != NULL &&
        ossl_ml_dsa_set_prekey(key, 0, 0, p->seed, 32, NULL, 0) == 1 &&
        ossl_ml_dsa_generate_key(key) == 1 &&
        ossl_ml_dsa_key_get_pub(key) != NULL &&
        ossl_ml_dsa_key_get_priv(key) != NULL &&
        memcmp(ossl_ml_dsa_key_get_pub(key), p->pk, p->pk_sz) == 0 &&
        memcmp(ossl_ml_dsa_key_get_priv(key), p->sk, p->sk_sz) == 0) {
        ok = 1;
    }
    ossl_ml_dsa_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s kat_keygen (tc_id=%d)\n", p->label, p->tc_id);
        fails++;
    } else {
        printk("  [PASS] OpenSSL %s kat_keygen (tc_id=%d)\n", p->label, p->tc_id);
    }

    /* 3. Deterministic Sign & Verify */
    ok = 0;
    key = ossl_ml_dsa_key_new(NULL, NULL, p->evp_type);
    if (key != NULL &&
        ossl_ml_dsa_sk_decode(key, p->sk, p->sk_sz) == 1 &&
        ossl_ml_dsa_sign(key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                         NULL, 0, odsa_zero_rnd, sizeof(odsa_zero_rnd), 1,
                         od_sig, &sig_len, p->sig_sz) == 1 &&
        sig_len == p->sig_sz) {
        ok = 1;
    }
    ossl_ml_dsa_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s det_sign\n", p->label);
        return fails + 1;
    }

    ok = 0;
    key = ossl_ml_dsa_key_new(NULL, NULL, p->evp_type);
    if (key != NULL &&
        ossl_ml_dsa_pk_decode(key, p->pk, p->pk_sz) == 1 &&
        ossl_ml_dsa_verify(key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                           NULL, 0, 1, od_sig, p->sig_sz) == 1) {
        ok = 1;
    }
    ossl_ml_dsa_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s sign_verify\n", p->label);
        fails++;
    } else {
        printk("  [PASS] OpenSSL %s sign_verify (tc_id=%d, fixed msg=0x00..0x1F)\n",
               p->label, p->tc_id);
    }

    /* 4. Bad Signature Rejection (1-bit flip) */
    memcpy(od_sig_bad, od_sig, p->sig_sz);
    od_sig_bad[0] ^= 0x01;

    ok = 0;
    key = ossl_ml_dsa_key_new(NULL, NULL, p->evp_type);
    if (key != NULL &&
        ossl_ml_dsa_pk_decode(key, p->pk, p->pk_sz) == 1 &&
        ossl_ml_dsa_verify(key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                           NULL, 0, 1, od_sig_bad, p->sig_sz) == 0) {
        ok = 1;
    }
    ossl_ml_dsa_key_free(key);
    if (!ok) {
        printk("  [FAIL] OpenSSL %s verify_bad\n", p->label);
        fails++;
    } else {
        printk("  [PASS] OpenSSL %s verify_bad rejection (sig[0] ^= 0x01)\n", p->label);
    }

    printk("OpenSSL 3.5 %s test summary: %s (%d failures)\n",
           p->label, (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

static const odsa_profile_t odsa_prof_44 = {
    .evp_type = EVP_PKEY_ML_DSA_44,
    .label    = "ML-DSA-44",
    .tc_id    = KAT_MLDSA44_TC_ID,
    .pk_sz    = KAT_MLDSA44_PK_BYTES,
    .sk_sz    = KAT_MLDSA44_SK_BYTES,
    .sig_sz   = KAT_MLDSA44_SIG_BYTES,
    .seed     = mldsa44_kat_seed,
    .pk       = mldsa44_kat_pk,
    .sk       = mldsa44_kat_sk,
};

static const odsa_profile_t odsa_prof_65 = {
    .evp_type = EVP_PKEY_ML_DSA_65,
    .label    = "ML-DSA-65",
    .tc_id    = KAT_MLDSA65_TC_ID,
    .pk_sz    = KAT_MLDSA65_PK_BYTES,
    .sk_sz    = KAT_MLDSA65_SK_BYTES,
    .sig_sz   = KAT_MLDSA65_SIG_BYTES,
    .seed     = mldsa65_kat_seed,
    .pk       = mldsa65_kat_pk,
    .sk       = mldsa65_kat_sk,
};

static const odsa_profile_t odsa_prof_87 = {
    .evp_type = EVP_PKEY_ML_DSA_87,
    .label    = "ML-DSA-87",
    .tc_id    = KAT_MLDSA87_TC_ID,
    .pk_sz    = KAT_MLDSA87_PK_BYTES,
    .sk_sz    = KAT_MLDSA87_SK_BYTES,
    .sig_sz   = KAT_MLDSA87_SIG_BYTES,
    .seed     = mldsa87_kat_seed,
    .pk       = mldsa87_kat_pk,
    .sk       = mldsa87_kat_sk,
};

int openssl_mldsa44_run_all_tests(void)
{
    return odsa_run_tests_for_profile(&odsa_prof_44);
}

int openssl_mldsa65_run_all_tests(void)
{
    return odsa_run_tests_for_profile(&odsa_prof_65);
}

int openssl_mldsa87_run_all_tests(void)
{
    return odsa_run_tests_for_profile(&odsa_prof_87);
}

/* ==================== DWT Cycle Benchmark ==================== */

static int odsa_call_init(void)
{
    od_key = ossl_ml_dsa_key_new(NULL, NULL, od_prof->evp_type);
    return (od_key != NULL) ? 0 : -1;
}

static int odsa_call_prep_keygen(void)
{
    return (ossl_ml_dsa_set_prekey(od_key, 0, 0, od_prof->seed, 32, NULL, 0) == 1) ? 0 : -1;
}

static int odsa_call_prep_sign(void)
{
    return (ossl_ml_dsa_sk_decode(od_key, od_prof->sk, od_prof->sk_sz) == 1) ? 0 : -1;
}

static int odsa_call_prep_verify(void)
{
    return (ossl_ml_dsa_pk_decode(od_key, od_prof->pk, od_prof->pk_sz) == 1) ? 0 : -1;
}

static int odsa_call_keygen(void)
{
    return (ossl_ml_dsa_generate_key(od_key) == 1) ? 0 : -1;
}

static int odsa_call_sign(void)
{
    od_sig_len = 0;
    return (ossl_ml_dsa_sign(od_key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                             NULL, 0, odsa_zero_rnd, sizeof(odsa_zero_rnd), 1,
                             od_sig, &od_sig_len, od_prof->sig_sz) == 1) ? 0 : -1;
}

static int odsa_call_verify(void)
{
    return (ossl_ml_dsa_verify(od_key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                               NULL, 0, 1, od_sig, od_prof->sig_sz) == 1) ? 0 : -1;
}

static int odsa_call_verify_bad(void)
{
    return (ossl_ml_dsa_verify(od_key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                               NULL, 0, 1, od_sig_bad, od_prof->sig_sz) == 0) ? 0 : -1;
}

static int odsa_check_keygen(void)
{
    const uint8_t *pub = ossl_ml_dsa_key_get_pub(od_key);
    const uint8_t *prv = ossl_ml_dsa_key_get_priv(od_key);
    if (pub == NULL || prv == NULL) {
        return -10;
    }
    if (memcmp(pub, od_prof->pk, od_prof->pk_sz) != 0) {
        return -1;
    }
    if (memcmp(prv, od_prof->sk, od_prof->sk_sz) != 0) {
        return -2;
    }
    return 0;
}

static int odsa_check_sign(void)
{
    return (od_sig_len == od_prof->sig_sz) ? 0 : -3;
}

static uint32_t odsa_measure_window(int (*fn)(void), int *ret)
{
    timing_t t0, t1;
    unsigned int lock = irq_lock();

    t0 = timing_counter_get();
    *ret = fn();
    t1 = timing_counter_get();

    irq_unlock(lock);
    return (uint32_t)timing_cycles_get(&t0, &t1);
}

static void odsa_sort_u32(uint32_t *a, int n)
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

static int odsa_benchmark_op(uint32_t round, const char *name,
                             int (*prep)(void), int (*op)(void),
                             int (*check)(void), odsa_op_stats_t *out)
{
    int fails = 0;
    int n = 0;

    memset(out, 0, sizeof(*out));
    out->name = name;

    for (int i = 0; i < ODSA_COLD_RUNS + ODSA_WARM_RUNS; i++) {
        uint32_t c_init = 0, c_prep = 0, c_op = 0;
        int ret;

        od_key = NULL;
        c_init = odsa_measure_window(odsa_call_init, &ret);
        if (ret == 0 && prep != NULL) {
            c_prep = odsa_measure_window(prep, &ret);
        }
        if (ret == 0) {
            c_op = odsa_measure_window(op, &ret);
        }
        if (ret == 0 && check != NULL) {
            ret = check();
        }
        ossl_ml_dsa_key_free(od_key);
        od_key = NULL;

        printk("csv,%u,%s,%d,%s,%u,%u,%u,%s\n",
               round, name, i, (i < ODSA_COLD_RUNS) ? "cold" : "warm",
               c_init, c_prep, c_op, (ret == 0) ? "ok" : "FAIL");

        if (ret != 0) {
            printk("  error %d\n", ret);
            fails++;
            continue;
        }
        if (i == 0) {
            out->cold0_op = c_op;
        }
        if (i >= ODSA_COLD_RUNS) {
            odw_init[n] = c_init;
            odw_prep[n] = c_prep;
            odw_op[n]   = c_op;
            n++;
        }
    }

    out->warm_n = n;
    out->fails  = fails;

    if (n > 0) {
        odsa_sort_u32(odw_init, n);
        odsa_sort_u32(odw_prep, n);
        odsa_sort_u32(odw_op, n);

        out->init_med = odw_init[n / 2];
        out->prep_med = odw_prep[n / 2];
        out->op_min   = odw_op[0];
        out->op_med   = odw_op[n / 2];
        out->op_max   = odw_op[n - 1];
        out->med_us   = timing_cycles_to_ns(out->op_med) / 1000;

        printk("sum,%u,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
               round, name, n, fails,
               out->op_min, out->op_med, out->op_max,
               (unsigned long long)out->med_us);
    }

    return fails;
}

static void odsa_print_report(const char *label, uint32_t mhz,
                              const odsa_op_stats_t *st, int count)
{
    printk("\n--- OpenSSL 3.5 %s Summary (clock=%u MHz, warm n=%d) ---\n",
           label, mhz, ODSA_WARM_RUNS);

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

    if (st[0].op_med > 0 && st[1].op_med > 0) {
        uint32_t ratio_x100 = (uint32_t)(((uint64_t)st[1].op_med * 100) / st[0].op_med);
        printk("  sign/keygen ratio (op): %u.%02ux\n",
               ratio_x100 / 100, ratio_x100 % 100);
    }
    if (st[2].op_med > 0 && st[3].op_med > 0) {
        int32_t rej_delta = (int32_t)st[3].op_med - (int32_t)st[2].op_med;
        printk("  verify_bad - verify median delta: %d cycles\n", rej_delta);
    }
}

static void odsa_configure_clock(void)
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

static int odsa_run_benchmark(const odsa_profile_t *prof)
{
    odsa_op_stats_t stats[4];
    uint32_t round = 0;
    uint32_t mhz;
    int fails = 0;

    od_prof = prof;
    odsa_configure_clock();

    timing_init();
    timing_start();
    mhz = timing_freq_get_mhz();

    printk("\n[OpenSSL 3.5 %s] round %u, KAT tc_id=%d, counter %u MHz\n",
           prof->label, round, prof->tc_id, mhz);
    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    fails += odsa_benchmark_op(round, "keygen", odsa_call_prep_keygen,
                               odsa_call_keygen, odsa_check_keygen, &stats[0]);
    fails += odsa_benchmark_op(round, "sign", odsa_call_prep_sign,
                               odsa_call_sign, odsa_check_sign, &stats[1]);
    fails += odsa_benchmark_op(round, "verify", odsa_call_prep_verify,
                               odsa_call_verify, NULL, &stats[2]);

    memcpy(od_sig_bad, od_sig, prof->sig_sz);
    od_sig_bad[0] ^= 0x01;
    fails += odsa_benchmark_op(round, "verify_bad", odsa_call_prep_verify,
                               odsa_call_verify_bad, NULL, &stats[3]);

    printk("round %u fails=%d\n", round, fails);
    odsa_print_report(prof->label, mhz, stats, 4);

    return fails;
}

int openssl_mldsa44_measure_cycles(void)
{
    return odsa_run_benchmark(&odsa_prof_44);
}

int openssl_mldsa65_measure_cycles(void)
{
    return odsa_run_benchmark(&odsa_prof_65);
}

int openssl_mldsa87_measure_cycles(void)
{
    return odsa_run_benchmark(&odsa_prof_87);
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "xcheck/mldsa_xcheck.h"

static const odsa_profile_t *odsa_prof_for(int level)
{
    switch (level) {
    case 44: return &odsa_prof_44;
    case 65: return &odsa_prof_65;
    case 87: return &odsa_prof_87;
    default: return NULL;
    }
}

int openssl_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len)
{
    const odsa_profile_t *p = odsa_prof_for(level);
    ML_DSA_KEY *key;
    int ok = 0;

    if (p == NULL) {
        return -1;
    }
    *sig_len = 0;
    key = ossl_ml_dsa_key_new(NULL, NULL, p->evp_type);
    if (key != NULL &&
        ossl_ml_dsa_sk_decode(key, p->sk, p->sk_sz) == 1 &&
        ossl_ml_dsa_sign(key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                         NULL, 0, odsa_zero_rnd, sizeof(odsa_zero_rnd), 1,
                         sig, sig_len, p->sig_sz) == 1) {
        ok = 1;
    }
    ossl_ml_dsa_key_free(key);
    return ok ? 0 : -1;
}

int openssl_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len)
{
    const odsa_profile_t *p = odsa_prof_for(level);
    ML_DSA_KEY *key;
    int res;

    if (p == NULL) {
        return -1;
    }
    key = ossl_ml_dsa_key_new(NULL, NULL, p->evp_type);
    if (key == NULL || ossl_ml_dsa_pk_decode(key, p->pk, p->pk_sz) != 1) {
        ossl_ml_dsa_key_free(key);
        return -1;
    }
    res = ossl_ml_dsa_verify(key, 0, odsa_fixed_msg, sizeof(odsa_fixed_msg),
                             NULL, 0, 1, sig, sig_len);
    ossl_ml_dsa_key_free(key);
    return (res == 1) ? 1 : 0;
}
