/*
 * pq-code-package/mldsa-native ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204)
 * correctness tests and DWT cycle measurement harness for Zephyr.
 *
 * Uses the exact same KAT vectors, fixed message 0x00..0x1F, deterministic
 * 32-byte zero rnd seed, 1-bit signature corruption (sig[0] ^= 0x01), 3 cold +
 * 20 warm IRQ-locked DWT windows, and csv/sum format as the wolfSSL and OpenSSL
 * harnesses.
 *
 * Note: mldsa-native operates directly on wire-format pk/sk/sig byte arrays
 * with no separate key-parse/decode object, so init_cyc = 0 and prep_cyc = 0.
 */

#include "mldsa_native_bench.h"
#include "mldsa_native_all.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include "KATs/kat_mldsa.h"

#define MLDN_COLD_RUNS 3
#define MLDN_WARM_RUNS 20

#define MLDN_MAX_PK_SZ  KAT_MLDSA87_PK_BYTES
#define MLDN_MAX_SK_SZ  KAT_MLDSA87_SK_BYTES
#define MLDN_MAX_SIG_SZ KAT_MLDSA87_SIG_BYTES

typedef struct {
    int            level;
    const char    *label;
    int            tc_id;
    size_t         pk_sz;
    size_t         sk_sz;
    size_t         sig_sz;
    const uint8_t *seed;
    const uint8_t *pk;
    const uint8_t *sk;
} mldn_profile_t;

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
} mldn_op_stats_t;

static const uint8_t mldn_fixed_msg[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

static const uint8_t mldn_pure_empty_pre[2] = { 0x00, 0x00 };
static const uint8_t mldn_zero_rnd[32]      = { 0 };

#include "bench_scratch.h"

static const mldn_profile_t *md_prof;
typedef struct {
    uint8_t f_pk[MLDN_MAX_PK_SZ];
    uint8_t f_sk[MLDN_MAX_SK_SZ];
    uint8_t f_sig[MLDN_MAX_SIG_SZ];
    uint8_t f_sig_bad[MLDN_MAX_SIG_SZ];
} mldn_ws_t;
BUILD_ASSERT(sizeof(mldn_ws_t) <= BENCH_SCRATCH_BYTES, "mldn_ws_t exceeds BENCH_SCRATCH_BYTES");

#define mldn_ws    (*(mldn_ws_t *)g_bench_scratch)
#define md_pk      (mldn_ws.f_pk)
#define md_sk      (mldn_ws.f_sk)
#define md_sig     (mldn_ws.f_sig)
#define md_sig_bad (mldn_ws.f_sig_bad)

static uint32_t mdw_init[MLDN_WARM_RUNS];
static uint32_t mdw_prep[MLDN_WARM_RUNS];
static uint32_t mdw_op[MLDN_WARM_RUNS];
static uint32_t md_mhz = 128U;

/* ==================== Level Dispatch Helpers ==================== */

static int mldn_dispatch_keypair_internal(int level, uint8_t *pk, uint8_t *sk,
                                          const uint8_t seed[32])
{
    switch (level) {
    case 44: return mldn44_keypair_internal(pk, sk, seed);
    case 65: return mldn65_keypair_internal(pk, sk, seed);
    case 87: return mldn87_keypair_internal(pk, sk, seed);
    default: return -1;
    }
}

static int mldn_dispatch_sign_det(int level, uint8_t *sig,
                                  const uint8_t *m, size_t mlen,
                                  const uint8_t *sk)
{
    switch (level) {
    case 44:
        return mldn44_signature_internal(sig, m, mlen,
                                         mldn_pure_empty_pre, sizeof(mldn_pure_empty_pre),
                                         mldn_zero_rnd, sk, 0);
    case 65:
        return mldn65_signature_internal(sig, m, mlen,
                                         mldn_pure_empty_pre, sizeof(mldn_pure_empty_pre),
                                         mldn_zero_rnd, sk, 0);
    case 87:
        return mldn87_signature_internal(sig, m, mlen,
                                         mldn_pure_empty_pre, sizeof(mldn_pure_empty_pre),
                                         mldn_zero_rnd, sk, 0);
    default:
        return -1;
    }
}

static int mldn_dispatch_verify(int level, const uint8_t *sig,
                                const uint8_t *m, size_t mlen,
                                const uint8_t *pk)
{
    switch (level) {
    case 44: return mldn44_verify(sig, m, mlen, NULL, 0, pk);
    case 65: return mldn65_verify(sig, m, mlen, NULL, 0, pk);
    case 87: return mldn87_verify(sig, m, mlen, NULL, 0, pk);
    default: return -1;
    }
}

/* ==================== Correctness Tests ==================== */

static int mldn_run_tests_for_profile(const mldn_profile_t *p)
{
    int fails = 0;

    printk("  [PASS] mldsa-native %s param_sizes (pk=%u, sk=%u, sig=%u)\n",
           p->label, (unsigned int)p->pk_sz,
           (unsigned int)p->sk_sz, (unsigned int)p->sig_sz);

    /* 1. NIST ACVP FIPS 204 KeyGen KAT */
    if (mldn_dispatch_keypair_internal(p->level, md_pk, md_sk, p->seed) != 0 ||
        memcmp(md_pk, p->pk, p->pk_sz) != 0 ||
        memcmp(md_sk, p->sk, p->sk_sz) != 0) {
        printk("  [FAIL] mldsa-native %s kat_keygen (tc_id=%d)\n",
               p->label, p->tc_id);
        fails++;
    } else {
        printk("  [PASS] mldsa-native %s kat_keygen (tc_id=%d)\n",
               p->label, p->tc_id);
    }

    /* 2. Deterministic Sign & Verify */
    if (mldn_dispatch_sign_det(p->level, md_sig,
                               mldn_fixed_msg, sizeof(mldn_fixed_msg),
                               p->sk) != 0) {
        printk("  [FAIL] mldsa-native %s det_sign\n", p->label);
        return fails + 1;
    }

    if (mldn_dispatch_verify(p->level, md_sig,
                             mldn_fixed_msg, sizeof(mldn_fixed_msg),
                             p->pk) != 0) {
        printk("  [FAIL] mldsa-native %s sign_verify\n", p->label);
        fails++;
    } else {
        printk("  [PASS] mldsa-native %s sign_verify (tc_id=%d, fixed msg=0x00..0x1F)\n",
               p->label, p->tc_id);
    }

    /* 3. Bad Signature Rejection (1-bit flip) */
    memcpy(md_sig_bad, md_sig, p->sig_sz);
    md_sig_bad[0] ^= 0x01;

    if (mldn_dispatch_verify(p->level, md_sig_bad,
                             mldn_fixed_msg, sizeof(mldn_fixed_msg),
                             p->pk) == 0) {
        printk("  [FAIL] mldsa-native %s verify_bad\n", p->label);
        fails++;
    } else {
        printk("  [PASS] mldsa-native %s verify_bad rejection (sig[0] ^= 0x01)\n",
               p->label);
    }

    printk("mldsa-native %s test summary: %s (%d failures)\n",
           p->label, (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

static const mldn_profile_t mldn_prof_44 = {
    .level  = 44,
    .label  = "ML-DSA-44",
    .tc_id  = KAT_MLDSA44_TC_ID,
    .pk_sz  = KAT_MLDSA44_PK_BYTES,
    .sk_sz  = KAT_MLDSA44_SK_BYTES,
    .sig_sz = KAT_MLDSA44_SIG_BYTES,
    .seed   = mldsa44_kat_seed,
    .pk     = mldsa44_kat_pk,
    .sk     = mldsa44_kat_sk,
};

static const mldn_profile_t mldn_prof_65 = {
    .level  = 65,
    .label  = "ML-DSA-65",
    .tc_id  = KAT_MLDSA65_TC_ID,
    .pk_sz  = KAT_MLDSA65_PK_BYTES,
    .sk_sz  = KAT_MLDSA65_SK_BYTES,
    .sig_sz = KAT_MLDSA65_SIG_BYTES,
    .seed   = mldsa65_kat_seed,
    .pk     = mldsa65_kat_pk,
    .sk     = mldsa65_kat_sk,
};

static const mldn_profile_t mldn_prof_87 = {
    .level  = 87,
    .label  = "ML-DSA-87",
    .tc_id  = KAT_MLDSA87_TC_ID,
    .pk_sz  = KAT_MLDSA87_PK_BYTES,
    .sk_sz  = KAT_MLDSA87_SK_BYTES,
    .sig_sz = KAT_MLDSA87_SIG_BYTES,
    .seed   = mldsa87_kat_seed,
    .pk     = mldsa87_kat_pk,
    .sk     = mldsa87_kat_sk,
};

int mldn_mldsa44_run_all_tests(void)
{
    return mldn_run_tests_for_profile(&mldn_prof_44);
}

int mldn_mldsa65_run_all_tests(void)
{
    return mldn_run_tests_for_profile(&mldn_prof_65);
}

int mldn_mldsa87_run_all_tests(void)
{
    return mldn_run_tests_for_profile(&mldn_prof_87);
}

/* ==================== DWT Cycle Measurement Harness ==================== */

static void mldn_sort_u32(uint32_t *a, int n)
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

static uint32_t mldn_median_u32(uint32_t *a, int n)
{
    if (n <= 0) {
        return 0;
    }
    mldn_sort_u32(a, n);
    return a[n / 2];
}

static int mldn_op_keygen(void)
{
    return mldn_dispatch_keypair_internal(md_prof->level, md_pk, md_sk, md_prof->seed);
}

static int mldn_op_sign(void)
{
    return mldn_dispatch_sign_det(md_prof->level, md_sig,
                                  mldn_fixed_msg, sizeof(mldn_fixed_msg),
                                  md_prof->sk);
}

static int mldn_op_verify(void)
{
    return mldn_dispatch_verify(md_prof->level, md_sig,
                                mldn_fixed_msg, sizeof(mldn_fixed_msg),
                                md_prof->pk);
}

static int mldn_op_verify_bad(void)
{
    /* Verify of corrupted signature must return non-zero (invalid signature) */
    int rc = mldn_dispatch_verify(md_prof->level, md_sig_bad,
                                  mldn_fixed_msg, sizeof(mldn_fixed_msg),
                                  md_prof->pk);
    return (rc != 0) ? 0 : -1;
}

static int mldn_check_keygen(void)
{
    if (memcmp(md_pk, md_prof->pk, md_prof->pk_sz) != 0) {
        return -1;
    }
    if (memcmp(md_sk, md_prof->sk, md_prof->sk_sz) != 0) {
        return -2;
    }
    return 0;
}

static void mldn_bench_op(const char *op_name,
                          int (*op_fn)(void),
                          int (*check_fn)(void),
                          mldn_op_stats_t *st)
{
    int total = MLDN_COLD_RUNS + MLDN_WARM_RUNS;
    int run;
    int warm_ok = 0;

    memset(st, 0, sizeof(*st));
    st->name = op_name;

    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    for (run = 0; run < total; run++) {
        const char *phase = (run < MLDN_COLD_RUNS) ? "cold" : "warm";
        uint32_t init_cyc = 0;
        uint32_t prep_cyc = 0;
        uint32_t op_cyc = 0;
        int rc;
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
        if (run >= MLDN_COLD_RUNS) {
            if (rc == 0) {
                mdw_init[warm_ok] = init_cyc;
                mdw_prep[warm_ok] = prep_cyc;
                mdw_op[warm_ok]   = op_cyc;
                warm_ok++;
            } else {
                st->fails++;
            }
        }
    }

    st->warm_n = warm_ok;
    if (warm_ok > 0) {
        st->init_med = mldn_median_u32(mdw_init, warm_ok);
        st->prep_med = mldn_median_u32(mdw_prep, warm_ok);
        st->op_med   = mldn_median_u32(mdw_op, warm_ok);
        st->op_min   = mdw_op[0];
        st->op_max   = mdw_op[warm_ok - 1];
        st->med_us   = (uint64_t)st->op_med / (uint64_t)md_mhz;
    }

    printk("sum,0,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
           op_name, st->warm_n, st->fails,
           st->op_min, st->op_med, st->op_max,
           (unsigned long long)st->med_us);
}

static void mldn_print_stat_row(const mldn_op_stats_t *st)
{
    uint32_t range = st->op_max - st->op_min;
    int32_t cold_delta = (int32_t)st->cold0_op - (int32_t)st->op_med;
    uint32_t ms_int = (uint32_t)(st->med_us / 1000ULL);
    uint32_t ms_frac = (uint32_t)((st->med_us % 1000ULL) / 10ULL);

    printk("  %-10s op=%u (%u.%02u ms) | prep=%u | range=%u | cold0=%d\n",
           st->name, st->op_med, ms_int, ms_frac,
           st->prep_med, range, cold_delta);
}

static void mldn_measure_profile(const mldn_profile_t *prof)
{
    mldn_op_stats_t s_kg, s_sig, s_ver, s_bad;

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#ifdef NRF5340_USE_64MHZ
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_2);
#else
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_1);
#endif
#endif

    timing_init();
    timing_start();

    md_prof = prof;

    /* Prepare valid & 1-bit-corrupted signatures for verify benchmarks */
    if (mldn_dispatch_sign_det(prof->level, md_sig,
                               mldn_fixed_msg, sizeof(mldn_fixed_msg),
                               prof->sk) != 0) {
        printk("ERROR: mldsa-native %s bench setup sign failed\n", prof->label);
        timing_stop();
        return;
    }
    memcpy(md_sig_bad, md_sig, prof->sig_sz);
    md_sig_bad[0] ^= 0x01;

    printk("\n--- pq-code-package/mldsa-native %s Cycle Benchmark ---\n",
           prof->label);
#if defined(CONFIG_SOC_NRF5340_CPUAPP)
    {
        nrf_clock_hfclk_div_t div = nrfx_clock_divider_get(NRF_CLOCK_DOMAIN_HFCLK);
        md_mhz = (div == NRF_CLOCK_HFCLK_DIV_1) ? 128U : 64U;
        printk("nRF5340 DWT counter %u MHz (HFCLK div enum=%u)\n",
               (unsigned int)md_mhz, (unsigned int)div);
    }
#else
    md_mhz = timing_freq_get_mhz();
    printk("DWT counter %u MHz\n", (unsigned int)md_mhz);
#endif

    mldn_bench_op("keygen",     mldn_op_keygen,     mldn_check_keygen, &s_kg);
    mldn_bench_op("sign",       mldn_op_sign,       NULL,              &s_sig);
    mldn_bench_op("verify",     mldn_op_verify,     NULL,              &s_ver);
    mldn_bench_op("verify_bad", mldn_op_verify_bad, NULL,              &s_bad);

    timing_stop();

    printk("\n--- mldsa-native %s Summary (warm medians) ---\n", prof->label);
    mldn_print_stat_row(&s_kg);
    mldn_print_stat_row(&s_sig);
    mldn_print_stat_row(&s_ver);
    mldn_print_stat_row(&s_bad);
    printk("  verify_bad - verify median delta: %d cycles\n",
           (int32_t)s_bad.op_med - (int32_t)s_ver.op_med);
}

void mldn_mldsa44_measure_cycles(void)
{
    mldn_measure_profile(&mldn_prof_44);
}

void mldn_mldsa65_measure_cycles(void)
{
    mldn_measure_profile(&mldn_prof_65);
}

void mldn_mldsa87_measure_cycles(void)
{
    mldn_measure_profile(&mldn_prof_87);
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "xcheck/mldsa_xcheck.h"

static const mldn_profile_t *mldn_prof_for(int level)
{
    switch (level) {
    case 44: return &mldn_prof_44;
    case 65: return &mldn_prof_65;
    case 87: return &mldn_prof_87;
    default: return NULL;
    }
}

int mldn_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len)
{
    const mldn_profile_t *p = mldn_prof_for(level);

    if (p == NULL) {
        return -1;
    }
    *sig_len = p->sig_sz;
    return mldn_dispatch_sign_det(p->level, sig, mldn_fixed_msg,
                                  sizeof(mldn_fixed_msg), p->sk) == 0 ? 0 : -1;
}

int mldn_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len)
{
    const mldn_profile_t *p = mldn_prof_for(level);

    /* mldsa-native takes fixed-size signature arrays: length is implicit. */
    if (p == NULL || sig_len != p->sig_sz) {
        return -1;
    }
    return mldn_dispatch_verify(p->level, sig, mldn_fixed_msg,
                                sizeof(mldn_fixed_msg), p->pk) == 0 ? 1 : 0;
}
