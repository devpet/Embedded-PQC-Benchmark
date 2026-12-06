/*
 * wolfSSL 5.9.4 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204) correctness tests
 * and DWT cycle measurement harness for Zephyr.
 *
 * Methodology:
 *   - KAT Vector  : NIST ACVP FIPS 204 KeyGen KATs (tcId=1, 26, 51)
 *   - Message     : Fixed 32-byte message 0x00..0x1F, empty context (NULL, 0)
 *   - Signing     : Deterministic pure ML-DSA (32 zero-byte rnd seed)
 *   - Bad Verify  : Signature with 1 bit flipped (sig[0] ^= 0x01)
 *   - Counter     : Zephyr timing API on Arm DWT cycle counter
 *   - Windows     : IRQ-locked single library call, split into init / prep / op
 *   - Repetitions : 3 cold + 20 warm runs per operation, every run checked
 */

#include "wolfssl_mldsa_bench.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/random.h>

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include "KATs/kat_mldsa.h"

#define WDSA_COLD_RUNS 3
#define WDSA_WARM_RUNS 20

#define WDSA_MAX_PK_SZ  KAT_MLDSA87_PK_BYTES
#define WDSA_MAX_SK_SZ  KAT_MLDSA87_SK_BYTES
#define WDSA_MAX_SIG_SZ KAT_MLDSA87_SIG_BYTES

typedef struct {
    byte           level;
    const char    *label;
    int            tc_id;
    word32         pk_sz;
    word32         sk_sz;
    word32         sig_sz;
    const uint8_t *seed;
    const uint8_t *pk;
    const uint8_t *sk;
} wdsa_profile_t;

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
} wdsa_op_stats_t;

static const uint8_t wdsa_fixed_msg[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

static const uint8_t wdsa_zero_rnd[32] = { 0 };

#include "bench_scratch.h"

static const wdsa_profile_t *w_prof;
typedef struct {
    wc_MlDsaKey f_key;
    union {
        struct {
            uint8_t f_pk[WDSA_MAX_PK_SZ];
            uint8_t f_sk[WDSA_MAX_SK_SZ];
        } kp;
        struct {
            uint8_t f_sig[WDSA_MAX_SIG_SZ];
            uint8_t f_sig_bad[WDSA_MAX_SIG_SZ];
        } sg;
    } io;
} wdsa_ws_t;
BUILD_ASSERT(sizeof(wdsa_ws_t) <= BENCH_SCRATCH_BYTES, "wdsa_ws_t exceeds BENCH_SCRATCH_BYTES");

#define wdsa_ws   (*(wdsa_ws_t *)g_bench_scratch)
#define w_key     (wdsa_ws.f_key)
#define w_pk      (wdsa_ws.io.kp.f_pk)
#define w_sk      (wdsa_ws.io.kp.f_sk)
#define w_sig     (wdsa_ws.io.sg.f_sig)
#define w_sig_bad (wdsa_ws.io.sg.f_sig_bad)
static word32   w_sig_len;
static int      w_verify_res;

static uint32_t ww_init[WDSA_WARM_RUNS];
static uint32_t ww_prep[WDSA_WARM_RUNS];
static uint32_t ww_op[WDSA_WARM_RUNS];

/* ==================== Correctness Tests ==================== */

static int wdsa_run_tests_for_profile(const wdsa_profile_t *p)
{
    int fails = 0;
    int ret;
    int pub_len = 0, priv_len = 0, sig_len_param = 0;
    word32 pk_out_len, sk_out_len, sig_out_len;
    int res = 0;

    /* 1. Parameter sizes */
    if (wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID) != 0) {
        printk("  [FAIL] wolfSSL %s Init\n", p->label);
        return 1;
    }
    ret = wc_MlDsaKey_SetParams(&w_key, p->level);
    if (ret == 0) ret = wc_MlDsaKey_GetPubLen(&w_key, &pub_len);
    if (ret == 0) ret = wc_MlDsaKey_GetPrivLen(&w_key, &priv_len);
    if (ret == 0) ret = wc_MlDsaKey_GetSigLen(&w_key, &sig_len_param);
    wc_MlDsaKey_Free(&w_key);

    if (ret != 0 || (word32)pub_len != p->pk_sz ||
        /* wolfSSL's GetPrivLen() reports the combined pk||sk export size
         * (WC_MLDSA_*_PRV_KEY_SIZE); the FIPS 204 sk size is pk-less. */
        (word32)priv_len != p->pk_sz + p->sk_sz ||
        (word32)sig_len_param != p->sig_sz) {
        printk("  [FAIL] wolfSSL %s param_sizes (ret=%d, pk=%d, sk=%d, sig=%d)\n",
               p->label, ret, pub_len, priv_len, sig_len_param);
        fails++;
    } else {
        printk("  [PASS] wolfSSL %s param_sizes (pk=%u, sk=%u, sig=%u)\n",
               p->label, (unsigned int)p->pk_sz,
               (unsigned int)p->sk_sz, (unsigned int)p->sig_sz);
    }

    /* 2. NIST ACVP FIPS 204 KeyGen KAT */
    if (wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID) != 0) {
        return fails + 1;
    }
    pk_out_len = p->pk_sz;
    sk_out_len = p->sk_sz;
    ret = wc_MlDsaKey_SetParams(&w_key, p->level);
    if (ret == 0) ret = wc_MlDsaKey_MakeKeyFromSeed(&w_key, p->seed);
    if (ret == 0) ret = wc_MlDsaKey_ExportPubRaw(&w_key, w_pk, &pk_out_len);
    if (ret == 0) ret = wc_MlDsaKey_ExportPrivRaw(&w_key, w_sk, &sk_out_len);
    wc_MlDsaKey_Free(&w_key);

    if (ret != 0 || pk_out_len != p->pk_sz || sk_out_len != p->sk_sz ||
        memcmp(w_pk, p->pk, p->pk_sz) != 0 ||
        memcmp(w_sk, p->sk, p->sk_sz) != 0) {
        printk("  [FAIL] wolfSSL %s kat_keygen (tc_id=%d, ret=%d)\n",
               p->label, p->tc_id, ret);
        fails++;
    } else {
        printk("  [PASS] wolfSSL %s kat_keygen (tc_id=%d)\n",
               p->label, p->tc_id);
    }

    /* 3. Deterministic Sign & Verify + Bad Signature Rejection */
    if (wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID) != 0) {
        return fails + 1;
    }
    sig_out_len = p->sig_sz;
    ret = wc_MlDsaKey_SetParams(&w_key, p->level);
    if (ret == 0) ret = wc_MlDsaKey_ImportPrivRaw(&w_key, p->sk, p->sk_sz);
    if (ret == 0) {
        ret = wc_MlDsaKey_SignCtxWithSeed(&w_key, NULL, 0,
                                          w_sig, &sig_out_len,
                                          wdsa_fixed_msg, sizeof(wdsa_fixed_msg),
                                          wdsa_zero_rnd);
    }
    wc_MlDsaKey_Free(&w_key);

    if (ret != 0 || sig_out_len != p->sig_sz) {
        printk("  [FAIL] wolfSSL %s det_sign (ret=%d, len=%u)\n",
               p->label, ret, (unsigned int)sig_out_len);
        return fails + 1;
    }

    if (wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID) != 0) {
        return fails + 1;
    }
    res = 0;
    ret = wc_MlDsaKey_SetParams(&w_key, p->level);
    if (ret == 0) ret = wc_MlDsaKey_ImportPubRaw(&w_key, p->pk, p->pk_sz);
    if (ret == 0) {
        ret = wc_MlDsaKey_VerifyCtx(&w_key, w_sig, p->sig_sz,
                                    NULL, 0,
                                    wdsa_fixed_msg, sizeof(wdsa_fixed_msg),
                                    &res);
    }
    wc_MlDsaKey_Free(&w_key);

    if (ret != 0 || res != 1) {
        printk("  [FAIL] wolfSSL %s sign_verify (ret=%d, res=%d)\n",
               p->label, ret, res);
        fails++;
    } else {
        printk("  [PASS] wolfSSL %s sign_verify (tc_id=%d, fixed msg=0x00..0x1F)\n",
               p->label, p->tc_id);
    }

    /* 1-bit flip bad signature rejection */
    memcpy(w_sig_bad, w_sig, p->sig_sz);
    w_sig_bad[0] ^= 0x01;

    if (wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID) != 0) {
        return fails + 1;
    }
    res = 1;
    ret = wc_MlDsaKey_SetParams(&w_key, p->level);
    if (ret == 0) ret = wc_MlDsaKey_ImportPubRaw(&w_key, p->pk, p->pk_sz);
    if (ret == 0) {
        ret = wc_MlDsaKey_VerifyCtx(&w_key, w_sig_bad, p->sig_sz,
                                    NULL, 0,
                                    wdsa_fixed_msg, sizeof(wdsa_fixed_msg),
                                    &res);
    }
    wc_MlDsaKey_Free(&w_key);

    if (ret != 0 || res != 0) {
        printk("  [FAIL] wolfSSL %s verify_bad (ret=%d, res=%d)\n",
               p->label, ret, res);
        fails++;
    } else {
        printk("  [PASS] wolfSSL %s verify_bad rejection (sig[0] ^= 0x01)\n",
               p->label);
    }

    printk("wolfSSL 5.9.4 %s test summary: %s (%d failures)\n",
           p->label, (fails == 0) ? "ALL PASSED" : "FAILED", fails);
    return fails;
}

static const wdsa_profile_t wdsa_prof_44 = {
    .level  = WC_ML_DSA_44,
    .label  = "ML-DSA-44",
    .tc_id  = KAT_MLDSA44_TC_ID,
    .pk_sz  = KAT_MLDSA44_PK_BYTES,
    .sk_sz  = KAT_MLDSA44_SK_BYTES,
    .sig_sz = KAT_MLDSA44_SIG_BYTES,
    .seed   = mldsa44_kat_seed,
    .pk     = mldsa44_kat_pk,
    .sk     = mldsa44_kat_sk,
};

static const wdsa_profile_t wdsa_prof_65 = {
    .level  = WC_ML_DSA_65,
    .label  = "ML-DSA-65",
    .tc_id  = KAT_MLDSA65_TC_ID,
    .pk_sz  = KAT_MLDSA65_PK_BYTES,
    .sk_sz  = KAT_MLDSA65_SK_BYTES,
    .sig_sz = KAT_MLDSA65_SIG_BYTES,
    .seed   = mldsa65_kat_seed,
    .pk     = mldsa65_kat_pk,
    .sk     = mldsa65_kat_sk,
};

static const wdsa_profile_t wdsa_prof_87 = {
    .level  = WC_ML_DSA_87,
    .label  = "ML-DSA-87",
    .tc_id  = KAT_MLDSA87_TC_ID,
    .pk_sz  = KAT_MLDSA87_PK_BYTES,
    .sk_sz  = KAT_MLDSA87_SK_BYTES,
    .sig_sz = KAT_MLDSA87_SIG_BYTES,
    .seed   = mldsa87_kat_seed,
    .pk     = mldsa87_kat_pk,
    .sk     = mldsa87_kat_sk,
};

int wolfssl_mldsa44_run_all_tests(void)
{
    return wdsa_run_tests_for_profile(&wdsa_prof_44);
}

int wolfssl_mldsa65_run_all_tests(void)
{
    return wdsa_run_tests_for_profile(&wdsa_prof_65);
}

int wolfssl_mldsa87_run_all_tests(void)
{
    return wdsa_run_tests_for_profile(&wdsa_prof_87);
}

/* ==================== DWT Cycle Benchmark ==================== */

static int wdsa_call_init(void)
{
    int ret = wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_MlDsaKey_SetParams(&w_key, w_prof->level);
    }
    return ret;
}

static int wdsa_call_prep_sign(void)
{
    w_sig_len = w_prof->sig_sz;
    return wc_MlDsaKey_ImportPrivRaw(&w_key, w_prof->sk, w_prof->sk_sz);
}

static int wdsa_call_prep_verify(void)
{
    w_verify_res = 0;
    return wc_MlDsaKey_ImportPubRaw(&w_key, w_prof->pk, w_prof->pk_sz);
}

static int wdsa_call_keygen(void)
{
    return wc_MlDsaKey_MakeKeyFromSeed(&w_key, w_prof->seed);
}

static int wdsa_call_sign(void)
{
    return wc_MlDsaKey_SignCtxWithSeed(&w_key, NULL, 0,
                                       w_sig, &w_sig_len,
                                       wdsa_fixed_msg, sizeof(wdsa_fixed_msg),
                                       wdsa_zero_rnd);
}

static int wdsa_call_verify(void)
{
    return wc_MlDsaKey_VerifyCtx(&w_key, w_sig, w_prof->sig_sz,
                                 NULL, 0,
                                 wdsa_fixed_msg, sizeof(wdsa_fixed_msg),
                                 &w_verify_res);
}

static int wdsa_call_verify_bad(void)
{
    return wc_MlDsaKey_VerifyCtx(&w_key, w_sig_bad, w_prof->sig_sz,
                                 NULL, 0,
                                 wdsa_fixed_msg, sizeof(wdsa_fixed_msg),
                                 &w_verify_res);
}

static int wdsa_check_keygen(void)
{
    word32 pk_len = w_prof->pk_sz;
    word32 sk_len = w_prof->sk_sz;
    int ret = wc_MlDsaKey_ExportPubRaw(&w_key, w_pk, &pk_len);
    if (ret == 0) {
        ret = wc_MlDsaKey_ExportPrivRaw(&w_key, w_sk, &sk_len);
    }
    if (ret != 0) {
        return ret;
    }
    if (memcmp(w_pk, w_prof->pk, w_prof->pk_sz) != 0) {
        return -1;
    }
    if (memcmp(w_sk, w_prof->sk, w_prof->sk_sz) != 0) {
        return -2;
    }
    return 0;
}

static int wdsa_check_sign(void)
{
    return (w_sig_len == w_prof->sig_sz) ? 0 : -3;
}

static int wdsa_check_verify(void)
{
    return (w_verify_res == 1) ? 0 : -4;
}

static int wdsa_check_verify_bad(void)
{
    return (w_verify_res == 0) ? 0 : -5;
}

static uint32_t wdsa_measure_window(int (*fn)(void), int *ret)
{
    timing_t t0, t1;
    unsigned int lock = irq_lock();

    t0 = timing_counter_get();
    *ret = fn();
    t1 = timing_counter_get();

    irq_unlock(lock);
    return (uint32_t)timing_cycles_get(&t0, &t1);
}

static void wdsa_sort_u32(uint32_t *a, int n)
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

static int wdsa_benchmark_op(uint32_t round, const char *name,
                             int (*prep)(void), int (*op)(void),
                             int (*check)(void), wdsa_op_stats_t *out)
{
    int fails = 0;
    int n = 0;

    memset(out, 0, sizeof(*out));
    out->name = name;

    for (int i = 0; i < WDSA_COLD_RUNS + WDSA_WARM_RUNS; i++) {
        uint32_t c_init = 0, c_prep = 0, c_op = 0;
        int ret;

        c_init = wdsa_measure_window(wdsa_call_init, &ret);
        if (ret == 0 && prep != NULL) {
            c_prep = wdsa_measure_window(prep, &ret);
        }
        if (ret == 0) {
            c_op = wdsa_measure_window(op, &ret);
        }
        if (ret == 0 && check != NULL) {
            ret = check();
        }
        wc_MlDsaKey_Free(&w_key);

        printk("csv,%u,%s,%d,%s,%u,%u,%u,%s\n",
               round, name, i, (i < WDSA_COLD_RUNS) ? "cold" : "warm",
               c_init, c_prep, c_op, (ret == 0) ? "ok" : "FAIL");

        if (ret != 0) {
            printk("  error %d\n", ret);
            fails++;
            continue;
        }
        if (i == 0) {
            out->cold0_op = c_op;
        }
        if (i >= WDSA_COLD_RUNS) {
            ww_init[n] = c_init;
            ww_prep[n] = c_prep;
            ww_op[n]   = c_op;
            n++;
        }
    }

    out->warm_n = n;
    out->fails  = fails;

    if (n > 0) {
        wdsa_sort_u32(ww_init, n);
        wdsa_sort_u32(ww_prep, n);
        wdsa_sort_u32(ww_op, n);

        out->init_med = ww_init[n / 2];
        out->prep_med = ww_prep[n / 2];
        out->op_min   = ww_op[0];
        out->op_med   = ww_op[n / 2];
        out->op_max   = ww_op[n - 1];
        out->med_us   = timing_cycles_to_ns(out->op_med) / 1000;

        printk("sum,%u,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
               round, name, n, fails,
               out->op_min, out->op_med, out->op_max,
               (unsigned long long)out->med_us);
    }

    return fails;
}

static void wdsa_print_report(const char *label, uint32_t mhz,
                              const wdsa_op_stats_t *st, int count)
{
    printk("\n--- wolfSSL 5.9.4 %s Summary (clock=%u MHz, warm n=%d) ---\n",
           label, mhz, WDSA_WARM_RUNS);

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
        printk("  sign/keygen ratio: %u.%02ux\n", ratio_x100 / 100, ratio_x100 % 100);
    }
    if (st[2].op_med > 0 && st[3].op_med > 0) {
        int32_t rej_delta = (int32_t)st[3].op_med - (int32_t)st[2].op_med;
        printk("  verify_bad - verify median delta: %d cycles\n", rej_delta);
    }
}

static void wdsa_configure_clock(void)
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

static int wdsa_run_benchmark(const wdsa_profile_t *prof)
{
    wdsa_op_stats_t stats[4];
    uint32_t round = 0;
    uint32_t mhz;
    int fails = 0;

    w_prof = prof;
    wdsa_configure_clock();

    timing_init();
    timing_start();
    mhz = timing_freq_get_mhz();

    printk("\n[wolfSSL 5.9.4 %s] round %u, KAT tc_id=%d, counter %u MHz\n",
           prof->label, round, prof->tc_id, mhz);
    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    fails += wdsa_benchmark_op(round, "keygen", NULL,
                               wdsa_call_keygen, wdsa_check_keygen, &stats[0]);
    fails += wdsa_benchmark_op(round, "sign", wdsa_call_prep_sign,
                               wdsa_call_sign, wdsa_check_sign, &stats[1]);
    fails += wdsa_benchmark_op(round, "verify", wdsa_call_prep_verify,
                               wdsa_call_verify, wdsa_check_verify, &stats[2]);

    memcpy(w_sig_bad, w_sig, prof->sig_sz);
    w_sig_bad[0] ^= 0x01;
    fails += wdsa_benchmark_op(round, "verify_bad", wdsa_call_prep_verify,
                               wdsa_call_verify_bad, wdsa_check_verify_bad, &stats[3]);

    printk("round %u fails=%d\n", round, fails);
    wdsa_print_report(prof->label, mhz, stats, 4);

    return fails;
}

int wolfssl_mldsa44_measure_cycles(void)
{
    return wdsa_run_benchmark(&wdsa_prof_44);
}

int wolfssl_mldsa65_measure_cycles(void)
{
    return wdsa_run_benchmark(&wdsa_prof_65);
}

int wolfssl_mldsa87_measure_cycles(void)
{
    return wdsa_run_benchmark(&wdsa_prof_87);
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "xcheck/mldsa_xcheck.h"
#include <wolfssl/wolfcrypt/error-crypt.h>

static const wdsa_profile_t *wdsa_prof_for(int level)
{
    switch (level) {
    case 44: return &wdsa_prof_44;
    case 65: return &wdsa_prof_65;
    case 87: return &wdsa_prof_87;
    default: return NULL;
    }
}

int wolfssl_mldsa_xc_sign(int level, uint8_t *sig, size_t *sig_len)
{
    const wdsa_profile_t *p = wdsa_prof_for(level);
    word32 len;
    int ret;

    if (p == NULL || wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID) != 0) {
        return -1;
    }
    len = p->sig_sz;
    ret = wc_MlDsaKey_SetParams(&w_key, p->level);
    if (ret == 0) ret = wc_MlDsaKey_ImportPrivRaw(&w_key, p->sk, p->sk_sz);
    if (ret == 0) {
        ret = wc_MlDsaKey_SignCtxWithSeed(&w_key, NULL, 0, sig, &len,
                                          wdsa_fixed_msg, sizeof(wdsa_fixed_msg),
                                          wdsa_zero_rnd);
    }
    wc_MlDsaKey_Free(&w_key);
    *sig_len = len;
    return ret;
}

int wolfssl_mldsa_xc_verify(int level, const uint8_t *sig, size_t sig_len)
{
    const wdsa_profile_t *p = wdsa_prof_for(level);
    int ret, res = 0;

    if (p == NULL || wc_MlDsaKey_Init(&w_key, NULL, INVALID_DEVID) != 0) {
        return -1;
    }
    ret = wc_MlDsaKey_SetParams(&w_key, p->level);
    if (ret == 0) ret = wc_MlDsaKey_ImportPubRaw(&w_key, p->pk, p->pk_sz);
    if (ret == 0) {
        ret = wc_MlDsaKey_VerifyCtx(&w_key, sig, (word32)sig_len, NULL, 0,
                                    wdsa_fixed_msg, sizeof(wdsa_fixed_msg), &res);
    }
    wc_MlDsaKey_Free(&w_key);
    if (ret != 0 && ret != SIG_VERIFY_E) {
        return (ret < 0) ? ret : -ret;
    }
    return (ret == 0 && res == 1) ? 1 : 0;
}
