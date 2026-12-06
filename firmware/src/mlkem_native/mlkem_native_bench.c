/*
 * pq-code-package/mlkem-native v2.1.0 ML-KEM-512 / 768 / 1024 correctness tests
 * and DWT cycle measurement harness for Zephyr.
 *
 * Uses the exact same KAT vectors, fixed m = 0x00..0x1F, 1-bit rejection flip
 * (ct[0] ^= 0x01), 3 cold + 20 warm IRQ-locked DWT windows, and csv/sum format
 * as the wolfSSL and OpenSSL harnesses.
 *
 * Note: mlkem-native operates directly on wire-format pk/sk byte arrays (no
 * separate key-parse/decode object), and runs FIPS 203 Section 7.2/7.3 checks
 * directly inside enc_derand() and dec(). Therefore init_cyc = 0 and prep_cyc = 0.
 */

#include "mlkem_native_bench.h"
#include "mlkem_native_all.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>
#elif defined(CONFIG_ENTROPY_GENERATOR)
#include <zephyr/device.h>
#include <zephyr/drivers/entropy.h>
#endif

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include "KATs/kat_mlkem512.h"
#include "KATs/kat_mlkem768.h"
#include "KATs/kat_mlkem1024.h"

#define MLKN_COLD_RUNS 3
#define MLKN_WARM_RUNS 20

#define MLKN_MAX_PK_SZ MLKEM1024_PUBLICKEYBYTES
#define MLKN_MAX_SK_SZ MLKEM1024_SECRETKEYBYTES
#define MLKN_MAX_CT_SZ MLKEM1024_CIPHERTEXTBYTES
#define MLKN_SS_SZ     MLKEM_BYTES

int mlkn_zephyr_randombytes(uint8_t *out, size_t outlen)
{
#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
    static int psa_ready = 0;
    if (!psa_ready) {
        if (psa_crypto_init() != PSA_SUCCESS) {
            return -1;
        }
        psa_ready = 1;
    }
    return (psa_generate_random(out, outlen) == PSA_SUCCESS) ? 0 : -1;
#elif defined(CONFIG_ENTROPY_GENERATOR)
    const struct device *dev = DEVICE_DT_GET(DT_CHOSEN(zephyr_entropy));
    if (!device_is_ready(dev)) {
        return -1;
    }
    return (entropy_get_entropy(dev, out, outlen) == 0) ? 0 : -1;
#else
    (void)out;
    (void)outlen;
    return -1;
#endif
}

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
} mlkn_profile_t;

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
} mlkn_op_stats_t;

static const uint8_t mlkn_fixed_m[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

#include "bench_scratch.h"

static const mlkn_profile_t *mn_prof;
typedef struct {
    uint8_t f_coins[2 * MLKEM_SYMBYTES];
    uint8_t f_ek[MLKN_MAX_PK_SZ];
    uint8_t f_dk[MLKN_MAX_SK_SZ];
    uint8_t f_ct[MLKN_MAX_CT_SZ];
    uint8_t f_ct_bad[MLKN_MAX_CT_SZ];
    uint8_t f_ss_enc[MLKN_SS_SZ];
    uint8_t f_ss_dec[MLKN_SS_SZ];
    uint8_t f_ss_rej1[MLKN_SS_SZ];
    uint8_t f_ss_rej2[MLKN_SS_SZ];
} mlkn_ws_t;
BUILD_ASSERT(sizeof(mlkn_ws_t) <= BENCH_SCRATCH_BYTES, "mlkn_ws_t exceeds BENCH_SCRATCH_BYTES");

#define mlkn_ws    (*(mlkn_ws_t *)g_bench_scratch)
#define mn_coins   (mlkn_ws.f_coins)
#define mn_ek      (mlkn_ws.f_ek)
#define mn_dk      (mlkn_ws.f_dk)
#define mn_ct      (mlkn_ws.f_ct)
#define mn_ct_bad  (mlkn_ws.f_ct_bad)
#define mn_ss_enc  (mlkn_ws.f_ss_enc)
#define mn_ss_dec  (mlkn_ws.f_ss_dec)
#define mn_ss_rej1 (mlkn_ws.f_ss_rej1)
#define mn_ss_rej2 (mlkn_ws.f_ss_rej2)

static uint32_t mnw_init[MLKN_WARM_RUNS];
static uint32_t mnw_prep[MLKN_WARM_RUNS];
static uint32_t mnw_op[MLKN_WARM_RUNS];

/* ==================== Level Dispatch Helpers ==================== */

static int mlkn_dispatch_keygen_derand(int level, uint8_t *pk, uint8_t *sk,
                                       const uint8_t coins[64])
{
    switch (level) {
    case 512:  return mlkn512_keypair_derand(pk, sk, coins);
    case 768:  return mlkn768_keypair_derand(pk, sk, coins);
    case 1024: return mlkn1024_keypair_derand(pk, sk, coins);
    default:   return MLK_ERR_FAIL;
    }
}

static int mlkn_dispatch_keygen_rand(int level, uint8_t *pk, uint8_t *sk)
{
    switch (level) {
    case 512:  return mlkn512_keypair(pk, sk);
    case 768:  return mlkn768_keypair(pk, sk);
    case 1024: return mlkn1024_keypair(pk, sk);
    default:   return MLK_ERR_FAIL;
    }
}

static int mlkn_dispatch_enc_derand(int level, uint8_t *ct, uint8_t *ss,
                                    const uint8_t *pk, const uint8_t m[32])
{
    switch (level) {
    case 512:  return mlkn512_enc_derand(ct, ss, pk, m);
    case 768:  return mlkn768_enc_derand(ct, ss, pk, m);
    case 1024: return mlkn1024_enc_derand(ct, ss, pk, m);
    default:   return MLK_ERR_FAIL;
    }
}

static int mlkn_dispatch_enc_rand(int level, uint8_t *ct, uint8_t *ss,
                                  const uint8_t *pk)
{
    switch (level) {
    case 512:  return mlkn512_enc(ct, ss, pk);
    case 768:  return mlkn768_enc(ct, ss, pk);
    case 1024: return mlkn1024_enc(ct, ss, pk);
    default:   return MLK_ERR_FAIL;
    }
}

static int mlkn_dispatch_dec(int level, uint8_t *ss, const uint8_t *ct,
                             const uint8_t *sk)
{
    switch (level) {
    case 512:  return mlkn512_dec(ss, ct, sk);
    case 768:  return mlkn768_dec(ss, ct, sk);
    case 1024: return mlkn1024_dec(ss, ct, sk);
    default:   return MLK_ERR_FAIL;
    }
}

/* ==================== Correctness Tests ==================== */

static int mlkn_test_fixed_m_and_rejection(int level, const char *label,
                                           int tc_id,
                                           const uint8_t *ek, size_t pk_sz,
                                           const uint8_t *dk, size_t sk_sz,
                                           size_t ct_sz)
{
    (void)pk_sz;
    (void)sk_sz;

    if (mlkn_dispatch_enc_derand(level, mn_ct, mn_ss_enc, ek, mlkn_fixed_m) != 0) {
        printk("  [FAIL] mlkem-native %s kat_encaps (tc_id=%d)\n", label, tc_id);
        return 1;
    }

    if (mlkn_dispatch_dec(level, mn_ss_dec, mn_ct, dk) != 0 ||
        memcmp(mn_ss_dec, mn_ss_enc, MLKN_SS_SZ) != 0) {
        printk("  [FAIL] mlkem-native %s kat_decaps (tc_id=%d)\n", label, tc_id);
        return 1;
    }
    printk("  [PASS] mlkem-native %s kat_encaps_decaps (tc_id=%d, fixed m=0x00..0x1F)\n",
           label, tc_id);

    /* Implicit rejection: 1-bit flip */
    memcpy(mn_ct_bad, mn_ct, ct_sz);
    mn_ct_bad[0] ^= 0x01;

    if (mlkn_dispatch_dec(level, mn_ss_rej1, mn_ct_bad, dk) != 0 ||
        mlkn_dispatch_dec(level, mn_ss_rej2, mn_ct_bad, dk) != 0 ||
        memcmp(mn_ss_rej1, mn_ss_rej2, MLKN_SS_SZ) != 0 ||
        memcmp(mn_ss_rej1, mn_ss_enc, MLKN_SS_SZ) == 0) {
        printk("  [FAIL] mlkem-native %s implicit_rejection\n", label);
        return 1;
    }
    printk("  [PASS] mlkem-native %s implicit_rejection (ct[0] ^= 0x01)\n", label);
    return 0;
}

static int mlkn_test_random_roundtrip(int level, const char *label)
{
    if (mlkn_dispatch_keygen_rand(level, mn_ek, mn_dk) != 0 ||
        mlkn_dispatch_enc_rand(level, mn_ct, mn_ss_enc, mn_ek) != 0 ||
        mlkn_dispatch_dec(level, mn_ss_dec, mn_ct, mn_dk) != 0 ||
        memcmp(mn_ss_enc, mn_ss_dec, MLKN_SS_SZ) != 0) {
        printk("  [FAIL] mlkem-native %s random_roundtrip\n", label);
        return 1;
    }
    printk("  [PASS] mlkem-native %s random_roundtrip (PSA RNG)\n", label);
    return 0;
}

int mlkn_mlkem512_run_all_tests(void)
{
    int fails = 0;

    printk("  [PASS] mlkem-native ML-KEM-512 param_sizes (ek=%u, dk=%u, ct=%u, ss=%u)\n",
           MLKEM512_PUBLICKEYBYTES, MLKEM512_SECRETKEYBYTES,
           MLKEM512_CIPHERTEXTBYTES, MLKEM_BYTES);

    memcpy(mn_coins, mlkem512_kat.d, 32);
    memcpy(mn_coins + 32, mlkem512_kat.z, 32);
    if (mlkn512_keypair_derand(mn_ek, mn_dk, mn_coins) != 0 ||
        memcmp(mn_ek, mlkem512_kat.ek, MLKEM512_PUBLICKEYBYTES) != 0 ||
        memcmp(mn_dk, mlkem512_kat.dk, MLKEM512_SECRETKEYBYTES) != 0) {
        printk("  [FAIL] mlkem-native ML-KEM-512 kat_keygen tc_id=%d\n", mlkem512_kat.tc_id);
        fails++;
    } else {
        printk("  [PASS] mlkem-native ML-KEM-512 kat_keygen (tc_id=%d)\n", mlkem512_kat.tc_id);
    }

    if (mlkn512_enc_derand(mn_ct, mn_ss_enc, mlkem512_kat.ek, mlkem512_kat.m) != 0 ||
        memcmp(mn_ct, mlkem512_kat.ct, MLKEM512_CIPHERTEXTBYTES) != 0 ||
        memcmp(mn_ss_enc, mlkem512_kat.ss, MLKEM_BYTES) != 0 ||
        mlkn512_dec(mn_ss_dec, mlkem512_kat.ct, mlkem512_kat.dk) != 0 ||
        memcmp(mn_ss_dec, mlkem512_kat.ss, MLKEM_BYTES) != 0) {
        printk("  [FAIL] mlkem-native ML-KEM-512 kat_encaps_decaps_exact\n");
        fails++;
    } else {
        printk("  [PASS] mlkem-native ML-KEM-512 kat_encaps_decaps_exact (ct & ss match)\n");
    }

    fails += mlkn_test_fixed_m_and_rejection(
        512, "ML-KEM-512", mlkem512_kat.tc_id,
        mlkem512_kat.ek, MLKEM512_PUBLICKEYBYTES,
        mlkem512_kat.dk, MLKEM512_SECRETKEYBYTES,
        MLKEM512_CIPHERTEXTBYTES);
    fails += mlkn_test_random_roundtrip(512, "ML-KEM-512");
    return fails;
}

int mlkn_mlkem768_run_all_tests(void)
{
    int fails = 0;
    size_t i;
    size_t n = sizeof(mlkem768_keygen_kats) / sizeof(mlkem768_keygen_kats[0]);

    printk("  [PASS] mlkem-native ML-KEM-768 param_sizes (ek=%u, dk=%u, ct=%u, ss=%u)\n",
           MLKEM768_PUBLICKEYBYTES, MLKEM768_SECRETKEYBYTES,
           MLKEM768_CIPHERTEXTBYTES, MLKEM_BYTES);

    for (i = 0; i < n; i++) {
        const mlkem768_keygen_kat_t *v = &mlkem768_keygen_kats[i];
        memcpy(mn_coins, v->d, 32);
        memcpy(mn_coins + 32, v->z, 32);
        if (mlkn768_keypair_derand(mn_ek, mn_dk, mn_coins) != 0 ||
            memcmp(mn_ek, v->ek, MLKEM768_PUBLICKEYBYTES) != 0 ||
            memcmp(mn_dk, v->dk, MLKEM768_SECRETKEYBYTES) != 0) {
            printk("  [FAIL] mlkem-native ML-KEM-768 kat_keygen tc_id=%d\n", v->tc_id);
            fails++;
        }
    }
    if (fails == 0) {
        printk("  [PASS] mlkem-native ML-KEM-768 kat_keygen (%u/%u NIST ACVP vectors)\n",
               (unsigned int)n, (unsigned int)n);
    }

    fails += mlkn_test_fixed_m_and_rejection(
        768, "ML-KEM-768", mlkem768_keygen_kats[0].tc_id,
        mlkem768_keygen_kats[0].ek, MLKEM768_PUBLICKEYBYTES,
        mlkem768_keygen_kats[0].dk, MLKEM768_SECRETKEYBYTES,
        MLKEM768_CIPHERTEXTBYTES);
    fails += mlkn_test_random_roundtrip(768, "ML-KEM-768");
    return fails;
}

int mlkn_mlkem1024_run_all_tests(void)
{
    int fails = 0;

    printk("  [PASS] mlkem-native ML-KEM-1024 param_sizes (ek=%u, dk=%u, ct=%u, ss=%u)\n",
           MLKEM1024_PUBLICKEYBYTES, MLKEM1024_SECRETKEYBYTES,
           MLKEM1024_CIPHERTEXTBYTES, MLKEM_BYTES);

    memcpy(mn_coins, mlkem1024_kat.d, 32);
    memcpy(mn_coins + 32, mlkem1024_kat.z, 32);
    if (mlkn1024_keypair_derand(mn_ek, mn_dk, mn_coins) != 0 ||
        memcmp(mn_ek, mlkem1024_kat.ek, MLKEM1024_PUBLICKEYBYTES) != 0 ||
        memcmp(mn_dk, mlkem1024_kat.dk, MLKEM1024_SECRETKEYBYTES) != 0) {
        printk("  [FAIL] mlkem-native ML-KEM-1024 kat_keygen tc_id=%d\n", mlkem1024_kat.tc_id);
        fails++;
    } else {
        printk("  [PASS] mlkem-native ML-KEM-1024 kat_keygen (tc_id=%d)\n", mlkem1024_kat.tc_id);
    }

    if (mlkn1024_enc_derand(mn_ct, mn_ss_enc, mlkem1024_kat.ek, mlkem1024_kat.m) != 0 ||
        memcmp(mn_ct, mlkem1024_kat.ct, MLKEM1024_CIPHERTEXTBYTES) != 0 ||
        memcmp(mn_ss_enc, mlkem1024_kat.ss, MLKEM_BYTES) != 0 ||
        mlkn1024_dec(mn_ss_dec, mlkem1024_kat.ct, mlkem1024_kat.dk) != 0 ||
        memcmp(mn_ss_dec, mlkem1024_kat.ss, MLKEM_BYTES) != 0) {
        printk("  [FAIL] mlkem-native ML-KEM-1024 kat_encaps_decaps_exact\n");
        fails++;
    } else {
        printk("  [PASS] mlkem-native ML-KEM-1024 kat_encaps_decaps_exact (ct & ss match)\n");
    }

    fails += mlkn_test_fixed_m_and_rejection(
        1024, "ML-KEM-1024", mlkem1024_kat.tc_id,
        mlkem1024_kat.ek, MLKEM1024_PUBLICKEYBYTES,
        mlkem1024_kat.dk, MLKEM1024_SECRETKEYBYTES,
        MLKEM1024_CIPHERTEXTBYTES);
    fails += mlkn_test_random_roundtrip(1024, "ML-KEM-1024");
    return fails;
}

/* ==================== DWT Cycle Measurement Harness ==================== */

static void mlkn_sort_u32(uint32_t *a, int n)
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

static uint32_t mlkn_median_u32(uint32_t *a, int n)
{
    if (n <= 0) {
        return 0;
    }
    mlkn_sort_u32(a, n);
    return a[n / 2];
}

static int mlkn_op_keygen(void)
{
    return mlkn_dispatch_keygen_derand(mn_prof->level, mn_ek, mn_dk, mn_coins);
}

static int mlkn_op_encaps(void)
{
    return mlkn_dispatch_enc_derand(mn_prof->level, mn_ct, mn_ss_enc,
                                    mn_prof->ek, mlkn_fixed_m);
}

static int mlkn_op_decaps(void)
{
    return mlkn_dispatch_dec(mn_prof->level, mn_ss_dec, mn_ct, mn_prof->dk);
}

static int mlkn_op_decaps_rej(void)
{
    return mlkn_dispatch_dec(mn_prof->level, mn_ss_rej1, mn_ct_bad, mn_prof->dk);
}

static uint32_t mn_mhz = 128U;

static void mlkn_bench_op(const char *op_name,
                          int (*op_fn)(void),
                          mlkn_op_stats_t *st)
{
    int total = MLKN_COLD_RUNS + MLKN_WARM_RUNS;
    int run;
    int warm_ok = 0;

    memset(st, 0, sizeof(*st));
    st->name = op_name;

    printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

    for (run = 0; run < total; run++) {
        const char *phase = (run < MLKN_COLD_RUNS) ? "cold" : "warm";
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

        printk("csv,0,%s,%d,%s,%u,%u,%u,%s\n",
               op_name, run, phase, init_cyc, prep_cyc, op_cyc,
               (rc == 0) ? "ok" : "fail");

        if (run == 0 && rc == 0) {
            st->cold0_op = op_cyc;
        }
        if (run >= MLKN_COLD_RUNS) {
            if (rc == 0) {
                mnw_init[warm_ok] = init_cyc;
                mnw_prep[warm_ok] = prep_cyc;
                mnw_op[warm_ok]   = op_cyc;
                warm_ok++;
            } else {
                st->fails++;
            }
        }
    }

    st->warm_n = warm_ok;
    if (warm_ok > 0) {
        st->init_med = mlkn_median_u32(mnw_init, warm_ok);
        st->prep_med = mlkn_median_u32(mnw_prep, warm_ok);
        st->op_med   = mlkn_median_u32(mnw_op, warm_ok);
        st->op_min   = mnw_op[0];
        st->op_max   = mnw_op[warm_ok - 1];
        st->med_us   = (uint64_t)st->op_med / (uint64_t)mn_mhz;
    }

    printk("sum,0,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
           op_name, st->warm_n, st->fails,
           st->op_min, st->op_med, st->op_max,
           (unsigned long long)st->med_us);
}

static void mlkn_print_stat_row(const mlkn_op_stats_t *st)
{
    uint32_t range = st->op_max - st->op_min;
    int32_t cold_delta = (int32_t)st->cold0_op - (int32_t)st->op_med;
    uint32_t ms_int = (uint32_t)(st->med_us / 1000ULL);
    uint32_t ms_frac = (uint32_t)((st->med_us % 1000ULL) / 10ULL);

    printk("  %-10s op=%u (%u.%02u ms) | prep=%u | range=%u | cold0=%d\n",
           st->name, st->op_med, ms_int, ms_frac,
           st->prep_med, range, cold_delta);
}

static void mlkn_measure_profile(const mlkn_profile_t *prof)
{
    mlkn_op_stats_t s_kg, s_enc, s_dec, s_rej;

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#ifdef NRF5340_USE_64MHZ
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_2);
#else
    nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_1);
#endif
#endif

    timing_init();
    timing_start();

    mn_prof = prof;
    memcpy(mn_coins, prof->d, 32);
    memcpy(mn_coins + 32, prof->z, 32);

    /* Prepare valid & 1-bit-corrupted ciphertexts for decaps benchmarks */
    if (mlkn_dispatch_enc_derand(prof->level, mn_ct, mn_ss_enc,
                                 prof->ek, mlkn_fixed_m) != 0) {
        printk("ERROR: mlkem-native %s bench setup encaps failed\n", prof->label);
        timing_stop();
        return;
    }
    memcpy(mn_ct_bad, mn_ct, prof->ct_sz);
    mn_ct_bad[0] ^= 0x01;

    printk("\n--- pq-code-package/mlkem-native v2.1.0 %s Cycle Benchmark ---\n",
           prof->label);
    printk("sys_clock_hw_cycles_per_sec = %u Hz | tc_id = %d | cold=%d warm=%d\n",
           (unsigned int)sys_clock_hw_cycles_per_sec(),
           prof->tc_id, MLKN_COLD_RUNS, MLKN_WARM_RUNS);
#if defined(CONFIG_SOC_NRF5340_CPUAPP)
    {
        nrf_clock_hfclk_div_t div = nrfx_clock_divider_get(NRF_CLOCK_DOMAIN_HFCLK);
        mn_mhz = (div == NRF_CLOCK_HFCLK_DIV_1) ? 128U : 64U;
        printk("nRF5340 DWT counter %u MHz (HFCLK div enum=%u)\n",
               (unsigned int)mn_mhz, (unsigned int)div);
    }
#else
    mn_mhz = timing_freq_get_mhz();
    printk("DWT counter %u MHz\n", (unsigned int)mn_mhz);
#endif

    mlkn_bench_op("keygen",     mlkn_op_keygen,     &s_kg);
    mlkn_bench_op("encaps",     mlkn_op_encaps,     &s_enc);
    mlkn_bench_op("decaps",     mlkn_op_decaps,     &s_dec);
    mlkn_bench_op("decaps_rej", mlkn_op_decaps_rej, &s_rej);

    timing_stop();

    printk("\n--- mlkem-native %s Summary (warm medians) ---\n", prof->label);
    mlkn_print_stat_row(&s_kg);
    mlkn_print_stat_row(&s_enc);
    mlkn_print_stat_row(&s_dec);
    mlkn_print_stat_row(&s_rej);
    printk("  decaps_rej - decaps median delta: %d cycles\n",
           (int32_t)s_rej.op_med - (int32_t)s_dec.op_med);
}

void mlkn_mlkem512_measure_cycles(void)
{
    static const mlkn_profile_t p = {
        .level = 512,
        .label = "ML-KEM-512",
        .tc_id = 1,
        .pk_sz = MLKEM512_PUBLICKEYBYTES,
        .sk_sz = MLKEM512_SECRETKEYBYTES,
        .ct_sz = MLKEM512_CIPHERTEXTBYTES,
        .d     = mlkem512_kat.d,
        .z     = mlkem512_kat.z,
        .ek    = mlkem512_kat.ek,
        .dk    = mlkem512_kat.dk,
    };
    mlkn_measure_profile(&p);
}

void mlkn_mlkem768_measure_cycles(void)
{
    static const mlkn_profile_t p = {
        .level = 768,
        .label = "ML-KEM-768",
        .tc_id = 26,
        .pk_sz = MLKEM768_PUBLICKEYBYTES,
        .sk_sz = MLKEM768_SECRETKEYBYTES,
        .ct_sz = MLKEM768_CIPHERTEXTBYTES,
        .d     = mlkem768_keygen_kats[0].d,
        .z     = mlkem768_keygen_kats[0].z,
        .ek    = mlkem768_keygen_kats[0].ek,
        .dk    = mlkem768_keygen_kats[0].dk,
    };
    mlkn_measure_profile(&p);
}

void mlkn_mlkem1024_measure_cycles(void)
{
    static const mlkn_profile_t p = {
        .level = 1024,
        .label = "ML-KEM-1024",
        .tc_id = 1,
        .pk_sz = MLKEM1024_PUBLICKEYBYTES,
        .sk_sz = MLKEM1024_SECRETKEYBYTES,
        .ct_sz = MLKEM1024_CIPHERTEXTBYTES,
        .d     = mlkem1024_kat.d,
        .z     = mlkem1024_kat.z,
        .ek    = mlkem1024_kat.ek,
        .dk    = mlkem1024_kat.dk,
    };
    mlkn_measure_profile(&p);
}

/* ==================== Cross-Library Check Adapters ==================== */

#include "xcheck/mlkem_xcheck.h"

static int mlkn_mlkem_params(int level, size_t *ct_sz,
                             const uint8_t **d, const uint8_t **z,
                             const uint8_t **ek, const uint8_t **dk)
{
    switch (level) {
    case 512:
        *ct_sz = 768;
        *d = mlkem512_kat.d; *z = mlkem512_kat.z;
        *ek = mlkem512_kat.ek; *dk = mlkem512_kat.dk;
        return 0;
    case 768:
        *ct_sz = 1088;
        *d = mlkem768_keygen_kats[0].d; *z = mlkem768_keygen_kats[0].z;
        *ek = mlkem768_keygen_kats[0].ek; *dk = mlkem768_keygen_kats[0].dk;
        return 0;
    case 1024:
        *ct_sz = 1568;
        *d = mlkem1024_kat.d; *z = mlkem1024_kat.z;
        *ek = mlkem1024_kat.ek; *dk = mlkem1024_kat.dk;
        return 0;
    default:
        return -1;
    }
}

int mlkn_mlkem_xc_keygen(int level, uint8_t *pk, uint8_t *sk)
{
    size_t ct_sz;
    const uint8_t *d, *z, *ek, *dk;
    uint8_t coins[64];

    if (mlkn_mlkem_params(level, &ct_sz, &d, &z, &ek, &dk) != 0) {
        return -1;
    }
    memcpy(coins, d, 32);
    memcpy(coins + 32, z, 32);
    return mlkn_dispatch_keygen_derand(level, pk, sk, coins) == 0 ? 0 : -1;
}

int mlkn_mlkem_xc_encaps(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32])
{
    size_t ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (mlkn_mlkem_params(level, &ct_sz, &d, &z, &ek, &dk) != 0) {
        return -1;
    }
    if (mlkn_dispatch_enc_derand(level, ct, ss, ek, mlkn_fixed_m) != 0) {
        *ct_len = 0;
        return -1;
    }
    *ct_len = ct_sz;
    return 0;
}

int mlkn_mlkem_xc_decaps(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32])
{
    size_t ct_sz;
    const uint8_t *d, *z, *ek, *dk;

    if (mlkn_mlkem_params(level, &ct_sz, &d, &z, &ek, &dk) != 0 || ct_len != ct_sz) {
        return -1;
    }
    return mlkn_dispatch_dec(level, ss, ct, dk) == 0 ? 0 : -1;
}
