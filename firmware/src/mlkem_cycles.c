/*
 * ML-KEM-768 and ML-KEM-1024 (FIPS 203) DWT cycle measurement harness.
 *
 * Follows the exact methodology from:
 * "ML-KEM-768 on Three Microcontrollers — Setup and Results"
 *   - Vector      : ML-KEM-768 KAT tc_id 26 or ML-KEM-1024 FIPS 203 KAT
 *   - Encaps m    : fixed 32-byte 0x00..0x1F
 *   - Rejection   : ciphertext with 1 bit flipped (ct[0] ^= 0x01)
 *   - Counter     : Zephyr timing API on Arm DWT cycle counter
 *   - Windows     : IRQ-locked single library call, split into init / prep / op
 *   - Repetitions : 3 cold + 20 warm runs per operation, every run checked
 *   - Statistics  : min, upper median (sorted[n/2]), max, range, setup costs,
 *                   cold-start overhead, decaps/keygen ratio, and rejection
 * delta.
 *
 * Emits csv/sum lines compatible with scripts/verify_cycles.py plus a summary
 * report matching the paper's Results and Findings sections.
 */

#include "mlkem_cycles.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#if defined(CONFIG_SOC_NRF5340_CPUAPP)
#include <nrfx_clock.h>
#endif

#include "kat_mlkem1024.h"
#include "kat_mlkem512.h"
#include "kat_mlkem768.h"

#define CYC_COLD_RUNS 3
#define CYC_WARM_RUNS 20

typedef struct {
  int key_type;
  const char *label;
  int tc_id;
  word32 pk_sz;
  word32 sk_sz;
  word32 ct_sz;
  const uint8_t *d;
  const uint8_t *z;
  const uint8_t *ek;
  const uint8_t *dk;
} mlkem_profile_t;

typedef struct {
  const char *name;
  int warm_n;
  int fails;
  uint32_t cold0_op;
  uint32_t init_med;
  uint32_t prep_med;
  uint32_t op_min;
  uint32_t op_med;
  uint32_t op_max;
  uint64_t med_us;
} op_stats_t;

static const uint8_t cyc_fixed_m[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A,
    0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
    0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};

/* Static buffers sized to WC_ML_KEM_MAX_* keep MlKemKey and keys off the stack.
 */
static const mlkem_profile_t *cur_prof;
static MlKemKey c_key;
static uint8_t c_seed[64];
static uint8_t c_ek[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE];
static uint8_t c_dk[WC_ML_KEM_MAX_PRIVATE_KEY_SIZE];
static uint8_t c_ct[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
static uint8_t c_ct_bad[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
static uint8_t c_ss_enc[WC_ML_KEM_SS_SZ];
static uint8_t c_ss_dec[WC_ML_KEM_SS_SZ];

static uint32_t w_init[CYC_WARM_RUNS];
static uint32_t w_prep[CYC_WARM_RUNS];
static uint32_t w_op[CYC_WARM_RUNS];

/* ---------- Single-call operations ---------- */

static int call_init(void) {
  return wc_MlKemKey_Init(&c_key, cur_prof->key_type, NULL, INVALID_DEVID);
}

static int call_prep_encaps(void) {
  return wc_MlKemKey_DecodePublicKey(&c_key, cur_prof->ek, cur_prof->pk_sz);
}

static int call_prep_decaps(void) {
  return wc_MlKemKey_DecodePrivateKey(&c_key, cur_prof->dk, cur_prof->sk_sz);
}

static int call_keygen(void) {
  return wc_MlKemKey_MakeKeyWithRandom(&c_key, c_seed, sizeof(c_seed));
}

static int call_encaps(void) {
  return wc_MlKemKey_EncapsulateWithRandom(&c_key, c_ct, c_ss_enc, cyc_fixed_m,
                                           sizeof(cyc_fixed_m));
}

static int call_decaps(void) {
  return wc_MlKemKey_Decapsulate(&c_key, c_ss_dec, c_ct, cur_prof->ct_sz);
}

static int call_decaps_rej(void) {
  return wc_MlKemKey_Decapsulate(&c_key, c_ss_dec, c_ct_bad, cur_prof->ct_sz);
}

/* ---------- Per-run correctness checks (outside timing window) ---------- */

static int verify_keygen(void) {
  int ret = wc_MlKemKey_EncodePublicKey(&c_key, c_ek, cur_prof->pk_sz);
  if (ret == 0) {
    ret = wc_MlKemKey_EncodePrivateKey(&c_key, c_dk, cur_prof->sk_sz);
  }
  if (ret != 0) {
    return ret;
  }
  if (memcmp(c_ek, cur_prof->ek, cur_prof->pk_sz) != 0) {
    return -1;
  }
  if (memcmp(c_dk, cur_prof->dk, cur_prof->sk_sz) != 0) {
    return -2;
  }
  return 0;
}

static int verify_decaps(void) {
  return (memcmp(c_ss_dec, c_ss_enc, WC_ML_KEM_SS_SZ) == 0) ? 0 : -3;
}

static int verify_decaps_rej(void) {
  return (memcmp(c_ss_dec, c_ss_enc, WC_ML_KEM_SS_SZ) != 0) ? 0 : -4;
}

/* ---------- IRQ-locked DWT cycle measurement ---------- */

static uint32_t measure_window(int (*fn)(void), int *ret) {
  timing_t t0, t1;
  unsigned int lock = irq_lock();

  t0 = timing_counter_get();
  *ret = fn();
  t1 = timing_counter_get();

  irq_unlock(lock);
  return (uint32_t)timing_cycles_get(&t0, &t1);
}

static void sort_u32(uint32_t *a, int n) {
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
                        int (*op)(void), int (*check)(void), op_stats_t *out) {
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
    wc_MlKemKey_Free(&c_key);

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
    /* Upper median (index n/2 of sorted warm runs), matching paper &
     * verify_cycles.py */
    sort_u32(w_init, n);
    sort_u32(w_prep, n);
    sort_u32(w_op, n);

    out->init_med = w_init[n / 2];
    out->prep_med = w_prep[n / 2];
    out->op_min = w_op[0];
    out->op_med = w_op[n / 2];
    out->op_max = w_op[n - 1];
    out->med_us = timing_cycles_to_ns(out->op_med) / 1000;

    printk("sum,%u,%s,warm_runs=%d,fails=%d,min=%u,med=%u,max=%u,med_us=%llu\n",
           round, name, n, fails, out->op_min, out->op_med, out->op_max,
           (unsigned long long)out->med_us);
  }

  return fails;
}

static void print_characterization_report(const char *label, uint32_t mhz,
                                          const op_stats_t *st, int count) {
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

  /* decaps / keygen cycle ratio */
  if (st[0].op_med > 0 && st[2].op_med > 0) {
    uint32_t ratio_x100 =
        (uint32_t)(((uint64_t)st[2].op_med * 100) / st[0].op_med);
    printk("  decaps/keygen ratio: %u.%02ux\n", ratio_x100 / 100,
           ratio_x100 % 100);
  }

  /* decaps_rej vs decaps median delta */
  if (st[2].op_med > 0 && st[3].op_med > 0) {
    int32_t rej_delta = (int32_t)st[3].op_med - (int32_t)st[2].op_med;
    printk("  decaps_rej - decaps median delta: %d cycles\n", rej_delta);
  }
}

static void configure_board_clock(void) {
#if defined(CONFIG_SOC_NRF5340_CPUAPP)
  /* DIV_1 = 128 MHz, DIV_2 = 64 MHz (default).
   * Define NRF5340_USE_64MHZ at compile time for 64 MHz. */
#if defined(NRF5340_USE_64MHZ)
  nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_2);
#else
  nrfx_clock_divider_set(NRF_CLOCK_DOMAIN_HFCLK, NRF_CLOCK_HFCLK_DIV_1);
#endif
  SystemCoreClockUpdate();
#endif
}

static int run_profile_benchmark(const mlkem_profile_t *prof) {
  op_stats_t stats[4];
  uint32_t round = 0;
  uint32_t mhz;
  int fails = 0;

  cur_prof = prof;
  configure_board_clock();

  timing_init();
  timing_start();
  mhz = timing_freq_get_mhz();

  memcpy(c_seed, prof->d, 32);
  memcpy(c_seed + 32, prof->z, 32);

  printk("\n[%s] round %u, KAT tc_id=%d, counter %u MHz\n", prof->label, round,
         prof->tc_id, mhz);
  printk("csv,round,op,run,phase,init_cyc,prep_cyc,op_cyc,status\n");

  fails += benchmark_op(round, "keygen", NULL, call_keygen, verify_keygen,
                        &stats[0]);
  fails += benchmark_op(round, "encaps", call_prep_encaps, call_encaps, NULL,
                        &stats[1]);
  fails += benchmark_op(round, "decaps", call_prep_decaps, call_decaps,
                        verify_decaps, &stats[2]);

  memcpy(c_ct_bad, c_ct, prof->ct_sz);
  c_ct_bad[0] ^= 0x01;
  fails += benchmark_op(round, "decaps_rej", call_prep_decaps, call_decaps_rej,
                        verify_decaps_rej, &stats[3]);

  printk("round %u fails=%d\n", round, fails);
  print_characterization_report(prof->label, mhz, stats, 4);

  return fails;
}

int mlkem512_measure_cycles(void)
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

int mlkem_measure_cycles(void) {
  static const mlkem_profile_t prof_768 = {
      .key_type = WC_ML_KEM_768,
      .label = "ML-KEM-768",
      .tc_id = 26,
      .pk_sz = WC_ML_KEM_768_PUBLIC_KEY_SIZE,
      .sk_sz = WC_ML_KEM_768_PRIVATE_KEY_SIZE,
      .ct_sz = WC_ML_KEM_768_CIPHER_TEXT_SIZE,
      .d = mlkem768_keygen_kats[0].d,
      .z = mlkem768_keygen_kats[0].z,
      .ek = mlkem768_keygen_kats[0].ek,
      .dk = mlkem768_keygen_kats[0].dk,
  };

  return run_profile_benchmark(&prof_768);
}

int mlkem1024_measure_cycles(void) {
  static const mlkem_profile_t prof_1024 = {
      .key_type = WC_ML_KEM_1024,
      .label = "ML-KEM-1024",
      .tc_id = 1,
      .pk_sz = WC_ML_KEM_1024_PUBLIC_KEY_SIZE,
      .sk_sz = WC_ML_KEM_1024_PRIVATE_KEY_SIZE,
      .ct_sz = WC_ML_KEM_1024_CIPHER_TEXT_SIZE,
      .d = mlkem1024_kat.d,
      .z = mlkem1024_kat.z,
      .ek = mlkem1024_kat.ek,
      .dk = mlkem1024_kat.dk,
  };

  return run_profile_benchmark(&prof_1024);
}
