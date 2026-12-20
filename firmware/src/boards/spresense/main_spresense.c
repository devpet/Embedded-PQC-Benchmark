/*
 * Standalone main entry point for Sony Spresense
 * (CXD5602 Arm Cortex-M4F @ 156 MHz, 1.5 MB SRAM, NuttX RTOS).
 *
 * Runs the full FIPS 203 ML-KEM triad (512, 768, 1024) and FIPS 204 ML-DSA
 * triad (44, 65, 87) correctness tests, DWT cycle benchmarks, and cross-library
 * deterministic interoperability checks across three portable C stacks:
 *   1. wolfSSL 5.9.4
 *   2. OpenSSL 3.5
 *   3. pq-code-package/mlkem-native v2.1.0 & mldsa-native
 */

#include <nuttx/config.h>
#include <stdio.h>
#include <stdint.h>
#include <arch/chip/pm.h>

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/timing/timing.h>

#include "wolfssl/wolfssl_mlkem_bench.h"
#include "mlkem_native/mlkem_native_bench.h"
#include "openssl/openssl_mlkem_bench.h"
#include "xcheck/mlkem_xcheck.h"
#include "wolfssl/wolfssl_mldsa_bench.h"
#include "openssl/openssl_mldsa_bench.h"
#include "mldsa_native/mldsa_native_bench.h"
#include "xcheck/mldsa_xcheck.h"

static struct pm_cpu_freqlock_s g_pqc_hv_lock =
    PM_CPUFREQLOCK_INIT(PM_CPUFREQLOCK_TAG('P', 'Q', 1), PM_CPUFREQLOCK_FLAG_HV);

int main(int argc, char *argv[])
{
    int fails = 0;

    (void)argc;
    (void)argv;

    /* Lock CXD5602 CPU frequency to HV (156 MHz) for deterministic cycle/time ratios */
    up_pm_acquire_freqlock(&g_pqc_hv_lock);
    timing_init();
    timing_start();

    setvbuf(stdout, NULL, _IONBF, 0);

    printk("================================================================\n");
    printk("  Board: Sony Spresense (CXD5602 Arm Cortex-M4F @ 156 MHz, NuttX)\n");
    printk("  Note:  DWT->CYCCNT 32-bit cycle counter, CPU locked to HV 156 MHz\n");
    printk("  RNG:   Benchmark-only SplitMix64 (timed ops use fixed ACVP KATs)\n");
    printk("================================================================\n");

    /* ==================== FIPS 203 ML-KEM (512 / 768 / 1024) ==================== */

    /* [ML-KEM 1/3] wolfSSL 5.9.4 */
    printk("\n=== [Spresense 1/3] wolfSSL 5.9.4 ML-KEM-512/768/1024 Tests ===\n");
    fails += wolfssl_mlkem512_run_all_tests();
    fails += wolfssl_mlkem768_run_all_tests();
    fails += wolfssl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Spresense wolfSSL tests failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }
    printk("\n=== [Spresense 1/3] wolfSSL 5.9.4 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    wolfssl_mlkem512_measure_cycles();
    wolfssl_mlkem768_measure_cycles();
    wolfssl_mlkem1024_measure_cycles();

    /* [ML-KEM 2/3] OpenSSL 3.5 */
    printk("\n=== [Spresense 2/3] OpenSSL 3.5 ML-KEM-512/768/1024 Tests ===\n");
    fails += openssl_mlkem512_run_all_tests();
    fails += openssl_mlkem768_run_all_tests();
    fails += openssl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Spresense OpenSSL 3.5 tests failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }
    printk("\n=== [Spresense 2/3] OpenSSL 3.5 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    openssl_mlkem512_measure_cycles();
    openssl_mlkem768_measure_cycles();
    openssl_mlkem1024_measure_cycles();

    /* [ML-KEM 3/3] pq-code-package/mlkem-native v2.1.0 */
    printk("\n=== [Spresense 3/3] mlkem-native v2.1.0 ML-KEM-512/768/1024 Tests ===\n");
    fails += mlkn_mlkem512_run_all_tests();
    fails += mlkn_mlkem768_run_all_tests();
    fails += mlkn_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Spresense mlkem-native tests failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }
    printk("\n=== [Spresense 3/3] mlkem-native v2.1.0 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    mlkn_mlkem512_measure_cycles();
    mlkn_mlkem768_measure_cycles();
    mlkn_mlkem1024_measure_cycles();

    /* [ML-KEM X-CHECK] */
    printk("\n=== [Spresense ML-KEM X-CHECK] Cross-library deterministic encaps/decaps check ===\n");
    fails += mlkem_crosscheck_run_all();
    if (fails != 0) {
        printk("Spresense ML-KEM cross-check failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }

    /* ==================== FIPS 204 ML-DSA (44 / 65 / 87) ==================== */

    printk("\n================================================================\n");
    printk("  FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 Benchmarks\n");
    printk("================================================================\n");

    /* [ML-DSA 1/3] wolfSSL 5.9.4 */
    printk("\n=== [Spresense ML-DSA 1/3] wolfSSL 5.9.4 ML-DSA-44/65/87 Tests ===\n");
    fails += wolfssl_mldsa44_run_all_tests();
    fails += wolfssl_mldsa65_run_all_tests();
    fails += wolfssl_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("Spresense wolfSSL ML-DSA tests failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }
    printk("\n=== [Spresense ML-DSA 1/3] wolfSSL 5.9.4 ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    wolfssl_mldsa44_measure_cycles();
    wolfssl_mldsa65_measure_cycles();
    wolfssl_mldsa87_measure_cycles();

    /* [ML-DSA 2/3] OpenSSL 3.5 */
    printk("\n=== [Spresense ML-DSA 2/3] OpenSSL 3.5 ML-DSA-44/65/87 Tests ===\n");
    fails += openssl_mldsa44_run_all_tests();
    fails += openssl_mldsa65_run_all_tests();
    fails += openssl_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("Spresense OpenSSL 3.5 ML-DSA tests failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }
    printk("\n=== [Spresense ML-DSA 2/3] OpenSSL 3.5 ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    openssl_mldsa44_measure_cycles();
    openssl_mldsa65_measure_cycles();
    openssl_mldsa87_measure_cycles();

    /* [ML-DSA 3/3] pq-code-package/mldsa-native */
    printk("\n=== [Spresense ML-DSA 3/3] mldsa-native ML-DSA-44/65/87 Tests ===\n");
    fails += mldn_mldsa44_run_all_tests();
    fails += mldn_mldsa65_run_all_tests();
    fails += mldn_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("Spresense mldsa-native ML-DSA tests failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }
    printk("\n=== [Spresense ML-DSA 3/3] mldsa-native ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    mldn_mldsa44_measure_cycles();
    mldn_mldsa65_measure_cycles();
    mldn_mldsa87_measure_cycles();

    /* [ML-DSA X-CHECK] */
    printk("\n=== [Spresense ML-DSA X-CHECK] Cross-library deterministic signature check ===\n");
    fails += mldsa_crosscheck_run_all();
    if (fails != 0) {
        printk("Spresense ML-DSA cross-check failed (%d errors). Aborting.\n", fails);
        up_pm_release_freqlock(&g_pqc_hv_lock);
        return -1;
    }

    printk("\n=== Sony Spresense ALL BENCHMARKS DONE ===\n");
    up_pm_release_freqlock(&g_pqc_hv_lock);
    return 0;
}
