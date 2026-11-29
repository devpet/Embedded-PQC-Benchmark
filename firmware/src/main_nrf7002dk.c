/*
 * Standalone main entry point for Nordic nRF7002 DK
 * (nrf7002dk/nrf5340/cpuapp — Arm Cortex-M33 @ 128 MHz / 64 MHz).
 *
 * Runs the full FIPS 203 ML-KEM triad (512, 768, 1024) correctness tests and
 * DWT cycle benchmarks across four implementations:
 *   1. wolfSSL 5.9.4
 *   2. OpenSSL 3.5
 *   3. pq-code-package/mlkem-native v2.1.0
 *   4. Nordic/Oberon PSA Crypto 2.1.0 + nrf_oberon (direct ocrypto + PSA 1.4 API)
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "mlkem_cycles.h"
#include "mlkem_native_bench.h"
#include "mlkem_tests.h"
#include "oberon_mlkem_bench.h"
#include "ossl_mlkem_bench.h"

int main(void)
{
    int fails = 0;

    printk("================================================================\n");
    printk("  Board: Nordic nRF7002 DK (nRF5340 Arm Cortex-M33)\n");
    printk("================================================================\n");

    /* 1. wolfSSL 5.9.4 */
    printk("\n=== [nRF7002-DK 1/4] wolfSSL 5.9.4 ML-KEM-512/768/1024 Tests ===\n");
    fails += mlkem512_run_all_tests();
    fails += mlkem_run_all_tests();
    fails += mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK wolfSSL tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK 1/4] wolfSSL 5.9.4 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    mlkem512_measure_cycles();
    mlkem_measure_cycles();
    mlkem1024_measure_cycles();

    /* 2. OpenSSL 3.5 */
    printk("\n=== [nRF7002-DK 2/4] OpenSSL 3.5 ML-KEM-512/768/1024 Tests ===\n");
    fails += ossl_mlkem512_run_all_tests();
    fails += ossl_mlkem768_run_all_tests();
    fails += ossl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK OpenSSL 3.5 tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK 2/4] OpenSSL 3.5 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    ossl_mlkem512_measure_cycles();
    ossl_mlkem768_measure_cycles();
    ossl_mlkem1024_measure_cycles();

    /* 3. pq-code-package/mlkem-native v2.1.0 */
    printk("\n=== [nRF7002-DK 3/4] mlkem-native v2.1.0 ML-KEM-512/768/1024 Tests ===\n");
    fails += mlkn_mlkem512_run_all_tests();
    fails += mlkn_mlkem768_run_all_tests();
    fails += mlkn_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK mlkem-native tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK 3/4] mlkem-native v2.1.0 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    mlkn_mlkem512_measure_cycles();
    mlkn_mlkem768_measure_cycles();
    mlkn_mlkem1024_measure_cycles();

#if defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    /* 4. Nordic/Oberon PSA Crypto 2.1.0 + nrf_oberon */
    printk("\n=== [nRF7002-DK 4/4] Nordic/Oberon PSA Crypto ML-KEM-512/768/1024 Tests ===\n");
    fails += oberon_mlkem512_run_all_tests();
    fails += oberon_mlkem768_run_all_tests();
    fails += oberon_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK Oberon tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK 4/4] Nordic/Oberon PSA Crypto ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    oberon_mlkem512_measure_cycles();
    oberon_mlkem768_measure_cycles();
    oberon_mlkem1024_measure_cycles();
    oberon_psa_measure_all_cycles();
#endif

    printk("\n=== nRF7002-DK ALL BENCHMARKS DONE ===\n");
    return 0;
}
