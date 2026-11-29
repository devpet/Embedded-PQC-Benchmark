/*
 * Standalone main entry point for Raspberry Pi Pico 2
 * (rpi_pico2/rp2350a/m33 — RP2350A Arm Cortex-M33 @ 150 MHz, 520 KB SRAM, HW TRNG).
 *
 * Runs the full FIPS 203 ML-KEM triad (512, 768, 1024) correctness tests and
 * DWT cycle benchmarks across three open-source portable C implementations:
 *   1. wolfSSL 5.9.4
 *   2. OpenSSL 3.5
 *   3. pq-code-package/mlkem-native v2.1.0
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "mlkem_cycles.h"
#include "mlkem_native_bench.h"
#include "mlkem_tests.h"
#include "ossl_mlkem_bench.h"

int main(void)
{
    int fails = 0;

    printk("================================================================\n");
    printk("  Board: Raspberry Pi Pico 2 (RP2350A Arm Cortex-M33 @ 150 MHz)\n");
    printk("================================================================\n");

    /* 1. wolfSSL 5.9.4 */
    printk("\n=== [Pico 2 1/3] wolfSSL 5.9.4 ML-KEM-512/768/1024 Tests ===\n");
    fails += mlkem512_run_all_tests();
    fails += mlkem_run_all_tests();
    fails += mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 wolfSSL tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 1/3] wolfSSL 5.9.4 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    mlkem512_measure_cycles();
    mlkem_measure_cycles();
    mlkem1024_measure_cycles();

    /* 2. OpenSSL 3.5 */
    printk("\n=== [Pico 2 2/3] OpenSSL 3.5 ML-KEM-512/768/1024 Tests ===\n");
    fails += ossl_mlkem512_run_all_tests();
    fails += ossl_mlkem768_run_all_tests();
    fails += ossl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 OpenSSL 3.5 tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 2/3] OpenSSL 3.5 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    ossl_mlkem512_measure_cycles();
    ossl_mlkem768_measure_cycles();
    ossl_mlkem1024_measure_cycles();

    /* 3. pq-code-package/mlkem-native v2.1.0 */
    printk("\n=== [Pico 2 3/3] mlkem-native v2.1.0 ML-KEM-512/768/1024 Tests ===\n");
    fails += mlkn_mlkem512_run_all_tests();
    fails += mlkn_mlkem768_run_all_tests();
    fails += mlkn_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 mlkem-native tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 3/3] mlkem-native v2.1.0 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    mlkn_mlkem512_measure_cycles();
    mlkn_mlkem768_measure_cycles();
    mlkn_mlkem1024_measure_cycles();

    printk("\n=== Raspberry Pi Pico 2 ALL BENCHMARKS DONE ===\n");
    return 0;
}
