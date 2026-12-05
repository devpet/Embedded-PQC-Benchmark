/*
 * Standalone main entry point for Raspberry Pi Pico 2
 * (rpi_pico2/rp2350a/m33 — RP2350A Arm Cortex-M33 @ 150 MHz, 520 KB SRAM,
 * 4 MB QSPI XIP Flash, RP2350 HW TRNG).
 *
 * Runs the full FIPS 203 ML-KEM triad (512, 768, 1024) and FIPS 204 ML-DSA
 * triad (44, 65, 87) correctness tests, DWT cycle benchmarks, and cross-library
 * deterministic interoperability checks (ML-KEM keygen/encaps/decaps/rej_ss and
 * ML-DSA deterministic sign/verify) across three portable C stacks:
 *   1. wolfSSL 5.9.4
 *   2. OpenSSL 3.5
 *   3. pq-code-package/mlkem-native v2.1.0 & mldsa-native
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "wolfssl/wolfssl_mlkem_bench.h"
#include "mlkem_native/mlkem_native_bench.h"
#include "openssl/openssl_mlkem_bench.h"
#include "xcheck/mlkem_xcheck.h"
#include "wolfssl/wolfssl_mldsa_bench.h"
#include "openssl/openssl_mldsa_bench.h"
#include "mldsa_native/mldsa_native_bench.h"
#include "xcheck/mldsa_xcheck.h"

int main(void)
{
    int fails = 0;

    printk("================================================================\n");
    printk("  Board: Raspberry Pi Pico 2 (RP2350A Arm Cortex-M33 @ 150 MHz)\n");
    printk("================================================================\n");

    /* Quick single-purpose builds (-DCMAKE_C_FLAGS="-DMLKEM_XCHECK_ONLY" or
     * "-DMLDSA_XCHECK_ONLY") run only the cross-library check in seconds. */
#if defined(MLKEM_XCHECK_ONLY)
    printk("\n=== [Pico 2 ML-KEM X-CHECK] Cross-library deterministic encaps/decaps check ===\n");
    (void)mlkem_crosscheck_run_all();
    printk("\n=== Raspberry Pi Pico 2 ALL BENCHMARKS DONE ===\n");
    return 0;
#endif
#if defined(MLDSA_XCHECK_ONLY)
    printk("\n=== [Pico 2 ML-DSA X-CHECK] Cross-library deterministic signature check ===\n");
    (void)mldsa_crosscheck_run_all();
    printk("\n=== Raspberry Pi Pico 2 ALL BENCHMARKS DONE ===\n");
    return 0;
#endif

    /* ==================== FIPS 203 ML-KEM (512 / 768 / 1024) ==================== */

    /* [ML-KEM 1/3] wolfSSL 5.9.4 */
    printk("\n=== [Pico 2 1/3] wolfSSL 5.9.4 ML-KEM-512/768/1024 Tests ===\n");
    fails += wolfssl_mlkem512_run_all_tests();
    fails += wolfssl_mlkem768_run_all_tests();
    fails += wolfssl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 wolfSSL tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 1/3] wolfSSL 5.9.4 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    wolfssl_mlkem512_measure_cycles();
    wolfssl_mlkem768_measure_cycles();
    wolfssl_mlkem1024_measure_cycles();

    /* [ML-KEM 2/3] OpenSSL 3.5 */
    printk("\n=== [Pico 2 2/3] OpenSSL 3.5 ML-KEM-512/768/1024 Tests ===\n");
    fails += openssl_mlkem512_run_all_tests();
    fails += openssl_mlkem768_run_all_tests();
    fails += openssl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 OpenSSL 3.5 tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 2/3] OpenSSL 3.5 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    openssl_mlkem512_measure_cycles();
    openssl_mlkem768_measure_cycles();
    openssl_mlkem1024_measure_cycles();

    /* [ML-KEM 3/3] pq-code-package/mlkem-native v2.1.0 */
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

    /* [ML-KEM X-CHECK] Cross-library deterministic interoperability check:
     * byte-identical ek, dk, ct, valid ss, and 1-bit-flip implicit-rejection
     * ss_rej + 3 x 3 encaps/decaps matrix + SHA-256 digests across all 3 stacks. */
    printk("\n=== [Pico 2 ML-KEM X-CHECK] Cross-library deterministic encaps/decaps check ===\n");
    fails += mlkem_crosscheck_run_all();
    if (fails != 0) {
        printk("Pico 2 ML-KEM cross-check failed (%d errors). Aborting.\n", fails);
        return -1;
    }

    /* ==================== FIPS 204 ML-DSA (44 / 65 / 87) ==================== */

    printk("\n================================================================\n");
    printk("  FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 Benchmarks\n");
    printk("================================================================\n");

    /* [ML-DSA 1/3] wolfSSL 5.9.4 */
    printk("\n=== [Pico 2 ML-DSA 1/3] wolfSSL 5.9.4 ML-DSA-44/65/87 Tests ===\n");
    fails += wolfssl_mldsa44_run_all_tests();
    fails += wolfssl_mldsa65_run_all_tests();
    fails += wolfssl_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 wolfSSL ML-DSA tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 ML-DSA 1/3] wolfSSL 5.9.4 ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    wolfssl_mldsa44_measure_cycles();
    wolfssl_mldsa65_measure_cycles();
    wolfssl_mldsa87_measure_cycles();

    /* [ML-DSA 2/3] OpenSSL 3.5 */
    printk("\n=== [Pico 2 ML-DSA 2/3] OpenSSL 3.5 ML-DSA-44/65/87 Tests ===\n");
    fails += openssl_mldsa44_run_all_tests();
    fails += openssl_mldsa65_run_all_tests();
    fails += openssl_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 OpenSSL 3.5 ML-DSA tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 ML-DSA 2/3] OpenSSL 3.5 ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    openssl_mldsa44_measure_cycles();
    openssl_mldsa65_measure_cycles();
    openssl_mldsa87_measure_cycles();

    /* [ML-DSA 3/3] pq-code-package/mldsa-native */
    printk("\n=== [Pico 2 ML-DSA 3/3] mldsa-native ML-DSA-44/65/87 Tests ===\n");
    fails += mldn_mldsa44_run_all_tests();
    fails += mldn_mldsa65_run_all_tests();
    fails += mldn_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("Pico 2 mldsa-native tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [Pico 2 ML-DSA 3/3] mldsa-native ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    mldn_mldsa44_measure_cycles();
    mldn_mldsa65_measure_cycles();
    mldn_mldsa87_measure_cycles();

    /* [ML-DSA X-CHECK] Cross-library deterministic interoperability check:
     * byte-identical deterministic signatures + 3 x 3 verify/corrupted-sig
     * reject matrix + SHA-256 digests across all 3 stacks. */
    printk("\n=== [Pico 2 ML-DSA X-CHECK] Cross-library deterministic signature check ===\n");
    fails += mldsa_crosscheck_run_all();
    if (fails != 0) {
        printk("Pico 2 ML-DSA cross-check failed (%d errors).\n", fails);
        return -1;
    }

    printk("\n=== Raspberry Pi Pico 2 ALL BENCHMARKS DONE ===\n");
    return 0;
}
