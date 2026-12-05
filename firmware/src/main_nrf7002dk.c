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

#include "wolfssl_mlkem_bench.h"
#include "mlkem_native_bench.h"
#include "oberon_mlkem_bench.h"
#include "openssl_mlkem_bench.h"
#include "mlkem_xcheck.h"
#include "wolfssl_mldsa_bench.h"
#include "openssl_mldsa_bench.h"
#include "mldsa_native_bench.h"
#include "oberon_mldsa_bench.h"
#include "mldsa_xcheck.h"

int main(void)
{
    int fails = 0;

    printk("================================================================\n");
    printk("  Board: Nordic nRF7002 DK (nRF5340 Arm Cortex-M33)\n");
    printk("================================================================\n");

#if defined(MLKEM_XCHECK_ONLY) && defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    printk("\n=== [nRF7002-DK ML-KEM X-CHECK] Cross-library deterministic encaps/decaps check ===\n");
    (void)mlkem_crosscheck_run_all();
    printk("\n=== nRF7002-DK ALL BENCHMARKS DONE ===\n");
    return 0;
#endif
#if defined(MLDSA_XCHECK_ONLY) && defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    /* Quick build: -DCMAKE_C_FLAGS="-DMLDSA_XCHECK_ONLY" runs only the
     * ML-DSA cross-library check (~seconds instead of minutes). */
    printk("\n=== [nRF7002-DK ML-DSA X-CHECK] Cross-library deterministic signature check ===\n");
    (void)mldsa_crosscheck_run_all();
    printk("\n=== nRF7002-DK ALL BENCHMARKS DONE ===\n");
    return 0;
#endif

    /* 1. wolfSSL 5.9.4 */
    printk("\n=== [nRF7002-DK 1/4] wolfSSL 5.9.4 ML-KEM-512/768/1024 Tests ===\n");
    fails += wolfssl_mlkem512_run_all_tests();
    fails += wolfssl_mlkem768_run_all_tests();
    fails += wolfssl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK wolfSSL tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK 1/4] wolfSSL 5.9.4 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    wolfssl_mlkem512_measure_cycles();
    wolfssl_mlkem768_measure_cycles();
    wolfssl_mlkem1024_measure_cycles();

    /* 2. OpenSSL 3.5 */
    printk("\n=== [nRF7002-DK 2/4] OpenSSL 3.5 ML-KEM-512/768/1024 Tests ===\n");
    fails += openssl_mlkem512_run_all_tests();
    fails += openssl_mlkem768_run_all_tests();
    fails += openssl_mlkem1024_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK OpenSSL 3.5 tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK 2/4] OpenSSL 3.5 ML-KEM-512/768/1024 Cycle Benchmarks ===\n");
    openssl_mlkem512_measure_cycles();
    openssl_mlkem768_measure_cycles();
    openssl_mlkem1024_measure_cycles();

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

    /* Cross-library ML-KEM interoperability (byte-identical ct, ss, and
     * FIPS 203 implicit-rejection ss_rej across all 5 implementations). */
    printk("\n=== [nRF7002-DK ML-KEM X-CHECK] Cross-library deterministic encaps/decaps check ===\n");
    (void)mlkem_crosscheck_run_all();
#endif

    printk("\n================================================================\n");
    printk("  FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 Benchmarks\n");
    printk("================================================================\n");

    /* 5. wolfSSL 5.9.4 ML-DSA */
    printk("\n=== [nRF7002-DK ML-DSA 1/4] wolfSSL 5.9.4 ML-DSA-44/65/87 Tests ===\n");
    fails += wolfssl_mldsa44_run_all_tests();
    fails += wolfssl_mldsa65_run_all_tests();
    fails += wolfssl_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK wolfSSL ML-DSA tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK ML-DSA 1/4] wolfSSL 5.9.4 ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    wolfssl_mldsa44_measure_cycles();
    wolfssl_mldsa65_measure_cycles();
    wolfssl_mldsa87_measure_cycles();

    /* 6. OpenSSL 3.5 ML-DSA */
    printk("\n=== [nRF7002-DK ML-DSA 2/4] OpenSSL 3.5 ML-DSA-44/65/87 Tests ===\n");
    fails += openssl_mldsa44_run_all_tests();
    fails += openssl_mldsa65_run_all_tests();
    fails += openssl_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK OpenSSL 3.5 ML-DSA tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK ML-DSA 2/4] OpenSSL 3.5 ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    openssl_mldsa44_measure_cycles();
    openssl_mldsa65_measure_cycles();
    openssl_mldsa87_measure_cycles();

    /* 7. pq-code-package/mldsa-native */
    printk("\n=== [nRF7002-DK ML-DSA 3/4] mldsa-native ML-DSA-44/65/87 Tests ===\n");
    fails += mldn_mldsa44_run_all_tests();
    fails += mldn_mldsa65_run_all_tests();
    fails += mldn_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK mldsa-native tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK ML-DSA 3/4] mldsa-native ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    mldn_mldsa44_measure_cycles();
    mldn_mldsa65_measure_cycles();
    mldn_mldsa87_measure_cycles();

#if defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    /* 8. Nordic/Oberon PSA Crypto 2.1.0 + nrf_oberon ML-DSA */
    printk("\n=== [nRF7002-DK ML-DSA 4/4] Nordic/Oberon PSA Crypto ML-DSA-44/65/87 Tests ===\n");
    fails += oberon_mldsa44_run_all_tests();
    fails += oberon_mldsa65_run_all_tests();
    fails += oberon_mldsa87_run_all_tests();
    if (fails != 0) {
        printk("nRF7002-DK Oberon ML-DSA tests failed (%d errors). Aborting.\n", fails);
        return -1;
    }
    printk("\n=== [nRF7002-DK ML-DSA 4/4] Nordic/Oberon PSA Crypto ML-DSA-44/65/87 Cycle Benchmarks ===\n");
    oberon_mldsa44_measure_cycles();
    oberon_mldsa65_measure_cycles();
    oberon_mldsa87_measure_cycles();
    oberon_psa_mldsa_measure_all_cycles();

    /* 9. Cross-library ML-DSA interoperability (byte-identical deterministic
     *    signatures + N x N verify matrix). Reported, not fatal. */
    printk("\n=== [nRF7002-DK ML-DSA X-CHECK] Cross-library deterministic signature check ===\n");
    (void)mldsa_crosscheck_run_all();
#endif

    printk("\n=== nRF7002-DK ALL BENCHMARKS DONE ===\n");
    return 0;
}
