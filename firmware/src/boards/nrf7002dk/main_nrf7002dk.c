/*
 * Standalone main entry point for Nordic nRF7002 DK
 * (nrf7002dk/nrf5340/cpuapp — nRF5340 Arm Cortex-M33 @ 128 MHz / 64 MHz,
 * 448 KB app SRAM, CryptoCell-312 HW TRNG).
 *
 * Runs the full FIPS 203 ML-KEM triad (512, 768, 1024) and FIPS 204 ML-DSA
 * triad (44, 65, 87) correctness tests, DWT cycle benchmarks, and cross-library
 * deterministic interoperability checks (ML-KEM keygen/encaps/decaps/rej_ss and
 * ML-DSA deterministic sign/verify) across four cryptographic stacks:
 *   1. wolfSSL 5.9.4
 *   2. OpenSSL 3.5
 *   3. pq-code-package/mlkem-native v2.1.0 & mldsa-native
 *   4. Nordic/Oberon PSA Crypto 2.1.0 + nrf_oberon (direct ocrypto + PSA 1.4 API)
 */

#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include "wolfssl/wolfssl_mlkem_bench.h"
#include "mlkem_native/mlkem_native_bench.h"
#include "oberon/oberon_mlkem_bench.h"
#include "openssl/openssl_mlkem_bench.h"
#include "xcheck/mlkem_xcheck.h"
#include "wolfssl/wolfssl_mldsa_bench.h"
#include "openssl/openssl_mldsa_bench.h"
#include "mldsa_native/mldsa_native_bench.h"
#include "oberon/oberon_mldsa_bench.h"
#include "xcheck/mldsa_xcheck.h"

int main(void)
{
    int fails = 0;

    printk("================================================================\n");
    printk("  Board: Nordic nRF7002 DK (nRF5340 Arm Cortex-M33)\n");
    printk("================================================================\n");

    /* Quick single-purpose builds (-DCMAKE_C_FLAGS="-DMLKEM_XCHECK_ONLY" or
     * "-DMLDSA_XCHECK_ONLY") run only the cross-library check in seconds. */
#if defined(MLKEM_XCHECK_ONLY) && defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    printk("\n=== [nRF7002-DK ML-KEM X-CHECK] Cross-library deterministic encaps/decaps check ===\n");
    (void)mlkem_crosscheck_run_all();
    printk("\n=== nRF7002-DK ALL BENCHMARKS DONE ===\n");
    return 0;
#endif
#if defined(MLDSA_XCHECK_ONLY) && defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    printk("\n=== [nRF7002-DK ML-DSA X-CHECK] Cross-library deterministic signature check ===\n");
    (void)mldsa_crosscheck_run_all();
    printk("\n=== nRF7002-DK ALL BENCHMARKS DONE ===\n");
    return 0;
#endif

    /* ==================== FIPS 203 ML-KEM (512 / 768 / 1024) ==================== */

    /* [ML-KEM 1/4] wolfSSL 5.9.4 */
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

    /* [ML-KEM 2/4] OpenSSL 3.5 */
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

    /* [ML-KEM 3/4] pq-code-package/mlkem-native v2.1.0 */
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
    /* [ML-KEM 4/4] Nordic/Oberon PSA Crypto 2.1.0 + nrf_oberon (ocrypto + PSA 1.4) */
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

    /* [ML-KEM X-CHECK] Cross-library deterministic interoperability check:
     * byte-identical ek, dk, ct, valid ss, and 1-bit-flip implicit-rejection
     * ss_rej + 5 x 5 encaps/decaps matrix + SHA-256 digests across all 5
     * implementations (wolfSSL, OpenSSL, mlkem-native, Oberon, Oberon-PSA).
     * Reported, not fatal. */
    printk("\n=== [nRF7002-DK ML-KEM X-CHECK] Cross-library deterministic encaps/decaps check ===\n");
    (void)mlkem_crosscheck_run_all();
#endif

    /* ==================== FIPS 204 ML-DSA (44 / 65 / 87) ==================== */

    printk("\n================================================================\n");
    printk("  FIPS 204 ML-DSA-44 / ML-DSA-65 / ML-DSA-87 Benchmarks\n");
    printk("================================================================\n");

    /* [ML-DSA 1/4] wolfSSL 5.9.4 */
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

    /* [ML-DSA 2/4] OpenSSL 3.5 */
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

    /* [ML-DSA 3/4] pq-code-package/mldsa-native */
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
    /* [ML-DSA 4/4] Nordic/Oberon PSA Crypto 2.1.0 + nrf_oberon (ocrypto + PSA 1.4) */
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

    /* [ML-DSA X-CHECK] Cross-library deterministic interoperability check:
     * byte-identical deterministic signatures + 5 x 5 verify/corrupted-sig
     * reject matrix + SHA-256 digests across all 5 implementations (wolfSSL,
     * OpenSSL, mldsa-native, Oberon, Oberon-PSA). Reported, not fatal. */
    printk("\n=== [nRF7002-DK ML-DSA X-CHECK] Cross-library deterministic signature check ===\n");
    (void)mldsa_crosscheck_run_all();
#endif

    printk("\n=== nRF7002-DK ALL BENCHMARKS DONE ===\n");
    return 0;
}
