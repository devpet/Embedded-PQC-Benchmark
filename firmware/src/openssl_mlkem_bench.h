#ifndef OPENSSL_MLKEM_BENCH_H
#define OPENSSL_MLKEM_BENCH_H

/* OpenSSL 3.5 ML-KEM correctness tests (matching the wolfSSL test suite):
 *   - Parameter sizes, FIPS 203 / NIST ACVP KATs, fixed-m encaps/decaps,
 *     implicit rejection (ct[0] ^= 0x01), overflow vector (1024), HW TRNG.
 * Returns 0 on success, or the number of failures. */
int openssl_mlkem512_run_all_tests(void);
int openssl_mlkem768_run_all_tests(void);
int openssl_mlkem1024_run_all_tests(void);

/* OpenSSL 3.5 ML-KEM DWT cycle benchmarks (3 cold + 20 warm runs, IRQ-locked
 * separate init / prep / op windows, verify_cycles.py-compatible output).
 * Returns 0 if all runs pass correctness checks, or failure count. */
int openssl_mlkem512_measure_cycles(void);
int openssl_mlkem768_measure_cycles(void);
int openssl_mlkem1024_measure_cycles(void);

#endif /* OPENSSL_MLKEM_BENCH_H */
