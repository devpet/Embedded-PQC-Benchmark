#ifndef WOLFSSL_MLKEM_BENCH_H
#define WOLFSSL_MLKEM_BENCH_H

/* wolfSSL 5.9.4 ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 correctness tests:
 *   - FIPS 203 parameter sizes, NIST FIPS 203 / ACVP KATs, deterministic
 *     fixed-m encaps/decaps, implicit rejection (ct[0] ^= 0x01), overflow
 *     edge-case vector (1024), and hardware TRNG round-trip.
 * Returns 0 if all tests pass, or the number of failed checks. */
int wolfssl_mlkem512_run_all_tests(void);
int wolfssl_mlkem768_run_all_tests(void);
int wolfssl_mlkem1024_run_all_tests(void);

/* wolfSSL 5.9.4 ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 DWT cycle benchmarks:
 *   - KAT vectors, fixed m = 0x00..0x1F, ct[0] ^= 0x01 implicit rejection
 *   - Separate IRQ-locked DWT windows for init, prep (decode ek/dk), and op
 *   - 3 cold + 20 warm runs per operation, verify_cycles.py-compatible output.
 * Returns 0 if all runs pass correctness checks, or the total failure count. */
int wolfssl_mlkem512_measure_cycles(void);
int wolfssl_mlkem768_measure_cycles(void);
int wolfssl_mlkem1024_measure_cycles(void);

#endif /* WOLFSSL_MLKEM_BENCH_H */
