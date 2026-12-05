#ifndef WOLFSSL_MLDSA_BENCH_H
#define WOLFSSL_MLDSA_BENCH_H

int wolfssl_mldsa44_run_all_tests(void);
int wolfssl_mldsa65_run_all_tests(void);
int wolfssl_mldsa87_run_all_tests(void);

int wolfssl_mldsa44_measure_cycles(void);
int wolfssl_mldsa65_measure_cycles(void);
int wolfssl_mldsa87_measure_cycles(void);

#endif /* WOLFSSL_MLDSA_BENCH_H */
