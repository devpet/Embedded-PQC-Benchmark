#ifndef OPENSSL_MLDSA_BENCH_H
#define OPENSSL_MLDSA_BENCH_H

int openssl_mldsa44_run_all_tests(void);
int openssl_mldsa65_run_all_tests(void);
int openssl_mldsa87_run_all_tests(void);

int openssl_mldsa44_measure_cycles(void);
int openssl_mldsa65_measure_cycles(void);
int openssl_mldsa87_measure_cycles(void);

#endif /* OPENSSL_MLDSA_BENCH_H */
