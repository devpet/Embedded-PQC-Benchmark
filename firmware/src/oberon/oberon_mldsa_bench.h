#ifndef OBERON_MLDSA_BENCH_H
#define OBERON_MLDSA_BENCH_H

int oberon_mldsa44_run_all_tests(void);
int oberon_mldsa65_run_all_tests(void);
int oberon_mldsa87_run_all_tests(void);

void oberon_mldsa44_measure_cycles(void);
void oberon_mldsa65_measure_cycles(void);
void oberon_mldsa87_measure_cycles(void);

void oberon_psa_mldsa_measure_all_cycles(void);

#endif /* OBERON_MLDSA_BENCH_H */
