#ifndef MLDSA_NATIVE_BENCH_H
#define MLDSA_NATIVE_BENCH_H

int mldn_mldsa44_run_all_tests(void);
int mldn_mldsa65_run_all_tests(void);
int mldn_mldsa87_run_all_tests(void);

void mldn_mldsa44_measure_cycles(void);
void mldn_mldsa65_measure_cycles(void);
void mldn_mldsa87_measure_cycles(void);

#endif /* MLDSA_NATIVE_BENCH_H */
