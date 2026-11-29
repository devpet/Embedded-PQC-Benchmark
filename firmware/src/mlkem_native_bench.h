#ifndef MLKEM_NATIVE_BENCH_H
#define MLKEM_NATIVE_BENCH_H

int mlkn_mlkem512_run_all_tests(void);
int mlkn_mlkem768_run_all_tests(void);
int mlkn_mlkem1024_run_all_tests(void);

void mlkn_mlkem512_measure_cycles(void);
void mlkn_mlkem768_measure_cycles(void);
void mlkn_mlkem1024_measure_cycles(void);

#endif /* MLKEM_NATIVE_BENCH_H */
