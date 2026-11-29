#ifndef OBERON_MLKEM_BENCH_H
#define OBERON_MLKEM_BENCH_H

int oberon_mlkem512_run_all_tests(void);
int oberon_mlkem768_run_all_tests(void);
int oberon_mlkem1024_run_all_tests(void);

void oberon_mlkem512_measure_cycles(void);
void oberon_mlkem768_measure_cycles(void);
void oberon_mlkem1024_measure_cycles(void);

void oberon_psa_measure_all_cycles(void);

#endif /* OBERON_MLKEM_BENCH_H */
