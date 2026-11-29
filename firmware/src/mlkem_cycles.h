#ifndef MLKEM_CYCLES_H
#define MLKEM_CYCLES_H

/* Measure ML-KEM-512 cycle counts with the exact same DWT methodology
 * (KAT vector from kat_mlkem512.h, fixed m = 0x00..0x1F, ct[0] ^= 0x01).
 * Returns 0 if all runs pass correctness checks, or the total failure count. */
int mlkem512_measure_cycles(void);

/* Measure ML-KEM-768 cycle counts (keygen, encaps, decaps, decaps_rej)
 * using the setup from "ML-KEM-768 on Three Microcontrollers — Setup and Results":
 *   - KAT tc_id 26, fixed m = 0x00..0x1F, ct[0] ^= 0x01 rejection check
 *   - Separate IRQ-locked DWT windows for init, prep (decode ek/dk), and op
 *   - 3 cold + 20 warm runs per operation, upper median, setup costs and deltas.
 * Returns 0 if all runs pass correctness checks, or the total failure count. */
int mlkem_measure_cycles(void);

/* Measure ML-KEM-1024 cycle counts with the exact same DWT methodology
 * (KAT vector from kat_mlkem1024.h, fixed m = 0x00..0x1F, ct[0] ^= 0x01).
 * Returns 0 if all runs pass correctness checks, or the total failure count. */
int mlkem1024_measure_cycles(void);

#endif /* MLKEM_CYCLES_H */
