#ifndef MLKEM_TESTS_H
#define MLKEM_TESTS_H

/* Run the ML-KEM-512 correctness baseline (FIPS 203 parameter sizes,
 * KeyGen/Encaps/Decaps KAT, fixed-m encaps/decaps, implicit rejection,
 * and hardware-RNG round-trip).
 * Returns 0 if all tests pass, or the number of failed checks. */
int mlkem512_run_all_tests(void);

/* Run the ML-KEM-768 correctness baseline (NIST ACVP KATs,
 * deterministic encaps/decaps, implicit rejection, parameter size checks,
 * and hardware-RNG round-trip).
 * Returns 0 if all tests pass, or the number of failed checks. */
int mlkem_run_all_tests(void);

/* Run the ML-KEM-1024 correctness baseline (FIPS 203 parameter sizes,
 * KeyGen/Encaps/Decaps KAT, fixed-m encaps/decaps, implicit rejection,
 * overflow edge-case vector, and hardware-RNG round-trip).
 * Returns 0 if all tests pass, or the number of failed checks. */
int mlkem1024_run_all_tests(void);

/* Unified cycle benchmark entry point (implemented in mlkem_unified_settings.c). */
int count_cycles(void);

#endif /* MLKEM_TESTS_H */
