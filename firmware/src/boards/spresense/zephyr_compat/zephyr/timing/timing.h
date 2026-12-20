#ifndef SPRESENSE_ZEPHYR_TIMING_TIMING_H
#define SPRESENSE_ZEPHYR_TIMING_TIMING_H

#include <stdint.h>

/* Armv7E-M CoreDebug & DWT hardware 32-bit cycle counter registers (CXD5602 Cortex-M4F) */
#define SP_DEMCR         (*(volatile uint32_t *)0xE000EDFCUL)
#define SP_DEMCR_TRCENA  (1UL << 24)
#define SP_DWT_CTRL      (*(volatile uint32_t *)0xE0001000UL)
#define SP_DWT_CYCCNT    (*(volatile uint32_t *)0xE0001004UL)
#define SP_DWT_CYCCNTENA (1UL << 0)

typedef uint32_t timing_t;

static inline void timing_init(void)
{
    SP_DEMCR |= SP_DEMCR_TRCENA;
    SP_DWT_CYCCNT = 0;
    SP_DWT_CTRL |= SP_DWT_CYCCNTENA;
}

static inline void timing_start(void)
{
    SP_DEMCR |= SP_DEMCR_TRCENA;
    SP_DWT_CTRL |= SP_DWT_CYCCNTENA;
}

static inline void timing_stop(void)
{
}

static inline timing_t timing_counter_get(void)
{
    __asm__ volatile ("dsb" ::: "memory");
    __asm__ volatile ("isb" ::: "memory");
    return SP_DWT_CYCCNT;
}

static inline uint64_t timing_cycles_get(volatile timing_t *start, volatile timing_t *end)
{
    return (uint64_t)(uint32_t)(*end - *start);
}

static inline uint64_t timing_cycles_to_ns(uint64_t cycles)
{
    return (cycles * 1000ULL) / 156ULL;
}

static inline uint32_t timing_freq_get_mhz(void)
{
    return 156U;
}

#endif /* SPRESENSE_ZEPHYR_TIMING_TIMING_H */
