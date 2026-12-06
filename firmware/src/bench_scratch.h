/*
 * Shared static .bss scratch arenas for sequential benchmark & cross-check
 * modules. Keeping one shared arena for the 8 benchmark harnesses and a
 * separate arena for the 2 cross-check modules saves ~106 KB of static RAM
 * (enabling 256 KB SRAM targets such as nRF52840 to run ML-DSA-87's ~138 KB
 * heap allocations) with zero pointer indirection or cycle-count impact.
 */
#ifndef BENCH_SCRATCH_H
#define BENCH_SCRATCH_H

#include <stdint.h>
#include <zephyr/sys/util.h>

#define BENCH_SCRATCH_BYTES  18944U

extern uint8_t g_bench_scratch[BENCH_SCRATCH_BYTES];

#endif /* BENCH_SCRATCH_H */
