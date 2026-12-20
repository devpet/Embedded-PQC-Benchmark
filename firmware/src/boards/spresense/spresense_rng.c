/*
 * Benchmark-only RNG shim for Sony Spresense (NuttX / CXD5602 Cortex-M4F).
 *
 * CXD5602 default Spresense NuttX defconfig does not expose a hardware TRNG
 * driver. For randomized API self-tests (all timed benchmarks use fixed NIST
 * ACVP deterministic seeds/messages), we seed a SplitMix64/xorshift128+ PRNG
 * from DWT->CYCCNT and CLOCK_MONOTONIC.
 */

#include <stdint.h>
#include <stddef.h>
#include <time.h>
#include <zephyr/device.h>
#include <zephyr/timing/timing.h>

const struct device spresense_dummy_entropy_dev = { 0 };

static uint64_t g_rng_state = 0;

static uint64_t splitmix64_next(uint64_t *x)
{
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

int spresense_rng_fill(uint8_t *buf, size_t len)
{
    struct timespec ts = { 0, 0 };
    if (g_rng_state == 0) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        g_rng_state = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^
                      ((uint64_t)SP_DWT_CYCCNT << 16) ^ 0xA5A55A5AD3C1BEEFULL;
    } else {
        g_rng_state ^= (uint64_t)SP_DWT_CYCCNT;
    }

    size_t i = 0;
    while (i < len) {
        uint64_t r = splitmix64_next(&g_rng_state);
        for (int b = 0; b < 8 && i < len; b++) {
            buf[i++] = (uint8_t)(r & 0xFFU);
            r >>= 8;
        }
    }
    return 0;
}
