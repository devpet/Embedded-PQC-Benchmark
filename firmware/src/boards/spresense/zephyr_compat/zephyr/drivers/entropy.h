#ifndef SPRESENSE_ZEPHYR_DRIVERS_ENTROPY_H
#define SPRESENSE_ZEPHYR_DRIVERS_ENTROPY_H

#include <stdint.h>
#include <stddef.h>
#include <zephyr/device.h>

extern int spresense_rng_fill(uint8_t *buf, size_t len);

static inline int entropy_get_entropy(const struct device *dev, uint8_t *buffer, uint16_t length)
{
    (void)dev;
    return spresense_rng_fill(buffer, length);
}

#endif /* SPRESENSE_ZEPHYR_DRIVERS_ENTROPY_H */
