#ifndef SPRESENSE_ZEPHYR_DEVICE_H
#define SPRESENSE_ZEPHYR_DEVICE_H

#include <stdbool.h>

struct device {
    int dummy;
};

#define DT_NODELABEL(x) x
#define DT_CHOSEN(x) x
#define DEVICE_DT_GET(x) (&spresense_dummy_entropy_dev)

extern const struct device spresense_dummy_entropy_dev;

static inline bool device_is_ready(const struct device *dev)
{
    (void)dev;
    return true;
}

#endif /* SPRESENSE_ZEPHYR_DEVICE_H */
