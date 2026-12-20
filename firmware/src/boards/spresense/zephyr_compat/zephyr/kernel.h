#ifndef SPRESENSE_ZEPHYR_KERNEL_H
#define SPRESENSE_ZEPHYR_KERNEL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <unistd.h>
#include <nuttx/irq.h>

#ifndef CONFIG_SYS_CLOCK_HW_CYCLES_PER_SEC
#define CONFIG_SYS_CLOCK_HW_CYCLES_PER_SEC 156000000U
#endif

static inline unsigned int irq_lock(void)
{
    return (unsigned int)enter_critical_section();
}

static inline void irq_unlock(unsigned int key)
{
    leave_critical_section((irqstate_t)key);
}

static inline uint32_t sys_clock_hw_cycles_per_sec(void)
{
    return (uint32_t)CONFIG_SYS_CLOCK_HW_CYCLES_PER_SEC;
}

static inline int32_t k_msleep(int32_t ms)
{
    if (ms > 0) {
        usleep((useconds_t)ms * 1000U);
    }
    return 0;
}

#endif /* SPRESENSE_ZEPHYR_KERNEL_H */
