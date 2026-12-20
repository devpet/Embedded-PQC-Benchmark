# Sony Spresense (`CXD5602`, NuttX RTOS)

![Sony Spresense](../../../../docs/images/sony_spresence.jpg)

> **Role in the Benchmark Suite:** Fourth physical Arm Cortex-M target — and the first non-Zephyr (**NuttX 10.2.0**) RTOS port — benchmarking **156 MHz CXD5602 (Arm Cortex-M4F) executing from 1.5 MB zero-wait-state internal SRAM** across all **three** portable C stacks (**wolfSSL 5.9.4**, **OpenSSL 3.5**, and **`mlkem-native` / `mldsa-native`**).

---

## 1. Hardware Specifications

| Parameter | Specification |
|---|---|
| **Board / Target** | Sony **Spresense** Main Board (`CXD5602` / Spresense SDK `v2.5.1`) |
| **Host MCU** | Sony **CXD5602** (hexa-core Arm Cortex-M4F; single-core benchmarked) |
| **CPU Core / ISA** | **Arm Cortex-M4F** (Armv7E-M, DSP, FPU) |
| **Clock Speed** | **156 MHz** (locked to HV mode via `up_pm_acquire_freqlock`) |
| **Code Execution** | **Internal SRAM** (`CONFIG_BOOT_RUNFROMISRAM=y`, zero-wait-state) |
| **Internal SRAM** | **1.5 MB** (`1,536 KB` shared code/data/heap) |
| **RTOS / Compiler** | **NuttX 10.2.0** · `arm-none-eabi-gcc 9.2.1` (`-O2`) |
| **Cycle Counter** | Hardware 32-bit `DWT->CYCCNT` (`0xE0001004`, via `zephyr_compat/zephyr/timing/timing.h`) |
| **Flashing & Console** | Built-in **CP2102N** USB-to-UART (`tools/flash.sh -b 115200` + `nsh>` at `115200 8N1`) |

---

## 2. Memory Footprint (Crypto Lib vs. Combined `nuttx`)

<p align="center"><img src="../../../../docs/images/charts/spresense_memory.svg" alt="Sony Spresense Memory Footprint"></p>

- **Crypto Lib:** Pure PQC cryptographic library object sizes (`text + data`) from `libapps.a` (ML-KEM-512/768/1024 + ML-DSA-44/65/87, excluding ACVP KAT vectors and benchmark harnesses).
- **Combined `nuttx` ELF:** The full bootable NuttX 10.2.0 firmware image (OS kernel + NSH shell + USB/SPI/I2C drivers + **all 3 PQC stacks** + ACVP KATs + 3×3 X-checks) executing inside Spresense's **1.5 MB internal SRAM**.

| PQC Stack (ML-KEM-512/768/1024 + ML-DSA-44/65/87) | Crypto Lib (`text+data`) | `bss` | Peak `malloc()` Heap (ML-DSA-87) |
|---|---:|---:|---|
| **OpenSSL 3.5** *(unmodified + shim)* | `30,754 B` (`30.0 KB`) | `0 B` | `~185 KB` (`ossl_ml_dsa_sign`) |
| **`mlkem-native v2.1.0` + `mldsa-native`** *(PQCP)* | `59,268 B` (`57.9 KB`) | `0 B` | `~138 KB` (`MLD_CONFIG_CUSTOM_ALLOC_FREE`) |
| **wolfSSL 5.9.4** *(unstripped `libapps.a`)*¹ | `115,707 B` (`113.0 KB`) | `18 B` | `~105 KB` (`WOLFSSL_SMALL_STACK`) |
| **Combined `nuttx` Image** *(all 3 stacks + NuttX + KATs + X-Checks)* | **`685,340 B`** (`669.3 KB`) | **`33,876 B`** (`33.1 KB`) | **`719,216 B` (`45.7%` of 1.5 MB SRAM)** |

¹ *`libapps.a` reports unstripped wolfSSL objects including `sp_int.c`/`sp_c32.c`/`aes.c`; on Zephyr builds `ld --gc-sections` trims unused helpers down to `~53 KB`.*

---

## 3. Build, Flash, and Run

This folder is a self-contained **NuttX application** (`pqc_bench`) that reuses the exact same unmodified benchmark `.c` harnesses, KAT headers, and `third_party/` submodules via a minimal `zephyr_compat/` header shim (`kernel.h`, `sys/printk.h`, `sys/util.h`, `timing/timing.h`, `device.h`, `drivers/entropy.h`).

```bash
# 1. Symlink this folder into Spresense SDK examples/
ln -sfn /path/to/Embedded-PQC-Benchmark/firmware/src/boards/spresense \
        /path/to/spresense/examples/pqc_bench

# 2. Add to spresense/examples/Kconfig, enable in nuttx/.config:
#    CONFIG_EXAMPLES_PQC_BENCH=y
#    CONFIG_EXAMPLES_PQC_BENCH_PROGNAME="pqc_bench"
#    CONFIG_EXAMPLES_PQC_BENCH_PRIORITY=100
#    CONFIG_EXAMPLES_PQC_BENCH_STACKSIZE=49152

# 3. Build nuttx.spk
cd /path/to/spresense/sdk
source ~/spresenseenv/setup
make -j8

# 4. Flash bootloader (once) and nuttx.spk at 115200 baud
./tools/flash.sh -c /dev/cu.SLAB_USBtoUART -b 115200 loader.espk gnssfw.espk sysutil.spk
./tools/flash.sh -c /dev/cu.SLAB_USBtoUART -b 115200 nuttx.spk

# 5. Open serial console (115200 8N1) and run:
#    nsh> pqc_bench
```

> **Note:** NuttX creates `*.o` files alongside source files; all `*.o` / `Make.dep` / `.depend` files are ignored by `.gitignore`. Remove them after building if you want a clean working tree.

---

## 4. Engineering & Adaptation Story

1. **Zero-Copy Reuse of Zephyr Harnesses via `zephyr_compat/`:**
   Every benchmark harness only depends on `irq_lock`/`irq_unlock`, `printk`, `BUILD_ASSERT`, and `timing_*` macros. Mapping those onto NuttX's `enter_critical_section()`, `printf()`, `_Static_assert()`, and Cortex-M4F `DWT->CYCCNT` let us run the exact same KAT tests, warm medians, and 3×3 cross-library checks with **zero modifications** to the benchmark logic or third-party crypto submodules.

2. **Locking CXD5602 to HV (156 MHz) for Zero-Jitter Cycles:**
   `main_spresense.c` acquires `PM_CPUFREQLOCK_FLAG_HV` via `up_pm_acquire_freqlock()` before enabling `DWT->CYCCNT`. Because `CONFIG_BOOT_RUNFROMISRAM=y` executes directly from internal SRAM, every ML-KEM operation measured **`range = 0` cycles** and **`decaps_rej − decaps = 0` cycles**!

3. **Benchmark-Only RNG Note:**
   Spresense's default NuttX defconfig does not expose a hardware TRNG driver. `spresense_rng.c` provides a SplitMix64 PRNG seeded from `DWT->CYCCNT` and `CLOCK_MONOTONIC` solely for non-timed randomized API smoke tests. All timed benchmarks and cross-library checks use fixed NIST ACVP deterministic seeds and messages.

4. **Why Raw Cycle Counts Are Higher Than GCC 14.3.0 Boards:**
   Spresense SDK `v2.5.1` ships **`arm-none-eabi-gcc 9.2.1`**, whereas our three Zephyr targets use **`arm-zephyr-eabi-gcc 14.3.0`**. Despite older compiler codegen, Spresense's **156 MHz** clock makes wall-clock execution **~2× faster** than MicroMod nRF52840 @ 64 MHz.

---

## 5. Verified Results Summary (156 MHz Cortex-M4F, NuttX 10.2.0)

<p align="center"><img src="../../../../docs/images/charts/spresense_perf.svg" alt="Sony Spresense Performance Comparison"></p>

- **ML-KEM-768:** `wolfSSL` (`8.19 / 8.97 / 11.46 ms`), `OpenSSL` (`13.63 / 5.62 / 9.64 ms` op), `mlkem-native` (`11.31 / 12.36 / 14.95 ms`) — all with `range = 0` cycles.
- **ML-DSA-65:** `wolfSSL` (`39.47 / 90.17 / 39.20 ms`), `mldsa-native` (`43.99 / 122.35 / 42.35 ms`), `OpenSSL` (`60.98 / 210.69 / 54.97 ms` op).
- **Cross-Library & Cross-Board Verification:** **100% PASS (`0` failures)** across both ML-KEM (3×3) and ML-DSA (3×3), with byte-identical SHA-256 digests matching nRF7002 DK, Raspberry Pi Pico 2, and SparkFun MicroMod nRF52840. Full capture saved in [logs/spresense/spresense_v251_raw_mlkem_mldsa_156MHz.txt](../../../../logs/spresense/spresense_v251_raw_mlkem_mldsa_156MHz.txt).
