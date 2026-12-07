# SparkFun MicroMod nRF52840 (`micromod/nrf52840`)

![SparkFun MicroMod nRF52840](../../../../docs/images/micromod_nrf52840.jpg)

> **Role in the Benchmark Suite:** Resource-constrained **Arm Cortex-M4F (Armv7E-M, 64 MHz, 256 KB SRAM)** target proving that **all four** cryptographic stacks (**Nordic/Oberon PSA Crypto 2.1.0 + `nrf_oberon`**, **wolfSSL 5.9.4**, **`mlkem-native` / `mldsa-native`**, and **OpenSSL 3.5**) — including full **ML-KEM-512/768/1024** and **ML-DSA-44/65/87** — can coexist and run inside a single firmware image on a 256 KB SRAM MCU.

---

## 1. Hardware Specifications

| Parameter | Specification |
|---|---|
| **Board / Zephyr Target** | SparkFun MicroMod nRF52840 Processor (`micromod/nrf52840`) |
| **Host MCU** | Nordic **nRF52840** (`QIAA`) |
| **CPU Core / ISA** | **Arm Cortex-M4F** (Armv7E-M, DSP, FPU) |
| **Clock Speed** | **64 MHz** |
| **Internal Flash** | **1 MB** (`64 KB` factory Arduino BOSSA bootloader @ `0x00000` + **`936 KB`** app slot @ `0x10000..0xFA000`) |
| **External Flash** | 16 MB QSPI NOR (`W25Q128JV`, disabled in overlay during benchmarks) |
| **Internal SRAM** | **256 KB** (`262,144 B`) |
| **Hardware TRNG** | Arm **CryptoCell-310** (via NCS PSA Crypto driver) |
| **Cycle Counter** | Hardware 32-bit `DWT->CYCCNT` (`SOC_NRF52840` selects `CPU_CORTEX_M_HAS_DWT`) |
| **Flashing & Console** | Single USB-C cable: **Arduino BOSSA bootloader** (`bossac 1.9.1-arduino2`) + native **USB CDC ACM** console (`CONFIG_USB_DEVICE_STACK_NEXT=y`) |

---

## 2. Memory Footprint (Single-Stack vs. Combined)

<p align="center"><img src="../../../../docs/images/charts/micromod_nrf52840_memory.svg" alt="SparkFun MicroMod nRF52840 Memory Footprint"></p>

- **Crypto Lib:** Pure PQC cryptographic library code and read-only lookup tables (ML-KEM-512/768/1024 + ML-DSA-44/65/87) only.
- **Standalone Total:** **Crypto Lib** *plus* the fixed Zephyr RTOS kernel, native USB CDC ACM stack, nRF52840 drivers, and C runtime (`67,000 B` / `~65.4 KB` baseline) — this is why **Standalone Total** is larger than **Crypto Lib**, representing a complete bootable single-stack firmware image.

The table below shows the **per-stack standalone footprint** (Zephyr RTOS + USB CDC ACM stack + tuned stack/kheap + that single ML-KEM + ML-DSA stack, excluding benchmark ACVP KAT vectors) alongside the **combined 4-stack benchmark binary**, derived from `build_micromod_nrf52840/zephyr/zephyr.map` (GCC 14.3.0 `-O2`, NCS `v3.4.2`, `936 KB` BOSSA code slot / `256 KB` SRAM):

| PQC Stack (ML-KEM-512/768/1024 + ML-DSA-44/65/87) | Crypto Lib Flash | Flash Used | Flash % | Static RAM Used | RAM % | Peak `malloc()` Heap (ML-DSA-87) |
|---|---:|---:|---:|---:|---:|---|
| **Nordic/Oberon + PSA Crypto 2.1.0** *(+ CC310)* | `32,302 B` | `99,302 B` | `10.36%` | `49,693 B` | `18.96%` | `0 B` (`9.4 KB` `ocrypto` ctx + `9 KB` `mbedtls_heap`; PSA ML-DSA-87 uses `~15.8 KB` stack) |
| **OpenSSL 3.5** *(unmodified + Zephyr shim)* | `29,526 B` | `96,526 B` | `10.07%` | `30,545 B` | `11.65%` | `~185 KB` (`ossl_ml_dsa_sign`; `~231 KB` free heap available standalone) |
| **`mlkem-native v2.1.0` + `mldsa-native`** *(PQCP)* | `56,936 B` | `123,936 B` | `12.93%` | `30,465 B` | `11.62%` | `~138 KB` (`MLK/MLD_CONFIG_CUSTOM_ALLOC_FREE`; `~231 KB` free heap) |
| **wolfSSL 5.9.4** *(+ SHA-3/DRBG/SP)* | `52,921 B` | `119,921 B` | `12.51%` | `38,391 B` | `14.65%` | `~105 KB` (`WOLFSSL_SMALL_STACK`, `7.9 KB` `wc_MlDsaKey` ctx; `~224 KB` free heap) |
| **Combined Benchmark Suite** *(all 4 stacks + KATs + X-Checks)* | — | **`762,376 B`** | **`79.54%`** | **`68,604 B`** | **`26.17%`** | **`~189.0 KB`** contiguous SRAM free for `malloc()` |

> **Baseline included in each single-stack row:** Zephyr RTOS + USBD CDC ACM + nRF52840 drivers (`67,000 B` Flash, `30,465 B` static RAM incl. `18 KB` main stack + `4 KB` kernel heap + `2 KB` interrupt stack). Any single stack uses only `10%–13%` of the 936 KB code slot and leaves `>212 KB` free SRAM on a 256 KB MCU.

---

## 3. Build, Flash, and Capture

```bash
# Build full 4-stack suite linked at 0x00010000 for the factory BOSSA bootloader
west build -p always -b micromod/nrf52840 -d firmware/build_micromod_nrf52840 firmware --no-sysbuild

# Double-tap RESET on the MicroMod carrier board (pulsing blue LED), then flash via Arduino bossac:
bossac -p /dev/cu.usbmodem1101 -U -i -e -w -v -b -R firmware/build_micromod_nrf52840/zephyr/zephyr.bin

# Open /dev/cu.usbmodem1101 (115200 8N1, DTR asserted): firmware waits for DTR before printing
```

Board files in this folder (auto-loaded by `firmware/CMakeLists.txt`):
- [micromod_nrf52840.conf](micromod_nrf52840.conf) — BOSSA bootloader offset, USB CDC ACM next-gen stack, tuned `18 KB` stack + `4 KB` kheap, Oberon PSA + CC310.
- [micromod_nrf52840.overlay](micromod_nrf52840.overlay) — Merges `slot0` + `slot1` into a `936 KB` partition at `0x10000`, routes `zephyr,console` to `&cdc_acm_uart0`, and disables unused carrier peripherals.
- [main_micromod_nrf52840.c](main_micromod_nrf52840.c) — Waits for USB CDC ACM DTR (`wait_for_usb_console()`) so zero banner lines are dropped after reset, then runs all 4 stacks and both 5×5 cross-checks.

---

## 4. Engineering & Adaptation Story (Fitting 4 PQC Stacks into 256 KB SRAM)

Bringing up the SparkFun MicroMod nRF52840 was a classic embedded systems puzzle with **five** distinct engineering hurdles solved step-by-step:

1. **Preserving SparkFun's Factory BOSSA Bootloader & Reclaiming 936 KB Flash:**
   The MicroMod nRF52840 ships with Arduino's 64 KB Nano 33 BLE BOSSA bootloader (`0x00000..0x0FFFF`), while Zephyr's default `micromod_nrf52840.dts` splits Flash into dual MCUboot slots (`slot0 = 472 KB`) — too small for our `762 KB` 4-stack image. By deleting `slot1_partition`, extending `slot0_partition` to `0x10000..0xFA000` (`936 KB`) in `micromod_nrf52840.overlay`, and enabling `CONFIG_BOOTLOADER_BOSSA=y` + `CONFIG_BOOTLOADER_BOSSA_LEGACY=y`, the image links at `0x10000`, flashes over USB-C in ~30 seconds via Arduino's `bossac`, and keeps the factory bootloader completely intact.

2. **Single-Cable USB CDC ACM Console with DTR Handshake:**
   With no external USB-UART bridge on the carrier, we routed `zephyr,console` to `&zephyr_udc0` using Zephyr's next-gen USB stack (`CONFIG_USB_DEVICE_STACK_NEXT=y`, `CONFIG_CDC_ACM_SERIAL_INITIALIZE_AT_BOOT=y`) and added a 30-second DTR wait loop in `main_micromod_nrf52840.c` so the host serial logger never misses the opening banner after `bossac` resets the MCU.

3. **Fixing the `128 MHz` Clock Fallback in Oberon Harnesses:**
   Previously, `oberon_mlkem_bench.c` and `oberon_mldsa_bench.c` only ran on nRF5340 and defaulted `ob_mhz` / `obd_mhz` to `128U`. Adding a `sys_clock_hw_cycles_per_sec() / 1000000U` fallback ensures accurate `64 MHz` wall-clock reporting on Cortex-M4F.

4. **Eliminating `158 KB` of Static `.bss` (`226.5 KB → 68.6 KB` Static RAM):**
   - **Pass 1 (Shared Scratch Arena):** Originally all 8 benchmark harnesses and 2 cross-check modules held separate `.bss` arrays (`226.5 KB` static RAM), leaving only `~35 KB` heap on a 256 KB MCU. Consolidating sequential buffers into `g_bench_scratch` + `g_xcheck_scratch` dropped static RAM to `108.9 KB`.
   - **Pass 2 (`mlkem-native` MPU Stack-Guard Fault):** First boot passed `wolfSSL` and `OpenSSL` ML-KEM, then halted inside `mlkem-native ML-KEM-768`! Unlike `mldsa-native`, `mlkem-native` allocates its polynomial matrices on the stack, overflowing our 16 KB stack guard. Enabling `MLK_CONFIG_CUSTOM_ALLOC_FREE` specifically under `#if defined(CONFIG_SOC_NRF52840)` in `mlkn_zephyr_config.h` moved `mlkem-native`'s working matrices to `malloc()` without touching `nrf7002dk` or `rpi_pico2`.
   - **Pass 3 (Balancing `OpenSSL ML-DSA-87` Heap vs. `Oberon PSA ML-DSA-87` Stack):**
     - At `100.8 KB` static RAM (`161 KB` free heap), `wolfSSL ML-DSA-87` passed, but `OpenSSL ML-DSA-87 det_sign` hit heap OOM! Moving `mlkem_xcheck` / `mldsa_xcheck` workspaces to on-demand `malloc()` freed `30.6 KB` (`70.1 KB` static RAM, `192 KB` free heap) — and `OpenSSL ML-DSA-87` + `mldsa-native ML-DSA-87` both passed!
     - Immediately after, `Oberon PSA ML-DSA` hit our 12 KB stack guard (`ocrypto_ml_dsa87_ctx` `9.4 KB` + `sk` `4.9 KB` on stack). Raising the stack to 20 KB pushed `OpenSSL ML-DSA-87` back over the heap edge by ~4 KB!
     - **Final Solution:** Unioning the non-overlapping `pk`/`sk` and `sig`/`sig_bad` buffers inside `wolfssl_mldsa_bench.c` and `oberon_mldsa_bench.c` shrank `g_bench_scratch` from `26 KB → 18.5 KB`. Combined with an `18 KB` main stack and `4 KB` kernel heap, static RAM landed at **`68,604 B` (`26.17%`)**, leaving **`~189.0 KB` contiguous heap** — passing **all 4 ML-KEM stacks, all 4 ML-DSA stacks (including ML-DSA-87 across every stack!), and Oberon PSA 1.4** in one unified binary!

---

## 5. Verified Results Summary (64 MHz Cortex-M4F)

<p align="center"><img src="../../../../docs/images/charts/micromod_nrf52840_perf.svg" alt="SparkFun MicroMod nRF52840 Performance Comparison"></p>

- **ML-KEM-768:** Oberon `ocrypto` (`9.75 / 10.17 / 10.92 ms`) leads `wolfSSL` (`17.67 / 19.49 / 25.08 ms`), `OpenSSL` (`17.35 / 9.92 / 16.00 ms` op), and `mlkem-native` (`22.81 / 24.60 / 30.18 ms`) — all with `range = 0` cycles.
- **ML-DSA-87:** Oberon `ocrypto` wins `keygen` (`71.78 ms`) and `verify` (`69.81 ms`), while `wolfSSL 5.9.4` (`244.78 ms`) and `mldsa-native` (`298.55 ms`) beat Oberon (`332.09 ms`) on multi-attempt signing; `OpenSSL 3.5` completes `keygen / sign / verify` in `129.03 / 393.80 / 123.18 ms`.
- **Cross-Library & Cross-Board Verification:** ML-KEM 512/768/1024 (`5×5`) and ML-DSA 44/65 (`5×5`) passed with `0` failures and identical SHA-256 digests to nRF7002 DK and Pico 2. Full capture saved in [logs/micromod_nrf52840/micromod_nrf52840_v342_all.txt](../../../../logs/micromod_nrf52840/micromod_nrf52840_v342_all.txt).
