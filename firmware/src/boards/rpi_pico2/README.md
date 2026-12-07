# Raspberry Pi Pico 2 (`rpi_pico2/rp2350a/m33`)

![Raspberry Pi Pico 2](../../../../docs/images/rpi_pico2.jpg)

> **Role in the Benchmark Suite:** Second Arm Cortex-M33 target comparing **150 MHz RP2350A + external QSPI XIP Flash + 10-bank striped SRAM** against nRF5340's internal Flash across all **three** portable C stacks (**wolfSSL 5.9.4**, **OpenSSL 3.5**, and **`mlkem-native` / `mldsa-native`**).

---

## 1. Hardware Specifications

| Parameter | Specification |
|---|---|
| **Board / Zephyr Target** | Raspberry Pi Pico 2 (`rpi_pico2/rp2350a/m33`) |
| **Host MCU** | Raspberry Pi **RP2350A** |
| **CPU Core / ISA** | Dual **Arm Cortex-M33** (Armv8-M Mainline, DSP, FPU, TrustZone; single-core benchmarked) |
| **Clock Speed** | **150 MHz** |
| **Flash** | **4 MB** external W25Q32 QSPI XIP Flash + **16 KB** XIP cache |
| **Internal SRAM** | **520 KB** (`532,480 B`, 10-bank striped zero-wait-state SRAM) |
| **Hardware TRNG** | RP2350 TrustZone HW TRNG (`CONFIG_ENTROPY_RPI_PICO_RNG=y`) |
| **Cycle Counter** | Hardware 32-bit `DWT->CYCCNT` (enabled via `firmware/Kconfig`) |
| **Flashing & Console** | **Raspberry Pi Debug Probe** (CMSIS-DAP SWD via `openocd` + UART0 `115200 8N1`) or UF2 (`zephyr.uf2`) |

---

## 2. Memory Footprint (Single-Stack vs. Combined)

<p align="center"><img src="../../../../docs/images/charts/rpi_pico2_memory.svg" alt="Raspberry Pi Pico 2 Memory Footprint"></p>

- **Crypto Lib:** Pure PQC cryptographic library code and read-only lookup tables (ML-KEM-512/768/1024 + ML-DSA-44/65/87) only.
- **Standalone Total:** **Crypto Lib** *plus* the fixed Zephyr RTOS kernel, RP2350 HAL/drivers, and C runtime (`27,298 B` / `~26.7 KB` baseline) — this is why **Standalone Total** is larger than **Crypto Lib**, representing a complete bootable single-stack firmware image.

The table below shows the **per-stack standalone footprint** (Zephyr RTOS + RP2350 HAL + stack/kheap + that single ML-KEM + ML-DSA stack, excluding benchmark ACVP KAT vectors) alongside the **combined 3-stack benchmark binary**, derived from `build_rpi_pico2/zephyr/zephyr.map` (GCC 14.3.0 `-O2`, NCS `v3.4.2` + `hal_rpi_pico`, `4 MB` Flash / `520 KB` SRAM):

| PQC Stack (ML-KEM-512/768/1024 + ML-DSA-44/65/87) | Crypto Lib Flash | Flash Used | Flash % | Static RAM Used | RAM % | Peak `malloc()` Heap (ML-DSA-87) |
|---|---:|---:|---:|---:|---:|---|
| **OpenSSL 3.5** *(unmodified + Zephyr shim)* | `30,582 B` | `57,880 B` | `1.38%` | `52,040 B` | `9.77%` | `~185 KB` (`ossl_ml_dsa_sign`) |
| **`mlkem-native v2.1.0` + `mldsa-native`** *(PQCP)* | `52,132 B` | `79,430 B` | `1.89%` | `51,960 B` | `9.76%` | `~138 KB` (`MLD_CONFIG_CUSTOM_ALLOC_FREE`) |
| **wolfSSL 5.9.4** *(+ SHA-3/DRBG/SP)* | `53,089 B` | `80,387 B` | `1.92%` | `59,886 B` | `11.25%` | `~105 KB` (`WOLFSSL_SMALL_STACK`, `7.9 KB` `wc_MlDsaKey` ctx) |
| **Combined Benchmark Suite** *(all 3 stacks + KATs + X-Checks)* | — | **`552,680 B`** | **`13.18%`** | **`72,908 B`** | **`13.69%`** | **`~447 KB`** contiguous SRAM free for `malloc()` |

> **Baseline included in each single-stack row:** Zephyr RTOS + RP2350 HAL/drivers (`27,298 B` Flash, `51,960 B` static RAM incl. `32 KB` main stack + `16 KB` kernel heap + `2 KB` interrupt stack). Any single stack uses `<2%` of Pico 2's 4 MB QSPI Flash and `<12%` of its 520 KB SRAM.

---

## 3. Build, Flash, and Capture

```bash
# Build full 3-stack suite (generates both zephyr.elf and zephyr.uf2)
west build -p always -b rpi_pico2/rp2350a/m33 -d firmware/build_rpi_pico2 firmware --no-sysbuild

# Flash via Raspberry Pi Debug Probe (CMSIS-DAP OpenOCD)
openocd -f interface/cmsis-dap.cfg -f target/rp2350.cfg -c "adapter speed 5000" \
        -c "program firmware/build_rpi_pico2/zephyr/zephyr.elf verify reset exit"
```

Board files in this folder (auto-loaded by `firmware/CMakeLists.txt`):
- [rpi_pico2_rp2350a_m33.conf](rpi_pico2_rp2350a_m33.conf) — Configures RP2350 HW TRNG (`CONFIG_ENTROPY_RPI_PICO_RNG=y`), `16 KB` kernel heap, and UF2 output.
- [main_rpi_pico2.c](main_rpi_pico2.c) — Standalone entry point running all 3 portable C stacks and both 3×3 cross-library checks.

---

## 4. Engineering & Adaptation Story

1. **Building RP2350 Inside an nRF Connect SDK (`v3.4.2`) Workspace:**
   NCS `v3.4.2` ships Zephyr `4.4.2` with RP2350 board files, but omits the `hal_rpi_pico` HAL module. Adding `hal_rpi_pico` as a clean Git submodule under `firmware/third_party/hal_rpi_pico` and appending it to `ZEPHYR_EXTRA_MODULES` in `CMakeLists.txt` lets one unified toolchain build both Nordic and Raspberry Pi targets.

2. **Catching the Silent 24-Bit SysTick Fallback (`CPU_CORTEX_M_HAS_DWT` Trap):**
   Our first ML-DSA-65 and ML-DSA-87 runs on Pico 2 printed suspiciously small, wrapped cycle numbers. Root cause: upstream `soc/raspberrypi/rpi_pico/rp2350/Kconfig` omits `select CPU_CORTEX_M_HAS_DWT` on `SOC_RP2350A_M33`, so `CONFIG_TIMING_FUNCTIONS` silently fell back to the 24-bit SysTick counter (`sys_clock_cycle_get_64`), which dropped wraps during `>3M`-cycle `irq_lock()` windows! Adding `firmware/Kconfig` (`default y if SOC_RP2350A_M33 || SOC_RP2350B_M33`) enabled the true hardware 32-bit `DWT->CYCCNT` counter without modifying Zephyr.

3. **Hardware TRNG Without PSA Crypto:**
   Because RP2350 does not use Nordic's PSA Crypto driver, `user_settings.h`, `openssl_zephyr_shim.c`, and `mlkem_native_bench.c` fall back cleanly to Zephyr's `DEVICE_DT_GET(DT_NODELABEL(rng))` (`CONFIG_ENTROPY_RPI_PICO_RNG=y`) to seed wolfSSL's Hash_DRBG and supply random bytes to OpenSSL and PQCP.

4. **Why RP2350 Uses *Fewer* Cycles Than nRF5340 on Heavy ML-DSA-87 Signing:**
   On ML-KEM, external QSPI XIP Flash added `+0.25%` to `+20.7%` cycles vs. nRF5340's internal Flash. Yet on **ML-DSA-87**, `mldsa-native` (`15.32M` vs. `17.34M` cycles, **−11.7%**) and `OpenSSL 3.5` (`24.11M` vs. `26.50M` cycles, **−9.0%**) used **fewer clock cycles** on RP2350: ML-DSA's tight inner Keccak-1600 and 256-point 32-bit NTT loops fit inside RP2350's **16 KB XIP cache**, while its `110–140 KB` working set benefits from RP2350's **10-bank striped zero-wait-state SRAM**. Combined with 150 MHz vs. 128 MHz, Pico 2 completes portable-C ML-DSA **9%–25% faster in wall-clock time**.

---

## 5. Verified Results Summary (150 MHz)

<p align="center"><img src="../../../../docs/images/charts/rpi_pico2_perf.svg" alt="Raspberry Pi Pico 2 Performance Comparison"></p>

- **ML-KEM-768:** `wolfSSL` (`7.35 / 8.07 / 10.67 ms`), `OpenSSL` (`7.47 / 4.24 / 6.97 ms` op), `mlkem-native` (`11.24 / 12.23 / 14.37 ms`).
- **ML-DSA-87:** `wolfSSL` (`55.89 / 84.74 / 52.34 ms`), `mldsa-native` (`53.77 / 102.15 / 51.05 ms`), `OpenSSL` (`50.90 / 160.75 / 47.46 ms` op).
- **Cross-Library & Cross-Board Verification:** **100% PASS (`0` failures)** across all 3 stacks, with byte-identical SHA-256 digests matching nRF7002 DK and SparkFun MicroMod nRF52840. Verified logs live in [logs/rpi_pico2/](../../../../logs/rpi_pico2/).
