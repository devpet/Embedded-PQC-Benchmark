# Nordic nRF7002 DK (`nrf7002dk/nrf5340/cpuapp`)

![Nordic nRF7002 DK](../../../../docs/images/nrf7002dk.jpg)

> **Role in the Benchmark Suite:** Primary reference platform running all **four** cryptographic stacks (**Nordic/Oberon PSA Crypto 2.1.0 + `nrf_oberon`**, **wolfSSL 5.9.4**, **`mlkem-native` / `mldsa-native`**, and **OpenSSL 3.5**) at both **128 MHz** and **64 MHz** over internal Flash.

---

## 1. Hardware Specifications

| Parameter | Specification |
|---|---|
| **Board / Zephyr Target** | Nordic nRF7002 DK (`nrf7002dk/nrf5340/cpuapp`) |
| **Host MCU** | Nordic **nRF5340** (Application Core) |
| **CPU Core / ISA** | **Arm Cortex-M33** (Armv8-M Mainline, DSP, FPU, TrustZone) |
| **Clock Speeds Tested** | **128 MHz** (`HFCLK DIV_1`) & **64 MHz** (`HFCLK DIV_2`) |
| **Internal Flash** | **1 MB** (`1,048,576 B`) + **8 KB** instruction cache |
| **Application SRAM** | **448 KB** (`458,752 B` app SRAM) |
| **Hardware TRNG** | Arm **CryptoCell-312** (via NCS PSA Crypto driver) |
| **Cycle Counter** | Hardware 32-bit `DWT->CYCCNT` (`CONFIG_TIMING_FUNCTIONS=y`) |
| **Flashing & Console** | On-board **SEGGER J-Link** (`nrfjprog` / `west flash`) + J-Link VCOM UART (`115200 8N1`) |

---

## 2. Memory Footprint (Single-Stack vs. Combined)

<p align="center"><img src="../../../../docs/images/charts/nrf7002dk_memory.svg" alt="Nordic nRF7002 DK Memory Footprint"></p>

- **Crypto Lib:** Pure PQC cryptographic library code and read-only lookup tables (ML-KEM-512/768/1024 + ML-DSA-44/65/87) only.
- **Standalone Total:** **Crypto Lib** *plus* the fixed Zephyr RTOS kernel, nRF5340 peripheral drivers, and C runtime (`44,237 B` / `~43.2 KB` baseline) — this is why **Standalone Total** is larger than **Crypto Lib**, representing a complete bootable single-stack firmware image.

The table below shows the **per-stack standalone footprint** (Zephyr RTOS + board drivers + stack/kheap + that single ML-KEM + ML-DSA stack, excluding benchmark ACVP KAT vectors) alongside the **combined 4-stack benchmark binary**, derived from `build_nrf7002dk/zephyr/zephyr.map` (GCC 14.3.0 `-O2`, NCS `v3.4.2`, `1 MB` Flash / `448 KB` SRAM):

| PQC Stack (ML-KEM-512/768/1024 + ML-DSA-44/65/87) | Crypto Lib Flash | Flash Used | Flash % | Static RAM Used | RAM % | Peak `malloc()` Heap (ML-DSA-87) |
|---|---:|---:|---:|---:|---:|---|
| **Nordic/Oberon + PSA Crypto 2.1.0** *(+ CC312)* | `32,322 B` | `76,559 B` | `7.30%` | `74,147 B` | `16.16%` | `0 B` (`9.4 KB` `ocrypto` ctx + `9 KB` `mbedtls_heap` in static RAM) |
| **OpenSSL 3.5** *(unmodified + Zephyr shim)* | `30,530 B` | `74,767 B` | `7.13%` | `54,999 B` | `11.99%` | `~185 KB` (`ossl_ml_dsa_sign`) |
| **`mlkem-native v2.1.0` + `mldsa-native`** *(PQCP)* | `52,132 B` | `96,369 B` | `9.19%` | `54,919 B` | `11.97%` | `~138 KB` (`MLD_CONFIG_CUSTOM_ALLOC_FREE`) |
| **wolfSSL 5.9.4** *(+ SHA-3/DRBG/SP)* | `53,013 B` | `97,250 B` | `9.27%` | `62,845 B` | `13.70%` | `~105 KB` (`WOLFSSL_SMALL_STACK`, `7.9 KB` `wc_MlDsaKey` ctx) |
| **Combined Benchmark Suite** *(all 4 stacks + KATs + X-Checks)* | — | **`736,204 B`** | **`70.21%`** | **`86,164 B`** | **`18.78%`** | **`~362 KB`** contiguous SRAM free for `malloc()` |

> **Baseline included in each single-stack row:** Zephyr RTOS + nRF5340 drivers (`44,237 B` Flash, `54,919 B` static RAM incl. `32 KB` main stack + `16 KB` kernel heap + `2 KB` interrupt stack). Pure crypto code + constants are only `30–53 KB` Flash per stack.

---

## 3. Build, Flash, and Capture

```bash
# 128 MHz full 4-stack suite (ML-KEM + ML-DSA + 5x5 X-Checks)
west build -p always -b nrf7002dk/nrf5340/cpuapp -d firmware/build_nrf7002dk firmware --no-sysbuild
west flash -d firmware/build_nrf7002dk

# 64 MHz comparison build (sets nRF5340 HFCLK divider to DIV_2)
west build -p always -b nrf7002dk/nrf5340/cpuapp -d firmware/build_nrf7002dk firmware --no-sysbuild -- -DCMAKE_C_FLAGS="-DNRF5340_USE_64MHZ"
west flash -d firmware/build_nrf7002dk
```

Board files in this folder (auto-loaded by `firmware/CMakeLists.txt`):
- [nrf7002dk_nrf5340_cpuapp.conf](nrf7002dk_nrf5340_cpuapp.conf) — Enables Oberon PSA Crypto 2.1.0 (`ML-KEM`, `ML-DSA`, `DETERMINISTIC_ML_DSA`) + CryptoCell-312 TRNG.
- [main_nrf7002dk.c](main_nrf7002dk.c) — Standalone entry point running all 4 stacks and both 5×5 cross-library checks (`-DMLKEM_XCHECK_ONLY` / `-DMLDSA_XCHECK_ONLY` supported for fast checks).

---

## 4. Engineering & Adaptation Story

1. **Bridging NCS `v3.4.2` Experimental PSA PQC Mismatches (`oberon_psa_compat.h`):**
   Enabling `CONFIG_PSA_WANT_ALG_ML_KEM` and `CONFIG_PSA_WANT_ALG_ML_DSA` in NCS `v3.4.2` surfaced two SDK-level glue bugs:
   - `nrf_security/src/psa_crypto_driver_wrappers.c` called `oberon_key_encapsulate` / `oberon_key_decapsulate`, whereas `oberon-psa-crypto 2.1.0` exports `oberon_encapsulate` / `oberon_decapsulate`.
   - `psa_crypto_want_config.cmake` omitted `kconfig_check_and_set_base_to_one` for `PSA_WANT_KEY_TYPE_ML_DSA_*` and `PSA_WANT_ML_DSA_KEY_SIZE_*`.
   Instead of patching the SDK, `CMakeLists.txt` injects `src/oberon/oberon_psa_compat.h` via `-include` on `psa_crypto_config`, `psa_crypto_library_config`, and `psa_core`, keeping all upstream trees clean.

2. **Zephyr Kernel Heap vs. `picolibc` `malloc()` (`MEMORY_E -125` on ML-DSA-87):**
   Early ML-DSA-87 runs failed in `wolfSSL` with `MEMORY_E (-125)` even though the nRF5340 has 448 KB SRAM. Increasing `CONFIG_HEAP_MEM_POOL_SIZE` actually made it *worse*: Zephyr's `k_heap` reserves static `.bss` upfront, which *shrinks* the remaining unused SRAM given to `picolibc`'s `malloc()` arena. Keeping `CONFIG_HEAP_MEM_POOL_SIZE=16384` left `>360 KB` contiguous SRAM for `malloc()`.

3. **wolfSSL `GetPrivLen()` Semantics (`pk || sk`):**
   `wc_MlDsaKey_GetPrivLen()` reports the combined `pk || sk` export buffer size (`WC_MLDSA_*_PRV_KEY_SIZE`) rather than the FIPS 204 secret-key-only length, while raw FIPS 204 `ImportPrivRaw` / `ExportPrivRaw` match the exact NIST ACVP vectors.

4. **Shared `.bss` Scratch Arena (`bench_scratch.h`):**
   Originally, all 8 benchmark harnesses and 2 cross-check modules kept separate static buffers (`226.5 KB` total static RAM). Consolidating sequential scratch workspaces into `g_bench_scratch` (`18.5 KB`) cut nRF7002 DK static RAM by **62%** (`226.5 KB → 86.2 KB`) with zero cycle-count impact.

---

## 5. Verified Results Summary (128 MHz)

<p align="center"><img src="../../../../docs/images/charts/nrf7002dk_perf.svg" alt="Nordic nRF7002 DK Performance Comparison"></p>

- **ML-KEM-768:** Oberon `ocrypto` (`4.74 / 4.86 / 5.29 ms`) leads portable C (`wolfSSL` `8.59 / 9.29 / 12.16 ms`, `OpenSSL` `8.52 / 4.91 / 7.93 ms` op, `mlkem-native` `11.17 / 11.79 / 14.37 ms`).
- **ML-DSA-87:** Oberon `ocrypto` wins single-pass `keygen` (`33.99 ms`) and `verify` (`33.17 ms`), while `wolfSSL 5.9.4` (`93.28 ms`) and `mldsa-native` (`135.47 ms`) beat Oberon (`160.31 ms`) on multi-attempt signing by caching matrix $\hat{A}$ in heap across rejection-sampling retries.
- **Cross-Library Verification:** **100% PASS (`0` failures)** across all 5 implementations (`wolfSSL`, `OpenSSL`, `mlkem-native`/`mldsa-native`, `Oberon`, `Oberon-PSA`). Verified logs live in [logs/nrf7002dk/](../../../../logs/nrf7002dk/).
