# Embedded Post-Quantum ML-KEM (FIPS 203) Benchmark Suite

**Cycle-Accurate Benchmarks of ML-KEM-512, ML-KEM-768, and ML-KEM-1024 Across Four Cryptographic Stacks on Arm Cortex-M33 Microcontrollers (Nordic nRF7002 DK & Raspberry Pi Pico 2)**

This repository provides a reproducible, multi-board, multi-library post-quantum cryptography (PQC) benchmark suite on **Zephyr RTOS**, extending the methodology of Linevych Olha's study, *ML-KEM-768 on Three Microcontrollers — Setup and Results* ([DOI: 10.5281/zenodo.24583516](https://doi.org/10.5281/zenodo.24583516)):

- **Full NIST FIPS 203 Triad:** **ML-KEM-512** ($k=2$), **ML-KEM-768** ($k=3$), and **ML-KEM-1024** ($k=4$) — measuring `keygen`, `encaps`, `decaps`, and implicit-rejection `decaps_rej` (1-bit ciphertext flip `ct[0] ^= 0x01`).
- **Four Cryptographic Stacks:**
  1. **Nordic / Oberon PSA Crypto `2.1.0` + `nrf_oberon`** — Cortex-M33-optimized implementation shipped in nRF Connect SDK `v3.4.2`, benchmarked both via direct `ocrypto_ml_kem{512,768,1024}` calls and via the standard **Arm PSA Crypto 1.4 PQC Extension API** (`psa_encapsulate` / `psa_decapsulate`).
  2. **wolfSSL `5.9.4`** — Open-source portable C (`WOLFSSL_WC_MLKEM`, `WOLFSSL_SMALL_STACK`).
  3. **`pq-code-package/mlkem-native v2.1.0`** — Formally verified (CBMC) portable C90 implementation from the Post-Quantum Code Package (PQCP), selected as the upcoming ML-KEM backend for **Mbed TLS / TF-PSA-Crypto**.
  4. **OpenSSL `3.5`** (`3.5.10-dev`) — Unmodified `crypto/ml_kem/ml_kem.c`, `crypto/sha/sha3.c`, and `crypto/sha/keccak1600.c` compiled directly on Zephyr via a minimal runtime shim.
- **Two Physical Arm Cortex-M33 Boards Benchmarked:**
  - **Nordic nRF7002 DK** (`nrf7002dk/nrf5340/cpuapp`, nRF5340 Arm Cortex-M33 @ **128 MHz** and **64 MHz**, internal Flash + 8 KB I-cache, CryptoCell-312 HW TRNG).
  - **Raspberry Pi Pico 2** (`rpi_pico2/rp2350a/m33`, RP2350A Arm Cortex-M33 @ **150 MHz**, 520 KB SRAM, external 4 MB W25Q32 QSPI XIP Flash + 16 KB XIP cache, RP2350 TrustZone HW TRNG, flashed/debugged via **Raspberry Pi Debug Probe**).

Every single measured run is checked on-device for cryptographic correctness against NIST FIPS 203 / ACVP Known Answer Tests (KATs), and every summary line in `logs/` is independently verified by `scripts/verify_cycles.py` (`match = yes`, `0` failed runs across all split logs).

---

## 1. Repository Structure

```text
.
├── README.md                                  # Complete documentation & detailed benchmark results
├── .clangd                                    # Clangd configuration for Zephyr cross-compilation
├── .gitignore                                 # Ignores build directories and editor caches
├── .gitmodules                                # Git submodules for third-party crypto & HAL repos
├── firmware/
│   ├── CMakeLists.txt                         # Board-aware Zephyr build (selects per-board main_*.c)
│   ├── prj.conf                               # Common Zephyr configuration
│   ├── user_settings.h                        # wolfSSL configuration & per-board hardware TRNG wiring
│   ├── boards/
│   │   ├── nrf7002dk_nrf5340_cpuapp.conf      # Nordic nRF7002 DK config (CC312 TRNG + Oberon PSA ML-KEM)
│   │   └── rpi_pico2_rp2350a_m33.conf         # Raspberry Pi Pico 2 config (RP2350 HW TRNG, 150 MHz)
│   ├── src/
│   │   ├── main_nrf7002dk.c                   # Standalone main() for Nordic nRF7002 DK (4 libraries)
│   │   ├── main_rpi_pico2.c                   # Standalone main() for Raspberry Pi Pico 2 (3 libraries)
│   │   ├── kat_mlkem512.h                     # FIPS 203 ML-KEM-512 KAT vectors
│   │   ├── kat_mlkem768.h                     # 25 NIST ACVP ML-KEM-768 keyGen KAT vectors (tc_id 26..50)
│   │   ├── kat_mlkem1024.h                    # FIPS 203 ML-KEM-1024 KAT + overflow edge-case vectors
│   │   ├── mlkem_tests.c / .h                 # wolfSSL ML-KEM-512/768/1024 correctness test suite
│   │   ├── mlkem_cycles.c / .h                # wolfSSL ML-KEM-512/768/1024 DWT cycle harness
│   │   ├── ossl_mlkem_bench.c / .h            # OpenSSL 3.5 ML-KEM-512/768/1024 tests & DWT harness
│   │   ├── ossl_shim/                         # Minimal Zephyr/TRNG shim for unmodified OpenSSL 3.5
│   │   ├── mlkem_native_bench.c / .h          # mlkem-native v2.1.0 ML-KEM-512/768/1024 tests & DWT harness
│   │   ├── mlkem_native_cfg/                  # Monolithic multilevel config for mlkem-native v2.1.0
│   │   ├── oberon_mlkem_bench.c / .h          # Nordic/Oberon ocrypto + PSA Crypto 1.4 tests & DWT harness
│   │   └── oberon_psa_compat.h                # Surgical CMake shim for NCS v3.4.2 PSA wrapper naming
│   └── third_party/                           # Git submodules
│       ├── wolfssl/                           # wolfSSL 5.9.4 (commit 817caea9)
│       ├── openssl/                           # OpenSSL 3.5 (openssl-3.5 branch, commit ee8e3a49)
│       ├── mlkem-native/                      # pq-code-package/mlkem-native v2.1.0 (commit 4d69d6b0)
│       └── hal_rpi_pico/                      # Zephyr hal_rpi_pico module for RP2350 (commit 562b41e1)
├── logs/
│   ├── nrf7002dk/                             # Verified raw UART logs from Nordic nRF7002 DK (128 & 64 MHz)
│   └── rpi_pico2/                             # Verified raw UART logs from Raspberry Pi Pico 2 (150 MHz)
└── scripts/
    └── verify_cycles.py                       # Independent verifier: recomputes medians & times from raw CSV logs
```

---

## 2. How to Clone, Build, Flash, and Verify

### 2.1 Clone with Git Submodules

```bash
git clone --recurse-submodules https://github.com/devpet/Embedded-PQC-Benchmark.git
cd Embedded-PQC-Benchmark
```

If you already cloned without `--recurse-submodules`, initialize the four submodules in `firmware/third_party/`:

```bash
git submodule update --init --recursive
```

### 2.2 Prerequisites

- **Zephyr RTOS / nRF Connect SDK `v3.4.2`** (Zephyr `4.4.2`, Zephyr SDK `1.0.1` with `arm-zephyr-eabi-gcc 14.3.0`, `picolibc`).
- **For Nordic nRF7002 DK:** `nrfjprog` / `nrfutil` and the board's onboard J-Link OB USB-UART (`/dev/cu.usbmodem*` at `115200 8N1`).
- **For Raspberry Pi Pico 2:** Raspberry Pi's OpenOCD `0.12.0+dev` (with `target/rp2350.cfg`, installed by the Pico VS Code extension at `~/.pico-sdk/openocd/0.12.0+dev/openocd`) and a **Raspberry Pi Debug Probe** connected to:
  - **D (SWD 3-pin):** Pico 2 `DEBUG` header (`SWCLK`, `GND`, `SWDIO`)
  - **U (UART 3-pin):** Pico 2 `UART0` (`GP0` TX, `GND`, `GP1` RX at `115200 8N1`)
  - **Pico 2 USB port:** Connected to 5V USB power (the Debug Probe cables do not supply target power).

### 2.3 Build & Flash: Nordic nRF7002 DK (`src/main_nrf7002dk.c`)

```bash
# Build from the nRF Connect SDK v3.4.2 environment
nrfutil sdk-manager toolchain launch --ncs-version v3.4.2 -- \
  west build -b nrf7002dk/nrf5340/cpuapp \
  -d /path/to/EmbedPQCBenchmark/firmware/build_nrf7002dk \
  /path/to/EmbedPQCBenchmark/firmware --sysbuild

# Flash via onboard J-Link
nrfjprog --family NRF53 \
  --program firmware/build_nrf7002dk/firmware/zephyr/zephyr.hex \
  --sectorerase --verify --reset
```

To benchmark at **64 MHz** instead of the default **128 MHz** on nRF5340, define `NRF5340_USE_64MHZ` (or set `NRF_CLOCK_HFCLK_DIV_2` in the benchmark harnesses).

### 2.4 Build & Flash: Raspberry Pi Pico 2 (`src/main_rpi_pico2.c`)

`firmware/CMakeLists.txt` automatically detects `third_party/hal_rpi_pico` and selects `src/main_rpi_pico2.c` when building for `rpi_pico2/rp2350a/m33`:

```bash
# Build for RP2350A Arm Cortex-M33 @ 150 MHz
nrfutil sdk-manager toolchain launch --ncs-version v3.4.2 -- \
  west build -b rpi_pico2/rp2350a/m33 \
  -d /path/to/EmbedPQCBenchmark/firmware/build_rpi_pico2 \
  /path/to/EmbedPQCBenchmark/firmware --no-sysbuild

# Flash & reset via Raspberry Pi Debug Probe (CMSIS-DAP SWD)
~/.pico-sdk/openocd/0.12.0+dev/openocd \
  -s ~/.pico-sdk/openocd/0.12.0+dev/scripts \
  -f interface/cmsis-dap.cfg -f target/rp2350.cfg \
  -c "adapter speed 5000; program firmware/build_rpi_pico2/zephyr/zephyr.elf verify reset exit"
```

*(Alternatively, copy `firmware/build_rpi_pico2/zephyr/zephyr.uf2` to the Pico 2 in `BOOTSEL` mode.)*

### 2.5 Verify Any Benchmark Log with `scripts/verify_cycles.py`

```bash
# Verify Nordic nRF7002 DK logs (128 MHz & 64 MHz)
python3 -I scripts/verify_cycles.py \
  "nrf7002-wolfssl-768@128=logs/nrf7002dk/nrf7002dk_v342_128MHz.txt" \
  "nrf7002-openssl-768@128=logs/nrf7002dk/nrf7002dk_v342_openssl35_mlkem768_128MHz.txt" \
  "nrf7002-mlkemnative-768@128=logs/nrf7002dk/nrf7002dk_v342_mlkemnative_mlkem768_128MHz.txt" \
  "nrf7002-oberon-768@128=logs/nrf7002dk/nrf7002dk_v342_oberon_mlkem768_128MHz.txt"

# Verify Raspberry Pi Pico 2 logs (150 MHz)
python3 -I scripts/verify_cycles.py \
  "pico2-wolfssl-768@150=logs/rpi_pico2/rpi_pico2_v342_wolfssl_mlkem768_150MHz.txt" \
  "pico2-openssl-768@150=logs/rpi_pico2/rpi_pico2_v342_openssl35_mlkem768_150MHz.txt" \
  "pico2-mlkemnative-768@150=logs/rpi_pico2/rpi_pico2_v342_mlkemnative_mlkem768_150MHz.txt"
```

---

## 3. Detailed Benchmark Results

### 3.1 Baseline Validation: nRF7002 DK vs. Reference Study (ML-KEM-768, wolfSSL 5.9.4)

| Metric | nRF7002 DK `v2.4.2` (GCC 12.2, 128 MHz) | nRF7002 DK `v3.4.2` (GCC 14.3, 128 MHz) | Reference nRF5340 DK `v3.4.2` (128 MHz) | nRF7002 DK `v3.4.2` (64 MHz) | Reference nRF5340 DK `v3.4.2` (64 MHz) |
|---|---:|---:|---:|---:|---:|
| **`keygen` (`op`)** | 836,570 (6.54 ms) | **835,359** (6.53 ms) | 833,724 (6.51 ms) | **836,861** (13.08 ms) | 835,484 (13.05 ms) |
| **`encaps` (`op`)** | 949,011 (7.41 ms) | **941,024** (7.35 ms) | 935,564 (7.31 ms) | **942,503** (14.73 ms) | 937,130 (14.64 ms) |
| **`decaps` (`op`)** | 1,230,704 (9.62 ms) | **1,220,606** (9.54 ms) | 1,213,741 (9.48 ms) | **1,222,951** (19.11 ms) | 1,216,409 (19.01 ms) |
| **`decaps_rej` (`op`)** | 1,230,703 (9.62 ms) | **1,220,613** (9.54 ms) | 1,213,758 (9.48 ms) | **1,222,962** (19.11 ms) | 1,216,427 (19.01 ms) |
| **`init`** | 1,343 cyc | 1,168 cyc | ~1,184 cyc | 1,182 cyc | 1,184 cyc |
| **`prep` (`ek` decode)** | 171,774 (18.1%) | 171,002 (18.2%) | 171,088 (18.3%) | 171,382 (18.2%) | 171,658 (18.3%) |
| **`prep` (`dk` decode)** | 186,114 (15.1%) | 184,188 (15.1%) | 183,818 (15.1%) | 184,666 (15.1%) | 184,466 (15.2%) |
| **`decaps` warm range** | 0 cyc | **70 cyc** | **70 cyc** | **0 cyc** | 8 cyc |
| **`rej − decaps` delta** | −1 cyc | +7 cyc | +17 cyc | +11 cyc | +18 cyc |

---

### 3.2 Nordic nRF7002 DK @ 128 MHz — Four-Library Full Matrix (Warm Medians, 20 Runs)

| Variant | Op | **Oberon `ocrypto`** (`op` / `prep+op`) | **wolfSSL 5.9.4** (`op` / `prep+op`) | **`mlkem-native v2.1.0`** (`op`, `prep=0`) | **OpenSSL 3.5** (`op` cached A / `prep+op`) | **Oberon PSA 1.4** (64B seed API) |
|---|---|---:|---:|---:|---:|---:|
| **ML-KEM-512** | `keygen` | **369,256** (2.89 ms) | 507,332 (3.96 ms) | 649,540 (5.07 ms) | 688,014 / 688,147 (5.38 ms) | *296,268* (2.31 ms, `export_pk`) |
| | `encaps` | **372,026** / **375,163** (2.93 ms) | 559,733 (4.37 ms) / 674,641 (5.27 ms) | 762,778 (5.96 ms) | 476,090 (3.72 ms) / 798,538 (6.24 ms) | 380,424 (2.97 ms) |
| | `decaps` | **410,843** (3.21 ms) | 759,620 (5.93 ms) / 883,191 (6.90 ms) | 960,406 (7.50 ms) | 763,426 (5.96 ms) / 1,092,594 (8.54 ms) | 780,797 (6.10 ms) |
| | `rej − decaps` | `+8 cyc` | `0 cyc` | `+2 cyc` | `+12 cyc` | `−2 cyc` |
| **ML-KEM-768** | `keygen` | **594,742** (4.65 ms) | 835,359 (6.53 ms) | 1,073,280 (8.39 ms) | 1,106,458 / 1,106,585 (8.65 ms) | *485,326* (3.79 ms, `export_pk`) |
| | `encaps` | **620,936** / **625,532** (4.89 ms) | 941,024 (7.35 ms) / 1,112,026 (8.69 ms) | 1,193,683 (9.33 ms) | 635,642 (4.97 ms) / 1,277,634 (9.98 ms) | 628,842 (4.91 ms) |
| | `decaps` | **671,813** (5.25 ms) | 1,220,606 (9.54 ms) / 1,404,794 (10.97 ms) | 1,465,310 (11.45 ms) | 1,031,900 (8.06 ms) / 1,684,063 (13.16 ms) | 1,269,458 (9.92 ms) |
| | `rej − decaps` | **`0 cyc`** | `+7 cyc` | `+4 cyc` | `+14 cyc` | `+151 cyc` |
| **ML-KEM-1024** | `keygen` | **955,685** (7.47 ms) | 1,377,974 (10.77 ms) | 1,684,454 (13.16 ms) | 1,733,675 / 1,733,802 (13.55 ms) | *809,627* (6.32 ms, `export_pk`) |
| | `encaps` | 982,552 / 988,691 (7.72 ms) | 1,507,784 (11.78 ms) / 1,735,063 (13.56 ms) | 1,844,283 (14.41 ms) | **846,040 (6.61 ms)** / 1,932,151 (15.09 ms) | 989,599 (7.73 ms) |
| | `decaps` | **1,047,134** (8.18 ms) | 1,867,623 (14.59 ms) / 2,112,507 (16.50 ms) | 2,194,684 (17.15 ms) | 1,354,684 (10.58 ms) / 2,454,316 (19.17 ms) | 2,004,660 (15.66 ms) |
| | `rej − decaps` | `+8 cyc` | `+1 cyc` | `+8 cyc` | `−212 cyc` | `−20 cyc` |

---

### 3.3 Nordic nRF7002 DK @ 64 MHz — Four-Library Full Matrix (Warm Medians, 20 Runs)

| Variant | Op | **Oberon `ocrypto`** (`op` / `prep+op`) | **wolfSSL 5.9.4** (`op` / `prep+op`) | **`mlkem-native v2.1.0`** (`op`, `prep=0`) | **OpenSSL 3.5** (`op` cached A / `prep+op`) | **Oberon PSA 1.4** (64B seed API) |
|---|---|---:|---:|---:|---:|---:|
| **ML-KEM-512** | `keygen` | **369,723** (5.78 ms) | 508,719 (7.95 ms) | 650,114 (10.16 ms) | 688,551 / 688,694 (10.76 ms) | *296,734* (4.64 ms, `export_pk`) |
| | `encaps` | **372,543** / **375,711** (5.87 ms) | 561,102 (8.77 ms) / 676,376 (10.57 ms) | 763,475 (11.93 ms) | 476,455 (7.45 ms) / 799,046 (12.49 ms) | 381,239 (5.96 ms) |
| | `decaps` | **411,528** (6.43 ms) | 761,802 (11.90 ms) / 885,750 (13.84 ms) | 961,090 (15.02 ms) | 764,153 (11.94 ms) / 1,093,516 (17.09 ms) | 784,433 (12.26 ms) |
| | `rej − decaps` | `+340 cyc` | `0 cyc` | `+7 cyc` | `−249 cyc` | `+36 cyc` |
| **ML-KEM-768** | `keygen` | **595,755** (9.31 ms) | 836,861 (13.08 ms) | 1,073,644 (16.78 ms) | 1,106,804 / 1,106,940 (17.30 ms) | *486,039* (7.59 ms, `export_pk`) |
| | `encaps` | **622,051** / **626,727** (9.79 ms) | 942,503 (14.73 ms) / 1,113,885 (17.40 ms) | 1,194,221 (18.66 ms) | 636,177 (9.94 ms) / 1,278,428 (19.98 ms) | 632,290 (9.88 ms) |
| | `decaps` | **672,987** (10.52 ms) | 1,222,951 (19.11 ms) / 1,407,617 (21.99 ms) | 1,466,069 (22.91 ms) | 1,032,297 (16.13 ms) / 1,684,805 (26.33 ms) | 1,270,786 (19.86 ms) |
| | `rej − decaps` | `+1 cyc` | `+11 cyc` | `+5 cyc` | `+11 cyc` | `−25 cyc` |
| **ML-KEM-1024** | `keygen` | **956,742** (14.95 ms) | 1,379,788 (21.56 ms) | 1,684,808 (26.33 ms) | 1,734,017 / 1,734,143 (27.10 ms) | *813,045* (12.70 ms, `export_pk`) |
| | `encaps` | 983,624 / 989,822 (15.47 ms) | 1,509,690 (23.59 ms) / 1,737,346 (27.15 ms) | 1,844,914 (28.83 ms) | **846,582 (13.23 ms)** / 1,932,885 (30.20 ms) | 993,300 (15.52 ms) |
| | `decaps` | **1,048,328** (16.38 ms) | 1,870,298 (29.22 ms) / 2,115,609 (33.06 ms) | 2,195,525 (34.31 ms) | 1,355,135 (21.17 ms) / 2,455,284 (38.36 ms) | 2,008,929 (31.39 ms) |
| | `rej − decaps` | `−5 cyc` | `+1 cyc` | `+4 cyc` | `+11 cyc` | `−256 cyc` |

---

### 3.4 Raspberry Pi Pico 2 (RP2350A Cortex-M33 @ 150 MHz) — Three-Library Matrix (Warm Medians, 20 Runs)

| Variant | Op | **wolfSSL 5.9.4** `op` | **wolfSSL 5.9.4** `prep + op` (one-shot) | **`mlkem-native v2.1.0`** `op` (`prep=0`, one-shot) | **OpenSSL 3.5** `op` (cached A) | **OpenSSL 3.5** `prep + op` (one-shot) |
|---|---|---:|---:|---:|---:|---:|
| **ML-KEM-512** | `keygen` | **578,353** (3.86 ms) | **578,353** (3.86 ms) | 657,426 (4.38 ms) | 726,708 (4.85 ms) | 728,121 (4.85 ms) |
| | `encaps` | 648,262 (4.32 ms) | 787,723 (5.25 ms) | **787,059** (5.25 ms) | **514,334** (3.43 ms) | 873,816 (5.83 ms) |
| | `decaps` | 917,818 (6.12 ms) | 1,065,668 (7.10 ms) | **977,986** (6.52 ms) | **810,243** (5.40 ms) | 1,166,158 (7.77 ms) |
| | `rej − decaps` | `+153 cyc` | — | `+790 cyc` | `+677 cyc` | — |
| **ML-KEM-768** | `keygen` | **940,571** (6.27 ms) | **940,571** (6.27 ms) | 1,081,412 (7.21 ms) | 1,157,878 (7.72 ms) | 1,159,383 (7.73 ms) |
| | `encaps` | 1,050,561 (7.00 ms) | 1,251,690 (8.34 ms) | **1,215,957** (8.11 ms) | **675,173** (4.50 ms) | 1,359,970 (9.07 ms) |
| | `decaps` | 1,396,574 (9.31 ms) | 1,611,824 (10.75 ms) | **1,513,618** (10.09 ms) | **1,077,065** (7.18 ms) | 1,780,429 (11.87 ms) |
| | `rej − decaps` | `−669 cyc` | — | `−238 cyc` | `−679 cyc` | — |
| **ML-KEM-1024** | `keygen` | **1,526,835** (10.18 ms) | **1,526,835** (10.18 ms) | 1,688,583 (11.26 ms) | 1,825,967 (12.17 ms) | 1,827,344 (12.18 ms) |
| | `encaps` | 1,644,509 (10.96 ms) | 1,914,552 (12.76 ms) | **1,857,949** (12.39 ms) | **883,077** (5.89 ms) | 2,034,798 (13.57 ms) |
| | `decaps` | 2,065,000 (13.77 ms) | 2,345,744 (15.64 ms) | **2,247,873** (14.99 ms) | **1,412,336** (9.42 ms) | 2,618,208 (17.45 ms) |
| | `rej − decaps` | `+1,502 cyc` | — | `+767 cyc` | `+902 cyc` | — |

---

### 3.5 Cross-Board Microarchitectural Comparison: Raspberry Pi Pico 2 (150 MHz) vs. Nordic nRF7002 DK (128 MHz)

| Library (One-Shot `prep+op`) | Variant | Op | **Pico 2 (RP2350 @ 150 MHz)** Cycles · Time | **nRF7002 DK (nRF5340 @ 128 MHz)** Cycles · Time | Cycle Delta (Pico 2 vs nRF) | Wall-Clock Delta (Pico 2 vs nRF) |
|---|---|---|---:|---:|---:|---:|
| **wolfSSL 5.9.4** | **512** | `keygen / encaps / decaps` | 578k · **3.86 ms** / 788k · **5.25 ms** / 1,066k · 7.10 ms | **507k** · 3.96 ms / **675k** · 5.27 ms / **883k** · **6.90 ms** | +14.0% / +16.8% / +20.7% | −2.7% / −0.4% / +3.0% |
| | **768** | `keygen / encaps / decaps` | 941k · **6.27 ms** / 1,252k · **8.34 ms** / 1,612k · **10.75 ms** | **835k** · 6.53 ms / **1,112k** · 8.69 ms / **1,405k** · 10.97 ms | +12.6% / +12.6% / +14.7% | **−4.0% / −4.0% / −2.1%** |
| | **1024** | `keygen / encaps / decaps` | 1,527k · **10.18 ms** / 1,915k · **12.76 ms** / 2,346k · **15.64 ms** | **1,378k** · 10.77 ms / **1,735k** · 13.56 ms / **2,113k** · 16.50 ms | +10.8% / +10.3% / +11.0% | **−5.5% / −5.8% / −5.2%** |
| **OpenSSL 3.5** | **512** | `keygen / encaps / decaps` | 728k · **4.85 ms** / 874k · **5.83 ms** / 1,166k · **7.77 ms** | **688k** · 5.38 ms / **799k** · 6.24 ms / **1,093k** · 8.54 ms | +5.8% / +9.4% / +6.7% | **−9.7% / −6.6% / −8.9%** |
| | **768** | `keygen / encaps / decaps` | 1,159k · **7.73 ms** / 1,360k · **9.07 ms** / 1,780k · **11.87 ms** | **1,107k** · 8.65 ms / **1,278k** · 9.98 ms / **1,684k** · 13.16 ms | +4.8% / +6.4% / +5.7% | **−10.6% / −9.2% / −9.8%** |
| | **1024** | `keygen / encaps / decaps` | 1,827k · **12.18 ms** / 2,035k · **13.57 ms** / 2,618k · **17.45 ms** | **1,734k** · 13.55 ms / **1,932k** · 15.09 ms / **2,454k** · 19.17 ms | +5.4% / +5.3% / +6.7% | **−10.1% / −10.1% / −9.0%** |
| **`mlkem-native v2.1.0`** | **512** | `keygen / encaps / decaps` | 657k · **4.38 ms** / 787k · **5.25 ms** / 978k · **6.52 ms** | **650k** · 5.07 ms / **763k** · 5.96 ms / **960k** · 7.50 ms | **+1.2% / +3.2% / +1.8%** | **−13.6% / −11.9% / −13.1%** |
| | **768** | `keygen / encaps / decaps` | 1,081k · **7.21 ms** / 1,216k · **8.11 ms** / 1,514k · **10.09 ms** | **1,073k** · 8.39 ms / **1,194k** · 9.33 ms / **1,465k** · 11.45 ms | **+0.8% / +1.9% / +3.3%** | **−14.0% / −13.1% / −11.9%** |
| | **1024** | `keygen / encaps / decaps` | 1,689k · **11.26 ms** / 1,858k · **12.39 ms** / 2,248k · **14.99 ms** | **1,684k** · 13.16 ms / **1,844k** · 14.41 ms / **2,195k** · 17.15 ms | **+0.25% / +0.74% / +2.4%** | **−14.5% / −14.0% / −12.6%** |

---

### 3.6 Firmware Flash & RAM Footprints

*(All builds include ML-KEM-512 + ML-KEM-768 + ML-KEM-1024, all 25 embedded NIST ACVP ML-KEM-768 KAT vectors (~60 KB rodata), correctness suites, and DWT harnesses.)*

| Build Target | Libraries Included | Flash Used | Flash % | Static RAM Used | RAM % |
|---|---|---:|---:|---:|---:|
| **nRF7002 DK** (single-library: OpenSSL 3.5) | OpenSSL 3.5 | 163,888 B / 1 MB | 15.63% | 57,132 B / 448 KB | 12.45% |
| **nRF7002 DK** (single-library: `mlkem-native v2.1.0`) | `mlkem-native v2.1.0` | 167,248 B / 1 MB | 15.95% | 73,420 B / 448 KB *(32 KB stack)* | 16.00% |
| **nRF7002 DK** (single-library: Nordic/Oberon PSA) | Oberon `ocrypto` + PSA 1.4 | 168,716 B / 1 MB | 16.09% | 76,252 B / 448 KB *(32 KB stack)* | 16.62% |
| **nRF7002 DK** (single-library: wolfSSL 5.9.4) | wolfSSL 5.9.4 | 188,184 B / 1 MB | 17.95% | 75,156 B / 448 KB | 16.38% |
| **nRF7002 DK** (combined `main_nrf7002dk.c`) | wolfSSL + OpenSSL + `mlkem-native` + Oberon | 658,744 B / 1 MB | 62.82% | 119,396 B / 448 KB | 26.03% |
| **Raspberry Pi Pico 2** (combined `main_rpi_pico2.c`) | wolfSSL + OpenSSL + `mlkem-native` | 513,584 B / 4 MB | 12.24% | 111,868 B / 520 KB | 21.01% |

---

## 4. Key Architectural & Engineering Findings

1. **Cortex-M33-Tuned `nrf_oberon` vs. Portable C:** On nRF7002 DK, Nordic/Oberon's Cortex-M33-optimized `ocrypto_ml_kem` is **1.4×–2.3× faster** than every portable C stack for one-shot operations (**4.65 ms** keygen, **4.89 ms** encaps, **5.25 ms** decaps on ML-KEM-768 at 128 MHz).
2. **PSA Crypto 1.4 64-Byte Seed Storage Tradeoff:** In the PSA Crypto 1.4 PQC Extension, an ML-KEM key pair is stored as its compact **64-byte `(d || z)` seed** rather than the expanded 1,632–3,168 byte secret key (`dk`). As seen in `oberon_ml_kem.c`, `psa_decapsulate()` re-runs full `key_pair()` expansion from the 64-byte seed before decapsulating (`2,004,660` cycles on ML-KEM-1024 ≈ `955,685 key_pair + 1,047,134 decaps = 2,002,819` cycles, within **0.09%**).
3. **OpenSSL 3.5 Cached Matrix A vs. Ephemeral Keys:** OpenSSL 3.5 expands and caches the $k \times k$ matrix $A$ during key parsing (`prep` scales quadratically: `322k / 642k / 1,086k` cycles on nRF5340). For **reused keys (`op` only)**, OpenSSL 3.5 delivers the fastest portable-C `encaps` (**3.43 / 4.50 / 5.89 ms** on Pico 2; **3.72 / 4.97 / 6.61 ms** on nRF7002 DK, even beating Oberon `ocrypto` on ML-KEM-1024!). For **one-shot ephemeral keys (`prep + op`)**, wolfSSL and `mlkem-native` beat OpenSSL across all 9 cells.
4. **Why `mlkem-native v2.1.0` Overtakes wolfSSL on Raspberry Pi Pico 2:**
   - On nRF7002 DK (internal Flash), wolfSSL 5.9.4 is the fastest portable C library in every one-shot cell.
   - On **Raspberry Pi Pico 2** (external W25Q32 QSPI XIP Flash with 16 KB XIP cache), **`mlkem-native v2.1.0` suffers only `+0.25%` to `+3.3%` extra cycles** relative to nRF5340 because its zero-heap, tight monobuild loop stays hot inside the 16 KB XIP cache, whereas wolfSSL's `WOLFSSL_SMALL_STACK` (`XMALLOC`/`XFREE` + larger call footprint) incurs `+10.3%` to `+20.7%` extra cycles. As a result, **`mlkem-native v2.1.0` beats wolfSSL on Pico 2 for one-shot `encaps` and `decaps` across all three parameter sets!**
5. **Mbed TLS / TF-PSA-Crypto Status:** Upstream `Mbed-TLS/TF-PSA-Crypto` (`v1.3.0` / `development`) currently integrates only `mldsa-native` (ML-DSA-87) in `drivers/pqcp/`; Arm maintainers confirmed in `Mbed-TLS/mbedtls#9803` and `#10834` that **`pq-code-package/mlkem-native` is next on the roadmap**.

---

## 5. Credits & Licences

- **Reference Methodology & Baseline Study:** Linevych Olha (2026), *ML-KEM-768 on Three Microcontrollers — Setup and Results*, [DOI: 10.5281/zenodo.24583516](https://doi.org/10.5281/zenodo.24583516) (CC BY 4.0 / Apache-2.0).
- **Third-Party Submodules:** [wolfSSL](https://github.com/wolfSSL/wolfssl), [OpenSSL](https://github.com/openssl/openssl), [pq-code-package/mlkem-native](https://github.com/pq-code-package/mlkem-native), and [zephyrproject-rtos/hal_rpi_pico](https://github.com/zephyrproject-rtos/hal_rpi_pico).
