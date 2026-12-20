# Embedded Post-Quantum Cryptography Benchmark Suite: ML-KEM (FIPS 203) & ML-DSA (FIPS 204)

**Cycle-Accurate Benchmarks of ML-KEM (512 / 768 / 1024) and ML-DSA (44 / 65 / 87) Across Four Cryptographic Stacks on Arm Cortex-M33 & Cortex-M4F Microcontrollers (Nordic nRF7002 DK, Raspberry Pi Pico 2 & SparkFun MicroMod nRF52840)**

This repository provides a reproducible, multi-board, multi-library post-quantum cryptography (PQC) benchmark suite on **Zephyr RTOS**, extending the methodology of Linevych Olha's study, *ML-KEM-768 on Three Microcontrollers — Setup and Results* ([DOI: 10.5281/zenodo.24583516](https://doi.org/10.5281/zenodo.24583516)):

- **Full NIST FIPS 203 ML-KEM Triad:** **ML-KEM-512** ($k=2$), **ML-KEM-768** ($k=3$), and **ML-KEM-1024** ($k=4$) — measuring `keygen`, `encaps`, `decaps`, and implicit-rejection `decaps_rej` (1-bit ciphertext flip `ct[0] ^= 0x01`), plus an on-device **cross-library & cross-board deterministic `keygen`/`encaps`/`decaps`/`rej_ss` check** (`src/xcheck/mlkem_xcheck.c`).
- **Full NIST FIPS 204 ML-DSA Triad:** **ML-DSA-44** ($(k,l)=(4,4)$), **ML-DSA-65** ($(k,l)=(6,5)$), and **ML-DSA-87** ($(k,l)=(8,7)$) — measuring deterministic `keygen`, deterministic pure `sign` (`ctx = empty`, `rnd = 0x00*32`, fixed message `0x00..0x1F`), valid `verify`, invalid `verify_bad` (1-bit signature flip `sig[0] ^= 0x01`), plus an on-device **cross-library & cross-board deterministic signature check** (`src/xcheck/mldsa_xcheck.c`).
- **Four Cryptographic Stacks:**
  1. **Nordic / Oberon PSA Crypto `2.1.0` + `nrf_oberon`** — Cortex-M33-optimized implementation shipped in nRF Connect SDK `v3.4.2`, benchmarked both via direct `ocrypto_ml_kem{512,768,1024}` / `ocrypto_ml_dsa{44,65,87}` calls and via the standard **Arm PSA Crypto 1.4 PQC Extension API** (`psa_encapsulate`, `psa_decapsulate`, `psa_sign_message`, `psa_verify_message`).
  2. **wolfSSL `5.9.4`** — Open-source portable C (`WOLFSSL_WC_MLKEM`, `WOLFSSL_HAVE_MLDSA`, `WOLFSSL_SMALL_STACK`).
  3. **`pq-code-package/mlkem-native v2.1.0` & `pq-code-package/mldsa-native`** — Formally verified (CBMC) portable C90 implementations from the Post-Quantum Code Package (PQCP), selected as the PQC backends for **Mbed TLS / TF-PSA-Crypto**.
  4. **OpenSSL `3.5`** (`3.5.10-dev`) — Unmodified `crypto/ml_kem/ml_kem.c`, `crypto/ml_dsa/ml_dsa_*.c`, `crypto/sha/sha3.c`, and `crypto/sha/keccak1600.c` compiled directly on Zephyr via a minimal runtime shim.
- **Four Physical Arm Cortex-M Boards Benchmarked** *(each with its own self-contained folder, hardware specs, memory breakdown, and adaptation story)*:
  - **[Nordic nRF7002 DK](firmware/src/boards/nrf7002dk/README.md)** (`nrf7002dk/nrf5340/cpuapp`, nRF5340 **Arm Cortex-M33** @ **128 MHz** and **64 MHz**, Zephyr RTOS, 1 MB internal Flash + 8 KB I-cache, 448 KB app SRAM, CryptoCell-312 HW TRNG, 4 stacks).
  - **[Raspberry Pi Pico 2](firmware/src/boards/rpi_pico2/README.md)** (`rpi_pico2/rp2350a/m33`, RP2350A **Arm Cortex-M33** @ **150 MHz**, Zephyr RTOS, 4 MB external W25Q32 QSPI XIP Flash + 16 KB XIP cache, 520 KB striped 10-bank SRAM, RP2350 TrustZone HW TRNG, 3 portable C stacks, flashed/debugged via **Raspberry Pi Debug Probe**).
  - **[SparkFun MicroMod nRF52840](firmware/src/boards/micromod_nrf52840/README.md)** (`micromod/nrf52840`, nRF52840 **Arm Cortex-M4F** @ **64 MHz**, Zephyr RTOS, 1 MB internal Flash / 936 KB BOSSA slot, **256 KB SRAM**, CryptoCell-310 HW TRNG, 4 stacks, flashed & logged over single USB-C cable via Arduino BOSSA + USB CDC ACM).
  - **[Sony Spresense](firmware/src/boards/spresense/README.md)** (`CXD5602`, **Arm Cortex-M4F** @ **156 MHz**, **NuttX 10.2.0**, **1.5 MB internal SRAM** with XIP-from-SRAM, GCC 9.2.1, 3 portable C stacks via minimal `zephyr_compat/` shim, flashed & logged via built-in CP2102N USB-UART).

Every single measured run is checked on-device for cryptographic correctness against NIST FIPS 203 / FIPS 204 ACVP Known Answer Tests (KATs), and every summary line in `logs/` is independently verified by `scripts/verify_cycles.py` (`match = yes`, `0` failed runs across all split logs).

---

## 1. Repository Structure

```text
.
├── README.md                                  # Complete documentation & detailed benchmark results
├── .clangd                                    # Clangd configuration for Zephyr cross-compilation
├── .gitignore                                 # Ignores build directories and editor caches
├── .gitmodules                                # Git submodules for third-party crypto & HAL repos
├── docs/
│   └── images/                                # Hardware board photos & hand-drawn benchmark charts
│       ├── nrf7002dk.jpg
│       ├── rpi_pico2.jpg
│       ├── micromod_nrf52840.jpg
│       ├── sony_spresence.jpg
│       └── charts/                            # Single-graph SVG bar charts per board & PQC algorithm
│           ├── nrf7002dk_mlkem{512,768,1024}.svg / nrf7002dk_mldsa{44,65,87}.svg
│           ├── rpi_pico2_mlkem{512,768,1024}.svg / rpi_pico2_mldsa{44,65,87}.svg
│           ├── micromod_nrf52840_mlkem{512,768,1024}.svg / micromod_nrf52840_mldsa{44,65,87}.svg
│           ├── spresense_mlkem{512,768,1024}.svg / spresense_mldsa{44,65,87}.svg
│           ├── nrf7002dk_perf.svg / nrf7002dk_memory.svg
│           ├── rpi_pico2_perf.svg / rpi_pico2_memory.svg
│           ├── micromod_nrf52840_perf.svg / micromod_nrf52840_memory.svg
│           └── spresense_perf.svg / spresense_memory.svg
├── firmware/
│   ├── CMakeLists.txt                         # Board-aware Zephyr build (auto-loads src/boards/<board>/)
│   ├── Kconfig                                # Enables hardware 32-bit DWT CYCCNT on RP2350 Cortex-M33
│   ├── prj.conf                               # Common Zephyr configuration
│   ├── user_settings.h                        # wolfSSL configuration & per-board hardware TRNG wiring
│   ├── src/
│   │   ├── bench_scratch.h                    # Shared 18.5 KB static scratch arena across sequential harnesses
│   │   ├── boards/                            # Self-contained per-board configs, overlays, mains & guides
│   │   │   ├── nrf7002dk/                     # Nordic nRF7002 DK (Cortex-M33 @ 128/64 MHz) — see README.md
│   │   │   │   ├── README.md
│   │   │   │   ├── nrf7002dk_nrf5340_cpuapp.conf
│   │   │   │   └── main_nrf7002dk.c
│   │   │   ├── rpi_pico2/                     # Raspberry Pi Pico 2 (RP2350A Cortex-M33 @ 150 MHz) — see README.md
│   │   │   │   ├── README.md
│   │   │   │   ├── rpi_pico2_rp2350a_m33.conf
│   │   │   │   └── main_rpi_pico2.c
│   │   │   ├── micromod_nrf52840/             # SparkFun MicroMod nRF52840 (Cortex-M4F @ 64 MHz) — see README.md
│   │   │   │   ├── README.md
│   │   │   │   ├── micromod_nrf52840.conf
│   │   │   │   ├── micromod_nrf52840.overlay
│   │   │   │   └── main_micromod_nrf52840.c
│   │   │   └── spresense/                     # Sony Spresense (CXD5602 Cortex-M4F @ 156 MHz, NuttX) — see README.md
│   │   │       ├── README.md
│   │   │       ├── Kconfig / Make.defs / Makefile / defconfig
│   │   │       ├── user_settings.h / spresense_rng.c / main_spresense.c
│   │   │       └── zephyr_compat/             # Minimal NuttX header shim (DWT CYCCNT, irq_lock, printk)
│   │   ├── KATs/                              # NIST FIPS 203 & FIPS 204 ACVP Known Answer Test vectors (see README.md)
│   │   │   ├── README.md
│   │   │   ├── kat_mlkem512.h / 768.h / 1024.h
│   │   │   └── kat_mldsa.h
│   │   ├── wolfssl/                           # wolfSSL 5.9.4 ML-KEM & ML-DSA tests & DWT harnesses
│   │   │   ├── wolfssl_mlkem_bench.c / .h
│   │   │   └── wolfssl_mldsa_bench.c / .h
│   │   ├── openssl/                           # OpenSSL 3.5 Zephyr shim + ML-KEM & ML-DSA harnesses
│   │   │   ├── include/                       # Minimal OpenSSL internal shim headers
│   │   │   ├── openssl_zephyr_shim.c
│   │   │   ├── openssl_mlkem_bench.c / .h
│   │   │   └── openssl_mldsa_bench.c / .h
│   │   ├── mlkem_native/                      # mlkem-native v2.1.0 multilevel config & ML-KEM-512/768/1024 harness
│   │   │   ├── mlkn_zephyr_config.h / mlkem_native_all.c / .h
│   │   │   └── mlkem_native_bench.c / .h
│   │   ├── mldsa_native/                      # mldsa-native multilevel config & ML-DSA-44/65/87 harness
│   │   │   ├── mldn_zephyr_config.h / mldsa_native_all.c / .h
│   │   │   └── mldsa_native_bench.c / .h
│   │   ├── oberon/                            # Nordic/Oberon ocrypto + PSA Crypto 1.4 harnesses & NCS compat shim
│   │   │   ├── oberon_mlkem_bench.c / .h
│   │   │   ├── oberon_mldsa_bench.c / .h
│   │   │   └── oberon_psa_compat.h
│   │   └── xcheck/                            # Cross-library & cross-board deterministic ML-KEM & ML-DSA verifiers
│   │       ├── mlkem_xcheck.c / .h
│   │       └── mldsa_xcheck.c / .h
│   └── third_party/                           # Clean Git submodules (unmodified)
│       ├── wolfssl/                           # wolfSSL 5.9.4 (commit 817caea9)
│       ├── openssl/                           # OpenSSL 3.5 (openssl-3.5 branch, commit ee8e3a49)
│       ├── mlkem-native/                      # pq-code-package/mlkem-native v2.1.0 (commit 4d69d6b0)
│       ├── mldsa-native/                      # pq-code-package/mldsa-native (commit c1c5e231)
│       └── hal_rpi_pico/                      # Zephyr hal_rpi_pico module for RP2350 (commit 562b41e1)
├── logs/
│   ├── nrf7002dk/                             # Verified raw & split UART logs from Nordic nRF7002 DK (128 & 64 MHz)
│   ├── rpi_pico2/                             # Verified raw & split UART logs from Raspberry Pi Pico 2 (150 MHz)
│   ├── micromod_nrf52840/                     # Full USB CDC ACM capture from SparkFun MicroMod nRF52840 (64 MHz)
│   └── spresense/                             # Full NuttX NSH capture from Sony Spresense (CXD5602, 156 MHz)
└── scripts/
    ├── verify_cycles.py                       # Independent verifier: recomputes medians & times for ML-KEM & ML-DSA
    ├── split_mldsa_log.py                     # Splits raw UART captures into per-library/per-level ML-DSA & xcheck logs
    └── generate_charts.py                     # Generates hand-drawn SVG bar graphs under docs/images/charts/
```

---

## 2. How to Clone, Build, Flash, and Verify

### 2.1 Clone with Git Submodules

```bash
git clone --recurse-submodules https://github.com/devpet/Embedded-PQC-Benchmark.git
cd Embedded-PQC-Benchmark
```

If you already cloned without `--recurse-submodules`, initialize the five submodules in `firmware/third_party/`:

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

- **For SparkFun MicroMod nRF52840:** Arduino's `bossac` (`1.9.1-arduino2`, installed with Arduino Mbed Nano boards) and a single USB-C cable (flashing via factory BOSSA bootloader + console via native USB CDC ACM at `115200 8N1`).

### 2.3 Build & Flash: Nordic nRF7002 DK ([Board Guide](firmware/src/boards/nrf7002dk/README.md))

`firmware/CMakeLists.txt` automatically loads `src/boards/nrf7002dk/nrf7002dk_nrf5340_cpuapp.conf` and `main_nrf7002dk.c`:

```bash
# Build from the nRF Connect SDK v3.4.2 environment (128 MHz default)
nrfutil sdk-manager toolchain launch --ncs-version v3.4.2 -- \
  west build -b nrf7002dk/nrf5340/cpuapp \
  -d /path/to/Embedded-PQC-Benchmark/firmware/build_nrf7002dk \
  /path/to/Embedded-PQC-Benchmark/firmware --no-sysbuild

# Flash via onboard J-Link
nrfjprog --family NRF53 \
  --program firmware/build_nrf7002dk/zephyr/zephyr.hex \
  --sectorerase --verify --reset
```

To benchmark at **64 MHz** instead of **128 MHz** on nRF5340, append `-- -DCMAKE_C_FLAGS="-DNRF5340_USE_64MHZ"`. To run only the fast cross-library checks, pass `-DCMAKE_C_FLAGS="-DMLKEM_XCHECK_ONLY"` or `-DCMAKE_C_FLAGS="-DMLDSA_XCHECK_ONLY"`.

### 2.4 Build & Flash: Raspberry Pi Pico 2 ([Board Guide](firmware/src/boards/rpi_pico2/README.md))

`firmware/CMakeLists.txt` automatically detects `third_party/hal_rpi_pico` and loads `src/boards/rpi_pico2/rpi_pico2_rp2350a_m33.conf` and `main_rpi_pico2.c` when building for `rpi_pico2/rp2350a/m33`, while `firmware/Kconfig` enables the hardware 32-bit `DWT->CYCCNT` cycle counter on RP2350:

```bash
# Build for RP2350A Arm Cortex-M33 @ 150 MHz
nrfutil sdk-manager toolchain launch --ncs-version v3.4.2 -- \
  west build -b rpi_pico2/rp2350a/m33 \
  -d /path/to/Embedded-PQC-Benchmark/firmware/build_rpi_pico2 \
  /path/to/Embedded-PQC-Benchmark/firmware --no-sysbuild

# Flash & reset via Raspberry Pi Debug Probe (CMSIS-DAP SWD)
~/.pico-sdk/openocd/0.12.0+dev/openocd \
  -s ~/.pico-sdk/openocd/0.12.0+dev/scripts \
  -f interface/cmsis-dap.cfg -f target/rp2350.cfg \
  -c "adapter speed 5000; program firmware/build_rpi_pico2/zephyr/zephyr.elf verify reset exit"
```

*(Alternatively, copy `firmware/build_rpi_pico2/zephyr/zephyr.uf2` to the Pico 2 in `BOOTSEL` mode.)*

### 2.5 Build & Flash: SparkFun MicroMod nRF52840 ([Board Guide](firmware/src/boards/micromod_nrf52840/README.md))

`firmware/CMakeLists.txt` automatically loads `src/boards/micromod_nrf52840/micromod_nrf52840.conf`, `micromod_nrf52840.overlay` (936 KB BOSSA code slot at `0x10000` + USB CDC ACM console), and `main_micromod_nrf52840.c`:

```bash
# Build for nRF52840 Arm Cortex-M4F @ 64 MHz (preserving factory 64 KB BOSSA bootloader)
nrfutil sdk-manager toolchain launch --ncs-version v3.4.2 -- \
  west build -b micromod/nrf52840 \
  -d /path/to/Embedded-PQC-Benchmark/firmware/build_micromod_nrf52840 \
  /path/to/Embedded-PQC-Benchmark/firmware --no-sysbuild

# Double-tap RESET on the MicroMod carrier board, then flash over USB-C via Arduino bossac:
bossac -p /dev/cu.usbmodem1101 -U -i -e -w -v -b -R \
  firmware/build_micromod_nrf52840/zephyr/zephyr.bin
```

### 2.6 Split & Verify Benchmark Logs (`scripts/split_mldsa_log.py` & `scripts/verify_cycles.py`)

```bash
# Split a raw UART capture into per-library / per-level ML-DSA logs + xcheck log
python3 -I scripts/split_mldsa_log.py \
  logs/rpi_pico2/rpi_pico2_v342_raw_mlkem_mldsa_150MHz.txt \
  logs/rpi_pico2 rpi_pico2_v342 150MHz

# Verify ML-KEM logs (auto-detected: keygen / encaps / decaps / decaps_rej)
python3 -I scripts/verify_cycles.py \
  "nrf7002-oberon-kem768@128=logs/nrf7002dk/nrf7002dk_v342_oberon_mlkem768_128MHz.txt" \
  "pico2-mlkemnative-kem768@150=logs/rpi_pico2/rpi_pico2_v342_mlkemnative_mlkem768_150MHz.txt"

# Verify ML-DSA logs (auto-detected: keygen / sign / verify / verify_bad)
python3 -I scripts/verify_cycles.py \
  "nrf7002-oberon-dsa65@128=logs/nrf7002dk/nrf7002dk_v342_oberon_mldsa65_128MHz.txt" \
  "nrf7002-wolfssl-dsa65@128=logs/nrf7002dk/nrf7002dk_v342_wolfssl_mldsa65_128MHz.txt" \
  "pico2-wolfssl-dsa65@150=logs/rpi_pico2/rpi_pico2_v342_wolfssl_mldsa65_150MHz.txt" \
  "pico2-mldsanative-dsa65@150=logs/rpi_pico2/rpi_pico2_v342_mldsanative_mldsa65_150MHz.txt"
```

---

## 3. Detailed ML-KEM (FIPS 203) Benchmark Results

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

### 3.2 Cross-Library & Cross-Board Deterministic ML-KEM Verification (`src/xcheck/mlkem_xcheck.c`)

Under FIPS 203, deterministic `Encaps_internal(ek, m = 0x00..0x1F)` and implicit rejection `J(z || ct_bad) = SHAKE256(z || ct_bad, 32)` (`ct_bad = ct` with `ct_bad[0] ^= 0x01`) are completely deterministic. On-device execution of `mlkem_crosscheck_run_all()` confirmed **100% byte-identical `ek`, `dk`, `ct`, valid `ss`, and implicit-rejection `ss_rej`** across all **5 implementations on Nordic nRF7002 DK** (`logs/nrf7002dk/nrf7002dk_v342_mlkem_xcheck.txt`), all **3 implementations on Raspberry Pi Pico 2** (`logs/rpi_pico2/rpi_pico2_v342_mlkem_xcheck.txt`), and all **5 implementations on SparkFun MicroMod nRF52840** (`logs/micromod_nrf52840/micromod_nrf52840_v342_all.txt`):

| Variant | KAT `tcId` | `ct` SHA-256 (Identical Across All Stacks & All 3 Boards) | Valid `ss` SHA-256 (nRF 20/20 · Pico 2 9/9 · MicroMod 20/20) | Implicit-Rejection `ss_rej` SHA-256 (All Decapsulators Identical) |
|---|---:|---|---|---|
| **ML-KEM-512** | 1 | `09d136c59ee49d6c...673b9808` | `4966e5cd46e4b7d0...62d0e138` | `9cb7a0a36e963f2f...bbd54bb9` |
| **ML-KEM-768** | 26 | `f6aafde6146e9f03...d3c9095d` | `c67f804274ececb7...d43c940c` | `93f5ad57787b4e79...8bb22281` |
| **ML-KEM-1024** | 1 | `63a5c682af4d81d5...a01c3405` | `2f2c26e9393fba6f...d80da3ff` | `128ac81da1c06416...f3fe2565` |

---

### 3.3 Nordic nRF7002 DK @ 128 MHz — ML-KEM Four-Library Matrix (Warm Medians, 20 Runs)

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

<p align="center"><img src="docs/images/charts/nrf7002dk_mlkem512.svg" alt="nRF7002 DK ML-KEM-512"></p>
<p align="center"><img src="docs/images/charts/nrf7002dk_mlkem768.svg" alt="nRF7002 DK ML-KEM-768"></p>
<p align="center"><img src="docs/images/charts/nrf7002dk_mlkem1024.svg" alt="nRF7002 DK ML-KEM-1024"></p>

---

### 3.4 Nordic nRF7002 DK @ 64 MHz — ML-KEM Four-Library Matrix (Warm Medians, 20 Runs)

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

### 3.5 Raspberry Pi Pico 2 (RP2350A Cortex-M33 @ 150 MHz) — ML-KEM Three-Library Matrix (Warm Medians, 20 Runs)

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

<p align="center"><img src="docs/images/charts/rpi_pico2_mlkem512.svg" alt="Raspberry Pi Pico 2 ML-KEM-512"></p>
<p align="center"><img src="docs/images/charts/rpi_pico2_mlkem768.svg" alt="Raspberry Pi Pico 2 ML-KEM-768"></p>
<p align="center"><img src="docs/images/charts/rpi_pico2_mlkem1024.svg" alt="Raspberry Pi Pico 2 ML-KEM-1024"></p>

---

### 3.6 SparkFun MicroMod nRF52840 (Arm Cortex-M4F @ 64 MHz) — ML-KEM Four-Library Matrix (Warm Medians, 20 Runs)

| Variant | Op | **Oberon `ocrypto`** (`op` / `prep+op`) | **wolfSSL 5.9.4** (`op` / `prep+op`) | **`mlkem-native v2.1.0`** (`op`, `prep=0`)¹ | **OpenSSL 3.5** (`op` cached A / `prep+op`) | **Oberon PSA 1.4** (64B seed API) |
|---|---|---:|---:|---:|---:|---:|
| **ML-KEM-512** | `keygen` | **386,581** (6.04 ms) | 688,750 (10.76 ms) | 883,195 (13.79 ms) | 688,696 / 688,835 (10.76 ms) | *310,447* (4.85 ms, `export_pk`) |
| | `encaps` | **389,218** / **393,852** (6.15 ms) | 734,983 (11.48 ms) / 901,428 (14.08 ms) | 1,001,475 (15.64 ms) | 475,054 (7.42 ms) / 801,593 (12.52 ms) | 397,281 (6.20 ms) |
| | `decaps` | **425,001** (6.64 ms) | 985,752 (15.40 ms) / 1,161,487 (18.15 ms) | 1,257,071 (19.64 ms) | 758,039 (11.84 ms) / 1,090,817 (17.04 ms) | 814,002 (12.71 ms) |
| | `rej − decaps` | `+1 cyc` | `+3 cyc` | `−1 cyc` | `−3 cyc` | `−35 cyc` |
| **ML-KEM-768** | `keygen` | **624,114** (9.75 ms) | 1,130,914 (17.67 ms) | 1,460,300 (22.81 ms) | 1,110,865 / 1,111,004 (17.35 ms) | *510,013* (7.96 ms, `export_pk`) |
| | `encaps` | **651,511** / **658,414** (10.29 ms) | 1,247,679 (19.49 ms) / 1,496,258 (23.38 ms) | 1,574,462 (24.60 ms) | 635,236 (9.92 ms) / 1,287,129 (20.11 ms) | 661,491 (10.33 ms) |
| | `decaps` | **699,146** (10.92 ms) | 1,605,144 (25.08 ms) / 1,867,542 (29.18 ms) | 1,931,671 (30.18 ms) | 1,024,587 (16.00 ms) / 1,685,716 (26.34 ms) | 1,324,744 (20.69 ms) |
| | `rej − decaps` | `+4 cyc` | `+3 cyc` | `−2 cyc` | `−3 cyc` | `−2 cyc` |
| **ML-KEM-1024** | `keygen` | **1,005,579** (15.71 ms) | 1,884,484 (29.44 ms) | 2,301,158 (35.95 ms) | 1,743,196 / 1,743,335 (27.23 ms) | *855,589* (13.36 ms, `export_pk`) |
| | `encaps` | 1,035,003 / 1,044,197 (16.32 ms) | 2,024,867 (31.63 ms) / 2,355,611 (36.81 ms) | 2,458,352 (38.41 ms) | **846,495 (13.22 ms)** / 1,951,747 (30.50 ms) | 1,043,736 (16.30 ms) |
| | `decaps` | **1,095,072** (17.11 ms) | 2,490,425 (38.91 ms) / 2,839,517 (44.37 ms) | 2,917,097 (45.57 ms) | 1,345,690 (21.02 ms) / 2,463,181 (38.49 ms) | 2,102,902 (32.85 ms) |
| | `rej − decaps` | `+1 cyc` | `+3 cyc` | `+2 cyc` | `−3 cyc` | `−6 cyc` |

¹ *On `nRF52840` (256 KB SRAM), `mlkem-native` runs with `MLK_CONFIG_CUSTOM_ALLOC_FREE` so its working matrices use `malloc()` rather than the thread stack.*

<p align="center"><img src="docs/images/charts/micromod_nrf52840_mlkem512.svg" alt="SparkFun MicroMod nRF52840 ML-KEM-512"></p>
<p align="center"><img src="docs/images/charts/micromod_nrf52840_mlkem768.svg" alt="SparkFun MicroMod nRF52840 ML-KEM-768"></p>
<p align="center"><img src="docs/images/charts/micromod_nrf52840_mlkem1024.svg" alt="SparkFun MicroMod nRF52840 ML-KEM-1024"></p>

---

### 3.7 Sony Spresense (CXD5602 Cortex-M4F @ 156 MHz, NuttX 10.2.0) — ML-KEM Three-Library Matrix (Warm Medians, 20 Runs)

> *Built with Spresense SDK `v2.5.1` (`arm-none-eabi-gcc 9.2.1 -O2`, `CONFIG_BOOT_RUNFROMISRAM=y`, CPU locked to HV 156 MHz). Every operation achieved `range = 0` cycles and `rej − decaps = 0` cycles.*

| Variant | Op | **wolfSSL 5.9.4** `op` | **wolfSSL 5.9.4** `prep + op` (one-shot) | **`mlkem-native v2.1.0`** `op` (`prep=0`) | **OpenSSL 3.5** `op` (cached A) | **OpenSSL 3.5** `prep + op` (one-shot) |
|---|---|---:|---:|---:|---:|---:|
| **ML-KEM-512** | `keygen` | **775,087** (4.96 ms) | **775,087** (4.96 ms) | 1,050,358 (6.73 ms) | 1,323,930 (8.48 ms) | 1,324,492 (8.49 ms) |
| | `encaps` | 820,389 (5.25 ms) | **1,005,452** (6.45 ms) | 1,208,261 (7.74 ms) | **695,522 (4.45 ms)** | 1,437,254 (9.21 ms) |
| | `decaps` | **1,093,293 (7.00 ms)** | **1,290,151** (8.27 ms) | 1,497,437 (9.59 ms) | 1,141,252 (7.31 ms) | 1,890,680 (12.12 ms) |
| | `rej − decaps` | `0 cyc` | — | `0 cyc` | `0 cyc` | — |
| **ML-KEM-768** | `keygen` | **1,278,007** (8.19 ms) | **1,278,007** (8.19 ms) | 1,765,002 (11.31 ms) | 2,126,812 (13.63 ms) | 2,127,374 (13.64 ms) |
| | `encaps` | 1,399,939 (8.97 ms) | **1,675,309** (10.74 ms) | 1,928,539 (12.36 ms) | **877,750 (5.62 ms)** | 2,356,265 (15.10 ms) |
| | `decaps` | 1,788,706 (11.46 ms) | **2,081,254** (13.34 ms) | 2,333,506 (14.95 ms) | **1,504,964 (9.64 ms)** | 2,994,536 (19.20 ms) |
| | `rej − decaps` | `0 cyc` | — | `0 cyc` | `0 cyc` | — |
| **ML-KEM-1024** | `keygen` | **2,133,482** (13.67 ms) | **2,133,482** (13.67 ms) | 2,779,331 (17.81 ms) | 3,390,579 (21.73 ms) | 3,391,141 (21.74 ms) |
| | `encaps` | 2,277,298 (14.59 ms) | **2,642,975** (16.94 ms) | 3,007,513 (19.27 ms) | **1,159,976 (7.43 ms)** | 3,662,154 (23.48 ms) |
| | `decaps` | 2,783,539 (17.84 ms) | **3,171,777** (20.33 ms) | 3,544,876 (22.72 ms) | **1,973,174 (12.64 ms)** | 4,489,767 (28.78 ms) |
| | `rej − decaps` | `0 cyc` | — | `0 cyc` | `0 cyc` | — |

<p align="center"><img src="docs/images/charts/spresense_mlkem512.svg" alt="Sony Spresense ML-KEM-512"></p>
<p align="center"><img src="docs/images/charts/spresense_mlkem768.svg" alt="Sony Spresense ML-KEM-768"></p>
<p align="center"><img src="docs/images/charts/spresense_mlkem1024.svg" alt="Sony Spresense ML-KEM-1024"></p>

---

### 3.8 Cross-Board ML-KEM Comparison: Raspberry Pi Pico 2 (150 MHz) vs. Nordic nRF7002 DK (128 MHz)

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

## 4. Detailed ML-DSA (FIPS 204) Benchmark Results

### 4.1 Cross-Library & Cross-Board Deterministic Signature Verification (`src/xcheck/mldsa_xcheck.c`)

Because pure deterministic ML-DSA (`ctx = empty`, `rnd = 0x00*32`) over a fixed secret key and message (`0x00..0x1F`) is completely deterministic under FIPS 204, every conformant implementation must execute the **exact same number of rejection-sampling attempts** and output the **exact same signature byte-for-byte**. On-device execution of `mldsa_crosscheck_run_all()` confirmed **100% byte-identical signatures** across all **5 implementations on Nordic nRF7002 DK** (`logs/nrf7002dk/nrf7002dk_v342_mldsa_xcheck.txt`), all **3 implementations on Raspberry Pi Pico 2** (`logs/rpi_pico2/rpi_pico2_v342_mldsa_xcheck.txt`), and **SparkFun MicroMod nRF52840** (`logs/micromod_nrf52840/micromod_nrf52840_v342_all.txt`):

| Parameter Set | NIST ACVP `tcId` | `pk` / `sk` / `sig` Bytes | SHA-256 of Deterministic Signature (Identical Across All Stacks & All 3 Boards) | nRF7002 DK 5×5 | Pico 2 3×3 | MicroMod nRF52840 | 1-Bit Flip (`sig[0] ^= 0x01`) |
|---|---:|---:|---|---:|---:|---:|---:|
| **ML-DSA-44** | 1 | 1,312 / 2,560 / 2,420 B | `d80990062dec213d52b7f04b91d422f4fcf5548c2854f779d4a348fe0e2fde87` | 25 / 25 | 9 / 9 | 25 / 25 | All reject |
| **ML-DSA-65** | 26 | 1,952 / 4,032 / 3,309 B | `cdfceb01f57a468126fd9c7ca80a85da1a8d52ff1ead414549c6f95d0e6ff9ee` | 25 / 25 | 9 / 9 | 25 / 25 | All reject |
| **ML-DSA-87** | 51 | 2,592 / 4,896 / 4,627 B | `ab25940f6fda5f75a19e6a184031ea435dcd2e0e1a44964455f64e7e75797d55` | 25 / 25 | 9 / 9 | 20 / 20¹ | All reject |

¹ *On 256 KB SRAM MicroMod nRF52840, 4/5 signers (`wolfSSL`, `mldsa-native`, `Oberon`, `Oberon-PSA`) matched byte-for-byte and all 5/5 verifiers accepted; `OpenSSL ML-DSA-87` passed its own standalone sign/verify tests and 20-run benchmark, hitting heap limit only when `xc_ws_t` (`9.3 KB`) was simultaneously live during `mldsa_crosscheck_run_all()`.*

---

### 4.2 Nordic nRF7002 DK @ 128 MHz — ML-DSA Four-Library Matrix (Warm Medians, 20 Runs)

| Variant | Op | **Oberon `ocrypto`** (`op`, `prep=0`) | **wolfSSL 5.9.4** (`op` / `prep+op`) | **`mldsa-native`** (`op`, `prep=0`) | **OpenSSL 3.5** (`op` / `prep+op`)¹ | **Oberon PSA 1.4** (32B seed API) |
|---|---|---:|---:|---:|---:|---:|
| **ML-DSA-44** | `keygen` | **1,464,201** (11.44 ms) | 2,163,545 (16.90 ms) | 2,381,038 (18.60 ms) | 2,895,342 / 2,896,030 (22.63 ms) | *1,314,832* (10.27 ms, `export_pk`) |
| | `sign` | **2,207,061** (17.24 ms) | 2,786,755 (21.77 ms) / 2,813,669 (21.98 ms) | 3,430,703 (26.80 ms) | 5,279,774 (41.25 ms) / 7,854,376 (61.36 ms) | 3,673,695 (28.70 ms) |
| | `verify` | **1,455,586** (11.37 ms) | 2,135,634 (16.68 ms) / 2,137,437 (16.70 ms) | 2,436,255 (19.03 ms) | 2,808,110 (21.94 ms) / 2,978,598 (23.27 ms) | 1,457,974 (11.39 ms) |
| | `bad − verify` | `−5 cyc` | `−52 cyc` | `−17 cyc` | `−49 cyc` | `+4 cyc` |
| **ML-DSA-65** | `keygen` | **2,571,168** (20.09 ms) | 3,743,911 (29.25 ms) | 4,082,566 (31.90 ms) | 4,883,333 / 4,884,030 (38.16 ms) | *2,349,528* (18.36 ms, `export_pk`) |
| | `sign` | 18,549,911 (144.92 ms) | **9,507,115 (74.27 ms)** / **9,527,765 (74.44 ms)** | 13,716,028 (107.16 ms) | 23,974,692 (187.30 ms) / 28,351,513 (221.50 ms) | 21,138,291 (165.14 ms) |
| | `verify` | **2,474,968** (19.34 ms) | 3,634,537 (28.39 ms) / 3,637,139 (28.42 ms) | 4,031,762 (31.50 ms) | 4,587,717 (35.84 ms) / 4,839,931 (37.81 ms) | 2,477,090 (19.35 ms) |
| | `bad − verify` | `+54 cyc` | `−74 cyc` | `+27 cyc` | `−60 cyc` | `+60 cyc` |
| **ML-DSA-87** | `keygen` | **4,350,548** (33.99 ms) | 6,577,320 (51.39 ms) | 7,056,449 (55.13 ms) | 8,034,455 / 8,035,151 (62.77 ms) | *4,056,314* (31.69 ms, `export_pk`) |
| | `sign` | 20,519,404 (160.31 ms) | **11,939,693 (93.28 ms)** / **11,990,154 (93.67 ms)** | 17,339,564 (135.47 ms) | 26,495,342 (206.99 ms) / 33,982,072 (265.48 ms) | 24,892,434 (194.47 ms) |
| | `verify` | **4,283,891** (33.47 ms) | 6,436,082 (50.28 ms) / 6,439,482 (50.31 ms) | 7,130,114 (55.70 ms) | 8,022,487 (62.68 ms) / 8,356,824 (65.29 ms) | 4,287,551 (33.50 ms) |
| | `bad − verify` | `+29 cyc` | `−103 cyc` | `+34 cyc` | `−105 cyc` | `+8 cyc` |

¹ *OpenSSL 3.5 `ossl_ml_dsa_sk_decode()` (`prep` for `sign`: `2.57M / 4.38M / 7.49M` cycles) recomputes the public key from $(s_1, s_2)$ and hashes it to validate `tr = H(pk)` on every private-key load.*

<p align="center"><img src="docs/images/charts/nrf7002dk_mldsa44.svg" alt="nRF7002 DK ML-DSA-44"></p>
<p align="center"><img src="docs/images/charts/nrf7002dk_mldsa65.svg" alt="nRF7002 DK ML-DSA-65"></p>
<p align="center"><img src="docs/images/charts/nrf7002dk_mldsa87.svg" alt="nRF7002 DK ML-DSA-87"></p>

---

### 4.3 Nordic nRF7002 DK @ 64 MHz — ML-DSA Four-Library Matrix (Warm Medians, 20 Runs)

| Variant | Op | **Oberon `ocrypto`** (`op`, `prep=0`) | **wolfSSL 5.9.4** (`op` / `prep+op`) | **`mldsa-native`** (`op`, `prep=0`) | **OpenSSL 3.5** (`op` / `prep+op`) | **Oberon PSA 1.4** (32B seed API) |
|---|---|---:|---:|---:|---:|---:|
| **ML-DSA-44** | `keygen` | **1,465,564** (22.90 ms) | 2,167,292 (33.86 ms) | 2,383,240 (37.24 ms) | 2,896,052 / 2,896,764 (45.26 ms) | *1,315,946* (20.56 ms, `export_pk`) |
| | `sign` | **2,209,080** (34.52 ms) | 2,790,460 (43.60 ms) / 2,817,493 (44.02 ms) | 3,433,037 (53.64 ms) | 5,280,406 (82.51 ms) / 7,855,791 (122.75 ms) | 3,681,155 (57.52 ms) |
| | `verify` | **1,457,136** (22.77 ms) | 2,138,683 (33.42 ms) / 2,140,545 (33.45 ms) | 2,438,269 (38.10 ms) | 2,808,548 (43.88 ms) / 2,979,277 (46.55 ms) | 1,459,046 (22.80 ms) |
| | `bad − verify` | `−13 cyc` | `−42 cyc` | `−17 cyc` | `−35 cyc` | `+5 cyc` |
| **ML-DSA-65** | `keygen` | **2,573,148** (40.21 ms) | 3,749,650 (58.59 ms) | 4,085,878 (63.84 ms) | 4,884,001 / 4,884,722 (76.32 ms) | *2,353,143* (36.77 ms, `export_pk`) |
| | `sign` | 18,564,815 (290.08 ms) | **9,519,442 (148.74 ms)** / **9,540,251 (149.07 ms)** | 13,723,104 (214.42 ms) | 23,976,679 (374.64 ms) / 28,354,306 (443.04 ms) | 21,172,159 (330.81 ms) |
| | `verify` | **2,476,802** (38.70 ms) | 3,639,192 (56.86 ms) / 3,641,873 (56.90 ms) | 4,034,920 (63.05 ms) | 4,588,175 (71.69 ms) / 4,840,668 (75.64 ms) | 2,480,706 (38.76 ms) |
| | `bad − verify` | `+59 cyc` | `−72 cyc` | `+31 cyc` | `−59 cyc` | `+55 cyc` |
| **ML-DSA-87** | `keygen` | **4,353,304** (68.02 ms) | 6,587,079 (102.92 ms) | 7,061,593 (110.34 ms) | 8,035,149 / 8,035,870 (125.56 ms) | *4,060,364* (63.44 ms, `export_pk`) |
| | `sign` | 20,531,131 (320.80 ms) | **11,952,885 (186.76 ms)** / **12,003,540 (187.56 ms)** | 17,347,938 (271.06 ms) | 26,496,767 (414.01 ms) / 33,984,375 (531.01 ms) | 24,925,953 (389.47 ms) |
| | `verify` | **4,286,591** (66.98 ms) | 6,444,271 (100.69 ms) / 6,447,769 (100.75 ms) | 7,135,177 (111.49 ms) | 8,022,986 (125.36 ms) / 8,357,698 (130.59 ms) | 4,291,726 (67.06 ms) |
| | `bad − verify` | `+24 cyc` | `−100 cyc` | `+39 cyc` | `−106 cyc` | `−68 cyc` |

---

### 4.4 Raspberry Pi Pico 2 (RP2350A Cortex-M33 @ 150 MHz) — ML-DSA Three-Library Matrix (Warm Medians, 20 Runs)

| Variant | Op | **wolfSSL 5.9.4** `op` | **wolfSSL 5.9.4** `prep + op` (one-shot) | **`mldsa-native`** `op` (`prep=0`, one-shot) | **OpenSSL 3.5** `op` (decoded key) | **OpenSSL 3.5** `prep + op` (one-shot) |
|---|---|---:|---:|---:|---:|---:|
| **ML-DSA-44** | `keygen` | **2,308,475** (15.39 ms) | **2,308,475** (15.39 ms) | 2,408,704 (16.06 ms) | 2,957,807 (19.72 ms) | 2,960,609 (19.74 ms) |
| | `sign` | **2,991,317** (19.94 ms) | **3,038,269** (20.26 ms) | 3,480,327 (23.20 ms) | 5,136,504 (34.24 ms) | 7,782,988 (51.89 ms) |
| | `verify` | **2,275,316** (15.17 ms) | **2,284,568** (15.23 ms) | 2,462,595 (16.42 ms) | 2,838,015 (18.92 ms) | 3,034,664 (20.23 ms) |
| | `bad − verify` | `+900 cyc` | — | `+818 cyc` | `+912 cyc` | — |
| **ML-DSA-65** | `keygen` | **3,911,829** (26.08 ms) | **3,911,829** (26.08 ms) | 4,143,152 (27.62 ms) | 4,936,259 (32.91 ms) | 4,938,161 (32.92 ms) |
| | `sign` | **9,987,544** (66.58 ms) | **10,041,396** (66.94 ms) | 13,302,219 (88.68 ms) | 21,850,703 (145.67 ms) | 26,315,516 (175.44 ms) |
| | `verify` | **3,771,355** (25.14 ms) | **3,786,439** (25.24 ms) | 4,080,046 (27.20 ms) | 4,599,470 (30.66 ms) | 4,864,589 (32.43 ms) |
| | `bad − verify` | `+285 cyc` | — | `+410 cyc` | `+258 cyc` | — |
| **ML-DSA-87** | `keygen` | **6,605,597** (44.04 ms) | **6,605,597** (44.04 ms) | 6,925,464 (46.17 ms) | 8,029,196 (53.53 ms) | 8,031,422 (53.54 ms) |
| | `sign` | **12,063,077** (80.42 ms) | **12,150,773** (81.01 ms) | 15,319,064 (102.13 ms) | 24,110,296 (160.74 ms) | 31,621,594 (210.81 ms) |
| | `verify` | **6,436,940** (42.91 ms) | **6,454,577** (43.03 ms) | 6,919,444 (46.13 ms) | 7,680,538 (51.20 ms) | 8,032,380 (53.55 ms) |
| | `bad − verify` | `+731 cyc` | — | `+483 cyc` | `−398 cyc` | — |

<p align="center"><img src="docs/images/charts/rpi_pico2_mldsa44.svg" alt="Raspberry Pi Pico 2 ML-DSA-44"></p>
<p align="center"><img src="docs/images/charts/rpi_pico2_mldsa65.svg" alt="Raspberry Pi Pico 2 ML-DSA-65"></p>
<p align="center"><img src="docs/images/charts/rpi_pico2_mldsa87.svg" alt="Raspberry Pi Pico 2 ML-DSA-87"></p>

---

### 4.5 SparkFun MicroMod nRF52840 (Arm Cortex-M4F @ 64 MHz) — ML-DSA Four-Library Matrix (Warm Medians, 20 Runs)

| Variant | Op | **Oberon `ocrypto`** (`op`, `prep=0`) | **wolfSSL 5.9.4** (`op` / `prep+op`) | **`mldsa-native`** (`op`, `prep=0`) | **OpenSSL 3.5** (`op` / `prep+op`) | **Oberon PSA 1.4** (32B seed API) |
|---|---|---:|---:|---:|---:|---:|
| **ML-DSA-44** | `keygen` | **1,536,395** (24.00 ms) | 3,103,972 (48.49 ms) | 3,273,140 (51.14 ms) | 3,015,203 / 3,015,907 (47.12 ms) | *1,377,248* (21.51 ms, `export_pk`) |
| | `sign` | **2,223,273** (34.73 ms) | 3,741,271 (58.45 ms) / 3,773,584 (58.96 ms) | 4,350,498 (67.97 ms) | 5,328,565 (83.25 ms) / 7,979,988 (124.69 ms) | 3,766,982 (58.85 ms) |
| | `verify` | **1,496,510** (23.38 ms) | 2,992,358 (46.75 ms) / 2,994,104 (46.78 ms) | 3,261,041 (50.95 ms) | 2,890,875 (45.16 ms) / 3,061,646 (47.84 ms) | 1,499,248 (23.42 ms) |
| | `bad − verify` | `+1,169 cyc` | `−68 cyc` | `+49 cyc` | `−58 cyc` | `+1,164 cyc` |
| **ML-DSA-65** | `keygen` | **2,708,361** (42.31 ms) | 5,397,967 (84.34 ms) | 5,680,519 (88.75 ms) | 5,061,133 / 5,061,837 (79.09 ms) | *2,473,740* (38.65 ms, `export_pk`) |
| | `sign` | 19,082,394 (298.16 ms) | **12,356,140 (193.06 ms)** / **12,378,733 (193.42 ms)** | 15,929,431 (248.89 ms) | 22,918,326 (358.09 ms) / 27,400,836 (428.14 ms) | 21,827,785 (341.05 ms) |
| | `verify` | **2,564,202** (40.06 ms) | 5,144,447 (80.38 ms) / 5,146,978 (80.42 ms) | 5,485,293 (85.70 ms) | 4,718,760 (73.73 ms) / 4,971,300 (77.68 ms) | 2,568,790 (40.13 ms) |
| | `bad − verify` | `+1,669 cyc` | `−93 cyc` | `+60 cyc` | `+1,202 cyc` | `+1,652 cyc` |
| **ML-DSA-87** | `keygen` | **4,594,070** (71.78 ms) | 9,357,518 (146.21 ms) | 9,664,454 (151.00 ms) | 8,258,004 / 8,258,708 (129.04 ms) | *4,282,025* (66.90 ms, `export_pk`) |
| | `sign` | 21,253,771 (332.09 ms) | **15,666,407 (244.78 ms)** / **15,726,915 (245.73 ms)** | 19,107,334 (298.55 ms) | 25,203,536 (393.80 ms) / 32,819,038 (512.80 ms) | 25,891,508 (404.55 ms) |
| | `verify` | **4,467,914** (69.81 ms) | 9,013,100 (140.82 ms) / 9,016,410 (140.88 ms) | 9,487,723 (148.24 ms) | 7,883,921 (123.18 ms) / 8,218,220 (128.41 ms) | 4,476,380 (69.94 ms) |
| | `bad − verify` | `+2,316 cyc` | `−157 cyc` | `+73 cyc` | `+1,648 cyc` | `+2,242 cyc` |

<p align="center"><img src="docs/images/charts/micromod_nrf52840_mldsa44.svg" alt="SparkFun MicroMod nRF52840 ML-DSA-44"></p>
<p align="center"><img src="docs/images/charts/micromod_nrf52840_mldsa65.svg" alt="SparkFun MicroMod nRF52840 ML-DSA-65"></p>
<p align="center"><img src="docs/images/charts/micromod_nrf52840_mldsa87.svg" alt="SparkFun MicroMod nRF52840 ML-DSA-87"></p>

---

### 4.6 Sony Spresense (CXD5602 Cortex-M4F @ 156 MHz, NuttX 10.2.0) — ML-DSA Three-Library Matrix (Warm Medians, 20 Runs)

| Variant | Op | **wolfSSL 5.9.4** `op` | **wolfSSL 5.9.4** `prep + op` (one-shot) | **`mldsa-native`** `op` (`prep=0`) | **OpenSSL 3.5** `op` (decoded key) | **OpenSSL 3.5** `prep + op` (one-shot) |
|---|---|---:|---:|---:|---:|---:|
| **ML-DSA-44** | `keygen` | **3,541,839** (22.70 ms) | **3,541,839** (22.70 ms) | 3,948,829 (25.31 ms) | 5,487,257 (35.17 ms) | 5,488,204 (35.18 ms) |
| | `sign` | **4,228,002 (27.10 ms)** | **4,279,870** (27.44 ms) | 5,288,089 (33.89 ms) | 8,118,137 (52.03 ms) | 12,980,932 (83.21 ms) |
| | `verify` | **3,555,858 (22.79 ms)** | **3,570,377** (22.89 ms) | 3,891,544 (24.94 ms) | 5,060,435 (32.43 ms) | 5,474,954 (35.10 ms) |
| | `bad − verify` | `−404 cyc` | — | `+15 cyc` | `−339 cyc` | — |
| **ML-DSA-65** | `keygen` | **6,158,497** (39.47 ms) | **6,158,497** (39.47 ms) | 6,863,913 (43.99 ms) | 9,512,899 (60.98 ms) | 9,513,846 (60.99 ms) |
| | `sign` | **14,067,214 (90.17 ms)** | **14,135,473** (90.61 ms) | 19,086,612 (122.35 ms) | 32,867,907 (210.69 ms) | 41,343,685 (265.02 ms) |
| | `verify` | **6,115,369 (39.20 ms)** | **6,136,931** (39.34 ms) | 6,607,857 (42.35 ms) | 8,576,873 (54.97 ms) | 9,192,315 (58.93 ms) |
| | `bad − verify` | `−589 cyc` | — | `+50 cyc` | `+473 cyc` | — |
| **ML-DSA-87** | `keygen` | **10,693,166** (68.54 ms) | **10,693,166** (68.54 ms) | 11,708,113 (75.05 ms) | 15,890,062 (101.85 ms) | 15,891,009 (101.87 ms) |
| | `sign` | **17,835,164 (114.32 ms)** | **17,933,433** (114.96 ms) | 23,350,275 (149.68 ms) | 38,218,292 (244.98 ms) | 53,045,125 (340.03 ms) |
| | `verify` | **10,706,198 (68.62 ms)** | **10,734,799** (68.81 ms) | 11,457,668 (73.44 ms) | 14,862,868 (95.27 ms) | 15,679,227 (100.51 ms) |
| | `bad − verify` | `−796 cyc` | — | `+50 cyc` | `+680 cyc` | — |

<p align="center"><img src="docs/images/charts/spresense_mldsa44.svg" alt="Sony Spresense ML-DSA-44"></p>
<p align="center"><img src="docs/images/charts/spresense_mldsa65.svg" alt="Sony Spresense ML-DSA-65"></p>
<p align="center"><img src="docs/images/charts/spresense_mldsa87.svg" alt="Sony Spresense ML-DSA-87"></p>

---

### 4.7 Cross-Board ML-DSA Comparison: Raspberry Pi Pico 2 (150 MHz) vs. Nordic nRF7002 DK (128 MHz)

| Library (`op` Cycles · Time) | Variant | Op | **Pico 2 (RP2350 @ 150 MHz)** | **nRF7002 DK (nRF5340 @ 128 MHz)** | Cycle Delta (Pico 2 vs nRF) | Wall-Clock Delta (Pico 2 vs nRF) |
|---|---|---|---:|---:|---:|---:|
| **wolfSSL 5.9.4** | **44** | `keygen / sign / verify` | 2.31M · **15.39 ms** / 2.99M · **19.94 ms** / 2.28M · **15.17 ms** | **2.16M** · 16.90 ms / **2.79M** · 21.77 ms / **2.14M** · 16.68 ms | +6.7% / +7.3% / +6.5% | **−8.9% / −8.4% / −9.1%** |
| | **65** | `keygen / sign / verify` | 3.91M · **26.08 ms** / 9.99M · **66.58 ms** / 3.77M · **25.14 ms** | **3.74M** · 29.25 ms / **9.51M** · 74.27 ms / **3.63M** · 28.39 ms | +4.5% / +5.1% / +3.8% | **−10.8% / −10.4% / −11.5%** |
| | **87** | `keygen / sign / verify` | 6.61M · **44.04 ms** / 12.06M · **80.42 ms** / 6.44M · **42.91 ms** | **6.58M** · 51.39 ms / **11.94M** · 93.28 ms / **6.44M** · 50.28 ms | **+0.4% / +1.0% / +0.01%** | **−14.3% / −13.8% / −14.7%** |
| **`mldsa-native`** | **44** | `keygen / sign / verify` | 2.41M · **16.06 ms** / 3.48M · **23.20 ms** / 2.46M · **16.42 ms** | **2.38M** · 18.60 ms / **3.43M** · 26.80 ms / **2.44M** · 19.03 ms | +1.2% / +1.4% / +1.1% | **−13.7% / −13.4% / −13.7%** |
| | **65** | `keygen / sign / verify` | 4.14M · **27.62 ms** / **13.30M · 88.68 ms** / 4.08M · **27.20 ms** | **4.08M** · 31.90 ms / 13.72M · 107.16 ms / **4.03M** · 31.50 ms | +1.5% / **−3.0%** / +1.2% | **−13.4% / −17.2% / −13.7%** |
| | **87** | `keygen / sign / verify` | **6.93M · 46.17 ms** / **15.32M · 102.13 ms** / **6.92M · 46.13 ms** | 7.06M · 55.13 ms / 17.34M · 135.47 ms / 7.13M · 55.70 ms | **−1.9% / −11.7% / −3.0%** | **−16.3% / −24.6% / −17.2%** |
| **OpenSSL 3.5** | **44** | `keygen / sign / verify` | 2.96M · **19.72 ms** / **5.14M · 34.24 ms** / 2.84M · **18.92 ms** | **2.90M** · 22.62 ms / 5.28M · 41.25 ms / **2.81M** · 21.94 ms | +2.2% / **−2.7%** / +1.1% | **−12.8% / −17.0% / −13.8%** |
| | **65** | `keygen / sign / verify` | 4.94M · **32.91 ms** / **21.85M · 145.67 ms** / 4.60M · **30.66 ms** | **4.88M** · 38.15 ms / 23.97M · 187.30 ms / **4.59M** · 35.84 ms | +1.1% / **−8.9%** / +0.3% | **−13.7% / −22.2% / −14.5%** |
| | **87** | `keygen / sign / verify` | **8.03M · 53.53 ms** / **24.11M · 160.74 ms** / **7.68M · 51.20 ms** | 8.03M · 62.77 ms / 26.50M · 206.99 ms / 8.02M · 62.68 ms | **−0.07% / −9.0% / −4.3%** | **−14.7% / −22.3% / −18.3%** |

---

## 5. Firmware Flash & RAM Footprints

Combined multi-stack benchmark binaries (all suites + NIST ACVP KATs + cross-checks). For **one-stack-per-row standalone Flash/RAM tables** (useful when selecting a single ML-KEM + ML-DSA stack for production firmware), see each board's dedicated README:

| Build Target | Suites & Libraries Included | Flash Used | Flash % | Static RAM Used | RAM % | Peak `malloc()` Arena Free | Board Guide |
|---|---|---:|---:|---:|---:|---:|---|
| **Nordic nRF7002 DK** (`nrf5340`, 1 MB / 448 KB) | Full ML-KEM + ML-DSA + X-Checks (4 stacks) | 736,204 B / 1 MB | 70.21% | **86,164 B** / 448 KB | 18.78% | **~362 KB** | [nrf7002dk/README.md](firmware/src/boards/nrf7002dk/README.md) |
| **Raspberry Pi Pico 2** (`rp2350a`, 4 MB / 520 KB) | Full ML-KEM + ML-DSA + X-Checks (3 stacks) | 552,680 B / 4 MB | 13.18% | **72,908 B** / 520 KB | 13.69% | **~447 KB** | [rpi_pico2/README.md](firmware/src/boards/rpi_pico2/README.md) |
| **SparkFun MicroMod nRF52840** (`nrf52840`, 936 KB / 256 KB) | Full ML-KEM + ML-DSA + X-Checks (4 stacks + USB CDC) | 762,376 B / 936 KB | 79.54% | **68,604 B** / 256 KB | 26.17% | **~189 KB** | [micromod_nrf52840/README.md](firmware/src/boards/micromod_nrf52840/README.md) |
| **Sony Spresense** (`CXD5602`, 1.5 MB shared SRAM) | Full ML-KEM + ML-DSA + X-Checks (3 stacks + NuttX 10.2.0) | 685,340 B (`text+data` in SRAM) | 43.57% | **33,876 B** (`.bss`) | 2.15% | **~854 KB** | [spresense/README.md](firmware/src/boards/spresense/README.md) |

*(Standalone single-stack Flash usage excluding benchmark KATs is only **`74.8–97.3 KB` (`7.1–9.3%`)** on nRF7002 DK, **`57.9–80.4 KB` (`1.4–1.9%`)** on Pico 2, and **`96.5–123.9 KB` (`10.1–12.9%`)** on MicroMod nRF52840. On Sony Spresense, `CONFIG_BOOT_RUNFROMISRAM=y` loads code directly into the 1.5 MB SRAM (`719,216 B` / `45.72%` total `text+data+bss`, leaving `~854 KB` free for stacks & heap); unstripped `libapps.a` Crypto Lib sizes are **`30.0 KB`** OpenSSL 3.5, **`57.9 KB`** `mlkem/mldsa-native`, and **`113.0 KB`** wolfSSL 5.9.4.)*

---

## 6. Key Architectural & Engineering Findings

1. **ML-DSA RAM vs. Rejection-Retry Tradeoff (`nrf_oberon` vs. `wolfSSL` / `mldsa-native`):**
   - Cross-library deterministic signature verification proves all 5 implementations execute the **exact same number of rejection-sampling attempts** on our test message.
   - For single-pass operations (`keygen`, `verify`, and 1-attempt `ML-DSA-44 sign`), Cortex-M33-tuned `nrf_oberon` wins decisively (**11.44 / 17.24 / 11.37 ms** on ML-DSA-44 at 128 MHz — **1.3×–2.0× faster** than portable C).
   - For multi-attempt signing (`ML-DSA-65` and `ML-DSA-87` on `msg = 0x00..0x1F`), **wolfSSL 5.9.4 (`74.27 ms` / `93.28 ms`) and `mldsa-native` (`107.16 ms` / `135.47 ms`) beat `nrf_oberon` (`144.92 ms` / `160.31 ms`)**! Why? `wolfSSL` and `mldsa-native` allocate **~100–138 KB of heap** to expand and keep the full $k \times l$ matrix $\hat{A}$ in RAM across rejection-sampling retries, whereas `nrf_oberon` optimizes for a tiny fixed context struct by streaming/re-expanding $\hat{A}$ on each attempt.
2. **Why RP2350 Uses *Fewer* Cycles Than nRF5340 on Heavy ML-DSA Signing:**
   - On ML-KEM, external QSPI XIP Flash caused Pico 2 to take `+0.25%` to `+20.7%` more cycles than nRF5340's internal Flash.
   - On **ML-DSA-87**, `mldsa-native` (`15.32M` vs. `17.34M` cycles, **−11.7% cycles**) and `OpenSSL 3.5` (`24.11M` vs. `26.50M` cycles, **−9.0% cycles**) actually execute in **fewer clock cycles** on RP2350 than on nRF5340! ML-DSA's tight inner Keccak-1600 and 256-point 32-bit NTT loops stay resident inside RP2350's **16 KB XIP cache**, while its massive `110–140 KB` polynomial working set benefits from RP2350's **zero-wait-state 10-bank striped SRAM** compared to bus/SRAM contention on nRF5340. Combined with 150 MHz vs. 128 MHz, Pico 2 finishes portable-C ML-DSA **9%–25% faster in wall-clock time**.
3. **PSA Crypto 1.4 Seed-Keypair Tradeoff (Both ML-KEM & ML-DSA):**
   - PSA Crypto 1.4 stores ML-KEM keypairs as **64-byte `(d || z)` seeds** and ML-DSA keypairs as **32-byte `zeta` seeds** instead of `1.6–4.9 KB` expanded secret keys. Consequently, `psa_decapsulate()` and `psa_sign_message()` re-run `key_pair()` expansion on every call (e.g., `PSA ML-DSA-87 sign` = `24.89M` cycles ≈ `4.35M keygen + 20.52M sign = 24.87M` cycles).
4. **OpenSSL 3.5 Key-Decode Integrity Check (`ossl_ml_dsa_sk_decode`):**
   - Unlike its ML-KEM cached-matrix-$A$ win on reused keys, OpenSSL 3.5's `ossl_ml_dsa_sk_decode()` (`prep`: `2.57M / 4.38M / 7.49M` cycles on nRF5340) recomputes the full public key from $(s_1, s_2)$ (including `ExpandA`) and hashes it to verify `tr = H(pk)` against private-key corruption — nearly the cost of a full `keygen` before signing even begins.
5. **Three Real-World Zephyr / NCS Gotchas Solved Without Dirtying Submodules:**
   - **Zephyr RP2350 `CPU_CORTEX_M_HAS_DWT` Omission (`firmware/Kconfig`):** Upstream `soc/raspberrypi/rpi_pico/rp2350/Kconfig` omits `select CPU_CORTEX_M_HAS_DWT` on `SOC_RP2350A_M33`, causing `CONFIG_TIMING_FUNCTIONS` to silently fall back to the 24-bit SysTick counter (`sys_clock_cycle_get_64`) and drop wraps on IRQ-locked operations `>3M` cycles. Fixed cleanly in `firmware/Kconfig`.
   - **Zephyr `CONFIG_HEAP_MEM_POOL_SIZE` vs. `picolibc` `malloc()` Arena (`firmware/prj.conf`):** Reserving a large Zephyr kernel `k_heap` shrinks `picolibc`'s `malloc()` arena (which uses remaining unused SRAM), causing `MEMORY_E (-125)` on ML-DSA-87's ~138 KB heap allocations. Keeping `CONFIG_HEAP_MEM_POOL_SIZE=16384` leaves `>220–360 KB` for `malloc()`.
   - **NCS `v3.4.2` Experimental PSA PQC Glue (`firmware/src/oberon/oberon_psa_compat.h`):** Bridges symbol naming (`oberon_key_encapsulate` vs. `oberon_encapsulate`) and missing `PSA_WANT_ALG_ML_DSA` / `PSA_WANT_ML_DSA_KEY_SIZE_*` forwarding via a CMake `-include` header.
6. **Fitting All 4 PQC Stacks (Including ML-DSA-87) into 256 KB SRAM on Arm Cortex-M4F ([MicroMod nRF52840 Story](firmware/src/boards/micromod_nrf52840/README.md)):**
   - Consolidating sequential benchmark scratch buffers into a single `18.5 KB` `g_bench_scratch` arena (`src/bench_scratch.h`), allocating cross-check workspaces on demand, enabling `MLK_CONFIG_CUSTOM_ALLOC_FREE` on `CONFIG_SOC_NRF52840`, and tuning the thread stack (`18 KB` for Oberon PSA ML-DSA-87) + kernel heap (`4 KB`) cut static RAM from `226.5 KB → 68.6 KB` — leaving `~189 KB` of contiguous `malloc()` arena so **all four ML-KEM + ML-DSA-87 stacks** run inside a single `nRF52840` firmware image while preserving SparkFun's factory 64 KB USB BOSSA bootloader.

---

## 7. Official NIST Standards & Documentation

- **NIST FIPS 203** — *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*:
  - Publication page: https://csrc.nist.gov/pubs/fips/203/final
  - DOI / PDF: https://doi.org/10.6028/NIST.FIPS.203
- **NIST FIPS 204** — *Module-Lattice-Based Digital Signature Standard (ML-DSA)*:
  - Publication page: https://csrc.nist.gov/pubs/fips/204/final
  - DOI / PDF: https://doi.org/10.6028/NIST.FIPS.204
- **NIST Post-Quantum Cryptography (PQC) Project Home**: https://csrc.nist.gov/projects/post-quantum-cryptography
- **Test Vector Provenance & ACVP Links:** See [firmware/src/KATs/README.md](firmware/src/KATs/README.md)

---

## 8. Credits & Licences

- **Reference Methodology & Baseline Study:** Linevych Olha (2026), *ML-KEM-768 on Three Microcontrollers — Setup and Results*, [DOI: 10.5281/zenodo.24583516](https://doi.org/10.5281/zenodo.24583516) (CC BY 4.0 / Apache-2.0).
- **Third-Party Submodules:** [wolfSSL](https://github.com/wolfSSL/wolfssl), [OpenSSL](https://github.com/openssl/openssl), [pq-code-package/mlkem-native](https://github.com/pq-code-package/mlkem-native), [pq-code-package/mldsa-native](https://github.com/pq-code-package/mldsa-native), and [zephyrproject-rtos/hal_rpi_pico](https://github.com/zephyrproject-rtos/hal_rpi_pico).
