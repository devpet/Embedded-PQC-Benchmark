# Known Answer Test (KAT) Vectors — NIST FIPS 203 & FIPS 204

This directory contains the static C header files of **Known Answer Test (KAT)** vectors used to verify cryptographic correctness on-device across all benchmarked PQC implementations (**wolfSSL 5.9.4**, **OpenSSL 3.5**, **`mlkem-native v2.1.0`**, **`mldsa-native`**, and **Nordic/Oberon PSA Crypto 2.1.0 + `nrf_oberon`**) and all target microcontrollers.

---

## 1. Files in This Directory

| File | Standard & Algorithm | Vectors Included | Sizes (`pk` / `sk` / `ct` or `sig`) | Source Provenance |
|---|---|---|---|---|
| [kat_mlkem512.h](kat_mlkem512.h) | **FIPS 203 — ML-KEM-512** | 1 full vector (`tc_id=1`: `d`, `z`, `ek`, `dk`, `m`, `ct`, `ss`) | `800` / `1,632` / `768` B (`ss=32` B) | Extracted from [wolfSSL `wolfcrypt/test/test.c`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/test/test.c) (FIPS 203) |
| [kat_mlkem768.h](kat_mlkem768.h) | **FIPS 203 — ML-KEM-768** | 25 KeyGen vectors (`tc_id=26..50`: `d`, `z`, `ek`, `dk`) | `1,184` / `2,400` / `1,088` B (`ss=32` B) | **NIST ACVP** `ML-KEM-keyGen-FIPS203` (`parameterSet: ML-KEM-768`) |
| [kat_mlkem1024.h](kat_mlkem1024.h) | **FIPS 203 — ML-KEM-1024** | 1 full vector (`tc_id=1`: `d`, `z`, `ek`, `dk`, `m`, `ct`, `ss`) | `1,568` / `3,168` / `1,568` B (`ss=32` B) | Extracted from [wolfSSL `wolfcrypt/test/test.c`](https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/test/test.c) (FIPS 203) |
| [kat_mldsa.h](kat_mldsa.h) | **FIPS 204 — ML-DSA-44 / 65 / 87** | 3 KeyGen vectors (`tc_id=1`, `26`, `51`: `seed`, `pk`, `sk`) | `1,312/2,560/2,420` B · `1,952/4,032/3,309` B · `2,592/4,896/4,627` B | **NIST ACVP** `ML-DSA-keyGen-FIPS204` (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) |

---

## 2. Official NIST ACVP Test Vector Resources

Official JSON test vectors (`prompt.json` and `expectedResults.json`) are maintained by NIST in the **ACVP-Server** repository:

- **NIST ACVP-Server Repository**: https://github.com/usnistgov/ACVP-Server
- **ML-KEM (FIPS 203) Vectors**:
  - KeyGen (`ML-KEM-keyGen-FIPS203`): https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-keyGen-FIPS203
  - Encap/Decap (`ML-KEM-encapDecap-FIPS203`): https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203
- **ML-DSA (FIPS 204) Vectors**:
  - KeyGen (`ML-DSA-keyGen-FIPS204`): https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-keyGen-FIPS204
  - SigGen (`ML-DSA-sigGen-FIPS204`): https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigGen-FIPS204
  - SigVer (`ML-DSA-sigVer-FIPS204`): https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigVer-FIPS204
- **Additional Reference Vectors**:
  - wolfSSL test suite (`wolfcrypt/test/test.c`): https://github.com/wolfSSL/wolfssl/blob/master/wolfcrypt/test/test.c
  - Reference baseline study (Linevych Olha, 2026): https://doi.org/10.5281/zenodo.24583516

---

## 3. How These Vectors Are Used On-Device

1. **Per-Library Correctness Tests:** Every benchmarked stack verifies exact byte-for-byte `keygen` output against these KAT vectors, runs deterministic `encaps`/`decaps` (with fixed message `m = 0x00..0x1F`) or deterministic pure `sign`/`verify` (`ctx = empty`, `rnd = 0x00*32`, `msg = 0x00..0x1F`), and verifies 1-bit-flip implicit rejection (`ct[0] ^= 0x01`) or signature rejection (`sig[0] ^= 0x01`).
2. **Per-Run Benchmark Verification:** Every warm DWT cycle measurement checks cryptographic output correctness immediately outside the timed window so no silent failure can be counted as a valid run.
3. **Cross-Library & Cross-Board Interoperability (`src/xcheck/`):** Uses these exact KAT keys to verify byte-identical ciphertexts, shared secrets, implicit-rejection secrets, and deterministic signatures (with SHA-256 fingerprints) across all stacks and boards.
