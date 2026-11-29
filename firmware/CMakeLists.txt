#
# Copyright (c) 2021 Nordic Semiconductor ASA
#
# SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
#

cmake_minimum_required(VERSION 3.20.0)

# Automatically include hal_rpi_pico submodule when building for Raspberry Pi Pico 2
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/hal_rpi_pico/zephyr/module.yml")
    list(APPEND ZEPHYR_EXTRA_MODULES "${CMAKE_CURRENT_SOURCE_DIR}/third_party/hal_rpi_pico")
endif()

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(embedded_pqc_mlkem_benchmark)

# Workaround for NCS v3.4.2 mismatch: nrf_security/src/psa_crypto_driver_wrappers.c
# calls oberon_key_encapsulate/oberon_key_decapsulate while oberon-psa-crypto 2.1.0
# defines oberon_encapsulate/oberon_decapsulate.
if(TARGET psa_core)
    target_compile_options(psa_core PRIVATE
        -include ${CMAKE_CURRENT_SOURCE_DIR}/src/oberon_psa_compat.h
    )
endif()

set(WOLFSSL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wolfssl)
set(OPENSSL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/openssl)
set(MLKEM_NATIVE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/mlkem-native)

# Isolated static library for pq-code-package/mlkem-native v2.1.0 (512/768/1024)
add_library(mlkem_native_lib STATIC
    src/mlkem_native_cfg/mlkem_native_all.c
    src/mlkem_native_bench.c
)

target_compile_definitions(mlkem_native_lib PRIVATE
    MLK_CONFIG_FILE="mlkn_zephyr_config.h"
)

target_include_directories(mlkem_native_lib PRIVATE
    src
    src/mlkem_native_cfg
    ${MLKEM_NATIVE_DIR}/mlkem
)

target_link_libraries(mlkem_native_lib PRIVATE zephyr_interface)
add_dependencies(mlkem_native_lib zephyr_generated_headers)

# Isolated static library for unmodified OpenSSL 3.5 ML-KEM + Keccak-1600
add_library(ossl_mlkem STATIC
    src/ossl_shim/ossl_zephyr_shim.c
    src/ossl_mlkem_bench.c
    ${OPENSSL_DIR}/crypto/ml_kem/ml_kem.c
    ${OPENSSL_DIR}/crypto/sha/sha3.c
    ${OPENSSL_DIR}/crypto/sha/keccak1600.c
)

target_include_directories(ossl_mlkem PRIVATE
    src
    src/ossl_shim/include
    ${OPENSSL_DIR}/include
)

target_link_libraries(ossl_mlkem PRIVATE zephyr_interface)
add_dependencies(ossl_mlkem zephyr_generated_headers)

target_compile_definitions(app PRIVATE
    WOLFSSL_USER_SETTINGS
)

target_include_directories(app PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    src
    ${WOLFSSL_DIR}
)

target_sources(app PRIVATE
    src/mlkem_tests.c
    src/mlkem_cycles.c
    ${WOLFSSL_DIR}/wolfcrypt/src/wc_port.c
    ${WOLFSSL_DIR}/wolfcrypt/src/memory.c
    ${WOLFSSL_DIR}/wolfcrypt/src/random.c
    ${WOLFSSL_DIR}/wolfcrypt/src/sha256.c
    ${WOLFSSL_DIR}/wolfcrypt/src/sha3.c
    ${WOLFSSL_DIR}/wolfcrypt/src/aes.c
    ${WOLFSSL_DIR}/wolfcrypt/src/wc_mlkem.c
    ${WOLFSSL_DIR}/wolfcrypt/src/wc_mlkem_poly.c
    ${WOLFSSL_DIR}/wolfcrypt/src/sp_int.c
    ${WOLFSSL_DIR}/wolfcrypt/src/sp_c32.c
    ${WOLFSSL_DIR}/wolfcrypt/src/hash.c
    ${WOLFSSL_DIR}/wolfcrypt/src/coding.c
    ${WOLFSSL_DIR}/wolfcrypt/src/logging.c
    ${WOLFSSL_DIR}/wolfcrypt/src/error.c
)

# Separate standalone main program per target board:
# - Raspberry Pi Pico 2 (rpi_pico2/rp2350a/m33): src/main_rpi_pico2.c
# - Nordic nRF7002 DK (nrf7002dk/nrf5340/cpuapp): src/main_nrf7002dk.c (+ Oberon PSA Crypto)
if(CONFIG_BOARD_RPI_PICO2 OR CONFIG_SOC_SERIES_RP2350)
    target_sources(app PRIVATE src/main_rpi_pico2.c)
else()
    target_sources(app PRIVATE src/main_nrf7002dk.c)
    if(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
        target_sources(app PRIVATE src/oberon_mlkem_bench.c)
    endif()
endif()

target_link_libraries(app PRIVATE ossl_mlkem mlkem_native_lib)
