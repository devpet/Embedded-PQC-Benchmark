include $(APPDIR)/Make.defs

PROGNAME  = $(CONFIG_EXAMPLES_PQC_BENCH_PROGNAME)
PRIORITY  = $(CONFIG_EXAMPLES_PQC_BENCH_PRIORITY)
STACKSIZE = $(CONFIG_EXAMPLES_PQC_BENCH_STACKSIZE)
MODULE    = $(CONFIG_EXAMPLES_PQC_BENCH)

PQC_SP_DIR := $(realpath $(dir $(lastword $(MAKEFILE_LIST))))
PQC_FW_DIR ?= $(realpath $(PQC_SP_DIR)/../../..)
WOLFSSL_DIR := $(PQC_FW_DIR)/third_party/wolfssl
OPENSSL_DIR := $(PQC_FW_DIR)/third_party/openssl
MLKEM_NATIVE_DIR := $(PQC_FW_DIR)/third_party/mlkem-native
MLDSA_NATIVE_DIR := $(PQC_FW_DIR)/third_party/mldsa-native

MAINSRC = $(PQC_SP_DIR)/main_spresense.c

CSRCS  = $(PQC_SP_DIR)/spresense_rng.c
CSRCS += $(PQC_FW_DIR)/src/wolfssl/wolfssl_mlkem_bench.c
CSRCS += $(PQC_FW_DIR)/src/wolfssl/wolfssl_mldsa_bench.c
CSRCS += $(PQC_FW_DIR)/src/xcheck/mlkem_xcheck.c
CSRCS += $(PQC_FW_DIR)/src/xcheck/mldsa_xcheck.c

CSRCS += $(PQC_FW_DIR)/src/mlkem_native/mlkem_native_all.c
CSRCS += $(PQC_FW_DIR)/src/mlkem_native/mlkem_native_bench.c
CSRCS += $(PQC_FW_DIR)/src/mldsa_native/mldsa_native_all.c
CSRCS += $(PQC_FW_DIR)/src/mldsa_native/mldsa_native_bench.c

CSRCS += $(PQC_FW_DIR)/src/openssl/openssl_zephyr_shim.c
CSRCS += $(PQC_FW_DIR)/src/openssl/openssl_mlkem_bench.c
CSRCS += $(PQC_FW_DIR)/src/openssl/openssl_mldsa_bench.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_kem/ml_kem.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_encoders.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_key.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_key_compress.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_matrix.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_ntt.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_params.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_sample.c
CSRCS += $(OPENSSL_DIR)/crypto/ml_dsa/ml_dsa_sign.c
CSRCS += $(OPENSSL_DIR)/crypto/sha/sha3.c
CSRCS += $(OPENSSL_DIR)/crypto/sha/keccak1600.c

CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/wc_port.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/memory.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/random.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/sha256.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/sha3.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/aes.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/wc_mlkem.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/wc_mlkem_poly.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/wc_mldsa.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/sp_int.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/sp_c32.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/hash.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/coding.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/logging.c
CSRCS += $(WOLFSSL_DIR)/wolfcrypt/src/error.c

CFLAGS += -O2 -DWOLFSSL_USER_SETTINGS -DCONFIG_ENTROPY_GENERATOR=1
CFLAGS += -DCONFIG_SPRESENSE_PQC_RNG=1
CFLAGS += -DMLK_CONFIG_FILE=\"mlkn_zephyr_config.h\"
CFLAGS += -DMLD_CONFIG_FILE=\"mldn_zephyr_config.h\"
CFLAGS += -I$(PQC_SP_DIR)
CFLAGS += -I$(PQC_SP_DIR)/zephyr_compat
CFLAGS += -I$(PQC_FW_DIR)/src
CFLAGS += -I$(PQC_FW_DIR)/src/mlkem_native
CFLAGS += -I$(PQC_FW_DIR)/src/mldsa_native
CFLAGS += -I$(PQC_FW_DIR)/src/openssl/include
CFLAGS += -I$(WOLFSSL_DIR)
CFLAGS += -I$(OPENSSL_DIR)/include
CFLAGS += -I$(MLKEM_NATIVE_DIR)/mlkem
CFLAGS += -I$(MLDSA_NATIVE_DIR)/mldsa

# Suppress harmless warnings from third-party C90/OpenSSL code under GCC 9.2
CFLAGS += -Wno-strict-prototypes -Wno-unused-function -Wno-shadow

include $(APPDIR)/Application.mk
