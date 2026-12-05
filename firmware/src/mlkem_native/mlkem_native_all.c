/*
 * Monolithic multilevel compilation unit for pq-code-package/mlkem-native v2.1.0
 * (ML-KEM-512, ML-KEM-768, ML-KEM-1024 with shared level-independent code).
 */
#include "mlkem_native_all.h"

#define MLK_CHECK_APIS

/* ML-KEM-512 + shared level-independent code */
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_PARAMETER_SET 512
#include <mlkem_native.c>
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED

/* ML-KEM-768 (reuses shared code) */
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#define MLK_CONFIG_PARAMETER_SET 768
#include <mlkem_native.c>
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

/* ML-KEM-1024 (reuses shared code, final #undef cleanup) */
#define MLK_CONFIG_PARAMETER_SET 1024
#include <mlkem_native.c>
#undef MLK_CONFIG_PARAMETER_SET
