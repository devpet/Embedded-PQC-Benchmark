/*
 * Monolithic multilevel compilation unit for pq-code-package/mldsa-native
 * (ML-DSA-44, ML-DSA-65, ML-DSA-87 with shared level-independent code).
 */
#include "mldsa_native_all.h"

#define MLD_CHECK_APIS

/* ML-DSA-44 + shared level-independent code */
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include <mldsa_native.c>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

/* ML-DSA-65 (reuses shared code) */
#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include <mldsa_native.c>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

/* ML-DSA-87 (reuses shared code, final #undef cleanup) */
#define MLD_CONFIG_PARAMETER_SET 87
#include <mldsa_native.c>
#undef MLD_CONFIG_PARAMETER_SET
