#ifndef OPENSSL_E_OS2_H
#define OPENSSL_E_OS2_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <openssl/configuration.h>

#ifndef ossl_inline
#define ossl_inline inline
#endif

#ifndef ossl_unused
#if defined(__GNUC__) || defined(__clang__)
#define ossl_unused __attribute__((unused))
#else
#define ossl_unused
#endif
#endif

#ifndef __owur
#if defined(__GNUC__) || defined(__clang__)
#define __owur __attribute__((__warn_unused_result__))
#else
#define __owur
#endif
#endif

typedef uint64_t ossl_uintmax_t;

#ifndef OPENSSL_EXTERN
#define OPENSSL_EXTERN extern
#endif

#endif /* OPENSSL_E_OS2_H */
