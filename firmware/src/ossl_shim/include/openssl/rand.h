#ifndef OPENSSL_RAND_H
#define OPENSSL_RAND_H

#include <stddef.h>

typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;

int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
                  unsigned int strength);
int RAND_priv_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
                       unsigned int strength);

#endif /* OPENSSL_RAND_H */
