#ifndef OSSL_CRYPTO_EVP_H
#define OSSL_CRYPTO_EVP_H

#include <stddef.h>
#include <stdint.h>

#define NID_ML_KEM_512  1454
#define NID_ML_KEM_768  1455
#define NID_ML_KEM_1024 1456
#define NID_ML_DSA_44   1457
#define NID_ML_DSA_65   1458
#define NID_ML_DSA_87   1459

#define EVP_PKEY_ML_DSA_44 NID_ML_DSA_44
#define EVP_PKEY_ML_DSA_65 NID_ML_DSA_65
#define EVP_PKEY_ML_DSA_87 NID_ML_DSA_87

typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
typedef struct ossl_param_st OSSL_PARAM;
typedef struct evp_md_st EVP_MD;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct engine_st ENGINE;

EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm,
                     const char *properties);
int EVP_MD_up_ref(EVP_MD *md);
void EVP_MD_free(EVP_MD *md);
int EVP_MD_xof(const EVP_MD *md);

EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
const EVP_MD *EVP_MD_CTX_get0_md(const EVP_MD_CTX *ctx);

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl);
int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *type,
                       const OSSL_PARAM *params);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s);
int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *md, size_t len);
int EVP_DigestSqueeze(EVP_MD_CTX *ctx, unsigned char *md, size_t len);

void *OPENSSL_malloc(size_t num);
void *OPENSSL_zalloc(size_t num);
void OPENSSL_free(void *addr);
void OPENSSL_clear_free(void *addr, size_t num);
void *OPENSSL_memdup(const void *data, size_t siz);
char *OPENSSL_strndup(const char *str, size_t s);
void OPENSSL_cleanse(void *ptr, size_t len);
int CRYPTO_memcmp(const void *a, const void *b, size_t len);

#endif /* OSSL_CRYPTO_EVP_H */
