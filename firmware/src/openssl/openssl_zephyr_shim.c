/*
 * Minimal Zephyr runtime shim for unmodified OpenSSL 3.5 ML-KEM + Keccak-1600.
 * Routes EVP SHA-3/SHAKE calls directly to OpenSSL 3.5's own ossl_sha3_*
 * (crypto/sha/sha3.c + crypto/sha/keccak1600.c) and RAND_*_ex calls to the
 * board's hardware TRNG (CryptoCell-312 PSA on nRF5340, RP2350 TrustZone TRNG
 * via Zephyr entropy driver on Raspberry Pi Pico 2).
 */

#include <stdlib.h>
#include <string.h>

#include <crypto/evp.h>
#include <openssl/rand.h>
#include <internal/sha3.h>
#include <internal/packet.h>

#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>
#elif defined(CONFIG_ENTROPY_RPI_PICO_RNG)
#include <zephyr/device.h>
#include <zephyr/drivers/entropy.h>
#define OSSL_TRNG_NODE DT_NODELABEL(rng)
#elif defined(CONFIG_SPRESENSE_PQC_RNG)
extern int spresense_rng_fill(unsigned char *buf, size_t len);
#endif

struct evp_md_st {
    const char    *name;
    unsigned char  pad;
    size_t         bitlen;
    size_t         md_size;
    int            is_xof;
};

struct evp_md_ctx_st {
    const EVP_MD   *md;
    KECCAK1600_CTX  kctx;
};

static EVP_MD md_shake128 = { "SHAKE128", 0x1F, 128, 16, 1 };
static EVP_MD md_shake256 = { "SHAKE256", 0x1F, 256, 32, 1 };
static EVP_MD md_sha3_256 = { "SHA3-256", 0x06, 256, 32, 0 };
static EVP_MD md_sha3_512 = { "SHA3-512", 0x06, 512, 64, 0 };

EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm,
                     const char *properties)
{
    (void)ctx;
    (void)properties;

    if (algorithm == NULL) {
        return NULL;
    }
    if (strcmp(algorithm, "SHAKE128") == 0 || strcmp(algorithm, "SHAKE-128") == 0) {
        return &md_shake128;
    }
    if (strcmp(algorithm, "SHAKE256") == 0 || strcmp(algorithm, "SHAKE-256") == 0) {
        return &md_shake256;
    }
    if (strcmp(algorithm, "SHA3-256") == 0) {
        return &md_sha3_256;
    }
    if (strcmp(algorithm, "SHA3-512") == 0) {
        return &md_sha3_512;
    }
    return NULL;
}

int EVP_MD_up_ref(EVP_MD *md)
{
    return (md != NULL) ? 1 : 0;
}

void EVP_MD_free(EVP_MD *md)
{
    (void)md;
}

int EVP_MD_xof(const EVP_MD *md)
{
    return (md != NULL) ? md->is_xof : 0;
}

EVP_MD_CTX *EVP_MD_CTX_new(void)
{
    return (EVP_MD_CTX *)calloc(1, sizeof(EVP_MD_CTX));
}

void EVP_MD_CTX_free(EVP_MD_CTX *ctx)
{
    if (ctx != NULL) {
        OPENSSL_cleanse(ctx, sizeof(*ctx));
        free(ctx);
    }
}

const EVP_MD *EVP_MD_CTX_get0_md(const EVP_MD_CTX *ctx)
{
    return (ctx != NULL) ? ctx->md : NULL;
}

int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, ENGINE *impl)
{
    (void)impl;
    if (ctx == NULL || type == NULL) {
        return 0;
    }
    ctx->md = type;
    return ossl_sha3_init(&ctx->kctx, type->pad, type->bitlen);
}

int EVP_DigestInit_ex2(EVP_MD_CTX *ctx, const EVP_MD *type,
                       const OSSL_PARAM *params)
{
    (void)params;
    return EVP_DigestInit_ex(ctx, type, NULL);
}

int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt)
{
    if (ctx == NULL) {
        return 0;
    }
    return ossl_sha3_update(&ctx->kctx, d, cnt);
}

int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md, unsigned int *s)
{
    if (ctx == NULL || ctx->md == NULL || md == NULL) {
        return 0;
    }
    if (!ossl_sha3_final(&ctx->kctx, md, ctx->md->md_size)) {
        return 0;
    }
    if (s != NULL) {
        *s = (unsigned int)ctx->md->md_size;
    }
    return 1;
}

int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *md, size_t len)
{
    if (ctx == NULL || md == NULL) {
        return 0;
    }
    return ossl_sha3_final(&ctx->kctx, md, len);
}

int EVP_DigestSqueeze(EVP_MD_CTX *ctx, unsigned char *md, size_t len)
{
    if (ctx == NULL || md == NULL) {
        return 0;
    }
    return ossl_sha3_squeeze(&ctx->kctx, md, len);
}

void *OPENSSL_malloc(size_t num)
{
    if (num == 0) {
        return NULL;
    }
    return malloc(num);
}

void *OPENSSL_zalloc(size_t num)
{
    if (num == 0) {
        return NULL;
    }
    return calloc(1, num);
}

void OPENSSL_free(void *addr)
{
    free(addr);
}

void OPENSSL_clear_free(void *addr, size_t num)
{
    if (addr != NULL) {
        OPENSSL_cleanse(addr, num);
        free(addr);
    }
}

int WPACKET_init_static_len(WPACKET *pkt, unsigned char *buf, size_t len,
                            size_t lenbytes)
{
    if (pkt == NULL || buf == NULL || len == 0 || lenbytes != 0) {
        return 0;
    }
    memset(pkt, 0, sizeof(*pkt));
    pkt->staticbuf = buf;
    pkt->maxsize   = len;
    return 1;
}

int WPACKET_allocate_bytes(WPACKET *pkt, size_t len, unsigned char **allocbytes)
{
    if (pkt == NULL || pkt->staticbuf == NULL || len > pkt->maxsize - pkt->written) {
        return 0;
    }
    if (allocbytes != NULL) {
        *allocbytes = pkt->staticbuf + pkt->curr;
    }
    pkt->curr    += len;
    pkt->written += len;
    return 1;
}

int WPACKET_memcpy(WPACKET *pkt, const void *src, size_t len)
{
    unsigned char *dest = NULL;

    if (len == 0) {
        return 1;
    }
    if (src == NULL || !WPACKET_allocate_bytes(pkt, len, &dest)) {
        return 0;
    }
    memcpy(dest, src, len);
    return 1;
}

int WPACKET_get_total_written(WPACKET *pkt, size_t *written)
{
    if (pkt == NULL || written == NULL) {
        return 0;
    }
    *written = pkt->written;
    return 1;
}

int WPACKET_finish(WPACKET *pkt)
{
    return (pkt != NULL && pkt->staticbuf != NULL) ? 1 : 0;
}

void *OPENSSL_memdup(const void *data, size_t siz)
{
    void *ret;

    if (data == NULL || siz == 0) {
        return NULL;
    }
    ret = malloc(siz);
    if (ret != NULL) {
        memcpy(ret, data, siz);
    }
    return ret;
}

char *OPENSSL_strndup(const char *str, size_t s)
{
    size_t len = 0;
    char *ret;

    if (str == NULL) {
        return NULL;
    }
    while (len < s && str[len] != '\0') {
        len++;
    }
    ret = (char *)malloc(len + 1);
    if (ret != NULL) {
        memcpy(ret, str, len);
        ret[len] = '\0';
    }
    return ret;
}

void OPENSSL_cleanse(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0) {
        *p++ = 0;
    }
}

int CRYPTO_memcmp(const void *a, const void *b, size_t len)
{
    const volatile unsigned char *pa = (const volatile unsigned char *)a;
    const volatile unsigned char *pb = (const volatile unsigned char *)b;
    unsigned char x = 0;

    for (size_t i = 0; i < len; i++) {
        x |= pa[i] ^ pb[i];
    }
    return x;
}

static int hw_trng_bytes(unsigned char *buf, size_t num)
{
#if defined(CONFIG_PSA_CRYPTO) || defined(CONFIG_MBEDTLS_PSA_CRYPTO_C)
    return (psa_generate_random(buf, num) == PSA_SUCCESS) ? 1 : 0;
#elif defined(CONFIG_ENTROPY_RPI_PICO_RNG)
    const struct device *dev = DEVICE_DT_GET(OSSL_TRNG_NODE);
    if (!device_is_ready(dev)) {
        return 0;
    }
    while (num > 0) {
        uint16_t chunk = (num > 0xFFFF) ? 0xFFFF : (uint16_t)num;
        if (entropy_get_entropy(dev, buf, chunk) != 0) {
            return 0;
        }
        buf += chunk;
        num -= chunk;
    }
    return 1;
#elif defined(CONFIG_SPRESENSE_PQC_RNG)
    return (spresense_rng_fill(buf, num) == 0) ? 1 : 0;
#else
    (void)buf;
    (void)num;
    return 0;
#endif
}

int RAND_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
                  unsigned int strength)
{
    (void)ctx;
    (void)strength;
    return hw_trng_bytes(buf, num);
}

int RAND_priv_bytes_ex(OSSL_LIB_CTX *ctx, unsigned char *buf, size_t num,
                       unsigned int strength)
{
    (void)ctx;
    (void)strength;
    return hw_trng_bytes(buf, num);
}
