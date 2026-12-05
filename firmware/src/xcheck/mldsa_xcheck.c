/*
 * ML-DSA (FIPS 204) cross-library interoperability check (see mldsa_xcheck.h).
 *
 * For each of ML-DSA-44/65/87:
 *   1. Every signer produces a deterministic signature over the same input;
 *      its length and SHA-256 fingerprint are printed so the result can be
 *      compared against any off-device FIPS 204 implementation.
 *   2. All signatures are compared byte-for-byte against the first signer.
 *   3. Every verifier checks every signer's signature (N x N matrix).
 *   4. Every verifier must reject the first signature with one bit flipped.
 */
#include "mldsa_xcheck.h"

#include <stdint.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/hash.h>

#include "KATs/kat_mldsa.h"

#define XC_MAX_SIG_SZ KAT_MLDSA87_SIG_BYTES

typedef struct {
    const char *name;
    int (*sign)(int level, uint8_t *sig, size_t *sig_len);
    int (*verify)(int level, const uint8_t *sig, size_t sig_len);
} xc_lib_t;

static const xc_lib_t xc_libs[] = {
    { "wolfSSL",      wolfssl_mldsa_xc_sign,    wolfssl_mldsa_xc_verify    },
    { "OpenSSL",      openssl_mldsa_xc_sign,    openssl_mldsa_xc_verify    },
    { "mldsa-native", mldn_mldsa_xc_sign,       mldn_mldsa_xc_verify       },
#if defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    { "Oberon",       oberon_mldsa_xc_sign,     oberon_mldsa_xc_verify     },
    { "Oberon-PSA",   oberon_psa_mldsa_xc_sign, oberon_psa_mldsa_xc_verify },
#endif
};
#define XC_N ((int)(sizeof(xc_libs) / sizeof(xc_libs[0])))

static uint8_t xc_sig[XC_N][XC_MAX_SIG_SZ];
static size_t  xc_len[XC_N];
static int     xc_sign_ok[XC_N];
static uint8_t xc_bad[XC_MAX_SIG_SZ];

static void xc_print_sha256(const uint8_t *buf, size_t len)
{
    uint8_t h[WC_SHA256_DIGEST_SIZE];

    if (wc_Sha256Hash(buf, (word32)len, h) != 0) {
        printk("<sha256 error>");
        return;
    }
    for (int i = 0; i < WC_SHA256_DIGEST_SIZE; i++) {
        printk("%02x", h[i]);
    }
}

static int xc_run_level(int level, int tc_id, size_t sig_sz)
{
    int fails = 0;
    int ref = -1;

    printk("\n[X-CHECK ML-DSA-%d] KAT tc_id=%d sk/pk, msg=0x00..0x1F, ctx=empty, "
           "rnd=0x00*32 (deterministic, sig=%u B)\n", level, tc_id,
           (unsigned int)sig_sz);

    /* 1. Sign with every library */
    for (int i = 0; i < XC_N; i++) {
        int ret;

        memset(xc_sig[i], 0, sizeof(xc_sig[i]));
        xc_len[i] = 0;
        ret = xc_libs[i].sign(level, xc_sig[i], &xc_len[i]);
        xc_sign_ok[i] = (ret == 0 && xc_len[i] == sig_sz);
        printk("  sign   %-12s ret=%d len=%u sha256=", xc_libs[i].name, ret,
               (unsigned int)xc_len[i]);
        if (xc_sign_ok[i]) {
            xc_print_sha256(xc_sig[i], xc_len[i]);
            if (ref < 0) {
                ref = i;
            }
        } else {
            printk("-");
            fails++;
        }
        printk("\n");
    }
    if (ref < 0) {
        printk("  [FAIL] ML-DSA-%d: no library produced a signature\n", level);
        return fails;
    }

    /* 2. Byte-for-byte comparison against the first successful signer */
    for (int i = 0; i < XC_N; i++) {
        if (!xc_sign_ok[i] || i == ref) {
            continue;
        }
        if (memcmp(xc_sig[i], xc_sig[ref], sig_sz) == 0) {
            printk("  bytes  %-12s == %s : identical\n", xc_libs[i].name,
                   xc_libs[ref].name);
        } else {
            size_t off = 0, ndiff = 0;

            for (size_t k = 0; k < sig_sz; k++) {
                if (xc_sig[i][k] != xc_sig[ref][k]) {
                    if (ndiff == 0) {
                        off = k;
                    }
                    ndiff++;
                }
            }
            printk("  bytes  %-12s != %s : DIFFERENT (first diff @%u, %u/%u bytes differ)\n",
                   xc_libs[i].name, xc_libs[ref].name, (unsigned int)off,
                   (unsigned int)ndiff, (unsigned int)sig_sz);
            fails++;
        }
    }

    /* 3. N x N verify matrix + 4. bit-flip rejection row */
    printk("  verify matrix (row = signer, col = verifier; 1 = accept, 0 = reject, E = error)\n");
    printk("  %-12s", "");
    for (int j = 0; j < XC_N; j++) {
        printk(" %12s", xc_libs[j].name);
    }
    printk("\n");

    memcpy(xc_bad, xc_sig[ref], sig_sz);
    xc_bad[0] ^= 0x01;

    for (int i = 0; i <= XC_N; i++) {
        const int bad_row = (i == XC_N);
        const uint8_t *sig = bad_row ? xc_bad : xc_sig[i];

        if (!bad_row && !xc_sign_ok[i]) {
            continue;
        }
        printk("  %-12s", bad_row ? "bitflip(ref)" : xc_libs[i].name);
        for (int j = 0; j < XC_N; j++) {
            int r = xc_libs[j].verify(level, sig, sig_sz);
            const int want = bad_row ? 0 : 1;

            printk(" %12s", (r < 0) ? "E" : (r ? "1" : "0"));
            if (r != want) {
                fails++;
            }
        }
        printk("\n");
    }

    printk("  [%s] ML-DSA-%d cross-library check (%d failures)\n",
           fails ? "FAIL" : "PASS", level, fails);
    return fails;
}

int mldsa_crosscheck_run_all(void)
{
    int fails = 0;

    fails += xc_run_level(44, KAT_MLDSA44_TC_ID, KAT_MLDSA44_SIG_BYTES);
    fails += xc_run_level(65, KAT_MLDSA65_TC_ID, KAT_MLDSA65_SIG_BYTES);
    fails += xc_run_level(87, KAT_MLDSA87_TC_ID, KAT_MLDSA87_SIG_BYTES);
    printk("\nML-DSA cross-library check summary: %s (%d failures)\n",
           fails ? "FAILED" : "ALL PASSED", fails);
    return fails;
}
