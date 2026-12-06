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
#include <stdlib.h>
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

typedef struct {
    size_t  f_len[XC_N];
    int     f_sign_ok[XC_N];
    int     f_matches_ref[XC_N];
    uint8_t f_ref_sig[XC_MAX_SIG_SZ];
    uint8_t f_cur_sig[XC_MAX_SIG_SZ];
} xc_ws_t;

static xc_ws_t *xc_ws_ptr;
#define xc_ws          (*xc_ws_ptr)
#define xc_len         (xc_ws.f_len)
#define xc_sign_ok     (xc_ws.f_sign_ok)
#define xc_matches_ref (xc_ws.f_matches_ref)
#define xc_ref_sig     (xc_ws.f_ref_sig)
#define xc_cur_sig     (xc_ws.f_cur_sig)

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

    /* 1. Sign with every library and compare byte-for-byte against the first signer */
    for (int i = 0; i < XC_N; i++) {
        int ret;

        memset(xc_cur_sig, 0, sig_sz);
        xc_len[i] = 0;
        xc_matches_ref[i] = 0;
        ret = xc_libs[i].sign(level, xc_cur_sig, &xc_len[i]);
        xc_sign_ok[i] = (ret == 0 && xc_len[i] == sig_sz);
        printk("  sign   %-12s ret=%d len=%u sha256=", xc_libs[i].name, ret,
               (unsigned int)xc_len[i]);
        if (xc_sign_ok[i]) {
            xc_print_sha256(xc_cur_sig, xc_len[i]);
            printk("\n");
            if (ref < 0) {
                ref = i;
                memcpy(xc_ref_sig, xc_cur_sig, sig_sz);
                xc_matches_ref[i] = 1;
            } else if (memcmp(xc_cur_sig, xc_ref_sig, sig_sz) == 0) {
                xc_matches_ref[i] = 1;
                printk("  bytes  %-12s == %s : identical\n", xc_libs[i].name,
                       xc_libs[ref].name);
            } else {
                size_t off = 0, ndiff = 0;

                for (size_t k = 0; k < sig_sz; k++) {
                    if (xc_cur_sig[k] != xc_ref_sig[k]) {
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
        } else {
            printk("-\n");
            fails++;
        }
    }
    if (ref < 0) {
        printk("  [FAIL] ML-DSA-%d: no library produced a signature\n", level);
        return fails;
    }

    /* 2. N x N verify matrix + 3. bit-flip rejection row */
    printk("  verify matrix (row = signer, col = verifier; 1 = accept, 0 = reject, E = error)\n");
    printk("  %-12s", "");
    for (int j = 0; j < XC_N; j++) {
        printk(" %12s", xc_libs[j].name);
    }
    printk("\n");

    for (int i = 0; i <= XC_N; i++) {
        const int bad_row = (i == XC_N);
        const uint8_t *sig;

        if (!bad_row && !xc_sign_ok[i]) {
            continue;
        }
        if (bad_row) {
            memcpy(xc_cur_sig, xc_ref_sig, sig_sz);
            xc_cur_sig[0] ^= 0x01;
            sig = xc_cur_sig;
        } else if (xc_matches_ref[i]) {
            sig = xc_ref_sig;
        } else {
            size_t tmp_len = 0;
            (void)xc_libs[i].sign(level, xc_cur_sig, &tmp_len);
            sig = xc_cur_sig;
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

    xc_ws_ptr = (xc_ws_t *)malloc(sizeof(xc_ws_t));
    if (xc_ws_ptr == NULL) {
        printk("  [FAIL] ML-DSA cross-check: out of heap (%u B)\n",
               (unsigned int)sizeof(xc_ws_t));
        return 1;
    }

    fails += xc_run_level(44, KAT_MLDSA44_TC_ID, KAT_MLDSA44_SIG_BYTES);
    fails += xc_run_level(65, KAT_MLDSA65_TC_ID, KAT_MLDSA65_SIG_BYTES);
    fails += xc_run_level(87, KAT_MLDSA87_TC_ID, KAT_MLDSA87_SIG_BYTES);

    free(xc_ws_ptr);
    xc_ws_ptr = NULL;
    printk("\nML-DSA cross-library check summary: %s (%d failures)\n",
           fails ? "FAILED" : "ALL PASSED", fails);
    return fails;
}
