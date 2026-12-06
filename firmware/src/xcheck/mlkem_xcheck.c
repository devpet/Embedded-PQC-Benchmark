/*
 * ML-KEM (FIPS 203) cross-library interoperability check (see mlkem_xcheck.h).
 *
 * For each of ML-KEM-512 / ML-KEM-768 / ML-KEM-1024:
 *   1. Deterministic KeyGen(d, z) (and PSA export_public_key from 64B seed):
 *      checks every library reproduces the exact NIST KAT ek (and dk).
 *   2. Deterministic Encaps(KAT ek, m = 0x00..0x1F): prints SHA-256(ct) and
 *      SHA-256(ss), and checks byte-for-byte equality across all encapsulators.
 *   3. Cross-decapsulation matrix (row = encapsulator, col = decapsulator):
 *      every decapsulator (including Oberon-PSA 64B seed decaps when enabled)
 *      must recover the exact 32-byte ss.
 *   4. 1-bit ciphertext corruption (ct_bad[0] ^= 0x01): under FIPS 203
 *      implicit rejection J(z || c) = SHAKE256(z || c, 32), every decapsulator
 *      must derive the exact same 32-byte rejection secret ss_rej != ss.
 */
#include "mlkem_xcheck.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/hash.h>

#define XCK_MAX_PK_SZ 1568
#define XCK_MAX_SK_SZ 3168
#define XCK_MAX_CT_SZ 1568
#define XCK_SS_SZ     32

typedef struct {
    const char *name;
    int         psa_seed_only; /* 1 = PSA API (no sk export, no det encaps) */
    int (*keygen)(int level, uint8_t *pk, uint8_t *sk);
    int (*encaps)(int level, uint8_t *ct, size_t *ct_len, uint8_t ss[32]);
    int (*decaps)(int level, const uint8_t *ct, size_t ct_len, uint8_t ss[32]);
} xck_lib_t;

static const xck_lib_t xck_libs[] = {
    { "wolfSSL",      0, wolfssl_mlkem_xc_keygen, wolfssl_mlkem_xc_encaps, wolfssl_mlkem_xc_decaps },
    { "OpenSSL",      0, openssl_mlkem_xc_keygen, openssl_mlkem_xc_encaps, openssl_mlkem_xc_decaps },
    { "mlkem-native", 0, mlkn_mlkem_xc_keygen,    mlkn_mlkem_xc_encaps,    mlkn_mlkem_xc_decaps    },
#if defined(CONFIG_PSA_CRYPTO_DRIVER_OBERON)
    { "Oberon",       0, oberon_mlkem_xc_keygen,  oberon_mlkem_xc_encaps,  oberon_mlkem_xc_decaps  },
    { "Oberon-PSA",   1, oberon_psa_mlkem_xc_keygen, NULL,                 oberon_psa_mlkem_xc_decaps },
#endif
};
#define XCK_N ((int)(sizeof(xck_libs) / sizeof(xck_libs[0])))

#include "bench_scratch.h"

uint8_t g_bench_scratch[BENCH_SCRATCH_BYTES] __aligned(16);

typedef struct {
    uint8_t f_pk[XCK_MAX_PK_SZ];
    uint8_t f_sk[XCK_MAX_SK_SZ];
    uint8_t f_ct[XCK_N][XCK_MAX_CT_SZ];
    size_t  f_ct_len[XCK_N];
    uint8_t f_ss[XCK_N][XCK_SS_SZ];
    int     f_enc_ok[XCK_N];
    uint8_t f_ct_bad[XCK_MAX_CT_SZ];
    uint8_t f_ss_dec[XCK_SS_SZ];
    uint8_t f_ss_rej[XCK_N][XCK_SS_SZ];
} xck_ws_t;

static xck_ws_t *xck_ws_ptr;
#define xck_ws     (*xck_ws_ptr)
#define xck_pk     (xck_ws.f_pk)
#define xck_sk     (xck_ws.f_sk)
#define xck_ct     (xck_ws.f_ct)
#define xck_ct_len (xck_ws.f_ct_len)
#define xck_ss     (xck_ws.f_ss)
#define xck_enc_ok (xck_ws.f_enc_ok)
#define xck_ct_bad (xck_ws.f_ct_bad)
#define xck_ss_dec (xck_ws.f_ss_dec)
#define xck_ss_rej (xck_ws.f_ss_rej)

static void xck_print_sha256(const uint8_t *buf, size_t len)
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

static int xck_run_level(int level, int tc_id,
                         const uint8_t *exp_ek, size_t pk_sz,
                         const uint8_t *exp_dk, size_t sk_sz,
                         size_t ct_sz)
{
    int fails = 0;
    int ref = -1;
    int rej_ref = -1;

    printk("\n[X-CHECK ML-KEM-%d] KAT tc_id=%d, m=0x00..0x1F (ek=%u B, dk=%u B, ct=%u B, ss=32 B)\n",
           level, tc_id, (unsigned int)pk_sz, (unsigned int)sk_sz, (unsigned int)ct_sz);

    /* 1. Deterministic KeyGen check against KAT ek & dk */
    for (int i = 0; i < XCK_N; i++) {
        int ret, pk_ok, sk_ok;

        memset(xck_pk, 0, pk_sz);
        memset(xck_sk, 0, sk_sz);
        ret = xck_libs[i].keygen(level, xck_pk, xck_sk);
        pk_ok = (ret == 0 && memcmp(xck_pk, exp_ek, pk_sz) == 0);
        sk_ok = xck_libs[i].psa_seed_only ? 1 : (ret == 0 && memcmp(xck_sk, exp_dk, sk_sz) == 0);
        printk("  keygen %-12s ret=%d ek=%s dk=%s\n",
               xck_libs[i].name, ret,
               pk_ok ? "KAT_OK" : "FAIL",
               xck_libs[i].psa_seed_only ? "(64B-seed)" : (sk_ok ? "KAT_OK" : "FAIL"));
        if (!pk_ok || !sk_ok) {
            fails++;
        }
    }

    /* 2. Deterministic Encaps(KAT ek, m = 0x00..0x1F) */
    for (int i = 0; i < XCK_N; i++) {
        int ret;

        if (xck_libs[i].encaps == NULL) {
            xck_enc_ok[i] = 0;
            continue;
        }
        memset(xck_ct[i], 0, sizeof(xck_ct[i]));
        memset(xck_ss[i], 0, sizeof(xck_ss[i]));
        xck_ct_len[i] = 0;
        ret = xck_libs[i].encaps(level, xck_ct[i], &xck_ct_len[i], xck_ss[i]);
        xck_enc_ok[i] = (ret == 0 && xck_ct_len[i] == ct_sz);
        printk("  encaps %-12s ret=%d len=%u ct_sha256=",
               xck_libs[i].name, ret, (unsigned int)xck_ct_len[i]);
        if (xck_enc_ok[i]) {
            xck_print_sha256(xck_ct[i], ct_sz);
            printk(" ss_sha256=");
            xck_print_sha256(xck_ss[i], XCK_SS_SZ);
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
        printk("  [FAIL] ML-KEM-%d: no library encapsulated\n", level);
        return fails;
    }

    /* Byte-for-byte comparison of ct and ss against reference encapsulator */
    for (int i = 0; i < XCK_N; i++) {
        if (!xck_enc_ok[i] || i == ref) {
            continue;
        }
        if (memcmp(xck_ct[i], xck_ct[ref], ct_sz) == 0 &&
            memcmp(xck_ss[i], xck_ss[ref], XCK_SS_SZ) == 0) {
            printk("  bytes  %-12s == %s : ct & ss identical\n",
                   xck_libs[i].name, xck_libs[ref].name);
        } else {
            printk("  bytes  %-12s != %s : MISMATCH\n",
                   xck_libs[i].name, xck_libs[ref].name);
            fails++;
        }
    }

    /* 3. Cross-decapsulation matrix + 4. Deterministic implicit rejection */
    printk("  decaps matrix (row = encapsulator, col = decapsulator; 1 = ss match, R = rej_ss match, 0 = mismatch, E = error)\n");
    printk("  %-12s", "");
    for (int j = 0; j < XCK_N; j++) {
        printk(" %12s", xck_libs[j].name);
    }
    printk("\n");

    for (int i = 0; i < XCK_N; i++) {
        if (!xck_enc_ok[i]) {
            continue;
        }
        printk("  %-12s", xck_libs[i].name);
        for (int j = 0; j < XCK_N; j++) {
            int r;

            memset(xck_ss_dec, 0, sizeof(xck_ss_dec));
            r = xck_libs[j].decaps(level, xck_ct[i], ct_sz, xck_ss_dec);
            if (r != 0) {
                printk(" %12s", "E");
                fails++;
            } else if (memcmp(xck_ss_dec, xck_ss[ref], XCK_SS_SZ) == 0) {
                printk(" %12s", "1");
            } else {
                printk(" %12s", "0");
                fails++;
            }
        }
        printk("\n");
    }

    /* 4. 1-bit flip implicit rejection row: J(z || ct_bad) must match across all */
    memcpy(xck_ct_bad, xck_ct[ref], ct_sz);
    xck_ct_bad[0] ^= 0x01;

    printk("  %-12s", "bitflip(ref)");
    for (int j = 0; j < XCK_N; j++) {
        int r;

        memset(xck_ss_rej[j], 0, XCK_SS_SZ);
        r = xck_libs[j].decaps(level, xck_ct_bad, ct_sz, xck_ss_rej[j]);
        if (r != 0) {
            printk(" %12s", "E");
            fails++;
        } else if (memcmp(xck_ss_rej[j], xck_ss[ref], XCK_SS_SZ) == 0) {
            /* Must NEVER equal the valid shared secret */
            printk(" %12s", "0");
            fails++;
        } else if (rej_ref < 0) {
            rej_ref = j;
            printk(" %12s", "R");
        } else if (memcmp(xck_ss_rej[j], xck_ss_rej[rej_ref], XCK_SS_SZ) == 0) {
            printk(" %12s", "R");
        } else {
            printk(" %12s", "0");
            fails++;
        }
    }
    printk("\n");

    if (rej_ref >= 0) {
        printk("  rej_ss sha256=");
        xck_print_sha256(xck_ss_rej[rej_ref], XCK_SS_SZ);
        printk(" (identical across all %d decapsulators)\n", XCK_N);
    }

    printk("  [%s] ML-KEM-%d cross-library check (%d failures)\n",
           fails ? "FAIL" : "PASS", level, fails);
    return fails;
}

int mlkem_crosscheck_run_all(void)
{
    static const int levels[3] = { 512, 768, 1024 };
    int fails = 0;

    xck_ws_ptr = (xck_ws_t *)malloc(sizeof(xck_ws_t));
    if (xck_ws_ptr == NULL) {
        printk("  [FAIL] ML-KEM cross-check: out of heap (%u B)\n",
               (unsigned int)sizeof(xck_ws_t));
        return 1;
    }

    for (int i = 0; i < 3; i++) {
        int tc_id = 0;
        const uint8_t *ek = NULL, *dk = NULL;
        size_t pk_sz = 0, sk_sz = 0, ct_sz = 0;

        if (wolfssl_mlkem_xc_kat_info(levels[i], &tc_id,
                                      &ek, &pk_sz, &dk, &sk_sz, &ct_sz) != 0) {
            free(xck_ws_ptr);
            xck_ws_ptr = NULL;
            return fails + 1;
        }
        fails += xck_run_level(levels[i], tc_id, ek, pk_sz, dk, sk_sz, ct_sz);
    }
    free(xck_ws_ptr);
    xck_ws_ptr = NULL;
    printk("\nML-KEM cross-library check summary: %s (%d failures)\n",
           fails ? "FAILED" : "ALL PASSED", fails);
    return fails;
}
