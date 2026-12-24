/* Своя криптография (src/crypt) против OpenSSL на случайных входах.
 *
 * Векторы ловят ошибку в формуле, а разностный прогон — ошибку на стыке: хвост в 1..127 байт у векторного пути,
 * перенос счётчика, невыровненный буфер, крайний ключ. Каждый примитив гоняется всеми путями, какие есть на
 * этом процессоре: полный набор расширений, без VAES, без AVX2 и вовсе без них (cr_cpu_disable).
 *
 *     crdiff [проходов] [зерно]
 *
 * OpenSSL здесь — эталон стенда, в поставку не входит. На остальных архитектурах те же входы сверяет crkat.c. */
#include <stdio.h>
#include <stdlib.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/bn.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <openssl/ecdsa.h>
#include "../../src/crypt/cr.h"

static uint64_t g_s[2] = { 0x9e3779b97f4a7c15ull, 0xbf58476d1ce4e5b9ull };
static uint64_t rnd(void) {
    uint64_t a = g_s[0], b = g_s[1];
    g_s[0] = b;
    a ^= a << 23;
    g_s[1] = a ^ b ^ a >> 17 ^ b >> 26;
    return g_s[1] + b;
}
static void fill(void *p, size_t n) {
    unsigned char *b = p;
    /* Иногда — сплошные нули или единицы: на них живут переносы. */
    unsigned m = rnd() % 16;
    for (size_t i = 0; i < n; i++) b[i] = m == 0 ? 0 : m == 1 ? 0xff : (unsigned char)(rnd() >> 13);
}
static size_t len_pick(size_t max) {
    switch (rnd() % 4) {
        case 0: return rnd() % 40;
        case 1: return rnd() % 300;
        case 2: return rnd() % 1500;
    }
    return rnd() % (max + 1);
}
static unsigned long g_n;
static const char *g_mode;
static void die_at(const char *what, size_t n) {
    printf("РАСХОЖДЕНИЕ: %s, длина %zu, режим %s\n", what, n, g_mode);
    exit(1);
}
#define SAME(what, n, a, b, k) do { g_n++; if (memcmp(a, b, k)) die_at(what, n); } while (0)
#define OK(x) do { if (!(x)) { ERR_print_errors_fp(stderr); printf("эталон отказал: %s:%d\n", __FILE__, __LINE__); exit(2); } } while (0)

#define MAXN 20000
static unsigned char A[MAXN + 64], B[MAXN + 64], C[MAXN + 64], D[MAXN + 64];

static const EVP_MD *md_of(int alg) {
    switch (alg) {
        case CR_SHA256: return EVP_sha256();
        case CR_SHA384: return EVP_sha384();
        case CR_SHA512: return EVP_sha512();
        case CR_SHA1: return EVP_sha1();
        case CR_SHA224: return EVP_sha224();
    }
    return EVP_md5();
}

static void t_hash(void) {
    for (int alg = 1; alg <= 6; alg++) {
        unsigned char x[64], y[64], key[200];
        size_t n = len_pick(MAXN), off = rnd() % 16, hn = cr_hash_len(alg);
        fill(A, n + off);
        struct cr_hash c;
        cr_hash_init(&c, alg);
        for (size_t p = 0; p < n;) {
            size_t k = rnd() % 3 ? rnd() % 200 : n;
            if (k > n - p) k = n - p;
            cr_hash_update(&c, A + off + p, k);
            p += k;
        }
        cr_hash_final(&c, x);
        OK(EVP_Digest(A + off, n, y, NULL, md_of(alg), NULL));
        SAME("хеш", n, x, y, hn);
        size_t kn = rnd() % sizeof key;
        fill(key, kn);
        cr_hmac(alg, key, kn, A + off, n, x);
        OK(HMAC(md_of(alg), key, (int)kn, A + off, n, y, NULL));
        SAME("HMAC", n, x, y, hn);
    }
    unsigned char x[700], y[700];
    size_t n = rnd() % 1000, o = 1 + rnd() % sizeof x;
    fill(A, n);
    struct cr_keccak k;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    cr_keccak_init(&k, CR_SHAKE128_RATE);
    size_t cut = n ? rnd() % n : 0;
    cr_keccak_absorb(&k, A, cut);
    cr_keccak_absorb(&k, A + cut, n - cut);
    cr_keccak_pad(&k, 0x1f);
    for (size_t p = 0; p < o;) { size_t q = 1 + rnd() % 50; if (q > o - p) q = o - p; cr_keccak_squeeze(&k, x + p, q); p += q; }
    OK(EVP_DigestInit_ex(m, EVP_shake128(), NULL) && EVP_DigestUpdate(m, A, n) && EVP_DigestFinalXOF(m, y, o));
    SAME("SHAKE128", n, x, y, o);
    cr_shake256(x, o, A, cut, A + cut, n - cut);
    OK(EVP_DigestInit_ex(m, EVP_shake256(), NULL) && EVP_DigestUpdate(m, A, n) && EVP_DigestFinalXOF(m, y, o));
    SAME("SHAKE256", n, x, y, o);
    cr_sha3(CR_SHA3_256_RATE, x, 32, A, cut, A + cut, n - cut);
    OK(EVP_Digest(A, n, y, NULL, EVP_sha3_256(), NULL));
    SAME("SHA3-256", n, x, y, 32);
    cr_sha3(CR_SHA3_512_RATE, x, 64, A, cut, A + cut, n - cut);
    OK(EVP_Digest(A, n, y, NULL, EVP_sha3_512(), NULL));
    SAME("SHA3-512", n, x, y, 64);
    EVP_MD_CTX_free(m);
}

static void ref_aead(const EVP_CIPHER *c, const unsigned char *key, const unsigned char *iv, const unsigned char *aad, size_t an,
                     const unsigned char *in, unsigned char *out, size_t n, unsigned char tag[16]) {
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int l;
    OK(EVP_EncryptInit_ex(x, c, NULL, key, iv));
    if (an) OK(EVP_EncryptUpdate(x, NULL, &l, aad, (int)an));
    if (n) OK(EVP_EncryptUpdate(x, out, &l, in, (int)n));
    OK(EVP_EncryptFinal_ex(x, out + n, &l) && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag));
    EVP_CIPHER_CTX_free(x);
}

static void t_aead(void) {
    for (int alg = 0; alg < 3; alg++) {
        unsigned char key[32], iv[12], aad[300], t1[16], t2[16];
        size_t n = len_pick(MAXN), an = rnd() % 3 ? rnd() % 40 : rnd() % sizeof aad;
        size_t io = rnd() % 17, oo = rnd() % 17;
        int inplace = rnd() & 1;
        fill(key, 32); fill(iv, 12); fill(aad, an); fill(A, n + io);
        const char *nm = alg == 0 ? "AES-128-GCM" : alg == 1 ? "AES-256-GCM" : "ChaCha20-Poly1305";
        ref_aead(alg == 0 ? EVP_aes_128_gcm() : alg == 1 ? EVP_aes_256_gcm() : EVP_chacha20_poly1305(), key, iv, aad, an, A + io, C, n, t2);
        memset(B, 0x5a, sizeof B);
        unsigned char *src = A + io, *dst = B + oo;
        if (inplace) { memcpy(dst, src, n); src = dst; }
        struct cr_gcm g;
        if (alg < 2) { cr_gcm_init(&g, key, alg ? 32 : 16); cr_gcm_seal(&g, iv, aad, an, src, dst, n, t1); }
        else cr_chapoly_seal(key, iv, aad, an, src, dst, n, t1);
        SAME(nm, n, dst, C, n);
        SAME(nm, n, t1, t2, 16);
        for (size_t i = 0; i < 16; i++) if (dst[n + i] != 0x5a) die_at("запись за конец", n);
        /* Обратно. */
        memset(D, 0x5a, sizeof D);
        src = B + oo; dst = inplace ? src : D + io;
        int rc = alg < 2 ? cr_gcm_open(&g, iv, aad, an, src, dst, n, t1) : cr_chapoly_open(key, iv, aad, an, src, dst, n, t1);
        if (rc) die_at("open отверг верный тег", n);
        SAME("open", n, dst, A + io, n);
        /* Порча одного бита: тег, данные или AAD. */
        memcpy(D, C, n);
        size_t bit = rnd();
        unsigned w = rnd() % 3;
        if (w == 1 && n) D[bit / 8 % n] ^= (unsigned char)(1 << (bit & 7));
        else if (w == 2 && an) aad[bit / 8 % an] ^= (unsigned char)(1 << (bit & 7));
        else t1[bit / 8 % 16] ^= (unsigned char)(1 << (bit & 7));
        rc = alg < 2 ? cr_gcm_open(&g, iv, aad, an, D, D, n, t1) : cr_chapoly_open(key, iv, aad, an, D, D, n, t1);
        if (!rc) die_at("open принял подмену", n);
        for (size_t i = 0; i < n; i++) if (D[i]) die_at("open отдал непроверенный текст", n);
        g_n++;
    }
}

static void t_stream(void) {
    unsigned char key[32], iv[16], x[16], y[16];
    size_t kn = rnd() & 1 ? 32 : 16;
    int l;
    fill(key, 32); fill(iv, 16); fill(x, 16);
    struct cr_aes k;
    cr_aes_init(&k, key, kn);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    OK(EVP_EncryptInit_ex(c, kn == 32 ? EVP_aes_256_ecb() : EVP_aes_128_ecb(), NULL, key, NULL));
    unsigned char z[32];
    OK(EVP_EncryptUpdate(c, z, &l, x, 16));
    cr_aes_enc(&k, x, y);
    SAME("AES блок", 16, y, z, 16);
    cr_aes_dec(key, kn, y, y);
    SAME("AES обратный блок", 16, y, x, 16);
    size_t n = len_pick(MAXN) & ~(size_t)15;
    fill(A, n);
    memset(iv + 12, 0, 3);                       /* эталон считает 128 бит: без переноса через 32 */
    OK(EVP_EncryptInit_ex(c, kn == 32 ? EVP_aes_256_ctr() : EVP_aes_128_ctr(), NULL, key, iv));
    if (n) OK(EVP_EncryptUpdate(c, C, &l, A, (int)n));
    cr_aes_ctr32(&k, iv, A, B + 1, n / 16);
    SAME("AES-CTR", n, B + 1, C, n);
    n = len_pick(MAXN);
    fill(A, n);
    unsigned char civ[16];
    memcpy(civ, iv, 16);
    civ[3] = 0;                                  /* эталон переносит счётчик в nonce, RFC 8439 — нет */
    OK(EVP_EncryptInit_ex(c, EVP_chacha20(), NULL, key, civ));
    if (n) OK(EVP_EncryptUpdate(c, C, &l, A, (int)n));
    cr_chacha20(key, cr_ld32(civ), civ + 4, A, B + 3, n);
    SAME("ChaCha20", n, B + 3, C, n);
    EVP_CIPHER_CTX_free(c);
}

#include "crdiff_pk.inc"

int main(int argc, char **argv) {
    unsigned long rounds = argc > 1 ? strtoul(argv[1], NULL, 0) : 3000;
    if (argc > 2) g_s[0] ^= strtoull(argv[2], NULL, 0) * 0x2545f4914f6cdd1dull;
    static const struct { const char *name; unsigned off; } mode[] = {
        { "все расширения", 0 },
        { "без VAES", CR_CPU_VAES },
        { "без VAES и AVX2", CR_CPU_VAES | CR_CPU_AVX2 },
        { "программный", CR_CPU_AES | CR_CPU_SHA256 | CR_CPU_AVX2 | CR_CPU_VAES },
    };
    for (size_t m = 0; m < sizeof mode / sizeof mode[0]; m++) {
        cr_cpu_disable(mode[m].off);
        g_mode = mode[m].name;
        for (unsigned long i = 0; i < rounds; i++) { t_hash(); t_aead(); t_stream(); }
    }
    cr_cpu_disable(0);
    g_mode = "открытый ключ";
    for (unsigned long i = 0; i < rounds / 20 + 5; i++) t_pk();
    printf("crdiff: %lu сверок с OpenSSL, расхождений нет\n", g_n);
    return 0;
}
