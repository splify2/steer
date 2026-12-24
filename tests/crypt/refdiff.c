/* Два слоя scrypto.h рядом: свой (src/lib/scrypto.c) против прежнего на wolfSSL (scrypto_wolfssl.c). Функции второго
 * переименованы при сборке: sc_x -> ref_x (refdiff.sh). Сверяются и результат, и код возврата, и то, что осталось в
 * буфере после отказа, — договор слоя целиком, а не только формулы. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "scrypto.h"
#include "scrypto-pki.h"

#define R(ret, name, args) extern ret ref_##name args;
R(int, hash, (enum sc_hash, const void *, size_t, unsigned char *))
R(int, hash_init, (struct sc_hash_ctx *, enum sc_hash))
R(int, hash_update, (struct sc_hash_ctx *, const void *, size_t))
R(int, hash_final, (struct sc_hash_ctx *, unsigned char *))
R(void, hash_free, (struct sc_hash_ctx *))
R(int, hmac2, (enum sc_hash, const void *, size_t, const void *, size_t, const void *, size_t, unsigned char *))
R(int, hkdf, (enum sc_hash, const void *, size_t, const void *, size_t, const void *, size_t, unsigned char *, size_t))
R(int, aead_setkey, (struct sc_aead *, enum sc_aead_alg, const unsigned char *))
R(void, aead_free, (struct sc_aead *))
R(int, aead_seal, (struct sc_aead *, const unsigned char *, const void *, size_t, unsigned char *, size_t, unsigned char *))
R(int, aead_open, (struct sc_aead *, const unsigned char *, const void *, size_t, unsigned char *, size_t, const unsigned char *))
R(int, aesctr_init, (struct sc_aesctr *, const unsigned char *, const unsigned char *))
R(int, aesctr_xor, (struct sc_aesctr *, const unsigned char *, unsigned char *, size_t))
R(void, aesctr_free, (struct sc_aesctr *))
R(int, aes_block, (const unsigned char *, size_t, int, const unsigned char *, unsigned char *))
R(int, chacha_xor, (const unsigned char *, const unsigned char *, unsigned char *, size_t))
R(int, xchacha_seal, (const unsigned char *, const unsigned char *, const void *, size_t, const unsigned char *, size_t, unsigned char *))
R(int, xchacha_open, (const unsigned char *, const unsigned char *, const void *, size_t, const unsigned char *, size_t, unsigned char *))
R(int, shake128_init, (struct sc_shake *, const void *, size_t))
R(int, shake128_read, (struct sc_shake *, unsigned char *, size_t))
R(void, shake128_free, (struct sc_shake *))
R(int, x25519, (unsigned char *, const unsigned char *, const unsigned char *))
R(int, x25519_base, (unsigned char *, const unsigned char *))
R(int, ed25519_verify, (const unsigned char *, const unsigned char *, size_t, const unsigned char *))
R(int, mlkem768_keygen, (unsigned char *, unsigned char *, const unsigned char *))
R(int, mlkem768_ek_check, (const unsigned char *))
R(int, mlkem768_encaps, (unsigned char *, unsigned char *, const unsigned char *, const unsigned char *))
R(int, mlkem768_decaps, (unsigned char *, const unsigned char *, const unsigned char *))
R(int, p256_public, (const unsigned char *, unsigned char *))
R(int, cert_verify_sig, (const unsigned char *, size_t, enum sc_sig_alg, enum sc_hash, const unsigned char *, size_t, const unsigned char *, size_t))
R(int, roots_load, (struct sc_roots **, const unsigned char *, size_t))
R(void, roots_free, (struct sc_roots *))
R(int, chain_verify, (struct sc_roots *, const unsigned char *const *, const size_t *, size_t, const char *))

static uint64_t g_s = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void) { g_s ^= g_s << 13; g_s ^= g_s >> 7; g_s ^= g_s << 17; return (uint32_t)(g_s >> 16); }
static void fill(void *p, size_t n) { for (unsigned char *b = p; n--;) *b++ = (unsigned char)rnd(); }
static unsigned long g_n, g_bad;
#define SAME(what, n, a, b, len, ra, rb) do { g_n++; \
    if ((ra) != (rb) || (len && memcmp(a, b, len))) { printf("РАСХОЖДЕНИЕ: %s, длина %zu: коды %d и %d\n", what, (size_t)(n), (int)(ra), (int)(rb)); g_bad++; } } while (0)

#define MAXN 9000
static unsigned char A[MAXN + 64], B[MAXN + 64], C[MAXN + 64];
static size_t len(void) { return rnd() % 3 ? rnd() % 200 : rnd() % 8 ? rnd() % 2000 : rnd() % MAXN; }

static void sym(void) {
    unsigned char k[64], iv[24], aad[80], t1[64], t2[64];
    const size_t n = len(), an = rnd() % 40, off = rnd() & 15;
    fill(k, 64); fill(iv, 24); fill(aad, 80); fill(A, n + 32);
    memcpy(C + off, A, n + 32);
    int a, b;
    for (int h = 1; h <= 6; h++) {
        memset(t1, 0, 64); memset(t2, 0, 64);
        a = sc_hash((enum sc_hash)h, C + off, n, t1); b = ref_hash((enum sc_hash)h, A, n, t2);
        SAME("хеш", n, t1, t2, 64, a, b);
        struct sc_hash_ctx x, y;
        sc_hash_init(&x, (enum sc_hash)h); ref_hash_init(&y, (enum sc_hash)h);
        for (size_t at = 0; at < n;) { size_t m = 1 + rnd() % 300; if (m > n - at) m = n - at; sc_hash_update(&x, C + off + at, m); ref_hash_update(&y, A + at, m); at += m; }
        a = sc_hash_final(&x, t1); b = ref_hash_final(&y, t2);
        SAME("хеш кусками", n, t1, t2, 64, a, b);
        sc_hash_free(&x); ref_hash_free(&y);
        const size_t kn = rnd() % 200, m2 = rnd() % 50;
        a = sc_hmac2((enum sc_hash)h, C, kn, A, n, aad, m2, t1); b = ref_hmac2((enum sc_hash)h, C, kn, A, n, aad, m2, t2);
        SAME("HMAC", n, t1, t2, sc_hash_len((enum sc_hash)h), a, b);
        if (h == 4 || h == 1 || h == 2) {
            const size_t on = 1 + rnd() % 300, sn = rnd() % 70, in = rnd() % 200, fn = rnd() % 80;
            a = sc_hkdf((enum sc_hash)h, k, sn > 64 ? 64 : sn, C, in, aad, fn, B, on);
            unsigned char o[400];
            b = ref_hkdf((enum sc_hash)h, k, sn > 64 ? 64 : sn, C, in, aad, fn, o, on);
            SAME("HKDF", on, B, o, on, a, b);
        }
    }
    for (int g = 1; g <= 3; g++) {
        struct sc_aead x, y;
        a = sc_aead_setkey(&x, (enum sc_aead_alg)g, k); b = ref_aead_setkey(&y, (enum sc_aead_alg)g, k);
        SAME("ключ AEAD", g, k, k, 0, a, b);
        memcpy(C + off, A, n); memcpy(B, A, n);
        a = sc_aead_seal(&x, iv, aad, an, C + off, n, t1); b = ref_aead_seal(&y, iv, aad, an, B, n, t2);
        SAME("AEAD seal", n, C + off, B, n, a, b);
        SAME("AEAD тег", n, t1, t2, 16, 0, 0);
        const int bad = rnd() & 1;
        if (bad) t1[rnd() & 15] ^= (unsigned char)(1u << (rnd() & 7));
        a = sc_aead_open(&x, iv, aad, an, C + off, n, t1); b = ref_aead_open(&y, iv, aad, an, B, n, t1);
        SAME("AEAD open", n, C + off, B, bad ? 0 : n, a, b);
        if (bad && n > 16 && !memcmp(C + off, A, n)) { puts("РАСХОЖДЕНИЕ: открытый текст отдан при неверном теге"); g_bad++; }
        sc_aead_free(&x); ref_aead_free(&y);
    }
    struct sc_aesctr x, y;
    if (rnd() % 3 == 0) memset(iv + 1, 0xff, 15);                           /* перенос через все слова счётчика */
    sc_aesctr_init(&x, k, iv); ref_aesctr_init(&y, k, iv);
    for (size_t at = 0; at < n;) {
        size_t m = 1 + rnd() % 100; if (m > n - at) m = n - at;
        a = sc_aesctr_xor(&x, A + at, C + off + at, m); b = ref_aesctr_xor(&y, A + at, B + at, m);
        at += m;
    }
    SAME("AES-CTR кусками", n, C + off, B, n, a, b);
    sc_aesctr_free(&x); ref_aesctr_free(&y);
    const size_t kn = rnd() & 1 ? 16 : 32; const int dec = (int)(rnd() & 1);
    a = sc_aes_block(k, kn, dec, iv, t1); b = ref_aes_block(k, kn, dec, iv, t2);
    SAME("блок AES", dec, t1, t2, 16, a, b);
    memcpy(C + off, A, n); memcpy(B, A, n);
    a = sc_chacha_xor(k, iv, C + off, n); b = ref_chacha_xor(k, iv, B, n);
    SAME("ChaCha20", n, C + off, B, n, a, b);
    a = sc_xchacha_seal(k, iv, aad, an, A, n, C + off); b = ref_xchacha_seal(k, iv, aad, an, A, n, B);
    SAME("XChaCha seal", n, C + off, B, n + 16, a, b);
    if (rnd() & 1) { B[rnd() % (n + 16)] ^= 4; memcpy(C + off, B, n + 16); }
    static unsigned char o1[MAXN], o2[MAXN];
    a = sc_xchacha_open(k, iv, aad, an, C + off, n + 16, o1); b = ref_xchacha_open(k, iv, aad, an, B, n + 16, o2);
    SAME("XChaCha open", n, o1, o2, a ? 0 : n, a, b);
    struct sc_shake s1, s2;
    a = sc_shake128_init(&s1, A, n % 400); b = ref_shake128_init(&s2, A, n % 400);
    for (int i = 0; i < 6; i++) { const size_t m = rnd() % 400; sc_shake128_read(&s1, C, m); ref_shake128_read(&s2, B, m); SAME("SHAKE128", m, C, B, m, a, b); }
    sc_shake128_free(&s1); ref_shake128_free(&s2);
}

static void pub(void) {
    unsigned char k[64], p[32], o1[65], o2[65];
    fill(k, 64); fill(p, 32);
    if (rnd() % 8 == 0) { memset(p, 0, 32); p[0] = (unsigned char)(rnd() % 3); }                 /* малый порядок */
    if (rnd() % 8 == 0) { memset(p, 0xff, 32); p[0] = (unsigned char)rnd(); p[31] = 0x7f; }      /* неканоническая координата */
    int a = sc_x25519(o1, k, p), b = ref_x25519(o2, k, p);
    SAME("X25519", 32, o1, o2, a ? 0 : 32, a, b);
    a = sc_x25519_base(o1, k); b = ref_x25519_base(o2, k);
    SAME("X25519 base", 32, o1, o2, 32, a, b);
    static unsigned char ek[2][SC_MLKEM768_EK], dk[2][SC_MLKEM768_DK], ct[2][SC_MLKEM768_CT];
    a = sc_mlkem768_keygen(ek[0], dk[0], k); b = ref_mlkem768_keygen(ek[1], dk[1], k);
    SAME("ML-KEM ek", 0, ek[0], ek[1], SC_MLKEM768_EK, a, b);
    SAME("ML-KEM dk", 0, dk[0], dk[1], SC_MLKEM768_DK, a, b);
    if (rnd() % 4 == 0) { const size_t at = rnd() % SC_MLKEM768_EK; ek[0][at] = ek[1][at] = 0xff; }
    a = sc_mlkem768_ek_check(ek[0]); b = ref_mlkem768_ek_check(ek[1]);
    SAME("ML-KEM проверка ek", 0, ek[0], ek[1], 0, a, b);
    a = sc_mlkem768_encaps(ct[0], o1, ek[0], p); b = ref_mlkem768_encaps(ct[1], o2, ek[1], p);
    SAME("ML-KEM ct", 0, ct[0], ct[1], a ? 0 : SC_MLKEM768_CT, a, b);
    SAME("ML-KEM ss", 0, o1, o2, a ? 0 : 32, a, b);
    if (a) fill(ct[0], SC_MLKEM768_CT);
    if (rnd() & 1) ct[0][rnd() % SC_MLKEM768_CT] ^= 1;
    a = sc_mlkem768_decaps(o1, dk[0], ct[0]); b = ref_mlkem768_decaps(o2, dk[1], ct[0]);
    SAME("ML-KEM decaps", 0, o1, o2, 32, a, b);
    if (rnd() % 16 == 0) memset(k, rnd() & 1 ? 0xff : 0, 32);                                    /* вне [1, n) */
    a = sc_p256_public(k, o1); b = ref_p256_public(k, o2);
    SAME("P-256 public", 0, o1, o2, a ? 0 : 65, !!a, !!b);
}

static size_t pem_der(const char *pem, unsigned char *out) {
    static const char al[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *p = strchr(strstr(pem, "-----BEGIN"), '\n');
    unsigned v = 0, b = 0;
    size_t n = 0;
    for (; *p && *p != '-'; p++) {
        const char *q = strchr(al, *p);
        if (!q) continue;
        v = v << 6 | (unsigned)(q - al);
        if ((b += 6) >= 8) out[n++] = (unsigned char)(v >> (b -= 8));
    }
    return n;
}

/* Цепочка тестовой PKI с порчей: принятое нами обязан был принимать и прежний слой. Обратное — не всегда: свой
 * разбор строже (keyUsage листа, повторы расширений), такие случаи считаются и печатаются числом. */
static void chains(unsigned long rounds) {
    static unsigned char c[3][4096];
    size_t n[3] = { pem_der(PEM_LEAF, c[0]), pem_der(PEM_INTER, c[1]), pem_der(PEM_OTHER, c[2]) };
    struct sc_roots *mine = NULL, *ref = NULL;
    if (sc_roots_load(&mine, (const unsigned char *)PEM_ROOT, strlen(PEM_ROOT)) || ref_roots_load(&ref, (const unsigned char *)PEM_ROOT, strlen(PEM_ROOT))) { puts("корни не загрузились"); exit(2); }
    unsigned long both = 0, stricter = 0;
    for (unsigned long k = 0; k < rounds; k++) {
        const unsigned char *d[3] = { c[0], c[1], c[2] };
        unsigned char o = 0;
        const int w = (int)(rnd() % 2);
        const size_t at = rnd() % n[w];
        if (k) { o = c[w][at]; c[w][at] ^= (unsigned char)(1u << (rnd() & 7)); }
        const int a = sc_chain_verify(mine, d, n, 2 + rnd() % 2, "good.example"), b = ref_chain_verify(ref, d, n, 3, "good.example");
        g_n++;
        if (!a && b) { printf("РАСХОЖДЕНИЕ: порча сертификата %d в байте %zu принята нами, прежний слой: %d\n", w, at, b); g_bad++; }
        if (!a && !b) both++;
        if (a && !b) stricter++;
        if (k) c[w][at] = o;
    }
    printf("refdiff: цепочек %lu, приняли оба %lu, отверг только свой слой %lu\n", rounds, both, stricter);
    sc_roots_free(mine);
    ref_roots_free(ref);
}

int main(int argc, char **argv) {
    const unsigned long rounds = argc > 1 ? strtoul(argv[1], NULL, 0) : 2000;
    if (argc > 2) g_s ^= strtoull(argv[2], NULL, 0) * 0x2545f4914f6cdd1dull;
    for (unsigned long i = 0; i < rounds && g_bad < 20; i++) sym();
    for (unsigned long i = 0; i < rounds / 5 && g_bad < 20; i++) pub();
    chains(rounds);
    if (g_bad) { printf("refdiff: расхождений %lu\n", g_bad); return 1; }
    printf("refdiff: %lu сверок двух слоёв, расхождений нет\n", g_n);
    return 0;
}
