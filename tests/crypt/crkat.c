/* Своя криптография на ЛЮБОЙ архитектуре поставки: без OpenSSL, одним статическим бинарником (под qemu-user
 * или на самом роутере).
 *
 * Входы порождает один и тот же счётчик, выходы сворачиваются в SHA-256 на примитив и сверяются с итогами,
 * записанными здесь. Итоги сняты на x86_64 той же сборкой, которую crdiff.c сверил с OpenSSL, — поэтому
 * совпадение означает «та же функция», а расхождение указывает примитив. Сам SHA-256 проверен вектором FIPS.
 *
 *     crkat            сверка (код возврата 1 — расхождение)
 *     crkat print [k]  напечатать итоги; k — другой набор входов (так две сборки сравнивают между собой) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/crypt/cr.h"

static uint64_t g_s;
static struct cr_hash g_h;
static uint32_t rnd(void) {                                 /* splitmix64: одинаков на любом порядке байт */
    uint64_t z = g_s += 0x9e3779b97f4a7c15ull;
    z = (z ^ z >> 30) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ z >> 27) * 0x94d049bb133111ebull;
    return (uint32_t)((z ^ z >> 31) >> 16);
}
static void fill(void *p, size_t n) {
    unsigned char *b = p;
    const unsigned m = rnd() % 16;
    for (size_t i = 0; i < n; i++) b[i] = m == 0 ? 0 : m == 1 ? 0xff : (unsigned char)(rnd() >> 7);
}
static void out(const void *p, size_t n) { cr_hash_update(&g_h, p, n); }
static void out1(int v) { unsigned char b = (unsigned char)v; out(&b, 1); }
static int g_bad;                                           /* верная подпись отвергнута — итог тут ни при чём */
static void yes(int v) { out1(v); if (!v) { puts("crkat: верная подпись отвергнута"); g_bad = 1; } }

static unsigned char A[4200], B[4200];

static void k_hash(void) {
    for (int i = 0; i < 60; i++) for (int alg = 1; alg <= 6; alg++) {
        unsigned char d[64], key[150];
        const size_t n = rnd() % 1200, o = rnd() % 8, c = n ? rnd() % n : 0, kn = rnd() % sizeof key;
        struct cr_hash h;
        fill(A, n + o); fill(key, kn);
        cr_hash_init(&h, alg);
        cr_hash_update(&h, A + o, c);
        cr_hash_update(&h, A + o + c, n - c);
        cr_hash_final(&h, d);
        out(d, cr_hash_len(alg));
        cr_hmac(alg, key, kn, A + o, n, d);
        out(d, cr_hash_len(alg));
        unsigned char ok[200];
        cr_hkdf_expand(alg, key, kn, A, n % 100, ok, 1 + n % 200);
        out(ok, 1 + n % 200);
    }
}
static void k_keccak(void) {
    for (int i = 0; i < 60; i++) {
        unsigned char o[400];
        const size_t n = rnd() % 700, c = n ? rnd() % n : 0, on = rnd() % sizeof o;
        struct cr_keccak k;
        fill(A, n);
        cr_keccak_init(&k, CR_SHAKE128_RATE);
        cr_keccak_absorb(&k, A, c); cr_keccak_absorb(&k, A + c, n - c);
        cr_keccak_pad(&k, 0x1f);
        cr_keccak_squeeze(&k, o, on / 3); cr_keccak_squeeze(&k, o + on / 3, on - on / 3);
        out(o, on);
        cr_shake256(o, on, A, c, A + c, n - c); out(o, on);
        cr_sha3(CR_SHA3_256_RATE, o, 32, A, n, NULL, 0); out(o, 32);
        cr_sha3(CR_SHA3_512_RATE, o, 64, A, n, NULL, 0); out(o, 64);
    }
}
static void k_aead(int alg) {
    for (int i = 0; i < 120; i++) {
        unsigned char key[32], iv[12], aad[80], tag[16];
        const size_t n = rnd() % (i % 4 ? 300 : 4000), an = rnd() % sizeof aad, o = rnd() % 17, q = rnd() % 17;
        fill(key, 32); fill(iv, 12); fill(aad, an); fill(A, n + o);
        struct cr_gcm g;
        if (alg < 2) { cr_gcm_init(&g, key, alg ? 32 : 16); cr_gcm_seal(&g, iv, aad, an, A + o, B + q, n, tag); }
        else cr_chapoly_seal(key, iv, aad, an, A + o, B + q, n, tag);
        out(B + q, n); out(tag, 16);
        int rc = alg < 2 ? cr_gcm_open(&g, iv, aad, an, B + q, B + q, n, tag) : cr_chapoly_open(key, iv, aad, an, B + q, B + q, n, tag);
        out1(rc == 0 && !memcmp(A + o, B + q, n));
        tag[rnd() % 16] ^= 1;
        rc = alg < 2 ? cr_gcm_open(&g, iv, aad, an, A + o, B + q, n, tag) : cr_chapoly_open(key, iv, aad, an, A + o, B + q, n, tag);
        unsigned left = 0;
        for (size_t j = 0; j < n; j++) left |= B[q + j];
        out1(rc != 0 && !left);
    }
}
static void k_gcm128(void) { k_aead(0); }
static void k_gcm256(void) { k_aead(1); }
static void k_chapoly(void) { k_aead(2); }
static void k_stream(void) {
    for (int i = 0; i < 60; i++) {
        unsigned char key[32], iv[16], x[32];
        struct cr_aes k;
        fill(key, 32); fill(iv, 16);
        cr_aes_init(&k, key, i & 1 ? 16 : 32);
        cr_aes_enc(&k, iv, x); out(x, 16);
        cr_aes_dec(key, i & 1 ? 16 : 32, iv, x); out(x, 16);
        const size_t b = rnd() % 40;
        fill(A, 16 * b + 40);
        cr_aes_ctr32(&k, iv, A, B + 1, b);
        out(B + 1, 16 * b); out(iv, 16);
        cr_hchacha20(x, key, iv); out(x, 32);
        const uint32_t ctr = rnd();                         /* порядок вычисления аргументов вызова не определён */
        const size_t tail = rnd() % 30;
        cr_chacha20(key, ctr, iv, A + 3, B + 2, 16 * b + tail);
        out(B + 2, 16 * b);
    }
}
static void k_25519(void) {
    unsigned char k[32], p[32], o[32];
    fill(k, 32); fill(p, 32);
    for (int i = 0; i < 40; i++) {
        cr_x25519(o, k, p); out(o, 32);
        if (i % 5 == 0) { fill(k, 32); fill(p, 32); } else { memcpy(p, k, 32); memcpy(k, o, 32); }
    }
    cr_x25519_base(o, k); out(o, 32);
}
static void k_ed25519(void) {
    /* RFC 8032, 7.1: векторы 2 и 3; затем порча каждого пятнадцатого бита. */
    static const unsigned char pk[2][32] = {
        { 0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc, 0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c },
        { 0xfc, 0x51, 0xcd, 0x8e, 0x62, 0x18, 0xa1, 0xa3, 0x8d, 0xa4, 0x7e, 0xd0, 0x02, 0x30, 0xf0, 0x58, 0x08, 0x16, 0xed, 0x13, 0xba, 0x33, 0x03, 0xac, 0x5d, 0xeb, 0x91, 0x15, 0x48, 0x90, 0x80, 0x25 } };
    static const unsigned char sig[2][64] = {
        { 0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40, 0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
          0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c, 0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee, 0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00 },
        { 0x62, 0x91, 0xd6, 0x57, 0xde, 0xec, 0x24, 0x02, 0x48, 0x27, 0xe6, 0x9c, 0x3a, 0xbe, 0x01, 0xa3, 0x0c, 0xe5, 0x48, 0xa2, 0x84, 0x74, 0x3a, 0x44, 0x5e, 0x36, 0x80, 0xd7, 0xdb, 0x5a, 0xc3, 0xac,
          0x18, 0xff, 0x9b, 0x53, 0x8d, 0x16, 0xf2, 0x90, 0xae, 0x67, 0xf7, 0x60, 0x98, 0x4d, 0xc6, 0x59, 0x4a, 0x7c, 0x15, 0xe9, 0x71, 0x6e, 0xd2, 0x8d, 0xc0, 0x27, 0xbe, 0xce, 0xea, 0x1e, 0xc4, 0x0a } };
    static const unsigned char msg[2] = { 0xaf, 0x82 }, m1 = 0x72;
    yes(cr_ed25519_verify(pk[0], &m1, 1, sig[0]) == 0);
    yes(cr_ed25519_verify(pk[1], msg, 2, sig[1]) == 0);
    for (unsigned b = 0; b < 768; b += 15) {
        unsigned char s[64], p[32];
        memcpy(s, sig[1], 64); memcpy(p, pk[1], 32);
        if (b < 512) s[b / 8] ^= (unsigned char)(1u << (b & 7)); else p[(b - 512) / 8] ^= (unsigned char)(1u << (b & 7));
        out1(cr_ed25519_verify(p, msg, 2, s) != 0);
    }
}
static void k_ec(void) {
    for (int i = 0; i < 12; i++) {
        const int c = i & 1 ? CR_P384 : CR_P256;
        const size_t sz = cr_ec_size(c);
        unsigned char a[48], b[48], pa[97], pb[97], x[48], y[48], h[48], r[32], s[32], der[80];
        fill(a, sz); fill(b, sz); fill(h, 48);
        a[0] = (unsigned char)(a[0] & 0x7f) | 1; b[0] = (unsigned char)(b[0] & 0x7f) | 1;
        out1(cr_ec_public(c, a, pa)); out1(cr_ec_public(c, b, pb));
        out(pa, 1 + 2 * sz); out(pb, 1 + 2 * sz);
        out1(cr_ecdh(c, a, pb, 1 + 2 * sz, x)); out1(cr_ecdh(c, b, pa, 1 + 2 * sz, y));
        out1(memcmp(x, y, sz) == 0); out(x, sz);
        if (c != CR_P256) continue;
        out1(cr_p256_sign(a, h, r, s)); out(r, 32); out(s, 32);
        const size_t n = cr_ecdsa_der(r, s, 32, der);
        out1(cr_ecdsa_verify(c, pa, 65, h, 32, der, n) == 0);
        der[rnd() % n] ^= (unsigned char)(1u << (rnd() & 7));
        out1(cr_ecdsa_verify(c, pa, 65, h, 32, der, n) != 0);
    }
}
#include "crkat_sig.inc"
static void k_sig(void) {
    unsigned char h[64];
    for (unsigned i = 0; i < sizeof g_rsa / sizeof g_rsa[0]; i++) {
        unsigned char s[512];
        memcpy(s, g_rsa[i].sig, g_rsa[i].n);
        cr_hash(g_rsa[i].alg, "steer", 5, h);
        for (int bad = 0; bad < 2; bad++) {
            if (bad) s[rnd() % g_rsa[i].n] ^= 4;
            const int rc = (g_rsa[i].pss ? cr_rsa_verify_pss : cr_rsa_verify_pkcs1)(g_rsa[i].mod, g_rsa[i].n, g_rsa[i].e, sizeof g_rsa[i].e, g_rsa[i].alg, h, s, g_rsa[i].n);
            if (bad) out1(rc == 0); else yes(rc == 0);
        }
    }
    cr_hash(CR_SHA384, "steer", 5, h);
    yes(cr_ecdsa_verify(CR_P384, g_p384_pub, 97, h, 48, g_p384_sig, sizeof g_p384_sig) == 0);
    out1(cr_ecdsa_verify(CR_P384, g_p384_pub, 97, h, 32, g_p384_sig, sizeof g_p384_sig) == 0);
}
static void k_mlkem(void) {
    static unsigned char ek[1184], dk[2400], ct[1088];
    for (int i = 0; i < 8; i++) {
        unsigned char seed[64], m[32], s[32];
        fill(seed, 64); fill(m, 32);
        cr_mlkem768_keygen(ek, dk, seed);
        out(ek, sizeof ek); out(dk, sizeof dk);
        out1(cr_mlkem768_ek_check(ek)); out1(cr_mlkem768_encaps(ct, s, ek, m));
        out(ct, sizeof ct); out(s, 32);
        out1(cr_mlkem768_decaps(s, dk, ct)); out(s, 32);
        ct[rnd() % sizeof ct] ^= 1;
        out1(cr_mlkem768_decaps(s, dk, ct)); out(s, 32);
        dk[2336 + rnd() % 32] ^= 1;
        out1(cr_mlkem768_decaps(s, dk, ct));
    }
}
static void k_mldsa(void) {
    static unsigned char s[3309];
    memcpy(s, g_mldsa_sig, sizeof s);
    yes(cr_mldsa65_verify(g_mldsa_pk, (const unsigned char *)"steer", 5, s) == 0);
    for (int i = 0; i < 12; i++) {
        const size_t at = i & 1 ? rnd() % sizeof s : sizeof s - 1 - rnd() % 61;
        s[at] ^= 2;
        out1(cr_mldsa65_verify(g_mldsa_pk, (const unsigned char *)"steer", 5, s) == 0);
        s[at] ^= 2;
    }
}

#include "crkat_want.inc"

int main(int argc, char **argv) {
    static const struct { const char *name; void (*f)(void); } t[] = {
        { "hash", k_hash }, { "keccak", k_keccak }, { "aes128gcm", k_gcm128 }, { "aes256gcm", k_gcm256 }, { "chapoly", k_chapoly },
        { "stream", k_stream }, { "x25519", k_25519 }, { "ed25519", k_ed25519 }, { "ec", k_ec }, { "sig", k_sig }, { "mlkem", k_mlkem }, { "mldsa", k_mldsa } };
    static const unsigned char abc[8] = { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea };
    const int print = argc > 1 && !strcmp(argv[1], "print");
    const uint64_t set = argc > 2 ? strtoull(argv[2], NULL, 0) << 20 : 0;
    int bad = 0;
    const unsigned have = cr_cpu() & 0x7fffffffu;
    unsigned char d[32];
    for (int soft = 0; soft < 2; soft++) {
        cr_cpu_disable(soft ? 0x7fffffffu : 0);
        cr_hash(CR_SHA256, "abc", 3, d);
        if (memcmp(d, abc, 8)) { puts("crkat: SHA-256(abc) неверен"); return 1; }
        for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
            char hex[33];
            g_s = 0x5733a5ull + i + set;
            cr_hash_init(&g_h, CR_SHA256);
            t[i].f();
            cr_hash_final(&g_h, d);
            for (int j = 0; j < 16; j++) snprintf(hex + 2 * j, 3, "%02x", d[j]);
            if (print) { if (!soft) printf("    \"%s\", /* %s */\n", hex, t[i].name); }
            else if (strcmp(hex, crkat_want[i])) { printf("crkat: %s%s — РАСХОЖДЕНИЕ (%s)\n", t[i].name, soft ? " (без расширений)" : "", hex); bad = 1; }
        }
    }
    if (!print && !bad) printf("crkat: %zu примитивов, оба пути (расширения %x) — всё сошлось\n", sizeof t / sizeof t[0], have);
    return bad | g_bad;
}
