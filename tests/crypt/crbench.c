/* Замер слоя примитивов (src/lib/scrypto.h): один и тот же текст линкуется со своей криптографией и с прежней
 * wolfSSL (tests/crypt/bench.sh), поэтому «до» и «после» отличаются только реализацией.
 *
 *     crbench [мс на замер]        SC_BENCH_SOFT=1 — без расширений процессора (только своя сборка);
 *                                  SC_BENCH_OFF=0x10 — без названных битов CR_CPU_* (например, без VAES на Zen 3) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "scrypto.h"
#include "scrypto-pki.h"

#ifdef CRBENCH_OWN
void cr_cpu_disable(unsigned mask);
#endif

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static double g_t = 0.2;
static unsigned char buf[16384 + 64] __attribute__((aligned(64)));

/* Лучший из пяти отрезков: соседи по машине только портят время, но не улучшают. Часы спрашиваются раз в
 * пачку: вызов ядра стоит сотни наносекунд, а запись в 64 байта — полсотни. */
#define RUN(best, body) do { \
    best = 0; \
    unsigned long m_ = 1; \
    for (;;) { \
        const double a_ = now(); \
        for (unsigned long i_ = 0; i_ < m_; i_++) { body; } \
        if (now() - a_ > g_t / 100 || m_ > 1u << 24) break; \
        m_ *= 2; \
    } \
    for (int s_ = 0; s_ < 5; s_++) { \
        unsigned long k_ = 0; \
        double a_ = now(), b_; \
        do { for (unsigned long i_ = 0; i_ < m_; i_++) { body; } k_ += m_; b_ = now(); } while (b_ - a_ < g_t / 5); \
        double r_ = (double)k_ / (b_ - a_); \
        if (r_ > best) best = r_; \
    } } while (0)

static size_t pem_der(const char *pem, unsigned char *out) {
    static const char al[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *p = strchr(strstr(pem, "-----BEGIN"), '\n');
    unsigned v = 0, b = 0;
    size_t n = 0;
    for (; *p && *p != '-'; p++) {
        const char *q = strchr(al, *p);
        if (!q) continue;
        v = v << 6 | (unsigned)(q - al);
        b += 6;
        if (b >= 8) { b -= 8; out[n++] = (unsigned char)(v >> b); }
    }
    return n;
}

int main(int argc, char **argv) {
    static const size_t len[] = { 64, 300, 1400, 16384 };
    static const struct { const char *n; enum sc_aead_alg a; } al[] = {
        { "AES-128-GCM", SC_AES128_GCM }, { "AES-256-GCM", SC_AES256_GCM }, { "ChaCha20-Poly1305", SC_CHACHA20_POLY1305 } };
    unsigned char key[64], out[64], tag[16], nonce[12] = { 1 }, aad[13] = { 0 };
    double r;
    if (argc > 1) g_t = atof(argv[1]) / 1000;
#ifdef CRBENCH_OWN
    if (getenv("SC_BENCH_SOFT")) cr_cpu_disable(0x7fffffff);
    else if (getenv("SC_BENCH_OFF")) cr_cpu_disable((unsigned)strtoul(getenv("SC_BENCH_OFF"), NULL, 0));
#endif
    for (int i = 0; i < 64; i++) key[i] = (unsigned char)(i * 7 + 1);
    for (int a = 0; a < 3; a++) {
        struct sc_aead k;
        sc_aead_setkey(&k, al[a].a, key);
        for (int i = 0; i < 4; i++) {
            RUN(r, sc_aead_seal(&k, nonce, aad, 5, buf + 5, len[i], tag));
            printf("%s seal %zu\t%.0f\tМБ/с\n", al[a].n, len[i], r * (double)len[i] / 1e6);
        }
        for (int i = 0; i < 4; i++) {
            /* Каждый проход расшифровывает заново зашифрованное: чистое время open — за вычетом seal. */
            double s;
            RUN(s, sc_aead_seal(&k, nonce, aad, 5, buf + 5, len[i], tag));
            RUN(r, { sc_aead_seal(&k, nonce, aad, 5, buf + 5, len[i], tag); if (sc_aead_open(&k, nonce, aad, 5, buf + 5, len[i], tag)) abort(); });
            printf("%s open %zu\t%.0f\tМБ/с\n", al[a].n, len[i], (double)len[i] / 1e6 / (1 / r - 1 / s));
        }
        sc_aead_free(&k);
        RUN(r, { sc_aead_setkey(&k, al[a].a, key); sc_aead_free(&k); });
        printf("%s setkey\t%.3f\tмкс\n", al[a].n, 1e6 / r);
    }
    for (int i = 0; i < 4; i++) {
        RUN(r, sc_hash(SC_SHA256, buf, len[i], out));
        printf("SHA-256 %zu\t%.0f\tМБ/с\n", len[i], r * (double)len[i] / 1e6);
    }
    RUN(r, sc_hash(SC_SHA384, buf, 1400, out));
    printf("SHA-384 1400\t%.0f\tМБ/с\n", r * 1400 / 1e6);
    RUN(r, sc_hmac(SC_SHA256, key, 32, buf, 32, out));
    printf("HMAC-SHA256 32\t%.3f\tмкс\n", 1e6 / r);
    struct sc_aesctr ctr;
    sc_aesctr_init(&ctr, key, key + 32);
    RUN(r, sc_aesctr_xor(&ctr, buf, buf, 1400));
    printf("AES-256-CTR 1400\t%.0f\tМБ/с\n", r * 1400 / 1e6);
    RUN(r, sc_aes_block(key, 16, 0, buf, buf));
    printf("AES блок с ключом\t%.3f\tмкс\n", 1e6 / r);
    unsigned char pub[32], pt[32] = { 9 };
    RUN(r, sc_x25519(pub, key, pt));
    printf("X25519\t%.2f\tмкс\n", 1e6 / r);
    RUN(r, sc_x25519_base(pub, key));
    printf("X25519 base\t%.2f\tмкс\n", 1e6 / r);
    static unsigned char ek[SC_MLKEM768_EK], dk[SC_MLKEM768_DK], ct[SC_MLKEM768_CT], ss[32];
    RUN(r, sc_mlkem768_keygen(ek, dk, key));
    printf("ML-KEM-768 keygen\t%.2f\tмкс\n", 1e6 / r);
    RUN(r, sc_mlkem768_encaps(ct, ss, ek, key));
    printf("ML-KEM-768 encaps\t%.2f\tмкс\n", 1e6 / r);
    RUN(r, sc_mlkem768_decaps(ss, dk, ct));
    printf("ML-KEM-768 decaps\t%.2f\tмкс\n", 1e6 / r);
    static const unsigned char epk[32] = { 0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a };
    static const unsigned char esig[64] = { 0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3,
        0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b };
    int bad = 0;
    RUN(r, bad |= sc_ed25519_verify(epk, pt, 0, esig));
    printf("Ed25519 verify\t%.2f\tмкс%s\n", 1e6 / r, bad ? " (ОТКАЗ)" : "");
    unsigned char pp[65], sig[SC_P256_SIG_MAX];
    size_t sn;
    RUN(r, sc_p256_public(key, pp));
    printf("P-256 public\t%.2f\tмкс\n", 1e6 / r);
    RUN(r, sc_p256_sign(key, key + 8, sig, &sn));
    printf("P-256 sign\t%.2f\tмкс\n", 1e6 / r);

    /* Цепочка лист P-256 -> промежуточный -> корень и загрузка системного ca-bundle. */
    static unsigned char d1[4096], d2[4096];
    const unsigned char *der[2] = { d1, d2 };
    size_t dn[2] = { pem_der(PEM_LEAF, d1), pem_der(PEM_INTER, d2) };
    struct sc_roots *rt = NULL;
    if (sc_roots_load(&rt, (const unsigned char *)PEM_ROOT, strlen(PEM_ROOT))) { puts("корни стенда не загрузились"); return 1; }
    bad = 0;
    RUN(r, bad |= sc_chain_verify(rt, der, dn, 2, "good.example"));
    printf("цепочка из двух подписей\t%.1f\tмкс%s\n", 1e6 / r, bad ? " (ОТКАЗ)" : "");
    sc_roots_free(rt);
    FILE *f = fopen("/etc/ssl/certs/ca-certificates.crt", "rb");
    if (f) {
        static unsigned char pem[1 << 20];
        size_t n = fread(pem, 1, sizeof pem, f);
        fclose(f);
        double best = 1e9;
        for (int i = 0; i < 5; i++) {
            double a = now();
            if (sc_roots_load(&rt, pem, n)) { puts("ca-bundle не загрузился"); return 1; }
            double b = now();
            sc_roots_free(rt);
            if (b - a < best) best = b - a;
        }
        printf("загрузка ca-bundle (%zu КБ)\t%.0f\tмкс\n", n / 1024, best * 1e6);
    }
    return 0;
}
