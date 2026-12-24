/* Фаззинг разбора сертификатов и PEM (src/crypt/cr_x509.c) под ASan и UBSan.
 *
 *     cc -O1 -g -fsanitize=address,undefined -Isrc/crypt -Itests -o x509fuzz tests/crypt/x509fuzz.c src/crypt/cr_*.c
 *     ./x509fuzz [испытаний] [зерно] [ca-bundle.pem]
 *
 * Свой мутатор вместо libFuzzer: gcc и zig его не несут, а порча здесь осмысленная — кроме битов она правит теги
 * и длины DER на настоящих границах элементов, вырезает, удваивает и переставляет куски, поэтому доходит до глубины,
 * куда случайные байты не попадают. Вход каждого испытания лежит в куче ровно своей длины: чтение за край видно.
 * Правильность ответа — дело x509diff.c, здесь проверяется, что он есть. */
#include <stdio.h>
#include <stdlib.h>
#include "cr_x509.h"
#include "scrypto-pki.h"

static uint64_t g_s = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void) { g_s ^= g_s << 13; g_s ^= g_s >> 7; g_s ^= g_s << 17; return (uint32_t)(g_s >> 16); }

#define MAXSEED 512
static struct { unsigned char *p; size_t n; } g_seed[MAXSEED];
static size_t g_seeds;

/* PEM -> затравки DER. Своя, грубая: проверяемый разбор здесь не при чём. */
static void seeds(const char *pem) {
    static const char al[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    while (g_seeds < MAXSEED && (pem = strstr(pem, "-----BEGIN CERTIFICATE-----"))) {
        pem = strchr(pem, '\n');
        const char *end = strstr(pem, "-----END");
        unsigned char *o = malloc((size_t)(end - pem));
        unsigned v = 0, b = 0;
        size_t n = 0;
        for (; pem < end; pem++) {
            const char *q = strchr(al, *pem);
            if (!q || !*pem) continue;
            v = v << 6 | (unsigned)(q - al);
            if ((b += 6) >= 8) o[n++] = (unsigned char)(v >> (b -= 8));
        }
        g_seed[g_seeds].p = o;
        g_seed[g_seeds++].n = n;
    }
}

/* Границы элементов DER: смещения тегов, рекурсивно по составным и по OCTET STRING. */
static size_t walk(const unsigned char *d, size_t at, size_t end, size_t *off, size_t n, int depth) {
    while (at + 2 <= end && n < 400 && depth < 12) {
        off[n++] = at;
        const unsigned tag = d[at];
        size_t l = d[at + 1], h = 2;
        if (l & 128) {
            const size_t k = l & 127;
            if (k > 3 || at + 2 + k > end) return n;
            l = 0;
            for (size_t i = 0; i < k; i++) l = l << 8 | d[at + 2 + i];
            h += k;
        }
        if (at + h + l > end) return n;
        if ((tag & 0x20) || tag == 4) n = walk(d, at + h, at + h + l, off, n, depth + 1);
        at += h + l;
    }
    return n;
}

static size_t mutate(unsigned char *b, size_t n, size_t cap) {
    size_t off[400];
    const size_t k = walk(b, 0, n, off, 0, 0);
    for (unsigned r = 1 + rnd() % 3; r--;) {
        const size_t at = k && rnd() % 4 ? off[rnd() % k] : n ? rnd() % n : 0;
        if (at >= n) continue;
        switch (rnd() % 9) {
            case 0: b[at] ^= (unsigned char)(1u << (rnd() & 7)); break;
            case 1: b[at] = (unsigned char)rnd(); break;
            case 2: if (at + 1 < n) b[at + 1] = (unsigned char)(b[at + 1] + (int)(rnd() % 5) - 2); break;     /* длина */
            case 3: if (at + 1 < n) { static const unsigned char l[] = { 0, 1, 0x7f, 0x80, 0x81, 0x82, 0x84, 0xff }; b[at + 1] = l[rnd() & 7]; } break;
            case 4: { static const unsigned char t[] = { 1, 2, 3, 4, 5, 6, 0x17, 0x18, 0x30, 0x31, 0x82, 0x87, 0xa0, 0xa3 }; b[at] = t[rnd() % sizeof t]; } break;
            case 5: { size_t m = 1 + rnd() % 24; if (m > n - at) m = n - at; memmove(b + at, b + at + m, n - at - m); n -= m; } break;
            case 6: { size_t m = 1 + rnd() % 64; if (m > n - at) m = n - at; if (n + m > cap) break;
                      memmove(b + at + m, b + at, n - at); n += m; } break;
            case 7: n = at; break;
            case 8: { const size_t s = rnd() % g_seeds, from = rnd() % g_seed[s].n; size_t m = 1 + rnd() % 80;   /* чужой кусок */
                      if (m > g_seed[s].n - from) m = g_seed[s].n - from;
                      if (m > n - at) m = n - at;
                      memcpy(b + at, g_seed[s].p + from, m); } break;
        }
    }
    return n;
}

static size_t to_pem(unsigned char *o, const unsigned char *d, size_t n) {
    static const char al[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t k = (size_t)sprintf((char *)o, "-----BEGIN CERTIFICATE-----\n");
    for (size_t i = 0; i < n; i += 3) {
        const unsigned v = (unsigned)d[i] << 16 | (i + 1 < n ? (unsigned)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
        o[k++] = (unsigned char)al[v >> 18]; o[k++] = (unsigned char)al[v >> 12 & 63];
        o[k++] = i + 1 < n ? (unsigned char)al[v >> 6 & 63] : '='; o[k++] = i + 2 < n ? (unsigned char)al[v & 63] : '=';
        if (i % 48 == 45) o[k++] = '\n';
    }
    return k + (size_t)sprintf((char *)o + k, "\n-----END CERTIFICATE-----\n");
}

int main(int argc, char **argv) {
    const unsigned long rounds = argc > 1 ? strtoul(argv[1], NULL, 0) : 200000;
    if (argc > 2) g_s ^= strtoull(argv[2], NULL, 0) * 0x2545f4914f6cdd1dull;
    static const char *const pki[] = { PEM_ROOT, PEM_INTER, PEM_LEAF, PEM_RSALEAF, PEM_P384, PEM_FAKECA, PEM_FAKELEAF, PEM_EXPIRED, PEM_OTHER };
    for (size_t i = 0; i < sizeof pki / sizeof pki[0]; i++) seeds(pki[i]);
    if (argc > 3) {
        static char t[1 << 20];
        FILE *f = fopen(argv[3], "rb");
        if (f) { t[fread(t, 1, sizeof t - 1, f)] = 0; fclose(f); seeds(t); }
    }
    static unsigned char pem[1 << 18], work[1 << 14];
    unsigned long parsed = 0, rooted = 0;
    uint32_t sum = 0x811c9dc5;                  /* след всех ответов: одинаков на всех архитектурах при одном зерне */
#define MARK(v) (sum = (sum ^ (uint8_t)(v)) * 16777619u)
    for (unsigned long k = 0; k < rounds; k++) {
        const unsigned char *d[4];
        size_t dn[4];
        const size_t cnt = 1 + rnd() % 3;
        for (size_t i = 0; i < cnt; i++) {
            const size_t s = rnd() % g_seeds;
            size_t n = g_seed[s].n;
            if (n > sizeof work / 2) n = sizeof work / 2;
            memcpy(work, g_seed[s].p, n);
            if (rnd() % 5) n = mutate(work, n, sizeof work);
            unsigned char *h = malloc(n ? n : 1);
            memcpy(h, work, n);
            d[i] = h; dn[i] = n;
        }
        struct cr_cert c;
        struct cr_key key;
        if (!cr_x509_parse(&c, d[0], dn[0])) {
            parsed++;
            MARK(c.ku); MARK(c.ku >> 8); MARK(c.ca | c.bad_critical << 1 | c.eku_server << 2); MARK(c.pathlen); MARK(c.key.type);
            for (int i = 0; i < 64; i += 8) { MARK(c.from >> i); MARK(c.to >> i); }
        }
        if (!cr_x509_key(&key, d[0], dn[0])) {
            unsigned char dg[64] = { 1 };
            if (!cr_key_verify(&key, (int)(rnd() % 5), 1 + (int)(rnd() % 3), dg, d[cnt - 1], dn[cnt - 1])) { puts("x509fuzz: подпись сошлась на мусоре"); return 1; }
        }
        size_t pn = 0;
        for (size_t i = 0; i < cnt; i++) pn += to_pem(pem + pn, d[i], dn[i]);
        if (rnd() % 3 == 0) for (int i = 0; i < 3; i++) pem[rnd() % pn] = (unsigned char)rnd();
        if (rnd() % 5 == 0) pn = rnd() % pn;
        unsigned char *hp = malloc(pn ? pn : 1);
        memcpy(hp, pem, pn);
        struct cr_roots *r = cr_roots_pem(hp, pn);
        if (r) {
            rooted++;
            const char *host = rnd() & 1 ? "good.example" : "192.0.2.7";
            MARK(cr_x509_verify(r, d, dn, cnt, host, 1790000000 + (int64_t)(rnd() % 100000000)));
            cr_roots_free(r);
        }
        free(hp);
        for (size_t i = 0; i < cnt; i++) free((void *)(uintptr_t)d[i]);
    }
    printf("x509fuzz: %lu испытаний, разобралось %lu, загружено хранилищ %lu, след %08x — память цела\n", rounds, parsed, rooted, (unsigned)sum);
    for (size_t i = 0; i < g_seeds; i++) free(g_seed[i].p);
    return 0;
}
