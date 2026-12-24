/* Векторы Wycheproof (github.com/C2SP/wycheproof, Apache-2.0) по своей криптографии: крайние и
 * намеренно негодные входы, на которых ломались чужие реализации.
 *
 *     python3 -I tests/crypt/wyche.py КАТАЛОГ_JSON | crwyche       (всё это делает wyche.sh)
 *
 * Итог v обязан сойтись, i — быть отвергнут, a (acceptable) — на усмотрение; для X25519 и ECDH сверяется и
 * сам секрет, а нулевой секрет X25519 слой scrypto отвергает отдельно (tests/scryptomatch.c). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../../src/crypt/cr.h"

static unsigned char *F[8];
static size_t N[8];

static int hexv(int c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1; }
static void unhex(int i, const char *s) {
    free(F[i]);
    const size_t n = *s == '-' ? 0 : strlen(s) / 2;
    F[i] = malloc(n + 1);                                   /* ровно по длине: выход за край увидит ASan */
    for (size_t k = 0; k < n; k++) F[i][k] = (unsigned char)(hexv(s[2 * k]) << 4 | hexv(s[2 * k + 1]));
    N[i] = n;
}
#define EQ(p, i) (!memcmp(p, F[i], N[i]))

static int aead(int kind) {                                 /* key iv aad msg ct tag */
    unsigned char *o = malloc(N[3] + 1), *p = malloc(N[4] + 1), tag[16], sub[32], n2[12] = { 0 };
    const unsigned char *k = F[0], *iv = F[1];
    struct cr_gcm g;
    int ok;
    if (kind == 2) { cr_hchacha20(sub, k, iv); memcpy(n2 + 4, iv + 16, 8); k = sub; iv = n2; }
    if (!kind) {
        cr_gcm_init(&g, k, N[0]);
        cr_gcm_seal(&g, iv, F[2], N[2], F[3], o, N[3], tag);
        ok = !cr_gcm_open(&g, iv, F[2], N[2], F[4], p, N[4], F[5]);
    } else {
        cr_chapoly_seal(k, iv, F[2], N[2], F[3], o, N[3], tag);
        ok = !cr_chapoly_open(k, iv, F[2], N[2], F[4], p, N[4], F[5]);
    }
    if (ok && (!EQ(p, 3) || !EQ(o, 4) || !EQ(tag, 5))) ok = -1;
    if (!ok) for (size_t i = 0; i < N[4]; i++) if (p[i]) ok = -1;
    free(o); free(p);
    return ok;
}

int main(void) {
    static char line[1 << 17];
    static unsigned char ek[1184], dk[2400], ct[1088];
    unsigned long n = 0, bad = 0, acc = 0;
    cr_cpu_disable(getenv("SC_BENCH_SOFT") ? 0x7fffffffu : 0);
    while (fgets(line, sizeof line, stdin)) {
        char *w[12];
        int c = 0;
        for (char *p = strtok(line, " \n"); p && c < 12; p = strtok(NULL, " \n")) w[c++] = p;
        if (c < 4) continue;
        const char *op = w[0], want = *w[c - 2];
        int a = 0, first = 1, ok = -2;
        if (!strcmp(op, "hmac") || !strcmp(op, "ecdh") || !strcmp(op, "pss") || !strcmp(op, "pkcs1")) { a = atoi(w[1]); first = 2; }
        int b = 0;
        if (!strcmp(op, "hkdf") || !strcmp(op, "ecdsa")) { a = atoi(w[1]); b = atoi(w[2]); first = 3; }
        for (int i = first; i < c - 2; i++) unhex(i - first, w[i]);
        unsigned char o[16400], h[64];                         /* HKDF бывает до 255*48 байт */
        if (!strcmp(op, "gcm")) ok = aead(0);
        else if (!strcmp(op, "chapoly")) ok = aead(1);
        else if (!strcmp(op, "xchapoly")) ok = aead(2);
        else if (!strcmp(op, "hmac")) { cr_hmac(a, F[0], N[0], F[1], N[1], o); ok = EQ(o, 2); }
        else if (!strcmp(op, "hkdf")) {
            cr_hmac(a, F[1], N[1], F[0], N[0], h);
            ok = b > 255 * (int)cr_hash_len(a) ? cr_hkdf_expand(a, h, cr_hash_len(a), F[2], N[2], NULL, (size_t)b) == 0
                                               : cr_hkdf_expand(a, h, cr_hash_len(a), F[2], N[2], o, (size_t)b) == 0 && EQ(o, 3);
        } else if (!strcmp(op, "x25519")) { cr_x25519(o, F[0], F[1]); ok = EQ(o, 2) ? 1 : -1; }
        else if (!strcmp(op, "ed25519")) ok = cr_ed25519_verify(F[0], F[1], N[1], F[2]) == 0;
        else if (!strcmp(op, "ecdsa")) { cr_hash(b, F[1], N[1], h); ok = cr_ecdsa_verify(a, F[0], N[0], h, cr_hash_len(b), F[2], N[2]) == 0; }
        else if (!strcmp(op, "ecdh")) { ok = cr_ecdh(a, F[0], F[1], N[1], o) == 0; if (ok && !EQ(o, 2)) ok = -1; }
        else if (!strcmp(op, "pss")) { cr_hash(a, F[2], N[2], h); ok = cr_rsa_verify_pss(F[0], N[0], F[1], N[1], a, h, F[3], N[3]) == 0; }
        else if (!strcmp(op, "pkcs1")) { cr_hash(a, F[2], N[2], h); ok = cr_rsa_verify_pkcs1(F[0], N[0], F[1], N[1], a, h, F[3], N[3]) == 0; }
        else if (!strcmp(op, "kemgen")) { cr_mlkem768_keygen(ek, dk, F[0]); ok = EQ(ek, 1) && EQ(dk, 2); }
        else if (!strcmp(op, "kemseed")) { cr_mlkem768_keygen(ek, dk, F[0]); ok = !cr_mlkem768_decaps(o, dk, F[1]) && EQ(o, 2); }
        else if (!strcmp(op, "kemenc")) { ok = !cr_mlkem768_ek_check(F[1]) && !cr_mlkem768_encaps(ct, o, F[1], F[0]) && EQ(ct, 2) && EQ(o, 3); }
        else if (!strcmp(op, "kemdec")) ok = !cr_mlkem768_decaps(o, F[0], F[1]) && EQ(o, 2);
        else if (!strcmp(op, "mldsa")) ok = cr_mldsa65_verify(F[0], F[1], N[1], F[2]) == 0;
        n++;
        if (want == 'a' && ok >= 0) acc += (unsigned long)ok;
        else if (ok < 0 || ok != (want == 'v')) { bad++; printf("РАСХОЖДЕНИЕ: %s №%s ждали %c, вышло %d\n", op, w[c - 1], want, ok); }
    }
    printf("crwyche: %lu векторов, расхождений %lu (из acceptable принято %lu)\n", n, bad, acc);
    return bad || n < 1000;
}
