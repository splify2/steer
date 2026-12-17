/* Сквозной канал удалённого доступа (src/proto/xsteer/xsrnoise.c): вектор, общий с эталоном на
 * Python (tests/xsrnoise-vector.py) и PWA (luci-app-steer ui/tests/remote-noise.test.ts), обе стороны
 * рукопожатия, отказ при чужом ключе и коде привязки, отказ при повторе и подмене кадра. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include "xsrnoise.h"

int xc_random(unsigned char *out, size_t n) { return getrandom(out, n, 0) == (ssize_t)n ? 0 : -1; }
/* Обёртки X25519 из reality.c (их отдаёт net1 плагину xsteer) — здесь прямо над слоем scrypto. */
int xc_x25519_public(const unsigned char priv[32], unsigned char pub[32]) { return sc_x25519_base(pub, priv) == 0 ? 0 : -1; }
int x25519_shared_ext(const unsigned char priv[32], const unsigned char peer[32], unsigned char out[32]) {
    return sc_x25519(out, priv, peer) == 0 ? 0 : -1;
}

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "xsrnoisematch: %s\n", m); fails++; } } while (0)

static size_t unhex(const char *h, uint8_t *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) sscanf(h + 2 * i, "%2hhx", &out[i]);
    return n;
}

static const char *M1[2] = {
    "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67bbeb0a72d563032cfea88c29124d800573170e017427ffe61bf11ab3ee7705d43f68f18655b8c6b2a8e499016c70156d5e7407e86fd81b8e5420ef2e77bca90194e9d574698f673f2f6fac320b77f",
    "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67beb11f0c288520c9c44414bbf6eb0bd7b81e3d2a1935e83cac135b7eacb9c4fa36f6a6c9e666b47249cc4125664db29ab3323501d5b0fec032a51674af0186e994ff7f44faeb166568be0186501de",
};
static const char *M2[2] = {
    "244fe3b963e899dd295baffce248d3530f3a9a7479ba063002680ebfe7adad49ce5ee14a9ef6dda1f8d9c7ce21d741243c01aa778e62f8",
    "244fe3b963e899dd295baffce248d3530f3a9a7479ba063002680ebfe7adad494aa09dc0fd08b2186fa5c505235a65a2bab13853e2887e",
};
static const char *T1[2] = { "71ce2a427adf08d69d814e9def848a2f21df8cc1c184e2", "0e2d1dc69b1e09ac391c9a99d7f7e47ebd9f0d624cc848" };
static const char *T2[2] = { "a708c73cbeebf452879d6aec4ef13895e7f3062e1103fb03", "85264ad37a53076f2bc9d8f3eac76f78ec5ff7068d06b061" };
static const char *SAS[2] = { "445866", "575903" };

static void fill(uint8_t *b, int from) { for (int i = 0; i < 32; i++) b[i] = (uint8_t)(from + i); }

static void vector(int mode) {
    uint8_t si[32], ei[32], sr[32], er[32], psk[32], rs[32], prologue[30];
    fill(si, 1); fill(ei, 33); fill(sr, 65); fill(er, 97); fill(psk, 129);
    memcpy(prologue, "steer-remote/1", 14);
    for (int i = 0; i < 16; i++) prologue[14 + i] = (uint8_t)(200 + i);
    sc_x25519_base(rs, sr);
    struct rn_hs i, r;
    struct rn_session is, rsess;
    uint8_t m1[256], m2[256], p[256], want[256], t[64];
    size_t n1, n2, pn;
    const char *p1 = "{\"v\":1,\"ts\":1}", *p2 = "{\"v\":1}";
    CHECK(!rn_init(&i, mode, 1, si, rs, psk, prologue, sizeof prologue), "init инициатора");
    CHECK(!rn_write1(&i, ei, (const uint8_t *)p1, strlen(p1), m1, sizeof m1, &n1), "первое сообщение");
    CHECK(n1 == unhex(M1[mode], want) && !memcmp(m1, want, n1), "первое сообщение не совпало с эталоном");
    CHECK(!rn_init(&r, mode, 0, sr, NULL, psk, prologue, sizeof prologue), "init ответчика");
    CHECK(!rn_read1(&r, m1, n1, p, sizeof p, &pn) && pn == strlen(p1) && !memcmp(p, p1, pn), "разбор первого");
    uint8_t spub[32];
    sc_x25519_base(spub, si);
    CHECK(!memcmp(r.rs, spub, 32), "ключ устройства не извлечён");
    char sas_i[7], sas_r[7];
    rn_sas(i.h, sas_i);
    rn_sas(r.h, sas_r);
    CHECK(!strcmp(sas_i, SAS[mode]) && !strcmp(sas_r, SAS[mode]), "код сверки");
    CHECK(!rn_write2(&r, er, (const uint8_t *)p2, strlen(p2), m2, sizeof m2, &n2, &rsess), "второе сообщение");
    CHECK(n2 == unhex(M2[mode], want) && !memcmp(m2, want, n2), "второе сообщение не совпало с эталоном");
    CHECK(!rn_read2(&i, m2, n2, p, sizeof p, &pn, &is) && pn == strlen(p2) && !memcmp(p, p2, pn), "разбор второго");
    CHECK(!rn_seal(&is, (const uint8_t *)"request", 7, t) && !memcmp(t, want, unhex(T1[mode], want)), "транспорт к роутеру");
    uint8_t copy[64];
    memcpy(copy, t, 23);
    CHECK(!rn_open(&rsess, t, 23, p) && !memcmp(p, "request", 7), "расшифровка роутером");
    CHECK(!rn_seal(&rsess, (const uint8_t *)"response", 8, t) && !memcmp(t, want, unhex(T2[mode], want)), "транспорт к устройству");
    CHECK(rn_open(&rsess, copy, 23, p), "повтор кадра принят");
    rn_session_free(&is);
    rn_session_free(&rsess);
    rn_hs_wipe(&i);
    rn_hs_wipe(&r);
}

/* Обычный ход со случайными ключами, затем отказы. */
static void live(void) {
    uint8_t si[32], sr[32], rs[32], psk[32], bad[32], ch[16] = {1, 2, 3};
    xc_random(si, 32); xc_random(sr, 32); xc_random(psk, 32); xc_random(bad, 32);
    sc_x25519_base(rs, sr);
    struct rn_hs i, r;
    struct rn_session is, rss;
    uint8_t m1[512], m2[512], p[512], t[512];
    size_t n1, n2, pn;
    for (int mode = 0; mode < 2; mode++) {
        rn_init(&i, mode, 1, si, rs, psk, ch, sizeof ch);
        CHECK(!rn_write1(&i, NULL, (const uint8_t *)"hi", 2, m1, sizeof m1, &n1), "write1");
        /* Чужой ключ роутера или неверный код привязки — отказ. */
        rn_init(&r, mode, 0, bad, NULL, psk, ch, sizeof ch);
        CHECK(rn_read1(&r, m1, n1, p, sizeof p, &pn), "принят чужой статический ключ");
        if (mode == RN_IKPSK1) {
            rn_init(&r, mode, 0, sr, NULL, bad, ch, sizeof ch);
            CHECK(rn_read1(&r, m1, n1, p, sizeof p, &pn), "принят неверный код привязки");
        }
        uint8_t other[16] = {9};
        rn_init(&r, mode, 0, sr, NULL, psk, other, sizeof other);
        CHECK(rn_read1(&r, m1, n1, p, sizeof p, &pn), "принят чужой канал (пролог)");
        m1[n1 - 1] ^= 1;
        rn_init(&r, mode, 0, sr, NULL, psk, ch, sizeof ch);
        CHECK(rn_read1(&r, m1, n1, p, sizeof p, &pn), "принята подмена первого сообщения");
        m1[n1 - 1] ^= 1;
        rn_init(&r, mode, 0, sr, NULL, psk, ch, sizeof ch);
        CHECK(!rn_read1(&r, m1, n1, p, sizeof p, &pn), "read1");
        CHECK(!rn_write2(&r, NULL, NULL, 0, m2, sizeof m2, &n2, &rss), "write2");
        CHECK(!rn_read2(&i, m2, n2, p, sizeof p, &pn, &is) && pn == 0, "read2");
        for (int k = 0; k < 3; k++) {
            CHECK(!rn_seal(&rss, (const uint8_t *)"abc", 3, t) && !rn_open(&is, t, 19, p) && !memcmp(p, "abc", 3), "ответ");
        }
        CHECK(!rn_seal(&is, (const uint8_t *)"x", 1, t), "seal");
        t[0] ^= 1;
        CHECK(rn_open(&rss, t, 17, p), "принята подмена");
        t[0] ^= 1;
        CHECK(rn_open(&rss, t, 17, p), "после подмены поток должен быть закрыт");
        rn_session_free(&is);
        rn_session_free(&rss);
    }
}

int main(void) {
    vector(RN_IK);
    vector(RN_IKPSK1);
    live();
    if (fails) return 1;
    puts("xsrnoisematch: ок");
    return 0;
}
