/* ML-DSA-65: проверка подписи с пустым контекстом (FIPS 204). Входы открытые, постоянное время не нужно.
 *
 * Матрица A порождается по клетке, вектор w считается по строке: стек — девять многочленов, а не сорок. */
#include "cr.h"

#define Q 8380417
#define N 256
#define DK 6
#define DL 5
#define TAU 49
#define OMEGA 55
#define GAMMA1 (1 << 19)
#define GAMMA2 ((Q - 1) / 32)
#define BETA 196
#define CT 48                                               /* длина c~ */

typedef struct { int32_t c[N]; } poly;

static const int32_t ZETA[N] = {                            /* 1753^bitrev8(i) * 2^32 mod q */
    -4186625, 25847, -2608894, -518909, 237124, -777960, -876248, 466468, 1826347, 2353451, -359251, -2091905,
    3119733, -2884855, 3111497, 2680103, 2725464, 1024112, -1079900, 3585928, -549488, -1119584, 2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497, 280005, 2706023, 95776, 3077325, 3530437,
    -1661693, -3592148, -2537516, 3915439, -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299,
    -1699267, -1643818, 3505694, -3821735, 3507263, -2140649, -1600420, 3699596, 811944, 531354, 954230, 3881043,
    3900724, -2556880, 2071892, -2797779, -3930395, -1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221,
    -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922, 3412210, -983419, 2147896, 2715295,
    -2967645, -3693493, -411027, -2477047, -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430,
    -3343383, 264944, 508951, 3097992, 44288, -1100098, 904516, 3958618, -3724342, -8578, 1653064, -3249728,
    2389356, -210977, 759969, -1316856, 189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330,
    1285669, -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961, 2091667, 3407706, 2316500, 3817976,
    -3342478, 2244091, -2446433, -3562462, 266997, 2434439, -1235728, 3513181, -3520352, -3759364, -1197226, -3193378,
    900702, 1859098, 909542, 819034, 495491, -1613174, -43260, -522500, -655327, -3122442, 2031748, 3207046,
    -3556995, -525098, -768622, -3595838, 342297, 286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044,
    2842341, 2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974, -3767016, 1250494, 2635921, -3548272,
    -2994039, 1869119, 1903435, -1050970, -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115, -1962642,
    -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031, -542412, -2831860, -1671176, -1846953,
    -2584293, -3724270, 594136, -3776993, -2013608, 2432395, 2454455, -164721, 1957272, 3369112, 185531, -1207385,
    -3183426, 162844, 1616392, 3014001, 810149, 1652634, -3694233, -1799107, -3038916, 3523897, 3866901, 269760,
    2213111, -975884, 1717735, 472078, -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893,
    -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687, -554416, 3919660, -48306, -1362209,
    3937738, 1400424, -846154, 1976782,
};

CR_INLINE int32_t mred(int64_t a) {                         /* a*2^-32 mod q, |ответ| < q */
    const int32_t t = (int32_t)((uint32_t)a * 58728449u);
    return (int32_t)((a - (int64_t)t * Q) >> 32);
}
CR_INLINE int32_t canon(int32_t a) {                        /* любое -> [0, q) */
    a -= ((a + (1 << 22)) >> 23) * Q;
    return a + ((a >> 31) & Q);
}
CR_SMALL static void ntt(poly *p) {
    int32_t *r = p->c;
    unsigned k = 1;
    for (unsigned len = 128; len; len >>= 1)
        for (unsigned s = 0; s < N; s += 2 * len) {
            const int32_t z = ZETA[k++];
            for (unsigned j = s; j < s + len; j++) {
                const int32_t t = mred((int64_t)z * r[j + len]);
                r[j + len] = r[j] - t;
                r[j] += t;
            }
        }
}
CR_SMALL static void intt(poly *p) {                        /* с множителем 2^32 */
    int32_t *r = p->c;
    unsigned k = 255;
    for (unsigned len = 1; len < N; len <<= 1)
        for (unsigned s = 0; s < N; s += 2 * len) {
            const int32_t z = -ZETA[k--];
            for (unsigned j = s; j < s + len; j++) {
                const int32_t t = r[j];
                r[j] = t + r[j + len];
                r[j + len] = mred((int64_t)z * (t - r[j + len]));
            }
        }
    for (unsigned j = 0; j < N; j++) r[j] = mred((int64_t)r[j] * 41978);    /* 2^64/256 mod q */
}
CR_SMALL static void sample(poly *p, const unsigned char rho[32], unsigned s, unsigned r) {
    struct cr_keccak k;
    unsigned char b[CR_SHAKE128_RATE];
    const unsigned char at[2] = { (unsigned char)s, (unsigned char)r };
    cr_keccak_init(&k, CR_SHAKE128_RATE);
    cr_keccak_absorb(&k, rho, 32);
    cr_keccak_absorb(&k, at, 2);
    cr_keccak_pad(&k, 0x1f);
    for (unsigned n = 0; n < N;) {
        cr_keccak_squeeze(&k, b, sizeof b);
        for (unsigned i = 0; i < sizeof b && n < N; i += 3) {
            const int32_t v = b[i] | b[i + 1] << 8 | (b[i + 2] & 127) << 16;
            if (v < Q) p->c[n++] = v;
        }
    }
}
/* Многочлен вызова: TAU ненулевых коэффициентов +-1. */
CR_SMALL static void ball(poly *p, const unsigned char seed[CT]) {
    struct cr_keccak k;
    unsigned char s[8], j;
    cr_keccak_init(&k, CR_SHAKE256_RATE);
    cr_keccak_absorb(&k, seed, CT);
    cr_keccak_pad(&k, 0x1f);
    cr_keccak_squeeze(&k, s, 8);
    uint64_t sign = cr_ld64(s);
    memset(p, 0, sizeof *p);
    for (unsigned i = N - TAU; i < N; i++, sign >>= 1) {
        do cr_keccak_squeeze(&k, &j, 1); while (j > i);
        p->c[i] = p->c[j];
        p->c[j] = 1 - 2 * (int32_t)(sign & 1);
    }
}

CR_SMALL int cr_mldsa65_verify(const unsigned char pk[1952], const unsigned char *msg, size_t n, const unsigned char sig[3309]) {
    struct { poly z[DL], c, w, t; struct cr_keccak k; unsigned char mu[64], w1[128], out[CT]; } s;
    const unsigned char *zb = sig + CT, *h = zb + 640 * DL;
    unsigned at = 0;
    /* Подсказки: позиции по возрастанию, счётчики не убывают, хвост нулевой — иначе у подписи две записи. */
    for (unsigned i = 0; i < DK; i++) {
        if (h[OMEGA + i] < at || h[OMEGA + i] > OMEGA) return -1;
        for (unsigned j = at; j < h[OMEGA + i]; j++) if (j > at && h[j] <= h[j - 1]) return -1;
        at = h[OMEGA + i];
    }
    for (; at < OMEGA; at++) if (h[at]) return -1;
    for (unsigned i = 0; i < DL; i++) {
        for (unsigned j = 0; j < N; j += 2, zb += 5) {
            const int32_t a = zb[0] | zb[1] << 8 | (zb[2] & 15) << 16, b = zb[2] >> 4 | zb[3] << 4 | zb[4] << 12;
            s.z[i].c[j] = GAMMA1 - a;
            s.z[i].c[j + 1] = GAMMA1 - b;
        }
        for (unsigned j = 0; j < N; j++)
            if (s.z[i].c[j] >= GAMMA1 - BETA || s.z[i].c[j] <= -(GAMMA1 - BETA)) return -1;
        ntt(&s.z[i]);
    }
    /* mu = H(H(pk) || 0 || 0 || msg): режим «чистый», контекст пуст. */
    static const unsigned char ctx[2];
    cr_shake256(s.mu, 64, pk, 1952, NULL, 0);
    cr_keccak_init(&s.k, CR_SHAKE256_RATE);
    cr_keccak_absorb(&s.k, s.mu, 64);
    cr_keccak_absorb(&s.k, ctx, 2);
    cr_keccak_absorb(&s.k, msg, n);
    cr_keccak_pad(&s.k, 0x1f);
    cr_keccak_squeeze(&s.k, s.mu, 64);
    cr_keccak_init(&s.k, CR_SHAKE256_RATE);
    cr_keccak_absorb(&s.k, s.mu, 64);
    ball(&s.c, sig);
    ntt(&s.c);
    at = 0;
    for (unsigned r = 0; r < DK; r++) {
        const unsigned char *t1 = pk + 32 + 320 * r;
        for (unsigned j = 0; j < N; j += 4, t1 += 5) {
            const uint64_t v = cr_ld32(t1) | (uint64_t)t1[4] << 32;
            for (unsigned l = 0; l < 4; l++) s.w.c[j + l] = (int32_t)(v >> (10 * l) & 1023) << 13;
        }
        ntt(&s.w);
        for (unsigned j = 0; j < N; j++) s.w.c[j] = -mred((int64_t)s.w.c[j] * s.c.c[j]);
        for (unsigned l = 0; l < DL; l++) {
            sample(&s.t, pk, l, r);
            for (unsigned j = 0; j < N; j++) s.w.c[j] += mred((int64_t)s.t.c[j] * s.z[l].c[j]);
        }
        for (unsigned j = 0; j < N; j++) s.w.c[j] = canon(s.w.c[j]);
        intt(&s.w);
        for (unsigned j = 0; j < N; j++) {
            const int32_t a = canon(s.w.c[j]);
            int32_t a1 = (a + 127) >> 7;
            a1 = ((a1 * 1025 + (1 << 21)) >> 22) & 15;
            if (at < h[OMEGA + r] && h[at] == j) {
                int32_t a0 = a - a1 * 2 * GAMMA2;
                if (a0 > (Q - 1) / 2) a0 -= Q;
                a1 = (a0 > 0 ? a1 + 1 : a1 - 1) & 15;
                at++;
            }
            if (j & 1) s.w1[j / 2] = (unsigned char)(s.w1[j / 2] | a1 << 4);
            else s.w1[j / 2] = (unsigned char)a1;
        }
        cr_keccak_absorb(&s.k, s.w1, 128);
    }
    cr_keccak_pad(&s.k, 0x1f);
    cr_keccak_squeeze(&s.k, s.out, CT);
    return cr_diff(s.out, sig, CT) ? -1 : 0;
}
