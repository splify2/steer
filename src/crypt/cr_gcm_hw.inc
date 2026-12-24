/* AES-CTR и AES-GCM командами процессора: один текст на x86_64 (AES-NI, PCLMULQDQ) и aarch64 (AES, PMULL).
 * Включается в cr_aes.c, где вектор hv и операции HV_* определены для обеих архитектур.
 *
 * GHASH считается в представлении POLYVAL (RFC 8452, приложение A): блоки с обратным порядком байт, ключ
 * H' = byterev(H)*x, произведение делится на x^128 двумя умножениями на 0xc2..00 (Gueron, Langley, Lindell).
 * Восемь блоков умножаются на восемь степеней ключа с одной редукцией. h[i] = H'^(8-i): блок i порции из восьми
 * умножается на h[i], а порция из m блоков начинает с h[8-m]. Следом лежат сложенные половины степеней (Карацуба).
 *
 * Гамма и GHASH идут в одном цикле: умножения занимают порт, который раунды AES не грузят. */

typedef struct { hv lo, mid, hi; } hacc;

#ifdef HV_ARM_ROUNDS
#define HV_START(x, rk) (x)
#define HV_RKI(rk, i) HV_LD((rk) + 16 * (i) - 16)
#define HV_ROUND1(x, k) vaesmcq_u8(vaeseq_u8(x, k))
#define HV_FINAL(x, rk, nr) veorq_u8(vaeseq_u8(x, HV_LD((rk) + 16 * (nr) - 16)), HV_LD((rk) + 16 * (nr)))
#define HV_REV32(x) vrev32q_u8(x)
#define HV_CTR3(v) vreinterpretq_u8_u32(vsetq_lane_u32((uint32_t)(v), vdupq_n_u32(0), 3))
#else
#define HV_START(x, rk) _mm_xor_si128(x, HV_LD(rk))
#define HV_RKI(rk, i) HV_LD((rk) + 16 * (i))
#define HV_ROUND1(x, k) _mm_aesenc_si128(x, k)
#define HV_FINAL(x, rk, nr) _mm_aesenclast_si128(x, HV_LD((rk) + 16 * (nr)))
#define HV_REV32(x) _mm_shuffle_epi8(x, _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3))
#define HV_CTR3(v) _mm_set_epi32((int)(v), 0, 0, 0)
#endif

HW_FN static uint32_t hw_subword(uint32_t w) {
    /* Четыре одинаковых столбца: ShiftRows их не меняет, остаётся чистый SubBytes. */
    unsigned char b[16];
    for (int i = 0; i < 4; i++) cr_st32(b + 4 * i, w);
#ifdef HV_ARM_ROUNDS
    HV_ST(b, vaeseq_u8(HV_LD(b), HV_ZERO));
#else
    HV_ST(b, _mm_aesenclast_si128(HV_LD(b), HV_ZERO));
#endif
    w = cr_ld32(b);
    cr_wipe(b, sizeof b);
    return w;
}

HW_FN static void hw_enc1(const struct cr_aes *k, const unsigned char in[16], unsigned char out[16]) {
    hv x = HV_START(HV_LD(in), k->rk);
    for (unsigned r = 1; r < k->nr; r++) x = HV_ROUND1(x, HV_RKI(k->rk, r));
    HV_ST(out, HV_FINAL(x, k->rk, k->nr));
}

#define ALL8(OP) OP(0) OP(1) OP(2) OP(3) OP(4) OP(5) OP(6) OP(7)

/* Восемь блоков гаммы от счётчика c (в форме HV_REV32) поверх in. */
HW_FN static void hw_ctr8(const struct cr_aes *k, hv c, const unsigned char *in, unsigned char *out) {
#define OP(i) hv x##i = HV_START(HV_REV32(HV_ADD32(c, HV_CTR3(i))), k->rk);
    ALL8(OP)
#undef OP
    for (unsigned r = 1; r < k->nr; r++) {
        const hv rk = HV_RKI(k->rk, r);
#define OP(i) x##i = HV_ROUND1(x##i, rk);
        ALL8(OP)
#undef OP
    }
#define OP(i) HV_ST(out + 16 * i, HV_XOR(HV_LD(in + 16 * i), HV_FINAL(x##i, k->rk, k->nr)));
    ALL8(OP)
#undef OP
}

HW_FN static void hw_ctr(const struct cr_aes *k, unsigned char ctr[16], const unsigned char *in, unsigned char *out, size_t blocks) {
    hv c = HV_REV32(HV_LD(ctr));
    for (; blocks >= 8; blocks -= 8, in += 128, out += 128) {
        hw_ctr8(k, c, in, out);
        c = HV_ADD32(c, HV_CTR3(8));
    }
    if (blocks) {
        unsigned char t[128];
        memset(t, 0, sizeof t);
        memcpy(t, in, 16 * blocks);
        hw_ctr8(k, c, t, t);
        memcpy(out, t, 16 * blocks);
        cr_wipe(t, sizeof t);
        c = HV_ADD32(c, HV_CTR3(blocks));
    }
    HV_ST(ctr, HV_REV32(c));
}

/* ---- GHASH ------------------------------------------------------------------------------------ */

HW_FN CR_INLINE void hacc_mul(hacc *a, hv x, hv h, hv hf) {
    a->lo = HV_XOR(a->lo, HV_LO(x, h));
    a->hi = HV_XOR(a->hi, HV_HI(x, h));
    a->mid = HV_XOR(a->mid, HV_MID(HV_FOLD(x), hf));
}

HW_FN CR_INLINE hv hacc_red(const hacc *a) {
    const hv p = HV_POLY;
    const hv m = HV_XOR(a->mid, HV_XOR(a->lo, a->hi));
    hv lo = HV_XOR(a->lo, HV_SHL64(m));
    const hv hi = HV_XOR(a->hi, HV_SHR64(m));
    lo = HV_XOR(HV_SWAP(lo), HV_LO(lo, p));
    lo = HV_XOR(HV_SWAP(lo), HV_LO(lo, p));
    return HV_XOR(hi, lo);
}

#ifdef HV_ARM_ROUNDS
#define HV_LDF(h, i) vreinterpretq_u8_u64(vcombine_u64(vld1_u64((h) + 16 + (i)), vdup_n_u64(0)))
#define HV_STF(h, i, v) vst1_u64((h) + 16 + (i), vget_low_u64(vreinterpretq_u64_u8(v)))
#else
#define HV_LDF(h, i) _mm_loadl_epi64((const __m128i *)((h) + 16 + (i)))
#define HV_STF(h, i, v) _mm_storel_epi64((__m128i *)((h) + 16 + (i)), v)
#endif
#define HV_LDH(h, i) HV_LD((h) + 2 * (i))

HW_FN static void hw_setup(struct cr_gcm *g, const unsigned char hb[16]) {
    /* H' = byterev(H)*x по модулю x^128 + x^127 + x^126 + x^121 + 1 — без перехода по старшему биту. */
    uint64_t hi = cr_ld64be(hb), lo = cr_ld64be(hb + 8);
    const uint64_t c = 0 - (hi >> 63);
    hi = (hi << 1 | lo >> 63) ^ (c & 0xc200000000000000ull);
    lo = (lo << 1) ^ (c & 1);
    unsigned char b[16];
    cr_st64(b, lo);
    cr_st64(b + 8, hi);
    const hv h1 = HV_LD(b);
    hv x = h1;
    for (int i = 7;; i--) {
        HV_ST(g->h + 2 * i, x);
        HV_STF(g->h, i, HV_FOLD(x));
        if (!i) break;
        hacc a = { HV_ZERO, HV_ZERO, HV_ZERO };
        hacc_mul(&a, x, h1, HV_FOLD(h1));
        x = hacc_red(&a);
    }
    cr_wipe(b, sizeof b);
}

/* n <= 8 блоков с одной редукцией. */
HW_FN CR_INLINE hv ghash_few(const uint64_t *h, hv y, const unsigned char *p, size_t n) {
    hacc a = { HV_ZERO, HV_ZERO, HV_ZERO };
    for (size_t i = 8 - n; i < 8; i++, p += 16) {
        const hv x = HV_XOR(HV_REV(HV_LD(p)), y);
        y = HV_ZERO;
        hacc_mul(&a, x, HV_LDH(h, i), HV_LDF(h, i));
    }
    return hacc_red(&a);
}

HW_FN static hv ghash_aad(const uint64_t *h, const unsigned char *p, size_t n) {
    hv y = HV_ZERO;
    while (n >= 16) {
        size_t m = n / 16 > 8 ? 8 : n / 16;
        y = ghash_few(h, y, p, m);
        p += 16 * m; n -= 16 * m;
    }
    if (n) {
        unsigned char b[16] = { 0 };
        memcpy(b, p, n);
        y = ghash_few(h, y, b, 1);
    }
    return y;
}

/* ---- основной цикл: по 128 байт --------------------------------------------------------------- */

/* Обрабатывает n & ~127 байт. При шифровании GHASH отстаёт на порцию: шифртекст ещё считается. */
HW_FN static hv hw_bulk(const struct cr_gcm *g, hv y, hv c, const unsigned char *in, unsigned char *out, size_t n, int enc) {
    const unsigned char *rk = g->aes.rk;
    const unsigned nr = g->aes.nr;
    const unsigned char *gp = in;
    if (enc) {
        hw_ctr8(&g->aes, c, in, out);
        c = HV_ADD32(c, HV_CTR3(8));
        gp = out;
        in += 128; out += 128; n -= 128;
    }
    for (; n >= 128; n -= 128, in += 128, out += 128, gp += 128) {
        hacc a = { HV_ZERO, HV_ZERO, HV_ZERO };
#define OP(i) hv x##i = HV_START(HV_REV32(HV_ADD32(c, HV_CTR3(i))), rk);
        ALL8(OP)
#undef OP
        c = HV_ADD32(c, HV_CTR3(8));
#define OP(j) { \
            const hv k = HV_RKI(rk, j + 1); \
            x0 = HV_ROUND1(x0, k); x1 = HV_ROUND1(x1, k); x2 = HV_ROUND1(x2, k); x3 = HV_ROUND1(x3, k); \
            x4 = HV_ROUND1(x4, k); x5 = HV_ROUND1(x5, k); x6 = HV_ROUND1(x6, k); x7 = HV_ROUND1(x7, k); \
            hv b = HV_REV(HV_LD(gp + 16 * j)); \
            if (j == 0) b = HV_XOR(b, y); \
            hacc_mul(&a, b, HV_LDH(g->h, j), HV_LDF(g->h, j)); }
        ALL8(OP)
#undef OP
        y = hacc_red(&a);
        for (unsigned r = 9; r < nr; r++) {
            const hv k = HV_RKI(rk, r);
#define OP(i) x##i = HV_ROUND1(x##i, k);
            ALL8(OP)
#undef OP
        }
#define OP(i) x##i = HV_FINAL(x##i, rk, nr); HV_ST(out + 16 * i, HV_XOR(HV_LD(in + 16 * i), x##i));
        ALL8(OP)
#undef OP
    }
    if (enc) y = ghash_few(g->h, y, gp, 8);
    return y;
}

#if defined(__x86_64__)
/* То же на 256 битах (VAES, VPCLMULQDQ): четыре регистра по два блока. Процессоры с Zen 3 и Ice Lake. */
#define WIDE_FN __attribute__((target("aes,pclmul,avx2,vaes,vpclmulqdq")))
#define ALL4(OP) OP(0) OP(1) OP(2) OP(3)
WIDE_FN CR_INLINE __m256i wide_key(const unsigned char *rk) { return _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)rk)); }

WIDE_FN static __m128i wide_bulk(const struct cr_gcm *g, __m128i y, __m128i c0, const unsigned char *in, unsigned char *out, size_t n, int enc) {
    const unsigned char *rk = g->aes.rk;
    const unsigned nr = g->aes.nr;
    const __m256i rev32 = _mm256_broadcastsi128_si256(_mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3));
    const __m256i rev = _mm256_broadcastsi128_si256(_mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15));
    const __m256i two = _mm256_set_epi32(2, 0, 0, 0, 2, 0, 0, 0);
    __m256i c = _mm256_add_epi32(_mm256_broadcastsi128_si256(c0), _mm256_set_epi32(1, 0, 0, 0, 0, 0, 0, 0));
    /* Степени и суммы их половин — в регистрах: при шести свободных это дешевле загрузок с перестановкой. */
    const unsigned char *gp = enc ? out : in;
    size_t lag = enc ? 128 : 0, done = 0;
    for (;;) {
        const int crypt = done < n, hash = done >= lag;
        __m256i x0 = c, x1 = c, x2 = c, x3 = c;
        if (crypt) {
            const __m256i k0 = wide_key(rk);
#define OP(i) x##i = _mm256_xor_si256(_mm256_shuffle_epi8(c, rev32), k0); c = _mm256_add_epi32(c, two);
            ALL4(OP)
#undef OP
        }
        __m256i lo = _mm256_setzero_si256(), mid = lo, hi = lo;
        if (hash) {
            const unsigned char *q = gp + (done - lag);
            for (int i = 0; i < 4; i++) {
                __m256i b = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)(q + 32 * i)), rev);
                if (!i) b = _mm256_xor_si256(b, _mm256_zextsi128_si256(y));
                const __m256i h = _mm256_loadu_si256((const __m256i *)(g->h + 4 * i));
                lo = _mm256_xor_si256(lo, _mm256_clmulepi64_epi128(b, h, 0x00));
                hi = _mm256_xor_si256(hi, _mm256_clmulepi64_epi128(b, h, 0x11));
                mid = _mm256_xor_si256(mid, _mm256_clmulepi64_epi128(_mm256_xor_si256(b, _mm256_shuffle_epi32(b, 0x4e)),
                                                                     _mm256_xor_si256(h, _mm256_shuffle_epi32(h, 0x4e)), 0x00));
            }
        }
        if (crypt) {
            for (unsigned r = 1; r < nr; r++) {
                const __m256i k = wide_key(rk + 16 * r);
#define OP(i) x##i = _mm256_aesenc_epi128(x##i, k);
                ALL4(OP)
#undef OP
            }
            const __m256i k = wide_key(rk + 16 * nr);
#define OP(i) _mm256_storeu_si256((__m256i *)(out + done + 32 * i), _mm256_xor_si256( \
                  _mm256_loadu_si256((const __m256i *)(in + done + 32 * i)), _mm256_aesenclast_epi128(x##i, k)));
            ALL4(OP)
#undef OP
        }
        if (hash) {
#define FOLD2(v) _mm_xor_si128(_mm256_castsi256_si128(v), _mm256_extracti128_si256(v, 1))
            const hacc a = { FOLD2(lo), FOLD2(mid), FOLD2(hi) };
#undef FOLD2
            y = hacc_red(&a);
        }
        done += 128;
        if (done >= n + lag) break;
    }
    _mm256_zeroupper();
    return y;
}
#endif

/* ---- запись целиком --------------------------------------------------------------------------- */

HW_FN static void hw_gcm(const struct cr_gcm *g, const unsigned char j0[16], const unsigned char *aad, size_t aad_n,
                         const unsigned char *in, unsigned char *out, size_t n, unsigned char tag[16], int enc) {
    const size_t aad_len = aad_n, len = n;
    hv y = aad_n ? ghash_aad(g->h, aad, aad_n) : HV_ZERO;
    hv c = HV_ADD32(HV_REV32(HV_LD(j0)), HV_CTR3(1));
    if (n >= 128) {
        const size_t m = n & ~(size_t)127;
#if defined(__x86_64__)
        if (g->wide) y = wide_bulk(g, y, c, in, out, m, enc); else
#endif
            y = hw_bulk(g, y, c, in, out, m, enc);
        c = HV_ADD32(c, HV_CTR3(m / 16));
        in += m; out += m; n -= m;
    }
    /* Хвост до 127 байт, блок длин и маска тега: гамма семи блоков считается вместе с маской. Буфер: блоки
     * данных, дополненные нулями, за ними — блок длин; последний множитель у всей порции один. */
    unsigned char ks[8 * 16] __attribute__((aligned(16))), t[9 * 16] __attribute__((aligned(16)));
    const size_t nb = (n + 15) / 16;
    {
        const hv z = HV_ZERO, j = HV_REV32(HV_LD(j0));
#define OP(i) hv x##i = HV_START(HV_REV32(i ? HV_ADD32(c, HV_CTR3(i - 1)) : j), g->aes.rk);
        ALL8(OP)
#undef OP
        for (unsigned r = 1; r < g->aes.nr; r++) {
            const hv rk = HV_RKI(g->aes.rk, r);
#define OP(i) x##i = HV_ROUND1(x##i, rk);
            ALL8(OP)
#undef OP
        }
#define OP(i) HV_ST(ks + 16 * i, HV_FINAL(x##i, g->aes.rk, g->aes.nr)); HV_ST(t + 16 * i, z);
        ALL8(OP)
#undef OP
    }
    if (n) {
        memcpy(t, in, n);
        unsigned char o[8 * 16] __attribute__((aligned(16)));
        for (size_t i = 0; i < nb && i < 7; i++)
            HV_ST(o + 16 * i, HV_XOR(HV_LD(t + 16 * i), HV_LD(ks + 16 + 16 * i)));
        if (nb == 8) {
            unsigned char b[16];
            HV_ST(b, HV_REV32(HV_ADD32(c, HV_CTR3(7))));
            hw_enc1(&g->aes, b, b);
            HV_ST(o + 112, HV_XOR(HV_LD(t + 112), HV_LD(b)));
            cr_wipe(b, sizeof b);
        }
        memcpy(out, o, n);
        if (enc) memcpy(t, o, n);               /* за концом данных остаются нули дополнения */
        cr_wipe(o, sizeof o);
    }
    cr_st64be(t + 16 * nb, (uint64_t)aad_len << 3);
    cr_st64be(t + 16 * nb + 8, (uint64_t)len << 3);
    if (nb == 8) { y = ghash_few(g->h, y, t, 8); y = ghash_few(g->h, y, t + 128, 1); }
    else y = ghash_few(g->h, y, t, nb + 1);
    HV_ST(tag, HV_XOR(HV_REV(y), HV_LD(ks)));
    cr_wipe(ks, sizeof ks);
}
#undef ALL8
