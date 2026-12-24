/* Длинная арифметика по модулю: умножение Монтгомери на словах процессора (64 бита там, где есть умножение
 * 64x64->128, иначе 32). Общая для P-256, P-384, порядка Ed25519 и RSA (cr_ecdsa.c, cr_25519.c, cr_rsa.c).
 *
 * Время зависит только от длины n: перехода и адреса по значению слов здесь нет. */
#ifndef STEER_CR_MP_H
#define STEER_CR_MP_H
#include "cr.h"
#if defined(__x86_64__) && defined(CR_64)
#include <immintrin.h>
#endif

#ifdef CR_64
typedef uint64_t mpw;
typedef cr_u128 mpd;
#define MPW_BITS 64
#define MPW(x) x##ull
#else
typedef uint32_t mpw;
typedef uint64_t mpd;
#define MPW_BITS 32
#define MPW(x) (uint32_t)(x##ull & 0xffffffffu), (uint32_t)(x##ull >> 32)     /* константа из 64 бит — двумя словами */
#endif
#define MPW_BYTES (MPW_BITS / 8)

#if defined(__clang__)
#define CR_UNROLL _Pragma("clang loop unroll(full)")
#define CR_UNROLL_GCC
#else
#define CR_UNROLL _Pragma("GCC unroll 16")
#define CR_UNROLL_GCC _Pragma("GCC unroll 8")    /* clang короткие циклы разворачивает сам, а здесь ругался бы на n из памяти */
#endif

CR_INLINE mpw mp_hide(mpw v) { __asm__("" : "+r"(v)); return v; }
/* Все единицы, если v == 0; иначе ноль. */
CR_INLINE mpw mp_zmask(mpw v) { return mp_hide((mpw)((~v & (v - 1)) >> (MPW_BITS - 1))) * ~(mpw)0; }

/* Сложение и вычитание с переносом. Флаг переноса процессора компилятор узнаёт только в этой записи: из
 * двойного слова он собирает его сравнениями, и сложение по модулю выходит вчетверо длиннее. */
#if defined(__x86_64__) && defined(CR_64)
CR_INLINE mpw mp_addc(mpw a, mpw b, mpw *c) { unsigned long long r; *c = _addcarry_u64((unsigned char)*c, a, b, &r); return r; }
CR_INLINE mpw mp_subb(mpw a, mpw b, mpw *c) { unsigned long long r; *c = _subborrow_u64((unsigned char)*c, a, b, &r); return r; }
#elif defined(__clang__) && defined(CR_64)
CR_INLINE mpw mp_addc(mpw a, mpw b, mpw *c) { unsigned long long o, r = __builtin_addcll(a, b, *c, &o); *c = o; return r; }
CR_INLINE mpw mp_subb(mpw a, mpw b, mpw *c) { unsigned long long o, r = __builtin_subcll(a, b, *c, &o); *c = o; return r; }
#elif defined(__clang__) && defined(__arm__)
CR_INLINE mpw mp_addc(mpw a, mpw b, mpw *c) { unsigned o, r = __builtin_addc(a, b, *c, &o); *c = o; return r; }
CR_INLINE mpw mp_subb(mpw a, mpw b, mpw *c) { unsigned o, r = __builtin_subc(a, b, *c, &o); *c = o; return r; }
#else
CR_INLINE mpw mp_addc(mpw a, mpw b, mpw *c) { const mpd x = (mpd)a + b + *c; *c = (mpw)(x >> MPW_BITS); return (mpw)x; }
CR_INLINE mpw mp_subb(mpw a, mpw b, mpw *c) { const mpd x = (mpd)a - b - *c; *c = (mpw)(x >> MPW_BITS) & 1; return (mpw)x; }
#endif

CR_INLINE void mp_load(mpw *r, int n, const unsigned char *b) {               /* big-endian, n слов */
    for (int i = 0; i < n; i++) {
        const unsigned char *p = b + (n - 1 - i) * MPW_BYTES;
#ifdef CR_64
        r[i] = cr_ld64be(p);
#else
        r[i] = cr_ld32be(p);
#endif
    }
}
CR_INLINE void mp_store(unsigned char *b, const mpw *a, int n) {
    for (int i = 0; i < n; i++) {
        unsigned char *p = b + (n - 1 - i) * MPW_BYTES;
#ifdef CR_64
        cr_st64be(p, a[i]);
#else
        cr_st32be(p, a[i]);
#endif
    }
}
/* r = a - b, заём наружу. r может совпадать с a или b. */
CR_INLINE mpw mp_sub(mpw *r, const mpw *a, const mpw *b, int n) {
    mpw c = 0;
    CR_UNROLL_GCC
    for (int i = 0; i < n; i++) r[i] = mp_subb(a[i], b[i], &c);
    return c;
}
CR_INLINE mpw mp_add(mpw *r, const mpw *a, const mpw *b, int n) {
    mpw c = 0;
    CR_UNROLL_GCC
    for (int i = 0; i < n; i++) r[i] = mp_addc(a[i], b[i], &c);
    return c;
}
/* r = mask ? a : r */
CR_INLINE void mp_cmov(mpw *r, const mpw *a, mpw mask, int n) {
    mask = mp_hide(mask);
    for (int i = 0; i < n; i++) r[i] ^= mask & (r[i] ^ a[i]);
}
CR_INLINE mpw mp_or(const mpw *a, int n) { mpw v = 0; for (int i = 0; i < n; i++) v |= a[i]; return v; }
/* Вычесть m один раз, если (top:t) >= m; ответ в r, и r — не t. */
CR_INLINE void mp_redc1(mpw *r, const mpw *t, mpw top, const mpw *m, int n) {
    mpw c = 0;
    CR_UNROLL_GCC
    for (int i = 0; i < n; i++) r[i] = mp_subb(t[i], m[i], &c);
    const mpw keep = mp_hide((mpw)0 - (c & (top ^ 1)));
    for (int i = 0; i < n; i++) r[i] ^= keep & (r[i] ^ t[i]);
}
CR_INLINE void mp_modadd(mpw *r, const mpw *a, const mpw *b, const mpw *m, int n, mpw *t) {
    mpw c = mp_add(t, a, b, n);
    mp_redc1(r, t, c, m, n);
}
CR_INLINE void mp_modsub(mpw *r, const mpw *a, const mpw *b, const mpw *m, int n) {
    const mpw k = mp_hide((mpw)0 - mp_sub(r, a, b, n));
    mpw c = 0;
    CR_UNROLL_GCC
    for (int i = 0; i < n; i++) r[i] = mp_addc(r[i], m[i] & k, &c);
}
/* Шаг длинного умножения: (перенос : слово) = a*b + c + d. Значение не больше 2^(2 слова) - 1, переполнения нет.
 *
 * На MIPS это одна цепочка умножителя: multu и два maddu на единицу (сложение со словом в HI:LO), потом LO и HI.
 * Из записи через двойное слово компилятор строит то же с переносами через общие регистры и стек — mthi/mtlo перед
 * каждым maddu и по два-три чтения HI и LO на шаг, а от MFHI/MFLO до потребителя у 24K четыре такта. На ARM он сам
 * ставит umaal, на 64 битах — mul/adc; там запись прежняя. */
#if defined(__mips__) && !defined(__mips64) && !defined(__mips16) && !defined(CR_64) && !defined(CR_MP_PORTABLE)
#define CR_MP_MIPS 1
CR_INLINE mpw mp_muladd2(mpw a, mpw b, mpw c, mpw d, mpw *hi) {
    mpw lo, h;
    const mpw one = 1;
    __asm__("multu %2, %3\n\tmaddu %4, %6\n\tmaddu %5, %6\n\tmflo %0\n\tmfhi %1"
            : "=&r"(lo), "=&r"(h) : "r"(a), "r"(b), "r"(c), "r"(d), "r"(one) : "hi", "lo");
    *hi = h;
    return lo;
}
#else
CR_INLINE mpw mp_muladd2(mpw a, mpw b, mpw c, mpw d, mpw *hi) {
    const mpd x = (mpd)a * b + c + d;
    *hi = (mpw)(x >> MPW_BITS);
    return (mpw)x;
}
#endif

/* r = a*b/2^(n слов) mod m при a*b < m*2^(n слов); m0 = -m^-1 mod 2^слово. t — n + 1 слов под запись. */
#ifdef CR_MP_MIPS
#define MP_MONT_BODY(name, UNROLL) \
CR_INLINE void name(mpw *r, const mpw *a, const mpw *b, const mpw *m, mpw m0, int n, mpw *t) { \
    for (int i = 0; i <= n; i++) t[i] = 0; \
    for (int i = 0; i < n; i++) { \
        const mpw bi = b[i]; \
        mpw cx, cy, x = mp_muladd2(a[0], bi, t[0], 0, &cx); \
        const mpw q = x * m0; \
        (void)mp_muladd2(q, m[0], x, 0, &cy); \
        for (int j = 1; j < n; j++) { \
            x = mp_muladd2(a[j], bi, t[j], cx, &cx); \
            t[j - 1] = mp_muladd2(q, m[j], x, cy, &cy); \
        } \
        const mpd z = (mpd)t[n] + cx + cy; \
        t[n - 1] = (mpw)z; \
        t[n] = (mpw)(z >> MPW_BITS); \
    } \
    mp_redc1(r, t, t[n], m, n); \
}
#else
#define MP_MONT_BODY(name, UNROLL) \
CR_INLINE void name(mpw *r, const mpw *a, const mpw *b, const mpw *m, mpw m0, int n, mpw *t) { \
    for (int i = 0; i <= n; i++) t[i] = 0; \
    UNROLL \
    for (int i = 0; i < n; i++) { \
        const mpw bi = b[i]; \
        mpd x = (mpd)a[0] * bi + t[0]; \
        const mpw q = (mpw)x * m0; \
        mpd y = (mpd)q * m[0] + (mpw)x; \
        UNROLL \
        for (int j = 1; j < n; j++) { \
            x = (mpd)a[j] * bi + t[j] + (mpw)(x >> MPW_BITS); \
            y = (mpd)q * m[j] + (mpw)x + (mpw)(y >> MPW_BITS); \
            t[j - 1] = (mpw)y; \
        } \
        const mpd z = (mpd)t[n] + (mpw)(x >> MPW_BITS) + (mpw)(y >> MPW_BITS); \
        t[n - 1] = (mpw)z; \
        t[n] = (mpw)(z >> MPW_BITS); \
    } \
    mp_redc1(r, t, t[n], m, n); \
}
#endif
MP_MONT_BODY(mp_mont, )
/* С развёрнутыми циклами — для полей кривых, где n известно при сборке. */
#ifdef CR_64
MP_MONT_BODY(mp_montu, CR_UNROLL)
#else
#define mp_montu mp_mont
#endif
/* То же не подстановкой: для мест, где длина известна только в работе или скорость не важна (cr_rsa.c). */
void cr_mp_mont(mpw *r, const mpw *a, const mpw *b, const mpw *m, mpw m0, int n, mpw *t);
#endif
