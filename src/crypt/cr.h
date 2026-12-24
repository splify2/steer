/* Своя криптография steer: внутренний заголовок src/crypt (docs/architecture.md, «Криптография»).
 *
 * Протоколы сюда не ходят: их договор — src/lib/scrypto.h. Этот заголовок видят файлы src/crypt, слой
 * src/lib/scrypto.c и криптобэкенд QUIC (src/proto/quic/qccrypto.c).
 *
 * ПРАВИЛА КАТАЛОГА — их держат ревью и стенды, а не удача:
 *   1. Секрет не выбирает ни перехода, ни адреса. Программный AES — битовые плоскости, GHASH — умножение
 *      без таблиц, выборка из таблицы точек читает её целиком. Проверяет tests/crypt/ctcheck.c: секреты
 *      помечаются неинициализированными, и valgrind ругается на переход или адрес по ним.
 *      Где вход открытый (проверка подписи, разбор сертификата), код вправе ветвиться, и в файле это названо.
 *   2. Промежуточные секреты затираются cr_wipe, которую компилятор не вправе выбросить.
 *   3. Ускорение выбирается во время работы (cr_cpu): файлы собираются под базовый процессор цели, а команды
 *      расширений стоят в функциях с атрибутом target. Бинарник запускается там, где расширений нет.
 *   4. Ни одного обращения к памяти слова по невыровненному указателю: только cr_ld и cr_st (на MIPS это lwl/lwr).
 *   5. Динамической памяти здесь нет, кроме хранилища корней (cr_x509.c). */
#ifndef STEER_CR_H
#define STEER_CR_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* CR_FORCE32 — стенды гоняют на хосте 32-битные пути (tests/ext-test.sh, scryptomatch-own). */
#if defined(__SIZEOF_INT128__) && !defined(CR_FORCE32) && (defined(__x86_64__) || defined(__aarch64__))
#define CR_64 1
typedef unsigned __int128 cr_u128;
#endif

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define CR_BE 1
#endif

#define CR_INLINE static inline __attribute__((always_inline, unused))
#define CR_HIDDEN __attribute__((visibility("hidden")))
#define CR_NOINLINE __attribute__((noinline))
/* Вычислительные циклы над массивами: GCC при -O2 их не векторизует, clang — сам. */
#if defined(__clang__)
#define CR_LOOPS
#else
#define CR_LOOPS __attribute__((optimize("O3")))
#endif
/* Код, который зовут раз на рукопожатие или реже: размер важнее скорости. */
#if defined(__clang__)
#define CR_SMALL __attribute__((noinline, cold, minsize))
#else
#define CR_SMALL __attribute__((noinline, cold))
#endif

/* ---- слова из байт и обратно ----------------------------------------------------------------- */

CR_INLINE uint32_t cr_le32(uint32_t v) {
#ifdef CR_BE
    return __builtin_bswap32(v);
#else
    return v;
#endif
}
CR_INLINE uint64_t cr_le64(uint64_t v) {
#ifdef CR_BE
    return __builtin_bswap64(v);
#else
    return v;
#endif
}
CR_INLINE uint32_t cr_ld32(const void *p) { uint32_t v; memcpy(&v, p, 4); return cr_le32(v); }
CR_INLINE uint64_t cr_ld64(const void *p) { uint64_t v; memcpy(&v, p, 8); return cr_le64(v); }
CR_INLINE void cr_st32(void *p, uint32_t v) { v = cr_le32(v); memcpy(p, &v, 4); }
CR_INLINE void cr_st64(void *p, uint64_t v) { v = cr_le64(v); memcpy(p, &v, 8); }
CR_INLINE uint32_t cr_ld32be(const void *p) { return __builtin_bswap32(cr_ld32(p)); }
CR_INLINE uint64_t cr_ld64be(const void *p) { return __builtin_bswap64(cr_ld64(p)); }
CR_INLINE void cr_st32be(void *p, uint32_t v) { cr_st32(p, __builtin_bswap32(v)); }
CR_INLINE void cr_st64be(void *p, uint64_t v) { cr_st64(p, __builtin_bswap64(v)); }
CR_INLINE uint32_t cr_rol32(uint32_t x, unsigned n) { return x << n | x >> (32 - n); }
CR_INLINE uint32_t cr_ror32(uint32_t x, unsigned n) { return x >> n | x << (32 - n); }
CR_INLINE uint64_t cr_rol64(uint64_t x, unsigned n) { return x << n | x >> (64 - n); }
CR_INLINE uint64_t cr_ror64(uint64_t x, unsigned n) { return x >> n | x << (64 - n); }

/* ---- постоянное время ------------------------------------------------------------------------ */

/* Барьер: компилятор не знает, что в v, и не превратит арифметику по маске обратно в переход. */
CR_INLINE uint32_t cr_hide32(uint32_t v) { __asm__("" : "+r"(v)); return v; }
/* 0 — все n байт совпали, 1 — нет. Время зависит только от n. */
CR_INLINE unsigned cr_diff(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    uint32_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint32_t)(x[i] ^ y[i]);
    d = cr_hide32(d);
    return (d + 0xffu) >> 8;             /* d <= 255: 0 -> 0, прочее -> 1 */
}
CR_INLINE void cr_wipe(void *p, size_t n) {
    memset(p, 0, n);
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

/* Открытое значение, выведенное из секрета: итог сверки тега, готовая подпись, годность скаляра. По нему код
 * вправе ветвиться. В обычной сборке это сам v; в стенде постоянного времени (tests/crypt/ctcheck.c) — ещё и снятие
 * пометки «секрет», поэтому каждое такое место названо в коде, а прочие valgrind покажет. */
#ifdef CR_CTCHECK
void cr_ct_public(const void *p, size_t n);
#define CR_PUBLIC(p, n) cr_ct_public(p, n)
#else
#define CR_PUBLIC(p, n) ((void)0)
#endif
CR_INLINE unsigned cr_verdict(unsigned v) { CR_PUBLIC(&v, sizeof v); return v; }

/* ---- процессор ------------------------------------------------------------------------------- */

#define CR_CPU_AES    1u     /* x86: AES-NI + PCLMUL + SSSE3 + AVX; aarch64: AES + PMULL */
#define CR_CPU_SHA256 2u     /* x86: SHA-NI + SSE4.1; aarch64: SHA2 */
#define CR_CPU_AVX2   4u
#define CR_CPU_VAES   8u     /* x86: VAES и VPCLMULQDQ на 256 битах (AVX2) */
#define CR_CPU_KNOWN  0x80000000u
unsigned cr_cpu(void);
/* Только для стендов: какие расширения считать отсутствующими (проверка программного пути на процессоре с
 * ускорением). Действует на ключи, развёрнутые после вызова. */
void cr_cpu_disable(unsigned mask);

/* Случайные байты ядра. 0 — все n байт получены; -1 — отказ, и вызывающий обязан отказать операции. */
int cr_random(void *p, size_t n);

/* ---- хеши (cr_sha2.c, cr_sha1.c, cr_keccak.c) ------------------------------------------------- */

struct cr_hash {
    union { uint32_t w[8]; uint64_t q[8]; } h;
    uint64_t len;                               /* байт принято */
    unsigned char buf[128];
    unsigned char alg, left;                    /* enum cr_alg; заполнено в buf */
};
/* Номера — как у enum sc_hash (сверка — в scrypto.c). */
enum cr_alg { CR_SHA256 = 1, CR_SHA384 = 2, CR_SHA512 = 3, CR_SHA1 = 4, CR_SHA224 = 5, CR_MD5 = 6 };
#define CR_HASH_MAX 64
size_t cr_hash_len(int alg);
int  cr_hash_init(struct cr_hash *c, int alg);
void cr_hash_update(struct cr_hash *c, const void *d, size_t n);
void cr_hash_final(struct cr_hash *c, unsigned char *out);     /* контекст после этого затёрт */
void cr_hash(int alg, const void *d, size_t n, unsigned char *out);
void cr_sha1_blocks(uint32_t h[5], const unsigned char *p, size_t blocks);
void cr_md5_blocks(uint32_t h[4], const unsigned char *p, size_t blocks);

struct cr_hmac { struct cr_hash in, out; };
void cr_hmac_init(struct cr_hmac *m, int alg, const void *key, size_t key_n);
void cr_hmac_update(struct cr_hmac *m, const void *d, size_t n);
void cr_hmac_final(struct cr_hmac *m, unsigned char *out);
void cr_hmac(int alg, const void *key, size_t key_n, const void *d, size_t n, unsigned char *out);
int  cr_hkdf_expand(int alg, const void *prk, size_t prk_n, const void *info, size_t info_n,
                    unsigned char *out, size_t out_n);

struct cr_keccak { uint64_t a[25]; unsigned rate, pos; };
#define CR_SHAKE128_RATE 168
#define CR_SHAKE256_RATE 136
#define CR_SHA3_256_RATE 136
#define CR_SHA3_512_RATE 72
void cr_keccak_init(struct cr_keccak *k, unsigned rate);
void cr_keccak_absorb(struct cr_keccak *k, const void *d, size_t n);
void cr_keccak_pad(struct cr_keccak *k, unsigned char domain);     /* 0x1f — SHAKE, 0x06 — SHA-3 */
void cr_keccak_squeeze(struct cr_keccak *k, unsigned char *out, size_t n);
#if defined(__x86_64__)
void cr_keccak_x4(uint64_t q[100]);         /* четыре состояния, слово за словом вперемежку; только при CR_CPU_AVX2 */
#endif
void cr_shake256(unsigned char *out, size_t out_n, const void *a, size_t an, const void *b, size_t bn);
void cr_sha3(unsigned rate, unsigned char *out, size_t out_n, const void *a, size_t an, const void *b, size_t bn);

/* ---- AES (cr_aes.c) и AEAD ------------------------------------------------------------------- */

/* Плоскости ключа на 32-битных словах лежат развёрнутыми (32 байта на раунд), прочим хватает 16. */
#if defined(__ARM_NEON) || (defined(__x86_64__) && !defined(CR_FORCE32))
#define CR_AES_RK 240
#else
#define CR_AES_RK 480
#endif
struct cr_aes {
    _Alignas(16) unsigned char rk[CR_AES_RK];   /* ключи раундов прямого хода в виде, нужном выбранному пути */
    uint8_t nr, hw;                             /* 10 или 14; 1 — команды процессора */
};
int  cr_aes_init(struct cr_aes *k, const unsigned char *key, size_t key_n);     /* 16 или 32 байта */
void cr_aes_enc(const struct cr_aes *k, const unsigned char in[16], unsigned char out[16]);
/* Обратный блок — со своей развёрткой: он редок, а прямому ходу обычные ключи не нужны. */
int  cr_aes_dec(const unsigned char *key, size_t key_n, const unsigned char in[16], unsigned char out[16]);
/* Гамма CTR с 32-битным (GCM) или 128-битным счётчиком big-endian; ctr продвигается. blocks целых блоков. */
void cr_aes_ctr32(const struct cr_aes *k, unsigned char ctr[16], const unsigned char *in, unsigned char *out, size_t blocks);

struct cr_gcm {
    struct cr_aes aes;
    /* Аппаратный путь: степени H (cr_gcm_hw.inc). Программный: H одним словом-набором (cr_ghash.c). */
    _Alignas(16) uint64_t h[24];
    uint8_t wide;                               /* x86: 256-битный путь (VAES) */
};
int  cr_gcm_init(struct cr_gcm *g, const unsigned char *key, size_t key_n);
/* in и out либо совпадают, либо не пересекаются. */
void cr_gcm_seal(const struct cr_gcm *g, const unsigned char iv[12], const void *aad, size_t aad_n,
                 const unsigned char *in, unsigned char *out, size_t n, unsigned char tag[16]);
/* 0 — тег верен; -1 — нет, и out затёрт нулями. */
int  cr_gcm_open(const struct cr_gcm *g, const unsigned char iv[12], const void *aad, size_t aad_n,
                 const unsigned char *in, unsigned char *out, size_t n, const unsigned char tag[16]);

/* Программный GHASH (cr_ghash.c): y = (y ^ блок)*H по каждому блоку. */
void cr_ghash_setup(uint64_t h[24], const unsigned char hb[16]);
void cr_ghash_blocks(const uint64_t h[24], unsigned char y[16], const unsigned char *p, size_t blocks);

/* ---- ChaCha20-Poly1305 (cr_chacha.c) ---------------------------------------------------------- */

/* XOR гаммы на n байт; счётчик начинается с ctr. */
void cr_chacha20(const unsigned char key[32], uint32_t ctr, const unsigned char nonce[12],
                 const unsigned char *in, unsigned char *out, size_t n);
void cr_hchacha20(unsigned char out[32], const unsigned char key[32], const unsigned char nonce[16]);
void cr_chapoly_seal(const unsigned char key[32], const unsigned char nonce[12], const void *aad, size_t aad_n,
                     const unsigned char *in, unsigned char *out, size_t n, unsigned char tag[16]);
int  cr_chapoly_open(const unsigned char key[32], const unsigned char nonce[12], const void *aad, size_t aad_n,
                     const unsigned char *in, unsigned char *out, size_t n, const unsigned char tag[16]);

/* ---- кривые (cr_25519.c, cr_ecdsa.c) ---------------------------------------------------------- */

void cr_x25519(unsigned char out[32], const unsigned char scalar[32], const unsigned char point[32]);
void cr_x25519_base(unsigned char out[32], const unsigned char scalar[32]);
/* 0 — подпись верна, -1 — нет, -2 — ключ не точка кривой. */
int  cr_ed25519_verify(const unsigned char pk[32], const unsigned char *msg, size_t n, const unsigned char sig[64]);

enum cr_curve { CR_P256 = 1, CR_P384 = 2 };
#define CR_EC_MAX 48
size_t cr_ec_size(int curve);                                      /* 32 или 48 */
/* Открытый ключ 04||X||Y. 0 — готово; -1 — скаляр вне [1, n). Постоянное время по скаляру. */
int  cr_ec_public(int curve, const unsigned char *priv, unsigned char *pub);
/* Общий секрет ECDH (координата X). Точка проверяется на принадлежность кривой. */
int  cr_ecdh(int curve, const unsigned char *priv, const unsigned char *pub, size_t pub_n, unsigned char *out);
int  cr_ec_keygen(int curve, unsigned char *priv, unsigned char *pub);
/* Подпись P-256 над SHA-256, k — по RFC 6979. r и s — по 32 байта. */
int  cr_p256_sign(const unsigned char priv[32], const unsigned char digest[32], unsigned char r[32], unsigned char s[32]);
/* Проверка подписи DER (r, s). 0 — верна. */
int  cr_ecdsa_verify(int curve, const unsigned char *pub, size_t pub_n, const unsigned char *digest, size_t digest_n,
                     const unsigned char *sig, size_t sig_n);
/* DER из r и s (по sz байт): длина. out — не меньше 2*sz + 8. */
size_t cr_ecdsa_der(const unsigned char *r, const unsigned char *s, size_t sz, unsigned char *out);

/* ---- RSA: только проверка подписи (cr_rsa.c) --------------------------------------------------- */

#define CR_RSA_MAX 1024                                            /* модуль до 8192 бит */
int  cr_rsa_verify_pkcs1(const unsigned char *n, size_t n_n, const unsigned char *e, size_t e_n, int alg,
                         const unsigned char *digest, const unsigned char *sig, size_t sig_n);
int  cr_rsa_verify_pss(const unsigned char *n, size_t n_n, const unsigned char *e, size_t e_n, int alg,
                       const unsigned char *digest, const unsigned char *sig, size_t sig_n);

/* ---- решётки (cr_mlkem.c, cr_mldsa.c) ---------------------------------------------------------- */

int  cr_mlkem768_keygen(unsigned char ek[1184], unsigned char dk[2400], const unsigned char seed[64]);
int  cr_mlkem768_ek_check(const unsigned char ek[1184]);           /* 0 — коэффициенты канонические */
int  cr_mlkem768_encaps(unsigned char ct[1088], unsigned char ss[32], const unsigned char ek[1184],
                        const unsigned char m[32]);
/* 0 — готово; -1 — dk повреждён (хеш ek внутри не сошёлся). */
int  cr_mlkem768_decaps(unsigned char ss[32], const unsigned char dk[2400], const unsigned char ct[1088]);
int  cr_mldsa65_verify(const unsigned char pk[1952], const unsigned char *msg, size_t n, const unsigned char sig[3309]);

#endif
