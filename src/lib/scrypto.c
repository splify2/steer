/* Слой примитивов (scrypto.h) над своей криптографией (src/crypt).
 *
 * Здесь нет ни одной формулы — только договор слоя: коды отказа, раскладка контекстов, правила, которые
 * протоколы видят снаружи (скаляр X25519 прижимается, нулевой секрет — отказ, непроверенный текст не отдаётся).
 * До 2.9 на этом месте стояла wolfCrypt; её половина того же договора живёт в tests/crypt/scrypto_wolfssl.c —
 * эталоном для сверки (tests/crypt/refdiff.c) и замера «до» (tests/crypt/bench.sh).
 *
 * КОНТЕКСТЫ помещаются в хранилища SC_*_CTX_SIZE с запасом: размеры рассчитаны ещё на структуры wolfSSL и
 * остаются прежними, потому что входят в раскладку struct tls13 и всего, что держит её значением, — то есть в ABI
 * net1 (build/net1/abi.lst). Указателей и чужих ресурсов в контекстах нет: копия — это memcpy, забытый free ничего
 * не теряет (но оставляет ключ в памяти, поэтому обязателен). */
#include <time.h>
#include "scrypto.h"
#include "blake3.h"
#include "../crypt/cr.h"
#include "../crypt/cr_x509.h"

_Static_assert(sizeof(struct cr_hash) <= SC_HASH_CTX_SIZE, "контекст хеша не помещается в SC_HASH_CTX_SIZE");
_Static_assert(sizeof(struct cr_gcm) <= SC_AEAD_CTX_SIZE, "контекст AES-GCM не помещается в SC_AEAD_CTX_SIZE");
_Static_assert(sizeof(struct cr_keccak) <= SC_SHAKE_CTX_SIZE, "контекст SHAKE не помещается в SC_SHAKE_CTX_SIZE");
_Static_assert((int)SC_SHA256 == CR_SHA256 && (int)SC_SHA384 == CR_SHA384 && (int)SC_SHA512 == CR_SHA512 &&
               (int)SC_SHA1 == CR_SHA1 && (int)SC_SHA224 == CR_SHA224 && (int)SC_MD5 == CR_MD5, "номера хешей разошлись с cr.h");
_Static_assert(SC_SHAKE128_RATE == CR_SHAKE128_RATE, "шаг SHAKE128");

/* Длина, на которой 32-битный счётчик блоков ещё не обернулся (у ChaCha20 и CTR в GCM обёртка — это повтор гаммы).
 * Предел один на все операции с данными: 4 ГиБ; больше не бывает ни у записи, ни у подписанного файла. */
#if SIZE_MAX > UINT32_MAX
#define TOO_LONG(n) ((n) > UINT32_MAX)
#else
#define TOO_LONG(n) ((void)(n), 0)
#endif

/* ---- хеши ------------------------------------------------------------------------------------ */

size_t sc_hash_len(enum sc_hash h) { return cr_hash_len((int)h); }

int sc_hash_init(struct sc_hash_ctx *c, enum sc_hash h) {
    c->alg = 0;
    if (cr_hash_init((struct cr_hash *)c->st, (int)h)) return SC_EINVAL;
    c->alg = (int)h;
    return 0;
}
int sc_hash_update(struct sc_hash_ctx *c, const void *d, size_t n) {
    if (!c->alg) return SC_EINVAL;
    if (n) cr_hash_update((struct cr_hash *)c->st, d, n);
    return 0;
}
int sc_hash_final(struct sc_hash_ctx *c, unsigned char *out) {
    if (!c->alg) return SC_EINVAL;
    cr_hash_final((struct cr_hash *)c->st, out);
    cr_hash_init((struct cr_hash *)c->st, c->alg);          /* договор: после final контекст заведён заново */
    return 0;
}
int sc_hash_clone(struct sc_hash_ctx *dst, const struct sc_hash_ctx *src) {
    dst->alg = 0;
    if (!src->alg) return SC_EINVAL;
    memcpy(dst->st, src->st, sizeof(struct cr_hash));
    dst->alg = src->alg;
    return 0;
}
void sc_hash_free(struct sc_hash_ctx *c) {
    if (!c->alg) return;
    cr_wipe(c->st, sizeof(struct cr_hash));
    c->alg = 0;
}
int sc_hash(enum sc_hash h, const void *d, size_t n, unsigned char *out) {
    if (!cr_hash_len((int)h)) return SC_EINVAL;
    cr_hash((int)h, d, n, out);
    return 0;
}

/* ---- HMAC и HKDF ----------------------------------------------------------------------------- */

int sc_hmac2(enum sc_hash h, const void *key, size_t key_n,
             const void *msg, size_t n, const void *msg2, size_t n2, unsigned char *out) {
    struct cr_hmac m;
    if (!cr_hash_len((int)h)) return SC_EINVAL;
    cr_hmac_init(&m, (int)h, key, key_n);
    if (n) cr_hmac_update(&m, msg, n);
    if (n2) cr_hmac_update(&m, msg2, n2);
    cr_hmac_final(&m, out);
    return 0;
}
int sc_hmac(enum sc_hash h, const void *key, size_t key_n, const void *msg, size_t n, unsigned char *out) {
    return sc_hmac2(h, key, key_n, msg, n, NULL, 0, out);
}
/* Пустая соль в RFC 5869 — нули длины хеша; HMAC с пустым ключом дополняет его теми же нулями. */
int sc_hkdf_extract(enum sc_hash h, const void *salt, size_t salt_n,
                    const void *ikm, size_t ikm_n, unsigned char *prk) {
    return sc_hmac2(h, salt, salt_n, ikm, ikm_n, NULL, 0, prk);
}
int sc_hkdf_expand(enum sc_hash h, const void *prk, size_t prk_n,
                   const void *info, size_t info_n, unsigned char *out, size_t out_n) {
    return cr_hash_len((int)h) && !cr_hkdf_expand((int)h, prk, prk_n, info, info_n, out, out_n) ? 0 : SC_EINVAL;
}
int sc_hkdf(enum sc_hash h, const void *salt, size_t salt_n, const void *ikm, size_t ikm_n,
            const void *info, size_t info_n, unsigned char *out, size_t out_n) {
    unsigned char prk[SC_HASH_MAX];
    int rc = sc_hkdf_extract(h, salt, salt_n, ikm, ikm_n, prk);
    if (rc == 0) rc = sc_hkdf_expand(h, prk, sc_hash_len(h), info, info_n, out, out_n);
    cr_wipe(prk, sizeof prk);
    return rc;
}

/* ---- AEAD ------------------------------------------------------------------------------------ */

size_t sc_aead_key_len(enum sc_aead_alg a) {
    switch (a) {
        case SC_AES128_GCM: return 16;
        case SC_AES256_GCM: return 32;
        case SC_CHACHA20_POLY1305: return 32;
    }
    return 0;
}
int sc_aead_aes_hw(void) { return (cr_cpu() & CR_CPU_AES) != 0; }
int sc_aead_setkey(struct sc_aead *k, enum sc_aead_alg a, const unsigned char *key) {
    const size_t kn = sc_aead_key_len(a);
    k->alg = 0;
    if (!kn) return SC_EINVAL;
    if (a == SC_CHACHA20_POLY1305) memcpy(k->st, key, 32);
    else if (cr_gcm_init((struct cr_gcm *)k->st, key, kn)) return SC_EINVAL;
    k->alg = (int)a;
    return 0;
}
void sc_aead_free(struct sc_aead *k) {
    if (!k->alg) return;
    cr_wipe(k->st, k->alg == SC_CHACHA20_POLY1305 ? 32 : sizeof(struct cr_gcm));
    k->alg = 0;
}
int sc_aead_seal(struct sc_aead *k, const unsigned char nonce[12],
                 const void *aad, size_t aad_n, unsigned char *buf, size_t n, unsigned char tag[16]) {
    if (TOO_LONG(n) || TOO_LONG(aad_n)) return SC_EINVAL;
    if (k->alg == SC_CHACHA20_POLY1305) cr_chapoly_seal(k->st, nonce, aad, aad_n, buf, buf, n, tag);
    else if (k->alg) cr_gcm_seal((const struct cr_gcm *)k->st, nonce, aad, aad_n, buf, buf, n, tag);
    else return SC_EINVAL;
    return 0;
}
int sc_aead_open(struct sc_aead *k, const unsigned char nonce[12],
                 const void *aad, size_t aad_n, unsigned char *buf, size_t n, const unsigned char tag[16]) {
    if (!k->alg || TOO_LONG(n) || TOO_LONG(aad_n)) return SC_EINVAL;
    const int rc = k->alg == SC_CHACHA20_POLY1305
                 ? cr_chapoly_open(k->st, nonce, aad, aad_n, buf, buf, n, tag)
                 : cr_gcm_open((const struct cr_gcm *)k->st, nonce, aad, aad_n, buf, buf, n, tag);
    return rc ? SC_EAUTH : 0;
}

/* ---- AES-256-CTR ----------------------------------------------------------------------------- */

struct ctr { struct cr_aes k; unsigned char ctr[16], ks[16]; unsigned used; };
_Static_assert(sizeof(struct ctr) <= SC_AESCTR_CTX_SIZE, "контекст AES-CTR не помещается в SC_AESCTR_CTX_SIZE");

int sc_aesctr_init(struct sc_aesctr *c, const unsigned char key[32], const unsigned char iv[16]) {
    struct ctr *s = (struct ctr *)c->st;
    cr_aes_init(&s->k, key, 32);
    memcpy(s->ctr, iv, 16);
    s->used = 16;
    c->ready = 1;
    return 0;
}
/* Целые блоки. cr_aes_ctr32 считает 32 бита, а счётчик MTProto — 128: на границе перенос делается здесь. */
static void ctr_blocks(struct ctr *s, const unsigned char *in, unsigned char *out, size_t blocks) {
    while (blocks) {
        const uint64_t room = 0x100000000ull - cr_ld32be(s->ctr + 12);
        const size_t m = blocks < room ? blocks : (size_t)room;
        cr_aes_ctr32(&s->k, s->ctr, in, out, m);
        if (m == room) for (int i = 11; i >= 0 && !++s->ctr[i]; i--) ;
        in += 16 * m; out += 16 * m; blocks -= m;
    }
}
int sc_aesctr_xor(struct sc_aesctr *c, const unsigned char *in, unsigned char *out, size_t n) {
    struct ctr *s = (struct ctr *)c->st;
    if (!c->ready) return SC_EINVAL;
    while (n && s->used < 16) { *out++ = *in++ ^ s->ks[s->used++]; n--; }
    ctr_blocks(s, in, out, n / 16);
    in += n & ~(size_t)15; out += n & ~(size_t)15; n &= 15;
    if (n) {
        static const unsigned char zero[16];
        ctr_blocks(s, zero, s->ks, 1);
        for (s->used = 0; s->used < n; s->used++) out[s->used] = in[s->used] ^ s->ks[s->used];
    }
    return 0;
}
void sc_aesctr_free(struct sc_aesctr *c) {
    if (!c->ready) return;
    cr_wipe(c->st, sizeof(struct ctr));
    c->ready = 0;
}

int sc_aes_block(const unsigned char *key, size_t key_n, int decrypt,
                 const unsigned char in[16], unsigned char out[16]) {
    struct cr_aes k;
    if (decrypt) return cr_aes_dec(key, key_n, in, out) ? SC_EINVAL : 0;
    if (cr_aes_init(&k, key, key_n)) return SC_EINVAL;
    cr_aes_enc(&k, in, out);
    cr_wipe(&k, sizeof k);
    return 0;
}

/* ---- XChaCha20-Poly1305 ---------------------------------------------------------------------- */

int sc_chacha_xor(const unsigned char key[32], const unsigned char nonce[12], unsigned char *buf, size_t n) {
    if (TOO_LONG(n)) return SC_EINVAL;
    cr_chacha20(key, 0, nonce, buf, buf, n);
    return 0;
}
/* Подключ HChaCha20 от первых 16 байт nonce, остальные 8 — в хвосте обычного. */
static void xkey(unsigned char sub[32], unsigned char n12[12], const unsigned char key[32], const unsigned char nonce[24]) {
    cr_hchacha20(sub, key, nonce);
    memset(n12, 0, 4);
    memcpy(n12 + 4, nonce + 16, 8);
}
int sc_xchacha_seal(const unsigned char key[32], const unsigned char nonce[24],
                    const void *aad, size_t aad_n, const unsigned char *in, size_t n, unsigned char *out) {
    unsigned char sub[32], n12[12];
    if (TOO_LONG(n) || TOO_LONG(aad_n)) return SC_EINVAL;
    xkey(sub, n12, key, nonce);
    cr_chapoly_seal(sub, n12, aad, aad_n, in, out, n, out + n);
    cr_wipe(sub, sizeof sub);
    return 0;
}
int sc_xchacha_open(const unsigned char key[32], const unsigned char nonce[24],
                    const void *aad, size_t aad_n, const unsigned char *in, size_t n, unsigned char *out) {
    unsigned char sub[32], n12[12], tag[16];
    if (n < 16 || TOO_LONG(n) || TOO_LONG(aad_n)) return SC_EINVAL;
    memcpy(tag, in + n - 16, 16);
    xkey(sub, n12, key, nonce);
    const int rc = cr_chapoly_open(sub, n12, aad, aad_n, in, out, n - 16, tag);
    cr_wipe(sub, sizeof sub);
    return rc ? SC_EAUTH : 0;
}

/* ---- SHAKE128 потоком -------------------------------------------------------------------------- */

int sc_shake128_init(struct sc_shake *s, const void *in, size_t n) {
    struct cr_keccak *k = (struct cr_keccak *)s->st;
    cr_keccak_init(k, CR_SHAKE128_RATE);
    cr_keccak_absorb(k, in, n);
    cr_keccak_pad(k, 0x1f);
    s->pos = SC_SHAKE128_RATE;                              /* blk больше не нужен: губка помнит место сама */
    s->ready = 1;
    return 0;
}
int sc_shake128_read(struct sc_shake *s, unsigned char *out, size_t n) {
    if (!s->ready) return SC_EINVAL;
    cr_keccak_squeeze((struct cr_keccak *)s->st, out, n);
    return 0;
}
void sc_shake128_free(struct sc_shake *s) {
    if (!s->ready) return;
    cr_wipe(s, sizeof *s);
}

/* ---- X25519 и Ed25519 -------------------------------------------------------------------------- */

int sc_x25519(unsigned char out[32], const unsigned char scalar[32], const unsigned char point[32]) {
    static const unsigned char zero[32];
    cr_x25519(out, scalar, point);
    /* Точка малого порядка даёт нулевой секрет, известный кому угодно (RFC 7748, 6.1). */
    return cr_verdict(cr_diff(out, zero, 32)) ? 0 : SC_ECRYPTO;
}
int sc_x25519_base(unsigned char pub[32], const unsigned char scalar[32]) {
    cr_x25519_base(pub, scalar);
    return 0;
}
int sc_ed25519_verify(const unsigned char pk[SC_ED25519_PK], const unsigned char *msg, size_t msg_n,
                      const unsigned char sig[SC_ED25519_SIG]) {
    if (TOO_LONG(msg_n)) return SC_EINVAL;
    const int rc = cr_ed25519_verify(pk, msg, msg_n, sig);
    return rc == 0 ? 0 : rc == -2 ? SC_EPARSE : SC_ESIG;
}

/* ---- ML-KEM-768 и ML-DSA-65 ---------------------------------------------------------------------- */

int sc_mlkem768_keygen(unsigned char ek[SC_MLKEM768_EK], unsigned char dk[SC_MLKEM768_DK],
                       const unsigned char seed[SC_MLKEM768_SEED]) {
    return cr_mlkem768_keygen(ek, dk, seed) ? SC_ECRYPTO : 0;
}
int sc_mlkem768_ek_check(const unsigned char ek[SC_MLKEM768_EK]) { return cr_mlkem768_ek_check(ek) ? SC_EPARSE : 0; }
int sc_mlkem768_encaps(unsigned char ct[SC_MLKEM768_CT], unsigned char ss[SC_MLKEM768_SS],
                       const unsigned char ek[SC_MLKEM768_EK], const unsigned char rnd[SC_MLKEM768_RND]) {
    if (cr_mlkem768_ek_check(ek)) return SC_EPARSE;
    return cr_mlkem768_encaps(ct, ss, ek, rnd) ? SC_ECRYPTO : 0;
}
int sc_mlkem768_decaps(unsigned char ss[SC_MLKEM768_SS], const unsigned char dk[SC_MLKEM768_DK],
                       const unsigned char ct[SC_MLKEM768_CT]) {
    return cr_mlkem768_decaps(ss, dk, ct) ? SC_EPARSE : 0;
}
int sc_mldsa65_verify(const unsigned char pk[SC_MLDSA65_PK], const unsigned char *msg, size_t msg_n,
                      const unsigned char *sig, size_t sig_n) {
    if (TOO_LONG(msg_n)) return SC_EINVAL;
    return sig_n == SC_MLDSA65_SIG && !cr_mldsa65_verify(pk, msg, msg_n, sig) ? 0 : SC_ESIG;
}

/* ---- BLAKE3 -------------------------------------------------------------------------------------- */

void sc_blake3_hash(unsigned char out[32], const void *in, size_t n) { b3_hash(out, in, n); }
void sc_blake3_derive_key(unsigned char *out, size_t out_n, const void *ctx, size_t ctx_n,
                          const void *material, size_t material_n) {
    b3_derive_key(out, out_n, ctx, ctx_n, material, material_n);
}

/* ---- ECDSA P-256 ----------------------------------------------------------------------------------- */

int sc_p256_keygen(unsigned char priv[32], unsigned char pub[65]) { return cr_ec_keygen(CR_P256, priv, pub) ? SC_ECRYPTO : 0; }
int sc_p256_public(const unsigned char priv[32], unsigned char pub[65]) { return cr_ec_public(CR_P256, priv, pub) ? SC_EPARSE : 0; }
int sc_p256_sign(const unsigned char priv[32], const unsigned char digest[32], unsigned char *sig, size_t *sig_n) {
    unsigned char r[32], s[32];
    if (cr_p256_sign(priv, digest, r, s)) return SC_EPARSE;
    *sig_n = cr_ecdsa_der(r, s, 32, sig);
    return 0;
}

/* ---- сертификаты -------------------------------------------------------------------------------------- */

int sc_cert_verify_sig(const unsigned char *cert_der, size_t cert_n, enum sc_sig_alg alg, enum sc_hash h,
                       const unsigned char *digest, size_t digest_n, const unsigned char *sig, size_t sig_n) {
    static const unsigned char type[] = { 0, CR_SIG_PKCS1, CR_SIG_PSS, CR_SIG_ECDSA };
    struct cr_key k;
    if (!cert_der || !digest || !sig || !digest_n || digest_n != sc_hash_len(h) || (int)alg < 1 || (int)alg > 3) return SC_EINVAL;
    if (cr_x509_key(&k, cert_der, cert_n) || k.type != (alg == SC_SIG_ECDSA ? CR_KEY_EC : CR_KEY_RSA)) return SC_EPARSE;
    return cr_key_verify(&k, type[alg], (int)h, digest, sig, sig_n) ? SC_ESIG : 0;
}

/* struct sc_roots снаружи не определён нигде: это cr_roots под именем слоя. */
int sc_roots_load(struct sc_roots **out, const unsigned char *pem, size_t n) {
    *out = NULL;
    if (!pem || !n) return SC_EINVAL;
    *out = (struct sc_roots *)cr_roots_pem(pem, n);
    return *out ? 0 : SC_EPARSE;
}
int sc_roots_load_der(struct sc_roots **out, const unsigned char *der, size_t n) {
    *out = NULL;
    if (!der || !n) return SC_EINVAL;
    *out = (struct sc_roots *)cr_roots_der(der, n);
    return *out ? 0 : SC_EPARSE;
}
void sc_roots_free(struct sc_roots *r) { cr_roots_free((struct cr_roots *)r); }

int sc_chain_verify(struct sc_roots *r, const unsigned char *const *der, const size_t *der_n,
                    size_t count, const char *host) {
    if (!r || !der || !der_n || !count || !host || !host[0]) return SC_EINVAL;
    for (size_t i = 0; i < count; i++) if (!der[i] || !der_n[i]) return SC_EINVAL;
    switch (cr_x509_verify((const struct cr_roots *)r, der, der_n, count, host, (int64_t)time(NULL))) {
        case CR_X509_OK: return 0;
        case CR_X509_EPARSE: return SC_EPARSE;
        case CR_X509_ENOMEM: return SC_ENOMEM;
    }
    return SC_ECHAIN;
}
