/* Криптобэкенд ngtcp2 на своей криптографии (src/crypt): AEAD пакетов, защита заголовка, HKDF, случайность.
 *
 * ngtcp2 не привязана к библиотеке: общая половина (crypto/shared.c) выводит ключи и собирает пакеты, а шифры
 * берёт у бэкенда — функций ngtcp2_crypto_* из ngtcp2_crypto.h и shared.h. Их готовые наборы у ngtcp2 — под
 * OpenSSL, BoringSSL, GnuTLS, wolfSSL; здесь — свой. TLS-половина бэкенда (кадры CRYPTO, параметры транспорта) — в
 * qcssl.c.
 *
 * Ключ разворачивается один раз на уровень и направление и лежит в куче: у AES-GCM это расписание ключа и
 * степени H, у ChaCha20-Poly1305 — сам ключ. */
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include "shared.h"                             /* ngtcp2/crypto: внутренние имена, которых ждёт shared.c */
#include "cr.h"
#include "qccrypto.h"
#include <stdlib.h>

#define TAG 16

struct qc_cipher { unsigned char key_n, chacha, md; };
static const struct qc_cipher AES128 = { 16, 0, CR_SHA256 }, AES256 = { 32, 0, CR_SHA384 }, CHACHA = { 32, 1, CR_SHA256 };
static const int SHA256 = CR_SHA256, SHA384 = CR_SHA384;
#define MD(md) (*(const int *)(md)->native_handle)

/* Наборы TLS 1.3 и пределы RFC 9001, 6.6. */
ngtcp2_crypto_ctx *qccrypto_suite(ngtcp2_crypto_ctx *ctx, unsigned suite) {
    const struct qc_cipher *c = suite == 0x1301 ? &AES128 : suite == 0x1302 ? &AES256 : suite == 0x1303 ? &CHACHA : NULL;
    if (!c) return NULL;
    ngtcp2_crypto_aead_init(&ctx->aead, (void *)c);
    ctx->md.native_handle = (void *)(c->md == CR_SHA384 ? &SHA384 : &SHA256);
    ctx->hp.native_handle = (void *)c;
    ctx->max_encryption = c->chacha ? NGTCP2_CRYPTO_MAX_ENCRYPTION_CHACHA20_POLY1305 : NGTCP2_CRYPTO_MAX_ENCRYPTION_AES_GCM;
    ctx->max_decryption_failure = c->chacha ? NGTCP2_CRYPTO_MAX_DECRYPTION_FAILURE_CHACHA20_POLY1305
                                            : NGTCP2_CRYPTO_MAX_DECRYPTION_FAILURE_AES_GCM;
    return ctx;
}

ngtcp2_crypto_aead *ngtcp2_crypto_aead_init(ngtcp2_crypto_aead *aead, void *native) {
    aead->native_handle = native;
    aead->max_overhead = TAG;
    return aead;
}
ngtcp2_crypto_aead *ngtcp2_crypto_aead_aes_128_gcm(ngtcp2_crypto_aead *aead) { return ngtcp2_crypto_aead_init(aead, (void *)&AES128); }
ngtcp2_crypto_aead *ngtcp2_crypto_aead_retry(ngtcp2_crypto_aead *aead) { return ngtcp2_crypto_aead_init(aead, (void *)&AES128); }
ngtcp2_crypto_md *ngtcp2_crypto_md_sha256(ngtcp2_crypto_md *md) {
    md->native_handle = (void *)&SHA256;
    return md;
}
ngtcp2_crypto_ctx *ngtcp2_crypto_ctx_initial(ngtcp2_crypto_ctx *ctx) {
    qccrypto_suite(ctx, 0x1301);
    ctx->max_encryption = 0;                    /* у ключей Initial предела нет: их знает каждый */
    ctx->max_decryption_failure = 0;
    return ctx;
}

size_t ngtcp2_crypto_md_hashlen(const ngtcp2_crypto_md *md) { return cr_hash_len(MD(md)); }
size_t ngtcp2_crypto_aead_keylen(const ngtcp2_crypto_aead *aead) { return ((const struct qc_cipher *)aead->native_handle)->key_n; }
size_t ngtcp2_crypto_aead_noncelen(const ngtcp2_crypto_aead *aead) { (void)aead; return 12; }

/* ---- пакеты -------------------------------------------------------------------------------------- */

/* Развёрнутый ключ пакетов или защиты заголовка. Память — по виду ключа, а не по самому длинному. */
struct qc_key {
    uint32_t size;
    unsigned char chacha;
    _Alignas(16) unsigned char k[];             /* struct cr_gcm, struct cr_aes или 32 байта ключа ChaCha20 */
};
#define GCM(key) ((struct cr_gcm *)(void *)(key)->k)
#define AES(key) ((struct cr_aes *)(void *)(key)->k)

static int key_new(void **out, const struct qc_cipher *c, const uint8_t *key, int header) {
    const size_t size = c->chacha ? 32 : header ? sizeof(struct cr_aes) : sizeof(struct cr_gcm);
    struct qc_key *k = malloc(sizeof *k + size);
    if (!k) return -1;
    k->size = (uint32_t)size;
    k->chacha = c->chacha;
    if (c->chacha) memcpy(k->k, key, 32);
    else if (header ? cr_aes_init(AES(k), key, c->key_n) : cr_gcm_init(GCM(k), key, c->key_n)) { free(k); return -1; }
    *out = k;
    return 0;
}
static void key_free(struct qc_key *k) {
    if (!k) return;
    cr_wipe(k->k, k->size);
    free(k);
}

int ngtcp2_crypto_aead_ctx_encrypt_init(ngtcp2_crypto_aead_ctx *ctx, const ngtcp2_crypto_aead *aead, const uint8_t *key, size_t noncelen) {
    return noncelen == 12 ? key_new(&ctx->native_handle, aead->native_handle, key, 0) : -1;
}
int ngtcp2_crypto_aead_ctx_decrypt_init(ngtcp2_crypto_aead_ctx *ctx, const ngtcp2_crypto_aead *aead, const uint8_t *key, size_t noncelen) {
    return ngtcp2_crypto_aead_ctx_encrypt_init(ctx, aead, key, noncelen);
}
void ngtcp2_crypto_aead_ctx_free(ngtcp2_crypto_aead_ctx *ctx) { key_free(ctx->native_handle); }
int ngtcp2_crypto_cipher_ctx_encrypt_init(ngtcp2_crypto_cipher_ctx *ctx, const ngtcp2_crypto_cipher *cipher, const uint8_t *key) {
    return key_new(&ctx->native_handle, cipher->native_handle, key, 1);
}
void ngtcp2_crypto_cipher_ctx_free(ngtcp2_crypto_cipher_ctx *ctx) { key_free(ctx->native_handle); }

int ngtcp2_crypto_encrypt(uint8_t *dest, const ngtcp2_crypto_aead *aead, const ngtcp2_crypto_aead_ctx *ctx, const uint8_t *in, size_t n,
                          const uint8_t *nonce, size_t noncelen, const uint8_t *aad, size_t aad_n) {
    const struct qc_key *k = ctx->native_handle;
    (void)aead; (void)noncelen;
    if (k->chacha) cr_chapoly_seal(k->k, nonce, aad, aad_n, in, dest, n, dest + n);
    else cr_gcm_seal(GCM(k), nonce, aad, aad_n, in, dest, n, dest + n);
    return 0;
}
int ngtcp2_crypto_decrypt(uint8_t *dest, const ngtcp2_crypto_aead *aead, const ngtcp2_crypto_aead_ctx *ctx, const uint8_t *in, size_t n,
                          const uint8_t *nonce, size_t noncelen, const uint8_t *aad, size_t aad_n) {
    const struct qc_key *k = ctx->native_handle;
    (void)aead; (void)noncelen;
    if (n < TAG) return -1;
    n -= TAG;
    return k->chacha ? cr_chapoly_open(k->k, nonce, aad, aad_n, in, dest, n, in + n)
                     : cr_gcm_open(GCM(k), nonce, aad, aad_n, in, dest, n, in + n);
}

/* Маска заголовка (RFC 9001, 5.4): блок AES над пробой или гамма ChaCha20 со счётчиком и nonce из неё. */
int ngtcp2_crypto_hp_mask(uint8_t *dest, const ngtcp2_crypto_cipher *hp, const ngtcp2_crypto_cipher_ctx *ctx, const uint8_t *sample) {
    static const uint8_t zero[NGTCP2_HP_MASKLEN];
    const struct qc_key *k = ctx->native_handle;
    uint8_t b[16];
    (void)hp;
    if (k->chacha) cr_chacha20(k->k, cr_ld32(sample), sample + 4, zero, dest, NGTCP2_HP_MASKLEN);
    else {
        cr_aes_enc(AES(k), sample, b);
        memcpy(dest, b, NGTCP2_HP_MASKLEN);
    }
    return 0;
}

/* ---- HKDF и случайность -------------------------------------------------------------------------- */

int ngtcp2_crypto_hkdf_extract(uint8_t *dest, const ngtcp2_crypto_md *md, const uint8_t *secret, size_t secretlen, const uint8_t *salt, size_t saltlen) {
    cr_hmac(MD(md), salt, saltlen, secret, secretlen, dest);
    return 0;
}
int ngtcp2_crypto_hkdf_expand(uint8_t *dest, size_t destlen, const ngtcp2_crypto_md *md, const uint8_t *secret, size_t secretlen,
                              const uint8_t *info, size_t infolen) {
    return cr_hkdf_expand(MD(md), secret, secretlen, info, infolen, dest, destlen);
}
int ngtcp2_crypto_hkdf(uint8_t *dest, size_t destlen, const ngtcp2_crypto_md *md, const uint8_t *secret, size_t secretlen,
                       const uint8_t *salt, size_t saltlen, const uint8_t *info, size_t infolen) {
    unsigned char prk[CR_HASH_MAX];
    cr_hmac(MD(md), salt, saltlen, secret, secretlen, prk);
    const int rc = cr_hkdf_expand(MD(md), prk, cr_hash_len(MD(md)), info, infolen, dest, destlen);
    cr_wipe(prk, sizeof prk);
    return rc;
}

int ngtcp2_crypto_random(uint8_t *data, size_t n) { return cr_random(data, n); }
int ngtcp2_crypto_get_path_challenge_data_cb(ngtcp2_conn *conn, uint8_t *data, void *user) {
    (void)conn; (void)user;
    return cr_random(data, NGTCP2_PATH_CHALLENGE_DATALEN) ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
int ngtcp2_crypto_get_path_challenge_data2_cb(ngtcp2_conn *conn, ngtcp2_path_challenge_data *data, void *user) {
    return ngtcp2_crypto_get_path_challenge_data_cb(conn, data->data, user);
}
