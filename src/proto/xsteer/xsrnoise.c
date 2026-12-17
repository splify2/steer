/* Noise IK и IKpsk1 для удалённого доступа: см. xsrnoise.h. */
#include <string.h>
#include "xsrnoise.h"
#include "reality.h"
#include "wipe.h"

static const char NAME_IK[] = "Noise_IK_25519_AESGCM_SHA256";
static const char NAME_PSK[] = "Noise_IKpsk1_25519_AESGCM_SHA256";

static void mix_hash(struct rn_hs *hs, const uint8_t *d, size_t n) {
    struct sc_hash_ctx c;
    sc_hash_init(&c, SC_SHA256);
    sc_hash_update(&c, hs->h, RN_HASH);
    sc_hash_update(&c, d, n);
    sc_hash_final(&c, hs->h);
    sc_hash_free(&c);
}

/* HKDF из спецификации Noise: HMAC-SHA256 с пустым info, до трёх выходов. */
static int hkdf(const uint8_t ck[RN_HASH], const uint8_t *ikm, size_t n,
                uint8_t o1[RN_HASH], uint8_t o2[RN_HASH], uint8_t o3[RN_HASH]) {
    uint8_t prk[RN_HASH], t[RN_HASH + 1];
    int rc = sc_hmac(SC_SHA256, ck, RN_HASH, ikm, n, prk);
    t[0] = 1;
    if (!rc) rc = sc_hmac(SC_SHA256, prk, RN_HASH, t, 1, o1);
    if (!rc) { memcpy(t, o1, RN_HASH); t[RN_HASH] = 2; rc = sc_hmac(SC_SHA256, prk, RN_HASH, t, RN_HASH + 1, o2); }
    if (!rc && o3) { memcpy(t, o2, RN_HASH); t[RN_HASH] = 3; rc = sc_hmac(SC_SHA256, prk, RN_HASH, t, RN_HASH + 1, o3); }
    steer_wipe(prk, sizeof prk);
    steer_wipe(t, sizeof t);
    return rc ? -1 : 0;
}

static int mix_key(struct rn_hs *hs, const uint8_t *ikm, size_t n) {
    uint8_t ck[RN_HASH], k[RN_HASH];
    if (hkdf(hs->ck, ikm, n, ck, k, NULL)) return -1;
    memcpy(hs->ck, ck, RN_HASH);
    memcpy(hs->k, k, RN_KEY);
    hs->has_k = 1;
    hs->n = 0;
    steer_wipe(ck, sizeof ck);
    steer_wipe(k, sizeof k);
    return 0;
}

static int mix_key_and_hash(struct rn_hs *hs, const uint8_t *ikm, size_t n) {
    uint8_t ck[RN_HASH], th[RN_HASH], k[RN_HASH];
    if (hkdf(hs->ck, ikm, n, ck, th, k)) return -1;
    memcpy(hs->ck, ck, RN_HASH);
    mix_hash(hs, th, RN_HASH);
    memcpy(hs->k, k, RN_KEY);
    hs->has_k = 1;
    hs->n = 0;
    steer_wipe(ck, sizeof ck);
    steer_wipe(th, sizeof th);
    steer_wipe(k, sizeof k);
    return 0;
}

static int mix_dh(struct rn_hs *hs, const uint8_t priv[RN_KEY], const uint8_t pub[RN_KEY]) {
    uint8_t dh[RN_KEY];
    int rc = x25519_shared_ext(priv, pub, dh) ? -1 : mix_key(hs, dh, RN_KEY);
    steer_wipe(dh, sizeof dh);
    return rc;
}

static void nonce(uint8_t out[12], uint64_t n) {
    memset(out, 0, 4);
    for (int i = 0; i < 8; i++) out[4 + i] = (uint8_t)(n >> (56 - 8 * i));
}

static int aead(const uint8_t key[RN_KEY], uint64_t n, const uint8_t *ad, size_t adn,
                const uint8_t *in, size_t len, uint8_t *out, int seal) {
    struct sc_aead a;
    uint8_t iv[12];
    if (sc_aead_setkey(&a, SC_AES256_GCM, key)) return -1;
    nonce(iv, n);
    int rc;
    if (seal) {
        if (len) memmove(out, in, len);
        rc = sc_aead_seal(&a, iv, ad, adn, out, len, out + len);
    } else {
        if (len < RN_TAG) { sc_aead_free(&a); return -1; }
        uint8_t tag[RN_TAG];
        memcpy(tag, in + len - RN_TAG, RN_TAG);
        if (len - RN_TAG) memmove(out, in, len - RN_TAG);
        rc = sc_aead_open(&a, iv, ad, adn, out, len - RN_TAG, tag);
        if (rc) steer_wipe(out, len - RN_TAG);
    }
    sc_aead_free(&a);
    return rc ? -1 : 0;
}

/* EncryptAndHash: ключ к этому месту всегда есть (после es). */
static int encrypt_hash(struct rn_hs *hs, const uint8_t *p, size_t n, uint8_t *out) {
    if (!hs->has_k || aead(hs->k, hs->n, hs->h, RN_HASH, p, n, out, 1)) return -1;
    hs->n++;
    mix_hash(hs, out, n + RN_TAG);
    return 0;
}

static int decrypt_hash(struct rn_hs *hs, const uint8_t *c, size_t n, uint8_t *out) {
    uint8_t h[RN_HASH];
    memcpy(h, hs->h, RN_HASH);
    if (!hs->has_k || n < RN_TAG) return -1;
    /* Хеш берётся от шифротекста: c может совпадать с out, поэтому сначала копия хеша. */
    struct sc_hash_ctx ctx;
    sc_hash_init(&ctx, SC_SHA256);
    sc_hash_update(&ctx, hs->h, RN_HASH);
    sc_hash_update(&ctx, c, n);
    uint8_t next[RN_HASH];
    sc_hash_final(&ctx, next);
    sc_hash_free(&ctx);
    if (aead(hs->k, hs->n, h, RN_HASH, c, n, out, 0)) return -1;
    hs->n++;
    memcpy(hs->h, next, RN_HASH);
    return 0;
}

int rn_init(struct rn_hs *hs, enum rn_mode mode, int initiator, const uint8_t s[RN_KEY],
            const uint8_t rs[RN_KEY], const uint8_t psk[RN_KEY], const uint8_t *prologue, size_t pn) {
    memset(hs, 0, sizeof *hs);
    hs->mode = mode;
    hs->initiator = initiator;
    const char *name = mode == RN_IKPSK1 ? NAME_PSK : NAME_IK;
    size_t ln = strlen(name);
    if (ln <= RN_HASH) memcpy(hs->h, name, ln);
    else sc_hash(SC_SHA256, name, ln, hs->h);
    memcpy(hs->ck, hs->h, RN_HASH);
    mix_hash(hs, prologue, pn);
    memcpy(hs->s, s, RN_KEY);
    if (xc_x25519_public(s, hs->s_pub)) return -1;
    if (mode == RN_IKPSK1) {
        if (!psk) return -1;
        memcpy(hs->psk, psk, RN_KEY);
    }
    if (initiator) {
        if (!rs) return -1;
        memcpy(hs->rs, rs, RN_KEY);
        mix_hash(hs, rs, RN_KEY);
    } else mix_hash(hs, hs->s_pub, RN_KEY);
    return 0;
}

static int take_e(struct rn_hs *hs, const uint8_t e[RN_KEY]) {
    if (e) memcpy(hs->e, e, RN_KEY);
    else if (xc_random(hs->e, RN_KEY)) return -1;
    return xc_x25519_public(hs->e, hs->e_pub) ? -1 : 0;
}

static int token_e(struct rn_hs *hs, const uint8_t pub[RN_KEY]) {
    mix_hash(hs, pub, RN_KEY);
    return hs->mode == RN_IKPSK1 ? mix_key(hs, pub, RN_KEY) : 0;
}

int rn_write1(struct rn_hs *hs, const uint8_t e[RN_KEY], const uint8_t *payload, size_t n,
              uint8_t *out, size_t cap, size_t *outn) {
    size_t need = RN_KEY + RN_KEY + RN_TAG + n + RN_TAG;
    if (!hs->initiator || cap < need || take_e(hs, e)) return -1;
    memcpy(out, hs->e_pub, RN_KEY);
    if (token_e(hs, hs->e_pub) || mix_dh(hs, hs->e, hs->rs) ||
        encrypt_hash(hs, hs->s_pub, RN_KEY, out + RN_KEY) || mix_dh(hs, hs->s, hs->rs) ||
        (hs->mode == RN_IKPSK1 && mix_key_and_hash(hs, hs->psk, RN_KEY)) ||
        encrypt_hash(hs, payload, n, out + RN_KEY + RN_KEY + RN_TAG)) return -1;
    *outn = need;
    return 0;
}

int rn_read1(struct rn_hs *hs, const uint8_t *msg, size_t n, uint8_t *payload, size_t cap, size_t *pn) {
    if (hs->initiator || n < RN_MSG1_MIN || cap < n - RN_MSG1_MIN) return -1;
    memcpy(hs->re, msg, RN_KEY);
    uint8_t spub[RN_KEY + RN_TAG];
    if (token_e(hs, hs->re) || mix_dh(hs, hs->s, hs->re)) return -1;
    memcpy(spub, msg + RN_KEY, sizeof spub);
    if (decrypt_hash(hs, spub, sizeof spub, spub)) return -1;
    memcpy(hs->rs, spub, RN_KEY);
    if (mix_dh(hs, hs->s, hs->rs) || (hs->mode == RN_IKPSK1 && mix_key_and_hash(hs, hs->psk, RN_KEY)))
        return -1;
    size_t cn = n - RN_KEY - RN_KEY - RN_TAG;
    if (decrypt_hash(hs, msg + RN_KEY + RN_KEY + RN_TAG, cn, payload)) return -1;
    *pn = cn - RN_TAG;
    return 0;
}

static int split(struct rn_hs *hs, struct rn_session *s) {
    uint8_t k1[RN_HASH], k2[RN_HASH];
    int rc = hkdf(hs->ck, NULL, 0, k1, k2, NULL);
    memset(s, 0, sizeof *s);
    if (!rc) rc = sc_aead_setkey(hs->initiator ? &s->tx : &s->rx, SC_AES256_GCM, k1) ? -1 : 0;
    if (!rc) rc = sc_aead_setkey(hs->initiator ? &s->rx : &s->tx, SC_AES256_GCM, k2) ? -1 : 0;
    s->ready = !rc;
    steer_wipe(k1, sizeof k1);
    steer_wipe(k2, sizeof k2);
    return rc;
}

int rn_write2(struct rn_hs *hs, const uint8_t e[RN_KEY], const uint8_t *payload, size_t n,
              uint8_t *out, size_t cap, size_t *outn, struct rn_session *s) {
    size_t need = RN_KEY + n + RN_TAG;
    if (hs->initiator || cap < need || take_e(hs, e)) return -1;
    memcpy(out, hs->e_pub, RN_KEY);
    if (token_e(hs, hs->e_pub) || mix_dh(hs, hs->e, hs->re) || mix_dh(hs, hs->e, hs->rs) ||
        encrypt_hash(hs, payload, n, out + RN_KEY) || split(hs, s)) return -1;
    *outn = need;
    return 0;
}

int rn_read2(struct rn_hs *hs, const uint8_t *msg, size_t n, uint8_t *payload, size_t cap, size_t *pn,
             struct rn_session *s) {
    if (!hs->initiator || n < RN_MSG2_MIN || cap < n - RN_MSG2_MIN) return -1;
    memcpy(hs->re, msg, RN_KEY);
    if (token_e(hs, hs->re) || mix_dh(hs, hs->e, hs->re) || mix_dh(hs, hs->s, hs->re) ||
        decrypt_hash(hs, msg + RN_KEY, n - RN_KEY, payload) || split(hs, s)) return -1;
    *pn = n - RN_MSG2_MIN;
    return 0;
}

void rn_sas(const uint8_t h[RN_HASH], char out[7]) {
    static const char label[] = "steer-remote sas";
    uint8_t d[RN_HASH];
    struct sc_hash_ctx c;
    sc_hash_init(&c, SC_SHA256);
    sc_hash_update(&c, label, sizeof label - 1);
    sc_hash_update(&c, h, RN_HASH);
    sc_hash_final(&c, d);
    sc_hash_free(&c);
    uint32_t v = ((uint32_t)d[0] << 24 | (uint32_t)d[1] << 16 | (uint32_t)d[2] << 8 | d[3]) % 1000000u;
    for (int i = 5; i >= 0; i--) { out[i] = (char)('0' + v % 10); v /= 10; }
    out[6] = 0;
}

int rn_seal(struct rn_session *s, const uint8_t *p, size_t n, uint8_t *out) {
    uint8_t iv[12];
    if (!s->ready || s->txn == UINT64_MAX) return -1;
    nonce(iv, s->txn);
    if (n) memmove(out, p, n);
    if (sc_aead_seal(&s->tx, iv, NULL, 0, out, n, out + n)) return -1;
    s->txn++;
    return 0;
}

int rn_open(struct rn_session *s, const uint8_t *c, size_t n, uint8_t *out) {
    uint8_t iv[12], tag[RN_TAG];
    if (!s->ready || n < RN_TAG || s->rxn == UINT64_MAX) return -1;
    nonce(iv, s->rxn);
    memcpy(tag, c + n - RN_TAG, RN_TAG);
    if (n - RN_TAG) memmove(out, c, n - RN_TAG);
    if (sc_aead_open(&s->rx, iv, NULL, 0, out, n - RN_TAG, tag)) {
        steer_wipe(out, n - RN_TAG);
        s->ready = 0;
        return -1;
    }
    s->rxn++;
    return 0;
}

void rn_hs_wipe(struct rn_hs *hs) { steer_wipe(hs, sizeof *hs); }

void rn_session_free(struct rn_session *s) {
    if (s->ready || s->tx.alg) sc_aead_free(&s->tx);
    if (s->ready || s->rx.alg) sc_aead_free(&s->rx);
    steer_wipe(s, sizeof *s);
}
