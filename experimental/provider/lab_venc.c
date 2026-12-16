/* SPDX-License-Identifier: GPL-3.0-only
 * Source-linked D1 lab host. All secrets and record IO stay on one shard.
 * Wire counterpart of src/proto/transport/trvenc.c. */
#include "lab_venc.h"
#include "vless/encryption.h"
#include "scrypto.h"
#include "wipe.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#define RELAYS 3
#define TICKETS 32
#define REUSES 64
struct relay_key {
    uint8_t pub[1184], priv[2400], hash[32];
    size_t wire, public_n;
};
struct ticket {
    uint8_t id[16], secret[64], used[REUSES][32];
    unsigned count;
    time_t expiry;
};
struct lab_venc_config {
    struct relay_key keys[RELAYS];
    struct ticket tickets[TICKETS];
    unsigned nkeys, next;
    size_t hello;
    int mask, resume, require_chacha;
};
struct cipher {
    struct sc_aead key;
    struct sc_aesctr mask;
    uint8_t nonce[12];
};
struct lab_venc {
    struct lab_venc_config *cfg;
    struct steer_lab_tls *transport;
    lab_transport_io io;
    enum { RELAY, EXCHANGE, REPLY, PAD_LEN, PAD, HEADER, BODY } phase;
    struct cipher first, rx, tx;
    enum sc_aead_alg alg;
    uint8_t iv[16], united[96], ticket[16];
    uint8_t in[5+VL_CIPHER_MAX], out[5+VL_WRITE_MAX+16];
    size_t have, need, pos, end, pending, sent, body;
    int resumed, read_direct, failed;
};
static int random_fill(uint8_t *p, size_t n)
{
    while (n) {
        ssize_t got = getrandom(p,n,0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -1;
        p += got; n -= (size_t)got;
    }
    return 0;
}
static int different(const uint8_t *a, const uint8_t *b, size_t n)
{
    unsigned diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= a[i]^b[i];
    return diff != 0;
}
static int load_relay(struct relay_key *k, const char *s, size_t n)
{
    const char digits[] = "0123456789abcdef";
    uint8_t seed[64] = {0};
    int rc = -1;
    if (n != 64 && n != 128) return -1;
    for (size_t i = 0; i < n; ++i) {
        const char *digit = strchr(digits,s[i]);
        if (!digit) goto done;
        seed[i/2] = (uint8_t)(seed[i/2]*16 + (digit-digits));
    }
    if (!different(seed,(uint8_t[64]){0},64)) goto done;
    if (n == 64) {
        memcpy(k->priv,seed,32);
        if (sc_x25519_base(k->pub,k->priv)) goto done;
        k->public_n = k->wire = 32;
    } else {
        if (sc_mlkem768_keygen(k->pub,k->priv,seed)) goto done;
        k->public_n = 1184; k->wire = 1088;
    }
    sc_blake3_hash(k->hash,k->pub,k->public_n);
    rc = 0;
done:
    steer_wipe(seed,sizeof seed);
    return rc;
}
struct lab_venc_config *lab_venc_configure(const char *keys, const char *mode, int tickets)
{
    if (!keys || !mode) return NULL;
    struct lab_venc_config *c = calloc(1,sizeof *c);
    if (!c) return NULL;
    c->resume = tickets;
    /* The interop test disables AES in the peer. Assert the actually
     * authenticated suite instead of inferring it from a CPU flag. */
    c->require_chacha = getenv("STEER_LAB_VENC_REQUIRE_CHACHA") != NULL;
    if (!strcmp(mode,"xorpub")) c->mask = 1;
    else if (!strcmp(mode,"random")) c->mask = 2;
    else if (strcmp(mode,"native")) goto fail;
    c->hello = 16+18;
    for (;;) {
        size_t n = strcspn(keys,",");
        if (c->nkeys == RELAYS || load_relay(c->keys+c->nkeys,keys,n)) goto fail;
        c->hello += c->keys[c->nkeys++].wire;
        if (!keys[n]) return c;
        c->hello += 32;
        keys += n+1;
    }
fail:
    lab_venc_clear(c);
    return NULL;
}
void lab_venc_clear(struct lab_venc_config *c)
{
    if (c) { steer_wipe(c,sizeof *c); free(c); }
}
struct lab_venc *lab_venc_open(struct lab_venc_config *cfg, struct steer_lab_tls *t, lab_transport_io io)
{
    struct lab_venc *v = calloc(1,sizeof *v);
    if (v) { v->cfg = cfg; v->transport = t; v->io = io; v->need = cfg->hello; }
    return v;
}
static void clear_cipher(struct cipher *c)
{
    sc_aead_free(&c->key);
    sc_aesctr_free(&c->mask);
    steer_wipe(c,sizeof *c);
}
void lab_venc_close(struct lab_venc *v)
{
    if (!v) return;
    clear_cipher(&v->first); clear_cipher(&v->rx); clear_cipher(&v->tx);
    steer_wipe(v,sizeof *v); free(v);
}
static int ctr(struct sc_aesctr *mask, const uint8_t *secret, size_t n, const uint8_t *iv)
{
    uint8_t key[32];
    sc_blake3_derive_key(key,32,"VLESS",5,secret,n);
    int rc = sc_aesctr_init(mask,key,iv);
    steer_wipe(key,sizeof key);
    return rc;
}
static int derive(struct cipher *c, enum sc_aead_alg alg, const uint8_t *ctx, size_t len,
                  const uint8_t *secret, size_t n)
{
    uint8_t key[32];
    sc_blake3_derive_key(key,32,ctx,len,secret,n);
    int rc = sc_aead_setkey(&c->key,alg,key);
    steer_wipe(key,sizeof key);
    return rc;
}
static int record(struct cipher *c, int seal, uint8_t *p, size_t n, const uint8_t *aad)
{
    int i = 11;
    while (i >= 0 && ++c->nonce[i] == 0) --i;
    if (i < 0) return -1;
    if (seal) return sc_aead_seal(&c->key,c->nonce,aad,aad ? 5 : 0,p,n,p+n);
    return sc_aead_open(&c->key,c->nonce,aad,aad ? 5 : 0,p,n,p+n);
}
static int relays(struct lab_venc *v)
{
    struct sc_aesctr mask = {0}, chain = {0};
    uint8_t *p = v->in+16, *nfs = v->united+64, length[18];
    int rc = -1;
    memcpy(v->iv,v->in,16);
    for (unsigned i = 0; i < v->cfg->nkeys; ++i) {
        struct relay_key *k = v->cfg->keys+i;
        if (i) {
            if (ctr(&chain,nfs,32,v->iv) || sc_aesctr_xor(&chain,p,p,64) ||
                different(p,k->hash,32)) goto done;
            sc_aesctr_free(&chain);
            p += 32;
        }
        if (v->cfg->mask) {
            if (ctr(&mask,k->pub,k->public_n,v->iv) || sc_aesctr_xor(&mask,p,p,k->wire)) goto done;
            sc_aesctr_free(&mask);
        }
        if (k->wire == 32) {
            if (p[31] > 127 || sc_x25519(nfs,k->priv,p)) goto done;
        } else if (sc_mlkem768_decaps(nfs,k->priv,p)) goto done;
        p += k->wire;
    }
    for (int attempt = 0; attempt < 2; ++attempt) {
        v->alg = attempt ? SC_CHACHA20_POLY1305 : SC_AES256_GCM;
        memcpy(length,p,18);
        if (derive(&v->first,v->alg,v->iv,16,nfs,32)) goto done;
        if (!record(&v->first,0,length,2,NULL)) {
            if (v->cfg->require_chacha && v->alg != SC_CHACHA20_POLY1305) goto done;
            v->need = length[0]*256u+length[1];
            if (v->need == 1232 || (v->cfg->resume && v->need == 32)) rc = 0;
            break;
        }
        clear_cipher(&v->first);
    }
done:
    sc_aesctr_free(&mask); sc_aesctr_free(&chain);
    return rc;
}
static int masks(struct lab_venc *v, const uint8_t *iv)
{
    return v->cfg->mask == 2 && (ctr(&v->rx.mask,v->united,96,v->iv) ||
                                 ctr(&v->tx.mask,v->united,96,iv));
}
static int exchange(struct lab_venc *v)
{
    uint8_t rnd[32], priv[32], max_nonce[12], *p = v->out;
    int rc = -1;
    memset(max_nonce,255,12);
    if (record(&v->first,0,v->in,1216,NULL) || sc_mlkem768_ek_check(v->in) ||
        random_fill(rnd,32) || sc_mlkem768_encaps(p,v->united,v->in,rnd) ||
        random_fill(priv,32) || sc_x25519_base(p+1088,priv) ||
        sc_x25519(v->united+32,priv,v->in+1184) ||
        derive(&v->rx,v->alg,v->in,1216,v->united,96) ||
        derive(&v->tx,v->alg,p,1120,v->united,96) ||
        sc_aead_seal(&v->first.key,max_nonce,NULL,0,p,1120,p+1120) ||
        random_fill(v->ticket,16)) goto done;
    v->ticket[0] = 0; v->ticket[1] = v->cfg->resume ? 60 : 0;
    if (masks(v,v->ticket)) goto done;
    p += 1136;
    memcpy(p,v->ticket,16);
    if (record(&v->tx,1,p,16,NULL)) goto done;
    p += 32;
    p[0] = 0; p[1] = 128;
    if (record(&v->tx,1,p,2,NULL) || random_fill(p+18,112) ||
        record(&v->tx,1,p+18,112,NULL)) goto done;
    v->pending = 1136+32+18+128;
    rc = 0;
done:
    steer_wipe(rnd,sizeof rnd); steer_wipe(priv,sizeof priv);
    return rc;
}
static time_t monotonic_seconds(void)
{
    struct timespec t;
    return clock_gettime(CLOCK_MONOTONIC,&t) ? -1 : t.tv_sec;
}
static int remember(struct lab_venc *v)
{
    if (!v->cfg->resume) return 0;
    time_t now = monotonic_seconds();
    if (now < 0) return -1;
    struct ticket *t = &v->cfg->tickets[v->cfg->next++ % TICKETS];
    steer_wipe(t,sizeof *t);
    memcpy(t->id,v->ticket,16); memcpy(t->secret,v->united,64);
    t->expiry = now+60;
    return 0;
}
static int resume(struct lab_venc *v)
{
    uint8_t encrypted[32];
    time_t now = monotonic_seconds();
    memcpy(encrypted,v->in,32);
    if (now < 0 || record(&v->first,0,v->in,16,NULL)) return -1;
    for (unsigned i = 0; i < TICKETS; ++i) {
        struct ticket *t = v->cfg->tickets+i;
        if (now >= t->expiry || different(t->id,v->in,16)) continue;
        if (t->count == REUSES) return -1;
        for (unsigned j = 0; j < t->count; ++j)
            if (!different(t->used[j],v->united+64,32)) return -1;
        memcpy(t->used[t->count++],v->united+64,32);
        memcpy(v->united,t->secret,64);
        if (random_fill(v->out,16) || derive(&v->rx,v->alg,encrypted,32,v->united,96) ||
            derive(&v->tx,v->alg,v->out,16,v->united,96) || masks(v,v->out)) return -1;
        v->pending = 16; v->resumed = 1;
        return 0;
    }
    return -1;
}
static int flush(struct lab_venc *v, uint32_t *interest)
{
    while (v->sent < v->pending) {
        int n = v->io(v->transport,1,v->out+v->sent,(uint32_t)(v->pending-v->sent),interest);
        if (n <= 0) return -1;
        v->sent += (size_t)n;
    }
    v->sent = v->pending = 0;
    return 0;
}
static void ready(struct lab_venc *v)
{
    clear_cipher(&v->first);
    steer_wipe(v->united,sizeof v->united);
    steer_wipe(v->ticket,sizeof v->ticket);
    v->phase = HEADER; v->need = 5;
}
static int read_step(struct lab_venc *v, uint32_t *interest)
{
    if (v->phase == REPLY) {
        if (flush(v,interest)) return -1;
        if (v->resumed) ready(v);
        else { v->phase = PAD_LEN; v->need = 18; }
    }
    if (v->need > sizeof v->in) return -1;
    while (v->have < v->need) {
        int n = v->io(v->transport,0,v->in+v->have,(uint32_t)(v->need-v->have),interest);
        if (n < 0) return -1;
        if (!n) return v->phase == HEADER && !v->have ? 0 : -1;
        v->have += (size_t)n;
    }
    v->have = 0;
    switch (v->phase) {
    case RELAY:
        if (relays(v)) return -1;
        v->phase = EXCHANGE; break;
    case EXCHANGE:
        if (v->need == 32 ? resume(v) : exchange(v)) return -1;
        v->phase = REPLY; break;
    case PAD_LEN:
        if (record(&v->first,0,v->in,2,NULL)) return -1;
        v->need = v->in[0]*256u+v->in[1];
        if (v->need < 16 || v->need > VL_CIPHER_MAX) return -1;
        v->phase = PAD; break;
    case PAD:
        if (record(&v->first,0,v->in,v->need-16,NULL) || remember(v)) return -1;
        ready(v); break;
    case HEADER:
        if (v->cfg->mask == 2 && sc_aesctr_xor(&v->rx.mask,v->in,v->in,5)) return -1;
        v->need = vl_cipher_length(v->in);
        if (!v->need) return -1;
        v->need += 5; v->have = 5; v->phase = BODY; break;
    case BODY:
        /* After an authenticated Vision DIRECT the peer sends inner TLS
         * records. The outer transport and random header mask stay active. */
        if (v->read_direct) {
            v->pos = 0; v->end = v->need;
        } else {
            if (record(&v->rx,0,v->in+5,v->need-21,v->in)) return -1;
            v->pos = 5; v->end = v->need-16;
        }
        v->phase = HEADER; v->need = 5; break;
    case REPLY: return -1;
    }
    return 1;
}
int lab_venc_switch_read(struct lab_venc *v)
{
    if (v->failed || v->phase != HEADER || v->have || v->pos != v->end || v->read_direct) return 0;
    v->read_direct = 1;
    return 1;
}
static int transfer_payload(struct lab_venc *v, int writing, uint8_t *buf, uint32_t size, uint32_t *interest)
{
    *interest = 0;
    if (writing) {
        if (v->phase != HEADER && v->phase != BODY) return -1;
        if (!v->pending) {
            v->body = size > VL_WRITE_MAX ? VL_WRITE_MAX : size;
            if (!vl_cipher_header(v->out,v->body)) return -1;
            memcpy(v->out+5,buf,v->body);
            if (record(&v->tx,1,v->out+5,v->body,v->out) ||
                (v->cfg->mask == 2 && sc_aesctr_xor(&v->tx.mask,v->out,v->out,5))) return -1;
            v->pending = v->body+21;
        }
        return flush(v,interest) ? -1 : (int)v->body;
    }
    while (v->pos == v->end) {
        int rc = read_step(v,interest);
        if (rc <= 0) return rc;
    }
    size_t n = v->end-v->pos;
    if (n > size) n = size;
    memcpy(buf,v->in+v->pos,n); v->pos += n;
    return (int)n;
}

int lab_venc_io(struct lab_venc *v, int writing, uint8_t *buf, uint32_t size, uint32_t *interest)
{
    *interest = 0;
    if (v->failed) return -1;
    int n = transfer_payload(v,writing,buf,size,interest);
    if (n < 0 && !*interest) v->failed = 1;
    return n;
}
