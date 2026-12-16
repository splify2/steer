/* SPDX-License-Identifier: GPL-3.0-only
 * D1 only. TLS 1.3 server flight for REALITY. Its mandatory Ed25519
 * CertificateVerify can be absent from the browser signature offer.
 * Ordinary TLS remains entirely in wolfSSL, including signature selection. */
#include "lab_reality.h"
#include "vless/reality.h"
#include "scrypto.h"
#include "wipe.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <wolfssl/wolfcrypt/ed25519.h>

struct lab_reality_config {
    uint8_t private_key[32], id[8];
    char sni[254];
};
struct traffic {
    struct sc_aead key;
    uint8_t iv[12];
    uint32_t seq;
};
struct lab_reality {
    struct lab_reality_config *cfg;
    int fd;
    enum { HELLO, FLIGHT, FINISHED, READY } phase;
    struct traffic rx, tx, client_hs;
    uint8_t expected[36], hello[VL_HELLO_LIMIT];
    size_t hello_n, finished_n;
    unsigned fragments, ccs, finished_diff;
    uint8_t in[5+16640], out[5+16384+17];
    size_t have, pos, end, sent, queued;
    uint32_t writing;
    int eof, failed;
};
static unsigned u16(const uint8_t *b) { return b[0]*256u + b[1]; }
static void put16(uint8_t *b, size_t x) { b[0] = (uint8_t)(x >> 8); b[1] = (uint8_t)x; }
static int random_bytes(uint8_t *p, size_t n)
{
    while (n) {
        ssize_t got = getrandom(p,n,0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) return -1;
        p += got; n -= (size_t)got;
    }
    return 0;
}
static int hex_bytes(const char *s, uint8_t *dst, size_t n)
{
    const char digits[] = "0123456789abcdef";
    if (!s || strlen(s) != n * 2) return -1;
    for (size_t i = 0; i < n; ++i) {
        const char *a = strchr(digits,s[2*i]), *b = strchr(digits,s[2*i+1]);
        if (!a || !b) return -1;
        dst[i] = (uint8_t)((a - digits)*16 + (b - digits));
    }
    return 0;
}
struct lab_reality_config *lab_reality_configure(const char *key, const char *id, const char *sni)
{
    struct lab_reality_config *cfg = calloc(1,sizeof *cfg);
    if (!cfg || !sni || !*sni || strlen(sni) >= sizeof cfg->sni ||
        hex_bytes(key,cfg->private_key,32) || !memcmp(cfg->private_key,(uint8_t[32]){0},32) ||
        hex_bytes(id,cfg->id,8)) {
        lab_reality_clear(cfg);
        return NULL;
    }
    strcpy(cfg->sni,sni);
    return cfg;
}
void lab_reality_clear(struct lab_reality_config *cfg)
{
    if (cfg) { steer_wipe(cfg,sizeof *cfg); free(cfg); }
}
struct lab_reality *lab_reality_open(struct lab_reality_config *cfg, int fd)
{
    struct lab_reality *r = calloc(1,sizeof *r);
    if (r) { r->cfg = cfg; r->fd = fd; }
    return r;
}
void lab_reality_close(struct lab_reality *r)
{
    if (!r) return;
    sc_aead_free(&r->rx.key); sc_aead_free(&r->tx.key); sc_aead_free(&r->client_hs.key);
    steer_wipe(r,sizeof *r); free(r);
}

/* RFC 8446 section 7.1, SHA-256 only. */
static int expand(uint8_t *out, size_t size, const uint8_t *key, const char *label, const uint8_t *hash)
{
    size_t n = strlen(label);
    uint8_t info[64] = {0,0,0,'t','l','s','1','3',' '};
    if (n > sizeof info - 42) return -1;
    info[1] = (uint8_t)size; info[2] = (uint8_t)(6+n);
    memcpy(info+9,label,n);
    info[9+n] = hash ? 32 : 0;
    if (hash) memcpy(info+10+n,hash,32);
    return sc_hkdf_expand(SC_SHA256,key,32,info,10+n+(hash ? 32 : 0),out,size);
}
static int traffic_key(struct traffic *t, const uint8_t *secret)
{
    uint8_t key[16];
    int rc = expand(key,16,secret,"key",NULL) || expand(t->iv,12,secret,"iv",NULL) ||
             sc_aead_setkey(&t->key,SC_AES128_GCM,key);
    steer_wipe(key,sizeof key);
    return rc;
}
static int crypt_record(struct traffic *t, uint8_t *record, size_t n, int seal)
{
    uint8_t iv[12];
    if (t->seq >= (1u<<24)) return -1; /* no KeyUpdate in this profile */
    memcpy(iv,t->iv,12);
    for (unsigned i = 0; i < 4; ++i) iv[11-i] ^= (uint8_t)(t->seq >> (8*i));
    t->seq++;
    uint8_t *b = record+5;
    if (seal) {
        record[0] = 23; record[1] = record[2] = 3; put16(record+3,n+16);
        return sc_aead_seal(&t->key,iv,record,5,b,n,b+n);
    }
    return sc_aead_open(&t->key,iv,record,5,b,n,b+n);
}

static int authenticate(struct lab_reality *r, struct vl_hello *h, uint8_t auth[32])
{
    uint8_t *b = r->hello, shared[32], sid[32], plain[16];
    struct sc_aead key = {0};
    time_t now = time(NULL);
    if (now < 0 || !vl_reality_hello(b,r->hello_n,r->cfg->sni,h) ||
        h->x25519 > r->hello_n - 32 || (h->hybrid && (r->hello_n < 1216 ||
        h->hybrid > r->hello_n - 1216))) return -1;
    memcpy(sid,b+39,32); memcpy(plain,sid,16); memset(b+39,0,32);
    int rc = sc_x25519(shared,r->cfg->private_key,b+h->x25519) ||
        sc_hkdf(SC_SHA256,b+6,20,shared,32,"REALITY",7,auth,32) ||
        sc_aead_setkey(&key,SC_AES256_GCM,auth) ||
        sc_aead_open(&key,b+26,b,r->hello_n,plain,16,sid+16) ||
        !vl_reality_authorize(plain,r->cfg->id,(uint64_t)now);
    memcpy(b+39,sid,32);
    sc_aead_free(&key);
    steer_wipe(shared,sizeof shared); steer_wipe(plain,sizeof plain);
    return rc;
}
static int digest(struct lab_reality *r, size_t sh, size_t flight, uint8_t *out)
{
    struct sc_hash_ctx hash = {0};
    int rc = sc_hash_init(&hash,SC_SHA256) || sc_hash_update(&hash,r->hello,r->hello_n) ||
        sc_hash_update(&hash,r->out+5,sh) || sc_hash_update(&hash,r->out+10+sh,flight) ||
        sc_hash_final(&hash,out);
    sc_hash_free(&hash);
    return rc;
}
/* Minimal v3 Ed25519 leaf, empty issuer and subject. Its BIT STRING is
 * HMAC-SHA512(authkey, public key). CertificateVerify signs the transcript. */
static size_t leaf(uint8_t *p, const uint8_t pub[32], const uint8_t auth[32])
{
    static const uint8_t tbs[] = {
        0xa0,3,2,1,2, 2,1,1, 0x30,5,6,3,0x2b,0x65,0x70, 0x30,0,
        0x30,30, 0x17,13,'2','0','0','1','0','1','0','0','0','0','0','0','Z',
        0x17,13,'4','9','1','2','3','1','2','3','5','9','5','9','Z',
        0x30,0, 0x30,42,0x30,5,6,3,0x2b,0x65,0x70,3,33,0
    };
    static const uint8_t sig[] = {0x30,5,6,3,0x2b,0x65,0x70,3,65,0};
    size_t body = sizeof tbs + 32, der = 5+body+sizeof sig+64;
    p[0] = 11; p[1] = 0; put16(p+2,der+9);
    p[4] = p[5] = 0; put16(p+6,der+5); p[8] = 0; put16(p+9,der);
    uint8_t *d = p+11;
    d[0] = 0x30; d[1] = 0x81; d[2] = (uint8_t)(der-3);
    d[3] = 0x30; d[4] = (uint8_t)body;
    memcpy(d+5,tbs,sizeof tbs); memcpy(d+5+sizeof tbs,pub,32);
    memcpy(d+5+body,sig,sizeof sig);
    if (sc_hmac(SC_SHA512,auth,32,pub,32,d+der-64)) return 0;
    put16(d+der,0);
    return 13+der;
}
static int flight(struct lab_reality *r)
{
    struct secrets {
        uint8_t auth[32], priv[32], shared[64], seed[32], early[32], derived[32], hs[32],
                client[32], server[32], master[32], fk[32], app[32];
    } s = {0};
    struct traffic hs = {0};
    struct vl_hello h;
    uint8_t pub[32], hash[32], empty[32], zero[32] = {0}, sign[130];
    ed25519_key sk;
    word32 siglen = 64;
    int rc = -1;
    if (wc_ed25519_init(&sk)) return -1;
    if (authenticate(r,&h,s.auth) || random_bytes(s.priv,32) || random_bytes(s.seed,32) ||
        wc_ed25519_import_private_only(s.seed,32,&sk) || wc_ed25519_make_public(&sk,pub,32) ||
        wc_ed25519_import_public(pub,32,&sk)) goto done;

    size_t pq = h.hybrid ? 1088 : 0, sh = 122+pq;
    uint8_t *p = r->out+5;
    memcpy(r->out,"\026\003\003",3); put16(r->out+3,sh);
    p[0] = 2; p[1] = 0; put16(p+2,sh-4); p[4] = p[5] = 3;
    if (random_bytes(p+6,32)) goto done;
    memcpy(p+38,r->hello+38,33); put16(p+71,0x1301); p[73] = 0;
    put16(p+74,46+pq); memcpy(p+76,"\0\053\0\2\3\4\0\063",8);
    put16(p+84,36+pq); put16(p+86,pq ? 0x11ec : 29); put16(p+88,32+pq);
    if (pq && (random_bytes(s.seed,32) || sc_mlkem768_ek_check(r->hello+h.hybrid) ||
        sc_mlkem768_encaps(p+90,s.shared,r->hello+h.hybrid,s.seed))) goto done;
    if (sc_x25519_base(p+90+pq,s.priv) ||
        sc_x25519(s.shared+(pq ? 32 : 0),s.priv,r->hello+(pq ? h.hybrid+1184 : h.x25519)) ||
        digest(r,sh,0,hash) || sc_hash(SC_SHA256,zero,0,empty) ||
        sc_hkdf_extract(SC_SHA256,zero,32,zero,32,s.early) ||
        expand(s.derived,32,s.early,"derived",empty) ||
        sc_hkdf_extract(SC_SHA256,s.derived,32,s.shared,pq ? 64 : 32,s.hs) ||
        expand(s.client,32,s.hs,"c hs traffic",hash) || expand(s.server,32,s.hs,"s hs traffic",hash) ||
        traffic_key(&r->client_hs,s.client) || traffic_key(&hs,s.server)) goto done;

    p = r->out+10+sh;
    memcpy(p,"\010\0\0\2\0\0",6);
    size_t cert = leaf(p+6,pub,s.auth), n = 6+cert;
    memset(sign,32,64);
    memcpy(sign+64,"TLS 1.3, server CertificateVerify",34);
    if (!cert || digest(r,sh,n,sign+98)) goto done;
    memcpy(p+n,"\017\0\0\104\010\007\0\100",8);
    if (wc_ed25519_sign_msg(sign,sizeof sign,p+n+8,&siglen,&sk) || siglen != 64) goto done;
    n += 72;
    memcpy(p+n,"\024\0\0\040",4);
    if (digest(r,sh,n,hash) || expand(s.fk,32,s.server,"finished",NULL) ||
        sc_hmac(SC_SHA256,s.fk,32,hash,32,p+n+4)) goto done;
    n += 36;
    memcpy(r->expected,"\024\0\0\040",4);
    if (digest(r,sh,n,hash) || expand(s.fk,32,s.client,"finished",NULL) ||
        sc_hmac(SC_SHA256,s.fk,32,hash,32,r->expected+4) ||
        expand(s.derived,32,s.hs,"derived",empty) ||
        sc_hkdf_extract(SC_SHA256,s.derived,32,zero,32,s.master) ||
        expand(s.app,32,s.master,"c ap traffic",hash) || traffic_key(&r->rx,s.app) ||
        expand(s.app,32,s.master,"s ap traffic",hash) || traffic_key(&r->tx,s.app)) goto done;
    p[n++] = 22;
    if (crypt_record(&hs,p-5,n,1)) goto done;
    r->queued = 10+sh+n+16;
    rc = 0;
done:
    wc_ed25519_free(&sk);
    sc_aead_free(&hs.key);
    steer_wipe(&s,sizeof s);
    steer_wipe(r->hello,sizeof r->hello);
    return rc;
}

static int transfer(struct lab_reality *r, int writing, size_t total, uint32_t *interest)
{
    size_t *off = writing ? &r->sent : &r->have;
    while (*off < total) {
        ssize_t n = writing ? send(r->fd,r->out+*off,total-*off,MSG_NOSIGNAL) :
                              recv(r->fd,r->in+*off,total-*off,0);
        if (n > 0) { *off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            *interest = writing ? EPOLLOUT : EPOLLIN | EPOLLRDHUP;
        return -1;
    }
    return 0;
}
static int read_record(struct lab_reality *r, uint32_t *interest)
{
    uint8_t *b = r->in;
    if (transfer(r,0,5,interest)) return -1;
    size_t n = u16(b+3);
    if (!n || n > sizeof r->in-5 ||
        (b[0] == 23 && n > VL_REALITY_INNER_MAX + 16) || b[1] != 3 ||
        (b[2] != 3 && !(r->phase == HELLO && b[2] == 1)) ||
        transfer(r,0,n+5,interest)) return -1;
    r->have = 0;
    if (r->phase == HELLO) {
        if (b[0] != 22 || n > sizeof r->hello-r->hello_n || ++r->fragments > 128) return -1;
        memcpy(r->hello+r->hello_n,b+5,n); r->hello_n += n;
        if (r->hello_n < 4 || r->hello_n < 4 + u16(r->hello+2)) return 0;
        if (flight(r)) return -1;
        r->phase = FLIGHT;
        return 0;
    }
    if (r->phase == FINISHED && b[0] == 20 && n == 1 && b[5] == 1 && !r->ccs++) return 0;
    if (b[0] != 23 || n < 17 ||
        crypt_record(r->phase == FINISHED ? &r->client_hs : &r->rx,b,n-16,0)) return -1;
    n = vl_reality_inner(b+5,n-16);
    if (!n) return -1;
    uint8_t type = b[4+n--];
    if (r->phase == FINISHED) {
        if (type != 22 || !n || n > sizeof r->expected-r->finished_n) return -1;
        for (size_t i = 0; i < n; ++i)
            r->finished_diff |= b[5+i] ^ r->expected[r->finished_n+i];
        r->finished_n += n;
        if (r->finished_n == sizeof r->expected) {
            if (r->finished_diff) return -1;
            sc_aead_free(&r->client_hs.key);
            r->phase = READY;
        }
    } else if (type == 23) {
        r->pos = 5; r->end = 5+n;
    } else if (type == 21 && n == 2 && b[5] == 1 && !b[6]) r->eof = 1;
    else return -1;
    return 0;
}
int lab_reality_io(struct lab_reality *r, int writing, uint8_t *buf, uint32_t size,
                   uint32_t *interest)
{
    *interest = 0;
    if (r->failed) return -1;
    if (writing) {
        if (r->phase != READY || size > 16384) return -1;
        if (!r->queued) {
            memcpy(r->out+5,buf,size); r->out[5+size] = 23;
            if (crypt_record(&r->tx,r->out,size+1,1)) return -1;
            r->queued = size+22; r->writing = size;
        }
        if (size != r->writing || transfer(r,1,r->queued,interest)) return -1;
        r->sent = r->queued = 0;
        return (int)size;
    }
    while (r->pos == r->end && !r->eof) {
        if (r->phase == FLIGHT) {
            if (transfer(r,1,r->queued,interest)) return -1;
            r->sent = r->queued = 0; r->phase = FINISHED;
        }
        if (read_record(r,interest)) {
            /* Only pending IO is retryable. Never use a failed traffic key again. */
            if (!*interest) r->failed=1;
            return -1;
        }
    }
    size_t n = r->end-r->pos;
    if (n > size) n = size;
    memcpy(buf,r->in+r->pos,n); r->pos += n;
    return (int)n;
}
int lab_reality_shutdown(struct lab_reality *r)
{
    uint32_t interest;
    if (r->failed || r->phase != READY || r->queued) return 0;
    memcpy(r->out+5,"\1\0\025",3);
    return !crypt_record(&r->tx,r->out,3,1) && !transfer(r,1,24,&interest);
}
