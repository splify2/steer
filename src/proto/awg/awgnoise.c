/* WireGuard Noise IKpsk2. Нет собственного обмена ключами или шифра.
 * BLAKE2s (RFC 7693) в сборке wolfSSL Steer нет. Здесь нужны две
 * длины результата и ключевой режим MAC, обрезать BLAKE2s-256 нельзя. */
#include <time.h>
#include "awgwire.h"

static const uint32_t iv[8] = {
    0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
};
static uint32_t ror(uint32_t x, unsigned n) { return x>>n | x<<(32-n); }
static void g(uint32_t v[16], int a, int b, int c, int d, uint32_t x, uint32_t y) {
    v[a] += v[b]+x; v[d] = ror(v[d]^v[a],16);
    v[c] += v[d];   v[b] = ror(v[b]^v[c],12);
    v[a] += v[b]+y; v[d] = ror(v[d]^v[a],8);
    v[c] += v[d];   v[b] = ror(v[b]^v[c],7);
}
static void block(uint32_t h[8], const uint8_t *in, uint64_t count, int last) {
    static const uint8_t sigma[10][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},
        {14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},
        {7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},
        {2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},
        {13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},
        {10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}
    };
    uint32_t v[16], m[16];
    memcpy(v,h,32); memcpy(v+8,iv,32);
    v[12] ^= (uint32_t)count; v[13] ^= count>>32;
    if (last) v[14] = ~v[14];
    for (int i=0;i<16;i++) m[i]=aw_get(in+4*i);
    for (int r=0;r<10;r++) {
        const uint8_t *s=sigma[r];
        for (int i=0;i<4;i++) g(v,i,i+4,i+8,i+12,m[s[i*2]],m[s[i*2+1]]);
        for (int i=0;i<4;i++) g(v,i,4+(i+1)%4,8+(i+2)%4,12+(i+3)%4,m[s[8+i*2]],m[s[9+i*2]]);
    }
    for (int i=0;i<8;i++) h[i]^=v[i]^v[8+i];
    steer_wipe(v,sizeof v); steer_wipe(m,sizeof m);
}
void aw_blake(uint8_t *out, size_t len, const uint8_t *key, size_t kn, const void *in, size_t n) {
    uint32_t h[8];
    uint8_t pad[64]={0};
    uint64_t count=0;
    const uint8_t *p=in;
    memcpy(h,iv,32);
    h[0]^=0x01010000 | kn<<8 | len;
    if (kn) {
        memcpy(pad,key,kn);
        count=64;
        block(h,pad,count,!n);
        memset(pad,0,64);
    }
    if (!kn || n) {
        while (n>64) { count+=64; block(h,p,count,0); p+=64; n-=64; }
        if (n) memcpy(pad,p,n);
        block(h,pad,count+n,1);
    }
    for (size_t i=0;i<len;i+=4) aw_put(out+i,h[i/4]);
    steer_wipe(h,sizeof h); steer_wipe(pad,sizeof pad);
}

/* Вход HMAC — ровно 0, 1, 32 или 33 байта. Номера выходов KDF с единицы. */
static void hmac(uint8_t *out, const uint8_t *key, const uint8_t *in, size_t n) {
    uint8_t b[97];
    memset(b,0x36,64);
    for (int i=0;i<32;i++) b[i]^=key[i];
    if (n) memcpy(b+64,in,n);
    aw_blake(b+64,32,NULL,0,b,64+n);
    for (int i=0;i<64;i++) b[i]^=0x36^0x5c;
    aw_blake(out,32,NULL,0,b,96);
    steer_wipe(b,sizeof b);
}
static void kdf(uint8_t *ck, const uint8_t *in, uint8_t *one, uint8_t *two, uint8_t *three) {
    uint8_t t[32], b[33]={1};
    hmac(t,ck,in,in?32:0);
    hmac(one,t,b,1);
    if (two) { memcpy(b,one,32); b[32]=2; hmac(two,t,b,33); }
    if (three) { memcpy(b,two,32); b[32]=3; hmac(three,t,b,33); }
    steer_wipe(t,sizeof t); steer_wipe(b,sizeof b);
}
void aw_label(uint8_t *key, const char *label, const uint8_t *pub) {
    uint8_t b[40];
    memcpy(b,label,8); memcpy(b+8,pub,32);
    aw_blake(key,32,NULL,0,b,40);
}
static void mix(struct aw_noise *h, const void *p, size_t n) {
    uint8_t b[80];
    memcpy(b,h->hash,32); memcpy(b+32,p,n);
    aw_blake(h->hash,32,NULL,0,b,32+n);
    steer_wipe(b,sizeof b);
}
static void begin(struct aw_noise *h, const uint8_t *server, const uint8_t *epub) {
    static const char name[]="Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
    static const char id[]="WireGuard v1 zx2c4 Jason@zx2c4.com";
    aw_blake(h->chain,32,NULL,0,name,sizeof name-1);
    memcpy(h->hash,h->chain,32);
    mix(h,id,sizeof id-1); mix(h,server,32); mix(h,epub,32);
    kdf(h->chain,epub,h->chain,NULL,NULL);
}
static int dh(struct aw_noise *h, const uint8_t *priv, const uint8_t *pub, uint8_t *key) {
    uint8_t ss[32];
    int rc=sc_x25519(ss,priv,pub);
    if (!rc) kdf(h->chain,ss,h->chain,key,NULL);
    steer_wipe(ss,sizeof ss);
    return rc;
}
int aw_crypt(int seal, const uint8_t *key, const uint8_t *ad, uint64_t ctr, uint8_t *p, size_t n) {
    uint8_t nonce[12]={0};
    struct sc_aead a;
    aw_put(nonce+4,ctr); aw_put(nonce+8,ctr>>32);
    int rc=sc_aead_setkey(&a,SC_CHACHA20_POLY1305,key);
    if (!rc) rc=seal ? sc_aead_seal(&a,nonce,ad,ad?32:0,p,n,p+n)
                     : sc_aead_open(&a,nonce,ad,ad?32:0,p,n,p+n);
    sc_aead_free(&a);
    return rc;
}
int aw_init_msg(struct aw_ctx *d, int i, uint32_t index, uint8_t *m) {
    struct aw_noise *h=&d->peer[i].hs;
    const uint8_t *pub=d->conf->peer[i].pub;
    uint8_t key[32];
    struct timespec ts;
    int rc=-1;
    aw_put(m+4,index);
    if (clock_gettime(CLOCK_REALTIME,&ts) || aw_random(h->eph,32) || sc_x25519_base(m+8,h->eph)) goto done;
    begin(h,pub,m+8);
    memcpy(m+40,d->pub,32);
    if (dh(h,h->eph,pub,key) || aw_crypt(1,key,h->hash,0,m+40,32)) goto done;
    mix(h,m+40,48);
    uint64_t sec=UINT64_C(0x400000000000000a)+ts.tv_sec;
    for (int k=0;k<8;k++) m[88+k]=sec>>(56-8*k);
    m[96]=ts.tv_nsec>>24;
    memset(m+97,0,3);
    if (dh(h,d->sec->priv,pub,key) || aw_crypt(1,key,h->hash,0,m+88,12)) goto done;
    mix(h,m+88,28);
    h->index=index;
    rc=0;
done:
    if (rc) steer_wipe(h,sizeof *h);
    steer_wipe(key,sizeof key);
    return rc;
}

/* Вторая половина симметрична. Первые 32 байта KDF идут от инициатора к ответчику. */
static int derive(struct aw_noise *h, const uint8_t *psk, int responder, uint8_t *tag, struct aw_keys *k) {
    uint8_t tau[32], key[32];
    kdf(h->chain,psk,h->chain,tau,key);
    mix(h,tau,32);
    int rc=aw_crypt(responder,key,h->hash,0,tag,0);
    if (!rc) kdf(h->chain,NULL,responder?k->rx:k->tx,responder?k->tx:k->rx,NULL);
    steer_wipe(tau,sizeof tau); steer_wipe(key,sizeof key);
    return rc;
}
int aw_finish(struct aw_ctx *d, int i, const uint8_t *m, struct aw_keys *k) {
    struct aw_noise h=d->peer[i].hs;
    uint8_t tag[16];
    memcpy(tag,m+44,16);
    mix(&h,m+12,32);
    kdf(h.chain,m+12,h.chain,NULL,NULL);
    int bad=dh(&h,h.eph,m+12,NULL) || dh(&h,d->sec->priv,m+12,NULL) ||
            derive(&h,d->sec->psk[i],0,tag,k);
    k->local=h.index; k->remote=aw_get(m+4); k->initiator=1;
    steer_wipe(&h,sizeof h);
    return bad;
}
int aw_reply_msg(struct aw_ctx *d, const uint8_t *m, uint32_t index, uint8_t *r, struct aw_keys *k) {
    struct aw_noise h;
    uint8_t key[32], peer[48], stamp[28];
    int rc=-1;
    begin(&h,d->pub,m+8);
    memcpy(peer,m+40,48); memcpy(stamp,m+88,28);
    if (dh(&h,d->sec->priv,m+8,key) || aw_crypt(0,key,h.hash,0,peer,32)) goto done;
    mix(&h,m+40,48);
    size_t i=0;
    while (i<d->conf->peer_n && !aw_equal(peer,d->conf->peer[i].pub,32)) i++;
    if (i==d->conf->peer_n || dh(&h,d->sec->priv,peer,key) || aw_crypt(0,key,h.hash,0,stamp,12)) goto done;
    struct aw_peer *p=&d->peer[i];
    if (memcmp(stamp,p->stamp,12)<=0 || (p->last_init && d->now-p->last_init<20)) goto done;
    mix(&h,m+88,28);
    aw_put(r+4,index); memcpy(r+8,m+4,4);
    if (aw_random(h.eph,32) || sc_x25519_base(r+12,h.eph)) goto done;
    mix(&h,r+12,32);
    kdf(h.chain,r+12,h.chain,NULL,NULL);
    if (dh(&h,h.eph,m+8,NULL) || dh(&h,h.eph,peer,NULL) || derive(&h,d->sec->psk[i],1,r+44,k)) goto done;
    memcpy(p->stamp,stamp,12); p->last_init=d->now;
    k->local=index; k->remote=aw_get(m+4);
    rc=(int)i;
done:
    steer_wipe(&h,sizeof h); steer_wipe(key,sizeof key);
    steer_wipe(peer,sizeof peer); steer_wipe(stamp,sizeof stamp);
    return rc;
}
