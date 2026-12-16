/* Внутреннее рукопожатие xsteer 2. Счётчики временных ключей и ключей
 * данных разделены. Клиент отправляет Finished IK и предложение одним вызовом. */
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "xsprovider.h"
#include "xswire.h"
#include "reality.h"
#include "scrypto.h"
#include "wipe.h"

void xs_frame_put(uint8_t *p, uint8_t service, uint8_t op, uint32_t id) {
    p[0] = service; p[1] = 1; p[2] = op; p[3] = 0;
    for (int i = 0; i < 4; i++) p[4+i] = (uint8_t)(id >> (24 - 8*i));
}

int xs_frame_read(const uint8_t *p, size_t n, uint8_t service, uint8_t op, uint32_t id) {
    uint8_t want[XS_CHANNEL_HDR];
    xs_frame_put(want, service, op, id);
    return n >= sizeof(want) && n <= XS_MAX_PLAIN && !memcmp(want, p, sizeof(want)) ? 0 : -1;
}

/* Дескриптор неблокирующий. Частичная запись не продлевает срок ожидания. */
int xs_stream_wait(struct xs_stream *st, size_t n, const uint8_t **out) {
    struct timespec begin, now;
    if (clock_gettime(CLOCK_MONOTONIC, &begin)) return -1;
    for (;;) {
        int rc = xs_stream_peek(st, n, out);
        if (rc) return rc == 1 ? 0 : -1;
        if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
        long ms = 5000 - (long)(now.tv_sec - begin.tv_sec)*1000 -
                  (now.tv_nsec - begin.tv_nsec)/1000000;
        struct pollfd fd = { .fd = st->fd, .events = POLLIN };
        if (ms <= 0 || poll(&fd, 1, xs_stream_timeout((int)ms)) <= 0) return -1;
    }
}

#define OFFER (4 + SC_MLKEM768_EK)
#define REPLY (4 + SC_MLKEM768_CT)
#define MAX_MSG (OFFER + 4 + XS_CHAIN_MAX)
struct exchange {
    uint8_t transcript[32 + 2 * MAX_MSG], dk[SC_MLKEM768_DK], ss[32], rnd[64];
    uint8_t record[XS_FIN_REC + XS_REC_HDR + MAX_MSG + XS_TAG];
};

static int put(struct xs_stream *st, struct tls13_keys *k, uint64_t seq,
               uint8_t *buf, size_t prefix, const uint8_t *p, size_t n) {
    uint8_t *r=buf+prefix;
    if (xs_rec_build(r, n + XS_TAG)) return -1;
    memcpy(r + XS_REC_HDR, p, n);
    if (tls13_aead_seal(k, seq, r, XS_REC_HDR, r + XS_REC_HDR, n, r + XS_REC_HDR + n))
        return -1;
    return xs_stream_write_raw(st, buf, prefix + XS_REC_HDR + n + XS_TAG);
}

static int get(struct xs_stream *st, struct tls13_keys *k, uint64_t seq,
               uint8_t *r, uint8_t *p, size_t cap, size_t *n) {
    const uint8_t *b;
    if (xs_stream_wait(st, 5, &b) || memcmp(b, "\x17\x03\x03", 3)) return -1;
    size_t len = ((size_t)b[3] << 8) | b[4];
    if (len < XS_TAG || len > cap + XS_TAG || xs_stream_wait(st, 5 + len, &b)) return -1;
    memcpy(r, b, 5 + len);
    xs_stream_drop(st, 5 + len);
    if (tls13_aead_open(k, seq, r, 5, r + 5, len)) return -1;
    *n = len - XS_TAG;
    memcpy(p, r + 5, *n);
    return 0;
}

static int exchange(struct exchange *x, struct xs_stream *st, struct xs_hs *hs,
                    const struct xs_trust *t, struct xs_channel *ch,
                    struct tls13_keys *tx, struct tls13_keys *rx) {
    uint8_t *a = x->transcript + 32, *r = x->record, key[32], digest[32], proof[32];
    size_t an = OFFER, bn = REPLY, pn;
    int server = !hs->role_init;
    uint64_t now = (uint64_t)time(NULL);
    if (!hs->provider_flag || !t->enabled || xc_x25519_public(hs->s_priv, key)) return -1;
    memcpy(x->transcript, hs->h, 32);
    if (server) {
        if (get(st, rx, 1, r, a, MAX_MSG, &an) || an < OFFER || a[0] != 2) return -1;
        uint16_t mask = (uint16_t)((a[2] << 8) | a[3]);
        if ((mask & ~ch->mask) || (ch->mode && ch->mode != a[1])) return -1;
        ch->mode = a[1];
        ch->mask = mask;
    }
    /* Хаб C не объявляет Receive. Старый хаб получает обычное предложение. */
    ch->receive = !server && (hs->peer.flags & XS_FLAG_RECEIVE) &&
                  (ch->receive || ch->receive_kbps);
    if (ch->receive && (ch->receive_kbps > 10000000 ||
        (ch->mask != XS_TUN && ch->mask != XS_DOWN && ch->mode != XS_TEST_PATH))) return -1;
    if (!ch->mask || ch->mask > XS_LOSSLESS || (ch->mask & (ch->mask - 1)) ||
        ch->mode > XS_TEST_PATH || (ch->mode >= XS_MESH && ch->mask != XS_LINK) ||
        (ch->mode == XS_PATH && ch->mask != XS_TUN) || (ch->mode == 1 && ch->mask != XS_LINK) ||
        (ch->mode == 2 && ch->mask != XS_DOWN)) return -1;
    ch->switches = ch->mode==XS_PATH && (server ? (hs->path_flag & XS_FLAG_PATH) != 0 :
        (hs->peer.flags & (XS_FLAG_PATH|XS_FLAG_SWITCH)) == (XS_FLAG_PATH|XS_FLAG_SWITCH));
    ch->until = UINT64_MAX;
    int cert = !ch->mode || ch->mode >= XS_PATH;
    uint16_t need = ch->mode == XS_PATH ? XS_TUN | XS_LINK : ch->mask;
    if (server || cert) {
        struct xs_cert me;
        if (xs_cert_verify(t, t->chain, t->chain_n, key, server || ch->mode == XS_MESH, need, now, &me)) return -1;
        ch->until = me.end;
    }
    if (xc_random(x->rnd, sizeof(x->rnd))) return -1;
    if (!server) {
        a[0] = 2; a[1] = ch->mode; a[2] = 0; a[3] = (uint8_t)ch->mask;
        if (sc_mlkem768_keygen(a + 4, x->dk, x->rnd)) return -1;
        if (ch->receive) {
            a[2] |= 0x80;
            for (int i = 3; i >= 0; i--) a[an++] = (uint8_t)(ch->receive_kbps >> (8*i));
        }
        if (cert) {
            memcpy(a + an, t->chain, t->chain_n);
            an += t->chain_n;
        }
        size_t fn;
        if (xs_hs_client_confirm(hs,tx,r,XS_FIN_REC,&fn) ||
            put(st, tx, 1, r, fn, a, an)) return -1;
    }
    uint8_t *b = a + an;
    if (server) {
        if (!cert ? an != OFFER :
            xs_cert_verify(t, a + OFFER, an - OFFER, hs->peer_static, ch->mode == XS_MESH, need, now, &ch->peer))
            return -1;
        memcpy(b, a, 4);
        if (sc_mlkem768_ek_check(a + 4) || sc_mlkem768_encaps(b + 4, x->ss, a + 4, x->rnd))
            return -1;
        memcpy(b + REPLY, t->chain, t->chain_n);
        bn += t->chain_n;
        if (put(st, tx, 1, r, 0, b, bn)) return -1;
    } else {
        if (get(st, rx, 1, r, b, MAX_MSG, &bn) || bn < REPLY || memcmp(a, b, 4) ||
            xs_cert_verify(t, b + REPLY, bn - REPLY, hs->rs, 1, need, now, &ch->peer) ||
            strcmp(t->expected,ch->peer.name) ||
            sc_mlkem768_decaps(x->ss, x->dk, b + 4)) return -1;
    }
    if ((!server || cert) && ch->peer.end < ch->until) ch->until = ch->peer.end;
    if (sc_hash(SC_SHA256, x->transcript, 32 + an + bn, digest) ||
        xs_hs_hybrid(hs, x->ss, digest, tx, rx)) return -1;
    if (!server && put(st, tx, 0, r, 0, digest, 32)) return -1;
    if (get(st, rx, 0, r, proof, 32, &pn) || pn != 32 || memcmp(proof, digest, 32)) return -1;
    if ((uint64_t)time(NULL)>=ch->until) return -1;
    if (server && put(st, tx, 0, r, 0, digest, 32)) return -1;
    return (uint64_t)time(NULL)<ch->until ? 0 : -1;
}

int xs_upgrade(struct xs_stream *st, struct xs_hs *hs, const struct xs_trust *t,
               struct xs_channel *ch, struct tls13_keys *tx, struct tls13_keys *rx) {
    struct exchange *x = calloc(1, sizeof(*x));
    if (!x) return -1;
    int rc = exchange(x, st, hs, t, ch, tx, rx);
    steer_wipe(x, sizeof(*x));
    free(x);
    return rc;
}
