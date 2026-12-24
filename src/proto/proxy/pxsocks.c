/* Дайлер socks: socks5 (с авторизацией и без), socks4/4a. Поток и, у socks5, UDP ASSOCIATE.
 * Эталон — RFC 1928/1929 и RFC 1928 §7 (UDP). socks без TLS: голый TCP, поэтому свой дескриптор, а
 * не struct transport.
 *
 * TCP: приветствие, при нужде авторизация имя/пароль, запрос CONNECT с адресом SOCKS5, ответ —
 * дальше поток как есть. UDP (socks5): по управляющему TCP идёт UDP ASSOCIATE, сервер называет
 * ретранслятор, датаграммы идут своим сокетом [RSV(2) FRAG(1) адрес SOCKS5 данные]. socks4/4a UDP
 * не знает — такой узел для UDP отклоняется. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <time.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "outq.h"
#include "pxdial.h"
#include "pxwire.h"
#include "stack.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_PROXY

struct socks_sess {
    uint8_t header_sent;
    uint8_t udp;
    uint8_t cone;                /* UDP по источнику (DC_UDP_CONE): адрес — в каждой датаграмме */
    int cfd;                     /* TCP: поток; UDP: управляющее соединение */
    int udpfd;                   /* UDP: сокет к ретранслятору; TCP: -1 */
    uint8_t dst[16]; uint8_t v6; uint16_t dport;
    /* Живая запись TCP (dialer_ops.live, I-534): что сокет узла не принял, ждёт в очереди и дослается по
     * событию записи; до этого send блокирующий. У UDP не используется. */
    uint8_t live;
    struct outq oq;
};

static const char *sk_peer(const void *ctx) { return ((const struct px_node *)ctx)->vn.host; }
static void sk_describe(const void *ctx, char *out, size_t n) {
    const struct px_node *nd = ctx;
    snprintf(out, n, "%s (%s:%u socks%u)", nd->name, vless_host_fmt(nd->vn.host).s, nd->vn.port, nd->socks_ver);
}

static void sk_clear(void *sess) {
    struct socks_sess *s = sess;
    s->header_sent = 0;
    s->cfd = -1;
    s->udpfd = -1;
    s->live = 0;
    memset(&s->oq, 0, sizeof(s->oq));
}

static int sk_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    const struct px_node *n = ctx;
    struct socks_sess *s = sess;
    s->udp = (uint8_t)udp;
    s->cone = (uint8_t)(udp && dialer_cone_key(k));
    s->v6 = k->v6;
    memcpy(s->dst, flow_dst_bytes(k), flow_alen(k));
    s->dport = k->dport;
    if (udp && n->socks_ver != 5) {
        static __thread time_t said;
        time_t now = stack_now_s();
        if (now - said >= 10) { said = now;
            log_warn("socks4 has no UDP, datagrams of node %s will not pass", n->name); }
        return -1;
    }
    return 0;
}

static int rd_full(int fd, unsigned char *b, size_t n) {
    size_t o = 0;
    while (o < n) {
        ssize_t r = read(fd, b + o, n - o);
        if (r <= 0) { if (r < 0 && errno == EINTR) continue; return -1; }
        o += (size_t)r;
    }
    return 0;
}
static int wr_full(int fd, const unsigned char *b, size_t n) {
    size_t o = 0;
    while (o < n) {
        /* MSG_NOSIGNAL: сервер SOCKS, закрывший соединение посреди рукопожатия, — отказ, а не сигнал. */
        ssize_t w = send(fd, b + o, n - o, MSG_NOSIGNAL);
        if (w <= 0) { if (w < 0 && errno == EINTR) continue; return -1; }
        o += (size_t)w;
    }
    return 0;
}

/* Приветствие и, если нужно, авторизация имя/пароль по управляющему/потоковому fd. 0 — ок. */
static int socks5_hello(int fd, const struct px_node *n) {
    unsigned char buf[2 + PX_USER_MAX + PX_PASS_MAX];
    int auth = n->user[0] != 0;
    if (auth) { unsigned char g[] = { 5, 1, 2 }; if (wr_full(fd, g, 3)) return TR_EIO; }
    else { unsigned char g[] = { 5, 1, 0 }; if (wr_full(fd, g, 3)) return TR_EIO; }
    if (rd_full(fd, buf, 2)) return TR_EIO;
    if (buf[0] != 5) return PX_EPROTO;
    /* Метод выбирается только из предложенных (RFC 1928, раздел 3). Без имени предложен один «без
     * авторизации», и ответ 02 — нарушение протокола: прежде на него уходили пустые имя и пароль, и
     * соединение шло дальше с сервером, который ждёт совсем другого. Отказ называет причину честно —
     * сервер просит пароль, а у узла его нет. Обратное (имя задано, а сервер выбрал 00) остаётся
     * допустимым: пароль просто не понадобился, и узлы, где имя записано «на всякий случай», работают
     * как прежде. По PR #21 (vnenapravo7-source). */
    if (buf[1] == 2 && !auth) return PX_EAUTH;
    if (buf[1] == 2) {
        size_t ul = strlen(n->user), pl = strlen(n->pass), o = 0;
        buf[o++] = 1;
        buf[o++] = (unsigned char)ul; memcpy(buf + o, n->user, ul); o += ul;
        buf[o++] = (unsigned char)pl; memcpy(buf + o, n->pass, pl); o += pl;
        if (wr_full(fd, buf, o)) return TR_EIO;
        if (rd_full(fd, buf, 2)) return TR_EIO;
        /* RFC 1929: версия ответа авторизации — 1, а не версия SOCKS. Сервер, ответивший чужим
         * (скажем, 5 из-за перепутанных слоёв), не должен считаться принявшим пароль. */
        if (buf[0] != 1) return PX_EPROTO;
        if (buf[1] != 0) return PX_EAUTH;
    } else if (buf[1] != 0) {
        return PX_EAUTH;
    }
    return 0;
}

/* Прочитать ответ-адрес SOCKS5 (ATYP+ADDR+PORT) после кода ответа. bnd — текстом адреса (IPv4 или
 * IPv6 по ATYP 4) для UDP ASSOCIATE; пустая строка у неуказанного 0.0.0.0 и :: и у имени (ATYP 3 —
 * как прежде, ретранслятор ждёт по адресу самого узла). Прежний код читал только ATYP 1 — ответ
 * ATYP 4 от сервера на IPv6 терялся, и датаграммы шли на адрес узла вместо названного. */
static int socks5_skip_reply_addr(int fd, char *bnd, size_t bnd_n, uint16_t *bnd_port) {
    unsigned char a[260];
    if (rd_full(fd, a, 1)) return -1;            /* ATYP */
    size_t al;
    int atyp = a[0];
    if (atyp == 1) al = 4; else if (atyp == 4) al = 16;
    else if (atyp == 3) { if (rd_full(fd, a + 1, 1) || !a[1]) return -1; al = a[1]; }
    else return -1;
    if (rd_full(fd, a + 2, al)) return -1;
    unsigned char port[2];
    if (rd_full(fd, port, 2)) return -1;
    if (bnd && bnd_n) {
        bnd[0] = '\0';
        static const unsigned char zero[16];
        if ((atyp == 1 || atyp == 4) && memcmp(a + 2, zero, al) != 0)
            inet_ntop(atyp == 1 ? AF_INET : AF_INET6, a + 2, bnd, (socklen_t)bnd_n);
    }
    if (bnd_port) *bnd_port = (uint16_t)((port[0] << 8) | port[1]);
    return 0;
}

static int socks5_request(int fd, uint8_t cmd, int v6, const unsigned char *dst, uint16_t dport,
                          char *bnd, size_t bnd_n, uint16_t *bnd_port) {
    unsigned char req[3 + PX_ADDR_MAX], rep[3];
    req[0] = 5; req[1] = cmd; req[2] = 0;
    /* ATYP, адрес и порт — как в UDP-пакете SOCKS5 (RFC 1928, 4 и 7). */
    size_t rl = 3 + px_socks_addr(req + 3, v6, dst, dport);
    if (wr_full(fd, req, rl)) return TR_EIO;
    if (rd_full(fd, rep, 3)) return TR_EIO;
    if (rep[0] != 5 || rep[2] != 0) return PX_EPROTO;
    if (rep[1] != 0) return PX_EADDR;
    if (socks5_skip_reply_addr(fd, bnd, bnd_n, bnd_port) != 0) return PX_EPROTO;
    return 0;
}

static int socks4_request(int fd, int v6, const unsigned char *dst, uint16_t dport, const char *user) {
    unsigned char req[9 + PX_USER_MAX], rep[8];
    size_t o = 0;
    if (v6) return PX_EADDR;             /* в SOCKS4 адресов IPv6 нет */
    req[o++] = 4; req[o++] = 1;
    req[o++] = (unsigned char)(dport >> 8); req[o++] = (unsigned char)dport;
    memcpy(req + o, dst, 4); o += 4;
    size_t ul = user[0] ? strlen(user) : 0;
    if (ul) { memcpy(req + o, user, ul); o += ul; }
    req[o++] = 0;
    if (wr_full(fd, req, o)) return TR_EIO;
    if (rd_full(fd, rep, 8)) return TR_EIO;
    if (rep[0] != 0) return PX_EPROTO;
    if (rep[1] != 0x5a) return PX_EADDR;
    return 0;
}

static int sk_connect(const void *ctx, void *sess, int timeout_s) {
    const struct px_node *n = ctx;
    struct socks_sess *s = sess;
    int fd = tr_dial(n->vn.host, n->vn.port, timeout_s);
    if (fd < 0) return fd;
    int rc;
    if (n->socks_ver == 5) {
        rc = socks5_hello(fd, n);
        if (rc == 0) {
            if (!s->udp) {
                rc = socks5_request(fd, 1, s->v6, s->dst, s->dport, NULL, 0, NULL);
            } else {
                char bnd[INET6_ADDRSTRLEN] = "";
                uint16_t bport = 0;
                /* UDP ASSOCIATE: адрес/порт отправителя неизвестны — 0.0.0.0:0. */
                rc = socks5_request(fd, 3, 0, (const unsigned char[4]){ 0 }, 0, bnd, sizeof bnd, &bport);
                if (!rc && !bport) rc = PX_EPROTO;
                if (rc == 0) {
                    /* Ретранслятор: его порт, адрес — названный (IPv4 или IPv6), если не
                     * неуказанный 0.0.0.0/::, иначе адрес узла. */
                    const char *host = bnd[0] ? bnd : n->vn.host;
                    int uf = tr_dial_udp(host, bport);
                    if (uf < 0) rc = uf; else s->udpfd = uf;
                }
            }
        }
    } else {
        rc = s->udp ? PX_EPROTO : socks4_request(fd, s->v6, s->dst, s->dport, n->user);
    }
    if (rc != 0) { close(fd); return rc; }
    /* Сокет остаётся блокирующим со сроком SO_SNDTIMEO (tr_dial), как связь транспорта у
     * остальных дайлеров: отправка (sk_send) пишет кусок целиком. Чтение — MSG_DONTWAIT. */
    s->cfd = fd;
    return 0;
}

static void sk_take(void *dst, void *src) { (void)dst; (void)src; }   /* пула нет */
static void sk_close(void *sess) {
    struct socks_sess *s = sess;
    outq_free(&s->oq);
    s->live = 0;
    if (s->udpfd >= 0) { close(s->udpfd); s->udpfd = -1; }
    if (s->cfd >= 0) { close(s->cfd); s->cfd = -1; }
}
static int sk_fd(const void *sess) {
    const struct socks_sess *s = sess;
    return s->udpfd >= 0 ? s->udpfd : s->cfd;
}
static int sk_has_data(const void *sess) { (void)sess; return 0; }

/* Пачка UDP ушла не вся (буфер сокета полон): остаток потерян, о чём раз в десять секунд говорим. */
static void udp_partial_note(const char *who) {
    static __thread time_t said;
    time_t now = stack_now_s();
    if (now - said < 10) return;
    said = now;
    log_warn("%s: UDP buffer is full, the rest of the datagram batch is lost", who);
}

static int sk_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                   const unsigned char *data, size_t n) {
    (void)ctx; (void)k;
    struct socks_sess *s = sess;
    if (!udp && s->live)
        return outq_send(s->cfd, &s->oq, data, n) == 0 ? SEND_OK : SEND_FATAL;
    if (!udp) {
        /* Кусок — целиком или никак: SEND_AGAIN значит «ничего не ушло», а неблокирующий send
         * при почти полном буфере сокета отдаёт часть, и хвост терялся бы. Поэтому запись
         * блокирующая до конца куска, со сроком сокета — как tr_link_write у транспорта. */
        size_t o = 0;
        while (o < n) {
            ssize_t w = send(s->cfd, data + o, n - o, MSG_NOSIGNAL);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) return SEND_FATAL;
            o += (size_t)w;
        }
        return SEND_OK;
    }
    /* data — череда [длина(2)][датаграмма]; каждая → пакет socks5 UDP. */
    const unsigned char *p = data;
    size_t left = n;
    unsigned sent = 0;                   /* датаграмм этой пачки, уже ушедших в сокет */
    while (left >= 2) {
        size_t dl = ((size_t)p[0] << 8) | p[1];
        p += 2; left -= 2;
        if (dl > left) return SEND_FATAL;
        /* В буфере потока, а не на стеке: датаграмма до SK_DGRAM_MAX (I-528). */
        unsigned char *pkt = px_scratch(1, 3 + PX_ADDR_MAX + dl);
        if (!pkt) return SEND_FATAL;
        size_t o = 0;
        pkt[o++] = 0; pkt[o++] = 0; pkt[o++] = 0;    /* RSV RSV FRAG */
        /* По источнику адрес уже в начале датаграммы — тот же адрес SOCKS5, что ждёт ретранслятор. */
        if (!s->cone) o += px_socks_addr(pkt + o, s->v6, s->dst, s->dport);
        else if (!dialer_cone_alen(p, dl)) return SEND_FATAL;
        memcpy(pkt + o, p, dl); o += dl;
        ssize_t w = send(s->udpfd, pkt, o, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            /* AGAIN — «ничего не ушло»: повтор пачки послал бы первые датаграммы дважды. Раз часть
             * ушла, остаток — потеря, как у любого UDP при полном буфере. */
            if (!sent) return SEND_AGAIN;
            udp_partial_note("socks");
            return SEND_OK;
        }
        if (w != (ssize_t)o) return SEND_FATAL;
        sent++;
        p += dl; left -= dl;
    }
    return left ? SEND_FATAL : SEND_OK;
}

/* Пакет SOCKS5 UDP — RSV(2), FRAG, адрес (до 19 байт, IPv6) и данные — целиком в UDP_DGRAM_ABS. */
#define SK_DGRAM_MAX (UDP_DGRAM_ABS - 3 - PX_ADDR_MAX)

static size_t sk_dgram_frame(const unsigned char *p, size_t n, unsigned char *out, size_t cap) {
    if (n > SK_DGRAM_MAX || 2 + n > cap) return 0;
    out[0] = (unsigned char)(n >> 8); out[1] = (unsigned char)n;
    memcpy(out + 2, p, n);
    return 2 + n;
}

static int sk_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct socks_sess *s = sess;
    *data = buf; *got = 0;
    int fd = s->udpfd >= 0 ? s->udpfd : s->cfd;
    if (s->udpfd >= 0) {
        /* Датаграмма от узла целиком: буфер стека (cap) её обрезал бы молча. */
        unsigned char *rb = px_scratch(0, UDP_DGRAM_ABS + 1);
        if (rb) { buf = rb; cap = UDP_DGRAM_ABS + 1; *data = rb; }
    }
    ssize_t r = recv(fd, buf, cap, MSG_DONTWAIT | (s->udpfd >= 0 ? MSG_TRUNC : 0));
    /* У UDP нулевая длина не означает EOF. Усечённый пакет тоже пропускаем. */
    if (s->udpfd >= 0 && (r == 0 || r > (ssize_t)cap || r > UDP_DGRAM_ABS)) return 0;
    if (r > 0) { *got = (size_t)r; return 0; }
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    return -1;
}

static int sk_deliver(const void *ctx, void *sess, int udp, const unsigned char *rx, size_t got,
                      dialer_emit_fn emit, void *arg) {
    (void)ctx;
    const struct socks_sess *s = sess;
    if (!udp) return got ? emit(arg, rx, got) : 0;
    /* RSV(2) FRAG(1) и тип адреса (1): короче — не датаграмма. «got < 3» пропускал got == 3 и читал
     * rx[3] за концом принятого. */
    if (got < 4) return 0;
    /* [RSV(2) FRAG(1) адрес SOCKS5 данные]; фрагментированные (FRAG != 0) не поддерживаем. */
    if (rx[0] || rx[1] || rx[2]) return 0;
    size_t o = 3, al;
    if (rx[o] == 1) al = 7; else if (rx[o] == 4) al = 19;
    else if (rx[o] == 3) { if (got < o + 2 || !rx[o + 1]) return 0; al = 2 + rx[o + 1] + 2; }
    else return 0;
    if (got < o + al) return 0;
    /* По источнику: адрес отдаём стеку вместе с данными (DC_UDP_CONE); имя он не возьмёт. */
    if (s->cone) return dialer_cone_alen(rx + o, got - o) ? emit(arg, rx + o, got - o) : 0;
    return emit(arg, rx + o + al, got - o - al);
}

/* Живая запись TCP: место у узла — пока очередь не набралась (I-534); у UDP записи не ждут и так. */
static void sk_live(void *sess) {
    struct socks_sess *s = sess;
    if (s->udpfd < 0) s->live = 1;
}
static long sk_room(const void *ctx, void *sess) {
    (void)ctx;
    const struct socks_sess *s = sess;
    size_t p = outq_pending(&s->oq);
    if (!p) return -1;
    return p >= (256 * 1024) ? 0 : (long)((256 * 1024) - p);
}
static size_t sk_out_pending(const void *ctx, void *sess) {
    (void)ctx;
    return outq_pending(&((struct socks_sess *)sess)->oq);
}
static int sk_out_flush(const void *ctx, void *sess) {
    (void)ctx;
    struct socks_sess *s = sess;
    return s->cfd < 0 ? -1 : outq_flush(s->cfd, &s->oq);
}

const struct dialer_ops proxy_socks_dialer = {
    .name = "socks",
    .caps = DC_UDP_OWN | DC_UDP_CONE,
    .sess_size = sizeof(struct socks_sess),
    .peer = sk_peer, .describe = sk_describe, .strerror = px_strerror,
    .connect = sk_connect, .take = sk_take, .close = sk_close, .clear = sk_clear,
    .fd = sk_fd, .has_data = sk_has_data,
    .flow_open = sk_flow_open, .send = sk_send, .dgram_frame = sk_dgram_frame, .dgram_max = SK_DGRAM_MAX,
    .read = sk_read, .deliver = sk_deliver,
    .room = sk_room, .live = sk_live, .out_pending = sk_out_pending, .out_flush = sk_out_flush,
};
