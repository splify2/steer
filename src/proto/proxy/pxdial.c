/* Общее между дайлерами steer-proxy: узел глазами транспорта, открытие потока, проба и подъём
 * (pxdial.h). Стек туннеля — src/tunnel/stack.c, транспорт — src/proto/transport. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <time.h>
#include <arpa/inet.h>

#include "pxdial.h"
#include "sublink.h"
#include "stack.h"
#include "pool.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_PROXY

const struct dialer_ops *px_dialer_for(enum px_proto p) {
    switch (p) {
    case PX_TROJAN: return &proxy_trojan_dialer;
    case PX_SS:     return &proxy_ss_dialer;
    case PX_SOCKS:  return &proxy_socks_dialer;
    case PX_HTTP:   return &proxy_http_dialer;
    case PX_VMESS:  return &proxy_vmess_dialer;
    }
    return NULL;
}

void px_tr_node(const struct px_node *n, struct tr_node *t) {
    sl_tr_node(&n->vn, t);
}

int px_stream_open(const struct px_node *n, struct transport *t, int timeout_s) {
    struct tr_node tn;
    px_tr_node(n, &tn);
    return transport_open(t, &tn, timeout_s);
}

const char *px_strerror(int rc) {
    switch (rc) {
    case PX_EAUTH:  return "сервер отверг авторизацию";
    case PX_EPROTO: return "ответ не по протоколу";
    case PX_EADDR:  return "сервер отказал в адресе назначения";
    default:        return transport_strerror(rc);
    }
}

/* ---- проба --------------------------------------------------------------------------------- */

static int probe_emit(void *arg, const unsigned char *p, size_t n) {
    (void)p;
    if (n) *(int *)arg = 1;
    return 0;
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Целей две, как у VLESS (src/proto/vless/client.c): сервер может не пропускать 1.1.1.1:80, и рабочий
 * узел выглядел бы мёртвым. Вторая — адрес Google, который не служит резолвером; он же у проверки
 * устройств (src/daemon/foalive.c). Имя здесь не передать: дайлеры знают только адрес из flow_key. */
static const struct { const char *ip, *req; } PX_TARGETS[] = {
    { "1.1.1.1", "GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n" },
    { "216.239.32.21", "GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n"
                       "Connection: close\r\n\r\n" },
};

/* *silent — узел на связи, но цель не ответила или узел в ней отказал: виновата может быть цель. */
static int probe_once(const struct px_node *n, int timeout_s, char *why, size_t why_n, int *hs_ms, int *ttfb_ms,
                      size_t target, int *silent) {
    *silent = 0;
    if (ttfb_ms) *ttfb_ms = -1;
    if (hs_ms) *hs_ms = -1;
    const struct dialer_ops *ops = px_dialer_for(n->proto);
    if (!ops) { snprintf(why, why_n, "протокол не поддержан"); return PX_EPROTO; }
    void *sess = calloc(1, ops->sess_size);
    if (!sess) { snprintf(why, why_n, "нет памяти"); return TR_EIO; }
    ops->clear(sess);

    struct flow_key k;
    memset(&k, 0, sizeof k);
    inet_pton(AF_INET, "10.0.0.1", &k.src);
    inet_pton(AF_INET, PX_TARGETS[target].ip, &k.dst);
    k.sport = 40000;
    k.dport = 80;

    int rc = 0;
    if (ops->flow_open(n, sess, &k, 0) != 0) {
        snprintf(why, why_n, "поток не завёлся");
        rc = PX_EPROTO; goto out;
    }
    int64_t t0 = now_ms();
    rc = ops->connect(n, sess, timeout_s > 0 ? timeout_s : 8);
    /* socks и http называют цель уже здесь: отказ в адресе — про цель, а не про узел. */
    if (rc) { snprintf(why, why_n, "%s", px_strerror(rc)); *silent = rc == PX_EADDR; goto out; }
    if (hs_ms) *hs_ms = (int)(now_ms() - t0);

    const char *req = PX_TARGETS[target].req;
    const size_t req_n = strlen(req);
    int sr = SEND_AGAIN;
    int64_t sent = -1;

    static __thread unsigned char buf[TUNNEL_BUF];
    int64_t deadline = now_ms() + (int64_t)(timeout_s > 0 ? timeout_s : 8) * 1000;
    int ok = 0;
    for (;;) {
        /* Чтение может открыть окно HTTP/2 без единого байта ответа.
         * SEND_AGAIN оставляет весь запрос у нас, повторить его обязаны мы. */
        if (sr == SEND_AGAIN) {
            sr = ops->send(n, sess, &k, 0, (const unsigned char *)req, req_n);
            if (sr == SEND_OK) sent = now_ms();
            if (sr == SEND_FATAL) { snprintf(why, why_n, "запрос не ушёл"); rc = TR_EIO; goto out; }
        }
        const unsigned char *data = NULL;
        size_t got = 0;
        int rr = ops->read(sess, buf, sizeof buf, &data, &got);
        if (rr) { snprintf(why, why_n, "ответа нет: %s", px_strerror(rr)); *silent = rr != PX_EPROTO; rc = rr; goto out; }
        if (got && ops->deliver(n, sess, 0, data, got, probe_emit, &ok) != 0) {
            snprintf(why, why_n, "ответ не по протоколу"); rc = PX_EPROTO; goto out;
        }
        if (ok) {
            /* WINDOW_UPDATE и служебные байты протокола не являются ответом цели. */
            if (ttfb_ms && sent >= 0) *ttfb_ms = (int)(now_ms() - sent);
            break;
        }
        int64_t left = deadline - now_ms();
        if (left <= 0) break;
        if (got || ops->has_data(sess)) continue;
        struct pollfd pw = { .fd = ops->fd(sess), .events = POLLIN, .revents = 0 };
        poll(&pw, 1, left < 200 ? (int)left : 200);
    }
    if (!ok) { snprintf(why, why_n, "сервер не прислал данных"); *silent = 1; rc = TR_EIO; goto out; }
    snprintf(why, why_n, "ok");
    rc = 0;
out:
    ops->close(sess);
    free(sess);
    return rc;
}

int px_probe(const struct px_node *n, int timeout_s, char *why, size_t why_n, int *hs_ms, int *ttfb_ms) {
    int rc = TR_EIO, silent = 1;
    for (size_t i = 0; silent && i < sizeof(PX_TARGETS) / sizeof(PX_TARGETS[0]); i++)
        rc = probe_once(n, timeout_s, why, why_n, hs_ms, ttfb_ms, i, &silent);
    return rc;
}

/* ---- подъём -------------------------------------------------------------------------------- */

int px_tunnel_run(const struct tun_out *o, const struct pool_cfg *pc,
                  void (*ready)(void *arg, const char *dev), void *arg) {
    const struct px_node *node = (const struct px_node *)pc->nodes + pc->first;
    if (!pc->proto->ops) {
        log_error("protocol of node %s is not supported, tunnel %s is not started", node->name, o->device);
        return 1;
    }
    return pool_run(o, pc, ready, arg);
}
