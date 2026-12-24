/* Выход `tunnel:masque` плагина proxy: туннель MASQUE (connect-ip поверх HTTP/3, pxmasque.c) с ключами
 * прямо в спеке, как `type: masque` у mihomo. Прежде MASQUE жил только внутри плагина warpbox и брал ключи
 * из своей регистрации WARP; теперь регистрацию делает кто угодно (usque, wgcf-подобные утилиты, сам
 * клиент WARP), а здесь — только туннель.
 *
 * Ключи вида (kinds/masque.schema.json):
 *   private_key  ключ клиента P-256: base64 сырых 32 байт, SEC1 (EC PRIVATE KEY) или PKCS#8, можно PEM;
 *   public_key   ключ сервера: base64 SubjectPublicKeyInfo (DER или PEM) либо 65 байт точки;
 *   address      адрес туннеля IPv4 (как выдал сервер при регистрации), address6 — IPv6 (необязателен);
 *   server/port  точка (по умолчанию 162.159.198.1:443), sni — имя в ClientHello.
 *
 * Устройство — TUN с именем устройства выхода; маршрут, метки и подмена адресов — у ядра, как у любого
 * выхода с устройством. Здоровье — события up/down (evline): up, когда CONNECT принят и датаграммы
 * ходят; обрыв и переподключение ведёт сам поток туннеля. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "evline.h"
#include "device_name.h"
#include "plugkit.h"
#include "pxmasque.h"
#include "pxmqx509.h"
#include "pxcmd.h"
#include "scrypto.h"
#include "log.h"
#include "../whyen.h"
#undef LOG_COMP
#define LOG_COMP LC_PROXY

#define MQ_DEF_SERVER "162.159.198.1"

static int b64v(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

/* base64 (обычный и URL-алфавит, «=» и пробелы допустимы); строки PEM «-----…» пропускаются. Длина или -1. */
static int b64_decode(const char *in, unsigned char *out, size_t cap) {
    size_t n = 0;
    unsigned acc = 0;
    int bits = 0;
    for (const char *p = in; *p; p++) {
        if (*p == '-' && p[1] == '-' && p[2] == '-') {      /* строка PEM «-----BEGIN …-----» */
            const char *e = strchr(p, '\n');
            if (!e) break;
            p = e;
            continue;
        }
        if (*p == '=' || *p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') continue;
        int v = b64v((unsigned char)*p);
        if (v < 0) return -1;
        acc = acc << 6 | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= cap) return -1;
            out[n++] = (unsigned char)(acc >> bits);
        }
    }
    return (int)n;
}

/* Скаляр P-256 из сырых 32 байт, SEC1 или PKCS#8 (в нём — тот же SEC1): INTEGER 1, OCTET STRING из 32. */
static int priv_parse(const char *s, unsigned char priv[32]) {
    unsigned char b[512];
    int n = b64_decode(s, b, sizeof b);
    if (n == 32) { memcpy(priv, b, 32); return 0; }
    for (int i = 0; i + 5 + 32 <= n; i++)
        if (b[i] == 0x02 && b[i + 1] == 0x01 && b[i + 2] == 0x01 && b[i + 3] == 0x04 && b[i + 4] == 0x20) {
            memcpy(priv, b + i + 5, 32);
            return 0;
        }
    return -1;
}

/* Ключ сервера → SubjectPublicKeyInfo P-256 (91 байт). */
static int peer_parse(const char *s, unsigned char spki[PX_SPKI_P256]) {
    unsigned char b[512];
    int n = b64_decode(s, b, sizeof b);
    if (n == PX_SPKI_P256 && b[0] == 0x30) { memcpy(spki, b, PX_SPKI_P256); return 0; }
    if (n == 65 && b[0] == 0x04) return px_p256_spki(b, spki) == PX_SPKI_P256 ? 0 : -1;
    return -1;
}

/* Адрес точки литералом: имя — через резолвер системы (один раз при запуске). */
static int server_literal(const char *host, char *out, size_t on) {
    unsigned char tmp[16];
    if (inet_pton(AF_INET, host, tmp) == 1 || inet_pton(AF_INET6, host, tmp) == 1) {
        snprintf(out, on, "%.*s", (int)on - 1, host);
        return 0;
    }
    struct addrinfo h = { .ai_socktype = SOCK_DGRAM }, *r = NULL;
    if (getaddrinfo(host, NULL, &h, &r) != 0 || !r) return -1;
    int rc = getnameinfo(r->ai_addr, r->ai_addrlen, out, (socklen_t)on, NULL, 0, NI_NUMERICHOST) ? -1 : 0;
    freeaddrinfo(r);
    return rc;
}

/* Ключи вида → настройка туннеля. 0 — готово; иначе причина в err. */
static int mq_cfg_from(const struct pk_out *o, struct px_mq_cfg *c, char *host, size_t hn, char *err, size_t en) {
    memset(c, 0, sizeof *c);
    const char *pk = pk_key_str(o, "private_key"), *pub = pk_key_str(o, "public_key");
    const char *a4 = pk_key_str(o, "address"), *a6 = pk_key_str(o, "address6");
    const char *srv = pk_key_str(o, "server"), *sni = pk_key_str(o, "sni");
    long port = pk_key_long(o, "port", 443);
    if (!pk || priv_parse(pk, c->priv)) { snprintf(err, en, "private_key: не ключ P-256 (base64 32 байт, SEC1 или PKCS#8)"); return -1; }
    unsigned char pubpt[65];
    if (sc_p256_public(c->priv, pubpt) != 0) { snprintf(err, en, "private_key: не ключ P-256"); return -1; }
    if (!pub || peer_parse(pub, c->spki)) { snprintf(err, en, "public_key: не ключ P-256 (SubjectPublicKeyInfo или точка)"); return -1; }
    unsigned char ip[16];
    char v4[48];
    snprintf(v4, sizeof v4, "%s", a4 ? a4 : "");
    v4[strcspn(v4, "/")] = '\0';
    if (!a4 || inet_pton(AF_INET, v4, ip) != 1) { snprintf(err, en, "address: нужен адрес туннеля IPv4"); return -1; }
    snprintf(c->v4, sizeof c->v4, "%s", a4);
    if (a6) {
        char v6[64];
        snprintf(v6, sizeof v6, "%s", a6);
        v6[strcspn(v6, "/")] = '\0';
        if (inet_pton(AF_INET6, v6, ip) != 1) { snprintf(err, en, "address6: не адрес IPv6"); return -1; }
        snprintf(c->v6, sizeof c->v6, "%s", a6);
    }
    if (port < 1 || port > 65535) { snprintf(err, en, "port: 1–65535"); return -1; }
    c->port = (unsigned)port;
    if (sni && strlen(sni) >= sizeof c->sni) { snprintf(err, en, "sni: длиннее %zu", sizeof c->sni - 1); return -1; }
    if (sni) snprintf(c->sni, sizeof c->sni, "%s", sni);
    if (srv && strlen(srv) >= hn) { snprintf(err, en, "server: длиннее %zu", hn - 1); return -1; }
    snprintf(host, hn, "%s", srv ? srv : MQ_DEF_SERVER);
    return 0;
}

static volatile sig_atomic_t g_stop;
static void on_term(int s) { (void)s; g_stop = 1; }

int cmd_masque(const struct pk_out *po) {
    if (device_name_reserved(po->tun.device))
        pk_fail(DEVICE_RESERVED_MSG, po->tun.name, po->tun.device);
    evline_open();
    struct px_mq_cfg c;
    char err[200], host[256];
    if (mq_cfg_from(po, &c, host, sizeof host, err, sizeof err)) {
        log_error("outputs.%s: %s", po->tun.name, log_ascii(err, "bad settings, run 'steer apply --dry-run' for the "
                  "reason"));
        evline_emit("down", "why", EVLINE_STR, err, (const char *)NULL);
        return 2;
    }
    if (server_literal(host, c.ep, sizeof c.ep)) {
        snprintf(err, sizeof err, "server: имя %.120s не разрешилось", host);
        log_error("outputs.%s: %s", po->tun.name, log_ascii(err, "bad settings, run 'steer apply --dry-run' for the "
                  "reason"));
        evline_emit("down", "why", EVLINE_STR, err, (const char *)NULL);
        explicit_bzero(&c, sizeof c);
        return 1;
    }
    snprintf(c.dev, sizeof c.dev, "%s", po->tun.device);
    c.mark = pk_sock_mark(po);
    struct sigaction sa = { .sa_handler = on_term };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    struct px_mq *m = NULL;
    if (px_mq_start(&c, &m, err, sizeof err) != 0) {
        explicit_bzero(&c, sizeof c);
        log_error("output %s: MASQUE tunnel not started: %s", po->tun.name, why_en(err));
        evline_emit("down", "why", EVLINE_STR, err, (const char *)NULL);
        return 1;
    }
    explicit_bzero(&c, sizeof c);
    log_info("output %s: MASQUE to %s:%u, device %s", po->tun.name, host, (unsigned)pk_key_long(po, "port",
             443), po->tun.device);
    int up = -1;                    /* -1 — ещё не знаем */
    char last[200] = "";
    while (!g_stop) {
        char why[200] = "";
        int now = px_mq_up(m, why, sizeof why);
        if (now && up != 1) {
            evline_emit("up", "dev", EVLINE_STR, po->tun.device, (const char *)NULL);
            log_info("output %s: MASQUE is up", po->tun.name);
        } else if (!now && (up == 1 || (why[0] && strcmp(why, last)))) {
            /* Обрыв поднятого — сразу; пока поднимается — при каждой новой причине. */
            evline_emit("down", "why", EVLINE_STR, why[0] ? why : "нет ответа на CONNECT", (const char *)NULL);
            log_warn("output %s: MASQUE is down: %s", po->tun.name, why[0] ? why_en(why) : "no answer to CONNECT");
        }
        up = now;
        snprintf(last, sizeof last, "%s", why);
        struct timespec ts = { 0, 500 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    px_mq_stop(m);
    return 0;
}

/* Хук check вида: те же разборы, что при запуске, без сети. 0 — годится. */
int masque_check(const struct pk_out *o, char *err, size_t en) {
    struct px_mq_cfg c;
    char host[256];
    int rc = mq_cfg_from(o, &c, host, sizeof host, err, en);
    explicit_bzero(&c, sizeof c);
    return rc;
}
