/* Запасной путь при потере длинного ClientHello (R-144): tr_link_open (src/proto/transport/trsec.c).
 *
 * Посредник, который молча роняет Hello с постквантовым обменом (около 1760 байт, два сегмента),
 * даёт клиенту TLS13_ETIMEOUT. Стенд ставит вместо TLS и Reality заглушки: «сервер» не отвечает
 * (ETIMEOUT) на Hello длиннее одного сегмента на узле «dpi» и отвечает на короткий. Проверяется:
 * повтор коротким, ровно один; память о решении (следующее соединение сразу коротким, без
 * таймаута); срок памяти; мёртвый узел не запоминается и не повторяется бесконечно; узел без
 * посредника сохраняет гибрид. Дальше TLS не идёт — только выбор Hello. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#include "transport.h"
#include "reality.h"
#include "ech.h"

extern long tr_nopq_ttl_s;      /* шов trsec.c */

/* ---- заглушки -------------------------------------------------------------------- */
static char g_cur[64];
static int g_peer = -1;
static unsigned char g_ch[4096];
static size_t g_ch_n;
static int g_dials, g_hs, g_last_pq, g_short_hello_profile;

const char *transport_strerror(int rc) { (void)rc; return ""; }
int tr_dial(const char *host, uint16_t port, int timeout_s) {
    (void)port; (void)timeout_s;
    g_dials++;
    snprintf(g_cur, sizeof g_cur, "%s", host);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0) return TR_ECONNECT;
    /* Второй конец держим открытым: на закрытый send() Hello вернул бы EPIPE, а не дошёл до заглушки.
     * SEQPACKET хранит границы отправок: видно, сколько раз и по сколько байт писали. */
    if (g_peer >= 0) close(g_peer);
    g_peer = sv[1];
    return sv[0];
}

int reality_build_hello(const struct reality_cfg *cfg, struct reality_state *st,
                        unsigned char *out, size_t out_n, size_t *out_len) {
    (void)out_n;
    memset(st, 0, sizeof *st);
    st->pq = cfg->pq;
    g_last_pq = cfg->pq;
    g_short_hello_profile = cfg->plain ? cfg->alpn && !strcmp(cfg->alpn, "h2") :
                            !strcmp(cfg->sni, "www.example.com") && !cfg->alpn;
    *out_len = cfg->pq ? 1760 : 537;
    for (size_t i = 0; i < *out_len; i++) out[i] = (unsigned char)(i * 7);
    out[0] = 0x16; out[1] = 3; out[2] = 1;
    out[3] = (unsigned char)((*out_len - 5) >> 8); out[4] = (unsigned char)(*out_len - 5);
    return 0;
}
int reality_build_hello_carry(const struct reality_cfg *cfg, struct reality_state *st,
                              const struct reality_carrier *car,
                              unsigned char *out, size_t out_n, size_t *out_len)
    { (void)car; return reality_build_hello(cfg, st, out, out_n, out_len); }
/* dpi.invalid роняет длинный Hello; dead.invalid молчит на любой; прочие отвечают. */
int tls13_handshake_auth(struct tls13 *t, int fd, const unsigned char *ch, size_t n,
                         const unsigned char *ss, const struct tls13_auth *auth) {
    (void)t; (void)fd; (void)ss; (void)auth;
    g_hs++;
    g_ch_n = n;                                   /* в хеш рукопожатия обязан уйти исходный Hello */
    if (n <= sizeof g_ch) memcpy(g_ch, ch, n);
    if (!strcmp(g_cur, "dead.invalid")) return TLS13_ETIMEOUT;
    if (!strcmp(g_cur, "responded.invalid")) return TLS13_EHS_TIMEOUT;
    if ((!strcmp(g_cur, "dpi.invalid") || !strcmp(g_cur, "exp.invalid")) && g_short_hello_profile && n > 1400)
        return TLS13_ETIMEOUT;
    return 0;
}
const char *tls13_verify_reason(void) { return ""; }
const char *tls_cert_roots(void) { return NULL; }
int xc_b64url_decode(const char *in, unsigned char *out, size_t out_n)
    { (void)in; (void)out; (void)out_n; return -1; }
void tls13_free(struct tls13 *t) { (void)t; }
int ech_b64_decode(const char *in, uint8_t *out, size_t cap) { (void)in; (void)out; (void)cap; return -1; }
int ech_pick(const uint8_t *list, size_t n, struct ech_cfg *out) { (void)list; (void)n; (void)out; return ECH_ENOCONFIG; }
int ech_wrap(const struct ech_cfg *cfg, const uint8_t *hello, size_t hello_n, uint8_t *out, size_t cap,
             size_t *out_n, struct ech_state *st)
    { (void)cfg; (void)hello; (void)hello_n; (void)out; (void)cap; (void)out_n; (void)st; return ECH_ENOCONFIG; }

/* ---- стенд ----------------------------------------------------------------------- */
static int fails;
static void check(const char *what, long want, long got) {
    if (want != got) { printf("ПРОВАЛ %s: ждали %ld, получили %ld\n", what, want, got); fails++; }
    else printf("ok   %s\n", what);
}

/* Открыть связь к узлу; вернуть код, в dials/hs — сколько соединений и рукопожатий это стоило. */
static int open_profile(const char *host, const char *sec, const char *sni, const char *alpn,
                        int *dials, int *hs, int *pq) {
    struct tr_node n = { .host = host, .port = 443, .type = "tcp", .security = sec,
                         .sni = sni, .fp = "chrome",
                         .pbk = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", .sid = "0123456789abcdef" };
    if (!strcmp(sec, "tls")) n.alpn = alpn;
    struct tr_link l;
    g_dials = g_hs = 0;
    int rc = tr_link_open(&l, &n, alpn, 1);
    if (rc == 0) close(l.fd);
    *dials = g_dials; *hs = g_hs; *pq = g_last_pq;
    return rc;
}

static int open_to(const char *host, const char *sec, int *dials, int *hs, int *pq) {
    return open_profile(host, sec, "www.example.com", NULL, dials, hs, pq);
}

/* Нарезка ClientHello (struct tr_frag). records: сколько записей TLS дошло; возвращает число отправок,
 * -1 — байты Hello не собрались обратно, кусок не в [lo, hi] (последний короче lo можно). */
static int frag_open(const struct tr_frag *f, size_t lo, size_t hi, int *records) {
    static unsigned char body[4096], msg[16384];
    struct tr_node n = { .host = "ok.invalid", .port = 443, .type = "ws", .security = "tls",
                         .sni = "www.example.com", .fp = "firefox", .alpn = "http/1.1", .frag = f };
    struct tr_link l;
    if (tr_link_open(&l, &n, "http/1.1", 1) != 0) return -1;
    int sends = 0, bad = 0;
    size_t total = 0, last = 0;
    ssize_t r;
    *records = 0;
    while ((r = recv(g_peer, msg, sizeof msg, MSG_DONTWAIT)) > 0) {
        sends++;
        if (!f || !f->records) {
            if (last && last < lo) bad = 1;
            last = (size_t)r;
            if (last > hi || total + last > sizeof body) { bad = 1; break; }
            memcpy(body + total, msg, last); total += last;
            continue;
        }
        for (size_t o = 0; o < (size_t)r; ) {
            if ((size_t)r - o < 5 || msg[o] != 22 || msg[o + 1] != 3 || msg[o + 2] != 1) { bad = 1; break; }
            size_t len = (size_t)(msg[o + 3] << 8 | msg[o + 4]);
            if (last && last < lo) bad = 1;
            if (!len || len > hi || o + 5 + len > (size_t)r || total + len > sizeof body) { bad = 1; break; }
            memcpy(body + total, msg + o + 5, len);
            total += len; last = len; o += 5 + len; (*records)++;
        }
        if (bad) break;
    }
    close(l.fd);
    const size_t skip = f && f->records ? 5 : 0;
    return !bad && total == g_ch_n - skip && !memcmp(body, g_ch + skip, total) ? sends : -1;
}

static void frag_tests(void) {
    int rec;
    check("fragment: без настройки — одна отправка", 1, frag_open(NULL, 1, 4096, &rec));
    struct tr_frag f = { .len = {{10, 20}}, .delay = {{0, 0}}, .len_n = 1, .delay_n = 1, .records = 1 };
    check("fragment tlshello 10-20, без задержки: одна отправка", 1, frag_open(&f, 10, 20, &rec));
    check("  записей TLS — от 88 до 176", 1, rec >= 88 && rec <= 176);
    f.split = (struct xh_range){3, 3};
    check("fragment maxSplit=3: одна отправка", 1, frag_open(&f, 10, 4096, &rec));
    check("  три записи", 3, rec);
    f.delay[0] = (struct xh_range){1, 1};
    check("fragment с задержкой: каждая запись отдельно", 3, frag_open(&f, 10, 4096, &rec));
    struct tr_frag g = { .len = {{100, 100}, {500, 500}}, .delay = {{0, 0}}, .len_n = 2, .delay_n = 1 };
    check("fragment сегментами 100, затем по 500: пять отправок", 5, frag_open(&g, 100, 500, &rec));
    struct tr_frag z = { .len = {{0, 0}, {1000, 1000}}, .delay = {{0, 0}}, .len_n = 2, .delay_n = 1, .records = 1 };
    check("fragment: нулевая длина не даёт пустых записей", 1, frag_open(&z, 1, 1000, &rec));
    check("  записи 1, 1000 и остаток", 3, rec);
}

int main(void) {
    unsetenv("STEER_NOPQ");
    int d, h, pq;
    frag_tests();

    /* Срок памяти: 0 — не помнить, каждый раз гибрид и запасной путь (два соединения). */
    tr_nopq_ttl_s = 0;
    check("срок 0: удалось", 0, open_to("exp.invalid", "reality", &d, &h, &pq));
    check("срок 0: первый раз два соединения", 2, d);
    check("срок 0: второй раз снова два соединения", 0, open_to("exp.invalid", "reality", &d, &h, &pq));
    check("срок 0: память истекла, гибрид пробуется снова", 2, d);
    tr_nopq_ttl_s = 3600;

    /* Узел без посредника: гибрид остаётся, повтора нет. */
    check("чистый узел: рукопожатие удалось", 0, open_to("ok.invalid", "reality", &d, &h, &pq));
    check("чистый узел: одно соединение", 1, d);
    check("чистый узел: Hello с гибридом", 1, pq);

    /* Посредник роняет длинный Hello: первая попытка таймаут, вторая — коротким. */
    check("dpi: удалось через запасной путь", 0, open_to("dpi.invalid", "reality", &d, &h, &pq));
    check("dpi: ровно два соединения (один повтор)", 2, d);
    check("dpi: два рукопожатия", 2, h);
    check("dpi: последний Hello без гибрида", 0, pq);

    /* Память: следующее соединение сразу коротким, без таймаута и без повтора. */
    check("dpi, второй раз: удалось", 0, open_to("dpi.invalid", "reality", &d, &h, &pq));
    check("dpi, второй раз: одно соединение", 1, d);
    check("dpi, второй раз: сразу без гибрида", 0, pq);
    check("та же пара адрес/порт, другое имя: удалось", 0,
          open_profile("dpi.invalid", "reality", "other.example.com", NULL, &d, &h, &pq));
    check("другое имя: гибрид с первой попытки", 11, d * 10 + pq);
    check("та же пара адрес/порт, обычный TLS: удалось", 0, open_to("dpi.invalid", "tls", &d, &h, &pq));
    check("TLS: гибрид с первой попытки", 11, d * 10 + pq);
    check("та же пара адрес/порт, HTTP/1.1: удалось", 0,
          open_profile("dpi.invalid", "reality", "www.example.com", "http/1.1", &d, &h, &pq));
    check("HTTP/1.1: гибрид с первой попытки", 11, d * 10 + pq);
    check("TLS с h2: длинный Hello потерян", 0,
          open_profile("dpi.invalid", "tls", "www.example.com", "h2", &d, &h, &pq));
    check("TLS с h2: два соединения", 20, d * 10 + pq);
    check("TLS без явного ALPN после h2: удалось", 0, open_to("dpi.invalid", "tls", &d, &h, &pq));
    check("TLS с парой протоколов не наследует отказ h2", 11, d * 10 + pq);
    /* Память — по узлу: другой узел за тем же посредником не наследует решение. */
    check("другой узел: гибрид, как был", 0, open_to("ok.invalid", "tls", &d, &h, &pq));
    check("другой узел: гибрид предложен", 1, pq);

    check("начавшийся ответ не считается потерянным ClientHello", TLS13_EHS_TIMEOUT,
          open_to("responded.invalid", "reality", &d, &h, &pq));
    check("таймаут после начала ответа: повтора без гибрида нет", 11, d * 10 + pq);

    /* Мёртвый узел: один повтор, не цикл, и в память не попадает. */
    check("dead: отказ таймаутом", TLS13_ETIMEOUT, open_to("dead.invalid", "reality", &d, &h, &pq));
    check("dead: ровно два соединения", 2, d);
    check("dead, второй раз: снова два соединения (запоминать нечего)", TLS13_ETIMEOUT,
          open_to("dead.invalid", "reality", &d, &h, &pq));
    check("dead, второй раз: два соединения", 2, d);

    /* security=none: Hello нет, повтора нет. */
    check("none: удалось", 0, open_to("ok.invalid", "none", &d, &h, &pq));
    check("none: одно соединение, TLS не трогали", 10, d * 10 + h);

    /* STEER_NOPQ: гибрида нет с самого начала, повтора тоже. */
    setenv("STEER_NOPQ", "1", 1);
    check("STEER_NOPQ: чистый узел, Hello без гибрида", 0, open_to("ok.invalid", "reality", &d, &h, &pq));
    check("STEER_NOPQ: без гибрида", 0, pq);
    check("STEER_NOPQ: мёртвый узел — одно соединение", TLS13_ETIMEOUT,
          open_to("dead.invalid", "reality", &d, &h, &pq));
    check("STEER_NOPQ: повтора нет", 1, d);

    printf(fails ? "pqfallbackmatch: ПРОВАЛОВ %d\n" : "pqfallbackmatch: всё сошлось\n", fails);
    return fails ? 1 : 0;
}
