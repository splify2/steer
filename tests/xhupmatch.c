/* Ответ сервера на выгрузку xhttp (stream-up и packet-up): отказ обязан дойти до отправителя.
 *
 * ЗАЧЕМ ОТДЕЛЬНЫМ СТЕНДОМ. У stream-up и packet-up выгрузка идёт своей связью, и её ответы
 * читает только up_drain — попутно с отправкой. Прежде он был void и всё прочитанное
 * выбрасывал, включая отказ: сервер xhttp отвечает 400 на кусок с неверной набивкой, а
 * vless_send возвращал успех, и узел выглядел живым, хотя данные не шли (I-219). У packet-up
 * было хуже: ответ на кусок приходит, когда открыт уже следующий, и h2.c таких кадров не
 * разбирал вовсе — «не наш поток». Стенды tests/run-tunnel*.sh до этого не достают: у
 * поддельного сервера там голый tcp, без xhttp.
 *
 * КАК. Файл включает транспорт xhttp целиком — src/proto/transport/trxhttp.c (up_drain и
 * up_request статические; до шага 2 выпуска 1.10 они жили в клиенте VLESS, client.c) — и берёт
 * настоящий h2.c и остальные ярусы транспорта отдельными объектами. Связь выгрузки — голая
 * (plain, как при security=none) на сокетной паре: что клиент пишет, стенд вычитывает и
 * выбрасывает, а «сервер» пишет на другой конец кадры HTTP/2 руками. TLS и Reality стенду не
 * нужны и подменены заглушками; заглушек заголовков не нужно вовсе: tls13.h включает только
 * src/lib/scrypto.h, а в нём нет типов криптобиблиотеки. Сетей и прав не нужно, поэтому стенд
 * живёт в `make test`. */
#define _GNU_SOURCE
#include <sys/random.h>
#include <errno.h>
#include <string.h>
#include "transport.h"
#include <pthread.h>
#include <stdatomic.h>
#include "platform.h"

/* --wire: вместо сети захватываем plaintext HTTP/2 в заглушке TLS. Только в
 * этом режиме фиксируем энтропию, чтобы тест сверял полные, а не случайные URL. */
static int wire, random_error;
static int test_link_open(struct tr_link *l, const struct tr_node *n, const char *alpn, int timeout) {
    if (!wire) return tr_link_open(l, n, alpn, timeout);
    l->fd = -1;
    return 0;
}
static ssize_t test_random(void *p, size_t n, unsigned flags) {
    if (n == 16 && random_error) { errno = random_error; random_error = 0; return -1; }
    if (!wire) return getrandom(p, n, flags);
    static unsigned pick;
    memset(p, n == 1 ? 64 * (pick++ % 4) : 0, n);
    return (ssize_t)n;
}
#define getrandom test_random
#define tr_link_open test_link_open
#include "../src/proto/transport/trxhttp.c"

#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "reality.h"

/* ---- заглушки TLS и Reality: связь стенда голая, до них дело не доходит ------------ */

int reality_build_hello(const struct reality_cfg *cfg, struct reality_state *st,
                        unsigned char *out, size_t out_n, size_t *out_len)
    { (void)cfg; (void)st; (void)out; (void)out_n; *out_len = 0; return -1; }
/* С шага 5 выпуска 1.10 trsec.c зовёт и вариант с носителем — ради ALPN http/1.1 у ws и
 * httpupgrade; до него здесь тоже не доходит. */
int reality_build_hello_carry(const struct reality_cfg *cfg, struct reality_state *st,
                              const struct reality_carrier *car,
                              unsigned char *out, size_t out_n, size_t *out_len)
    { (void)cfg; (void)st; (void)car; (void)out; (void)out_n; *out_len = 0; return -1; }
int tls13_handshake_auth(struct tls13 *t, int fd, const unsigned char *ch, size_t n,
                         const unsigned char *ss, const struct tls13_auth *auth)
    { (void)t; (void)fd; (void)ch; (void)n; (void)ss; (void)auth; return -1; }
const char *tls13_verify_reason(void) { return ""; }
/* trsec.c разбирает ключ pqv (reality.c) — до него у стенда дело не доходит. */
int xc_b64url_decode(const char *in, unsigned char *out, size_t out_n)
    { (void)in; (void)out; (void)out_n; return -1; }
int tls13_has_record(const struct tls13 *t) { (void)t; return 0; }
size_t tls13_buffered(const struct tls13 *t) { (void)t; return 0; }
size_t tls13_take_pending(struct tls13 *t, unsigned char *out, size_t cap)
    { (void)t; (void)out; (void)cap; return 0; }
int tls13_write(struct tls13 *t, const unsigned char *d, size_t n)
    { (void)t; return wire && fwrite(d, 1, n, stdout) == n ? 0 : -1; }
int tls13_flush(struct tls13 *t) { return outq_flush(t->fd, &t->oq); }
int tls13_shutdown_write(struct tls13 *t) { (void)t; return 2; }
int tls13_read(struct tls13 *t, unsigned char *o, size_t cap, size_t *got)
    { (void)t; (void)o; (void)cap; *got = 0; return -1; }
int tls13_read_ref(struct tls13 *t, const unsigned char **b, size_t *bn)
    { (void)t; *b = NULL; *bn = 0; return -1; }
void tls13_free(struct tls13 *t) { (void)t; }

/* ---- стенд ----------------------------------------------------------------------- */

static int g_fail;
static void check(int ok, const char *what) {
    printf("%-74s %s\n", what, ok ? "ok" : "ПРОВАЛ");
    if (!ok) g_fail = 1;
}

static int g_srv = -1;                /* сторона «сервера» у сокетной пары */

/* Выбросить всё, что клиент успел написать: преамбулу, HEADERS, DATA. */
static void srv_drain(void) {
    unsigned char b[8192];
    while (recv(g_srv, b, sizeof(b), MSG_DONTWAIT) > 0) {}
}

/* HEADERS от сервера на поток sid с одним байтом HPACK: статический индекс :status.
 * 0x88 — 200, 0x8C — 400 (RFC 7541, приложение A). */
static void srv_headers(uint32_t sid, unsigned char hpack, int end_stream) {
    unsigned char f[10] = { 0, 0, 1, 0x01, (unsigned char)(0x04 | (end_stream ? 0x01 : 0)),
                            (unsigned char)(sid >> 24), (unsigned char)(sid >> 16),
                            (unsigned char)(sid >> 8), (unsigned char)sid, hpack };
    if (write(g_srv, f, sizeof(f)) != (ssize_t)sizeof(f)) { perror("write"); exit(2); }
}

static void conn_init(struct transport *c, enum xhttp_mode xh, int fd) {
    memset(c, 0, sizeof(*c));
    c->link.fd = -1;
    c->fr = &tr_xhttp;
    c->xh.req.mode = xh;
    c->xh.zombie_fd = -1;
    c->xh.up.link.fd = fd;
    c->xh.up.link.plain = 1;
    snprintf(c->xh.req.authority, sizeof(c->xh.req.authority), "stand.example");
    snprintf(c->xh.req.up_path, sizeof(c->xh.req.up_path), "/xh/0f1e2d3c");
}

static int new_pair(int *cli) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return -1;
    if (g_srv >= 0) close(g_srv);
    g_srv = sp[1];
    *cli = sp[0];
    return 0;
}

static const unsigned char piece[] = "кусок выгрузки";

/* packet-up: ответ на кусок 0 приходит, когда открыт уже кусок 1. */
static void t_packet_up(unsigned char hpack, int want_refused, const char *what) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    int rc0 = transport_write(&c, piece, sizeof(piece));     /* кусок 0, поток 1 */
    srv_drain();
    srv_headers(1, hpack, 1);                                /* ответ на кусок 0 */
    int rc1 = transport_write(&c, piece, sizeof(piece));     /* кусок 1, поток 3 */
    srv_drain();
    if (want_refused)
        check(rc0 == 0 && rc1 == H2_ESTATUS &&
              strstr(transport_strerror(rc1), "400") != NULL, what);
    else
        check(rc0 == 0 && rc1 == 0, what);
    close(fd);
}

/* stream-up: один длинный POST, отказ приходит на него самого. */
static void t_stream_up(unsigned char hpack, int want_refused, const char *what) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_STREAM_UP, fd);
    int ro = up_request(&c, -1, NULL, 0);                        /* как up_open: POST открыт сразу */
    srv_drain();
    srv_headers(1, hpack, 0);
    int rc = transport_write(&c, piece, sizeof(piece));
    srv_drain();
    if (want_refused)
        check(ro == 0 && rc == H2_ESTATUS && strstr(transport_strerror(rc), "400") != NULL, what);
    else
        check(ro == 0 && rc == 0, what);
    close(fd);
}

/* packet-up: запись больше scMaxEachPostBytes уходит несколькими кусками, а не одним POST, на который
 * сервер отвечает 413. Номер куска растёт на каждый. */
static void t_post_max(void) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    c.xh.req.post_max = 4;
    check(!transport_write(&c, piece, 0) && !c.xh.req.seq, "пустая запись не открывает POST");
    unsigned char d[10];
    memset(d, 'p', sizeof(d));
    int rc = transport_write(&c, d, sizeof(d));
    srv_drain();
    check(rc == 0 && c.xh.req.seq == 3, "packet-up: запись в 10 байт при пределе 4 — три куска (4+4+2)");
    c.xh.req.post_max = 0;
    rc = transport_write(&c, d, sizeof(d));
    srv_drain();
    check(rc == 0 && c.xh.req.seq == 4, "packet-up: без предела запись остаётся одним куском");
    close(fd);
}


/* Тела POST, которые клиент записал на связь выгрузки: сумма DATA по потокам, в порядке появления
 * потока. Читает всё, что лежит у «сервера», и разбирает кадры HTTP/2 (преамбула, SETTINGS, HEADERS,
 * DATA). */
static int srv_posts(unsigned *sizes, int cap) {
    static unsigned char b[1 << 18];
    size_t n = 0;
    ssize_t r;
    while (n < sizeof(b) && (r = recv(g_srv, b + n, sizeof(b) - n, MSG_DONTWAIT)) > 0) n += (size_t)r;
    size_t p = 0;
    if (n >= 24 && !memcmp(b, "PRI ", 4)) p = 24;
    uint32_t sids[256];
    int cnt = 0;
    while (p + 9 <= n) {
        uint32_t len = ((uint32_t)b[p] << 16) | ((uint32_t)b[p + 1] << 8) | b[p + 2];
        unsigned char type = b[p + 3];
        uint32_t sid = (((uint32_t)b[p + 5] << 24) | ((uint32_t)b[p + 6] << 16) |
                        ((uint32_t)b[p + 7] << 8) | b[p + 8]) & 0x7FFFFFFF;
        if (p + 9 + len > n) break;
        if (type == 1 && cnt < cap && cnt < 256) { sids[cnt] = sid; sizes[cnt++] = 0; }
        if (type == 0)
            for (int i = 0; i < cnt; i++) if (sids[i] == sid) sizes[i] += len;
        p += 9 + len;
    }
    return cnt;
}

/* packet-up: размер каждого POST — случайный в [post_min, post_max], как у клиента Xray, и не больше
 * post_max; куски записи в сумме дают её целиком; окно неотвеченных кусков соблюдается. */
static void t_post_range(void) {
    int fd;
    unsigned sz[256];
    unsigned char d[30000];
    memset(d, 'r', sizeof(d));

    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    c.xh.req.post_min = 1000;
    c.xh.req.post_max = 3000;
    int rc = transport_write(&c, d, sizeof(d));
    int cnt = srv_posts(sz, 256);
    unsigned sum = 0, big = 0, small_mid = 0, distinct = 0;
    for (int i = 0; i < cnt; i++) {
        sum += sz[i];
        if (sz[i] > 3000) big++;
        if (i < cnt - 1 && sz[i] < 1000) small_mid++;
        int seen = 0;
        for (int j = 0; j < i; j++) if (sz[j] == sz[i]) seen = 1;
        if (!seen) distinct++;
    }
    check(rc == 0 && sum == sizeof(d), "packet-up: куски диапазона в сумме дают запись целиком");
    check(cnt >= 10 && big == 0, "packet-up: ни один POST не больше post_max (3000)");
    check(small_mid == 0, "packet-up: все POST, кроме хвоста записи, не меньше post_min (1000)");
    check(distinct >= 5, "packet-up: размеры POST случайны в диапазоне (разных не меньше пяти)");
    close(fd);

    /* Запись в один POST, пока диапазон её вмещает: 20000..40000 и 30000 байт — либо один POST, либо
     * два, но никак не пятнадцать по 2 КБ (прежний потолок сборки). */
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    c.xh.req.post_min = 20000;
    c.xh.req.post_max = 40000;
    rc = transport_write(&c, d, sizeof(d));
    cnt = srv_posts(sz, 256);
    check(rc == 0 && cnt >= 1 && cnt <= 2, "packet-up: запись в 30000 при 20000-40000 — один-два POST");
    close(fd);

    /* Окно по seq: когда один неотвеченный POST уже есть, запись, которой нужно больше свободных
     * мест, чем осталось (сверх PACKET_INFLIGHT), отказывается целиком — H2_EWINDOW и ни байта. */
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    c.xh.req.post_min = 1000;
    c.xh.req.post_max = 1000;
    rc = transport_write(&c, d, 100);                 /* один POST остался без ответа */
    srv_posts(sz, 256);
    int rc2 = transport_write(&c, d, 20 * 1000);      /* 20 POST: больше свободных мест */
    cnt = srv_posts(sz, 256);
    check(rc == 0 && rc2 == H2_EWINDOW && cnt == 0,
          "packet-up: запись, которой не хватает мест в окне seq, отказана целиком");
    int rc3 = transport_write(&c, d, 10 * 1000);      /* 10 POST помещаются */
    cnt = srv_posts(sz, 256);
    check(rc3 == 0 && cnt == 10, "packet-up: запись, которой мест хватает, уходит");
    close(fd);

    /* Большие записи принимает только packet-up. */
    conn_init(&c, XH_PACKET_UP, -1);
    check(transport_big_write(&c) == 1, "packet-up принимает записи крупнее записи TLS одним вызовом");
    conn_init(&c, XH_STREAM_UP, -1);
    check(transport_big_write(&c) == 0, "stream-up: большая запись не обещана");
    conn_init(&c, XH_STREAM_ONE, -1);
    check(transport_big_write(&c) == 0, "stream-one: большая запись не обещана");
}

/* auto решается как у клиента Xray: stream-one при reality, иначе packet-up; названный режим не
 * трогается. Сервер packet-up отвечает на stream-one 400. */
static void t_auto_mode(void) {
    struct tr_node n;
    memset(&n, 0, sizeof(n));
    n.mode = "";
    n.security = "reality";
    check(xhttp_mode_of(&n) == XH_STREAM_ONE, "auto при reality — stream-one");
    n.security = "tls";
    check(xhttp_mode_of(&n) == XH_PACKET_UP, "auto при tls — packet-up");
    n.security = "none";
    check(xhttp_mode_of(&n) == XH_PACKET_UP, "auto без защиты — packet-up");
    n.mode = "auto";
    n.security = "tls";
    check(xhttp_mode_of(&n) == XH_PACKET_UP, "mode=auto при tls — packet-up");
    n.mode = "stream-one";
    check(xhttp_mode_of(&n) == XH_STREAM_ONE, "stream-one, названный явно, при tls остаётся");
    n.mode = "stream-up";
    n.security = "reality";
    check(xhttp_mode_of(&n) == XH_STREAM_UP, "stream-up, названный явно, остаётся");
}

/* WINDOW_UPDATE на 500000 для соединения и потока. */
static void srv_window_update(uint32_t sid) {
    unsigned char f[13] = { 0, 0, 4, 0x08, 0, (unsigned char)(sid >> 24), (unsigned char)(sid >> 16),
                            (unsigned char)(sid >> 8), (unsigned char)sid, 0, 0x07, 0xA1, 0x20 };
    if (write(g_srv, f, sizeof(f)) != (ssize_t)sizeof(f)) { perror("write"); exit(2); }
}

/* Связь выгрузки цикл туннеля не читает: низкое место должно сначала слить её, иначе WINDOW_UPDATE
 * сервера лежат непрочитанными, окно клиента остаётся закрытым, и выгрузка встаёт (stream-up падал с
 * 3 ГБ до 14 МБ за 20 с). */
static void t_room_drains_up_link(void) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_STREAM_UP, fd);
    int ro = up_request(&c, -1, NULL, 0);
    srv_drain();
    srv_window_update(0);
    srv_window_update(1);
    long room = transport_room(&c);
    check(ro == 0 && room > 500000, "stream-up: место читает WINDOW_UPDATE связи выгрузки, окно не стоит закрытым");
    close(fd);

    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    static unsigned char big[60000];
    int rc = transport_write(&c, big, sizeof(big));         /* окно соединения почти выбрано */
    srv_drain();
    long before = packet_room(&c.xh.up);
    /* Окно потока у настоящего сервера — мегабайт (SETTINGS); без кадра SETTINGS стенд держит прежние
     * 65535, и они, а не места под куски, оказались бы потолком. */
    c.xh.up.h2.peer_init_win = 1 << 20;
    c.xh.req.post_max = 8192;                                   /* место = свободные места × наименьший POST */
    srv_window_update(0);
    room = transport_room(&c);
    check(rc == 0 && before < 10000 && room == (PACKET_INFLIGHT - 1) * 8192L,
          "packet-up: место читает WINDOW_UPDATE связи выгрузки (потолок — свободные места под куски)");
    close(fd);
}

/* Осталось ли в сокете «клиента» непрочитанное от «сервера». */
static int unread(int fd) {
    char b;
    return recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) > 0;
}

/* packet-up: сервер отвечает на куски в любом порядке. Здесь ТЕКУЩИЙ кусок (поток 3) отвечен первым,
 * а старый (поток 1) — следующим чтением. up_drain переставал читать, как только текущий поток
 * закончен, и ответ на старый оставался непрочитанным: кусок считался неотвеченным навсегда, окно по
 * seq заполнялось, и выгрузка вставала, когда слать уже было нечего. */
static void t_packet_up_order(void) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    int rc0 = transport_write(&c, piece, sizeof(piece));     /* кусок 0, поток 1 */
    int rc1 = transport_write(&c, piece, sizeof(piece));     /* кусок 1, поток 3 */
    srv_drain();
    srv_headers(3, 0x88, 1);                                 /* сначала новый кусок */
    long r1 = transport_room(&c);
    srv_headers(1, 0x88, 1);                                 /* затем старый */
    long r2 = transport_room(&c);
    check(rc0 == 0 && rc1 == 0 && r1 >= 0 && r2 > 0 && h2_open_streams(&c.xh.up.h2) == 0 &&
          !unread(fd), "packet-up: ответ 200 на старый кусок после ответа на текущий прочитан");
    close(fd);
}

/* Окно по seq: не больше PACKET_INFLIGHT неотвеченных кусков, дальше запись ждёт (H2_EWINDOW), а
 * место, о котором узнаёт стек, нулевое; ответ на самый старый открывает его снова. */
static void t_packet_up_window_over_seq(void) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    int rc = 0;
    for (int i = 0; i < PACKET_INFLIGHT && !rc; i++) rc = transport_write(&c, piece, sizeof(piece));
    srv_drain();
    int over = transport_write(&c, piece, sizeof(piece));
    long full = transport_room(&c);
    srv_headers(1, 0x88, 1);                                 /* ответ на самый старый кусок */
    int again = transport_write(&c, piece, sizeof(piece));
    check(rc == 0 && over == H2_EWINDOW && full == 0 && again == 0,
          "packet-up: окно по seq — за PACKET_INFLIGHT неотвеченными запись ждёт, ответ на старый открывает");
    close(fd);
}

/* Вторая связь под наблюдение цикла: ответ на кусок не будит цикл по событию основного сокета, а клиент,
 * которому отказано в окне, молчит до своего таймера — выгрузка packet-up шла «окно, пауза» (5-7 Мбит/с
 * при 150 у stream-up). Транспорт называет дескриптор связи выгрузки (aux_fd) и сам сливает её (aux_drain). */
static void t_aux_errors(void) {
    int fd;
    struct transport c;
    if (new_pair(&fd)) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    check(!transport_write(&c, piece, sizeof piece), "отправлен первый кусок");
    srv_drain();
    srv_headers(1, 0x8c, 1);
    check(transport_room(&c) > 0 && transport_write(&c, piece, sizeof piece) == H2_ESTATUS &&
          c.xh.req.seq == 1, "packet-up: отказ при расчёте места не пропал");
    close(fd);
    if (new_pair(&fd)) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_STREAM_UP, fd);
    check(!up_request(&c, -1, NULL, 0), "открыта выгрузка");
    srv_drain();
    c.xh.up.h2.send_win_conn = 0;
    srv_headers(1, 0x8c, 1);
    check(transport_write(&c, piece, sizeof piece) == H2_ESTATUS,
          "stream-up: закрытое окно не скрывает отказ сервера");
    close(fd);

    int saved = dup(0);
    if (new_pair(&fd) || dup2(fd, 0) != 0) { check(0, "дескриптор 0"); return; }
    if (fd != 0) close(fd);
    conn_init(&c, XH_PACKET_UP, 0);
    xhttp_live(&c);
    check(!transport_write(&c, piece, sizeof piece) && transport_aux_fd(&c) == 0 &&
          c.xh.up.link.live, "слежка за выгрузкой на дескрипторе 0");
    xhttp_close(&c);
    check(fcntl(0, F_GETFD) < 0 && errno == EBADF, "дескриптор 0 выгрузки закрыт");
    if (saved >= 0) { check(dup2(saved, 0) == 0, "восстановлен stdin"); close(saved); }
}

static void t_aux(void) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    check(transport_aux_fd(&c) == -1, "packet-up: пока не отправлено ничего, второй связи для слежки нет");
    int rc0 = transport_write(&c, piece, sizeof(piece));     /* кусок 0, поток 1 */
    int rc1 = transport_write(&c, piece, sizeof(piece));     /* кусок 1, поток 3 */
    srv_drain();
    check(rc0 == 0 && rc1 == 0 && transport_aux_fd(&c) == fd,
          "packet-up: после первого куска связь выгрузки названа для слежки");
    long slots_before = packet_slots(&c.xh.up);
    srv_headers(1, 0x88, 1);                                 /* ответ на самый старый кусок */
    srv_headers(3, 0x88, 1);
    /* Ничего не пишем и не спрашиваем место: только слив по событию связи. */
    int dr = transport_aux_drain(&c);
    check(dr == 0 && h2_open_streams(&c.xh.up.h2) == 0 && packet_slots(&c.xh.up) > slots_before &&
          !unread(fd), "packet-up: слив по событию связи читает ответы и освобождает места под куски");
    close(fd);

    /* Отказ сервера, прочитанный слежкой, не теряется: его вернёт следующая отправка (I-219). */
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    rc0 = transport_write(&c, piece, sizeof(piece));
    srv_drain();
    srv_headers(1, 0x8C, 1);                                 /* 400 на кусок */
    dr = transport_aux_drain(&c);
    int wr = transport_write(&c, piece, sizeof(piece));
    check(rc0 == 0 && dr == H2_ESTATUS && wr == H2_ESTATUS && transport_write(&c, piece, sizeof(piece)) == 0,
          "packet-up: 400, прочитанный слежкой, возвращён следующей отправкой, и один раз");
    close(fd);

    /* Закрытая сервером связь: слушать её дальше нельзя, иначе она будила бы цикл на каждом витке. */
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    rc0 = transport_write(&c, piece, sizeof(piece));
    srv_drain();
    close(g_srv);
    g_srv = -1;
    check(rc0 == 0 && transport_aux_drain(&c) != 0, "packet-up: связь, закрытая сервером, больше не слушается");
    close(fd);

    /* stream-up наблюдается так же, stream-one второй связи не имеет. */
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_STREAM_UP, fd);
    int ro = up_request(&c, -1, NULL, 0);
    srv_drain();
    check(ro == 0 && transport_aux_fd(&c) == fd, "stream-up: связь выгрузки названа для слежки");
    close(g_srv); g_srv = -1;
    int closed_aux=transport_aux_drain(&c),closed_error=c.xh.drain_err;
    check(closed_aux != 0 && closed_error != 0,
          "stream-up: закрытие aux сохраняет отказ для следующей отправки");
    check(transport_write(&c, piece, sizeof(piece)) == closed_error,
          "stream-up: следующая отправка получает сохранённый отказ aux");
    conn_init(&c, XH_STREAM_ONE, fd);
    check(transport_aux_fd(&c) == -1, "stream-one: второй связи нет");
    close(fd);
}

/* GOAWAY(last_stream_id, NO_ERROR) на соединение. */
static void srv_goaway(uint32_t last) {
    unsigned char f[17] = { 0, 0, 8, 0x07, 0, 0, 0, 0, 0,
                            (unsigned char)(last >> 24), (unsigned char)(last >> 16),
                            (unsigned char)(last >> 8), (unsigned char)last, 0, 0, 0, 0 };
    if (write(g_srv, f, sizeof(f)) != (ssize_t)sizeof(f)) { perror("write"); exit(2); }
}

/* I-468: сервер исчерпал предел запросов на связь выгрузки (GOAWAY после ответа на последний кусок).
 * Следующий кусок прежде получал H2_ERESET и рвал соединение клиента; теперь связь переоткрывается
 * и кусок уходит по новой. Узел — голый tcp на локальный порт, как у security=none. */
static void t_packet_up_goaway(void) {
    int lf = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof(a);
    if (lf < 0 || bind(lf, (struct sockaddr *)&a, sizeof(a)) || listen(lf, 4) ||
        getsockname(lf, (struct sockaddr *)&a, &al)) { check(0, "локальный слушатель"); return; }
    struct tr_node n;
    memset(&n, 0, sizeof(n));
    n.host = "127.0.0.1"; n.port = ntohs(a.sin_port); n.type = "xhttp"; n.security = "none";
    n.path = "/xh/";

    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    c.xh.open_timeout = 3;
    check(node_keep(&c.xh.req, &n, NULL) == 0, "I-468: копия узла для переоткрытия снята");
    n.host = "стёрто";                                  /* узел вызывающего пережить открытие не обязан */

    int rc0 = transport_write(&c, piece, sizeof(piece));     /* кусок 0, поток 1 */
    srv_drain();
    srv_headers(1, 0x88, 1);                                 /* ответ на кусок 0 */
    srv_goaway(1);                                           /* предел запросов: больше потоков нет */
    int oldfd = c.xh.up.link.fd;
    /* Занять все свободные номера ниже старой связи: закрытая, она иначе стала бы наименьшим свободным, и
     * новый сокет получил бы её номер (в живом демоне так бывает, когда внизу дыр нет). */
    int fill[4096], nfill = 0;
    for (;;) {
        int f = open("/dev/null", O_RDONLY);
        if (f < 0 || nfill >= 4096) break;
        fill[nfill++] = f;
        if (f > oldfd) break;
    }
    int rc1 = transport_write(&c, piece, sizeof(piece));     /* кусок 1: нужна новая связь */
    /* Номер новой связи — другой: цикл туннеля держит вторую связь в epoll по номеру, и новая связь с
     * номером только что закрытой выглядела бы прежней — без записи в epoll, то есть не слушаемой. */
    check(c.xh.up.link.fd > 0 && c.xh.up.link.fd != oldfd,
          "переоткрытая связь выгрузки получает другой номер дескриптора, чем закрытая");
    for (int i = 0; i < nfill; i++) close(fill[i]);
    check(transport_aux_fd(&c) == c.xh.up.link.fd, "aux_fd называет новую связь");
    transport_aux_fd(&c);                                    /* второй обход цикла: прежняя связь закрыта */
    check(fcntl(oldfd, F_GETFD) < 0 && errno == EBADF, "прежняя связь закрыта не позже второго обхода цикла");
    transport_aux_fd(&c);                                    /* второй обход цикла: старая связь закрыта */
    struct pollfd pf = { .fd = lf, .events = POLLIN };
    int accepted = poll(&pf, 1, 1000) > 0;
    int nfd = accepted ? accept(lf, NULL, NULL) : -1;
    check(rc0 == 0 && rc1 == 0 && c.xh.req.seq == 2 && accepted,
          "I-468: GOAWAY на связи выгрузки — кусок уходит по переоткрытой связи, а не H2_ERESET");
    check(c.xh.up.link.fd > 0 && !c.xh.up.h2.goaway && nfd >= 0,
          "I-468: новую связь принял слушатель, состояние HTTP/2 у неё свежее");
    if (nfd >= 0) close(nfd);
    xhttp_close(&c);                                    /* закрывает и новую связь, и копию узла */

    /* Неотвеченный кусок и живая связь: ждём, а не переоткрываем (его ответ ещё придёт). */
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    c.xh.open_timeout = 3;
    node_keep(&c.xh.req, &n, NULL);
    n.host = "127.0.0.1";
    transport_write(&c, piece, sizeof(piece));
    srv_drain();
    srv_goaway(1);                                           /* ответа на кусок 0 ещё нет */
    int rcw = transport_write(&c, piece, sizeof(piece));
    check(rcw == H2_EWINDOW, "I-468: GOAWAY при неотвеченном куске — ждём ответа, связь не рвётся");
    xhttp_close(&c);

    if (new_pair(&fd)) { check(0, "сокетная пара"); close(lf); return; }
    conn_init(&c, XH_PACKET_UP, fd);
    check(!transport_write(&c, piece, sizeof piece), "отправлен последний кусок");
    srv_drain();
    srv_headers(1, 0x88, 1);
    check(!transport_aux_drain(&c), "ответ на последний кусок прочитан");
    srv_goaway(1);
    check(!transport_aux_drain(&c) && c.xh.up.h2.goaway && !unread(fd),
          "GOAWAY отдельным чтением после последнего ответа");
    xhttp_close(&c);
    close(lf);
}

/* I-534: основная связь отдана циклу (transport_live) — связь выгрузки, уже открытая, но без первого
 * запроса (packet-up открывает запрос с первым куском), тоже переходит на запись без ожидания сокета. */
static void t_live_before_first_request(void) {
    int fd;
    if (new_pair(&fd) != 0) { check(0, "сокетная пара"); return; }
    struct transport c;
    conn_init(&c, XH_PACKET_UP, fd);
    xhttp_live(&c);
    check(c.xh.live && c.xh.up.link.live,
          "I-534: packet-up — связь выгрузки без первого запроса переходит в живую запись");
    close(fd);
}

static void t_session(void) {
    struct transport t = {0};
    struct tr_node n = {.host="127.0.0.1", .sni="", .mode="packet-up", .path="/"};
    t.link.fd = -1;
    t.link.plain = 1;
    random_error = EIO;
    check(xhttp_open(&t, &n, 1) == H2_EIO && !t.xh.req.node_mem && !t.h2.sid,
          "packet-up: отказ источника случайности до первого запроса");
    xhttp_close(&t);
    char id[40] = {0};
    random_error = EINTR;
    session_id(id, sizeof id);
    check(strlen(id) == 36 && id[14] == '4', "UUID после прерывания чтения случайных байтов");
}

static void t_direct_node(void) {
    struct xh_request_state x = {0};
    struct tr_node n = {.host="::1", .type="xhttp", .security="none", .mode="stream-one"};
    char id[40] = "";
    int rc = xh_prepare(&x, &n, XH_STREAM_ONE, id);
    check(!rc && x.node.sni && !*x.node.sni && !strcmp(x.authority, "[::1]"), "XHTTP без SNI берёт адрес прямого узла");
    free(x.node_mem);
}

static void t_authority_bounds(void) {
    struct transport t;memset(&t,0,sizeof(t));
    char authority[140];memset(authority,'a',sizeof(authority)-1);authority[sizeof(authority)-1]=0;
    struct tr_node n={.host="127.0.0.1",.sni="",.http_host=authority,.path="/"};
    check(xhttp_open(&t,&n,1)==H2_ETOOBIG,"xhttp: oversized authority rejected before IO");
    n.http_host=NULL;n.host=authority;authority[0]=':';
    check(xhttp_open(&t,&n,1)==H2_ETOOBIG,"xhttp: oversized bracketed authority rejected before IO");
}
static int capture(int issue_profile) {
    char yaml[4096] = {0};
    struct vless_node node;
    struct tr_node n = {0};
    struct transport t = {0};
    wire = 1;
    if (!fread(yaml, 1, sizeof yaml - 1, stdin) || vless_parse_sub(yaml, &node, 1, NULL) != 1) return 1;
    sl_tr_node(&node, &n);
    const unsigned char body[] = {0x00, 0xfb, 0xff};
    int rc = xhttp_open(&t, &n, 1);
    if (!rc && issue_profile && (t.xh.req.post_min != 131072 || t.xh.req.post_max != 262144)) rc = -1;
    if (!rc) rc = xhttp_write(&t, body, sizeof body);
    if (!rc) rc = xhttp_write(&t, body, 1);
    xhttp_close(&t);
    return rc != 0;
}

/* Синхронные команды стенда. События сети, таймеры и владение сокетами
 * проходят обычный путь транспорта. Все физические адреса — петля. */
/* Если обе связи уже открыты, для нового сеанса не нужен ещё
 * один буфер TLS. Имитируем нехватку крупных блоков в куче. */
static atomic_int small_only;
void *__real_calloc(size_t count, size_t bytes);
void *__wrap_calloc(size_t count, size_t bytes) {
    if (atomic_load(&small_only) && count && bytes > (sizeof(struct tr_link) - 1) / count) {
        errno = ENOMEM;
        return NULL;
    }
    return __real_calloc(count, bytes);
}

static int mux_lab(int port) {
    char config[8192], line[128];
    struct vless_node node;
    struct tr_node n, down;
    struct xh_config cfg;
    if (!fgets(config, sizeof config, stdin) || vless_parse_sub(config, &node, 1, NULL) != 1) return 2;
    sl_tr_node(&node, &n);
    n.host = "127.0.0.1";
    n.port = (uint16_t)port;
    if (n.xh && n.xh->download) {
        cfg = *n.xh;
        down = *cfg.download;
        down.host = "127.0.0.1";
        cfg.download = &down;
        n.xh = &cfg;
    }
    static struct transport sessions[8];
    unsigned open = 0;
    while (fgets(line, sizeof line, stdin)) {
        char op;
        unsigned i, len = 0;
        if (sscanf(line, "%c %u %u", &op, &i, &len) < 2 || i >= 8) return 2;
        struct transport *t = &sessions[i];
        int rc = 0;
        if (op == 'o' || op == 'm') {
            if (open & (1u << i)) return 2;
            /* На общей связи не нужны и встроенные буферы TLS транспорта.
             * Повторное открытие может получить слот с прежними данными. */
            if (op == 'm') memset(t, 0xa5, sizeof *t);
            atomic_store(&small_only, op == 'm');
            rc = transport_open(t, &n, 3);
            atomic_store(&small_only, 0);
            if (!rc) {
                transport_live(t);
                open |= 1u << i;
                if (op == 'm' && (t->link.tls.rbuf[4096] != 0xa5 ||
                                  t->xh.up.link.tls.rbuf[4096] != 0xa5)) return 6;
            }
        } else if (!(open & (1u << i))) return 2;
        else if (op == 'c') {
            transport_close(t);
            open &= ~(1u << i);
        } else if (op == 'w') {
            static unsigned char payload[131072];
            if (len > sizeof payload) return 2;
            memset(payload, 'a' + i, len);
            rc = transport_write(t, payload, len);
        } else if (op == 'b') rc = transport_big_write(t);
        else if (op == 'f') rc = transport_shutdown_write(t);
        else if (op == 'r' || op == 'e') {
            unsigned char payload[H2_MIN_READ_CAP];
            do {
                struct pollfd p = {.fd = transport_fd(t), .events = POLLIN};
                if (!transport_has_data(t) && poll(&p, 1, 2000) <= 0) return 3;
                size_t got;
                rc = transport_read(t, payload, sizeof payload, &got);
                if (rc) break;
                if (got > len) return 4;
                for (size_t j = 0; j < got; j++) if (payload[j] != 'A' + i) return 4;
                len -= got;
            } while (len);
            if (op == 'e' && (rc != H2_ERESET || !strstr(transport_strerror(rc), "CANCEL"))) return 5;
        } else return 2;
        printf("%d\n", rc);
        fflush(stdout);
    }
    for (unsigned i = 0; i < 8; i++) if (open & (1u << i)) transport_close(&sessions[i]);
    return 0;
}

/* Первая пара установщиков скачивания и выгрузки может одновременно
 * попасть в plat() ещё до загрузки platform.env. Чтение задерживает FIFO. */
static void *read_mask(void *out) {
    *(uint32_t *)out = plat()->mark_mask;
    return NULL;
}

static int mask_lab(const char *fifo) {
    pthread_t first, second;
    uint32_t mask[2] = {0};
    if (pthread_create(&first, NULL, read_mask, &mask[0])) return 2;
    FILE *f = fopen(fifo, "w");
    if (!f || pthread_create(&second, NULL, read_mask, &mask[1])) return 2;
    usleep(100000);
    fputs("STEER_MARK_FIELD=0x0000f000\n", f);
    fclose(f);
    pthread_join(first, NULL);
    pthread_join(second, NULL);
    if (mask[0] == 0xf000 && mask[1] == 0xf000) return 0;
    fprintf(stderr, "разные маски у установщиков: %x и %x\n", mask[0], mask[1]);
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--mark")) return mask_lab(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "--mux")) return mux_lab(atoi(argv[2]));
    if (argc >= 2 && !strcmp(argv[1], "--wire")) return capture(argc == 3);
    t_aux_errors();
    t_session();
    t_authority_bounds();
    t_direct_node();
    t_live_before_first_request();
    t_packet_up_goaway();
    t_aux();
    t_packet_up_window_over_seq();
    t_packet_up_order();
    t_packet_up(0x8C, 1, "I-219: packet-up — 400 на прошлый кусок возвращён отправке");
    t_packet_up(0x88, 0, "I-219: packet-up — 200 на прошлый кусок отказом не считается");
    t_stream_up(0x8C, 1, "I-219: stream-up — 400 на выгрузку возвращён отправке");
    t_stream_up(0x88, 0, "I-219: stream-up — 200 на выгрузку отказом не считается");
    t_post_max();
    t_post_range();
    t_auto_mode();
    t_room_drains_up_link();
    printf(g_fail ? "\nxhupmatch: ПРОВАЛ\n" : "\nвсе проверки прошли\n");
    return g_fail;
}
