/* Транспорт grpc: конец потока от сервера не должен съедать данные и обязан быть замечен (issue 39).
 *
 * ЗАЧЕМ ОТДЕЛЬНЫМ СТЕНДОМ. Xray (grpc-go) кончает поток, когда цель закрылась: последние данные,
 * концевые HEADERS с END_STREAM и RST_STREAM(NO_ERROR) уходят одним сбросом буфера — одной записью
 * TLS. Две поломки, и обе видны только на ЭТОМ сочетании:
 *
 *   1. h2_read, встретив RST_STREAM, возвращал отказ, а набранные в том же вызове данные пропадали —
 *      вызывающие смотрят на код раньше, чем на got. Проба узла (ответ цели — один пакет и FIN)
 *      падала «ответа нет: поток закрыт сервером (RST/GOAWAY)» на исправном узле, сторож после двух
 *      таких проб объявлял узел мёртвым и останавливал трафик, а у каждого третьего клиентского
 *      соединения терялся хвост ответа. Это проверяет tests/h2match.c на уровне кадров;
 *   2. когда данные отданы, а конец потока уже известен (END_STREAM пришёл в той же записи или отказ
 *      отложен), сказать о нём можно только следующим чтением, а сокет молчит — сервер всё отправил.
 *      Цикл туннеля читает сокет по событию, поэтому клиент не получал FIN до уборки по простою
 *      (120 с): ответ целиком, а соединение висит. Транспорт обязан говорить об этом через
 *      transport_has_data (transport_ops.pending) — это проверяется здесь, на настоящем транспорте.
 *
 * КАК. Транспорт и h2.c настоящие и компонуются отдельными объектами (XHUPMATCH_SRC в Makefile; include .c из
 * src стенды больше не плодят — храповик в tests/buildmatch.sh), связь голая (security=none) на
 * сокетной паре: «сервер» стенда пишет на другой конец кадры HTTP/2 руками — одним write, чтобы
 * h2_read увидел их одной записью. TLS и Reality заглушены: до них дело не доходит. Сетей и прав не
 * нужно, поэтому стенд живёт в `make test`. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "transport.h"
#include "reality.h"

/* ---- заглушки TLS и Reality: связь стенда голая, до них дело не доходит ------------ */

int reality_build_hello(const struct reality_cfg *cfg, struct reality_state *st,
                        unsigned char *out, size_t out_n, size_t *out_len)
    { (void)cfg; (void)st; (void)out; (void)out_n; *out_len = 0; return -1; }
int reality_build_hello_carry(const struct reality_cfg *cfg, struct reality_state *st,
                              const struct reality_carrier *car,
                              unsigned char *out, size_t out_n, size_t *out_len)
    { (void)cfg; (void)st; (void)car; (void)out; (void)out_n; *out_len = 0; return -1; }
int tls13_handshake_auth(struct tls13 *t, int fd, const unsigned char *ch, size_t n,
                         const unsigned char *ss, const struct tls13_auth *auth)
    { (void)t; (void)fd; (void)ch; (void)n; (void)ss; (void)auth; return -1; }
const char *tls13_verify_reason(void) { return ""; }
int xc_b64url_decode(const char *in, unsigned char *out, size_t out_n)
    { (void)in; (void)out; (void)out_n; return -1; }
int tls13_has_record(const struct tls13 *t) { (void)t; return 0; }
size_t tls13_buffered(const struct tls13 *t) { (void)t; return 0; }
size_t tls13_take_pending(struct tls13 *t, unsigned char *out, size_t cap)
    { (void)t; (void)out; (void)cap; return 0; }
int tls13_write(struct tls13 *t, const unsigned char *d, size_t n)
    { (void)t; (void)d; (void)n; return -1; }
int tls13_read(struct tls13 *t, unsigned char *o, size_t cap, size_t *got)
    { (void)t; (void)o; (void)cap; *got = 0; return -1; }
int tls13_read_ref(struct tls13 *t, const unsigned char **b, size_t *bn)
    { (void)t; *b = NULL; *bn = 0; return -1; }
void tls13_free(struct tls13 *t) { (void)t; }
int tls13_flush(struct tls13 *t) { return outq_flush(t->fd, &t->oq); }
int tls13_shutdown_write(struct tls13 *t) { (void)t; return 2; }

/* ---- стенд ----------------------------------------------------------------------- */

static int g_fail;
static void check(int ok, const char *what) {
    printf("%-84s %s\n", what, ok ? "ok" : "ПРОВАЛ");
    if (!ok) g_fail = 1;
}

static int g_srv = -1;                /* сторона «сервера» у сокетной пары */

static void srv_drain(void) {
    unsigned char b[8192];
    while (recv(g_srv, b, sizeof(b), MSG_DONTWAIT) > 0) {}
}

static void s_put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}

/* Кадр HTTP/2 в out; возвращает длину. */
static size_t frame(unsigned char *out, unsigned char type, unsigned char flags, uint32_t sid,
                    const unsigned char *body, size_t n) {
    out[0] = (unsigned char)(n >> 16); out[1] = (unsigned char)(n >> 8); out[2] = (unsigned char)n;
    out[3] = type; out[4] = flags;
    s_put32(out + 5, sid);
    if (n) memcpy(out + 9, body, n);
    return 9 + n;
}

/* Сообщение gRPC с Hunk { data = d } внутри: [0][длина u32][0x0A][длина varint][данные]. */
static size_t grpc_msg(unsigned char *out, const char *d) {
    size_t n = strlen(d);
    out[0] = 0;
    s_put32(out + 1, (uint32_t)(2 + n));      /* короткие данные: тег и один байт длины */
    out[5] = 0x0A;
    out[6] = (unsigned char)n;
    memcpy(out + 7, d, n);
    return 7 + n;
}

#define FRH 0x01
#define FRD 0x00
#define FRR 0x03
#define FEND_HEADERS 0x04
#define FEND_STREAM  0x01

static int open_stream(struct transport *c) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return -1;
    if (g_srv >= 0) close(g_srv);
    g_srv = sp[1];
    /* Срок чтения: на сломанном коде чтение, которого нечем разбудить, повисло бы, а стенд должен падать. */
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(sp[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    memset(c, 0, sizeof(*c));
    c->fr = &tr_grpc;
    c->link.fd = sp[0];
    c->link.plain = 1;
    struct tr_node n;
    memset(&n, 0, sizeof(n));
    n.host = "stand.example"; n.sni = "stand.example"; n.service = "svc"; n.mode = "gun";
    int rc = tr_grpc.open(c, &n, 5);
    srv_drain();
    return rc;
}

static void t_end_in_one_record(int with_rst, int with_end_stream, const char *what) {
    struct transport c;
    check(open_stream(&c) == 0, "поток открыт");
    unsigned char w[512];
    size_t n = 0;
    static const unsigned char ok[1] = { 0x88 };
    n += frame(w + n, FRH, FEND_HEADERS, 1, ok, 1);                       /* :status 200 */
    unsigned char m[64];
    size_t mn = grpc_msg(m, "hello");
    n += frame(w + n, FRD, 0, 1, m, mn);
    static const unsigned char trailers[]={0,11,'g','r','p','c','-','s','t','a','t','u','s',1,'0'};
    if (with_end_stream) n += frame(w + n, FRH, FEND_HEADERS | FEND_STREAM, 1, trailers, sizeof(trailers));
    if (with_rst) { unsigned char z[4] = { 0, 0, 0, 0 }; n += frame(w + n, FRR, 0, 1, z, 4); }
    if (write(g_srv, w, n) != (ssize_t)n) { perror("write"); exit(2); }

    /* Всё — одной записью: одно чтение разбирает её целиком. */
    unsigned char buf[TRANSPORT_MIN_READ_CAP];
    size_t got = 0;
    int rc = transport_read(&c, buf, sizeof(buf), &got);
    char line[200];
    snprintf(line, sizeof(line), "%s: данные «hello» отданы, а не потеряны", what);
    check(rc == 0 && got == 5 && !memcmp(buf, "hello", 5), line);
    if (with_rst || with_end_stream) {
        snprintf(line, sizeof(line), "%s: конец потока виден без нового события сокета (has_data)", what);
        check(transport_has_data(&c) == 1, line);
        rc = transport_read(&c, buf, sizeof(buf), &got);
        snprintf(line, sizeof(line), "%s: следующее чтение — конец потока", what);
        check(rc == H2_ERESET, line);
        check(transport_read_end(&c,rc)==(with_end_stream && !with_rst?1:2),
              "gRPC: verified status0 END_STREAM differs from reset");
    } else {
        snprintf(line, sizeof(line), "%s: без конца потока has_data молчит", what);
        check(transport_has_data(&c) == 0, line);
    }
    transport_close(&c);
}

/* Длина поля protobuf varint-ом ненормальной длины. Поле — uint32, varint не длиннее 5 байт: прежний
 * разбор брал до 7 и сдвигал uint32_t на 35 и 42 бита (UB), теряя значение молча. */
static void t_varint(const unsigned char *vi, size_t vn, const char *data, int want_ok, const char *what) {
    struct transport c;
    check(open_stream(&c) == 0, "поток открыт");
    unsigned char w[512], m[64];
    size_t n = 0, dn = strlen(data);
    static const unsigned char ok[1] = { 0x88 };
    n += frame(w + n, FRH, FEND_HEADERS, 1, ok, 1);
    s_put32(m + 1, (uint32_t)(1 + vn + dn));
    m[0] = 0;
    m[5] = 0x0A;
    memcpy(m + 6, vi, vn);
    memcpy(m + 6 + vn, data, dn);
    n += frame(w + n, FRD, 0, 1, m, 6 + vn + dn);
    if (write(g_srv, w, n) != (ssize_t)n) { perror("write"); exit(2); }
    unsigned char buf[TRANSPORT_MIN_READ_CAP];
    size_t got = 0;
    int rc = transport_read(&c, buf, sizeof(buf), &got);
    if (want_ok) check(rc == 0 && got == dn && !memcmp(buf, data, dn), what);
    else check(rc != 0, what);
    transport_close(&c);
}

static void t_trailers_only(const char *what) {
    /* Ответ из одних концевых HEADERS: сервер отказал в методе. Данных нет вовсе, поток закончен. */
    struct transport c;
    check(open_stream(&c) == 0, "поток открыт");
    unsigned char w[64];
    static const unsigned char ok[1] = { 0x88 };
    size_t n = frame(w, FRH, FEND_HEADERS | FEND_STREAM, 1, ok, 1);
    if (write(g_srv, w, n) != (ssize_t)n) { perror("write"); exit(2); }
    unsigned char buf[TRANSPORT_MIN_READ_CAP];
    size_t got = 0;
    int rc = transport_read(&c, buf, sizeof(buf), &got);
    int pend = transport_has_data(&c);
    int rc2 = transport_read(&c, buf, sizeof(buf), &got);
    char line[160];
    snprintf(line, sizeof(line), "%s: первое чтение без ошибки и без данных", what);
    check(rc == 0 && got == 0, line);
    snprintf(line, sizeof(line), "%s: конец потока объявлен через has_data", what);
    check(pend == 1, line);
    snprintf(line, sizeof(line), "%s: следующее чтение — конец потока", what);
    check(rc2 == H2_ERESET, line);
    transport_close(&c);
}

static void t_halfclose(void) {
    struct transport c;unsigned char wire[512],out[TRANSPORT_MIN_READ_CAP],message[64];size_t got;
    static const unsigned char ok[]={0x88},trailers[]={0,11,'g','r','p','c','-','s','t','a','t','u','s',1,'0'};
    check(!open_stream(&c),"half-close stream open");transport_live(&c);
    check(transport_can_halfclose(&c)==1,"gRPC advertises END_STREAM companion");
    check(!transport_shutdown_write(&c)&&!transport_shutdown_write(&c),"H2 write shutdown idempotent");
    ssize_t sent=recv(g_srv,wire,sizeof(wire),MSG_DONTWAIT);
    check(sent==9&&wire[3]==FRD&&wire[4]==FEND_STREAM,"exactly one empty END_STREAM emitted");
    transport_live(&c);
    check(transport_write(&c,(const unsigned char *)"x",1)==TR_ECLOSED,"live reentry cannot reopen closed write half");
    size_t n=frame(wire,FRH,FEND_HEADERS,1,ok,sizeof(ok));
    size_t mn=grpc_msg(message,"reverse");n+=frame(wire+n,FRD,0,1,message,mn);
    n+=frame(wire+n,FRH,FEND_HEADERS|FEND_STREAM,1,trailers,sizeof(trailers));
    check(write(g_srv,wire,n)==(ssize_t)n,"server reverse response queued after local FIN");
    int rc=transport_read(&c,out,sizeof(out),&got);
    check(!rc&&got==7&&!memcmp(out,"reverse",7),"gRPC reverse payload survives local END_STREAM");
    rc=transport_read(&c,out,sizeof(out),&got);
    check(transport_read_end(&c,rc)==1,"verified terminal grpc-status0 is clean EOF");transport_close(&c);
    check(!open_stream(&c),"missing-trailer stream open");
    n=frame(wire,FRH,FEND_HEADERS|FEND_STREAM,1,ok,sizeof(ok));
    check(write(g_srv,wire,n)==(ssize_t)n,"записаны кадры ответа");
    transport_read(&c,out,sizeof(out),&got);rc=transport_read(&c,out,sizeof(out),&got);
    check(transport_read_end(&c,rc)==2,"missing grpc-status is error rather than EOF");transport_close(&c);
    check(!open_stream(&c),"partial-message stream open");
    n=frame(wire,FRH,FEND_HEADERS,1,ok,sizeof(ok));mn=grpc_msg(message,"tail");
    n+=frame(wire+n,FRD,0,1,message,mn-2);
    n+=frame(wire+n,FRH,FEND_HEADERS|FEND_STREAM,1,trailers,sizeof(trailers));
    check(write(g_srv,wire,n)==(ssize_t)n,"записаны кадры ответа");
    transport_read(&c,out,sizeof(out),&got);rc=transport_read(&c,out,sizeof(out),&got);
    check(transport_read_end(&c,rc)==2,"partial gRPC message with status0 is truncation");transport_close(&c);
}

/* Кодировщик HPACK пишет строки буквально, поэтому проверяем кадр целиком
 * без зависимости от разбиения записи на пакеты. */
static void request_fields(const char *svc, const char *path, const char *auth,
                           const char *ua, const char *expect_ua) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) { check(0, "сокетная пара"); return; }
    struct transport c = {0};
    c.fr = &tr_grpc;
    c.link.plain = 1;
    c.link.fd = sp[0];
    struct tr_node n = { .host = "2001:db8::1", .port = 444, .sni = "mask", .security = "reality",
                         .http_host = auth, .headers = ua, .service = svc, .mode = "multi" };
    check(!tr_grpc.open(&c, &n, 1), "запрос gRPC отправлен");
    unsigned char wire[2048];
    ssize_t len = recv(sp[1], wire, sizeof wire, MSG_DONTWAIT);
    const char *want[] = {path, auth ? auth : "[2001:db8::1]:444", expect_ua};
    for (int i = 0; i < 3; i++) {
        size_t size = strlen(want[i]);
        int found = 0;
        for (ssize_t j = 1; j + (ssize_t)size <= len; j++)
            if (wire[j-1] == size && !memcmp(wire+j, want[i], size)) found = 1;
        check(found, want[i]);
    }
    transport_close(&c);
    close(sp[1]);
}

int main(void) {
    request_fields("lab/1 ?+@", "/lab%2F1%20%3F+@/TunMulti", "front.example:8443", "lab/1", "lab/1");
    request_fields("/a/b c/Call|Multi?", "/a/b%20c/Multi%3F", NULL, NULL, UA_CHROME);
    request_fields("/Call", "//Call", "front.example", "firefox", UA_FIREFOX);
    t_halfclose();
    t_end_in_one_record(1, 1, "данные + END_STREAM + RST_STREAM одной записью");
    t_end_in_one_record(0, 1, "данные + END_STREAM без RST_STREAM");
    t_end_in_one_record(1, 0, "данные + RST_STREAM без END_STREAM");
    t_end_in_one_record(0, 0, "только данные");
    t_trailers_only("ответ из одних концевых HEADERS");
    {
        static const unsigned char v5[] = { 0x84, 0x80, 0x80, 0x80, 0x00 };   /* 4, пять байт — законно */
        static const unsigned char v5big[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0x7F };  /* больше 2^32 */
        static const unsigned char v7[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01 };
        t_varint((const unsigned char[]){5}, 1, "abcd", 0, "поле длиннее сообщения: отказ до выдачи данных");
        t_varint((const unsigned char[]){0x80}, 1, "", 0, "длина оборвалась на границе сообщения");
        t_varint(v5, sizeof(v5), "abcd", 1, "varint длины из 5 байт: данные отданы");
        t_varint(v5big, sizeof(v5big), "abcd", 0, "varint из 5 байт сверх uint32: отказ");
        t_varint(v7, sizeof(v7), "abcd", 0, "varint из 7 байт: отказ");
    }
    printf(g_fail ? "\ngrpcmatch: ПРОВАЛ\n" : "\nвсе проверки прошли\n");
    return g_fail;
}
