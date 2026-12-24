/* События настоящего рабочего с управляемыми часами и ответами QUIC. */
#define _GNU_SOURCE
#include <stdlib.h>
#include <netdb.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "hy2conn.h"
#include "stack.h"
#include "quic.h"
#include "scrypto.h"

unsigned hy2c_test_busy(void);
uint64_t hy2c_test_sent(void);
uint64_t hy2c_test_seen(void);
#include "unit.h"

static struct qc_ops cb;
static struct qc_cfg opened;
static void *user;
static uint64_t clock_ms, drops, received;
static unsigned closures, ready, opens;
static int ready_rc;
static uint64_t chosen_rate;
static int probe_fin, advance, fail_cc;
static unsigned sends, accepted, runs;
static int64_t next_sid;
static size_t auth_len, tcp_len;
static struct hy2_udp_msg last;
static struct hy2_node node = { .host = "127.0.0.1", .port = 443 };

int getaddrinfo(const char *host, const char *service, const struct addrinfo *hints, struct addrinfo **out) {
    (void)host; (void)service; (void)hints; (void)out;
    return EAI_NONAME;
}
/* Ноль у стека означает переход на системные часы, даже в первую миллисекунду. */
uint64_t stack_now_ns(void) { return clock_ms * 1000000 + 1; }
int stack_loop_watch(int fd) { (void)fd; return 0; }
void stack_sess_ready(void *s, int r) { (void)s; ready_rc = r; ready++; }
void stack_sess_rx(void *s) { (void)s; }
void stack_sess_room(void *s) { (void)s; }
void hy2_watch_seen(int rc) { (void)rc; }
const char *tls_cert_roots(void) { return NULL; }
int qc_open(const struct qc_cfg *cfg, const struct qc_ops *ops, void *u, struct qc **q) {
    opens++;
    opened = *cfg;
    cb = *ops;
    user = u;
    *q = u;
    next_sid = 0;
    return 0;
}
int qc_peer_cert(struct qc *q, uint8_t *out, size_t cap) {
    (void)q; (void)cap; *out = 5; return 1;
}
int sc_hash(enum sc_hash h, const void *d, size_t n, unsigned char *out) {
    (void)h; (void)n; memset(out, *(const uint8_t *)d, 32); return 0;
}
int qc_fd(const struct qc *q) { (void)q; return 1; }
void qc_free(struct qc *q) { (void)q; }
struct qc_tls *qc_tls_new(int insecure, const uint8_t *ca, size_t n, const char *path) {
    (void)insecure; (void)ca; (void)n; (void)path;
    return (struct qc_tls *)&node;
}
void qc_tls_free(struct qc_tls *t) { (void)t; }
void qc_close(struct qc *q, uint64_t err) { (void)q; (void)err; closures++; }
int qc_run(struct qc *q, int ms) {
    (void)q; (void)ms;
    if (++runs > 1) return QC_ECLOSED;
    if (!probe_fin) return QC_ESOCK;
    cb.on_handshake(user);
    if (probe_fin == 2) {
        const uint8_t ok[] = {1,8,0,0,0x5f,9,3,'2','3','3'};
        cb.on_stream_data(user, 0, ok, sizeof ok, 1);
    } else cb.on_stream_data(user, 0, (const uint8_t *)"\1\11", 2, 1);
    return 0;
}
int qc_on_readable(struct qc *q) {
    (void)q;
    clock_ms += advance;
    if (!next_sid) cb.on_handshake(user);
    return 0;
}
int qc_timeout_ms(struct qc *q) { (void)q; return 100; }
uint64_t qc_timeout_ns(struct qc *q) { (void)q; return 100000000ull; }
void qc_flush_credit(struct qc *q) { (void)q; }
int qc_on_timer(struct qc *q) { (void)q; return 0; }
void qc_stats_get(struct qc *q, struct qc_stats *s) { (void)q; memset(s, 0, sizeof *s); s->dg_dropped = drops; s->pkt_recv = received; }
int qc_set_cc(struct qc *q, uint64_t rate) { (void)q; chosen_rate = rate; return fail_cc ? -1 : 0; }
int qc_stream_open(struct qc *q, int64_t *sid) { (void)q; *sid = next_sid; next_sid += 4; return 0; }
int qc_stream_open_uni(struct qc *q, int64_t *sid) { (void)q; *sid = 2; return 0; }
int qc_stream_reset(struct qc *q, int64_t sid, uint64_t e) { (void)q; (void)sid; (void)e; return 0; }
unsigned qc_stream_terminal_flags(const struct qc *q, int64_t sid) { (void)q; (void)sid; return 0; }
size_t qc_stream_buffered(const struct qc *q, int64_t sid) { (void)q; (void)sid; return 0; }
ssize_t qc_stream_send(struct qc *q, int64_t sid, const uint8_t *d, size_t n, int fin) {
    (void)q; (void)d; (void)fin;
    if (!sid) auth_len = n;
    else if (sid == 4 && n > 10) tcp_len = n;
    return (ssize_t)n;
}
void qc_stream_consumed(struct qc *q, int64_t sid, size_t n) { (void)q; (void)sid; (void)n; }
size_t qc_datagram_max(const struct qc *q) { (void)q; return 1200; }
int qc_datagram_send(struct qc *q, const uint8_t *d, size_t n) {
    (void)q;
    if (hy2_udp_parse(d, n, &last)) return QC_EINVAL;
    return ++sends <= accepted ? 0 : QC_EAGAIN;
}

static void worker_start(void) {
    closures = 0;
    hy2c_loop_start(0, 2);
    hy2c_loop_poll(1);
}

static void test_auth(void) {
    const uint8_t bad[] = {1,9,0,0,0x5f,9,4,'2','3','3','x'};
    char why[160];
    hy2_probe(&node, 3, why, sizeof why, NULL);
    check("ошибка epoll завершает пробу без повторов", 1, runs);
    runs = 0;
    probe_fin = 1;
    hy2_probe(&node, 3, why, sizeof why, NULL);
    check("обрыв HEADERS сразу завершает пробу", 1, runs);

    runs = 0;
    probe_fin = 2;
    why[0] = 'x';
    check("успешная проба без места для причины", 0, hy2_probe(&node,3,why,0,NULL));
    check("проба не пишет в буфер нулевой длины", 'x', why[0]);

    node.has_pin = node.extra_n = 1;
    node.insecure = 1;
    worker_start();
    check("без совпадения пароль не отправлен", 0, next_sid);
    check("несовпадение всех отпечатков закрывает QUIC", 1, closures);
    hy2c_loop_stop();
    memset(node.extra_pins[0], 5, 32);
    worker_start();
    check("совпал второй отпечаток, начата авторизация", 4, next_sid);
    hy2c_loop_stop();
    node.has_pin = node.extra_n = node.insecure = 0;

    clock_ms = 100;
    worker_start();
    cb.on_stream_data(user, 0, bad, sizeof bad, 1);
    check("233 с хвостом не разрешает доступ", 1, closures);
    hy2c_loop_stop();
    worker_start();
    cb.on_stream_data(user, 0, bad, 3, 1);
    check("обрыв HEADERS сразу завершает авторизацию", 1, closures);
    hy2c_loop_stop();
    worker_start();
    cb.on_stream_close(user, 0, 7);
    check("сброс потока авторизации замечен сразу", 1, closures);
    hy2c_loop_stop();
    uint8_t large[4096] = {1,0x60,0};
    worker_start();
    cb.on_stream_data(user, 0, large, sizeof large, 0);
    check("исчерпан буфер ответа, ждать дальше незачем", 1, closures);
    hy2c_loop_stop();

    advance = 1;
    worker_start();
    check("смена миллисекунды в обработчике не означает таймаут", 0, closures);
    clock_ms += 10001;
    hy2c_loop_poll(0);
    check("настоящий таймаут авторизации срабатывает", 1, closures);
    hy2c_loop_stop();
    advance = 0;
}

static void test_options(void) {
    node.init_stream = 65536;
    node.max_conn = 524288;
    node.idle_ms = 18000;
    node.keepalive_ms = 2500;
    node.hop_s = 5;
    node.hop_max_s = 8;
    node.hop_n = 1;
    node.hop[0] = 8443;
    node.hop[1] = 8450;
    worker_start();
    check("окно соединения разделено между рабочими", 262144, opened.max_data);
    check("начальное окно потока", 32768, opened.max_stream_data);
    check("простой узла", 18000, opened.idle_ms);
    check("период PING", 2500, opened.keepalive_ms);
    check("диапазон портов", 8450, opened.hop[1]);
    check("нижняя граница интервала", 5000, opened.hop_ms);
    check("верхняя граница интервала", 8000, opened.hop_max_ms);
    check("смена локального порта вместе с удалённым", 1, opened.hop_rebind);
    hy2c_loop_stop();
    node.init_conn = 32768;
    node.max_conn = 20u << 20;
    node.max_stream = 4u << 20;
    worker_start();
    check("начальный кредит соединения", 16384, opened.max_data);
    check("потолок соединения разделён", 10u << 20, opened.max_window);
    check("потолок потока разделён", 2u << 20, opened.max_stream_window);
    const uint8_t ok[] = {1,8,0,0,0x5f,9,3,'2','3','3'};
    cb.on_stream_data(user,0,ok,sizeof ok,1);
    struct hy2_flow f = {.dst={127,0,0,1}, .dport=80};
    hy2c_connect(&f,3);
    cb.on_stream_data(user,f.sid,(const uint8_t *)"\0\0\0",3,0);
    static const uint8_t block[16384];
    for (unsigned i = 0; i < 128; i++) {
        cb.on_stream_data(user,f.sid,block,sizeof block,0);
        const uint8_t *data;
        size_t got;
        if (i < 32) hy2c_read(&f,sizeof block,&data,&got);
    }
    check("медленный клиент после роста окна", 96 * sizeof block, f.pend_n);
    check("расширение окна не обрывает поток", 0, hy2c_aborted(&f));
    hy2c_close(&f);
    hy2c_loop_stop();
    hy2c_set_idle(6);
    char why[160];
    hy2_probe(&node, 3, why, sizeof why, NULL);
    check("у silence приоритет", 6000, opened.idle_ms);
    check("PING не реже трети срока", 2000, opened.keepalive_ms);
    check("окно пробы", 65536, opened.max_stream_data);
    check("проба поддерживает рост до 20 МиБ", 20u << 20, opened.max_window);
    hy2c_set_idle(0);
    node = (struct hy2_node){ .host = "127.0.0.1", .port = 443 };
    worker_start();
    check("без настроек окно соединения фиксировано", 0, opened.max_window);
    check("без настроек окно потока фиксировано", 0, opened.max_stream_window);
    check("умолчание простоя восстановлено", 30000, opened.idle_ms);
    check("окно двух рабочих по умолчанию", 8<<20, opened.max_data);
    hy2c_loop_stop();
}

static void test_cc(void) {
    const uint8_t ok[] = {1,8,0,0,0x5f,9,3,'2','3','3'};
    const uint8_t automatic[] = {1,29,0,0,0x5f,9,3,'2','3','3',
        0x27,7,'h','y','s','t','e','r','i','a','-','c','c','-','r','x',4,'a','u','t','o'};
    node.reno = node.no_pmtud = node.no_gso = 1;
    node.up_bps = 100000;
    worker_start();
    check("запрет проб PMTU и GSO", 1, opened.no_pmtud && opened.no_gso);
    check("Reno до согласования", 1, opened.reno && !opened.bbr && !opened.brutal_bps);
    chosen_rate = UINT64_MAX;
    cb.on_stream_data(user,0,automatic,sizeof automatic,1);
    struct hy2c_status st;
    hy2c_status(&st);
    check("auto оставляет Reno", 1, st.up && !st.brutal && chosen_rate == UINT64_MAX);
    hy2c_loop_stop();
    worker_start();
    cb.on_stream_data(user,0,ok,sizeof ok,1);
    hy2c_status(&st);
    check("согласованный Brutal вместо Reno", 1, st.brutal && chosen_rate == 50000);
    hy2c_loop_stop();
    node.reno = node.no_pmtud = node.no_gso = 0;
    node.up_bps = 0;
    worker_start();
    check("умолчания BBR, PMTU, GSO", 1, opened.bbr && !opened.reno && !opened.no_pmtud && !opened.no_gso);
    hy2c_loop_stop();
}

static void test_fast_open(void) {
    const uint8_t ok[] = {1,8,0,0,0x5f,9,3,'2','3','3'};
    worker_start();
    cb.on_stream_data(user, 0, ok, sizeof ok, 1);
    for (int i = 0; i < 4; i++) {
        struct hy2_flow f = { .dst = {127,0,0,1}, .dport = 80 };
        ready = 0;
        node.fast_open = i != 0;
        hy2c_connect(&f, 3);
        if (!i) {
            check("набивка авторизации от 256 байт", 1, auth_len >= 256+75);
            check("набивка TCP от 64 байт", 1, tcp_len >= 64+16);
        }
        check("готовность до ответа только с fastOpen", i != 0, ready);
        check("отправка до ответа", i ? SEND_OK : SEND_FATAL, hy2c_send(&f, ok, 1));
        if (i == 1) check("FIN до ответа", SEND_OK, hy2c_shutdown_write(&f));
        if (i == 2) cb.on_stream_data(user, f.sid, (const uint8_t *)"\1\0\0", 3, 1);
        if (i == 3) { clock_ms += 3100; hy2c_loop_poll(0); }
        cb.on_stream_data(user, f.sid, (const uint8_t *)"\0", 1, 0);
        cb.on_stream_data(user, f.sid, (const uint8_t *)"\0\0abc", 5, 1);
        check("один исход открытия", 1, ready);
        check("отказ или таймаут после ранней отправки обрывает поток", i >= 2, hy2c_aborted(&f));
        check("в очередь идёт только принятая нагрузка", i < 2 ? 3 : 0, f.pend_n);
        hy2c_close(&f);
    }
    node.fast_open = 0;
    hy2c_loop_stop();
}

static void test_network(void) {
    for (int udp = 0; udp <= 1; udp++) {
        struct hy2_flow f = {.dst={127,0,0,1}, .dport=80, .udp=udp};
        node.no_tcp = !udp;
        node.no_udp = udp;
        worker_start();
        ready = 0;
        hy2c_connect(&f,3);
        check("запрещённый подпиской транспорт сразу отклонён", 1, ready == 1 && ready_rc == HY2E_NETWORK);
        check("нет ожидающего потока", 1, !f.q);
        hy2c_loop_stop();
    }
    node.no_tcp = node.no_udp = 0;
}

static void test_down_log(void) {
    const uint8_t ok[] = {1,8,0,0,0x5f,9,3,'2','3','3'};
    FILE *log = tmpfile();
    int saved = dup(STDERR_FILENO);
    if (!log || saved < 0 || dup2(fileno(log),STDERR_FILENO) < 0) exit(1);
    node.down_bps = 100000;
    int count = 0, first = 0, reno = 0;
    for (int i = 0; i < 3; i++) {
        node.up_bps = i ? 100000 : 0;
        worker_start();
        cb.on_stream_data(user,0,ok,sizeof ok,1);
        hy2c_loop_stop();
        fflush(stderr);
        if (!i) first = (int)ftell(log);
    }
    node.reno = fail_cc = 1;
    worker_start();
    cb.on_stream_data(user,0,ok,sizeof ok,1);
    struct hy2c_status st;
    hy2c_status(&st);
    hy2c_loop_stop();
    node.reno = fail_cc = 0;
    fflush(stderr);
    if (dup2(saved,STDERR_FILENO) < 0) exit(1);
    close(saved);
    rewind(log);
    char line[1024];
    int early = 0;
    while (fgets(line,sizeof line,log)) {
        if (strstr(line,"WARN hysteria2:") && strstr(line,"Brutal") && strstr(line,"Reno stays")) reno++;
        if (!strstr(line,"down")) continue;
        count++;
        if (ftell(log) <= first) early++;
    }
    fclose(log);
    check("при отказе смены на Brutal остаётся Reno", 1, reno == 1 && st.up && !st.brutal);
    check("о down предупреждаем и без up", 1, early);
    check("повторный подъём не повторяет предупреждение о down", 1, count);
    node.up_bps = node.down_bps = 0;
}

static void test_brutal(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    clock_ms = (uint64_t)ts.tv_sec * 1000 + 3000;
    node.up_bps = 1000000; /* 8 Мбит/с */
    worker_start();
    /* :status 233 и hysteria-udp true из ответа quic-go. */
    const uint8_t ok[] = {1,23,0,0,0x5f,9,0x83,0x13,0x2c,0xff,
        0x2f,2,0x9f,0xd2,0x12,0x5b,0x0c,0x35,0xad,0x92,0xbf,0x83,0x4d,0x96,0x97};
    cb.on_stream_data(user, 0, ok, sizeof ok, 1);
    check("свежий пакет после снятия часов сторожем", 1, hy2c_alive());
    clock_ms += 1000;
    hy2c_loop_poll(0); /* После первого замера рабочему достаётся вся полоса. */
    struct hy2_flow tcp = { .dst = {127,0,0,1}, .dport = 80 };
    hy2c_connect(&tcp, 3);
    cb.on_stream_data(user, tcp.sid, (const uint8_t *)"\0\0\0", 3, 0);
    static uint8_t d[125000];
    hy2c_send(&tcp, d, 124999);
    clock_ms += 1000;
    hy2c_loop_poll(0);
    check("доля меньше восьмой не удерживает полосу", 0, hy2c_test_busy());
    hy2c_send(&tcp, d, 125000);
    clock_ms += 1000;
    hy2c_loop_poll(0);
    check("восьмая доля загрузки занимает рабочего", 1, hy2c_test_busy());
    struct hy2_flow f = { .dst = {127,0,0,1}, .dport = 53, .udp = 1 };
    hy2c_connect(&f, 3);
    accepted = 10;
    uint64_t before = hy2c_test_sent();
    hy2c_send(&f, d, 1000);
    check("Brutal учитывает и UDP", 1000, hy2c_test_sent() - before);
    check("целая датаграмма", 1, !last.pkt && last.nfrag == 1 && last.sid == f.usid && last.n == 1000);
    accepted = sends + 1;
    hy2c_send(&f, d, 4000);
    check("после потери фрагмента остаток не уходит", 1, sends == accepted + 1 &&
          last.pkt && last.frag == 1 && last.nfrag == 4);
    check("отвергнутые фрагменты не расходуют долю", 1, hy2c_test_sent() - before == 1000 + last.n);
    hy2c_loop_stop();
    check("ушедший рабочий освобождает долю", 0, hy2c_test_busy());

    worker_start();
    cb.on_stream_data(user, 0, ok, sizeof ok, 1);
    drops = 100;
    clock_ms += 1000;
    hy2c_loop_poll(0);
    check("потери замечены", 100, hy2c_test_seen());
    cb.on_closed(user, QC_CLOSE_PEER, "проверка");
    hy2c_loop_poll(0);
    check("новый QUIC начинает счёт потерь заново", 0, hy2c_test_seen());
    hy2c_loop_stop();

    /* С момента авторизации прошло больше двух PING. Одной готовности
     * сокета, например при пустой датаграмме, для сторожа недостаточно. */
    drops = 0;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t now = (uint64_t)ts.tv_sec * 1000;
    clock_ms = now > 22000 ? now - 22000 : 0;
    received = 1;
    worker_start();
    cb.on_stream_data(user, 0, ok, sizeof ok, 1);
    clock_ms = now + 1000;
    hy2c_loop_poll(1);
    check("без принятого пакета сторож не видит активности", 0, hy2c_alive());
    received++;
    hy2c_loop_poll(1);
    check("принятый QUIC-пакет оживляет соединение", 1, hy2c_alive());
    hy2c_loop_stop();
}

static void test_lazy(void) {
    node.lazy = node.no_udp = 1;
    struct hy2_flow denied = {.udp=1}, a = {0}, b = {0}, c = {0};
    opens = 0;
    hy2c_loop_start(0, 1);
    hy2c_loop_poll(0);
    clock_ms += 60000;
    hy2c_loop_poll(0);
    check("lazy до трафика", 1, !opens && hy2c_loop_wait() == -1 && !hy2c_alive());
    hy2c_connect(&denied, 4);
    check("запрет сети не будит lazy", 1, ready_rc == HY2E_NETWORK && !opens);
    hy2c_connect(&a, 4);
    hy2c_connect(&b, 4);
    check("два потока ждут общего соединения", 1, opens == 1 && a.q && b.q);
    cb.on_closed(user, QC_CLOSE_PEER, "проверка");
    hy2c_loop_poll(0);
    clock_ms += 60000;
    hy2c_loop_poll(0);
    check("lazy после разрыва", 1, opens == 1 && hy2c_loop_wait() == -1);
    hy2c_connect(&c, 4);
    check("новый поток снова поднимает QUIC", 1, opens == 2 && c.q);
    hy2c_close(&c);
    hy2c_loop_stop();
    node.lazy = node.no_udp = 0;
}

int main(void) {
    hy2c_init(&node);
    test_auth();
    test_options();
    test_cc();
    test_fast_open();
    test_network();
    test_down_log();
    test_brutal();
    test_lazy();
    strcpy(node.host,"new.invalid");
    hy2c_init(&node);
    opens = 0;
    worker_start();
    check("новый узел без адреса не использует IP старого", 0, opens);
    hy2c_loop_stop();
    return unit_done("hy2connmatch");
}
