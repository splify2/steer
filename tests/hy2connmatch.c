/* События настоящего рабочего с управляемыми часами и ответами QUIC. */
#include "../src/proto/hysteria2/hy2conn.c"
#include "unit.h"

static uint64_t clock_ms;
static unsigned sends, accepted, runs;
static int64_t next_sid;
static struct hy2_udp_msg last;
static struct hy2_node node = { .host = "127.0.0.1", .port = 443 };

uint64_t stack_now_ns(void) { return clock_ms * 1000000; }
int stack_loop_watch(int fd) { (void)fd; return 0; }
void stack_sess_ready(void *s, int r) { (void)s; (void)r; }
void stack_sess_rx(void *s) { (void)s; }
void stack_sess_room(void *s) { (void)s; }
void hy2_watch_seen(int rc) { (void)rc; }
const char *tls_cert_roots(void) { return NULL; }
int qc_open(const struct qc_cfg *cfg, const struct qc_ops *ops, void *u, struct qc **q) {
    (void)cfg; (void)ops; *q = u; return 0;
}
int qc_fd(const struct qc *q) { (void)q; return 1; }
void qc_free(struct qc *q) { (void)q; }
void qc_tls_free(struct qc_tls *t) { (void)t; }
void qc_close(struct qc *q, uint64_t err) { (void)q; (void)err; }
int qc_run(struct qc *q, int ms) { (void)q; (void)ms; return ++runs == 1 ? QC_ESOCK : QC_ECLOSED; }
int qc_on_readable(struct qc *q) {
    struct hq *h = (struct hq *)q;
    if (h->state == S_HS) { clock_ms++; on_handshake(h); }
    return 0;
}
int qc_on_timer(struct qc *q) { (void)q; return 0; }
void qc_stats_get(struct qc *q, struct qc_stats *s) { (void)q; memset(s, 0, sizeof *s); }
int qc_set_cc(struct qc *q, uint64_t rate) { (void)q; (void)rate; return 0; }
int qc_stream_open(struct qc *q, int64_t *sid) { (void)q; *sid = next_sid; next_sid += 4; return 0; }
int qc_stream_open_uni(struct qc *q, int64_t *sid) { (void)q; *sid = 2; return 0; }
int qc_stream_reset(struct qc *q, int64_t sid, uint64_t e) { (void)q; (void)sid; (void)e; return 0; }
unsigned qc_stream_terminal_flags(const struct qc *q, int64_t sid) { (void)q; (void)sid; return 0; }
size_t qc_stream_buffered(const struct qc *q, int64_t sid) { (void)q; (void)sid; return 0; }
ssize_t qc_stream_send(struct qc *q, int64_t sid, const uint8_t *d, size_t n, int fin) {
    (void)q; (void)sid; (void)d; (void)fin; return (ssize_t)n;
}
void qc_stream_consumed(struct qc *q, int64_t sid, size_t n) { (void)q; (void)sid; (void)n; }
size_t qc_datagram_max(const struct qc *q) { (void)q; return 1200; }
int qc_datagram_send(struct qc *q, const uint8_t *d, size_t n) {
    (void)q;
    if (hy2_udp_parse(d, n, &last)) return QC_EINVAL;
    return ++sends <= accepted ? 0 : QC_EAGAIN;
}

static void test_auth(void) {
    const uint8_t bad[] = {1,9,0,0,0x5f,9,4,'2','3','3','x'};
    struct hy2_auth_resp resp;
    char why[160];
    check("233 с хвостом не разрешает доступ", -1, auth_check(bad, sizeof bad, &resp, why, sizeof why));
    struct probe p = { .stage = 1 };
    p_data(&p, 0, bad, 3, 1);
    check("обрыв HEADERS сразу завершает пробу", -1, p.stage);
    struct hq h = { .state = S_AUTH };
    on_stream_data(&h, 0, bad, 3, 1);
    check("обрыв HEADERS сразу завершает авторизацию", 1, h.dead);
    h = (struct hq){ .state = S_AUTH };
    on_stream_close(&h, 0, 7);
    check("сброс потока авторизации замечен сразу", 1, h.dead);
    uint8_t large[4096] = {1,0x60,0};
    h = (struct hq){ .state = S_AUTH };
    on_stream_data(&h, 0, large, sizeof large, 0);
    check("исчерпан буфер ответа, ждать дальше незачем", 1, h.dead);
    hy2_probe(&node, 3, why, sizeof why, NULL);
    check("ошибка epoll завершает пробу без повторов", 1, runs);

    H = &h;
    h = (struct hq){ .state = S_HS, .qc = (struct qc *)&h };
    clock_ms = 100;
    hy2c_loop_poll(1);
    check("смена миллисекунды в обработчике не означает таймаут", 1,
          h.state == S_AUTH && !h.dead);
    clock_ms += AUTH_S * 1000 + 1;
    hy2c_loop_poll(0);
    check("настоящий таймаут авторизации срабатывает", 1, h.dead);
    h.st.up = 1;
    h.rx_at_ms = mono_ms() + 100;
    g_hq.v = &H;
    g_hq.n = 1;
    check("свежий пакет после снятия часов сторожем", 1, hy2c_alive());
    g_hq.n = 0;
    g_hq.v = NULL;
    h.dg_seen = 100;
    teardown(&h, "проверка");
    check("новый QUIC начинает счёт потерь заново", 0, h.dg_seen);
    H = NULL;
}

static void test_brutal(void) {
    struct hq *h = H = calloc(1, sizeof *h);
    if (!h) exit(1);
    h->qc = (struct qc *)h;
    h->state = S_UP;
    h->nworkers = 2;
    h->cur_bps = h->cap_bps = 1000000; /* 8 Мбит/с */
    h->tx_bytes = 124999;
    clock_ms = 1000;
    hy2c_loop_poll(0);
    check("доля меньше восьмой не удерживает полосу", 0, h->busy);
    h->tx_bytes += 125000;
    clock_ms += 1000;
    hy2c_loop_poll(0);
    check("восьмая доля загрузки занимает рабочего", 1, h->busy);
    struct hy2_udpx ux = { .addr = "127.0.0.1:53" };
    struct hy2_flow f = { .q = h, .ux = &ux, .state = FL_OPEN, .udp = 1, .usid = 7 };
    uint8_t d[4000] = {0};
    accepted = 10;
    uint64_t before = h->tx_bytes;
    hy2c_send(&f, d, 1000);
    check("Brutal учитывает и UDP", 1000, h->tx_bytes - before);
    check("целая датаграмма", 1, !last.pkt && last.nfrag == 1 && last.sid == 7 && last.n == 1000);
    accepted = sends + 1;
    hy2c_send(&f, d, sizeof d);
    check("после потери фрагмента остаток не уходит", 1, sends == accepted + 1 &&
          last.pkt && last.frag == 1 && last.nfrag == 4);
    check("отвергнутые фрагменты не расходуют долю", 1, h->tx_bytes - before == 1000 + last.n);
    hy2c_loop_stop();
    check("ушедший рабочий освобождает долю", 0, g_nbusy);
}

int main(void) {
    g_node = &node;
    test_auth();
    test_brutal();
    return unit_done("hy2connmatch");
}
