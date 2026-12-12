/* Обработчики HTTP/3 без сокетов, TUN и библиотеки QUIC. */
#include "../src/proto/warp/wbmq.c"
#include <assert.h>

void qc_close(struct qc *q, uint64_t error) {
    (void)q;
    (void)error;
}
static int errors;
static void check(int ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "FAIL MASQUE: %s\n", what);
        errors++;
    }
}
/* Сокет постоянно готов к чтению, но таймер QUIC уже истёк. */
static struct wb_mq worker;
static int ready_fd, ticks, reads;
int qc_open(const struct qc_cfg *cfg, const struct qc_ops *ops, void *u, struct qc **q) {
    (void)cfg; (void)ops;
    *q = u;
    return 0;
}
int qc_fd(const struct qc *q) { (void)q; return ready_fd; }
int qc_timeout_ms(struct qc *q) { (void)q; return 0; }
int qc_on_readable(struct qc *q) {
    (void)q;
    if (++reads == 4) worker.stop = 1;
    return 0;
}
int qc_on_timer(struct qc *q) {
    (void)q;
    ticks++;
    worker.stop = 1;
    return 0;
}
void qc_free(struct qc *q) { (void)q; worker.stop = 1; }
int qc_datagram_send(struct qc *q, const uint8_t *d, size_t n) {
    (void)q; (void)d; (void)n;
    abort();
}
int wb_mq_cert(const unsigned char priv[32], unsigned char *out, size_t cap, size_t *n) {
    (void)priv; (void)out; (void)cap; *n = 0;
    return 0;
}
int sc_p256_public(const unsigned char priv[32], unsigned char pub[65]) {
    (void)priv; memset(pub, 0, 65); return 0;
}
size_t wb_p256_sec1(const unsigned char priv[32], const unsigned char pub[65], unsigned char out[WB_SEC1_P256]) {
    (void)priv; (void)pub; (void)out; return 0;
}
/* Рукопожатие в этом сценарии не начинается. */
int qc_peer_cert(struct qc *q, uint8_t *out, size_t cap) {
    (void)q; (void)out; (void)cap; abort();
}
int wb_cert_spki(const unsigned char *cert, size_t n, const unsigned char **key, size_t *len) {
    (void)cert; (void)n; (void)key; (void)len; abort();
}
int qc_stream_open(struct qc *q, int64_t *sid) { (void)q; (void)sid; abort(); }
int qc_stream_open_uni(struct qc *q, int64_t *sid) { (void)q; (void)sid; abort(); }
ssize_t qc_stream_send(struct qc *q, int64_t sid, const uint8_t *d, size_t n, int fin) {
    (void)q; (void)sid; (void)d; (void)n; (void)fin; abort();
}
static void loop_test(void) {
    worker.ticket = 1;
    worker.ev = eventfd(0, EFD_NONBLOCK);
    worker.tun = eventfd(0, EFD_NONBLOCK);
    ready_fd = eventfd(1, EFD_NONBLOCK);
    assert(worker.ev >= 0 && worker.tun >= 0 && ready_fd >= 0);
    pthread_mutex_init(&worker.mu, NULL);
    mq_thread(&worker);
    check(ticks == 1, "таймер QUIC при постоянной готовности сокета");
    close(ready_fd);
    ready_fd = -1;
    worker.stop = ticks = 0;
    mq_thread(&worker);
    check(!ticks && strstr(worker.why, "epoll"), "ошибка добавления дескриптора в epoll");
    close(worker.tun);
    close(worker.ev);
    pthread_mutex_destroy(&worker.mu);
}
int main(void) {
    loop_test();
    const uint8_t frames[] = {0x21, 0, 1, 3, 0, 0, 0xd8, 1, 3, 0, 0, 0xd9};
    struct mq m = {.state = 1};
    for (size_t i = 0; i < sizeof frames; i++)
        mq_on_stream_data(&m, 0, frames + i, 1, 0);
    check(m.state == 2, "GREASE, 103 и 200 по байту");
    m = (struct mq){.state = 1};
    mq_on_stream_data(&m, 0, frames, sizeof frames, 0);
    check(m.state == 2, "два ответа вместе");
    m = (struct mq){.state = 1};
    mq_on_stream_data(&m, 0, frames + 7, 5, 1);
    check(m.state == -1, "FIN одновременно с успешным ответом");
    m = (struct mq){.state = 1};
    uint8_t huge[2048] = {1, 0x48, 0};
    mq_on_stream_data(&m, 0, huge, sizeof huge, 0);
    check(m.state == -1 && m.why[0], "заголовки больше буфера");
    uint8_t status[] = {0, 0, 0x5f, 10, 0x82, 0x10, 1};
    check(resp_status(status, sizeof status) == 200, "код Хаффмана 200");
    status[6] = 0;
    check(resp_status(status, sizeof status) < 0, "неверная набивка Хаффмана");
    uint8_t ip[28] = {[0] = 0x45, [3] = 28, [9] = 1, [12] = 1, 1, 1, 1, [25] = 7, [27] = 1};
    struct probe pr = {.sent_at = mono_ms(), .id = 7};
    ip[12] = 2;
    probe_ip(&pr, ip, sizeof ip);
    check(!pr.got, "ответ с другого адреса");
    ip[12] = 1;
    pr.got = ip[27] = 0;
    probe_ip(&pr, ip, sizeof ip);
    check(!pr.got, "ответ на другой запрос");
    ip[27] = 1;
    probe_ip(&pr, ip, sizeof ip);
    check(pr.got, "ответ на пробу");
    if (errors) return 1;
    puts("PASS MASQUE: CONNECT, FIN, QPACK, ICMP");
    return 0;
}
