/* Обработчики HTTP/3 без сокетов, TUN и библиотеки QUIC. */
#include "unit.h"
#include "quic.h"
#include "scrypto.h"
#include "wbx509.h"
#include <stdlib.h>
#include <unistd.h>
#include <stdatomic.h>
#include <sys/eventfd.h>
#include <assert.h>

void qc_close(struct qc *q, uint64_t error) {
    (void)q;
    (void)error;
}
int wb_mq_test_frames(const uint8_t *, size_t, size_t, int);
int wb_mq_test_reply(const uint8_t *, size_t, uint16_t);
void wb_mq_test_loop(int, int, atomic_int **, char *, size_t);

/* Сокет постоянно готов к чтению, но таймер QUIC уже истёк. */
static atomic_int *stop;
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
    if (++reads == 4) *stop = 1;
    return 0;
}
int qc_on_timer(struct qc *q) {
    (void)q;
    ticks++;
    *stop = 1;
    return 0;
}
void qc_free(struct qc *q) { (void)q; *stop = 1; }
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
    int ev = eventfd(0, EFD_NONBLOCK), tun = eventfd(0, EFD_NONBLOCK);
    ready_fd = eventfd(1, EFD_NONBLOCK);
    assert(ev >= 0 && tun >= 0 && ready_fd >= 0);
    char why[160];
    wb_mq_test_loop(tun, ev, &stop, why, sizeof why);
    check("таймер QUIC при постоянной готовности сокета", 1, ticks);
    close(ready_fd);
    ready_fd = -1;
    ticks = 0;
    wb_mq_test_loop(tun, ev, &stop, why, sizeof why);
    check("ошибка добавления дескриптора в epoll", 1, !ticks && strstr(why, "epoll"));
    close(tun);
    close(ev);
}
int main(void) {
    loop_test();
    const uint8_t frames[] = {0x21, 0, 1, 3, 0, 0, 0xd8, 1, 3, 0, 0, 0xd9};
    check("GREASE, 103 и 200 по байту", 2, wb_mq_test_frames(frames, sizeof frames, 1, 0));
    check("два ответа вместе", 2, wb_mq_test_frames(frames, sizeof frames, sizeof frames, 0));
    check("FIN одновременно с успешным ответом", -1, wb_mq_test_frames(frames + 7, 5, 5, 1));
    uint8_t huge[2048] = {1, 0x48, 0};
    check("заголовки больше буфера", -1, wb_mq_test_frames(huge, sizeof huge, sizeof huge, 0));
    uint8_t status[] = {1, 7, 0, 0, 0x5f, 10, 0x82, 0x10, 1};
    check("код Хаффмана 200", 2, wb_mq_test_frames(status, sizeof status, sizeof status, 0));
    status[8] = 0;
    check("неверная набивка Хаффмана", -1, wb_mq_test_frames(status, sizeof status, sizeof status, 0));
    uint8_t ip[28] = {[0] = 0x45, [3] = 28, [9] = 1, [12] = 2, 1, 1, 1, [25] = 7, [27] = 1};
    check("ответ с другого адреса", 0, wb_mq_test_reply(ip, sizeof ip, 7));
    ip[12] = 1;
    ip[27] = 0;
    check("ответ на другой запрос", 0, wb_mq_test_reply(ip, sizeof ip, 7));
    ip[27] = 1;
    check("ответ на пробу", 1, wb_mq_test_reply(ip, sizeof ip, 7) > 0);
    return unit_done("warp-masque-frames");
}
