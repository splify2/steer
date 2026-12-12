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
int main(void) {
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
