/* Клиент замера передачи QUIC (шаг 7 выпуска 1.10): льёт данные в один поток заданное время и
 * печатает, что видит клиент. Пара к tests/qcserver.c; запускает обоих tests/qcbench.sh.
 *
 *     qcbench HOST PORT СЕК [brutal БАЙТ/С | cubic] [insecure]
 *
 * Клиент — та же обёртка src/proto/quic, что войдёт в движок, а не отдельный код замера, поэтому
 * цифры здесь — цифры настоящего пути отправки (пачки, пейсинг, колбэки). Данные — нули: шифруются
 * они так же, как любые.
 *
 * После загрузки ждёт подтверждения доставки: байт K и FIN на том же потоке.
 * Печатает итог «client queued=N sent=... replied=...» и диагностику дренажа.
 *
 *     cc -O2 -w $(make -s print-inc) -Itests -o build/qcbench tests/qcbench.c \
 *        $QUIC_ENGINE_SRC $TLSC_SRC $CRYPTO_SRC <ngtcp2.a> -lpthread   (списки — build/sources.mk)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "quic.h"
#include "qccert.h"

static int g_hs, g_closed, g_reply_k, g_reply_fin, g_reply_bad;
static int64_t g_sid = -1;

/* Таймеры здесь только для стенда, не для клиентов движка. В qcbench.sh
 * watchdog должен пережить 10 с handshake, интервал подачи и 120 с дренажа. */
enum { DRAIN_IDLE_MS = 20000, DRAIN_MAX_MS = 120000 };

static uint64_t ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void on_hs(void *u) { (void)u; g_hs = 1; }
static void on_stream(void *u, int64_t sid, const uint8_t *d, size_t n, int fin) {
    (void)u;
    if (sid != g_sid) return;
    if (n) {
        if (n != 1 || g_reply_k || d[0] != 'K') g_reply_bad = 1;
        else g_reply_k = 1;
    }
    if (fin) g_reply_fin = 1;
}
static void on_closed(void *u, int reason, const char *why) {
    (void)u;
    fprintf(stderr, "qcbench: закрыто (%d, %s)\n", reason, why ? why : "");
    g_closed = 1;
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "qcbench HOST PORT СЕК [brutal БАЙТ/С | cubic] [insecure]\n"); return 2; }
    struct qc_cfg cfg = {
        .host = argv[1], .port = (uint16_t)atoi(argv[2]), .alpn = "qcecho", .sni = "localhost",
        .ca_pem = (const uint8_t *)qc_cert_pem, .ca_pem_n = sizeof qc_cert_pem - 1,
        .max_data = 64u << 20, .max_stream_data = 32u << 20, .send_buf = 8u << 20,
        .idle_ms = 60000, .handshake_ms = 10000,
    };
    unsigned secs = (unsigned)atoi(argv[3]);
    if (argc > 5 && !strcmp(argv[4], "brutal")) cfg.brutal_bps = strtoull(argv[5], NULL, 10);
    struct qc_ops ops = { .on_handshake = on_hs, .on_stream_data = on_stream, .on_closed = on_closed };
    struct qc *q;
    if (qc_open(&cfg, &ops, NULL, &q) != 0) { fprintf(stderr, "qcbench: не открылось\n"); return 1; }
    uint64_t end_hs = ms_now() + 10000;
    while (!g_hs && !g_closed && ms_now() < end_hs) qc_run(q, 5);
    if (!g_hs || g_closed || qc_stream_open(q, &g_sid) != 0) {
        fprintf(stderr, "qcbench: нет рабочего потока после рукопожатия\n");
        qc_free(q);
        return 1;
    }
    static uint8_t chunk[64 * 1024];
    uint64_t t0 = ms_now(), end = t0 + secs * 1000ull, total = 0;
    ssize_t w = 0;
    while (ms_now() < end && !g_closed) {
        while ((w = qc_stream_send(q, g_sid, chunk, sizeof chunk, 0)) > 0) {
            total += (uint64_t)w;
            if ((size_t)w < sizeof chunk) break;
        }
        if (w < 0) break;
        qc_run(q, 1);
    }
    /* SECS задаёт время подачи, не время доставки. В очереди может остаться
     * до 8 МиБ; на медленном CUBIC они не обязаны уйти за 20 секунд.
     * Пока сервер отвечает (при загрузке это в основном ACK), даём очереди
     * уйти. Отдельно ограничиваем простой и общее время, не меняя API QUIC. */
    uint64_t drain_start = ms_now(), progress = drain_start;
    struct qc_stats st;
    qc_stats_get(q, &st);
    uint64_t initial_rx = st.pkt_recv, last_rx = initial_rx;
    ssize_t fin_rc = w < 0 ? w : qc_stream_send(q, g_sid, NULL, 0, 1);
    const char *why = "FIN не поставлен в очередь";
    if (!fin_rc) {
        for (;;) {
            uint64_t now = ms_now();
            qc_stats_get(q, &st);
            if (st.pkt_recv > last_rx) {
                last_rx = st.pkt_recv;
                progress = now;
            }
            if (g_reply_fin || g_reply_bad) {
                why = g_reply_fin && g_reply_k && !g_reply_bad ? "ответ и FIN" : "неверный ответ";
                break;
            }
            if (g_closed) { why = "соединение закрылось до ответа"; break; }
            if (now - drain_start >= DRAIN_MAX_MS) { why = "общий срок дренажа"; break; }
            if (now - progress >= DRAIN_IDLE_MS) { why = "нет пакетов от сервера"; break; }
            qc_run(q, 5);
        }
    }
    int replied = !fin_rc && g_reply_k && g_reply_fin && !g_reply_bad;
    qc_stats_get(q, &st);
    fprintf(stderr, "qcbench: drain_ms=%llu rx_packets_drain=%llu in_flight_end=%llu "
                    "fin_rc=%zd reply_k=%d reply_fin=%d: %s\n",
            (unsigned long long)(ms_now() - drain_start), (unsigned long long)(last_rx - initial_rx),
            (unsigned long long)st.in_flight, fin_rc,
            g_reply_k, g_reply_fin, why);
    printf("client queued=%llu sent=%llu lost=%llu pkts=%llu cwnd=%llu rtt_us=%llu brutal=%d replied=%d\n",
           (unsigned long long)total, (unsigned long long)st.bytes_sent, (unsigned long long)st.pkt_lost,
           (unsigned long long)st.pkt_sent, (unsigned long long)st.cwnd, (unsigned long long)st.rtt_us,
           st.brutal, replied);
    qc_close(q, 0);
    qc_free(q);
    return replied ? 0 : 1;
}
