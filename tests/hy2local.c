/* Настоящие дайлер и рабочий на loopback. Вместо TUN — события одной сессии. */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "hy2conn.h"
#include "hy2dial.h"
#include "stack.h"

static int sock = -1, ready, result, port, udp, grow;

uint64_t stack_now_ns(void) { return 0; }
int stack_loop_watch(int fd) { sock = fd; return 0; }
void stack_sess_ready(void *s, int r) { (void)s; ready++; result = r; }
void stack_sess_rx(void *s) { (void)s; }
void stack_sess_room(void *s) { (void)s; }
void hy2_watch_seen(int rc) { (void)rc; }
const char *tls_cert_roots(void) { return getenv("HY2_LOCAL_CA"); }

static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int pump(void) {
    struct pollfd fd = { .fd = sock, .events = POLLIN };
    int t = hy2c_loop_wait();          /* микросекунды (DC_WAIT_US) */
    if (t > 0) t = (t + 999) / 1000;
    int r = poll(&fd, 1, t < 0 || t > 50 ? 50 : t);
    if (r < 0) return -1;
    hy2c_loop_poll(r);
    return 0;
}

int stack_run_ex(const struct tun_out *o, const struct dialer *d, const struct stack_flow_extensions *e,
                 stack_ready_fn fn, void *arg) {
    (void)o; (void)fn; (void)arg;
    const struct hy2_node *node = d->ctx;
    struct hy2_flow f = {.dst={127,0,0,1}, .dport=(uint16_t)port, .udp=udp};
    struct hy2c_status st;
    uint64_t until = now() + 19000;
    hy2c_loop_start(0,1);
    hy2c_loop_poll(0);
    if (getenv("HY2_LOCAL_LAZY")) {
        if (pump()) return 11;
        hy2c_status(&st);
        if (!node->lazy || sock >= 0 || st.up || hy2c_loop_wait() != -1) return 11;
    }
    if (node->no_tcp || node->no_udp) {
        struct hy2_flow denied = f;
        denied.udp = !udp;
        if (hy2c_connect(&denied,4) || ready != 1 || result != HY2E_NETWORK || denied.q) return 10;
        ready = 0;
    }
    if (hy2c_connect(&f,4)) return 1;
    /* Задаём первый RTT, иначе локальный обмен быстрее разрешения таймера. */
    if (grow) poll(NULL, 0, 50);
    while (!ready && now() < until) if (pump()) return 1;
    hy2c_status(&st);
    if (ready != 1 || result || !st.up || st.udp_ok != !node->no_udp || st.brutal_bps != node->up_bps ||
        (!udp && f.opening != node->fast_open)) {
        fprintf(stderr,"открытие %d, код %d, скорость %llu, %s\n",ready,result,
                (unsigned long long)st.brutal_bps,st.err);
        return 2;
    }
    unsigned char req[3000];
    memset(req,'A',sizeof req);
    if (hy2c_send(&f,req,sizeof req) != SEND_OK) return 3;
    if (e && (udp || !e->can_halfclose(NULL,d->ctx,&f) || e->shutdown_write(NULL,d->ctx,&f) != SEND_OK))
        return 4;
    size_t total = 0, expected = udp ? sizeof req : 131072;
    int ended = 0, paused = 0;
    while (now() < until) {
        const unsigned char *data;
        size_t got;
        if (hy2c_read(&f,8192,&data,&got) < 0) { ended = 1; break; }
        if (!got) { if (pump()) return 5; continue; }
        for (size_t i = 0; i < got; i++) if (data[i] != (udp ? 'A' : 'B')) return 6;
        total += got;
        if (udp) break;
        if (grow && !paused && total >= 49152) {
            /* Без выдачи кредита оба окна должны пропустить больше начальных 16 КиБ. */
            uint64_t end = now() + 250;
            while (now() < end) if (pump()) return 12;
            printf("очередь %zu, ", f.pend_n);
            if (f.pend_n <= 16384 || f.pend_n > 65536) return 12;
            paused = 1;
        }
    }
    int aborted = hy2c_aborted(&f);
    printf("FIN=%d, получено %zu, EOF=%d, обрыв=%d\n",!!e,total,ended,aborted);
    hy2c_close(&f);
    hy2c_loop_stop();
    if (ready != 1 || (!udp && !ended)) return 7;
    if (e && !total) return 8;
    return total == expected && !aborted ? 0 : 9;
}

int main(int argc, char **argv) {
    if (argc != 4) return 1;
    struct hy2_sub_stats st;
    size_t n;
    struct hy2_node *nodes = hy2_load_sub(argv[1], &n, &st);
    if (!nodes || n != 1 || st.skipped || strcmp(nodes->host,"127.0.0.1")) {
        fprintf(stderr,"подписка не разобрана, %s\n",st.reasons[0].reason);
        free(nodes);
        return 1;
    }
    port = atoi(argv[2]);
    grow = !strcmp(argv[3],"grow");
    udp = !strcmp(argv[3],"udp");
    int rc;
    if (!strcmp(argv[3],"deny")) {
        char why[160] = "";
        rc = hy2_probe(nodes,3,why,sizeof why,NULL) == 0;
        puts(why);
    } else rc = hy2_tunnel_run(NULL,nodes,NULL,NULL);
    free(nodes);
    return rc;
}
