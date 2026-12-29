/* Разбор пакетов туннеля VLESS без сети: handle_packet и его соседи на подменённом клиенте.
 *
 * ЗАЧЕМ ОТДЕЛЬНЫМ СТЕНДОМ. Стенды tests/run-tunnel*.sh гоняют туннель целиком, но до
 * некоторых дорожек не достают: закрытое окно HTTP/2 (SEND_AGAIN) бывает только у grpc и
 * xhttp, а у поддельного сервера стенда транспорт голый tcp; отказ создания установщиков
 * нельзя вызвать по заказу; номер адреса устройства зависит от записи в реестре. Здесь все
 * эти случаи задаются руками, а смотрится то, что видно снаружи: пакеты, ушедшие в
 * устройство, и то, осталось ли соединение живым.
 *
 * КАК. Стенд включает стек туннеля src/tunnel/stack.c целиком (всё нужное в нём статическое),
 * берёт настоящий дайлер VLESS (src/proto/vless/vldial.c: заголовок, Vision, разбор ответа) и
 * подменяет под ним соединение с узлом: vless_connect и transport_* отвечают так, как велит
 * проверка. До шага 2 выпуска 1.10 стек и VLESS были одним файлом (tunnel.c), и подменялся
 * клиент VLESS — граница подмены осталась той же, изменились только имена. Устройство —
 * сокетная пара: что туннель пишет в «TUN», стенд читает с другого конца и разбирает тем же
 * ip_parse. Дескриптор «сессии» — канал с непрочитанным байтом: poll на нём всегда видит
 * готовность к чтению, а читает из него только подменённый транспорт, то есть никто.
 *
 * ОТКАЗ СОЗДАНИЯ ПОТОКОВ (I-322). Прежде его давал сам glibc: таблица соединений жила в
 * __thread, около 14 МБ на поток, glibc кладёт статический TLS в стек потока, и установщик со
 * стеком 128 КБ не создавался. Теперь таблица в куче (см. «таблицы потока» в stack.c), TLS
 * маленький, и отказ стенд делает сам: пока велено (g_refuse_threads), подменённый
 * pthread_attr_setstacksize просит невозможный стек, и pthread_create отказывает — на любой
 * libc, а не только там, где TLS случайно не влез.
 *
 * Сетей, прав и криптобиблиотеки не нужно: типов библиотеки в заголовках нет (они видят только
 * src/lib/scrypto.h), поэтому и заглушки заголовков не нужны, а всё, что требует TLS, подменено.
 * Поэтому стенд живёт в `make test`.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <signal.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/uio.h>

/* ---- стек установщиков --------------------------------------------------------- */

static int g_refuse_threads;

int pthread_attr_setstacksize(pthread_attr_t *a, size_t s) {
    static int (*real)(pthread_attr_t *, size_t);
    if (!real) real = (int (*)(pthread_attr_t *, size_t))dlsym(RTLD_NEXT,
                                                               "pthread_attr_setstacksize");
    /* 2^62 байт — больше любого адресного пространства: отображение под стек не выделится, и
     * pthread_create вернёт отказ, не создав потока. */
    if (g_refuse_threads) s = (size_t)1 << 62;
    return real(a, s);
}

/* ---- счёт poll ------------------------------------------------------------------ */

/* Проход чтения у узла (drain_conn_reads) не спрашивает poll перед каждым чтением: чтение дайлера
 * не ждёт само. Стенд считает вызовы poll, чтобы это было видно: вызов за каждое чтение — это
 * ~2 % цикла и 36-116 системных вызовов на МБ (замер профилировщика). */
static int g_poll_calls;

int poll(struct pollfd *fds, nfds_t n, int timeout) {
    static int (*real)(struct pollfd *, nfds_t, int);
    g_poll_calls++;
    if (!real) real = (int (*)(struct pollfd *, nfds_t, int))dlsym(RTLD_NEXT, "poll");
    return real(fds, n, timeout);
}

/* ---- счёт writev ---------------------------------------------------------------------- */

/* Запись клиенту (sock_flush) — одним writev по кольцу недописанного за проход. Стенд считает вызовы:
 * запись на каждое чтение у узла стоила бы системного вызова и отправки TCP на каждые 16 КБ. */
static int g_writev_calls;
/* Reproduce a slow but progressing client without sleeping past wall deadlines.
 * One real write of at most cap bytes, then EAGAIN until the next test tick. */
static int g_writev_test_fd = -1, g_writev_test_cap, g_writev_test_block;

ssize_t writev(int fd, const struct iovec *iov, int n) {
    static ssize_t (*real)(int, const struct iovec *, int);
    g_writev_calls++;
    if (!real) real = (ssize_t (*)(int, const struct iovec *, int))dlsym(RTLD_NEXT, "writev");
    if (fd == g_writev_test_fd) {
        struct iovec limited[2];
        size_t remaining = (size_t)g_writev_test_cap;
        int count = 0, i;
        if (g_writev_test_block) { errno = EAGAIN; return -1; }
        for (i = 0; i < n && i < 2 && remaining; i++) {
            limited[count] = iov[i];
            if (limited[count].iov_len > remaining) limited[count].iov_len = remaining;
            remaining -= limited[count++].iov_len;
        }
        g_writev_test_block = 1;
        return real(fd, limited, count);
    }
    return real(fd, iov, n);
}

/* ---- сон установщика ----------------------------------------------------------- */

/* connq_release ждёт доклада установщиков сном по 10 мс до 15 с. Проверке I-193 нужен не
 * срок, а то, что решается после ПОСЛЕДНЕГО сна: сны не спят, а на заданном по счёту
 * «докладывает» заявка g_sleep_c. Вне проверки — настоящий сон. */
static int g_sleep_hook;
static int g_sleep_n;
static int g_sleep_report_at;
static int *g_sleep_c;             /* поле done заявки, которая «доложит» */

int nanosleep(const struct timespec *req, struct timespec *rem) {
    static int (*real)(const struct timespec *, struct timespec *);
    if (g_sleep_hook) {
        if (++g_sleep_n == g_sleep_report_at && g_sleep_c)
            __atomic_store_n(g_sleep_c, 1, __ATOMIC_RELEASE);
        return 0;
    }
    if (!real) real = (int (*)(const struct timespec *, struct timespec *))dlsym(RTLD_NEXT,
                                                                           "nanosleep");
    return real(req, rem);
}

/* ---- подменённое окружение движка ---------------------------------------------- */

static char g_cmd[16][256];
static int  g_cmd_n;

int run_quiet(const char *const argv[]) {
    char joined[256];
    size_t jn = 0;
    for (int i = 0; argv[i] && jn < sizeof(joined) - 2; i++)
        jn += (size_t)snprintf(joined + jn, sizeof(joined) - jn, i ? " %s" : "%s", argv[i]);
    if (g_cmd_n < 16) snprintf(g_cmd[g_cmd_n++], sizeof(g_cmd[0]), "%s", joined);
    return 0;
}

#include "../src/model/spec.h"
/* Заглушки bind_device здесь больше нет: с 1.10 (шаг 3) стек маршрут не привязывает — это работа
 * демона по up с именем устройства (src/daemon/supd.c, route_up), и стек без failover.c
 * компонуется сам. Вернись вызов в stack.c — стенд не соберётся, и это нарочно. */

#include "jsonw.h"
static int clock_test_lock(pthread_mutex_t *);
#define pthread_mutex_lock clock_test_lock
#include <sys/wait.h>
#include <sys/epoll.h>
static int worker_test_wait(int ep, struct epoll_event *ev, int n, int ms);
#define epoll_wait worker_test_wait
#include "../src/tunnel/stack.c"
#undef epoll_wait
#undef pthread_mutex_lock
#include "vldial.h"
#include "vless_proto.h"
#include "client.h"
/* Fault injection only in the calling thread, only for pool.c. */
static _Thread_local int pool_fail_at;
static int pool_oom(void) { return pool_fail_at > 0 && --pool_fail_at == 0; }
static void *pool_test_malloc(size_t n) { return pool_oom() ? NULL : malloc(n); }
static void *pool_test_calloc(size_t n, size_t s) { return pool_oom() ? NULL : calloc(n, s); }
static int pool_test_unlock(pthread_mutex_t *mu);
#define malloc pool_test_malloc
#define calloc pool_test_calloc
#define pthread_mutex_unlock pool_test_unlock
#include "../src/tunnel/pool.c"
#undef malloc
#undef calloc
#undef pthread_mutex_unlock

/* Let a real competing publisher run at the first unlock that exposes the
 * death of the last slot. Only the watcher in this one fixture arms the hook. */
static _Thread_local int publish_on_slot_death;
static void *publish_snapshot(void *unused) { (void)unused; pl_publish(); return NULL; }
static int pool_test_unlock(pthread_mutex_t *mu) {
    int publish = publish_on_slot_death && mu == &g_pl.mu && !g_pl.slot[0].up;
    int rc = pthread_mutex_unlock(mu);
    if (publish) {
        pthread_t th;
        publish_on_slot_death = 0;
        if (pthread_create(&th, NULL, publish_snapshot, NULL) || pthread_join(th, NULL)) abort();
    }
    return rc;
}

/* ---- подменённое соединение с узлом -------------------------------------------- */

static int g_sess_pipe[2] = { -1, -1 };
static int g_send_rc;                 /* что вернёт transport_write: 0 или H2_EWINDOW */
static int g_send_pass;               /* столько первых записей принять, прежде чем отказывать окном */
static int g_send_again_n;            /* столько раз подряд вернуть H2_EWINDOW, потом 0 */
static int g_send_calls;              /* сколько раз вызван transport_write */
static size_t g_send_last_n;          /* длина последнего transport_write */
static size_t g_send_max_n;           /* самая длинная запись с последнего обнуления стендом */
/* Место у узла (transport_room): -1 — без предела. g_room_on_read, если не -2, станет местом при
 * следующем чтении, как его сделал бы прочитанный у узла WINDOW_UPDATE. */
static long g_room = -1;
static long g_room_on_read = -2;
static int g_recv_calls;
static int g_recv_rc;                 /* что вернёт transport_read_zc: 0 или -1 (конец потока) */
static unsigned char g_recv_buf[TUNNEL_BUF];
static size_t g_recv_n;               /* сколько отдать при g_recv_rc == 0 (разово) */
/* Поток-образец для проверки склейки записей клиенту: g_recv_rep раз подряд по g_recv_rep_n байт,
 * байт номер i потока равен (i * 7 + i / 251), чтобы сдвиг или порча на краю кольца были видны. */
static int g_recv_rep;
static size_t g_recv_rep_n;
static int g_recv_empty;              /* сколько первых чтений вернут 0 байт при коде 0 — как съеденный служебный кадр */
static size_t g_stream_pos;
static unsigned char stream_byte(size_t i) { return (unsigned char)(i * 7 + i / 251); }

int vless_connect(const struct vless_node *node, struct transport *conn, int timeout_s) {
    (void)node; (void)timeout_s;
    memset(conn, 0, sizeof(*conn));
    conn->link.fd = g_sess_pipe[0];
    conn->link.plain = 1;
    return 0;
}
/* Что ушло узлу, подряд — ради стенда переупорядочивания: байты обязаны уйти в порядке потока. */
static unsigned char g_sent[1 << 18];
static size_t g_sent_n;
int transport_write(struct transport *c, const unsigned char *d, size_t n) {
    (void)c;
    g_send_calls++;
    g_send_last_n = n;
    if (n > g_send_max_n) g_send_max_n = n;
    if (g_send_pass > 0) g_send_pass--;
    else if (g_send_again_n > 0) { g_send_again_n--; return H2_EWINDOW; }
    if (g_send_rc == 0 && g_sent_n + n <= sizeof(g_sent)) { memcpy(g_sent + g_sent_n, d, n); g_sent_n += n; }
    return g_send_rc;
}
int transport_read_zc(struct transport *c, unsigned char *buf, size_t cap,
                      const unsigned char **data, size_t *got) {
    (void)c; (void)buf; (void)cap;
    g_recv_calls++;
    if (g_room_on_read != -2) {
        g_room = g_room_on_read;
        g_room_on_read = -2;
        if (g_room > 0) g_send_again_n = 0;
    }
    *got = 0;
    if (g_recv_rc) return g_recv_rc;
    if (g_recv_empty > 0) { g_recv_empty--; *data = g_recv_buf; return 0; }
    if (!g_recv_n && g_recv_rep > 0) {
        for (size_t i = 0; i < g_recv_rep_n; i++) g_recv_buf[i] = stream_byte(g_stream_pos + i);
        g_stream_pos += g_recv_rep_n;
        g_recv_n = g_recv_rep_n;
        g_recv_rep--;
    }
    *data = g_recv_buf;
    *got = g_recv_n;
    g_recv_n = 0;
    return 0;
}
int transport_has_data(const struct transport *c) { (void)c; return 0; }
/* Вторая связь транспорта (transport_aux_fd): дескриптор, который назовёт стенд, и что случится при
 * сливе — место у узла вырастет (g_room_on_aux, как от ответа на кусок) и вернётся g_aux_rc. */
static int g_aux_fd = -1;
static int g_aux_drains;
static int g_aux_rc;
static long g_room_on_aux = -2;
int transport_aux_fd(const struct transport *c) { (void)c; return g_aux_fd; }
int transport_aux_drain(struct transport *c) {
    (void)c;
    char b[64];
    ssize_t r = g_aux_fd >= 0 ? read(g_aux_fd, b, sizeof(b)) : 0;
    (void)r;
    g_aux_drains++;
    if (g_room_on_aux != -2) { g_room = g_room_on_aux; g_room_on_aux = -2; }
    return g_aux_rc;
}
/* Очередь второй связи (живая запись): сколько байт в ней ждёт отправки. */
static size_t g_aux_pending;
size_t transport_aux_pending(const struct transport *c) { (void)c; return g_aux_pending; }
long transport_room(struct transport *c) { (void)c; return g_room; }
/* Живая запись (I-534): у подмены сокета нет — держать нечего. */
void transport_live(struct transport *c) { (void)c; }
/* Очередь связи (живая запись): сколько стенд велит считать неотправленным узлу (F9, t_node_backlog). */
static size_t g_out_pending;
size_t transport_out_pending(const struct transport *c) { (void)c; return g_out_pending; }
int transport_out_flush(struct transport *c) { (void)c; return 0; }
int transport_read_end(const struct transport *c, int result) { (void)c; return result == TR_ECLOSED ? STACK_FLOW_END_EOF : STACK_FLOW_END_ERROR; }
int transport_can_halfclose(const struct transport *c) { (void)c; return 1; }
int transport_shutdown_write(struct transport *c) { (void)c; return SEND_OK; }
/* Принимает ли транспорт запись любой длины (xhttp packet-up). */
static int g_big_write;
int transport_big_write(const struct transport *c) { (void)c; return g_big_write; }
void transport_close(struct transport *c) { c->link.fd = -1; }   /* канал общий — не закрываем */
void transport_moved(struct transport *c) { (void)c; }
void transport_direct(struct transport *c) { c->link.rx_direct = 1; }
int transport_can_direct_tx(const struct transport *c) { (void)c; return 0; }
void transport_direct_tx(struct transport *c) { c->link.tx_direct = 1; }
const char *vless_strerror(int rc) { (void)rc; return "подмена"; }
int vless_probe(const struct vless_node *node, int timeout_s, char *why, size_t why_n) {
    (void)node; (void)timeout_s; (void)why; (void)why_n; return -1;
}
int vless_probe_timed(const struct vless_node *node, int timeout_s, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms) {
    (void)node; (void)timeout_s; (void)why; (void)why_n; (void)handshake_ms; (void)ttfb_ms;
    return -1;
}

/* ---- устройство и пакеты клиента ----------------------------------------------- */

static struct tun_dev g_tun;
static int g_dev_peer = -1;           /* второй конец «TUN»: сюда приходит написанное туннелем */
static struct vless_node g_node;
/* Дайлер стека: настоящий VLESS к узлу стенда. ctx подменяется на время проверки негодного
 * узла (syn_bad) — так же, как прежде туда уходил другой узел аргументом handle_packet. */
static struct dialer g_dial = { .ops = &vless_dialer, .ctx = &g_node };

#define CLI_IP  0x0164330au           /* 10.51.100.1 в сетевом порядке — как читает ip_parse */
#define SRV_IP  0x0771cbcbu
#define CLI_PORT 40000
#define SRV_PORT 443

static int g_fail;
static void check(int ok, const char *what) {
    printf("%-72s %s\n", what, ok ? "ok" : "ПРОВАЛ");
    if (!ok) g_fail = 1;
}

/* ---- сторона клиента: сокет (R-152) ---------------------------------------------------------- */

/* TCP клиентов завершает ядро: соединение приходит в модуль принятым сокетом (kaccept → conn_accept),
 * назначение — у ядра (SO_ORIGINAL_DST). Стенд задаёт его сам: сторона клиента — пара сокетов, один конец
 * принимает conn_accept, второй — «клиент», у которого стенд пишет и читает. AF_UNIX — для данных (буфер
 * ядра известен и велик), TCP на петле — когда важно различие RST и FIN (conn_reset закрывает с SO_LINGER 0:
 * по AF_UNIX клиент этого не увидит). Готовность по фронту epoll (CRD) стенд ставит сам, как событие. */
#define TEST_SLOTS 320                /* потолок слотов стенда: полная таблица достижима за мгновение */
static int g_cfd[TEST_SLOTS];          /* клиентский конец сокета соединения по номеру слота; -1 — нет */

/* Доставка по петле TCP не синхронна: сегмент (данные, FIN, RST), отправленный одним концом, ядро
 * передаёт другому из softirq, и на ядрах, где он уходит в ksoftirqd (WSL2 6.18 — так), другой конец
 * видит его только после того, как поток отдал процессор. Прежде стенд читал сразу и принимал
 * «ещё не дошло» за «не послано»: 13 провалов RST/FIN и «данные не ушли» были не ошибкой стека, а
 * гонкой стенда. Поэтому наблюдения через TCP ждут события (ppoll — не poll: poll стенд считает за
 * стеком) до срока: NET_END_MS — исхода (FIN/RST), NET_LAG_MS — следующей порции данных. У AF_UNIX
 * доставка синхронна, ожидание не нужно. */
#define NET_END_MS 2000
#define NET_LAG_MS 50

static int sock_is_inet(int fd) {
    int dom = 0;
    socklen_t l = sizeof dom;
    return getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &l) == 0 && (dom == AF_INET || dom == AF_INET6);
}

/* Дождаться события ev на fd не дольше ms. 1 — событие есть. */
static int net_wait(int fd, short ev, int ms) {
    struct pollfd p = { .fd = fd, .events = ev };
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    return ppoll(&p, 1, &ts, NULL) > 0;
}

/* Дождаться, пока в сокете fd (сторона стека) станет не меньше n непрочитанных байт, — записанное
 * клиентом дошло. */
static void net_wait_pending(int fd, size_t n) {
    if (!sock_is_inet(fd)) return;
    for (int i = 0; i < NET_END_MS; i++) {
        int q = 0;
        if (ioctl(fd, FIONREAD, &q) == 0 && (size_t)q >= n) return;
        struct timespec ts = { 0, 1000000L };
        struct pollfd p = { .fd = fd, .events = POLLIN };
        ppoll(&p, 0, &ts, NULL);
    }
}

static int cli_pair_unix(int sv[2]) {
    return socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv);
}

static int cli_pair_tcp(int sv[2]) {
    int l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    if (l < 0) return -1;
    if (bind(l, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(l, 1) != 0 ||
        getsockname(l, (struct sockaddr *)&sa, &sl) != 0) { close(l); return -1; }
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (c < 0 || connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) { close(l); if (c >= 0) close(c); return -1; }
    int a = accept(l, NULL, NULL);
    close(l);
    if (a < 0) { close(c); return -1; }
    fcntl(a, F_SETFL, fcntl(a, F_GETFL) | O_NONBLOCK);
    fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK);
    sv[0] = a; sv[1] = c;
    return 0;
}

/* Принять srv как соединение клиента CLI_IP:sport -> dst:443; cli — клиентский конец. NULL — соединения нет
 * (conn_accept закрыл srv сам); клиентский конец тогда закрывается здесь. */
static struct conn *sock_conn_fd(int srv, int cli, uint16_t sport, uint32_t dst) {
    struct flow_key k;
    memset(&k, 0, sizeof(k));
    k.src = CLI_IP; k.dst = dst; k.sport = sport; k.dport = SRV_PORT; k.proto = 6;
    struct conn *c = conn_accept(srv, &k, &g_tun);
    if (!c) { close(cli); return NULL; }
    size_t i = (size_t)(c - g_conns);
    if (g_cfd[i] >= 0) close(g_cfd[i]);
    g_cfd[i] = cli;
    return c;
}

static struct conn *sock_conn(uint16_t sport, uint32_t dst) {
    int sv[2];
    return cli_pair_unix(sv) == 0 ? sock_conn_fd(sv[0], sv[1], sport, dst) : NULL;
}

static struct conn *sock_conn_tcp(uint16_t sport, uint32_t dst) {
    int sv[2];
    return cli_pair_tcp(sv) == 0 ? sock_conn_fd(sv[0], sv[1], sport, dst) : NULL;
}

static int cli_fd(const struct conn *c) { return g_cfd[c - g_conns]; }

/* Клиент пишет в сокет; ядро сообщило бы о данных событием epoll — стенд ставит готовность (CRD) сам. */
static void cli_put(struct conn *c, const void *d, size_t n) {
    int fd = cli_fd(c);
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, (const char *)d + off, n - off);
        if (w > 0) off += (size_t)w;
        else if (w < 0 && errno == EINTR) continue;
        else break;
    }
    if (off != n) check(0, "стенд: клиент не смог записать в свой сокет");
    net_wait_pending(conn_cfd(c), n);
    c->carmed |= CRD;
}

/* Всё, что дошло до клиента (до cap байт). */
static size_t cli_get(int fd, unsigned char *buf, size_t cap) {
    size_t n = 0;
    int inet = sock_is_inet(fd);
    while (n < cap) {
        ssize_t r = read(fd, buf + n, cap - n);
        if (r > 0) n += (size_t)r;
        else if (r < 0 && errno == EINTR) continue;
        else if (r < 0 && errno == EAGAIN && inet && net_wait(fd, POLLIN, NET_LAG_MS)) continue;
        else break;
    }
    return n;
}

/* Сколько байт лежит в сокете непрочитанным (fd — клиентский конец: дошедшее до клиента). */
static int cli_pending(int fd) {
    int n = 0;
    if (ioctl(fd, FIONREAD, &n) != 0) return -1;
    return n;
}

/* Сколько байт клиента лежит в принятом сокете, не прочитанное стеком. */
static int srv_pending(const struct conn *c) { return cli_pending(conn_cfd(c)); }

/* Чем кончилось для клиента, когда он вычитал всё: 0 — соединение открыто, 1 — FIN (EOF), 2 — RST. */
static int cli_end(int fd) {
    unsigned char b[4096];
    for (;;) {
        ssize_t r = read(fd, b, sizeof b);
        if (r > 0) continue;
        if (r == 0) return 1;
        if (errno == EINTR) continue;
        if (errno == EAGAIN && net_wait(fd, POLLIN | POLLRDHUP, NET_END_MS)) continue;
        return errno == ECONNRESET ? 2 : 0;
    }
}

/* То, что делает цикл по событию сокета клиента: готовность + чтение, если узел принимает. */
static void cli_pump(struct conn *c) {
    c->carmed |= CRD;
    if (c->used && sock_want_read(c)) sock_read(c, &g_tun);
}

/* Образец потока клиента узлу: байт i = (i * 13 + i / 7). */
static void up_fill(unsigned char *p, size_t n, size_t from) {
    for (size_t i = 0; i < n; i++) p[i] = (unsigned char)((from + i) * 13 + (from + i) / 7);
}

/* Сколько байт буфера не совпало с потоком-образцом узла (stream_byte), начиная с позиции pos. */
static int stream_bad(const unsigned char *b, size_t n, size_t pos) {
    int bad = 0;
    for (size_t i = 0; i < n; i++)
        if (b[i] != stream_byte(pos + i)) bad++;
    return bad;
}

/* Вычитать всё, что туннель написал в устройство. Возвращает число пакетов, в last — ключ
 * последнего (там номер подтверждения). */
static int dev_drain(struct flow_key *last) {
    unsigned char p[70000];
    int cnt = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof(p), MSG_DONTWAIT);
        if (r <= 0) break;
        struct flow_key k;
        size_t off;
        if (ip_parse(p, (size_t)r, &k, &off) == 0) { if (last) *last = k; cnt++; }
    }
    return cnt;
}

static struct flow_key cli_key(void) {
    struct flow_key k;
    memset(&k, 0, sizeof(k));
    k.src = CLI_IP; k.dst = SRV_IP; k.sport = CLI_PORT; k.dport = SRV_PORT; k.proto = 6;
    return k;
}

/* То, что делает цикл по готовности заявки (worker_loop): ждать установщика до срока. */
static int wait_ready(struct conn *c, int ms) {
    for (int i = 0; i < ms; i++) {
        if (__atomic_load_n(&c->done, __ATOMIC_ACQUIRE)) {
            c->pending = 0;
            c->fd = g_dl->ops->fd(SESS(c));
            if (c->early) early_flush(c);
            return 0;
        }
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    return -1;
}

/* Соединение до «поток готов и сервер ответил заголовком и 1000 байт», ответ у клиента вычитан. */
static struct conn *ready_conn(struct conn *c) {
    if (!c || !c->pending || wait_ready(c, 2000) != 0) return NULL;
    g_recv_rc = 0;
    g_recv_buf[0] = 0; g_recv_buf[1] = 0;                 /* ответ VLESS: версия, длина доп. */
    memset(g_recv_buf + 2, 'r', 1000);
    g_recv_n = 1002;
    drain_conn(c, &g_tun);
    unsigned char b[2000];
    size_t got = cli_get(cli_fd(c), b, sizeof b);
    /* Стенд сам себя проверяет: без этого «провал» мог бы означать сломанную подготовку.
     * «Ответ VLESS снят» — состояние дайлера, оно в его сессии. */
    const struct vl_sess *vs = SESS(c);
    if (!vs->established || got != 1000 || c->srv_closed || c->rtx.len) return NULL;
    g_sent_n = 0;
    return c;
}

static struct conn *open_conn(void) {
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    return ready_conn(sock_conn(CLI_PORT, SRV_IP));
}

/* ---- проверки ------------------------------------------------------------------ */

/* I-322: установщиков не создалось ни одного. Прежде очередь считалась запущенной, SYN
 * получал SYN-ACK, а заявка висела pending навсегда — ни RST, ни повторной попытки. Теперь соединение
 * принято сокетом: без установщиков оно сбрасывается сразу, RST — клиенту. */
static void t_no_connectors(void) {
    struct flow_key k = cli_key();
    int sv[2];
    if (cli_pair_tcp(sv) != 0) { check(0, "I-322: стенд — пара сокетов"); return; }
    g_refuse_threads = 1;
    struct conn *c = conn_accept(sv[0], &k, &g_tun);
    int end = cli_end(sv[1]);
    close(sv[1]);
    check(!c && !conn_find(&k) && end == 2,
          "I-322: без установщиков соединение сброшено сразу (клиенту RST), заявка не висит");
    if (c) conn_drop(c);

    /* Стек дали — следующее соединение обязано получить установщика: отказ не залипает. */
    g_refuse_threads = 0;
    c = sock_conn(CLI_PORT, SRV_IP);
    check(c && c->pending && wait_ready(c, 2000) == 0,
          "I-322: после отказа установщики заводятся на следующем соединении");
    if (c) conn_drop(c);
}

/* F1 (аудит 2.1.0): установщик ведёт connect дайлера под общим сроком установления (tr_watch_begin, слой
 * сокетов trdial.c — здесь подменён). Срок вышел — соединение сбрасывается, что бы ни ответил дайлер: сокеты
 * связи уже закрыты на чтение и запись. Сам срок у сокета проверяет tests/hsdlmatch.c. */
static int g_watch_begun, g_watch_ms, g_watch_fire;
void tr_watch_begin(int total_ms) {
    __atomic_add_fetch(&g_watch_begun, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&g_watch_ms, total_ms, __ATOMIC_RELAXED);
}
int tr_watch_end(void) { return __atomic_load_n(&g_watch_fire, __ATOMIC_RELAXED); }

static void t_hs_deadline(void) {
    int b0 = __atomic_load_n(&g_watch_begun, __ATOMIC_RELAXED);
    unsigned long long d0 = g_hs_deadline;
    __atomic_store_n(&g_watch_fire, 1, __ATOMIC_RELAXED);
    struct conn *c = sock_conn(CLI_PORT + 77, SRV_IP);
    int got = 0;
    for (int i = 0; c && i < 2000 && !got; i++) {
        got = __atomic_load_n(&c->done, __ATOMIC_ACQUIRE);
        if (!got) usleep(1000);
    }
    int rc = c ? c->rc : 0;
    int closed = got ? conn_ready(c, &g_tun) : 0;
    __atomic_store_n(&g_watch_fire, 0, __ATOMIC_RELAXED);
    check(__atomic_load_n(&g_watch_begun, __ATOMIC_RELAXED) > b0 &&
          __atomic_load_n(&g_watch_ms, __ATOMIC_RELAXED) == CONNECT_TOTAL_MS,
          "F1: установщик ведёт connect под общим сроком установления (16 с)");
    check(rc == STACK_RC_HSDEADLINE && closed == 1 && g_hs_deadline == d0 + 1,
          "F1: срок вышел — соединение сброшено, исход сосчитан (g_hs_deadline)");
    if (c && !closed && c->used) conn_drop(c);
}

/* F9 (аудит 2.1.0): узел, который заказывает ответы (PING, SETTINGS, ping) и не читает их, раздувал очередь
 * отправки без предела, а стек читал у него всегда. Теперь, пока в очереди связи OUTQ_RX_STOP и больше, у узла
 * не читают: проход чтения останавливается после первого же чтения и помнит, что недочитал (rx_ready), а
 * когда очередь сойдёт — читает дальше. */
static void t_node_backlog(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "F9: стенд — соединение"); return; }
    g_out_pending = OUTQ_RX_STOP;
    g_recv_rc = 0;
    g_recv_rep = 50;
    g_recv_rep_n = 1000;
    int r0 = g_recv_calls;
    drain_conn(c, &g_tun);
    int reads = g_recv_calls - r0;
    check(reads == 1 && c->rx_ready,
          "F9: узел не забирает ответы (очередь ≥ 512 КиБ) — у него больше не читают, недочитанное помнится");
    g_out_pending = 0;
    r0 = g_recv_calls;
    drain_conn(c, &g_tun);
    check(g_recv_calls - r0 > 1, "F9: очередь сошла — чтение у узла продолжается");
    g_recv_rep = 0;
    unsigned char b[65536];
    while (cli_get(cli_fd(c), b, sizeof b) > 0) {}
    conn_drop(c);
}

/* R-152: TCP в устройство не несётся — его завершает ядро на слушателе модуля. Попавший в TUN пакет TCP
 * (перенаправления ещё нет или раскладка старого ядра) получает сброс, а не тишину; соединения в таблице
 * не заводится и установщик не просится. RST клиента отвечать не надо. */
static void t_tcp_tun_rst(void) {
    struct flow_key k = cli_key(), last;
    unsigned char p[128];
    dev_drain(NULL);
    int live0 = g_live_n;
    unsigned head0 = g_cq.r[0].head + g_cq.r[1].head;
    unsigned long long rst0 = g_tcp_tun_rst;

    size_t l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, CLI_PORT, SRV_PORT, 1000, 0, TCP_SYN, NULL, 0,
                         65535, 1460, -1);
    handle_packet(&g_tun, p, l);
    memset(&last, 0, sizeof(last));
    int n = dev_drain(&last);
    check(n == 1 && (last.tcp_flags & TCP_RST) && (last.tcp_flags & TCP_ACK) && last.ack == 1001 &&
          last.seq == 0 && last.src == SRV_IP && last.dst == CLI_IP && last.sport == SRV_PORT &&
          last.dport == CLI_PORT,
          "TCP в устройстве: SYN получает RST+ACK с номером подтверждения ISN + 1 от имени сервера");
    check(g_tcp_tun_rst == rst0 + 1, "TCP в устройстве: счётчик g_tcp_tun_rst вырос");
    check(!conn_find(&k) && g_live_n == live0 && g_cq.r[0].head + g_cq.r[1].head == head0,
          "TCP в устройстве: соединение в таблицу не заводится, установщик не просится");

    /* Данные и подтверждение: RST с номером из подтверждения (RFC 793, 3.4). */
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, CLI_PORT, SRV_PORT, 1001, 777, TCP_ACK | TCP_PSH, d,
                  sizeof(d) - 1, 65535, 0, -1);
    handle_packet(&g_tun, p, l);
    memset(&last, 0, sizeof(last));
    n = dev_drain(&last);
    check(n == 1 && (last.tcp_flags & TCP_RST) && last.seq == 777 && last.ack == 1001 + sizeof(d) - 1 &&
          g_tcp_tun_rst == rst0 + 2 && !conn_find(&k),
          "TCP в устройстве: данные тоже получают RST с его номером подтверждения");

    /* RST клиента — без ответа и без счёта. */
    l = tcp_build(p, sizeof(p), CLI_IP, SRV_IP, CLI_PORT, SRV_PORT, 1001, 0, TCP_RST, NULL, 0, 0, 0, -1);
    handle_packet(&g_tun, p, l);
    check(dev_drain(NULL) == 0 && g_tcp_tun_rst == rst0 + 2, "TCP в устройстве: RST клиента — без ответа");
}

/* TCP хоста без потоков. Оставляем в бюджете ровно занятый объём и
 * закрываем дыру через край кольца. Обмен пакетами проверяет hosttcpmatch. */
static int t_host_bounds(void) {
    unsigned char data[17000];
    up_fill(data, sizeof data, 0);
    g_host_tun = 1;
    g_slots_want = 1;
    stack_setup(&g_dial);
    if (conn_table_init() != 0) return 2;
    struct conn *c = conn_slot();
    if (!c) return 2;
    c->key = cli_key();
    c->used = 1;
    conn_link(c);
    if (conn_mem_open(c, 0) != 0) return 2;
    ((struct vl_sess *)SESS(c))->header_sent = 1;
    struct host_tcp *h = host_tcp(c);
    *h = (struct host_tcp){ .space = 9000, .target = c->key };
    size_t initial = g_mem_kib;
    struct flow_key k = {.seq = 9000};
    host_receive(c, &k, data + 9000, 1000);
    check(!h->rx && !c->early && g_mem_kib == initial,
          "TCP хоста: сегмент за окном не занимает память");
    k.seq = 7000;
    host_receive(c, &k, data + 7000, 1000);
    check(h->rx && h->rx->n == 1 && g_mem_kib >= initial + 8,
          "TCP хоста: первый блок за дырой занимает не меньше 8 КиБ");
    k.seq = 0;
    host_receive(c, &k, data, 6000);
    g_send_again_n = 1;
    check(early_flush(c) == 1 && early_flush(c) == 0 && h->head == 6000,
          "TCP хоста: после SEND_AGAIN начало кольца сдвинуто на 6000 байт");
    k.seq = 8000;
    host_receive(c, &k, data + 8000, 1200);
    check(h->rx && h->rx->n == 1 && h->rx->block[0].right == 3000,
          "TCP хоста: соседние блоки склеены, хвост обрезан по окну");
    h->space = HOST_WINDOW;
    g_lim.mem_budget_kib = g_mem_kib;
    k.seq = 16000;
    host_receive(c, &k, data + 16000, 1000);
    check(g_mem_throttled == 1 && h->rx && h->rx->n == 1 && c->early_cap == EARLY_CAP,
          "TCP хоста: на пределе бюджета кольцо не растёт, блок цел");
    k.seq = 6000;
    host_receive(c, &k, data + 6000, 1000);
    check(!early_flush(c) && !c->early && h->next == 9000 &&
          g_sent_n == 9000 && !memcmp(g_sent, data, 9000),
          "TCP хоста: дыра закрыта через край кольца, все 9000 байт по порядку");
    for (unsigned i = 0; i <= HOST_BLOCKS; i++) {
        k.seq = h->next + 2 * i + 1;
        host_receive(c, &k, data, 1);
    }
    check(h->rx && h->rx->n == HOST_BLOCKS && g_mem_kib == g_lim.mem_budget_kib,
          "TCP хоста: соблюдены пределы числа блоков и памяти");
    conn_drop(c);
    check(!g_mem_kib, "TCP хоста: после закрытия учтено 0 КиБ");
    printf("TCP хоста: struct conn %zu байт\n", sizeof(struct conn));
    conn_table_free();
    return g_fail;
}

/* I-322: номер адреса устройства из таблицы выхода. Таблица приходит из файла реестра, и
 * отрицательное число оттуда давало адрес 198.51.100.-N. */
static void t_bring_up_table(void) {
    g_cmd_n = 0;
    int save = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    tun_bring_up("vl", -7);
    fflush(stderr);
    dup2(save, 2); close(save); close(nul);
    int host = -1;
    const char *p = g_cmd_n ? strstr(g_cmd[0], "198.51.100.") : NULL;
    if (p) host = atoi(p + 11);
    check(host >= 1 && host <= 200, "I-322: таблица -7 даёт адрес 198.51.100.1..200");
}

/* I-323 и I-320: поток к узлу ставится, пока клиент уже пишет. Данные клиента лежат в его сокете — окно
 * держит ядро — и узлу не уходят, пока поток не готов; после готовности уходят все, по порядку, байт в байт. */
static void t_early_wait(void) {
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    g_sent_n = 0;
    c = sock_conn(CLI_PORT, SRV_IP);
    if (!c || !c->pending) { check(0, "ранние данные: соединение не принято"); return; }
    static unsigned char d[20000], got[20000 + 64];
    up_fill(d, sizeof d, 0);
    int calls = g_send_calls;
    cli_put(c, d, sizeof d);
    check(c->pending && c->early_n == 0 && g_send_calls == calls &&
          srv_pending(c) == (int)sizeof d,
          "ранние данные: пока поток ставится, клиент пишет в сокет — узлу ничего, в таблице ничего не копится");
    check(wait_ready(c, 2000) == 0 && !c->pending && g_send_calls == calls,
          "ранние данные: поток готов — узлу по-прежнему ничего, пока цикл не прочитает сокет");
    conn_deadlines(c, &g_tun, c->estab_ns + 1);
    memcpy(got, g_sent, g_sent_n < sizeof got ? g_sent_n : sizeof got);
    check(c->used && g_sent_n == 26 + sizeof d && memcmp(got + 26, d, sizeof d) == 0 &&
          c->sent_any && srv_pending(c) == 0,
          "ранние данные: после готовности ушло всё накопленное — заголовок и 20000 байт, порядок и содержимое целы");
    conn_drop(c);
}

/* I-320: узел не принимает (окно HTTP/2 закрыто, SEND_AGAIN). Принятое у клиента не теряется и не
 * переставляется: остаток ждёт в буфере (early), сокет клиента не читается, пока он не ушёл, — окно клиенту
 * держит ядро. Узел снова принимает — уходит остаток, потом то, что клиент дописал за это время. */
static void t_sendagain_hold(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "I-320: соединение не открылось"); return; }
    static unsigned char d1[3000], d2[5000], want[8000];
    up_fill(d1, sizeof d1, 0);
    up_fill(d2, sizeof d2, 3000);
    memcpy(want, d1, sizeof d1);
    memcpy(want + sizeof d1, d2, sizeof d2);
    g_send_rc = H2_EWINDOW;
    cli_put(c, d1, sizeof d1);
    cli_pump(c);
    check(c->early_n == sizeof d1 && !sock_want_read(c) && g_sent_n == 0,
          "I-320: узел не принял — данные клиента остались у стека (early), сокет читать не просят");
    cli_put(c, d2, sizeof d2);
    cli_pump(c);
    check(c->early_n == sizeof d1 && srv_pending(c) == (int)sizeof d2,
          "I-320: пока остаток не ушёл, свежие данные клиента остаются в его сокете (порядок байт дороже скорости)");
    cli_pump(c);                                            /* повторное событие: ничего не меняет */
    check(c->early_n == sizeof d1 && srv_pending(c) == (int)sizeof d2, "  и повторное событие их не трогает");

    g_send_rc = 0;
    conn_deadlines(c, &g_tun, c->estab_ns + 1);
    check(c->used && !c->early && g_sent_n == 26 + sizeof want && memcmp(g_sent + 26, want, sizeof want) == 0 &&
          srv_pending(c) == 0,
          "I-320: узел принял — сначала остаток, потом дописанное клиентом: 8000 байт по порядку, без потерь и повторов");

    /* Остаток уходит и когда узел принимает не с первой попытки (SEND_AGAIN несколько раз подряд). */
    g_sent_n = 0;
    g_send_again_n = 2;
    cli_put(c, d1, sizeof d1);
    cli_pump(c);
    check(c->early_n == sizeof d1, "I-320: отказ узла — остаток снова в early");
    conn_deadlines(c, &g_tun, c->estab_ns + 1);             /* второй отказ */
    check(c->early_n == sizeof d1 && g_sent_n == 0, "  второй отказ — остаток цел");
    conn_deadlines(c, &g_tun, c->estab_ns + 1);             /* принял */
    check(!c->early && g_sent_n == sizeof d1 && memcmp(g_sent, d1, sizeof d1) == 0,
          "  и принятый наконец остаток уходит целиком");
    g_send_again_n = 0;
    conn_drop(c);
}

/* Сокет клиента полон (клиент не читает): у узла не читаем больше, чем уместится в кольцо недописанного
 * (client_can_take_record), — прочитанное за кольцо было бы потеряно. Клиент читает — остаток дописывается
 * (sock_flush по EPOLLOUT), чтение у узла возобновляется, и поток доходит целиком, по порядку. */
static void fill_client(struct conn *c, int *total_reads) {
    g_stream_pos = 0;
    g_recv_rep = 100; g_recv_rep_n = 4000;                  /* 400000 байт у узла */
    int calls = g_recv_calls;
    drain_conn_reads(c, &g_tun);                            /* читает, пока кольцу есть куда; записи клиенту нет */
    *total_reads = g_recv_calls - calls;
}

static void t_client_full(void) {
    int sv[2];
    if (cli_pair_unix(sv) != 0) { check(0, "стенд: пара сокетов"); return; }
    int small = 4096;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);   /* принимает мало: клиент не читает */
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    c = ready_conn(sock_conn_fd(sv[0], sv[1], CLI_PORT, SRV_IP));
    if (!c) { check(0, "кольцо и сокет клиента: соединение не открылось"); return; }

    int reads;
    fill_client(c, &reads);
    size_t read_from_node = g_stream_pos;
    check(c->used && !c->srv_closed && !client_can_take_record(c) && c->rtx.len <= RTX_CAP &&
          c->rx_ready && read_from_node < 100 * 4000 && read_from_node == c->rtx.len,
          "сокет клиента полон: прочитанное у узла лежит в кольце целиком — ничего не потеряно, остальное у узла");
    check(RTX_CAP - c->rtx.len < CLIENT_ROOM_RESERVE && reads >= 2 && reads < 100,
          "  и остановились, как только в кольце не стало места под целую запись (client_can_take_record)");
    sock_flush(c);
    check(c->rtx.len > 0 && read_from_node == c->rtx.len + (size_t)cli_pending(cli_fd(c)),
          "  сокет принял сколько мог (4 КБ буфера), остаток ждёт EPOLLOUT: кольцо и сокет вместе — всё прочитанное");

    /* Клиент читает: остаток дописывается по готовности записи, чтение у узла возобновляется (как в цикле:
     * у узла читаем, только когда кольцо принимает целую запись). */
    static unsigned char buf[400000 + 64];
    size_t got = 0;
    int resumed = 0;
    for (int it = 0; it < 400 && g_stream_pos < 400000; it++) {
        got += cli_get(cli_fd(c), buf + got, sizeof(buf) - got);
        c->carmed |= CWR;
        if (c->rtx.len) sock_flush(c);
        if (client_can_take_record(c)) { drain_conn(c, &g_tun); resumed++; }
    }
    for (int it = 0; it < 50 && (c->rtx.len || cli_pending(cli_fd(c))); it++) {
        got += cli_get(cli_fd(c), buf + got, sizeof(buf) - got);
        c->carmed |= CWR;
        if (c->rtx.len) sock_flush(c);
    }
    got += cli_get(cli_fd(c), buf + got, sizeof(buf) - got);
    check(g_stream_pos == 400000 && got == 400000 && stream_bad(buf, got, 0) == 0 && c->rtx.len == 0,
          "после чтения клиентом дописан весь остаток: 400000 байт, порядок и содержимое целы");
    check(resumed > 0 && g_overemit == 0, "  чтение у узла возобновлялось при месте в кольце, нарушений договора нет");
    g_recv_rep = 0;
    conn_drop(c);
}

/* I-320, закрытие сервером: узел закрыл поток, а клиенту не всё дописано (сокет полон). Соединение живёт, пока
 * клиент не примет остаток (до CLOSE_DRAIN_MS), и закрывается только после него. */
static void t_srv_close_drain(void) {
    int sv[2];
    if (cli_pair_unix(sv) != 0) { check(0, "стенд: пара сокетов"); return; }
    int small = 4096;
    setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    c = ready_conn(sock_conn_fd(sv[0], sv[1], CLI_PORT, SRV_IP));
    if (!c) { check(0, "закрытие сервером: соединение не открылось"); return; }
    int cfd = cli_fd(c);
    g_stream_pos = 0;
    g_recv_rep = 12; g_recv_rep_n = 4000;                   /* 48000 байт: клиент их сразу не примет */
    drain_conn(c, &g_tun);
    g_recv_rc = -1;                                         /* и узел закрыл поток */
    drain_conn(c, &g_tun);
    g_recv_rc = 0;
    g_recv_rep = 0;
    check(c->srv_closed && !c->aborted && c->rtx.len > 0,
          "I-320: узел закрыл поток, клиенту не всё дописано — srv_closed, остаток ждёт в кольце");
    int alive = conn_deadlines(c, &g_tun, c->closed_at + 1000000ull) == 0 && c->used;
    check(alive, "  пока клиент не принял остаток, соединение живо (CLOSE_DRAIN_MS не вышел)");
    static unsigned char buf[48000 + 64];
    size_t got = 0;
    int closed = 0;
    for (int it = 0; it < 2000 && !closed; it++) {
        got += cli_get(cfd, buf + got, sizeof(buf) - got);
        c->carmed |= CWR;
        closed = conn_deadlines(c, &g_tun, c->closed_at + 1000000ull) != 0;
        if (!closed) usleep(1000);
    }
    got += cli_get(cfd, buf + got, sizeof(buf) - got);
    int end = cli_end(cfd);
    check(closed && got == 48000 && stream_bad(buf, got, 0) == 0 && end == 1,
          "  клиент принял остаток — 48000 байт целиком, затем закрытие (EOF)");
}

/* I-193: установщик доложил за время ПОСЛЕДНЕГО сна ожидания. Прежде проверка стояла перед
 * сном, результат последнего не спрашивался, и приговор «не доложил за 15 с» ставился по
 * счётчику кругов — таблица при этом намеренно не освобождается. */
static void t_close_drain_progress(void) {
    struct conn *c = ready_conn(sock_conn(45671, SRV_IP));
    unsigned char payload[16384], received[sizeof(payload) + 32];
    uint64_t saved_ns = g_now_ns;
    time_t saved_s = g_now_s;
    size_t got = 0;
    int peer, i;
    if (!c) { check(0, "close drain progress: connection"); return; }
    memset(payload, 0x6d, sizeof(payload));
    check(!emit_to_client(c, payload, sizeof(payload)), "close drain progress: queue payload");
    c->srv_closed = 1; c->closed_at = g_now_ns; c->sent_any = 1;
    peer = cli_fd(c);
    g_writev_test_fd = conn_cfd(c); g_writev_test_cap = 1024;
    for (i = 0; i < 32 && c->used; i++) {
        g_now_ns += (CLOSE_DRAIN_MS - 1000ull) * 1000000ull;
        g_now_s = (time_t)(g_now_ns / 1000000000ull);
        g_writev_test_block = 0;
        conn_deadlines(c, &g_tun, g_now_ns);
        got += cli_get(peer, received + got, sizeof(received) - got);
    }
    g_writev_test_fd = -1;
    check(!c->used && got == sizeof(payload) && !memcmp(payload, received, sizeof(payload)) &&
          cli_end(peer) == 1 && i > CLOSE_DRAIN_MS / 1000,
          "close drain: ongoing progress survives total >5s and delivers all bytes before EOF");
    if (c->used) conn_drop(c);
    g_now_ns = saved_ns; g_now_s = saved_s;
}

/* Actual elapsed time and a throttled reader, without the writev fault hook. */
static void t_close_drain_real_reader(void) {
    struct conn *c = ready_conn(sock_conn(45674, SRV_IP));
    static unsigned char payload[262144], received[sizeof(payload)];
    size_t got = 0;
    uint64_t start = now_ns();
    int peer, small = 4096;
    if (!c) { check(0, "real slow reader: connection"); return; }
    peer = cli_fd(c);
    setsockopt(conn_cfd(c), SOL_SOCKET, SO_SNDBUF, &small, sizeof(small));
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = stream_byte(i);
    check(!emit_to_client(c, payload, sizeof(payload)), "real slow reader: queue payload");
    c->srv_closed = 1; c->closed_at = g_now_ns; c->sent_any = 1;
    for (int i = 0; i < 200 && (c->used || got < sizeof(payload)); i++) {
        usleep(100000);
        ssize_t n = recv(peer, received + got,
                         sizeof(received) - got < 4096 ? sizeof(received) - got : 4096, MSG_DONTWAIT);
        if (n > 0) got += (size_t)n;
        g_now_ns = now_ns(); g_now_s = (time_t)(g_now_ns / 1000000000ull);
        if (c->used) { c->carmed |= CWR; conn_deadlines(c, &g_tun, g_now_ns); }
    }
    check(now_ns() - start > 5000000000ull && !c->used && got == sizeof(payload) &&
          !memcmp(payload, received, sizeof(payload)) && cli_end(peer) == 1,
          "real slow reader: >5 seconds, exact payload and clean EOF");
    if (c->used) conn_drop(c);
}

static int g_fin_calls, g_fin_again, g_end_kind, g_cap_calls;
static int test_shutdown_write(void *ctx, const void *node, void *session) {
    (void)ctx; (void)node; (void)session;
    g_fin_calls++;
    if (g_fin_again) { g_fin_again--; return SEND_AGAIN; }
    return SEND_OK;
}
static int test_read_end(void *ctx, const void *session) {
    (void)ctx; (void)session; return g_end_kind;
}
static int test_can_halfclose(void *ctx, const void *node, const void *session) {
    (void)ctx; (void)node; (void)session; g_cap_calls++; return 1;
}
static const struct stack_flow_extensions test_flow_ext = {
    sizeof(test_flow_ext), STACK_FLOW_EXT_VERSION, NULL, test_shutdown_write, test_read_end, test_can_halfclose
};

static void t_idle_tcp(void) {
    struct conn *c = ready_conn(sock_conn(45681, SRV_IP));
    if (!c) { check(0, "долгий запрос: нет соединения"); return; }
    cli_put(c, "GET", 3);
    cli_pump(c);
    c->last = g_now_s - 130;
    check(!conn_deadlines(c, &g_tun, g_now_ns) && c->used,
          "открытый TCP после 130 с тишины пережил уборку");
    if (c->used) {
        g_recv_buf[0] = 'R'; g_recv_n = 1;
        drain_conn(c, &g_tun);
        unsigned char b;
        check(cli_get(cli_fd(c), &b, 1) == 1 && b == 'R', "после 130 с тишины ответ дошёл");
        conn_drop(c);
    }
}

static void t_halfclose_contract(void) {
    struct conn *c = ready_conn(sock_conn_tcp(45675, SRV_IP));
    int peer;
    if (!c) { check(0, "halfclose: connection"); return; }
    peer = cli_fd(c); c->flow_checked = c->tx_fin = 0; g_flow_ext = &test_flow_ext;
    g_cap_calls = 0; g_fin_calls = 0; g_fin_again = 1; g_end_kind = STACK_FLOW_END_EOF;
    shutdown(peer, SHUT_WR);
    { struct pollfd pf = { .fd = conn_cfd(c), .events = POLLIN }; poll(&pf, 1, 1000); }
    c->carmed |= CRD;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->client_fin && !c->tx_fin && g_fin_calls == 1, "halfclose: FIN retries AGAIN");
    check(c->sent_any && g_sent_n == 26 && ((struct vl_sess *)SESS(c))->header_sent,
          "halfclose: empty request sends protocol header before FIN");
    conn_deadlines(c, &g_tun, g_now_ns);
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->tx_fin == 1 && g_fin_calls == 2 && g_cap_calls == 1,
          "halfclose: capability latched once and accepted FIN sent once");
    usleep(5200000);
    g_now_ns = now_ns(); g_now_s = (time_t)(g_now_ns / 1000000000ull);
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->used && !c->srv_closed, "halfclose: client FIN permits response after >5 seconds");
    g_recv_rc = -1; drain_conn(c, &g_tun); g_recv_rc = 0;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(!c->used && cli_end(peer) == 1, "halfclose: clean EOF completes both directions");
    g_flow_ext = NULL;
    if (c->used) conn_drop(c);

    c = ready_conn(sock_conn_tcp(45676, SRV_IP));
    if (!c) { check(0, "halfclose reverse: connection"); return; }
    peer = cli_fd(c); c->flow_checked = c->tx_fin = 0; g_flow_ext = &test_flow_ext; g_end_kind = STACK_FLOW_END_EOF;
    g_recv_rc = -1; drain_conn(c, &g_tun); g_recv_rc = 0;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(c->used && c->rx_fin_sent && cli_end(peer) == 1,
          "halfclose: server FIN leaves uplink open");
    g_sent_n = 0;
    send(peer, "uplink", 6, MSG_NOSIGNAL);
    { struct pollfd pf = { .fd = conn_cfd(c), .events = POLLIN }; poll(&pf, 1, 1000); }
    c->carmed |= CRD; sock_read(c, &g_tun);
    check(c->used && g_sent_n >= 6 && !memcmp(g_sent + g_sent_n - 6, "uplink", 6),
          "halfclose: uplink data accepted after server EOF");
    shutdown(peer, SHUT_WR);
    { struct pollfd pf = { .fd = conn_cfd(c), .events = POLLIN }; poll(&pf, 1, 1000); }
    c->carmed |= CRD;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(!c->used, "halfclose: reverse EOF finishes independently");
    g_flow_ext = NULL;
    if (c->used) conn_drop(c);

    c = ready_conn(sock_conn_tcp(45677, SRV_IP));
    if (!c) { check(0, "halfclose idle: connection"); return; }
    c->flow_checked = c->tx_fin = 0; g_flow_ext = &test_flow_ext; g_end_kind = STACK_FLOW_END_EOF;
    g_recv_rc = -1; drain_conn(c, &g_tun); g_recv_rc = 0;
    conn_deadlines(c, &g_tun, g_now_ns);
    time_t saved_s = g_now_s;
    g_now_s = c->last + IDLE_EVICT_S + 1;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(!c->used, "halfclose: receiver-first idle flow obeys normal resource deadline");
    g_now_s = saved_s; g_flow_ext = NULL;
    if (c->used) conn_drop(c);

    c = ready_conn(sock_conn_tcp(45678, SRV_IP));
    if (!c) { check(0, "halfclose unknown: connection"); return; }
    peer = cli_fd(c); c->flow_checked = c->tx_fin = 0; g_flow_ext = &test_flow_ext; g_end_kind = STACK_FLOW_END_UNKNOWN;
    g_recv_rc = -1; drain_conn(c, &g_tun); g_recv_rc = 0;
    conn_deadlines(c, &g_tun, g_now_ns);
    check(!c->used && cli_end(peer) == 2, "halfclose: unknown terminal is reset, never clean EOF");
    g_flow_ext = NULL;
    if (c->used) conn_drop(c);

    c = ready_conn(sock_conn(45679, SRV_IP));
    if (!c) { check(0, "FIN после паузы: не открылась пара"); return; }
    c->sent_any = 1;
    c->last = g_now_s - 10;
    shutdown(cli_fd(c), SHUT_WR);
    cli_pump(c);
    check(!conn_deadlines(c, &g_tun, g_now_ns) && c->client_fin,
          "FIN после паузы дольше пяти секунд оставляет время на ответ");
    if (c->used) {
        g_recv_buf[0] = 'Z'; g_recv_n = 1;
        drain_conn(c, &g_tun);
        unsigned char b;
        check(cli_get(cli_fd(c), &b, 1) == 1 && b == 'Z', "после FIN ответ дошёл");
        conn_drop(c);
    }

    c = ready_conn(sock_conn(45680, SRV_IP));
    if (!c) { check(0, "FIN при закрытом окне: не открылась пара"); return; }
    c->flow_checked = c->tx_fin = 0;
    g_flow_ext = &test_flow_ext;
    c->client_fin = 1;
    c->last = g_now_s - IDLE_EVICT_S - 1;
    g_send_rc = H2_EWINDOW;
    check(conn_deadlines(c, &g_tun, g_now_ns) && !c->used,
          "после FIN закрытое окно первого запроса не отменяет срок простоя");
    g_send_rc = 0;
    g_flow_ext = NULL;
    if (c->used) conn_drop(c);
}

static void t_close_drain_stall_reset(void) {
    struct conn *c = ready_conn(sock_conn_tcp(45672, SRV_IP));
    unsigned char payload[2048];
    int peer;
    if (!c) { check(0, "close drain stall: connection"); return; }
    memset(payload, 0x37, sizeof(payload));
    check(!emit_to_client(c, payload, sizeof(payload)), "close drain stall: queue payload");
    c->srv_closed = 1; c->closed_at = g_now_ns; c->sent_any = 1;
    peer = cli_fd(c);
    g_writev_test_fd = conn_cfd(c); g_writev_test_block = 1;
    conn_deadlines(c, &g_tun, g_now_ns + (CLOSE_DRAIN_MS + 1ull) * 1000000ull);
    g_writev_test_fd = -1;
    check(!c->used && cli_end(peer) == 2,
          "close drain: stalled unsent tail resets TCP instead of clean truncated EOF");
    if (c->used) conn_drop(c);
}

static void t_release_last_sleep(void) {
    struct conn *c = &g_conns[g_nslots - 1];
    struct conn save = *c;
    c->used = 1;
    c->pending = 1;
    __atomic_store_n(&c->done, 0, __ATOMIC_RELEASE);
    g_sleep_c = (int *)&c->done;
    g_sleep_n = 0;
    g_sleep_report_at = 1500;
    g_sleep_hook = 1;
    int save_err = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    int rc = connq_release(g_conns);
    fflush(stderr);
    dup2(save_err, 2); close(save_err); close(nul);
    g_sleep_hook = 0;
    check(rc == 0, "I-193: доклад за последний сон ожидания принят, таблица освобождается");

    /* И обратное: не доложил вовсе — приговор прежний. */
    __atomic_store_n(&c->done, 0, __ATOMIC_RELEASE);
    c->pending = 1;
    g_sleep_n = 0;
    g_sleep_report_at = 0;
    g_sleep_hook = 1;
    save_err = dup(2); nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    rc = connq_release(g_conns);
    fflush(stderr);
    dup2(save_err, 2); close(save_err); close(nul);
    g_sleep_hook = 0;
    check(rc == -1 && g_sleep_n == 1500, "I-193: не доложивший за 15 с — отказ, снов 1500");
    g_sleep_c = NULL;
    *c = save;
}

/* Выполнить f с stderr в файл и вернуть, нашлась ли в написанном строка needle. */
static int stderr_has(void (*f)(void *), void *arg, const char *needle) {
    char path[] = "/tmp/tunnelmatch-err.XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return 0;
    fflush(stderr);
    int save = dup(2);
    dup2(fd, 2);
    f(arg);
    fflush(stderr);
    dup2(save, 2); close(save);
    char buf[4096];
    ssize_t r = pread(fd, buf, sizeof(buf) - 1, 0);
    close(fd); unlink(path);
    buf[r > 0 ? r : 0] = 0;
    return strstr(buf, needle) != NULL;
}

static void syn_bad(void *arg) {
    struct vless_node *bad = arg;
    struct flow_key k = cli_key();
    int sv[2];
    if (cli_pair_unix(sv) != 0) return;
    g_dial.ctx = bad;
    struct conn *c = conn_accept(sv[0], &k, &g_tun);
    g_dial.ctx = &g_node;
    if (c) conn_drop(c);
    close(sv[1]);
}

static int g_run_rc;
static void run_bad(void *arg) {
    struct tun_out o;
    memset(&o, 0, sizeof(o));
    /* Имя длиннее 15 символов: tun_open откажет и сам, так что устройство не появится ни до
     * правки, ни после — различается только названа ли причина. */
    snprintf(o.device, sizeof(o.device), "tunnelmatch-no-such-dev");
    /* Подъём — на пуле узлов (src/tunnel/pool.h): первый активный узел — негодный. */
    struct pool_cfg pc;
    memset(&pc, 0, sizeof(pc));
    pc.nodes = arg;
    pc.stride = sizeof(struct vless_node);
    pc.first = 0;
    g_run_rc = vless_tunnel_run(&o, &pc, NULL, NULL, NULL);
}

/* I-097: UUID узла не разбирается. Прежде соединение закрывалось молча — ни строки, ни
 * причины, — а подъём (tunnel_run, теперь vless_tunnel_run) поднимал устройство, которое
 * закрывало бы всё подряд. */
static void t_bad_uuid(void) {
    struct vless_node bad = g_node;
    /* Короче 31 знака — законный «производный» UUID (sha1 строки, как у Xray); длиннее 36
     * не разбирается никак. */
    memset(bad.uuid, 0, sizeof(bad.uuid));
    memset(bad.uuid, 'x', 40);
    snprintf(bad.name, sizeof(bad.name), "узел-стенда");
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    g_now_s += 10;                                   /* ограничитель строки не мешает */
    int said = stderr_has(syn_bad, &bad, "bad UUID of node");
    c = conn_find(&k);
    check(said && !c, "I-097: соединение к узлу с негодным UUID — отказ назван в журнале");
    if (c) conn_drop(c);
    dev_drain(NULL);
    said = stderr_has(run_bad, &bad, "bad UUID of node");
    check(said && g_run_rc == 1, "I-097: подъём называет негодный UUID до подъёма устройства");
}

static void send_refused(void *arg) {
    struct conn *c = arg;
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    g_send_rc = H2_ESTATUS;
    cli_put(c, d, sizeof(d) - 1);
    cli_pump(c);
    g_send_rc = 0;
}

/* I-219: сервер xhttp не принял кусок выгрузки (vless_send вернул H2_ESTATUS). Соединение
 * закрывается, как при любой неудаче отправки, но причину обязан услышать человек: прежде
 * RST уходил молча, и узел выглядел живым. */
static void t_send_refused(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "I-219: соединение не открылось"); return; }
    g_now_s += 10;
    int said = stderr_has(send_refused, c, "did not take the data");
    struct flow_key k = cli_key();
    c = conn_find(&k);
    check(said && !c, "I-219: отказ сервера на отправку назван в журнале, соединение закрыто");
    if (c) conn_drop(c);
}

/* Датаграммы UDP, придержанные до готовности потока, уходят узлу по одной (каждая — своим вызовом
 * send), а не одним куском. У hysteria2 обрамления длиной нет (dgram_frame отдаёт датаграмму как
 * есть, границы несёт сама датаграмма QUIC), и склеенные три датаграммы клиента (1000, 2300 и
 * 3000 байт) сервер получал одной в 6300 (Xray 26.7.28) или двумя (apernet) — первый залп QUIC
 * (два Initial или Initial с 0-RTT) терялся. */
static size_t g_es_len[8];
static int g_es_n;
static size_t es_frame(const unsigned char *p, size_t n, unsigned char *out, size_t cap) {
    if (n > cap) return 0;
    memcpy(out, p, n);
    return n;
}
static int es_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                   const unsigned char *d, size_t n) {
    (void)ctx; (void)sess; (void)k; (void)udp; (void)d;
    if (g_es_n < 8) g_es_len[g_es_n] = n;
    g_es_n++;
    return SEND_OK;
}
static int g_udp_reopen_calls;
static int udp_count_open(const void *ctx, void *session, const struct flow_key *key, int udp) {
    g_udp_reopen_calls++;
    return vless_dialer.flow_open(ctx, session, key, udp);
}

static void t_udp_closed_reopen(void) {
    static struct dialer_ops ops;
    static struct dialer dl;
    ops = *g_dial.ops; dl = g_dial;
    const struct dialer *saved = g_dl;
    struct flow_key key = cli_key();
    unsigned char packet[17];
    struct conn *c;
    int ready;
    key.proto = 17; key.sport = 45673;
    memset(packet, 0x73, sizeof(packet));
    ops.flow_open = udp_count_open; dl.ops = &ops; g_dl = &dl;
    g_udp_reopen_calls = 0;
    udp_packet(&g_tun, NULL, &key, packet, sizeof(packet), 0);
    c = conn_find(&key);
    ready = c && c->pending && wait_ready(c, 2000) == 0;
    check(ready, "UDP terminal reuse: first session opened");
    if (ready) {
        c->srv_closed = 1;
        g_sent_n = 0;
        udp_packet(&g_tun, c, &key, packet, sizeof(packet), 0);
        c = conn_find(&key);
        if (c && c->pending) wait_ready(c, 2000);
        check(c && c->used && !c->srv_closed && g_udp_reopen_calls == 2 &&
              g_sent_n == 26 + 2 + sizeof(packet),
              "UDP terminal reuse: next datagram opens a fresh session and includes its new protocol header");
    }
    if (c && c->used && !c->pending) conn_drop(c);
    g_dl = saved;
}

static void t_udp_early_bounds(void) {
    static const struct dialer_ops es_ops = { .name = "границы", .dgram_frame = es_frame,
                                              .send = es_send };
    static const struct dialer es_dl = { &es_ops, NULL, 0 };
    const struct dialer *save = g_dl;
    g_dl = &es_dl;
    struct conn *c = conn_new(&g_tun);
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = -1;
    c->key = cli_key();
    c->key.proto = 17;
    c->key.sport = 30001;
    c->is_udp = 1;
    c->pending = 1;
    conn_link(c);
    static unsigned char d[3000];
    memset(d, 0x5a, sizeof d);
    g_es_n = 0;
    int ok = udp_send_dgram(c, &c->key, d, 1000) == SEND_OK && udp_send_dgram(c, &c->key, d, 2300) == SEND_OK &&
             udp_send_dgram(c, &c->key, d, 3000) == SEND_OK;
    check(ok && g_es_n == 0, "UDP до готовности потока: три датаграммы придержаны");
    c->pending = 0;
    int fr = early_flush(c);
    check(fr == 0 && g_es_n == 3 && g_es_len[0] == 1000 && g_es_len[1] == 2300 && g_es_len[2] == 3000,
          "UDP после готовности: придержанные ушли по одной — 1000, 2300, 3000");
    if (fr != 0 || g_es_n != 3)
        fprintf(stderr, "  вызовов send %d: %zu %zu %zu\n", g_es_n, g_es_len[0], g_es_len[1], g_es_len[2]);
    g_dl = save;
    conn_drop(c);
    dev_drain(NULL);
}

/* ---- сборка фрагментов UDP из TUN ------------------------------------------------------
 * Фрагменты кладутся прямо в udp_defrag: он принимает пакет IPv4 и либо отдаёт собранную
 * датаграмму (длина > 0), либо молчит (0). Собранное сверяется с отправленным побайтно. */
#define FR_SRC 0x0100a8c0u
#define FR_DST 0x0771cbcbu
static unsigned char g_fr_dgram[70000];       /* UDP-датаграмма целиком: заголовок + данные */
static size_t g_fr_len;

/* Заготовить датаграмму из n байт данных с настоящим заголовком UDP и узором в теле. */
static void fr_make(size_t n, unsigned char seed) {
    g_fr_len = 8 + n;
    g_fr_dgram[0] = 0x9c; g_fr_dgram[1] = 0x40; g_fr_dgram[2] = 0x01; g_fr_dgram[3] = 0xbb;
    g_fr_dgram[4] = (unsigned char)(g_fr_len >> 8); g_fr_dgram[5] = (unsigned char)g_fr_len;
    g_fr_dgram[6] = g_fr_dgram[7] = 0;
    for (size_t i = 0; i < n; i++) g_fr_dgram[8 + i] = (unsigned char)(seed + i * 7);
}

/* Фрагмент [off, off+len) датаграммы g_fr_dgram с номером id. */
static size_t fr_pkt(unsigned char *out, uint32_t src, uint16_t id, size_t off, size_t len,
                     int more) {
    memset(out, 0, 20);
    out[0] = 0x45;
    out[2] = (unsigned char)((20 + len) >> 8); out[3] = (unsigned char)(20 + len);
    out[4] = (unsigned char)(id >> 8); out[5] = (unsigned char)id;
    unsigned f = (unsigned)(off / 8) | (more ? 0x2000u : 0u);
    out[6] = (unsigned char)(f >> 8); out[7] = (unsigned char)f;
    out[8] = 64; out[9] = 17;
    memcpy(out + 12, &src, 4);
    uint32_t dst = FR_DST;
    memcpy(out + 16, &dst, 4);
    memcpy(out + 20, g_fr_dgram + off, len);
    return 20 + len;
}

/* Отдать фрагмент и вернуть длину собранного (0 — ждём или отказ). */
static unsigned char g_fr_out[20 + 8 + 70000];
static size_t fr_feed(uint32_t src, uint16_t id, size_t off, size_t len, int more) {
    static unsigned char pk[2048 + 20];
    size_t n = fr_pkt(pk, src, id, off, len, more);
    return udp_defrag(pk, n, g_fr_out, sizeof g_fr_out);
}

static int fr_same(size_t got) {
    return got == 20 + g_fr_len && memcmp(g_fr_out + 20, g_fr_dgram, g_fr_len) == 0;
}

static void t_udp_defrag(void) {
    uint64_t t0 = 1000ull * 1000000000ull;
    g_now_ns = t0;
    fr_make(3000, 1);                                   /* UDP 3008: 1480 + 1480 + 48 */
    size_t a = fr_feed(FR_SRC, 11, 0, 1480, 1);
    size_t b = fr_feed(FR_SRC, 11, 1480, 1480, 1);
    size_t c = fr_feed(FR_SRC, 11, 2960, 48, 0);
    check(!a && !b && fr_same(c), "UDP: три фрагмента по порядку — датаграмма собрана целиком");

    fr_make(3000, 2);
    a = fr_feed(FR_SRC, 12, 2960, 48, 0);
    b = fr_feed(FR_SRC, 12, 0, 1480, 1);
    c = fr_feed(FR_SRC, 12, 1480, 1480, 1);
    check(!a && !b && fr_same(c), "UDP: хвост первым, потом начало и середина — собрана");

    fr_make(3000, 3);
    a = fr_feed(FR_SRC, 13, 1480, 1480, 1);
    b = fr_feed(FR_SRC, 13, 2960, 48, 0);
    c = fr_feed(FR_SRC, 13, 0, 1480, 1);
    check(!a && !b && fr_same(c), "UDP: середина, хвост, начало — собрана");

    fr_make(3000, 4);
    a = fr_feed(FR_SRC, 14, 0, 1480, 1);
    b = fr_feed(FR_SRC, 14, 0, 1480, 1);                /* точный повтор */
    c = fr_feed(FR_SRC, 14, 1480, 1480, 1);
    size_t d = fr_feed(FR_SRC, 14, 1480, 1480, 1);      /* и ещё повтор */
    size_t e = fr_feed(FR_SRC, 14, 2960, 48, 0);
    check(!a && !b && !c && !d && fr_same(e),
          "UDP: точные повторы фрагментов не мешают — датаграмма собрана один раз");

    fr_make(16, 5);
    fr_feed(FR_SRC, 15, 0, 8, 1);
    fr_feed(FR_SRC, 15, 24, 8, 1);
    check(!fr_feed(FR_SRC, 15, 16, 8, 0),
          "UDP: кусок за хвостом не заменяет пропущенные байты в середине");
    fr_feed(FR_SRC, 16, 0, 16, 1);
    g_fr_dgram[10] ^= 1;
    fr_feed(FR_SRC, 16, 0, 16, 1);
    check(!fr_feed(FR_SRC, 16, 16, 8, 0),
          "UDP: те же границы, но другие данные — наложение");
    fr_feed(FR_SRC, 17, 16, 8, 0);
    fr_feed(FR_SRC, 17, 16, 8, 1);
    check(!fr_feed(FR_SRC, 17, 0, 16, 1),
          "UDP: повтор последнего куска с флагом продолжения — наложение");

    /* Две датаграммы вперемешку: два клиента за раз, или один шлёт без пауз. */
    static unsigned char first[70000];
    fr_make(3000, 5);
    memcpy(first, g_fr_dgram, g_fr_len);
    size_t first_len = g_fr_len;
    fr_feed(FR_SRC, 21, 0, 1480, 1);
    fr_make(2500, 6);                                   /* UDP 2508: 1480 + 1028 */
    fr_feed(FR_SRC + 1, 21, 0, 1480, 1);                /* тот же id, другой отправитель */
    memcpy(g_fr_dgram, first, first_len); g_fr_len = first_len;
    a = fr_feed(FR_SRC, 21, 1480, 1480, 1);
    b = fr_feed(FR_SRC, 21, 2960, 48, 0);
    int ok1 = fr_same(b) && !a;
    fr_make(2500, 6);
    c = fr_feed(FR_SRC + 1, 21, 1480, 1028, 0);
    check(ok1 && fr_same(c),
          "UDP: две датаграммы вперемешку (разные отправители, один id) — обе собраны");

    /* Наложение: кусок с иными границами поверх пришедшего — отказ целиком. */
    fr_make(3000, 7);
    fr_feed(FR_SRC, 31, 0, 1480, 1);
    a = fr_feed(FR_SRC, 31, 1000, 1480, 1);
    b = fr_feed(FR_SRC, 31, 1480, 1480, 1);
    c = fr_feed(FR_SRC, 31, 2960, 48, 0);
    check(!a && !b && !c, "UDP: наложение фрагментов — датаграмма отброшена, не собрана");

    /* Длинный фрагмент поверх двух коротких: края совпали, а фрагментов было два. */
    fr_make(3000, 8);
    fr_feed(FR_SRC, 32, 0, 800, 1);
    fr_feed(FR_SRC, 32, 800, 680, 1);
    a = fr_feed(FR_SRC, 32, 0, 1480, 1);
    b = fr_feed(FR_SRC, 32, 1480, 1480, 1);
    c = fr_feed(FR_SRC, 32, 2960, 48, 0);
    check(!a && !b && !c, "UDP: фрагмент, накрывший два прежних, — отказ, а не повтор");

    /* Не последний фрагмент не кратен восьми — так не бывает. */
    fr_make(3000, 9);
    a = fr_feed(FR_SRC, 33, 0, 1479, 1);
    b = fr_feed(FR_SRC, 33, 1480, 1480, 1);
    c = fr_feed(FR_SRC, 33, 2960, 48, 0);
    check(!a && !b && !c, "UDP: длина не последнего фрагмента не кратна восьми — отказ");

    /* Срок сборки: хвост позже срока — отказ; потом тот же id собирается заново. */
    fr_make(3000, 10);
    g_now_ns = t0;
    fr_feed(FR_SRC, 41, 0, 1480, 1);
    g_now_ns = t0 + 31ull * 1000000000ull;
    a = fr_feed(FR_SRC, 41, 1480, 1480, 1);
    b = fr_feed(FR_SRC, 41, 2960, 48, 0);
    check(!a && !b, "UDP: хвост через 31 с после начала — сборка просрочена, датаграммы нет");
    /* Просроченный хвост завёл новую сборку без начала — она сама просрочится ещё через 30 с. */
    g_now_ns = t0 + 62ull * 1000000000ull;
    a = fr_feed(FR_SRC, 41, 0, 1480, 1);
    b = fr_feed(FR_SRC, 41, 1480, 1480, 1);
    c = fr_feed(FR_SRC, 41, 2960, 48, 0);
    check(!a && !b && fr_same(c), "UDP: тот же id после просрочки (и просроченного хвоста) собирается заново");

    g_now_ns = t0 + 100ull * 1000000000ull;
    fr_make(3000, 11);
    fr_feed(FR_SRC, 42, 0, 1480, 1);
    g_now_ns += 29ull * 1000000000ull;
    a = fr_feed(FR_SRC, 42, 1480, 1480, 1);
    b = fr_feed(FR_SRC, 42, 2960, 48, 0);
    check(!a && fr_same(b), "UDP: хвост через 29 с — сборка ещё живая, собрана");

    /* Слотов шестнадцать: семнадцатая незавершённая вытесняет самую старую, остальные живы. */
    g_now_ns = t0 + 200ull * 1000000000ull;
    fr_make(3000, 13);
    for (uint16_t i = 0; i < 17; i++) {
        g_now_ns += 1000000ull;
        fr_feed(FR_SRC, (uint16_t)(100 + i), 0, 1480, 1);
    }
    a = fr_feed(FR_SRC, 116, 1480, 1480, 1);            /* самая новая жива */
    b = fr_feed(FR_SRC, 116, 2960, 48, 0);
    check(!a && fr_same(b), "UDP: самая новая из 17 сборок жива и собрана");
    a = fr_feed(FR_SRC, 101, 1480, 1480, 1);            /* вторая по возрасту не тронута */
    b = fr_feed(FR_SRC, 101, 2960, 48, 0);
    check(!a && fr_same(b), "UDP: вторая по возрасту сборка не тронута вытеснением");
    a = fr_feed(FR_SRC, 100, 1480, 1480, 1);            /* вытеснена: середина осиротела */
    b = fr_feed(FR_SRC, 100, 2960, 48, 0);
    check(!a && !b, "UDP: 17-я сборка вытеснила самую старую (id 100) — её датаграммы нет");

    /* Длина в заголовке UDP не равна собранному — отказ. */
    fr_make(3000, 12);
    g_fr_dgram[4] = 0x0f; g_fr_dgram[5] = 0x00;
    fr_feed(FR_SRC, 43, 0, 1480, 1);
    fr_feed(FR_SRC, 43, 1480, 1480, 1);
    c = fr_feed(FR_SRC, 43, 2960, 48, 0);
    check(!c, "UDP: длина в заголовке не равна собранному — отказ");
}

/* ---- крупные датаграммы UDP: выше 4096 байт ---------------------------------------------
 * Датаграмма в 4097 байт данных приходит от клиента тремя фрагментами (1480 + 1480 + 1145 байт
 * UDP) и раньше терялась на пределе в 4096, хотя собиралась. Здесь: сборка, обрамление
 * дайлера с dgram_max, разбор от узла VLESS и обратная запись клиенту с нарезкой. */
static struct { size_t n[8]; int cnt; int bad; } g_em;
static int em_chk(void *arg, const unsigned char *d, size_t n) {
    (void)arg;
    size_t i = g_em.cnt == 3 ? 4 : (size_t)g_em.cnt;    /* четвёртой (65535) не будет */
    for (size_t j = 0; j < n; j++) if (d[j] != (unsigned char)(i * 31 + j)) { g_em.bad = 1; break; }
    if (g_em.cnt < 8) g_em.n[g_em.cnt] = n;
    g_em.cnt++;
    return 0;
}

static void t_udp_big(void) {
    g_now_ns = 5000ull * 1000000000ull;
    fr_make(4097, 21);                                  /* UDP 4105: 1480 + 1480 + 1145 */
    size_t a = fr_feed(FR_SRC, 61, 0, 1480, 1);
    size_t b = fr_feed(FR_SRC, 61, 1480, 1480, 1);
    size_t c = fr_feed(FR_SRC, 61, 2960, 1145, 0);
    check(!a && !b && fr_same(c), "UDP: 4097 байт данных тремя фрагментами — собрана");

    /* Предельная датаграмма: 65507 байт данных, 45 фрагментов, в обратном порядке. */
    fr_make(UDP_DGRAM_ABS, 22);                         /* UDP 65515 */
    size_t total = g_fr_len, got = 0;
    int nfr = 0;
    for (size_t off = (total - 1) / 1480 * 1480;; off -= 1480) {
        size_t len = total - off < 1480 ? total - off : 1480;
        got = fr_feed(FR_SRC, 62, off, len, off + len < total);
        nfr++;
        if (!off) break;
    }
    check(nfr == 45 && fr_same(got), "UDP: 65507 байт данных, 45 фрагментов в обратном порядке — собрана");

    /* Один байт сверх предела протокола: фрагмент выходит за 65515 — отказ. */
    fr_make(UDP_DGRAM_ABS, 23);
    size_t over = fr_feed(FR_SRC, 63, 65512, 8, 0);
    check(!over, "UDP: фрагмент за пределом 65515 байт — отказ");

    /* Обрамление и придержанные ранние данные: крупнее предела дайлера — отказ, в пределе — ок. */
    static const struct dialer_ops big_ops = { .name = "крупные", .dgram_frame = es_frame,
                                               .send = es_send, .dgram_max = UDP_DGRAM_ABS };
    static const struct dialer_ops small_ops = { .name = "мелкие", .dgram_frame = es_frame,
                                                 .send = es_send };
    static const struct dialer big_dl = { &big_ops, NULL, 0 }, small_dl = { &small_ops, NULL, 0 };
    const struct dialer *save = g_dl;
    static unsigned char dg[UDP_DGRAM_ABS + 1];
    struct conn *k = conn_new(&g_tun);
    memset(k, 0, sizeof(*k));
    k->used = 1; k->fd = -1; k->key = cli_key(); k->key.proto = 17; k->key.sport = 30002;
    k->is_udp = 1;
    conn_link(k);
    g_dl = &small_dl;
    g_es_n = 0;
    int r1 = udp_send_dgram(k, &k->key, dg, 4096), r2 = udp_send_dgram(k, &k->key, dg, 4097);
    check(r1 == SEND_OK && r2 == SEND_FATAL,
          "дайлер без dgram_max: 4096 байт уходят, 4097 — отказ (прежнее поведение)");
    g_dl = &big_dl;
    int r3 = udp_send_dgram(k, &k->key, dg, 4097), r4 = udp_send_dgram(k, &k->key, dg, UDP_DGRAM_ABS),
        r5 = udp_send_dgram(k, &k->key, dg, UDP_DGRAM_ABS + 1);
    check(r3 == SEND_OK && r4 == SEND_OK && r5 == SEND_FATAL && g_es_len[2] == UDP_DGRAM_ABS,
          "дайлер с dgram_max: 4097 и 65507 байт уходят целиком, 65508 — отказ");
    g_dl = save;
    conn_drop(k);
    dev_drain(NULL);

    /* Первая датаграмма потока крупнее буфера ранних данных (8 КиБ): раньше терялась без повтора,
     * теперь буфер растёт до её размера; вторая крупная, пока первая не ушла, — отказ. */
    g_dl = &big_dl;
    struct conn *e = conn_new(&g_tun);
    memset(e, 0, sizeof(*e));
    e->used = 1; e->fd = -1; e->key = cli_key(); e->key.proto = 17; e->key.sport = 30003;
    e->is_udp = 1; e->pending = 1;
    conn_link(e);
    g_es_n = 0;
    int h1 = udp_send_dgram(e, &e->key, dg, 60000);
    int h2 = udp_send_dgram(e, &e->key, dg, 20000);
    e->pending = 0;
    int fl = early_flush(e);
    check(h1 == SEND_OK && h2 == SEND_AGAIN && fl == 0 && g_es_n == 1 && g_es_len[0] == 60000 &&
              e->early == NULL && e->early_cap == 0,
          "ранние данные: первая датаграмма 60000 байт придержана и ушла целиком, вторая крупная — отказ");
    e->pending = 1;
    int h3 = udp_send_dgram(e, &e->key, dg, 1000), h4 = udp_send_dgram(e, &e->key, dg, 20000);
    check(h3 == SEND_OK && h4 == SEND_AGAIN,
          "ранние данные: крупная после мелкой в буфере — отказ (растёт только пустой буфер)");
    e->pending = 0;
    (void)early_flush(e);
    g_dl = save;
    conn_drop(e);
    dev_drain(NULL);
    check(vless_dialer.dgram_max == UDP_DGRAM_ABS && vless_dialer.dgram_frame(dg, UDP_DGRAM_ABS,
          g_fr_out, sizeof g_fr_out) == 2 + UDP_DGRAM_ABS && g_fr_out[0] == 0xFF && g_fr_out[1] == 0xE3 &&
          vless_dialer.dgram_frame(dg, UDP_DGRAM_ABS + 1, g_fr_out, sizeof g_fr_out) == 0,
          "VLESS: вверх несёт датаграмму до 65507 байт с длиной в два байта, на байт больше — не берётся");

    /* Запись клиенту: 60000 байт нарезаются под MTU, и собранное совпадает с исходным. */
    fr_make(60000, 24);
    int w = udp_write_to_client(&g_tun, FR_DST, FR_SRC, 443, 40000, g_fr_dgram + 8, 60000, 77);
    unsigned char p[2048];
    size_t pk = 0, asm_n = 0, maxlen = 0;
    ssize_t rn;
    while ((rn = recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT)) > 0) {
        pk++;
        if ((size_t)rn > maxlen) maxlen = (size_t)rn;
        asm_n = udp_defrag(p, (size_t)rn, g_fr_out, sizeof g_fr_out);
    }
    check(w == 0 && pk == 41 && maxlen <= TUN_MTU && asm_n == 20 + 8 + 60000 &&
          memcmp(g_fr_out + 28, g_fr_dgram + 8, 60000) == 0,
          "клиенту: 60000 байт нарезаны на 41 фрагмент не больше MTU и собираются обратно");
    if (pk != 41 || asm_n != 20 + 8 + 60000) fprintf(stderr, "  пакетов %zu, собрано %zu\n", pk, asm_n);

    /* От узла VLESS: датаграммы [длина(2)][данные] — 100, 20000, 65507 и 65535 (за пределом) и
     * ещё 50 за ними; записи режутся по 1000 байт, как приходят от узла по кускам TLS. */
    struct vl_sess *vs = calloc(1, sizeof *vs);
    vs->established = 1;
    static unsigned char wire[300000];
    size_t wl = 0;
    size_t lens[] = { 100, 20000, 65507, 65535, 50 };
    for (size_t i = 0; i < 5; i++) {
        wire[wl++] = (unsigned char)(lens[i] >> 8);
        wire[wl++] = (unsigned char)lens[i];
        for (size_t j = 0; j < lens[i]; j++) wire[wl++] = (unsigned char)(i * 31 + j);
    }
    memset(&g_em, 0, sizeof g_em);
    int drc = 0;
    int save_err = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    for (size_t off = 0; off < wl && !drc; off += 1000)
        drc = vless_dialer.deliver(&g_node, vs, 1, wire + off, wl - off < 1000 ? wl - off : 1000,
                                   em_chk, NULL);
    fflush(stderr);
    dup2(save_err, 2); close(save_err); close(nul);
    check(!drc && g_em.cnt == 4 && g_em.n[0] == 100 && g_em.n[1] == 20000 && g_em.n[2] == 65507 &&
              g_em.n[3] == 50 && !g_em.bad,
          "VLESS от узла: 100, 20000 и 65507 байт отданы целиком, 65535 выброшена по длине, 50 после неё живы");
    if (g_em.cnt != 4) fprintf(stderr, "  отдано %d: %zu %zu %zu %zu\n", g_em.cnt, g_em.n[0], g_em.n[1], g_em.n[2], g_em.n[3]);
    vless_dialer.clear(vs);
    check(vs->dgbig == NULL, "VLESS: куча крупной датаграммы возвращена при закрытии сессии");
    free(vs);
}

/* Есть ли ещё слот, который conn_slot выдаст без вытеснения. */
static int conn_slot_avail(void) {
    return g_free_n || g_nslots < g_slots_cap;
}

/* Все соединения свежие, кроме одного с заданным возрастом. Проверяем,
 * отдаст ли conn_new его место новому соединению. */
static int full_table_evicts(int udp, uint16_t dport, int idle_s) {
    struct conn *u = NULL;
    int n = 0;
    while (conn_slot_avail()) {
        struct conn *c = conn_new(&g_tun);
        memset(c, 0, sizeof(*c));
        c->used = 1;
        c->fd = -1;
        c->key = cli_key();
        c->key.sport = (uint16_t)(20000 + n++);
        c->last = g_now_s;
        if (!u) {
            u = c;
            c->is_udp = udp;
            c->key.proto = udp ? 17 : 6;
            c->key.dport = dport;
            c->last = g_now_s - idle_s;
        }
        conn_link(c);
    }
    int save = dup(2), nul = open("/dev/null", O_WRONLY);
    dup2(nul, 2);
    struct conn *got = conn_new(&g_tun);
    fflush(stderr);
    dup2(save, 2); close(save); close(nul);
    int gave = got && got == u;
    if (got) {                          /* выданное место — в таблицу, чтобы уборка его вернула */
        memset(got, 0, sizeof(*got));
        got->used = 1;
        got->fd = -1;
        got->key = cli_key();
        got->key.sport = 19999;
        conn_link(got);
    }
    /* Уборка: всё живое — обратно в свободные. */
    while (g_live_n) conn_drop(&g_conns[g_live[g_live_n - 1]]);
    dev_drain(NULL);
    return gave;
}

/* I-055: таблица полна, свободных мест нет. Поток DNS (UDP на порт 53), молчащий 15 с, своё
 * уже сделал — запрос и ответ, — но выглядел активным все 120 с, и conn_new отказывал новым
 * соединениям, включая обычный TCP. Живой поток QUIC с тем же простоем не трогается, и DNS,
 * ответ на который ещё может прийти, тоже. */
static void t_dns_evict(void) {
    check(!full_table_evicts(0, 443, 130), "таблица полна — открытый TCP после 130 с тишины не вытесняется");
    check(full_table_evicts(1, 443, IDLE_EVICT_S + 10), "I-055: стенд — молчащий дольше 120 с вытесняется");
    check(full_table_evicts(1, 53, 15), "I-055: таблица полна — молчащий 15 с поток DNS уступает место");
    check(!full_table_evicts(1, 443, 15), "I-055: поток UDP не на порт 53 с тем же простоем не вытесняется");
    check(!full_table_evicts(1, 53, 3), "I-055: поток DNS, молчащий 3 с, не вытесняется");
}

/* Поток UDP с заданным простоем и признаком ответа узла — через проход сроков. Возвращает, закрыл ли его
 * проход (слот свободен). */
static int udp_flow_closed(int idle_s, int replied, uint16_t sport) {
    struct conn *c = conn_new(&g_tun);
    if (!c) return -1;
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = -1;
    c->is_udp = 1;
    c->key = cli_key();
    c->key.proto = 17;
    c->key.sport = sport;
    c->key.dport = 6881;
    c->last = g_now_s - idle_s;
    c->udp_replied = (uint8_t)replied;
    __atomic_store_n(&c->done, 1, __ATOMIC_RELEASE);
    conn_link(c);
    int closed = conn_deadlines(c, &g_tun, now_ns()) != 0 && !c->used;
    if (c->used) conn_drop(c);
    dev_drain(NULL);
    return closed;
}

/* Неотвеченный поток UDP держится UDP_UNREPLIED_S, а не IDLE_EVICT_S. DHT торрента и QUIC без ответа
 * открывали по потоку (и связи с узлом) на каждый новый адрес и держали их по 120 с: при 50 в секунду —
 * шесть тысяч дескрипторов, а у службы роутера их 4096, и выход переставал открывать соединения
 * (tests/vless-soak.sh, UDP_SPRAY=50 NOFILE=4096). */
static void t_udp_unreplied(void) {
    check(udp_flow_closed(UDP_UNREPLIED_S + 5, 0, 30001) == 1,
          "UDP без ответа узла: тишина дольше 30 с — поток закрыт, связь отпущена");
    check(udp_flow_closed(UDP_UNREPLIED_S - 10, 0, 30002) == 0,
          "  тишина 20 с — поток без ответа ещё живёт (ответ мог задержаться)");
    check(udp_flow_closed(UDP_UNREPLIED_S + 5, 1, 30003) == 0,
          "  поток, которому узел отвечал, тишину в 35 с переживает (игра, звонок)");
    check(udp_flow_closed(IDLE_EVICT_S + 5, 1, 30004) == 1,
          "  и отвечавший закрывается по общему простою 120 с, как прежде");
}

/* Предел дескрипторов: мягкий не ниже жёсткого, а у кого есть право — жёсткий поднят до fs.nr_open ядра
 * (служба роутера наследует от procd 4096, и выход упирался в EMFILE). */
static void t_nofile_raise(void) {
    struct rlimit was;
    getrlimit(RLIMIT_NOFILE, &was);
    struct rlimit low = { 256, was.rlim_max };
    setrlimit(RLIMIT_NOFILE, &low);
    unsigned long got = stack_nofile_raise();
    struct rlimit now;
    getrlimit(RLIMIT_NOFILE, &now);
    check(got == (unsigned long)now.rlim_cur && now.rlim_cur >= was.rlim_max,
          "NOFILE: мягкий предел поднят не ниже прежнего жёсткого");
    unsigned long nr = 0;
    FILE *f = fopen("/proc/sys/fs/nr_open", "r");
    if (f) { if (fscanf(f, "%lu", &nr) != 1) nr = 0; fclose(f); }
    /* UID 0 in a build sandbox need not have CAP_SYS_RESOURCE (bit 24). */
    unsigned long long caps = 0;
    f = fopen("/proc/self/status", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "CapEff: %llx", &caps) == 1) break;
        fclose(f);
    }
    if ((caps & (1ULL << 24)) && nr) {
        /* Под root: жёсткий предел ниже nr_open (как у procd) поднимается до nr_open. */
        struct rlimit cap = { 4096, 4096 };
        setrlimit(RLIMIT_NOFILE, &cap);
        got = stack_nofile_raise();
        getrlimit(RLIMIT_NOFILE, &now);
        check(got == nr && now.rlim_cur == nr && now.rlim_max == nr,
              "NOFILE: под root жёсткий 4096 (procd) поднят до fs.nr_open");
    } else {
        printf("  (NOFILE: без CAP_SYS_RESOURCE или nr_open — привилегированная проверка пропущена)\n");
    }
}

/* Пул запасных: готовая сессия отдаётся соединению, и слот после этого пуст. Жило в
 * tests/devupmatch.c вместе с проверкой самоуказателей; самоуказатели теперь чинит транспорт
 * (xhttp_moved) по вызову дайлера (vl_take), и их проверка осталась там, на настоящем
 * транспорте, а слот пула — забота стека, и проверяется здесь. */
static void t_spare_slot(void) {
    static struct vl_sess spare;
    memset(&spare, 0, sizeof(spare));
    spare.t.link.fd = -1;
    struct spare *sp = &g_spares[0];
    struct spare save = *sp;
    sp->sess = &spare;
    sp->state = SPARE_READY;
    sp->born_ns = now_ns();
    static struct vl_sess out;
    memset(&out, 0, sizeof(out));
    check(spare_checkout(&out) == 0, "пул запасных: готовая сессия взята");
    check(sp->state == SPARE_EMPTY, "пул запасных: слот освобождён");
    *sp = save;
}


/* Событие epoll прежнего владельца слота. События берутся из epoll_wait ДО разбора порции из
 * TUN; если порция освободила соединение и тут же новый SYN занял тот же слот (запасная сессия
 * делает его не pending), цикл применял старое событие к новому соединению и читал его свежую
 * связь — блокирующую и пустую: поток цикла вставал до срока соединения. Цикл пропускает
 * соединение, родившееся в этом же витке (c->born_turn == g_turn). Сам цикл здесь не гоняется,
 * проверяется то, на чём пропуск держится: слот помнит виток своего рождения. */
static void t_born_turn(void) {
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    g_turn = 41;
    c = sock_conn(CLI_PORT, SRV_IP);
    check(c && c->born_turn == 41, "виток рождения: новое TCP-соединение помнит свой виток");
    g_turn = 42;
    check(c && c->born_turn != g_turn, "виток рождения: в следующем витке событие уже его собственное");
    if (c) {
        wait_ready(c, 2000);
        conn_drop(c);
    }
}

/* Сторона клиента — сокет (conn_accept): данные клиента доходят до дайлера байт в байт (порциями под одну
 * запись TLS), ответ дайлера — клиенту в сокет, закрытие клиентом (FIN) — после данных, не раньше. */
static void t_sock_path(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "сокет клиента: соединение не открылось"); return; }
    int cfd = cli_fd(c);
    static unsigned char up[50000], down[12000 + 64];

    /* Вверх: размер не кратен порции, заголовок VLESS клеится к первой. */
    up_fill(up, sizeof up, 0);
    int calls = g_send_calls;
    cli_put(c, up, sizeof up);
    cli_pump(c);
    check(g_sent_n == 26 + sizeof up && memcmp(g_sent + 26, up, sizeof up) == 0 && srv_pending(c) == 0,
          "conn_accept: 50000 байт клиента дошли до дайлера байт в байт (заголовок 26 + данные)");
    check(g_send_calls - calls == 4 && g_send_last_n <= SOCK_SEND_CHUNK,
          "  порциями SOCK_SEND_CHUNK под одну запись TLS: четыре отправки, а не по 1,4 КБ");

    /* Вниз: три чтения у узла — одна запись в сокет клиента. */
    g_stream_pos = 0;
    g_recv_rep = 3; g_recv_rep_n = 4000;
    drain_conn(c, &g_tun);
    size_t got = cli_get(cfd, down, sizeof down);
    check(got == 12000 && stream_bad(down, got, 0) == 0 && c->rtx.len == 0,
          "conn_accept: ответ дайлера — 12000 байт — дошёл до клиента в сокете целиком и по порядку");
    g_recv_rep = 0;

    /* Клиент закрыл свою половину: дописанное до FIN дошло, FIN — после него. */
    static unsigned char tail[700];
    up_fill(tail, sizeof tail, 50000);
    g_sent_n = 0;
    cli_put(c, tail, sizeof tail);
    shutdown(cfd, SHUT_WR);
    cli_pump(c);
    check(c->used && g_sent_n == sizeof tail && memcmp(g_sent, tail, sizeof tail) == 0 && c->client_fin,
          "клиент закрыл половину (FIN): данные до него ушли узлу, затем отмечено client_fin");
    /* Ответ сервера клиенту после его FIN ещё идёт (I-319). */
    g_recv_rep = 1; g_recv_rep_n = 500; g_stream_pos = 0;
    drain_conn(c, &g_tun);
    check(cli_get(cfd, down, sizeof down) == 500 && stream_bad(down, 500, 0) == 0,
          "  а ответ узла клиенту после его FIN доходит (I-319)");
    g_recv_rep = 0;
    conn_drop(c);
}

/* SERVER_FIRST_MS: сервер говорит первым (SSH, SMTP), клиент молчит. VLESS сообщает узлу назначение только
 * в заголовке запроса, поэтому стек обязан сам послать один заголовок через SERVER_FIRST_MS, один раз и без
 * кадра Vision (как клиент Xray). Прежде такой поток не открывался: узел ждал заголовка, клиент приветствия. */
static void server_first(const char *flow, size_t header_n) {
    snprintf(g_node.flow, sizeof(g_node.flow), "%s", flow);
    struct flow_key k = cli_key();
    struct conn *c = conn_find(&k);
    if (c) conn_drop(c);
    c = sock_conn(CLI_PORT, SRV_IP);
    if (!c || wait_ready(c, 2000) != 0) {
        check(0, "сервер первым: тестовое соединение не открылось");
        if (c) conn_drop(c);
        g_node.flow[0] = 0;
        return;
    }
    char what[128];
    int calls = g_send_calls;
    conn_deadlines(c, &g_tun, c->estab_ns + (SERVER_FIRST_MS / 2) * 1000000ull);
    snprintf(what, sizeof(what), "сервер первым%s: до %d мс ничего не отправлено",
             flow[0] ? ", Vision" : "", SERVER_FIRST_MS);
    check(g_send_calls == calls, what);
    conn_deadlines(c, &g_tun, c->estab_ns + (SERVER_FIRST_MS + 50) * 1000000ull);
    const struct vl_sess *vs = SESS(c);
    snprintf(what, sizeof(what), "сервер первым%s: затем один заголовок в %zu байт",
             flow[0] ? ", Vision" : "", header_n);
    check(g_send_calls == calls + 1 && g_send_last_n == header_n && vs->header_sent, what);
    conn_deadlines(c, &g_tun, c->estab_ns + (SERVER_FIRST_MS + 100) * 1000000ull);
    snprintf(what, sizeof(what), "сервер первым%s: и только один раз", flow[0] ? ", Vision" : "");
    check(g_send_calls == calls + 1, what);
    conn_drop(c);
    g_node.flow[0] = 0;
}

static void t_server_first(void) {
    server_first("", 26);                    /* версия, UUID, без доп., команда, порт, IPv4 */
    server_first("xtls-rprx-vision", 44);    /* плюс дополнение flow: 0a 10 "xtls-rprx-vision" */
}

/* Место у узла (dialer_ops.room) ограничивает чтение сокета клиента: нет места — не читаем, данные ждут в
 * сокете (окно клиенту держит ядро); есть — читаем не больше места за раз. Прежде место объявлялось клиенту
 * окном в пакетах, и выгрузка против окна HTTP/2 в 94 КБ стоила таймаутов повтора. */
static void t_room_window(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "место у узла: тестовое соединение не открылось"); return; }
    static unsigned char d[20000];
    up_fill(d, sizeof d, 0);

    g_room = 0;
    int calls = g_send_calls;
    cli_put(c, d, 1000);
    cli_pump(c);
    check(!sock_want_read(c) && g_send_calls == calls && srv_pending(c) == 1000,
          "место у узла: места нет — сокет клиента не читается, данные ждут в нём");

    ((struct vl_sess *)SESS(c))->header_sent = 1;           /* заголовок считаем ушедшим: размеры — одни данные */
    g_room = 5000;
    g_send_max_n = 0;
    g_sent_n = 0;
    cli_put(c, d + 1000, sizeof d - 1000);
    check(sock_want_read(c), "место у узла: место есть — сокет читается");
    cli_pump(c);
    check(g_send_calls - calls >= 4 && g_send_max_n <= 5000 && g_sent_n == sizeof d &&
          memcmp(g_sent, d, sizeof d) == 0 && srv_pending(c) == 0,
          "место у узла: 5000 — за один раз узлу не больше места (не меньше четырёх отправок), 20000 байт целы");
    g_room = -1;
    conn_drop(c);
}

/* Пустое чтение не значит «сокет пуст»: у связи съеден служебный кадр (билет сессии TLS, WINDOW_UPDATE
 * HTTP/2), а за ним в сокете лежат данные. Чтение стоит в epoll по фронту — нового события на эти данные
 * не будет, — поэтому проход проверяет сокет poll'ом и читает дальше. Здесь сокет «готов» (байт в канале
 * сессии), и данные после пустого чтения обязаны дойти до клиента в том же проходе. */
static void t_empty_read(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "пустое чтение: тестовое соединение не открылось"); return; }
    g_stream_pos = 0;
    g_recv_empty = 1;
    g_recv_rep = 3; g_recv_rep_n = 4000;
    drain_conn(c, &g_tun);
    g_recv_empty = 0;
    static unsigned char b[12000 + 64];
    size_t got = cli_get(cli_fd(c), b, sizeof b);
    check(got == 12000 && stream_bad(b, got, 0) == 0,
          "пустое чтение (служебный кадр) при готовом сокете: данные за ним дошли в том же проходе");
    g_recv_rep = 0;
    conn_drop(c);
}

/* Дайлер-нарушитель: разбор отдаёт прочитанное дважды — как накопитель, отдающий накопленное плюс прочитанное. */
static int dup_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                       dialer_emit_fn emit, void *arg) {
    (void)ctx; (void)sess; (void)udp;
    /* Сколько раз отдать прочитанное, чтобы проход вышел за запас кольца (CLIENT_ROOM_RESERVE) при чтении
     * 18000 байт: запас считается от буфера чтения стека (DOWN_BUF), а не от записи. */
    for (int k = 0; k < (int)(CLIENT_ROOM_RESERVE / 18000) + 1; k++)
        if (emit(arg, d, n) != 0) return -1;
    return 0;
}

/* Склейка записей клиенту (R-147): порция чтений у узла уходит в сокет клиента ОДНОЙ записью (writev по кольцу
 * недописанного), а не записью на каждое чтение: вызов и отправка TCP на каждые 16 КБ дороже копии в кольцо.
 * Проверяются и перенос через край кольца (вторая порция идёт через его конец — writev с двумя кусками), и
 * порядок, и то, что прочитанное у узла не теряется. */
static void t_tx_batch(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "склейка записей: тестовое соединение не открылось"); return; }
    static unsigned char b[40000 + 64];
    g_stream_pos = 0;
    size_t pos = 0;

    g_recv_rep = 10; g_recv_rep_n = 4000;
    /* Канал «сессии» пуст на время прохода: с непрочитанным байтом poll видит готовность всегда, и порция
     * не кончалась бы, пока чтения не упрутся в свой предел. */
    unsigned char hold;
    int held = read(g_sess_pipe[0], &hold, 1) == 1;
    g_poll_calls = 0;
    g_writev_calls = 0;
    drain_conn(c, &g_tun);
    int polls = g_poll_calls;
    if (held && write(g_sess_pipe[1], &hold, 1) != 1) check(0, "канал сессии не восстановлен");
    size_t got = cli_get(cli_fd(c), b, sizeof b);
    check(polls <= 1, "чтение у узла: десять чтений подряд — не больше одного poll (на конце порции, не на каждом чтении)");
    check(got == 40000 && stream_bad(b, got, pos) == 0, "склейка: все 40000 байт дошли по порядку и без порчи");
    check(g_writev_calls == 1, "склейка: десять чтений у узла — одна запись в сокет клиента (один writev)");
    check(c->rtx.len == 0, "склейка: клиент принял всё — кольцо пусто");
    pos += got;

    /* Следующие порции — пока одна не ляжет через конец кольца; 40 КБ не требуют максимума. */
    uint32_t head = 0;
    int all_ok = 1, wrapped = 0;
    for (int k = 0; k < 64 && !wrapped; k++) {
        head = c->rtx.head;
        wrapped = head + 40000 > c->rtx.cap;
        g_recv_rep = 10; g_recv_rep_n = 4000;
        g_writev_calls = 0;
        drain_conn(c, &g_tun);
        got = cli_get(cli_fd(c), b, sizeof b);
        if (got != 40000 || stream_bad(b, got, pos) != 0 || g_writev_calls != 1) all_ok = 0;
        pos += got;
    }
    check(all_ok, "склейка: порция через конец кольца уходит одной записью и без порчи");
    check(wrapped && c->rtx.head < head && c->rtx.cap == 2 * RTX_START,
          "склейка: проверка идёт через край кольца");

    /* Договор дайлера: за проход не больше запаса кольца (CLIENT_ROOM_RESERVE). Верная раздача — тишина,
     * раздача вдвое больше прочитанного (накопитель, как был у ss и vmess) — строка в журнале и счёт. */
    check(g_overemit == 0, "договор дайлера: порция в рамках запаса — нарушений нет");
    /* Нарушение договора: один проход отдаёт прочитанные 18000 байт столько раз, что выходит за запас. */
    struct dialer_ops over = *g_dl->ops;
    over.deliver = dup_deliver;
    struct dialer over_dl = *g_dl;
    over_dl.ops = &over;
    const struct dialer *real_dl = g_dl;
    g_dl = &over_dl;
    g_recv_rep = 1; g_recv_rep_n = 18000;
    drain_conn(c, &g_tun);
    g_dl = real_dl;
    check(g_overemit == 1, "договор дайлера: проход отдал больше запаса кольца — нарушение сосчитано и названо");
    (void)cli_get(cli_fd(c), b, sizeof b);                  /* поток испорчен намеренно — только вычерпать сокет */
    g_recv_rep = 0;
    conn_drop(c);
}

/* Живая запись второй связи (I-534): пока в её очереди есть байты, на дескрипторе стоит EPOLLOUT — иначе остаток
 * ждал бы ответа сервера, а сервер ждёт остаток. Опустела — EPOLLOUT снят. */
static void t_aux_out(void) {
    struct conn *c = open_conn();
    int sp[2], ep = epoll_create1(0);
    if (!c || socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0 || ep < 0) {
        check(0, "вторая связь, очередь: тестовое соединение, пара или epoll");
        return;
    }
    struct epoll_event ev[4];
    g_aux_fd = sp[0];
    g_aux_pending = 100;
    aux_sync(ep, c);
    int n = epoll_wait(ep, ev, 4, 0);
    check(c->aux == sp[0] && n == 1 && (ev[0].events & EPOLLOUT) && (ev[0].data.u32 & AUX_BIT),
          "вторая связь, очередь: есть неотправленное — на связи стоит EPOLLOUT и будит цикл");
    g_aux_pending = 0;
    aux_sync(ep, c);
    check(c->aux_out == 0 && epoll_wait(ep, ev, 4, 0) == 0,
          "вторая связь, очередь: очередь опустела — EPOLLOUT снят, цикл не будят");
    g_aux_fd = -1;
    aux_sync(ep, c);
    close(ep);
    close(sp[0]);
    close(sp[1]);
    conn_drop(c);
}

/* Вторая связь дайлера (xhttp: ответы на выгрузку) стоит в epoll цикла. Прежде освободившееся ответом место
 * замечалось, лишь когда цикл просыпался по пакету клиента, а клиент, которому отказано в окне, молчит до
 * своего таймера: выгрузка packet-up шла кусками «окно, пауза». Теперь событие связи сливает её, и сокет
 * клиента, ждавший места у узла, читается со следующим проходом сроков — без нового события на сокете (оно
 * по фронту, второго не будет). */
static void t_aux_wake(void) {
    struct conn *c = open_conn();
    if (!c) { check(0, "вторая связь: тестовое соединение не открылось"); return; }
    int ap[2], ep = epoll_create1(0);
    if (pipe(ap) != 0 || ep < 0) { check(0, "вторая связь: канал или epoll"); return; }
    struct epoll_event ev[4];
    unsigned char d[100];
    memset(d, 'u', sizeof(d));

    g_room = 0;
    cli_put(c, d, sizeof(d));
    cli_pump(c);
    check(!sock_want_read(c) && g_sent_n == 0, "вторая связь: места у узла нет — клиент не читается, данные ждут в сокете");

    g_aux_fd = ap[0];
    aux_sync(ep, c);
    check(c->aux == ap[0], "вторая связь: дескриптор, названный дайлером, поставлен в epoll");
    aux_sync(ep, c);
    check(epoll_wait(ep, ev, 4, 0) == 0, "вторая связь: пока ответов нет, цикл не будят");

    if (write(ap[1], "x", 1) != 1) return;
    int n = epoll_wait(ep, ev, 4, 0);
    check(n == 1 && (ev[0].data.u32 & AUX_BIT) && (ev[0].data.u32 & ~AUX_BIT) == (uint32_t)(c - g_conns),
          "вторая связь: ответ на выгрузку будит цикл событием этого соединения");
    g_room_on_aux = 60000;
    g_aux_drains = 0;
    g_turn++;
    aux_event(ep, c);
    check(g_aux_drains == 1 && sock_want_read(c),
          "вторая связь: слив по событию — место выросло, сокет клиента снова читается без нового события на нём");
    conn_deadlines(c, &g_tun, c->estab_ns + 1);
    check(g_sent_n == 26 + sizeof(d) && memcmp(g_sent + 26, d, sizeof(d)) == 0 && srv_pending(c) == 0,
          "вторая связь: проход сроков дочитал клиента — 100 байт ушли узлу");

    /* Связь, которую дайлер слушать больше не просит, снимается навсегда. */
    if (write(ap[1], "x", 1) != 1) return;
    g_aux_rc = -1;
    aux_event(ep, c);
    check(c->aux == -2, "вторая связь: отказ слива — слушать её больше не будем");
    if (write(ap[1], "x", 1) != 1) return;
    aux_sync(ep, c);
    check(c->aux == -2 && epoll_wait(ep, ev, 4, 0) == 0,
          "вторая связь: снятая связь заново в epoll не ставится и не будит цикл");
    g_aux_rc = 0;

    /* Связи у сессии нет (-1): с epoll снимается, если стояла. */
    c->aux = -1;
    aux_sync(ep, c);
    check(c->aux == ap[0], "вторая связь: после снятия слежка возобновляется при новом соединении");
    g_aux_fd = -1;
    aux_sync(ep, c);
    check(c->aux == -1, "вторая связь: дайлер связи больше не называет — с epoll снята");

    g_room = -1;
    close(ep);
    close(ap[0]);
    close(ap[1]);
    conn_drop(c);
}

/* Порции клиента узлу (sock_read): читаем крупно, отдаём по SOCK_SEND_CHUNK — столько, сколько с обёртками
 * дайлера ложится в ОДНУ запись TLS. Транспорт, который режет запись сам (xhttp packet-up), получает
 * порцию крупнее: меньше POST на тот же трафик. Но только когда заголовок VLESS уже ушёл и у узла нет flow:
 * Vision держит кадр в одной записи, а заголовок клеится к данным в буфер TUNNEL_BUF. */
static void t_sock_chunks(void) {
    static unsigned char d[60000];
    up_fill(d, sizeof d, 0);
    struct conn *c = open_conn();
    if (!c) { check(0, "порции узлу: тестовое соединение не открылось"); return; }

    /* Первая отправка несёт заголовок (он клеится к данным в буфер TUNNEL_BUF): потолок прежний,
     * даже у транспорта с большой записью. */
    g_big_write = 1;
    struct vl_sess *vs = SESS(c);
    uint8_t was = vs->header_sent;
    vs->header_sent = 0;
    check(vless_dialer.up_max(&g_node, vs) == 0, "порции узлу: пока заголовок не ушёл, потолок прежний");
    vs->header_sent = 1;
    check(vless_dialer.up_max(&g_node, vs) == TUNNEL_GATHER_MAX, "порции узлу: заголовок ушёл — большой потолок");
    vs->header_sent = was;
    int calls;
    vs->header_sent = 1;                                    /* заголовок считаем ушедшим */

    /* Заголовок ушёл, flow нет: все 60000 байт — одна отправка. */
    g_sent_n = 0;
    calls = g_send_calls;
    cli_put(c, d, sizeof d);
    cli_pump(c);
    check(g_send_calls == calls + 1 && g_send_last_n == 60000 && g_sent_n == 60000 &&
          memcmp(g_sent, d, sizeof d) == 0,
          "порции узлу: packet-up без flow — 60000 байт одной отправкой, байт в байт");

    /* Backpressure: the saved tail must use the same gather size once writable. */
    g_send_rc = H2_EWINDOW;
    cli_put(c, d, sizeof d);
    cli_pump(c);
    check(c->early_n == sizeof d, "большая запись: удержан весь хвост");
    g_send_rc = 0;
    calls = g_send_calls;
    g_sent_n = 0;
    check(!early_flush(c) && g_send_calls == calls + 1 && g_sent_n == sizeof d &&
          !memcmp(g_sent, d, sizeof d), "большая запись: хвост одной отправкой без потери байтов");

    /* Транспорт без большой записи: порции SOCK_SEND_CHUNK. */
    g_big_write = 0;
    g_sent_n = 0;
    calls = g_send_calls;
    cli_put(c, d, sizeof d);
    cli_pump(c);
    check(g_send_calls - calls == 4 && g_send_last_n <= UP_MAX && g_sent_n == 60000 &&
          memcmp(g_sent, d, sizeof d) == 0,
          "порции узлу: транспорт без большой записи — не крупнее UP_MAX, поток цел");

    /* Узел с flow (Vision): даже при большой записи транспорта — прежний потолок. */
    g_big_write = 1;
    snprintf(g_node.flow, sizeof(g_node.flow), "xtls-rprx-vision");
    calls = g_send_calls;
    cli_put(c, d, sizeof d);
    cli_pump(c);
    check(g_send_calls - calls >= 4 && g_send_last_n <= UP_MAX + 2048,
          "порции узлу: узел с flow (Vision) большой записи не получает");
    g_node.flow[0] = 0;
    g_big_write = 0;
    conn_drop(c);
}

/* ==== ПУЛ УЗЛОВ ВЫХОДА И СБРОС СОЕДИНЕНИЙ (src/tunnel/pool.c) ================================
 *
 * ЧТО ПРОВЕРЯЕТСЯ. Две половины одной задачи (узел умер, а соединения через него висят):
 *
 *   стек (src/tunnel/stack.c) — связь с узлом ОБОРВАНА (RST узла, срок ядра) — клиенту RST, а не
 *   FIN, и слежке за узлом сказано lost; узел закрыл связь штатно (FIN) — клиенту FIN, как прежде;
 *   отправка узлу не удалась — RST, а не молчаливое закрытие; данные на соединение, которого нет в
 *   таблице (клиент выхода перезапустился), — RST; порог молчания встаёт на сокет связи
 *   (TCP_USER_TIMEOUT, keepalive); узел соединения больше не активен — RST, а соединения живого
 *   узла не тронуты;
 *
 *   пул (src/tunnel/pool.c) — раздача by: site держит сайт на одном узле и не двигает сайты живых
 *   узлов, когда один лёг; connection делит поровну; мёртвый узел заменяется следующим свободным
 *   кандидатом (занятые пропускаются), пустой слот находит узел сам; запасная связь годится только
 *   своему слоту (site) или переезжает с соединением на свой узел (connection); серия отказов и
 *   обрыв зовут проверку раньше срока; файл состояния называет активные узлы.
 *
 * КАК. Стенд включает pool.c целиком, как и stack.c (всё нужное в них статическое; отдельным стендом
 * с #include это было бы ещё одно нарушение храповика tests/buildmatch.sh), а протокол под пулом —
 * поддельный дайлер: его связь — настоящий TCP через петлю к слушателю стенда, поэтому RST и FIN
 * узла — настоящие, и состояние сокета (TCP_INFO) стек спрашивает у ядра, а не у подделки.
 * Устройство — та же сокетная пара. Проверка узла — флаг alive у подделки.
 * Само молчание узла (ядро обрывает связь по порогу) здесь не воспроизвести — петля пакетов не
 * теряет; его гоняет tests/run-silence.sh в сетевом пространстве. */

/* ---- поддельный протокол: узел и связь ------------------------------------------------------ */

struct fnode { char name[16]; char host[16]; int alive; int delay_ms; int flaky; int calls; };
static struct fnode g_fn[80];

struct fsess { int fd; const struct fnode *node; int flow_opens; };

static int g_lfd = -1;
static uint16_t g_lport;
static pthread_mutex_t g_srv_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_srv[256];
static const struct fnode *g_srv_node[256];
static int g_srv_n;

static const char *f_peer(const void *ctx) { return ((const struct fnode *)ctx)->host; }
static void f_describe(const void *ctx, char *out, size_t n) {
    snprintf(out, n, "%s", ((const struct fnode *)ctx)->name);
}
static const char *f_strerror(int rc) { (void)rc; return "подмена"; }
static int f_connect(const void *ctx, void *sess, int t) {
    (void)t;
    const struct fnode *n = ctx;
    struct fsess *s = sess;
    if (!n->alive) return TR_ECONNECT;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(g_lport) };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0) return TR_ECONNECT;
    int a = accept(g_lfd, NULL, NULL);
    pthread_mutex_lock(&g_srv_mu);
    g_srv_node[g_srv_n] = n;
    g_srv[g_srv_n++] = a;
    pthread_mutex_unlock(&g_srv_mu);
    s->fd = fd;
    return 0;
}
static void f_take(void *dst, void *src) {
    struct fsess *d = dst, *s = src;
    d->fd = s->fd;
    s->fd = -1;
}
static void f_close(void *sess) {
    struct fsess *s = sess;
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
}
static void f_clear(void *sess) {
    struct fsess *s = sess;
    s->fd = -1;
    s->node = NULL;
    s->flow_opens = 0;
}
static int f_fd(const void *sess) { return ((const struct fsess *)sess)->fd; }
static int f_has_data(const void *sess) { (void)sess; return 0; }
static int f_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    (void)k; (void)udp;
    struct fsess *s = sess;
    s->node = ctx;
    s->flow_opens++;
    return 0;
}
static int f_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                  const unsigned char *d, size_t n) {
    (void)ctx; (void)k; (void)udp;
    struct fsess *s = sess;
    return send(s->fd, d, n, MSG_NOSIGNAL) == (ssize_t)n ? SEND_OK : SEND_FATAL;
}
static size_t f_dgram_frame(const unsigned char *p, size_t n, unsigned char *out, size_t cap) {
    if (n + 2 > cap) return 0;
    out[0] = (unsigned char)(n >> 8);
    out[1] = (unsigned char)n;
    memcpy(out + 2, p, n);
    return n + 2;
}
static int f_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct fsess *s = sess;
    *got = 0;
    ssize_t r = recv(s->fd, buf, cap, MSG_DONTWAIT);
    if (r > 0) { *data = buf; *got = (size_t)r; return 0; }
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
    return -1;
}
static int f_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                     dialer_emit_fn emit, void *arg) {
    (void)ctx; (void)sess; (void)udp;
    return emit(arg, d, n);
}

static const struct dialer_ops f_ops = {
    .name = "подмена", .caps = DC_PRECONNECT, .sess_size = sizeof(struct fsess),
    .peer = f_peer, .describe = f_describe, .strerror = f_strerror, .connect = f_connect,
    .take = f_take, .close = f_close, .clear = f_clear, .fd = f_fd, .has_data = f_has_data,
    .flow_open = f_flow_open, .send = f_send, .dgram_frame = f_dgram_frame, .read = f_read,
    .deliver = f_deliver,
};

static int f_probe(const void *node, int t, char *why, size_t n) {
    (void)t;
    struct fnode *fn = (struct fnode *)node;
    int dl = fn->delay_ms;
    /* flaky — каждая третья проба узла не проходит (потери 33 % при трёх пробах круга). */
    int lost = fn->flaky && __atomic_add_fetch(&fn->calls, 1, __ATOMIC_RELAXED) % 3 == 0;
    if (dl > 0) {
        struct timespec ts = { dl / 1000, (long)(dl % 1000) * 1000000L };
        nanosleep(&ts, NULL);
    }
    if (fn->alive && !lost) return 0;
    snprintf(why, n, "узел стенда молчит");
    return -1;
}
static const char *f_name(const void *node) { return ((const struct fnode *)node)->name; }
static const struct pool_proto f_proto = { .ops = &f_ops, .probe = f_probe, .name = f_name, .tag = "pm" };

static int g_sel[80] = { 0, 1, 2, 3, 4 };

static int g_pick, g_tol = -1;
static void geo_wait(void);

/* Пул заново: active слотов, кандидаты 0..ncand-1, первый — узел 0; выбор — g_pick и g_tol. */
static void pool_new(int active, int by, int ncand, const char *out) {
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    /* Fixture-only reinitialization must quiesce detached geo readers. */
    geo_wait();
    pthread_mutex_lock(&g_pl.mu);
    int geo_busy = g_pl.geo_busy;
    pthread_mutex_unlock(&g_pl.mu);
    if (geo_busy) { check(0, "pool fixture: geo worker quiesced"); abort(); }
    free(g_pl.slot);
    memset(&g_pl.cf, 0, sizeof g_pl.cf);
    g_pl.said_up = 0;
    g_pl.why[0] = '\0';
    struct pool_cfg pc = {
        .proto = &f_proto, .nodes = g_fn, .stride = sizeof(struct fnode), .sel = g_sel,
        .sel_n = (size_t)ncand, .first = 0, .checked = 1, .active = active, .by = by,
        .interval_s = 60, .silence_s = 20, .out = out, .pick = g_pick, .tolerance_ms = g_tol,
    };
    const struct dialer *d = pool_setup(&pc);
    g_spare_want = 0;
    stack_setup(d);
}

/* Deliver the protocol verdict only after two real latency rebalances. This
 * fixes the interleaving at the unlocked probe, without timers or a second watcher. */
static struct pl_slot watch_returned;
static int watch_return_probe(const void *p, int t, char *why, size_t n) {
    int rc = f_probe(p, t, why, n);
    struct pl_slot *sl = &g_pl.slot[0];
    unsigned gen = sl->gen;
    check(p == &g_fn[0] && sl->node == 0, "watch: проверка началась на A");
    for (int target = 1; target >= 0; --target) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.lat[target] = 1;
        g_pl.lat[1-target] = 200;
        pthread_mutex_unlock(&g_pl.mu);
        pl_lat_rebalance();
        check(sl->up && sl->node == target && sl->gen == ++gen,
              target ? "watch: слот пересел A → B" : "watch: слот вернулся B → A в новом поколении");
    }
    watch_returned = *sl;
    return rc;
}

static void t_pool_watch_generation(void) {
    static const struct pool_proto proto = { .ops = &f_ops, .probe = watch_return_probe, .name = f_name };
    int saved_pick = g_pick;
    g_pick = POOL_PICK_LATENCY;
    pool_new(1, BY_CONNECTION, 2, NULL);
    g_pick = saved_pick;
    struct pl_slot *sl = &g_pl.slot[0];
    g_pl.cf.proto = &proto;
    for (int ok = 0; ok <= 1; ++ok) {
        g_fn[0].alive = ok;
        pthread_mutex_lock(&g_pl.mu);
        pl_kick(0); /* A successful kicked check would increment unproven, even in the same ms. */
        int i = pl_next();
        pthread_mutex_unlock(&g_pl.mu);
        pl_check(i);
        check(sl->node == 0 && sl->up && sl->gen == watch_returned.gen &&
              !sl->fails && !sl->unproven && sl->due == watch_returned.due &&
              sl->checked_at == watch_returned.checked_at,
              ok ? "watch: поздний успех не приписан вернувшемуся A" :
                   "watch: поздний отказ не приписан вернувшемуся A");
    }
    /* No rebind: on the very same returned generation a failure schedules
     * confirmation, then a success clears it and restores the normal interval. */
    g_pl.cf.proto = &f_proto;
    g_fn[0].alive = 0;
    pl_check(0);
    check(sl->up && sl->gen == watch_returned.gen && sl->fails == 1 &&
          sl->due == sl->checked_at + PL_CONFIRM_S * 1000ull, "watch: текущий отказ требует подтверждения");
    g_fn[0].alive = 1;
    pl_check(0);
    check(sl->up && sl->gen == watch_returned.gen && !sl->fails &&
          sl->due == sl->checked_at + g_pl.cf.interval_s * 1000ull, "watch: текущий успех снимает отказ");
}

static int health_result;
static struct pl_sess *health_rx;
static int health_emit(void *arg, const unsigned char *p, size_t n) {
    (void)arg; (void)p; (void)n;
    return 0;
}
static int f_health(const void *p, int t, char *why, size_t n, int (*cancel)(void *), void *arg) {
    (void)p; (void)t; (void)cancel; (void)arg;
    snprintf(why, n, "синтетическая проба");
    if (health_rx) pl_deliver(NULL, health_rx, 0, (const unsigned char *)"x", 1, health_emit, NULL);
    return health_result;
}
static unsigned f_ext_port(const void *p) { (void)p; return 443; }
static void t_pool_watch_extension(void) {
    struct pool_watch_extensions ext = {
        .size = sizeof(ext), .version = POOL_WATCH_EXT_VERSION, .health = f_health,
        .peer_port = f_ext_port, .peer_mark = 7, .watch_peer_path = 1,
    }, copy;
    check(pl_watch_copy(&copy, &ext) == 0 && copy.health == f_health &&
          copy.peer_port == f_ext_port && copy.peer_mark == 7 && copy.watch_peer_path == 1,
          "ABI: расширение сторожа полностью считывается");
    ext.size = offsetof(struct pool_watch_extensions, peer_port) + 1;
    check(pl_watch_copy(&copy, &ext) == 0 && copy.health == f_health && !copy.peer_port &&
          !copy.peer_mark && !copy.watch_peer_path, "ABI: неполный указатель и хвост не читаются");
    ext.size = sizeof(ext) + 32;
    check(pl_watch_copy(&copy, &ext) == 0 && copy.watch_peer_path == 1,
          "ABI: неизвестный хвост расширения не копируется");
    ext.version++;
    check(pool_run_with_extensions(NULL, NULL, NULL, &ext, NULL, NULL) == 1,
          "ABI: незнакомая версия отклоняется до запуска");
    check(pl_watch_copy(&copy, NULL) == 0 && !copy.health && !copy.watch_peer_path,
          "ABI: старый вход не включает расширение");
    /* The header alone may end at an unmapped page. At the second offset,
     * even version is inaccessible and must not be evaluated. */
    long sys_page = sysconf(_SC_PAGESIZE);
    check(sys_page > 0, "ABI: размер страницы доступен");
    if (sys_page <= 0) return;
    size_t page = (size_t)sys_page;
    unsigned char *mem = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(mem != MAP_FAILED, "ABI: память с защитной страницей");
    if (mem == MAP_FAILED) return;
    if (mprotect(mem + page, page, PROT_NONE) != 0) { munmap(mem, 2 * page); check(0, "ABI: mprotect"); return; }
    ext.version = POOL_WATCH_EXT_VERSION;
    size_t n = offsetof(struct pool_watch_extensions, health);
    ext.size = n;
    memcpy(mem + page - n, &ext, n);
    check(pl_watch_copy(&copy, (const void *)(mem + page - n)) == 0 && !copy.health,
          "ABI: заголовок перед защитной страницей принимается");
    n = sizeof(ext.size);
    memcpy(mem + page - n, &n, n);
    check(pool_run_with_extensions(NULL, NULL, NULL, (const void *)(mem + page - n), NULL, NULL) == 1,
          "ABI: размер без version отклоняется без чтения защитной страницы");
    munmap(mem, 2 * page);
}

static void t_pool_target_health(void) {
    pool_new(1, BY_CONNECTION, 2, NULL);
    g_pl.watch.health = f_health;
    struct pl_slot *sl = g_pl.slot;
    unsigned gen = sl->gen;
    health_result = 1;
    for (int i = 0; i < 3; i++) { sl->kick = 1; pl_check(0); }
    check(sl->up && sl->node == 0 && sl->gen == gen && sl->degraded && !sl->fails,
          "health: недоступность целей не сбрасывает узел и не ищет замену");
    health_result = -1;
    struct pl_sess *s = calloc(1, PL_HDR + sizeof(struct fsess));
    check(s != NULL, "health: память под сессию");
    if (!s) return;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_deliver(NULL, s, 0, (const unsigned char *)"x", 1, health_emit, NULL);
    free(s);
    sl->lost = 1;
    pl_check(0);
    check(sl->up && sl->gen == gen && !sl->fails, "health: полезные байты важнее пробы");
    health_result = 0;
    pl_check(0);
    check(sl->up && !sl->degraded, "health: успешная цель снимает деградацию");
    __atomic_store_n(&sl->rx_at, 0, __ATOMIC_RELAXED);
    health_result = -1;
    pl_check(0);
    check(sl->up && sl->fails == 1, "health: одиночный отказ не равен down");
    health_result = 0;
    pl_check(0);
    check(sl->up && sl->gen == gen && !sl->fails, "health: успех после одиночной потери снимает отказ");
    health_result = -1;
    pl_check(0);
    pl_check(0);
    check(sl->gen != gen, "health: подтверждённый отказ узла меняет поколение");
}

/* #56: узел VLESS отвечает на одиночную проверку, а рукопожатия клиентов молча рвёт. */
static void t_pool_health_unproven(void) {
    g_fn[0].alive = g_fn[1].alive = 1;
    pool_new(1, BY_CONNECTION, 1, NULL);
    g_pl.watch.health = f_health;
    health_result = 0;
    struct pl_slot *sl = g_pl.slot;
    struct pl_sess *s = calloc(1, PL_HDR + sizeof(struct fsess));
    check(s != NULL, "health: сессия для серии отказов");
    if (!s) return;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 0);
    pthread_mutex_unlock(&g_pl.mu);
    __atomic_store_n(&sl->rx_at, 0, __ATOMIC_RELAXED);
    for (int i = 0; i < PL_STREAK; i++) pl_seen(s, -1);
    pl_check(0);
    check(sl->up, "health: первая серия отказов при удачной проверке — узел ещё жив");
    for (int i = 0; i < PL_STREAK; i++) pl_seen(s, -1);
    pl_deliver(NULL, s, 0, (const unsigned char *)"x", 1, health_emit, NULL);
    pl_check(0);
    check(sl->up, "health: узел несёт полезные байты — серия отказов не приговор");
    __atomic_store_n(&sl->rx_at, 0, __ATOMIC_RELAXED);
    for (int i = 0; i < PL_STREAK; i++) pl_seen(s, -1);
    pl_check(0);
    check(!sl->up && strstr(g_pl.why, "соединения не открываются") != NULL,
          "health: две серии без единого соединения — узел мёртв, причина названа");
    free(s);
}

static void t_pool_explicit_refusal(void) {
    g_fn[0].alive = g_fn[1].alive = 1;
    pool_new(1, BY_CONNECTION, 2, NULL);
    g_pl.watch.health = f_health;
    struct pl_slot *sl = g_pl.slot;
    unsigned gen = sl->gen;
    struct pl_sess *s = calloc(1, PL_HDR + sizeof(struct fsess));
    check(s != NULL, "health: сессия для пробы с явным отказом");
    if (!s) return;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_deliver(NULL, s, 0, (const unsigned char *)"x", 1, health_emit, NULL);

    health_result = POOL_HEALTH_REFUSED;
    health_rx = s;
    pl_check(0);
    health_rx = NULL;
    check(sl->up && sl->node == 0 && sl->gen == gen && !sl->fails,
          "health: полезные байты во время пробы опровергают даже явный отказ");
    check((unsigned)pl_now_ms() - __atomic_load_n(&sl->rx_at, __ATOMIC_RELAXED) <= 2000u,
          "health: к началу следующей пробы предыдущие данные ещё свежи");
    g_fn[0].alive = 0;
    pl_check(0);
    check(sl->node == 1 && sl->up && sl->gen != gen,
          "health: один явный отказ без новых данных — сразу замена, без ожидания второго");
    free(s);
}

static void t_pool_peer_path(void) {
    pool_new(1, BY_CONNECTION, 2, NULL);
    struct pl_slot *sl = g_pl.slot;
    unsigned gen = sl->gen;
    struct peer_path old = {7, PEER_UP}, cut = {7, PEER_DOWN}, alternate = {9, PEER_UP};
    check(peer_transition(old, old, PEER_UP) == PEER_UNKNOWN &&
          peer_transition(old, alternate, PEER_UP) == PEER_UNKNOWN,
          "peer: посторонние сетевые события не дают down");
    check(peer_transition(old, cut, PEER_DOWN) == PEER_DOWN &&
          peer_transition(old, alternate, PEER_DOWN) == PEER_MOVED &&
          peer_transition(old, (struct peer_path){0}, PEER_DOWN) == PEER_UNKNOWN,
          "peer: потеря пути, смена интерфейса и неизвестность различимы");
    pl_path_commit(0, 0, gen - 1, cut, PEER_DOWN, 0);
    check(sl->up && sl->gen == gen, "peer: опоздавшее событие не сбрасывает новый слот");
    pl_path_commit(0, 0, gen, cut, PEER_DOWN, 0);
    check(!sl->up && sl->gen != gen && sl->replace_now && sl->due <= pl_now_ms(),
          "peer: подтверждённая потеря пути исключает слот до синтетической пробы");
}

static void t_pool_fast_recovery(void) {
    pool_new(1, BY_CONNECTION, 2, NULL);
    g_pl.watch.health = f_health;
    g_fn[0].alive = g_fn[1].alive = 0;
    struct pl_slot *sl = g_pl.slot;
    struct peer_path cut = {7, PEER_DOWN}, restored = {7, PEER_UP};
    pl_path_commit(0, 0, sl->gen, cut, PEER_DOWN, 0);
    pl_check(0);
    check(!sl->up && sl->quick_retry_ms == 2000 && sl->due - pl_now_ms() <= 1000,
          "retry: первый круг без резерва — повтор примерно через секунду");
    uint64_t before = sl->due;
    pl_path_commit(0, 0, sl->gen, restored, PEER_UNKNOWN, 1);
    check(sl->due < before && sl->route_epoch == 1, "retry: восстановление пути будит сторож");
    sl->due = pl_now_ms() + 2000;
    pl_path_commit(0, 0, sl->gen, restored, PEER_UNKNOWN, 1);
    check(sl->due > pl_now_ms() && sl->due <= sl->event_after,
          "retry: повторное событие ограничено интервалом");
    check(watch_retry_next(1000, 2) == 2000 && watch_retry_next(2000, 2) == 2000 &&
          watch_retry_next(2000, 20) == 4000 && watch_retry_next(16000, 20) == 30000 &&
          watch_retry_due(0, 2500, 1000) == 2750,
          "retry: экспонента, два потолка и минимальная пауза после долгой пробы");
    g_pl.recover_after = 0;
    g_fn[1].alive = 1;
    pl_check(0);
    check(sl->up && sl->node == 1 && !sl->quick_retry_ms, "retry: живой резерв возвращает выдачу");
}

static int down_snapshot_child(void) {
    alarm(5);
    int p[2];
    if (pipe2(p, O_NONBLOCK)) return 1;
    char fd[32];
    snprintf(fd, sizeof fd, "%d", p[1]);
    if (setenv("STEER_EVENT_FD", fd, 1)) return 1;
    pool_new(1, BY_CONNECTION, 1, NULL);
    g_pl.said_up = 1;
    g_pl.slot[0].fails = 1;
    snprintf(g_pl.why, sizeof g_pl.why, "предыдущий отказ");
    g_fn[0].alive = 0;
    publish_on_slot_death = 1;
    pl_check(0);
    close(p[1]);  /* All publishers have returned; the full batch fits in the pipe. */
    char wire[2048];
    ssize_t n = read(p[0], wire, sizeof wire - 1);
    close(p[0]);
    if (n <= 0 || publish_on_slot_death) return 1;
    wire[n] = 0;
    const char *want = "{\"ev\":\"down\",\"why\":\"узел стенда молчит\"}\n";
    if (!strncmp(wire, want, strlen(want)) && !strstr(wire + strlen(want), "\"ev\":\"down\"")) return 0;
    fprintf(stderr, "down snapshot: %s", wire);
    return 1;
}

/* Run before evline_open, with a private event FD and an untouched parent pool. */
static void t_down_snapshot(void) {
    int status;
    pid_t pid = fork();
    if (!pid) _exit(down_snapshot_child());
    check(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status),
          "состав слотов и причина down публикуются одним снимком");
}

/* Имя в сообщении о сроке должно быть именем сессии, а не первого слота.
 * Вызов нижнего протокола не должен удерживать замок пула даже при отсутствии привязки. */
static const void *deadline_named;
static const char *deadline_peer_name(const void *node) {
    if (!pthread_mutex_trylock(&g_pl.mu)) {
        pthread_mutex_unlock(&g_pl.mu);
        deadline_named = node;
    } else deadline_named = NULL;
    return f_peer(node);
}
static void *peer_reassign(void *arg) {
    (void)arg;
    for (int i = 0; i < 2048; ++i) {
        pthread_mutex_lock(&g_pl.mu);
        pl_slot_set(&g_pl.slot[0], i % 2, 1);
        pthread_mutex_unlock(&g_pl.mu);
    }
    return NULL;
}
static int deadline_peer_child(void) {
    struct dialer_ops ops = f_ops;
    ops.peer = deadline_peer_name;
    pool_new(2, BY_SITE, 2, NULL);
    g_pl.in = &ops;
    _Alignas(max_align_t) unsigned char storage[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *s = (void *)storage;
    pl_clear(s);
    pl_slot_set(&g_pl.slot[1], 1, 1);
    pl_bind(s, 1);
    strcpy(g_fn[0].host, "first.test");
    strcpy(g_fn[1].host, "bound.test");
    g_fn[1].alive = 0; /* f_connect вернёт отказ без сокета */
    g_watch_fire = 1;
    int rc = connect_timed(s);
    if (rc != STACK_RC_HSDEADLINE || deadline_named != &g_fn[1]) return 1;
    pl_clear(s);
    pl_slot_set(&g_pl.slot[0], -1, 0);
    pl_slot_set(&g_pl.slot[1], 1, 0); /* для диагностики пригоден и назначенный мёртвый узел */
    deadline_named = NULL;
    if (strcmp(pl_peer_of(NULL, s), "bound.test") || deadline_named != &g_fn[1]) return 1;
    pl_slot_set(&g_pl.slot[1], -1, 0);
    if (strcmp(pl_peer_of(NULL, s), "?")) return 1;
    /* Установщик без привязки одновременно с переносом слота (в том числе под TSan). */
    g_pl.in = &f_ops;
    pl_slot_set(&g_pl.slot[0], 0, 1);
    pthread_t writer;
    if (pthread_create(&writer, NULL, peer_reassign, NULL)) return 1;
    int bad = 0;
    for (int i = 0; i < 2048; ++i) {
        const char *name = pl_peer_of(NULL, s);
        if (strcmp(name, "first.test") && strcmp(name, "bound.test")) bad = 1;
    }
    return pthread_join(writer, NULL) != 0 || bad;
}
static void t_pool_deadline_peer(void) {
    int status;
    pid_t pid = fork();
    if (!pid) _exit(deadline_peer_child());
    check(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status),
          "pool: handshake deadline names the bound peer, not the first slot");
}

/* Exact wire (including framing) and on-disk oracle; no probes, threads or device.
 * Put the live nodes in the LAST slots: live[] contains slot numbers, not node IDs. */
struct active_shape { int n, base, tail; }; /* nonzero tail replaces only the last ID */
static int active_id(struct active_shape s, int i) {
    return s.tail && i == s.n - 1 ? s.tail : s.base + i;
}

static void active_set(struct active_shape s) {
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n; i++) {
        int j = i - (g_pl.n - s.n);
        pl_slot_set(&g_pl.slot[i], j >= 0 ? active_id(s, j) : -1, j >= 0);
    }
    pthread_mutex_unlock(&g_pl.mu);
}

static int active_wire(int fd, struct active_shape s, const char *health, int incomplete, int state) {
    char *want = NULL, got[2 * EVLINE_LINE_MAX];
    size_t len = 0;
    FILE *f = open_memstream(&want, &len);
    if (!f) abort();
    fputs(health, f);
    if (incomplete) fprintf(f, "{\"ev\":\"active\",\"incomplete\":1,\"count\":%d}\n", s.n);
    else {
        fputs("{\"ev\":\"active\",\"nodes\":\"", f);
        for (int i = 0; i < s.n; i++) fprintf(f, "%s%d", i ? "," : "", active_id(s, i));
        fputs("\"}\n", f);
    }
    if (state) fputs("{\"ev\":\"state\"}\n", f);
    if (fclose(f)) abort();
    ssize_t n = read(fd, got, sizeof got);
    int ok = n >= 0 && (size_t)n == len && !memcmp(got, want, len);
    free(want);
    return ok;
}

static int active_file(const char *path, struct active_shape s) {
    char *line = NULL;
    size_t cap = 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int ok = getline(&line, &cap, f) > 0 && fgetc(f) == EOF && !ferror(f);
    fclose(f);
    char *p = ok ? strstr(line, "\"active\":[") : NULL;
    ok = p && strstr(line, s.n ? "\"up\":true," : "\"up\":false,");
    if (ok) p += strlen("\"active\":[");
    for (int i = 0; ok && i < s.n; i++) {
        char entry[96];
        int id = active_id(s, i);
        int n = snprintf(entry, sizeof entry, "%s{\"index\":%d,\"name\":\"n%d\"}", i ? "," : "", id, id);
        ok = !strncmp(p, entry, (size_t)n);
        if (ok) p += n;
    }
    char diag[256];
    snprintf(diag, sizeof diag, "],\"diag\":[{\"id\":\"nodes\",\"verdict\":\"%s\",\"what\":"
             "\"выход test: активных узлов %d из %d\"", s.n == g_pl.n ? "ok" : "warn", s.n, g_pl.n);
    ok = ok && !strncmp(p, diag, strlen(diag));
    free(line);
    return ok;
}

static int active_child(void) {
    int p[2];
    char dir[] = "/tmp/pool-active.XXXXXX", path[128], fd[32];
    if (pipe2(p, O_NONBLOCK) || !mkdtemp(dir)) return 1;
    snprintf(fd, sizeof fd, "%d", p[1]);
    if (setenv("STEER_EVENT_FD", fd, 1)) return 1;
    snprintf(path, sizeof path, "%s/out.status.json", dir);
    pool_set_status_path(path);
    int n = 65536, ncand = 100070;
    int *sel = malloc((size_t)ncand * sizeof *sel);
    struct fnode *nodes = calloc((size_t)ncand, sizeof *nodes);
    if (!sel || !nodes) abort();
    for (int i = 0; i < ncand; i++) {
        sel[i] = i;
        snprintf(nodes[i].name, sizeof nodes[i].name, "n%d", i);
    }
    struct pool_cfg pc = { .proto = &f_proto, .nodes = nodes, .stride = sizeof *nodes, .sel = sel,
                           .sel_n = (size_t)ncand, .active = n, .out = "test" };
    if (!pool_setup(&pc)) abort();
    struct active_shape small = {2, 0, 0}, wide = {70, 100000, 0};
    active_set(small);
    pool_fail_at = 1;
    pl_publish();
    int wire_ok = active_wire(p[0], small, "{\"ev\":\"up\",\"watch\":1}\n", 0, 1);
    check(pool_fail_at == 1 && wire_ok && active_file(path, small), "small snapshot needs no pool allocation");
    active_set(wide);
    pl_publish();  /* Inject the first allocation for the large snapshot. */
    wire_ok = active_wire(p[0], wide, "", 1, 0);
    check(!pool_fail_at && wire_ok && active_file(path, small),
          "snapshot OOM: exact count, no partial file, no false down");
    pool_fail_at = 0;
    nodes[wide.base].alive = 1;
    pl_check(n - wide.n); /* Successful routine probe; no further slot change to trigger publication. */
    check(active_wire(p[0], wide, "", 0, 1) && active_file(path, wide),
          "snapshot OOM recovery: all 70 six-digit IDs and names");

    static const struct { struct active_shape s; int incomplete; const char *title; } cases[] = {
        {{70, 0, 0}, 0, "70 IDs in original slot order"},
        {{70, 0, 43210}, 0, "only node 70 replaced: exact event, file and diag"},
        {{1000, 0, 0}, 0, "1000 IDs fit including JSON and newline"},
        {{1036, 0, 0}, 0, "exactly PIPE_BUF: complete event"},
        {{1036, 0, 10000}, 1, "PIPE_BUF + 1: count only, all 1036 IDs in file"},
        {{65536, 0, 0}, 1, "65536 live nodes: full state and ok diag"},
        {{65536, 0, 100069}, 1, "overflow tail-only change with same count still publishes"},
        {{1036, 0, 0}, 0, "overflow recovery: complete event at the boundary again"},
        {{0, 0, 0}, 0, "actual last loss: down, empty CSV and empty state"},
        {{2, 0, 0}, 0, "actual recovery: up and complete CSV"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        struct active_shape s = cases[i].s;
        active_set(s);
        pl_publish();
        const char *health = !s.n ? "{\"ev\":\"down\",\"why\":\"узел не отвечает\"}\n" :
                             i && !cases[i-1].s.n ? "{\"ev\":\"up\",\"watch\":1}\n" : "";
        wire_ok = active_wire(p[0], s, health, cases[i].incomplete, 1);
        int file_ok = active_file(path, s);
        check(wire_ok && file_ok, cases[i].title);
        pl_publish();
        char c;
        check(read(p[0], &c, 1) == -1 && errno == EAGAIN, "unchanged: no active or state event");
    }
    /* No space to create the temporary file. The event and file have independent commit points. */
    char tmp[140], wire[64];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (mkdir(tmp, 0700)) abort();
    active_set(wide);
    pl_publish();
    check(active_wire(p[0], wide, "", 0, 0) && active_file(path, small),
          "failed file replacement preserves last whole file and sends no state");
    if (rmdir(tmp)) abort();
    pl_check(n - wide.n);
    const char state[] = "{\"ev\":\"state\"}\n";
    check(read(p[0], wire, sizeof wire) == sizeof state - 1 && !memcmp(wire, state, sizeof state - 1) &&
          active_file(path, wide), "file retry on healthy probe: state only, all 70 IDs");
    free(sel);
    free(nodes);
    close(p[0]); close(p[1]); unlink(path); rmdir(dir);
    return g_fail;
}

static void t_active_publish(void) {
    int status;
    fflush(stdout);
    pid_t pid = fork();
    if (!pid) { int rc = active_child(); fflush(stdout); _exit(rc); }
    check(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status),
          "pool active publication");
}

/* TCP, пришедший в устройство, — только для проверки сброса (R-152): соединения клиентов приходят сокетом. */
static void pm_send(uint16_t sport, uint32_t dst, uint32_t seq, uint32_t ack, unsigned char flags,
                     const unsigned char *d, size_t n) {
    unsigned char p[2048];
    size_t l = tcp_build(p, sizeof(p), CLI_IP, dst, sport, 443, seq, ack, flags, d, n, 65535, 0, -1);
    handle_packet(&g_tun, p, l);
}

/* Пакеты, написанные стеком в устройство: сколько, флаги всех вместе, номер последнего. */
static int pm_drain(unsigned *flags, uint32_t *seq) {
    unsigned char p[70000];
    int cnt = 0;
    if (flags) *flags = 0;
    for (;;) {
        ssize_t r = recv(g_dev_peer, p, sizeof(p), MSG_DONTWAIT);
        if (r <= 0) break;
        struct flow_key k;
        size_t off;
        if (ip_parse(p, (size_t)r, &k, &off) == 0) {
            if (flags) *flags |= k.tcp_flags;
            if (seq) *seq = k.seq;
            cnt++;
        }
    }
    return cnt;
}

static struct flow_key pm_key(uint16_t sport, uint32_t dst) {
    struct flow_key k;
    memset(&k, 0, sizeof(k));
    k.src = CLI_IP; k.dst = dst; k.sport = sport; k.dport = 443; k.proto = 6;
    return k;
}

/* Соединение до «поток готов»: принятый сокет (TCP на петле — клиент видит различие RST и FIN), установщик,
 * готовность (conn_ready). */
static struct conn *pm_open(uint16_t sport, uint32_t dst) {
    struct conn *c = sock_conn_tcp(sport, dst);
    if (!c || !c->pending) return NULL;
    for (int i = 0; i < 3000 && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE); i++) {
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
    if (!__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) || conn_ready(c, &g_tun)) return NULL;
    return c;
}

static int pm_srv_of(const struct conn *c) {
    /* Серверный конец связи соединения — по номеру порта: локальный порт клиента = удалённый у
     * сервера. */
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    if (getsockname(c->fd, (struct sockaddr *)&a, &al) != 0) return -1;
    pthread_mutex_lock(&g_srv_mu);
    int found = -1;
    for (int i = 0; i < g_srv_n; i++) {
        struct sockaddr_in b;
        socklen_t bl = sizeof b;
        if (g_srv[i] >= 0 && getpeername(g_srv[i], (struct sockaddr *)&b, &bl) == 0 &&
            b.sin_port == a.sin_port) found = g_srv[i];
    }
    pthread_mutex_unlock(&g_srv_mu);
    return found;
}

static void pm_srv_rst(int fd) {
    struct linger lg = { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    close(fd);
    struct timespec ts = { 0, 50000000 };
    nanosleep(&ts, NULL);
}

static void pm_sweep(void) {
    g_now_ns = now_ns();
    g_now_s = (time_t)(g_now_ns / 1000000000ull);
    static unsigned seen;
    nodes_sweep(&seen, g_now_ns);
    for (int li = 0; li < g_live_n; ) {
        struct conn *c = &g_conns[g_live[li]];
        if (c->pending || !conn_deadlines(c, &g_tun, g_now_ns)) li++;
    }
}

/* ---- стек ---------------------------------------------------------------------------------- */

static void t_pool_stack(void) {
    pool_new(1, BY_CONNECTION, 2, NULL);
    unsigned fl;
    uint32_t sq;

    /* Данные на соединение, которого нет. */
    const unsigned char d[] = "GET / HTTP/1.1\r\n";
    pm_send(50001, 0x0a0a0a0au, 5000, 777, TCP_ACK | TCP_PSH, d, sizeof d - 1);
    int n = pm_drain(&fl, &sq);
    check(n == 1 && (fl & TCP_RST) && sq == 777,
          "TCP в устройстве (данные без соединения) — RST с номером его подтверждения");
    pm_send(50001, 0x0a0a0a0au, 5000, 778, TCP_ACK, NULL, 0);
    n = pm_drain(&fl, &sq);
    check(n == 1 && (fl & TCP_RST) && sq == 778,
          "подтверждение без соединения (challenge ACK на наш RST) — RST с его номером");
    pm_send(50001, 0x0a0a0a0au, 5000, 779, TCP_RST, NULL, 0);
    check(pm_drain(NULL, NULL) == 0, "RST без соединения — без ответа");

    /* Порог молчания на сокете связи. */
    struct conn *c = pm_open(50002, 0x0a0a0a0bu);
    check(c != NULL, "стенд: соединение через пул открылось");
    if (!c) return;
    unsigned uto = 0;
    int ka = 0, idle = 0;
    socklen_t l = sizeof uto;
    getsockopt(c->fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &uto, &l);
    l = sizeof ka;
    getsockopt(c->fd, SOL_SOCKET, SO_KEEPALIVE, &ka, &l);
    l = sizeof idle;
    getsockopt(c->fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &l);
    check(uto == 20000 && ka == 1 && idle == 20,
          "порог молчания 20 с — на сокете связи TCP_USER_TIMEOUT 20000 мс, keepalive через 20 с");

    /* Узел сбросил связь посреди ответа. */
    g_pl.slot[0].checked_at = 0;
    g_pl.slot[0].kick = 0;
    int s = pm_srv_of(c);
    if (send(s, "abc", 3, 0) != 3) check(0, "стенд: сервер не отправил");
    struct timespec ts = { 0, 30000000 };
    nanosleep(&ts, NULL);
    drain_conn(c, &g_tun);
    int cfd = cli_fd(c);
    pm_srv_rst(s);
    drain_conn(c, &g_tun);
    check(c->srv_closed && c->aborted, "RST узла — связь оборвана (aborted), а не закрыта");
    check(g_pl.slot[0].kick == 1 && g_pl.slot[0].lost == 1, "обрыв связи — слежке: проверить узел сейчас (lost)");
    pm_sweep();
    struct flow_key k = pm_key(50002, 0x0a0a0a0bu);
    check(cli_end(cfd) == 2 && !conn_find(&k),
          "оборванная связь — клиенту RST, а не FIN (обрезанный ответ не выглядит целым)");

    /* Узел закрыл связь штатно. */
    c = pm_open(50003, 0x0a0a0a0bu);
    if (!c) { check(0, "стенд: второе соединение не открылось"); return; }
    s = pm_srv_of(c);
    cfd = cli_fd(c);
    shutdown(s, SHUT_WR);
    nanosleep(&ts, NULL);
    drain_conn(c, &g_tun);
    check(c->srv_closed && !c->aborted, "FIN узла — закрытие, не обрыв");
    pm_sweep();
    k = pm_key(50003, 0x0a0a0a0bu);
    check(cli_end(cfd) == 1 && !conn_find(&k), "закрытая узлом связь — клиенту FIN, как прежде");
    close(s);

    /* Отправка узлу не удалась. */
    c = pm_open(50004, 0x0a0a0a0bu);
    if (!c) { check(0, "стенд: третье соединение не открылось"); return; }
    cfd = cli_fd(c);
    pm_srv_rst(pm_srv_of(c));
    cli_put(c, d, sizeof d - 1);
    cli_pump(c);
    k = pm_key(50004, 0x0a0a0a0bu);
    check(cli_end(cfd) == 2 && !conn_find(&k), "отправка узлу не удалась — клиенту RST, а не молчание");
}

/* Узел соединения перестал быть активным: его соединения — RST, соединения живого слота — живы. */
static void t_pool_stale(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(2, BY_CONNECTION, 4, NULL);
    pl_check(1);                                         /* пустой слот нашёл узел */
    check(g_pl.slot[1].node == 1 && g_pl.slot[1].up, "пустой слот при подъёме — первый свободный кандидат (1)");
    struct conn *a = NULL, *b = NULL;
    for (uint16_t p = 51000; p < 51100 && (!a || !b); p++) {
        struct conn *c = pm_open(p, 0x0b0b0b0bu);
        if (!c) continue;
        const struct pl_sess *ps = SESS(c);
        if (ps->slot == 0 && !a) a = c;
        else if (ps->slot == 1 && !b) b = c;
        else conn_reset(c, &g_tun);
    }
    pm_drain(NULL, NULL);
    check(a && b, "раздача connection — соединения есть на обоих узлах");
    if (!a || !b) return;
    struct flow_key ka = a->key, kb = b->key;
    int fa = cli_fd(a);
    unsigned ep0 = __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE);
    g_fn[0].alive = 0;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0, "одна неудачная проверка — узел ещё жив (повтор через 3 с)");
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 2,
          "две неудачи подряд — замена следующим свободным кандидатом (1 занят, взят 2)");
    check(__atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE) != ep0, "смена узла — стеку: набор узлов изменился");
    pm_sweep();
    check(!conn_find(&ka) && cli_end(fa) == 2, "соединение мёртвого узла — RST клиенту, без перезапуска процесса");
    check(conn_find(&kb) != NULL, "соединение живого узла — не тронуто");
    struct conn *cb = conn_find(&kb);
    if (cb) conn_reset(cb, &g_tun);
    pm_drain(NULL, NULL);
}

/* Демону сказано down при живом узле (снимок разошёлся с жизнью — гонка публикаций до g_pub_mu или
 * потерянное событие): удачная периодическая проверка узла говорит up сама, а не ждёт следующей
 * перемены состава — прежде выход так и оставался выключенным при живом туннеле. */
static void t_pool_reup(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(1, BY_CONNECTION, 2, NULL);
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.said_up, "живой узел — демону сказано up");
    g_pl.said_up = 0;                                   /* неверное down, узел жив */
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0 && g_pl.said_up,
          "удачная проверка живого узла при сказанном down — снова up");
    pl_check(0);
    check(g_pl.said_up, "следующая удачная проверка — up держится");
}

/* ---- пул ------------------------------------------------------------------------------------ */

static void t_pool_pick(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(3, BY_SITE, 5, NULL);
    pl_check(1);
    pl_check(2);
    check(g_pl.slot[1].node == 1 && g_pl.slot[2].node == 2, "три слота — узлы 0, 1, 2 по порядку кандидатов");
    int at[200], per[3] = { 0, 0, 0 }, same = 1;
    struct flow_key k = pm_key(1, 0);
    for (int i = 0; i < 200; i++) {
        k.dst = htonl(0x5db80000u + (uint32_t)i * 7919u);
        k.sport = (uint16_t)(1000 + i);
        at[i] = pl_pick(&k);
        k.sport = (uint16_t)(2000 + i);
        if (pl_pick(&k) != at[i]) same = 0;
        per[at[i]]++;
    }
    check(same, "by: site — сайт на одном узле при любом порте и соединении");
    check(per[0] > 30 && per[1] > 30 && per[2] > 30, "by: site — сайты разошлись по всем трём узлам");
    pl_slot_set(&g_pl.slot[1], g_pl.slot[1].node, 0);
    int kept = 1, moved = 1;
    for (int i = 0; i < 200; i++) {
        k.dst = htonl(0x5db80000u + (uint32_t)i * 7919u);
        int now = pl_pick(&k);
        if (at[i] != 1 && now != at[i]) kept = 0;
        if (at[i] == 1 && now == 1) moved = 0;
    }
    check(kept, "узел лёг — сайты живых узлов остаются на своих местах");
    check(moved, "узел лёг — его сайты ушли на живые");
    pl_slot_set(&g_pl.slot[1], g_pl.slot[1].node, 1);

    pool_new(3, BY_SITE_CLIENT, 5, NULL);
    pl_check(1);
    pl_check(2);
    k.dst = htonl(0x5db80001u);
    int seen[3] = { 0, 0, 0 };
    for (uint32_t c = 0; c < 60; c++) {
        k.src = htonl(0x0a000002u + c);
        seen[pl_pick(&k)] = 1;
    }
    check(seen[0] + seen[1] + seen[2] >= 2, "by: site_client — один сайт у разных клиентов на разных узлах");

    pool_new(3, BY_CONNECTION, 5, NULL);
    pl_check(1);
    pl_check(2);
    int cnt[3] = { 0, 0, 0 };
    for (int i = 0; i < 3000; i++) cnt[pl_pick(&k)]++;
    check(cnt[0] > 800 && cnt[1] > 800 && cnt[2] > 800, "by: connection — новые соединения поровну");
}

static void t_pool_pick_changes(void) {
    for (int i = 0; i < 3; i++) g_fn[i].alive = 1;
    pool_new(3, BY_CONNECTION, 3, NULL);
    check(pl_pick(NULL) == 0, "индекс выбора: сразу доступен только первый слот");
    pl_check(1);
    pl_check(2);
    g_fn[1].alive = 0;
    pl_check(1); pl_check(1);
    int seen = 0;
    for (int i = 0; i < 512; i++) {
        int s = pl_pick(NULL);
        seen |= (s >= 0 && s < 3) ? 1 << s : 8;
    }
    check(seen == 5, "индекс выбора: после заполнения и отказа середины доступны 0 и 2");
    g_fn[0].alive = g_fn[2].alive = 0;
    pl_check(0); pl_check(0); pl_check(2); pl_check(2);
    check(pl_pick(NULL) == 0, "индекс выбора: при полной потере прежний fallback — первый назначенный");
    g_fn[2].alive = 1;
    pl_check(2);
    check(pl_pick(NULL) == 2, "индекс выбора: после возврата доступен только подтверждённый слот");

    pool_new(2, BY_CONNECTION, 2, NULL);
    check(pl_pick(NULL) == 0, "индекс выбора: до замера второй слот ещё пуст");
    g_pl.lat[1] = 5;
    pl_lat_rebalance();
    seen = 0;
    for (int i = 0; i < 256; i++) {
        int s = pl_pick(NULL);
        seen |= (s == 0 || s == 1) ? 1 << s : 4;
    }
    check(seen == 3, "индекс выбора: слот, заполненный замером, сразу участвует в раздаче");

    for (int i = 0; i < 8; i++) g_sel[i] = i;
    pool_new(8, BY_SITE, 8, NULL);
    for (int i = 0; i < 8; i++) pl_slot_set(&g_pl.slot[i], i, i == 2 || i == 5);
    int ok = 1;
    for (int family = 0; family < 2; family++) for (int by = BY_SITE; by <= BY_SITE_CLIENT; by++) {
        g_pl.cf.by = by;
        for (uint32_t i = 1; i < 128; i++) {
            uint32_t v[8];
            for (unsigned j = 0; j < 8; j++) v[j] = pl_mix(i * 8 + j);
            struct flow_key k = {.v6 = family, .src = v[0], .dst = v[4]};
            memcpy(k.src6, v, 16); memcpy(k.dst6, v + 4, 16);
            uint32_t src = family ? v[0] ^ v[1] ^ v[2] ^ v[3] : k.src;
            uint32_t dst = family ? v[4] ^ v[5] ^ v[6] ^ v[7] : k.dst;
            unsigned at = pl_mix(by == BY_SITE ? dst : pl_mix(src * 0x9e3779b1u) ^ dst) % 8;
            if (pl_pick(&k) != (at <= 2 || at > 5 ? 2 : 5)) ok = 0;
        }
    }
    check(ok, "индекс выбора: IPv4/IPv6 site и site_client находят следующий живой с переходом через конец");
    for (int i = 0; i < 8; i++) pl_slot_set(&g_pl.slot[i], -1, 0);
    check(pl_pick(NULL) == -1, "индекс выбора: пустому пулу не присваивается слот");
    pl_slot_set(&g_pl.slot[6], 1, 0);
    check(pl_pick(NULL) == 6, "индекс выбора: назначенный, но мёртвый слот после пустых");
}

/* active до 65536 допустимо спекой: новые соединения by: connection идут на все живые слоты, а не на
 * первые 64 (pl_pick держал живых в live[64]). */
static void t_pool_many(void) {
    for (int i = 0; i < 80; i++) g_fn[i].alive = 1;
    pool_new(70, BY_CONNECTION, 70, NULL);
    for (int s = 1; s < 70; s++) pl_check(s);
    struct flow_key k = pm_key(1, htonl(0x5db80001u));
    int hit[70] = { 0 }, hi = 0;
    for (int i = 0; i < 20000; i++) { int s = pl_pick(&k); if (s >= 0) hit[s] = 1; }
    for (int s = 64; s < 70; s++) hi += hit[s];
    check(hi == 6, "by: connection — слоты с 65-го по 70-й тоже получают соединения (не только первые 64)");
}

static void t_pool_refill(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    g_fn[1].alive = 0;
    pool_new(3, BY_CONNECTION, 5, NULL);
    pl_check(1);
    pl_check(2);
    check(g_pl.slot[1].node == 2 && g_pl.slot[2].node == 3,
          "пустые слоты — по порядку кандидатов, молчащий кандидат пропущен");
    for (int i = 0; i < 5; i++) g_fn[i].alive = 0;
    pl_check(0);
    pl_check(0);
    check(!g_pl.slot[0].up && g_pl.slot[0].node == 0 && g_pl.slot[0].retry == PL_RETRY_S * 2,
          "замены нет — слот ждёт круга, пауза растёт вдвое");
    check(g_pl.said_up == 1, "живые слоты остались — выход по-прежнему up");
    for (int s = 1; s < 3; s++) { pl_check(s); pl_check(s); }
    check(g_pl.said_up == 0, "живых слотов нет — демону down");
    g_fn[3].alive = 1;
    pl_check(0);
    check(!g_pl.slot[0].up, "круг: узел, который ждёт свой мёртвый слот, другому слоту не отдаётся");
    pl_check(2);
    check(g_pl.slot[2].up && g_pl.slot[2].node == 3 && g_pl.said_up == 1,
          "круг: свой прежний узел ответил — слот жив на нём же, демону снова up");
    g_fn[4].alive = 1;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 4, "круг: ответил свободный кандидат — слот на нём");
    int ids = 0;
    for (int i = 0; i < 3; i++)
        for (int j = i + 1; j < 3; j++)
            if (g_pl.slot[i].up && g_pl.slot[j].up && g_pl.slot[i].node == g_pl.slot[j].node) ids = 1;
    check(!ids, "два живых слота на одном узле не бывают");
}

/* A dead slot, not the health-check or startup race. The old probe fails at its
 * real timeout on baseline; if refill returns first we release it with a LATE
 * success. No sleep/poll to guess whether a detached probe has finished. */
static pthread_mutex_t refill_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t refill_cv = PTHREAD_COND_INITIALIZER;
static struct {
    int calls[3], ok[3], slow, release, done, move, take;
    uint64_t start[3];
} trace;

static int refill_probe(const void *p, int timeout, char *why, size_t n) {
    int id = (int)((const struct fnode *)p - g_fn);
    pthread_mutex_lock(&refill_mu);
    trace.calls[id]++;
    trace.start[id] = pl_now_ms();
    int ok = g_fn[id].alive;
    if (trace.slow && id == 1) {
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_sec += timeout;
        while (!trace.release && !pthread_cond_timedwait(&refill_cv, &refill_mu, &until)) {}
        ok = trace.release;
        trace.done = 1;
        pthread_cond_broadcast(&refill_cv);
    }
    if (trace.move && id == 0) pl_lat_rebalance(); /* changed slot before probe result */
    if (trace.take && id == 1) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.slot[1].node = 1;                   /* another slot took the winner */
        g_pl.slot[1].up = 1;
        pthread_mutex_unlock(&g_pl.mu);
    }
    trace.ok[id] += ok;
    pthread_mutex_unlock(&refill_mu);
    if (!ok) snprintf(why, n, "no reply from %d", id);
    return ok ? 0 : -1;
}

static const struct pool_proto refill_proto = { .ops = &f_ops, .probe = refill_probe, .name = f_name };

static void t_pool_dead_recovery(void) {
    for (int i = 0; i < 3; i++) g_fn[i].alive = 0;
    pool_new(1, BY_CONNECTION, 2, NULL);
    struct pl_slot *sl = g_pl.slot;
    struct pl_sess tail, old, fresh;
    pl_bind(&tail, 0);                          /* healthy connection on 0, before a latency move */
    g_pl.lat[0] = 100; g_pl.lat[1] = 1;
    pl_lat_rebalance();
    pl_bind(&old, 0);
    pl_check(0);
    pl_check(0);                                /* death + no spare in the immediate (own=0) round */
    unsigned gen = sl->gen, deaths = g_pl.deaths;
    check(!sl->up && sl->node == 1 && old.gen + 1 == gen && pl_stale(NULL, &old),
          "refill: прежний узел уже мёртв, его поколение уже сброшено");

    memset(&trace, 0, sizeof trace);
    g_pl.cf.proto = &refill_proto;
    g_pl.cf.sel_n = 1;                          /* [0]: prev=1 needs an EXTRA place */
    trace.slow = 1;
    g_fn[0].alive = 1;
    sl->unproven = PL_UNPROVEN;
    uint64_t begin = pl_now_ms();
    int rc = pl_refill(0, 1);
    uint64_t elapsed = pl_now_ms() - begin;
    pthread_mutex_lock(&refill_mu);
    printf("dead-refill: return_ms=%llu prev_start_ms=%lld spare_start_ms=%lld "
           "spare_ok=%d prev_done_at_return=%d node=%d\n", (unsigned long long)elapsed,
           (long long)(trace.start[1] - begin), (long long)(trace.start[0] - begin),
           trace.ok[0], trace.done, sl->node);
    check(rc && sl->up && sl->node == 0 && trace.calls[0] == 1 && trace.ok[0] == 1,
          "refill: запасной проверен успешно, слот на нём");
    check(trace.calls[1] == 1 && !trace.done && trace.start[0] >= trace.start[1] &&
          trace.start[0] >= begin + POOL_RACE_STAGGER_MS,
          "refill: запасной стартовал со stagger и выбран до конца медленной проверки прежнего");
    trace.release = 1;
    pthread_cond_broadcast(&refill_cv);
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += PL_TIMEOUT_S;
    while (!trace.done && !pthread_cond_timedwait(&refill_cv, &refill_mu, &until)) {}
    if (!trace.done) { check(0, "refill fixture: прежняя проба не завершилась"); abort(); }
    pthread_mutex_unlock(&refill_mu);
    pl_bind(&fresh, 0);
    check(sl->gen == gen + 1 && !sl->unproven && sl->retry == PL_RETRY_S && g_pl.deaths == deaths &&
          pl_stale(NULL, &old) && !pl_stale(NULL, &tail) && !pl_stale(NULL, &fresh) &&
          pl_match(NULL, &fresh, &tail) == -1 && pl_match(NULL, &fresh, &fresh) == 1,
          "refill: новое поколение, запасные не перепутаны, хвост живого узла не в сброс");

    static const int dup[] = { 1, 0, 0, 1 };
    pool_new(1, BY_CONNECTION, 2, NULL);
    sl = g_pl.slot;
    sl->up = 0;
    g_pl.cf.sel = dup; g_pl.cf.sel_n = 4;
    g_pl.cf.proto = &refill_proto;
    memset(&trace, 0, sizeof trace);
    g_fn[0].alive = 0;
    begin = pl_now_ms();
    check(!pl_refill(0, 1) && !sl->up && !sl->gen && sl->retry == PL_RETRY_S * 2 &&
          sl->due >= begin + PL_RETRY_S * 1000 && !g_pl.said_up,
          "refill: никто не ответил — без up и смены поколения, с backoff");
    check(trace.calls[0] == 1 && trace.calls[1] == 1, "refill: каждый id проверен один раз");
    sl->unproven = PL_UNPROVEN;
    g_fn[0].alive = g_fn[1].alive = 1;
    memset(&trace, 0, sizeof trace);
    check(pl_refill(0, 1) && sl->up && sl->node == 0 && trace.ok[0] == 1 && !trace.calls[1] &&
          !sl->gen && sl->unproven == PL_UNPROVEN && sl->retry == PL_RETRY_S * 2,
          "refill: прежний ожил быстро — без старта запасного, сброса unproven, retry или gen");
    sl->up = 0;
    g_pl.cf.sel_n = 0;                         /* named first need not occur in sel */
    memset(&trace, 0, sizeof trace);
    rc = pl_refill(0, 1);
    check(rc && sl->up && trace.ok[0] == 1 && !sl->gen && sl->retry == PL_RETRY_S * 2,
          "refill: единственный прежний (даже вне sel) — только по успешной пробе");

    /* Fail successive allocations: candidate list, membership map, race context,
     * race's private ids. On list OOM the caller can still try prev in place;
     * a race that could not start is not a successful health check. */
    g_pl.cf.sel = g_sel; g_pl.cf.sel_n = 2;
    for (int fault = 1; fault <= 4; fault++) {
        sl->up = 0;
        g_fn[0].alive = fault <= 2;
        memset(&trace, 0, sizeof trace);
        pool_fail_at = fault;
        rc = pl_refill(0, 1);
        int injected = !pool_fail_at;
        pool_fail_at = 0;
        printf("refill-oom: fault=%d injected=%d prev_ok=%d spare_ok=%d up=%d\n",
               fault, injected, trace.ok[0], trace.ok[1], sl->up);
        check(!sl->gen && sl->unproven == PL_UNPROVEN && sl->node == 0 &&
              (fault <= 2 ? rc && sl->up && trace.ok[0] == 1 :
                            injected && !rc && !sl->up && !trace.ok[0] && !trace.calls[1]),
              "refill OOM: только подтверждённый прежний или слот остаётся мёртвым");
    }

    pool_new(2, BY_CONNECTION, 3, NULL);
    g_pl.cf.proto = &refill_proto;
    sl = g_pl.slot;
    sl->up = 0;
    g_fn[0].alive = 0; g_fn[1].alive = g_fn[2].alive = 1;
    memset(&trace, 0, sizeof trace);
    trace.take = 1;
    check(pl_refill(0, 1) && sl->node == 2 && sl[1].node == 1 && trace.ok[1] && trace.ok[2] &&
          trace.calls[0] == 1, "refill: победителя заняли — другой проверенный узел, без повторных проб");

    for (int ok = 0; ok <= 1; ok++) {
        pool_new(1, BY_CONNECTION, 2, NULL);
        sl = g_pl.slot;
        sl->up = 0;
        g_pl.lat[1] = 1;
        g_pl.cf.proto = &refill_proto;
        memset(&trace, 0, sizeof trace);
        trace.move = 1;
        g_fn[0].alive = ok; g_fn[1].alive = 0;
        pl_refill(0, 1);
        check(sl->up && sl->node == 1 && sl->gen == 1 && sl->retry == PL_RETRY_S &&
              sl->due == sl->checked_at + (uint64_t)g_pl.cf.interval_s * 1000,
              "refill: поздний результат не заменяет слот замера и не ставит ему backoff");
    }
}

static void t_pool_spares(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(2, BY_SITE, 3, NULL);
    pl_check(1);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)], src[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst, *s = (struct pl_sess *)src;
    pl_clear(dst);
    pl_clear(src);
    struct flow_key k = pm_key(1, htonl(0x5db80001u));
    pl_flow_open(&g_pl, dst, &k, 0);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 1 - d->slot);
    pthread_mutex_unlock(&g_pl.mu);
    check(pl_match(&g_pl, dst, src) == 0, "by: site — запасная к чужому узлу соединению сайта не годится");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, d->slot);
    pthread_mutex_unlock(&g_pl.mu);
    check(pl_match(&g_pl, dst, src) == 1, "by: site — запасная своего узла годится");
    g_pl.slot[d->slot].gen++;
    check(pl_match(&g_pl, dst, src) == -1, "запасная к узлу, который больше не активен, — выбросить");

    pool_new(2, BY_CONNECTION, 3, NULL);
    pl_check(1);
    pl_clear(dst);
    pl_clear(src);
    pl_flow_open(&g_pl, dst, &k, 0);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(s, 1 - d->slot);
    pthread_mutex_unlock(&g_pl.mu);
    const void *want = s->node;
    check(pl_match(&g_pl, dst, src) == 1, "by: connection — годится запасная любого живого узла");
    ((struct fsess *)INNER(src))->fd = -1;
    pl_take(dst, src);
    const struct fsess *fd = INNER(dst);
    check(d->node == want && fd->node == want && fd->flow_opens == 2,
          "запасная другого узла — соединение переезжает на него, поток заведён заново под узел");

    /* Серия отказов установления — проверка раньше срока. */
    g_pl.slot[0].kick = 0;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_seen(d, -1);
    pl_seen(d, -1);
    check(!g_pl.slot[0].kick, "два отказа установления — проверки раньше срока ещё нет");
    pl_seen(d, -1);
    check(g_pl.slot[0].kick == 1, "три отказа подряд — проверить узел сейчас");
    g_pl.slot[0].kick = 0;
    g_pl.slot[0].checked_at = pl_now_ms();
    pl_lost(&g_pl, d);
    check(!g_pl.slot[0].kick, "обрыв сразу после проверки — второй проверки не зовёт (пачка обрывов)");
    /* После обрыва по порогу молчания узел мёртв с первой неудачной проверки. */
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(2, BY_CONNECTION, 3, NULL);
    pl_check(1);
    g_pl.slot[0].checked_at = 0;
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    pl_lost(&g_pl, d);
    g_fn[0].alive = 0;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 2,
          "обрыв по порогу молчания и одна неудачная проверка — узел заменён без повтора через 3 с");
    g_fn[0].alive = 1;
}

/* Между выбором слота в pl_flow_open и выдачей запасной тот же узел умер и вернулся.
 * Подменён только протокол: проверку, соединение к узлу и выдачу выполняет сам пул. */
static _Alignas(max_align_t) unsigned char epoch_spare[PL_HDR + sizeof(struct fsess)];
static int epoch_rotate;
static int epoch_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    int rc = f_flow_open(ctx, sess, k, udp);
    if (rc || !epoch_rotate) return rc;
    epoch_rotate = 0;
    g_fn[0].alive = 0;
    pl_check(0);
    pl_check(0);
    g_fn[0].alive = 1;
    pl_check(0);
    if (!g_pl.slot[0].up || pl_connect(NULL, epoch_spare, 1)) return -1;
    g_spares[0] = (struct spare){ .sess = epoch_spare, .born_ns = spare_now(), .state = SPARE_READY };
    g_spare_want = 1;
    g_spare_syn_ns = 0; /* выдать подготовленную связь без фонового пополнения */
    return 0;
}

static void t_pool_spare_epoch(void) {
    pool_new(1, BY_SITE, 1, NULL);
    struct conn *old = pm_open(50321, htonl(0x5db80101u));
    if (!old) { check(0, "spare epoch: original TCP connect"); return; }
    int old_client = cli_fd(old), old_origin = pm_srv_of(old);
    unsigned seen = __atomic_load_n(&g_nodes_epoch, __ATOMIC_ACQUIRE);
    struct spare saved = g_spares[0];
    int want = g_spare_want;
    uint64_t syn = g_spare_syn_ns;
    struct dialer_ops test_ops = f_ops;
    test_ops.flow_open = epoch_open;
    epoch_rotate = 1;
    pl_clear(epoch_spare);
    g_pl.in = &test_ops;
    struct conn *fresh = sock_conn_tcp(50322, htonl(0x5db80102u));
    g_pl.in = &f_ops;
    int taken = !epoch_rotate && g_spares[0].state == SPARE_EMPTY && pl_fd(epoch_spare) == -1;
    g_spares[0] = saved;
    g_spare_want = want;
    g_spare_syn_ns = syn;
    pl_close(epoch_spare);
    int server = fresh && !fresh->pending ? pm_srv_of(fresh) : -1;
    check(taken && old_origin >= 0 && server >= 0 && old_origin != server,
          "spare epoch: new TCP client takes a distinct connected spare to the same node");
    if (server >= 0) {
        const struct fsess *inner = INNER(SESS(fresh));
        check(inner->flow_opens == 1, "spare epoch: protocol flow opened only once");
        nodes_sweep(&seen, now_ns());
        check(old->aborted && !fresh->aborted, "spare epoch: reset old transport only");
        conn_deadlines(old, &g_tun, now_ns());
        check(cli_end(old_client) == 2, "spare epoch: old client sees RST");
        if (!fresh->aborted) {
            unsigned char buf[5];
            cli_put(fresh, "hello", 5);
            cli_pump(fresh);
            net_wait_pending(server, 5);
            check(recv(server, buf, sizeof buf, MSG_DONTWAIT) == 5 && !memcmp(buf, "hello", 5),
                  "spare epoch: new upstream receives checked bytes");
            int sent = send(server, "fresh", 5, MSG_NOSIGNAL) == 5;
            net_wait_pending(fresh->fd, 5);
            drain_conn(fresh, &g_tun);
            check(sent && cli_get(cli_fd(fresh), buf, sizeof buf) == 5 && !memcmp(buf, "fresh", 5),
                  "spare epoch: new client receives checked bytes");
            check(!fresh->srv_closed && !fresh->aborted && !conn_deadlines(fresh, &g_tun, now_ns()),
                  "spare epoch: live TCP survives an idle read and deadline pass");
            g_pl.slot[0].checked_at = 0;
            pl_lost(NULL, SESS(fresh));
            check(g_pl.slot[0].lost && g_pl.slot[0].kick, "spare epoch: loss reaches current generation");
        }
    }
    if (old->used) conn_drop(old);
    if (fresh && fresh->used) conn_drop(fresh);
    if (old_origin >= 0) close(old_origin);
    if (server >= 0 && server != old_origin) close(server);
}

/* Серия отказов установления зовёт проверку узла один раз, а не на каждый следующий отказ: пока
 * клиенты повторяют соединения к молчащему узлу, проверки (каждая — соединение к узлу) шли бы одна
 * за другой. */
static void t_pool_kick_once(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(1, BY_CONNECTION, 1, NULL);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    for (int i = 0; i < 3; i++) pl_seen(d, -1);
    check(g_pl.slot[0].kick == 1, "серия: три отказа подряд зовут проверку");
    g_pl.slot[0].kick = 0;                      /* поток слежки взял просьбу */
    pl_seen(d, -1);
    check(!g_pl.slot[0].kick, "серия: следующий отказ после взятой просьбы проверку заново не зовёт");
    pl_seen(d, -1);
    pl_seen(d, -1);
    check(g_pl.slot[0].kick == 1, "серия: ещё три отказа — проверка зовётся снова");
}

/* Узел, который принимает проверку, а живые соединения не несёт (сервер с ограничением соединений:
 * одиночный запрос проходит, а на параллельные ClientHello отвечает молчанием), — мёртв для группы.
 * Раньше удачная проверка обнуляла счёт отказов, и такой узел оставался «жив» навсегда: выход
 * числился up, группа не уходила на запасного члена. */
static void t_pool_unproven(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(1, BY_CONNECTION, 1, NULL);
    static unsigned char dst[PL_HDR + sizeof(struct fsess)];
    struct pl_sess *d = (struct pl_sess *)dst;
    pl_clear(dst);
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);
    pthread_mutex_unlock(&g_pl.mu);
    for (int i = 0; i < 3; i++) pl_seen(d, -1);
    pl_check(0);
    check(g_pl.slot[0].up, "проверка проходит после первой серии отказов — узел ещё жив");
    pl_seen(d, 0);                              /* соединение открылось — счёт заново */
    for (int i = 0; i < 3; i++) pl_seen(d, -1);
    pl_check(0);
    check(g_pl.slot[0].up, "между сериями было удачное соединение — вторая серия счёт не продолжает");
    for (int i = 0; i < 3; i++) pl_seen(d, -1);
    pl_check(0);
    check(!g_pl.slot[0].up && g_pl.said_up == 0,
          "две серии отказов подряд, и проверка проходила, — узел мёртв, демону down");
    check(strstr(g_pl.why, "соединения не открываются") != NULL, "причина называет соединения, а не молчание узла");
    uint64_t retry = g_pl.slot[0].retry;
    pl_check(0);                                /* круг: свой прежний узел отвечает на проверку */
    check(g_pl.slot[0].up, "круг: узел ответил на проверку — слот снова жив");
    pthread_mutex_lock(&g_pl.mu);
    pl_bind(d, 0);                              /* поколение слота сменилось */
    pthread_mutex_unlock(&g_pl.mu);
    for (int i = 0; i < 3; i++) pl_seen(d, -1);
    pl_check(0);
    check(!g_pl.slot[0].up && g_pl.slot[0].retry >= retry,
          "ожил без удачных соединений — первой же серии хватает, пауза круга не сбрасывается");
}

/* Круг поиска узла у мёртвого слота не растёт до минут: сервер вернулся, а группа возвращается на него
 * только когда круг дойдёт до проверки (на стенде QEMU — через 313 с). Пауза растёт 15, 30 с и
 * остаётся на PL_RETRY_MAX_S. */
static void t_pool_retry_cap(void) {
    for (int i = 0; i < 5; i++) g_fn[i].alive = 0;
    pool_new(1, BY_CONNECTION, 2, NULL);
    pl_check(0);
    pl_check(0);                                /* мёртв: первый круг пуст */
    uint64_t at[8];
    for (int k = 0; k < 8; k++) { pl_check(0); at[k] = g_pl.slot[0].retry; }
    check(at[7] == PL_RETRY_MAX_S && PL_RETRY_MAX_S <= 30,
          "круг пустого слота: пауза после восьми пустых кругов — не больше 30 с");
    g_fn[0].alive = 1;
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].retry == PL_RETRY_S, "круг: узел вернулся — слот жив, пауза круга заново 15 с");
}

static void t_pool_state(void) {
    char dir[] = "/tmp/poolmatch.XXXXXX";
    if (!mkdtemp(dir)) { check(0, "стенд: каталог состояния"); return; }
    steer_set_state_dir(dir);
    for (int i = 0; i < 5; i++) g_fn[i].alive = 1;
    pool_new(3, BY_SITE, 5, "vl");
    pl_publish();
    pl_check(1);
    pl_check(2);
    char path[200], buf[1024] = "";
    snprintf(path, sizeof path, "%s/pm-vl", dir);
    FILE *f = fopen(path, "r");
    size_t r = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
    if (f) fclose(f);
    buf[r] = '\0';
    char want[300];
    snprintf(want, sizeof want, "\"want\":3,\"slots\":3,\"by\":\"site\",\"active\":[{\"index\":0,\"name\":\"n0\"},"
             "{\"index\":1,\"name\":\"n1\"},{\"index\":2,\"name\":\"n2\"}]");
    check(strstr(buf, want) != NULL && strstr(buf, "\"pid\":"), "файл состояния — активные узлы с номерами и именами");
    /* diag выхода (steer-api.md, 2.3) — в том же файле: ядро печатает его в `steer diag`. */
    check(strstr(buf, "\"diag\":[{\"id\":\"nodes\",\"verdict\":\"ok\",\"what\":\"выход vl: активных узлов 3 из 3\"") != NULL,
          "  и diag: активных узлов столько, сколько просили");
    unlink(path);
    rmdir(dir);
}

/* pick: latency — самые быстрые узлы подписки в одном туннеле: замер всех кандидатов, пересадка слота
 * на быстрого с допуском, соединения прежнего живого узла доживают на нём, а смерть узла по-прежнему
 * рвёт только его соединения. */
static void t_pool_latency(void) {
    for (int i = 0; i < 5; i++) { g_fn[i].alive = 1; g_fn[i].delay_ms = 0; }
    g_fn[0].delay_ms = 120;
    g_fn[1].delay_ms = 10;
    g_fn[2].alive = 0;
    g_fn[3].delay_ms = 50;
    g_pick = POOL_PICK_LATENCY;
    g_tol = -1;
    pool_new(1, BY_CONNECTION, 4, NULL);
    check(g_pl.cf.tolerance_ms == POOL_LAT_TOLERANCE_MS, "pick: latency — допуск по умолчанию 50 мс");
    uint64_t t0 = pl_now_ms();
    pl_lat_measure();
    uint64_t took = pl_now_ms() - t0;
    check(g_pl.lat[1] >= 0 && g_pl.lat[3] >= 0 && g_pl.lat[0] >= 0 && g_pl.lat[2] == -1 &&
          g_pl.lat[1] < g_pl.lat[3] && g_pl.lat[3] < g_pl.lat[0],
          "замер: время проверки каждого кандидата, не ответивший — -1");
    check(took < 250, "замер: кандидаты меряются разом, а не один за другим");

    /* Соединение на узле 0 до пересадки. */
    struct conn *a = NULL;
    for (uint16_t p = 52000; p < 52010 && !a; p++) a = pm_open(p, 0x0c0c0c0cu);
    check(a && ((const struct pl_sess *)SESS(a))->nidx == 0, "стенд: соединение на узле 0");
    if (!a) goto out;
    struct flow_key ka = a->key;
    unsigned gen0 = g_pl.slot[0].gen;
    pl_lat_rebalance();
    check(g_pl.slot[0].node == 1 && g_pl.slot[0].up && g_pl.slot[0].gen != gen0,
          "пересадка: слот — на самый быстрый узел (1), поколение новое");
    pm_sweep();
    check(conn_find(&ka) != NULL, "пересадка: соединение прежнего живого узла не рвётся");
    struct conn *b = NULL;
    for (uint16_t p = 52100; p < 52110 && !b; p++) b = pm_open(p, 0x0c0c0c0du);
    check(b && ((const struct pl_sess *)SESS(b))->nidx == 1, "пересадка: новое соединение — на быстрый узел");
    if (!b) goto out;
    struct flow_key kb = b->key;

    /* Допуск: 3 быстрее 1 меньше чем на 50 мс — слот остаётся. */
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lat[1] = 80;
    g_pl.lat[3] = 40;
    pthread_mutex_unlock(&g_pl.mu);
    pl_lat_rebalance();
    check(g_pl.slot[0].node == 1, "допуск: быстрее меньше чем на 50 мс — узел не меняется");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lat[1] = 200;
    pthread_mutex_unlock(&g_pl.mu);
    pl_lat_rebalance();
    check(g_pl.slot[0].node == 3, "допуск: быстрее больше чем на 50 мс — узел меняется");

    /* Новый узел (3) умер: замена — по замеру, а не по порядку (0: 120 мс быстрее 1: 200 мс). Сброс —
     * только соединений умершего узла. */
    struct conn *c = NULL;
    for (uint16_t p = 52200; p < 52210 && !c; p++) c = pm_open(p, 0x0c0c0c0eu);
    check(c && ((const struct pl_sess *)SESS(c))->nidx == 3, "стенд: соединение на узле 3");
    if (!c) goto out;
    struct flow_key kc = c->key;
    g_fn[3].alive = 0;
    pl_check(0);
    pl_check(0);
    check(g_pl.slot[0].up && g_pl.slot[0].node == 0, "смерть узла: замена — самый быстрый по замеру из живых");
    pm_sweep();
    check(!conn_find(&kc), "смерть узла: его соединение — в сброс");
    check(conn_find(&ka) && conn_find(&kb), "смерть узла: соединения прежних живых узлов не тронуты");

    /* tolerance: 0 — менять на любой более быстрый. */
    g_tol = 0;
    g_fn[3].alive = 1;
    pool_new(1, BY_CONNECTION, 4, NULL);
    check(g_pl.cf.tolerance_ms == 0, "tolerance: 0 — значение, а не «умолчание»");
    pthread_mutex_lock(&g_pl.mu);
    g_pl.lat[0] = 31; g_pl.lat[1] = 30; g_pl.lat[2] = -1; g_pl.lat[3] = 90;
    pthread_mutex_unlock(&g_pl.mu);
    pl_lat_rebalance();
    check(g_pl.slot[0].node == 1, "tolerance: 0 — узел меняется и на 1 мс быстрее");

    /* Файл состояния: замер кандидатов, и diag по-прежнему считает активные узлы по "index". */
    char dir[] = "/tmp/poolmatch.XXXXXX";
    if (mkdtemp(dir)) {
        steer_set_state_dir(dir);
        pool_new(1, BY_CONNECTION, 4, "lt");
        pthread_mutex_lock(&g_pl.mu);
        g_pl.lat[0] = 120; g_pl.lat[1] = 10; g_pl.lat[2] = -1;
        pthread_mutex_unlock(&g_pl.mu);
        __atomic_add_fetch(&g_pl.lat_round, 1, __ATOMIC_RELAXED);
        pl_publish();
        char path[200], buf[1024] = "";
        snprintf(path, sizeof path, "%s/pm-lt", dir);
        FILE *f = fopen(path, "r");
        size_t r = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
        if (f) fclose(f);
        buf[r] = '\0';
        int idx = 0;
        for (const char *q = buf; (q = strstr(q, "\"index\":")); q++) idx++;
        check(strstr(buf, "\"pick\":\"latency\",\"latency\":{\"0\":120,\"1\":10,\"2\":-1},\"lat_stat\":{\"samples\":3,\"nodes\":{") && idx == 1,
              "файл состояния: замер кандидатов, не мерянный узел не назван, активный — один \"index\"");
        unlink(path);
        rmdir(dir);
    }
out:
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    pm_drain(NULL, NULL);
    for (int i = 0; i < 5; i++) { g_fn[i].alive = 1; g_fn[i].delay_ms = 0; }
    g_pick = 0;
    g_tol = -1;
}

/* Оценка узла по нескольким пробам: среднее + 2 · джиттер + 1000 мс · доля потерь. Потери и джиттер
 * делают узел хуже, узел без ответов мёртв, а круг по времени не растёт (пробы идут разом). */
static void t_pool_score(void) {
    for (int i = 0; i < 5; i++) { g_fn[i].alive = 1; g_fn[i].delay_ms = 0; g_fn[i].flaky = 0; g_fn[i].calls = 0; }
    g_pick = POOL_PICK_LATENCY;
    g_tol = -1;
    pool_new(1, BY_CONNECTION, 4, NULL);
    int *s = g_pl.smp;
    s[0] = 100; s[1] = 100; s[2] = 100;                 /* узел 0: ровно, без потерь */
    s[3] = 100; s[4] = -1; s[5] = 130;                  /* узел 1: потеря и разброс */
    s[6] = -1; s[7] = -1; s[8] = -1;                    /* узел 2: молчит */
    s[9] = 70; s[10] = 130; s[11] = 100;                /* узел 3: джиттер при том же среднем */
    pthread_mutex_lock(&g_pl.mu);
    for (int k = 0; k < 4; k++) pl_lat_score(k);
    pthread_mutex_unlock(&g_pl.mu);
    check(g_pl.lat[0] == 100 && g_pl.lst[0].loss == 0 && g_pl.lst[0].jitter == 0,
          "оценка: ровные пробы без потерь — оценка равна среднему");
    check(g_pl.lst[1].ms == 115 && g_pl.lst[1].jitter == 15 && g_pl.lst[1].loss == 33 && g_pl.lat[1] == 478,
          "оценка: среднее 115 + 2 × джиттер 15 + потеря 1/3 × 1000 = 478");
    check(g_pl.lat[2] == -1 && g_pl.lst[2].loss == 100, "оценка: ни одной ответившей пробы — узел мёртв (-1)");
    check(g_pl.lat[3] == 100 + 2 * 20 && g_pl.lat[3] > g_pl.lat[0], "оценка: джиттер при том же среднем — хуже");

    /* Круг целиком: узел с каждой третьей потерянной пробой проигрывает более медленному ровному. */
    g_fn[0].delay_ms = 10; g_fn[0].flaky = 1;
    g_fn[1].delay_ms = 120;
    pool_new(1, BY_CONNECTION, 2, NULL);
    uint64_t t0 = pl_now_ms();
    pl_lat_measure();
    uint64_t took = pl_now_ms() - t0;
    check(g_pl.lst[0].loss == 33 && g_pl.lat[0] > g_pl.lat[1] && g_pl.lat[1] >= 120,
          "круг: узел с потерями (быстрый) хуже ровного (медленного)");
    pl_lat_rebalance();
    check(g_pl.slot[0].node == 1, "пересадка по оценке: слот уходит с узла с потерями");
    check(took < 400, "круг: три пробы на узел идут разом — время круга не втрое");
    for (int i = 0; i < 5; i++) { g_fn[i].alive = 1; g_fn[i].delay_ms = 0; g_fn[i].flaky = 0; }
    g_pick = 0;
}

/* Проверка страны выхода: заявленная по флагу в имени и фактическая из geo_trace; расхождение — флаг. */
static char g_geo_cc[3] = "DE";
static int g_geo_rc, g_geo_calls;
int geo_trace_exit(const char *dev, struct exit_sample *obs, char *why, size_t wn, int (*prepare)(int,void *), void *arg) {
    if (strcmp(dev,"tun9")) return -1; /* Только geo-фикстура реализует flow_open. */
    __atomic_add_fetch(&g_geo_calls, 1, __ATOMIC_RELAXED);
    if (g_geo_rc) { snprintf(why, wn, "стенд: нет ответа"); return -1; }
    int fd = socket(AF_INET,SOCK_STREAM,0);
    if (fd < 0) return -1;
    if (prepare(fd,arg)) { close(fd); return -1; }
    struct flow_key key = {.dst=htonl(0x01010101),.sport=g_pl.geo_port,.dport=443};
    void *s = calloc(1,g_pl_ops.sess_size);
    pl_clear(s); pl_flow_open(NULL,s,&key,0);
    snprintf(obs->ip,sizeof obs->ip,"192.0.2.%d",((struct pl_sess *)s)->nidx+1);
    obs->at = 100; memcpy(obs->cc,g_geo_cc,3);
    free(s); close(fd);
    return 0;
}

static void geo_wait(void) {
    for (int i = 0; i < 2000; i++) {
        pthread_mutex_lock(&g_pl.mu);
        int busy = g_pl.geo_busy;
        pthread_mutex_unlock(&g_pl.mu);
        if (!busy) return;
        struct timespec ts = { 0, 1000000 };
        nanosleep(&ts, NULL);
    }
}

static char *geo_state_file(const char *dir, const char *out) {
    static char buf[2048];
    char path[200];
    snprintf(path, sizeof path, "%s/pm-%s", dir, out);
    FILE *f = fopen(path, "r");
    size_t r = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
    if (f) fclose(f);
    buf[r] = '\0';
    unlink(path);
    return buf;
}

static void t_pool_geo(void) {
    char dir[] = "/tmp/poolmatch.XXXXXX";
    if (!mkdtemp(dir)) return;
    steer_set_state_dir(dir);
    for (int i = 0; i < 5; i++) { g_fn[i].alive = 1; g_fn[i].delay_ms = 0; g_fn[i].flaky = 0; }
    g_geo_retry_s = 0;
    /* Имя узла 0 — флаг Нидерландов (U+1F1F3 U+1F1F1) и буква. */
    snprintf(g_fn[0].name, sizeof g_fn[0].name, "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1x");
    g_pick = 0;

    g_geo_rc = 0; g_geo_calls = 0;
    pool_new(1, BY_CONNECTION, 3, "geo");
    snprintf(g_pl.dev, sizeof g_pl.dev, "tun9");
    pl_publish();
    geo_wait();
    pl_publish();
    char *b = geo_state_file(dir, "geo");
    check(strstr(b, "\"node_cc\":\"NL\"") && strstr(b, "\"geo_cc\":\"DE\"") && strstr(b, "\"geo_mismatch\":true") &&
          strstr(b, "\"active\":[{\"index\":0,\"name\":\"\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1x\",\"cc\":\"NL\"}]"),
          "страна: заявленная NL, фактическая DE, расхождение — флаг; у активного узла cc");
    check(g_geo_calls == 1, "страна: один запрос на подъём, а не опрос");
    pl_publish();
    pl_publish();
    check(g_geo_calls == 1, "страна: без смены узла проверка не повторяется");

    /* Совпала — флага расхождения нет. */
    memcpy(g_geo_cc, "NL", 3);
    pool_new(1, BY_CONNECTION, 3, "geo");
    snprintf(g_pl.dev, sizeof g_pl.dev, "tun9");
    pl_publish();
    geo_wait();
    pl_publish();
    b = geo_state_file(dir, "geo");
    check(strstr(b, "\"geo_cc\":\"NL\"") && !strstr(b, "geo_mismatch"), "страна: совпала — расхождения нет");

    /* Смена узла — новая проверка, чужой результат прежнему не приписывается. */
    memcpy(g_geo_cc, "FR", 3);
    g_geo_calls = 0;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[0].node = 1;
    pthread_mutex_unlock(&g_pl.mu);
    pl_publish();
    geo_wait();
    pl_publish();
    b = geo_state_file(dir, "geo");
    check(g_geo_calls == 1 && strstr(b, "\"geo_cc\":\"FR\"") && !strstr(b, "node_cc"),
          "страна: смена узла — новая проверка; у узла без флага нет node_cc и расхождения");

    /* Не вышло: одна повторная попытка и geo_failed. */
    g_geo_rc = -1; g_geo_calls = 0;
    pool_new(1, BY_CONNECTION, 3, "geo");
    snprintf(g_pl.dev, sizeof g_pl.dev, "tun9");
    pl_publish();
    geo_wait();
    pl_publish();
    b = geo_state_file(dir, "geo");
    check(g_geo_calls == 2 && strstr(b, "\"geo_failed\":true") && !strstr(b, "geo_cc"),
          "страна: не вышло — одна повторная попытка и geo_failed");

    /* Разным активным узлам соответствуют разные проверочные соединения. */
    g_geo_rc = 0; g_geo_calls = 0;
    pool_new(2, BY_CONNECTION, 3, "geo");
    snprintf(g_pl.dev, sizeof g_pl.dev, "tun9");
    g_pl.slot[1].node = 1;
    g_pl.slot[1].up = 1;
    pl_publish();
    geo_wait();
    b = geo_state_file(dir,"geo");
    check(g_geo_calls == 2 && strstr(b,"192.0.2.1") && strstr(b,"192.0.2.2"), "у двух активных узлов свои IP выхода");
    g_geo_retry_s = PL_GEO_RETRY_S;
    snprintf(g_fn[0].name, sizeof g_fn[0].name, "n0");
    rmdir(dir);
}

/* ---- дайлер в цикле рабочего (DC_INLOOP) ------------------------------------------------------- */

/* Поддельный дайлер без дескрипторов и без установщика: связь — готовая сессия, нагрузка лежит в ней же
 * (как у hysteria2: очередь блоков), стенд кладёт и забирает руками. Проверяется то, что видно снаружи:
 * connect зовётся самим стеком в его потоке (установщиков нет вовсе), исход приходит через
 * stack_sess_ready — сразу или позже, пока соединение ждёт (данные клиента лежат в его сокете), — чтение
 * отдаёт указатель в сессию, место у узла (room) решает, читается ли сокет клиента, а оборванная связь —
 * RST, а не FIN. Само ожидание
 * в epoll и таймеры дайлера — дело worker_loop, и его гоняет стенд в сетевых пространствах
 * (tests/run-hy2.sh). */
struct hsess { int fd; };           /* общий вид для прочих поддельных дайлеров стенда: поле fd первым */
static const char *h_peer(const void *ctx) { (void)ctx; return "подмена"; }
static void h_describe(const void *ctx, char *out, size_t n) { (void)ctx; snprintf(out, n, "подмена"); }
static const char *h_strerror(int rc) { (void)rc; return "подмена"; }
static int h_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    (void)ctx; (void)sess; (void)k; (void)udp;
    return 0;
}
static int h_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                  const unsigned char *d, size_t n) {
    (void)ctx; (void)k; (void)udp;
    ssize_t w = send(((struct hsess *)sess)->fd, d, n, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (w == (ssize_t)n) return SEND_OK;
    return w < 0 && errno == EAGAIN ? SEND_AGAIN : SEND_FATAL;
}
static int h_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    ssize_t r = recv(((struct hsess *)sess)->fd, buf, cap, MSG_DONTWAIT);
    *data = buf;
    *got = r > 0 ? (size_t)r : 0;
    return 0;
}
static int h_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                     dialer_emit_fn emit, void *arg) {
    (void)ctx; (void)sess; (void)udp;
    return emit(arg, d, n);
}
struct isess {
    int linked;
    unsigned char q[3000];
    size_t qn;
    int rx_fin, aborted;
    long room;
};
static int g_in_connects, g_in_same_thread, g_in_mode, g_in_rc;     /* mode 1 — исход скажет стенд позже */
static pthread_t g_in_thr;
static struct isess *g_in_late;
static size_t g_in_sent;

static int in_connect(const void *ctx, void *sess, int t) {
    (void)ctx; (void)t;
    struct isess *s = sess;
    g_in_connects++;
    g_in_same_thread = pthread_equal(pthread_self(), g_in_thr);
    if (g_in_rc) return g_in_rc;                 /* отказ на месте: стек сам записывает исход */
    if (g_in_mode) { g_in_late = s; return 0; }
    s->linked = 1;
    stack_sess_ready(sess, 0);                   /* из самого connect — можно */
    return 0;
}
static void in_close(void *sess) { ((struct isess *)sess)->linked = 0; }
static void in_clear(void *sess) { ((struct isess *)sess)->linked = 0; }
static int in_fd(const void *sess) { return ((const struct isess *)sess)->linked ? 77 : -1; }
static int in_has_data(const void *sess) { return ((const struct isess *)sess)->qn > 0; }
static int in_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    (void)ctx; (void)k; (void)udp;
    memset(sess, 0, sizeof(struct isess));
    ((struct isess *)sess)->room = 20000;
    return 0;
}
static int in_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                   const unsigned char *d, size_t n) {
    (void)ctx; (void)sess; (void)k; (void)udp; (void)d;
    g_in_sent += n;
    return SEND_OK;
}
static long in_room(const void *ctx, void *sess) { (void)ctx; return ((struct isess *)sess)->room; }
static int in_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    struct isess *s = sess;
    (void)buf; (void)cap;
    *got = 0;
    if (s->aborted) return -1;
    if (!s->qn) return s->rx_fin ? -1 : 0;
    *data = s->q;                                /* указатель в саму сессию, без копии в буфер стека */
    *got = s->qn;
    s->qn = 0;
    return 0;
}
static int in_aborted(const void *sess) { return ((const struct isess *)sess)->aborted; }
static void in_loop_start(int w, int n) { (void)w; (void)n; }
static void in_loop_poll(int r) { (void)r; }
static int in_loop_wait(void) { return -1; }
static void in_loop_stop(void) {}

static const struct dialer_ops in_ops = {
    .name = "в цикле", .caps = DC_INLOOP, .sess_size = sizeof(struct isess),
    .peer = h_peer, .describe = h_describe, .strerror = h_strerror, .connect = in_connect,
    .close = in_close, .clear = in_clear, .fd = in_fd, .has_data = in_has_data,
    .flow_open = in_flow_open, .send = in_send, .room = in_room, .dgram_frame = f_dgram_frame,
    .read = in_read, .deliver = h_deliver, .loop_start = in_loop_start, .loop_poll = in_loop_poll,
    .loop_wait = in_loop_wait, .loop_stop = in_loop_stop, .aborted = in_aborted,
};

static void t_inloop(void) {
    static const struct dialer hd = { .ops = &in_ops, .ctx = NULL };
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    g_spare_want = 0;
    stack_setup(&hd);
    g_in_thr = pthread_self();
    g_in_rc = 0;
    g_in_mode = 0;
    g_in_connects = 0;
    pm_drain(NULL, NULL);
    check(g_inloop, "в цикле: бит DC_INLOOP принят стеком");

    /* Исход сразу, из самого connect: ни установщика, ни потока. Установщики от прежних проверок могут уже
     * стоять (g_cq.started), поэтому смотрим на очередь: заявка в неё не ложится. */
    unsigned head0 = g_cq.r[0].head + g_cq.r[1].head;
    struct conn *c = pm_open(41000, SRV_IP);
    check(c != NULL && g_in_connects == 1 && g_in_same_thread,
          "в цикле: connect зовёт сам стек, в своём потоке");
    check(g_cq.r[0].head + g_cq.r[1].head == head0 && g_cq.n == 0, "  заявка установщику не ставилась (очередь не двигалась)");
    if (!c) return;
    check(c->fd == 77 && !c->armed, "  связь есть, а в epoll соединению ставить нечего (дескриптора нет)");

    /* Данные вниз: сессия говорит stack_sess_rx, стек читает указатель в неё и отдаёт клиенту в сокет. */
    int cfd = cli_fd(c);
    struct isess *is = SESS(c);
    memset(is->q, 'q', 1000);
    is->qn = 1000;
    g_rx_kick = 0;
    c->rx_ready = 0;
    stack_sess_rx(is);
    check(c->rx_ready && g_rx_kick, "в цикле: stack_sess_rx ставит чтение и признак витка");
    drain_conn(c, &g_tun);
    unsigned char qb[1100];
    check(cli_get(cfd, qb, sizeof qb) == 1000 && qb[0] == 'q' && qb[999] == 'q',
          "  клиенту ушло 1000 байт из сессии");

    /* Место у узла (room) решает, читается ли сокет клиента: нет места — данные ждут в сокете, вырастет —
     * stack_sess_room будит цикл, и проход сроков дочитывает без нового события на сокете. */
    unsigned char ud[100];
    memset(ud, 'u', sizeof ud);
    size_t was_sent = g_in_sent;
    is->room = 0;
    cli_put(c, ud, sizeof ud);
    cli_pump(c);
    check(!sock_want_read(c) && g_in_sent == was_sent && srv_pending(c) == (int)sizeof ud,
          "в цикле: места у узла нет — сокет клиента не читается, данные ждут в нём");
    is->room = 30000;
    g_rx_kick = 0;
    stack_sess_room(is);
    check(g_rx_kick && sock_want_read(c), "  выросшее место: цикл будится, сокет снова читается");
    conn_deadlines(c, &g_tun, c->estab_ns + 1);
    check(g_in_sent == was_sent + sizeof ud && srv_pending(c) == 0, "  проход сроков дочитал клиента — 100 байт ушли узлу");

    /* Оборванная связь — RST, а не FIN. */
    is->aborted = 1;
    stack_sess_rx(is);
    drain_conn(c, &g_tun);
    check(c->srv_closed && c->aborted, "в цикле: чтение с ошибкой при оборванной связи — соединение оборвано");
    conn_deadlines(c, &g_tun, g_now_ns ? g_now_ns : now_ns());
    check(cli_end(cfd) == 2, "  клиенту RST, а не FIN");

    /* Исход позже: соединение ждёт (pending), клиент пишет в сокет, исход приходит из дайлера. */
    g_in_mode = 1;
    g_in_late = NULL;
    uint16_t sp = 41001;
    c = sock_conn_tcp(sp, SRV_IP);
    check(c && c->pending && !__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) && g_in_late,
          "в цикле: исход не сразу — заявка ждёт, соединение недотрогаемо");
    if (c && g_in_late) {
        unsigned char d[100];
        memset(d, 'e', sizeof d);
        cli_put(c, d, sizeof d);
        size_t was = g_in_sent;
        check(c->early_n == 0 && g_in_sent == was && srv_pending(c) == (int)sizeof d,
              "  данные клиента ждут в его сокете, в буфере ничего, узлу не уходят");
        g_in_late->linked = 1;
        stack_sess_ready(g_in_late, 0);
        check(__atomic_load_n(&c->done, __ATOMIC_ACQUIRE) && c->rc == 0, "  stack_sess_ready поднимает готовность заявки");
        check(!conn_ready(c, &g_tun) && g_in_sent == was, "  разбор готовности — поток поднят, сокет ещё не читали");
        conn_deadlines(c, &g_tun, c->estab_ns + 1);
        check(g_in_sent == was + sizeof d, "  проход сроков прочитал сокет — данные ушли узлу");
        conn_drop(c);
    }

    /* Отказ на месте: код из connect — исход заявки, клиенту RST. */
    g_in_mode = 0;
    g_in_rc = -2;
    sp = 41002;
    c = sock_conn_tcp(sp, SRV_IP);
    check(c && c->pending && __atomic_load_n(&c->done, __ATOMIC_ACQUIRE) && c->rc == -2,
          "в цикле: отказ connect — исход заявки без ожидания");
    if (c) {
        int rfd = cli_fd(c);
        check(conn_ready(c, &g_tun) == 1, "  разбор готовности закрывает соединение");
        check(cli_end(rfd) == 2, "  клиенту RST");
    }
    g_in_rc = 0;
    while (g_conns && g_live_n) conn_drop(&g_conns[g_live[0]]);
    pm_drain(NULL, NULL);
    g_inloop = 0;
}

/* Пул узлов и сброс соединений — после проверок разбора: пул заводит свой дайлер (pool_new), и
 * таблица соединений с этого места живёт с ним. */
static int pool_part(void) {
    signal(SIGPIPE, SIG_IGN);
    for (int i = 0; i < 80; i++) {
        g_sel[i] = i;
        snprintf(g_fn[i].name, sizeof g_fn[i].name, "n%d", i);
        snprintf(g_fn[i].host, sizeof g_fn[i].host, "h%d", i);
        g_fn[i].alive = 1;
    }
    g_lfd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    if (g_lfd < 0 || bind(g_lfd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(g_lfd, 64) != 0 ||
        getsockname(g_lfd, (struct sockaddr *)&sa, &sl) != 0) return 2;
    g_lport = ntohs(sa.sin_port);
    dev_drain(NULL);
    t_pool_stack();
    t_pool_stale();
    t_pool_reup();
    t_pool_pick();
    t_pool_pick_changes();
    t_pool_many();
    t_pool_refill();
    t_pool_dead_recovery();
    t_pool_watch_generation();
    t_pool_watch_extension();
    t_pool_target_health();
    t_pool_health_unproven();
    t_pool_explicit_refusal();
    t_pool_peer_path();
    t_pool_fast_recovery();
    t_pool_spares();
    t_pool_spare_epoch();
    t_pool_kick_once();
    t_pool_unproven();
    t_pool_retry_cap();
    t_pool_state();
    t_pool_latency();
    t_pool_score();
    t_pool_geo();
    t_inloop();
    return 0;
}

/* ---- пополнение запасных не молотит узел ------------------------------------------------------- */

/* Жалоба (Telegram, splify2 26.10, узел 3x-ui): после нескольких «пингов» узла из интерфейса роутер
 * открывает соединения к узлу и без правил, узел начинает молчать на ClientHello и приходит в себя через
 * 10-15 с. Каждое соединение, пришедшее после затишья, тянуло за собой ещё четыре запасных, а отказ узла
 * отодвигал пополнение на одни и те же пять секунд. Здесь считаются попытки установления к узлу на
 * подменённом дайлере и подменённых часах (g_spare_clock_ns): минуты — без ожидания. */
struct csess { int fd; };
static int g_cd_rc;                  /* что вернёт connect */
static int g_cd_total, g_cd_spare;   /* попыток всего и в запасные слоты */
static int g_cd_busy;                /* connect сейчас идёт */

static int cd_connect(const void *ctx, void *sess, int t) {
    (void)ctx; (void)t;
    __atomic_add_fetch(&g_cd_busy, 1, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&g_cd_total, 1, __ATOMIC_SEQ_CST);
    for (int i = 0; i < SPARE_MAX; i++)
        if (g_spares[i].sess == sess) __atomic_add_fetch(&g_cd_spare, 1, __ATOMIC_SEQ_CST);
    int rc = g_cd_rc;
    ((struct csess *)sess)->fd = rc == 0 ? 99 : -1;
    __atomic_sub_fetch(&g_cd_busy, 1, __ATOMIC_SEQ_CST);
    return rc;
}
static void cd_take(void *dst, void *src) { (void)dst; (void)src; }
static void cd_close(void *sess) { ((struct csess *)sess)->fd = -1; }
static void cd_clear(void *sess) { ((struct csess *)sess)->fd = -1; }
static int cd_fd(const void *sess) { (void)sess; return -1; }   /* poll в checkout: -1 не опрашивается */
static int cd_has_data(const void *sess) { (void)sess; return 0; }
static const struct dialer_ops cd_ops = {
    .name = "счёт", .caps = DC_PRECONNECT, .sess_size = sizeof(struct csess),
    .peer = h_peer, .describe = h_describe, .strerror = h_strerror, .connect = cd_connect,
    .take = cd_take, .close = cd_close, .clear = cd_clear, .fd = cd_fd, .has_data = cd_has_data,
    .flow_open = h_flow_open, .send = h_send, .dgram_frame = f_dgram_frame, .read = h_read,
    .deliver = h_deliver,
};

/* Дождаться, пока установщики разберут очередь и закончат. */
static void cd_settle(void) {
    for (int i = 0; i < 400; i++) {
        pthread_mutex_lock(&g_cq.mu);
        int n = (int)g_cq.n;
        pthread_mutex_unlock(&g_cq.mu);
        if (!n && !__atomic_load_n(&g_cd_busy, __ATOMIC_SEQ_CST)) { usleep(20000); return; }
        usleep(5000);
    }
}

/* Одно «соединение клиента» в момент t мс: то, что делает SYN в stack.c, — взять запасную и
 * пополнить пул. */
static void cd_syn(uint64_t t_ms) {
    g_spare_clock_ns = t_ms * 1000000ull + 1000000000000ull;
    static struct csess out;
    spare_sweep();
    if (spare_checkout(&out) == 0) cd_close(&out);
    spare_refill();
    cd_settle();
}

static void t_spare_churn(void) {
    static struct dialer cd = { .ops = &cd_ops, .ctx = NULL };
    const struct dialer *save_dl = g_dl;
    int save_want = g_spare_want;
    g_spare_want = 4;
    stack_setup(&cd);
    g_spare_fail_ns = 0;
    g_spare_syn_ns = 0;
    for (int i = 0; i < SPARE_MAX; i++) g_spares[i].state = SPARE_EMPTY;

    /* Одиночные соединения раз в десять секунд (проверка отклика из интерфейса): по одному
     * соединению к узлу на проверку, без запасных. */
    g_cd_rc = 0; g_cd_total = g_cd_spare = 0;
    for (int k = 0; k < 6; k++) cd_syn((uint64_t)k * 10000);
    check(g_cd_spare == 0, "запасные: одиночные соединения раз в 10 с запасных не заводят");

    /* Поток соединений к здоровому узлу — запасные копятся, выгода пула цела. */
    g_cd_total = g_cd_spare = 0;
    for (int k = 0; k < 5; k++) cd_syn(100000 + (uint64_t)k * 100);
    check(g_cd_spare >= 3, "запасные: поток соединений к здоровому узлу пополняет пул");

    /* Затишье: ни одной попытки установления, пока соединений нет. */
    g_cd_total = 0;
    cd_settle();
    g_spare_clock_ns += 300ull * 1000000000ull;
    spare_sweep();
    check(g_cd_total == 0, "запасные: в затишье без соединений узлу не уходит ни одной попытки");

    /* Узел отказывает на каждом соединении, клиент открывает соединение каждую секунду две минуты. */
    for (int i = 0; i < SPARE_MAX; i++) { g_spares[i].state = SPARE_EMPTY; }
    g_spare_fail_ns = 0; g_spare_fail_n = 0; g_spare_syn_ns = 0;
    g_cd_rc = -1; g_cd_total = g_cd_spare = 0;
    for (int k = 0; k < 120; k++) cd_syn(1000000 + (uint64_t)k * 1000);
    printf("  отказ узла, 120 соединений за 120 с: запасных попыток %d\n", g_cd_spare);
    check(g_cd_spare <= 16, "запасные: узел отказывает две минуты — попыток в запасные не больше шестнадцати (было 96)");

    /* Узел ожил — первое же удачное установление снимает паузу, пул снова копится. */
    g_cd_rc = 0; g_cd_total = g_cd_spare = 0;
    g_spare_clock_ns += 100ull * 1000000000ull;
    for (int k = 0; k < 4; k++) cd_syn(2000000 + (uint64_t)k * 100);
    check(g_cd_spare >= 1, "запасные: узел ожил — пополнение возобновляется");

    for (int i = 0; i < SPARE_MAX; i++) g_spares[i].state = SPARE_EMPTY;
    g_spare_clock_ns = 0;
    g_spare_want = save_want;
    stack_setup(save_dl);
}

/* ---- раздача пакетов по рабочим потокам (R-146) ---------------------------------------------
 * Хэш владельца (stack_owner) — единственное, на чём держится «обе половины соединения у одного
 * потока»: читатель раздаёт им, рабочий проверяет им же. Проверяется то, что от него требуется:
 *   - один владелец у всех пакетов одного соединения, что бы в них ни менялось (флаги, номера,
 *     окно, размер, нагрузка), и у фрагментов одной датаграммы;
 *   - соединения расходятся по рабочим ровно, а не кучей, и не по тем же признакам, что корзины
 *     таблицы потока (иначе рабочий использовал бы 1/N корзин);
 *   - собранная из фрагментов датаграмма уходит владельцу своей пятёрки через почту, а не
 *     открывает вторую сессию у собравшего. */
static size_t own_pkt(unsigned char *p, uint32_t src, uint32_t dst, unsigned proto, unsigned sport,
                      unsigned dport, size_t pay, unsigned flags) {
    size_t hl = proto == 6 ? 40 : 28;
    memset(p, 0, hl + pay);
    p[0] = 0x45;
    p[2] = (unsigned char)((hl + pay) >> 8); p[3] = (unsigned char)(hl + pay);
    p[8] = 64; p[9] = (unsigned char)proto;
    memcpy(p + 12, &src, 4); memcpy(p + 16, &dst, 4);
    p[20] = (unsigned char)(sport >> 8); p[21] = (unsigned char)sport;
    p[22] = (unsigned char)(dport >> 8); p[23] = (unsigned char)dport;
    if (proto == 6) { p[32] = 0x50; p[33] = (unsigned char)flags; p[24] = (unsigned char)flags; p[28] = (unsigned char)(pay); }
    if (proto == 17) { p[24] = (unsigned char)((8 + pay) >> 8); p[25] = (unsigned char)(8 + pay); }
    return hl + pay;
}

/* По PR #13: политика нового потока у хоста (stack_set_flow_filter). */
static int g_ff_calls, g_ff_last_udp;
static uint16_t g_ff_reject_port;
static int ff_filter(void *ctx, const struct flow_key *k, int udp) {
    (void)ctx;
    g_ff_calls++;
    g_ff_last_udp = udp;
    return k->dport == g_ff_reject_port;
}

static void t_flow_filter(void) {
    static unsigned char p[2048];
    struct flow_key key;
    size_t off, len = own_pkt(p, CLI_IP, SRV_IP, 17, 41000, 5300, 20, 0);
    check(ip_parse(p, len - 1, &key, &off) < 0 && ip_parse(p, len + 1, &key, &off) < 0,
          "IPv4: длина IP расходится с размером пакета из TUN");
    p[25] = 7;
    int tiny = ip_parse(p, len, &key, &off);
    p[25] = 29;
    check(tiny < 0 && ip_parse(p, len, &key, &off) < 0, "UDP: длина меньше заголовка или за пакетом");
    static unsigned char large[66000];
    check(!tcp_build(large, sizeof large, CLI_IP, SRV_IP, 1, 2, 0, 0, TCP_ACK,
                     g_fr_dgram, 65536 - 40, 0, 0, -1), "IPv4: пакет TCP длиной 65536 не собирается");
    dev_drain(NULL);
    stack_set_flow_filter(ff_filter, NULL);
    g_ff_reject_port = 5300;
    g_ff_calls = 0;
    int lv = g_live_n;
    size_t l = own_pkt(p, CLI_IP, SRV_IP, 17, 41000, 5300, 20, 0);
    handle_packet(&g_tun, p, l);
    unsigned char r[256];
    ssize_t rn = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT);
    check(g_ff_calls == 1 && g_ff_last_udp == 1 && g_live_n == lv,
          "политика хоста: UDP отвергнут до сессии — поток не заведён");
    check(rn >= 28 && r[9] == 1 && r[20] == 3 && r[21] == 3,
          "  и клиенту ушёл ICMP «порт недостижим», а не тишина");
    dev_drain(NULL);

    /* Пропущенный поток заводится, и на следующих пакетах политику не спрашивают. */
    g_ff_calls = 0;
    l = own_pkt(p, CLI_IP, SRV_IP, 17, 41001, 5301, 20, 0);
    p[25] = 18;
    g_sent_n = 0;
    handle_packet(&g_tun, p, l);
    handle_packet(&g_tun, p, l);
    struct flow_key uk;
    memset(&uk, 0, sizeof uk);
    uk.src = CLI_IP; uk.dst = SRV_IP; uk.sport = 41001; uk.dport = 5301; uk.proto = 17;
    struct conn *uc = conn_find(&uk);
    check(uc && g_ff_calls == 1, "политика хоста: пропущенный UDP заведён, спрошена один раз на поток");
    if (uc) {
        if (uc->pending) wait_ready(uc, 2000);
        /* UDP/5301: заголовок Mux, New и Keep. Проверяем длину обеих датаграмм. */
        check(g_sent_n == 19 + 22 + 12 + 6 + 12 && g_sent[18] == VLESS_CMD_MUX &&
              g_sent[41] == 0 && g_sent[42] == 10 && g_sent[59] == 0 && g_sent[60] == 10,
              "UDP: дважды переданы только 10 байт данных без хвоста IP");
        conn_drop(uc);
    }

    /* TCP: принятое соединение отвергнуто — сброс клиенту, слота нет. */
    g_ff_reject_port = SRV_PORT;
    g_ff_calls = 0;
    lv = g_live_n;
    int sv[2];
    struct conn *tc = NULL;
    if (cli_pair_unix(sv) == 0) {
        struct flow_key k;
        memset(&k, 0, sizeof k);
        k.src = CLI_IP; k.dst = SRV_IP; k.sport = 41002; k.dport = SRV_PORT; k.proto = 6;
        tc = conn_accept(sv[0], &k, &g_tun);
        char b;
        ssize_t got = read(sv[1], &b, 1);
        check(!tc && g_ff_calls == 1 && g_ff_last_udp == 0 && g_live_n == lv && got <= 0,
              "политика хоста: TCP отвергнут — сокет клиента закрыт, соединение не заведено");
        close(sv[1]);
    }
    stack_set_flow_filter(NULL, NULL);
    dev_drain(NULL);
}

/* По PR #11: устройство хоста (tun_adopt_fd) — копия с FD_CLOEXEC, без разгрузок; оригинал хоста не
 * закрывается. */
static void t_tun_adopt(void) {
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) != 0) { check(0, "устройство хоста: пара сокетов"); return; }
    struct tun_dev d;
    memset(&d, 0x5a, sizeof d);
    int n = tun_adopt_fd(&d, sp[0]);
    int fl = n == 1 ? fcntl(d.fd, F_GETFD) : -1;
    check(n == 1 && d.fd != sp[0] && fl >= 0 && (fl & FD_CLOEXEC) && !d.gso && !d.gro && !d.rx_gso && !d.rx,
          "устройство хоста: копия дескриптора с FD_CLOEXEC, разгрузки выключены");
    if (n == 1) close(d.fd);
    check(fcntl(sp[0], F_GETFD) >= 0 && write(sp[1], "x", 1) == 1 && recv(sp[0], &fl, sizeof fl, MSG_DONTWAIT) == 1,
          "  дескриптор хоста после закрытия копии жив");
    close(sp[0]); close(sp[1]);
    check(tun_adopt_fd(&d, -1) == TUN_ESETUP, "устройство хоста: негодный дескриптор — TUN_ESETUP");
}

static void t_owner(void) {
    static unsigned char p[2048];
    int ok = 1;
    /* Один и тот же поток TCP: меняются флаги, номера, окно, нагрузка — владелец один. */
    for (unsigned nw = 2; nw <= 9; nw++) {
        size_t n0 = own_pkt(p, 0x0100a8c0u, 0x0771cbcbu, 6, 40001, 443, 0, 0x02);
        unsigned o = stack_owner(p, n0, nw);
        for (unsigned fl = 0; fl < 256; fl += 17)
            for (size_t pay = 0; pay < 1400; pay += 233) {
                size_t n = own_pkt(p, 0x0100a8c0u, 0x0771cbcbu, 6, 40001, 443, pay, fl);
                p[24] = (unsigned char)(fl * 3); p[28] = (unsigned char)pay; p[34] = (unsigned char)fl;
                if (stack_owner(p, n, nw) != o) ok = 0;
            }
        if (o >= nw) ok = 0;
    }
    check(ok, "владелец: все пакеты одного соединения (флаги, номера, нагрузка) — у одного рабочего");

    /* Расход: 8000 соединений от одного клиента по разным портам на 4 и 8 рабочих. */
    for (unsigned nw = 4; nw <= 8; nw += 4) {
        unsigned cnt[8] = { 0 };
        unsigned char used[8][CONN_BUCKETS];
        memset(used, 0, sizeof used);
        for (unsigned i = 0; i < 8000; i++) {
            size_t n = own_pkt(p, 0x0100a8c0u, 0x0771cbcbu + (i % 7) * 0x01000000u, i & 1 ? 6 : 17,
                               30000 + i, 443 + (i % 3), 0, 0x10);
            unsigned o = stack_owner(p, n, nw);
            cnt[o]++;
            struct flow_key k;
            size_t off;
            if (ip_parse(p, n, &k, &off) == 0) used[o][flow_hash(&k) & (CONN_BUCKETS - 1)] = 1;
        }
        unsigned lo = 8000, hi = 0, minb = CONN_BUCKETS;
        for (unsigned w = 0; w < nw; w++) {
            if (cnt[w] < lo) lo = cnt[w];
            if (cnt[w] > hi) hi = cnt[w];
            unsigned b = 0;
            for (unsigned j = 0; j < CONN_BUCKETS; j++) b += used[w][j];
            if (b < minb) minb = b;
        }
        printf("  %u рабочих: меньше всего %u, больше всего %u соединений из 8000; корзин у худшего %u из %d\n",
               nw, lo, hi, minb, CONN_BUCKETS);
        check(lo * 100 >= (8000 / nw) * 90 && hi * 100 <= (8000 / nw) * 110,
              nw == 4 ? "владелец: 8000 соединений на 4 рабочих — доли в пределах ±10%" :
                        "владелец: 8000 соединений на 8 рабочих — доли в пределах ±10%");
        check(minb >= CONN_BUCKETS * 8 / 10,
              "владелец не совпадает с корзиной таблицы: у каждого рабочего занято не меньше 80% корзин (при общем хэше было бы 1/N)");
    }

    /* Фрагменты: первый несёт порты, остальные нет, а хэш один. */
    fr_make(3000, 1);
    static unsigned char f1[2048], f2[2048], f3[2048];
    fr_pkt(f1, FR_SRC, 77, 0, 1480, 1);
    fr_pkt(f2, FR_SRC, 77, 1480, 1480, 1);
    fr_pkt(f3, FR_SRC, 77, 2960, 48, 0);
    int same = 1;
    for (unsigned nw = 2; nw <= 9; nw++) {
        unsigned a = stack_owner(f1, 20 + 1480, nw), b = stack_owner(f2, 20 + 1480, nw),
                 c = stack_owner(f3, 20 + 48, nw);
        if (a != b || b != c) same = 0;
    }
    check(same, "владелец: все фрагменты одной датаграммы — у одного рабочего");

    /* Мусор не роняет: короткий, не IPv4, нулевые длины. */
    unsigned char junk[8] = { 0x60 };
    check(stack_owner(junk, 8, 4) == 0 && stack_owner(p, 0, 4) == 0 && stack_owner(p, 20, 1) == 0,
          "владелец: короткий и не-IPv4 пакет и один рабочий — ноль, без чтения за границей");
}

/* Собранная из фрагментов датаграмма уходит владельцу пятёрки, а не остаётся у собравшего. */
static void t_owner_mail(void) {
    enum { NW = 4 };
    struct ring_work *rws;
    if (posix_memalign((void **)&rws, 64, NW * sizeof(*rws)) != 0) { check(0, "почта: нет памяти"); return; }
    memset(rws, 0, NW * sizeof(*rws));
    for (int i = 0; i < NW; i++) { pthread_mutex_init(&rws[i].mail.mu, NULL); rws[i].ring.efd = -1; }
    struct ring_work *save_rw = g_rw;
    unsigned save_nw = g_nwork;
    int save_worker = g_worker;
    g_rw = rws;
    g_nwork = NW;

    /* Подобрать отправителя, у которого владелец фрагментов (по адресам) не тот, что у пятёрки. */
    uint32_t src = FR_SRC;
    unsigned fo = 0, so = 0;
    static unsigned char fp[2048];
    for (int tries = 0; tries < 64; tries++, src += 0x01000000u) {
        fr_make(3000, 12);
        size_t n = fr_pkt(fp, src, 90, 0, 1480, 1);
        fo = stack_owner(fp, n, NW);
        static unsigned char whole[20 + 8 + 3000];
        size_t wn = own_pkt(whole, src, FR_DST, 17, 0x9c40, 0x01bb, 3000, 0);
        so = stack_owner(whole, wn, NW);
        if (fo != so) break;
    }
    check(fo != so, "почта: нашёлся отправитель с разными владельцами фрагментов и сессии");

    g_worker = (int)fo;
    g_now_ns = 3000ull * 1000000000ull;
    g_now_s = (time_t)(g_now_ns / 1000000000ull);
    unsigned long long no0 = g_not_owner;
    int live0 = g_live_n;
    fr_make(3000, 12);
    static unsigned char q[2048];
    size_t n1 = fr_pkt(q, src, 90, 0, 1480, 1);   handle_packet(&g_tun, q, n1);
    size_t n2 = fr_pkt(q, src, 90, 1480, 1480, 1); handle_packet(&g_tun, q, n2);
    size_t n3 = fr_pkt(q, src, 90, 2960, 48, 0);   handle_packet(&g_tun, q, n3);
    dev_drain(NULL);
    check(g_not_owner == no0, "почта: фрагменты пришли своему рабочему — «не у владельца» не растёт");
    check(g_live_n == live0, "почта: у собравшего сессии не появилось");
    check(rws[so].mail.n == 1 && rws[fo].mail.n == 0,
          "почта: собранная датаграмма лежит в почте владельца пятёрки, и только там");
    struct xpkt *x = xmail_take(&rws[so].mail);
    int whole_ok = x && x->n == 20 + g_fr_len && memcmp(x->d + 20, g_fr_dgram, g_fr_len) == 0 &&
                   stack_owner(x->d, x->n, NW) == so;
    check(whole_ok, "почта: пакет в ней — собранная датаграмма целиком, и хэш называет получателя");
    free(x);

    /* Пакет чужого рабочего считается и называется. */
    g_worker = (int)((so + 1) % NW);
    static unsigned char own[64];
    size_t on = own_pkt(own, src, FR_DST, 17, 0x9c40, 0x01bb, 3000 > 40 ? 8 : 0, 0);
    own[2] = 0; own[3] = 36;
    unsigned char *pk = own;
    no0 = g_not_owner;
    handle_packet(&g_tun, pk, on);
    dev_drain(NULL);
    check(g_not_owner == no0 + 1, "владелец: пакет, пришедший не тому рабочему, попал в счётчик");

    g_rw = save_rw;
    g_nwork = save_nw;
    g_worker = save_worker;
    free(rws);
}

/* ---- IPv6 через туннель (D-S3.1, I-566) -------------------------------------------------------
 * Ключ потока с адресами в шестнадцать байт, разбор пакета IPv6, сброс TCP, UDP клиенту с нарезкой
 * заголовком фрагментации и сборка обратно, раздача по рабочим, таблица соединений. Всё без ядра:
 * пакеты собираются и разбираются здесь же, суммы проверяются независимым подсчётом. */
static const uint8_t V6_CLI[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10 };
static const uint8_t V6_SRV[16] = { 0x2a, 0x00, 0x14, 0x50, 0x40, 0x01, 0x08, 0x0b, 0, 0, 0, 0, 0, 0, 0x20, 0x0e };

/* Сумма верхнего уровня пакета IPv6 с псевдозаголовком — независимо от tun.c: по слову за раз. Верна — 0xffff. */
static int l4_sum_ok6(const unsigned char *p, size_t n, unsigned nh) {
    size_t l4 = n - 40;
    unsigned long acc = 0;
    for (int i = 8; i < 40; i += 2) acc += (unsigned long)((p[i] << 8) | p[i + 1]);
    acc += l4 >> 16;
    acc += l4 & 0xFFFF;
    acc += nh;
    for (size_t i = 0; i + 1 < l4; i += 2) acc += (unsigned long)((p[40 + i] << 8) | p[40 + i + 1]);
    if (l4 & 1) acc += (unsigned long)(p[n - 1] << 8);
    while (acc >> 16) acc = (acc & 0xFFFF) + (acc >> 16);
    return acc == 0xFFFF;
}

/* Пакет IPv6 UDP или TCP без опций с нагрузкой pay байт (суммы не считаются: нужны разбору и хэшу). */
static size_t pkt6(unsigned char *p, const uint8_t *src, const uint8_t *dst, unsigned nh, unsigned sport,
                   unsigned dport, size_t pay) {
    size_t l4 = nh == 6 ? 20 : 8;
    memset(p, 0, 40 + l4 + pay);
    p[0] = 0x60;
    p[4] = (unsigned char)((l4 + pay) >> 8); p[5] = (unsigned char)(l4 + pay);
    p[6] = (unsigned char)nh; p[7] = 64;
    memcpy(p + 8, src, 16); memcpy(p + 24, dst, 16);
    p[40] = (unsigned char)(sport >> 8); p[41] = (unsigned char)sport;
    p[42] = (unsigned char)(dport >> 8); p[43] = (unsigned char)dport;
    if (nh == 17) { p[44] = (unsigned char)((8 + pay) >> 8); p[45] = (unsigned char)(8 + pay); }
    if (nh == 6) p[52] = 0x50;
    return 40 + l4 + pay;
}

static void t_v6(void) {
    unsigned char p[2048];
    struct flow_key k;
    size_t off = 0;

    /* Разбор: TCP (SYN с MSS и масштабом окна), UDP; адреса — в ключ, семейство отмечено. */
    size_t l = tcp_build6(p, sizeof p, V6_CLI, V6_SRV, 40000, 443, 1000, 0, TCP_SYN, NULL, 0, 65535, 1460, 7);
    memset(&k, 0, sizeof k);
    check(l == 40 + 20 + 8 && ip_parse(p, l, &k, &off) == 0 && k.v6 && k.proto == 6 &&
          !memcmp(k.src6, V6_CLI, 16) && !memcmp(k.dst6, V6_SRV, 16) && k.sport == 40000 && k.dport == 443 &&
          (k.tcp_flags & TCP_SYN) && k.seq == 1000 && k.wscale == 7 && k.ws_seen && off == 40 + 28,
          "IPv6: SYN разобран — семейство, 16-байтовые адреса, порты, номер, масштаб окна");
    check(l4_sum_ok6(p, l, 6), "IPv6: сумма TCP из tcp_build6 сходится (псевдозаголовок из 16-байтовых адресов)");

    l = pkt6(p, V6_CLI, V6_SRV, 17, 5353, 53, 40);
    memset(&k, 0, sizeof k);
    check(ip_parse(p, l, &k, &off) == 0 && k.v6 && k.proto == 17 && k.sport == 5353 && k.dport == 53 &&
          off == 48 && !k.frag, "IPv6: UDP разобран, нагрузка с 48-го байта, не фрагмент");
    /* IPv4 после IPv6 в той же переменной: семейство сбрасывается. */
    l = own_pkt(p, CLI_IP, SRV_IP, 17, 1, 2, 10, 0);
    check(ip_parse(p, l, &k, &off) == 0 && !k.v6 && k.src == CLI_IP && k.dst == SRV_IP,
          "IPv4 после IPv6: семейство снято, адреса прежние");

    /* Отказы: короткий пакет, длина в заголовке больше пришедшего, расширение, не первый фрагмент. */
    l = pkt6(p, V6_CLI, V6_SRV, 17, 1, 2, 10);
    int bad_short = ip_parse(p, 39, &k, &off) != 0;
    int bad_len = ip_parse(p, l - 1, &k, &off) != 0;                 /* заявлено больше, чем пришло */
    p[6] = 0;                                                          /* hop-by-hop: не разбирается */
    int bad_ext = ip_parse(p, l, &k, &off) != 0;
    check(bad_short && bad_len && bad_ext, "IPv6: короткий пакет, лишняя длина и расширение (hop-by-hop) не разбираются");

    /* Хэш и таблица: два адреса, у которых первые четыре байта одни, — разные потоки. */
    struct flow_key a = cli_key(), b;
    a.v6 = 1; a.proto = 17; a.sport = 5000; a.dport = 53;
    memcpy(a.src6, V6_CLI, 16); memcpy(a.dst6, V6_SRV, 16);
    b = a;
    b.src6[12] ^= 0x01;                                                /* отличие — за первыми четырьмя байтами */
    struct flow_key c4 = cli_key();
    c4.proto = 17; c4.sport = 5000; c4.dport = 53;
    memcpy(&c4.src, V6_CLI, 4); memcpy(&c4.dst, V6_SRV, 4);           /* IPv4 с теми же четырьмя байтами */
    struct conn *ca = conn_new(&g_tun);
    memset(ca, 0, sizeof(*ca));
    ca->used = 1; ca->fd = -1; ca->key = a; ca->is_udp = 1;
    conn_link(ca);
    check(conn_find(&a) == ca && !conn_find(&b) && !conn_find(&c4),
          "таблица: поток IPv6 находится по всем 16 байтам; иной адрес и IPv4 с теми же четырьмя байтами — не он");
    struct conn *cb = conn_new(&g_tun);
    memset(cb, 0, sizeof(*cb));
    cb->used = 1; cb->fd = -1; cb->key = b; cb->is_udp = 1;
    conn_link(cb);
    check(conn_find(&a) == ca && conn_find(&b) == cb && flow_hash(&a) != flow_hash(&b),
          "таблица: два потока IPv6, различимые только в хвосте адреса, живут рядом");
    conn_drop(ca);
    conn_drop(cb);

    /* RST на TCP, пришедший в устройство: от имени назначения, с номером подтверждения ISN + 1. */
    dev_drain(NULL);
    int live0 = g_live_n;
    unsigned long long rst0 = g_tcp_tun_rst;
    l = tcp_build6(p, sizeof p, V6_CLI, V6_SRV, 40000, 443, 1000, 0, TCP_SYN, NULL, 0, 65535, 1460, -1);
    handle_packet(&g_tun, p, l);
    unsigned char r[2048];
    ssize_t rn = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT);
    memset(&k, 0, sizeof k);
    check(rn > 0 && ip_parse(r, (size_t)rn, &k, &off) == 0 && k.v6 && (k.tcp_flags & TCP_RST) &&
          (k.tcp_flags & TCP_ACK) && k.ack == 1001 && !memcmp(k.src6, V6_SRV, 16) && !memcmp(k.dst6, V6_CLI, 16) &&
          k.sport == 443 && k.dport == 40000 && l4_sum_ok6(r, (size_t)rn, 6) && g_tcp_tun_rst == rst0 + 1 &&
          g_live_n == live0,
          "IPv6: SYN в устройстве получает RST+ACK от имени сервера, сумма верна, соединения нет");

    /* ICMPv6 «порт недостижим» на UDP: тип 1 код 4, от назначения клиенту, сумма с псевдозаголовком. */
    l = pkt6(p, V6_CLI, V6_SRV, 17, 5353, 53, 20);
    size_t ul = icmp_unreach_build(r, sizeof r, p, l);
    check(ul == 40 + 8 + l && r[0] >> 4 == 6 && r[6] == 58 && r[40] == 1 && r[41] == 4 &&
          !memcmp(r + 8, V6_SRV, 16) && !memcmp(r + 24, V6_CLI, 16) && !memcmp(r + 48, p, l) &&
          l4_sum_ok6(r, ul, 58), "IPv6: ICMPv6 port unreachable — от назначения клиенту, с цитатой и верной суммой");

    /* UDP клиенту: короткая — одним пакетом без заголовка фрагментации. */
    dev_drain(NULL);
    static unsigned char dg[60000];
    for (size_t i = 0; i < sizeof dg; i++) dg[i] = (unsigned char)(i * 13 + 5);
    int w = udp_write_to_client6(&g_tun, V6_SRV, V6_CLI, 443, 40000, dg, 1200, 5);
    rn = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT);
    memset(&k, 0, sizeof k);
    check(w == 0 && rn == 40 + 8 + 1200 && ip_parse(r, (size_t)rn, &k, &off) == 0 && k.v6 && k.proto == 17 &&
          k.sport == 443 && k.dport == 40000 && !memcmp(r + off, dg, 1200) && l4_sum_ok6(r, (size_t)rn, 17) &&
          recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT) < 0,
          "IPv6: датаграмма 1200 байт — одним пакетом, суммой UDP по псевдозаголовку IPv6");
    /* Ровно в MTU (1452 данных) — ещё без нарезки; на байт больше — две части. */
    w = udp_write_to_client6(&g_tun, V6_SRV, V6_CLI, 443, 40000, dg, 1452, 6);
    rn = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT);
    int one = w == 0 && rn == 1500 && recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT) < 0;
    w = udp_write_to_client6(&g_tun, V6_SRV, V6_CLI, 443, 40000, dg, 1453, 7);
    int two = 0;
    while (recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT) > 0) two++;
    check(one && w == 0 && two == 2, "IPv6: 1452 байт данных — предел одного пакета в MTU 1500, 1453 — уже два фрагмента");

    /* Нарезка 60000 байт заголовком фрагментации и сборка обратно через udp_defrag. */
    w = udp_write_to_client6(&g_tun, V6_SRV, V6_CLI, 443, 40000, dg, 60000, 0x01020304u);
    static unsigned char out[48 + 8 + 70000];
    size_t pk = 0, got = 0, maxlen = 0, expect_off = 0;
    int shape = 1;
    while ((rn = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT)) > 0) {
        pk++;
        if ((size_t)rn > maxlen) maxlen = (size_t)rn;
        unsigned fo = (unsigned)((r[42] << 8) | r[43]);
        uint32_t id = ((uint32_t)r[44] << 24) | ((uint32_t)r[45] << 16) | ((uint32_t)r[46] << 8) | r[47];
        /* Заголовок фрагментации: следом идёт UDP, смещение подряд, в последнем нет M, номер один на все. */
        if (r[6] != 44 || r[40] != 17 || (fo & 0xFFF8) != expect_off || id != 0x01020304u ||
            ((fo & 1) != 0) != (expect_off + (size_t)rn - 48 < 60008))
            shape = 0;
        expect_off += (size_t)rn - 48;
        got = udp_defrag(r, (size_t)rn, out, sizeof out);
    }
    check(w == 0 && shape && maxlen <= TUN_MTU && pk == (60008 + 1447) / 1448 && got == 40 + 8 + 60000 &&
          memcmp(out + 48, dg, 60000) == 0 && l4_sum_ok6(out, got, 17),
          "IPv6: 60000 байт нарезаны заголовком фрагментации не больше MTU и собираются обратно (сумма верна)");
    if (!shape || pk != (60008 + 1447) / 1448 || got != 40 + 8 + 60000)
        fprintf(stderr, "  форма %d, пакетов %zu, собрано %zu\n", shape, pk, got);
    /* Первый фрагмент: ip_parse помечает его фрагментом (датаграмма неполна); продолжение не разбирается. */
    dev_drain(NULL);
    udp_write_to_client6(&g_tun, V6_SRV, V6_CLI, 443, 40000, dg, 3000, 9);
    int first_ok = 0, rest_bad = 0, nfr = 0;
    while ((rn = recv(g_dev_peer, r, sizeof r, MSG_DONTWAIT)) > 0) {
        memset(&k, 0, sizeof k);
        int rc = ip_parse(r, (size_t)rn, &k, &off);
        if (!nfr++) first_ok = rc == 0 && k.frag && k.sport == 443 && k.proto == 17;
        else rest_bad += rc != 0;
    }
    check(first_ok && nfr == 3 && rest_bad == 2, "IPv6: первый фрагмент разобран с флагом frag, два продолжения — нет");

    /* Сборка вперемешку и по порядку у двух отправителей с одним номером. */
    {
        unsigned char f[3][2048];
        size_t fl[3];
        udp_write_to_client6(&g_tun, V6_SRV, V6_CLI, 443, 40000, dg, 3000, 77);
        for (int i = 0; i < 3; i++) fl[i] = (size_t)recv(g_dev_peer, f[i], sizeof f[i], MSG_DONTWAIT);
        unsigned char s2[16];
        memcpy(s2, V6_SRV, 16);
        s2[15] ^= 0x40;
        static unsigned char dg2[3000];
        for (size_t i = 0; i < sizeof dg2; i++) dg2[i] = (unsigned char)(i * 3 + 1);
        udp_write_to_client6(&g_tun, s2, V6_CLI, 443, 40000, dg2, 3000, 77);   /* тот же номер, другой адрес */
        unsigned char g2[3][2048];
        size_t gl[3];
        for (int i = 0; i < 3; i++) gl[i] = (size_t)recv(g_dev_peer, g2[i], sizeof g2[i], MSG_DONTWAIT);
        g_now_ns = 9000ull * 1000000000ull;
        size_t x0 = udp_defrag(f[2], fl[2], out, sizeof out);
        size_t y0 = udp_defrag(g2[0], gl[0], out, sizeof out);
        size_t x1 = udp_defrag(f[0], fl[0], out, sizeof out);
        size_t y1 = udp_defrag(g2[2], gl[2], out, sizeof out);
        size_t x2 = udp_defrag(f[1], fl[1], out, sizeof out);
        int x_ok = x2 == 48 + 3000 && !memcmp(out + 48, dg, 3000);
        size_t y2 = udp_defrag(g2[1], gl[1], out, sizeof out);
        int y_ok = y2 == 48 + 3000 && !memcmp(out + 48, dg2, 3000);
        check(!x0 && !y0 && !x1 && !y1 && x_ok && y_ok,
              "IPv6: куски двух датаграмм с одним номером и разными адресами не смешиваются, порядок любой");
    }

    /* Раздача по рабочим: тот же IPv6-поток всегда у одного рабочего, куски одной датаграммы — тоже. */
    int same = 1, spread = 0;
    unsigned seen[8] = { 0 };
    for (unsigned nw = 2; nw <= 8; nw++) {
        l = pkt6(p, V6_CLI, V6_SRV, 6, 40001, 443, 0);
        unsigned o = stack_owner(p, l, nw);
        for (unsigned fl = 0; fl < 256; fl += 17) {
            p[53] = (unsigned char)fl; p[44] = (unsigned char)fl; p[48] = (unsigned char)(fl * 5);
            if (stack_owner(p, l, nw) != o) same = 0;
        }
        if (o >= nw) same = 0;
    }
    for (unsigned i = 0; i < 4000; i++) {
        uint8_t s[16];
        memcpy(s, V6_CLI, 16);
        s[14] = (unsigned char)(i >> 8); s[15] = (unsigned char)i;
        l = pkt6(p, s, V6_SRV, 17, 30000 + i, 443, 0);
        seen[stack_owner(p, l, 8)]++;
    }
    for (int i = 0; i < 8; i++) spread += seen[i] > 4000 / 8 * 70 / 100 && seen[i] < 4000 / 8 * 130 / 100;
    check(same && spread == 8, "IPv6: владелец потока постоянен, 4000 потоков делятся на 8 рабочих поровну (±30%)");
    /* Куски одной датаграммы — первый с заголовком фрагментации и портами внутри, остальные без — у одного. */
    unsigned char fr1[1600], fr2[1600];
    int fsame = 1;
    for (unsigned nw = 2; nw <= 9; nw++) {
        udp_write_to_client6(&g_tun, V6_CLI, V6_SRV, 40000, 443, dg, 3000, 5);
        size_t n1 = (size_t)recv(g_dev_peer, fr1, sizeof fr1, MSG_DONTWAIT);
        size_t n2 = (size_t)recv(g_dev_peer, fr2, sizeof fr2, MSG_DONTWAIT);
        dev_drain(NULL);
        if (stack_owner(fr1, n1, nw) != stack_owner(fr2, n2, nw)) fsame = 0;
    }
    check(fsame, "IPv6: фрагменты одной датаграммы — у одного рабочего (хэш без портов)");
    check(stack_owner(p, 39, 4) == 0, "IPv6: короткий заголовок — рабочий 0, без чтения за границей");

    /* Запрос VLESS с адресом IPv6: тип адреса 3 и шестнадцать байт (IPv4 — тип 1 и четыре, как прежде). */
    {
        unsigned char uuid[16] = { 1, 2, 3 }, req[64];
        size_t rn6 = vless_build_request_a(uuid, VLESS_CMD_TCP, NULL, V6_SRV, 16, 443, NULL, req, sizeof req);
        check(rn6 == 1 + 16 + 1 + 1 + 2 + 1 + 16 && req[19] == 0x01 && req[20] == 0xbb && req[21] == VLESS_ADDR_IPV6 &&
              !memcmp(req + 22, V6_SRV, 16), "VLESS: запрос с адресом IPv6 — тип 3, шестнадцать байт, порт перед адресом");
        const unsigned char a4[4] = { 1, 2, 3, 4 };
        size_t rn4 = vless_build_request(uuid, VLESS_CMD_UDP, NULL, a4, 53, NULL, req, sizeof req);
        check(rn4 == 1 + 16 + 1 + 1 + 2 + 1 + 4 && req[21] == VLESS_ADDR_IPV4 && !memcmp(req + 22, a4, 4),
              "VLESS: запрос с адресом IPv4 прежний (тип 1, четыре байта)");
        check(vless_build_request_a(uuid, VLESS_CMD_TCP, NULL, V6_SRV, 7, 443, NULL, req, sizeof req) == 0,
              "VLESS: адрес не из четырёх и не из шестнадцати байт — отказ");
    }

    /* Поддельный IPv6 (fdfe:dcba:9876::/96, младшие 32 бита — поддельный IPv4 той же записи): настоящий адрес
     * из fakeip.state, четвёртое поле. Карты ядра у стенда нет — работает запасной путь. */
    {
        char dir[] = "/tmp/tunnelmatch-fake6.XXXXXX";
        if (mkdtemp(dir)) {
            char path[128];
            snprintf(path, sizeof path, "%s/fakeip.state", dir);
            FILE *f = fopen(path, "w");
            if (f) {
                fputs("a.test\t198.18.0.5\t104.20.1.1\t2606:4700::1111\n"
                      "b.test\t198.18.0.6\t-\t2606:4700::2222\n"
                      "c.test\t198.18.0.7\t1.2.3.4\n", f);
                fclose(f);
            }
            steer_set_state_dir(dir);
            uint8_t f6[16], r6[16], want[16];
            check(!fake6_is(V6_SRV), "IPv6: обычный адрес не из пула fake-IP");
            inet_pton(AF_INET6, "fdfe:dcba:9876::c612:5", f6);
            inet_pton(AF_INET6, "2606:4700::1111", want);
            check(fake6_is(f6) && fake_real6(f6, r6) && !memcmp(r6, want, 16),
                  "fake-IP IPv6: поддельный fdfe:dcba:9876::c612:5 → настоящий IPv6 из четвёртого поля fakeip.state");
            inet_pton(AF_INET6, "fdfe:dcba:9876::c612:6", f6);
            inet_pton(AF_INET6, "2606:4700::2222", want);
            check(fake_real6(f6, r6) && !memcmp(r6, want, 16),
                  "fake-IP IPv6: запись без настоящего IPv4 («-») тоже даёт настоящий IPv6");
            inet_pton(AF_INET6, "fdfe:dcba:9876::c612:7", f6);
            check(!fake_real6(f6, r6), "fake-IP IPv6: у записи без IPv6 (три поля) настоящего IPv6 нет");
            inet_pton(AF_INET6, "fdfe:dcba:9876::c612:99", f6);
            check(!fake_real6(f6, r6), "fake-IP IPv6: неизвестный поддельный адрес — не найден");
            uint32_t fk5, fk6, fk7;
            inet_pton(AF_INET, "198.18.0.5", &fk5);
            inet_pton(AF_INET, "198.18.0.6", &fk6);
            inet_pton(AF_INET, "198.18.0.7", &fk7);
            uint32_t rl5, rl7;
            inet_pton(AF_INET, "104.20.1.1", &rl5);
            inet_pton(AF_INET, "1.2.3.4", &rl7);
            check(fake_real(fk5) == rl5 && fake_real(fk7) == rl7 && fake_real(fk6) == 0,
                  "fake-IP IPv4 с четырёхпольным файлом: настоящие адреса прежние, у записи «-» его нет");
            struct stat st;
            char tmp[144];
            snprintf(tmp, sizeof tmp, "%s.new", path);
            f = fopen(tmp, "w");
            if (f && !stat(path, &st)) {
                struct timespec times[2] = { st.st_atim, st.st_mtim };
                fputs("a.test\t198.18.0.5\t104.20.1.2\t2606:4700::1112\n"
                      "b.test\t198.18.0.6\t-\t2606:4700::2223\n"
                      "c.test\t198.18.0.8\t1.2.3.4\n", f);
                fclose(f);
                check(!utimensat(AT_FDCWD, tmp, times, 0) && !rename(tmp, path),
                      "fake-IP: замена файла с сохранением времени и размера");
                inet_pton(AF_INET, "104.20.1.2", &rl5);
                inet_pton(AF_INET6, "fdfe:dcba:9876::c612:5", f6);
                inet_pton(AF_INET6, "2606:4700::1112", want);
                check(fake_real(fk5) == rl5 && fake_real(fk7) == 0,
                      "fake-IP: обновлённый IPv4 и удалённая запись при попадании в кэш");
                check(fake_real6(f6, r6) && !memcmp(r6, want, 16), "fake-IP: обновлённый IPv6");
            } else {
                if (f) fclose(f);
                check(0, "fake-IP: подготовка новой версии");
            }
            unlink(tmp);
            unlink(path);
            rmdir(dir);
        }
    }

    /* Целый путь пакета: UDP IPv6 из устройства создаёт поток с ключом IPv6 (дайлер подменён). */
    l = pkt6(p, V6_CLI, V6_SRV, 17, 5353, 53, 40);
    g_now_ns = now_ns();
    g_now_s = (time_t)(g_now_ns / 1000000000ull);
    handle_packet(&g_tun, p, l);
    struct flow_key uk;
    memset(&uk, 0, sizeof uk);
    uk.v6 = 1; uk.proto = 17; uk.sport = 5353; uk.dport = 53;
    memcpy(uk.src6, V6_CLI, 16); memcpy(uk.dst6, V6_SRV, 16);
    struct conn *uc = conn_find(&uk);
    check(uc && uc->is_udp && uc->key.v6 && !memcmp(uc->key.dst6, V6_SRV, 16),
          "IPv6: UDP из устройства завёл поток с ключом IPv6 (handle_packet → udp_packet)");
    /* Второй пакет того же потока находит его, а не заводит новый. */
    int lv = g_live_n;
    handle_packet(&g_tun, p, l);
    check(uc && g_live_n == lv && conn_find(&uk) == uc, "IPv6: следующая датаграмма — в тот же поток");
    if (uc) {
        if (uc->pending) wait_ready(uc, 2000);
        conn_drop(uc);
    }
    dev_drain(NULL);
}

/* I-529: таблица растёт, а не упирается в 320 и не вытесняет живых. Поток свой — таблицы у потока
 * свои (__thread), и главная таблица стенда с потолком TEST_SLOTS остаётся нетронутой. */
#define GROW_N 3000
static void *grow_thread(void *arg) {
    int *res = arg;     /* [0] ошибка, [1] слотов, [2] найдено, [3] указатель стабилен, [4] вытеснено */
    g_now_ns = now_ns();
    g_now_s = (time_t)(g_now_ns / 1000000000ull);
    size_t save_want = g_slots_want;
    g_slots_want = 8192;
    if (conn_table_init() != 0) { res[0] = 1; g_slots_want = save_want; return NULL; }
    struct conn *first = NULL;
    uint32_t first_sport = 0;
    for (int i = 0; i < GROW_N; i++) {
        struct conn *c = conn_new(&g_tun);
        if (!c) { res[0] = 2; break; }
        memset(c, 0, sizeof(*c));
        c->used = 1;
        c->fd = -1;
        c->aux = -1;
        c->livepos = -1;
        c->hnext = -1;
        c->key = cli_key();
        c->key.src = htonl(0x0a000000u + (uint32_t)(i / 60000));
        c->key.sport = (uint16_t)(1024 + i % 60000);
        c->last = g_now_s - 1;           /* свежее: вытеснять нельзя */
        conn_link(c);
        if (!first) { first = c; first_sport = c->key.sport; }
    }
    res[1] = (int)g_nslots;
    for (int i = 0; i < GROW_N; i++) {
        struct flow_key k = cli_key();
        k.src = htonl(0x0a000000u + (uint32_t)(i / 60000));
        k.sport = (uint16_t)(1024 + i % 60000);
        struct conn *c = conn_find(&k);
        if (c && c->used) res[2]++;
    }
    res[3] = first == &g_conns[0] && first->key.sport == first_sport;
    res[4] = (int)g_live_n;
    while (g_live_n) conn_drop(&g_conns[g_live[g_live_n - 1]]);
    res[5] = g_free_n;
    conn_table_free();
    g_slots_want = save_want;
    return NULL;
}

static void t_table_grow(void) {
    int res[8] = { 0 };
    pthread_t t;
    if (pthread_create(&t, NULL, grow_thread, res) != 0) { check(0, "I-529: стенд — поток"); return; }
    pthread_join(t, NULL);
    check(!res[0] && res[1] == GROW_N && res[4] == GROW_N,
          "I-529: 3000 свежих соединений в одной таблице — все слоты выданы, ни одно не вытеснено (было 320)");
    check(res[2] == GROW_N, "I-529: все 3000 находятся по хэшу (корзины выросли вместе с таблицей)");
    check(res[3], "I-529: слот 0 не сдвинулся и сохранил содержимое при росте (указатели установщиков живы)");
    check(res[5] == GROW_N, "I-529: после закрытия все слоты вернулись в свободные");
}

static int sess_page_resident(const struct conn *c) {
    uintptr_t addr = ((uintptr_t)SESS(c) + g_sess_stride / 2) & ~(uintptr_t)(g_tab_page - 1);
    unsigned char v;
    return mincore((void *)addr, g_tab_page, &v) == 0 ? (v & 1) : -1;
}

static void t_sess_reap(void) {
    struct conn *cs[CONN_CHUNK + 1];
    struct flow_key key = cli_key();
    int n = 0;
    for (; n <= CONN_CHUNK; n++) {
        struct conn *c = ready_conn(sock_conn(key.sport, key.dst));
        if (!c) break;
        cs[n] = c;
        ((unsigned char *)SESS(c))[g_sess_stride / 2] = 0x5a;
        key.sport++;
    }
    if (n <= CONN_CHUNK) {
        check(0, "освобождение страниц: не открылись две группы слотов");
        while (n) conn_drop(cs[--n]);
        return;
    }
    struct conn *live = cs[CONN_CHUNK];
    check(sess_page_resident(cs[0]) == 1, "страница сессии занята до закрытия");
    for (int i = 0; i < CONN_CHUNK; i++) {
        int idx = (int)(cs[i] - g_conns);
        conn_drop(cs[i]);
        close(g_cfd[idx]);
        g_cfd[idx] = -1;
        if (i == 0) {
            conn_sess_reap();
            if (g_sess_stride >= 2 * g_tab_page)
                check(sess_page_resident(cs[0]) == 0, "страница закрытого слота возвращена в непустой группе");
            check(((unsigned char *)SESS(cs[1]))[g_sess_stride / 2] == 0x5a,
                  "соседний слот той же группы не сброшен");
        }
    }
    conn_sess_reap();
    check(sess_page_resident(cs[0]) == 0, "пустая группа отдаёт страницу ядру при живом соседе");
    check(live->used && ((unsigned char *)SESS(live))[g_sess_stride / 2] == 0x5a,
          "страницы живого слота не сброшены");
    conn_drop(live);
    conn_sess_reap();
    check(sess_page_resident(live) == 0, "последняя сессия тоже отдаёт страницы ядру");
    struct conn *again = open_conn();
    check(again == live && again->used && again->fd >= 0, "слот после сброса страниц переиспользуется");
    if (again) conn_drop(again);
}

static void t_ring_idle(void) {
    static unsigned char payload[2 * RTX_START + 1];
    struct conn *c = open_conn();
    if (!c) { check(0, "простое кольцо: тестовое соединение не открылось"); return; }
    check(c->rtx.cap == RTX_START, "короткий ответ держит только стартовое кольцо");
    check(emit_to_client(c, payload, sizeof(payload)) == 0 && c->rtx.cap == 4 * RTX_START,
          "кольцо растёт до ближайшей ступени, а не до потолка");
    time_t saved = g_now_s;
    g_now_s += 6;
    check(conn_deadlines(c, &g_tun, g_now_ns) == 0 && c->rtx.len == sizeof(payload),
          "простой не выбрасывает недописанные байты");
    check(sock_flush(c) == 0 && !c->rtx.len, "буфер дописан в сокет");
    g_now_s += 6;
    check(conn_deadlines(c, &g_tun, g_now_ns) == 0 && c->used && !c->rtx.buf && !c->rtx.cap &&
          c->mem_kib == conn_mem_now(c), "простой возвращает пустое кольцо и бюджет, поток жив");
    check(emit_to_client(c, payload, 1) == 0 && c->rtx.cap == RTX_START,
          "после простоя ответ снова начинает с малого кольца");
    conn_drop(c);
    g_now_s = saved;
}

/* I-529: очередь установки без предела. Сто заявок разом при медленном узле: ни одна не отклонена, установщиков
 * заведено сверх постоянных четырёх (иначе 100 заявок по 150 мс на 4 потока — 3,75 с), и все исполнены. */
static int g_slow_run, g_slow_max, g_slow_done;
static int slow_connect(const void *ctx, void *sess, int timeout_s) {
    (void)ctx; (void)sess; (void)timeout_s;
    int r = __atomic_add_fetch(&g_slow_run, 1, __ATOMIC_RELAXED);
    int m = __atomic_load_n(&g_slow_max, __ATOMIC_RELAXED);
    while (r > m && !__atomic_compare_exchange_n(&g_slow_max, &m, r, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
    struct timespec ts = { 0, 150 * 1000 * 1000 };
    nanosleep(&ts, NULL);
    __atomic_sub_fetch(&g_slow_run, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_slow_done, 1, __ATOMIC_RELAXED);
    return 0;
}

static void t_connectors_burst(void) {
    enum { N = 100 };
    static struct conn jobs[N];
    static struct dialer_ops slow_ops;
    static struct dialer slow_dl;
    memset(jobs, 0, sizeof(jobs));
    slow_ops = *g_dl->ops;
    slow_ops.connect = slow_connect;
    slow_dl = *g_dl;
    slow_dl.ops = &slow_ops;
    const struct dialer *save = g_dl;
    g_dl = &slow_dl;
    g_slow_run = g_slow_max = g_slow_done = 0;
    uint64_t t0 = now_ns();
    int refused = 0;
    for (int i = 0; i < N; i++) {
        struct connjob j = { .c = &jobs[i], .sess = &jobs[i], .sp = NULL, .efd = -1, .cfd = -1, .enq_ns = now_ns() };
        if (connq_push(&j) != 0) refused++;
    }
    for (int w = 0; w < 600 && __atomic_load_n(&g_slow_done, __ATOMIC_RELAXED) < N; w++) usleep(10000);
    double dt = (double)(now_ns() - t0) / 1e9;
    int done = g_slow_done, mx = g_slow_max;
    g_dl = save;
    check(refused == 0, "I-529: сто заявок разом — ни одна не отклонена (очередь была в 32)");
    check(done == N && mx > CONNECTORS && dt < 3.0,
          "I-529: установщики заведены по нагрузке — все 100 исполнены быстрее, чем четырьмя потоками");
    if (done != N || mx <= CONNECTORS) fprintf(stderr, "  исполнено %d, одновременно до %d, %.2f с\n", done, mx, dt);
}

/* I-534: запись в устройство не стоит в цикле. Устройство стенда — пара AF_UNIX/SOCK_DGRAM, и при полной
 * очереди write отвечает EAGAIN, как у TUN. Прежде udp_write_to_client ждал освобождения до 200 мс (poll по
 * миллисекунде); теперь датаграмма уходит в очередь потока, вызов возвращается сразу, а после слива всё
 * доходит по порядку. */
static void t_tun_wq(void) {
    dev_drain(NULL);
    int fl = fcntl(g_tun.fd, F_GETFL);
    fcntl(g_tun.fd, F_SETFL, fl | O_NONBLOCK);
    int small = 4096, old_buf = 0;
    socklen_t ol = sizeof old_buf;
    getsockopt(g_tun.fd, SOL_SOCKET, SO_SNDBUF, &old_buf, &ol);
    setsockopt(g_tun.fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    unsigned char payload[600];
    memset(payload, 'q', sizeof payload);
    int sent = 0, queued_at = -1;
    uint64_t t0 = now_ns();
    for (int i = 0; i < 400; i++) {
        payload[0] = (unsigned char)i;
        payload[1] = (unsigned char)(i >> 8);
        if (udp_write_to_client(&g_tun, SRV_IP, CLI_IP, SRV_PORT, CLI_PORT, payload, sizeof payload, 1) != 0) break;
        sent++;
        if (queued_at < 0 && tun_wq_pending()) queued_at = i;
    }
    double dt = (double)(now_ns() - t0) / 1e9;
    check(sent == 400 && queued_at > 0 && tun_wq_pending() && dt < 0.15,
          "I-534: заполненная очередь устройства — запись не ждёт (400 датаграмм за <150 мс), остаток в очереди потока");
    if (sent != 400 || queued_at <= 0 || dt >= 0.15) fprintf(stderr, "  ушло %d, очередь с %d, %.3f с\n", sent, queued_at, dt);
    /* Слив: устройство читают, очередь выпускается по порядку; ни одной потери и ни одной перестановки. */
    int got = 0, bad = 0, next = 0;
    for (int round = 0; round < 2000 && (got < 400); round++) {
        unsigned char p[2000];
        ssize_t r;
        while ((r = recv(g_dev_peer, p, sizeof p, MSG_DONTWAIT)) > 0) {
            int id = p[28] | (p[29] << 8);          /* IPv4 (20) + UDP (8): первые два байта нагрузки */
            if (id != next) bad++;
            next = id + 1;
            got++;
        }
        if (tun_wq_pending()) tun_wq_flush();
        else if (got < 400) usleep(1000);
    }
    check(got == 400 && !bad && !tun_wq_pending() && tun_wq_dropped() == 0,
          "I-534: после слива доставлены все 400 датаграмм по порядку, очередь пуста, отброшенных нет");
    setsockopt(g_tun.fd, SOL_SOCKET, SO_SNDBUF, &old_buf, sizeof old_buf);   /* дальше стенду нужны прежние буферы */
    fcntl(g_tun.fd, F_SETFL, fl);
    dev_drain(NULL);
}

/* I-534: слушатель при нехватке дескрипторов. accept4 отвечает EMFILE, а слушатель по уровню остаётся готовым —
 * цикл крутился бы без остановки. kaccept теперь сообщает об этом (-1), и цикл снимает слушателя с epoll на
 * LST_PAUSE_MS; при обычных исходах (нет соединений) — 0, и слушатель стоит. */
static void t_accept_emfile(void) {
    int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof sa;
    if (l < 0 || bind(l, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(l, 8) != 0 ||
        getsockname(l, (struct sockaddr *)&sa, &sl) != 0) { check(0, "I-534: стенд — слушатель"); return; }
    check(kaccept(l, &g_tun) == 0, "I-534: нет ожидающих соединений — kaccept вернул 0, слушатель остаётся в наборе");
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (c < 0 || connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) { check(0, "I-534: стенд — клиент"); return; }
    struct rlimit old;
    getrlimit(RLIMIT_NOFILE, &old);
    struct rlimit lo = old;
    lo.rlim_cur = 128;
    int full[128], nfull = 0;
    if (lo.rlim_cur <= old.rlim_max) {
        setrlimit(RLIMIT_NOFILE, &lo);
        for (int fd; nfull < 128 && (fd = dup(0)) >= 0;) full[nfull++] = fd;
    }
    int rc = kaccept(l, &g_tun);
    for (int i = 0; i < nfull; i++) close(full[i]);
    setrlimit(RLIMIT_NOFILE, &old);
    check(rc == -1, "I-534: дескрипторов нет (EMFILE) — kaccept вернул -1, соединение остаётся в очереди ядра");
    close(c);
    close(l);
}

/* IPv6 (I-566): слушатель модуля — сокет двойного стека. На петле приходят и клиент IPv6 (::1), и клиент IPv4
 * (127.0.0.1, адрес ::ffff:127.0.0.1); назначение у ядра (conntrack) стенду недоступно, поэтому проверяется то, что
 * видит kaccept_fd до этого: семейство клиента и разбор адреса. Без IPv6 на петле — пропуск вслух. */
static void t_listen_dual(void) {
    int save_port = g_kport;
    int probe = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in pa = { .sin_family = AF_INET };
    pa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t pl = sizeof pa;
    if (probe < 0 || bind(probe, (struct sockaddr *)&pa, sizeof pa) != 0 ||
        getsockname(probe, (struct sockaddr *)&pa, &pl) != 0) { check(0, "двойной стек: стенд — порт"); return; }
    g_kport = ntohs(pa.sin_port);
    close(probe);
    int l = klisten_open();
    if (l < 0) { check(0, "двойной стек: слушатель встал"); g_kport = save_port; return; }
    struct sockaddr_in6 sa6 = { .sin6_family = AF_INET6, .sin6_port = htons((uint16_t)g_kport), .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    int c6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (c6 < 0 || connect(c6, (struct sockaddr *)&sa6, sizeof sa6) != 0) {
        printf("%-72s %s\n", "двойной стек: на петле нет IPv6 — проверка клиента IPv6 пропущена", "пропуск");
        if (c6 >= 0) close(c6);
        c6 = -1;
    }
    struct sockaddr_in sa4 = { .sin_family = AF_INET, .sin_port = htons((uint16_t)g_kport) };
    sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int c4 = socket(AF_INET, SOCK_STREAM, 0);
    int ok4 = c4 >= 0 && connect(c4, (struct sockaddr *)&sa4, sizeof sa4) == 0;
    check(ok4, "двойной стек: клиент IPv4 (127.0.0.1) подключился к слушателю IPv6");
    int got4 = 0, got6 = 0;
    for (int i = 0; i < 2; i++) {
        struct pollfd pf = { .fd = l, .events = POLLIN };
        int a = poll(&pf, 1, 500) > 0 ? accept(l, NULL, NULL) : -1;   /* очередь ядра пополняется не мгновенно */
        if (a < 0) break;
        int ka = 0, idle = 0, ms = 0;
        socklen_t len = sizeof ka;
        check(!getsockopt(a, SOL_SOCKET, SO_KEEPALIVE, &ka, &len) && ka &&
              !getsockopt(a, IPPROTO_TCP, TCP_KEEPIDLE, &idle, &len) && idle == IDLE_EVICT_S &&
              !getsockopt(a, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, &len) && ms == idle * 1000,
              "принятый сокет унаследовал проверку клиента и срок подтверждения");
        struct sockaddr_storage ps;
        socklen_t psl = sizeof ps;
        getpeername(a, (struct sockaddr *)&ps, &psl);
        const struct sockaddr_in6 *p6 = (const struct sockaddr_in6 *)&ps;
        if (ps.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&p6->sin6_addr)) got4++;
        else if (ps.ss_family == AF_INET6 && IN6_IS_ADDR_LOOPBACK(&p6->sin6_addr)) got6++;
        close(a);
        if (c6 < 0) break;
    }
    check(got4 == 1 && (c6 < 0 || got6 == 1),
          "двойной стек: клиент IPv4 приходит адресом ::ffff:127.0.0.1, клиент IPv6 — своим адресом ::1");
    /* kaccept_fd без перенаправления (назначения у ядра нет) закрывает соединение и не падает — для обоих. */
    if (c6 >= 0) close(c6);
    close(c4);
    int c4b = socket(AF_INET, SOCK_STREAM, 0);
    if (c4b >= 0 && connect(c4b, (struct sockaddr *)&sa4, sizeof sa4) == 0) {
        int live0 = g_live_n;
        struct pollfd pf = { .fd = l, .events = POLLIN };
        poll(&pf, 1, 500);
        kaccept(l, &g_tun);
        char b;
        ssize_t rd = recv(c4b, &b, 1, 0);
        check(g_live_n == live0 && rd == 0,
              "двойной стек: прямое подключение к порту модуля (без перенаправления) закрывается сразу, соединения нет");
        close(c4b);
    }
    close(l);
    g_kport = save_port;
}

/* I-535: проба кандидатов наперегонки. Мёртвые узлы молчат до срока (здесь 2 с — вместо 8), живой отвечает
 * за 50 мс. Последовательный перебор отдал бы 4 × 2 с + 50 мс, гонка — задержку запуска пятого (4 × 250 мс). */
struct race_t { int alive_from; int alive_ms; int dead_ms; };
static int race_probe(void *arg, int id, char *why, size_t n) {
    const struct race_t *r = arg;
    int alive = id >= r->alive_from;
    struct timespec ts = { 0, (long)(alive ? r->alive_ms : r->dead_ms) * 1000000L };
    nanosleep(&ts, NULL);
    if (alive) { snprintf(why, n, "жив %d", id); return 0; }
    snprintf(why, n, "молчит %d", id);
    return -1;
}
static void t_race(void) {
    static const int ids[6] = { 10, 11, 12, 13, 14, 15 };
    static struct race_t dead4 = { .alive_from = 14, .alive_ms = 50, .dead_ms = 2000 };
    char why[64];
    struct pool_race pr = { .n = 6, .ids = ids, .probe = race_probe, .arg = &dead4 };
    uint64_t t0 = now_ns();
    int w = pool_race_first(&pr, why, sizeof why);
    double dt = (double)(now_ns() - t0) / 1e9;
    check(w == 14 && !strcmp(why, "жив 14") && dt < 1.6,
          "I-535: четыре мёртвых узла по 2 с и живой пятый — ответ за ~1 с (последовательно было бы 8 с)");
    if (w != 14 || dt >= 1.6) fprintf(stderr, "  победитель %d (%s), %.2f с\n", w, why, dt);

    /* Порядок предпочтения: первый живой ответил за 50 мс, второй стартует через 250 — побеждает первый. */
    static struct race_t both = { .alive_from = 10, .alive_ms = 50, .dead_ms = 0 };
    pr.arg = &both;
    w = pool_race_first(&pr, why, sizeof why);
    check(w == 10, "I-535: живые первый и второй — побеждает первый, порядок предпочтения сохранён");

    /* Не ответил никто: -1 и причина последнего отказа; быстрые отказы не ждут задержки запуска. */
    static struct race_t none = { .alive_from = 99, .alive_ms = 0, .dead_ms = 100 };
    pr.arg = &none;
    t0 = now_ns();
    w = pool_race_first(&pr, why, sizeof why);
    dt = (double)(now_ns() - t0) / 1e9;
    check(w == -1 && !strncmp(why, "молчит", 6) && dt < 1.0,
          "I-535: ни один не ответил — -1 с причиной, быстрые отказы идут один за другим без задержки запуска");
    /* Один кандидат и ни одного. */
    pr.n = 1;
    pr.arg = &both;
    check(pool_race_first(&pr, why, sizeof why) == 10, "I-535: один кандидат — проверяется он");
    pr.n = 0;
    check(pool_race_first(&pr, why, sizeof why) == -1, "I-535: кандидатов нет — -1");
}

/* Исходящая датаграмма VLESS до 65507 байт (I-528): раньше крупнее ~14,8 КБ ломала сессию (буфер записи
 * TUNNEL_BUF), теперь она собирается целиком и уходит кусками записи; окно h2, закрывшееся посреди
 * датаграммы, не теряет её середину — остаток досылается раньше следующей. */
static void test_vless_big_up(void) {
    struct vl_sess *vs = calloc(1, vless_dialer.sess_size);
    struct flow_key key = cli_key();
    key.proto = 17;
    static unsigned char d1[UDP_DGRAM_ABS + 2], d2[3002], want[1 << 17];
    for (size_t i = 0; i < UDP_DGRAM_ABS; i++) d1[2 + i] = (unsigned char)(i * 13 + 5);
    d1[0] = UDP_DGRAM_ABS >> 8; d1[1] = UDP_DGRAM_ABS & 255;
    for (size_t i = 0; i < 3000; i++) d2[2 + i] = (unsigned char)(i + 77);
    d2[0] = 3000 >> 8; d2[1] = 3000 & 255;
    struct vless_node node;
    memset(&node, 0, sizeof node);
    snprintf(node.uuid, sizeof node.uuid, "8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124");
    memcpy(vs->uuid, (unsigned char[16]){ 0x8f, 0x7d, 0x3b, 0x1a, 0x2c, 0x4e, 0x4f, 0x60,
                                          0x9a, 0x81, 0xb5, 0xd7, 0xe6, 0xc3, 0x01, 0x24 }, 16);

    /* 1. 65509 байт с обрамлением — целиком, кусками не больше 16 КиБ. */
    g_sent_n = 0; g_send_calls = 0; g_send_max_n = 0; g_send_rc = 0; g_send_again_n = 0; g_send_pass = 0;
    int r1 = vless_dialer.send(&node, vs, &key, 1, d1, sizeof d1);
    size_t hdr = g_sent_n - sizeof d1;
    check(r1 == SEND_OK && g_sent_n > sizeof d1 && hdr < 64 && !memcmp(g_sent + hdr, d1, sizeof d1) &&
          g_send_calls >= 4 && g_send_max_n <= 16384,
          "VLESS вверх: 65507 байт уходят целиком (заголовок, длина, данные), кусками не больше 16 КиБ");

    /* 2. Окно закрылось ПОСЛЕ первого куска второй датаграммы: остаток принят сессией. */
    size_t base = g_sent_n;
    g_send_calls = 0; g_send_pass = 1; g_send_again_n = 1;
    int r2 = vless_dialer.send(&node, vs, &key, 1, d1, sizeof d1);
    check(r2 == SEND_OK && vs->utail && g_sent_n - base == 16384,
          "VLESS вверх: окно закрылось посреди датаграммы — датаграмма принята, остаток у сессии");
    /* Следующая датаграмма сперва дошлёт хвост, и порядок байт в потоке сохранится. */
    int r3 = vless_dialer.send(&node, vs, &key, 1, d2, sizeof d2);
    memcpy(want, d1, sizeof d1);
    memcpy(want + sizeof d1, d2, sizeof d2);
    check(r3 == SEND_OK && !vs->utail && g_sent_n - base == sizeof d1 + sizeof d2 &&
          !memcmp(g_sent + base, want, sizeof d1 + sizeof d2),
          "VLESS вверх: хвост ушёл раньше следующей датаграммы, байты в порядке потока");

    /* 3. Окно закрыто на первом же куске: ничего не ушло — отказ без потери состояния. */
    base = g_sent_n;
    g_send_pass = 0; g_send_again_n = 1;
    int r4 = vless_dialer.send(&node, vs, &key, 1, d1, sizeof d1);
    check(r4 == SEND_AGAIN && g_sent_n == base && !vs->utail,
          "VLESS вверх: окно закрыто на первом куске — SEND_AGAIN, ничего не ушло");
    /* 4. Хвост при ещё закрытом окне: новая датаграмма отказывается, порядок не нарушается. */
    g_send_pass = 1; g_send_again_n = 1;
    int r5 = vless_dialer.send(&node, vs, &key, 1, d1, sizeof d1);
    g_send_again_n = 1;
    int r6 = vless_dialer.send(&node, vs, &key, 1, d2, sizeof d2);
    check(r5 == SEND_OK && vs->utail && r6 == SEND_AGAIN,
          "VLESS вверх: пока хвост не ушёл, новая датаграмма — SEND_AGAIN");
    /* 5. Сервер открыл окно одним служебным кадром и ждёт остаток.
     * Ни следующей датаграммы, ни новых событий чтения не будет. */
    g_send_again_n = 1;
    g_room_on_read = 65535;
    g_recv_rc = 0;
    g_recv_empty = 1;
    const unsigned char *data;
    size_t got;
    unsigned char buf[64];
    int rc = vless_dialer.read(vs, buf, sizeof buf, &data, &got);
    check(!rc && !got && !vs->utail && g_sent_n - base == sizeof d1 &&
          !memcmp(g_sent + base, d1, sizeof d1),
          "VLESS вверх: один WINDOW_UPDATE досылает остаток без следующей датаграммы");
    g_room = -1;
    free(vs->utail);
    vs->utail = NULL;
    g_sent_n = 0;
    g_send_pass = g_send_again_n = 1;
    rc = vless_dialer.send(&node, vs, &key, 1, d1, sizeof d1);
    check(rc == SEND_OK && vs->utail && !vless_dialer.aux_drain(vs) && !vs->utail &&
          g_sent_n == sizeof d1 && !memcmp(g_sent, d1, sizeof d1),
          "VLESS вверх: окно открылось на второй связи XHTTP");
    /* Вместе с окном пришёл ответ. Ошибка досылки не должна его затереть. */
    g_sent_n = 0;
    g_send_pass = g_send_again_n = 1;
    rc = vless_dialer.send(&node, vs, &key, 1, d1, sizeof d1);
    check(rc == SEND_OK && vs->utail, "VLESS вверх: приготовили остаток к досылке");
    const unsigned char answer[] = {0, 0, 0, 1, 'a'};
    memcpy(g_recv_buf, answer, sizeof answer);
    g_recv_n = sizeof answer;
    g_send_rc = TR_EIO;
    rc = vless_dialer.read(vs, buf, sizeof buf, &data, &got);
    check(!rc && got == sizeof answer && !memcmp(data, answer, got),
          "VLESS вверх: отказ досылки не теряет уже пришедший ответ");
    g_send_rc = 0;
    int calls = g_send_calls;
    check(vless_dialer.has_data(vs) &&
          vless_dialer.read(vs, buf, sizeof buf, &data, &got) == TR_EIO && !got &&
          g_send_calls == calls, "VLESS вверх: ошибка досылки видна без нового события и повтора записи");
    g_send_again_n = 0;
    free(vs->utail);
    free(vs);
    g_send_again_n = 0; g_send_pass = 0;
}

/* ---- кривые пакеты IPv6 (по PR #18 от vnenapravo7-source) --------------------------------------
 * Разбор пакета клиента — первый код, который трогает недоверенные байты из устройства. Здесь: каждое
 * укорочение верных пакетов, нарочно испорченные поля (длина, расширения, фрагментация, смещение данных
 * TCP, опции SYN) и случайные порчи. Каждый пакет лежит в куче ровно своей длины, так что чтение за
 * концом ловит сборка с -fsanitize=address; без неё — проверка, что разбор не обещает данных за концом. */
static int v6_parse_heap(const unsigned char *src, size_t n, struct flow_key *k, size_t *off) {
    unsigned char *h = malloc(n ? n : 1);
    if (!h) return -2;
    memcpy(h, src, n);
    *off = 0;
    int r = ip_parse(h, n, k, off);
    (void)stack_owner(h, n, 8);
    (void)tun_flow_owner(h, n, 8);
    unsigned char un[128];
    (void)icmp_unreach_build(un, sizeof un, h, n);
    free(h);
    return r;
}

static void t_v6_malformed(void) {
    unsigned char good[4][256];
    size_t gl[4];
    struct flow_key k;
    size_t off;
    gl[0] = tcp_build6(good[0], sizeof good[0], V6_CLI, V6_SRV, 40000, 443, 1, 0, TCP_SYN, NULL, 0, 65535, 1460, 7);
    gl[1] = pkt6(good[1], V6_CLI, V6_SRV, 17, 5353, 53, 30);
    gl[2] = pkt6(good[2], V6_CLI, V6_SRV, 6, 40001, 443, 16);
    check(ip_parse(good[1], gl[1] + 1, &k, &off) < 0, "IPv6: лишний байт за концом пакета");
    static unsigned char large[66000];
    check(!tcp_build6(large, sizeof large, V6_CLI, V6_SRV, 1, 2, 0, 0, TCP_ACK,
                      g_fr_dgram, 65536 - 20, 0, 0, -1), "IPv6: полезная нагрузка 65536 не кодируется");
    /* Первый фрагмент UDP: заголовок фрагментации (следующий — UDP, смещение 0, M=1), за ним UDP. */
    {
        unsigned char *p = good[3];
        size_t l = pkt6(p, V6_CLI, V6_SRV, 17, 7000, 53, 24);
        memmove(p + 48, p + 40, l - 40);
        p[40] = 17; p[41] = 0; p[42] = 0; p[43] = 1; p[44] = 0; p[45] = 0; p[46] = 0x12; p[47] = 0x34;
        p[6] = 44;
        size_t plen = l - 40 + 8;
        p[4] = (unsigned char)(plen >> 8); p[5] = (unsigned char)plen;
        gl[3] = l + 8;
    }
    int good_ok = 1, trunc_ok = 1;
    for (int i = 0; i < 4; i++) {
        if (v6_parse_heap(good[i], gl[i], &k, &off) != 0 || off > gl[i]) good_ok = 0;
        /* Каждое укорочение: заявленная длина больше пришедшего — отказ на любой длине. */
        for (size_t n = 0; n < gl[i]; n++)
            if (v6_parse_heap(good[i], n, &k, &off) == 0) trunc_ok = 0;
    }
    check(good_ok && k.frag, "IPv6 кривые: четыре верных пакета (SYN с опциями, UDP, TCP с данными, первый фрагмент) разобраны");
    check(trunc_ok, "IPv6 кривые: каждое укорочение верного пакета — отказ, без чтения за концом");

    unsigned char p[256];
    /* Расширения, которые разбор не берёт: hop-by-hop, маршрутизация, параметры получателя, «нет
     * следующего», ESP, ICMPv6 — отказ: разбор принимает только TCP и UDP. */
    static const unsigned char nh_bad[] = { 0, 43, 60, 59, 50, 51, 58, 135, 139, 140, 253, 254 };
    int ext_ok = 1;
    for (size_t i = 0; i < sizeof nh_bad; i++) {
        memcpy(p, good[1], gl[1]);
        p[6] = nh_bad[i];
        if (v6_parse_heap(p, gl[1], &k, &off) == 0) ext_ok = 0;
    }
    check(ext_ok, "IPv6 кривые: hop-by-hop, маршрутизация, параметры, 59, ESP, AH, ICMPv6, mobility, HIP, shim6, опытные — отказ");

    /* Фрагментация: не первый кусок, цепочка 44 → 44, заголовок фрагментации без следующего TCP/UDP, укороченный. */
    memcpy(p, good[3], gl[3]);
    p[42] = 0; p[43] = 0x08 | 1;                                       /* смещение 8 байт */
    int fr_cont = v6_parse_heap(p, gl[3], &k, &off) != 0;
    memcpy(p, good[3], gl[3]);
    p[40] = 44;                                                        /* фрагмент во фрагменте */
    int fr_chain = v6_parse_heap(p, gl[3], &k, &off) != 0;
    memcpy(p, good[3], gl[3]);
    p[40] = 0;                                                         /* за фрагментом hop-by-hop */
    int fr_hbh = v6_parse_heap(p, gl[3], &k, &off) != 0;
    memcpy(p, good[3], gl[3]);
    p[4] = 0; p[5] = 4;                                                /* заявлено 4 байта, заголовок фрагментации — 8 */
    int fr_short = v6_parse_heap(p, 44, &k, &off) != 0;
    check(fr_cont && fr_chain && fr_hbh && fr_short,
          "IPv6 кривые: продолжение фрагмента, 44 за 44, hop-by-hop за фрагментом, обрезанный заголовок фрагментации — отказ");

    /* TCP: смещение данных меньше 20 и больше пакета — отказ; опции SYN с длиной 0, 1 и за концом
     * заголовка — разбор не зацикливается и не выходит за опции, масштаб окна не выдумывается. */
    memcpy(p, good[2], gl[2]);
    p[52] = 0x40;                                                      /* doff = 16 */
    int doff_small = v6_parse_heap(p, gl[2], &k, &off) != 0;
    memcpy(p, good[2], gl[2]);
    p[52] = 0xF0;                                                      /* doff = 60 при 36 байтах TCP */
    int doff_big = v6_parse_heap(p, gl[2], &k, &off) != 0;
    int opt_ok = 1;
    static const unsigned char olen[] = { 0, 1, 9, 255 };
    for (size_t i = 0; i < sizeof olen; i++) {
        memcpy(p, good[0], gl[0]);
        p[60] = 3; p[61] = olen[i];                                    /* первая опция — масштаб с кривой длиной */
        p[64] = 3; p[65] = 3; p[66] = 9;                               /* настоящий масштаб дальше по списку */
        memset(&k, 0, sizeof k);
        if (v6_parse_heap(p, gl[0], &k, &off) != 0 || off != gl[0]) opt_ok = 0;
        if (k.ws_seen && k.wscale > 14) opt_ok = 0;
    }
    check(doff_small && doff_big && opt_ok,
          "IPv6 кривые: смещение данных TCP 16 и 60 — отказ; опции SYN с длиной 0, 1, 9, 255 — без выхода за заголовок");

    /* UDP: восемь байт заголовка должны прийти целиком. */
    memcpy(p, good[1], gl[1]);
    p[4] = 0; p[5] = 4;
    int udp_short = v6_parse_heap(p, 44, &k, &off) != 0;
    check(udp_short, "IPv6 кривые: UDP с четырьмя байтами заголовка — отказ");

    /* Случайная порча: байты заголовков, длина и обрезка. Разбор либо отказывает, либо отдаёт нагрузку
     * в пределах пакета; сборка фрагментов принимает те же байты и не читает за концом. */
    uint32_t seed = 0x9e3779b9u;
    int fuzz_ok = 1;
    for (int it = 0; it < 200000; it++) {
        seed = seed * 1664525u + 1013904223u;
        int g = (int)(seed >> 30);
        memcpy(p, good[g], gl[g]);
        int flips = 1 + (int)((seed >> 8) & 3);
        for (int f = 0; f < flips; f++) {
            seed = seed * 1664525u + 1013904223u;
            size_t at = (seed >> 8) % gl[g];
            if (at > 72 && (seed & 1)) at = (seed >> 3) % 72;          /* чаще — в заголовках */
            p[at] = (unsigned char)(seed >> 24);
        }
        seed = seed * 1664525u + 1013904223u;
        size_t n = (seed & 3) ? gl[g] : (seed >> 8) % (gl[g] + 1);
        if (v6_parse_heap(p, n, &k, &off) == 0 && (off > n || (k.proto != 6 && k.proto != 17))) fuzz_ok = 0;
        if (n >= 48 && (it & 15) == 0) {
            unsigned char *h = malloc(n), out[512];
            if (h) {
                memcpy(h, p, n);
                size_t an = udp_defrag(h, n, out, sizeof out);
                if (an > sizeof out) fuzz_ok = 0;
                free(h);
            }
        }
    }
    for (int i = 0; i < DEFRAG_SLOTS; i++) frag_free(i);
    check(fuzz_ok, "IPv6 кривые: 200000 случайных порч — отказ или нагрузка в пределах пакета, только TCP и UDP");
}

/* ---- ответ VLESS по кускам (по PR #20 от vnenapravo7-source) -----------------------------------
 * Заголовок ответа [версия][длина доп][доп] может прийти не одним чтением: первый кусок транспорта
 * (запись TLS, кадр WebSocket, gRPC или xhttp) режет где угодно. Прежде неполный заголовок считался
 * чужим ответом, и соединение рвалось. */
static struct { unsigned char buf[256]; size_t n; int cnt; } g_vr;
static int vr_emit(void *arg, const unsigned char *d, size_t n) {
    (void)arg;
    if (g_vr.n + n <= sizeof g_vr.buf) { memcpy(g_vr.buf + g_vr.n, d, n); g_vr.n += n; }
    g_vr.cnt++;
    return 0;
}

static void t_vless_resp_split(void) {
    struct vless_response_stream st;
    size_t skip;
    /* Сам разбор: по байту, с дополнением из трёх байт; сразу всё; чужая версия на первом байте. */
    const unsigned char hdr[] = { 0, 3, 0xaa, 0xbb, 0xcc, 'x', 'y' };
    memset(&st, 0, sizeof st);
    int bytewise = 1;
    for (size_t i = 0; i < 4; i++)
        if (vless_response_feed(&st, hdr + i, 1, &skip) != VLESS_EAGAIN || skip != 1) bytewise = 0;
    int last = vless_response_feed(&st, hdr + 4, 3, &skip);
    check(bytewise && last == 0 && skip == 1 && st.done,
          "VLESS ответ: заголовок с тремя байтами дополнения по байту — ждём, на последнем снят, данные целы");
    check(vless_response_feed(&st, hdr + 5, 2, &skip) == 0 && skip == 0,
          "VLESS ответ: после снятого заголовка разбор ничего не съедает");
    memset(&st, 0, sizeof st);
    check(vless_response_feed(&st, hdr, sizeof hdr, &skip) == 0 && skip == 5, "VLESS ответ: целиком — 5 байт заголовка");
    memset(&st, 0, sizeof st);
    const unsigned char bad[] = { 1, 0 };
    check(vless_response_feed(&st, bad, 1, &skip) == VLESS_EPROTO, "VLESS ответ: версия не 0 — отказ на первом байте");
    memset(&st, 0, sizeof st);
    check(vless_response_feed(&st, hdr, 0, &skip) == VLESS_EAGAIN && skip == 0, "VLESS ответ: пустое чтение — ждём");
    memset(&st, 0, sizeof st);
    const unsigned char maxadd[2] = { 0, 255 };
    unsigned char zeros[255] = { 0 };
    int r1 = vless_response_feed(&st, maxadd, 2, &skip);
    int r2 = vless_response_feed(&st, zeros, 254, &skip);
    int r3 = vless_response_feed(&st, zeros, 255, &skip);
    check(r1 == VLESS_EAGAIN && r2 == VLESS_EAGAIN && r3 == 0 && skip == 1,
          "VLESS ответ: дополнение 255 байт двумя кусками — снято ровно, лишнее осталось данными");

    /* Через дайлер: UDP без flow, ответ и две датаграммы [длина(2)][данные], поданные по одному байту. */
    struct vl_sess *vs = calloc(1, vless_dialer.sess_size);
    vless_dialer.clear(vs);
    struct flow_key key;
    memset(&key, 0, sizeof key);
    key.proto = 17;
    key.dport = 53;
    g_node.flow[0] = 0;
    vless_dialer.flow_open(&g_node, vs, &key, 1);
    const unsigned char wire[] = { 0, 2, 0x11, 0x22, 0, 3, 'a', 'b', 'c', 0, 2, 'd', 'e' };
    memset(&g_vr, 0, sizeof g_vr);
    int rc = 0;
    for (size_t i = 0; i < sizeof wire && !rc; i++)
        rc = vless_dialer.deliver(&g_node, vs, 1, wire + i, 1, vr_emit, NULL);
    check(!rc && g_vr.cnt == 2 && g_vr.n == 5 && !memcmp(g_vr.buf, "abcde", 5),
          "VLESS дайлер: ответ и датаграммы по одному байту — обе датаграммы клиенту, соединение живо");
    struct vless_node xu = g_node;
    xu.xudp = 1;
    key.dport = 1234;
    vless_dialer.clear(vs);
    vless_dialer.flow_open(&xu, vs, &key, 1);
    g_sent_n = g_send_calls = g_send_again_n = g_send_rc = 0;
    const unsigned char req[] = {0, 1, 'X'};
    rc = vless_dialer.send(&xu, vs, &key, 1, req, sizeof req);
    check(rc == SEND_OK && g_sent_n == 44 && !g_sent[17] && g_sent[18] == VLESS_CMD_MUX &&
          g_sent[20] == 20 && g_sent[23] == 1 && g_sent[25] == 2 && g_sent[43] == 'X',
          "явный XUDP без Vision: команда Mux, без дополнений, затем New и данные");
    const unsigned char resp[] = {0, 0, 0, 4, 0, 0, 2, 1, 0, 3, 'a', 'b', 'c'};
    memset(&g_vr, 0, sizeof g_vr);
    rc = 0;
    for (size_t i = 0; i < sizeof resp && !rc; i++)
        rc = vless_dialer.deliver(&xu, vs, 1, resp + i, 1, vr_emit, NULL);
    check(!rc && g_vr.cnt == 1 && g_vr.n == 3 && !memcmp(g_vr.buf, "abc", 3),
          "явный XUDP без Vision: снята рамка Keep, ответ по одному байту");
    /* Один узел, разные назначения и повторное использование слота. Проверяем
     * обе стороны: в deliver порта уже нет, ответ должен читаться в том же режиме. */
    const struct { uint16_t port; int mode, vision, mux; } cases[] = {
        {1234, 0, 0, 1}, {53, 0, 0, 0}, {443, 0, 0, 0}, {853, 0, 0, 1},
        {53, 1, 0, 1}, {443, 1, 0, 1}, {1234, 2, 0, 0},
        {53, 0, 1, 1}, {443, 0, 1, 1}, {1234, 2, 1, 0}
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        key.dport = cases[i].port;
        xu.xudp = cases[i].mode;
        strcpy(xu.flow, cases[i].vision ? "xtls-rprx-vision" : "");
        vless_dialer.clear(vs);
        rc = vless_dialer.flow_open(&xu, vs, &key, 1);
        g_sent_n = 0;
        if (!rc) rc = vless_dialer.send(&xu, vs, &key, 1, req, sizeof req);
        int mux = cases[i].mux;
        size_t cmd = 18 + (mux && cases[i].vision ? 18 : 0);
        char title[128];
        snprintf(title, sizeof title, "UDP/%u, режим %d, Vision %d: команда %d и ответ",
                 key.dport, xu.xudp, cases[i].vision, mux ? 3 : 2);
        int sent = rc == SEND_OK && g_sent_n > cmd && g_sent[17] == cmd - 18 &&
                   g_sent[cmd] == (mux ? VLESS_CMD_MUX : VLESS_CMD_UDP);
        memset(&g_vr, 0, sizeof g_vr);
        rc = mux ? vless_dialer.deliver(&xu, vs, 1, resp, sizeof resp, vr_emit, NULL)
                 : vless_dialer.deliver(&xu, vs, 1, wire, sizeof wire, vr_emit, NULL);
        check(sent && !rc && g_vr.cnt == (mux ? 1 : 2) && g_vr.n == (mux ? 3u : 5u) &&
              !memcmp(g_vr.buf, "abcde", g_vr.n), title);
    }
    /* Закрытие и новый поток в той же сессии: состояние разбора сброшено, чужая версия — отказ. */
    vless_dialer.clear(vs);
    vless_dialer.flow_open(&g_node, vs, &key, 1);
    const unsigned char badv[] = { 7 };
    check(vless_dialer.deliver(&g_node, vs, 1, badv, 1, vr_emit, NULL) < 0,
          "VLESS дайлер: после повторного открытия разбор с нуля, версия 7 — отказ");
    vless_dialer.clear(vs);
    free(vs);
}

/* Publish a spare, or cross its expiry, while a reader is waiting for the
 * spare lock. Use the real lock, sockets and stack, without timing sleeps. */
static pthread_barrier_t clock_arrived, clock_updated;
static _Thread_local int clock_reader;

static int clock_test_lock(pthread_mutex_t *mu) {
    if (clock_reader && mu == &g_spare_mu) {
        pthread_barrier_wait(&clock_arrived);
        pthread_barrier_wait(&clock_updated);
    }
    return pthread_mutex_lock(mu);
}

struct clock_schedule { uint64_t advance; int publish; };
static void *clock_publish(void *arg) {
    const struct clock_schedule *s = arg;
    pthread_mutex_lock(&g_spare_mu);
    pthread_barrier_wait(&clock_arrived);
    g_spare_clock_ns += s->advance;
    if (s->publish) {
        g_spares[0].born_ns = spare_now();
        g_spares[0].state = SPARE_READY;
    }
    pthread_mutex_unlock(&g_spare_mu);
    pthread_barrier_wait(&clock_updated);
    return NULL;
}

static int clock_fd(const void *p) { return *(const int *)p; }
static void clock_take(void *d, void *s) { *(int *)d = *(int *)s; *(int *)s = -1; }
static void clock_close(void *s) { if (close(*(int *)s)) abort(); *(int *)s = -1; }

static int clock_case(int checkout, int new_spare, uint64_t delta, int keep) {
    static const struct dialer_ops ops = { .fd = clock_fd, .take = clock_take, .close = clock_close };
    static const struct dialer dialer = { .ops = &ops };
    struct clock_schedule s = { delta, new_spare };
    pthread_t writer;
    int pair[2], taken = -1, got;
    char c = 0;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) abort();
    g_dl = &dialer;
    g_spare_want = 1;
    g_spare_clock_ns = UINT64_C(9000000000);
    g_spares[0] = (struct spare){ .sess = &pair[0], .born_ns = g_spare_clock_ns,
                                  .state = new_spare ? SPARE_FILLING : SPARE_READY };
    if (pthread_create(&writer, NULL, clock_publish, &s)) abort();
    clock_reader = 1;
    if (checkout) got = spare_checkout(&taken) == 0;
    else {
        spare_sweep();
        got = g_spares[0].state == SPARE_READY;
    }
    clock_reader = 0;
    if (pthread_join(writer, NULL)) abort();

    int ok = got == keep && g_spares[0].state == (!checkout && keep ? SPARE_READY : SPARE_EMPTY);
    if (ok && keep) {
        int fd = checkout ? taken : pair[0];
        ok = send(pair[1], "x", 1, MSG_NOSIGNAL) == 1 && recv(fd, &c, 1, MSG_DONTWAIT) == 1 && c == 'x';
    } else if (ok) {
        ok = recv(pair[1], &c, 1, MSG_DONTWAIT) == 0;
    }
    if (taken >= 0) close(taken);
    if (pair[0] >= 0) close(pair[0]);
    close(pair[1]);
    printf("%s newly_ready=%d advance_ns=%llu expected_keep=%d got=%d: %s\n", checkout ? "checkout" : "sweep",
           new_spare, (unsigned long long)delta, keep, got, ok ? "PASS" : "FAIL");
    return !ok;
}

static int t_spare_clock(void) {
    const uint64_t ttl = (uint64_t)SPARE_TTL_MS * 1000000;
    int failures = 0;
    alarm(15); /* A regression must not hang the suite at a barrier. */
    if (pthread_barrier_init(&clock_arrived, NULL, 2)) abort();
    if (pthread_barrier_init(&clock_updated, NULL, 2)) abort();
    for (int checkout = 0; checkout <= 1; checkout++) {
        failures += clock_case(checkout, 1, 1, 1);       /* newer than reader arrival */
        failures += clock_case(checkout, 0, ttl-1, 1);   /* one ns to spare */
        failures += clock_case(checkout, 0, ttl, 0);     /* expired while waiting */
    }
    pthread_barrier_destroy(&clock_arrived);
    pthread_barrier_destroy(&clock_updated);
    return failures != 0;
}

/* Подменяем только ожидание. EINTR даёт перейти к новому расчёту таймаута, не
 * отдавая искусственный слот на обработку настоящей сессии. */
static int wait_step, expired_without_input, first_wait_ms, completed_wait_ms;
static int worker_test_wait(int ep, struct epoll_event *ev, int n, int ms) {
    if (!wait_step) return epoll_wait(ep, ev, n, ms);
    if (wait_step < 0) { errno = EIO; return -1; }
    struct conn *c = &g_conns[0];
    switch (wait_step++) {
    case 1:
        g_frag[0] = calloc(1, sizeof *g_frag[0]);
        if (!g_frag[0]) { errno = ENOMEM; return -1; }
        g_frag[0]->at = g_now_ns - DEFRAG_TTL_NS - 1;
        return 0;
    case 2:
        expired_without_input = g_frag[0] == NULL;
        if (conn_slot() != c) { errno = ENOMEM; return -1; }
        frag_free(0);
        g_live_n = 1;
        g_live[0] = 0;
        c->armed = ARM_IN;
        c->fd = -1;
        c->aux = -2;
        c->estab_ns = now_ns();
        errno = EINTR;
        return -1;
    case 3:
        first_wait_ms = ms;
        c->pending = 1;
        __atomic_store_n(&c->done, 1, __ATOMIC_RELEASE);
        errno = EINTR;
        return -1;
    default:
        completed_wait_ms = ms;
        c->pending = 0;
        g_live_n = 0;
        errno = EIO;
        return -1;
    }
}

static void t_worker_wait(void) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair)) {
        check(0, "пара для проверки ожидания"); return;
    }
    pthread_t tid;
    struct worker w = { .tun.fd = pair[0] };
    wait_step = 1;
    if (pthread_create(&tid, NULL, worker_loop, &w)) {
        check(0, "запуск рабочего для проверки ожидания"); close(pair[0]);
    } else {
        pthread_join(tid, NULL);
        check(wait_step == 5 && first_wait_ms <= SERVER_FIRST_MS,
              "если первым говорит сервер, epoll не спит дольше срока заголовка");
        check(wait_step == 5 && completed_wait_ms == 0,
              "готовая заявка после чтения eventfd не ждёт следующего события");
        check(expired_without_input, "память просроченной сборки отдана и без следующих фрагментов");
    }
    wait_step = 0;
    close(pair[1]);
}

static void t_worker_start(void) {
    /* /dev/null нельзя поставить в epoll. На этой ветви родитель ждал вечно. */
    struct worker w = { .tun.fd = open("/dev/null", O_RDONLY | O_CLOEXEC) };
    pthread_t tid;
    if (w.tun.fd < 0 || pthread_create(&tid, NULL, worker_loop, &w)) {
        check(0, "запуск рабочего с неподходящим дескриптором");
        return;
    }
    pthread_join(tid, NULL);
    check(w.state == 2 && !w.served, "рабочий сообщает об отказе epoll_ctl при запуске");

    int tun_pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, tun_pair)) {
        check(0, "пара для проверки слушателя"); return;
    }
    w = (struct worker){ .tun.fd = tun_pair[0] };
    g_kport = 12345;
    int listener = g_lfd0 = open("/dev/null", O_RDONLY | O_CLOEXEC);
    wait_step = -1;
    if (listener < 0 || pthread_create(&tid, NULL, worker_loop, &w)) {
        check(0, "запуск рабочего с неподходящим слушателем");
        close(tun_pair[0]);
    } else {
        pthread_join(tid, NULL);
        check(w.state == 2 && !w.served && fcntl(listener, F_GETFD) < 0 && errno == EBADF,
              "первый слушатель не встал в epoll — закрыт, рабочий не объявил готовность");
    }
    if (g_lfd0 >= 0) close(g_lfd0);
    g_lfd0 = -1;
    g_kport = 0;
    wait_step = 0;
    close(tun_pair[1]);

    /* В режиме нескольких очередей ядро может дать пакет до запуска соседей. */
    struct ring_work rw = { .mail.mu = PTHREAD_MUTEX_INITIALIZER };
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair)) {
        check(0, "пара для проверки запуска"); return;
    }
    g_steered = 1;
    w = (struct worker){ .tun.fd = pair[0], .rw = &rw };
    unsigned char pkt[64];
    size_t n = own_pkt(pkt, CLI_IP, SRV_IP, 6, CLI_PORT, SRV_PORT, 0, TCP_SYN);
    if (write(pair[1], pkt, n) != (ssize_t)n || pthread_create(&tid, NULL, worker_loop, &w)) {
        check(0, "запуск рабочего с очередью"); close(pair[0]);
    } else {
        for (int i = 0; i < 2000 && !__atomic_load_n(&w.state, __ATOMIC_ACQUIRE); i++) usleep(1000);
        check(__atomic_load_n(&w.state, __ATOMIC_ACQUIRE) == 1 && !net_wait(pair[1], POLLIN, 100),
              "очередь ждёт публикации списка рабочих до обработки пакетов");
        __atomic_store_n(&g_rw, &rw, __ATOMIC_RELEASE);
        check(net_wait(pair[1], POLLIN, 2000), "после публикации рабочий разобрал пакет");
        __atomic_store_n(&g_ring_stop, 1, __ATOMIC_RELAXED);
        pthread_join(tid, NULL);
        g_rw = NULL;
        g_ring_stop = 0;
    }
    g_steered = 0;
    close(pair[1]);
    pthread_mutex_destroy(&rw.mail.mu);
}

/* ---- splice: слоты pipe кончаются раньше байтов (#49) -----------------------------------------------
 *
 * splice() из сокета отвечает EAGAIN и пустому сокету, и pipe без свободных слотов. Мелкие сегменты занимают
 * по слоту, и pipe заполняется задолго до cap байт. Принять это за пустой сокет нельзя: фронт EPOLLET потрачен,
 * и остаток лежал бы в сокете до конца соединения. Стенд будит стек ровно тем, чем его разбудил бы цикл. */
#define SPT_SEG 700
#define SPT_N   150
static void t_splice_slots_dir(int up, int fin) {
    static unsigned char want[SPT_SEG * SPT_N], got[SPT_SEG * SPT_N + 1];
    int cl[2], nd[2], ot[2], one = 1, small = 4096;
    char name[160];
    if (cli_pair_tcp(cl) || cli_pair_tcp(nd) || cli_pair_tcp(ot)) { check(0, "splice: сокеты стенда"); return; }
    struct conn *sc = g_conns;
    unsigned char *ss = g_sess;
    size_t st = g_sess_stride, so = g_sp_off;
    struct conn *c = calloc(1, sizeof *c);
    struct spl *slot[1] = { calloc(1, sizeof(struct spl)) }, *p = slot[0];
    if (!c || !p || pipe2(p->pu, O_NONBLOCK) || pipe2(p->pd, O_NONBLOCK)) { check(0, "splice: pipe стенда"); return; }
    /* Указатель на struct spl лежит в шаге сессии со смещением g_sp_off (0 — «нет»). */
    unsigned char *sess = calloc(1, 64);
    memcpy(sess + 8, slot, sizeof slot);
    g_conns = c; g_sess = sess; g_sess_stride = 64; g_sp_off = 8;
    p->cap = (uint32_t)fcntl(p->pu[1], F_GETPIPE_SZ);
    c->used = 1;
    c->cfd1 = cl[0] + 1;
    c->fd = nd[0];
    fcntl(cl[0], F_SETFL, O_NONBLOCK); fcntl(nd[0], F_SETFL, O_NONBLOCK);

    int src = up ? cl[1] : nd[1], in = up ? cl[0] : nd[0], out = up ? nd[0] : cl[0], dst = up ? nd[1] : cl[1];
    setsockopt(src, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(ot[0], IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(out, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    up_fill(want, sizeof want, 7);
    for (int i = 0; i < SPT_N; i++) {
        if (send(src, want + i * SPT_SEG, SPT_SEG, MSG_NOSIGNAL) != SPT_SEG) check(0, "splice: запись стенда");
        (void)!send(ot[0], want, 64, MSG_NOSIGNAL | MSG_DONTWAIT);   /* соседние сегменты — не подряд в странице */
    }
    net_wait_pending(in, sizeof want);
    if (fin) { shutdown(src, SHUT_WR); usleep(50000); }

    c->carmed = CRD | CWR;                      /* фронт — один, больше не будет */
    c->rx_ready = 1;
    if (up) spl_up(c); else spl_down(c);
    uint32_t held = up ? p->un : p->dn;
    snprintf(name, sizeof name, "splice %s: слоты pipe кончились раньше байтов", up ? "вверх" : "вниз");
    check(held > 0 && held < p->cap && cli_pending(in) > 0, name);
    snprintf(name, sizeof name, "splice %s: приёмник занят — цикл не вращается вхолостую", up ? "вверх" : "вниз");
    check(up ? !sock_want_read(c) : !(c->rx_ready && client_can_take_record(c)), name);

    size_t n = 0;
    for (int i = 0; i < 20000; i++) {
        ssize_t r = recv(dst, got + n, sizeof got - n, MSG_DONTWAIT);
        if (r > 0) n += (size_t)r;
        int wr = net_wait(out, POLLOUT, 0);
        int go = up ? (wr && p->un) || sock_want_read(c)
                    : (wr && p->dn) || (c->rx_ready && !c->srv_closed && client_can_take_record(c));
        if (go) {
            if (wr) c->carmed |= CWR;
            if (up) spl_up(c); else spl_down(c);
        } else if (r <= 0 && !net_wait(dst, POLLIN, 20) && !(up ? p->un : p->dn)) break;
    }
    snprintf(name, sizeof name, "splice %s: дошло всё, байт в байт%s", up ? "вверх" : "вниз", fin ? " (с FIN)" : "");
    check(n == sizeof want && !memcmp(got, want, n), name);
    if (fin) {
        snprintf(name, sizeof name, "splice %s: FIN за полным pipe замечен", up ? "вверх" : "вниз");
        check(up ? c->client_fin : c->srv_closed, name);
    } else {
        snprintf(name, sizeof name, "splice %s: сокет вычитан — готовность снята", up ? "вверх" : "вниз");
        check(up ? !(c->carmed & CRD) : !c->rx_ready, name);
    }
    spl_free(c);
    g_conns = sc; g_sess = ss; g_sess_stride = st; g_sp_off = so;
    free(sess); free(c);
    for (int i = 0; i < 2; i++) { close(cl[i]); close(nd[i]); close(ot[i]); }
}
static void t_splice_slots(void) {
    for (int up = 0; up < 2; up++) for (int fin = 0; fin < 2; fin++) t_splice_slots_dir(up, fin);
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--host-bounds")) return t_host_bounds();
    if (argc == 2 && !strcmp(argv[1], "--spare-clock")) return t_spare_clock();
    if (argc == 2 && !strcmp(argv[1], "--pool-watch-generation")) { t_pool_watch_generation(); return g_fail; }
    if (argc == 2 && !strcmp(argv[1], "--pool-active")) return active_child();
    if (argc == 2 && !strcmp(argv[1], "--pool-deadline-peer")) return deadline_peer_child();
    if (argc == 1) { t_pool_deadline_peer(); t_active_publish(); }
    t_down_snapshot();
    if (argc == 2 && !strcmp(argv[1], "--pool-pick")) { t_pool_pick_changes(); return g_fail; }
    if (argc == 2 && !strcmp(argv[1], "--pool-down-snapshot")) return g_fail;
    if (argc == 2 && !strcmp(argv[1], "--pool-recovery")) {
        t_pool_dead_recovery();
        return g_fail;
    }
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) != 0 || pipe(g_sess_pipe) != 0) return 2;
    if (write(g_sess_pipe[1], "x", 1) != 1) return 2;
    for (int i = 0; i < TEST_SLOTS; i++) g_cfd[i] = -1;
    memset(&g_tun, 0, sizeof(g_tun));
    g_tun.fd = sp[0];
    g_dev_peer = sp[1];
    snprintf(g_node.uuid, sizeof(g_node.uuid), "8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124");
    snprintf(g_node.host, sizeof(g_node.host), "stand");
    /* То, что stack_run делает до потоков: дайлер и шаг сессий. Пул запасных выключен —
     * stack_setup тогда и памяти под него не берёт. */
    g_spare_want = 0;
    stack_setup(&g_dial);
    g_slots_want = TEST_SLOTS;
    t_worker_wait();
    t_worker_start();
    if (conn_table_init() != 0) return 2;
    g_now_ns = now_ns();
    g_now_s = (time_t)(g_now_ns / 1000000000ull);

    if (argc == 2 && !strcmp(argv[1], "--idle")) {
        t_idle_tcp();
        t_dns_evict();
        t_udp_unreplied();
        return g_fail;
    }
    t_no_connectors();
    t_sess_reap();
    t_hs_deadline();
    t_node_backlog();
    t_flow_filter();
    t_tun_adopt();
    t_connectors_burst();
    t_race();
    t_tun_wq();
    t_accept_emfile();
    t_listen_dual();
    t_table_grow();
    t_tcp_tun_rst();
    t_bring_up_table();
    t_early_wait();
    t_sendagain_hold();
    t_client_full();
    t_srv_close_drain();
    t_close_drain_progress();
    t_close_drain_stall_reset();
    t_close_drain_real_reader();
    t_idle_tcp();
    t_halfclose_contract();
    t_udp_closed_reopen();
    t_sock_path();
    t_release_last_sleep();
    t_bad_uuid();
    t_send_refused();
    t_dns_evict();
    t_udp_unreplied();
    t_nofile_raise();
    t_spare_slot();
    t_spare_churn();
    t_born_turn();
    t_server_first();
    t_room_window();
    t_aux_wake();
    t_aux_out();
    t_tx_batch();
    t_ring_idle();
    t_empty_read();
    t_sock_chunks();
    t_splice_slots();
    t_udp_early_bounds();
    t_udp_defrag();
    t_owner();
    t_owner_mail();
    t_v6();
    t_v6_malformed();
    t_vless_resp_split();
    t_udp_big();
    test_vless_big_up();
    if (pool_part() != 0) check(0, "стенд пула: слушатель на петле не завёлся");

    printf(g_fail ? "\ntunnelmatch: ПРОВАЛ\n" : "\nвсе проверки прошли\n");
    return g_fail;
}
