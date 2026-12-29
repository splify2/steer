/* Общий HTTP/2 для XHTTP. Дескриптор в transport — конец локальной пары.
 * Поэтому перенос transport из установщика в цикл стека, epoll, обратное
 * давление и закрытие половины записи работают и для разделяемой связи.
 * Только владелец читает TLS, нумерует запросы и меняет окна. Установщики
 * передают ему заявки под замком, DNS и рукопожатия выполняются вне цикла.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include "trxmux.h"
#include "sublink.h"
#include "thrstack.h"
#include "monotime.h"
#include "tcpidle.h"

enum { DATA = 0, HEADERS = 1, RESET = 3, SETTINGS = 4, PING = 6, GOAWAY = 7,
       WINDOW = 8, CONTINUATION = 9, FRAME_MAX = 16384, IDLE_MAX = 8, DIAL_MAX = 4,
       REUSE_PING_MS = 600, PING_TIMEOUT_MS = 15000 };

struct xm_result {
    atomic_int refs, error;
    int status;
    char why[96];
};

struct request {
    struct request *next;
    struct session *s;
    struct h2 h;
    enum xh_request_kind kind;
    unsigned post_bit;
};

struct conn {
    struct conn *next;
    struct tr_node node;
    char *mem;
    struct xh_config cfg;
    int download, timeout, idx, failure;
    enum { WAIT, DIAL, LIVE } state;
    atomic_int dial_result;
    char verify_reason[96];
    struct tr_link link;
    struct h2 ctl;
    struct request *requests;
    uint32_t last, continuation, credit, streams, peer_max, reserved;
    uint32_t concurrency, connections, users, uses_left, requests_left;
    int64_t expiry, idle, last_read, ping_deadline, check_until;
    int64_t last_upload, resume_at;
    uint32_t ping;
    size_t have;
    unsigned char frame[9 + FRAME_MAX];
};

struct session {
    struct session *next;
    struct xm_result *result;
    int fd, idx, error, opened, eof, ended, timeout, fin_pending;
    int retried;
    int64_t deadline, next_post;
    struct xh_request_state x, *download;
    struct xh_config cfg, down_cfg;
    struct conn *down, *up;
    struct request *writer, *blocked;
    /* Остаток тела POST packet-up, который не влез в окно при открытии (blocked): досылается по мере
     * WINDOW_UPDATE, как тело POST у клиента Xray. Куча, не больше post_max, только пока POST открыт. */
    unsigned char *rest;
    size_t rest_n, rest_off;
    unsigned posts;
    struct outq out;
};

/* Пока есть хотя бы одна связь, включая ещё открываемые, wake_fd жив.
 * Списками conns и sessions владеет только цикл. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int wake_fd = -1;
static struct session *incoming, *sessions;
static struct conn *conns;
static int dialing;

static int64_t now_ms(void) {
    return steer_boot_ms();
}

static void wake(void) {
    uint64_t one = 1;
    while (write(wake_fd, &one, sizeof one) < 0 && errno == EINTR) {}
}

static int launch(void *(*run)(void *), void *arg) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, thread_stack(256 * 1024));
    pthread_t tid;
    int rc = pthread_create(&tid, &attr, run, arg);
    pthread_attr_destroy(&attr);
    return rc;
}

static void *dial(void *arg) {
    struct conn *c = arg;
    tr_watch_begin(c->timeout * 1000);
    int rc = tr_link_open(&c->link, &c->node, "h2", c->timeout);
    if (tr_watch_end() && !rc) rc = TR_ECONNECT;
    if (!rc && !c->link.plain && c->link.tls.alpn[0] && strcmp(c->link.tls.alpn, "h2"))
        rc = TR_ENOH2;
    if (rc == TLS13_ECERT)
        snprintf(c->verify_reason, sizeof c->verify_reason, "%s", tls13_verify_reason());
    pthread_mutex_lock(&lock);
    atomic_store(&c->dial_result, rc ? rc : 1);
    wake();
    pthread_mutex_unlock(&lock);
    return NULL;
}

static uint32_t pick(struct session *s, struct xh_range r) {
    if (r.from >= r.to) return r.from;
    uint64_t v = s->x.post_rng;
    v ^= v >> 12; v ^= v << 25; v ^= v >> 27;
    s->x.post_rng = v;
    return r.from + (v * 0x2545F4914F6CDD1Dull >> 11) % (r.to - r.from + 1ull);
}

static uint32_t limit(struct session *s, struct xh_range r) {
    uint32_t n = pick(s, r);
    return n ? n : UINT32_MAX;
}

static int reusable(const struct conn *c, int64_t now) {
    return !c->failure && !c->ctl.goaway && c->requests_left &&
           (!c->idle || now < c->idle) && (!c->check_until || now < c->check_until) &&
           c->last < INT32_MAX && now < c->expiry;
}

static int needs_check(const struct conn *c, int64_t now) {
    return c->state == LIVE && c->last && (c->ping_deadline || now - c->last_read >= PATH_IDLE_MS);
}

/* Квота сеансов и квота HTTP-запросов различны. Один packet-up имеет
 * один GET и произвольное число коротких запросов, в том числе на новой
 * связи после GOAWAY. Резервируем поток до начала асинхронного dial. */
static struct conn *acquire(struct session *s, int download, int64_t now) {
    struct xh_request_state *x = download ? s->download : &s->x;
    const struct xh_config *cfg = download ? &s->down_cfg : &s->cfg;
    struct conn *best = NULL, *pool = NULL;
    /* Интервал POST и downloadSettings не входят в шесть полей xmux.
     * Для своих пределов узла сохраняем прежний выбор по нагрузке. */
    int defaults = !cfg->keepalive && !memcmp(cfg, sl_xh_defaults(), offsetof(struct xh_config, interval));
    unsigned count = 0, eligible = 0;
    for (struct conn *c = conns; c; c = c->next) {
        if (c->download != download || c->cfg.keepalive != cfg->keepalive ||
            memcmp(&c->cfg, cfg, offsetof(struct xh_config, keepalive)) ||
            !xh_same_node(&c->node, &x->node)) continue;
        pool = c;
        if (!reusable(c, now)) continue;
        /* Повтор не должен перебирать все старые связи. При отключённых
         * PING и ротации POST выбираем свежую связь сразу. */
        if ((s->retried || s->opened || cfg->keepalive < 0) && needs_check(c, now)) continue;
        /* После смены лимита сервера POST может снова поместиться на
         * связи GET. Сеанс уже учтён на ней до release(). */
        if (c == s->down && c->streams + c->reserved < c->peer_max) return c;
        if (!c->uses_left) continue;
        count++;
        if (c->users >= c->concurrency || c->streams + c->reserved >= c->peer_max) continue;
        /* Равновероятный выбор Xray за один проход без массива кандидатов. */
        if (defaults) {
            if (!pick(s, (struct xh_range){0, eligible++})) best = c;
        } else if (!best || c->users < best->users) best = c;
    }
    if (!best || count < pool->connections) {
        struct conn *c = calloc(1, sizeof *c);
        if (!c) return NULL;
        c->mem = xh_copy_node(&c->node, &x->node, 0);
        if (!c->mem) { free(c); return NULL; }
        c->cfg = *cfg;
        c->cfg.download = NULL;
        c->node.xh = &c->cfg;
        c->timeout = s->timeout;
        c->download = download;
        c->link.fd = -1;
        c->concurrency = pool ? pool->concurrency : limit(s, cfg->concurrency);
        c->connections = pool ? pool->connections : pick(s, cfg->connections);
        c->uses_left = limit(s, cfg->reuse);
        /* RandBetween в Xray не включает правый конец диапазона.
         * pick включает оба конца, как и для явно заданных пределов steer. */
        struct xh_range requests = cfg->requests, seconds = cfg->seconds;
        if (defaults) {
            requests.to--;
            seconds.to--;
        }
        c->requests_left = limit(s, requests);
        c->peer_max = UINT32_MAX;
        uint32_t secs = pick(s, seconds);
        c->expiry = secs ? now + 1000LL * secs : INT64_MAX;
        c->next = conns;
        conns = c;
        best = c;
    }
    best->uses_left--;
    best->users++;
    best->idle = 0;
    return best;
}

static int reserve(struct session *s, int64_t now) {
    int split = s->download != NULL;
    struct conn *c = s->down = acquire(s, split, now);
    if (!c) return TR_ESOCK;
    c->reserved++;
    c->requests_left--;
    s->up = c;
    if (s->x.mode == XH_STREAM_ONE) return 0;
    if (split || !c->requests_left || c->streams + c->reserved >= c->peer_max) {
        s->up = acquire(s, 0, now);
        if (!s->up) return TR_ESOCK;
    }
    if (s->x.mode == XH_STREAM_UP) {
        s->up->reserved++;
        s->up->requests_left--;
    }
    return 0;
}

/* Место в кольце занято до ответа, в том числе после смены связи.
 * Иначе быстрые ответы на поздние POST позволят убежать от пропущенного
 * seq сколь угодно далеко и переполнить очередь сборки Xray. */
static unsigned post_bit(const struct session *s) {
    _Static_assert(H2_OPEN_MAX <= sizeof(unsigned) * CHAR_BIT, "окно POST не помещается в маску");
    return 1u << (s->x.seq % H2_OPEN_MAX);
}

static int request(struct session *s, enum xh_request_kind kind, const unsigned char *data, size_t n) {
    struct conn *c = kind == XH_DOWN ? s->down : s->up;
    struct xh_request_state *x = kind == XH_DOWN && s->download ? s->download : &s->x;
    if (c->ctl.goaway || c->last >= INT32_MAX) return H2_ERESET;
    struct request *r = calloc(1, sizeof *r);
    if (!r) return TR_ESOCK;
    r->kind = kind;
    r->s = s;
    r->h = (struct h2){.io = c->ctl.io, .started = 1, .browser = 1,
                        .sid = c->last ? c->last : UINT32_MAX,
                        .peer_init_win = c->ctl.peer_init_win, .send_win_conn = c->ctl.send_win_conn};
    int rc = xh_headers(x, &r->h, NULL, kind, data, n);
    if (rc) {
        free(r);
        if (rc == H2_EIO || rc == TR_EIO) c->failure = rc;
        return rc;
    }
    c->last = r->h.sid;
    c->streams++;
    r->next = c->requests;
    c->requests = r;
    if (kind == XH_POST) {
        r->post_bit = post_bit(s);
        s->posts |= r->post_bit;
        x->seq++;          /* номер занят с отправкой HEADERS, даже при нулевом окне */
        c->requests_left--;
        if (sl_xh_layout_of(x->node.headers) != SL_XH_HEADER) {
            /* Тело — сколько пускают окна потока и соединения, остальное — позже (post_resume). Прежде
             * POST нёс не больше окна соединения на момент отправки, и между тиками scMinPostsIntervalMs
             * канал простаивал: 127 Мбит/с против 143 у Xray при RTT 50 мс. */
            r->h.send_win_conn = c->ctl.send_win_conn;
            long w = h2_room(&r->h);
            size_t now_n = w <= 0 ? 0 : (size_t)w < n ? (size_t)w : n;
            if (now_n < n) {
                s->rest = malloc(n - now_n);
                if (!s->rest) { c->failure = TR_ESOCK; return TR_ESOCK; }
                memcpy(s->rest, data + now_n, n - now_n);
                s->rest_n = n - now_n;
                s->rest_off = 0;
                s->blocked = r;
            }
            if (now_n) {
                rc = h2_write(&r->h, data, now_n);
                c->ctl.send_win_conn = r->h.send_win_conn;
            }
            if (!rc && !s->blocked) rc = h2_end_stream(&r->h);
            if (rc) c->failure = rc;
        }
    } else if (kind == XH_UP || x->mode == XH_STREAM_ONE) s->writer = r;
    return rc;
}

static void remove_request(struct conn *c, struct request **pp) {
    struct request *r = *pp;
    *pp = r->next;
    r->s->posts &= ~r->post_bit;
    if (r == r->s->blocked) {
        r->s->blocked = NULL;
        free(r->s->rest);
        r->s->rest = NULL;
        r->s->rest_n = r->s->rest_off = 0;
        if (!r->s->error) r->s->error = H2_ERESET;
    }
    if (r == r->s->writer) r->s->writer = NULL;
    c->streams--;
    free(r);
}

static uint32_t u32(const unsigned char *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static int credit_stream(struct conn *c, struct request *r) {
    /* Пополняем по восьмой части окна, а не по половине: пополнение на половине держит в пути в среднем
     * три четверти окна, и потолок скорости падал на треть. */
    uint32_t win = h2_stream_window();
    if ((uint32_t)r->h.recv_credit > win) return H2_EWINDOW;
    if ((uint32_t)r->h.recv_credit < win / 8 || r->h.done || outq_pending(&r->s->out)) return 0;
    int rc = h2_mux_control(&c->ctl, WINDOW, r->h.sid, r->h.recv_credit);
    r->h.recv_credit = 0;
    return rc;
}

static int frame(struct conn *c) {
    unsigned char *p = c->frame + 9, out[H2_MIN_READ_CAP];
    size_t n = c->have - 9, got;
    unsigned type = p[-6], flags = p[-5];
    uint32_t sid = u32(p - 4) & INT32_MAX;
    if (c->continuation ? (type != CONTINUATION || sid != c->continuation) : type == CONTINUATION)
        return H2_EPROTO;
    if (type == HEADERS || type == CONTINUATION) c->continuation = flags & 4 ? 0 : sid;
    if (type == GOAWAY) {
        if (sid || n < 8) return H2_EPROTO;
        c->ctl.goaway = 1;
        uint32_t last = u32(p) & INT32_MAX;
        for (struct request *r = c->requests; r; r = r->next)
            if (r->h.sid > last) {
                r->h.done = 2;
                r->s->error = H2_ERESET;
                strcpy(r->s->result->why, "GOAWAY: поток не принят");
            }
        return 0;
    }
    if (!sid) {
        int32_t old = c->ctl.peer_init_win;
        int rc = h2_mux_feed(&c->ctl, c->frame, c->have, out, &got);
        if (rc) return rc;
        if (type == PING && (flags & 1) && n == 8 && u32(p) == c->ping && !u32(p + 4))
            c->ping_deadline = c->check_until = 0;
        if (type == SETTINGS) {
            for (size_t i = 0; i + 6 <= n; i += 6)
                if (p[i] == 0 && p[i + 1] == 3) c->peer_max = u32(p + i + 2);
            for (struct request *r = c->requests; r; r = r->next) {
                int64_t w = (int64_t)r->h.send_win + c->ctl.peer_init_win - old;
                if (w > INT32_MAX || w < INT32_MIN) return H2_EWINDOW;
                r->h.send_win = (int32_t)w;
            }
        }
        return 0;
    }
    if (type == SETTINGS || type == PING || type == 5) return H2_EPROTO;
    /* Даже запоздалый DATA отменённого потока расходует общее окно.
     * Окно самого потока возвращаем лишь после слива очереди в пару. */
    if (type == DATA && (c->credit += n) >= h2_stream_window() / 8) {
        if (h2_mux_control(&c->ctl, WINDOW, 0, c->credit)) return H2_EIO;
        c->credit = 0;
    }
    struct request **pp = &c->requests;
    while (*pp && (*pp)->h.sid != sid) pp = &(*pp)->next;
    struct request *r = *pp;
    if (!r) return 0;
    struct session *s = r->s;
    int rc = h2_mux_feed(&r->h, c->frame, c->have, out, &got);
    r->h.recv_credit_conn = 0;
    if (rc) {
        if (s->error) return 0;
        if (rc == H2_ERESET) strcpy(s->result->why, r->h.why);
        if (type == RESET) r->h.done = 2;
        if (rc == H2_ESTATUS) s->result->status = r->h.status;
        s->error = rc;
        return 0;
    }
    /* Кредит потоку возвращается только при пустой очереди, поэтому в ней законно лежит до целого окна (и кадр
     * сверху: лишнее отвергает credit_stream ниже). С общим OUTQ_MAX в 1 МиБ окно в 4 МиБ рвало загрузку у
     * клиента, который читает медленнее сервера (#59). */
    if (got && r->kind == XH_DOWN &&
        outq_send_max(s->fd, &s->out, out, got, (size_t)h2_stream_window() + sizeof out)) s->error = TR_EIO;
    if (r->h.done) {
        if (r->kind == XH_DOWN) s->ended = 1;
        else if (r->kind == XH_UP && !s->eof) s->error = H2_ERESET;
        remove_request(c, pp);
    } else if (credit_stream(c, r)) return H2_EWINDOW;
    return 0;
}

static int receive(struct conn *c) {
    unsigned char buf[H2_MIN_READ_CAP];
    for (int turn = 0; turn < 8; turn++) {
        size_t n;
        int rc = tr_link_read(&c->link, buf, sizeof buf, &n);
        if (rc) return rc == TR_ECLOSED ? TR_EIO : rc;
        if (!n) break;
        c->last_read = now_ms();
        c->resume_at = 0;
        size_t i = 0;
        while (i < n) {
            size_t need = 9;
            if (c->have >= 9) need += u32(c->frame) >> 8;
            if (need > sizeof c->frame) return H2_ETOOBIG;
            size_t take = need - c->have;
            if (take > n - i) take = n - i;
            memcpy(c->frame + c->have, buf + i, take);
            i += take;
            c->have += take;
            if (c->have >= 9 && c->have == 9 + (u32(c->frame) >> 8)) {
                if ((rc = frame(c))) return rc;
                c->have = 0;
            }
        }
    }
    return 0;
}

static void earlier(int64_t *until, int64_t when) {
    if (*until > when) *until = when;
}

static int activate(struct conn *c, int64_t now) {
    if (c->state == WAIT && dialing < DIAL_MAX) {
        if (launch(dial, c)) return TR_ESOCK;
        c->state = DIAL;
        dialing++;
    }
    if (c->state != DIAL) return 0;
    int rc = atomic_load(&c->dial_result);
    if (!rc) return 0;
    dialing--;
    c->state = LIVE;
    if (rc < 0) return rc;
    tr_link_live(&c->link);
    c->last_read = now;
    struct h2_io io = {.write = tr_link_write, .ctx = &c->link};
    return h2_mux_begin(&c->ctl, &io);
}

static int heartbeat(struct conn *c, int64_t now, int64_t *until) {
    /* Стек видит только AF_UNIX. На уже открытом потоке проверяем
     * подтверждение данных именно на внешнем TCP, в том числе без PING. */
    if (c->resume_at) {
        int64_t elapsed = steer_mono_ms() - c->resume_at;
        if (elapsed < RESUME_ACK_MS) earlier(until, now + RESUME_ACK_MS - elapsed);
        else {
            c->resume_at = 0;
            if (tcp_resume_lost(c->link.fd, (uint32_t)elapsed)) return H2_EIO;
        }
    }
    int period = c->cfg.keepalive;
    if (period < 0 || c->ctl.goaway) return 0;
    if (c->ping_deadline) {
        if (now >= c->ping_deadline) return H2_EIO;
        earlier(until, c->ping_deadline);
    } else if (period || c->users || c->requests) {
        int64_t next = c->last_read + (period ? period : 45) * 1000LL;
        if (now < next) earlier(until, next);
        else {
            if (h2_mux_control(&c->ctl, PING, 0, ++c->ping)) return H2_EIO;
            c->ping_deadline = now + PING_TIMEOUT_MS;
            earlier(until, c->ping_deadline);
        }
    }
    return 0;
}

/* Не отдаём потоку протухшую связь по одному успеху записи HEADERS:
 * после удаления NAT send всё ещё успешен. Проверка общая для всей пачки
 * сеансов и не блокирует owner. Срок действующих потоков остаётся прежним. */
static int check_path(struct conn *c, int64_t now, int64_t *until) {
    if (!needs_check(c, now)) return 0;
    if (c->cfg.keepalive < 0) return H2_EIO;
    if (!c->check_until) {
        if (!c->ping_deadline) {
            if (h2_mux_control(&c->ctl, PING, 0, ++c->ping)) {
                c->failure = H2_EIO;
                *until = now;
                return H2_EIO;
            }
            c->ping_deadline = now + PING_TIMEOUT_MS;
        }
        c->check_until = now + REUSE_PING_MS;
    }
    if (now >= c->check_until) return H2_EIO;
    earlier(until, c->check_until);
    return 1;
}

/* Повтор возможен только до первого HEADERS. Возвращаем обе брони
 * (включая отдельную downloadSettings), не трогая чужие запросы. */
static int reserve_again(struct session *s, int64_t now) {
    struct conn *down = s->down, *up = s->up;
    down->users--;
    down->uses_left++;
    down->reserved--;
    down->requests_left++;
    if (up != down) { up->users--; up->uses_left++; }
    if (s->x.mode == XH_STREAM_UP) { up->reserved--; up->requests_left++; }
    s->down = s->up = NULL;
    s->retried = 1;
    return reserve(s, now);
}

static void unref(struct xm_result *result) {
    if (result && atomic_fetch_sub(&result->refs, 1) == 1) free(result);
}

static void free_download(struct session *s) {
    if (!s->download) return;
    free(s->download->node_mem);
    free(s->download);
    s->download = NULL;
}

static void release(struct session *s) {
    if (s->down) {
        s->down->users--;
        if (!s->opened) s->down->reserved--;
    }
    if (s->up && s->up != s->down) s->up->users--;
    if (!s->opened && s->up && s->x.mode == XH_STREAM_UP) s->up->reserved--;
    /* После ротации запросы прежних POST ещё могут ждать ответа. */
    for (struct conn *c = conns; c; c = c->next) {
        struct request **pp = &c->requests;
        while (*pp) {
            struct request *r = *pp;
            if (r->s != s) { pp = &r->next; continue; }
            if (!c->failure && !r->h.done && h2_mux_control(&c->ctl, RESET, r->h.sid, 8))
                c->failure = H2_EIO;
            remove_request(c, pp);
        }
    }
    if (s->error == TLS13_ECERT) {
        const struct conn *failed = s->down->failure == TLS13_ECERT ? s->down : s->up;
        strcpy(s->result->why, failed->verify_reason);
    }
    if (s->error) atomic_store(&s->result->error, s->error);
    close(s->fd);
    unref(s->result);
    outq_free(&s->out);
    free_download(s);
    free(s->x.node_mem);
    free(s->rest);
    free(s);
}

static int start(struct session *s) {
    if (s->down->state != LIVE || s->up->state != LIVE) return 0;
    if (s->down->streams >= s->down->peer_max || s->up->streams >= s->up->peer_max) return 0;
    s->opened = 1;
    s->down->reserved--;
    if (s->x.mode == XH_STREAM_UP) s->up->reserved--;
    int rc = request(s, XH_DOWN, NULL, 0);
    if (!rc && s->x.mode == XH_STREAM_UP) rc = request(s, XH_UP, NULL, 0);
    free_download(s);
    /* Единственный служебный байт пары потребляет xm_open. */
    if (!rc && send(s->fd, "", 1, MSG_NOSIGNAL | MSG_DONTWAIT) != 1) rc = TR_EIO;
    return rc;
}

static int open_session(struct session *s, int64_t now, int64_t *until) {
    if (now >= s->deadline) return TR_ECONNECT;
    struct conn *paths[] = {s->down, s->up};
    int waiting = 0;
    for (int i = 0; i < (s->down == s->up ? 1 : 2); i++) {
        struct conn *c = paths[i];
        int rc = c->failure ? c->failure : c->ctl.goaway ? H2_ERESET : check_path(c, now, until);
        if (rc < 0) {
            if (s->retried || !c->last) return rc;
            *until = now;
            return reserve_again(s, now);
        }
        if (rc) waiting = 1;
    }
    return waiting ? 0 : start(s);
}

static int rotate(struct session *s, int64_t now) {
    struct conn *c = s->up;
    if (reusable(c, now) && (c->streams + c->reserved < c->peer_max || s->posts)) return 0;
    if (c != s->down) c->users--;
    s->up = acquire(s, 0, now);
    if (!s->up) return TR_ESOCK;
    return 0;
}

static long room(struct session *s, int64_t now) {
    struct conn *c = s->up;
    if (!s->opened || s->eof || s->ended || c->state != LIVE ||
        tr_link_pending(&c->link) >= TR_OUT_HIWAT) return 0;
    if (s->x.mode != XH_PACKET_UP) {
        if (c->failure) return 0;
        if (!s->writer) return 0;
        s->writer->h.send_win_conn = c->ctl.send_win_conn;
        return h2_room(&s->writer->h);
    }
    if (s->blocked || (s->posts & post_bit(s)) || s->next_post > now) return 0;
    if (!reusable(c, now)) return 1;    /* открывать новую связь, только если есть данные */
    if (c->streams + c->reserved >= c->peer_max) return s->posts ? 0 : 1;
    if (sl_xh_layout_of(s->x.node.headers) == SL_XH_HEADER) return s->x.post_max;
    /* Тело больше окна соединения досылается (blocked), поэтому предел — размер POST, а не окно. */
    return s->x.post_max ? (long)s->x.post_max : 65535;
}

static int finish_upload(struct session *s) {
    s->eof = 1;
    if (s->x.mode == XH_PACKET_UP) return 0;
    int rc = h2_end_stream(&s->writer->h);
    if (rc) s->up->failure = rc;
    return rc;
}

static int upload(struct session *s, int64_t now) {
    int packet = s->x.mode == XH_PACKET_UP;
    if (packet) {
        int rc = rotate(s, now);
        if (rc) return rc;
    }
    struct conn *c = s->up;
    long cap = room(s, now);
    if (cap <= 0) {
        if (packet || !s->writer || s->eof) return 0;
        /* Пустой END_STREAM не расходует окно. Если перед FIN ещё есть
         * данные, до следующего чтения не слушаем постоянно готовый RDHUP. */
        unsigned char byte;
        ssize_t n;
        do n = recv(s->fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT); while (n < 0 && errno == EINTR);
        if (!n) return finish_upload(s);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) return TR_EIO;
        s->fin_pending = n > 0;
        return 0;
    }
    /* POST packet-up несёт до post_max (scMaxEachPostBytes, по умолчанию 1 МБ), как у клиента Xray. Прежний
     * предел — буфер на стеке в 64 КиБ — при паузе между POST в 30 мс (scMinPostsIntervalMs) держал выгрузку
     * на 64 КиБ / 30 мс = 17 Мбит/с против 143 у Xray (стенд compare/bench/stand.sh, RTT 50 мс). */
    unsigned char sbuf[65535], *buf = sbuf;
    size_t bcap = sizeof sbuf;
    if (packet) {
        size_t want = s->x.post_max ? s->x.post_max : (1u << 20);
        if (want > (4u << 20)) want = 4u << 20;
        /* Буфер один на поток-владелец (upload зовёт только owner, он один), а не на сессию: request
         * копирует тело в очередь связи сразу, и сотня сессий не держит сотню мегабайт. */
        static unsigned char *pbuf;
        static size_t pcap;
        if ((size_t)cap > sizeof sbuf && want > sizeof sbuf) {
            if (pcap < want) {
                unsigned char *nb = realloc(pbuf, want);
                if (nb) { pbuf = nb; pcap = want; }
            }
            if (pbuf) { buf = pbuf; bcap = pcap; }
        }
    }
    if (cap > (long)bcap) cap = (long)bcap;
    int body = packet && sl_xh_layout_of(s->x.node.headers) != SL_XH_HEADER;
    if (packet) {
        struct xh_range size = {s->x.post_min, s->x.post_max};
        uint32_t bound = pick(s, size);
        if (bound && cap > bound) cap = bound;
    }
    if (body && cap > c->ctl.peer_init_win) cap = c->ctl.peer_init_win;
    /* При нулевом начальном окне открываем POST на один байт.
     * Сервер может дать WINDOW_UPDATE лишь уже открытому потоку. */
    if (body && !cap) cap = 1;
    size_t n;
    int rc = tr_sock_read(s->fd, buf, (size_t)cap, &n);
    if (rc == TR_ECLOSED) return finish_upload(s);
    if (rc || !n) return rc;
    s->fin_pending = 0;
    if (!c->resume_at && now - c->last_read >= PATH_IDLE_MS && now - c->last_upload >= PATH_IDLE_MS)
        c->resume_at = steer_mono_ms();
    c->last_upload = now;
    if (!packet) {
        rc = h2_write(&s->writer->h, buf, n);
        c->ctl.send_win_conn = s->writer->h.send_win_conn;
        if (rc) c->failure = rc;
        return rc;
    }
    rc = request(s, XH_POST, buf, n);
    if (!rc && s->cfg.interval.from) s->next_post = now_ms() + pick(s, s->cfg.interval);
    return rc;
}

/* Не ждём таймер одного сеанса внутри обработки его записи. Ближайший
 * срок ограничивает общий poll, остальные дескрипторы по-прежнему готовы. */
static void *owner(void *arg) {
    (void)arg;
    struct pollfd *pf = NULL;
    size_t cap = 0;
    for (;;) {
        int64_t now = now_ms(), until = now + 300000;
        pthread_mutex_lock(&lock);
        while (incoming) {
            struct session *s = incoming;
            incoming = s->next;
            s->next = sessions;
            sessions = s;
        }
        if (!sessions && !conns) {
            close(wake_fd);
            wake_fd = -1;
            pthread_mutex_unlock(&lock);
            free(pf);
            return NULL;
        }
        pthread_mutex_unlock(&lock);

        for (struct conn *c = conns; c; c = c->next) {
            if (!c->failure) c->failure = activate(c, now);
            if (!c->failure && c->state == LIVE) c->failure = heartbeat(c, now, &until);
            if (c->failure)
                for (struct request *r = c->requests; r; r = r->next)
                    if (!r->s->error) r->s->error = c->failure;
        }
        size_t count = 1;
        struct session **sp = &sessions;
        while (*sp) {
            struct session *s = *sp;
            if (!s->down && !s->error) s->error = reserve(s, now);
            if (!s->opened && !s->error) {
                s->error = open_session(s, now, &until);
                if (!s->opened) earlier(&until, s->deadline);
            }
            if (s->opened && !s->error && !s->ended && s->up->failure && !s->up->ctl.started)
                s->error = s->up->failure;
            if (s->blocked && !s->error && !s->ended) {
                struct h2 *h = &s->blocked->h;
                h->send_win_conn = s->up->ctl.send_win_conn;
                long w = h2_room(h);
                if (w > 0 && tr_link_pending(&s->up->link) < TR_OUT_HIWAT) {
                    size_t left = s->rest_n - s->rest_off, k = (size_t)w < left ? (size_t)w : left;
                    s->error = h2_write(h, s->rest + s->rest_off, k);
                    s->up->ctl.send_win_conn = h->send_win_conn;
                    s->rest_off += k;
                    if (!s->error && s->rest_off == s->rest_n) {
                        s->error = h2_end_stream(h);
                        s->blocked = NULL;
                        free(s->rest);
                        s->rest = NULL;
                        s->rest_n = s->rest_off = 0;
                    }
                }
            }
            if (s->error || s->ended) {
                if (!outq_pending(&s->out)) {
                    *sp = s->next;
                    release(s);
                    continue;
                }
            } else if (s->next_post > now) earlier(&until, s->next_post);
            sp = &s->next;
            count++;
        }

        unsigned idle = 0;
        struct conn **cp = &conns;
        while (*cp) {
            struct conn *c = *cp;
            if (!c->users && !c->requests && c->state != DIAL) {
                if (!c->idle) c->idle = now + 300000;
                if (c->state != LIVE || !reusable(c, now) || !c->uses_left ||
                    idle++ >= IDLE_MAX) {
                    *cp = c->next;
                    if (c->link.fd >= 0) tr_link_close(&c->link);
                    free(c->mem);
                    free(c);
                    continue;
                }
                earlier(&until, c->idle);
                earlier(&until, c->expiry);
            }
            if (c->state == WAIT && dialing < DIAL_MAX)
                until = now;
            count++;
            cp = &c->next;
        }
        if (!sessions && !conns) continue;
        if (count > cap) {
            struct pollfd *tmp = realloc(pf, (count + 16) * sizeof *pf);
            if (!tmp) {
                while (sessions) {
                    struct session *s = sessions;
                    sessions = s->next;
                    s->error = TR_ESOCK;
                    release(s);
                }
                for (struct conn *c = conns; c; c = c->next) c->ctl.goaway = 1;
                continue;
            }
            pf = tmp;
            cap = count + 16;
        }
        pf[0] = (struct pollfd){.fd = wake_fd, .events = POLLIN};
        size_t i = 1;
        for (struct conn *c = conns; c; c = c->next) {
            c->idx = 0;
            if (c->state != LIVE || c->failure) continue;
            c->idx = i;
            short events = POLLIN;
            if (tr_link_pending(&c->link)) events |= POLLOUT;
            if (!c->link.plain && tls13_has_record(&c->link.tls)) until = now;
            pf[i++] = (struct pollfd){.fd = c->link.fd, .events = events};
        }
        for (struct session *s = sessions; s; s = s->next) {
            s->idx = i;
            short events = outq_pending(&s->out) ? POLLOUT : 0;
            if (!s->error && room(s, now) > 0) events |= POLLIN;
            else if (s->writer && !s->eof && !s->fin_pending && !s->error && !s->ended)
                events |= POLLRDHUP;
            pf[i++] = (struct pollfd){.fd = s->fd, .events = events};
        }
        int64_t ms = until - now_ms();
        if (poll(pf, i, ms > 0 ? (int)ms : 0) < 0) {
            if (errno != EINTR)
                for (struct session *s = sessions; s; s = s->next) s->error = TR_EIO;
            continue;
        }
        if (pf[0].revents) {
            uint64_t value;
            while (read(wake_fd, &value, sizeof value) < 0 && errno == EINTR) {}
        }
        for (struct conn *c = conns; c; c = c->next) {
            if (!c->idx) continue;
            short re = pf[c->idx].revents;
            if ((re & POLLOUT) && tr_link_flush(&c->link) < 0) c->failure = TR_EIO;
            if (!c->failure && ((re & ~POLLOUT) || (!c->link.plain && tls13_has_record(&c->link.tls))))
                c->failure = receive(c);
        }
        now = now_ms();
        for (struct session *s = sessions; s; s = s->next) {
            short re = pf[s->idx].revents;
            if ((re & (POLLERR | POLLHUP | POLLNVAL)) ||
                ((re & POLLOUT) && outq_flush(s->fd, &s->out) < 0)) {
                outq_free(&s->out);
                s->error = TR_EIO;
                continue;
            }
            if (s->error || s->ended || !s->opened) continue;
            if (re & POLLOUT) {
                for (struct request *r = s->down->requests; r; r = r->next)
                    if (r->s == s && credit_stream(s->down, r)) s->error = H2_EIO;
            }
            if ((re & (POLLIN | POLLRDHUP)) && !s->error &&
                (!s->up->failure || s->x.mode == XH_PACKET_UP)) s->error = upload(s, now);
        }
    }
}

static int result_error(const struct transport *t, int fallback) {
    const struct xm_result *r = t->xh.mux;
    int err = atomic_load(&r->error);
    if (err == H2_ESTATUS || err == H2_ERESET) h2_restore_error(r->status, r->why);
    if (err == TLS13_ECERT) tls13_restore_verify_reason(r->why);
    return err ? err : fallback;
}

static void xm_close(struct transport *t) {
    unref(t->xh.mux);
    t->xh.mux = NULL;
}

static int xm_open(struct transport *t, const struct tr_node *n, int timeout) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair)) return TR_ESOCK;
    int bytes = 32768;
    struct timeval tv = {.tv_sec = timeout};
    for (int i = 0; i < 2; i++)
        setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &bytes, sizeof bytes);
    setsockopt(pair[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct session *s = calloc(1, sizeof *s);
    struct xm_result *result = calloc(1, sizeof *result);
    if (!s || !result) {
        close(pair[0]); close(pair[1]);
        free(s); free(result);
        return TR_ESOCK;
    }
    atomic_init(&result->refs, 2);
    t->xh.mux = s->result = result;
    t->link.fd = pair[0];
    t->link.plain = 1;
    t->xh.req.mode = xhttp_mode_of(n);
    s->fd = pair[1];
    s->timeout = timeout > 0 && timeout <= INT_MAX / 1000 ? timeout : 10;
    s->deadline = now_ms() + 1000LL * s->timeout;
    const struct xh_config *cfg = n->xh ? n->xh : sl_xh_defaults();
    s->cfg = *cfg;
    s->cfg.download = NULL;
    char id[40] = "";
    int rc = xh_prepare(&s->x, n, t->xh.req.mode, id);
    s->x.node.xh = &s->cfg;
    /* packet-up: между POST пауза (scMinPostsIntervalMs, по умолчанию 30 мс), и всё, что туннель запишет за
     * неё, обязано поместиться в пару — иначе POST несёт лишь буфер пары. При 32 КиБ (ядро удваивает до 64)
     * это 64 КиБ / 30 мс = 17 Мбит/с против 143 у Xray, который копит POST до scMaxEachPostBytes (1 МБ).
     * Буфер отправителя пары — до post_max; ядро тратит его, только пока данные лежат. SO_SNDBUFFORCE
     * обходит net.core.wmem_max (у роутера 208 КиБ), без прав — обычный SO_SNDBUF. */
    if (!rc && s->x.mode == XH_PACKET_UP && s->x.post_max > 65536) {
        /* Вдвое: ядро считает в буфере и служебное (truesize), а туннель пишет и пока уходит прошлый POST. */
        int want = (int)(s->x.post_max > (2u << 20) ? (4u << 20) : 2 * s->x.post_max);
        if (setsockopt(pair[0], SOL_SOCKET, SO_SNDBUFFORCE, &want, sizeof want))
            setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &want, sizeof want);
    }
    if (!rc && cfg->download) {
        const struct tr_node *d = cfg->download;
        s->download = calloc(1, sizeof *s->download);
        if (!s->download) rc = TR_ESOCK;
        else {
            rc = xh_prepare(s->download, d, t->xh.req.mode, id);
            s->down_cfg = d->xh ? *d->xh : *sl_xh_defaults();
            s->download->node.xh = &s->down_cfg;
        }
    }
    if (!rc) {
        pthread_mutex_lock(&lock);
        if (wake_fd < 0) {
            wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            if (wake_fd >= 0 && launch(owner, NULL)) { close(wake_fd); wake_fd = -1; }
        }
        if (wake_fd < 0) rc = TR_ESOCK;
        else {
            s->next = incoming;
            incoming = s;
            wake();
        }
        pthread_mutex_unlock(&lock);
    }
    if (rc) {
        close(s->fd);
        free_download(s);
        free(s->x.node_mem);
        unref(s->result);
        free(s);
    } else {
        unsigned char ack;
        ssize_t got;
        do got = recv(t->link.fd, &ack, 1, 0); while (got < 0 && errno == EINTR);
        if (got != 1) rc = result_error(t, TR_ECONNECT);
    }
    if (rc) {
        xm_close(t);
        tr_link_close(&t->link);
    }
    return rc;
}

static int xm_read(struct transport *t, unsigned char *buf, size_t cap, size_t *got) {
    int rc = tr_sock_read(t->link.fd, buf, cap, got);
    return rc ? result_error(t, rc) : 0;
}

static int xm_write(struct transport *t, const unsigned char *buf, size_t n) {
    int rc = result_error(t, 0);
    return rc ? rc : tr_link_write(&t->link, buf, n);
}

const struct transport_ops tr_xmux = {
    .name = "xhttp", .alpn = "h2", .open = xm_open, .close = xm_close,
    .read = xm_read, .write = xm_write, .big_write = xhttp_big_write
};
