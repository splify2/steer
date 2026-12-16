/* QUIC-соединение движка поверх ngtcp2 — устройство и границы описаны в quic.h.
 *
 * ЧТО ЗДЕСЬ ЖИВЁТ: сокет и адреса, колбэки ngtcp2, очередь отправки потоков и датаграмм, таймер.
 * Чего нет: TLS (qcssl.c, единственное место с типами wolfSSL) и любого протокола поверх QUIC.
 *
 * ОТПРАВКА. ngtcp2 не хранит данные потока: он берёт указатель и длину, пишет пакет и просит
 * держать байты, пока их не подтвердят (acked_stream_data_offset). Поэтому у потока свой буфер
 * (struct qc_stream): [base, base+len) — то, что ещё не подтверждено; sent — сколько из этого уже
 * ушло в пакеты. Подтверждённый префикс срезается лениво, чтобы каждый ACK не двигал память.
 *
 * ПАЧКИ. Пакеты пишет ngtcp2_conn_write_aggregate_pkt: она сама складывает их в буфер подряд (до
 * send_quantum — а это то, что решил алгоритм перегрузки: у Brutal миллисекунда на выбранной
 * скорости), сама вызывает ngtcp2_conn_update_pkt_tx_time. Буфер нарезаем по gso_size на датаграммы
 * UDP и отдаём ядру пачкой (send_batch): равные по размеру — одним sendmsg с UDP_SEGMENT, остальные —
 * sendmmsg; ядро без GSO или устройство без контрольной суммы (EIO, EINVAL) выключают GSO для сокета.
 * ПРИЁМ — recvmmsg, с UDP_GRO ядро склеивает подряд пришедшие датаграммы, и qc_on_readable режет их
 * обратно по размеру сегмента. Приём одной датаграммой за вызов (по умолчанию при отказе UDP_GRO)
 * стоил на роутере больше, чем шифр: 1 Гбит/с — около 100 тысяч вызовов в секунду.
 *
 * ТАЙМЕР. Срок — ngtcp2_conn_get_expiry: потеря, PTO, idle, пейсинг. Линия событий потребителя
 * может получить срок для ppoll в нс или округлённый вверх для poll в мс. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/udp.h>   /* SOL_UDP, UDP_SEGMENT, UDP_GRO */
#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

/* Старые сборки libsteer-ngtcp2 с тем же SONAME не экспортируют этот аксессор. */
#pragma weak ngtcp2_conn_get_ccerr2

#include "quic.h"
#include "qcssl.h"
#include "sockmark.h"

#define QC_TXBUF        (64 * 1024)     /* пачка — до send_quantum, а он не больше 64 КиБ */
/* Очередь исходящих датаграмм — 64: это защита от накопления, а не размер нагрузки. Датаграммы
 * ненадёжны по природе, и при полной очереди qc_datagram_send отвечает QC_EAGAIN (вызывающий
 * отбрасывает пакет, как сеть при перегрузке); растущая очередь только добавила бы задержку. */
#define QC_DG_QUEUE     64
#define QC_RXBUF        65536
/* Результат фильтра отправки для целой пачки: сама пачка (до QC_TXBUF) и запас фильтра (n + 64) на
 * каждую из QC_GSO_SEGS датаграмм. */
#define QC_OBUF         (QC_TXBUF + 64 * 64)
/* Пакетный ввод-вывод UDP (quic.h, «ПАКЕТНЫЙ ВВОД-ВЫВОД»). Пределы — ядра Linux: UDP_SEGMENT нарезает
 * не больше 64 сегментов и не больше 65507 байт (65535 минус заголовки IPv4 и UDP) за один вызов. */
#define QC_GSO_SEGS     64
#define QC_GSO_BYTES    65507
#define QC_RX_BATCH     32              /* сообщений за один recvmmsg без UDP_GRO: слоты по 2 КиБ */
#define QC_RX_SLOT      (QC_RXBUF / QC_RX_BATCH)
/* С UDP_GRO сообщение — до 64 КиБ склеенных датаграмм, и слот нужен на целых 64 КиБ. Слотов 16: если
 * ядро ничего не склеило (loopback, veth, сетевая карта без GRO), recvmmsg всё равно берёт по 16
 * датаграмм за вызов, а если склеило — до 16 склеек. Буфер приёма — 1 МиБ виртуальной памяти: ядро
 * пишет ровно столько, сколько пришло, остальное страниц не занимает (RSS не растёт). */
#define QC_RX_GRO_BATCH 16
#define QC_RXBUF_GRO    (QC_RX_GRO_BATCH * 65536)
/* Длина нашего идентификатора соединения. Была 17; против сервера эталона (quic-go) это стоило
 * потери датаграмм: он режет фрагменты UDP по предельному размеру датаграммы, посчитанному
 * без учёта длинного CID адресата, и первый (самый большой) фрагмент не влезал в пакет и молча
 * пропадал — UDP крупнее одного фрагмента не работал вовсе. Четыре байта — как у самого quic-go. */
#define QC_CID_LEN      4

/* Буфер отправки потока — цепочка блоков ФИКСИРОВАННОГО размера, и это не вкус. ngtcp2 не копирует
 * данные потока: указатель, отданный в ngtcp2_conn_writev_stream, она хранит для повторной отправки
 * потерянного, пока не сообщит о подтверждении (acked_stream_data_offset). Единый буфер с realloc
 * или memmove при подтверждении двигал бы данные из-под этих указателей — чтение освобождённой
 * памяти при первой же потере (так и было найдено: AddressSanitizer на канале с 5% потерь). Блок,
 * однажды выделенный, не двигается до освобождения, а освобождается, когда подтверждён целиком. */
#define QC_CHUNK 32768
struct qc_chunk {
    struct qc_chunk *next;
    uint64_t  off;          /* смещение в потоке первого байта */
    size_t    len;
    uint8_t   data[QC_CHUNK];
};

struct qc_stream {
    struct qc_stream *next;
    int64_t   id;
    struct qc_chunk *head, *tail;
    struct qc_chunk *cur;   /* блок, в котором лежит смещение sent (или следующий за ним) */
    uint64_t  total;        /* принято в буфер всего (смещение конца данных) */
    uint64_t  sent;         /* смещение, до которого данные переданы ngtcp2 */
    uint64_t  acked;
    int       fin_req;      /* потребитель закрыл передачу */
    int       fin_sent;
    int       blocked;      /* ngtcp2 отказала по окну потока: ждём extend_max_stream_data */
    int       write_failed; /* peer stopped/reset the accepted send direction */
};

struct qc_dg {
    uint8_t  *d;
    size_t    n;
};

/* Рабочие массивы приёма: recvmmsg берёт до QC_RX_BATCH датаграмм, у каждой свой адрес отправителя.
 * Живут в куче, а не на стеке потока потребителя (около восьми килобайт). */
struct qc_rx {
    struct mmsghdr mm[QC_RX_BATCH];
    struct iovec iov[QC_RX_BATCH];
    struct sockaddr_storage from[QC_RX_BATCH];
    struct { _Alignas(struct cmsghdr) char b[CMSG_SPACE(sizeof(int))+CMSG_SPACE(sizeof(uint32_t))]; } ctl[QC_RX_BATCH];    /* UDP_GRO: размер сегмента */
};

struct qc {
    struct qc_ops ops;
    qc_delivery_fn delivery;
    void *delivery_arg;
    struct qc_pacing pacing;
    uint64_t paced, pace_due;
    void     *user;
    int       fd;
#ifdef QC_WITH_ENDPOINT
    struct qc_endpoint *endpoint; /* endpoint owns shared fd/context and child */
    size_t tx_path_cap;         /* Per child, only after an established datagram size stops fitting. */
#endif
    int       epfd;
    int       server;
    int       connected;        /* сокет connect()-нут (клиент) */
    struct sockaddr_storage local, remote;
    socklen_t local_len, remote_len;

    ngtcp2_conn *conn;
    ngtcp2_crypto_conn_ref ref;
    void     *ssl;
    void     *ctx;              /* свой контекст TLS, если не общий */
    int       own_ctx;
    struct qc_tls *shared;
    uint8_t   secret[32];       /* для токенов сброса без состояния */
    size_t    datagram_max;
    size_t    send_buf;
    /* Настройки будущего соединения сервера стенда (QC_WITH_SERVER): создаётся по первому пакету. */
    char      alpn[32];
    uint64_t  brutal_bps, max_data, max_stream_data, max_streams;
    unsigned  idle_ms;
    unsigned  keepalive_ms;     /* PING при молчании (cfg.keepalive_ms); 0 — не слать */
    unsigned  idle_local_ms;    /* свой max_idle_timeout: с ним сверяется срок сервера (keepalive_tune) */

    struct qc_stream *streams;
    struct qc_stream *rr;       /* с кого продолжать обход потоков */
    struct qc_dg dgq[QC_DG_QUEUE];
    unsigned  dg_head, dg_n;
    uint64_t  dg_dropped;       /* датаграммы, выброшенные из очереди, не дойдя до пакета */

    int       hs_done;
    int       close_pending;
    uint64_t  close_code;
    int       closed;           /* on_closed уже вызвано */
    int       stateless_reset;  /* draining без CONNECTION_CLOSE */
    int       in_cb;            /* внутри колбэка потребителя: qc_free запрещён */
    int64_t terminal_stream;
    unsigned terminal_flags;
    int terminal_tx_acked;
    int       brutal;
    int       flow_manual;      /* окна приёма продлевает потребитель (qc_stream_consumed) */
    int       credit_dirty;     /* окна продлены, а пакет с их обновлением ещё не уходил (qc_flush_credit) */
    uint8_t  *txbuf;
    uint8_t  *rxbuf;
    struct qc_rx *rx;
    /* Шов «фильтр датаграмм» (quic.h, struct qc_filter): обфускация всего, что идёт по сокету.
     * obuf — куда фильтр отправки складывает результат (пачка ngtcp2 нарезана на кусочки размером
     * с датаграмму, поэтому достаточно одной датаграммы с запасом). */
    struct qc_filter filter;
    uint8_t  *obuf;
    uint8_t  *fbuf;             /* выход фильтра приёма, QC_FILTER_RX_MAX (есть только при filter.rx) */
    uint64_t  tx_calls, rx_calls;
    uint64_t  rxq_drops;
    uint32_t  overflow, prev_overflow;
    int       gso_ok;           /* отправка пачкой через UDP_SEGMENT ещё не отказывала */
    int       gro_batch;        /* число выделенных слотов по 64 КиБ */
    int       gro_on;           /* приём склеенных датаграмм (UDP_GRO) включён на сокете */
    /* Прыжки по портам сервера (quic.h): диапазоны, интервал, текущий порт и срок смены.
     * С hop_rebind цикл ждёт epfd, в нём текущий и предыдущий сокеты. Сокет тогда не connect()-нут: адрес назначения выбирает каждая отправка. */
    uint16_t  hop[QC_HOP_RANGES * 2];
    unsigned  hop_n, hop_ms, hop_max_ms;
    uint16_t  hop_port;
    uint64_t  hop_due;
    int       hop_rebind, prev_fd;
    uint32_t  sock_mark;
    int       mark_required;
    qc_socket_prepare_fn prepare;
    void *prepare_ctx;
    /* pinSHA256 (quic.h): сверка листового сертификата вместо цепочки. why — причина закрытия,
     * которую колбэк ngtcp2 не может вернуть иначе, чем кодом. */
    int       pin_on;
    uint8_t   pin[32];
    const char *why;
    /* 0-RTT (quic.h, cfg.early_data). skey — ключ записи в кэше билетов общего контекста (sni:порт);
     * early_tried — билет с разрешением early data поставлен и параметры транспорта прошлой сессии
     * применены, то есть слать можно до рукопожатия; early_ok — это ещё действует (сбрасывается, когда
     * рукопожатие завершилось: дальше потоки открываются как обычно, либо отказ сервера). */
    char      skey[160];
    int       want_sess;        /* билеты этого соединения запоминаются */
    int       early_tried, early_ok;
};

/* Кэш билетов сессий для 0-RTT: одна запись на сервер. der — сессия wolfSSL (i2d), tp — параметры
 * транспорта сервера, которые ngtcp2 нужны, чтобы открывать потоки до рукопожатия (ngtcp2 без них не
 * знает лимитов). Без билета, разрешающего early data, запись бесполезна и не хранится. Под замком:
 * DoQ-соединения одного процесса открываются из потока резолвера, но контекст общий по определению. */
struct qc_sess {
    char     key[160];
    uint8_t *der, *tp;
    size_t   der_n, tp_n;
};

struct qc_tls {
    void *ctx;
    int early;
    pthread_mutex_t mu;
    struct qc_sess sess[QC_SESS_MAX];
    unsigned next;              /* кого вытеснять, когда серверов больше QC_SESS_MAX */
};

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

static void fill_random(uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t r = getrandom(p, n, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            /* getrandom не бывает недоступным на ядрах, где живёт движок (3.17+); но молча
             * отдать нули значило бы выдать предсказуемые идентификаторы соединения. */
            abort();
        }
        p += r;
        n -= (size_t)r;
    }
}

/* ---- кэш билетов 0-RTT ----------------------------------------------------------------------- */

static void sess_clear(struct qc_sess *e) {
    free(e->der);
    free(e->tp);
    memset(e, 0, sizeof *e);
}

/* Положить (заменить) запись сервера key. Копии принадлежат кэшу. */
static void sess_put(struct qc_tls *t, const char *key, const uint8_t *der, size_t der_n,
                     const uint8_t *tp, size_t tp_n) {
    uint8_t *d = malloc(der_n), *p = malloc(tp_n);
    if (!d || !p) { free(d); free(p); return; }
    memcpy(d, der, der_n);
    memcpy(p, tp, tp_n);
    pthread_mutex_lock(&t->mu);
    struct qc_sess *e = NULL;
    for (unsigned i = 0; i < QC_SESS_MAX; i++)
        if (t->sess[i].der && !strcmp(t->sess[i].key, key)) { e = &t->sess[i]; break; }
    if (!e)
        for (unsigned i = 0; i < QC_SESS_MAX; i++)
            if (!t->sess[i].der) { e = &t->sess[i]; break; }
    if (!e) { e = &t->sess[t->next++ % QC_SESS_MAX]; }
    sess_clear(e);
    snprintf(e->key, sizeof e->key, "%s", key);
    e->der = d; e->der_n = der_n;
    e->tp = p; e->tp_n = tp_n;
    pthread_mutex_unlock(&t->mu);
}

/* Копия записи сервера key (кучные буферы вызывающему) или 0. */
static int sess_get(struct qc_tls *t, const char *key, uint8_t **der, size_t *der_n, uint8_t **tp, size_t *tp_n) {
    int ok = 0;
    pthread_mutex_lock(&t->mu);
    for (unsigned i = 0; i < QC_SESS_MAX; i++) {
        struct qc_sess *e = &t->sess[i];
        if (!e->der || strcmp(e->key, key)) continue;
        *der = malloc(e->der_n);
        *tp = malloc(e->tp_n);
        if (*der && *tp) {
            memcpy(*der, e->der, e->der_n);
            memcpy(*tp, e->tp, e->tp_n);
            *der_n = e->der_n;
            *tp_n = e->tp_n;
            ok = 1;
        } else { free(*der); free(*tp); }
        break;
    }
    pthread_mutex_unlock(&t->mu);
    return ok;
}

/* Забыть запись сервера key: билет, который сервер не принял (или принял без 0-RTT), повторно не
 * предлагается — иначе каждое соединение начиналось бы с отказа. */
static void sess_drop(struct qc_tls *t, const char *key) {
    pthread_mutex_lock(&t->mu);
    for (unsigned i = 0; i < QC_SESS_MAX; i++)
        if (t->sess[i].der && !strcmp(t->sess[i].key, key)) sess_clear(&t->sess[i]);
    pthread_mutex_unlock(&t->mu);
}

/* Пришёл новый билет соединения (колбэк wolfSSL, qcssl.c). Хранится вместе с параметрами транспорта,
 * которые ngtcp2 нужны для 0-RTT: снять их можно только с живого соединения, а билет приходит уже
 * после рукопожатия — то есть в этот самый момент. */
void qc_session_new(void *user, const uint8_t *der, size_t n) {
    struct qc *q = user;
    if (!q->want_sess || !q->shared || !q->conn) return;
    uint8_t tp[512];
    ngtcp2_ssize tn = ngtcp2_conn_encode_0rtt_transport_params2(q->conn, tp, sizeof tp);
    if (tn <= 0) return;
    sess_put(q->shared, q->skey, der, n, tp, (size_t)tn);
}

/* ---- потоки ---------------------------------------------------------------------------------- */

static struct qc_stream *stream_find(struct qc *q, int64_t id) {
    for (struct qc_stream *s = q->streams; s; s = s->next)
        if (s->id == id) return s;
    return NULL;
}

static void stream_link(struct qc *q, struct qc_stream *s, int64_t id) {
    s->id = id;
    s->next = q->streams;
    q->streams = s;
}

static struct qc_stream *stream_get(struct qc *q, int64_t id) {
    struct qc_stream *s = stream_find(q, id);
    if (s) return s;
    s = calloc(1, sizeof *s);
    if (!s) return NULL;
    stream_link(q, s, id);
    return s;
}

static void stream_drop(struct qc *q, struct qc_stream *s) {
    for (struct qc_stream **pp = &q->streams; *pp; pp = &(*pp)->next)
        if (*pp == s) { *pp = s->next; break; }
    if (q->rr == s) q->rr = NULL;
    while (s->head) {
        struct qc_chunk *c = s->head;
        s->head = c->next;
        free(c);
    }
    free(s);
}

/* Освободить блоки, подтверждённые целиком. */
static void stream_trim(struct qc_stream *s) {
    while (s->head && s->head->off + s->head->len <= s->acked && s->head->len == QC_CHUNK) {
        struct qc_chunk *c = s->head;
        s->head = c->next;
        if (s->cur == c) s->cur = c->next;
        if (s->tail == c) s->tail = NULL;
        free(c);
    }
}

/* Дописать в буфер потока (место проверил вызывающий). Блоки не двигаются: см. QC_CHUNK. */
static size_t stream_append(struct qc_stream *s, const uint8_t *d, size_t n) {
    size_t requested = n;
    while (n > 0) {
        struct qc_chunk *c = s->tail;
        if (!c || c->len == QC_CHUNK) {
            c = malloc(sizeof *c);
            if (!c) break;
            c->next = NULL;
            c->off = s->total;
            c->len = 0;
            if (s->tail) s->tail->next = c; else s->head = c;
            s->tail = c;
            if (!s->cur) s->cur = c;
        }
        size_t k = QC_CHUNK - c->len < n ? QC_CHUNK - c->len : n;
        memcpy(c->data + c->len, d, k);
        c->len += k;
        s->total += k;
        d += k;
        n -= k;
    }
    return requested - n;
}

/* ---- колбэки ngtcp2 -------------------------------------------------------------------------- */
#ifdef QC_WITH_ENDPOINT
static int endpoint_cid_add(struct qc *, const ngtcp2_cid *);
static void endpoint_cid_remove(struct qc *, const ngtcp2_cid *);
#endif

static ngtcp2_conn *get_conn_cb(ngtcp2_crypto_conn_ref *ref) {
    return ((struct qc *)ref->user_data)->conn;
}

static void rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    fill_random(dest, destlen);
}

static int new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                      size_t cidlen, void *ud) {
    struct qc *q = ud;
    (void)conn;
    fill_random(cid->data, cidlen);
    cid->datalen = cidlen;
    if (ngtcp2_crypto_generate_stateless_reset_token(token->data, q->secret, sizeof q->secret, cid) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
#ifdef QC_WITH_ENDPOINT
    if (q->endpoint && endpoint_cid_add(q, cid) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
#endif
    return 0;
}
#ifdef QC_WITH_ENDPOINT
static int retire_cid_cb(ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user) {
    (void)conn;
    endpoint_cid_remove(user,cid);
    return 0;
}
#endif

/* Срок PING — по сроку простоя, о котором договорились, а не только по своему. Действует меньший
 * из двух max_idle_timeout (RFC 9000, 10.1), а сервер вправе объявить свой короче нашего (у apernet
 * quic.maxIdleTimeout от 4 с): PING раз в 10 с при сроке сервера 5 с — соединение, которое молча
 * умирает на каждой паузе, хотя узел жив. Поэтому после рукопожатия, когда срок сервера известен,
 * PING идёт не реже трети меньшего срока (и не реже заданного keepalive_ms). Три PING на срок —
 * запас на потерю двух подряд. */
static void keepalive_tune(struct qc *q) {
    if (!q->keepalive_ms || !q->conn) return;
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params2(q->conn);
    uint64_t idle = (uint64_t)q->idle_local_ms * NGTCP2_MILLISECONDS;
    if (rp && rp->max_idle_timeout && (!idle || rp->max_idle_timeout < idle)) idle = rp->max_idle_timeout;
    uint64_t ka = (uint64_t)q->keepalive_ms * NGTCP2_MILLISECONDS;
    if (idle && idle / 3 < ka) ka = idle / 3;
    if (ka < 500 * NGTCP2_MILLISECONDS) ka = 500 * NGTCP2_MILLISECONDS;
    ngtcp2_conn_set_keep_alive_timeout(q->conn, ka);
}

static int handshake_completed_cb(ngtcp2_conn *conn, void *ud) {
    struct qc *q = ud;
    if (q->early_tried) {
        /* 0-RTT был предложен: принят или нет, известно только теперь. Принят — потоки, открытые до
         * рукопожатия, продолжаются как есть. Отвергнут — ngtcp2 выбрасывает пакеты 0-RTT и все
         * исходящие потоки (номера начнутся с нуля), а наш буфер потоков (qc_stream) хранит уже
         * несуществующие: его очищаем, билет забываем (сервер его не принял — предлагать снова
         * значило бы получать отказ на каждом соединении), потребителю сообщаем — он повторит запросы. */
        q->early_ok = 0;
        if (!qcssl_early_accepted(q->ssl)) {
            while (q->streams) stream_drop(q, q->streams);
            ngtcp2_conn_tls_early_data_rejected(conn);
            if (q->shared) sess_drop(q->shared, q->skey);
            if (q->ops.on_early_rejected) {
                q->in_cb++;
                q->ops.on_early_rejected(q->user);
                q->in_cb--;
            }
        }
    }
    if (q->pin_on) {
        /* В steer отпечаток листа заменяет проверку цепочки. Отпечаток не секрет. */
        uint8_t h[32];
        if (qcssl_peer_sha256(q->ssl, h) != 0 || memcmp(h, q->pin, 32) != 0) {
            q->why = "сертификат сервера не совпал с pinSHA256";
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    q->hs_done = 1;
    keepalive_tune(q);
    if (!q->closed && q->ops.on_handshake) {
        q->in_cb++;
        q->ops.on_handshake(q->user);
        q->in_cb--;
    }
    return 0;
}

static int recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t sid, uint64_t offset,
                               const uint8_t *data, size_t datalen, void *ud, void *sud) {
    struct qc *q = ud;
#ifdef QC_WITH_ENDPOINT
    if (q->endpoint && (!q->hs_done || (flags & NGTCP2_STREAM_DATA_FLAG_0RTT))) return NGTCP2_ERR_CALLBACK_FAILURE;
#endif
    (void)offset; (void)sud;
    if (!stream_get(q, sid)) return NGTCP2_ERR_CALLBACK_FAILURE;
    if (!q->closed && q->ops.on_stream_data) {
        q->in_cb++;
        q->ops.on_stream_data(q->user, sid, data, datalen, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0);
        q->in_cb--;
    }
    /* Окно приёма продлеваем сразу: обратного давления нет (quic.h). С flow_manual окно
     * продлевает потребитель (qc_stream_consumed), когда отдал байты дальше: так медленный
     * получатель тормозит отправителя, а не копит очередь в памяти роутера. */
    if (!q->flow_manual) {
        ngtcp2_conn_extend_max_stream_offset(conn, sid, datalen);
        ngtcp2_conn_extend_max_offset(conn, datalen);
    }
    return 0;
}

void qc_stream_consumed(struct qc *q, int64_t sid, size_t n) {
    if (!q || !q->conn || !n) return;
    /* Поток мог закрыться раньше: его окно продлевать нечем и незачем, а окно соединения
     * возвращается всё равно — иначе закрытые потоки съели бы его насовсем. */
    (void)ngtcp2_conn_extend_max_stream_offset(q->conn, sid, n);
    ngtcp2_conn_extend_max_offset(q->conn, n);
    /* ngtcp2 только ставит MAX_STREAM_DATA и MAX_DATA в очередь, а пакет с ними пишется при
     * следующей отправке. Из колбэка отправлять нельзя (мы внутри разбора пакета), и там об
     * этом позаботится конец qc_on_readable; снаружи — сам потребитель зовёт qc_flush_credit. */
    q->credit_dirty = 1;
}

int qc_stream_grow_rx(struct qc *q, int64_t sid, size_t n) {
    if (!q || !q->conn || q->closed || !q->flow_manual || !stream_find(q, sid)) return QC_EINVAL;
    if (ngtcp2_conn_extend_max_stream_offset(q->conn, sid, n)) return QC_EQUIC;
    q->credit_dirty = 1;
    return 0;
}

int qc_set_cc(struct qc *q, uint64_t brutal_bps) {
    if (!q || !q->conn || q->closed) return QC_EINVAL;
    /* Тот же потолок, что при открытии (settings_fill): bps * RTT не должно переполнять 64 бита. */
    if (brutal_bps > 0x7fffffffULL) brutal_bps = 0x7fffffffULL;
    ngtcp2_conn_set_cc_brutal(q->conn, brutal_bps, now_ns());     /* наш патч 0002 */
    q->brutal = brutal_bps != 0;
    return 0;
}

static int acked_stream_data_offset_cb(ngtcp2_conn *conn, int64_t sid, uint64_t offset,
                                       uint64_t datalen, void *ud, void *sud) {
    struct qc *q = ud;
    (void)conn; (void)sud;
    struct qc_stream *s = stream_find(q, sid);
    if (s && offset + datalen > s->acked) {
        s->acked = offset + datalen;
        stream_trim(s);
    }
    return 0;
}

static int stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t sid, uint64_t rx_err,
                           uint64_t tx_err, void *ud, void *sud) {
    struct qc *q = ud;
    (void)conn;
    (void)sud;
    uint64_t err = (flags & NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET) ? rx_err : 0;
    struct qc_stream *s = stream_find(q, sid);
    /* A missing record is not an empty send queue. Capture before drop;
     * sent (including SHUT_WR) is not evidence of acknowledgement. */
    int tx_acked = s && s->acked == s->total;
    if (s) stream_drop(q, s);
    if (!q->closed && q->ops.on_stream_close) {
        int64_t previous_stream=q->terminal_stream;unsigned previous_flags=q->terminal_flags;
        int previous_acked=q->terminal_tx_acked;
        q->terminal_tx_acked=tx_acked;
        q->terminal_stream=sid;q->terminal_flags=QC_STREAM_TERMINAL_AVAILABLE;
        if(flags&NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET)q->terminal_flags|=QC_STREAM_RX_RESET;
        if (flags & NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET) {
            q->terminal_flags |= QC_STREAM_TX_RESET;
            if (!tx_err) q->terminal_flags |= QC_STREAM_TX_STOP_OK;
        }
        q->in_cb++;
        q->ops.on_stream_close(q->user, sid, err);
        q->in_cb--;
        q->terminal_stream=previous_stream;q->terminal_flags=previous_flags;
        q->terminal_tx_acked=previous_acked;
    }
#ifdef QC_WITH_ENDPOINT
    /* ngtcp2 does not replenish explicitly admitted peer streams on close.
     * Return exactly one slot only after the entire transport stream closes;
     * local streams consume the peer's limit, not ours. */
    if(q->endpoint && conn && !q->closed && (sid&1)!=(q->server?1:0)) {
        if(sid&2)ngtcp2_conn_extend_max_streams_uni(conn,1);
        else ngtcp2_conn_extend_max_streams_bidi(conn,1);
    }
#endif
    return 0;
}
unsigned qc_stream_terminal_flags(const struct qc *q,int64_t sid) {
    return q&&q->terminal_stream==sid?q->terminal_flags:0;
}
int qc_stream_terminal_tx_acked(const struct qc *q,int64_t sid) {
    return qc_stream_terminal_flags(q,sid) && q->terminal_tx_acked;
}
#ifdef STEER_HY2_RESPONSE_TEST
struct terminal_test { struct qc *q;void (*done)(void *,struct qc *,uint64_t);void *user;int nested,failed; };
static void terminal_test_close(void *user,int64_t sid,uint64_t error) {
    struct terminal_test *t=user;unsigned flags=qc_stream_terminal_flags(t->q,sid);
    if(!(flags&QC_STREAM_TERMINAL_AVAILABLE))t->failed=1;
    if(t->nested) {
        if(flags!=(QC_STREAM_TERMINAL_AVAILABLE|QC_STREAM_TX_RESET)||qc_stream_terminal_flags(t->q,0))t->failed=1;
        return;
    }
    if(qc_stream_terminal_flags(t->q,4))t->failed=1;
    t->nested=1;
    (void)stream_close_cb(NULL,NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET,4,0,3,t->q,NULL);
    t->nested=0;
    if(qc_stream_terminal_flags(t->q,sid)!=flags)t->failed=1;
    t->done(t->user,t->q,error);
}
int qc_test_terminal(unsigned flags,uint64_t rx,uint64_t tx,void (*done)(void *,struct qc *,uint64_t),void *user) {
    struct qc q={0};struct terminal_test t={.q=&q,.done=done,.user=user};uint32_t ngflags=0;
    q.ops.on_stream_close=terminal_test_close;q.user=&t;
    if(flags&QC_STREAM_RX_RESET)ngflags|=NGTCP2_STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET;
    if(flags&QC_STREAM_TX_RESET)ngflags|=NGTCP2_STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET;
    (void)stream_close_cb(NULL,ngflags,0,rx,tx,&q,NULL);
    return t.failed||qc_stream_terminal_flags(&q,0)?-1:0;
}
#endif

static int extend_max_stream_data_cb(ngtcp2_conn *conn, int64_t sid, uint64_t max, void *ud, void *sud) {
    struct qc *q = ud;
    (void)conn; (void)max; (void)sud;
    struct qc_stream *s = stream_find(q, sid);
    if (s) s->blocked = 0;
    return 0;
}

static int recv_datagram_cb(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data, size_t datalen, void *ud) {
    struct qc *q = ud;
#ifdef QC_WITH_ENDPOINT
    if (q->endpoint && (!q->hs_done || (flags & NGTCP2_DATAGRAM_FLAG_0RTT))) return NGTCP2_ERR_CALLBACK_FAILURE;
#endif
    (void)conn; (void)flags;
    if (!q->closed && q->ops.on_datagram) {
        q->in_cb++;
        q->ops.on_datagram(q->user, data, datalen);
        q->in_cb--;
    }
    return 0;
}

static int stateless_reset_cb(ngtcp2_conn *conn, const ngtcp2_pkt_stateless_reset2 *sr, void *ud) {
    (void)conn; (void)sr;
    ((struct qc *)ud)->stateless_reset = 1;
    return 0;
}

static const ngtcp2_callbacks g_client_cbs = {
    .client_initial = ngtcp2_crypto_client_initial_cb,
    .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
    .handshake_completed = handshake_completed_cb,
    .encrypt = ngtcp2_crypto_encrypt_cb,
    .decrypt = ngtcp2_crypto_decrypt_cb,
    .hp_mask = ngtcp2_crypto_hp_mask_cb,
    .recv_stream_data = recv_stream_data_cb,
    .acked_stream_data_offset = acked_stream_data_offset_cb,
    .recv_retry = ngtcp2_crypto_recv_retry_cb,
    .rand = rand_cb,
    .update_key = ngtcp2_crypto_update_key_cb,
    .extend_max_stream_data = extend_max_stream_data_cb,
    .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
    .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
    .recv_datagram = recv_datagram_cb,
    .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
    .get_new_connection_id2 = new_cid_cb,
    .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
    .stream_close2 = stream_close_cb,
    .recv_stateless_reset2 = stateless_reset_cb,
};

/* ---- отправка -------------------------------------------------------------------------------- */

static uint16_t *sa_port(struct sockaddr_storage *ss) {
    return ss->ss_family == AF_INET6 ? &((struct sockaddr_in6 *)ss)->sin6_port
                                     : &((struct sockaddr_in *)ss)->sin_port;
}

/* Выбрать порт назначения из диапазонов прыжков: равновероятно по ПОРТАМ, а не по диапазонам
 * (иначе порт из узкого диапазона выпадал бы чаще), как у эталона (udphop: rand.Intn на весь
 * диапазон). Порт — в порядке хоста. */
static uint16_t hop_pick(const struct qc *q) {
    uint32_t total = 0;
    for (unsigned i = 0; i < q->hop_n; i++) total += (uint32_t)q->hop[2 * i + 1] - q->hop[2 * i] + 1;
    if (!total) return 0;
    uint32_t r;
    fill_random((uint8_t *)&r, sizeof r);
    r %= total;
    for (unsigned i = 0; i < q->hop_n; i++) {
        uint32_t w = (uint32_t)q->hop[2 * i + 1] - q->hop[2 * i] + 1;
        if (r < w) return (uint16_t)(q->hop[2 * i] + r);
        r -= w;
    }
    return q->hop[0];
}

static void hop_schedule(struct qc *q, uint64_t now) {
    unsigned ms = q->hop_ms;
    if (q->hop_max_ms > ms) {
        uint32_t r;
        fill_random((uint8_t *)&r, sizeof r);
        ms += r % (q->hop_max_ms - ms + 1);
    }
    q->hop_due = ms ? now + ms * NGTCP2_MILLISECONDS : 0;
}

static void hop_rebind(struct qc *q, uint64_t now);

static void raw_send(struct qc *q, const uint8_t *p, size_t n);

/* Выход фильтра из нескольких датаграмм (tx_multi): каждая уходит в сокет как есть. */
static void multi_out(void *ctx, const uint8_t *d, size_t n) {
    raw_send(ctx, d, n);
}

static void send_udp(struct qc *q, const uint8_t *p, size_t n) {
    if (q->filter.tx_multi) {
        (void)q->filter.tx_multi(q->filter.user, p, n, multi_out, q);
        return;
    }
    if (q->filter.tx) {
        /* Фильтр вправе отказать (0): пакет пропадает, как в сети, и ngtcp2 его пересдаст. */
        n = q->filter.tx(q->filter.user, q->obuf, p, n);
        if (!n) return;
        p = q->obuf;
    }
    raw_send(q, p, n);
}

/* Куда слать. 0 — сокет connect()-нут, адрес не нужен; иначе длина адреса, сам адрес — в *to. */
static socklen_t tx_dest(struct qc *q, struct sockaddr_storage *to) {
    if (q->hop_n) {
        /* Без смены сокета сохраняем прежний режим: прыжок перед отправкой. */
        if (!q->hop_rebind && q->hop_due) {
            uint64_t now = now_ns();
            if (now >= q->hop_due) {
                q->hop_port = hop_pick(q);
                hop_schedule(q, now);
            }
        }
        *to = q->remote;
        *sa_port(to) = htons(q->hop_port);
        return q->remote_len;
    }
    if (q->connected) return 0;
    *to = q->remote;
    return q->remote_len;
}

static void raw_send(struct qc *q, const uint8_t *p, size_t n) {
    /* EAGAIN — буфер сокета полон: пакет пропадает, как в сети, и ngtcp2 его пересдаст. Ждать
     * POLLOUT ради этого не стоит — линия событий потребителя не должна знать о записи. */
    struct sockaddr_storage to;
    socklen_t tl = tx_dest(q, &to);
    q->tx_calls++;
    if (tl) (void)sendto(q->fd, p, n, MSG_DONTWAIT, (struct sockaddr *)&to, tl);
    else (void)send(q->fd, p, n, MSG_DONTWAIT);
}

/* ---- пакетный ввод-вывод: чистые части (проверяются tests/qcbatch.c) ---------------------------- */

size_t qc_io_gso_run(const size_t *len, size_t n) {
    if (!n) return 0;
    size_t seg = len[0], bytes = seg, k = 1;
    if (!seg) return 1;
    while (k < n && k < QC_GSO_SEGS) {
        size_t l = len[k];
        if (!l || l > seg || bytes + l > QC_GSO_BYTES) break;
        bytes += l;
        k++;
        if (l < seg) break;         /* короткая — только последняя в пачке */
    }
    return k;
}

int qc_io_gso_fatal(int err) {
    /* Нет UDP_SEGMENT в ядре (EINVAL, ENOPROTOOPT) или нет контрольной суммы в устройстве (EIO): так
     * будет и со следующей пачкой. Всё остальное — обычная потеря отправки (буфер полон, порт закрыт),
     * её отмечать «отказом GSO» нельзя. */
    return err == EIO || err == EINVAL || err == ENOPROTOOPT || err == EOPNOTSUPP || err == EPROTONOSUPPORT;
}

size_t qc_io_gro_next(size_t total, size_t seg, size_t off) {
    if (off >= total) return 0;
    size_t rem = total - off;
    if (!seg) return rem;
    return rem < seg ? rem : seg;
}

/* Размер сегмента из дополнительных данных приёма (UDP_GRO); 0 — приём не склеен. Ядро кладёт int. */
static size_t rx_control(struct qc *q,int fd,struct msghdr *mh) {
    size_t seg=0;
    (void)q; (void)fd;
    /* Обход вручную, а не CMSG_NXTHDR: у musl его проверка границы даёт -Wsign-compare. */
    size_t off = 0, end = mh->msg_controllen;
    while (off + sizeof(struct cmsghdr) <= end) {
        struct cmsghdr *c = (struct cmsghdr *)((char *)mh->msg_control + off);
        size_t clen = c->cmsg_len;
        if (clen < CMSG_LEN(0) || clen > end - off) break;
        if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
            size_t l = clen - CMSG_LEN(0);
            if (l >= sizeof(int)) { int v; memcpy(&v, CMSG_DATA(c), sizeof v); if (v>0) seg=(size_t)v; }
            if (l == sizeof(uint16_t)) { uint16_t v; memcpy(&v, CMSG_DATA(c), sizeof v); seg=v; }
        }
#ifdef SO_RXQ_OVFL
        /* Снимок накопительный, свой на каждом сокете. При GRO он один
         * на весь буфер. Обрабатываем обе cmsg в любом порядке. */
        if (c->cmsg_level==SOL_SOCKET && c->cmsg_type==SO_RXQ_OVFL && clen>=CMSG_LEN(sizeof(uint32_t))) {
            uint32_t v,*last=fd==q->fd ? &q->overflow : &q->prev_overflow;
            memcpy(&v,CMSG_DATA(c),sizeof v);
            q->rxq_drops+=(uint32_t)(v-*last);
            *last=v;
        }
#endif
        off += CMSG_ALIGN(clen);
    }
    return seg;
}

/* Отправить n готовых датаграмм (iov). Подряд идущие одного размера (последняя может быть короче) —
 * одним вызовом с UDP_SEGMENT: ядро (или сетевая карта) нарезает сегменты, а к нам один вызов вместо
 * десятков. Остальные — sendmmsg по датаграмме на сообщение. Отказ GSO (qc_io_gso_fatal) выключает его
 * для сокета, и пачка уходит sendmmsg; потерянное при EAGAIN ngtcp2 пересдаёт сама. */
static void send_batch(struct qc *q, struct iovec *iov, size_t n) {
    struct sockaddr_storage to;
    socklen_t tl = tx_dest(q, &to);
    size_t i = 0;
    while (i < n) {
        size_t m = n - i < QC_GSO_SEGS ? n - i : QC_GSO_SEGS;
        size_t cnt = 1;
        if (q->gso_ok && m >= 2) {
            size_t lens[QC_GSO_SEGS];
            for (size_t k = 0; k < m; k++) lens[k] = iov[i + k].iov_len;
            size_t run = qc_io_gso_run(lens, m);
            if (run >= 2) {
                union { char b[CMSG_SPACE(sizeof(uint16_t))]; struct cmsghdr a; } cu;
                memset(&cu, 0, sizeof cu);
                struct msghdr mh = { .msg_name = tl ? (void *)&to : NULL, .msg_namelen = tl,
                                     .msg_iov = &iov[i], .msg_iovlen = run,
                                     .msg_control = cu.b, .msg_controllen = sizeof cu.b };
                struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
                c->cmsg_level = SOL_UDP;
                c->cmsg_type = UDP_SEGMENT;
                c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                uint16_t sz = (uint16_t)lens[0];
                memcpy(CMSG_DATA(c), &sz, sizeof sz);
                ssize_t rc;
                do {
                    q->tx_calls++;
                    rc=sendmsg(q->fd,&mh,MSG_DONTWAIT);
                } while (rc<0 && errno==EINTR);
                if (rc>=0) { i += run; continue; }
                if (qc_io_gso_fatal(errno)) q->gso_ok = 0;
#ifdef QC_WITH_ENDPOINT
                /* Confirm the size error on individual packets, not the aggregate. */
                else if (q->endpoint && errno == EMSGSIZE) cnt = run;
#endif
                else { i += run; continue; }
            }
        }
        if (!q->gso_ok) cnt = m;
        else {
            /* Разные длины DATAGRAM. Сохраняем следующую серию GSO,
             * соседние одиночные пакеты отдаём одним sendmmsg. */
            while (cnt<m && (cnt+1==m || iov[i+cnt].iov_len<iov[i+cnt+1].iov_len)) cnt++;
        }
        struct mmsghdr mm[QC_GSO_SEGS];
        for (size_t k = 0; k < cnt; k++) {
            memset(&mm[k], 0, sizeof mm[k]);
            mm[k].msg_hdr.msg_name = tl ? (void *)&to : NULL;
            mm[k].msg_hdr.msg_namelen = tl;
            mm[k].msg_hdr.msg_iov = &iov[i + k];
            mm[k].msg_hdr.msg_iovlen = 1;
        }
        q->tx_calls++;
        int r = sendmmsg(q->fd, mm, (unsigned)cnt, MSG_DONTWAIT);
        if (r > 0) { i += (size_t)r; continue; }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS)) return;
#ifdef QC_WITH_ENDPOINT
        if (r < 0 && errno == EMSGSIZE && q->endpoint && q->hs_done) {
            size_t failed = iov[i].iov_len, floor = NGTCP2_MAX_UDP_PAYLOAD_SIZE;
            size_t known = ngtcp2_conn_get_path_max_tx_udp_payload_size2(q->conn);
            /* A larger discovery probe is expected to fail. For ordinary packets,
             * step down at most twice; ngtcp2 retains stream offsets for loss recovery. */
            if (failed > floor && failed <= known && (!q->tx_path_cap || failed <= q->tx_path_cap))
                q->tx_path_cap = q->tx_path_cap ? floor : floor + (failed - floor) / 2;
        }
#endif
        i++;                        /* эту датаграмму сокет не принял (порт закрыт, слишком велика) — к следующей */
    }
}

/* Что отдать ngtcp2 из потока: не более двух блоков подряд, начиная со смещения sent. */
static size_t stream_vecs(struct qc_stream *s, ngtcp2_vec v[2], uint64_t *covered) {
    struct qc_chunk *c = s->cur;
    /* Хвостовой блок не пропускаем даже исчерпанным: в него допишут (stream_append). */
    while (c && c->off + c->len <= s->sent && c->next) c = c->next;
    s->cur = c;
    size_t nv = 0;
    *covered = 0;
    for (; c && nv < 2; c = c->next) {
        uint64_t start = c->off > s->sent ? c->off : s->sent;
        size_t skip = (size_t)(start - c->off);
        if (skip >= c->len) continue;
        v[nv].base = c->data + skip;
        v[nv].len = c->len - skip;
        *covered += v[nv].len;
        nv++;
    }
    return nv;
}

/* Ограничение для новых данных потребителя. ACK, повторы и пробы
 * PMTU должны проходить даже при полном окне. Таймер ведёт тот же
 * цикл, что и ngtcp2, без сна внутри записи и без отдельной очереди. */
static int data_blocked(struct qc *q,uint64_t ts) {
    if (!q->pacing.limit) return 0;
    if (q->paced>ts) {
        q->pace_due=q->paced;
        return 1;
    }
    ngtcp2_conn_info ci;
    ngtcp2_conn_get_conn_info2(q->conn,&ci);
    return ci.bytes_in_flight>=q->pacing.limit;
}
static void data_sent(struct qc *q,uint64_t ts,ngtcp2_ssize n) {
    if (!q->delivery || n<=0) return;
    struct qc_pacing *p=&q->pacing;
    if (n>1100) p->large=ts;
    if (!p->limit || !p->rate) return;
    p->sent+=(uint64_t)n;
    if (ts>p->credit && q->paced<ts-p->credit) q->paced=ts-p->credit;
    q->paced+=(uint64_t)n*p->period/p->rate;
}

/* Записать один пакет: датаграмма RFC 9221, если есть очередь, иначе поток по кругу, иначе только
 * служебное (ACK, рукопожатие). Возврат — как у ngtcp2_write_pkt: длина, 0 или отрицательная. */
static ngtcp2_ssize write_pkt_cb(ngtcp2_conn *conn, ngtcp2_path *path, ngtcp2_pkt_info *pi,
                                 uint8_t *dest, size_t destlen, ngtcp2_tstamp ts, void *ud) {
    struct qc *q = ud;
    ngtcp2_ssize nw;
    ngtcp2_ssize dl = -1;
#ifdef QC_WITH_ENDPOINT
    /* Only bound the single-packet writer. The aggregate buffer must still
     * accommodate ngtcp2's discovered size (there is no same-path MTU setter). */
    if (q->tx_path_cap && destlen > q->tx_path_cap) destlen = q->tx_path_cap;
#endif
    if (data_blocked(q,ts))
        return ngtcp2_conn_writev_stream(conn,path,pi,dest,destlen,&dl,0,-1,NULL,0,ts);

    /* Голова очереди, что уже не влезает в пакет (путь уже, чем было при постановке), не должна
     * стоять вечно: ngtcp2 на такую отвечает «0, не принята», как на окно перегрузки, и очередь
     * вместе с потоками замирала (I-480). Датаграммы ненадёжны — выбрасываем и считаем. */
    while (q->dg_n > 0 && q->hs_done && q->dgq[q->dg_head].n > qc_datagram_max(q)) {
        free(q->dgq[q->dg_head].d);
        q->dg_head = (q->dg_head + 1) % QC_DG_QUEUE;
        q->dg_n--;
        q->dg_dropped++;
    }
    if (q->dg_n > 0 && q->hs_done) {
        struct qc_dg *g = &q->dgq[q->dg_head];
        ngtcp2_vec v = { .base = g->d, .len = g->n };
        int accepted = 0;
        nw = ngtcp2_conn_writev_datagram(conn, path, pi, dest, destlen, &accepted, 0, 0, &v, 1, ts);
        /* Размер или запрет DATAGRAM касаются одной посылки. При прочих
         * ошибках ngtcp2 продолжать писать в соединение нельзя. */
        if (nw < 0 && nw != NGTCP2_ERR_INVALID_ARGUMENT && nw != NGTCP2_ERR_INVALID_STATE)
            return nw;
        if (accepted) data_sent(q,ts,nw);
        if (accepted || nw < 0) {
            /* Принята — уходит в пакете. Отвергнута с ошибкой — не влезет и потом (размер пакета
             * упал): выбрасываем, датаграммы ненадёжны, а зацикливаться на ней нельзя. Отказ
             * без ошибки (nw == 0, не принята) — окно перегрузки: оставляем до следующего круга. */
            free(g->d);
            q->dg_head = (q->dg_head + 1) % QC_DG_QUEUE;
            q->dg_n--;
            if (!accepted) q->dg_dropped++;
        }
        return nw < 0 ? 0 : nw;
    }

    /* Потоки по кругу: первый, у кого есть что отдать и кого не держит окно потока. */
    struct qc_stream *first = q->rr ? q->rr : q->streams;
    struct qc_stream *next = first;
    /* До рукопожатия потоки отдаются только при 0-RTT: ngtcp2 положит их в пакеты 0-RTT. */
    while (next && (q->hs_done || q->early_ok)) {
        struct qc_stream *s = next;
        next = s->next ? s->next : q->streams;
        if (next == first) next = NULL;
        uint64_t avail = s->total - s->sent;
        int want_fin = s->fin_req && !s->fin_sent;
        if ((avail == 0 && !want_fin) || s->blocked) continue;
        ngtcp2_vec v[2];
        uint64_t cov = 0;
        size_t nv = avail ? stream_vecs(s, v, &cov) : 0;
        /* FIN — только вместе с последним байтом: если в двух блоках всё не поместилось, она
         * уйдёт на одном из следующих пакетов. */
        uint32_t flags = want_fin && cov == avail ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
        nw = ngtcp2_conn_writev_stream(conn, path, pi, dest, destlen, &dl, flags, s->id, v, nv, ts);
        if (nw < 0) {
            if (nw == NGTCP2_ERR_STREAM_DATA_BLOCKED) { s->blocked = 1; continue; }
            if (nw == NGTCP2_ERR_STREAM_SHUT_WR) { s->write_failed=1;s->fin_sent = 1; s->sent = s->total; continue; }
            return nw;
        }
        if (dl >= 0) {
            data_sent(q,ts,nw);
            s->sent += (uint64_t)dl;
            if (flags && s->sent == s->total) s->fin_sent = 1;
        }
        q->rr = s->next ? s->next : q->streams;    /* следующий пакет — со следующего потока */
        return nw;
    }
    /* Нечего отдавать из данных: служебный пакет (рукопожатие, ACK, PING). */
    return ngtcp2_conn_writev_stream(conn, path, pi, dest, destlen, &dl, 0, -1, NULL, 0, ts);
}

static void closed(struct qc *q, int reason, const char *why) {
    if (q->closed) return;
    q->closed = 1;
    if (q->ops.on_closed) {
        q->in_cb++;
        q->ops.on_closed(q->user, reason, why);
        q->in_cb--;
    }
}

static void peer_closed(struct qc *q) {
    if (q->stateless_reset || !ngtcp2_conn_get_ccerr2) {
        closed(q, QC_CLOSE_PEER, q->stateless_reset ? "stateless reset" : "peer closed");
        return;
    }

    const ngtcp2_ccerr *ce = ngtcp2_conn_get_ccerr2(q->conn);
    /* Причина от пира не NUL-terminated и может содержать управляющие байты.
     * 96 байт вместе с префиксом и 64-битным кодом помещаются и в буфер пробы. */
    char text[97], why[160];
    size_t n = ce->reason ? ce->reasonlen : 0;
    if (n >= sizeof text) n = sizeof text - 1;
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = ce->reason[i];
        text[i] = c >= 0x20 && c <= 0x7e ? (char)c : '?';
    }
    text[n] = '\0';
    snprintf(why, sizeof why, "%s: 0x%" PRIx64 "%s%s",
             q->server ? "клиент закрыл соединение" : "сервер закрыл соединение",
             ce->error_code, n ? " " : "", text);
    closed(q, QC_CLOSE_PEER, why);
}

static void send_pending_close(struct qc *q);

/* Отправить всё, что можно сейчас. Возврат — 0 или причина закрытия (<0 из ngtcp2). */
static int flush(struct qc *q) {
    /* ngtcp2 запрещает писать пакеты из колбэков. Очереди заберёт внешний
     * вызов после приёма пачки или обработки таймера. */
    if (q->in_cb) return 0;
    if (q->close_pending) send_pending_close(q);
    if (q->closed || !q->conn) return QC_ECLOSED;
    q->credit_dirty = 0;
    if (ngtcp2_conn_in_closing_period(q->conn) || ngtcp2_conn_in_draining_period(q->conn)) return 0;
    for (int rounds = 0; rounds < 64; rounds++) {
        ngtcp2_path_storage ps;
        ngtcp2_pkt_info pi;
        size_t gso = 0;
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_ssize nw = ngtcp2_conn_write_aggregate_pkt(q->conn, &ps.path, &pi, q->txbuf, QC_TXBUF,
                                                          &gso, write_pkt_cb, now_ns());
        if (nw < 0) return (int)nw;
        if (nw == 0) return 0;
        if (gso == 0) gso = (size_t)nw;
        if (q->filter.tx_multi) {
            for (size_t off = 0; off < (size_t)nw; off += gso)
                send_udp(q, q->txbuf + off, (size_t)nw - off < gso ? (size_t)nw - off : gso);
        } else {
            struct iovec iov[QC_GSO_SEGS];
            size_t cnt = 0, oo = 0;
            for (size_t off = 0; off < (size_t)nw; off += gso) {
                size_t n = (size_t)nw - off < gso ? (size_t)nw - off : gso;
                const uint8_t *p = q->txbuf + off;
                if (q->filter.tx) {
                    /* Фильтр вправе отказать (0): пакет пропадает, как в сети, и ngtcp2 его пересдаст. */
                    n = q->filter.tx(q->filter.user, q->obuf + oo, p, n);
                    if (!n) continue;
                    p = q->obuf + oo;
                    oo += n;
                }
                iov[cnt].iov_base = (void *)p;
                iov[cnt].iov_len = n;
                if (++cnt == QC_GSO_SEGS) { send_batch(q, iov, cnt); cnt = 0; oo = 0; }
            }
            if (cnt) send_batch(q, iov, cnt);
        }
        /* Пачка кончилась раньше, чем данные: продолжим на следующем круге, если пейсинг позволит
         * (иначе ngtcp2 вернёт 0, а срок — в get_expiry). */
    }
    return 0;
}

static void fail_close(struct qc *q, int err) {
    if (err == NGTCP2_ERR_DRAINING) {
        peer_closed(q);
        return;
    }
    int reason = QC_CLOSE_ERROR;
    const char *why = q->why ? q->why : ngtcp2_strerror(err);
    /* Отказ TLS — с номером тревоги (RFC 8446, 6): «ERR_CRYPTO» без него не говорит, что случилось —
     * сертификат (42–48), ALPN (120), версия (70) или что-то ещё. */
    char wbuf[96];
    if (!q->why && err == NGTCP2_ERR_CRYPTO && q->conn) {
        snprintf(wbuf, sizeof(wbuf), "%s, TLS alert %u", ngtcp2_strerror(err),
                 (unsigned)ngtcp2_conn_get_tls_alert(q->conn));
        why = wbuf;
    }
    if (q->why) reason = QC_CLOSE_HANDSHAKE;
    else if (err == NGTCP2_ERR_IDLE_CLOSE) reason = QC_CLOSE_IDLE;
    else if (err == NGTCP2_ERR_HANDSHAKE_TIMEOUT || err == NGTCP2_ERR_CRYPTO) reason = QC_CLOSE_HANDSHAKE;
    /* Если ещё можно — отправить CONNECTION_CLOSE: сервер узнает причину, а не будет ждать idle. */
    if (q->conn && !ngtcp2_conn_in_closing_period(q->conn) && !ngtcp2_conn_in_draining_period(q->conn) &&
        err != NGTCP2_ERR_IDLE_CLOSE && err != NGTCP2_ERR_HANDSHAKE_TIMEOUT) {
        ngtcp2_ccerr ce;
        ngtcp2_path_storage ps;
        ngtcp2_pkt_info pi;
        ngtcp2_ccerr_default(&ce);
        if (err == NGTCP2_ERR_CRYPTO)
            ngtcp2_ccerr_set_tls_alert(&ce, ngtcp2_conn_get_tls_alert(q->conn), NULL, 0);
        else
            ngtcp2_ccerr_set_liberr(&ce, err, NULL, 0);
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_ssize n = ngtcp2_conn_write_connection_close(q->conn, &ps.path, &pi, q->txbuf, QC_TXBUF, &ce, now_ns());
        if (n > 0) send_udp(q, q->txbuf, (size_t)n);
    }
    closed(q, reason, why);
}

/* Окна продлены (qc_stream_consumed вне колбэка), а сервер о них ещё не знает — отправить. Без этого
 * у потока, который сервер остановил окном, обновление ждало бы любого другого события QUIC: пакета
 * от сервера (а он молчит — остановлен нами же), срока таймера (PING по молчанию, до десяти секунд)
 * или чужой отправки. Медленный клиент, прочитавший восемь мегабайт, получал остальное пачками раз
 * в десять секунд. */
void qc_flush_credit(struct qc *q) {
    if (!q || !q->credit_dirty || q->in_cb || q->closed || !q->conn) return;
    int rv = flush(q);
    if (rv != 0 && rv != QC_ECLOSED) fail_close(q, rv);
}

static void settings_fill(ngtcp2_settings *st, ngtcp2_transport_params *tp, uint64_t brutal_bps,
                          size_t datagram_max, unsigned idle_ms, unsigned hs_ms, uint64_t max_data,
                          uint64_t max_stream_data, uint64_t max_streams);
static int addr_parse(const char *host, uint16_t port, struct sockaddr_storage *ss, socklen_t *len);
static int sock_tune(struct qc *q);
static struct qc *qc_alloc(const struct qc_ops *ops, void *user);

#if defined(QC_WITH_SERVER) || defined(QC_WITH_ENDPOINT)
/* ---- сервер для стендов ----------------------------------------------------------------------
 * Не входит в libsteer: ключ QC_WITH_SERVER задают только стенды (tests/qcloop.c, tests/qcserver.c).
 * Одно соединение на сокет — принимается первый же Initial, остальные пакеты чужих адресов
 * отбрасываются. Этого хватает эхо-серверу для проверки клиента на настоящем рукопожатии, потоках,
 * датаграммах и Brutal, и не тянет в движок то, что ему не нужно (Retry, токены, ротация
 * соединений, ограничение частоты). */
static const ngtcp2_callbacks g_server_cbs = {
    .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
    .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
    .handshake_completed = handshake_completed_cb,
    .encrypt = ngtcp2_crypto_encrypt_cb,
    .decrypt = ngtcp2_crypto_decrypt_cb,
    .hp_mask = ngtcp2_crypto_hp_mask_cb,
    .recv_stream_data = recv_stream_data_cb,
    .acked_stream_data_offset = acked_stream_data_offset_cb,
    .rand = rand_cb,
    .update_key = ngtcp2_crypto_update_key_cb,
    .extend_max_stream_data = extend_max_stream_data_cb,
    .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
    .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
    .recv_datagram = recv_datagram_cb,
    .get_new_connection_id2 = new_cid_cb,
    .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
    .stream_close2 = stream_close_cb,
#ifdef QC_WITH_ENDPOINT
    .remove_connection_id = retire_cid_cb,
#endif
    .recv_stateless_reset2 = stateless_reset_cb,
};

static int srv_accept(struct qc *q, const struct sockaddr_storage *from, socklen_t fl,
                      const uint8_t *pkt, size_t n) {
    ngtcp2_pkt_hd hd;
    if (ngtcp2_accept(&hd, pkt, n) != 0) return -1;
    q->remote = *from;
    q->remote_len = fl;
    q->ssl = qcssl_new(q->ctx, &q->ref, NULL, q->alpn, 1, 0);
    if (!q->ssl) return -1;
    ngtcp2_settings st;
    ngtcp2_transport_params tp;
    settings_fill(&st, &tp, q->brutal_bps, q->datagram_max, q->idle_ms, 0, q->max_data,
                  q->max_stream_data, q->max_streams);
    ngtcp2_cid scid;
    scid.datalen = QC_CID_LEN;
    fill_random(scid.data, scid.datalen);
#ifdef QC_WITH_ENDPOINT
    if (q->endpoint && (endpoint_cid_add(q, &hd.dcid) || endpoint_cid_add(q, &scid))) return -1;
#endif
    tp.original_dcid = hd.dcid;
    tp.original_dcid_present = 1;
    tp.stateless_reset_token_present = 1;
    if (ngtcp2_crypto_generate_stateless_reset_token(tp.stateless_reset_token, q->secret,
                                                     sizeof q->secret, &scid) != 0) return -1;
    ngtcp2_path path = {
        .local = { .addr = (ngtcp2_sockaddr *)&q->local, .addrlen = q->local_len },
        .remote = { .addr = (ngtcp2_sockaddr *)&q->remote, .addrlen = q->remote_len },
    };
    if (ngtcp2_conn_server_new(&q->conn, &hd.scid, &scid, &path, hd.version, &g_server_cbs, &st, &tp,
                               NULL, q) != 0) { q->conn = NULL; return -1; }
    ngtcp2_conn_set_tls_native_handle(q->conn, q->ssl);
    return 0;
}

int qc_listen(const struct qc_srv_cfg *cfg, const struct qc_ops *ops, void *user, struct qc **out) {
    if (!cfg || !ops || !out || !cfg->bind_host || !cfg->alpn) return QC_EINVAL;
    *out = NULL;
    struct qc *q = qc_alloc(ops, user);
    if (!q) return QC_ENOMEM;
    int rc = QC_ESOCK;
    q->server = 1;
    if (addr_parse(cfg->bind_host, cfg->port, &q->local, &q->local_len) != 0) { rc = QC_EINVAL; goto fail; }
    q->fd = socket(q->local.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (q->fd < 0) goto fail;
    if (sock_tune(q)) { rc = QC_ENOMEM; goto fail; }
    if (bind(q->fd, (struct sockaddr *)&q->local, q->local_len) != 0) goto fail;
    q->local_len = sizeof q->local;
    if (getsockname(q->fd, (struct sockaddr *)&q->local, &q->local_len) != 0) goto fail;
    q->ctx = qcssl_ctx_server(cfg->cert_der, cfg->cert_n, cfg->key_der, cfg->key_n);
    if (!q->ctx) { rc = QC_ETLS; goto fail; }
    q->own_ctx = 1;
    snprintf(q->alpn, sizeof q->alpn, "%s", cfg->alpn);
    q->brutal_bps = cfg->brutal_bps;
    q->brutal = cfg->brutal_bps != 0;
    q->datagram_max = cfg->datagram_max;
    q->idle_ms = cfg->idle_ms;
    q->max_data = cfg->max_data;
    q->max_stream_data = cfg->max_stream_data;
    q->max_streams = cfg->max_streams;
    q->send_buf = cfg->send_buf ? cfg->send_buf : (1u << 20);
    *out = q;
    return 0;
fail:
    qc_free(q);
    return rc;
}

uint16_t qc_local_port(const struct qc *q) {
    if (q->local.ss_family == AF_INET6) return ntohs(((const struct sockaddr_in6 *)&q->local)->sin6_port);
    return ntohs(((const struct sockaddr_in *)&q->local)->sin_port);
}
#endif

/* ---- события --------------------------------------------------------------------------------- */

uint64_t qc_timeout_ns(struct qc *q) {
    if (!q || q->closed || !q->conn) return UINT64_MAX;
    uint64_t exp = ngtcp2_conn_get_expiry(q->conn), now = now_ns();
    if (q->hop_rebind && q->hop_due < exp) exp = q->hop_due;
    if (q->pace_due && q->pace_due<exp) exp=q->pace_due;
    if (exp == UINT64_MAX) return UINT64_MAX;
    return exp<=now ? 0 : exp-now;
}

int qc_timeout_ms(struct qc *q) {
    uint64_t ns=qc_timeout_ns(q);
    if (ns==UINT64_MAX) return -1;
    uint64_t ms=ns/NGTCP2_MILLISECONDS + !!(ns%NGTCP2_MILLISECONDS);
    return ms > 0x7fffffff ? 0x7fffffff : (int)ms;
}

void qc_set_delivery_observer(struct qc *q,qc_delivery_fn fn,void *arg) {
    q->delivery=fn;
    q->delivery_arg=arg;
    q->pacing=(struct qc_pacing){0};
    q->paced=q->pace_due=0;
}

/* Чтение одного пакета и обработка таймера не отправляют данных:
 * flush вызывается позже. Поэтому можно точно отделить байты ACK от
 * потерь без изменения ngtcp2 и без учёта служебных отправок ACK. */
static void delivered(struct qc *q,uint64_t now,const ngtcp2_conn_info *before) {
    ngtcp2_conn_info after;
    ngtcp2_conn_get_conn_info2(q->conn,&after);
    uint64_t prior=before->bytes_in_flight;
    uint64_t lost=after.bytes_lost-before->bytes_lost;
    uint64_t removed=prior>after.bytes_in_flight ? prior-after.bytes_in_flight : 0;
    q->delivery(q->delivery_arg,now,removed>lost ? removed-lost : 0,
                after.min_rtt==UINT64_MAX ? 0 : after.min_rtt,
                after.latest_rtt,after.smoothed_rtt,prior,&q->pacing);
    if (!q->pacing.limit) q->paced=q->pace_due=0;
}

int qc_on_timer(struct qc *q) {
    if (q->closed) return QC_ECLOSED;
    if (!q->conn) return 0;         /* сервер стенда до первого пакета */
    uint64_t now = now_ns();
    if (q->pace_due<=now) q->pace_due=0;
    if (q->hop_rebind && now >= q->hop_due) hop_rebind(q, now);
    ngtcp2_conn_info before;
    if (q->delivery) ngtcp2_conn_get_conn_info2(q->conn,&before);
    int rv = ngtcp2_conn_handle_expiry(q->conn, now);
    if (q->delivery && !rv) delivered(q,now,&before);
    if (q->close_pending) { send_pending_close(q); return QC_ECLOSED; }
    if (rv != 0) { fail_close(q, rv); return QC_ECLOSED; }
    rv = flush(q);
    if (rv != 0 && rv != QC_ECLOSED) { fail_close(q, rv); return QC_ECLOSED; }
    return q->closed ? QC_ECLOSED : 0;
}

/* Одна принятая датаграмма: отбор по адресу, фильтр, ngtcp2. 0 — идём дальше (в том числе когда
 * датаграмма отброшена), QC_ECLOSED — соединение закрылось. */
static int rx_dgram(struct qc *q, uint8_t *buf, size_t n, const struct sockaddr_storage *src, socklen_t fl) {
    struct sockaddr_storage from = *src;
#if defined(QC_WITH_SERVER) || defined(QC_WITH_ENDPOINT)
    if (!q->conn && q->server && srv_accept(q, &from, fl, buf, n) != 0) return 0;
#endif
    if (!q->conn) return 0;     /* клиент без соединения бывает только после qc_free — сюда не дойти */
    if (q->hop_n) {
        /* Ответ пришёл с порта диапазона, а ngtcp2 знает один путь — базовый адрес сервера.
         * Чужой хозяин или порт вне диапазона — посторонний пакет: отбросить. Порт в пути
         * подменяется базовым, и для ngtcp2 «прыжков» нет вовсе: это и есть смысл приёма
         * эталона — QUIC не замечает смены порта. */
        uint16_t fp = ntohs(*sa_port(&from)), ok = 0;
        for (unsigned h = 0; h < q->hop_n; h++)
            if (fp >= q->hop[2 * h] && fp <= q->hop[2 * h + 1]) ok = 1;
        struct sockaddr_storage cmp = from;
        *sa_port(&cmp) = *sa_port(&q->remote);
        if (!ok || fl != q->remote_len || memcmp(&cmp, &q->remote, fl) != 0) return 0;
        from = q->remote;
        fl = q->remote_len;
    }
    if (q->filter.rx) {
        size_t m = q->filter.rx(q->filter.user, q->fbuf, buf, n);
        if (!m || m > QC_FILTER_RX_MAX) return 0;
        buf = q->fbuf;
        n = m;
    }
    ngtcp2_path path = {
        .local = { .addr = (ngtcp2_sockaddr *)&q->local, .addrlen = q->local_len },
        .remote = { .addr = (ngtcp2_sockaddr *)&from, .addrlen = fl },
    };
    ngtcp2_pkt_info pi = { 0 };
    ngtcp2_conn_info before;
    if (q->delivery) ngtcp2_conn_get_conn_info2(q->conn,&before);
    uint64_t now=now_ns();
    int rv = ngtcp2_conn_read_pkt(q->conn, &path, &pi, buf, n, now);
    if (q->delivery && !rv) delivered(q,now,&before);
    if (q->close_pending) { send_pending_close(q); return QC_ECLOSED; }
    if (rv != 0) {
        if (rv == NGTCP2_ERR_DROP_CONN) { closed(q, QC_CLOSE_ERROR, "dropped"); return QC_ECLOSED; }
        fail_close(q, rv);
        return QC_ECLOSED;
    }
    return q->closed ? QC_ECLOSED : 0;
}

#ifdef STEER_QUIC_CLOSE_TEST
/* Датаграмма из памяти вместо UDP: тот же путь разбора и колбэк закрытия. */
int qc_test_rx_close(ngtcp2_conn *conn, const ngtcp2_path *path, uint8_t *pkt, size_t n,
                     const struct qc_ops *ops, void *user) {
    struct qc q = { .conn = conn, .ops = *ops, .user = user, .local_len = path->local.addrlen };
    struct sockaddr_storage remote = {0};
    memcpy(&q.local, path->local.addr, path->local.addrlen);
    memcpy(&remote, path->remote.addr, path->remote.addrlen);
    return rx_dgram(&q, pkt, n, &remote, path->remote.addrlen);
}
#endif

/* Принять, что есть в сокете, одним системным вызовом (recvmmsg). С UDP_GRO каждое сообщение — до 64 КиБ:
 * ядро склеило подряд пришедшие датаграммы одного потока в одну, размер сегмента — в дополнительных
 * данных (gro_seg). Без него — по QC_RX_BATCH датаграмм в слоты по QC_RX_SLOT байт. Возврат — число сообщений
 * (в q->rx->mm[i].msg_len длина, в from[i] отправитель), 0 — сокет пуст, -1 — порт закрыт (ICMP),
 * -2 — иная ошибка. */
static int rx_batch(const struct qc *q) { return q->gro_on ? q->gro_batch : QC_RX_BATCH; }
static uint8_t *rx_slot(const struct qc *q, int i) {
    return q->rxbuf + (size_t)i * (q->gro_on ? 65536 : QC_RX_SLOT);
}

static int rx_recv(struct qc *q, int fd) {
    struct qc_rx *r = q->rx;
    int cnt = rx_batch(q);
    for (int i = 0; i < cnt; i++) {
        r->iov[i].iov_base = rx_slot(q, i);
        r->iov[i].iov_len = q->gro_on ? 65536 : QC_RX_SLOT;
        memset(&r->mm[i], 0, sizeof r->mm[i]);
        r->mm[i].msg_hdr.msg_name = &r->from[i];
        r->mm[i].msg_hdr.msg_namelen = sizeof r->from[i];
        r->mm[i].msg_hdr.msg_iov = &r->iov[i];
        r->mm[i].msg_hdr.msg_iovlen = 1;
        r->mm[i].msg_hdr.msg_control = r->ctl[i].b;
        r->mm[i].msg_hdr.msg_controllen = sizeof r->ctl[i].b;
    }
    for (;;) {
        q->rx_calls++;
        int got = recvmmsg(fd, r->mm, (unsigned)cnt, MSG_DONTWAIT, NULL);
        if (got >= 0) return got;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return errno == ECONNREFUSED ? -1 : -2;
    }
}

static int read_socket(struct qc *q, int fd, int budget) {
    /* После исчерпания лимита дочитываем только уже принятую пачку. Пустые и обрезанные
     * тоже считаем, иначе непрерывный приём задержит таймеры и соседние сокеты. */
    while (budget > 0) {
        int cnt = rx_recv(q, fd);
        if (cnt == 0) break;
        if (cnt == -1) { /* ICMP «порт закрыт»: сервера нет */
            /* Причина — первой: fail_close закрыл бы соединение своим текстом («ERR_CLOSING»), и
             * человек читал бы про состояние ngtcp2 вместо «порт закрыт». CONNECTION_CLOSE
             * слать некому — порт ответил ICMP. */
            closed(q, QC_CLOSE_ERROR, "connection refused");
            return QC_ECLOSED;
        }
        if (cnt < 0) break;
        for (int m = 0; m < cnt; m++) {
            struct msghdr *mh = &q->rx->mm[m].msg_hdr;
            size_t seg=rx_control(q,fd,mh);
            if ((mh->msg_flags & MSG_TRUNC) || !q->rx->mm[m].msg_len) {
                budget--;
                continue;
            }
            uint8_t *base = rx_slot(q, m);
            size_t total = q->rx->mm[m].msg_len;
            size_t n;
            for (size_t off = 0; (n = qc_io_gro_next(total, seg, off)) != 0; off += n) {
                budget--;
                int rv = rx_dgram(q, base + off, n, &q->rx->from[m], mh->msg_namelen);
                if (rv != 0) return rv;
            }
        }
        /* recvmmsg вернул меньше, чем просили, — сокет опустел: лишний вызов с EAGAIN не нужен. */
        if (cnt < rx_batch(q)) break;
    }
    return 0;
}

int qc_on_readable(struct qc *q) {
    if (q->closed) return QC_ECLOSED;
    if (q->hop_rebind) {
        /* Внешний цикл видит один дескриптор, даже если на старый порт
         * ещё прилетают ответы. Буфер у сокетов общий, читаем по очереди. */
        struct epoll_event events[2];
        int n = epoll_wait(q->epfd, events, 2, 0);
        if (n < 0 && errno != EINTR) {
            closed(q, QC_CLOSE_ERROR, "ошибка ожидания сокетов QUIC");
            return QC_ECLOSED;
        }
        for (int i = 0; i < n; i++)
            if (read_socket(q, events[i].data.fd, 256 / n)) return QC_ECLOSED;
    } else if (read_socket(q, q->fd, 256)) return QC_ECLOSED;
    int rv = flush(q);
    if (rv != 0 && rv != QC_ECLOSED) { fail_close(q, rv); return QC_ECLOSED; }
    return q->closed ? QC_ECLOSED : 0;
}

int qc_run(struct qc *q, int timeout_ms) {
    if (q->closed) return QC_ECLOSED;
    if (q->epfd < 0) {
        q->epfd = epoll_create1(EPOLL_CLOEXEC);
        if (q->epfd < 0) return QC_ESOCK;
        struct epoll_event ev = { .events = EPOLLIN, .data.fd = q->fd };
        if (epoll_ctl(q->epfd, EPOLL_CTL_ADD, q->fd, &ev) != 0) {
            close(q->epfd);
            q->epfd = -1;
            return QC_ESOCK;
        }
    }
    int t = qc_timeout_ms(q);
    if (t >= 0 && (timeout_ms < 0 || t < timeout_ms)) timeout_ms = t;
    struct epoll_event ev;
    int r = epoll_wait(q->epfd, &ev, 1, timeout_ms);
    if (r < 0 && errno != EINTR) return QC_ESOCK;
    if (r > 0) {
        int rc = qc_on_readable(q);
        if (rc || qc_timeout_ms(q) != 0) return rc;
    }
    /* Срок мог наступить и без пакета; вызов безвреден, если наступил не он: handle_expiry
     * проверяет время сам. */
    return qc_on_timer(q);
}

/* ---- открытие -------------------------------------------------------------------------------- */

struct qc_tls *qc_tls_new(int insecure, const uint8_t *ca_pem, size_t ca_pem_n, const char *ca_file) {
    struct qc_tls *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->ctx = qcssl_ctx_client(insecure, ca_pem, ca_pem_n, ca_file);
    if (!t->ctx) { free(t); return NULL; }
    pthread_mutex_init(&t->mu, NULL);
    return t;
}

void qc_tls_early(struct qc_tls *t) {
    if (!t || t->early) return;
    qcssl_ctx_sessions(t->ctx);
    t->early = 1;
}

void qc_tls_free(struct qc_tls *t) {
    if (!t) return;
    qcssl_ctx_free(t->ctx);
    for (unsigned i = 0; i < QC_SESS_MAX; i++) sess_clear(&t->sess[i]);
    pthread_mutex_destroy(&t->mu);
    free(t);
}

static void settings_fill(ngtcp2_settings *st, ngtcp2_transport_params *tp, uint64_t brutal_bps,
                          size_t datagram_max, unsigned idle_ms, unsigned hs_ms, uint64_t max_data,
                          uint64_t max_stream_data, uint64_t max_streams) {
    ngtcp2_settings_default(st);       /* без суффикса версии: поле Brutal есть только у последней */
    ngtcp2_transport_params_default(tp);
    st->initial_ts = now_ns();
    st->handshake_timeout = (hs_ms ? hs_ms : 10000) * NGTCP2_MILLISECONDS;
    if (brutal_bps) {
        st->cc_algo = NGTCP2_CC_ALGO_BRUTAL;
        /* Потолок — чтобы bps * RTT не переполнял 64 бита (ngtcp2_brutal.c): 2^31 байт/с — 17 Гбит/с. */
        st->cc_brutal_bps = brutal_bps > 0x7fffffffULL ? 0x7fffffffULL : brutal_bps;
    } else {
        st->cc_algo = NGTCP2_CC_ALGO_CUBIC;
    }
    tp->initial_max_data = max_data ? max_data : 8u << 20;
    tp->initial_max_stream_data_bidi_local = max_stream_data ? max_stream_data : 2u << 20;
    tp->initial_max_stream_data_bidi_remote = tp->initial_max_stream_data_bidi_local;
    tp->initial_max_stream_data_uni = tp->initial_max_stream_data_bidi_local;
    tp->initial_max_streams_bidi = max_streams ? max_streams : 16;
    tp->initial_max_streams_uni = 3;
    tp->max_idle_timeout = (idle_ms ? idle_ms : 30000) * NGTCP2_MILLISECONDS;
    tp->max_datagram_frame_size = datagram_max;
}

static int addr_parse(const char *host, uint16_t port, struct sockaddr_storage *ss, socklen_t *len) {
    memset(ss, 0, sizeof *ss);
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
    if (inet_pton(AF_INET, host, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons(port);
        *len = sizeof *a4;
        return 0;
    }
    if (inet_pton(AF_INET6, host, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons(port);
        *len = sizeof *a6;
        return 0;
    }
    return -1;
}

static void sock_buffers(int fd) {
    /* Буферы побольше: пачка Brutal и приём на скорости в десятки мегабит. Потолок задаёт ядро
     * (rmem_max/wmem_max); отказ безвреден. */
#ifdef SO_RXQ_OVFL
    int one=1;
    (void)setsockopt(fd,SOL_SOCKET,SO_RXQ_OVFL,&one,sizeof one);
#endif
    int sz = 4 << 20;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
}

/* Без UDP_GRO хватает 64 КиБ на всю пачку. С GRO можно пережить
 * отказ в выделении 1 МиБ, принимая по одной склейке за вызов. */
static int sock_tune(struct qc *q) {
    int fd = q->fd;
    sock_buffers(fd);
    int one = 1;
    q->gro_on = setsockopt(fd, SOL_UDP, UDP_GRO, &one, sizeof one) == 0;
    if (q->gro_on && (q->rxbuf = malloc(QC_RXBUF_GRO))) {
        q->gro_batch = QC_RX_GRO_BATCH;
    } else {
        q->rxbuf = malloc(QC_RXBUF);
        q->gro_batch = 1;   /* достаточно и для позднего включения через qc_io_force */
    }
    return q->rxbuf ? 0 : -1;
}

static struct qc *qc_alloc(const struct qc_ops *ops, void *user) {
    struct qc *q = calloc(1, sizeof *q);
    if (!q) return NULL;
    q->fd = q->epfd = q->prev_fd = -1;
    q->ops = *ops;
    q->user = user;
    q->txbuf = malloc(QC_TXBUF);
    q->rx = calloc(1, sizeof *q->rx);
    q->gso_ok = 1;
    if (!q->txbuf || !q->rx) {
        free(q->txbuf); free(q->rx); free(q);
        return NULL;
    }
    fill_random(q->secret, sizeof q->secret);
    q->ref.get_conn = get_conn_cb;
    q->ref.user_data = q;
    return q;
}

static qc_socket_prepare_fn g_sock_prepare;
static void *g_sock_prepare_ctx;

void qc_set_socket_prepare(qc_socket_prepare_fn fn, void *ctx) {
    g_sock_prepare = fn;
    g_sock_prepare_ctx = ctx;
}

/* Подготовка хостом и метка via обязательны для каждого нового сокета. */
static int client_socket(struct qc *q) {
    int fd = socket(q->remote.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if ((q->prepare ? q->prepare(q->prepare_ctx,fd) : (g_sock_prepare && g_sock_prepare(g_sock_prepare_ctx,fd))) ||
        (steer_sock_mark(fd, q->sock_mark) != 0 && q->mark_required)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int hop_bind(struct qc *q, int fd) {
    struct sockaddr_storage any = { .ss_family = q->remote.ss_family };
    if (bind(fd, (struct sockaddr *)&any, q->remote_len) != 0) return -1;
    if (!q->hop_rebind) return 0;
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
    return epoll_ctl(q->epfd, EPOLL_CTL_ADD, fd, &ev);
}

static void hop_rebind(struct qc *q, uint64_t now) {
    /* Пока новый сокет не готов, оба старых остаются в работе. При отказе
     * пропускаем один прыжок, не повторяем попытку на каждом пакете. */
    hop_schedule(q, now);
    int fd = client_socket(q);
    if (fd < 0) return;
    sock_buffers(fd);
    int one = 1;
    if ((q->gro_on && setsockopt(fd, SOL_UDP, UDP_GRO, &one, sizeof one)) || hop_bind(q, fd)) {
        close(fd);
        return;
    }
    if (q->prev_fd >= 0) close(q->prev_fd);
    q->prev_overflow=q->overflow;
    q->overflow=0;
    q->prev_fd = q->fd;
    q->fd = fd;
    q->hop_port = hop_pick(q);
    /* Путь ngtcp2 не меняется: rx_dgram подставляет ту же пару адресов. */
}

int qc_open(const struct qc_cfg *cfg, const struct qc_ops *ops, void *user, struct qc **out) {
    return qc_open_prepared(cfg,ops,user,out,NULL,NULL);
}

int qc_open_prepared(const struct qc_cfg *cfg, const struct qc_ops *ops, void *user, struct qc **out,
                     qc_socket_prepare_fn prepare, void *ctx) {
    if (!cfg || !ops || !out || !cfg->host || !cfg->port || !cfg->alpn) return QC_EINVAL;
    *out = NULL;
    struct qc *q = qc_alloc(ops, user);
    if (!q) return QC_ENOMEM;
    int rc = QC_ESOCK;

    if (addr_parse(cfg->host, cfg->port, &q->remote, &q->remote_len) != 0) { rc = QC_EINVAL; goto fail; }
    /* via (метка обязательна) — только IPv4: у выходов-целей без IPv6 нет правила `ip rule fwmark` для
     * IPv6, и сокет ушёл бы мимо цели напрямую (то же правило у tr_dial, trdial.c, и awg_via_check). */
    if (cfg->mark_required && cfg->sock_mark && q->remote.ss_family == AF_INET6) {
        static int told;
        if (!__atomic_exchange_n(&told, 1, __ATOMIC_RELAXED)) {
            fprintf(stderr, "steer[warn] via: адрес узла по IPv6 — через выход-цель туннель идёт только по IPv4, "
                            "соединение не открываю: нужен адрес IPv4 или имя с записью A\n");
        }
        rc = QC_EINVAL;
        goto fail;
    }
    q->sock_mark = cfg->sock_mark;
    q->mark_required = cfg->mark_required;
    q->prepare=prepare;
    q->prepare_ctx=ctx;
    q->fd = client_socket(q);
    if (q->fd < 0) goto fail;
    if (sock_tune(q)) { rc = QC_ENOMEM; goto fail; }
    if (cfg->filter) q->filter = *cfg->filter;
    if (q->filter.tx && !(q->obuf = malloc(QC_OBUF))) { rc = QC_ENOMEM; goto fail; }
    if (q->filter.rx && !(q->fbuf = malloc(QC_FILTER_RX_MAX))) { rc = QC_ENOMEM; goto fail; }
    q->flow_manual = cfg->flow_manual;
    if (cfg->pin_sha256) { memcpy(q->pin, cfg->pin_sha256, 32); q->pin_on = 1; }
    if (cfg->hop_n) {
        if (cfg->hop_n > QC_HOP_RANGES ||
            (cfg->hop_max_ms && (!cfg->hop_ms || cfg->hop_max_ms < cfg->hop_ms))) {
            rc = QC_EINVAL;
            goto fail;
        }
        for (unsigned i = 0; i < cfg->hop_n; i++) {
            if (cfg->hop[2 * i] > cfg->hop[2 * i + 1] || !cfg->hop[2 * i]) { rc = QC_EINVAL; goto fail; }
            q->hop[2 * i] = cfg->hop[2 * i];
            q->hop[2 * i + 1] = cfg->hop[2 * i + 1];
        }
        q->hop_n = cfg->hop_n;
        q->hop_ms = cfg->hop_ms;
        q->hop_max_ms = cfg->hop_max_ms;
        q->hop_rebind = cfg->hop_rebind && cfg->hop_ms;
        if (q->hop_rebind && (q->epfd = epoll_create1(EPOLL_CLOEXEC)) < 0) goto fail;
        q->hop_port = hop_pick(q);
        hop_schedule(q, now_ns());
        /* Без connect(): адрес назначения меняется с каждым прыжком. Локальный адрес для пути
         * ngtcp2 берём из связанного сокета — bind на любой порт, семейство по серверу. Платим
         * ICMP-ошибками connect() (мёртвый порт виден только по истечению рукопожатия) — у
         * прыжков «мёртвый порт» и так обычное дело, не всякий порт диапазона открыт. */
        if (hop_bind(q, q->fd) != 0) goto fail;
    } else {
        /* connect() выбирает локальный адрес и включает ICMP-ошибки (ECONNREFUSED), которых у
         * несвязанного сокета нет: без них мёртвый порт виден только по истечению рукопожатия. */
        if (connect(q->fd, (struct sockaddr *)&q->remote, q->remote_len) != 0) goto fail;
        q->connected = 1;
    }
    q->local_len = sizeof q->local;
    if (getsockname(q->fd, (struct sockaddr *)&q->local, &q->local_len) != 0) goto fail;

    if (cfg->tls) {
        q->ctx = cfg->tls->ctx;
    } else {
        q->ctx = qcssl_ctx_client(cfg->insecure || cfg->pin_sha256, cfg->ca_pem, cfg->ca_pem_n, cfg->ca_file);
        if (!q->ctx) { rc = QC_ETLS; goto fail; }
        q->own_ctx = 1;
        if (cfg->client_cert &&
            qcssl_ctx_client_cert(q->ctx, cfg->client_cert, cfg->client_cert_n, cfg->client_key, cfg->client_key_n) != 0) {
            rc = QC_ETLS;
            goto fail;
        }
    }
    q->ssl = qcssl_new(q->ctx, &q->ref, cfg->sni, cfg->alpn, 0, !(cfg->insecure || cfg->pin_sha256));
    if (!q->ssl) { rc = QC_ETLS; goto fail; }

    ngtcp2_settings st;
    ngtcp2_transport_params tp;
    settings_fill(&st, &tp, cfg->brutal_bps, cfg->datagram_max, cfg->idle_ms, cfg->handshake_ms,
                  cfg->max_data, cfg->max_stream_data, cfg->max_streams);
    if (tp.initial_max_data > NGTCP2_MAX_VARINT || tp.initial_max_stream_data_bidi_local > NGTCP2_MAX_VARINT ||
        cfg->max_window > NGTCP2_MAX_VARINT || cfg->max_stream_window > NGTCP2_MAX_VARINT ||
        (cfg->max_window && cfg->max_window < tp.initial_max_data) ||
        (cfg->max_stream_window && cfg->max_stream_window < tp.initial_max_stream_data_bidi_local)) {
        rc = QC_EINVAL;
        goto fail;
    }
    st.max_window = cfg->max_window;
    st.max_stream_window = cfg->max_stream_window;
    st.no_pmtud = !!cfg->no_pmtud;
    if (cfg->no_gso) q->gso_ok = 0;
    if (!cfg->brutal_bps) {
        if (cfg->reno) st.cc_algo = NGTCP2_CC_ALGO_RENO;
        else if (cfg->bbr) st.cc_algo = NGTCP2_CC_ALGO_BBR;
    }
    q->datagram_max = cfg->datagram_max;
    q->send_buf = cfg->send_buf ? cfg->send_buf : (1u << 20);
    q->brutal = cfg->brutal_bps != 0;

    ngtcp2_cid dcid, scid;
    dcid.datalen = 18;
    fill_random(dcid.data, dcid.datalen);
    scid.datalen = QC_CID_LEN;
    fill_random(scid.data, scid.datalen);
    ngtcp2_path path = {
        .local = { .addr = (ngtcp2_sockaddr *)&q->local, .addrlen = q->local_len },
        .remote = { .addr = (ngtcp2_sockaddr *)&q->remote, .addrlen = q->remote_len },
    };
    if (ngtcp2_conn_client_new(&q->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &g_client_cbs,
                               &st, &tp, NULL, q) != 0) { rc = QC_EQUIC; goto fail; }
    ngtcp2_conn_set_tls_native_handle(q->conn, q->ssl);
    /* PING по молчанию: соединение без обмена умирает по idle_ms, а поток hysteria2 живёт часами
     * без байта (ssh, долгий запрос). Эталон шлёт keepalive раз в 10 с. */
    if (cfg->keepalive_ms)
        ngtcp2_conn_set_keep_alive_timeout(q->conn, (uint64_t)cfg->keepalive_ms * NGTCP2_MILLISECONDS);
    q->keepalive_ms = cfg->keepalive_ms;
    q->idle_local_ms = cfg->idle_ms ? cfg->idle_ms : 30000;

    /* 0-RTT: билет прошлой сессии этого сервера (sni и порт), если он разрешает early data, ставится
     * в TLS ДО первого пакета, а параметры транспорта той сессии — в ngtcp2 (без них он не знает
     * лимитов потоков и не даст открыть поток до рукопожатия). Билет без early data всё равно
     * ставится: рукопожатие по PSK короче и не тащит сертификат. Отказ на любом шаге — обычное
     * рукопожатие: 0-RTT ускорение, а не условие. */
    if (cfg->early_data && cfg->tls && cfg->tls->early) {
        q->shared = cfg->tls;
        q->want_sess = 1;
        snprintf(q->skey, sizeof q->skey, "%s:%u", cfg->sni && cfg->sni[0] ? cfg->sni : cfg->host,
                 (unsigned)cfg->port);
        uint8_t *der = NULL, *tpb = NULL;
        size_t der_n = 0, tp_n = 0;
        if (sess_get(cfg->tls, q->skey, &der, &der_n, &tpb, &tp_n)) {
            int er = qcssl_set_session(q->ssl, der, der_n);
            if (er == 1 && ngtcp2_conn_decode_and_set_0rtt_transport_params(q->conn, tpb, tp_n) == 0) {
                q->early_tried = q->early_ok = 1;
            } else if (er < 0) {
                sess_drop(cfg->tls, q->skey);          /* запись негодна — не мешать следующему соединению */
            }
            free(der);
            free(tpb);
        }
    }

    /* Первый пакет рукопожатия. Отказ отправки здесь — отказ открытия, а не «закрыто потом»:
     * потребитель ещё не получил объект, on_closed ему не нужен. */
    int rv = flush(q);
    if (rv != 0) { rc = QC_EQUIC; goto fail; }
    *out = q;
    return 0;
fail:
    qc_free(q);
    return rc;
}

/* ---- потоки, датаграммы, закрытие ------------------------------------------------------------- */

int qc_handshake_done(const struct qc *q) { return q && q->hs_done; }
int qc_early_ready(const struct qc *q) { return q && q->early_ok && !q->hs_done && !q->closed; }
int qc_fd(const struct qc *q) { return q->hop_rebind ? q->epfd : q->fd; }

static int stream_open(struct qc *q, int64_t *sid, int uni) {
    if (!q || q->closed) return QC_ECLOSED;
    if (!q->hs_done && (uni || !q->early_ok)) return QC_EAGAIN;
    /* Номер и квоту у пира можно занять только после выделения своей записи. */
    struct qc_stream *s = calloc(1, sizeof *s);
    if (!s) return QC_ENOMEM;
    int rv = uni ? ngtcp2_conn_open_uni_stream(q->conn, sid, NULL)
                 : ngtcp2_conn_open_bidi_stream(q->conn, sid, NULL);
    if (rv != 0) {
        free(s);
        return rv == NGTCP2_ERR_STREAM_ID_BLOCKED ? QC_EAGAIN : QC_EQUIC;
    }
    stream_link(q, s, *sid);
    return 0;
}

int qc_stream_open(struct qc *q, int64_t *sid) { return stream_open(q, sid, 0); }
int qc_stream_open_uni(struct qc *q, int64_t *sid) { return stream_open(q, sid, 1); }

ssize_t qc_stream_send(struct qc *q, int64_t sid, const uint8_t *d, size_t n, int fin) {
    if (!q || q->closed) return QC_ECLOSED;
    if (sid < 0 || (n && !d)) return QC_EINVAL;
    struct qc_stream *s = stream_find(q, sid);
    /* Locally initiated streams must have been opened through qc_stream_open*.
     * Recreating a retired stream would feed STREAM_NOT_FOUND into flush and
     * turn a stale application handle into a connection-wide failure. Peer
     * streams are registered by recv_stream_data_cb before the callback. */
    if (!s) return QC_ENOSTREAM;
    if (s->write_failed) return QC_ENOSTREAM;
    if ((sid & 2) && (sid & 1) != (q->server ? 1 : 0)) return QC_ENOSTREAM;
    if (s->fin_req) return QC_EINVAL;       /* передача уже закрыта */
    size_t used = (size_t)(s->total - s->acked);
    size_t room = used < q->send_buf ? q->send_buf - used : 0;
    size_t take = n < room ? n : room;
    if (take) {
        take = stream_append(s, d, take);
        if (!take) return QC_ENOMEM;
    }
    if (fin && take == n) s->fin_req = 1;
    int rv = flush(q);
    if (rv != 0 && rv != QC_ECLOSED) fail_close(q, rv);
    if (q->closed) return QC_ECLOSED;
    if (s->write_failed) return QC_ENOSTREAM;
    return (ssize_t)take;
}

size_t qc_stream_room(const struct qc *q, int64_t sid) {
    if (!q || q->closed || sid < 0 || ((sid & 2) && (sid & 1) != q->server)) return 0;
    for (const struct qc_stream *s = q->streams; s; s = s->next)
        if (s->id == sid) {
            if (s->write_failed || s->fin_req) return 0;
            size_t used = (size_t)(s->total - s->acked);
            return used < q->send_buf ? q->send_buf - used : 0;
        }
    return 0;
}

size_t qc_stream_unsent(const struct qc *q,int64_t sid) {
    for (const struct qc_stream *s=q->streams;s;s=s->next)
        if (s->id==sid) return (size_t)(s->total-s->sent);
    return 0;
}

size_t qc_stream_buffered(const struct qc *q, int64_t sid) {
    for (const struct qc_stream *s = q->streams; s; s = s->next)
        if (s->id == sid) return (size_t)(s->total - s->acked);
    return 0;
}

int qc_stream_reset(struct qc *q, int64_t sid, uint64_t app_err) {
    if (!q || q->closed) return QC_ECLOSED;
    int rv = ngtcp2_conn_shutdown_stream(q->conn, 0, sid, app_err);
    if (rv != 0) return QC_ENOSTREAM;
    rv = flush(q);
    if (rv != 0 && rv != QC_ECLOSED) fail_close(q, rv);
    return 0;
}
#ifdef QC_WITH_ENDPOINT
int qc_stream_stop_receive(struct qc *q,int64_t sid,uint64_t app_err) {
    int result;
    if(!q||q->closed||!q->conn) return QC_ECLOSED;
    result=ngtcp2_conn_shutdown_stream_read(q->conn,0,sid,app_err);
    if(result) return QC_ENOSTREAM;
    result=flush(q);
    if(result&&result!=QC_ECLOSED) fail_close(q,result);
    return 0;
}
#endif

size_t qc_datagram_max(const struct qc *q) {
    if (!q || !q->conn || q->closed || !q->datagram_max || !q->hs_done) return 0;
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params2(q->conn);
    if (!rp || rp->max_datagram_frame_size == 0) return 0;
    /* Пакет: короткий заголовок (1 + cid + номер до 4) + тег 16 + кадр (тип 1 + длина до 2). */
    /* Размер пути, а не потолок настроек: пакет больше пути ngtcp2 не собирает (до разведки PMTU —
     * 1200), и датаграмма по потолку застревала бы в очереди навсегда (I-480). */
    size_t udp = ngtcp2_conn_get_path_max_tx_udp_payload_size2(q->conn);
#ifdef QC_WITH_ENDPOINT
    if (q->tx_path_cap && udp > q->tx_path_cap) udp = q->tx_path_cap;
#endif
    /* The destination CID belongs to the peer and need not have our local
     * QC_CID_LEN. Reserve the protocol maximum (20), including after CID
     * rotation. This conservative cap needs no dependency ABI extension. */
    size_t over = 1 + NGTCP2_MAX_CIDLEN + 4 + 16 + 3;
    size_t cap = udp > over ? udp - over : 0;
    uint64_t peer = rp->max_datagram_frame_size > 3 ? rp->max_datagram_frame_size - 3 : 0;
    return cap < peer ? cap : (size_t)peer;
}

int qc_datagram_send(struct qc *q, const uint8_t *d, size_t n) {
    if (!q || q->closed) return QC_ECLOSED;
    if (!q->hs_done) return QC_EAGAIN;
    if (n && !d) return QC_EINVAL;
    size_t max = qc_datagram_max(q);
    if (!max || n > max) return QC_ETOOBIG;
    if (q->dg_n >= QC_DG_QUEUE) return QC_EAGAIN;
    uint8_t *c = malloc(n ? n : 1);
    if (!c) return QC_ENOMEM;
    if (n) memcpy(c, d, n);
    struct qc_dg *g = &q->dgq[(q->dg_head + q->dg_n) % QC_DG_QUEUE];
    g->d = c;
    g->n = n;
    q->dg_n++;
    int rv = flush(q);
    if (rv != 0 && rv != QC_ECLOSED) fail_close(q, rv);
    return q->closed ? QC_ECLOSED : 0;
}

/* write_aggregate_pkt останавливается после первого пакета короче
 * PMTU. Для коротких DATAGRAM собираем векторы самостоятельно, без
 * дополнения пакета до MTU. Как для STREAM, не превышаем send_quantum
 * и отмечаем время передачи один раз на всю пачку. cwnd проверяет
 * ngtcp2 при каждой записи. Непринятый хвост остаётся у вызывающего. */
int qc_datagram_sendv(struct qc *q,const struct iovec *v,size_t count) {
    if (!q || q->closed) return QC_ECLOSED;
    if (!count) return 0;
    if (!v || q->in_cb || q->filter.tx || q->filter.tx_multi) return QC_EINVAL;
    if (!q->hs_done || q->dg_n) return 0;
    size_t max=qc_datagram_max(q);
    size_t mtu=ngtcp2_conn_get_path_max_tx_udp_payload_size2(q->conn);
    size_t budget=ngtcp2_conn_get_send_quantum2(q->conn);
    if (budget>QC_TXBUF) budget=QC_TXBUF;
    struct iovec packets[QC_GSO_SEGS];
    size_t used=0,n=0;
    int accepted=0,err=0;
    ngtcp2_tstamp ts=now_ns();
    while ((size_t)accepted<count && n<QC_GSO_SEGS && budget-used>=mtu) {
        if (data_blocked(q,ts)) break;
        const struct iovec *d=v+accepted;
        if (!max || d->iov_len>max) { err=QC_ETOOBIG; break; }
        if (!d->iov_base && d->iov_len) { err=QC_EINVAL; break; }
        ngtcp2_path_storage ps;
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_pkt_info pi;
        ngtcp2_vec data={.base=d->iov_base,.len=d->iov_len};
        int took=0;
        ngtcp2_ssize nw=ngtcp2_conn_writev_datagram(q->conn,&ps.path,&pi,q->txbuf+used,
                                                    mtu,&took,0,0,&data,1,ts);
        if (nw<0) {
            if (nw==NGTCP2_ERR_INVALID_ARGUMENT || nw==NGTCP2_ERR_INVALID_STATE) {
                err=QC_ETOOBIG;
                break;
            }
            fail_close(q,(int)nw);
            return QC_ECLOSED;
        }
        if (!nw) break;
        packets[n++]=(struct iovec){q->txbuf+used,(size_t)nw};
        used+=(size_t)nw;
        if (took) {
            data_sent(q,ts,nw);
            accepted++;
        }
    }
    if (n) {
        ngtcp2_conn_update_pkt_tx_time(q->conn,ts);
        send_batch(q,packets,n);
    }
    /* Если ACK первым освободит место для накопленных данных STREAM,
     * оставляем одну DATAGRAM в штатной очереди с приоритетом перед ними. */
    if (!accepted && !err && qc_stream_unsent(q,0)) {
        int rc=qc_datagram_send(q,v->iov_base,v->iov_len);
        return rc==QC_EAGAIN ? 0 : rc ? rc : 1;
    }
    return accepted ? accepted : err;
}

static void send_pending_close(struct qc *q) {
    q->close_pending = 0;
    ngtcp2_ccerr ce;
    ngtcp2_path_storage ps;
    ngtcp2_pkt_info pi;
    ngtcp2_ccerr_default(&ce);
    ngtcp2_ccerr_set_application_error(&ce, q->close_code, NULL, 0);
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_ssize n = ngtcp2_conn_write_connection_close(q->conn, &ps.path, &pi, q->txbuf, QC_TXBUF, &ce, now_ns());
    if (n > 0) send_udp(q, q->txbuf, (size_t)n);
}

void qc_close(struct qc *q, uint64_t app_err) {
    if (!q || q->closed || !q->conn) return;
    q->close_pending = 1;
    q->close_code = app_err;
    if (!q->in_cb) send_pending_close(q);
    closed(q, QC_CLOSE_LOCAL, "closed by us");
}

void qc_free(struct qc *q) {
    if (!q) return;
#ifdef QC_WITH_ENDPOINT
    if (q->endpoint) { qc_close(q, 0); return; }
#endif
    if (q->conn) ngtcp2_conn_del(q->conn);
    qcssl_free(q->ssl);
    if (q->own_ctx) qcssl_ctx_free(q->ctx);
    while (q->streams) stream_drop(q, q->streams);
    while (q->dg_n) {
        free(q->dgq[q->dg_head].d);
        q->dg_head = (q->dg_head + 1) % QC_DG_QUEUE;
        q->dg_n--;
    }
    if (q->epfd >= 0) close(q->epfd);
    if (q->fd >= 0) close(q->fd);
    if (q->prev_fd >= 0) close(q->prev_fd);
    free(q->txbuf);
    free(q->rxbuf);
    free(q->obuf);
    free(q->fbuf);
    free(q->rx);
    free(q);
}

#ifdef QC_WITH_ENDPOINT
#define QC_EP_CONNECTIONS 64
#define QC_EP_CIDS 8
struct qc_server_tls { void *ctx;unsigned references; };
int qc_server_tls_create(const uint8_t *certificate,size_t certificate_length,const uint8_t *key,size_t key_length,struct qc_server_tls **out) {
    if(!out)return QC_EINVAL;
    *out=NULL;
    if(!certificate||!certificate_length||certificate_length>1048576||!key||!key_length||key_length>65536)return QC_EINVAL;
    struct qc_server_tls *tls=calloc(1,sizeof *tls);if(!tls)return QC_ENOMEM;
    tls->ctx=qcssl_ctx_server(certificate,certificate_length,key,key_length);
    if(!tls->ctx) { free(tls);return QC_ETLS; }
    tls->references=1;*out=tls;return 0;
}
int qc_server_tls_retain(struct qc_server_tls *tls) {
    if(!tls)return QC_EINVAL;
    unsigned old=__atomic_load_n(&tls->references,__ATOMIC_RELAXED);
    do { if(!old||old==UINT_MAX)return QC_EINVAL; }
    while(!__atomic_compare_exchange_n(&tls->references,&old,old+1,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED));
    return 0;
}
void qc_server_tls_release(struct qc_server_tls *tls) {
    if(tls&&__atomic_sub_fetch(&tls->references,1,__ATOMIC_ACQ_REL)==0) { qcssl_ctx_free(tls->ctx);free(tls); }
}
struct endpoint_child {
    struct qc *q;
    ngtcp2_cid cid[QC_EP_CIDS];
    unsigned cid_used[QC_EP_CIDS];
};
struct qc_endpoint {
    int fd, processing;
    int flow_manual;
    unsigned maximum;
    void *ctx, *user;
    struct qc_server_tls *tls;
    struct qc_endpoint_ops ops;
    struct qc_srv_cfg cfg;
    char alpn[32];
    struct sockaddr_storage local;
    socklen_t local_length;
    struct endpoint_child children[QC_EP_CONNECTIONS];
    uint8_t packet[65536];
};
static struct endpoint_child *endpoint_child_of(struct qc *q) {
    struct qc_endpoint *ep=q->endpoint;
    if(ep) for(unsigned i=0;i<ep->maximum;i++) if(ep->children[i].q==q) return &ep->children[i];
    return NULL;
}
static int endpoint_cid_add(struct qc *q,const ngtcp2_cid *cid) {
    struct endpoint_child *child=endpoint_child_of(q);
    if(!child||!cid->datalen||cid->datalen>NGTCP2_MAX_CIDLEN) return -1;
    for(unsigned i=0;i<q->endpoint->maximum;i++) {
        struct endpoint_child *other=&q->endpoint->children[i];
        if(!other->q||other==child) continue;
        for(unsigned j=0;j<QC_EP_CIDS;j++) if(other->cid_used[j]&&other->cid[j].datalen==cid->datalen&&
            !memcmp(other->cid[j].data,cid->data,cid->datalen)) return -1;
    }
    for(unsigned i=0;i<QC_EP_CIDS;i++) if(child->cid_used[i]&&
        child->cid[i].datalen==cid->datalen&&!memcmp(child->cid[i].data,cid->data,cid->datalen)) return 0;
    for(unsigned i=0;i<QC_EP_CIDS;i++) if(!child->cid_used[i]) {
        child->cid[i]=*cid; child->cid_used[i]=1; return 0;
    }
    return -1;
}
static void endpoint_cid_remove(struct qc *q,const ngtcp2_cid *cid) {
    struct endpoint_child *child=endpoint_child_of(q);
    if(!child) return;
    /* Slot0 is original destination CID, retained through all Initial retries.
     * ngtcp2 retirement names server-issued CIDs only; never retire slot0. */
    for(unsigned i=1;i<QC_EP_CIDS;i++) if(child->cid_used[i]&&
        child->cid[i].datalen==cid->datalen&&!memcmp(child->cid[i].data,cid->data,cid->datalen)) child->cid_used[i]=0;
}
static int endpoint_peer(const struct qc *q,const struct sockaddr_storage *from,socklen_t length) {
    return length==q->remote_len&&!memcmp(from,&q->remote,length);
}
static void endpoint_destroy_child(struct endpoint_child *child) {
    struct qc *q=child->q;
    if(!q) return;
    q->endpoint=NULL; q->fd=-1; qc_free(q); memset(child,0,sizeof *child);
}
static void endpoint_reap(struct qc_endpoint *ep) {
    for(unsigned i=0;i<ep->maximum;i++) if(ep->children[i].q&&ep->children[i].q->closed)
        endpoint_destroy_child(&ep->children[i]);
}
static struct qc *endpoint_find(struct qc_endpoint *ep,const ngtcp2_version_cid *cid,
                                const struct sockaddr_storage *from,socklen_t length) {
    for(unsigned i=0;i<ep->maximum;i++) {
        struct endpoint_child *child=&ep->children[i];
        if(!child->q||child->q->closed||!endpoint_peer(child->q,from,length)) continue;
        for(unsigned j=0;j<QC_EP_CIDS;j++) if(child->cid_used[j]&&child->cid[j].datalen==cid->dcidlen&&
            !memcmp(child->cid[j].data,cid->dcid,cid->dcidlen)) return child->q;
    }
    return NULL;
}
static struct qc *endpoint_admit(struct qc_endpoint *ep,uint8_t *packet,size_t length,
                                 const struct sockaddr_storage *from,socklen_t from_length) {
    ngtcp2_pkt_hd hd;
    struct endpoint_child *slot=NULL; struct qc *q; struct qc_ops ops={0}; void *user=NULL;
    if(length<1200||ngtcp2_accept(&hd,packet,length)!=0||hd.type!=NGTCP2_PKT_INITIAL) return NULL;
    for(unsigned i=0;i<ep->maximum;i++) if(!ep->children[i].q) { slot=&ep->children[i]; break; }
    if(!slot) return NULL; /* No response/allocation when at configured ceiling. */
    q=qc_alloc(&ops,NULL); if(!q) return NULL;
    /* Children do not read a socket; discard standalone per-socket RX workspace. */
    free(q->rxbuf); q->rxbuf=NULL; free(q->rx); q->rx=NULL;
    q->endpoint=ep; q->fd=ep->fd; q->server=1; q->ctx=ep->ctx;
    q->local=ep->local; q->local_len=ep->local_length;
    q->brutal_bps=ep->cfg.brutal_bps; q->brutal=q->brutal_bps!=0;
    q->datagram_max=ep->cfg.datagram_max; q->idle_ms=ep->cfg.idle_ms;q->flow_manual=ep->flow_manual;
    q->max_data=ep->cfg.max_data; q->max_stream_data=ep->cfg.max_stream_data;
    q->max_streams=ep->cfg.max_streams; q->send_buf=ep->cfg.send_buf?ep->cfg.send_buf:1u<<20;
    snprintf(q->alpn,sizeof q->alpn,"%s",ep->cfg.alpn);
    slot->q=q;
    if(srv_accept(q,from,from_length,packet,length)!=0||
       ep->ops.on_connection(ep->user,q,&ops,&user)!=0) {
        endpoint_destroy_child(slot); return NULL;
    }
    q->ops=ops; q->user=user;
    return q;
}
int qc_endpoint_open(const struct qc_endpoint_cfg *cfg,const struct qc_endpoint_ops *ops,
                      void *user,struct qc_endpoint **out) {
    struct qc_endpoint *ep; int result=QC_ESOCK;
    if(!out) return QC_EINVAL;
    *out=NULL;
    if(!cfg||!ops||!ops->on_connection||!cfg->max_connections||cfg->max_connections>QC_EP_CONNECTIONS||
       !cfg->server.bind_host||!cfg->server.alpn||!cfg->server.alpn[0]||strlen(cfg->server.alpn)>=32||
       (!cfg->prepared_tls&&(!cfg->server.cert_der||!cfg->server.cert_n||!cfg->server.key_der||!cfg->server.key_n))||
       cfg->server.send_buf>16u*1024*1024||cfg->server.max_data>64u*1024*1024||
       cfg->server.max_stream_data>8u*1024*1024||cfg->server.max_streams>256||
       cfg->server.datagram_max>65535) return QC_EINVAL;
    ep=calloc(1,sizeof *ep); if(!ep) return QC_ENOMEM;
    ep->fd=-1; ep->maximum=cfg->max_connections; ep->ops=*ops; ep->user=user;ep->flow_manual=cfg->flow_manual!=0;
    ep->cfg=cfg->server; snprintf(ep->alpn,sizeof ep->alpn,"%s",cfg->server.alpn); ep->cfg.alpn=ep->alpn;
    if(addr_parse(cfg->server.bind_host,cfg->server.port,&ep->local,&ep->local_length)) { result=QC_EINVAL; goto fail; }
    if(cfg->prepared_tls) {
        result=qc_server_tls_retain(cfg->prepared_tls);if(result)goto fail;
        ep->tls=cfg->prepared_tls;
    } else {
        result=qc_server_tls_create(cfg->server.cert_der,cfg->server.cert_n,cfg->server.key_der,cfg->server.key_n,&ep->tls);
        if(result)goto fail;
    }
    ep->ctx=ep->tls->ctx;
    result=QC_ESOCK;
    ep->cfg.cert_der=NULL; ep->cfg.key_der=NULL; ep->cfg.cert_n=ep->cfg.key_n=0;
    ep->fd=socket(ep->local.ss_family,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(ep->fd<0)goto fail;
    /* ngtcp2 discovers the QUIC datagram size with probes. A fragmented
     * probe can be ACKed even though a GSO segment of that size cannot fit. */
    if(ep->local.ss_family==AF_INET) {
        int mode=IP_PMTUDISC_DO;
        if(setsockopt(ep->fd,IPPROTO_IP,IP_MTU_DISCOVER,&mode,sizeof mode))goto fail;
    } else {
        int mode=IPV6_PMTUDISC_DO,only=1;
        if(setsockopt(ep->fd,IPPROTO_IPV6,IPV6_MTU_DISCOVER,&mode,sizeof mode))goto fail;
        if(setsockopt(ep->fd,IPPROTO_IPV6,IPV6_V6ONLY,&only,sizeof only))goto fail;
    }
    if(bind(ep->fd,(struct sockaddr *)&ep->local,ep->local_length)) goto fail;
    ep->local_length=sizeof ep->local;
    if(getsockname(ep->fd,(struct sockaddr *)&ep->local,&ep->local_length)) goto fail;
    /* Deliberately no UDP_GRO: endpoint packet dispatch operates on datagrams.
     * Child send_batch still uses the existing GSO/fallback implementation. */
    { int size=1<<20; (void)setsockopt(ep->fd,SOL_SOCKET,SO_RCVBUF,&size,sizeof size);
      (void)setsockopt(ep->fd,SOL_SOCKET,SO_SNDBUF,&size,sizeof size); }
    *out=ep; return 0;
fail:
    qc_endpoint_free(ep); return result;
}
int qc_endpoint_fd(const struct qc_endpoint *ep) { return ep?ep->fd:-1; }
int qc_endpoint_peer(const struct qc *q,char *address,size_t capacity,uint16_t *port) {
    const void *source;
    if(!q||!q->endpoint||!address||!capacity||!port) return QC_EINVAL;
    if(q->remote.ss_family==AF_INET) source=&((const struct sockaddr_in *)&q->remote)->sin_addr;
    else if(q->remote.ss_family==AF_INET6) source=&((const struct sockaddr_in6 *)&q->remote)->sin6_addr;
    else return QC_EINVAL;
    if(!inet_ntop(q->remote.ss_family,source,address,(socklen_t)capacity)) return QC_EINVAL;
    *port=ntohs(*sa_port((struct sockaddr_storage *)&q->remote));return 0;
}
uint16_t qc_endpoint_port(const struct qc_endpoint *ep) {
    return ep?ntohs(*sa_port((struct sockaddr_storage *)&ep->local)):0;
}
size_t qc_endpoint_count(const struct qc_endpoint *ep) {
    size_t n=0;
    if(ep) for(unsigned i=0;i<ep->maximum;i++) if(ep->children[i].q) n++;
    return n;
}
int qc_endpoint_timeout_ms(const struct qc_endpoint *ep) {
    int minimum=-1;
    if(ep) for(unsigned i=0;i<ep->maximum;i++) if(ep->children[i].q) {
        if(ep->children[i].q->closed) return 0; /* Deferred owned-child free must wake reaping. */
        int timeout=qc_timeout_ms(ep->children[i].q);
        if(timeout>=0&&(minimum<0||timeout<minimum)) minimum=timeout;
    }
    return minimum;
}
static int endpoint_known_cid(struct qc_endpoint *ep,const ngtcp2_version_cid *cid) {
    for(unsigned i=0;i<ep->maximum;i++) for(unsigned j=0;j<QC_EP_CIDS;j++) {
        struct endpoint_child *child=&ep->children[i];
        if(child->q&&child->cid_used[j]&&child->cid[j].datalen==cid->dcidlen&&
           !memcmp(child->cid[j].data,cid->dcid,cid->dcidlen)) return 1;
    }
    return 0;
}
int qc_endpoint_on_readable(struct qc_endpoint *ep) {
    int result=0;
    if(!ep||ep->processing) return QC_EINVAL;
    ep->processing=1; endpoint_reap(ep);
    for(unsigned budget=0;budget<64;budget++) {
        struct sockaddr_storage from={0}; struct iovec io={ep->packet,sizeof ep->packet};
        struct msghdr message={0}; ngtcp2_version_cid cid; struct qc *q; ssize_t n;
        message.msg_name=&from; message.msg_namelen=sizeof from; message.msg_iov=&io; message.msg_iovlen=1;
        n=recvmsg(ep->fd,&message,MSG_DONTWAIT);
        if(n<0) { if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR) result=QC_ESOCK; break; }
        if(message.msg_flags&MSG_TRUNC||!n) continue;
        if(ngtcp2_pkt_decode_version_cid(&cid,ep->packet,(size_t)n,QC_CID_LEN)!=0) continue;
        if(ep->packet[0]&128) {
            ngtcp2_pkt_hd hd;
            if(cid.version!=NGTCP2_PROTO_VER_V1||ngtcp2_pkt_decode_hd_long(&hd,ep->packet,(size_t)n)<0||hd.type==NGTCP2_PKT_0RTT) continue;
        }
        q=endpoint_find(ep,&cid,&from,message.msg_namelen);
        if(!q) {
            if(endpoint_known_cid(ep,&cid)) continue; /* Fixed peer: no address migration. */
            q=endpoint_admit(ep,ep->packet,(size_t)n,&from,message.msg_namelen);
        }
        if(q) {
            int rv=rx_dgram(q,ep->packet,(size_t)n,&from,message.msg_namelen);
            if(!rv) { rv=flush(q); if(rv&&rv!=QC_ECLOSED) fail_close(q,rv); }
        }
        endpoint_reap(ep);
    }
    ep->processing=0; return result;
}
int qc_endpoint_on_timer(struct qc_endpoint *ep) {
    if(!ep||ep->processing) return QC_EINVAL;
    ep->processing=1;
    for(unsigned i=0;i<ep->maximum;i++) if(ep->children[i].q&&!ep->children[i].q->closed)
        (void)qc_on_timer(ep->children[i].q);
    endpoint_reap(ep); ep->processing=0; return 0;
}
void qc_endpoint_free(struct qc_endpoint *ep) {
    if(!ep) return;
    /* Caller precondition: outside endpoint callbacks/processing. */
    for(unsigned i=0;i<ep->maximum;i++) if(ep->children[i].q) {
        qc_close(ep->children[i].q,0); endpoint_destroy_child(&ep->children[i]);
    }
    if(ep->fd>=0) close(ep->fd);
    qc_server_tls_release(ep->tls); free(ep);
}
#endif

void qc_io_force(struct qc *q, int gso, int gro) {
    q->gso_ok = gso != 0;
    int v = gro != 0;
    q->gro_on = setsockopt(q->fd, SOL_UDP, UDP_GRO, &v, sizeof v) == 0 && v;
}

void qc_set_packet_observer(struct qc *q,void (*observer)(void *,uint64_t,int),void *arg) {
    if (q && q->conn) ngtcp2_conn_set_packet_observer(q->conn,observer,arg);
}

uint64_t qc_rxq_drops(const struct qc *q) { return q ? q->rxq_drops : 0; }

void qc_stats_get(struct qc *q, struct qc_stats *st) {
    memset(st, 0, sizeof *st);
    if (!q || !q->conn) return;
    ngtcp2_conn_info ci;
    ngtcp2_conn_get_conn_info2(q->conn, &ci);
    st->rtt_us = ci.smoothed_rtt / NGTCP2_MICROSECONDS;
    st->cwnd = ci.cwnd;
    st->in_flight = ci.bytes_in_flight;
    st->pkt_sent = ci.pkt_sent;
    st->pkt_recv = ci.pkt_recv;
    st->bytes_sent = ci.bytes_sent;
    st->bytes_recv = ci.bytes_recv;
    st->pkt_lost = ci.pkt_lost;
    st->handshake_done = q->hs_done;
    st->brutal = q->brutal;
    st->dg_dropped = q->dg_dropped;
    st->tx_calls = q->tx_calls;
    st->rx_calls = q->rx_calls;
}

int qc_peer_cert(struct qc *q, uint8_t *out, size_t cap) {
    return q && q->ssl ? qcssl_peer_der(q->ssl, out, cap) : -1;
}
