/* Очередь исходящих байт сокета в живом режиме записи (I-534).
 *
 * Запись связи с узлом в цикле стека не ждёт сокета: что он не принял сразу, лежит в очереди и дослается по событию
 * записи (EPOLLOUT), а порядок байт при этом сохраняется. Прежде send блокировал поток цикла до срока сокета
 * (SO_SNDTIMEO), и медленный узел останавливал все соединения потока.
 *
 * Только заголовок, и функции static inline — сознательно: очередью пользуются tls13.c, transport.c и дайлеры
 * (socks), а они собираются в разных бинарниках и стендах; общий .c потребовал бы добавлять его в каждый список
 * исходников и подменять в каждом стенде, а здесь зависимостей нет вовсе. */
#ifndef STEER_OUTQ_H
#define STEER_OUTQ_H
#include <errno.h>
#include <stddef.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/types.h>
#include "log.h"

/* Пороги очереди (аудит 2.1.0, F9).
 *
 * OUTQ_HIWAT — сколько данных КЛИЕНТА связь берёт в очередь: дальше место у узла нулевое (transport_room,
 * room дайлеров прокси), и новые данные клиента не читаются, пока очередь не сойдёт. Поэтому законно в
 * очереди бывает не больше OUTQ_HIWAT и одной порции сверху.
 *
 * Всё, что сверх, — ответы, которые узел вынуждает нас слать: ACK на PING и SETTINGS у HTTP/2, pong на ping
 * у ws. Их узел может заказывать без конца, не читая ответов, и очередь росла без предела (PoC: 16 МБ PING —
 * 16 МБ в очереди). Против этого два рубежа:
 *   OUTQ_RX_STOP — стек перестаёт читать у узла, пока очередь выше (stack.c, conn_node_backlog): нечитаемый
 *                  узел больше ничего не закажет. Вдвое выше OUTQ_HIWAT — чтобы обычная выгрузка его не
 *                  касалась никогда;
 *   OUTQ_MAX     — сверх этого очередь не принимает (outq_add отвечает -1, связь закрывается): это значит,
 *                  что за одно чтение узел заказал больше OUTQ_MAX − OUTQ_RX_STOP ответов, — нарушение
 *                  протокола, а не медленная сеть. Вчетверо выше OUTQ_HIWAT: запас, который законный узел
 *                  не выбирает ни при каком размере записи. */
#define OUTQ_HIWAT   (256 * 1024)
#define OUTQ_RX_STOP (2 * OUTQ_HIWAT)
#define OUTQ_MAX     (4 * OUTQ_HIWAT)

/* p — буфер из кучи, [off, n) — ещё не отправленное, cap — его размер. Нулевая структура — пустая очередь. */
struct outq {
    unsigned char *p;
    size_t n, off, cap;
};

static inline size_t outq_pending(const struct outq *q) { return q->n - q->off; }

static inline void outq_free(struct outq *q) {
    free(q->p);
    memset(q, 0, sizeof(*q));
}

/* max — потолок очереди. OUTQ_MAX сторожит ответы узлу; у очереди ДАННЫХ к клиенту потолок — окно, которое мы
 * сами объявили серверу (trxmux.c): прислать столько он вправе. */
static inline int outq_add_max(struct outq *q, const unsigned char *d, size_t n, size_t max) {
    if (!n) return 0;
    if (outq_pending(q) > max || n > max - outq_pending(q)) {
        /* Строка — не чаще раза в десять секунд (на единицу трансляции: функция в заголовке). */
        static _Atomic uint32_t said;
        uint32_t last = atomic_load_explicit(&said, memory_order_relaxed);
        struct timespec ts = {0};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint32_t now = (uint32_t)ts.tv_sec + 1;    /* ноль — ещё не писали */
        if ((!last || now - last >= 10) &&
            atomic_compare_exchange_strong_explicit(&said, &last, now, memory_order_relaxed,
                                                    memory_order_relaxed)) {
            log_write(LOG_AT(LC_TUNNEL, LL_WARN), "peer connection closed: %zu bytes would be queued, limit %zu; %s",
                      n > SIZE_MAX - outq_pending(q) ? SIZE_MAX : outq_pending(q) + n, max,
                      max == OUTQ_MAX ? "the peer asks for replies (PING, SETTINGS) without reading them"
                                      : "the peer sent more than the window allows");
        }
        errno = ENOBUFS;
        return -1;
    }
    if (q->off == q->n) q->off = q->n = 0;                  /* пусто — писать с начала */
    if (q->n + n > q->cap) {
        if (q->off) {                                       /* сперва уплотнить: отправленное не держим */
            memmove(q->p, q->p + q->off, q->n - q->off);
            q->n -= q->off;
            q->off = 0;
        }
        if (q->n + n > q->cap) {
            size_t nc = q->cap ? q->cap : 4096;
            while (nc < q->n + n) nc *= 2;
            unsigned char *np = realloc(q->p, nc);
            if (!np) return -1;
            q->p = np;
            q->cap = nc;
        }
    }
    memcpy(q->p + q->n, d, n);
    q->n += n;
    return 0;
}

static inline int outq_add(struct outq *q, const unsigned char *d, size_t n) {
    return outq_add_max(q, d, n, OUTQ_MAX);
}

/* Отправить d: сперва в сокет без ожидания, остаток — в очередь. 0 — принято целиком (часть могла остаться в
 * очереди), -1 — сокет отказал насовсем или нет памяти. Очередь не пуста — новые байты идут в её хвост: порядок
 * важнее скорости. */
static inline int outq_send_max(int fd, struct outq *q, const unsigned char *d, size_t n, size_t max) {
    size_t sent = 0;
    if (q->off == q->n) {
        while (sent < n) {
            ssize_t w = send(fd, d + sent, n - sent, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (w <= 0) return -1;
            sent += (size_t)w;
        }
    }
    return outq_add_max(q, d + sent, n - sent, max);
}
static inline int outq_send(int fd, struct outq *q, const unsigned char *d, size_t n) {
    return outq_send_max(fd, q, d, n, OUTQ_MAX);
}

/* Дослать очередь без ожидания: 0 — пусто, 1 — сокет снова занят, -1 — сокет отказал. Опустевшая очередь отдаёт
 * буфер системе: держать его на каждом соединении незачем, а затор случается редко. */
static inline int outq_flush(int fd, struct outq *q) {
    while (q->off < q->n) {
        ssize_t w = send(fd, q->p + q->off, q->n - q->off, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 1;
        if (w <= 0) return -1;
        q->off += (size_t)w;
    }
    outq_free(q);
    return 0;
}

#endif
