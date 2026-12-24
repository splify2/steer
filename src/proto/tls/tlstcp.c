/* TLS 1.3 клиентом поверх TCP — договор в tlsstream.h. Рукопожатие ведёт tlsc.c, здесь записи (RFC 8446, 5) и
 * перекачка: отдельный поток держит сокет и состояние TLS, вызывающему достаётся конец socketpair.
 *
 * Записи. Одна запись открывается и собирается на месте, поэтому буферов два: приёмный на самую длинную запись и
 * передающий на запись с запасом под сообщения рукопожатия и KeyUpdate. Из приложения читается, только когда
 * передающий пуст: обратное давление сокета доходит до приложения само. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tlsstream.h"
#include "tlsc.h"
#include "tlsroots.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PLAIN 16384
#define WIRE (5 + PLAIN + 256)                  /* RFC 8446, 5.2: шифротекст длиннее текста не больше чем на 256 */
#define SPARE 8192                              /* ClientHello, ответ на CertificateRequest, KeyUpdate, тревога */
#define HS_MS 5000
#define DEAF_MS 5000
#define REKEY (1u << 23)                        /* записей на ключ: AES-GCM держит 2^24,5 (RFC 8446, 5.5) */

struct dir {                                    /* направление: ключ записей */
    union { struct cr_gcm gcm; unsigned char key[32]; } k;
    unsigned char iv[12], on, chacha;
    uint64_t seq;
};
struct stream {
    struct tlsc *t;
    struct cr_roots *roots;
    int net, app;
    struct dir rx, tx;
    enum tlsc_level rl;                         /* уровень ключа приёма */
    size_t in_n, out_n, out_at, txt_at, txt_n;
    unsigned char deaf;                         /* сервер больше не читает: дочитываем то, что он успел прислать */
    unsigned char in[WIRE], out[WIRE + SPARE];
};

static void nonce_of(const struct dir *d, unsigned char n[12]) {
    memcpy(n, d->iv, 12);
    for (int i = 0; i < 8; i++) n[4 + i] ^= (unsigned char)(d->seq >> (56 - 8 * i));
}

/* Дописать запись: type, n байт текста (уже на месте, если d == NULL). Ключа нет — открытым текстом. */
static int record(struct stream *s, unsigned char type, const unsigned char *d, size_t n) {
    unsigned char nonce[12], *h = s->out + s->out_n, *p = h + 5;
    const size_t extra = s->tx.on ? 17 : 0, len = n + extra;
    if (n > PLAIN || sizeof s->out - s->out_n < 5 + len) return -1;
    if (d) memcpy(p, d, n);
    h[0] = s->tx.on ? 23 : type;
    h[1] = 3;
    h[2] = 3;
    h[3] = (unsigned char)(len >> 8);
    h[4] = (unsigned char)len;
    if (s->tx.on) {
        p[n] = type;
        nonce_of(&s->tx, nonce);
        if (s->tx.chacha) cr_chapoly_seal(s->tx.k.key, nonce, h, 5, p, p, n + 1, p + n + 1);
        else cr_gcm_seal(&s->tx.k.gcm, nonce, h, 5, p, p, n + 1, p + n + 1);
        s->tx.seq++;
    }
    s->out_n += 5 + len;
    return 0;
}
/* Открыть запись на месте: длина текста и тип или -1. */
static int unseal(struct stream *s, size_t len, unsigned char *type) {
    unsigned char nonce[12], *h = s->in, *p = h + 5;
    if (len < 17 || h[0] != 23) return -1;
    len -= 16;
    nonce_of(&s->rx, nonce);
    if (s->rx.chacha ? cr_chapoly_open(s->rx.k.key, nonce, h, 5, p, p, len, p + len)
                     : cr_gcm_open(&s->rx.k.gcm, nonce, h, 5, p, p, len, p + len)) return -1;
    s->rx.seq++;
    if (len > PLAIN + 1) return -1;
    while (len && !p[len - 1]) len--;           /* набивка; одни нули — ошибка */
    if (!len) return -1;
    *type = p[--len];
    return (int)len;
}

/* ---- tlsc → записи -------------------------------------------------------------------------------- */

static int on_secret(void *user, enum tlsc_level level, int tx, const unsigned char *secret, size_t n) {
    struct stream *s = user;
    struct dir *d = tx ? &s->tx : &s->rx;
    unsigned char key[32];
    const unsigned suite = tlsc_suite(s->t);
    const size_t key_n = suite == TLSC_AES128_GCM ? 16 : 32;
    const int md = n == 48 ? CR_SHA384 : CR_SHA256;
    int rc = tlsc_expand(md, secret, n, "key", key, key_n) || tlsc_expand(md, secret, n, "iv", d->iv, 12);
    d->chacha = suite == TLSC_CHACHA;
    if (!rc) {
        if (d->chacha) memcpy(d->k.key, key, 32);
        else rc = cr_gcm_init(&d->k.gcm, key, key_n);
    }
    cr_wipe(key, sizeof key);
    d->seq = 0;
    d->on = 1;
    if (!tx) s->rl = level;
    return rc;
}
static int on_send(void *user, enum tlsc_level level, const unsigned char *msg, size_t n) {
    struct stream *s = user;
    (void)level;                                /* ключ передачи всегда того уровня, на котором говорит tlsc */
    for (size_t k; n; msg += k, n -= k) {
        k = n < PLAIN ? n : PLAIN;
        if (record(s, 22, msg, k)) return -1;
    }
    return 0;
}
static const struct tlsc_ops OPS = { on_secret, on_send, NULL };

/* ---- сокет ---------------------------------------------------------------------------------------- */

/* 1 — всё ушло, 0 — сокет полон, -1 — отказ. */
static int flush(struct stream *s) {
    while (s->out_at < s->out_n) {
        const ssize_t n = send(s->net, s->out + s->out_at, s->out_n - s->out_at, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        if (n <= 0) return -1;
        s->out_at += (size_t)n;
    }
    s->out_at = s->out_n = 0;
    return 1;
}
static void refuse(struct stream *s, unsigned char alert) {
    const unsigned char a[2] = { 2, alert };
    if (!record(s, 21, a, 2)) flush(s);
}

/* Дочитать и разобрать одну запись. 1 — есть текст (txt_at, txt_n), 0 — нужно ждать, -1 — конец соединения. */
static int pull(struct stream *s) {
    for (;;) {
        size_t need = 5;
        if (s->in_n >= 5) {
            need += (size_t)s->in[3] << 8 | s->in[4];
            if (need > (s->rx.on && s->in[0] != 20 ? WIRE : 5u + PLAIN)) { refuse(s, 22); return -1; }
        }
        if (s->in_n < need) {
            const ssize_t n = recv(s->net, s->in + s->in_n, need - s->in_n, MSG_DONTWAIT);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
            if (n <= 0) return -1;
            s->in_n += (size_t)n;
            continue;
        }
        if (need == 5 && s->in[0] != 23) { refuse(s, 10); return -1; }      /* пустая запись рукопожатия */
        unsigned char type = s->in[0];
        int len = (int)(need - 5);
        s->in_n = 0;
        if (type == 20) {                       /* смена шифра из режима совместимости: один байт и только до конца рукопожатия */
            if (len == 1 && s->in[5] == 1 && !tlsc_done(s->t)) continue;
            refuse(s, 10);
            return -1;
        }
        if (s->rx.on && (len = unseal(s, (size_t)len, &type)) < 0) { refuse(s, 20); return -1; }
        if (type == 22) {
            if (!len || tlsc_input(s->t, s->rl, s->in + 5, (size_t)len)) { refuse(s, len ? tlsc_alert(s->t) : 10); return -1; }
            return 0;                           /* ответ мог лечь в out: пусть уйдёт раньше следующей записи */
        }
        if (type == 23 && s->rx.on && tlsc_done(s->t)) {
            if (!len) continue;
            s->txt_at = 5;
            s->txt_n = (size_t)len;
            return 1;
        }
        if (type != 21) refuse(s, 10);
        return -1;                              /* тревога; close_notify — тоже конец */
    }
}

static void done(struct stream *s) {
    tlsc_free(s->t);
    tls_roots_release(s->roots);
    close(s->net);
    if (s->app >= 0) close(s->app);
    cr_wipe(s, sizeof *s);
    free(s);
}

/* Порция из приложения сразу на место в записи. 1 — запись готова, 0 — ждать, -1 — приложение закончило. */
static int fill(struct stream *s) {
    ssize_t n;
    do n = recv(s->app, s->out + 5, PLAIN, 0); while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    if (n <= 0) {
        const unsigned char bye[2] = { 1, 0 };
        if (!record(s, 21, bye, 2)) flush(s);
        return -1;
    }
    if (record(s, 23, NULL, (size_t)n)) return -1;
    if (s->tx.seq >= REKEY && tlsc_rekey(s->t)) return -1;
    return 1;
}

static void *copy(void *arg) {
    struct stream *s = arg;
    for (;;) {
        struct pollfd f[2] = {
            { .fd = s->net, .events = (short)((s->txt_n ? 0 : POLLIN) | (s->out_n ? POLLOUT : 0)) },
            { .fd = s->app, .events = (short)((s->out_n || s->deaf ? 0 : POLLIN) | (s->txt_n ? POLLOUT : 0)) },
        };
        const int ready = poll(f, 2, s->deaf ? DEAF_MS : -1);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) break;
        if (f[1].revents & (POLLERR | POLLNVAL) || f[0].revents & POLLNVAL) break;
        if (!s->out_n && !s->deaf && f[1].revents & (POLLIN | POLLHUP) && fill(s) < 0) break;
        /* Сброс не отменяет того, что уже в очереди сокета: конец покажет сам recv. */
        if (!s->txt_n && f[0].revents & (POLLIN | POLLHUP | POLLERR) && pull(s) < 0) break;
        if (s->txt_n) {
            ssize_t n;
            do n = send(s->app, s->in + s->txt_at, s->txt_n, MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
            if (n > 0) { s->txt_at += (size_t)n; s->txt_n -= (size_t)n; }
        }
        if (s->out_n && flush(s) < 0) { s->deaf = 1; s->out_n = s->out_at = 0; }
        if (f[1].revents & POLLHUP) break;
    }
    done(s);
    return NULL;
}

static long long msec(void) {
    struct timespec tv;
    clock_gettime(CLOCK_MONOTONIC, &tv);
    return (long long)tv.tv_sec * 1000 + tv.tv_nsec / 1000000;
}

int qcssl_tcp(int fd, const char *name, const char *alpn, const char *pem, const char *file) {
    struct stream *s = calloc(1, sizeof *s);
    if (!s) { close(fd); return -1; }
    s->net = fd;
    s->app = -1;
    if (!name || !*name || !alpn || !*alpn) goto fail;
    s->roots = pem ? cr_roots_pem((const unsigned char *)pem, strlen(pem)) : tls_roots_file(file);
    if (!s->roots) goto fail;
    const struct tlsc_conf cf = { .roots = s->roots, .host = name, .alpn = alpn };
    if (!(s->t = tlsc_new(&cf, &OPS, s)) || tlsc_start(s->t)) goto fail;
    const long long end = msec() + HS_MS;
    for (;;) {
        const int sent = flush(s);
        if (sent < 0) goto fail;
        if (sent && tlsc_done(s->t)) break;
        struct pollfd f = { .fd = fd, .events = (short)(POLLIN | (sent ? 0 : POLLOUT)) };
        const long long left = end - msec();
        if (left <= 0) goto fail;
        const int ready = poll(&f, 1, (int)left);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) goto fail;
        if (!tlsc_done(s->t) && f.revents & ~POLLOUT && pull(s) < 0) goto fail;
    }
    tls_roots_release(s->roots);                    /* цепочка проверена, а соединение живёт часами: незачем держать корни */
    s->roots = NULL;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair)) goto fail;
    s->app = pair[1];
    pthread_t thread;
    if (pthread_create(&thread, NULL, copy, s)) { close(pair[0]); goto fail; }
    pthread_detach(thread);
    return pair[0];
fail:
    done(s);
    return -1;
}
