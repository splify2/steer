/* Транспорт xhttp: поток протокола в теле запросов HTTP/2 — одним запросом или двумя связями.
 *
 * Соединения всех профилей ведёт trxmux.c. Здесь собираются пути, UUID, заголовки
 * и набивка. Выделенный транспорт tr_xhttp остался для прямых вызовов и стендов.
 *
 * xhttp в режиме stream-one не оборачивает ничего: тело запроса — это поток наверх, тело
 * ответа — поток вниз. Зато он требует набивки: сервер проверяет длину x_padding в
 * Referer и без неё отвечает 400 (см. hub.go в Xray). Это не украшение — это условие.
 * Режимы stream-up и packet-up — в transport.h у enum xhttp_mode.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <sys/random.h>

#include "transport.h"
#include "sublink.h"
#include "trpath.h"
#include "trxmux.h"

/* Пакет, переданный заголовками, ограничен до кодирования base64. Даже с набивкой
 * и псевдозаголовками он помещается в один HEADERS меньше начального предела 16 КиБ. */
enum { XH_HEADER_PAYLOAD = 4000, XH_HEADER_CHUNK = 3500 };

struct xh_header_state {
    struct sl_xh_headers options;
    char session[40];
};

static const struct xh_header_state *header_state(const struct xh_request_state *x) {
    if (!x->node_mem || !x->node.headers ||
        strncmp(x->node.headers, SL_XH_HEADERS_PREFIX, sizeof(SL_XH_HEADERS_PREFIX) - 1))
        return NULL;
    return (const void *)x->node_mem;
}

/* В Xray путь и RawQuery хранятся отдельно. Сессия и номер POST
 * дописываются к пути, параметры запроса следуют за ними. */
static const char *xhttp_query(const struct tr_node *n) {
    const char *q = n->path ? strchr(n->path, '?') : NULL;
    return q && q[1] ? q : "";
}

/* Режим xhttp узла. Пусто и «auto» решаются как у клиента Xray (splithttp/dialer.go): stream-one
 * при reality, иначе (tls, none) packet-up. Сервер вправе принимать только тот режим, на который
 * настроен, и сервер packet-up отвечает на stream-one 400, поэтому auto обязан выбрать то, что
 * выбрал бы клиент Xray. Всё остальное названо в ссылке явно, и разбор подписки уже отсеял то, чего
 * мы не умеем (sub.c), так что сюда доходят только эти три. */
enum xhttp_mode xhttp_mode_of(const struct tr_node *n) {
    if (n->mode && !strcmp(n->mode, "packet-up")) return XH_PACKET_UP;
    if (n->mode && !strcmp(n->mode, "stream-up")) return XH_STREAM_UP;
    if (n->mode && !strcmp(n->mode, "stream-one")) return XH_STREAM_ONE;
    if (n->security && !strcmp(n->security, "reality"))
        return n->xh && n->xh->download ? XH_STREAM_UP : XH_STREAM_ONE;
    return XH_PACKET_UP;
}

/* Идентификатор сессии. Ровно им сервер связывает запрос выгрузки с запросом загрузки, и
 * поэтому он обязан быть непредсказуемым: угадав его, посторонний влил бы свои байты в чужую
 * сессию. Форма — как у Xray по умолчанию, строка UUID: она же встречается в путях обычных
 * приложений и ничем не выделяется. */
static int query_id(char *out, const struct sl_xh_headers *opts) {
    static const char letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const char *alphabet = letters + (opts->alphabet == 'a' ? 26 : 0);
    unsigned count = opts->alphabet == 'm' ? 52 : 26;
    size_t used = 0;
    while (used < opts->id_len) {
        unsigned char bytes[48];
        ssize_t n;
        do n = getrandom(bytes, sizeof bytes, 0); while (n < 0 && errno == EINTR);
        if (n <= 0) return H2_EIO;
        for (ssize_t i = 0; i < n && used < opts->id_len; i++)
            if (bytes[i] < 256 / count * count) out[used++] = alphabet[bytes[i] % count];
    }
    out[used] = 0;
    return 0;
}

static int session_id(char *out, size_t cap) {
    unsigned char r[16];
    ssize_t n;
    do n = getrandom(r, sizeof r, 0); while (n < 0 && errno == EINTR);
    if (n != (ssize_t)sizeof r) return H2_EIO;
    r[6] = (unsigned char)((r[6] & 0x0F) | 0x40);   /* версия 4 */
    r[8] = (unsigned char)((r[8] & 0x3F) | 0x80);   /* вариант   */
    snprintf(out, cap,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7],
             r[8], r[9], r[10], r[11], r[12], r[13], r[14], r[15]);
    return 0;
}

/* RFC 7541, приложение B: tokenish использует Base62, а целевая длина измеряется
 * после кодирования Хаффмана. Останавливаемся на первом символе, округляющем до цели. */
static int encode_padding(char *out, size_t cap, size_t target, char method) {
    if (method == 'x') {
        if (target >= cap) return H2_ETOOBIG;
        memset(out, 'X', target);
        out[target] = 0;
        return 0;
    }
    static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    static const unsigned char bits[] = {
        5,5,5,6,6,6,6,6,6,6, 6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,8,7,8,
        5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,6,7,6,5,5,6,7,7,7,7,7
    };
    size_t len = 0, bit_count = 0;
    while ((bit_count + 7) / 8 < target) {
        unsigned char random[256];
        if (getrandom(random, sizeof(random), 0) != (ssize_t)sizeof(random)) return H2_EIO;
        for (size_t i = 0; i < sizeof(random) && (bit_count + 7) / 8 < target; i++) {
            if (random[i] >= 248) continue;
            if (len + 1 >= cap) return H2_ETOOBIG;
            size_t index = random[i] % 62;
            out[len++] = alphabet[index];
            bit_count += bits[index];
        }
    }
    out[len] = 0;
    return 0;
}

static int packet_padding(const struct xh_request_state *x, char *value, size_t cap, char method) {
    unsigned char pick;
    ssize_t got;
    do got = getrandom(&pick, 1, 0); while (got < 0 && errno == EINTR);
    if (got != 1) pick = 128;     /* Для длины набивки годится и середина диапазона. */
    size_t lo = x->pad_set ? x->pad_from : 100, hi = x->pad_set ? x->pad_to : 1000;
    size_t target = lo + (size_t)pick * (hi - lo + 1) / 256;
    return encode_padding(value, cap, target, method);
}

/* Для GET и каждого POST настройки берём заново, в том числе при повторном
 * открытии потока. Ничего из временного массива h2_packet не сохраняет. */
static int xh_request(const struct tr_node *n, struct h2 *h, const struct h2_io *io,
                      const struct xh_request_state *x, const char *path,
                      int method, const char *length) {
    const char *p = n->headers ? n->headers : "";
    int ordinary = sl_xh_layout_of(p) == SL_XH_DEFAULT;
    if (!ordinary) p = n->packet_headers ? n->packet_headers : "";
    char padded[2200], value[1601], header[32] = "referer", key[32] = "x_padding";
    const char *ref = NULL, *extra = NULL;
    char place = 'r', pad_method = 'x';
    if (!strncmp(p, SL_XH_PAD_PREFIX, sizeof(SL_XH_PAD_PREFIX) - 1)) {
        const char *end = strchr(p, '\n');
        if (!end || sscanf(p + sizeof(SL_XH_PAD_PREFIX) - 1, "%c%c %31s %31s",
                           &place, &pad_method, key, header) != 4) return H2_EPROTO;
        p = end + 1;
    }
    /* В специальном профиле с seq в query набивку уже поставил body_request. */
    if (ordinary) {
        int rc = packet_padding(x, value, sizeof value, pad_method);
        if (rc) return rc;
        int k = 0;
        if (place == 'q') {
            size_t len = strcspn(path, "?");
            const char *query = path + len;
            k = snprintf(padded, sizeof padded, "%.*s?%s=%s%s%s", (int)len, path, key, value,
                         *query ? "&" : "", *query ? query + 1 : "");
            path = padded;
        } else if (place == 'h') {
            extra = value;
        } else if (place == 'c') {
            k = snprintf(padded, sizeof padded, "%s=%s", key, value);
            extra = padded;
        } else {
            /* Xray заменяет RawQuery до добавления сессии и номера POST. */
            char base[320];
            if (tr_xhttp_path(n->path, 1, base, sizeof base)) return H2_ETOOBIG;
            k = snprintf(padded, sizeof padded, "https://%s%s?%s=%s", x->authority, base, key, value);
            if (!strcmp(header, "referer")) ref = padded;
            else extra = padded;
        }
        if (k < 0 || (size_t)k >= sizeof padded) return H2_ETOOBIG;
    }
    int no_grpc = !strncmp(p, SL_XH_NO_GRPC, sizeof(SL_XH_NO_GRPC) - 1);
    if (no_grpc) p += sizeof(SL_XH_NO_GRPC) - 1;
    int stream = method == H2_POST && !length;
    const char *ctype = stream && !no_grpc ? "application/grpc" : NULL;
    if (!*p && !extra && stream) {
        if (io) return h2_start_ex(h, io, x->authority, path, ctype, ref, method, 0, 1);
        return h2_next(h, x->authority, path, ctype, ref, method);
    }
    char buf[sizeof(((struct vless_node *)0)->headers)];
    /* Минимум три байта на пару, два служебных поля и признак конца. */
    struct h2_header fields[sizeof buf / 3 + 3];
    size_t count = 0;
    if (extra) fields[count++] = (struct h2_header){header, extra};
    if (length) fields[count++] = (struct h2_header){"content-length", length};
    if (ctype) fields[count++] = (struct h2_header){"content-type", ctype};
    if (*p) {
        if (strlen(p) >= sizeof buf) return H2_ETOOBIG;
        strcpy(buf, p);
        char *next = buf, *line;
        while ((line = strsep(&next, "\n")) && *line) {
            char *value = strchr(line, ':');
            if (!value || value == line) return H2_EPROTO;
            *value++ = 0;
            if (place == 'c' && !strcmp(line, "cookie")) {
                size_t used = strlen(padded);
                int k = snprintf(padded + used, sizeof padded - used, "; %s", value);
                if (k < 0 || (size_t)k >= sizeof padded - used) return H2_ETOOBIG;
                continue;
            }
            if ((ref && !strcmp(line, "referer")) || (extra && !strcmp(line, header))) continue;
            if (ctype && !strcmp(line, "content-type")) continue;
            fields[count++] = (struct h2_header){line, value};
        }
    }
    fields[count] = (struct h2_header){NULL, NULL};
    return h2_packet(h, io, x->authority, path, ref, method, method == H2_GET && !length, count ? fields : NULL);
}

static size_t header_base64(char *out, const unsigned char *raw, size_t length) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t n = 0;
    unsigned bits = 0, acc = 0;
    for (size_t i = 0; i < length; i++) {
        acc = (acc << 8) | raw[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out[n++] = alphabet[(acc >> bits) & 63];
        }
    }
    if (bits) out[n++] = alphabet[(acc << (6 - bits)) & 63];
    out[n] = 0;
    return n;
}

/* GET загрузки и пакеты выгрузки делят sessionID в HTTP-заголовке. Номер куска
 * служит серверу признаком выгрузки, даже когда её метод — GET. */
static int header_packet(struct xh_request_state *x, struct h2 *h, const struct h2_io *io,
                         unsigned long long seq, const unsigned char *raw, size_t length) {
    if (length > XH_HEADER_PAYLOAD) return H2_ETOOBIG;
    const struct xh_header_state *profile = header_state(x);
    const struct sl_xh_headers *opts = &profile->options;
    char path[352], channel[2048], value[1601], key[2][36];
    static __thread char payload[(XH_HEADER_PAYLOAD + 2) / 3 * 4 + 2];
    int n;
    if (raw)
        n = snprintf(path, sizeof(path), "%s%c%s=%llu", x->up_path, strchr(x->up_path, '?') ? '&' : '?',
                     opts->seq, seq);
    else
        n = snprintf(path, sizeof(path), "%s", x->up_path);
    if (n < 0 || (size_t)n >= sizeof(path)) return H2_ETOOBIG;

    int rc = packet_padding(x, value, sizeof value, opts->pad_method);
    if (rc) return rc;
    n = snprintf(channel, sizeof(channel), "https://%s%.*s?%s=%s", x->authority,
                 (int)strcspn(x->up_path, "?"), x->up_path, opts->padding, value);
    if (n < 0 || (size_t)n >= sizeof(channel)) return H2_ETOOBIG;

    char extra[sizeof(((struct vless_node *)0)->headers)];
    struct h2_header fields[sizeof extra / 3 + 5] = { {opts->session, profile->session}, {opts->padding_header, channel} };
    if (raw) {
        size_t encoded = header_base64(payload, raw, length);
        snprintf(key[0], sizeof(key[0]), "%s-0", opts->uplink);
        fields[2] = (struct h2_header){key[0], payload};
        if (encoded > XH_HEADER_CHUNK) {
            memmove(payload + XH_HEADER_CHUNK + 1, payload + XH_HEADER_CHUNK,
                    encoded - XH_HEADER_CHUNK + 1);
            payload[XH_HEADER_CHUNK] = 0;
            snprintf(key[1], sizeof(key[1]), "%s-1", opts->uplink);
            fields[3] = (struct h2_header){key[1], payload + XH_HEADER_CHUNK + 1};
        }
    }
    if (x->node.packet_headers) {
        if (strlen(x->node.packet_headers) >= sizeof extra) return H2_ETOOBIG;
        strcpy(extra, x->node.packet_headers);
        char *next = extra, *line;
        size_t count = 2;
        while (fields[count].name) count++;
        while ((line = strsep(&next, "\n")) && *line) {
            char *v = strchr(line, ':');
            if (!v || v == line) return H2_EPROTO;
            *v++ = 0;
            /* Набивка и поля пакета заменяют одноимённые заголовки. */
            size_t i = 0;
            while (i < count && strcmp(fields[i].name, line)) i++;
            if (i == count) fields[count++] = (struct h2_header){line, v};
        }
    }
    int method = !raw || opts->method == 'g' ? H2_GET : H2_POST;
    return h2_packet(h, io, x->authority, path, NULL, method, 1, fields);
}

/* Загрузка и куски с данными в теле. Набивка добавляется к базовому URL до
 * метаданных сессии (FillStreamRequest/FillPacketRequest). */
static int body_request(struct xh_request_state *x, struct h2 *h, const struct h2_io *io,
                        long long seq, size_t length) {
    char path[2048], size[32];
    int method = seq < 0 ? H2_GET : H2_POST;
    int n;
    if (sl_xh_layout_of(x->node.headers) == SL_XH_QUERY) {
        const struct xh_header_state *profile = (const void *)x->node_mem;
        const struct sl_xh_headers *opts = &profile->options;
        char pad[1601];
        int rc = packet_padding(x, pad, sizeof pad, opts->pad_method);
        if (rc) return rc;
        if (opts->method == 'g') method = H2_GET;
        /* url.Values.Encode сортирует имена ключей. Значения уже URL-безопасны. */
        char number[32];
        snprintf(number, sizeof number, "%lld", seq);
        struct pair { const char *key, *value; } fields[3];
        size_t count = 0;
        if (*opts->session) fields[count++] = (struct pair){opts->session, profile->session};
        if (seq >= 0) fields[count++] = (struct pair){opts->seq, number};
        if (*pad) fields[count++] = (struct pair){opts->padding, pad};
        n = snprintf(path, sizeof path, "%s", x->up_path);
        for (size_t i = 0; i < count; i++) {
            for (size_t j = i + 1; j < count; j++) {
                if (strcmp(fields[i].key, fields[j].key) > 0) {
                    struct pair swap = fields[i];
                    fields[i] = fields[j];
                    fields[j] = swap;
                }
            }
            if (n < 0 || (size_t)n >= sizeof path) return H2_ETOOBIG;
            int k = snprintf(path + n, sizeof path - n, "%c%s=%s", i ? '&' : '?',
                             fields[i].key, fields[i].value);
            if (k < 0 || (size_t)k >= sizeof path - n) return H2_ETOOBIG;
            n += k;
        }
    } else {
        const char *query = xhttp_query(&x->node);
        if (seq < 0) n = snprintf(path, sizeof path, "%s%s", x->up_path, query);
        else n = snprintf(path, sizeof path, "%s/%lld%s", x->up_path, seq, query);
    }
    if (n < 0 || (size_t)n >= sizeof path) return H2_ETOOBIG;
    snprintf(size, sizeof size, "%zu", length);
    return xh_request(&x->node, h, io, x, path,
                      method, seq < 0 ? NULL : size);
}

/* ---- вторая связь: под выгрузку ------------------------------------------------------- */

static int up_write(void *ctx, const unsigned char *d, size_t n) {
    struct xh_up *u = ctx;
    return tr_link_write(&u->link, d, n);
}

static int up_read(void *ctx, unsigned char *d, size_t cap, size_t *got) {
    struct xh_up *u = ctx;
    /* Прямого копирования здесь не бывает: Vision живёт на потоке ЗАГРУЗКИ, а эта связь
     * только пишет. Ответы сервера на выгрузку — пустые 200, и читаются они лишь затем,
     * чтобы разобрать служебные кадры HTTP/2 и не переполнить окно.
     *
     * ЖДАТЬ ЗДЕСЬ НЕЛЬЗЯ. Слив ответов делается попутно с отправкой, и блокирующее чтение
     * остановило бы выгрузку до прихода ответа — то есть превратило бы поток в череду
     * «отправил и жду». Ожидания нет ни поверх TLS, ни на голом сокете (security=none): оба
     * чтения не ждут (recv с MSG_DONTWAIT) и отдают ноль байт, когда записи ещё нет. */
    if (u->link.plain) return tr_sock_read(u->link.fd, d, cap, got);
    return tls13_read(&u->link.tls, d, cap, got);
}

/* Слить то, что сервер ответил на выгрузку.
 *
 * ЗАЧЕМ ЭТО ВООБЩЕ НАДО. На каждый кусок packet-up сервер отвечает пустым 200: заголовки,
 * пустой DATA, END_STREAM — десятки байт. Не читать их значит копить в приёмном буфере
 * сокета; когда он заполнится, сервер перестанет писать, а следом застрянет и разбор его
 * стороны — выгрузка встанет, причём тем позже, чем больше буфер, то есть «иногда и на
 * больших файлах». Заодно этот же вызов забирает служебные кадры HTTP/2 (SETTINGS,
 * WINDOW_UPDATE, PING) — без них окно соединения не пополнялось бы вовсе.
 *
 * Ничего не ждёт и данных не отдаёт: прочитанное выбрасывается. Отдаёт ОТКАЗ: сервер xhttp
 * отвечает не-200 на кусок, который не принял (например, 400 на набивку не той длины), и
 * этот кусок потерян — поток за ним цел уже не будет. Прежде код выбрасывался вместе с
 * телом, отправка возвращала успех, и узел выглядел живым, а трафик не шёл (I-219). Прочие
 * коды h2_read здесь не отказ: H2_ERESET у packet-up — это законный конец ответа на кусок,
 * а обрыв связи назовёт следующая запись. */
static int up_drain(struct xh_state *x) {
    struct xh_up *u=&x->up;
    if (!u->started) return 0;
    /* Живая запись (I-534): то, что сокет не принял сразу, лежит в очереди связи и уходит здесь — слив
     * зовётся перед каждой отправкой, при каждом ответе сервера и при низком месте. Сам сокет выгрузки
     * цикл на запись не ждёт: пока очередь не пуста, сервер не дочитал, и его ответ или WINDOW_UPDATE
     * придёт по этой же связи и разбудит слив. */
    if (u->link.live && tr_link_pending(&u->link) && tr_link_flush(&u->link) < 0) return H2_EIO;
    static __thread unsigned char sink[H2_MIN_READ_CAP];
    /* Пока связь не опустеет, но с пределом, чтобы один вызов не крутился вечно. НЕ пока чтение не
     * вернёт данных: на этой связи оно не вернёт их никогда (ответы — пустые 200), и остановка
     * по этому признаку брала по одной записи за вызов, а ответ на кусок лежал за WINDOW_UPDATE и
     * SETTINGS. */
    for (int i = 0; i < 64; i++) {
        if(u->h2.done && !u->h2.pend_err && x->req.mode==XH_STREAM_UP &&
           !(u->link.live & TR_LINK_WRITE_END))return H2_ERESET;
        /* packet-up: ответ на ТЕКУЩИЙ кусок (done) ничего не говорит о старых, ответы на которые
         * ещё в пути: сервер отвечает в любом порядке. h2_read отказался бы читать, раз done стоит,
         * и ответ на самый старый кусок никогда не прочитался бы: его окно оставалось полным, и
         * выгрузка вставала навсегда (нового куска нет, значит нет и h2_next, который сбросил бы
         * done). */
        int more = u->h2.pend_err || (!u->link.plain && tls13_has_record(&u->link.tls));
        if (!more) {
            struct pollfd p = { .fd = u->link.fd, .events = POLLIN };
            more = poll(&p, 1, 0) > 0 && (p.revents & POLLIN);
        }
        if (!more) return 0;
        /* Даже после последнего ответа на прежней связи может прийти GOAWAY.
         * Иначе h2_read возвращал конец потока, оставляя сокет читаемым навсегда. */
        if (x->req.mode == XH_PACKET_UP && u->h2.done && !u->h2.pend_err) u->h2.done = 0;
        size_t got = 0;
        int rc = h2_read(&u->h2, sink, sizeof(sink), &got);
        if (rc) {
            if (x->req.mode == XH_PACKET_UP && u->h2.goaway && !h2_open_streams(&u->h2) &&
                (rc == TR_ECLOSED || rc == TLS13_ECLOSED || rc == TLS13_EIO)) return 0;
            if(rc==H2_ERESET && u->h2.done && !u->h2.why[0] && !u->h2.pend_err &&
               ((u->link.live & TR_LINK_WRITE_END) ||
                (x->req.mode==XH_PACKET_UP && h2_open_streams(&u->h2)==0)))return 0;
            return rc;
        }
    }
    return 0;
}

/* Копия строк узла в одном выделении: нужна, чтобы позже переоткрыть вторую связь (up_reopen).
 * 0 — готово, иначе -1 (нет памяти). */
/* Перечень один для копирования и для сравнения ключей пула. Сессии
 * с разными адресами, проверкой сертификата или обликом не делят связь. */
#define XH_STRINGS(n) &(n)->host, &(n)->type, &(n)->security, &(n)->sni, &(n)->fp, &(n)->pbk, \
    &(n)->sid, &(n)->path, &(n)->http_host, &(n)->headers, &(n)->service, &(n)->mode, \
    &(n)->pqv, &(n)->pcs, &(n)->pks, &(n)->vcn, &(n)->ech, &(n)->encryption, &(n)->packet_headers

int xh_same_node(const struct tr_node *a, const struct tr_node *b) {
    if (a->port != b->port || a->insecure != b->insecure || a->pad_set != b->pad_set ||
        a->pad_from != b->pad_from || a->pad_to != b->pad_to ||
        a->post_from != b->post_from || a->post_to != b->post_to) return 0;
    const char *const *left[] = { XH_STRINGS(a) }, *const *right[] = { XH_STRINGS(b) };
    for (size_t i = 0; i < sizeof left / sizeof *left; i++) {
        const char *x = *left[i], *y = *right[i];
        if (x != y && (!x || !y || strcmp(x, y))) return 0;
    }
    return 1;
}

char *xh_copy_node(struct tr_node *out, const struct tr_node *n, size_t extra) {
    *out = *n;
    const char **fields[] = { XH_STRINGS(out) };
    size_t cnt = sizeof fields / sizeof *fields, total = extra;
    for (size_t i = 0; i < cnt; i++) if (*fields[i]) total += strlen(*fields[i]) + 1;
    char *mem = malloc(total ? total : 1);
    if (!mem) return NULL;
    char *w = mem + extra;
    for (size_t i = 0; i < cnt; i++) {
        if (!*fields[i]) continue;
        size_t k = strlen(*fields[i]) + 1;
        memcpy(w, *fields[i], k);
        *fields[i] = w;
        w += k;
    }
    return mem;
}
#undef XH_STRINGS

static int node_keep(struct xh_request_state *x, const struct tr_node *n,
                     const struct xh_header_state *profile) {
    char *mem = xh_copy_node(&x->node, n, profile ? sizeof *profile : 0);
    if (!mem) return -1;
    if (profile) memcpy(mem, profile, sizeof *profile);
    free(x->node_mem);
    x->node_mem = mem;
    return 0;
}

/* Поднять вторую связь. Тот же путь установления, что и у основной: TCP, и дальше либо
 * ничего (security=none), либо Reality, либо обычный TLS с проверкой. ALPN — всегда h2. */
static int up_connect(struct transport *t, const struct tr_node *n, int timeout_s) {
    struct xh_up *u = &t->xh.up;
    memset(u, 0, sizeof(*u));
    int rc = tr_link_open(&u->link, n, "h2", timeout_s);
    if (rc) return rc;
    if (!u->link.plain && u->link.tls.alpn[0] && strcmp(u->link.tls.alpn, "h2") != 0) {
        tls13_free(&u->link.tls); close(u->link.fd); u->link.fd = -1;
        return TR_ENOH2;
    }
    /* Основная связь уже отдана циклу (xhttp_live) — вторая пишет так же, без ожидания сокета. */
    if (t->xh.live) tr_link_live(&u->link);
    return 0;
}

/* Открыть очередной запрос выгрузки. seq < 0 — постоянный поток stream-up (номера у него
 * нет), иначе номер куска packet-up. */
static int up_request(struct transport *t, long long seq, const unsigned char *raw, size_t length) {
    struct xh_state *x = &t->xh;
    struct xh_up *u = &x->up;
    struct h2_io io = { .ctx = u, .write = up_write, .read = up_read };
    int rc = xh_headers(&x->req, &u->h2, u->started ? NULL : &io,
                        seq < 0 ? XH_UP : XH_POST, raw, length);
    if (!rc) u->started = 1;
    return rc;
}

/* Поднять выгрузку, если она нужна этому режиму. Для stream-one не делает ничего: там
 * выгрузка идёт телом того же единственного запроса. */
static int up_open(struct transport *t, const struct tr_node *n, int timeout_s) {
    if (t->xh.req.mode == XH_STREAM_ONE) return 0;

    int rc = up_connect(t, n, timeout_s);
    if (rc) return rc;

    /* stream-up открывает свой POST сразу и держит его открытым до конца соединения: тело
     * этого запроса и есть канал наверх.
     *
     * packet-up НЕ открывает ничего заранее. Запрос там живёт ровно один кусок, и открыть
     * его до того, как кусок появился, значило бы держать на сервере пустую выгрузку —
     * причём с номером 0, который потом пришлось бы пропустить. Первый запрос откроется в
     * первой же отправке. */
    if (t->xh.req.mode == XH_STREAM_UP) return up_request(t, -1, NULL, 0);
    t->xh.req.seq = 0;
    return 0;
}

/* ---- транспорт ------------------------------------------------------------------------ */

/* scMaxEachPostBytes, когда узел его не объявил: умолчание Xray и клиента, и сервера. */
#define XH_POST_DEFAULT 1000000u

int xh_prepare(struct xh_request_state *x, const struct tr_node *n, enum xhttp_mode mode, char id[40]) {
    /* :authority так, как клиент Xray собирает URL: настройка host узла, иначе SNI (маскировочный
     * домен, которым прикрывается сервер), иначе адрес. Сервер с заданным host сравнивает его с
     * :authority и на любое другое имя отвечает 404 (hub.go). */
    const char *authority = n->http_host && n->http_host[0] ? n->http_host
                          : n->sni && n->sni[0] ? n->sni : n->host;
    char abuf[136];
    if (authority == n->host && strchr(authority, ':')) {   /* адрес IPv6 в :authority — в скобках */
        int count = snprintf(abuf, sizeof(abuf), "[%s]", authority);
        if (count < 0 || (size_t)count >= sizeof(abuf)) return H2_ETOOBIG;
        authority = abuf;
    }
    size_t authority_n = strlen(authority);
    if (authority_n >= sizeof(x->authority)) return H2_ETOOBIG;
    char path[320];

    /* Режим определяется ЗДЕСЬ, один раз: дальше он читается и при открытии потоков, и при
     * каждой отправке, и три независимых разбора строки разошлись бы. */
    x->mode = mode;
    struct xh_header_state profile = {0};
    int layout = sl_xh_headers_decode(n->headers, &profile.options);
    int with_headers = layout == SL_XH_HEADER;
    if (layout < 0 || (layout && (x->mode != XH_PACKET_UP || n->pad_to > 1000 ||
                                           n->pad_from > n->pad_to)))
        return H2_EPROTO;
    int query_session = layout == SL_XH_QUERY && profile.options.session[0];
    if (tr_xhttp_path(n->path, !with_headers && !query_session, path, sizeof path)) return H2_ETOOBIG;
    memcpy(x->authority, authority, authority_n + 1);
    x->pad_from = n->pad_from;
    x->pad_to = n->pad_to;
    /* Xray при нулевой верхней границе берёт 100…1000. Пустую
     * набивку его IsPaddingValid отклоняет даже при явном нуле. */
    x->pad_set = n->pad_set && n->pad_to;
    /* Предел тела POST: диапазон scMaxEachPostBytes узла; не объявлен — умолчание Xray, 1000000
     * (сервер на тело больше своего предела отвечает 413). Размер каждого POST выбирается при его
     * отправке (post_pick). */
    x->post_min = n->post_to ? n->post_from : XH_POST_DEFAULT;
    x->post_max = n->post_to ? n->post_to : XH_POST_DEFAULT;
    if (with_headers && x->post_max > XH_HEADER_PAYLOAD) x->post_max = XH_HEADER_PAYLOAD;
    if (x->post_min > x->post_max) x->post_min = x->post_max;
    x->node_mem = NULL;

    if (getrandom(&x->post_rng, sizeof x->post_rng, 0) != (ssize_t)sizeof x->post_rng)
        x->post_rng = (uint64_t)(uintptr_t)x ^ 0x9E3779B97F4A7C15ull;

    if (mode != XH_STREAM_ONE) {
        if (!*id && (profile.options.id_len ? query_id(id, &profile.options) : session_id(id, 40)))
            return H2_EIO;
        strcpy(profile.session, id);
    }
    const char *suffix = with_headers ? xhttp_query(n) : query_session ? "" : id;
    if (snprintf(x->up_path, sizeof x->up_path, "%s%s", path, suffix) >= (int)sizeof x->up_path)
        return H2_ETOOBIG;
    if (node_keep(x, n, layout ? &profile : NULL)) return TR_ESOCK;
    /* Прямой вызов транспорта может обойти разбор подписки. Для установщика
     * связи отсутствие SNI представлено пустой строкой. */
    if (!x->node.sni) x->node.sni = "";
    return 0;
}

/* Общий код запросов для выделенной и разделяемой связи. */
int xh_headers(struct xh_request_state *x, struct h2 *h, const struct h2_io *io,
               enum xh_request_kind kind, const unsigned char *data, size_t n) {
    if (kind == XH_DOWN && x->mode != XH_STREAM_ONE) {
        if (header_state(x)) return header_packet(x, h, io, 0, NULL, 0);
        return body_request(x, h, io, -1, 0);
    }
    if (kind == XH_POST) {
        if (header_state(x)) return header_packet(x, h, io, x->seq, data, n);
        return body_request(x, h, io, (long long)x->seq, n);
    }
    char target[512];
    int k = snprintf(target, sizeof target, "%s%s", x->up_path, xhttp_query(&x->node));
    if (k < 0 || (size_t)k >= sizeof target) return H2_ETOOBIG;
    return xh_request(&x->node, h, io, x, target, H2_POST, NULL);
}

static int xhttp_open(struct transport *t, const struct tr_node *n, int timeout_s) {
    struct xh_state *x = &t->xh;
    x->up.link.fd = x->zombie_fd = -1;
    x->open_timeout = timeout_s;
    char id[40] = "";
    int rc = xh_prepare(&x->req, n, xhttp_mode_of(n), id);
    if (rc) return rc;
    struct h2_io io = { .ctx = &t->link, .write = tr_link_write, .read = tr_link_read };
    rc = xh_headers(&x->req, &t->h2, &io, XH_DOWN, NULL, 0);
    if (x->req.mode == XH_STREAM_ONE) { free(x->req.node_mem); x->req.node_mem = NULL; }
    return rc ? rc : up_open(t, n, timeout_s);
}

/* packet-up: нижняя граница размера POST — меньшее из post_min и окна потока (окно каждого нового
 * потока — peer_init_win, и POST больше него не уйдёт), см. post_pick. До первого запроса окно —
 * умолчательные 65535. 0 — предела нет. */
static size_t post_floor(const struct xh_state *x) {
    if (!x->req.post_max) return 0;
    size_t lo = x->req.post_min && x->req.post_min < x->req.post_max ? x->req.post_min : x->req.post_max;
    long win = x->up.started ? x->up.h2.peer_init_win : 65535;
    if (!header_state(&x->req) && win > 0 && (size_t)win < lo) lo = (size_t)win;
    return lo;
}

/* packet-up: размер очередного POST — равномерно в [post_min, post_max], как делает клиент Xray
 * (RandomRange на каждый запрос), но не больше окна потока. xorshift64*: на каждый POST системный
 * вызов getrandom не нужен, а случайность здесь — не секрет, а форма трафика. 0 — предела нет. */
static size_t post_pick(struct xh_state *x) {
    if (!x->req.post_max) return 0;
    size_t lo = post_floor(x);
    size_t hi = x->req.post_max;
    long win = x->up.started ? x->up.h2.peer_init_win : 65535;
    if (!header_state(&x->req) && win > 0 && (size_t)win < hi) hi = (size_t)win;
    if (hi <= lo) return lo;
    uint64_t r = x->req.post_rng ? x->req.post_rng : 0x9E3779B97F4A7C15ull;
    r ^= r >> 12; r ^= r << 25; r ^= r >> 27;
    x->req.post_rng = r;
    return lo + (size_t)((r * 0x2545F4914F6CDD1Dull) >> 11) % (hi - lo + 1);
}

/* packet-up: сколько все куски записи могут нести вместе (окно соединения). */
static long packet_conn_room(const struct xh_up *u) {
    if (!u->started) return 65535;
    return u->h2.send_win_conn > 0 ? u->h2.send_win_conn : 0;
}

/* packet-up: насколько вперёд от самого старого неотвеченного куска может уйти новый, в кусках.
 * Сервер берёт каждый POST в своей горутине и ставит куски по порядку seq, держа не больше
 * scMaxBufferedPosts (умолчание 30) за пропавшим; сверх этого он рвёт соединение без ошибки HTTP
 * («packet queue is too large», upload_queue.go), и поток просто кончается. Посланные вплотную,
 * наши куски под нагрузкой туда доходили: одна медленная горутина — это дыра, и всё, что ушло
 * тем временем, копится за ней. Ограничить число неотвеченных кусков мало: поздние отвечаются и
 * освобождают места, а дыра остаётся. Поэтому предел — окно по seq, как в TCP: ни один кусок не
 * дальше PACKET_INFLIGHT от самого старого неотвеченного. Восемь — с большим запасом до умолчания
 * сервера и ниже даже сниженного. */
#define PACKET_INFLIGHT 16

/* Закрыл ли сервер связь выгрузки (FIN, обрыв): читать на ней уже нечего, и ответы, которых
 * нет, не придут. */
static int up_hung(const struct xh_up *u) {
    if (!u->link.plain && tls13_has_record(&u->link.tls)) return 0;   /* ещё есть что слить */
    struct pollfd p = { .fd = u->link.fd, .events = POLLIN | POLLRDHUP };
    return poll(&p, 1, 0) > 0 && (p.revents & (POLLRDHUP | POLLHUP | POLLERR));
}

/* Сколько кусков ещё можно послать, пока окно по seq не заполнено (см. PACKET_INFLIGHT). Номера
 * потоков растут на два за кусок. */
static long packet_slots(const struct xh_up *u) {
    if (!u->started) return PACKET_INFLIGHT;
    /* После GOAWAY новых запросов на этой связи не будет: пока на неё ещё идут ответы, мест нет
     * (их доберёт слив), а когда ответы кончились — связь переоткроется (up_reopen) и места новые. */
    if (u->h2.goaway)
        return h2_open_streams(&u->h2) > 0 && !up_hung(u) ? 0 : PACKET_INFLIGHT;
    uint32_t oldest = h2_oldest_open(&u->h2);
    if (!oldest) return PACKET_INFLIGHT;
    long ahead = (long)(u->h2.sid - oldest) / 2 + 1;   /* кусков от самого старого до последнего */
    return ahead >= PACKET_INFLIGHT ? 0 : PACKET_INFLIGHT - ahead;
}

/* packet-up: сколько несёт запрос следующего куска. До первого запроса окна — умолчательные
 * 65535. */
static long packet_room(const struct xh_up *u) {
    if (!u->started) return 65535;
    if (packet_slots(u) <= 0) return 0;
    const struct h2 *h = &u->h2;
    int32_t r = h->send_win_conn < h->peer_init_win ? h->send_win_conn : h->peer_init_win;
    return r > 0 ? r : 0;
}

/* Переоткрыть вторую связь после GOAWAY: новых запросов сервер на ней не примет, а поток
 * (сессия) у него живёт отдельно от связи — по идентификатору в пути, — поэтому куски идут дальше
 * с тем же seq. Зовётся, когда неотвеченных кусков на старой связи нет: закрытие её раньше
 * выбросило бы ответы, которые сервер ещё доотдаёт, и кусок, который он собирался принять. */
static int up_reopen(struct transport *t) {
    struct xh_state *x = &t->xh;
    if (!x->req.node_mem) return H2_ERESET;             /* узла нет — переоткрывать нечем */
    struct xh_up *u = &x->up;
    /* Прежний дескриптор остаётся открытым, пока не поднята новая связь, и закрывается позже (zombie_fd). */
    if (x->zombie_fd >= 0) close(x->zombie_fd);
    x->zombie_fd = u->link.fd;
    x->zombie_seen = 0;
    u->link.fd = -1;
    outq_free(&u->link.oq);
    if (!u->link.plain) tls13_free(&u->link.tls);
    u->link.tls.ready = 0;
    u->started = 0;
    return up_connect(t, &x->req.node, x->open_timeout);
}

static int xhttp_write(struct transport *t, const unsigned char *d, size_t n) {
    struct xh_state *x = &t->xh;
    /* Отказ, прочитанный слежкой за второй связью: кусок потерян, и поток за ним цел уже не
     * будет (I-219) — тот же ответ, что дал бы слив внутри этой отправки. */
    if (x->drain_err) { int e = x->drain_err; x->drain_err = 0; return e; }
    switch (x->req.mode) {
        case XH_STREAM_ONE:
            return h2_write(&t->h2, d, n);
        case XH_STREAM_UP: {
            /* Один длинный POST на всё соединение: пишем в него и попутно забираем то, что
             * сервер успел ответить. Закрытое окно может значить лишь непрочитанный
             * WINDOW_UPDATE: слить и попробовать ещё раз, прежде чем отказывать. */
            int rc = h2_write(&x->up.h2, d, n);
            if (rc == H2_EWINDOW) {
                int err = up_drain(x);
                if (err) return err;
                rc = h2_write(&x->up.h2, d, n);
            }
            int dr = up_drain(x);
            return rc ? rc : dr;
        }
        case XH_PACKET_UP: {
            /* Кусок = отдельный запрос: открыть, записать, закрыть свою половину.
             *
             * БЕЗ НАКОПЛЕНИЯ. Xray собирает мелкие записи в куски до мегабайта и
             * прямо пишет, что без этого полоса «крайне ограничена». У нас копить
             * нечем: накопитель требует срока сброса, то есть таймера или своего
             * потока на каждое соединение, — а туннель зовёт отправку сам и о
             * времени ничего не знает. Поэтому один запрос на один вызов, и это
             * честная плата за режим, который выбирают тогда, когда другие не
             * проходят вовсе.
             *
             * Сервер отвечает 413 на тело POST больше своего scMaxEachPostBytes: запись уходит кусками,
             * каждый — случайного размера в [post_min, post_max] узла (post_pick), как у клиента Xray.
             * «Всё или ничего» по-прежнему верно (контракт h2_write, на который опирается Vision
             * выше): окна проверяются для всей записи до открытия первого куска, окно соединения —
             * для суммы, окно каждого нового потока — для одного куска. Число кусков заранее
             * неизвестно (размеры случайны), поэтому места считаются по худшему: все куски
             * наименьшего размера. */
            /* Связь выгрузки закрыта сервером (GOAWAY): ждём ответов на то, что уже ушло, потом
             * поднимаем новую. Пока ответы идут — «нет места», как и при полном окне: клиент
             * повторит запись, а слежка за связью (aux_drain) разбудит цикл. */
            /* Слив до проверки: GOAWAY, лежащий в сокете непрочитанным, иначе не виден, и кусок
             * ушёл бы на поток сверх last_stream_id — сервер его молча отбросит. Запрос на кусок
             * дороже одного poll, так что цена здесь пренебрежима. */
            if (!n) return 0;
            if (x->up.started) {
                int pre = up_drain(x);
                if (pre) return pre;        /* отказ на прошлый кусок (I-219): поток уже не цел */
            }
            if (x->up.started && x->up.h2.goaway) {
                if (h2_open_streams(&x->up.h2) > 0) {
                    if (!up_hung(&x->up)) return H2_EWINDOW;
                    /* Связь закрыта, а на часть кусков ответа нет: сервер мог их не принять, и
                     * переоткрытие выдало бы дыру в потоке за целый. Честный отказ. */
                    return H2_ERESET;
                }
                int rr = up_reopen(t);
                if (rr) return rr;
            }
            size_t floor_sz = post_floor(x);
            size_t piece = floor_sz && floor_sz < n ? floor_sz : n;
            /* Куски этой записи обязаны уместиться среди неотвеченных; запись, которой одной нужно
             * больше PACKET_INFLIGHT (крошечный scMaxEachPostBytes), никого не ждёт. */
            size_t pieces = 1 + (n - 1) / piece;
            int in_headers = header_state(&x->req) != NULL;
#define PACKET_FITS() ((in_headers || ((long)piece <= packet_room(&x->up) && \
                                      (long)n <= packet_conn_room(&x->up))) && \
                       ((size_t)packet_slots(&x->up) >= pieces || \
                        (pieces > PACKET_INFLIGHT && !h2_open_streams(&x->up.h2))))
            if (!PACKET_FITS()) {
                int err = up_drain(x);
                if (err) return err;
            }
            if (!PACKET_FITS()) return H2_EWINDOW;
#undef PACKET_FITS
            int rc = 0;
            for (size_t off = 0; off < n && !rc; ) {
                size_t m = post_pick(x);
                if (!m || m > n - off) m = n - off;
                rc = up_request(t, (long long)x->req.seq, d + off, m);
                if (!rc && !in_headers) rc = h2_write(&x->up.h2, d + off, m);
                if (!rc && !in_headers) rc = h2_end_stream(&x->up.h2);
                if (!rc) x->req.seq++;
                /* «Всё или ничего»: окна проверены до первого куска, но если запись всё же
                 * отказала «окно закрыто» ПОСЛЕ того, как часть кусков ушла, повторять её целиком
                 * нельзя — первые куски дошли бы дважды, и поток сервера разошёлся бы с клиентским.
                 * Это уже не «повторите», а обрыв (I-543). */
                if (rc == H2_EWINDOW && off) rc = H2_EIO;
                off += m;
            }
            int dr = up_drain(x);
            return rc ? rc : dr;
        }
    }
    return h2_write(&t->h2, d, n);
}

static int xhttp_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    return h2_read(&t->h2, d, cap, got);
}

/* Самоуказателей ДВА: у загрузки (h2.io.ctx — основная связь) и у выгрузки (up.h2.io.ctx —
 * вторая связь; для stream-up он ставится ещё до переезда, внутри открытия). Пока чинился
 * только первый, выгрузка соединения, взятого из пула запасных, уезжала через вторую связь
 * чужой запасной сессии, которая тут же заводилась в том же слоте. */
static void xhttp_moved(struct transport *t) {
    t->h2.io.ctx = &t->link;
    t->xh.up.h2.io.ctx = &t->xh.up;
}

/* Вторая связь и прежний сокет после GOAWAY. Свободный дескриптор равен -1. */
static void xhttp_close(struct transport *t) {
    struct xh_up *u = &t->xh.up;
    if (t->xh.zombie_fd >= 0) close(t->xh.zombie_fd);
    t->xh.zombie_fd = -1;
    if (u->link.fd >= 0) close(u->link.fd);
    u->link.fd = -1;
    outq_free(&u->link.oq);
    if (!u->link.plain) tls13_free(&u->link.tls);
    u->link.tls.ready = 0;
    u->started = 0;
    free(t->xh.req.node_mem);
    t->xh.req.node_mem = NULL;
}

/* Конец ответа уже известен, а сказать о нём можно только следующим чтением (причина — у grpc_pending в
 * trgrpc.c): иначе цикл туннеля не звал бы его, пока сокет молчит. Смотрим на поток ЗАГРУЗКИ (t->h2):
 * ответы на куски выгрузки (up.h2) законно кончаются на каждом куске. */
static int xhttp_pending(const struct transport *t) { return t->h2.done || t->h2.pend_err; }

/* Что примет xhttp_write сейчас, по режимам: те же окна, которые он проверяет.
 *
 * stream-up и packet-up выгружают по своей связи, которую цикл туннеля не наблюдает: он читает
 * только связь загрузки. WINDOW_UPDATE сервера для выгрузки читал лишь up_drain после записи, и
 * когда окно клиента стало выбираться по месту (dialer_ops.room), закрытое место значило «нет
 * записей», то есть «нет чтений», и место оставалось закрытым: выгрузка stream-up падала с 3 ГБ до
 * 14 МБ за 20 с. Поэтому низкое место сначала сливает связь выгрузки, а потом сообщается. */
#define UP_ROOM_LOW 65536
static long xhttp_room_win(struct transport *t);
static long xhttp_room(struct transport *t) {
    long r = xhttp_room_win(t);
    /* При закрытом окне тоже даём отправителю забрать ошибку. */
    if (t->xh.drain_err) return 65535;
    /* Обратное давление второй связи (живая запись): очередь выгрузки не растёт выше TR_OUT_HIWAT. */
    size_t p = t->xh.up.started ? tr_link_pending(&t->xh.up.link) : 0;
    if (p) {
        long cap = p >= TR_OUT_HIWAT ? 0 : (long)(TR_OUT_HIWAT - p);
        if (cap < r) r = cap;
    }
    return r;
}

/* Пересчёт окна тоже читает ответы. Отказ должна увидеть ближайшая запись. */
static void room_drain(struct xh_state *x) {
    if (!x->drain_err) x->drain_err = up_drain(x);
}

static long xhttp_room_win(struct transport *t) {
    struct xh_state *x = &t->xh;
    switch (x->req.mode) {
        case XH_STREAM_ONE: return h2_room(&t->h2);
        case XH_STREAM_UP:
            if (h2_room(&x->up.h2) < UP_ROOM_LOW) room_drain(x);
            return h2_room(&x->up.h2);
        case XH_PACKET_UP: {
            /* В БАЙТАХ, которые несут свободные места под куски, а не окно HTTP/2: окно бывает в
             * мегабайты, а неотвеченных кусков может быть лишь PACKET_INFLIGHT. Получив окно, клиент
             * слал куда больше, чем брали места, и каждый отказанный сегмент ждал таймаута повторной
             * передачи (11 МБ выгружено за 20 с). Место считается по наименьшему куску диапазона
             * (post_floor): запись не больше места занимает не больше свободных мест, как бы ни
             * выпали случайные размеры; без предела у узла — по 64 КБ, окну по умолчанию. */
            if (packet_room(&x->up) < UP_ROOM_LOW || packet_slots(&x->up) <= PACKET_INFLIGHT / 2)
                room_drain(x);
            long slots = packet_slots(&x->up);
            if (header_state(&x->req)) return slots > 0 ? slots * (long)post_floor(x) : 0;
            long r = packet_room(&x->up);
            size_t fl = post_floor(x);
            long per = fl ? (long)fl : 65536;
            if (slots < 0) slots = 0;
            if (r > slots * per) r = slots * per;
            if (r > packet_conn_room(&x->up)) r = packet_conn_room(&x->up);
            return r;
        }
    }
    return h2_room(&t->h2);
}

/* Вторая связь под наблюдение цикла туннеля.
 *
 * Ответы на выгрузку приходят по ней, а цикл ждёт события только основного сокета. Освободившееся
 * место (ответ на кусок packet-up, WINDOW_UPDATE stream-up) без этого замечалось, лишь когда цикл
 * просыпался по чужому поводу — пакету клиента, — а клиент, которому отказано в окне, молчит до
 * своего таймера: выгрузка packet-up шла кусками «окно, пауза» (8-10 Мбит/с при 150 у stream-up).
 * Теперь ответ будит цикл сам: он сливает связь и, если место выросло, шлёт клиенту окно. */
static int xhttp_aux_fd(const struct transport *t) {
    struct xh_state *x = &((struct transport *)t)->xh;
    if (x->zombie_fd >= 0) {
        if (x->zombie_seen) { close(x->zombie_fd); x->zombie_fd = -1; }
        else x->zombie_seen = 1;
    }
    if (x->req.mode == XH_STREAM_ONE || !x->up.started || x->up.link.fd < 0) return -1;
    return x->up.link.fd;
}

static int xhttp_aux_drain(struct transport *t) {
    struct xh_state *x = &t->xh;
    int rc = up_drain(x);
    /* Отказ не теряем: он останется записи. Читать эту связь дальше незачем — сломанная, она
     * иначе будила бы цикл на каждом витке. */
    if (rc && !x->drain_err) x->drain_err = rc;
    if (rc) return rc;
    /* Закрытая сервером связь читается всегда (конец потока): будить цикл ею бесконечно нельзя. */
    if (up_hung(&x->up)) {
        if(x->req.mode==XH_STREAM_UP && (x->up.link.live & TR_LINK_WRITE_END) &&
           x->up.h2.done && !x->up.h2.why[0] && !x->up.h2.pend_err)return -1;
        /* Предел запросов на соединение (GOAWAY) при отвеченных кусках — не конец: поднимаем
         * связь заново, и цикл подхватит новый дескриптор (aux_fd). Иначе слежка за выгрузкой
         * снялась бы навсегда, и ответы снова читались бы только попутно с отправкой. */
        if (x->req.mode == XH_PACKET_UP && x->up.h2.goaway && h2_open_streams(&x->up.h2) == 0 &&
            up_reopen(t) == 0)
            return 0;
        if ((x->req.mode == XH_STREAM_UP ||
             (x->req.mode == XH_PACKET_UP && h2_open_streams(&x->up.h2) > 0)) && !x->drain_err)
            x->drain_err = H2_ERESET;
        return -1;
    }
    return 0;
}

/* Что связь выгрузки не успела отдать сокету (живая запись): цикл ставит на неё EPOLLOUT, иначе остаток ждал бы
 * ответа сервера, а сервер ждёт этот остаток. */
static size_t xhttp_aux_pending(const struct transport *t) {
    const struct xh_state *x = &t->xh;
    if (x->req.mode == XH_STREAM_ONE || !x->up.started || x->up.link.fd < 0) return 0;
    return tr_link_pending(&x->up.link);
}

/* Основная связь отдана циклу (transport_live): вторая — тоже, и поднятая позже — тоже. */
static void xhttp_live(struct transport *t) {
    t->xh.live = 1;
    /* По открытой связи, а не по started: packet-up открывает связь заранее, а первый запрос — с первым куском,
     * и связь без запроса оставалась бы с блокирующей записью. */
    if (t->xh.req.mode != XH_STREAM_ONE && t->xh.up.link.fd >= 0)
        tr_link_live(&t->xh.up.link);
}

const struct transport_ops tr_xhttp = {
    .name = "xhttp", .alpn = "h2", .zc = 0,
    .open = xhttp_open, .write = xhttp_write, .read = xhttp_read,
    .moved = xhttp_moved, .close = xhttp_close, .pending = xhttp_pending,
    .room = xhttp_room,
    .aux_fd = xhttp_aux_fd, .aux_drain = xhttp_aux_drain, .aux_pending = xhttp_aux_pending,
    .big_write = xhttp_big_write, .live = xhttp_live,
};
