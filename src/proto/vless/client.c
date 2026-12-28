/* Соединение с узлом VLESS/Reality: от TCP до проверки «нас признали».
 *
 * Ключевая мысль этого файла: у Reality нет отрицательного ответа. Сервер, не узнавший
 * клиента, не отвечает отказом — он проксирует соединение на настоящий сайт, которым
 * прикрывается. Значит рукопожатие может пройти полностью, ключи сойтись, TLS
 * установиться, и всё равно это будет чужой сайт, а не туннель.
 *
 * Отличить одно от другого можно только по первому байту ответа VLESS: сервер отвечает
 * версией 0, а настоящий сайт пришлёт что угодно другое — HTTP, HTML, редирект. Поэтому
 * vless_probe() ниже и есть единственная честная проверка узла, и именно её использует
 * сторож вместо пинга.
 *
 * Установление соединения (TCP по всем адресам, security, транспорты) — в proto/transport: от
 * VLESS в нём не зависит ничего. Здесь то, что знает про VLESS: узел подписки как параметры
 * транспорта и проверка узла запросом VLESS.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <time.h>

#include "vless.h"
#include "vless_proto.h"
#include "vision.h"
#include "client.h"
/* Узел глазами транспорта (sl_tr_node) — общий с модулем steer-proxy. */
#include "sublink.h"

/* Полное установление: TCP + безопасность + транспорт. Возвращает 0 и заполняет conn. */
int vless_connect(const struct vless_node *node, struct transport *conn, int timeout_s) {
    struct tr_node tn;
    sl_tr_node(node, &tn);
    return transport_open(conn, &tn, timeout_s);
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Проверка узла: единственный способ узнать, признал ли нас Reality.
 *
 * Просим у сервера соединение с заведомо живым адресом и смотрим на ПЕРВЫЙ БАЙТ ответа.
 * Версия 0 — это ответ VLESS, то есть сервер наш. Что угодно другое означает, что нас не
 * признали и мы разговариваем с настоящим сайтом: соединение при этом рабочее, страница
 * откроется, и без этой проверки узел выглядел бы полностью здоровым.
 *
 * Обращаемся к чужому адресу и ждём хоть какой-то ответ: признания запроса сервером мало:
 * за заголовком должны прийти данные от цели. Побочно это и есть
 * измерение задержки — тот же путь, по которому пойдёт настоящий трафик. */

/* КУДА ПРОСИТЬСЯ — ДВА АДРЕСА, А НЕ ОДИН, И ЭТО НЕ ПЕРЕСТРАХОВКА.
 *
 * Здесь была единственная зашитая цель 1.1.1.1:80. Узел, который её не пропускает —
 * провайдер сервера её блокирует, у хостера свой DNS на этом адресе, у самого сервера
 * правило на 1.1.1.1, — не отвечал ничем, проба возвращала «сервер не прислал данных»,
 * и узел браковался ЦЕЛИКОМ. Дальше по цепочке это стоило дорого: автоматический режим
 * вызывает пробу для каждого узла и негодный пропускает, cmd_vless возвращает 1, при
 * on_fail=drop (умолчание) канал просто стоит. Тот же самый узел, выбранный номером
 * вручную, берётся без пробы и работает — отсюда дословное «с автоматическим режимом
 * ничего не загружается, приходится выбирать вручную».
 *
 * У сторожа выходов рядом (failover.c) две цели с того самого дня, и причина там записана
 * теми же словами: один адрес может быть недоступен именно в этом туннеле, и тогда
 * здоровый путь выглядит мёртвым. Здесь ровно тот же случай, только цена выше — сторож
 * переключает выход, а проба вычёркивает узел из подбора.
 *
 * Вторая цель пробуется ТОЛЬКО тогда, когда виновата может быть цель: соединение с
 * сервером состоялось, а данных в ответ не пришло. Отказ рукопожатия и отказ Reality
 * (маскировочный сайт вместо туннеля) — свойства узла, повторять их со второй целью
 * значило бы удваивать время подбора на всех мёртвых узлах подписки. */
/* Только оператор задаёт резервный домен. Запрос уходит через VLESS, без
 * резолвинга на роутере. Число соединений и бюджет остаются прежними. */
static int probe_domain(const char *s) {
    size_t label = 0, i = 0;
    int dot = 0, alpha = 0;
    for (; s[i]; i++) {
        unsigned char c = s[i];
        if (i >= 253) return 0;
        if (c == '.') {
            if (!label || s[i - 1] == '-') return 0;
            label = 0;
            dot = 1;
            continue;
        }
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) alpha = 1;
        else if (!(c >= '0' && c <= '9') && !(label && c == '-')) return 0;
        if (++label > 63) return 0;
    }
    return dot && alpha && label && s[i - 1] != '-';
}

/* Строка статуса может пересекать границы чтений и кадров Vision.
 * Храним только префикс и ждём CRLF в пределах 512 байт. */
struct probe_status { size_t n; char prefix[13]; int cr; };
static int status_feed(struct probe_status *st, const unsigned char *p, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (st->cr) return p[i] == '\n' && st->n >= sizeof st->prefix &&
            (!memcmp(st->prefix, "HTTP/1.1 204 ", 13) || !memcmp(st->prefix, "HTTP/1.0 204 ", 13)) ? 1 : -1;
        if (p[i] == '\r') { st->cr = 1; continue; }
        if (st->n == 512 || p[i] < 32 || p[i] == 127) return -1;
        if (st->n < sizeof st->prefix) st->prefix[st->n] = (char)p[i];
        st->n++;
    }
    return 0;
}

struct probe_target { unsigned char ip[4]; const char *host; int domain; };
static const struct probe_target PROBE_TARGETS[] = {
    { { 1, 1, 1, 1 }, "1.1.1.1", 0 },
    { { 8, 8, 8, 8 }, "8.8.8.8", 0 },
};

static int probe_once(const struct vless_node *node, int timeout_s, int connect_s, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms,
                      const struct probe_target *tg, int *connected, int (*cancel)(void *), void *cancel_arg);

int vless_probe(const struct vless_node *node, int timeout_s, char *why, size_t why_n) {
    return vless_probe_timed(node, timeout_s, why, why_n, NULL, NULL, NULL);
}

static int probe_targets(const struct vless_node *node, int timeout_s, int connect_s, char *why, size_t why_n,
                         int *handshake_ms, int *ttfb_ms, int *target_miss,
                         int (*cancel)(void *), void *cancel_arg) {
    int rc = TR_EIO;
    *target_miss = 0;
    for (size_t i = 0; i < sizeof(PROBE_TARGETS) / sizeof(PROBE_TARGETS[0]); i++) {
        if (cancel && cancel(cancel_arg)) {
            snprintf(why, why_n, "путь к узлу изменился");
            return TR_EIO;
        }
        struct probe_target tg = PROBE_TARGETS[i];
        if (i == 1) {
            const char *host = getenv("STEER_VLESS_PROBE_204");
            if (host && *host) {
                if (!probe_domain(host)) {
                    snprintf(why, why_n, "STEER_VLESS_PROBE_204: invalid host");
                    return TR_EIO;
                }
                tg.host = host;
                tg.domain = 1;
            }
        }
        int connected = 0;
        rc = probe_once(node, timeout_s, connect_s, why, why_n, handshake_ms, ttfb_ms,
                        &tg, &connected, cancel, cancel_arg);
        if (rc == 0 || rc == VLESS_CONN_EREJECTED || rc == VLESS_CONN_EBADUUID || rc == TR_EVENCAUTH) {
            *target_miss = 0;
            return rc;
        }
        /* Вторая попытка не отменяет состоявшийся транспорт первой. Для
         * plaintext один TCP connect не доказывает UUID, но и молчание цели
         * не доказывает отказ узла. Явный отказ выше остаётся ошибкой. */
        if (!connected) return rc;
        *target_miss = 1;
    }
    return rc;
}

int vless_probe_timed(const struct vless_node *node, int timeout_s, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms, int *target_miss) {
    int miss;
    return probe_targets(node, timeout_s, timeout_s, why, why_n, handshake_ms, ttfb_ms,
                         target_miss ? target_miss : &miss, NULL, NULL);
}

int vless_probe_health(const struct vless_node *node, int timeout_s, char *why, size_t why_n,
                       int (*cancel)(void *), void *cancel_arg) {
    int miss;
    int rc = probe_targets(node, timeout_s, timeout_s, why, why_n, NULL, NULL, &miss, cancel, cancel_arg);
    if (miss) {
        snprintf(why, why_n, "транспорт отвечает, проверочные цели не подтверждены");
        return 1;
    }
    /* Закрытие ДО готового транспорта — отказ узла. EOF/RST после запроса к
     * цели попадает в miss и ничего не доказывает о доступности узла. */
    switch (rc) {
    case TR_EREFUSED: case TLS13_ECLOSED: case TR_ECLOSED:
    case TR_ENOH1: case TR_ENOH2: case TR_EUPSTATUS: case TR_ENOUPGRADE: case TR_EWSACCEPT:
    case VLESS_CONN_EREJECTED: case TR_EVENCAUTH:
        return VLESS_PROBE_REFUSED;
    default:
        return rc;
    }
}

int vless_probe_recover(const struct vless_node *node, char *why, size_t why_n) {
    int miss;
    return probe_targets(node, 8, 1, why, why_n, NULL, NULL, &miss, NULL, NULL);
}

static int probe_once(const struct vless_node *node, int timeout_s, int connect_s, char *why, size_t why_n,
                      int *handshake_ms, int *ttfb_ms,
                      const struct probe_target *tg, int *connected, int (*cancel)(void *), void *cancel_arg) {
    if (handshake_ms) *handshake_ms = -1;
    if (ttfb_ms) *ttfb_ms = -1;
    *connected = 0;

    struct transport c;
    int64_t t0 = now_ms();
    int rc = vless_connect(node, &c, connect_s);
    if (rc) {
        snprintf(why, why_n, "%s", vless_strerror(rc));
        return rc;
    }
    if (handshake_ms) *handshake_ms = (int)(now_ms() - t0);
    *connected = 1;

    unsigned char uuid[16];
    if (vless_uuid_parse(node->uuid, uuid) != 0) {
        transport_close(&c);
        snprintf(why, why_n, "UUID неразборчив");
        return VLESS_CONN_EBADUUID;
    }

    /* Сначала собираем запрос, после отправки используем тот же буфер
     * для ответа. Размер задаёт транспорт: HTTP/2 отдаёт целую запись TLS. */
    static __thread unsigned char buf[VLESS_MIN_RECV_CAP];
    size_t req_n = vless_build_request(uuid, VLESS_CMD_TCP, tg->domain ? tg->host : NULL, tg->ip, 80,
                                       node->flow, buf, sizeof buf);
    if (!req_n) { transport_close(&c); snprintf(why, why_n, "заголовок не собрался"); return TR_EIO; }

    /* Минимальный HTTP-запрос вместе с заголовком: сервер не отвечает, пока не получит
     * данные для пересылки, и без них проверка ждала бы до таймаута. */
    char http[384];
    int http_n = snprintf(http, sizeof(http),
                          "GET /%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
                          tg->domain ? "generate_204" : "", tg->host);
    if (http_n <= 0 || (size_t)http_n >= sizeof http || (size_t)http_n > sizeof buf - req_n) {
        transport_close(&c);
        snprintf(why, why_n, "запрос HTTP не собрался");
        return TR_EIO;
    }

    /* Заголовок VLESS и данные с Vision — РАЗНЫЕ вещи, и порядок здесь не произволен.
     *
     * Заголовок уходит сырым, сразу за ним первый кадр Vision с данными. В Xray это видно
     * по XtlsPadding: обёртка применяется к буферам ДАННЫХ, а комментарий «we do a long
     * padding to hide vless header» означает, что заголовок прячет набивка СЛЕДУЮЩЕГО
     * кадра, попадая с ним в одну TLS-запись — а не что заголовок лежит внутри кадра.
     *
     * Первая версия заворачивала заголовок внутрь кадра. Сервер тогда читал UUID (он
     * совпадал), брал следующие 5 байт как команду и длины — а там была версия VLESS и
     * начало UUID из заголовка. Длины выходили бессмысленные, и сервер закрывал
     * соединение: read возвращал -11, то есть выглядело как отказ по ключу. */
    struct vision vis;
    if (node->flow[0]) {
        vision_init(&vis, uuid);
        size_t fn = vision_wrap(&vis, (const unsigned char *)http, (size_t)http_n,
                                buf + req_n, sizeof buf - req_n);
        if (!fn) { transport_close(&c); snprintf(why, why_n, "кадр Vision не собрался"); return TR_EIO; }
        req_n += fn;
    } else {
        memcpy(buf + req_n, http, (size_t)http_n);
        req_n += (size_t)http_n;
    }
    rc = transport_write(&c, buf, req_n);
    if (rc) { transport_close(&c); snprintf(why, why_n, "запрос не ушёл: %s", vless_strerror(rc)); return rc; }
    int64_t t_sent = now_ms();

    struct vless_response_stream response = {0};
    size_t received = 0;
    /* Ждём данных ПО ЧАСАМ, а не заданным числом попыток.
     *
     * Ноль байт от чтения означает «пока нечего», и причин тому две: служебный кадр
     * HTTP/2 (SETTINGS, WINDOW_UPDATE) или запись, которая ещё не приехала целиком. Чтение
     * записей неблокирующее — оно обязано таким быть, потому что в туннеле один цикл на все
     * соединения, — поэтому восемь попыток подряд проходили за микросекунды, ещё до того
     * как ответ вообще успевал прийти по сети.
     *
     * Стоило это дорого: проба объявляла «сервер не прислал данных» на полностью рабочем
     * узле. Туннель при этом работал, потому что при заданном номере узла он пробу не
     * вызывает вовсе, — и расхождение между «узел не проходит проверку» и «через узел идёт
     * трафик» выглядело как что угодно, кроме ошибки в самой проверке. Проверено на своём
     * Reality-сервере (tests/run-reality.sh): сервер отвечал, в его логе видно и разбор
     * нашего кадра Vision, и отправленный нам ответ.
     *
     * Ждём на сокете, а не в холостом цикле: иначе это те же микросекунды, только дороже. */
    int64_t rx_deadline = t_sent + (int64_t)(timeout_s > 0 ? timeout_s : 8) * 1000;
    struct probe_status status = {0};
    int verdict = 0;
    int pr = VLESS_EAGAIN;
    while (now_ms() < rx_deadline && !(cancel && cancel(cancel_arg))) {
        size_t got;
        rc = transport_read(&c, buf, sizeof(buf), &got);
        if (rc) break;
        if (got) {
            /* TTFB — первый байт, даже если остальной заголовок придёт позже.
             * Заголовок идёт до данных Vision и может пересекать границы чтений. */
            if (!received && ttfb_ms) *ttfb_ms = (int)(now_ms() - t_sent);
            received += got;
            size_t skip;
            pr = vless_response_feed(&response, buf, got, &skip);
            if (pr == VLESS_EPROTO) break;
            /* Заголовок подтверждает только VLESS-сервер, но не соединение с целью.
             * У Vision и служебный кадр без полезных байтов ещё не ответ цели. */
            if (pr == 0 && skip < got) {
                while (skip < got) {
                    const unsigned char *payload = buf + skip;
                    size_t used = got - skip, payload_n = used;
                    if (node->flow[0] &&
                        vision_unwrap(&vis, buf + skip, got - skip, &used, &payload, &payload_n) < 0) {
                        rc = TR_EIO;
                        break;
                    }
                    if (payload_n)
                        verdict = tg->domain ? status_feed(&status, payload, payload_n) : 1;
                    if (verdict || !used) break;
                    skip += used;
                }
                if (rc || verdict) break;
            }
            pr = VLESS_EAGAIN;
            continue;
        }
        if (transport_has_data(&c)) continue;
        int64_t left = rx_deadline - now_ms();
        if (left <= 0) break;
        struct pollfd pw = { .fd = transport_fd(&c), .events = POLLIN, .revents = 0 };
        poll(&pw, 1, left < 200 ? (int)left : 200);
    }
    transport_close(&c);
    if (rc) { snprintf(why, why_n, "ответа нет: %s", vless_strerror(rc)); return rc; }
    if (!received) { snprintf(why, why_n, "сервер не прислал данных"); return TR_EIO; }
    if (pr == VLESS_EPROTO) {
        /* Вот он, тихий отказ Reality. Говорим прямо, потому что иначе это неотличимо
         * от рабочего узла: TLS установлен, ответ пришёл, но он от чужого сайта. */
        snprintf(why, why_n,
                 "сервер не признал ключ — отвечает маскировочный сайт, а не туннель "
                 "(проверьте pbk, sid и sni)");
        return VLESS_CONN_EREJECTED;
    }
    if (tg->domain) {
        if (verdict != 1) { snprintf(why, why_n, "VLESS: expected HTTP 204"); return TR_EIO; }
        snprintf(why, why_n, "ok, VLESS HTTP 204");
        return 0;
    }
    if (pr == VLESS_EAGAIN) {
        if (response.done) snprintf(why, why_n, "заголовок VLESS получен, данных от цели нет");
        else snprintf(why, why_n, "ответ слишком короткий (%zu байт)", received);
        return TR_EIO;
    }
    snprintf(why, why_n, "ok, ответ VLESS (%zu байт)", received);
    return 0;
}

const char *vless_strerror(int rc) {
    switch (rc) {
        case VLESS_CONN_EBADUUID: return "UUID неразборчив";
        case VLESS_CONN_EREJECTED: return "сервер не признал ключ";
        default: return transport_strerror(rc);
    }
}
