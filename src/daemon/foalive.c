/* Есть ли за устройством интернет: эхо ICMP, а если оно молчит — запрос HTTP.
 *
 * ЗАЧЕМ HTTP. Проба устройств `kind: interface` была только эхом. Туннель, который везёт TCP и UDP, но
 * не ICMP (TrustTunnel, tun2socks и другие прокси за TUN), на эхо не отвечает никогда, и сторож
 * принимал исправный туннель за мёртвый: перезапускал интерфейс и уводил выход в on_fail (#52).
 *
 * ПОЧЕМУ ЗАПРОС, А НЕ СОЕДИНЕНИЕ TCP. Такие туннели завершают TCP у себя, и connect() удаётся при любом
 * пути за ними (шапка urltest.c). Ответ 204 приходит только с того конца. Годен ровно 204: страница
 * портала или заглушка провайдера — не интернет.
 *
 * ПОЧЕМУ ПО АДРЕСУ. Имя разрешал бы системный резолвер — мимо устройства, и его отказ или поддельный
 * адрес fake-IP выглядел бы смертью туннеля. Узлы отвечают 204 на своих постоянных адресах.
 *
 * ПОРЯДОК. Эхо уходит сразу; промолчало FOALIVE_HTTP_AFTER_MS или не отправилось — рядом идёт HTTP.
 * Решает первый ответ любого из них, «мёртв» — только когда молчат оба. Устройству с ICMP проба
 * стоит прежнего, туннель без ICMP отвечает за секунду с небольшим, а срок отказа остаётся 6 с. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "loop.h"
#include "foprobe.h"
#include "urltest.h"
#include "foalive.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_FAILOVER

/* По два адреса у разных владельцев: один бывает закрыт именно в этом туннеле. */
static const char *const ECHO[] = { "1.1.1.1", "8.8.8.8" };
static const struct { const char *ip, *url; } HTTP[] = {
    { "1.1.1.1",       "http://cp.cloudflare.com/generate_204" },
    { "216.239.32.21", "http://connectivitycheck.gstatic.com/generate_204" },
};
#define N(a) (sizeof(a) / sizeof((a)[0]))
#define ECHO_TIMEOUT_MS (FOALIVE_TIMEOUT_MS / (int)N(ECHO))
/* Эхо-запросов на цель за её срок: сразу, через секунду и через две. Одна датаграмма теряется и
 * на исправном туннеле (очередь под нагрузкой, смена ключей, предел ICMP у адресата), а цель,
 * записанная мёртвой по одной потере, — половина пути к перезапуску туннеля. */
#define ECHO_TRIES 3
#define HTTP_TIMEOUT_MS ((FOALIVE_TIMEOUT_MS - FOALIVE_HTTP_AFTER_MS) / (int)N(HTTP))

struct foalive {
    struct loop *l;
    char dev[32], src[64];
    foalive_cb cb;
    void *arg;
    struct foprobe *echo;
    struct urltest *http;
    struct loop_timer *tm;
    size_t echo_i, http_i;
    int64_t t0;
    int http_on;
};

static void a_free(struct foalive *a) {
    if (a->echo) foprobe_cancel(a->echo);
    urltest_cancel(a->http);
    loop_timer_free(a->tm);
    free(a);
}

static int64_t alive_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void a_finish(struct foalive *a, int ok) {
    log_debug("probe %s: %s after %lld ms", a->dev, ok ? "alive" : "no answer to ICMP and HTTP", (long long)(alive_ms() - a->t0));
    foalive_cb cb = a->cb;
    void *arg = a->arg;
    a_free(a);
    cb(arg, ok);
}

static void echo_cb(void *arg, int ok, int ms);
static void http_cb(void *arg, int ms);

/* Обе: 1 — ответ есть; 0 — запрос идёт или цели кончились (echo и http тогда NULL). */
static int echo_next(struct foalive *a) {
    for (; a->echo_i < N(ECHO); a->echo_i++) {
        int ok = 0;
        a->echo = foprobe_icmp(a->l, a->dev, a->src, ECHO[a->echo_i], ECHO_TIMEOUT_MS, ECHO_TRIES,
                               echo_cb, a, &ok);
        if (a->echo) return 0;
        log_debug("probe %s: ICMP %s: %s", a->dev, ECHO[a->echo_i], ok ? "answered" : "not sent");
        if (ok) return 1;
    }
    return 0;
}

static int http_next(struct foalive *a) {
    a->http_on = 1;
    for (; a->http_i < N(HTTP); a->http_i++) {
        int ms = -1;
        a->http = urltest_start_pinned(a->l, HTTP[a->http_i].url, HTTP[a->http_i].ip, a->src, a->dev,
                                       HTTP_TIMEOUT_MS, http_cb, a, &ms);
        if (a->http) return 0;
        log_debug("probe %s: HTTP %s at %s: %s", a->dev, HTTP[a->http_i].url, HTTP[a->http_i].ip, ms >= 0 ? "ok" : urltest_why());
        if (ms >= 0) return 1;
    }
    return 0;
}

/* Что делать после шага: 1 — ответ есть, 0 — молчат все, -1 — ждём. */
static int a_state(struct foalive *a, int answered) {
    if (!answered && !a->echo && !a->http_on) answered = http_next(a);
    if (answered) return 1;
    return a->echo || a->http ? -1 : 0;
}

static void a_step(struct foalive *a, int answered) {
    int s = a_state(a, answered);
    if (s >= 0) a_finish(a, s);
}

static void echo_cb(void *arg, int ok, int ms) {
    struct foalive *a = arg;
    if (ok) log_debug("probe %s: ICMP %s: answered in %d ms", a->dev, ECHO[a->echo_i], ms);
    else log_debug("probe %s: ICMP %s: no answer in %d ms", a->dev, ECHO[a->echo_i], ECHO_TIMEOUT_MS);
    a->echo = NULL;
    a->echo_i++;
    a_step(a, ok || echo_next(a));
}

static void http_cb(void *arg, int ms) {
    struct foalive *a = arg;
    if (ms >= 0) log_debug("probe %s: HTTP %s at %s: 204 in %d ms", a->dev, HTTP[a->http_i].url, HTTP[a->http_i].ip, ms);
    else log_debug("probe %s: HTTP %s at %s: %s", a->dev, HTTP[a->http_i].url, HTTP[a->http_i].ip, urltest_why());
    a->http = NULL;
    a->http_i++;
    a_step(a, ms >= 0 || http_next(a));
}

static void http_due(struct loop *l, struct loop_timer *t, void *arg) {
    (void)l; (void)t;
    struct foalive *a = arg;
    if (!a->http_on) a_step(a, http_next(a));
}

struct foalive *foalive_start(struct loop *l, const char *dev, const char *src, foalive_cb cb,
                              void *arg, int *ok) {
    *ok = 0;
    struct foalive *a = calloc(1, sizeof(*a));
    if (!a) return NULL;
    a->l = l;
    a->t0 = alive_ms();
    snprintf(a->dev, sizeof(a->dev), "%s", dev);
    snprintf(a->src, sizeof(a->src), "%s", src);
    a->cb = cb;
    a->arg = arg;
    a->tm = loop_timer_new(l, http_due, a);
    if (!a->tm) { free(a); return NULL; }
    loop_timer_set(a->tm, FOALIVE_HTTP_AFTER_MS);
    int s = a_state(a, echo_next(a));
    if (s < 0) return a;
    *ok = s;
    a_free(a);
    return NULL;
}

void foalive_cancel(struct foalive *a) {
    if (a) a_free(a);
}
