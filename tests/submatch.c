/* Разбор подписки: что именно steer видит в ссылках vless:// и как считает то, чего не взял.
 *
 * Зачем отдельным тестом. sub.c — единственное место, где в движок попадает чужой текст
 * из интернета: подписка приходит с панели, формат её никто не гарантирует, а результат
 * разбора расходится сразу двум потребителям — интерфейсу (показать список узлов) и
 * сторожу (выбрать живой). Ошибка здесь не выглядит как сбой: узел просто не появляется
 * в списке, и человек ищет причину в панели, в подписке, в сети — где угодно, кроме
 * парсера, который его молча не понял.
 *
 * Поэтому проверяется не «разбирает ли валидную ссылку», а арифметика: заголовок sub.c
 * обещает, что расхождение «26 узлов в подписке, 17 у steer» объясняется ЧИСЛОМ, а не
 * догадкой. Значит usable + skipped + foreign обязано сходиться с числом ссылок в тексте
 * при любом их виде, включая те, которые парсер не осилил.
 *
 * Файл включает исходник (#include "../src/proto/vless/sub.c") — тот же приём, что в dnsmatch.c
 * и specmatch.c: он даёт доступ к статике и не требует ни сети, ни криптобиблиотеки, ни docker,
 * которых у make test нет (см. R-014). */
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

#include <stdlib.h>

static const char *grow_path;
static int fail_json_buf, short_read, single_file_buf;
static size_t max_array;
static void *test_calloc(size_t count, size_t width) {
    if (max_array && count > max_array / width) return NULL;
    return calloc(count, width);
}
static void *test_malloc(size_t n) {
    if (single_file_buf && n >= 8192 && ++single_file_buf > 2) return NULL;
    if (fail_json_buf && n == 4096) return NULL;
    return malloc(n);
}
static size_t test_fread(void *p, size_t size, size_t count, FILE *f) {
    if (grow_path) {
        FILE *extra = fopen(grow_path, "a");
        if (extra) { fputs("ещё\n", extra); fclose(extra); }
    }
    return short_read ? 0 : fread(p, size, count, f);
}
#define calloc test_calloc
#define malloc test_malloc
#define fread test_fread
#include "../src/proto/vless/sub.c"
#undef fread
#undef malloc
#undef calloc
#include "nodesel.h"
#include "memcap.h"
/* Вывод UUID живёт в vless_proto.c, а проверка пригодности — в sub.c, и стенду нужны
 * оба: ссылка из панели обязана и пройти проверку пригодности, и дать те самые 16 байт,
 * которые уедут в заголовок запроса. Исходник включается тем же приёмом, что и sub.c —
 * криптобиблиотеки он не требует (см. заголовок vless_proto.c), поэтому стенд остаётся в обычном
 * make test. */
#include "../src/proto/vless/vless_proto.c"

static int g_pass, g_fail;

/* UUID в каноническую запись: сравнивать 16 байт глазами в отчёте стенда нельзя. */
static const char *uuid_str(const unsigned char u[16]) {
    static char s[37];
    snprintf(s, sizeof(s),
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return s;
}

static void check(const char *name, const char *expected, const char *actual) {
    if (!strcmp(expected, actual)) {
        g_pass++;
        printf("%-56s ok\n", name);
    } else {
        g_fail++;
        printf("FAIL %s\n  ожидалось: %s\n  получено:  %s\n", name, expected, actual);
    }
}

static void check_n(const char *name, long expected, long actual) {
    char e[32], a[32];
    snprintf(e, sizeof(e), "%ld", expected);
    snprintf(a, sizeof(a), "%ld", actual);
    check(name, e, a);
}

/* Строка целиком в UTF-8: ни одной неполной последовательности. Стенду нужен именно
 * этот ответ, а не «похоже на кириллицу»: оборванный хвост — это байт, который ни один
 * потребитель не может истолковать, и видно его только у последнего символа. */
static int utf8_ok(const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        size_t need;
        if (*p < 0x80) { p++; continue; }
        else if ((*p & 0xE0) == 0xC0) need = 1;
        else if ((*p & 0xF0) == 0xE0) need = 2;
        else if ((*p & 0xF8) == 0xF0) need = 3;
        else return 0;                       /* байт продолжения или мусор в начале */
        p++;
        for (size_t i = 0; i < need; i++) {
            if ((*p & 0xC0) != 0x80) return 0;
            p++;
        }
    }
    return 1;
}

/* Кривой JSON конфига Xray приходит из интернета, и разбор обязан ВЕРНУТЬСЯ, а не зависнуть:
 * висел и процесс туннеля, и интерфейс. Будильник превращает зависание в провал стенда. */
static void on_alarm(int sig) {
    (void)sig;
    printf("ЗАВИС: разбор не вернулся за 2 с\n");
    _exit(1);
}

/* Подписка sing-box с одним узлом и 4000 пинами certificate_public_key_sha256 (как gen_pins.py
 * аудита): arg 0 — один и тот же пин, 1 — все разные. 0 — узел взят и пины у него верные. */
static void b64_32(const unsigned char raw[32], char out[45]) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (int i = 0; i < 33; i += 3) {
        unsigned v = (unsigned)raw[i] << 16 | (i + 1 < 32 ? (unsigned)raw[i + 1] << 8 : 0) | (i + 2 < 32 ? raw[i + 2] : 0);
        out[o++] = A[v >> 18 & 63]; out[o++] = A[v >> 12 & 63];
        out[o++] = i + 1 < 32 ? A[v >> 6 & 63] : '=';
        out[o++] = i + 2 < 32 ? A[v & 63] : '=';
    }
    out[o] = '\0';
}

static int pins_sb(void *arg) {
    enum { K = 4000 };
    int distinct = arg != NULL;
    size_t cap = (size_t)K * 50 + 1024, o = 0;
    char *js = malloc(cap);
    if (!js) return 1;
    o += (size_t)snprintf(js + o, cap - o, "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"x\",\"server\":\"h.example\","
                          "\"server_port\":443,\"uuid\":\"11111111-1111-1111-1111-111111111111\",\"tls\":{\"enabled\":true,"
                          "\"server_name\":\"h.example\",\"certificate_public_key_sha256\":[");
    for (int i = 0; i < K; i++) {
        unsigned char raw[32] = { 0 };
        char b[45];
        if (distinct) { raw[0] = (unsigned char)(i >> 8); raw[1] = (unsigned char)i; }
        b64_32(raw, b);
        o += (size_t)snprintf(js + o, cap - o, "%s\"%s\"", i ? "," : "", b);
    }
    snprintf(js + o, cap - o, "]}}]}");
    struct vless_node nodes[2];
    struct vless_sub_stats st;
    size_t n = vless_parse_sub(js, nodes, 2, &st);
    free(js);
    if (n != 1 || !nodes[0].pks) return 1;
    size_t want = distinct ? (size_t)K * 65 - 1 : 64;
    return strlen(nodes[0].pks) == want ? 0 : 1;
}

/* Ссылка с 3000 повторами pcs=<разные 64 hex> (poc/pcs3000.txt аудита). Действует последнее. */
static int pins_link(void *arg) {
    (void)arg;
    enum { K = 3000 };
    size_t cap = (size_t)K * 72 + 256, o = 0;
    char *u = malloc(cap);
    if (!u) return 1;
    o += (size_t)snprintf(u + o, cap - o, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&sni=h.example");
    for (int i = 0; i < K; i++) o += (size_t)snprintf(u + o, cap - o, "&pcs=%056x%08x", 0u, (unsigned)i);
    struct vless_node n;
    int rc = vless_parse_url(u, &n);
    free(u);
    char last[65];
    snprintf(last, sizeof last, "%056x%08x", 0u, (unsigned)(K - 1));
    return rc == 0 && n.pcs && !strcmp(n.pcs, last) ? 0 : 1;
}

static void sub_input_errors(void) {
    struct vless_node nodes[3] = {0};
    struct vless_sub_stats st;
    const char *invalid[] = {
        "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"h\",\"id\":\"u\",\"port\":443.5}}]}",
        "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h\",\"users\":[{\"id\":\"u\"}],\"port\":65536}]}}]}",
        "{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"uuid\":\"u\",\"server_port\":\"443x\"}]}",
        "proxies:\n - {name: x, type: vless, server: h, uuid: u, port: 0}\n"
    };
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++)
        check_n("порт узла не задан целым числом от 1 до 65535", 0,
                vless_parse_sub(invalid[i], nodes, 3, &st));

    const char *yaml = "proxies:\n"
        " - {type: vless, server: h, uuid: u, port: 1, name: 'Bob''s {1'}\n"
        " - {type: vless, server: h, uuid: u, port: 2, name: 'two'}\n";
    check_n("скобка в имени Clash не поглощает следующий узел", 2,
            vless_parse_sub(yaml, nodes, 3, &st));
    check("апостроф в имени Clash", "Bob's {1", nodes[0].name);

    char buf[32] = "старое значение";
    struct sj j = { .p = "\"нет конца" };
    sj_str(&j, buf, sizeof buf);
    check("незакрытая строка не оставляет хвост старого значения", "", buf);
    const char *enc = "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{"
        "\"address\":\"h\",\"id\":\"u\",\"port\":443,\"encryption\":\"unknown\"}}]}";
    const char *pqv = "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{"
        "\"address\":\"h\",\"id\":\"u\",\"port\":443},\"streamSettings\":{"
        "\"security\":\"reality\",\"realitySettings\":{\"publicKey\":\"x\",\"pqv\":\"abc\"}}}]}";
    fail_json_buf = 1;
    check_n("не хватает памяти на encryption — узел пропущен", 0, vless_parse_sub(enc, nodes, 3, &st));
    check_n("не хватает памяти на pqv — узел пропущен", 0, vless_parse_sub(pqv, nodes, 3, &st));
    fail_json_buf = 0;
    short_read = 1;
    size_t cnt;
    struct vless_node *v = vless_load_sub(__FILE__, &cnt, &st);
    short_read = 0;
    check_n("недочитанная подписка — ошибка загрузки", 1, v == NULL);
    free(v);
    char path[] = "/tmp/vless-grow.XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) exit(2);
    const char raw[] = "vless://u@h:443\n";
    if (write(fd, raw, sizeof raw - 1) != sizeof raw - 1) exit(2);
    close(fd);
    grow_path = path;
    v = vless_load_sub(path, &cnt, &st);
    grow_path = NULL;
    check_n("подписка выросла после измерения — не брать обрезок", 1, !v && !cnt);
    free(v);
    for (int i = 0; i < 2; i++) {
        FILE *out = fopen(path, "w");
        if (!out) exit(2);
        if (!i) fputs("dmxlc3M6Ly91QGg6NDQzAHRhaWw=", out);
        else fwrite(raw, 1, sizeof raw, out);
        fclose(out);
        v = vless_load_sub(path, &cnt, &st);
        check_n(i ? "нулевой байт в файле" : "нулевой байт внутри base64", 0, cnt);
        free(v);
    }
    unlink(path);
}

int main(void) {
    sub_input_errors();
    {
        const char *prefix = "vless://u@up.example:443?type=xhttp&mode=packet-up&extra=";
        const char *settings = "{\"xmux\":{\"maxConcurrency\":\"2-4\",\"cMaxReuseTimes\":7,"
            "\"hMaxRequestTimes\":\"20-40\",\"hMaxReusableSecs\":60,\"hKeepAlivePeriod\":-1},"
            "\"scMinPostsIntervalMs\":\"17-31\",\"downloadSettings\":{\"address\":\"down.example\","
            "\"port\":8443,\"network\":\"splithttp\",\"security\":\"tls\",\"tlsSettings\":{"
            "\"serverName\":\"cdn.example\",\"alpn\":[\"h2\"]},\"xhttpSettings\":{\"path\":\"/down\","
            "\"host\":\"front.example\",\"xmux\":{\"maxConnections\":2}}}}";
        char url[2048];
        struct vless_node n;
        const char *profiles[] = {
            "vless://u@h:443?type=xhttp",
            "vless://u@h:443?type=splithttp&extra={\"noGRPCHeader\":true}",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"id\":\"u\",\"address\":\"h\",\"port\":443},"
            "\"streamSettings\":{\"network\":\"xhttp\"}}]}",
            "proxies: [{type: vless, server: h, port: 443, uuid: u, network: xhttp}]",
        };
        for (size_t i = 0; i < sizeof profiles / sizeof *profiles; i++) {
            check_n("XHTTP без xmux: пределы Xray", 1,
                    vless_parse_sub(profiles[i], &n, 1, NULL) == 1 && n.xh &&
                    n.xh->connections.from == 3 && n.xh->connections.to == 3 &&
                    !n.xh->concurrency.to && !n.xh->reuse.to && !n.xh->keepalive &&
                    n.xh->requests.from == 600 && n.xh->requests.to == 900 &&
                    n.xh->seconds.from == 1800 && n.xh->seconds.to == 3000 &&
                    n.xh->interval.from == 30 && n.xh->interval.to == 30);
        }
        check_n("TCP без настроек XHTTP", 1, !vless_parse_url("vless://u@h:443", &n) && !n.xh);
        snprintf(url, sizeof url, "%s{\"downloadSettings\":{\"address\":\"d\",\"port\":443,\"network\":\"xhttp\"}}", prefix);
        check_n("XHTTP: свои умолчания у скачивания без xhttpSettings", 1, !vless_parse_url(url, &n) &&
                n.xh && n.xh->download && n.xh->download->xh && n.xh->download->xh->connections.to == 3);
        snprintf(url, sizeof url, "%s%s", prefix, settings);
        check_n("XHTTP: раздельная загрузка в ссылке", 0, vless_parse_url(url, &n));
        const struct xh_config *x = n.xh;
        check_n("xmux: границы и сроки", 1, x && x->concurrency.from == 2 && x->concurrency.to == 4 &&
                x->reuse.to == 7 && x->requests.from == 20 && x->requests.to == 40 &&
                x->seconds.to == 60 && x->keepalive == -1);
        check_n("XHTTP: интервал", 1, x && x->interval.from == 17 && x->interval.to == 31);
        const struct tr_node *d = x ? x->download : NULL;
        check_n("XHTTP: отдельные адрес, транспорт, защита и лимит", 1,
                d && !strcmp(d->host, "down.example") && d->port == 8443 && !strcmp(d->path, "/down") &&
                !strcmp(d->http_host, "front.example") && !strcmp(d->sni, "cdn.example") &&
                !strcmp(d->alpn, "h2") && d->xh && d->xh->connections.from == 2);
        snprintf(url, sizeof url, "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"id\":\"u\","
                 "\"address\":\"h\",\"port\":443},\"streamSettings\":{\"network\":\"xhttp\","
                 "\"xhttpSettings\":{\"extra\":%s}}}]}", settings);
        check_n("XHTTP: те же настройки в JSON хранятся один раз", 1,
                vless_parse_sub(url, &n, 1, NULL) == 1 && x && x == n.xh);
        const char *bad[] = {
            "\"xmux\":{\"maxConcurrency\":3,\"maxConnections\":2}",
            "\"xmux\":{\"hMaxRequestTimes\":4294967297}",
            "\"xmux\":{\"maxConnections\":\"1x\"}",
            "\"scMinPostsIntervalMs\":\"9-2\"",
            "\"downloadSettings\":{\"address\":\"d\",\"port\":443,\"network\":\"ws\"}",
            "\"downloadSettings\":{\"address\":\"d\",\"port\":443,\"network\":\"xhttp\",\"security\":\"tls\","
            "\"tlsSettings\":{\"allowInsecure\":true}}",
            "\"downloadSettings\":{\"address\":\"d\",\"port\":443,\"network\":\"xhttp\",\"xhttpSettings\":{"
            "\"downloadSettings\":{}}}",
        };
        for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
            snprintf(url, sizeof url, "%s{%s}", prefix, bad[i]);
            check_n("XHTTP: ошибочные настройки не включают умолчания", 1, vless_parse_url(url, &n));
        }
        snprintf(url, sizeof url, "%s{\"xmux\":{}}", prefix);
        check_n("xmux: пустой блок получает умолчания Xray", 1, !vless_parse_url(url, &n) &&
                n.xh && n.xh->connections.from == 3 && n.xh->requests.to == 900 &&
                n.xh->seconds.from == 1800 && n.xh->interval.from == 30);
        snprintf(url, sizeof url, "%s{\"xmux\":{\"hKeepAlivePeriod\":1},\"scMinPostsIntervalMs\":0}", prefix);
        check_n("XHTTP: нулевой интервал даёт 30 мс", 1, !vless_parse_url(url, &n) &&
                n.xh && n.xh->interval.from == 30 && n.xh->keepalive == 1 && !n.xh->requests.to);
        check_n("Clash: интервал и число связей", 1, vless_parse_sub(
                "proxies: [{type: vless, server: h, port: 443, uuid: u, network: xhttp,"
                " xhttp-opts: {sc-min-posts-interval-ms: 15, xmux: {max-connections: 2}}}]",
                &n, 1, NULL) && n.xh && n.xh->interval.to == 15 && n.xh->connections.to == 2);
    }

    {
        unsigned char uuid[16] = {0}, ip[4] = {127,0,0,1}, buf[64];
        const char *flow = "xtls-rprx-vision";
        int bad = 0;
        for (int cmd = VLESS_CMD_TCP; cmd <= VLESS_CMD_MUX; cmd++) {
            for (int vision = 0; vision <= 1; vision++) {
                size_t want = (cmd == VLESS_CMD_MUX ? 19 : 26) + (vision ? 2 + strlen(flow) : 0);
                for (size_t cap = 0; cap <= want; cap++) {
                    memset(buf, 0xa5, sizeof buf);
                    size_t got = vless_build_request(uuid, cmd, NULL, ip, 443,
                                                     vision ? flow : NULL, buf, cap);
                    if (got != (cap == want ? want : 0)) bad++;
                    for (size_t i = cap; i < sizeof buf; i++) if (buf[i] != 0xa5) bad++;
                }
            }
        }
        check_n("заголовок VLESS: точный размер и границы буфера с flow и без", 0, bad);
    }
    /* ---- таблица длинных значений без предела (I-526) ------------------------------------------ */
    {
        enum { N = 1500 };
        static const char *ptr[N];
        char v[32];
        int full = 0, dup = 0;
        for (int i = 0; i < N; i++) {
            snprintf(v, sizeof v, "value-%05d", i);
            ptr[i] = sl_intern(v, strlen(v));
            if (ptr[i] == SL_FULL) full++;
        }
        for (int i = 0; i < N; i += 7) {
            snprintf(v, sizeof v, "value-%05d", i);
            if (sl_intern(v, strlen(v)) != ptr[i]) dup++;
        }
        check_n("intern: полторы тысячи различных значений — ни одно не «таблица полна»", 0, full);
        check_n("intern: то же значение — тот же экземпляр", 0, dup);
        check("intern: значение сохранено как есть", "value-00777", ptr[777]);
    }

    /* ---- числа JSON без переполнения (I-543) ---------------------------------------------- */
    {
        struct sj j = { .p = "443," };
        check_n("sj_num: обычное число", 443, sj_num(&j));
        struct sj q = { .p = "\"8080\"," };
        check_n("sj_num: число в кавычках", 8080, sj_num(&q));
        struct sj big = { .p = "123456789012345678901234567890,\"x\":1" };
        check_n("sj_num: 30 цифр — переполнение, а не ложное число", -1, sj_num(&big));
        /* Прежде разбор вставал на 23-й цифре, и остаток цифр ломал следующее поле объекта. */
        check("sj_num: после длинного числа поток стоит на запятой", ",\"x\":1", big.p);
        struct sj bq = { .p = "\"1234567890123456789012345\"," };
        check_n("sj_num: 25 цифр в кавычках — переполнение, не первые 23", -1, sj_num(&bq));
        check_n("str_num: 23 цифры — переполнение", -1, str_num("99999999999999999999999"));
        check_n("str_num: обычное", 2048, str_num("2048"));
    }

    /* ---- исключение узлов (src/model/nodesel.h): страна по флагу, кусок имени ------------- */
    {
        char cc[3] = "";
        /* Флаг — первая пара regional indicator где угодно в имени, как ccFromName в splify2. */
        check_n("флаг в начале: найден", 1, node_cc("\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Амстердам", cc));
        check("  это NL", "NL", cc);
        check_n("флаг в середине: найден", 1, node_cc("Узел #3 \xF0\x9F\x87\xA9\xF0\x9F\x87\xAA", cc));
        check("  это DE", "DE", cc);
        check_n("одиночный индикатор не флаг", 0, node_cc("x \xF0\x9F\x87\xB3 y", cc));
        check_n("без флага — нет страны", 0, node_cc("Netherlands", cc));
        node_cc("\xF0\x9F\x87\xA6\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1", cc);
        check("три индикатора подряд — первая пара (как регулярное выражение интерфейса)", "AN", cc);
        check_n("обрубок индикатора на конце не читается за строкой", 0, node_cc("a\xF0\x9F\x87", cc));
        check_n("кусок имени без регистра: латиница", 1, node_name_has("NL Mobile LTE", "lte"));
        check_n("кусок имени без регистра: кириллица", 1, node_name_has("Мобильный #6", "МОБИЛЬНЫЙ"));
        check_n("  Ё и ё", 1, node_name_has("Тёплый стан", "ТЁПЛ"));
        check_n("кусок, которого нет", 0, node_name_has("Мобильный #6", "лте"));
        char ru[2][3] = { "RU", "US" };
        const char *names[1] = { "мобил" };
        struct node_exclude x = { .cc = ru, .cc_n = 2, .names = names, .names_n = 1 };
        check_n("исключён по стране", 1, node_excluded(&x, "\xF0\x9F\x87\xB7\xF0\x9F\x87\xBA Москва"));
        check_n("исключён по куску имени", 1, node_excluded(&x, "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Мобильный"));
        check_n("не исключён", 0, node_excluded(&x, "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Амстердам"));
        check_n("узел без флага по стране не исключается", 0, node_excluded(&x, "RU Moscow"));
        check_n("пустое исключение — ничего", 0, node_excluded(NULL, "x"));
        /* only: берутся узлы только этих стран, узел без флага не берётся */
        char nlde[2][3] = { "NL", "DE" };
        struct node_exclude o = { .only = nlde, .only_n = 2 };
        check_n("only: узел страны из списка берётся", 0, node_excluded(&o, "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Амстердам"));
        check_n("only: узел другой страны исключён", 1, node_excluded(&o, "\xF0\x9F\x87\xB7\xF0\x9F\x87\xBA Москва"));
        check_n("only: узел без флага исключён", 1, node_excluded(&o, "NL Amsterdam"));
        const char *tags[] = { "LTE", "мобил" };
        o.only_names = tags; o.only_names_n = 2;
        check_n("only_name: любое слово, кириллица", 0, node_excluded(&o, "🇳🇱 Мобильный"));
        check_n("only_name: любое слово, латиница", 0, node_excluded(&o, "🇩🇪 my-lte"));
        check_n("only_name: нет совпадения", 1, node_excluded(&o, "🇩🇪 Berlin"));
        check_n("only_name не отменяет страну", 1, node_excluded(&o, "LTE"));
        o.names = names; o.names_n = 1;
        check_n("only вместе с exclude_name — пересечение", 1, node_excluded(&o, "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Мобильный"));
    }

    /* ---- base64: то, чем подписки реально приходят ------------------------- */
    {
        char out[64];
        /* Без выравнивающих '=' и с переводом строки посередине: и то, и другое
         * встречается у панелей, и оба должны раскодироваться, а не обрезаться. */
        size_t n = b64_decode("dmxlc3M6\nLy9h", 13, out, sizeof(out));
        check("base64 без padding и с переводом строки", "vless://a", out);
        check_n("base64: длина результата", 9, (long)n);

        /* URL-safe алфавит: '-' вместо '+', '_' вместо '/'. */
        n = b64_decode("Pz8_", 4, out, sizeof(out));
        check("base64 URL-safe: _ читается как /", "??\?", out);
        check_n("base64 URL-safe: длина", 3, (long)n);

        /* Выравнивание посреди текста: склеенные блоки base64, каждый со своим '='. Недобор
         * бит перед '=' — остаток блока, и следующий блок начинается с чистого накопителя
         * (I-326). До правки «QQ==QQ==» давал три байта 41 04 10 вместо «AA». */
        n = b64_decode("QQ==QQ==", 8, out, sizeof(out));
        check("base64: два блока с '=' внутри", "AA", out);
        check_n("base64: два блока с '=' внутри, длина", 2, (long)n);
        n = b64_decode("QUI=Qw==", 8, out, sizeof(out));
        check("base64: блок с одним '=' и блок с двумя", "ABC", out);
    }

    /* ---- обрезка неполного UTF-8 с конца ------------------------------------ */
    {
        /* Одинокий байт продолжения после ASCII снимается сам, а буква перед ним остаётся
         * (I-326): до правки «ab\x80» становилось «a». */
        char s1[] = "ab\x80";
        sl_utf8_trim_tail(s1);
        check("utf8: одинокое продолжение после ASCII", "ab", s1);
        char s2[] = "ab\xC3";
        sl_utf8_trim_tail(s2);
        check("utf8: ведущий байт без продолжения", "ab", s2);
        char s3[] = "a\xC3\xA9";
        sl_utf8_trim_tail(s3);
        check("utf8: целая буква не трогается", "a\xC3\xA9", s3);
        char s4[] = "a\xE2\x82";
        sl_utf8_trim_tail(s4);
        check("utf8: недобитая трёхбайтовая снимается целиком", "a", s4);
    }

    /* ---- одна ссылка: поля попадают туда, куда обещано --------------------- */
    {
        struct vless_node n;
        int rc = vless_parse_url(
            "vless://11111111-2222-3333-4444-555555555555@example.com:8443"
            "?security=reality&sni=www.microsoft.com&pbk=ABCDEF&sid=aa11&fp=chrome"
            "&type=tcp&flow=xtls-rprx-vision#%D0%A3%D0%B7%D0%B5%D0%BB", &n);
        check_n("reality-ссылка: узел пригоден", 0, rc);
        check("reality: host", "example.com", n.host);
        check_n("reality: port", 8443, (long)n.port);
        check("reality: uuid", "11111111-2222-3333-4444-555555555555", n.uuid);
        check("reality: sni", "www.microsoft.com", n.sni);
        check("reality: flow", "xtls-rprx-vision", n.flow);
        /* Имя приходит процентно-закодированным: без раскодирования интерфейс
         * показывает %D0%A3... вместо имени. */
        check("имя раскодировано из процентной формы", "Узел", n.name);
    }

    /* ---- узел по адресу IPv6 (issue splify2/steer#7) ---------------------------------- */
    {
        struct vless_node n;
        check_n("vless://…@[2001:db8::1]:443 разбирается",
                0, vless_parse_url("vless://u@[2001:db8::1]:443?security=none&type=tcp#v6", &n));
        check("IPv6: хост без скобок", "2001:db8::1", n.host);
        check_n("IPv6: порт", 443, n.port);
        check("IPv6: имя узла", "v6", n.name);
        check_n("vless IPv6 без параметров, порт 8443",
                0, vless_parse_url("vless://u@[2001:db8:0:1::7]:8443#x", &n));
        check("IPv6: сжатая запись", "2001:db8:0:1::7", n.host);
        check_n("IPv6: порт 8443", 8443, n.port);
        check_n("link-local с зоной: fe80::1%25eth0",
                0, vless_parse_url("vless://u@[fe80::1%25eth0]:443#ll", &n));
        check("зона: «%25» свёрнут в «%»", "fe80::1%eth0", n.host);
        check_n("скобка не закрыта — отказ", -1, vless_parse_url("vless://u@[2001:db8::1:443#x", &n));
        check_n("после скобки нет порта — отказ", -1, vless_parse_url("vless://u@[2001:db8::1]#x", &n));
        check_n("пустые скобки — отказ", -1, vless_parse_url("vless://u@[]:443#x", &n));
        check_n("IPv6 без скобок с портом — отказ (адрес от порта не отличить)", -1,
                vless_parse_url("vless://u@2001:db8::1:443#x", &n));
        check_n("IPv6 + tls без sni — по-прежнему непригоден (проверять сертификат не против чего)",
                1, vless_parse_url("vless://u@[2001:db8::1]:443?security=tls#x", &n));
        check_n("IPv6 + tls + sni — пригоден",
                0, vless_parse_url("vless://u@[2001:db8::1]:443?security=tls&sni=node.example.org#x", &n));
        check_n("узел «::1» — отвечать некому",
                1, vless_parse_url("vless://u@[::1]:443#x", &n));
    }

    /* ---- пустой хост ------------------------------------------------------------------- */
    {
        struct vless_node n;
        /* Пустой хост — узел непригоден с причиной (пропущен, а не выброшен молча). */
        check_n("vless://u@:443 — хоста нет, узел непригоден", 1, vless_parse_url("vless://u@:443#x", &n));
    }


    /* ---- непригодные узлы: пропущены с причиной, а не выброшены ------------ */
    {
        struct vless_node n;
        /* security=tls ПРИГОДЕН: подлинность доказывается сертификатом, и проверка есть
         * (certverify.c). Раньше он отбраковывался целиком — узел с обычным TLS выглядел
         * неисправным, хотя неисправен был клиент. */
        check_n("security=tls по имени: пригоден",
                0, vless_parse_url("vless://u@node.example.org:443?security=tls#x", &n));
        check("security=tls: security сохранён", "tls", n.security);

        /* А вот адрес без sni — непригоден, и по своей причине: сертификат выдают на имя,
         * и проверять его тут не против чего. Отдельная причина, а не «security не
         * поддержан»: это разные разговоры с человеком. */
        check_n("security=tls по адресу без sni: пропущен",
                1, vless_parse_url("vless://u@9.9.9.9:443?security=tls#x", &n));
        check("security=tls по адресу без sni: причина названа",
              "tls по адресу без sni: нечем сверить", n.skip_reason);

        /* Адрес, но с sni — пригоден: имя есть, проверять против чего. */
        check_n("security=tls по адресу с sni: пригоден",
                0, vless_parse_url("vless://u@9.9.9.9:443?security=tls&sni=node.example.org#x", &n));

        /* xtls остаётся непригодным: это не «TLS с проверкой», а свой обмен. */
        check_n("security=xtls: пропущен",
                1, vless_parse_url("vless://u@h:443?security=xtls#x", &n));
        check("security=xtls: причина названа", "security=xtls не поддержан", n.skip_reason);

        check_n("reality без pbk: пропущен",
                1, vless_parse_url("vless://u@h:443?security=reality&sni=a.com#x", &n));
        check("reality без pbk: причина названа", "reality без pbk", n.skip_reason);

        /* А ВОТ БЕЗ SNI — ПРИГОДЕН. Reality сверяет имя со списком `serverNames`, и пустая
         * строка там законна: сервер ждёт ClientHello без расширения server_name, и Xray
         * его так и шлёт. Живая подписка владельца отдаёт такой узел во всех форматах
         * разом, а мы объявляли её пустой. */
        check_n("reality без sni: узел пригоден", 0,
                vless_parse_url("vless://u@h:443?security=reality&pbk=" 
                                "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMDA&sid=ab12"
                                "&flow=xtls-rprx-vision#x", &n));
        check("и имя у него пустое", "", n.sni);

        /* ws и httpupgrade поддержаны с шага 5 выпуска 1.10 (их случаи — ниже, «ws и
         * httpupgrade»); неподдержанный транспорт теперь kcp. */
        check_n("транспорт kcp: пропущен",
                1, vless_parse_url("vless://u@h:443?security=none&type=kcp#x", &n));
        check("транспорт kcp: причина названа", "транспорт kcp не поддержан", n.skip_reason);

        /* security опущен вовсе — это VLESS без TLS, он поддержан (см. sub.c). */
        check_n("security опущен: узел пригоден",
                0, vless_parse_url("vless://u@h:443#x", &n));
        check("security опущен: поле заполнено умолчанием", "none", n.security);
        check("тип по умолчанию tcp", "tcp", n.type);
    }

    /* ---- склеенные ссылки: панель может не поставить разделитель (I-028) ----
     *
     * Отступ к началу следующей ссылки шёл «пока слева буквы и цифры» и съедал хвост
     * имени: в «#onevless://…» граница вставала перед «onevless», вторая ссылка
     * переставала начинаться с vless:// и уходила в чужие протоколы. Терялся каждый
     * второй узел, а первому обнулялось имя. */
    {
        struct vless_node nodes[8];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub("vless://a@h1:443#one" "vless://b@h2:443#two",
                                   nodes, 8, &st);
        check_n("две склеенные ссылки разобраны как две", 2, (long)n);
        check("первая: имя не съело вторую", "one", nodes[0].name);
        check("вторая: хост свой", "h2", nodes[1].host);
        check_n("склеенные: чужих протоколов нет", 0, (long)st.foreign);
    }
    {
        /* Имя без '#'-хвоста: граница обязана встать по схеме, не по цифрам порта. */
        struct vless_node nodes[8];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub("vless://a@h1:443" "vless://b@h2:8443",
                                   nodes, 8, &st);
        check_n("склейка без имён: две ссылки", 2, (long)n);
        check_n("первой не откусили порт", 443, (long)nodes[0].port);
        check_n("второй достался свой порт", 8443, (long)nodes[1].port);
    }
    {
        /* Имя, оканчивающееся именем схемы, — граница всё равно по байтам перед '://'. */
        struct vless_node nodes[8];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub("vless://a@h1:443#Express" "ss://b@h2:443#other",
                                   nodes, 8, &st);
        check_n("имя кончается на имя схемы: узел один", 1, (long)n);
        check("имя не обрезано", "Express", nodes[0].name);
        check_n("следующая ссылка учтена как чужая", 1, (long)st.foreign);
    }

    /* ---- склейка с НЕЗНАКОМОЙ схемой: назвать вслух, а не гадать (I-208, R-111) ----
     *
     * Три предыдущих блока проверяют склейку со схемой, которая есть в списке имён:
     * граница ставится верно, и оба узла живут. Незнакомая схема границы не получает
     * вовсе — и вот что из этого выходило. Пара «vless…#one» + «anytls://…» разбиралась
     * как ОДНА ссылка: первый узел приезжал в интерфейс с чужим хвостом вместо имени
     * («oneanytls://p@h2:443#two»), а второй исчезал, не попав ни в один счётчик. Ни
     * одно число при этом не расходилось: одна ссылка, один пригодный узел.
     *
     * Владелец согласился на «Б+В» (splicicd#23). Здесь В: правило границы не меняется,
     * но склейка называется вслух — узел объявляется непригодным, а в примере стоит длина
     * хвоста и его первые байты. Схема при этом не называется: отступ по форме на
     * «…#oneanytls://…» даёт «oneanytls», и назвать это схемой значило бы соврать с
     * уверенным видом — ровно та двусмысленность, из-за которой список схем и есть. Второй
     * признак
     * (`@` в приклеенной ссылке) отделяет склейку от ссылки ВНУТРИ имени узла: продавцы
     * пишут в имя адрес своего канала, и объявлять такой узел непригодным было бы
     * регрессией — она проверяется вторым случаем ниже. */
    {
        struct vless_node nodes[8];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub("vless://a@h1:443#one" "anytls://p@h2:443#two",
                                   nodes, 8, &st);
        check_n("незнакомая схема: узел не взят с чужим хвостом", 0, (long)n);
        check_n("незнакомая схема: ссылка учтена как непригодная", 1, (long)st.skipped);
        check("незнакомая схема: причина названа",
              "ссылки склеены без разделителя", st.reasons[0].reason);
        /* Схема в примере НЕ называется: отступ по форме дал бы «oneanytls», то есть
         * уверенную неправду. Наружу идёт то, что известно точно, — длина хвоста и его
         * первые байты; по ним место склейки находится в тексте подписки. */
        check("незнакомая схема: пример называет длину и байты хвоста",
              "хвост 15 байт: ://p@h2:443#two", st.reasons[0].example);
        check_n("незнакомая схема: сумма сходится", 1,
                (long)(n + st.skipped + st.foreign));
    }
    /* Причина пропуска в skipped_reasons — целиком, как в узле: поле причины у подписки было 64 байта
     * при 96 у узла, и «allowInsecure: включите insecure у выхода явно» (65 байт) уезжала в интерфейс
     * как «…у выхода явн». */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        vless_set_insecure(0);
        size_t n = vless_parse_sub("vless://11111111-2222-3333-4444-555555555555@b.test:443"
                                   "?security=tls&sni=b.test&allowInsecure=1#B\n", nodes, 4, &st);
        check_n("allowInsecure без insecure: узел пропущен", 0, (long)n);
        check("  причина в skipped_reasons — целиком",
              "allowInsecure: включите insecure у выхода явно", st.reasons[0].reason);
    }
    {
        /* И ТА ЖЕ СКЛЕЙКА, НО ДЛИННЕЕ БУФЕРА СТРОКИ — вторая половина обращения steer#2.
         *
         * Там человек прислал журнал «ссылка длиннее 2048 байт — узлов 1», и тот же журнал
         * получается от двух совершенно разных причин: от настоящей длинной ссылки (у неё
         * лечение — поднять предел, сделано) и от неразделённой пары (у неё лечение —
         * поправить подписку). Один симптом на две починки — это и есть то, что нужно
         * развести, поэтому склейка называется раньше длины. */
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        static char big[16384];
        int k = snprintf(big, sizeof(big), "vless://u@h:443?sni=");
        memset(big + k, 'x', 9000);
        k += 9000;
        k += snprintf(big + k, sizeof(big) - (size_t)k, "#one" "anytls://p@h2:443#two");
        big[k] = '\0';
        size_t n = vless_parse_sub(big, nodes, 4, &st);
        check_n("длинная склейка: узел не взят", 0, (long)n);
        check_n("длинная склейка: учтена как непригодная", 1, (long)st.skipped);
        check("длинная склейка: причина про склейку, а не про длину",
              "ссылки склеены без разделителя", st.reasons[0].reason);
    }
    {
        /* Ссылка ВНУТРИ имени узла — не склейка, и узел обязан остаться пригодным.
         *
         * Отличие ровно одно: у приклеенной ссылки прокси есть `@` (в ней едут
         * учётные данные), у адреса канала в имени его нет. Без этого признака общее
         * правило по форме схемы объявило бы непригодным каждый узел, в имени которого
         * продавец написал свой телеграм. */
        struct vless_node nodes[8];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub("vless://a@h1:443#канал https://t.me/shop",
                                   nodes, 8, &st);
        check_n("ссылка в имени: узел взят", 1, (long)n);
        check_n("ссылка в имени: непригодных нет", 0, (long)st.skipped);
        check("ссылка в имени: имя не тронуто", "канал https://t.me/shop", nodes[0].name);
    }
    {
        /* Знакомая схема по-прежнему делится, а не объявляется склейкой: правило
         * границы не тронуто, и это здесь проверяется отдельно от блоков выше — они
         * стоят до правки, этот стоит после и сторожит порядок «сначала список, потом
         * общее правило». */
        struct vless_node nodes[8];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub("vless://a@h1:443#one" "vless://b@h2:443#two",
                                   nodes, 8, &st);
        check_n("знакомая схема: по-прежнему две ссылки", 2, (long)n);
        check_n("знакомая схема: непригодных нет", 0, (long)st.skipped);
        check("знакомая схема: имя первого чисто", "one", nodes[0].name);
    }

    /* ---- арифметика подписки (I-027) --------------------------------------
     *
     * Заголовок sub.c обещает: «в ней 26 узлов, а steer видит 17» должно объясняться
     * цифрой. Значит ни одна ссылка не имеет права исчезнуть, не попав ни в один
     * счётчик. До правки исчезали две: IPv6-литерал в host (первое двоеточие
     * оказывается внутри скобок, порт читается как 0; сегодня скобочная форма разбирается
     * — issue #7, — и здесь остаётся IPv6 без скобок, который по-прежнему не разбирается) и ссылка с портом 0. Обе
     * возвращают -1, а -1 не считался нигде — узел пропадал из подписки бесследно. */
    {
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *sub =
            "vless://a@1.2.3.4:443?security=reality&pbk=K&sni=x.com#ok\n"
            "vless://b@2001:db8::1:443?security=reality&pbk=K&sni=x.com#ipv6\n"
            "vless://c@5.6.7.8:0?security=reality&pbk=K&sni=x.com#zero-port\n"
            "vless://d@9.9.9.9:443?security=tls#tls\n"
            "hy2://e@10.0.0.1:443#foreign\n";
        size_t n = vless_parse_sub(sub, nodes, 16, &st);
        check_n("пригодных узлов", 1, (long)n);
        check_n("чужих протоколов", 1, (long)st.foreign);
        /* Четыре ссылки vless: одна взята, три нет — и все три обязаны быть в счётчике. */
        check_n("непригодных ссылок vless учтено", 3, (long)st.skipped);
        check_n("сумма сходится с числом ссылок в тексте",
                5, (long)(n + st.skipped + st.foreign));
    }

    /* Ссылка длиннее прежнего буфера строки (8192) разбирается как любая: предела длины ссылки нет. Узел с
     * длинным НЕИЗВЕСТНЫМ параметром пригоден; узел, у которого длинное значение — поле, не влезающее в
     * узел (здесь SNI), — непригоден с названной шириной поля, а не с «ссылка длиннее» и не с молча
     * обрезанным SNI (I-526). */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        static char big[16384];
        int k = snprintf(big, sizeof(big), "vless://11111111-2222-3333-4444-555555555555@h.example:443?sni=h.example&zzz=");
        memset(big + k, 'x', 9000);
        big[k + 9000] = '\0';
        size_t n = vless_parse_sub(big, nodes, 4, &st);
        check_n("ссылка 9000+ байт с длинным неизвестным параметром: взята", 1, (long)n);

        k = snprintf(big, sizeof(big), "vless://11111111-2222-3333-4444-555555555555@h.example:443?sni=");
        memset(big + k, 'x', 9000);
        big[k + 9000] = '\0';
        n = vless_parse_sub(big, nodes, 4, &st);
        check_n("SNI в 9000 знаков: не взят", 0, (long)n);
        check_n("SNI в 9000 знаков: учтён как непригодный", 1, (long)st.skipped);
        check("SNI в 9000 знаков: причина называет поле и ширину", "sni длиннее 127 байт",
              st.reasons[0].reason);
    }

    /* I-526: у каждого поля узла, которое раньше обрезалось молча, — отказ с названием и шириной. */
    {
        struct vless_node nd;
        static char url[2048];
        char fld[400];
        memset(fld, 'p', sizeof fld - 1);
        fld[sizeof fld - 1] = '\0';
        static const struct { const char *param; const char *reason; } cases[] = {
            { "path", "path длиннее 127 байт" },
            { "host", "http_host длиннее 127 байт" },
            { "pbk",  "pbk длиннее 63 байт" },
            { "sid",  "sid длиннее 31 байт" },
            { "serviceName", "service длиннее 63 байт" },
            { "mode", "mode длиннее 15 байт" },
        };
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
            snprintf(url, sizeof url, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&sni=h.example&%s=%s",
                     cases[i].param, fld);
            int rc = vless_parse_url(url, &nd);
            char what[96];
            snprintf(what, sizeof what, "%s в 399 знаков: узел не взят", cases[i].param);
            check_n(what, 1, rc);
            snprintf(what, sizeof what, "%s в 399 знаков: причина", cases[i].param);
            check(what, cases[i].reason, nd.skip_reason);
        }
        /* fp — имя отпечатка: длинное незнакомое не отказ (хелло берёт умолчание), как и прежде. */
        snprintf(url, sizeof url, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&sni=h.example&fp=%s", fld);
        check_n("fp в 399 знаков: узел взят, отпечаток — умолчание", 0, vless_parse_url(url, &nd));
        /* Хост и uuid. */
        snprintf(url, sizeof url, "vless://11111111-2222-3333-4444-555555555555@%s:443", fld);
        int rc = vless_parse_url(url, &nd);
        check_n("host в 399 знаков: узел не взят", 1, rc);
        check("host в 399 знаков: причина", "host длиннее 127 байт", nd.skip_reason);
        /* Влезающее значение — как прежде. */
        snprintf(url, sizeof url, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&sni=h.example&path=%%2Fa%%2Fb");
        check_n("path в процентной форме, влезает: узел взят", 0, vless_parse_url(url, &nd));
        /* Процентная форма РАСКОДИРУЕТСЯ до проверки ширины: 160 знаков — это 120 байт пути, он влезает в 127. */
        char enc[300] = "";
        for (int i = 0; i < 40; i++) strcat(enc, "%2Fab");
        snprintf(url, sizeof url, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&type=ws&sni=h.example&path=%s", enc);
        check_n("path: 160 знаков в процентной форме = 120 байт, узел взят", 0, vless_parse_url(url, &nd));
    }

    /* Строка JSON, не влезшая в поле узла, — отказ узла, а не обрезанное значение (sing-box). */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        static char js[4096];
        char longpbk[200];
        memset(longpbk, 'k', sizeof longpbk - 1);
        longpbk[sizeof longpbk - 1] = '\0';
        snprintf(js, sizeof js,
                 "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"sb\",\"server\":\"h.example\",\"server_port\":443,"
                 "\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"tls\":{\"enabled\":true,\"server_name\":\"h.example\","
                 "\"reality\":{\"enabled\":true,\"public_key\":\"%s\",\"short_id\":\"ab\"}}}]}", longpbk);
        size_t n = vless_parse_sub(js, nodes, 4, &st);
        check_n("sing-box: public_key в 199 знаков — узел не взят", 0, (long)n);
        check_n("sing-box: учтён как непригодный", 1, (long)st.skipped);
        check("sing-box: причина называет ширину", "значение длиннее 63 байт", st.reasons[0].reason);
    }

    /* Clash: больше 96 пар и 12 КБ в одном узле не теряют поля после лимита. */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        static char y[40000];
        int k = snprintf(y, sizeof y,
                         "proxies:\n  - name: big\n    type: vless\n    server: h.example\n    port: 443\n"
                         "    uuid: 11111111-2222-3333-4444-555555555555\n    network: ws\n    tls: true\n    servername: h.example\n"
                         "    ws-opts:\n      headers:\n");
        for (int i = 0; i < 200; i++)
            k += snprintf(y + k, sizeof y - (size_t)k, "        X-H%03d: value-%03d-%0100d\n", i, i, 7);
        k += snprintf(y + k, sizeof y - (size_t)k, "      path: /tail-path\n");
        size_t n = vless_parse_sub(y, nodes, 4, &st);
        /* Заголовков больше, чем влезает в headers узла, — узел непригоден, а не «берёт что успел». Главное
         * здесь — path, лежащий ПОСЛЕ двухсот пар: прежде он пропадал молча, и узел шёл с путём «». */
        check_n("clash: 200 заголовков — узел не взят (headers не влезли)", 0, (long)n);
        check("clash: причина — негодные headers", "негодные headers у ws", st.reasons[0].reason);
        k = snprintf(y, sizeof y,
                     "proxies:\n  - name: big\n    type: vless\n    server: h.example\n    port: 443\n"
                     "    uuid: 11111111-2222-3333-4444-555555555555\n    network: ws\n    tls: true\n    servername: h.example\n"
                     "    ws-opts:\n");
        for (int i = 0; i < 150; i++)
            k += snprintf(y + k, sizeof y - (size_t)k, "      x-unused-%03d: v\n", i);
        k += snprintf(y + k, sizeof y - (size_t)k, "      path: /tail-path\n");
        n = vless_parse_sub(y, nodes, 4, &st);
        check_n("clash: 150 лишних ключей перед path — узел взят", 1, (long)n);
        check("clash: path после лимита пар не потерян", "/tail-path", n ? nodes[0].path : "");
    }

    /* Ссылка постквантового Reality. Длина взята с живой подписки: Xray-core 25.9+ кладёт
     * в ссылку `pqv` — публичный ключ ML-DSA-65 (1952 байта, 2603 знака base64url), и одна
     * такая ссылка весит 2860 байт. При
     * прежнем пределе в 2048 подписка ровно из неё давала ноль узлов: выход собрать не из
     * чего, притом что подписка скачалась и верна. Проверяется не сам `pqv` (движок его не
     * читает — параметр ему незнаком и пропускается, как любой другой), а то, что длина
     * такой ссылки больше не отбрасывает узел целиком. */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        char big[16384];
        int k = snprintf(big, sizeof(big),
                         "vless://11111111-2222-3333-4444-555555555555@150.241.72.190:443"
                         "?encryption=none&flow=xtls-rprx-vision&fp=firefox&security=reality"
                         "&sni=www.nvidia.com&sid=0da048326ed2&type=tcp&pbk=PBK&pqv=");
        memset(big + k, 'Z', 2603);
        k += 2603;
        k += snprintf(big + k, sizeof(big) - (size_t)k, "#Unlim");
        big[k] = '\0';
        size_t n = vless_parse_sub(big, nodes, 4, &st);
        /* Важна не круглая цифра, а сторона границы: ссылка ЗАВЕДОМО длиннее прежних
         * 2048 байт — то есть проверяется тот самый случай, на котором узел пропадал. */
        check_n("постквантовая ссылка: длиннее прежнего предела", 1, k > 2048);
        check_n("постквантовая ссылка: узел взят", 1, (long)n);
        check_n("постквантовая ссылка: непригодных нет", 0, (long)st.skipped);
        check("постквантовая ссылка: имя на месте", "Unlim", nodes[0].name);
        check("постквантовая ссылка: адрес на месте", "150.241.72.190", nodes[0].host);
    }

    /* ТА ЖЕ ВЕТКА, НО ССЫЛКА ЧУЖОГО ПРОТОКОЛА — и вот она исчезала бесследно.
     *
     * Короткая ссылка hy2/ss/trojan считается (st->foreign), потому что заголовок sub.c
     * обещает объяснить расхождение «26 узлов в подписке, 17 у steer» числом. Длиннее
     * буфера — не считалась нигде: ветка длины называет причину только для vless://, а
     * чужую отбрасывала молча. То есть арифметика этого файла (usable + skipped + foreign)
     * не сходилась ровно там, где текст подписки самый неожиданный, — а именно от такого
     * текста стенд и заведён. */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        char big[16384];
        int k = snprintf(big, sizeof(big), "vless://u@h:443?security=none&type=tcp#ok\n"
                                           "hy2://u@h:443?x=");
        memset(big + k, 'y', 9000);
        big[k + 9000] = '\0';
        size_t n = vless_parse_sub(big, nodes, 4, &st);
        check_n("длинная чужая ссылка: узел vless взят", 1, (long)n);
        check_n("длинная чужая ссылка: учтена как чужая", 1, (long)st.foreign);
        check_n("длинная чужая ссылка: непригодных vless нет", 0, (long)st.skipped);
        check_n("длинная чужая ссылка: сумма сходится", 2,
                (long)(n + st.skipped + st.foreign));
    }

    /* ---- причины непригодности: сгруппированы и сходятся (splicicd#16) -----
     *
     * Движок знал причину и не говорил её: skip_reason читал только этот стенд, а
     * cmd_vless_nodes печатал «пригодно 0, пропущено 26». Человек с подпиской из
     * tls-узлов делал единственный возможный вывод — «не подключается».
     *
     * Проверяется не наличие поля, а два свойства, на которых оно живёт: причины
     * СХОДЯТСЯ (сумма count равна skipped — иначе часть узлов пропала бы уже в
     * объяснении) и СХЛОПЫВАЮТСЯ по тексту (три tls-узла без имени — одна строка со
     * счётчиком, а не три одинаковых). */
    {
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *sub =
            "vless://a@1.1.1.1:443?security=tls#Первый\n"
            "vless://b@2.2.2.2:443?security=tls#Второй\n"
            "vless://c@3.3.3.3:443?security=tls#Третий\n"
            "vless://d@4.4.4.4:443?type=kcp&security=none#Вебсокет\n"
            "vless://e@2001:db8::1:443?security=none#IPv6\n"
            "vless://f@6.6.6.6:443?security=reality&pbk=K&sni=x.com#Годный\n";
        size_t n = vless_parse_sub(sub, nodes, 16, &st);
        check_n("причины: пригоден один узел", 1, (long)n);
        check_n("причины: непригодных пять", 5, (long)st.skipped);
        check_n("причины: разных причин три", 3, (long)st.reasons_n);
        check_n("причины: ничего не потерялось", 0, (long)st.reasons_dropped);

        size_t sum = 0;
        for (size_t i = 0; i < st.reasons_n; i++) sum += st.reasons[i].count;
        check_n("причины: сумма сходится со skipped", (long)st.skipped, (long)sum);

        /* Порядок — по первому появлению, поэтому он предсказуем и его можно
         * проверять: иначе стенд молчал бы о том, что причины перепутались. */
        check("первая причина: tls без имени",
              "tls по адресу без sni: нечем сверить",
              st.reasons[0].reason);
        check_n("tls схлопнут в одну строку со счётчиком 3", 3, (long)st.reasons[0].count);
        check("tls: пример — имя первого узла", "Первый", st.reasons[0].example);
        check("вторая причина: транспорт kcp", "транспорт kcp не поддержан",
              st.reasons[1].reason);
        check("kcp: пример — имя своего узла", "Вебсокет", st.reasons[1].example);
        /* IPv6-литерал БЕЗ скобок разбор не осиливает (адрес от порта не отличить; со скобками
         * узел разбирается — выше) и до проверки пригодности не доходит — причину называет уже
         * сам обход подписки, иначе ссылка снова стала бы «пропущено на единицу больше» без
         * объяснения. */
        check("третья причина: ссылка не разобрана", "ссылка не разобрана",
              st.reasons[2].reason);
    }

    /* Причин больше, чем ведёр: девятая обязана попасть в reasons_dropped, а не
     * потеряться. Сумма count плюс dropped по-прежнему равна skipped — на этом
     * свойстве держится доверие к числу «пропущено N». */
    {
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        char sub[1024];
        size_t off = 0;
        for (int i = 1; i <= 9; i++)
            off += (size_t)snprintf(sub + off, sizeof(sub) - off,
                                    "vless://u@h%d:443?security=s%d#n%d\n", i, i, i);
        size_t n = vless_parse_sub(sub, nodes, 16, &st);
        check_n("переполнение: пригодных нет", 0, (long)n);
        check_n("переполнение: непригодных девять", 9, (long)st.skipped);
        check_n("переполнение: причин влезло восемь", VLESS_SKIP_REASONS,
                (long)st.reasons_n);
        check_n("переполнение: девятая учтена отдельно", 1, (long)st.reasons_dropped);
        size_t sum = st.reasons_dropped;
        for (size_t i = 0; i < st.reasons_n; i++) sum += st.reasons[i].count;
        check_n("переполнение: сумма всё равно сходится", (long)st.skipped, (long)sum);
    }

    /* ---- идентификатор пользователя: правило XRAY, а не «строгий hex» ------
     *
     * Панели выдают узлы, у которых id — короткое имя вроде «TMG_74317ba5f91», и это
     * законный VLESS: Xray в common/uuid/uuid.go смотрит на ДЛИНУ строки. 32-36 знаков
     * разбираются как шестнадцатеричный UUID (дефисы необязательны), 1-30 знаков —
     * ВЫВОДЯТСЯ: sha1(16 нулевых байт || строка), первые 16 байт, версия 5 и вариант
     * в байтах 6 и 8. Ровно 31, длиннее 36 и пустая строка — отказ.
     *
     * До правки движок требовал строгий hex, и такой узел проходил проверку пригодности
     * (то есть попадал в кандидаты и тратил попытки сторожа), а падал молча уже на
     * подключении: «UUID неразборчив» в пробе и conn_drop без причины в туннеле. */
    {
        struct vless_node n;
        int rc = vless_parse_url(
            "vless://TMG_74317ba5f91@203.0.113.7:443?type=xhttp&encryption=none"
            "&path=%2FdRh-l74-MZE3z&host=amazon.com&mode=auto&security=reality"
            "&fp=firefox&pbk=KEY&sni=amazon.com&sid=9392&spx=%2F"
            "#TMG_74317ba5f91-%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F", &n);
        check_n("ссылка панели с коротким id: узел пригоден", 0, rc);
        check("ссылка панели: id взят как есть", "TMG_74317ba5f91", n.uuid);

        unsigned char u[16] = { 0 };
        check_n("короткий id разобран", 0, vless_uuid_parse(n.uuid, u));
        /* Вектор посчитан независимо от этого кода — питоном по алгоритму Xray. */
        check("короткий id даёт UUID версии 5",
              "dd4748e6-1f48-5b36-bbc6-656b42ccfd75", uuid_str(u));
    }

    /* SHA-1 прибит к опубликованному вектору. Реализация в vless_proto.c своя (причины —
     * в комментарии там), и без этой проверки
     * ошибка в ней выглядела бы как «сервер не признаёт пользователя»: 16 байт уходят
     * не те, а сказать об этом некому. */
    {
        unsigned char d[20];
        char hex[41];
        check_n("sha1: сообщение длиной с блок отвергнуто", -1,
                sha1_short((const unsigned char *)"", 56, d));
        check_n("sha1(\"abc\") посчитан", 0, sha1_short((const unsigned char *)"abc", 3, d));
        for (int i = 0; i < 20; i++) snprintf(hex + 2 * i, 3, "%02x", d[i]);
        check("sha1(\"abc\") — вектор NIST",
              "a9993e364706816aba3e25717850c26c9cd0d89d", hex);
    }

    /* Обычный UUID: с дефисами и без — одни и те же 16 байт. Оба написания встречаются
     * в подписках, и разойтись они не имеют права. */
    {
        unsigned char a[16] = { 0 }, b[16] = { 0 };
        check_n("UUID 36 знаков с дефисами разобран", 0,
                vless_uuid_parse("11111111-2222-3333-4444-555555555555", a));
        check_n("UUID 32 знака без дефисов разобран", 0,
                vless_uuid_parse("11111111222233334444555555555555", b));
        check("UUID с дефисами: те же байты", "11111111-2222-3333-4444-555555555555",
              uuid_str(a));
        check_n("UUID без дефисов даёт то же", 0, memcmp(a, b, 16));
        /* Заглавные знаки Xray принимает (hex.Decode), значит принимаем и мы. */
        unsigned char c[16] = { 0 };
        check_n("UUID заглавными разобран", 0,
                vless_uuid_parse("AABBCCDD-EEFF-0011-2233-445566778899", c));
        check("UUID заглавными: байты те же", "aabbccdd-eeff-0011-2233-445566778899",
              uuid_str(c));
    }

    /* Границы длины — то, из-за чего правило нельзя писать как «сначала hex, потом
     * вывод»: 32 и 36 разбираются, 30 выводится, 31 и 37 отвергаются, и всё это
     * решается ДЛИНОЙ строки, а не тем, похожа ли она на шестнадцатеричную. */
    {
        unsigned char u[16] = { 0 };
        char s30[31], s31[32], s37[38];
        memset(s30, 'a', 30); s30[30] = '\0';
        memset(s31, 'a', 31); s31[31] = '\0';
        memset(s37, 'a', 37); s37[37] = '\0';

        check_n("30 знаков: форма — вывод", VLESS_UUID_DERIVED, vless_uuid_form(s30));
        check_n("30 знаков: UUID выведен", 0, vless_uuid_parse(s30, u));
        /* Вектор посчитан питоном по алгоритму Xray, а не этим кодом. */
        check("30 знаков: вывод совпал", "d20a3bd4-9d58-52e0-8caa-820ca42d1ad0",
              uuid_str(u));

        check_n("31 знак: форма — щель", VLESS_UUID_GAP, vless_uuid_form(s31));
        check_n("31 знак: разбора нет", -1, vless_uuid_parse(s31, u));

        check_n("37 знаков: форма — слишком длинно", VLESS_UUID_TOOLONG,
                vless_uuid_form(s37));
        check_n("37 знаков: разбора нет", -1, vless_uuid_parse(s37, u));

        check_n("32 знака hex: форма — UUID", VLESS_UUID_HEX,
                vless_uuid_form("0123456789abcdef0123456789abcdef"));
        check_n("36 знаков с дефисами: форма — UUID", VLESS_UUID_HEX,
                vless_uuid_form("01234567-89ab-cdef-0123-456789abcdef"));

        check_n("пусто: форма — пусто", VLESS_UUID_EMPTY, vless_uuid_form(""));
        check_n("пусто: разбора нет", -1, vless_uuid_parse("", u));

        /* Длина как у UUID, но знак посторонний: у Xray это ошибка hex.Decode, и
         * коротким именем такая строка стать уже не может — она слишком длинная. */
        check_n("32 знака с посторонним: форма — не hex", VLESS_UUID_NOTHEX,
                vless_uuid_form("0123456789abcdef0123456789abcdeZ"));
        check_n("32 знака с посторонним: разбора нет", -1,
                vless_uuid_parse("0123456789abcdef0123456789abcdeZ", u));
        /* Дефис допускается ТОЛЬКО между группами: внутри группы это посторонний знак. */
        check_n("дефис внутри группы: не hex", VLESS_UUID_NOTHEX,
                vless_uuid_form("0123-456789ab-cdef-0123-456789abcdef"));
    }

    /* Длина 31 — щель между двумя формами: для вывода слишком длинно, для UUID коротко.
     * Знаки при этом шестнадцатеричные, то есть отказ идёт именно по ДЛИНЕ, как у Xray. */
    {
        struct vless_node n;
        check_n("id из 31 знака: узел пропущен", 1,
                vless_parse_url("vless://0123456789abcdef0123456789abcde@h:443"
                                "?security=none#x", &n));
        check("id из 31 знака: причина названа", "идентификатор: 31 знак, нужен UUID",
              n.skip_reason);
    }

    /* Остальные непригодные формы — каждая со своей причиной: причина уезжает в
     * интерфейс, и «узел пропущен» без неё уже разбиралось в splicicd#16. */
    {
        struct vless_node n;
        char url[128];
        check_n("пустой id: узел пропущен", 1,
                vless_parse_url("vless://@h:443?security=none#x", &n));
        check("пустой id: причина названа", "идентификатор пуст", n.skip_reason);

        char long_id[40];
        memset(long_id, 'a', 37); long_id[37] = '\0';
        snprintf(url, sizeof(url), "vless://%s@h:443?security=none#x", long_id);
        check_n("id длиннее UUID: узел пропущен", 1, vless_parse_url(url, &n));
        check("id длиннее UUID: причина названа", "идентификатор длиннее UUID",
              n.skip_reason);

        check_n("id длины UUID с посторонним знаком: пропущен", 1,
                vless_parse_url("vless://0123456789abcdef0123456789abcdeZ@h:443"
                                "?security=none#x", &n));
        check("id с посторонним знаком: причина названа", "UUID с недопустимым знаком",
              n.skip_reason);
    }

    /* Заглушка панели вместо подписки. Панели, привязывающие подписку к устройствам,
     * отвечают клиенту без идентификатора не отказом, а законными ссылками в никуда —
     * `0.0.0.0:1`, а сообщение человеку кладут в ИМЯ узла. Проверено на живой подписке:
     * без заголовка x-hwid приезжает ровно это.
     *
     * Свойство, которое здесь стережётся: такой узел непригоден, и причина ДОНОСИТ
     * сообщение панели — примером в счётчике причин стоит имя узла, то есть человек читает
     * «0.0.0.0: отвечать некому — например „📱 Неправильный клиент“», а не «узлов два, туннель
     * не работает». */
    {
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *stub =
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1"
            "?encryption=none&type=tcp&security=none#%F0%9F%93%B1%20%D0%9D%D0%B5%D0%BF%D1%80"
            "%D0%B0%D0%B2%D0%B8%D0%BB%D1%8C%D0%BD%D1%8B%D0%B9%20%D0%BA%D0%BB%D0%B8%D0%B5%D0"
            "%BD%D1%82\n"
            "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1"
            "?encryption=none&type=tcp&security=none#Happ\n";
        size_t n = vless_parse_sub(stub, nodes, 16, &st);
        check_n("заглушка панели: пригодных узлов нет", 0, (long)n);
        check_n("заглушка панели: оба узла сосчитаны", 2, (long)st.skipped);
        check("заглушка панели: причина называет адрес",
              "0.0.0.0: отвечать некому", st.reasons[0].reason);
        check("заглушка панели: примером — сообщение панели из имени узла",
              "📱 Неправильный клиент", st.reasons[0].example);
        check_n("заглушка панели: сумма сходится", 2, (long)(n + st.skipped + st.foreign));
    }

    /* Обратное свойство: адреса, у которых собеседник бывает, остаются пригодными. Частная
     * сеть — законная настройка (узел внутри своей сети или поверх второго туннеля), и
     * отбрасывать её значило бы решить за человека. */
    {
        struct vless_node n;
        check_n("узел в частной сети пригоден", 0,
                vless_parse_url("vless://11111111-2222-3333-4444-555555555555@10.8.0.1:443"
                                "?security=none#Свой", &n));
        check_n("петля непригодна", 1,
                vless_parse_url("vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443"
                                "?security=none#Петля", &n));
        check_n("адрес, начинающийся на 127 но не петля, пригоден", 0,
                vless_parse_url("vless://11111111-2222-3333-4444-555555555555@127a.example.com:443"
                                "?security=none#Имя", &n));
    }

    /* Подписка целиком: пригодные узлы с обоими видами id взяты, непригодный по id
     * учтён и объяснён. Арифметика та же, на которой стоит весь этот стенд — ни одна
     * ссылка не имеет права исчезнуть, не попав ни в один счётчик. */
    {
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *sub =
            "vless://TMG_74317ba5f91@1.2.3.4:443?security=reality&pbk=K&sni=x.com#Короткий\n"
            "vless://11111111-2222-3333-4444-555555555555@5.6.7.8:443"
            "?security=reality&pbk=K&sni=x.com#UUID\n"
            "vless://0123456789abcdef0123456789abcde@9.9.9.9:443"
            "?security=reality&pbk=K&sni=x.com#Щель\n";
        size_t n = vless_parse_sub(sub, nodes, 16, &st);
        check_n("подписка: пригодны оба вида id", 2, (long)n);
        check("подписка: короткий id сохранён", "TMG_74317ba5f91", nodes[0].uuid);
        check_n("подписка: непригоден один", 1, (long)st.skipped);
        check("подписка: причина непригодного названа",
              "идентификатор: 31 знак, нужен UUID", st.reasons[0].reason);
        check("подписка: пример — имя своего узла", "Щель", st.reasons[0].example);
        check_n("подписка: сумма сходится", 3, (long)(n + st.skipped + st.foreign));
    }

    {
        /* ---- подписка конфигом Xray ----------------------------------------------
         *
         * Форма взята с ЖИВОЙ панели, а не придумана: она выбирает формат по User-Agent, и
         * незнакомому клиенту списка ссылок не даёт вовсе. Проверяется то, что от разбора
         * действительно нужно: узел собирается из вложенных объектов целиком, чужие
         * исходящие (freedom, blackhole) не считаются узлами, а порядок ключей значения
         * не имеет — protocol в JSON законно стоит и после settings. */
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *cfg =
            "[{\"dns\":{\"servers\":[{\"address\":\"https://dns.google/dns-query\"}]},"
            " \"outbounds\":["
            "  {\"tag\":\"ch01_tcp\",\"protocol\":\"vless\","
            "   \"settings\":{\"vnext\":[{\"address\":\"179.237.82.105\",\"port\":443,"
            "     \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\","
            "                 \"flow\":\"xtls-rprx-vision\",\"encryption\":\"none\"}]}]},"
            "   \"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
            "     \"realitySettings\":{\"serverName\":\"ch01.example.org\","
            "       \"fingerprint\":\"chrome\",\"publicKey\":\"PBK123\",\"shortId\":\"a1b2\"}}},"
            "  {\"tag\":\"direct\",\"protocol\":\"freedom\",\"settings\":{}},"
            "  {\"tag\":\"block\",\"protocol\":\"blackhole\",\"settings\":{}}"
            " ]},"
            " {\"outbounds\":["
            "  {\"settings\":{\"vnext\":[{\"address\":\"87.120.126.31\",\"port\":2087,"
            "     \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
            "   \"streamSettings\":{\"network\":\"grpc\",\"security\":\"reality\","
            "     \"grpcSettings\":{\"serviceName\":\"svc\"},"
            "     \"realitySettings\":{\"serverName\":\"de01.example.org\",\"publicKey\":\"PBK456\"}},"
            "   \"protocol\":\"vless\",\"tag\":\"de01_grpc\"}"
            " ]}]";
        size_t n = vless_parse_sub(cfg, nodes, 16, &st);
        check_n("конфиг Xray: взято узлов", 2, (long)n);
        check("конфиг Xray: имя из tag", "ch01_tcp", nodes[0].name);
        check("конфиг Xray: адрес", "179.237.82.105", nodes[0].host);
        check_n("конфиг Xray: порт", 443, (long)nodes[0].port);
        check("конфиг Xray: транспорт", "tcp", nodes[0].type);
        check("конфиг Xray: security", "reality", nodes[0].security);
        check("конфиг Xray: sni из realitySettings", "ch01.example.org", nodes[0].sni);
        check("конфиг Xray: pbk", "PBK123", nodes[0].pbk);
        check("конфиг Xray: sid", "a1b2", nodes[0].sid);
        check("конфиг Xray: отпечаток", "chrome", nodes[0].fp);
        check("конфиг Xray: flow", "xtls-rprx-vision", nodes[0].flow);
        check("конфиг Xray: второй конфиг тоже прочитан", "de01_grpc", nodes[1].name);
        check("конфиг Xray: grpc serviceName", "svc", nodes[1].service);
        check_n("конфиг Xray: порт второго", 2087, (long)nodes[1].port);
        check_n("конфиг Xray: freedom и blackhole не узлы", 0, (long)st.skipped);
        check_n("конфиг Xray: чужих протоколов не считаем", 0, (long)st.foreign);
    }
    {
        /* Один конфиг, а не массив: панели отдают и так. */
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *cfg =
            "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"one\","
            "  \"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
            "    \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
            "  \"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
            "    \"realitySettings\":{\"serverName\":\"a.example\",\"publicKey\":\"P\"}}}]}";
        size_t n = vless_parse_sub(cfg, nodes, 16, &st);
        check_n("конфиг Xray: одиночный объект", 1, (long)n);
        check("конфиг Xray: одиночный — имя", "one", nodes[0].name);
    }
    {
        /* ---- длина набивки xhttp объявляется сервером ------------------------------
         *
         * Сервер xhttp ПРОВЕРЯЕТ длину x_padding и на чужую отвечает 400. Диапазон приезжает
         * в ссылке полем `xPaddingBytes` внутри `extra`. Пока мы его не читали, наши жёсткие
         * 150…660 не попадали в объявленные продавцом «50-150», и ВСЕ его узлы xhttp
         * отвечали отказом — при исправных TLS и Reality. Снято на живой подписке. */
        struct vless_node n;
        char url[512];
        const char *base = "vless://u@h:443?type=xhttp&security=reality&pbk=K&sni=a.com&path=%2Fx";

        snprintf(url, sizeof(url), "%s#x", base);
        check_n("без extra: диапазон не объявлен", 0, (int)(vless_parse_url(url, &n), n.pad_to));

        /* Форма ровно та, что приезжает от продавца: JSON в процентной форме. */
        snprintf(url, sizeof(url),
                 "%s&extra=%%7B%%22xmux%%22%%3A%%7B%%22maxConcurrency%%22%%3A%%2216-32%%22%%7D%%2C"
                 "%%22xPaddingBytes%%22%%3A%%2250-150%%22%%7D#x", base);
        vless_parse_url(url, &n);
        check_n("extra: нижняя граница", 50, (int)n.pad_from);
        check_n("extra: верхняя граница", 150, (int)n.pad_to);

        /* I-215: «0» сохраняется при разборе. На проводе это умолчание Xray. */
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22xPaddingBytes%%22%%3A%%220%%22%%7D#x", base);
        vless_parse_url(url, &n);
        check_n("extra: «0» — объявлено", 1, (int)n.pad_set);
        check_n("extra: «0» — нижняя 0", 0, (int)n.pad_from);
        check_n("extra: «0» — верхняя 0", 0, (int)n.pad_to);
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22xPaddingBytes%%22%%3A%%220-0%%22%%7D#x", base);
        vless_parse_url(url, &n);
        check_n("extra: «0-0» — объявлено", 1, (int)n.pad_set);
        snprintf(url, sizeof(url), "%s#x", base);
        vless_parse_url(url, &n);
        check_n("без extra: pad_set не выставлен", 0, (int)n.pad_set);

        /* Длинный extra: продавец кладёт перед xPaddingBytes заголовки на сотни знаков, и в
         * процентной форме это втрое длиннее. Буфер в 256 байт обрезал JSON до раскодирования,
         * и диапазон терялся молча. */
        {
            char big[2048] = "%7B%22headers%22%3A%7B";
            for (int i = 0; i < 12; i++) {
                char kv[96];
                snprintf(kv, sizeof(kv), "%s%%22h%d%%22%%3A%%22" "vvvvvvvvvvvvvvvv" "%%22",
                         i ? "%2C" : "", i);
                strncat(big, kv, sizeof(big) - strlen(big) - 1);
            }
            strncat(big, "%7D%2C%22xPaddingBytes%22%3A%2250-150%22%7D", sizeof(big) - strlen(big) - 1);
            char url2[4096];
            snprintf(url2, sizeof(url2), "%s&extra=%s#x", base, big);
            memset(&n, 0, sizeof(n));
            vless_parse_url(url2, &n);
            check_n("длинный extra: нижняя граница доехала", 50, (int)n.pad_from);
            check_n("длинный extra: верхняя граница доехала", 150, (int)n.pad_to);
        }

        /* Одно число — тоже законная форма: диапазон из самого себя. */
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22xPaddingBytes%%22%%3A512%%7D#x", base);
        vless_parse_url(url, &n);
        check_n("extra: одно число — нижняя", 512, (int)n.pad_from);
        check_n("extra: одно число — верхняя", 512, (int)n.pad_to);

        /* Мусор не портит узел и не выдумывает границ: дальше работает умолчание. */
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22xPaddingBytes%%22%%3A%%22ой%%22%%7D#x", base);
        check_n("extra: мусор — узел пригоден", 0, vless_parse_url(url, &n));
        check_n("extra: мусор — границ не выдумали", 0, (int)n.pad_to);

        snprintf(url, sizeof url, "%s&extra={\"xPaddingBytes\":\"4-8-16\",\"scMaxEachPostBytes\":\"1e6\"}", base);
        check_n("XHTTP: хвост после числа не задаёт ложный предел", 1,
                !vless_parse_url(url, &n) && !n.pad_set && !n.post_to);
        /* Перевёрнутый диапазон — тоже мусор: из него нельзя выбрать длину. */
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22xPaddingBytes%%22%%3A%%22900-100%%22%%7D#x", base);
        vless_parse_url(url, &n);
        check_n("extra: перевёрнутый диапазон отвергнут", 0, (int)n.pad_to);

        /* scMaxEachPostBytes: сервер отвечает 413 на POST packet-up больше предела (hub.go в
         * Xray), поэтому предел читается, числом или диапазоном. */
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22scMaxEachPostBytes%%22%%3A4096%%7D#x", base);
        vless_parse_url(url, &n);
        check_n("extra: scMaxEachPostBytes числом, нижняя", 4096, (int)n.post_from);
        check_n("extra: scMaxEachPostBytes числом, верхняя", 4096, (int)n.post_to);
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22scMaxEachPostBytes%%22%%3A%%22500000-1000000%%22%%7D#x", base);
        vless_parse_url(url, &n);
        check_n("extra: scMaxEachPostBytes диапазоном, нижняя", 500000, (int)n.post_from);
        check_n("extra: scMaxEachPostBytes диапазоном, верхняя", 1000000, (int)n.post_to);

        /* Настройки, меняющие запросы на проводе, отсеивают узел по ЗНАЧЕНИЮ: панели записывают
         * умолчания Xray явно, и именно их клиент и шлёт. */
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22uplinkDataPlacement%%22%%3A%%22auto%%22%%2C%%22sessionPlacement%%22%%3A%%22path%%22%%2C%%22seqPlacement%%22%%3A%%22path%%22%%2C%%22xPaddingMethod%%22%%3A%%22repeat-x%%22%%2C%%22xPaddingObfsMode%%22%%3Afalse%%7D#x", base);
        check_n("extra: умолчания Xray, записанные явно, — узел пригоден", 0, vless_parse_url(url, &n));
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22uplinkDataPlacement%%22%%3A%%22header%%22%%7D#x", base);
        check_n("extra: uplinkDataPlacement=header — пропущен", 1, vless_parse_url(url, &n));
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22sessionPlacement%%22%%3A%%22query%%22%%7D#x", base);
        check_n("extra: sessionPlacement=query — пропущен", 1, vless_parse_url(url, &n));
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22xPaddingMethod%%22%%3A%%22tokenish%%22%%7D#x", base);
        check_n("extra: xPaddingMethod=tokenish — пропущен", 1, vless_parse_url(url, &n));
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22xPaddingObfsMode%%22%%3Atrue%%7D#x", base);
        check_n("extra: xPaddingObfsMode по умолчанию в X-Padding", 0, vless_parse_url(url, &n));
        snprintf(url, sizeof(url), "%s&extra=%%7B%%22downloadSettings%%22%%3A%%7B%%22address%%22%%3A%%22d.example%%22%%7D%%7D#x", base);
        check_n("extra: downloadSettings — пропущен", 1, vless_parse_url(url, &n));
    }
    {
        const char *profile =
            "\"xPaddingObfsMode\":true,\"xPaddingPlacement\":\"queryInHeader\","
            "\"sessionIDPlacement\":\"header\",\"seqPlacement\":\"query\","
            "\"uplinkDataPlacement\":\"header\",\"uplinkHTTPMethod\":\"GET\","
            "\"xPaddingMethod\":\"tokenish\",\"sessionIDKey\":\"Test-Session\",\"seqKey\":\"seq\","
            "\"xPaddingHeader\":\"Referer\",\"scMaxEachPostBytes\":4000";
        const char *base = "vless://u@node.example:443?type=xhttp&security=tls&sni=node.example";
        struct vless_node n;
        struct sl_xh_headers fields = {0};
        char url[900], config[1200];
        snprintf(url, sizeof url, "%s&mode=packet-up&extra={%s}#fixture", base, profile);
        check_n("extra: пакетная выгрузка в HTTP-заголовках", 0, vless_parse_url(url, &n));
        check_n("extra: сетевой профиль сохранился", 1, sl_xh_headers_decode(n.headers, &fields));
        check_n("extra: выбор GET", 'g', fields.method);
        check_n("extra: выбор tokenish", 't', fields.pad_method);
        check("extra: заголовок сессии приведён к HTTP/2", "test-session", fields.session);
        check("extra: имя query не изменено", "seq", fields.seq);
        check("extra: ключ загрузки по умолчанию", "x-data", fields.uplink);
        check_n("extra: размер пакета доехал", 4000, (int)n.post_to);
        snprintf(url, sizeof url, "%s&mode=stream-up&extra={%s}#fixture", base, profile);
        check_n("extra: заголовочная выгрузка требует packet-up", 1, vless_parse_url(url, &n));

        snprintf(config, sizeof config,
                 "[{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":["
                 "{\"address\":\"node.example\",\"port\":443,\"users\":[{\"id\":\"u\"}]}]},"
                 "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\","
                 "\"xhttpSettings\":{\"mode\":\"packet-up\",%s}}}]}]", profile);
        check_n("Xray JSON: тот же профиль xhttp", 1, (int)vless_parse_sub(config, &n, 1, NULL));
        check("Xray JSON: те же имена заголовков", "referer",
                sl_xh_headers_decode(n.headers, &fields) == 1 ? fields.padding_header : "");
    }
    {
        const char *profile = "vless://u@node.example:443?type=xhttp&mode=packet-up&extra={"
            "\"xPaddingObfsMode\":true,\"xPaddingMethod\":\"tokenish\",\"xPaddingPlacement\":\"query\","
            "\"seqPlacement\":\"query\",\"scMaxEachPostBytes\":\"131072-262144\"";
        struct vless_node n;
        char url[512];
        snprintf(url, sizeof url, "%s}", profile);
        check_n("extra: packet-up с tokenish в query", 0, vless_parse_url(url, &n));
        check_n("extra: нижняя граница POST", 131072, n.post_from);
        check_n("extra: верхняя граница POST", 262144, n.post_to);
        snprintf(url, sizeof url, "%s,\"seqKey\":\"x_padding\"}", profile);
        check_n("extra: номер пакета не должен затирать набивку", 1, vless_parse_url(url, &n));
        struct sl_xh_headers h = {0};
        snprintf(url, sizeof url, "%s,\"sessionIDPlacement\":\"query\",\"sessionIDKey\":\"s_id\",\"sessionKey\":\"old\","
                 "\"uplinkHTTPMethod\":\"GET\"}", profile);
        check_n("extra: сессия в query, выгрузка GET с телом", 0, vless_parse_url(url, &n));
        check_n("  профиль сохранился", SL_XH_QUERY, sl_xh_headers_decode(n.headers, &h));
        check("  имя параметра сессии — sessionIDKey", "s_id", h.session);
        check_n("  метод GET", 'g', h.method);
        snprintf(url, sizeof url, "%s,\"sessionPlacement\":\"query\"}", profile);
        check_n("extra: прежнее имя sessionPlacement", 0, vless_parse_url(url, &n));
        check("  имя параметра по умолчанию", "x_session",
              sl_xh_headers_decode(n.headers, &h) == SL_XH_QUERY ? h.session : "");
        snprintf(url, sizeof url, "%s,\"sessionIDPlacement\":\"query\",\"sessionIDKey\":\"x_seq\"}", profile);
        check_n("extra: сессия не должна затирать номер пакета", 1, vless_parse_url(url, &n));
        snprintf(url, sizeof url, "%s,\"sessionIDPlacement\":\"cookie\"}", profile);
        check_n("extra: сессия в cookie не поддержана", 1, vless_parse_url(url, &n));
        snprintf(url, sizeof url, "%s,\"uplinkDataPlacement\":\"cookie\"}", profile);
        check_n("extra: не подменять выгрузку в cookie телом POST", 1, vless_parse_url(url, &n));
    }
    {
        /* ---- режимы xhttp -------------------------------------------------------
         *
         * Пригодность режима решается ЗДЕСЬ, а не при подключении: непригодный узел не
         * должен попадать в кандидаты и тратить попытки сторожа. Проверяется вся тройка,
         * которую мы умеем, и отказ на том, чего не умеем. */
        struct vless_node n;
        const char *base = "vless://u@h:443?type=xhttp&security=reality&pbk=K&sni=a.com"
                           "&path=%2Fx";
        char url[256];

        snprintf(url, sizeof(url), "%s#x", base);
        check_n("xhttp без mode: пригоден", 0, vless_parse_url(url, &n));

        snprintf(url, sizeof(url), "%s&mode=auto#x", base);
        check_n("xhttp mode=auto: пригоден", 0, vless_parse_url(url, &n));

        snprintf(url, sizeof(url), "%s&mode=stream-one#x", base);
        check_n("xhttp mode=stream-one: пригоден", 0, vless_parse_url(url, &n));
        check("xhttp mode=stream-one: режим сохранён", "stream-one", n.mode);

        snprintf(url, sizeof(url), "%s&mode=stream-up#x", base);
        check_n("xhttp mode=stream-up: пригоден", 0, vless_parse_url(url, &n));
        check("xhttp mode=stream-up: режим сохранён", "stream-up", n.mode);

        snprintf(url, sizeof(url), "%s&mode=packet-up#x", base);
        check_n("xhttp mode=packet-up: пригоден", 0, vless_parse_url(url, &n));
        check("xhttp mode=packet-up: режим сохранён", "packet-up", n.mode);

        /* stream-down — половина связки с отдельным download-сервером, выгрузки в нём нет
         * вовсе. Отбраковывается с названной причиной, а не молча. */
        snprintf(url, sizeof(url), "%s&mode=stream-down#x", base);
        check_n("xhttp mode=stream-down: пропущен", 1, vless_parse_url(url, &n));
        check("xhttp mode=stream-down: причина названа",
              "xhttp mode=stream-down не поддержан", n.skip_reason);
    }
    {
        /* ---- имя из remarks, а не из tag -----------------------------------------
         *
         * Форма снята с живой панели (ответ клиенту Happ) и воспроизведена в главном:
         * remarks стоит ПОСЛЕ outbounds, у обычных узлов tag один на всех — «proxy», а у
         * конфига с балансировщиком два исходящих с tag'ами, где хвост случаен и меняется
         * от запроса к запросу. Без remarks список узлов выглядел бы как «proxy, proxy,
         * proxy» плюс два имени, которые завтра будут другими. */
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *cfg =
            "[{\"outbounds\":["
            "  {\"tag\":\"proxy\",\"protocol\":\"vless\","
            "   \"settings\":{\"vnext\":[{\"address\":\"de.example.org\",\"port\":443,"
            "     \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
            "   \"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
            "     \"realitySettings\":{\"serverName\":\"a.example\",\"publicKey\":\"P1\"}}},"
            "  {\"tag\":\"direct\",\"protocol\":\"freedom\",\"settings\":{}}],"
            " \"remarks\":\"🇩🇪 Германия\"},"
            " {\"outbounds\":["
            "  {\"tag\":\"tl-8-1-43al6bgvgg4\",\"protocol\":\"vless\","
            "   \"settings\":{\"vnext\":[{\"address\":\"de.example.org\",\"port\":443,"
            "     \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
            "   \"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
            "     \"realitySettings\":{\"serverName\":\"a.example\",\"publicKey\":\"P2\"}}},"
            "  {\"tag\":\"tl-8-2-8mj546dasfg\",\"protocol\":\"vless\","
            "   \"settings\":{\"vnext\":[{\"address\":\"backup.example.org\",\"port\":443,"
            "     \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
            "   \"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
            "     \"realitySettings\":{\"serverName\":\"a.example\",\"publicKey\":\"P3\"}}}],"
            " \"remarks\":\"МОБИЛЬНЫЙ АВТО\"},"
            " {\"outbounds\":["
            "  {\"tag\":\"proxy\",\"protocol\":\"vless\","
            "   \"settings\":{\"vnext\":[{\"address\":\"fi.example.org\",\"port\":443,"
            "     \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
            "   \"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
            "     \"realitySettings\":{\"serverName\":\"a.example\",\"publicKey\":\"P4\"}}}],"
            " \"remarks\":\"🇫🇮 Финляндия\"}]";
        size_t n = vless_parse_sub(cfg, nodes, 16, &st);
        check_n("remarks: взято узлов", 4, (long)n);
        check("remarks: имя вместо tag «proxy»", "🇩🇪 Германия", nodes[0].name);
        check("remarks: имя видно, хотя стоит после outbounds", "🇫🇮 Финляндия", nodes[3].name);
        check("remarks: первый узел конфига без номера", "МОБИЛЬНЫЙ АВТО", nodes[1].name);
        check("remarks: второй узел того же конфига пронумерован",
              "МОБИЛЬНЫЙ АВТО (2)", nodes[2].name);
        check("remarks: узел под своим адресом", "backup.example.org", nodes[2].host);
    }
    {
        /* remarks нет — имя остаётся из tag: панели, у которых tag осмысленный, ничего не
         * теряют. Проверяется отдельно от главного случая, потому что это ровно та граница,
         * на которой предпросмотр обязан промолчать, а не подставить пустое имя. */
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        const char *cfg =
            "[{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"ch01_tcp\","
            "  \"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
            "    \"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
            "  \"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\","
            "    \"realitySettings\":{\"serverName\":\"a.example\",\"publicKey\":\"P\"}}}],"
            " \"remarks\":\"\"}]";
        size_t n = vless_parse_sub(cfg, nodes, 4, &st);
        check_n("remarks пустой: узел взят", 1, (long)n);
        check("remarks пустой: имя осталось из tag", "ch01_tcp", nodes[0].name);
    }
    {
        /* Непригодный узел из конфига с remarks объясняется ИМЕНЕМ ИЗ ПАНЕЛИ: человек
         * ищет в списке панели то слово, которое ему показали, а не «proxy». */
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        const char *cfg =
            "[{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\","
            "  \"settings\":{\"vnext\":[{\"address\":\"0.0.0.0\",\"port\":1,"
            "    \"users\":[{\"id\":\"00000000-0000-0000-0000-000000000000\"}]}]},"
            "  \"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\"}}],"
            " \"remarks\":\"🇱🇻 Латвия\"}]";
        size_t n = vless_parse_sub(cfg, nodes, 4, &st);
        check_n("remarks: непригодный не взят", 0, (long)n);
        check_n("remarks: непригодный посчитан", 1, (long)st.skipped);
        check("remarks: пример пропуска — имя из панели", "🇱🇻 Латвия", st.reasons[0].example);
    }
    {
        /* Непригодный узел в конфиге объясняется так же, как непригодная ссылка: правило
         * пригодности у обоих путей одно (node_usable). Здесь — заглушка панели, которую
         * она отдаёт клиенту без идентификатора устройства. */
        struct vless_node nodes[16];
        struct vless_sub_stats st;
        const char *cfg =
            "[{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"Неправильный клиент\","
            "  \"settings\":{\"vnext\":[{\"address\":\"0.0.0.0\",\"port\":1,"
            "    \"users\":[{\"id\":\"00000000-0000-0000-0000-000000000000\"}]}]},"
            "  \"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\"}}]}]";
        size_t n = vless_parse_sub(cfg, nodes, 16, &st);
        check_n("конфиг Xray: заглушка не пригодна", 0, (long)n);
        check_n("конфиг Xray: заглушка посчитана", 1, (long)st.skipped);
        check("конфиг Xray: причина заглушки названа",
              "0.0.0.0: отвечать некому", st.reasons[0].reason);
        check("конфиг Xray: пример доносит сообщение панели",
              "Неправильный клиент", st.reasons[0].example);
    }
    {
        /* Форма подписки распознаётся первым знаком, а не поиском «://». У конфига Xray
         * «://» встречается внутри настроек DNS, и прежнее правило срабатывало случайно. */
        char dec[256];
        const char *json = "  [{\"dns\":{\"servers\":[\"https://x/y\"]},\"outbounds\":[]}]";
        check("форма: конфиг отдаётся как есть", json,
              vless_sub_text(json, strlen(json), dec, sizeof(dec)));
        const char *links = "vless://a@h:443#n\n";
        check("форма: список ссылок отдаётся как есть", links,
              vless_sub_text(links, strlen(links), dec, sizeof(dec)));
        /* base64 от «vless://a@h:443» */
        const char *b64 = "dmxlc3M6Ly9hQGg6NDQz";
        const char *got = vless_sub_text(b64, strlen(b64), dec, sizeof(dec));
        check("форма: base64 раскодирован", "vless://a@h:443", got);
    }

    /* ---- имя узла на границе буфера: UTF-8 не рассекается ------------------ */
    {
        /* Имя узла — единственное поле, куда подписка кладёт что угодно, и буфер под него
         * 128 байт. Обрезка шла по байту, а кириллица в UTF-8 занимает два байта на букву:
         * граница приходилась на середину буквы, и в n->name оставался одинокий ведущий
         * байт. Дальше это уезжает в JSON статуса (node_json → json_str печатает байты как
         * есть) и в имя выхода — то есть наружу, потребителям, которые обязаны разбирать
         * UTF-8. Рассечь можно двумя способами, и стенд проверяет оба:
         *
         *   - процентная форма (панели присылают имена именно так): обрезка попадает между
         *     «%D0» и «%9F», после раскодирования остаётся байт 0xD0 без продолжения;
         *   - сырые байты UTF-8 во фрагменте — обрезка рассекает букву напрямую.
         *
         * Проверяется не длина, а разбираемость: имя обязано остаться целым UTF-8. */
        struct vless_node n;
        char url[1024];

        /* 70 букв «П» в процентной форме = 420 байт: заведомо больше 128. Префикс из
         * четырёх букв ASCII ставит границу обрезки ровно за «%D0» — то есть за полным
         * ведущим байтом, у которого продолжение «%9F» уже не влезло. */
        char pct[512] = {0};
        strcat(pct, "node");
        for (int i = 0; i < 70; i++) strcat(pct, "%D0%9F");
        snprintf(url, sizeof(url),
                 "vless://11111111-2222-3333-4444-555555555555@example.com:8443"
                 "?security=reality&sni=a.example&pbk=k&fp=chrome#%s", pct);
        check_n("длинное имя: узел разобран", 0, vless_parse_url(url, &n));
        check_n("длинное имя из процентной формы: UTF-8 цел", 1, utf8_ok(n.name));

        check_n("лимит после декодирования", 126, strlen(n.name));

        /* Тот же случай сырыми байтами: 70 букв «П» напрямую во фрагменте. */
        char raw[512] = {0};
        for (int i = 0; i < 70; i++) strcat(raw, "\xD0\x9F");
        snprintf(url, sizeof(url),
                 "vless://11111111-2222-3333-4444-555555555555@example.com:8443"
                 "?security=reality&sni=a.example&pbk=k&fp=chrome#%s", raw);
        check_n("длинное имя: узел разобран (сырые байты)", 0, vless_parse_url(url, &n));
        check_n("длинное имя сырыми байтами: UTF-8 цел", 1, utf8_ok(n.name));

        /* Короткое имя не должно пострадать от правки обрезки. */
        snprintf(url, sizeof(url),
                 "vless://11111111-2222-3333-4444-555555555555@example.com:8443"
                 "?security=reality&sni=a.example&pbk=k&fp=chrome#%%D0%%A3%%D0%%B7%%D0%%B5%%D0%%BB");
        check_n("короткое имя: узел разобран", 0, vless_parse_url(url, &n));
        check("короткое имя не тронуто обрезкой", "Узел", n.name);
    }

    /* ---- пины сертификата: память линейна по их числу (F3) --------------------------------------
     * Прежде каждый пин массива sing-box и каждый повтор pcs= копировал весь накопленный список в
     * общую таблицу строк, которая ничего не освобождает: 4000 пинов (188 КБ подписки) — 1 ГБ.
     * Разбор идёт в дочернем процессе с потолком 512 МиБ; допуск по пику RSS — 32 МиБ. */
    {
        long kb;
        kb = memcap_run(pins_sb, (void *)0, 512, 20);
        check_n("пины: 4000 одинаковых в массиве sing-box — пик RSS ≤ 32 МиБ", 1, kb >= 0 && kb <= 32 * 1024);
        if (kb < 0 || kb > 32 * 1024) printf("     пик +%ld КиБ\n", kb);
        kb = memcap_run(pins_sb, (void *)1, 512, 20);
        check_n("пины: 4000 разных в массиве sing-box — пик RSS ≤ 32 МиБ", 1, kb >= 0 && kb <= 32 * 1024);
        if (kb < 0 || kb > 32 * 1024) printf("     пик +%ld КиБ\n", kb);
        kb = memcap_run(pins_link, NULL, 512, 20);
        check_n("пины: 3000 повторов pcs= в ссылке — пик RSS ≤ 32 МиБ", 1, kb >= 0 && kb <= 32 * 1024);
        if (kb < 0 || kb > 32 * 1024) printf("     пик +%ld КиБ\n", kb);

        /* Повторы отпечатка отсеиваются, порядок первых вхождений сохраняется; поле, заданное снова,
         * заменяет прежний список; испорченный отпечаток не снимается следующим значением. */
        struct vless_node n;
        char u[600];
        char h1[65], h2[65];
        memset(h1, 'a', 64); h1[64] = '\0';
        memset(h2, 'b', 64); h2[64] = '\0';
        snprintf(u, sizeof u, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&sni=h.example"
                 "&pcs=%s,%s,%s", h1, h2, h1);
        check_n("pcs с повтором: узел разобран", 0, vless_parse_url(u, &n));
        char want[200];
        snprintf(want, sizeof want, "%s,%s", h1, h2);
        check("pcs с повтором: повтор отсеян, порядок цел", want, n.pcs ? n.pcs : "(нет)");
        snprintf(u, sizeof u, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&sni=h.example"
                 "&pcs=%s&pcs=%s", h1, h2);
        check_n("pcs дважды: узел разобран", 0, vless_parse_url(u, &n));
        check("pcs дважды: действует последнее", h2, n.pcs ? n.pcs : "(нет)");
        snprintf(u, sizeof u, "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=tls&sni=h.example"
                 "&pcs=abcd&pcs=%s", h2);
        check_n("pcs испорчен, затем годен: узел непригоден", 1, vless_parse_url(u, &n));
    }

    /* ---- кривой JSON: разбор возвращается ------------------------------------- */
    {
        static const char *const bad[] = {
            "[null]", "[1,{\"outbounds\":[]}]", "{\"outbounds\":[null]}", "{\"outbounds\":[}",
            "{\"outbounds\":[{\"protocol\":\"vless\"} x]}",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[}]}",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h\",\"port\":\"443\","
            "\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"tcp\"}}]}",
        };
        signal(SIGALRM, on_alarm);
        for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
            struct vless_node nodes[4];
            struct vless_sub_stats st;
            alarm(2);
            size_t n = vless_parse_sub(bad[i], nodes, 4, &st);
            alarm(0);
            char what[96];
            snprintf(what, sizeof(what), "кривой JSON %zu: разбор вернулся", i);
            check_n(what, 1, 1);
            if (i == 6) check_n("порт строкой в конфиге читается", 443, (long)(n ? nodes[0].port : 0));
        }
    }
    /* ---- конфиг Xray: умолчание транспорта и имя raw -------------------------- */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub(
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h\",\"port\":443,"
            "\"users\":[{\"id\":\"u\"}]}]}}]}", nodes, 4, &st);
        check_n("конфиг без streamSettings: узел пригоден", 1, (long)n);
        check("конфиг без streamSettings: транспорт tcp", "tcp", n ? nodes[0].type : "");
        n = vless_parse_sub(
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h\",\"port\":443,"
            "\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":{\"network\":\"raw\"}}]}", nodes, 4, &st);
        check_n("network raw: узел пригоден", 1, (long)n);
        check("network raw читается как tcp", "tcp", n ? nodes[0].type : "");
    }
    /* ---- type=raw и type=websocket в ссылке ----------------------------------------
     * raw — каноническое имя tcp у Xray с 24.9.30, websocket — второе имя ws; конфиг Xray их
     * приводит (sub.c), а ссылка отсеивала узел «транспорт raw не поддержан». */
    {
        struct vless_node n;
        check_n("type=raw по ссылке (reality + vision): пригоден", 0, vless_parse_url(
            "vless://u@h:443?type=raw&security=reality&pbk=k&flow=xtls-rprx-vision#r", &n));
        check("type=raw: это tcp", "tcp", n.type);
        check_n("type=websocket по ссылке: пригоден", 0,
                vless_parse_url("vless://u@h:443?type=websocket&path=/w#w", &n));
        check("type=websocket: это ws", "ws", n.type);
    }

    /* ---- ws и httpupgrade (шаг 5 выпуска 1.10) --------------------------------- */
    {
        struct vless_node n;
        check_n("ws по ссылке: пригоден", 0, vless_parse_url(
            "vless://u@h:443?type=ws&security=tls&sni=s.example&path=%2Fws%3Fed%3D2048&host=cdn.example#w", &n));
        check("ws: path раскодирован, ed оставлен (вырезает транспорт)", "/ws?ed=2048", n.path);
        check("ws: host из ссылки", "cdn.example", n.http_host);
        check_n("httpupgrade по ссылке: пригоден", 0,
                vless_parse_url("vless://u@h:443?type=httpupgrade&path=/up#h", &n));
        check("httpupgrade: тип", "httpupgrade", n.type);
        /* Длинный путь целиком процентами: раскодируется ДО обрезки по полю. */
        check_n("длинный путь процентами: пригоден", 0, vless_parse_url(
            "vless://u@h:443?type=ws&path=%2F%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61"
            "%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61%61#w", &n));
        check("длинный путь процентами: раскодирован целиком",
              "/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", n.path);
        check_n("ws с vision: пропущен", 1,
                vless_parse_url("vless://u@h:443?type=ws&flow=xtls-rprx-vision#w", &n));
        check("ws с vision: причина", "vision поверх ws не бывает", n.skip_reason);
        check_n("ws с битым %XX в пути: пропущен", 1,
                vless_parse_url("vless://u@h:443?type=ws&path=/a%25zz#w", &n));
        check("ws с битым %XX: причина", "битый %XX в path", n.skip_reason);
        check_n("httpupgrade с тем же путём: пригоден (Xray экранирует его целиком)", 0,
                vless_parse_url("vless://u@h:443?type=httpupgrade&path=/a%25zz#w", &n));
        check_n("host с пробелом: пропущен", 1,
                vless_parse_url("vless://u@h:443?type=ws&host=a%20b#w", &n));
        check("host с пробелом: причина", "негодный host у ws", n.skip_reason);
        check_n("ws поверх reality: пригоден (security и транспорт независимы)", 0, vless_parse_url(
            "vless://u@h:443?type=ws&security=reality&pbk=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMDA#w", &n));
    }
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
#define XO(stream) "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h\"," \
                   "\"port\":443,\"users\":[{\"id\":\"u\"}]}]},\"streamSettings\":" stream "}]}"
        size_t n = vless_parse_sub(XO("{\"wsSettings\":{\"path\":\"/w?ed=2048\",\"headers\":"
            "{\"Host\":\"hdr.example\",\"X-A\":\"1\"}},\"xhttpSettings\":{\"path\":\"/x\"},\"network\":\"websocket\"}"),
            nodes, 4, &st);
        check_n("конфиг: network websocket — узел ws", 1, (long)n);
        check("конфиг ws: тип", "ws", n ? nodes[0].type : "");
        check("конфиг ws: путь из wsSettings, а не xhttpSettings", "/w?ed=2048", n ? nodes[0].path : "");
        check("конфиг ws: Host из headers — в host (как Build у Xray)", "hdr.example", n ? nodes[0].http_host : "");
        check("конфиг ws: прочие заголовки", "X-A: 1\n", n ? nodes[0].headers : "");
        n = vless_parse_sub(XO("{\"network\":\"ws\",\"wsSettings\":{\"host\":\"h1\",\"headers\":{\"host\":\"h2\"}}}"),
                            nodes, 4, &st);
        check("конфиг ws: явный host главнее Host из headers", "h1", n ? nodes[0].http_host : "");
        n = vless_parse_sub(XO("{\"network\":\"httpupgrade\",\"httpupgradeSettings\":{\"path\":\"/u\","
                               "\"host\":\"c\",\"headers\":{\"x-b\":\"2\"}}}"), nodes, 4, &st);
        check_n("конфиг httpupgrade: пригоден", 1, (long)n);
        check("конфиг httpupgrade: путь", "/u", n ? nodes[0].path : "");
        check("конфиг httpupgrade: заголовок — как написан", "x-b: 2\n", n ? nodes[0].headers : "");
        n = vless_parse_sub(XO("{\"network\":\"httpupgrade\",\"httpupgradeSettings\":{\"headers\":{\"Host\":\"x\"}}}"),
                            nodes, 4, &st);
        check_n("конфиг httpupgrade с Host в headers: пропущен (Xray отвергает)", 0, (long)n);
        check("его причина", "негодные headers у httpupgrade", st.reasons_n ? st.reasons[0].reason : "");
        n = vless_parse_sub(XO("{\"network\":\"ws\",\"wsSettings\":{\"headers\":{\"Upgrade\":\"x\"}}}"),
                            nodes, 4, &st);
        check_n("конфиг ws с Upgrade в headers: пропущен", 0, (long)n);
        /* У httpupgrade Xray такой заголовок принимает (gorilla там нет) — принимается и здесь. */
        n = vless_parse_sub(XO("{\"network\":\"httpupgrade\",\"httpupgradeSettings\":{\"headers\":"
                               "{\"connection\":\"keep-alive\"}}}"), nodes, 4, &st);
        check_n("конфиг httpupgrade с Connection в headers: пригоден", 1, (long)n);
        n = vless_parse_sub(XO("{\"network\":\"ws\",\"wsSettings\":{\"headers\":{\"X\":1}}}"), nodes, 4, &st);
        check_n("конфиг ws: заголовок не строкой — пропущен", 0, (long)n);
        n = vless_parse_sub(XO("{\"network\":\"xhttp\",\"xhttpSettings\":{\"path\":\"/x\"},"
                               "\"wsSettings\":{\"path\":\"/w\"}}"), nodes, 4, &st);
        check("конфиг xhttp с чужим wsSettings: путь xhttp", "/x", n ? nodes[0].path : "");
        n = vless_parse_sub(XO("{\"network\":\"splithttp\",\"splithttpSettings\":{\"path\":\"/split\"}}"), nodes, 4, &st);
        check("Xray splithttp: path", "/split", n ? nodes[0].path : "");
        n = vless_parse_sub(XO("{\"realitySettings\":{\"password\":\"new\",\"publicKey\":\"old\",\"serverName\":\"mask\"},"
                               "\"tlsSettings\":{\"serverName\":\"wrong\"},\"security\":\"reality\"}"), nodes, 4, &st);
        check("Reality: password главнее publicKey", "new", n ? nodes[0].pbk : "");
        check("Reality: не брать SNI из tlsSettings", "mask", n ? nodes[0].sni : "");
        n = vless_parse_sub(XO("{\"security\":\"REALITY\",\"realitySettings\":{\"password\":\"key\"}}"), nodes, 4, &st);
        check("Reality: одного password достаточно", "key", n ? nodes[0].pbk : "");
        n = vless_parse_sub(XO("{\"method\":\"WebSocket\",\"network\":\"tcp\",\"wsSettings\":{\"path\":\"/w\"}}"), nodes, 4, &st);
        check("Xray: method главнее network, регистр свободный", "/w", n ? nodes[0].path : "");
        n = vless_parse_sub(XO("{\"network\":\"xhttp\",\"xhttpSettings\":{\"path\":\"/x\"},"
                               "\"splithttpSettings\":{\"path\":\"/old\"}}"), nodes, 4, &st);
        check("Xray: xhttpSettings главнее splithttpSettings", "/x", n ? nodes[0].path : "");
        n = vless_parse_sub(XO("{\"network\":\"raw\",\"rawSettings\":{},\"tcpSettings\":{\"header\":{\"type\":\"http\"}},"
                               "\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"ok\"},"
                               "\"realitySettings\":{\"serverName\":\"wrong\",\"pqv\":\"invalid\"}}"), nodes, 4, &st);
        check("Xray: rawSettings главнее tcpSettings, Reality не выбрана", "ok", n ? nodes[0].sni : "");
        n = vless_parse_sub(XO("{\"network\":\"ws\",\"wsSettings\":null,\"security\":\"tls\","
                               "\"tlsSettings\":{\"serverName\":\"ok\"}}"), nodes, 4, &st);
        check("Xray: null вместо настроек не теряет следующие поля", "ok", n ? nodes[0].sni : "");
        n = vless_parse_sub(XO("{\"network\":\"grpc\",\"grpcSettings\":{\"serviceName\":\"a/b\","
                               "\"multiMode\":true,\"authority\":\"front.example:8443\"}}"), nodes, 4, &st);
        check("Xray gRPC: multiMode", "multi", n ? nodes[0].mode : "");
        check("Xray gRPC: authority", "front.example:8443", n ? nodes[0].http_host : "");
        n = vless_parse_sub("vless://u@h:443?authority=front.example%3A8443&type=grpc&host=unused&mode=multi", nodes, 4, &st);
        check("ссылка gRPC: authority независимо от порядка ключей", "front.example:8443", n ? nodes[0].http_host : "");
        check_n("ссылка gRPC: перевод строки в authority", 0,
                vless_parse_sub("vless://u@h:443?type=grpc&authority=x%0Ay", nodes, 4, &st));
        n = vless_parse_sub(XO("{\"network\":\"xhttp\",\"xhttpSettings\":{\"xPaddingBytes\":17,\"path\":\"/x\","
                               "\"extra\":{\"xPaddingBytes\":53,\"path\":\"/wrong\"}}}"), nodes, 4, &st);
        check_n("Xray: у extra приоритет над внешней набивкой", 53, n ? nodes[0].pad_from : 0);
        check("Xray: path только из внешних настроек", "/x", n ? nodes[0].path : "");
        n = vless_parse_sub("vless://u@h:443?type=xhttp&extra={\"other\":{\"downloadSettings\":{},"
                            "\"xPaddingBytes\":7},\"xPaddingBytes\":45}", nodes, 4, &st);
        check_n("extra: вложенные поля неизвестного объекта не влияют", 45, n ? nodes[0].pad_from : 0);
        n = vless_parse_sub("vless://u@h:443?type=xhttp&extra=%7B%22xPaddingBytes%22%3A+%2244-48%22%7D", nodes, 4, &st);
        check_n("Marzban: пробел из urlencode в extra", 48, n ? nodes[0].pad_to : 0);
        n = vless_parse_sub("vless://u@h:443?x_padding_bytes=91-93&type=xhttp", nodes, 4, &st);
        check_n("3x-ui: отдельное x_padding_bytes", 93, n ? nodes[0].pad_to : 0);
        n = vless_parse_sub("vless://u@h:443?type=xhttp&extra={\"xPaddingBytes\":35}&x_padding_bytes=99", nodes, 4, &st);
        check_n("3x-ui: extra главнее отдельного x_padding_bytes", 35, n ? nodes[0].pad_to : 0);
        n = vless_parse_sub("proxies:\n - {type: vless, server: h, port: 443, uuid: u, network: xhttp,"
                            " xhttp-opts: {host: cdn.example}}", nodes, 4, &st);
        check("Mihomo: host для XHTTP", "cdn.example", n ? nodes[0].http_host : "");
        n = vless_parse_sub("vless://u@h:443?fp=HelloFirefox_148&security=tls", nodes, 4, &st);
        check("полное имя профиля не обрезается", "firefox", n ? nodes[0].fp : "");
        n = vless_parse_sub(XO("{\"security\":\"tls\",\"tlsSettings\":{\"fingerprint\":\"HelloSafari_26_3\"}}"), nodes, 4, &st);
        check("Xray JSON: профиль Safari", "safari", n ? nodes[0].fp : "");
        const char *profiles[] = {
            "vless://u@h:443?alpn=http%2F1.1%2Ch2&security=tls",
            XO("{\"security\":\"tls\",\"tlsSettings\":{\"alpn\":[\"http/1.1\",\"h2\"]}}"),
            "{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"server_port\":443,\"uuid\":\"u\","
            "\"tls\":{\"enabled\":true,\"alpn\":[\"http/1.1\",\"h2\"]}}]}",
            "proxies:\n - {type: vless, server: h, port: 443, uuid: u, tls: true, alpn: [http/1.1, h2]}"
        };
        for (size_t i = 0; i < sizeof profiles / sizeof *profiles; i++) {
            n = vless_parse_sub(profiles[i], nodes, 4, &st);
            struct tr_node tr = {0};
            if (n) sl_tr_node(nodes, &tr);
            check("TLS: порядок ALPN в настройках транспорта", "http/1.1,h2", tr.alpn ? tr.alpn : "");
        }
        n = vless_parse_sub("vless://u@h:443?pbk=key&alpn=h2&security=reality", nodes, 4, &st);
        check("Reality: список ALPN не меняет ключ", "key", n ? nodes[0].pbk : "");
        const char *xudp[] = {
            "vless://u@h:443?packetEncoding=xudp",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"h\",\"id\":\"u\",\"port\":443,\"packetEncoding\":\"xudp\"}}]}",
            "{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"uuid\":\"u\",\"server_port\":443,\"packet_encoding\":\"xudp\"}]}",
            "proxies:\n  - {server: h, port: 443, uuid: u, type: vless, packet-encoding: xudp}\n"
        };
        for (size_t i = 0; i < sizeof xudp / sizeof *xudp; i++) {
            n = vless_parse_sub(xudp[i], nodes, 4, &st);
            check_n("явный XUDP без Vision", 1, n == 1 && nodes[0].xudp == 1 && !nodes[0].flow[0]);
        }
        const char *plain_udp[] = {
            "vless://u@h:443?packetEncoding=",
            "vless://u@h:443?packetEncoding=none",
            "vless://u@h:443?packetEncoding=xudp2",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"address\":\"h\",\"id\":\"u\",\"port\":443,\"packetEncoding\":\"none\"}}]}",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h\",\"port\":443,"
            "\"users\":[{\"id\":\"u\",\"packetEncoding\":\"\"}]}]}}]}",
            "{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"uuid\":\"u\",\"server_port\":443,\"packet_encoding\":\"\"}]}",
            "proxies:\n  - {server: h, port: 443, uuid: u, type: vless, packet-encoding: packetaddr}\n"
        };
        for (size_t i = 0; i < sizeof plain_udp / sizeof *plain_udp; i++) {
            n = vless_parse_sub(plain_udp[i], nodes, 4, &st);
            check_n("явное отключение XUDP отличается от автовыбора", 2, n ? nodes[0].xudp : -1);
        }
        n = vless_parse_sub("{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"uuid\":\"u\",\"server_port\":443,"
                            "\"packet_encoding\":null}]}", nodes, 4, &st);
        check_n("null оставляет автовыбор XUDP", 0, n ? nodes[0].xudp : -1);
        n = vless_parse_sub("vless://a%40b%2Bc@h:443?security=tls&sni=front%2Eexample", nodes, 4, &st);
        check("ссылка: короткий id в процентной форме", "a@b+c", n ? nodes[0].uuid : "");
        check("ссылка: SNI в процентной форме", "front.example", n ? nodes[0].sni : "");
        n = vless_parse_sub(XO("{\"network\":\"grpc\",\"grpcSettings\":{\"authority\":null,\"serviceName\":\"lab\",\"multiMode\":true}}"),
                            nodes, 4, &st);
        check("Xray: после пустой authority читается serviceName", "lab", n ? nodes[0].service : "");
        n = vless_parse_sub("{\"outbounds\":[null,{\"type\":\"vless\",\"uuid\":\"u\",\"server\":\"h\",\"server_port\":443}]}",
                            nodes, 4, &st);
        check_n("JSON: пропускаем пустой исходящий, читаем следующий", 1, (long)n);
        n = vless_parse_sub("{\"outbounds\":[{\"type\":\"vless\",\"uuid\":\"u\",\"flow\":null,\"transport\":null,"
                            "\"server\":\"h\",\"server_port\":443}]}", nodes, 4, &st);
        check_n("sing-box: null до адреса не теряет узел", 1, (long)n);
        n = vless_parse_sub("proxies:\r\n\r\n  - {type: vless, server: h, port: 443, uuid: u}\r\n", nodes, 4, &st);
        check_n("Clash: список с CRLF", 1, (long)n);
        n = vless_parse_sub("proxies:\n  - type: vless\n    other: {\n      server: bad,\n      port: 1}\n"
                            "    server: good\n    port: 443\n    uuid: u\n", nodes, 4, &st);
        check("Clash: поля из вложенного словаря не попадают в узел", "good", n ? nodes[0].host : "");
        char yaml[4096];
        snprintf(yaml, sizeof yaml, "proxies:\n  - {type: vless, custom: %03500d, server: h, port: 443, uuid: u}\n", 1);
        check_n("Clash: длинное неизвестное значение не портит узел", 1, (long)vless_parse_sub(yaml, nodes, 4, &st));
        n = vless_parse_sub(XO("{\"network\":\"grpc\",\"grpcSettings\":{\"user_agent\":\"lab/1\"}}"),
                            nodes, 4, &st);
        check("gRPC: user_agent из конфига", "lab/1", n ? nodes[0].headers : "");
        n = vless_parse_sub(XO("{\"network\":\"grpc\",\"grpcSettings\":{\"user_agent\":\"bad\\r\\nfield\"}}"),
                            nodes, 4, &st);
        check_n("gRPC: перенос строки в user_agent", 0, (long)n);
        n = vless_parse_sub(XO("{\"network\":\"xhttp\",\"xhttpSettings\":{\"extra\":{\"headers\":{\"X-Lab\":\"1\"}}}}"),
                            nodes, 4, &st);
        check("XHTTP: заголовок из extra", "x-lab:1\n", n ? nodes[0].headers : "");
        n = vless_parse_sub(XO("{\"network\":\"xhttp\",\"xhttpSettings\":{\"headers\":{\"X-Lab\":\"a\\nb\"}}}"),
                            nodes, 4, &st);
        check_n("XHTTP: перенос строки в заголовке", 0, (long)n);
        n = vless_parse_sub(XO("{\"network\":\"xhttp\",\"xhttpSettings\":{\"headers\":{\"Content-Length\":\"1\"}}}"),
                            nodes, 4, &st);
        check_n("XHTTP: нельзя подменить длину POST", 0, (long)n);
        n = vless_parse_sub("vless://u@h:443?security=reality&pbk=k%2D%5F&sid=%61%62&fp=HelloFirefox_Auto",
                            nodes, 4, &st);
        check("REALITY: процентная форма pbk", "k-_", n ? nodes[0].pbk : "");
        check("REALITY: процентная форма sid", "ab", n ? nodes[0].sid : "");
        check("REALITY: профиль Firefox Auto", "firefox", n ? nodes[0].fp : "");
        n = vless_parse_sub("vless://u@h:443?security=T%4CS&type=R%41W&flow=xtls%2Drprx%2Dvision%2Dudp443",
                            nodes, 4, &st);
        check("ссылка: регистр и процентная форма транспорта", "tcp", n ? nodes[0].type : "");
        check("ссылка: регистр и процентная форма защиты", "tls", n ? nodes[0].security : "");
        check("ссылка: процентная форма flow", "xtls-rprx-vision", n ? nodes[0].flow : "");
        n = vless_parse_sub("vless://u@h:443?type=grpc&mode=m%75lti&packetEncoding=x%75dp", nodes, 4, &st);
        check("ссылка: процентная форма mode", "multi", n ? nodes[0].mode : "");
        check_n("ссылка: процентная форма packetEncoding", 1, n && nodes[0].xudp);
        n = vless_parse_sub("vless://u%00other@h:443?security=tls", nodes, 4, &st);
        check_n("ссылка: нулевой байт не обрезает id до чужого", 0, (long)n);
        n = vless_parse_sub(XO("{\"network\":\"ws\",\"wsSettings\":{\"path\":\"/lab\\u0000more\"}}"), nodes, 4, &st);
        check_n("JSON: нулевой байт не обрезает путь", 0, (long)n);
        n = vless_parse_sub(XO("{\"security\":\"reality\",\"realitySettings\":{\"publicKey\":"
            "\"012345678901234567890123456789012345678901234567890123456789abcd\","
            "\"password\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}"), nodes, 4, &st);
        check("Reality: ширина заменённого publicKey не влияет на password",
              "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", n ? nodes[0].pbk : "");
        n = vless_parse_sub(XO("{\"security\":\"reality\",\"realitySettings\":{\"password\":\"\","
            "\"publicKey\":\"012345678901234567890123456789012345678901234567890123456789abcd\"}}"), nodes, 4, &st);
        check_n("Reality: пустой password не отменяет проверку publicKey", 0, (long)n);
        n = vless_parse_sub("{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[null,"
            "{\"address\":\"host\",\"port\":443,\"users\":[null,{\"id\":\"first\"},{\"id\":\"second\"}]}]}}]}",
            nodes, 4, &st);
        check("Xray: выбираем первый объект в vnext и users после null", "first", n ? nodes[0].uuid : "");
        n = vless_parse_sub("{\"outbounds\":[{\"protocol\":\"other\",\"settings\":{\"address\":[\"a\"]}},"
            "{\"protocol\":\"vless\",\"settings\":{\"address\":\"h\",\"port\":443,\"id\":\"u\"}}]}", nodes, 4, &st);
        check_n("Xray: чужой settings.address перед VLESS не обязан быть строкой", 1, (long)n);
        struct vless_node nd;
        check_n("link splithttp", 0, vless_parse_url("vless://u@h:443?type=splithttp&path=/split", &nd));
        check("link splithttp: transport", "xhttp", nd.type);
        char dec[64];
        const char bom[] = "\xef\xbb\xbf[]";
        check("UTF-8 BOM", "[]", vless_sub_text(bom, sizeof(bom)-1, dec, sizeof dec));
        check("base64 UTF-8 BOM", "[]", vless_sub_text("77u/W10=", 8, dec, sizeof dec));
        /* Старое поле задавало отпечаток цепочки. Рабочий pcs и явное
         * разрешение insecure не могут заменить эту проверку. */
#define PIN64 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        const char *chain[] = {
            XO("{\"tlsSettings\":{\"pinnedPeerCertificateChainSha256\":[\"old\"]},\"security\":\"tls\"}"),
            XO("{\"security\":\"tls\",\"tlsSettings\":{\"pinnedPeerCertificateChainSha256\":\"old\","
               "\"pinnedPeerCertSha256\":\"" PIN64 "\"}}"),
            XO("{\"security\":\"tls\",\"tlsSettings\":{\"pcs\":\"" PIN64 "\",\"PinnedPeerCertificateChainSha256\":[]}}"),
            "vless://u@h:443?pinnedPeerCertificateChainSha256=old&security=tls&pcs=" PIN64,
            "{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"server_port\":443,\"uuid\":\"u\","
            "\"tls\":{\"enabled\":true,\"pinnedPeerCertificateChainSha256\":[\"old\"]}}]}",
            "proxies:\n - {type: vless, server: h, port: 443, uuid: u, tls: true, pinnedPeerCertificateChainSha256: [old]}",
            "proxies:\n - {type: vless, server: h, port: 443, uuid: u, tls: true, pinnedPeerCertificateChainSha256: []}",
        };
        for (size_t i = 0; i < sizeof chain / sizeof *chain; i++) {
            vless_set_insecure(i & 1);
            n = vless_parse_sub(chain[i], nodes, 4, &st);
            check_n("закрепление цепочки: явный отказ даже с pcs", 1,
                    !n && st.skipped == 1 && st.reasons_n == 1 &&
                    strstr(st.reasons[0].reason, "pinnedPeerCertificateChainSha256") &&
                    strstr(st.reasons[0].reason, "цепочк") && !strcmp(st.reasons[0].example, "h:443"));
        }
        vless_set_insecure(0);
        n = vless_parse_sub(XO("{\"security\":\"tls\",\"tlsSettings\":{\"pinnedPeerCertSha256\":\"" PIN64 "\"}}"),
                            nodes, 4, &st);
        check("закрепление сертификата по-прежнему работает", PIN64, n && nodes[0].pcs ? nodes[0].pcs : "");
        n = vless_parse_sub(XO("{\"security\":\"reality\",\"realitySettings\":{\"password\":\"k\"},"
                               "\"tlsSettings\":{\"pinnedPeerCertificateChainSha256\":[\"old\"]}}"), nodes, 4, &st);
        check_n("невыбранная секция TLS не влияет на REALITY", 1, n);
#undef PIN64
#undef XO
    }
    /* ---- ссылка: порт и границы имени --------------------------------------- */
    {
        struct vless_node n;
        check_n("порт 70000 — ссылка не разобрана", -1, vless_parse_url("vless://u@h:70000#x", &n));
        check_n("порт -1 — ссылка не разобрана", -1, vless_parse_url("vless://u@h:-1#x", &n));
        check_n("порт 443abc — ссылка не разобрана", -1, vless_parse_url("vless://u@h:443abc#x", &n));
        check_n("имя с '?' без параметров — узел взят", 0, vless_parse_url("vless://u@h:443#Fast?type=ws", &n));
        check("имя с '?' без параметров — транспорт tcp", "tcp", n.type);
        check_n("хост с '?' до '#': порт из параметров не берётся", -1,
                vless_parse_url("vless://u@host.example?type=tcp#name:1", &n));
    }
    /* ---- процентная форма: не-шестнадцатеричное остаётся как есть ---------------- */
    {
        struct vless_node n;
        vless_parse_url("vless://u@h:443#a%40%40b", &n);
        check("процентная форма: %40 — это @", "a@@b", n.name);
        vless_parse_url("vless://u@h:443#a%@@b", &n);
        check("процентная форма: %@@ — не цифры, остаётся как есть", "a%@@b", n.name);
    }

    /* ---- список: мест меньше, чем ссылок — остаток считается ------------------ */
    {
        struct vless_node nodes[1];
        struct vless_sub_stats st;
        size_t n = vless_parse_sub("vless://a@h1:443#one\nvless://b@h2:443#two\nss://c@h3:443#x\n",
                                   nodes, 1, &st);
        check_n("мест одно: взят один", 1, (long)n);
        check_n("второй vless посчитан пропущенным", 1, (long)st.skipped);
        check_n("чужая ссылка за пределом мест посчитана", 1, (long)st.foreign);
    }

    /* Ссылки других протоколов не должны требовать памяти под узлы VLESS. */
    {
        char path[] = "/tmp/submatch-hint.XXXXXX";
        int fd = mkstemp(path);
        FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
        for (int i = 0; f && i < 1500; i++) fputs("trojan://p@h:443\n", f);
        if (f) {
            fputs("vless://a@h:443\nvless://b@h:443\n", f);
            fclose(f);
        } else if (fd >= 0) close(fd);
        size_t n = 0;
        struct vless_sub_stats st;
        max_array = 2 * sizeof(struct vless_node);
        struct vless_node *nodes = vless_load_sub(path, &n, &st);
        max_array = 0;
        unlink(path);
        check_n("смешанная подписка: памяти на два узла достаточно", 2, (long)n);
        check_n("смешанная подписка: чужие ссылки посчитаны один раз", 1500, st.foreign);
        free(nodes);
    }

    /* В Xray признак protocol есть и у служебных выходов. При отказе
     * большого выделения число мест уточняет первый разбор. */
    {
        char path[] = "/tmp/submatch-json-hint.XXXXXX";
        int fd = mkstemp(path);
        FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
        if (f) {
            fputs("{\"outbounds\":[", f);
            for (int i = 0; i < 10; i++) fputs("{\"protocol\":\"freedom\"},", f);
            const char *entry = "{\"protocol\":\"vless\",\"settings\":{\"address\":\"h\",\"port\":443,\"id\":\"u\"}}";
            fprintf(f, "%s,%s]}", entry, entry);
            fclose(f);
        } else if (fd >= 0) close(fd);
        size_t n = 0;
        max_array = 2 * sizeof(struct vless_node);
        struct vless_node *nodes = vless_load_sub(path, &n, NULL);
        max_array = 0;
        unlink(path);
        check_n("Xray: оценка памяти уточняется после отказа calloc", 2, (long)n);
        free(nodes);
    }

    /* Под загрузку большого файла есть только один буфер. */
    {
        char path[] = "/tmp/submatch-base64.XXXXXX";
        int fd = mkstemp(path);
        FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
        for (int i = 0; f && i < 500; i++) fputs("dmxlc3M6Ly91QGg6NDQzI2xhYgo=\n", f);
        if (f) fclose(f);
        else if (fd >= 0) close(fd);
        size_t n = 0;
        single_file_buf = 1;
        struct vless_node *nodes = vless_load_sub(path, &n, NULL);
        single_file_buf = 0;
        unlink(path);
        check_n("base64 из файла: одного буфера достаточно", 500, (long)n);
        free(nodes);
    }

    /* ---- подписка на пятьсот узлов из файла: места растут по числу ссылок -------- */
    {
        char path[64];
        snprintf(path, sizeof(path), "/tmp/submatch-500.%d", (int)getpid());
        FILE *f = fopen(path, "w");
        for (int i = 0; f && i < 500; i++)
            fprintf(f, "vless://a@h%d:443#node%d\n", i, i);
        if (f) fclose(f);
        struct vless_sub_stats st;
        size_t n = 0;
        struct vless_node *nodes = vless_load_sub(path, &n, &st);
        unlink(path);
        check_n("500 узлов из файла: взяты все", 500, (long)n);
        check_n("  пропущенных нет", 0, (long)st.skipped);
        if (nodes && n == 500) check("  последний — со своим именем", "node499", nodes[499].name);
        free(nodes);
    }

    /* ---- Clash YAML и sing-box JSON из файла: узлы описаны ключом `type`, а не «://» и "protocol" ---
     * Места под узлы сначала считались по подстрокам, и подписка из пяти узлов давала «пригодно 1,
     * пропущено 4: узлов больше, чем помещается». Теперь массив растёт по счёту самого разбора. */
    for (int fmt = 0; fmt < 2; fmt++) {
        char path[64];
        snprintf(path, sizeof(path), "/tmp/submatch-multi%d.%d", fmt, (int)getpid());
        FILE *f = fopen(path, "w");
        if (f && fmt == 0) fputs("proxies:\n", f);
        if (f && fmt == 1) fputs("{\"outbounds\":[", f);
        for (int i = 0; f && i < 5; i++) {
            if (fmt == 0)
                fprintf(f, "  - name: c%d\n    type: vless\n    server: x%d.example\n    port: 443\n"
                           "    uuid: 11111111-2222-3333-4444-555555555555\n    tls: true\n    servername: s\n", i, i);
            else
                fprintf(f, "%s{\"type\":\"vless\",\"tag\":\"n%d\",\"server\":\"x%d.example\",\"server_port\":443,"
                           "\"uuid\":\"11111111-2222-3333-4444-555555555555\",\"tls\":{\"enabled\":true,\"server_name\":\"s\"}}",
                        i ? "," : "", i, i);
        }
        if (f && fmt == 1) fputs("]}", f);
        if (f) fclose(f);
        struct vless_sub_stats st;
        size_t n = 0;
        struct vless_node *nodes = vless_load_sub(path, &n, &st);
        unlink(path);
        check_n(fmt ? "sing-box JSON, 5 узлов: взяты все" : "Clash YAML, 5 узлов: взяты все", 5, (long)n);
        check_n("  пропущенных нет", 0, (long)st.skipped);
        free(nodes);
    }

    /* В массиве одно место. После первого узла идут только непригодные:
     * расширение массива не должно понадобиться даже при чтении из файла. */
    {
        const char *subs[] = {
            "{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"server_port\":443,\"uuid\":\"u\"},"
            "{\"type\":\"vless\",\"server\":\"h\",\"server_port\":443,\"uuid\":\"u\",\"flow\":\"old\"}]}",
            "proxies:\n - {type: vless, server: h, port: 443, uuid: u}\n"
            " - {type: vless, server: h, port: 443, uuid: u, flow: old}\n"
        };
        for (size_t i = 0; i < sizeof subs / sizeof *subs; i++) {
            struct vless_node node;
            struct vless_sub_stats st;
            size_t n = vless_parse_sub(subs[i], &node, 1, &st);
            check_n("полный массив не подменяет причину отказа", 1, n == 1 && st.skipped == 1 &&
                    !st.overflow && strstr(st.reasons[0].reason, "flow=old"));
            char path[] = "/tmp/submatch-cap-XXXXXX";
            int fd = mkstemp(path);
            if (fd < 0 || write(fd, subs[i], strlen(subs[i])) != (ssize_t)strlen(subs[i])) exit(2);
            close(fd);
            max_array = sizeof node;
            struct vless_node *nodes = vless_load_sub(path, &n, &st);
            max_array = 0;
            unlink(path);
            check_n("отказы не требуют памяти под дополнительные узлы", 1, nodes && n == 1 && st.skipped == 1);
            free(nodes);
        }
    }

    /* Xray сравнивает flow целиком и с учётом регистра, в том числе у старого vnext. */
    {
        struct vless_node nodes[4];
        struct vless_sub_stats st;
        const char *bad[] = {
            "vless://u@h:443?flow=old%2Dflow#узел",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"узел\",\"settings\":{\"address\":\"h\",\"port\":443,\"id\":\"u\",\"flow\":\"old-flow\"}}]}",
            "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"узел\",\"settings\":{\"vnext\":[{\"address\":\"h\",\"port\":443,"
            "\"users\":[{\"id\":\"u\",\"flow\":\"old-flow\"}]}]}}]}",
            "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"узел\",\"server\":\"h\",\"server_port\":443,\"uuid\":\"u\",\"flow\":\"old-flow\"}]}",
            "proxies:\n - {name: узел, type: vless, server: h, port: 443, uuid: u, flow: old-flow}"
        };
        for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
            size_t n = vless_parse_sub(bad[i], nodes, 4, &st);
            check_n("неизвестный flow: узел пропущен один раз", 1,
                    !n && st.skipped == 1 && st.reasons_n == 1 && st.reasons[0].count == 1);
            check("неизвестный flow: причина со значением", "flow=old-flow не поддержан", st.reasons[0].reason);
            check("неизвестный flow: имя узла", "узел", st.reasons[0].example);
        }
        const char *mixed = "{\"remarks\":\"Группа\",\"outbounds\":["
            "{\"protocol\":\"vless\",\"settings\":{\"address\":\"a\",\"port\":443,\"id\":\"u\",\"flow\":\"\"}},"
            "{\"protocol\":\"vless\",\"settings\":{\"address\":\"b\",\"port\":443,\"id\":\"u\",\"flow\":\"XTLS-RPRX-VISION\"}},"
            "{\"protocol\":\"vless\",\"settings\":{\"address\":\"c\",\"port\":443,\"id\":\"u\",\"flow\":\"xtls-rprx-vision-udp443\"}}]}";
        size_t n = vless_parse_sub(mixed, nodes, 4, &st);
        check_n("у пригодных плотные индексы, суффикс имени до отсева", 1,
                n == 2 && !strcmp(nodes[0].name, "Группа") && !strcmp(nodes[1].name, "Группа (3)") &&
                !strcmp(nodes[1].host, "c") && !strcmp(nodes[1].flow, "xtls-rprx-vision"));
        check("имя отклонённого исходящего сохраняет номер", "Группа (2)", st.reasons[0].example);
        check("регистр flow значим", "flow=XTLS-RPRX-VISION не поддержан", st.reasons[0].reason);
        n = vless_parse_sub("vless://u@h:443?flow=bad%0Aflow#первый\nvless://u@h:443?flow=bad%0Aflow#второй", nodes, 4, &st);
        check_n("отказы с одинаковым flow сгруппированы, причина в одну строку", 1,
                !n && st.reasons_n == 1 && st.reasons[0].count == 2 && !strchr(st.reasons[0].reason, '\n'));
        n = vless_parse_sub("{\"outbounds\":[{\"type\":\"vless\",\"server\":\"h\",\"server_port\":443,\"uuid\":\"u\","
                            "\"flow\":false,\"tag\":\"после\"}]}", nodes, 4, &st);
        check_n("flow не строка: отказ с именем, даже когда tag стоит после flow", 1,
                !n && strstr(st.reasons[0].reason, "flow") && !strcmp(st.reasons[0].example, "после"));
        n = vless_parse_sub("proxies:\n"
            " - {type: vless, server: h, port: 443, uuid: u, flow: \"xtls-rprx-vision\\u0000old\"}\n"
            " - {type: vless, server: h, port: 443, uuid: \"u\\x00v\"}\n"
            " - {type: vless, server: h, port: 443, uuid: u, x-extra: \"a\\x00b\"}", nodes, 4, &st);
        check_n("Clash: нулевой байт в поле узла не оставляет рабочий префикс", 1,
                n == 1 && st.skipped == 2 && strstr(st.reasons[0].reason, "нулевой байт"));
        n = vless_parse_sub("proxies:\n"
            " - {type: vless, server: h, port: 443, uuid: u, flow: '*old'}\n"
            " - type: vless\n   server: h\n   port: 443\n   uuid: u\n   flow: \"*old\"\n", nodes, 4, &st);
        check_n("Clash: звёздочка в кавычках — часть flow", 1,
                !n && st.skipped == 2 && strstr(st.reasons[0].reason, "flow=*old"));
        n = vless_parse_sub("proxies:\n"
            " - {type: vless, server: h, port: 443, uuid: u, flow: [old]}\n"
            " - type: vless\n   server: h\n   port: 443\n   uuid: u\n   flow:\n    - old\n", nodes, 4, &st);
        check_n("Clash: список вместо строки flow", 1,
                !n && st.skipped == 2 && strstr(st.reasons[0].reason, "flow"));
        n = vless_parse_sub("vless://u@h:443?flow=old#имя%0Aузла", nodes, 4, &st);
        check("пример для журнала занимает одну строку", "имя?узла", st.reasons[0].example);
        n = vless_parse_sub("vless://u@h:443?flow=%FFabc#Узел%80А", nodes, 4, &st);
        check("значение flow в статусе остаётся UTF-8", "flow=?abc не поддержан", st.reasons[0].reason);
        check("пример отказа в статусе остаётся UTF-8", "Узел?А", st.reasons[0].example);
        n = vless_parse_sub("vless://u@h:443?flow=старый%FF#Узел", nodes, 4, &st);
        check("последний неверный байт flow не теряется", "flow=старый? не поддержан", st.reasons[0].reason);
    }

    /* ---- Vision только поверх голого TCP: Xray отказывает на любом другом транспорте (I-479) ---
     *
     * Xray 26.3.27 на узле с flow=xtls-rprx-vision и network, отличном от raw/tcp, отвечает
     * «XTLS only supports TLS and REALITY directly for now» и выход перезапускается без конца.
     * Правило одно на все форматы подписки: ссылка vless://, конфиг Xray, sing-box, Clash. */
    {
        static const char *const U = "11111111-2222-3333-4444-555555555555";
        static const char *const tr[] = { "xhttp", "grpc", "ws", "httpupgrade" };
        static const char *const fl[] = { "xtls-rprx-vision", "xtls-rprx-vision-udp443" };
        char url[512], want[64];
        struct vless_node n;
        for (size_t t = 0; t < 4; t++)
            for (size_t f = 0; f < 2; f++) {
                snprintf(url, sizeof url, "vless://%s@h.example:443?type=%s&security=tls&sni=s.example&path=/p"
                         "&serviceName=s&flow=%s#v", U, tr[t], fl[f]);
                snprintf(want, sizeof want, "vision поверх %s не бывает", tr[t]);
                char nm[96];
                snprintf(nm, sizeof nm, "vision поверх %s (%s): пропущен", tr[t], fl[f]);
                check_n(nm, 1, vless_parse_url(url, &n));
                check("  причина", want, n.skip_reason);
                snprintf(url, sizeof url, "vless://%s@h.example:443?type=%s&security=tls&sni=s.example&path=/p"
                         "&serviceName=s#v", U, tr[t]);
                snprintf(nm, sizeof nm, "%s без flow: пригоден", tr[t]);
                check_n(nm, 0, vless_parse_url(url, &n));
            }
        snprintf(url, sizeof url, "vless://%s@h.example:443?type=tcp&security=reality&sni=s.example"
                 "&pbk=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMDA&flow=xtls-rprx-vision#v", U);
        check_n("vision поверх tcp: пригоден", 0, vless_parse_url(url, &n));

        struct vless_node nodes[4];
        struct vless_sub_stats st;
        char cfg[2048];
        snprintf(cfg, sizeof cfg,
            "{\"outbounds\":[{\"tag\":\"x\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"h.example\","
            "\"port\":443,\"users\":[{\"id\":\"%s\",\"flow\":\"xtls-rprx-vision\",\"encryption\":\"none\"}]}]},"
            "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"s.example\"},"
            "\"xhttpSettings\":{\"path\":\"/p\"}}}]}", U);
        check_n("конфиг Xray: vision поверх xhttp пропущен", 0, (long)vless_parse_sub(cfg, nodes, 4, &st));
        check_n("  посчитан как пропущенный", 1, (long)st.skipped);
        check("  причина", "vision поверх xhttp не бывает", st.reasons[0].reason);
        snprintf(cfg, sizeof cfg,
            "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"sb\",\"server\":\"h.example\",\"server_port\":443,\"uuid\":\"%s\","
            "\"flow\":\"xtls-rprx-vision\",\"tls\":{\"enabled\":true,\"server_name\":\"s.example\"},"
            "\"transport\":{\"type\":\"grpc\",\"service_name\":\"s\"}}]}", U);
        check_n("sing-box: vision поверх grpc пропущен", 0, (long)vless_parse_sub(cfg, nodes, 4, &st));
        check("  причина", "vision поверх grpc не бывает", st.reasons[0].reason);
        snprintf(cfg, sizeof cfg,
            "proxies:\n  - name: c\n    type: vless\n    server: h.example\n    port: 443\n    uuid: %s\n"
            "    network: grpc\n    tls: true\n    servername: s.example\n    flow: xtls-rprx-vision\n"
            "    grpc-opts:\n      grpc-service-name: s\n", U);
        check_n("Clash: vision поверх grpc пропущен", 0, (long)vless_parse_sub(cfg, nodes, 4, &st));
        check("  причина", "vision поверх grpc не бывает", st.reasons[0].reason);
    }

    /* ---- имена узлов: эмодзи, символы, флаги и кириллица доходят целиком, во всех форматах ----
     *
     * Подписка «StressKVN»: у людей в splify2 пропадали ⭐ 📱 ⚡, а имена приходили обрезанными.
     * Панели, выдающие JSON из Python/PHP, пишут не-ASCII как \uXXXX с суррогатными парами
     * (📱 = 📱), YAML-эмиттеры — как "\U0001F4F1"; разбор прежде отбрасывал обратную
     * косую черту и оставлял «ud83dudcf1». */
    {
        static const char *const U = "11111111-2222-3333-4444-555555555555";
        const char *names[] = {
            "\xE2\x9A\xA1 \xE2\xAD\x90 \xD0\x92\xD0\xB5\xD0\xBB\xD0\xB8\xD0\xBA\xD0\xBE\xD0\xB1\xD1\x80\xD0\xB8\xD1\x82\xD0\xB0\xD0\xBD\xD0\xB8\xD1\x8F",
            "\xF0\x9F\x93\xB1 \xD0\x93\xD0\xB5\xD1\x80\xD0\xBC\xD0\xB0\xD0\xBD\xD0\xB8\xD1\x8F #4",
            "\xF0\x9F\x87\xA9\xF0\x9F\x87\xAA \xD0\x93\xD0\xB5\xD1\x80\xD0\xBC\xD0\xB0\xD0\xBD\xD0\xB8\xD1\x8F",
            "\xE2\xAD\x90\xEF\xB8\x8F \xE2\x9A\xA1\xEF\xB8\x8F \xD0\x9D\xD0\xB8\xD0\xB4\xD0\xB5\xD1\x80\xD0\xBB\xD0\xB0\xD0\xBD\xD0\xB4\xD1\x8B",
        };
        /* Те же имена в записи \u (Python json.dumps) и "\U" (YAML). */
        const char *jesc[] = {
            "\\u26a1 \\u2b50 \\u0412\\u0435\\u043b\\u0438\\u043a\\u043e\\u0431\\u0440\\u0438\\u0442\\u0430\\u043d\\u0438\\u044f",
            "\\ud83d\\udcf1 \\u0413\\u0435\\u0440\\u043c\\u0430\\u043d\\u0438\\u044f #4",
            "\\ud83c\\udde9\\ud83c\\uddea \\u0413\\u0435\\u0440\\u043c\\u0430\\u043d\\u0438\\u044f",
            "\\u2b50\\ufe0f \\u26a1\\ufe0f \\u041d\\u0438\\u0434\\u0435\\u0440\\u043b\\u0430\\u043d\\u0434\\u044b",
        };
        const char *yesc[] = {
            "\\u26A1 \\u2B50 \\u0412\\u0435\\u043B\\u0438\\u043A\\u043E\\u0431\\u0440\\u0438\\u0442\\u0430\\u043D\\u0438\\u044F",
            "\\U0001F4F1 \\u0413\\u0435\\u0440\\u043C\\u0430\\u043D\\u0438\\u044F #4",
            "\\U0001F1E9\\U0001F1EA \\u0413\\u0435\\u0440\\u043C\\u0430\\u043D\\u0438\\u044F",
            "\\u2B50\\uFE0F \\u26A1\\uFE0F \\u041D\\u0438\\u0434\\u0435\\u0440\\u043B\\u0430\\u043D\\u0434\\u044B",
        };
        const char *pct[] = {
            "%E2%9A%A1%20%E2%AD%90%20%D0%92%D0%B5%D0%BB%D0%B8%D0%BA%D0%BE%D0%B1%D1%80%D0%B8%D1%82%D0%B0%D0%BD%D0%B8%D1%8F",
            "%F0%9F%93%B1%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F%20%234",
            "%F0%9F%87%A9%F0%9F%87%AA%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F",
            "%E2%AD%90%EF%B8%8F%20%E2%9A%A1%EF%B8%8F%20%D0%9D%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B",
        };
        for (int i = 0; i < 4; i++) {
            char txt[1024], lbl[96];
            struct vless_node nodes[4], n;
            struct vless_sub_stats st;
            snprintf(txt, sizeof txt, "vless://%s@h.example:443?security=none#%s", U, pct[i]);
            snprintf(lbl, sizeof lbl, "имя %d: ссылка, процентная форма", i);
            check_n(lbl, 0, vless_parse_url(txt, &n));
            check("  имя цело", names[i], n.name);
            snprintf(txt, sizeof txt, "vless://%s@h.example:443?security=none#%s", U, names[i]);
            snprintf(lbl, sizeof lbl, "имя %d: ссылка, сырой UTF-8", i);
            check_n(lbl, 0, vless_parse_url(txt, &n));
            check("  имя цело", names[i], n.name);
            /* Список ссылок в base64: так приходит большинство подписок. */
            {
                static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                char raw[512], enc[1024];
                int rl = snprintf(raw, sizeof raw, "vless://%s@h.example:443?security=none#%s\nvless://%s@h2.example:443?security=none#x\n",
                                  U, pct[i], U);
                size_t o = 0;
                for (int k = 0; k < rl; k += 3) {
                    unsigned v = (unsigned)(unsigned char)raw[k] << 16 | (k + 1 < rl ? (unsigned)(unsigned char)raw[k + 1] : 0u) << 8 |
                                 (k + 2 < rl ? (unsigned)(unsigned char)raw[k + 2] : 0u);
                    enc[o++] = A[v >> 18 & 63]; enc[o++] = A[v >> 12 & 63];
                    enc[o++] = k + 1 < rl ? A[v >> 6 & 63] : '='; enc[o++] = k + 2 < rl ? A[v & 63] : '=';
                }
                enc[o] = '\0';
                /* base64 раскодирует загрузка файла, не vless_parse_sub. */
                char path[64];
                snprintf(path, sizeof path, "/tmp/submatch-b64.%d", (int)getpid());
                FILE *bf = fopen(path, "w");
                if (bf) { fputs(enc, bf); fclose(bf); }
                size_t bn = 0;
                struct vless_node *bnodes = vless_load_sub(path, &bn, &st);
                unlink(path);
                snprintf(lbl, sizeof lbl, "имя %d: base64-подписка", i);
                check_n(lbl, 2, (long)bn);
                check("  имя цело", names[i], bnodes && bn ? bnodes[0].name : "");
                free(bnodes);
            }
            /* Конфиг Xray и sing-box: remarks и tag, сырой UTF-8 и \u. */
            const char *form[] = { names[i], jesc[i] };
            for (int e = 0; e < 2; e++) {
                snprintf(txt, sizeof txt,
                    "[{\"remarks\":\"%s\",\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"address\":\"h.example\","
                    "\"port\":443,\"id\":\"%s\",\"encryption\":\"none\"}}]}]", form[e], U);
                snprintf(lbl, sizeof lbl, "имя %d: Xray remarks (%s)", i, e ? "\\u" : "UTF-8");
                check_n(lbl, 1, (long)vless_parse_sub(txt, nodes, 4, &st));
                check("  имя цело", names[i], nodes[0].name);
                snprintf(txt, sizeof txt,
                    "{\"outbounds\":[{\"tag\":\"%s\",\"protocol\":\"vless\",\"settings\":{\"address\":\"h.example\","
                    "\"port\":443,\"id\":\"%s\",\"encryption\":\"none\"}}]}", form[e], U);
                snprintf(lbl, sizeof lbl, "имя %d: Xray tag (%s)", i, e ? "\\u" : "UTF-8");
                check_n(lbl, 1, (long)vless_parse_sub(txt, nodes, 4, &st));
                check("  имя цело", names[i], nodes[0].name);
                snprintf(txt, sizeof txt,
                    "{\"outbounds\":[{\"type\":\"vless\",\"tag\":\"%s\",\"server\":\"h.example\",\"server_port\":443,\"uuid\":\"%s\"}]}",
                    form[e], U);
                snprintf(lbl, sizeof lbl, "имя %d: sing-box tag (%s)", i, e ? "\\u" : "UTF-8");
                check_n(lbl, 1, (long)vless_parse_sub(txt, nodes, 4, &st));
                check("  имя цело", names[i], nodes[0].name);
            }
            /* Clash: без кавычек, в одинарных, в двойных с \u / \U, и блоком, и потоком {…}. */
            const char *yq[] = { "%s", "'%s'", "\"%s\"" };
            const char *yv[] = { names[i], names[i], yesc[i] };
            for (int q = 0; q < 3; q++) {
                char nm[256];
                if (q == 0 && strstr(names[i], " #")) continue;   /* без кавычек « #» — начало комментария YAML */
                snprintf(nm, sizeof nm, yq[q], yv[q]);
                snprintf(txt, sizeof txt,
                    "proxies:\n  - name: %s\n    type: vless\n    server: h.example\n    port: 443\n    uuid: %s\n", nm, U);
                snprintf(lbl, sizeof lbl, "имя %d: Clash, блок, вид %d", i, q);
                check_n(lbl, 1, (long)vless_parse_sub(txt, nodes, 4, &st));
                check("  имя цело", names[i], nodes[0].name);
                snprintf(txt, sizeof txt,
                    "proxies:\n  - {name: %s, type: vless, server: h.example, port: 443, uuid: %s}\n", nm, U);
                snprintf(lbl, sizeof lbl, "имя %d: Clash, поток, вид %d", i, q);
                check_n(lbl, 1, (long)vless_parse_sub(txt, nodes, 4, &st));
                check("  имя цело", names[i], nodes[0].name);
            }
        }
        /* Длинное имя режется по границе знака: 4-байтовый эмодзи на границе не рвётся. */
        char big[400] = "\xF0\x9F\x93\xB1";
        for (int i = 0; i < 40; i++) strcat(big, "\xF0\x9F\x93\xB1\xF0\x9F\x87\xA9");
        char txt[1024];
        struct vless_node n;
        snprintf(txt, sizeof txt, "vless://%s@h.example:443?security=none#%s", U, big);
        check_n("длинное имя из эмодзи: разобрано", 0, vless_parse_url(txt, &n));
        check_n("  UTF-8 цел", 1, utf8_ok(n.name));
    }

    /* finalmask.tcp fragment: конфиг Xray и параметр fm ссылки. */
    {
        const char *fmt = "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"id\":\"u\",\"address\":\"h.example\","
            "\"port\":443},\"streamSettings\":{\"finalmask\":%s,\"network\":\"ws\",\"security\":\"tls\","
            "\"tlsSettings\":{\"serverName\":\"h.example\"}}}]}";
        #define FRAG(s) "{\"tcp\":[{\"type\":\"fragment\",\"settings\":" s "}]}"
        char js[1024];
        struct vless_node n, m;
        struct vless_sub_stats st = {0};
        const char *std = FRAG("{\"delay\":\"0\",\"length\":\"10-20\",\"packets\":\"tlshello\"}");
        snprintf(js, sizeof js, fmt, std);
        check_n("fragment: конфиг Xray принят", 1, vless_parse_sub(js, &n, 1, &st) == 1 && n.frag);
        if (n.frag) check_n("  записи, 10-20, без задержки", 1, n.frag->records == 1 && n.frag->len_n == 1 &&
                n.frag->len[0].from == 10 && n.frag->len[0].to == 20 && n.frag->delay_n == 1 &&
                !n.frag->delay[0].to && !n.frag->split.to);
        struct tr_node t = {0};
        sl_tr_node(&n, &t);
        check_n("  доходит до транспорта", 1, t.frag == n.frag);
        snprintf(js, sizeof js, "vless://u@h.example:443?security=tls&sni=h.example&fm=%s",
            "%7B%22tcp%22%3A%5B%7B%22type%22%3A%22fragment%22%2C%22settings%22%3A%7B%22packets%22%3A%22tlshello%22%2C"
            "%22length%22%3A%2210-20%22%2C%22delay%22%3A0%7D%7D%5D%7D#x");
        check_n("fragment: fm ссылки — те же настройки, один экземпляр", 1, !vless_parse_url(js, &m) && m.frag == n.frag);
        snprintf(js, sizeof js, fmt, FRAG("{\"packets\":\"1-3\",\"lengths\":[5,\"40-30\"],\"delays\":[\"1-2\",3],\"maxSplit\":\"4\"}"));
        check_n("fragment: наборы lengths и delays", 1, vless_parse_sub(js, &n, 1, &st) == 1 && n.frag &&
                !n.frag->records && n.frag->len_n == 2 && n.frag->len[0].to == 5 && n.frag->len[1].from == 30 &&
                n.frag->len[1].to == 40 && n.frag->delay_n == 2 && n.frag->delay[1].from == 3 && n.frag->split.to == 4);
        const char *none[] = { "{}", "null", "{\"tcp\":[]}", "{\"tcp\":[{\"type\":\"noise\",\"settings\":{}}]}",
            "{\"quicParams\":{\"congestion\":\"bbr\"}}", FRAG("{\"packets\":\"2-3\",\"length\":5}") };
        for (size_t i = 0; i < sizeof none / sizeof *none; i++) {
            snprintf(js, sizeof js, fmt, none[i]);
            check_n("finalmask без нарезки Hello: узел пригоден", 1, vless_parse_sub(js, &n, 1, &st) == 1 && !n.frag);
        }
        const char *bad[] = { FRAG("{\"packets\":\"tlshello\"}"), FRAG("{\"packets\":\"tlshello\",\"length\":\"0-9\"}"),
            FRAG("{\"packets\":\"0-3\",\"length\":5}"), FRAG("{\"packets\":\"x\",\"length\":5}"),
            FRAG("{\"length\":\"5-\"}"), FRAG("{\"length\":5,\"delay\":60000}"),
            FRAG("{\"lengths\":[1,2,3,4,5,6,7,8,9]}") };
        for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
            snprintf(js, sizeof js, fmt, bad[i]);
            memset(&st, 0, sizeof st);
            check_n("негодный fragment: узел пропущен", 0, vless_parse_sub(js, &n, 1, &st));
            check("  с причиной", "негодный fragment в finalmask", st.reasons[0].reason);
        }
        #undef FRAG
    }

    /* Восемь цифр YAML помещаются в uint32_t, но не всегда в long на роутере. */
    {
        char out[4];
        size_t len;
        size_t used = sl_unescape("UFFFFFFFF", 1, out, &len);
        check_n("Clash: код за пределом Unicode не превращается в символ", 1,
                used == 1 && len == 1 && out[0] == 'U');
    }

    printf("\n%d проверок пройдено", g_pass);
    if (g_fail) {
        printf(", %d ПРОВАЛЕНО\n", g_fail);
        return 1;
    }
    printf("\nвсе проверки прошли\n");
    return 0;
}
