/* HTTPS-запрос модуля steer-warpbox: регистрация в API Cloudflare и проверки через туннель.
 *
 * ТОНКАЯ ОБЁРТКА НАД ОБЩИМ КЛИЕНТОМ (src/proto/tls/httpc.c; в src/lib он не лежит: файлы src/lib входят в
 * каждый профиль, а ему нужен TLS). Здесь жил свой клиент — соединение, ClientHello, рукопожатие, запрос, разбор ответа, — и ровно он стал основой общего: подписки, пакеты плагинов и
 * каталоги ходят тем же кодом (PLUGINS.md, решение О-16). Осталось то, что у WARP своё: ответ целиком в
 * память с пределом WB_RESP_MAX (JSON API), тип тела application/json, тело и при статусе не 2xx (причина
 * отказа лежит в нём), без переадресаций (API отвечает сам), срок на весь запрос.
 *
 * Блокирующий, со сроком на всё: модуль — свой процесс, и ждать ему некого (у демона так нельзя —
 * поэтому там рабочий поток). */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpc.h"
#include "wbhttps.h"
#include "wbjson.h"
#include <arpa/inet.h>

struct acc {
    char *b;
    size_t n, cap;
    int over;
};

static int collect(void *arg, const void *d, size_t n) {
    struct acc *a = arg;
    if (a->n + n > WB_RESP_MAX) { a->over = 1; return 1; }
    if (a->n + n + 1 > a->cap) {
        size_t nc = (a->n + n + 1) * 2;
        char *nb = realloc(a->b, nc);
        if (!nb) return 1;
        a->b = nb;
        a->cap = nc;
    }
    memcpy(a->b + a->n, d, n);
    a->n += n;
    return 0;
}

int wb_https_tracked(const struct wb_req *q, const struct wb_route *rt, struct wb_resp *out, char *why, size_t wn, struct wb_delivery *d) {
    if(d) memset(d,0,sizeof *d);
    out->status = 0;
    out->body = NULL;
    out->body_n = 0;
    if (why && wn) why[0] = '\0';
    char literal[INET_ADDRSTRLEN];
    const char *addr = q->addr;
    if (rt && (rt->mark || (rt->dev && *rt->dev)) && (!addr || !*addr)) {
        /* DNS and API use the same enforced socket path. The bootstrap has a
         * literal address, TLS/SNI validation, no redirects and no recursion. */
        if ((!rt->mark && (!rt->dev || !*rt->dev)) || strlen(q->host) > 253 || !*q->host ||
            strspn(q->host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") != strlen(q->host))
            return -1;
        char path[300];
        snprintf(path, sizeof path, "/dns-query?name=%s&type=A", q->host);
        struct wb_req dns = {.host = "cloudflare-dns.com",
                             .addr = "1.1.1.1",
                             .method = "GET",
                             .path = path,
                             .headers = "Accept: application/dns-json\r\n",
                             .timeout_ms = 2500};
        struct wb_resp ans;
        char status[16];
        int found = 0;
        if (wb_https_tracked(&dns, rt, &ans, why, wn, NULL))
            return -1;
        if (ans.status == 200 && ans.body && ans.body_n <= 65536 &&
            !wb_json_get(ans.body, "Status", status, sizeof status) && !strcmp(status, "0")) {
            for (int i = 0; i < 32 && !found; i++) {
                char k[48], type[12];
                struct in_addr ip;
                snprintf(k, sizeof k, "Answer.%d.type", i);
                if (wb_json_get(ans.body, k, type, sizeof type))
                    break;
                if (strcmp(type, "1"))
                    continue;
                snprintf(k, sizeof k, "Answer.%d.data", i);
                found = !wb_json_get(ans.body, k, literal, sizeof literal) && inet_pton(AF_INET, literal, &ip) == 1;
            }
        }
        wb_resp_free(&ans);
        if (!found) {
            if (why && wn)
                snprintf(why, wn, "underlay DNS unavailable");
            return -1;
        }
        addr = literal;
    }
    char url[1100];
    unsigned port = q->port ? q->port : 443u;
    int ul = port == 443 ? snprintf(url, sizeof url, "https://%s%s", q->host, q->path)
                         : snprintf(url, sizeof url, "https://%s:%u%s", q->host, port, q->path);
    if (ul <= 0 || (size_t)ul >= sizeof url) { if (why && wn) snprintf(why, wn, "ссылка не уместилась"); return -1; }
    size_t hl = q->headers ? strlen(q->headers) : 0;
    char *hdrs = malloc(hl + 64);
    if (!hdrs) { if (why && wn) snprintf(why, wn, "нет памяти"); return -1; }
    snprintf(hdrs, hl + 64, "%s%s", q->headers ? q->headers : "", q->body ? "Content-Type: application/json\r\n" : "");

    struct acc a = {0};
    struct http_req hq = {
        .url = url,
        .method = q->method,
        .headers = hdrs,
        .body = q->body,
        .body_n = q->body_n,
        .addr = addr && *addr ? addr : NULL,
        .any_status = 1,
        .body_cb = collect,
        .cb_arg = &a,
        .max_redirects = -1,
        .total_ms = q->timeout_ms > 0 ? q->timeout_ms : 20000,
        .mark = rt ? rt->mark : 0,
        .dev = rt ? rt->dev : NULL,
    };
    struct http_resp r;
    char w2[300];
    int rc = http_get_tracked(&hq, &r, w2, sizeof w2, d ? &d->sent : NULL);
    if(d) {
        size_t n; const char *v=http_resp_header(&r,"Retry-After",&n);
        if(v && n<sizeof d->retry_after) memcpy(d->retry_after,v,n);
        d->status=r.status; /* survives a truncated/oversized 429 body */
    }
    free(hdrs);
    if (rc != 0) {
        if (why && wn) {
            if (a.over) snprintf(why, wn, "ответ длиннее %d байт", WB_RESP_MAX);
            else snprintf(why, wn, "%s", w2);
        }
        http_resp_free(&r);
        free(a.b);
        return -1;
    }
    if (!a.b) a.b = calloc(1, 1);
    if (!a.b) { http_resp_free(&r); if (why && wn) snprintf(why, wn, "нет памяти"); return -1; }
    a.b[a.n] = '\0';
    out->status = r.status;
    out->body = a.b;
    out->body_n = a.n;
    http_resp_free(&r);
    return 0;
}

void wb_resp_free(struct wb_resp *r) {
    free(r->body);
    r->body = NULL;
    r->body_n = 0;
}

int wb_https(const struct wb_req *q,const struct wb_route *rt,struct wb_resp *out,char *why,size_t wn) {
    return wb_https_tracked(q,rt,out,why,wn,NULL);
}
