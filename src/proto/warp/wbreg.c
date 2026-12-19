/* Регистрация устройства WARP (steer-warpbox; WARPBOX.md в хабе, раздел «Модуль», п. 1).
 *
 * КАК. Ключ X25519 — здесь, на роутере (xc_x25519_keypair): закрытый ключ никуда не уходит. POST
 * `/<версия>/reg` с открытым ключом даёт id, token, ключ пира и адреса туннеля, но устройство
 * приходит выключенным (warp_enabled=false): рукопожатие идёт, а данные Cloudflare молча
 * отбрасывает — так ломается регистрация без второго шага (разбор brb). Второй шаг — PATCH
 * `/<версия>/reg/<id>` с Bearer token и {"warp_enabled":true}; проверено 2026-10-12 с машины
 * разработки: 200 и warp_enabled=true, после чего туннель несёт данные.
 *
 * POST выдаётся только по долговечной квитанции роутера. В одном цикле адреса перебираются с тем же
 * ключом; после сбоя известная регистрация продолжается с записанного шага. POST, ответ на который
 * потерян, в следующем цикле не продолжается — продолжать нечего (нет id и token): ключ
 * отбрасывается, и регистрация идёт заново новым ключом под тем же бюджетом. Так делает
 * Zapret-Manager (_awg_cf_register): каждая попытка — новый ключ и все источники по очереди.
 * После 429 на POST API этим путём остаётся реле; путь с другим адресом выхода (другое подключение,
 * загрузочный туннель) снова пробует API: Cloudflare ограничивает частоту по адресу. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "reality.h"
#include "wbhttps.h"
#include "wbbudget.h"
#include "wbregpolicy.h"
#include <limits.h>
#include "wbjson.h"
#include "wbreg.h"
#include "wbtask.h"
#include "wbx509.h"
#include "scrypto.h"

#define CF_UA "okhttp/3.12.1"
#define CF_VER "a-6.11-2223"

static const struct {
    const char *host, *path;
} REG_HOSTS[] = {
    {"api.cloudflareclient.com", "/v0a4005/reg"},   {"api.cloudflareclient.com", "/v0i1909051800/reg"},
    {"api.cloudflareclient.com", "/v0a2158/reg"},   {"api.cloudflareclient.com", "/v0a1922/reg"},
    {"edge-client-api.vercel.app", "/v0a4005/reg"},
};

static void b64(const unsigned char *in, size_t n, char *out) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16 | (i + 1 < n ? (unsigned)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = T[v >> 18 & 63];
        out[o++] = T[v >> 12 & 63];
        out[o++] = i + 1 < n ? T[v >> 6 & 63] : '=';
        out[o++] = i + 2 < n ? T[v & 63] : '=';
    }
    out[o] = '\0';
}

int wb_b64_decode(const char *in, unsigned char *out, size_t cap) {
    size_t o = 0;
    unsigned v = 0;
    int bits = 0;
    for (const char *p = in; *p && *p != '='; p++) {
        int c = *p;
        int d = c >= 'A' && c <= 'Z'   ? c - 'A'
                : c >= 'a' && c <= 'z' ? c - 'a' + 26
                : c >= '0' && c <= '9' ? c - '0' + 52
                : c == '+' || c == '-' ? 62
                : c == '/' || c == '_' ? 63
                                       : -1;
        if (d < 0)
            return -1;
        v = (v << 6) | (unsigned)d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o == cap)
                return -1;
            out[o++] = (unsigned char)(v >> bits);
        }
    }
    return (int)o;
}

static void wipe(void *p, size_t n) {
    volatile unsigned char *v = p;
    while (n--)
        *v++ = 0;
}

/* Поля ответа регистрации: у прямого API — внутри result, у реле — бывает и без него. */
static int reg_fields(const char *doc, struct wb_reg *r) {
    char pfx[16] = "result.";
    char tmp[64];
    if (wb_json_get(doc, "result.id", tmp, sizeof(tmp)) != 0)
        pfx[0] = '\0';
    char path[96];
    unsigned char addr[16];
#define F(field, dst) (snprintf(path, sizeof(path), "%s" field, pfx), wb_json_string(doc, path, dst, sizeof(dst)))
    if (F("id", r->id) || F("token", r->token) || F("config.peers.0.public_key", r->peer_pub) ||
        F("config.interface.addresses.v4", r->v4) || !*r->id || !*r->token || !*r->peer_pub ||
        inet_pton(AF_INET, r->v4, addr) != 1)
        return -1;
    if (!F("config.interface.addresses.v6", r->v6) && *r->v6 && inet_pton(AF_INET6, r->v6, addr) != 1)
        return -1;
    F("config.client_id", r->client_id);
#undef F
    return 0;
}

struct cycle {
    struct wb_budget budget;
    const struct wb_route *route;
    struct wb_route boot;
    const struct wb_reg_path *net;
    const char *pending;
    const _Atomic int *owner_stop;
    int64_t deadline_ms;
    const char *via;
    const char *attempt_host;
    int status;
    int unknown;
    int relay_only; /* 429 от API на этом пути: дальше по нему только реле */
    int throttled;  /* был 429 в этом цикле: итог rate_limited, серию ошибок не сбрасывать */
    int wan_throttled; /* 429 пришёл на адрес WAN (напрямую или через ReCheck) */
    const char *last_host;
    char attempts[192];
};
static int cancelled(const struct cycle *x, char *why, size_t wn) {
    if (!x->owner_stop || !*x->owner_stop) return 0;
    snprintf(why, wn, "%s", WB_CANCEL_OWNER);
    return 1;
}
static int64_t now_ms(void) {
    struct timespec t;
    return clock_gettime(CLOCK_BOOTTIME, &t) ? -1 : (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int stopped(const struct cycle *x, char *why, size_t wn) {
    if (cancelled(x, why, wn)) return 1;
    int64_t now = now_ms();
    if (now >= 0 && now < x->deadline_ms) return 0;
    snprintf(why, wn, "%s", now < 0 ? "io_error" : "job_deadline");
    return 1;
}

static void report_attempt(struct cycle *x, const char *outcome) {
    if (!x->attempt_host) return;
    char code[24];
    snprintf(code, sizeof code, "HTTP %d", x->status);
    if (x->via)
        fprintf(stderr, "steer-warpbox: регистрация: путь %s, адрес %s — %s\n",
                !strcmp(x->via, WB_BOOT_VIA) ? "загрузочный туннель" : strcmp(x->via, "direct") ? x->via : "напрямую", x->attempt_host,
                outcome ? outcome : x->status ? code : "таймаут");
    x->attempt_host = NULL;
}

enum delivery { STOP = -1, ANSWER, UNSENT, NO_REPLY, THROTTLED };

/* Only fixed host/method names, HTTP codes and local labels go into diagnostics. */
static void note(struct cycle *x, const struct wb_req *q, int status, const char *outcome) {
    size_t n = strlen(x->attempts);
    int same = x->last_host && !strcmp(q->host, x->last_host);
    char code[16];
    snprintf(code, sizeof code, "%d", status);
    snprintf(x->attempts + n, sizeof x->attempts - n, "%s%s%s%s%s", same ? ", " : n ? "; " : "",
             same ? "" : q->host, same ? "" : ": ", !strcmp(q->method, "PATCH") ? "PATCH " : "",
             outcome ? outcome : code);
    x->last_host = q->host;
}
static enum delivery exchange(struct cycle *x, const struct wb_req *q, struct wb_resp *res, char *why, size_t wn) {
    struct wb_delivery d;
    char discard[128];
    struct wb_req bounded = *q;
    x->status = 0;
    if (cancelled(x, why, wn)) return STOP;
    int64_t now = now_ms();
    if (now < 0 || now >= x->deadline_ms) {
        snprintf(why, wn, "%s", now < 0 ? "io_error" : "job_deadline");
        return STOP;
    }
    int64_t ms = x->deadline_ms - now;
    if (x->via && bounded.timeout_ms > 6000) bounded.timeout_ms = 6000;
    if (ms < bounded.timeout_ms) bounded.timeout_ms = (int)ms;
    int rc = x->net ? wb_reg_https(&bounded, x->net, res, discard, sizeof discard, &d)
                    : wb_https_tracked(&bounded, x->route, res, discard, sizeof discard, &d);
    x->status = d.status ? d.status : !rc ? res->status : 0;
    if (x->status == 429 || !rc)
        note(x, q, x->status, NULL);
    else
        note(x, q, 0, d.sent ? "нет ответа" : "нет связи");
    if (x->status == 429) {
        struct wb_clock c;
        int bad = wb_clock_read(&c) || wb_budget_429(&x->budget, &c, d.retry_after, time(NULL));
        snprintf(why, wn, "%s", bad ? "io_error" : "rate_limited");
        if (!rc)
            wb_resp_free(res);
        /* Квитанция и пауза уже записаны. Для PATCH устройство известно,
         * новую регистрацию вместо продолжения не начинаем. */
        if (!bad && !strcmp(q->method, "POST") && !strcmp(q->host, REG_HOSTS[0].host)) {
            x->relay_only = x->throttled = 1;
            if (x->via && strcmp(x->via, WB_BOOT_VIA) && (!x->net || !x->net->table)) x->wan_throttled = 1;
            return THROTTLED;
        }
        return STOP;
    }
    if (rc) {
        snprintf(why, wn, "%s", d.sent ? "register_outcome_unknown" : "registration_failed");
        return d.sent ? NO_REPLY : UNSENT;
    }
    return ANSWER;
}
static void boot_close(struct cycle *x, const struct wb_reg_plan *plan) {
    if (x->route != &x->boot) return;
    plan->boot_close(plan->arg);
    x->route = NULL;
}
/* Рукопожатие ещё не доказывает доступность API. Любой HTTP-ответ
 * подтверждает путь, на 429 остаётся общий запрет. */
static int boot_connect(struct cycle *x, const struct wb_reg_plan *plan, int builtin, wb_reg_guard guard,
                        const void *owner, char *why, size_t wn) {
    if (x->route == &x->boot) return 0;
    x->net = NULL;
    x->via = WB_BOOT_VIA;
    const struct wb_req q = {.host = REG_HOSTS[0].host, .method = "GET", .path = REG_HOSTS[0].path,
                             .timeout_ms = 3500};
    int64_t end = x->deadline_ms - 20000;
    if (stopped(x, why, wn)) return -1;
    if (now_ms() >= end) return 1;
    struct wb_reg boot;
    int source = wb_reg_boot_load(plan->boot_path, &boot, builtin);
    int rc = 1, logged = 0;
    while (source >= 0 && !stopped(x, why, wn) && now_ms() < end) {
        if (guard && !guard(owner, plan->boot_path, &boot)) break;
        if (!logged) {
            fprintf(stderr, "steer-warpbox: регистрация: загрузочный профиль %s\n",
                    source ? "встроенный" : "из файла bootstrap.reg");
            logged = 1;
        }
        if (plan->boot_next(plan->arg, &boot, end, &x->boot)) break;
        x->route = &x->boot;
        struct wb_resp res;
        enum delivery result = exchange(x, &q, &res, why, wn);
        if (result == ANSWER) {
            wb_resp_free(&res);
            rc = 0;
            break;
        }
        boot_close(x, plan);
        if (result == STOP) { rc = -1; break; }
    }
    wb_reg_wipe(&boot);
    return rc > 0 && stopped(x, why, wn) ? -1 : rc;
}
static int enable(struct cycle *x, const char *host, const char *path, struct wb_reg *r, char *why, size_t wn) {
    char p[160], hdr[400];
    snprintf(p, sizeof(p), "%s/%s", path, r->id);
    snprintf(hdr, sizeof(hdr),
             "User-Agent: " CF_UA "\r\nCF-Client-Version: " CF_VER "\r\n"
             "Authorization: Bearer %s\r\n",
             r->token);
    static const char body[] = "{\"warp_enabled\":true}";
    struct wb_req q = {.host = host,
                       .method = "PATCH",
                       .path = p,
                       .headers = hdr,
                       .body = body,
                       .body_n = sizeof(body) - 1,
                       .timeout_ms = 25000};
    struct wb_resp res;
    enum delivery rc = exchange(x, &q, &res, why, wn);
    if (rc != ANSWER) {
        x->unknown |= rc == NO_REPLY;
        return rc == STOP ? -1 : 1;
    }
    char en[8] = "";
    int ok = res.status / 100 == 2 &&
             (wb_json_get(res.body, "result.warp_enabled", en, sizeof(en)) == 0 ||
              wb_json_get(res.body, "warp_enabled", en, sizeof(en)) == 0) &&
             !strcmp(en, "true");
    if (!ok && res.status / 100 == 2)
        note(x, &q, 0, "не включён");
    wb_resp_free(&res);
    return ok ? 0 : 1;
}

/* Готовая регистрация santa-atmo.ru: ключ создал чужой сервер — только последним запасом. */
static int reg_ready(struct cycle *x, struct wb_reg *r, char *why, size_t wn) {
    struct wb_req q = {.host = "santa-atmo.ru", .method = "GET", .path = "/warp/warp.php", .timeout_ms = 30000};
    struct wb_resp res;
    x->attempt_host = q.host;
    x->status = 0;
    enum delivery rc = exchange(x, &q, &res, why, wn);
    if (rc != ANSWER)
        return rc == UNSENT ? 1 : -1;
    char en[8] = "";
    int ok = res.status == 200 && wb_json_get(res.body, "result.key", r->priv, sizeof(r->priv)) == 0 &&
             wb_json_get(res.body, "result.config.peers.0.public_key", r->peer_pub, sizeof(r->peer_pub)) == 0 &&
             wb_json_get(res.body, "result.config.interface.addresses.v4", r->v4, sizeof(r->v4)) == 0 &&
             wb_json_get(res.body, "result.warp_enabled", en, sizeof(en)) == 0 && !strcmp(en, "true");
    if (ok) {
        wb_json_get(res.body, "result.config.interface.addresses.v6", r->v6, sizeof(r->v6));
        snprintf(r->api, sizeof(r->api), "santa-atmo.ru");
        r->id[0] = r->token[0] = '\0';
    } else {
        if (res.status / 100 == 2)
            note(x, &q, 0, "неполный ответ");
        snprintf(why, wn, "registration_failed");
        wipe(r->priv, sizeof(r->priv));
    }
    wb_resp_free(&res);
    return ok ? 0 : 1;
}

static int new_key(struct wb_reg *r, char *why, size_t wn) {
    memset(r, 0, sizeof(*r));
    unsigned char priv[32], pub[32];
    if (xc_x25519_keypair(priv, pub) != 0) {
        snprintf(why, wn, "ключ X25519 не создался");
        return -1;
    }
    b64(priv, 32, r->priv);
    b64(pub, 32, r->pub);
    wipe(priv, sizeof(priv));
    return 0;
}

#define REG_COUNT (sizeof(REG_HOSTS) / sizeof(*REG_HOSTS))
static size_t next_host(size_t i) {
    size_t j = i + 1;
    while (j < REG_COUNT && !strcmp(REG_HOSTS[i].host, REG_HOSTS[j].host))
        j++;
    return j;
}

/* Before the first POST record the key alone. During failover keep the known
 * enable_only receipt on disk until another complete registration replaces it. */
static int reg_body(const struct wb_reg *r, char *body, size_t n) {
    char tos[40];
    time_t now = time(NULL);
    strftime(tos, sizeof(tos), "%Y-%m-%dT%H:%M:%S.000Z", gmtime(&now));
    return snprintf(body, n,
                    "{\"key\":\"%s\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"%s\","
                    "\"model\":\"PC\",\"type\":\"Android\",\"locale\":\"en_US\"}",
                    r->pub, tos);
}
static int create(struct cycle *x, struct wb_reg *r, size_t start, int fresh, int keep, char *why, size_t wn) {
    if (fresh) {
        if (new_key(r, why, wn))
            return -1;
    } else {
        struct wb_reg key = {0};
        strcpy(key.priv, r->priv);
        strcpy(key.pub, r->pub);
        *r = key;
        wb_reg_wipe(&key);
    }
    char body[400];
    int bn = reg_body(r, body, sizeof body), renewed = 0;
    if (now_ms() >= x->deadline_ms) {
        if (!keep && !x->unknown) unlink(x->pending);
        snprintf(why, wn, "job_deadline");
        return -1;
    }
    if (fresh && wb_reg_save(x->pending, r)) {
        snprintf(why, wn, "io_error");
        return -1;
    }
    for (size_t i = start; i < REG_COUNT;) {
        if (x->relay_only && !strcmp(REG_HOSTS[i].host, REG_HOSTS[0].host)) {
            i = next_host(i);
            continue;
        }
        struct wb_req q = {.host = REG_HOSTS[i].host,
                           .method = "POST",
                           .path = REG_HOSTS[i].path,
                           .headers = "User-Agent: " CF_UA "\r\nCF-Client-Version: " CF_VER "\r\n",
                           .body = body,
                           .body_n = (size_t)bn,
                           .timeout_ms = 25000};
        struct wb_resp res;
        x->attempt_host = q.host;
        x->status = 0;
        enum delivery rc = exchange(x, &q, &res, why, wn);
        if (rc == STOP) {
            if (!keep && !x->unknown &&
                (!strcmp(why, "rate_limited") || !strcmp(why, "job_deadline") || !strcmp(why, WB_CANCEL_OWNER)))
                unlink(x->pending);
            return -1;
        }
        if (rc != ANSWER) {
            report_attempt(x, NULL);
            x->unknown |= rc == NO_REPLY;
            i = next_host(i);
            continue;
        }
        int status = res.status;
        int ok = status / 100 == 2 && !reg_fields(res.body, r);
        /* 401 «Invalid public key» (код 1001): этот ключ уже зарегистрирован прошлым POST, ответ на
         * который потерялся. Повторно Cloudflare его не примет ни по одному адресу и пути. */
        int taken = status == 401 && res.body && strstr(res.body, "Invalid public key");
        wb_resp_free(&res);
        if (ok) {
            snprintf(r->api, sizeof r->api, "%s%s", q.host, q.path);
            if (x->via) strcpy(r->via, x->via);
            if (x->unknown) strcpy(r->uncertain, "1");
            strcpy(r->step, "enable");
            if (wb_reg_save(x->pending, r)) {
                snprintf(why, wn, "io_error");
                return -1;
            }
            return 0;
        }
        if (status / 100 == 2) {
            note(x, &q, 0, "неполный ответ");
            snprintf(why, wn, "register_outcome_unknown");
            return -1;
        }
        if (taken && !renewed) {
            report_attempt(x, "ключ уже зарегистрирован, беру новый");
            renewed = 1;
            if (new_key(r, why, wn)) return -1;
            bn = reg_body(r, body, sizeof body);
            /* Прежняя регистрация осиротела. В .pending — новый ключ, без отметки о потерянном ответе. */
            x->unknown = 0;
            if (wb_reg_save(x->pending, r)) {
                snprintf(why, wn, "io_error");
                return -1;
            }
            continue;
        }
        report_attempt(x, NULL);
        i++;
    }
    return 1;
}

/* ---- кэш регистрации: «ключ=значение» по строке, права 0600, запись заменой ---------------- */

static const struct {
    const char *k;
    size_t off, n;
} FIELDS[] = {
#define FL(name) {#name, offsetof(struct wb_reg, name), sizeof(((struct wb_reg *)0)->name)}
    FL(id),        FL(token), FL(priv), FL(pub),     FL(peer_pub), FL(v4),     FL(v6),
    FL(client_id), FL(api), FL(via), FL(verified), FL(uncertain), FL(step), FL(mq_priv), FL(mq_peer),  FL(mq_ep4), FL(mq_ep6),
#undef FL
};

static int sync_parent(const char *path) {
    char buf[PATH_MAX];
    if (snprintf(buf, sizeof buf, "%s", path) >= (int)sizeof buf)
        return -1;
    char *slash = strrchr(buf, '/');
    if (slash)
        *slash = 0;
    int fd = open(slash ? (*buf ? buf : "/") : ".", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    int rc = fsync(fd);
    close(fd);
    return rc;
}
int wb_reg_save(const char *path, const struct wb_reg *r) {
    for (size_t i = 0; i < sizeof FIELDS / sizeof *FIELDS; i++)
        if (strpbrk((const char *)r + FIELDS[i].off, "\r\n"))
            return -1;
    char tmp[PATH_MAX];
    if (snprintf(tmp, sizeof tmp, "%s.XXXXXX", path) >= (int)sizeof tmp)
        return -1;
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd < 0)
        return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    for (size_t i = 0; i < sizeof(FIELDS) / sizeof(FIELDS[0]); i++)
        fprintf(f, "%s=%s\n", FIELDS[i].k, (const char *)r + FIELDS[i].off);
    int bad = ferror(f) || fflush(f) != 0 || fsync(fileno(f)) != 0;
    bad |= fclose(f) != 0;
    if (bad || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return sync_parent(path);
}

/* Для загрузочного профиля отличаем отсутствие файла (1) от ошибки (-1).
 * parsed: файл прочитан без ошибок, даже если запись неполная. */
static int reg_read(const char *path, struct wb_reg *r, int private_file, int *parsed) {
    memset(r, 0, sizeof(*r));
    if (parsed) *parsed = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return private_file && errno == ENOENT ? 1 : -1;
    struct stat st;
    FILE *f;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > 8192 ||
        (private_file && (st.st_uid != geteuid() || (st.st_mode & 077))) || !(f = fdopen(fd, "r"))) {
        close(fd);
        return -1;
    }
    char line[512];
    unsigned char seen[sizeof FIELDS / sizeof *FIELDS] = {0};
    size_t bytes = 0;
    int bad = 0;
    while (!bad && fgets(line, sizeof line, f)) {
        size_t len = strlen(line);
        bytes += len;
        if (len == sizeof line - 1 && line[len - 1] != '\n') {
            bad = 1;
            break;
        }
        if (len && line[len - 1] == '\n') line[--len] = 0;
        if (len && line[len - 1] == '\r') line[--len] = 0;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq++ = 0;
        for (size_t i = 0; i < sizeof seen; i++) {
            if (strcmp(line, FIELDS[i].k)) continue;
            /* Не превращать повреждённое verified=10 в подтверждённое verified=1. */
            size_t n = strlen(eq);
            if (seen[i] || n >= FIELDS[i].n || strchr(eq, '\r')) {
                bad = 1;
                break;
            }
            seen[i] = 1;
            memcpy((char *)r + FIELDS[i].off, eq, n + 1);
            break;
        }
    }
    wipe(line, sizeof line);
    bad |= ferror(f) || bytes != (size_t)st.st_size; /* обрыв или нулевой байт внутри строки */
    fclose(f);
    if (parsed) *parsed = !bad;
    /* identity_free сверяет и ключи незавершённых .pending без ответа провайдера. */
    return !bad && r->priv[0] && r->peer_pub[0] && r->v4[0] ? 0 : -1;
}
static int reg_load(const char *path, struct wb_reg *r, int private_file) {
    return reg_read(path, r, private_file, NULL);
}

int wb_reg_load(const char *path, struct wb_reg *r) {
    return reg_load(path, r, 0);
}

/* .pending, в котором нет ответа провайдера: ключ записан до POST, ответ потерян (или запись
 * очищена после отказа). Устройства с известным id нет — продолжать нечего. */
/* .pending, который сам уже не продвинется: нечитаемая запись или PATCH «enrolling», ответ на который
 * потерян (его не повторяют). Раньше такой файл держал туннель в register_outcome_unknown навсегда.
 * Через час считаем регистрацию брошенной: устройство у Cloudflare осиротеет, туннель получит новое. */
int wb_reg_pending_stuck(const char *path) {
    struct stat st;
    time_t now = time(NULL);
    if (lstat(path, &st) || !S_ISREG(st.st_mode) || now < st.st_mtime || now - st.st_mtime < WB_PENDING_STUCK_S)
        return 0;
    struct wb_reg r;
    int stuck = wb_reg_load(path, &r) != 0;
    if (!stuck) stuck = !strcmp(r.step, "enrolling");
    wb_reg_wipe(&r);
    return stuck;
}
int wb_reg_pending_abandoned(const char *path) {
    struct wb_reg r;
    int parsed;
    reg_read(path, &r, 0, &parsed);
    int abandoned = parsed && !r.id[0] && !r.token[0] && !r.peer_pub[0] && !r.v4[0] && !r.step[0] && !r.mq_priv[0];
    wb_reg_wipe(&r);
    return abandoned;
}

/* В файл AWG ключ идёт как есть. Проверяем тот же формат, что и key_from_b64:
 * обычный base64 с заполнением и нулевыми остаточными битами. */
static int boot_key_valid(const char *s) {
    unsigned char key[32];
    char encoded[45];
    int ok = wb_b64_decode(s, key, sizeof key) == 32;
    if (ok) {
        b64(key, sizeof key, encoded);
        ok = !strcmp(s, encoded);
        wipe(encoded, sizeof encoded);
    }
    wipe(key, sizeof key);
    return ok;
}

int wb_reg_boot_load(const char *path, struct wb_reg *r, int builtin) {
    /* Только отсутствие файла разрешает подстановку. Ошибки прав и содержимого — отказ. */
    int source = reg_load(path, r, 1);
    if (source < 0 || (source && !builtin)) return -1;
    if (source) {
        /* Zapret-Manager, Copyright 2026 StressOzz, Apache-2.0 (plugins/warpbox/NOTICE).
         * ZapretManager_LuCI.sh: AWG_BOOT_PRIV, AWG_WARP_PEER, AWG_BOOT_IP.
         * Общий профиль только для транспорта регистрации, ключ слота создаёт new_key. */
        strcpy(r->priv, "4OnO86dDLpqJ2U10ODwX3tarx6xlRGLfkmbSBtMgaHg=");
        strcpy(r->peer_pub, "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=");
        strcpy(r->v4, "172.16.0.3");
    }
    struct in_addr ip;
    int ok = !r->step[0] && !r->uncertain[0] && !r->mq_priv[0] &&
             inet_pton(AF_INET, r->v4, &ip) == 1 && boot_key_valid(r->priv) && boot_key_valid(r->peer_pub);
    r->v6[0] = 0;
    return ok ? source : -1;
}

/* В intent должна попасть именно та регистрация, по которой построен
 * новый туннель. Сверяем уже прочитанный образ .rotate в формате wb_reg_save. */
int wb_reg_matches_image(const char *data, size_t n, const struct wb_reg *r) {
    if (!data) return 0;
    for (size_t i = 0; i < sizeof FIELDS / sizeof *FIELDS; i++) {
        const char *key = FIELDS[i].k, *value = (const char *)r + FIELDS[i].off;
        size_t k = strlen(key), v = strlen(value), len = k + v + 2;
        if (n < len || memcmp(data, key, k) || data[k] != '=' ||
            memcmp(data + k + 1, value, v) || data[len - 1] != '\n') return 0;
        data += len;
        n -= len;
    }
    return !n;
}

int wb_reg_matches_disk(const char *path, const struct wb_reg *r) {
    struct wb_reg disk;
    int same = !wb_reg_load(path, &disk);
    for (size_t i = 0; same && i < sizeof FIELDS / sizeof *FIELDS; i++)
        same = !strcmp((const char *)&disk + FIELDS[i].off, (const char *)r + FIELDS[i].off);
    wipe(&disk, sizeof disk);
    return same;
}

void wb_reg_wipe(struct wb_reg *r) { wipe(r, sizeof(*r)); }

/* ---- MASQUE: ключ P-256 у регистрации (WARPBOX.md в хабе, «Протокол») ---------------------------
 *
 * PATCH /<версия>/reg/<id> с Bearer token и {"key": <SPKI DER base64>, "key_type": "secp256r1",
 * "tunnel_type": "masque"} — версия API и заголовки клиента Android, с которыми это работает у usque
 * (v0a4471, «a-6.35-4471», «WARP for Android»). Ответ — та же учётная запись: ключ сервера (PEM) для
 * сверки в рукопожатии, точка входа (адрес с портом 0 — порт не значим), адреса туннеля. */
#define MQ_PATH "/v0a4471/reg/"
#define MQ_UA "WARP for Android"
#define MQ_VER "a-6.35-4471"

/* PEM → base64 тела одной строкой: между «-----BEGIN …-----» и «-----END», только знаки base64.
 * Переводы строк в ответе бывают и настоящими, и буквальными «\\n» (так их оставляет разбор JSON). */
static int pem_body(const char *pem, char *out, size_t n) {
    const char *b = strstr(pem, "-----BEGIN");
    if (!b || !(b = strstr(b + 10, "-----")))
        return -1;
    b += 5;
    const char *e = strstr(b, "-----END");
    if (!e)
        return -1;
    size_t o = 0;
    for (const char *p = b; p < e; p++) {
        if (*p == '\\' && p + 1 < e) {
            p++;
            continue;
        } /* \n, \r */
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '+' ||
            *p == '/' || *p == '=') {
            if (o + 1 >= n)
                return -1;
            out[o++] = *p;
        }
    }
    out[o] = '\0';
    return o ? 0 : -1;
}

/* «адрес:порт» / «[адрес]:порт» → адрес. */
static void ep_host(const char *ep, char *out, size_t n) {
    if (ep[0] == '[') {
        size_t l = strcspn(ep + 1, "]");
        snprintf(out, n, "%.*s", (int)l, ep + 1);
        return;
    }
    const char *c = strrchr(ep, ':');
    snprintf(out, n, "%.*s", c ? (int)(c - ep) : (int)strlen(ep), ep);
}

/* Вернуть устройству ключ WireGuard (смена transport с masque на awg): включение MASQUE заменило у
 * Cloudflare ключ устройства на P-256, и прежний файл туннеля awg больше не принимается (стенд QEMU
 * 2026-10-12: после смены транспорта туда и обратно туннели awg молчали). PATCH тем же путём, что
 * включение MASQUE, с открытой половиной ключа X25519 регистрации. */
static int enroll_wireguard(struct cycle *x, struct wb_reg *r, char *why, size_t wn) {
    if (!r->id[0] || !r->token[0] || !r->pub[0]) {
        snprintf(why, wn, "у регистрации нет id, token или ключа — ключ WireGuard не вернуть");
        return -1;
    }
    char body[256], path[160], hdr[400];
    int bn = snprintf(body, sizeof(body), "{\"key\":\"%s\",\"key_type\":\"curve25519\",\"tunnel_type\":\"wireguard\"}",
                      r->pub);
    snprintf(path, sizeof(path), MQ_PATH "%s", r->id);
    snprintf(hdr, sizeof(hdr),
             "User-Agent: " MQ_UA "\r\nCF-Client-Version: " MQ_VER "\r\n"
             "Authorization: Bearer %s\r\n",
             r->token);
    struct wb_req q = {.host = "api.cloudflareclient.com",
                       .method = "PATCH",
                       .path = path,
                       .headers = hdr,
                       .body = body,
                       .body_n = (size_t)bn,
                       .timeout_ms = 25000};
    struct wb_resp res;
    if (exchange(x, &q, &res, why, wn) != 0)
        return -1;
    int ok = res.status / 100 == 2;
    if (!ok)
        snprintf(why, wn, "возврат ключа WireGuard — ответ %d", res.status);
    wb_resp_free(&res);
    if (!ok)
        return -1;
    wipe(r->mq_priv, sizeof(r->mq_priv));
    r->mq_peer[0] = r->mq_ep4[0] = r->mq_ep6[0] = '\0';
    return 0;
}

int wb_reg_has_masque(const struct wb_reg *r) {
    return r->mq_priv[0] && r->mq_peer[0] && (r->mq_ep4[0] || r->mq_ep6[0]) && r->v4[0];
}

static int enroll_masque(struct cycle *x, struct wb_reg *r, char *why, size_t wn) {
    if (!r->id[0] || !r->token[0]) {
        snprintf(why, wn, "у регистрации нет id и token (готовая чужая) — MASQUE не включить");
        return -1;
    }
    unsigned char priv[32], pub[65], spki[WB_SPKI_P256];
    if (!r->mq_priv[0]) {
        if (sc_p256_keygen(priv, pub)) {
            snprintf(why, wn, "enrollment_failed");
            return -1;
        }
        b64(priv, 32, r->mq_priv);
        if (wb_reg_save(x->pending, r)) {
            wipe(priv, sizeof priv);
            snprintf(why, wn, "io_error");
            return -1;
        }
    } else if (wb_b64_decode(r->mq_priv, priv, 32) != 32 || sc_p256_public(priv, pub)) {
        wipe(priv, sizeof priv);
        snprintf(why, wn, "enrollment_failed");
        return -1;
    }
    wb_p256_spki(pub, spki);
    char spki_b64[160], body[320], path[160], hdr[400];
    b64(spki, sizeof(spki), spki_b64);
    int bn = snprintf(body, sizeof(body), "{\"key\":\"%s\",\"key_type\":\"secp256r1\",\"tunnel_type\":\"masque\"}",
                      spki_b64);
    snprintf(path, sizeof(path), MQ_PATH "%s", r->id);
    snprintf(hdr, sizeof(hdr),
             "User-Agent: " MQ_UA "\r\nCF-Client-Version: " MQ_VER "\r\n"
             "Authorization: Bearer %s\r\n",
             r->token);
    struct wb_req q = {.host = "api.cloudflareclient.com",
                       .method = "PATCH",
                       .path = path,
                       .headers = hdr,
                       .body = body,
                       .body_n = (size_t)bn,
                       .timeout_ms = 25000};
    struct wb_resp res;
    int rc = -1;
    if (exchange(x, &q, &res, why, wn) != 0)
        goto out;
    if (res.status / 100 != 2) {
        snprintf(why, wn, "enrollment_failed");
        wb_resp_free(&res);
        goto out;
    }
    char pfx[16] = "";
    char tmp[64];
    if (wb_json_get(res.body, "result.id", tmp, sizeof(tmp)) == 0)
        snprintf(pfx, sizeof(pfx), "result.");
    char p2[96], pem[512], ep[96];
    snprintf(p2, sizeof(p2), "%sconfig.peers.0.public_key", pfx);
    int ok = wb_json_get(res.body, p2, pem, sizeof(pem)) == 0 && pem_body(pem, r->mq_peer, sizeof(r->mq_peer)) == 0;
    snprintf(p2, sizeof(p2), "%sconfig.peers.0.endpoint.v4", pfx);
    r->mq_ep4[0] = r->mq_ep6[0] = '\0';
    if (wb_json_get(res.body, p2, ep, sizeof(ep)) == 0)
        ep_host(ep, r->mq_ep4, sizeof(r->mq_ep4));
    snprintf(p2, sizeof(p2), "%sconfig.peers.0.endpoint.v6", pfx);
    if (wb_json_get(res.body, p2, ep, sizeof(ep)) == 0)
        ep_host(ep, r->mq_ep6, sizeof(r->mq_ep6));
    snprintf(p2, sizeof(p2), "%sconfig.interface.addresses.v4", pfx);
    wb_json_get(res.body, p2, r->v4, sizeof(r->v4));
    snprintf(p2, sizeof(p2), "%sconfig.interface.addresses.v6", pfx);
    wb_json_get(res.body, p2, r->v6, sizeof(r->v6));
    wb_resp_free(&res);
    if (!ok || (!r->mq_ep4[0] && !r->mq_ep6[0])) {
        snprintf(why, wn, "включение MASQUE: в ответе нет ключа сервера или точки входа");
        r->mq_peer[0] = '\0';
        goto out;
    }
    b64(priv, 32, r->mq_priv);
    rc = 0;
out:
    wipe(priv, sizeof(priv));
    return rc;
}

static int verify_profile(const struct cycle *x, const struct wb_reg_plan *plan, const struct wb_reg *r,
                          wb_reg_guard guard, const void *owner, const char *path, char *why, size_t wn) {
    int proof = plan->verify(plan->arg, r, x->deadline_ms);
    if (cancelled(x, why, wn)) return -1;
    /* Во время пробы этот ключ мог занять другой слот. */
    if (guard && !guard(owner, path, r)) {
        snprintf(why, wn, "register_outcome_unknown");
        return -1;
    }
    if (stopped(x, why, wn)) return -1;
    if (proof < 0) snprintf(why, wn, "verification_unavailable");
    return proof;
}

/* Caller supplies private storage, never an API-selected host or a userspace URL. */
int wb_provision_until(int64_t deadline, const char *etc, const char *path, const char *rotate, int masque,
                       const struct wb_route *route, struct wb_reg *r, char *why, size_t wn, wb_reg_guard guard,
                       const void *owner, const struct wb_reg_plan *plan) {
    char pending[PATH_MAX];
    struct stat st;
    if (snprintf(pending, sizeof pending, "%s.pending", path) >= (int)sizeof pending) {
        snprintf(why, wn, "io_error");
        return -1;
    }
    int cached = !wb_reg_load(path, r);
    int recheck = plan && plan->verify_cached;
    if (!rotate && cached && (!recheck || (!strcmp(r->verified, "1") && lstat(pending, &st) && errno == ENOENT)) &&
        (masque < 0 || (masque ? wb_reg_has_masque(r) : !r->mq_priv[0])))
        return 0;
    if (!cached && (!lstat(path, &st) || errno != ENOENT)) {
        snprintf(why, wn, "io_error");
        return -1;
    }
    if (plan && (!plan->paths || !plan->n || !plan->verify)) {
        snprintf(why, wn, "io_error");
        return -1;
    }
    int64_t now = now_ms();
    if (now < 0) {
        snprintf(why, wn, "io_error");
        return -1;
    }
    struct cycle x = {.pending = pending, .route = route, .deadline_ms = now + 120000,
                      .owner_stop = plan ? plan->owner_stop : NULL};
    if (cancelled(&x, why, wn)) return -1;
    if (deadline && deadline <= x.deadline_ms / 1000) x.deadline_ms = deadline * 1000;
    if (stopped(&x, why, wn)) return -1;
    size_t pi = 0, start = 0, i = REG_COUNT;
    int fresh = 1, keep = 0, rejected = 0, external_tried = 0;
    struct wb_clock c;
    int64_t wait;
    if (wb_clock_read(&c)) {
        snprintf(why, wn, "io_error");
        return -1;
    }
    const char *error = wb_budget_lock(&x.budget, etc, &c);
    if (error) {
        snprintf(why, wn, "%s", error);
        return -1;
    }
    int rc = -1;
    int staged = !lstat(pending, &st);
    if (!staged && errno != ENOENT) {
        snprintf(why, wn, "io_error");
        goto end;
    }
    if (staged && (wb_reg_pending_abandoned(pending) || wb_reg_pending_stuck(pending))) {
        /* Прошлый POST остался без ответа. Без id и token продолжать нечего, а ждать
         * ответа, который уже не придёт, — значит не зарегистрировать туннель никогда. */
        if ((unlink(pending) && errno != ENOENT) || sync_parent(pending)) {
            snprintf(why, wn, "io_error");
            goto end;
        }
        fprintf(stderr, "steer-warpbox: регистрация: прошлый запрос остался без ответа — регистрирую заново с новым ключом\n");
        staged = 0;
    }
    cached = !wb_reg_load(path, r);
    if (!cached && (!lstat(path, &st) || errno != ENOENT)) {
        snprintf(why, wn, "io_error");
        goto end;
    }
    if (!rotate && cached && (!recheck || (!staged && !strcmp(r->verified, "1"))) &&
        (masque < 0 || (masque ? wb_reg_has_masque(r) : !r->mq_priv[0]))) {
        rc = 0;
        goto end;
    }
    int create_new = !staged && (!cached || rotate);
    int proof_saved = 0;
    char cached_id[sizeof r->id] = "";
    if (cached && !rotate) strcpy(cached_id, r->id);
    if (staged && wb_reg_load(pending, r)) {
        snprintf(why, wn, "register_outcome_unknown");
        goto end;
    }
    if (!staged && !rotate && cached && recheck &&
        (masque < 0 || (masque ? wb_reg_has_masque(r) : !r->mq_priv[0]))) {
        if (guard && !guard(owner, path, r)) {
            snprintf(why, wn, "register_outcome_unknown");
            goto end;
        }
        int proof = verify_profile(&x, plan, r, guard, owner, path, why, wn);
        if (proof < 0) goto end;
        if (!proof) {
            strcpy(r->verified, "1");
            if (wb_reg_save(path, r)) goto io_error;
            rc = 0;
            goto end;
        }
        /* Молчание транспорта бывает временным. До публикации замены
         * оставляем старый профиль для повторной проверки после сбоя. */
        create_new = 1;
    }
    if (staged) {
        proof_saved = !*r->step && !*r->verified;
        x.unknown = *r->uncertain || (plan && !strcmp(r->step, "enable_only"));
        keep = 1;
    }
    struct wb_reg_policy policy;
    if (wb_read_policy(etc, &policy)) {
        snprintf(why, wn, "io_error");
        goto end;
    }
    if (!strcmp(r->step, "enrolling")) {
        snprintf(why, wn, "register_outcome_unknown");
        goto end;
    }
    const char *rotate_ticket = create_new && !(plan && plan->reregister) ? rotate : NULL;
    if (stopped(&x, why, wn)) goto end;
    int external = !rotate && policy.external && masque != 1;
    int bootstrap = plan && plan->boot_path && plan->boot_next && plan->boot_close;
    error = wb_budget_admit(&x.budget, create_new, rotate_ticket, policy.interval, policy.daily, &wait);
    if (error && !strcmp(error, "rate_limited") && external && create_new && !staged) {
        /* Готовый ключ santa-atmo не регистрирует устройство у Cloudflare и лимит роутера не тратит.
         * Раньше исчерпанный лимит останавливал регистрацию до этого запаса. */
        fprintf(stderr, "steer-warpbox: регистрация: лимит роутера исчерпан (ещё %llds), пробую готовый ключ santa-atmo.ru\n",
                (long long)wait);
        x.throttled = 1;
        goto external_key;
    }
    if (error) {
        snprintf(why, wn, "%s", error);
        goto end;
    }
    if (plan && staged) {
        for (; pi < plan->n; pi++)
            if (!strcmp(plan->paths[pi].name, *r->via ? r->via : "direct")) break;
        if (pi == plan->n && !(bootstrap && !strcmp(r->via, WB_BOOT_VIA))) {
            /* Подключения, через которое шла регистрация, больше нет (выход удалён или
             * переименован). id и token от пути не зависят: продолжаем первым путём. */
            if (!plan->n) {
                snprintf(why, wn, "registration_failed");
                goto end;
            }
            fprintf(stderr, "steer-warpbox: регистрация: подключения «%s» больше нет — продолжаю через «%s»\n",
                    *r->via ? r->via : "напрямую", plan->paths[0].name);
            pi = 0;
            snprintf(r->via, sizeof r->via, "%s", plan->paths[0].name);
            if (wb_reg_save(pending, r)) goto io_error;
        }
        if (guard && !guard(owner, path, r)) {
            snprintf(why, wn, "register_outcome_unknown");
            goto end;
        }
        x.attempt_host = wb_reg_api_host(r->api);
    }
    if (plan && plan->on_admit && plan->on_admit(plan->arg)) goto io_error;
next:
    /* 429 считается по адресу выхода. Другой выход и загрузочный туннель снова пробуют API;
     * ReCheck выходит тем же адресом WAN, у него остаётся только реле. */
    if (plan) x.relay_only = pi < plan->n && !plan->paths[pi].table ? x.wan_throttled : 0;
    if (plan && pi == plan->n) {
        x.via = WB_BOOT_VIA;
        /* Полная запись ждёт только проверки собственного ключа. */
        if (create_new || *r->step || (masque == 1 && !wb_reg_has_masque(r)) || (!masque && r->mq_priv[0])) {
            int connected = boot_connect(&x, plan, policy.builtin_bootstrap, guard, owner, why, wn);
            if (connected < 0) {
                if (create_new && !keep && !x.unknown && unlink(pending) && errno != ENOENT) goto io_error;
                goto end;
            }
            if (connected > 0) {
                if (staged) goto failed;
                goto advance;
            }
        }
    } else if (plan) {
        const struct wb_reg_path *p = &plan->paths[pi];
        x.net = p;
        x.via = p->name;
    }
    if (create_new) {
        int made = create(&x, r, start, fresh, keep, why, wn);
        fresh = 0;
        if (made < 0) goto end;
        if (made > 0) goto advance;
    }
    if (!(plan && staged) && guard && !guard(owner, path, r)) {
        snprintf(why, wn, "register_outcome_unknown");
        goto end;
    }
    for (i = 0; i < REG_COUNT; i++) {
        char api[96];
        snprintf(api, sizeof api, "%s%s", REG_HOSTS[i].host, REG_HOSTS[i].path);
        if (!strcmp(api, r->api)) break;
    }
    if (!strcmp(r->step, "enable_only") || !strcmp(r->step, "enable")) {
        if (i == REG_COUNT) {
            snprintf(why, wn, "io_error");
            goto end;
        }
        int enabled = enable(&x, REG_HOSTS[i].host, REG_HOSTS[i].path, r, why, wn);
        if (enabled < 0) goto end;
        if (enabled > 0) {
            report_attempt(&x, NULL);
            /* У продолжения .pending нет новой квитанции на POST. */
            if (staged || !strcmp(r->step, "enable_only")) goto failed;
            /* Preserve a known PATCH to resume after a crash. Never replay a POST. */
            strcpy(r->step, "enable_only");
            if (!r->pub[0] || wb_reg_save(pending, r)) goto io_error;
            keep = 1;
            fresh = 0;
            start = next_host(i);
            create_new = 1;
            if (start < REG_COUNT) goto next;
            goto advance;
        }
        r->step[0] = 0;
    }
    if ((masque == 1 && !wb_reg_has_masque(r)) || (!masque && r->mq_priv[0])) {
        /* При смене транспорта старое рукопожатие не подтверждает новый ключ. */
        proof_saved = 0;
        r->verified[0] = 0;
        strcpy(r->step, "enrolling");
        if (wb_reg_save(pending, r)) goto io_error;
        x.status = 0;
        if (masque ? enroll_masque(&x, r, why, wn) : enroll_wireguard(&x, r, why, wn)) {
            /* Не повторяем PATCH после потери ответа или неполного успеха.
             * При явном отказе можно продолжить смену тем же ключом. */
            if (!strcmp(why, "register_outcome_unknown") || x.status / 100 == 2) goto end;
            if (plan && create_new && (!strcmp(why, "registration_failed") ||
                                       (x.status >= 300 && x.status != 429))) goto reject;
            r->step[0] = 0;
            if (wb_reg_save(pending, r)) goto io_error;
            goto end;
        }
        r->step[0] = 0;
    }
verify:
    boot_close(&x, plan);
    if (plan && (create_new || staged || !cached || strcmp(r->verified, "1"))) {
        /* Пока проба не завершена, в .pending нет действующего подтверждения. */
        r->verified[0] = 0;
        if (!proof_saved && wb_reg_save(pending, r)) goto io_error;
        if (cancelled(&x, why, wn)) goto end;
        if (now_ms() + 1500 >= x.deadline_ms) {
            snprintf(why, wn, "job_deadline");
            goto end;
        }
        int proof = verify_profile(&x, plan, r, guard, owner, path, why, wn);
        if (proof < 0) goto end;
        if (proof > 0) {
            rejected = 1;
            report_attempt(&x, "ключ не принят");
            /* Устройство уже сменило транспорт у провайдера. Старая
             * отметка verified не годится даже при возврате к нему. */
            if (!create_new && *cached_id && !strcmp(cached_id, r->id)) goto failed;
            goto reject;
        }
        strcpy(r->verified, "1");
    }
    goto publish;
reject:
    report_attempt(&x, NULL);
    /* Forget the rejected identity, but do not forget an earlier uncertain POST. */
    wb_reg_wipe(r);
    if (x.unknown) {
        if (wb_reg_save(pending, r)) goto io_error;
    } else if ((unlink(pending) && errno != ENOENT) || sync_parent(pending)) goto io_error;
    keep = 0;
    if (!create_new || external_tried || x.throttled) goto failed;
    create_new = fresh = 1;
    start = i + 1;
    if (start < REG_COUNT) goto next;
advance:
    boot_close(&x, plan);
    if (plan && (pi + 1 < plan->n || (pi + 1 == plan->n && bootstrap))) {
        pi++;
        start = 0;
        goto next;
    }
external_key:
    if (external) {
        if (plan) {
            for (pi = 0; pi < plan->n && strcmp(plan->paths[pi].name, "direct"); pi++) {}
            if (pi == plan->n) goto failed;
            x.net = &plan->paths[pi];
            x.via = "direct";
        }
        external_tried = 1;
        struct wb_reg backup = *r;
        memset(r, 0, sizeof *r);
        int made = reg_ready(&x, r, why, wn);
        if (made) *r = backup;
        wb_reg_wipe(&backup);
        if (made < 0) goto end;
        if (!made) {
            if (x.via) strcpy(r->via, x.via);
            if (guard && !guard(owner, path, r)) {
                snprintf(why, wn, "register_outcome_unknown");
                goto end;
            }
            goto verify;
        }
    }
failed:
    if (!keep && !x.unknown && create_new && unlink(pending) && errno != ENOENT) goto io_error;
    snprintf(why, wn, "%s", x.unknown ? "register_outcome_unknown" : x.throttled ? "rate_limited" :
                            rejected ? "key_not_accepted" : "registration_failed");
    goto end;
io_error:
    snprintf(why, wn, "io_error");
    goto end;
publish:
    if (!strcmp(r->via, WB_BOOT_VIA)) strcpy(r->via, "bootstrap");
    r->uncertain[0] = 0;
    if (wb_reg_save(pending, r) || rename(pending, path) || sync_parent(path) ||
        (!x.throttled && wb_budget_success(&x.budget))) {
        snprintf(why, wn, "io_error");
        goto end;
    }
    rc = 0;
    report_attempt(&x, "ok");
end:
    boot_close(&x, plan);
    report_attempt(&x, NULL);
    wb_budget_end(&x.budget);
    if (rc) {
        size_t n = strnlen(why, wn);
        if (x.attempts[0] && n < wn)
            snprintf(why + n, wn - n, ": %s", x.attempts);
        wb_reg_wipe(r);
    }
    return rc;
}

int wb_provision(const char *etc, const char *path, const char *rotate, int masque, const struct wb_route *route,
                 struct wb_reg *r, char *why, size_t wn) {
    return wb_provision_until(0, etc, path, rotate, masque, route, r, why, wn, NULL, NULL, NULL);
}
