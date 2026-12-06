/* Подбор точек WARP — знание апстрима Zapret Manager (ZapretManager_LuCI.sh, _st_warp_scan1 и
 * соседи) на устройствах ядра steer вместо интерфейсов netifd.
 *
 * КАНДИДАТЫ. Адреса Cloudflare, на которых отвечает WARP: пулы 162.159.192/193/195, 188.114.96–99
 * и несколько 8.x; от каждого пула — «.1» и ещё WB_RAND случайных адресов из пулов. Порты: основные
 * 2408 500 1701 4500 987, а если все молчат (провайдер режет порты WARP) — запасные. Какие порты
 * отвечают, выясняется один раз и помнится WB_PORTS_TTL (файл в каталоге состояния).
 *
 * РАЗВЕДКА РАЗОМ. Для быстрого прохода рукопожатие с кандидатами проверяется сразу на WB_PAR устройствах
 * (PersistentKeepalive 5 — рукопожатие начинается без трафика); ответившие идут первыми. Если
 * все основные порты молчат, прежде чем отбрасывать их, проверяем по одному: ответчик может
 * отвергать одновременные инициации с одним ключом. У кандидатов такой проход — сам приговор.
 *
 * ПРИГОВОР — по одной точке на устройстве с адресом и маршрутом в пространстве подбора:
 *   рукопожатие (до WB_HS_WAIT с; нет — ещё до двух других открытых портов),
 *   10 эхо-запросов к 1.1.1.1 (wbping.c): потери, задержка, обрыв — обрыв отбрасывает точку сразу,
 *   trace https://one.one.one.one/cdn-cgi/trace на 1.1.1.1: HTTPS проходит, колония, страна,
 *     которую видят сайты, и warp=on — устройство включено (регистрация без PATCH даст warp=off),
 *   speed.cloudflare.com/meta — город и страна колонии (не обязательно: не ответил — без них).
 * Хороших точек набирается s->want, дальше подбор не идёт.
 *
 * СТРАНЫ (решение владельца: выбор и исключение опцией, в том числе российской — она нужна
 * ReCheck). Страна точки — та, что видят сайты (loc trace), а исключение действует и по стране
 * колонии: выход через российскую колонию заблокированного не открывает, даже если адрес числится
 * зарубежным. Без countries и exclude_countries — любые страны (решение владельца 2026-10-13). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/random.h>
#include <sys/stat.h>

#include "awg.h"
#include "wbconf.h"
#include "wbhttps.h"
#include "wbjson.h"
#include "wbns.h"
#include "wbping.h"
#include "wbscan.h"
#include "exittrace.h"
#include "wbpolicy.h"
#include "wbcandidate.h"

#define WB_RAND 10
#define WB_PAR 16
#define WB_PRE_WAIT_MS 6000
#define WB_EXT_WAIT_MS 3000
#define WB_HS_WAIT_MS 8000
#define WB_PORTS_TTL (12 * 3600)
#define WB_PORTS_MAX 3
#define WB_TORN_GIVEUP 6
#define WB_SCAN_BUDGET_MS 285000
#define WB_FIRST_MS 165000
#define WB_NEXT_MS 7000

static const char *const POOLS[] = {
    "162.159.192.", "162.159.193.", "162.159.195.", "188.114.96.", "188.114.97.", "188.114.98.",
    "188.114.99.", "8.34.70.", "8.34.146.", "8.39.214.", "8.39.204.", "8.6.112.", "8.35.211.",
    "8.39.125.", "8.47.69.",
};
#define POOLS_N (sizeof(POOLS) / sizeof(POOLS[0]))

static const unsigned PORTS[] = { 2408, 500, 1701, 4500, 987 };
static const unsigned PORTS_EXT[] = {
    854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968,
    988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506, 3138, 3476, 3581,
    3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
};

/* Российские колонии (ST_RU_COLOS апстрима). */
static const char *const RU_COLOS[] = { "DME", "SVX", "LED", "KJA", "REN", "OVB", "KZN", "AER", "VVO" };

int wb_colo_is_ru(const char *colo) {
    for (size_t i = 0; i < sizeof(RU_COLOS) / sizeof(RU_COLOS[0]); i++)
        if (!strcmp(colo, RU_COLOS[i])) return 1;
    return 0;
}

static unsigned rnd(unsigned n) {
    unsigned v = 0;
    if (getrandom(&v, sizeof(v), 0) != sizeof(v)) v = (unsigned)time(NULL) * 2654435761u;
    return n ? v % n : 0;
}

static int64_t mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_BOOTTIME, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void sleep_ms(long ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}

static int64_t until(int64_t end, int64_t limit) {
    return limit && limit < end ? limit : end;
}

static int scan_left(const struct wb_scan *s) {
    int64_t end = until(s->attempt_ms ? s->attempt_ms : INT64_MAX, s->deadline_ms);
    return (!s->stop || !*s->stop) && mono_ms() < end;
}

static int judge_left(const struct wb_scan *s, int max) {
    if (s->stop && *s->stop) return 0;
    if (!s->deadline_ms) return max;
    int64_t left = s->deadline_ms - mono_ms();
    return left <= 0 ? 0 : left < max ? (int)left : max;
}

#define LOG(...) fprintf(stderr, "steer-warpbox: " __VA_ARGS__)

/* ---- устройства подбора --------------------------------------------------------------------- */

static int dev_try(struct wb_scan *s, const char *dev, const char *ip, unsigned port, int addr, int keepalive,
                   int reuse) {
    char conf[512], ep[40];
    snprintf(conf, sizeof(conf), "%s/%s.conf", s->dir, dev);
    snprintf(ep, sizeof(ep), "%s:%u", ip, port);
    struct wb_conf c = { .reg = s->reg, .endpoint = ep, .shape = s->shape, .addr = addr,
                         .keepalive = keepalive };
    if (wb_conf_write(conf, &c) != 0) { LOG("файл %s не записан: %s\n", conf, strerror(errno)); return -1; }
    char err[256];
    int rc = reuse ? awg_scan_retarget(dev, conf, s->fwmark, s->ns, err, sizeof(err))
                   : awg_scan_up(dev, conf, s->fwmark, s->over, s->ns, err, sizeof(err));
    unlink(conf);
    if (rc) LOG("%s\n", err);
    return rc;
}

/* Разведка: рукопожатие с каждой точкой eps[i] разом, по WB_PAR устройств. ok[i] = 1 — ответила.
 * -1 — устройства подбора не создаются вовсе (проверять так нельзя). */
static int prescreen(struct wb_scan *s, char (*ips)[16], const unsigned *ports, size_t n, int *ok, long wait_ms,
                     const char *what) {
    size_t made_total = 0;
    for (size_t b = 0; b < n && scan_left(s); b += WB_PAR) {
        size_t m = n - b < WB_PAR ? n - b : WB_PAR;
        int up[WB_PAR] = { 0 };
        char dev[WB_PAR][16];
        for (size_t k = 0; k < m && scan_left(s); k++) {
            snprintf(dev[k], sizeof(dev[k]), "wp%06x%02x", (unsigned)getpid()&0xffffff, (unsigned)k);
            up[k] = dev_try(s, dev[k], ips[b + k], ports[b + k], 0, 5, 0) == 0;
            made_total += (size_t)up[k];
            ok[b + k] = 0;
        }
        int64_t end = until(until(mono_ms() + wait_ms, s->attempt_ms), s->deadline_ms);
        for (;;) {
            int left = 0;
            for (size_t k = 0; k < m; k++) {
                if (!up[k] || ok[b + k]) continue;
                int64_t hs;
                uint64_t rx, tx;
                if (awg_scan_stat(dev[k], s->ns, &hs, &rx, &tx) == 0 && hs > 0) ok[b + k] = 1;
                else left++;
            }
            int64_t remaining = end - mono_ms();
            if (!left || remaining <= 0 || !scan_left(s)) break;
            sleep_ms(remaining < 250 ? (long)remaining : 250);
        }
        for (size_t k = 0; k < m; k++) {
            if (up[k]) awg_scan_down(dev[k], s->ns);
            LOG("разведка разом, %s %s:%u — %s\n", what, ips[b + k], ports[b + k],
                ok[b + k] ? "ответила" : up[k] ? "молчит" : "не удалось проверить");
        }
    }
    return made_total ? 0 : -1;
}

static int link_try(struct wb_scan *, const char *, const char *, unsigned, int *, const char *);

/* ---- порты ---------------------------------------------------------------------------------- */

int wb_ports_reset(const char *dir) {
    char p[600];
    if (snprintf(p, sizeof p, "%s/warp-ports", dir) >= (int)sizeof p) { errno = ENAMETOOLONG; return -1; }
    return unlink(p) && errno != ENOENT ? -1 : 0;
}

static size_t ports_cached(struct wb_scan *s, unsigned *out) {
    char p[600];
    snprintf(p, sizeof(p), "%s/warp-ports", s->dir);
    struct stat st;
    if (stat(p, &st) != 0 || time(NULL) - st.st_mtime >= WB_PORTS_TTL) return 0;
    FILE *f = fopen(p, "r");
    if (!f) return 0;
    size_t n = 0;
    unsigned v;
    while (n < WB_PORTS_MAX && fscanf(f, "%u", &v) == 1) if (v && v < 65536) out[n++] = v;
    fclose(f);
    return n;
}

static void ports_save(struct wb_scan *s, const unsigned *pt, size_t n) {
    char p[600];
    snprintf(p, sizeof(p), "%s/warp-ports", s->dir);
    FILE *f = fopen(p, "w");
    if (!f) return;
    for (size_t i = 0; i < n; i++) fprintf(f, "%u\n", pt[i]);
    fclose(f);
}

/* Открытые порты WARP. Порты пробуются разом на трёх адресах РАЗНЫХ семейств (162.159, 188.114, 8.x):
 * у апстрима ZM — на первых трёх адресах списка, то есть на одном семействе 188.114, и там, где
 * отвечает только другое (машина разработки 2026-10-12: 188.114.96–97 и 162.159.193 молчат,
 * 162.159.192 отвечает — тот самый адрес, что API отдаёт в регистрации), подбор заканчивался на
 * «ни один порт не ответил». Запасные порты — на первом из ответивших семейств или на первом. */
static size_t ports_find(struct wb_scan *s, unsigned *out, int *cached) {
    size_t n = s->quick || s->ignore_ports ? 0 : ports_cached(s, out);
    *cached = n != 0;
    if (n) return n;
    static const char *const FAM[] = { "162.159.192.1", "188.114.96.1", "8.6.112.1" };
    size_t fn = sizeof(FAM) / sizeof(FAM[0]), pk = sizeof(PORTS) / sizeof(PORTS[0]);
    size_t ext = sizeof(PORTS_EXT) / sizeof(PORTS_EXT[0]), cap = ext > fn * pk ? ext : fn * pk;
    char (*ips)[16] = calloc(cap, sizeof(*ips));
    unsigned *pt = calloc(cap, sizeof(*pt));
    int *okv = calloc(cap, sizeof(*okv));
    if (!ips || !pt || !okv) goto out;
    size_t m = 0;
    for (size_t f = 0; f < fn; f++)
        for (size_t i = 0; i < pk; i++) { snprintf(ips[m], 16, "%s", FAM[f]); pt[m++] = PORTS[i]; }
    /* В короткой пробе оставляем время и на запасные порты, даже если основные молчат. */
    int screened = prescreen(s, ips, pt, m, okv, s->quick ? 1000 : WB_PRE_WAIT_MS, "точка проверки порта");
    /* Порт открыт, если ответил хоть на одном адресе; порядок — как в PORTS. */
    for (size_t i = 0; i < pk && n < WB_PORTS_MAX; i++)
        for (size_t f = 0; f < fn; f++) if (okv[f * pk + i]) { out[n++] = PORTS[i]; break; }
    if (!n && !s->quick && scan_left(s)) {
        LOG("разведка разом не нашла открытых портов WARP — проверяю основные по одному\n");
        char dev[16];
        snprintf(dev, sizeof dev, "ws%06x", (unsigned)getpid() & 0xffffff);
        int up = 0;
        for (size_t f = 0; f < fn && !n && scan_left(s); f++)
            for (size_t i = 0; i < pk && n < WB_PORTS_MAX && scan_left(s); i++) {
                int lr = link_try(s, dev, FAM[f], PORTS[i], &up, "точка проверки порта");
                if (lr < 0) {
                    if (screened && !up) s->no_device = 1;
                    if (up) awg_scan_down(dev, s->ns);
                    goto out;
                }
                if (!lr) out[n++] = PORTS[i];
            }
        if (up) awg_scan_down(dev, s->ns);
    }
    if (!n && scan_left(s)) {
        LOG("основные порты WARP (2408 500 1701 4500 987) молчат — проверяю запасные\n");
        for (size_t i = 0; i < ext; i++) { snprintf(ips[i], 16, "%s", FAM[0]); pt[i] = PORTS_EXT[i]; }
        if (prescreen(s, ips, pt, ext, okv, s->quick ? 1000 : WB_EXT_WAIT_MS, "точка проверки порта") == 0)
            for (size_t i = 0; i < ext && n < WB_PORTS_MAX; i++) if (okv[i]) out[n++] = PORTS_EXT[i];
        if (n) {
            char l[64] = "";
            for (size_t i = 0; i < n; i++) snprintf(l + strlen(l), sizeof(l) - strlen(l), " %u", out[i]);
            LOG("открыты запасные порты:%s\n", l);
        }
    }
out:
    free(ips);
    free(pt);
    free(okv);
    return n;
}

/* ---- приговор точке ------------------------------------------------------------------------- */

/* Ответ trace: «ключ=значение» по строке. */
static void trace_field(const char *body, const char *key, char *dst, size_t n) {
    dst[0] = '\0';
    size_t kl = strlen(key);
    for (const char *l = body; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL)
        if (!strncmp(l, key, kl) && l[kl] == '=') {
            size_t v = strcspn(l + kl + 1, "\r\n");
            if (v<n) { memcpy(dst,l+kl+1,v); dst[v]=0; }
            return;
        }
}

static int trace_via(const struct wb_route *rt, struct wb_pt *p, int timeout) {
    struct wb_req q = { .host = "one.one.one.one", .addr = "1.1.1.1", .method = "GET",
                        .path = "/cdn-cgi/trace", .timeout_ms = timeout };
    struct wb_resp r;
    char why[256];
    if (wb_https(&q, rt, &r, why, sizeof(why)) != 0) return -1;
    int ok = r.status == 200 && r.body;
    if (ok) {
        char w[16];
        struct exit_sample sample;
        if (!exit_parse(r.body,&sample)) memcpy(p->exit_ip,sample.ip,sizeof sample.ip);
        trace_field(r.body, "colo", p->colo, sizeof(p->colo));
        trace_field(r.body, "loc", p->seen, sizeof(p->seen));
        wb_cc_normalize(p->seen);
        trace_field(r.body, "warp", w, sizeof(w));
        p->warp = !strcmp(w, "on") || !strcmp(w, "plus");
        p->warp_known = p->warp || !strcmp(w, "off");
        /* Candidate scoring needs a colo. A live trace still supplies independent
         * evidence about the exit country if the colo is missing. */
        ok = rt || p->colo[0];
    }
    wb_resp_free(&r);
    return ok ? 0 : -1;
}



/* Город и страна колонии — speed.cloudflare.com/meta; адрес разрешается в пространстве роутера. */
static void meta_via(const struct wb_route *rt, const char *addr, struct wb_pt *p, int timeout) {
    if (addr && !addr[0]) return;
    struct wb_req q = { .host = "speed.cloudflare.com", .addr = addr, .method = "GET", .path = "/meta",
                        .headers = "Referer: https://speed.cloudflare.com\r\nUser-Agent: Mozilla/5.0\r\n",
                        .timeout_ms = timeout };
    struct wb_resp r;
    char why[256];
    if (wb_https(&q, rt, &r, why, sizeof(why)) != 0) return;
    if (r.status == 200 && r.body) {
        char colo[8] = "";
        if (wb_json_get(r.body, "colo.iata", colo, sizeof(colo)) == 0 && strlen(colo) == 3 && !strcmp(colo, p->colo)) {
            if (wb_json_get(r.body, "colo.cca2", p->cc, sizeof(p->cc))) p->cc[0] = 0;
            wb_cc_normalize(p->cc);
            wb_json_get(r.body, "colo.city", p->city, sizeof(p->city));
        }
    }
    wb_resp_free(&r);
}

int wb_trace_dev(const char *dev, struct wb_pt *p) {
    struct wb_route rt = {.dev = dev};
    if (!dev || !*dev || trace_via(&rt, p, 8000)) return -1;
    meta_via(&rt, NULL, p, 8000);
    return 0;
}

static int cc_in(const char *c, const char (*l)[3], size_t n) {
    for (size_t i = 0; c[0] && i < n; i++) if (!strcasecmp(c, l[i])) return 1;
    return 0;
}

/* Проходит ли точка фильтр стран. */
static int country_ok(const struct wb_scan *s, const struct wb_pt *p) {
    const char *own = p->seen[0] ? p->seen : p->cc;
    int ru_colo = wb_colo_is_ru(p->colo);
    if (cc_in(p->seen, s->xcc, s->xcc_n) || cc_in(p->cc, s->xcc, s->xcc_n)) return 0;
    if (ru_colo && cc_in("RU", s->xcc, s->xcc_n)) return 0;
    if (s->cc_n) {
        if (cc_in(own, s->cc, s->cc_n)) return 1;
        return ru_colo && cc_in("RU", s->cc, s->cc_n);
    }
    return 1;
}

static int busy_colo(const struct wb_scan *s, const char *colo) {
    for (size_t i = 0; i < s->busy_colo_n; i++) if (!strcmp(s->busy_colo[i], colo)) return 1;
    return 0;
}

static int busy_ip(const struct wb_scan *s, const char *ip) {
    for (size_t i = 0; i < s->busy_ip_n; i++) if (!strcmp(s->busy_ip[i], ip)) return 1;
    return 0;
}

static int wait_hs(struct wb_scan *s, const char *dev, int64_t end) {
    for (;;) {
        int64_t hs;
        uint64_t rx, tx;
        if (awg_scan_stat(dev, s->ns, &hs, &rx, &tx) == 0 && hs > 0) return 1;
        int64_t left = end - mono_ms();
        if (left <= 0 || !scan_left(s)) return 0;
        sleep_ms(left < 250 ? (long)left : 250);
    }
}

/* Рукопожатие с ip:port на устройстве приговора; эхо-запрос его подталкивает. */
static int link_try(struct wb_scan *s, const char *dev, const char *ip, unsigned port, int *up, const char *what) {
    if (dev_try(s, dev, ip, port, 1, 25, *up) != 0) {
        LOG("разведка по одной, %s %s:%u — не удалось проверить\n", what, ip, port);
        return -1;
    }
    *up = 1;
    int64_t end = until(until(mono_ms() + WB_HS_WAIT_MS, s->attempt_ms), s->deadline_ms);
    int old;
    if (wb_ns_enter(s->ns, &old) == 0) {
        struct wb_ping pg;
        wb_ping_burst("1.1.1.1", 1, 0, 0, &pg);
        wb_ns_leave(old);
    }
    int answered = wait_hs(s, dev, end);
    LOG("разведка по одной, %s %s:%u — %s\n", what, ip, port, answered ? "ответила" : "молчит");
    return !answered;
}

static void out_add(struct wb_scan *s, const struct wb_pt *p) {
    if (s->out_n == s->out_cap) {
        size_t nc = s->out_cap ? s->out_cap * 2 : 8;
        struct wb_pt *n = realloc(s->out, nc * sizeof(*n));
        if (!n) return;
        s->out = n;
        s->out_cap = nc;
    }
    s->out[s->out_n++] = *p;
}

static int pt_cmp(const void *a, const void *b) {
    const struct wb_pt *x = a, *y = b;
    if (x->cls != y->cls) return x->cls - y->cls;
    if (x->loss != y->loss) return x->loss - y->loss;
    return x->rtt - y->rtt;
}

/* ---- подбор --------------------------------------------------------------------------------- */

enum { J_OK = 0, J_SILENT, J_TORN, J_NOTLS };

/* Приговор точке ip:port на устройстве dev (рукопожатие уже есть — link_try): эхо, trace, meta. p —
 * итог (loss, rtt, колония, страны). */
static int judge(struct wb_scan *s, const char *dev, struct wb_pt *p) {
    struct wb_ping pg = { 0 };
    int old, pr = -1, tr = -1;
    /* Эхо-поезд: до 9×200 + 2000 мс. Не начинать, если он не помещается. */
    if (judge_left(s, 3800) == 3800 && wb_ns_enter(s->ns, &old) == 0) {
        pr = wb_ping_burst("1.1.1.1", 10, 200, 2000, &pg);
        if (pr == 0 && pg.got == 0 && judge_left(s, 3800) == 3800)
            pr = wb_ping_burst("8.8.8.8", 10, 200, 2000, &pg);
        if (pr == 0 && pg.got && !pg.torn) {
            int left = judge_left(s, 8000);
            if (left) tr = trace_via(NULL, p, left);
            if (tr == 0 && (left = judge_left(s, 8000))) {
                struct wb_route inner = {.dev = dev};
                meta_via(&inner, NULL, p, left);
            }
        }
        wb_ns_leave(old);
    }
    if (pr != 0 || !pg.got) return J_SILENT;
    p->loss = pg.loss;
    p->rtt = pg.rtt;
    if (pg.torn) return J_TORN;
    return tr != 0 ? J_NOTLS : J_OK;
}

/* Точка, которая уже стоит в туннеле (s->also_ip), — той же мерой, что кандидаты: смена на ходу
 * сравнивает их на равных (wbmain.c, «самая быстрая точка»). */
static void judge_also(struct wb_scan *s, const char *dev, int *up) {
    struct wb_pt *p = &s->also;
    memset(p, 0, sizeof(*p));
    snprintf(p->ip, sizeof(p->ip), "%s", s->also_ip);
    p->port = s->also_port;
    s->also_ok = 0;
    if (link_try(s, dev, s->also_ip, s->also_port, up, "текущая точка") != 0) {
        LOG("текущая точка %s:%u — рукопожатия нет\n", s->also_ip, s->also_port);
        return;
    }
    int j = judge(s, dev, p);
    if (j == J_OK) {
        s->also_ok = 1;
        LOG("текущая точка %s:%u — потери %d%%, %d мс, колония %s\n", p->ip, p->port, p->loss, p->rtt, p->colo);
    } else
        LOG("текущая точка %s:%u — %s\n", p->ip, p->port,
            j == J_SILENT ? "туннель молчит" : j == J_TORN ? "трафик обрывается" : "HTTPS через туннель не идёт");
}

int wb_scan_run(struct wb_scan *s) {
    s->out_n = 0;
    s->torn = s->rufilt = s->no_device = 0;
    s->why[0] = '\0';
    if (!s->want) s->want = 3;
    /* Кандидаты: «.1» каждого пула и случайные. */
    size_t cmax = POOLS_N + WB_RAND, cn = 0;
    char (*cand)[16] = calloc(cmax, sizeof(*cand));
    unsigned *cport = calloc(cmax, sizeof(*cport));
    int *alive = calloc(cmax, sizeof(*alive));
    if (!cand || !cport || !alive) { free(cand); free(cport); free(alive); snprintf(s->why, sizeof(s->why), "нет памяти"); return -1; }
    size_t base = s->quick ? 4 : POOLS_N, extra = s->quick ? 2 : WB_RAND;
    for (size_t i = 0; i < base; i++) snprintf(cand[cn++], 16, "%s1", POOLS[i]);
    for (size_t i = 0; i < extra; i++) {
        char ip[16];
        snprintf(ip, sizeof(ip), "%s%u", POOLS[rnd(POOLS_N)], 2 + rnd(253));
        int dup = 0;
        for (size_t k = 0; k < cn; k++) if (!strcmp(cand[k], ip)) dup = 1;
        if (!dup) memcpy(cand[cn++], ip, 16);
    }
    unsigned ports[WB_PORTS_MAX];
    int cached;
    size_t pn = ports_find(s, ports, &cached);
    int rc = -1;
    if (!pn) {
        snprintf(s->why, sizeof(s->why), "ни один порт WARP не ответил — ни основные, ни запасные");
        goto out;
    }
    /* У каждого туннеля группы свой первый порт: одна заблокированная пара адрес:порт не кладёт всех. */
    unsigned p0 = ports[s->rot % pn];
    /* Разведка разом: ответившие — вперёд. */
    if (scan_left(s)) {
        size_t m = 0;
        char (*ips)[16] = calloc(cn, sizeof(*ips));
        size_t *idx = calloc(cn, sizeof(*idx));
        if (ips && idx) {
            for (size_t i = 0; i < cn; i++) {
                if (busy_ip(s, cand[i]) || (s->also_ip && !strcmp(cand[i], s->also_ip))) continue;
                memcpy(ips[m], cand[i], 16);
                cport[m] = p0;
                idx[m++] = i;
            }
            int *okv = calloc(m ? m : 1, sizeof(*okv));
            if (okv && m && prescreen(s, ips, cport, m, okv, s->quick ? 1000 : WB_PRE_WAIT_MS, "точка") == 0) {
                size_t na = 0;
                for (size_t k = 0; k < m; k++) if (okv[k]) { alive[idx[k]] = 1; na++; }
                LOG("рукопожатие разом: ответили %zu из %zu точек (порт %u)\n", na, m, p0);
                if (!na) LOG("разведка разом не нашла точек WARP — проверяю по одной\n");
            }
            free(okv);
        }
        free(ips);
        free(idx);
    }
    /* Порядок приговора: ответившие, затем остальные. */
    size_t order_n = 0;
    size_t *order = calloc(cn, sizeof(*order));
    if (!order) goto out;
    for (int pass = 1; pass >= 0; pass--)
        for (size_t i = 0; i < cn; i++) if (alive[i] == pass) order[order_n++] = i;

    char dev[16];snprintf(dev,sizeof dev,"wv%06x",(unsigned)getpid()&0xffffff);
    int up = 0;
    if (s->also_ip && s->also_ip[0] && scan_left(s)) judge_also(s, dev, &up);
    size_t good = 0;
    int altleft = 2;
    /* Хватит, когда набралось want хороших — или want + 2 годных любого класса: если все колонии
     * заняты соседями (у машины разработки все точки — HEL), хорошей не будет ни одной, и без этого
     * предела подбор перебирал бы всех кандидатов до последнего. Не ответившие разведке пробуются,
     * только пока годных меньше want: каждая такая — до трёх рукопожатий по WB_HS_WAIT_MS. */
    for (size_t oi = 0; oi < order_n && good < s->want && s->out_n < s->want + 2 && scan_left(s); oi++) {
        const char *ip = cand[order[oi]];
        if (busy_ip(s, ip) || (s->also_ip && !strcmp(ip, s->also_ip))) continue;
        if (!alive[order[oi]] && s->out_n >= s->want) break;
        struct wb_pt p;
        memset(&p, 0, sizeof(p));
        snprintf(p.ip, sizeof(p.ip), "%s", ip);
        p.port = p0; p.loss=p.rtt=-1;
        int lr = link_try(s, dev, ip, p0, &up, "точка");
        if (lr < 0) {
            if (!up) s->no_device = 1;
            break;
        }
        if (lr > 0) {
            unsigned alt = 0;
            if (altleft > 0 && pn > 1) {
                altleft--;
                for (size_t k = 0; k < pn && !alt && scan_left(s); k++)
                    if (ports[k] != p0 && link_try(s, dev, ip, ports[k], &up, "точка") == 0) alt = ports[k];
            }
            if (!alt) { if(s->diagnostic)s->diagnostic(s->arg,&p,WB_UNREACHABLE); LOG("%s:%u — рукопожатия нет\n", ip, p0); continue; }
            LOG("%s:%u — рукопожатия нет, через порт %u есть\n", ip, p0, alt);
            p.port = alt;
        }
        int j = judge(s, dev, &p);
        if (j == J_SILENT) { if(s->diagnostic)s->diagnostic(s->arg,&p,WB_UNREACHABLE); LOG("%s:%u — туннель молчит\n", ip, p.port); continue; }
        if (j == J_TORN) {
            s->torn++;if(s->diagnostic)s->diagnostic(s->arg,&p,WB_UNREACHABLE);
            LOG("%s:%u — трафик пошёл и оборвался: так DPI рвёт туннель\n", ip, p.port);
            if (s->torn >= WB_TORN_GIVEUP && !s->out_n) break;
            continue;
        }
        if (j == J_NOTLS) {
            p.cls = WB_NOTLS;
            snprintf(p.colo, sizeof(p.colo), "?");
            LOG("%s:%u — пинг идёт (%d мс), HTTPS через туннель — нет\n", ip, p.port, p.rtt);
            if (s->diagnostic) s->diagnostic(s->arg, &p, WB_BAD_HTTPS);
            out_add(s, &p);
            continue;
        }
        LOG("%s:%u — потери %d%%, %d мс, колония %s%s%s%s, сайты видят %s%s\n", ip, p.port, p.loss, p.rtt,
            p.colo, p.city[0] ? " (" : "", p.city, p.city[0] ? ")" : "", p.seen[0] ? p.seen : "?",
            p.warp ? "" : ", а WARP выключен (warp=off)");
        if (!p.warp_known || !p.warp) {
            if (s->diagnostic)
                s->diagnostic(s->arg, &p, WB_BAD_HTTPS);
            continue;
        }
        if (!country_ok(s, &p)) { s->rufilt++; if(s->diagnostic)s->diagnostic(s->arg,&p,WB_REJECTED); continue; }
        p.cls = busy_colo(s, p.colo) ? WB_SAME : WB_GOOD;
        out_add(s, &p);
        if (p.cls == WB_GOOD) good++;
    }
    if (up) awg_scan_down(dev, s->ns);
    free(order);
    if (s->out_n) {
        qsort(s->out, s->out_n, sizeof(*s->out), pt_cmp);
        if (!cached && s->out[0].cls <= WB_SAME) ports_save(s, ports, pn);
        rc = 0;
    } else if (s->torn)
        snprintf(s->why, sizeof(s->why), "через все ответившие точки (%d) DPI обрывает туннель — нужна другая маска", s->torn);
    else if (s->rufilt)
        snprintf(s->why, sizeof(s->why), "точки отвечают, но ни одна не проходит фильтр стран (отсеяно %d)", s->rufilt);
    else
        snprintf(s->why, sizeof(s->why), "ни одна точка не ответила рукопожатием");
out:
    free(cand);
    free(cport);
    free(alive);
    return rc;
}

int wb_scan_profiles(struct wb_scan *s, struct wb_shape *shape) {
    int64_t start = mono_ms();
    s->deadline_ms = until(start + WB_SCAN_BUDGET_MS, s->deadline_ms);
    int total = s->obfs ? WB_MASKS * WB_JUNKS : 1;
    struct wb_pair first = wb_pair_valid(shape->pair) ? shape->pair : (struct wb_pair){0, 0};
    int torn = 0, filtered = 0;
    s->attempt_ms = 0;
    for (int step = 0; step < total && (!s->stop || !*s->stop) && mono_ms() < s->deadline_ms; step++) {
        s->quick = step != 0;
        int64_t now = mono_ms();
        int64_t slice = s->deadline_ms - now;
        if (s->obfs) {
            int64_t cap = step ? WB_NEXT_MS : WB_FIRST_MS;
            if (!step) slice = slice * 3 / 5; /* оставить окно для остальных пар */
            if (slice > cap) slice = cap;
        }
        s->attempt_ms = now + slice;
        if (s->obfs) {
            shape->pair = (struct wb_pair){(first.mask + step % WB_MASKS) % WB_MASKS,
                                          (first.junk + step / WB_MASKS) % WB_JUNKS};
            const char *name;
            if (!wb_mask(shape->pair.mask, shape->i1, sizeof shape->i1, &name)) continue;
            s->shape = shape;
            LOG("подбор WARP %d/%d: маска %s, набор %s (%s проход)\n",
                step + 1, total, name, wb_junk_name(shape->pair.junk), s->quick ? "короткий" : "полный");
        }
        int rc = wb_scan_run(s);
        torn += s->torn;
        filtered += s->rufilt;
        if (!rc && s->out[0].cls <= WB_SAME) {
            s->torn = torn;
            s->rufilt = filtered;
            return 0;
        }
        LOG("подбор: %s\n", s->why[0] ? s->why : "HTTPS через WARP не подтверждён");
        if (s->no_device || (s->rufilt && !s->torn)) break;
    }
    s->torn = torn;
    s->rufilt = filtered;
    s->out_n = 0;
    if (mono_ms() >= s->deadline_ms)
        snprintf(s->why, sizeof s->why, "истёк бюджет подбора WARP");
    else if (!s->why[0])
        snprintf(s->why, sizeof s->why, "нет подходящей точки WARP");
    return -1;
}

void wb_scan_free(struct wb_scan *s) {
    free(s->out);
    s->out = NULL;
    s->out_n = s->out_cap = 0;
}
