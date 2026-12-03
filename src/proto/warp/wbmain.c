/* Программа плагина warpbox: вид `warp` (plugins/warpbox/plugin.json) — его разворот (хук expand),
 * помощник развёрнутого выхода и служебные warp-reg, warp-scan.
 *
 * РАЗВОРОТ (cmd_warp_expand, steer-api.md, 3.3). Выход `kind: warp` одной строкой становится группой
 * с его именем и count членами «<имя>.<n>»: awg с файлом {etc}/warp/<имя>-<n>.conf (его пишет
 * помощник) или plugin-device (MASQUE: TUN держит помощник). Устройство, метку, таблицу, здоровье и
 * смену точки на живом устройстве членам awg даёт вид awg ядра. Ответ — helper: true: помощник вида
 * ведёт группу.
 *
 * ПОМОЩНИК (cmd_warp). Ядро поднимает его для развёрнутой группы; о ней он знает только из {conf}:
 * ключи вида warp, как их записал человек, и members — устройства, метки и таблицы членов. Делает то,
 * чего ядро не знает:
 *   1. регистрация WARP на каждого члена (wbreg.c), кэш — {etc}/warp/<группа>-<n>.reg;
 *   2. подбор точек входа (wbscan.c) — разными колониями, если их хватает;
 *   3. файл члена {etc}/warp/<группа>-<n>.conf и событие `revive` демону: «перенастрой член»;
 *   4. сторож: член без рукопожатия и без HTTPS через себя дважды подряд — замена точки; третья
 *      замена подряд — новые ключи; все точки рвёт DPI — следующая маска I1 для всей группы.
 * Интерфейсов (netifd) и правил фаервола помощник не заводит: устройства членов — выходы ядра, а
 * подбор идёт в своём пространстве сети (wbns.c). Состояние для человека — файл состояния выхода
 * (steer-api.md, 2.2: маска, причина, точки членов) и журнал. */
#define _GNU_SOURCE
#include <ctype.h>
#include <arpa/inet.h>
#include "scrypto.h"
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "err.h"
#include "evline.h"
#include "jsonw.h"
#include "platform.h"
#include "plugkit.h"
#include "awg.h"
#include "wbconf.h"
#include "wbns.h"
#include "wbmq.h"
#include <pthread.h>
#include "wbping.h"
#include "wbreg.h"
#include "wbhttps.h"
#include "wbscan.h"
#include "wbpolicy.h"
#include "wbcontrol.h"
#include "wbtask.h"
#include "wbclient.h"
#include <dirent.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include "ownerlease.h"
#include "ownergate.h"
#include <poll.h>
#include <sys/socket.h>
#include <net/if.h>

#define LOG(...) fprintf(stderr, "steer[warpbox]: " __VA_ARGS__)

#define WB_CHECK_S 30           /* проход сторожа: отказ туннеля ядро узнаёт отсюда (событие member) */
#define WB_FAILS 2              /* столько проходов подряд без признаков жизни — замена */
#define WB_REKEY_AT 3           /* на какой замене подряд — новые ключи */
#define WB_REKEY_MIN_S 86400    /* новые ключи не чаще раза в сутки на член */
#define WB_REG_RETRY_S 120
#define WB_MQ_GRACE_S 15        /* туннелю MASQUE после новой точки — на рукопожатие и CONNECT */
#define WB_BAD_S 1800           /* снятая точка не возвращается полчаса: молчит она чаще всего не случайно */
#define WB_OPT_S 600            /* замер точек для смены на ходу, когда interval не задан (как у группы, v2.c) */

static volatile sig_atomic_t g_stop;
static void on_term(int sig) { (void)sig; g_stop = 1; }

static void nap(int s) {
    for (int i = 0; i < s * 4 && !g_stop; i++) {
        struct timespec t = { 0, 250000000L };
        nanosleep(&t, NULL);
    }
}

static int mkdir_p(const char *d, mode_t m) {
    char b[512];
    snprintf(b, sizeof(b), "%s", d);
    for (char *p = b + 1; *p; p++)
        if (*p == '/') { *p = '\0'; mkdir(b, 0755); *p = '/'; }
    return mkdir(b, m) == 0 || errno == EEXIST ? 0 : -1;
}

struct member {
    char name[32], device[32], over[32];
    uint32_t sock_mark;         /* метка сокетов туннеля члена (подложка или «мимо каналов») */
    pthread_mutex_t live;
    int probe_safe;
    int sock_req;               /* при подложке метка обязательна */
    char reg_path[600], conf_path[600];
    struct wb_reg reg;
    uint64_t generation;
    int have_reg;
    char ip[48];
    unsigned port;
    char colo[4], seen[3];
    int ok;                     /* последний проход: жив */
    int fails;                  /* проходов подряд без жизни */
    int replaced;               /* замен подряд без успеха */
    int pt_saved;               /* колония и страна точки записаны в .pt */
    int awg;                    /* член awg (transport: awg); иначе MASQUE */
    const struct wb *owner;
    unsigned long long mq_generation;
    int strict, had_device;
    struct {
        pthread_mutex_t mu;
        pthread_t thread;
        unsigned epoch;
        int started, enabled, verdict;
        unsigned ifindex;
        time_t sampled;
        struct wb_pt point;
    } geo;
    struct wb_pt observed;
    time_t observed_at, last_probe;
    int verdict;                /* -1 неизвестно, 0 запрещено, 1 допущено */
    int said;                   /* последний приговор демону (member): 1, 0, -1; 2 — ещё не говорили */
    char bad_ip[48];            /* точка, которую только что сняли: в подбор не берётся WB_BAD_S */
    unsigned bad_port;          /* у MASQUE снимается пара адрес:порт */
    struct wb_mq *mq;           /* туннель MASQUE (transport: masque) */
    long mq_set_ms;             /* когда туннелю дана точка: до WB_MQ_GRACE_S он «ещё поднимается» */
    time_t bad_until;
    time_t rekey_at;
    time_t reg_retry;
};

struct wb {
    const struct pk_out *po;    /* {conf} развёрнутой группы */
    char (*cc)[3], (*xcc)[3];   /* countries, exclude_countries */
    size_t cc_n, xcc_n;
    int tol_ms, interval_s;     /* tolerance, interval (-1 / 0 — не заданы) */
    struct member *m;
    size_t n;
    struct member scan;         /* своя регистрация замера awg: точки мерятся не ключом живого туннеля */
    time_t opt_at;              /* следующий замер «самой быстрой точки» */
    int ns;
    int obfs;
    FILE *snapshot;
    pthread_mutex_t mutation;
    struct wb_candidates candidates;
    pthread_mutex_t counters;
    int optimization, repair_off;
    int mq;                     /* transport: masque */
    int mask;
    char i1[8192];
    char etc[512], st[512];
    char (*xcc_def)[3];
};

static void mask_load(struct wb *w) {
    char p[600];
    snprintf(p, sizeof(p), "%s/mask", w->st);
    FILE *f = fopen(p, "r");
    w->mask = 0;
    if (f) { if (fscanf(f, "%d", &w->mask) != 1 || w->mask < 0 || w->mask >= WB_MASKS) w->mask = 0; fclose(f); }
    const char *name;
    if (!wb_mask(w->mask, w->i1, sizeof(w->i1), &name)) w->i1[0] = '\0';
}

static void mask_next(struct wb *w) {
    w->mask = (w->mask + 1) % WB_MASKS;
    const char *name;
    if (!wb_mask(w->mask, w->i1, sizeof(w->i1), &name)) w->i1[0] = '\0';
    LOG("маска первого пакета: %s\n", name);
    char p[600];
    snprintf(p, sizeof(p), "%s/mask", w->st);
    FILE *f = fopen(p, "w");
    if (f) { fprintf(f, "%d\n", w->mask); fclose(f); }
}

static int member_reg(struct member *m, int fresh) {
    char why[256] = "";
    if (time(NULL) < m->reg_retry) return -1;
    if ((m->sock_req || m->over[0]) && !m->sock_mark) return -1;
    struct wb_reg r;
    struct wb_route rt={.mark=m->sock_mark};
    if (wb_provision(plat()->etc_dir,m->reg_path,fresh?m->name:NULL,m->owner->mq,&rt,&r,why,sizeof why)) {
        LOG("%s: %s\n",m->name,why);
        m->reg_retry=time(NULL)+WB_REG_RETRY_S; return -1;
    }
    wb_reg_wipe(&m->reg);
    m->reg = r;
    wb_reg_wipe(&r);
    m->have_reg = 1;
    LOG("%s: зарегистрировано (%s)\n", m->name, m->reg.api);
    return 0;
}

/* Приговор члену — демону (событие member, daemon/supd.c): 0 — мёртв, ядро уводит группу с него в
 * этом же проходе сторожа, не дожидаясь, пока рукопожатие устареет (у awg это до трёх минут); 1 —
 * жив; -1 — не знаю (новая точка ещё не проверена): решает ядро по рукопожатию. Только при смене. */
/* Only the monitor can admit a strict session. Transport callbacks fence
 * in-flight HTTPS probes when CONNECT changes without a new TUN/ifindex. */
static void geo_session(void *arg, int enabled) {
    struct member *m = arg;
    if (!m->strict) return;
    pthread_mutex_lock(&m->geo.mu);
    ++m->geo.epoch;
    m->geo.enabled = enabled;
    m->geo.verdict = -1;
    m->geo.sampled = 0;
    evline_emit("member", "out", EVLINE_STR, m->name, "ok", EVLINE_INT, 0L, (const char *)NULL);
    pthread_mutex_unlock(&m->geo.mu);
}
static void *geo_monitor(void *arg) {
    struct member *m = arg;
    const struct wb *w = m->owner;
    for (; !g_stop;) {
        pthread_mutex_lock(&m->geo.mu);
        unsigned epoch = m->geo.epoch;
        int enabled = m->geo.enabled;
        pthread_mutex_unlock(&m->geo.mu);
        if (!enabled) {
            nap(1);
            continue;
        }
        struct wb_pt pt = {0};
        unsigned idx = if_nametoindex(m->device);
        int known = idx && !wb_trace_dev(m->device, &pt) && idx == if_nametoindex(m->device);
        int verdict = known ? wb_geo_verdict(&pt, w->cc, w->cc_n, w->xcc, w->xcc_n, 0) : -1;
        pthread_mutex_lock(&m->geo.mu);
        if (epoch == m->geo.epoch) {
            m->geo.ifindex = idx;
            m->geo.point = pt;
            m->geo.sampled = known ? time(NULL) : 0;
            m->geo.verdict = verdict;
            evline_emit("member", "out", EVLINE_STR, m->name, "ifindex", EVLINE_INT, (long)idx, "ok", EVLINE_INT,
                        (long)(verdict == 1), (const char *)NULL);
        }
        pthread_mutex_unlock(&m->geo.mu);
        nap(30); /* independent of registration, scans and other members */
    }
    return NULL;
}
static void member_say(struct member *m, int v) {
    if (v == -1) {
        m->observed_at = 0;
        m->verdict = -1;
        m->ok = 0;
    }
    if (m->strict) {
        if (v < 0 && m->awg) geo_session(m, 0);
        return;
    }
    if (m->said == v) return;
    m->said = v;
    evline_emit("member", "out", EVLINE_STR, m->name, "ok", EVLINE_INT, (long)v, (const char *)NULL);
}

/* Колония и страна точки члена — в каталоге состояния: после перезапуска модуля точка берётся из
 * файла туннеля, а колонию из него не узнать, и разнесение туннелей по колониям потеряло бы её. */
static void pt_path(const struct wb *w, const struct member *m, char *p, size_t n) {
    snprintf(p, n, "%s/%s.pt", w->st, m->name);
}

static void pt_save(const struct wb *w, const struct member *m) {
    char p[600];
    pt_path(w, m, p, sizeof(p));
    FILE *f = fopen(p, "w");
    if (!f) return;
    fprintf(f, "%s %s %s\n", m->ip, m->colo[0] ? m->colo : "-", m->seen[0] ? m->seen : "-");
    fclose(f);
}

static void pt_load(const struct wb *w, struct member *m) {
    char p[600], ip[48], colo[8], seen[8];
    pt_path(w, m, p, sizeof(p));
    FILE *f = fopen(p, "r");
    if (!f) return;
    if (fscanf(f, "%47s %7s %7s", ip, colo, seen) == 3 && !strcmp(ip, m->ip)) {
        if (strcmp(colo, "-")) snprintf(m->colo, sizeof(m->colo), "%.3s", colo);
        if (strcmp(seen, "-")) snprintf(m->seen, sizeof(m->seen), "%.2s", seen);
    }
    fclose(f);
}

/* Поставить точку члену: файл и событие демону. */
static int member_set(struct wb *w, struct member *m, const struct wb_pt *p, int fresh) {
    char ep[40];
    snprintf(ep, sizeof(ep), "%s:%u", p->ip, p->port);
    struct wb_conf c = { .reg = &m->reg, .endpoint = ep, .i1 = w->i1, .obfs = w->obfs, .addr = 1, .keepalive = 25 };
    if (wb_conf_write(m->conf_path, &c) != 0) {
        LOG("%s: файл %s не записан: %s\n", m->name, m->conf_path, strerror(errno));
        return -1;
    }
    snprintf(m->ip, sizeof(m->ip), "%s", p->ip);
    m->port = p->port;
    m->generation++;
    snprintf(m->colo, sizeof(m->colo), "%s", p->colo);
    snprintf(m->seen, sizeof(m->seen), "%s", p->seen);
    LOG("%s: точка %s (колония %s%s%s)\n", m->name, ep, p->colo, p->seen[0] ? ", сайты видят " : "", p->seen);
    pt_save(w, m);
    m->pt_saved = 1;
    member_say(m, -1);
    evline_emit("revive", "out", EVLINE_STR, m->name, "fresh", EVLINE_INT, (long)(fresh != 0), (const char *)NULL);
    return 0;
}

/* A scan has its own cloud identity. A namespace separates routes, not Cloudflare devices. */
/* Compare private identities, not the shared server key, assigned IP or endpoint.
 * Include retired and other groups' slots, not just the current member array.
 * A misplaced backup must never silently become a diagnostic credential. */
static int probe_unique(const struct wb *w, const struct wb_reg *r) {
    DIR *d = opendir(w->etc);
    if (!d) return 0;
    int ok = 0;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) { ok = !errno; break; }
        size_t n = strlen(e->d_name);
        if (n <= 4 || strcmp(e->d_name + n - 4, ".reg")) continue;
        char p[800];
        if (snprintf(p,sizeof p,"%s/%s",w->etc,e->d_name) >= (int)sizeof p) break;
        if (!strcmp(p,w->scan.reg_path)) continue;
        struct wb_reg live;
        wb_reg_load(p,&live); /* even incomplete profiles can contain an active key */
        int alias = (*r->id && !strcmp(live.id,r->id)) || (*r->priv && !strcmp(live.priv,r->priv)) ||
                    (*r->mq_priv && !strcmp(live.mq_priv,r->mq_priv));
        wb_reg_wipe(&live);
        if (alias) break;
    }
    closedir(d);
    return ok;
}
static int scan_profile(struct wb *w, const struct member *path) {
    if ((path->over[0] || path->sock_req) && (!path->sock_mark || !path->probe_safe))
        return -1;
    struct member *probe = &w->scan;
    snprintf(probe->over, sizeof probe->over, "%s", path->over);
    probe->sock_req = path->sock_req;
    probe->sock_mark = path->sock_mark;
    /* Resolver traffic for a new registration is not mark-aware. On an over
     * path only reuse a transport-ready probe cache, never fall back to WAN DNS. */
    struct wb_reg disk;
    char pending[640];
    snprintf(pending,sizeof pending,"%s.pending",probe->reg_path);
    wb_reg_load(pending,&disk);
    int safe = probe_unique(w,&disk);
    wb_reg_wipe(&disk);
    int cached = !wb_reg_load(probe->reg_path, &disk);
    safe = safe && probe_unique(w,&disk);
    int ready = cached && (w->mq ? wb_reg_has_masque(&disk) : !disk.mq_priv[0]);
    if (safe && ready) probe->reg=disk;
    wb_reg_wipe(&disk);
    probe->have_reg=safe && ready;
    if (!safe || (!ready && (path->over[0] || path->sock_req))) return -1;
    if (!ready && (member_reg(probe, 0) || !probe_unique(w,&probe->reg))) {
        probe->have_reg=0;
        wb_reg_wipe(&probe->reg);
        LOG("no_scan_registration\n");
        return -1;
    }
    return 0;
}
static void scan_setup(struct wb *w, struct wb_scan *s) {
    memset(s, 0, sizeof(*s));
    s->fwmark = w->scan.sock_mark;
    s->ns = w->ns;
    s->over = w->scan.over[0] ? w->scan.over : NULL;
    s->reg = &w->scan.reg;
    s->i1 = w->i1[0] ? w->i1 : NULL;
    s->obfs = w->obfs;
    s->dir = w->st;
    s->cc = (const char (*)[3])w->cc;
    s->cc_n = w->cc_n;
    /* Без countries и exclude_countries — любые страны (решение владельца 2026-10-13: «сами
     * разберутся»); прежде здесь молча исключалась Россия. */
    s->xcc = (const char (*)[3])w->xcc;
    s->xcc_n = w->xcc_n;
}

/* Подобрать точки членам с нужда[i]. Остальные — занятые колонии и адреса. */
static int assign(struct wb *w, const int *need) {
    size_t nn = 0;
    const struct member *path=NULL;
    for(size_t i=0;i<w->n;i++) if(need[i]) {
        if(path && (path->sock_mark!=w->m[i].sock_mark || strcmp(path->over,w->m[i].over))) return -1;
        nn++;path=&w->m[i];
    }
    if(!nn)return 0;
    if(scan_profile(w,path))return -1;
    char (*bc)[4] = calloc(w->n, sizeof(*bc));
    char (*bi)[16] = calloc(2 * w->n, sizeof(*bi));
    if (!bc || !bi) { free(bc); free(bi); return -1; }
    size_t bcn = 0, bin = 0;
    for (size_t i = 0; i < w->n; i++) {
        if (need[i] && w->m[i].bad_ip[0] && time(NULL) < w->m[i].bad_until)
            snprintf(bi[bin++], 16, "%.15s", w->m[i].bad_ip);
        if (need[i] || !w->m[i].ip[0]) continue;
        if (w->m[i].colo[0]) snprintf(bc[bcn++], 4, "%s", w->m[i].colo);
        snprintf(bi[bin++], 16, "%.15s", w->m[i].ip);
    }
    int rc = -1;
    for (int attempt = 0; attempt < WB_MASKS && !g_stop; attempt++) {
        struct wb_scan s;
        scan_setup(w, &s);
        s.busy_colo = (const char (*)[4])bc;
        s.busy_colo_n = bcn;
        s.busy_ip = (const char (*)[16])bi;
        s.busy_ip_n = bin;
        s.want = nn + 1;
        s.quick = attempt > 0;
        for (size_t i = 0; i < w->n; i++) if (need[i]) { s.rot = (unsigned)i; break; }
        if (wb_scan_run(&s) != 0) {
            LOG("подбор: %s\n", s.why);
            int torn = s.torn > 0;
            wb_scan_free(&s);
            if (torn && w->obfs) { mask_next(w); continue; }
            evline_emit("down", "why", EVLINE_STR, s.why, (const char *)NULL);
            break;
        }
        /* Разными колониями, пока их хватает; затем — разными адресами. */
        int *used = calloc(s.out_n, sizeof(*used));
        if (!used) { wb_scan_free(&s); break; }
        for (int pass = 0; pass < 2; pass++)
            for (size_t i = 0; i < w->n; i++) {
                if (!need[i] || w->m[i].ip[0]) continue;
                for (size_t k = 0; k < s.out_n; k++) {
                    if (used[k] || s.out[k].cls > WB_SAME) continue;
                    int clash = 0;
                    for (size_t j = 0; j < w->n && !pass; j++)
                        if (j != i && w->m[j].ip[0] && !strcmp(w->m[j].colo, s.out[k].colo)) clash = 1;
                    if (clash) continue;
                    used[k] = 1;
                    member_set(w, &w->m[i], &s.out[k], 0);
                    break;
                }
            }
        free(used);
        wb_scan_free(&s);
        rc = 0;
        break;
    }
    free(bc);
    free(bi);
    return rc;
}

/* Жив ли член: 1 — эхо-запросы через его устройство возвращаются (или, если ICMP молчит, идёт HTTPS);
 * 0 — нет; -1 — устройства нет: демон его ещё не поднял (модуль стартует вместе с демоном, раньше
 * применения спеки) — это не приговор точке, а повод попросить демон поднять член ещё раз.
 *
 * Проверка ДЕЛОМ на каждом проходе, а не по свежести рукопожатия: рукопожатие считается свежим ещё
 * три минуты после обрыва (WireGuard обновляет ключи раз в две), и по нему отказ замечался через
 * 118 с после того, как точку перерезали (стенд QEMU 2026-10-12). Три эхо-запроса — три пакета в
 * 30 с; trace — только когда эхо молчит (ICMP бывает закрыт) или когда колония и страна неизвестны. */
static int member_alive(struct member *m) {
    int64_t hs;
    uint64_t rx, tx;
    /* Устройство есть? У awg — спросом WireGuard (оно же «наше по виду»), у MASQUE — TUN модуля,
     * который держит сам поток туннеля (mq_alive зовёт сюда, только когда туннель поднят). */
    if (m->awg && awg_scan_stat(m->device, -1, &hs, &rx, &tx) != 0) return -1;
    m->had_device=1;
    struct wb_ping pg;
    int echo = wb_ping_dev(m->device, "1.1.1.1", 3, 200, 1500, &pg) == 0 && pg.got > 0;

    if (m->strict) {
        pthread_mutex_lock(&m->geo.mu);
        if (m->awg) m->geo.enabled = 1;
        m->observed = m->geo.point;
        m->observed_at = m->geo.sampled;
        m->verdict = m->geo.verdict;
        pthread_mutex_unlock(&m->geo.mu);
        return echo || (m->observed_at && m->verdict >= 0);
    }
    if (echo && m->observed_at && time(NULL) >= m->observed_at && time(NULL) - m->observed_at < 180) return 1;
    struct wb_pt p;
    memset(&p, 0, sizeof(p));
    if (wb_trace_dev(m->device, &p) == 0) {
        m->observed = p;
        m->observed_at = time(NULL);
        const struct wb *w = m->owner;
        m->verdict = wb_geo_verdict(&p, w->cc, w->cc_n, w->xcc, w->xcc_n, 0);
        if (p.colo[0]) snprintf(m->colo, sizeof(m->colo), "%s", p.colo);
        if (p.seen[0]) snprintf(m->seen, sizeof(m->seen), "%s", p.seen);
        return 1;
    }
    m->verdict = -1;
    return echo;
}

/* ---- MASQUE (transport: masque, этап 2; WARPBOX.md в хабе, «Протокол») -------------------------
 *
 * Точка входа MASQUE — эникаст Cloudflare: адрес даёт API при включении (обычно 162.159.198.x и
 * 2606:4700:103::x), колонию выбирает сеть, а не адрес, поэтому подбор здесь — не перебор пулов, как
 * у awg, а выбор открытого порта: API называет 443, 500, 1701, 4500, 4443, 8443, 8095 (все отвечают —
 * проверено 2026-10-12), и у провайдера, режущего одни, работают другие. Каждая пара адрес:порт
 * пробуется разом своим соединением (wb_mq_probe: рукопожатие, CONNECT и эхо-запрос в датаграмме),
 * члены получают разные пары, пока их хватает. */
static const unsigned MQ_PORTS[] = { 443, 500, 1701, 4500, 4443, 8443, 8095 };

static int mq_cfg(const struct wb *w, const struct member *m, struct wb_mq_cfg *c) {
    (void)w;
    memset(c, 0, sizeof(*c));
    snprintf(c->dev, sizeof(c->dev), "%s", m->device);
    unsigned char b[128];
    if (wb_b64_decode(m->reg.mq_priv, b, sizeof(b)) != 32) return -1;
    memcpy(c->priv, b, 32);
    if (wb_b64_decode(m->reg.mq_peer, b, sizeof(b)) != WB_SPKI_P256) return -1;
    memcpy(c->spki, b, WB_SPKI_P256);
    memset(b, 0, sizeof(b));
    snprintf(c->v4, sizeof(c->v4), "%s", m->reg.v4);
    snprintf(c->v6, sizeof(c->v6), "%s", m->reg.v6);
    c->mark = m->sock_mark;
    return 0;
}

struct mq_try {
    struct wb_mq_cfg c;
    int rc, rtt, used;
    char why[160];
    pthread_t th;
};

static void *mq_try_run(void *a) {
    struct mq_try *t = a;
    t->rc = wb_mq_probe(&t->c, 6000, &t->rtt, t->why, sizeof(t->why));
    return NULL;
}

static int mq_point_busy(const struct wb *w, const struct member *self, const char *ep, unsigned port) {
    for (size_t i = 0; i < w->n; i++) {
        const struct member *m = &w->m[i];
        if (m == self) {
            if (m->bad_ip[0] && time(NULL) < m->bad_until && !strcmp(m->bad_ip, ep) && m->bad_port == port) return 1;
            continue;
        }
        if (m->ip[0] && !strcmp(m->ip, ep) && m->port == port) return 1;
    }
    return 0;
}

/* Пробы всех пар адрес:порт MASQUE разом, ключом члена key. Массив — в куче (free и затирание ключа —
 * mq_tries_free); NULL — нет памяти. */
#define MQ_TRIES (sizeof(MQ_PORTS) / sizeof(MQ_PORTS[0]) + 1)
static struct mq_try *mq_probe_all(struct wb *w, const struct member *path, size_t *tn_out) {
    if(scan_profile(w,path)) return NULL;
    const struct member *key=&w->scan;
    size_t pn = sizeof(MQ_PORTS) / sizeof(MQ_PORTS[0]), tn = 0;
    struct mq_try *t = calloc(MQ_TRIES, sizeof(*t));
    if (!t) return NULL;
    for (size_t k = 0; k < pn + 1; k++) {
        const char *ep = k < pn ? key->reg.mq_ep4 : key->reg.mq_ep6;
        unsigned char addr[16];
        if(inet_pton(k<pn?AF_INET:AF_INET6,ep,addr)!=1) continue;
        if ((!path->probe_safe && path->sock_req) || (path->sock_req && k==pn) || !ep[0] || mq_cfg(w, key, &t[tn].c) != 0) continue;
        t[tn].c.dev[0] = '\0';
        snprintf(t[tn].c.ep, sizeof(t[tn].c.ep), "%s", ep);
        t[tn].c.port = k < pn ? MQ_PORTS[k] : 443;
        t[tn].rc = -1;
        if (pthread_create(&t[tn].th, NULL, mq_try_run, &t[tn]) == 0) tn++;
    }
    for (size_t k = 0; k < tn; k++) pthread_join(t[k].th, NULL);
    *tn_out = tn;
    return t;
}

static void mq_tries_free(struct mq_try *t) {
    if (!t) return;
    for (size_t k = 0; k < MQ_TRIES; k++) memset(t[k].c.priv, 0, sizeof(t[k].c.priv));
    free(t);
}

/* Точки членам с need[i]: разом все пары адрес:порт, лучшие по задержке — разным членам. */
static int mq_assign(struct wb *w, const int *need) {
    struct member *key = NULL;
    size_t nn = 0;
    for (size_t i = 0; i < w->n; i++)
        if (need[i]) { if(key && (key->sock_mark!=w->m[i].sock_mark || strcmp(key->over,w->m[i].over))) return -1; nn++; if (!key && wb_reg_has_masque(&w->m[i].reg)) key = &w->m[i]; }
    if (!nn || !key) return nn ? -1 : 0;
    size_t tn = 0;
    struct mq_try *t = mq_probe_all(w, key, &tn);
    if (!t) return -1;
    size_t okn = 0;
    for (size_t k = 0; k < tn; k++) {
        if (t[k].rc == 0) {
            okn++;
            LOG("%s:%u — MASQUE отвечает, %d мс\n", t[k].c.ep, t[k].c.port, t[k].rtt);
        } else
            LOG("%s:%u — %s\n", t[k].c.ep, t[k].c.port, t[k].why[0] ? t[k].why : "не отвечает");
    }
    int rc = 0;
    if (!okn) {
        char why[256];
        snprintf(why, sizeof(why), "MASQUE не отвечает ни на одном порту (%.160s)", tn ? t[0].why : "нет точки");
        LOG("подбор: %s\n", why);
        evline_emit("down", "why", EVLINE_STR, why, (const char *)NULL);
        rc = -1;
    }
    for (size_t i = 0; okn && i < w->n; i++) {
        struct member *m = &w->m[i];
        if (!need[i] || !wb_reg_has_masque(&m->reg)) continue;
        int best = -1;
        for (int pass = 0; pass < 2 && best < 0; pass++)
            for (size_t k = 0; k < tn; k++) {
                if (t[k].rc != 0 || (!pass && (t[k].used || mq_point_busy(w, m, t[k].c.ep, t[k].c.port)))) continue;
                if (best < 0 || t[k].rtt < t[best].rtt) best = (int)k;
            }
        if (best < 0) continue;
        t[best].used = 1;
        struct wb_mq_cfg c;
        if (mq_cfg(w, m, &c) != 0) { LOG("%s: ключи MASQUE не разобраны\n", m->name); continue; }
        snprintf(c.ep, sizeof(c.ep), "%s", t[best].c.ep);
        c.port = t[best].c.port;
        char why[200] = "";
        if(m->strict){c.session=geo_session;c.session_arg=m;}
        if (!m->mq) {
            if (wb_mq_start(&c, &m->mq, why, sizeof(why)) != 0) { LOG("%s: туннель не поднят — %s\n", m->name, why); continue; }
        } else
            wb_mq_retarget(m->mq, c.ep, c.port);
        memset(c.priv, 0, sizeof(c.priv));
        snprintf(m->ip, sizeof(m->ip), "%.47s", t[best].c.ep);
        m->port = t[best].c.port;
        m->colo[0] = m->seen[0] = '\0';
        m->pt_saved = 0;
        m->mq_set_ms = (long)time(NULL);
        member_say(m, -1);
        LOG("%s: точка MASQUE %s:%u\n", m->name, m->ip, m->port);
    }
    mq_tries_free(t);
    return rc;
}

/* Жив ли член MASQUE: туннель поднят (CONNECT принят) и эхо через его устройство возвращается. -1 —
 * туннель ещё поднимается после новой точки (WB_MQ_GRACE_S). */
static int mq_alive(struct member *m) {
    if (!m->mq) return 0;
    char why[160] = "";
    if (!wb_mq_up(m->mq, why, sizeof(why))) {
        if ((long)time(NULL) - m->mq_set_ms < WB_MQ_GRACE_S) return -1;
        if (why[0] && m->ok) LOG("%s: туннель MASQUE не работает — %s\n", m->name, why);
        return 0;
    }
    struct wb_mq_stats before, after;
    wb_mq_stats(m->mq, &before);
    int alive = member_alive(m);
    wb_mq_stats(m->mq, &after);
    m->mq_generation = after.generation;
    if (!after.connected_ms || before.generation != after.generation) {
        m->verdict = -1;
        m->observed_at = 0;
        return 0;
    }
    return alive == 1;
}

/* ---- самая быстрая точка (решение владельца 2026-10-12: «самый быстрый, не держа кучу интерфейсов») --
 *
 * Туннель у члена один, а точек входа у Cloudflare много. Раз в interval группы (без него — WB_OPT_S)
 * модуль меряет кандидатов и, найдя точку быстрее текущей больше чем на tolerance (без неё — 50 мс),
 * переставляет точку у того же устройства — без нового интерфейса и без перезапуска:
 *   awg — кандидаты и текущая точка меряются одинаково (wbscan.c, also) на устройствах подбора в своём
 *     пространстве сети и СВОЕЙ регистрацией замера ({etc}/warp/<группа>-scan.reg): ключ живого
 *     туннеля на втором устройстве увёл бы его сессию у Cloudflare; смена — файл члена и событие awg
 *     с fresh: демон ставит пира заново (awg_refresh), и рукопожатие с новой точкой идёт сразу;
 *   masque — пробы всех пар адрес:порт разом (как при подборе), смена — wb_mq_retarget: TUN тот же,
 *     переподключается только соединение QUIC под ним.
 * Смена колонии меняет адрес выхода в интернет: долгие соединения через туннель при ней рвутся
 * (новые идут уже через быструю точку). Поэтому меняется только заметно лучшая точка — не хуже по
 * потерям и быстрее больше чем на tolerance. Член, который сейчас не работает, сюда не попадает: его
 * точку меняет сторож. */

/* Умолчание допуска — как у группы ядра (50 мс, числа sing-box). */
#define WB_TOL_DEFAULT_MS 50

static int opt_tol(const struct wb *w) {
    return w->tol_ms >= 0 ? w->tol_ms : WB_TOL_DEFAULT_MS;
}

static int opt_interval(const struct wb *w) {
    return w->interval_s > 0 ? w->interval_s : WB_OPT_S;
}

/* Лучше ли точка b текущей a (потери в процентах, задержка в мс) с допуском tol. */
static int opt_better(int a_loss, int a_rtt, int b_loss, int b_rtt, int tol) {
    if (b_loss > a_loss) return 0;
    return b_rtt + tol < a_rtt || (a_loss >= 30 && b_loss + 20 <= a_loss);
}

static void opt_awg(struct wb *w, size_t i) {
    struct member *m = &w->m[i];
    if (scan_profile(w,m)) return;
    char (*bc)[4] = calloc(w->n + 1, sizeof(*bc));
    char (*bi)[16] = calloc(w->n + 1, sizeof(*bi));
    if (!bc || !bi) { free(bc); free(bi); return; }
    size_t bcn = 0, bin = 0;
    for (size_t j = 0; j < w->n; j++) {
        if (j == i || !w->m[j].ip[0]) continue;
        if (w->m[j].colo[0]) snprintf(bc[bcn++], 4, "%s", w->m[j].colo);
        snprintf(bi[bin++], 16, "%.15s", w->m[j].ip);
    }
    struct wb_scan sc;
    scan_setup(w, &sc);
    sc.busy_colo = (const char (*)[4])bc;
    sc.busy_colo_n = bcn;
    sc.busy_ip = (const char (*)[16])bi;
    sc.busy_ip_n = bin;
    sc.want = 2;
    sc.quick = 1;
    sc.rot = (unsigned)i;
    sc.also_ip = m->ip;
    sc.also_port = m->port;
    int rc = wb_scan_run(&sc);
    const struct wb_pt *b = NULL;
    for (size_t k = 0; rc == 0 && k < sc.out_n && !b; k++)
        if (sc.out[k].cls == WB_GOOD) b = &sc.out[k];
    int tol = opt_tol(w);
    if (b && sc.also_ok && opt_better(sc.also.loss, sc.also.rtt, b->loss, b->rtt, tol)) {
        LOG("%s: точка быстрее — %s:%u (%d мс, потери %d%%, колония %s) вместо %s:%u (%d мс, потери %d%%)\n",
            m->name, b->ip, b->port, b->rtt, b->loss, b->colo, m->ip, m->port, sc.also.rtt, sc.also.loss);
        member_set(w, m, b, 1);
    }
    wb_scan_free(&sc);
    free(bc);
    free(bi);
}

static void opt_masque(struct wb *w, size_t i) {
    struct member *m = &w->m[i];
    if (!m->mq || !wb_reg_has_masque(&m->reg)) return;
    size_t tn = 0;
    struct mq_try *t = mq_probe_all(w, m, &tn);
    if (!t) return;
    int cur = -1, best = -1;
    for (size_t k = 0; k < tn; k++) {
        if (t[k].rc != 0) continue;
        if (!strcmp(t[k].c.ep, m->ip) && t[k].c.port == m->port) { cur = (int)k; continue; }
        if (mq_point_busy(w, m, t[k].c.ep, t[k].c.port)) continue;
        if (best < 0 || t[k].rtt < t[best].rtt) best = (int)k;
    }
    int tol = opt_tol(w);
    if (cur >= 0 && best >= 0 && opt_better(0, t[cur].rtt, 0, t[best].rtt, tol)) {
        LOG("%s: точка MASQUE быстрее — %s:%u (%d мс) вместо %s:%u (%d мс)\n", m->name, t[best].c.ep,
            t[best].c.port, t[best].rtt, m->ip, m->port, t[cur].rtt);
        wb_mq_retarget(m->mq, t[best].c.ep, t[best].c.port);
        snprintf(m->ip, sizeof(m->ip), "%.47s", t[best].c.ep);
        m->port = t[best].c.port;
        m->colo[0] = m->seen[0] = '\0';
        m->pt_saved = 0;
        m->mq_set_ms = (long)time(NULL);
        member_say(m, -1);
    }
    mq_tries_free(t);
}

/* Замер «самой быстрой точки» — работающим членам, по сроку. */
static void opt_pass(struct wb *w) {
    if (time(NULL) < w->opt_at) return;
    w->opt_at = time(NULL) + opt_interval(w);
    for (size_t i = 0; i < w->n && !g_stop; i++) {
        struct member *m = &w->m[i];
        if (!m->ok || !m->ip[0]) continue;
        if (w->mq) opt_masque(w, i);
        else opt_awg(w, i);
    }
}

/* Состояние группы — файл состояния выхода (steer-api.md, 2.2): status ядра вкладывает его в
 * outputs.<группа>.plugin.state. Поля: mask — маска I1 (нет — обычный WireGuard), why — почему группа
 * не работает (нет — работает), members — по туннелю: out, ip, port, colo (колония Cloudflare), seen
 * (страна, которую видят сайты), ok (последний проход сторожа). Неизвестное — без поля. Файл и событие
 * state — только когда что-то изменилось. */
static char *g_state_last;

static void nullable_str(FILE *f, const char *s) {
    if (s && *s)
        jsonw_str(f, s);
    else
        fputs("null", f);
}
static void nullable_num(FILE *f, int known, long long v) {
    if (known)
        fprintf(f, "%lld", v);
    else
        fputs("null", f);
}

static void state_write(struct wb *w, const char *why) {
    char *buf = NULL;
    size_t bn = 0;
    FILE *f = open_memstream(&buf, &bn);
    if (!f) return;
    fprintf(f, "{\"pid\":%ld,\"run\":", (long)getpid()); nullable_str(f,getenv("STEER_OWNER_RUN"));
    if (w->obfs) fprintf(f, ",\"mask\":\"%s\"", wb_mask_name(w->mask));
    if (why && why[0]) { fputs(",\"why\":", f); jsonw_str(f, why); }
    fputs(",\"members\":[", f);
    for (size_t i = 0; i < w->n; i++) {
        struct member *m = &w->m[i];
        fprintf(f, "%s{\"out\":", i ? "," : "");
        jsonw_str(f, m->name);
        if(pthread_mutex_trylock(&m->live)){fprintf(f,",\"member\":%zu,\"device\":",i+1);jsonw_str(f,m->device);fputs(",\"ok\":false,\"health\":\"connecting\"}",f);continue;}
        if (m->ip[0]) { fputs(",\"ip\":", f); jsonw_str(f, m->ip); fprintf(f, ",\"port\":%u", m->port); }
        if (m->colo[0]) { fputs(",\"colo\":", f); jsonw_str(f, m->colo); }
        if (m->seen[0]) { fputs(",\"seen\":", f); jsonw_str(f, m->seen); }
        struct wb_mq_stats mq;
        wb_mq_stats(m->mq, &mq);
        int current = !w->mq || (mq.connected_ms && mq.generation == m->mq_generation);
        if (m->strict) {
            pthread_mutex_lock(&m->geo.mu);
            m->observed = m->geo.point;
            m->observed_at = m->geo.sampled;
            m->verdict = m->geo.verdict;
            current = m->geo.enabled && (!w->mq || mq.connected_ms) && m->geo.ifindex &&
                      m->geo.ifindex == if_nametoindex(m->device);
            pthread_mutex_unlock(&m->geo.mu);
        }
        int observed = current && m->observed_at;
        time_t now = time(NULL);
        int fresh = observed && now >= m->observed_at && now - m->observed_at < 180;
        int ok = current && (m->strict ? fresh && m->verdict == 1 : m->ok);
        fprintf(f, ",\"member\":%zu,\"device\":", i + 1);
        jsonw_str(f, m->device);
        fprintf(f, ",\"ok\":%s,\"health\":", ok ? "true" : "false");
        jsonw_str(f, ok                                         ? "healthy"
                     : !m->last_probe                           ? "unknown"
                     : m->strict && (!fresh || m->verdict != 1) ? "ineligible"
                                                                : "down");
        fputs(",\"reason\":", f);
        nullable_str(f, ok ? NULL : m->strict ? (fresh && m->verdict == 0 ? "geo_rejected" : "geo_unknown") : NULL);
        fputs(",\"geo\":{\"colo\":", f);
        nullable_str(f, observed ? m->observed.colo : NULL);
        fputs(",\"colo_country\":", f);
        nullable_str(f, observed ? m->observed.cc : NULL);
        fputs(",\"seen_country\":", f);
        nullable_str(f, observed ? m->observed.seen : NULL);
        fputs(",\"city\":", f);
        nullable_str(f, observed ? m->observed.city : NULL);
        fprintf(f, ",\"warp\":%s,\"observed_at\":",
                observed && m->observed.warp_known ? (m->observed.warp ? "true" : "false") : "null");
        nullable_num(f, observed, m->observed_at);
        fprintf(f, ",\"verdict\":\"%s\"}",
                !m->strict                 ? "not_enforced"
                : !fresh || m->verdict < 0 ? "unknown"
                : m->verdict               ? "allowed"
                                           : "rejected");
        fputs(",\"generation\":", f);
        nullable_num(f, w->mq && mq.generation, mq.generation);
        fputs(",\"metrics\":{\"handshake_age_s\":", f);
        int64_t hs = 0;
        uint64_t rx = 0, tx = 0;
        int known = w->mq ? mq.generation != 0 : awg_scan_stat(m->device, -1, &hs, &rx, &tx) == 0;
        nullable_num(f, hs > 0, now > hs ? now - hs : 0);
        fputs(",\"connect_age_s\":", f);
        struct timespec mt;
        clock_gettime(CLOCK_MONOTONIC, &mt);
        nullable_num(f, w->mq && mq.connected_ms, (mt.tv_sec * 1000LL + mt.tv_nsec / 1000000 - mq.connected_ms) / 1000);
        fputs(",\"last_probe_at\":", f);
        nullable_num(f, m->last_probe != 0, m->last_probe);
        if (known)
            fprintf(f, ",\"rx_bytes\":\"%llu\",\"tx_bytes\":\"%llu\"", (unsigned long long)(w->mq ? mq.rx : rx),
                    (unsigned long long)(w->mq ? mq.tx : tx));
        else
            fputs(",\"rx_bytes\":null,\"tx_bytes\":null", f);
        fputs("}}", f);pthread_mutex_unlock(&m->live);
    }
    fputs("]}", f);
    fclose(f);
    if (!buf) return;
    if (!g_state_last || strcmp(g_state_last, buf) != 0) {
        pk_status_write(w->po, buf);
        free(g_state_last);
        g_state_last = buf;
    } else free(buf);
}

/* Страны ключа (countries, exclude_countries) — заглавными: схема пропустила две латинские буквы. */
static int cc_load(const struct pk_out *po, const char *key, char (**out)[3], size_t *n) {
    const char **v;
    if (pk_key_strs(po, key, &v, n) != 0) return -1;
    *out = *n ? calloc(*n, 3) : NULL;
    if (*n && !*out) { free(v); return -1; }
    for (size_t i = 0; i < *n; i++) {
        (*out)[i][0] = (char)toupper((unsigned char)v[i][0]);
        (*out)[i][1] = (char)toupper((unsigned char)v[i][1]);
    }
    free(v);
    return 0;
}

static int load(struct wb *w, const struct pk_out *po) {
    if (strcmp(po->kind, "warp") != 0) {
        LOG("выход %s не kind: warp (kind %s)\n", po->tun.name, po->kind);
        return 2;
    }
    w->po = po;
    const char *group = po->tun.name;
    const char *tr = pk_key_str(po, "transport");
    w->mq = tr && !strcmp(tr, "masque");
    w->optimization = pk_key_bool(po, "optimization", 1);
    const char *mode = pkj_str(pkj_path(po->keys, "repair.mode"));
    w->repair_off = mode && !strcmp(mode, "off");
    w->tol_ms = (int)pk_key_long(po, "tolerance", -1);
    w->interval_s = (int)pk_key_long(po, "interval", 0);
    if (cc_load(po, "countries", &w->cc, &w->cc_n) != 0 || cc_load(po, "exclude_countries", &w->xcc, &w->xcc_n) != 0)
        return 2;
    const struct pkj *mem = pkj_get(po->output, "members");
    if (!mem || mem->t != PKJ_ARR || !mem->n || mem->n > 255) return 2;
    w->m = calloc(pkj_len(mem) ? pkj_len(mem) : 1, sizeof(*w->m));
    if (!w->m) return 2;
    snprintf(w->etc, sizeof(w->etc), "%s/warp", po->etc ? po->etc : plat()->etc_dir);
    snprintf(w->st, sizeof(w->st), "%s/warp-%s", po->plugin_state ? po->plugin_state : steer_state_dir(), group);
    if (mkdir_p(w->etc, 0700) || mkdir_p(w->st, 0700)) {
        LOG("каталоги %s и %s не создать: %s\n", w->etc, w->st, strerror(errno));
        return 2;
    }
    for (size_t k = 0; k < pkj_len(mem); k++) {
        const struct pkj *mj = pkj_at(mem, k);
        const char *nm = pkj_str(pkj_get(mj, "name"));
        size_t slot = 0;
        const char *suffix = nm ? strrchr(nm, '.') : NULL;
        if (!suffix || suffix - nm != (long)strlen(group) || strncmp(nm, group, strlen(group))) return 2;
        for (const char *p = suffix + 1; *p; ++p) {
            if (*p < '0' || *p > '9' || slot > 25) return 2;
            slot = slot * 10 + (*p - '0');
        }
        if (!slot || suffix[1] == '0' || slot > mem->n || w->m[slot - 1].name[0]) return 2;
        struct member *m = &w->m[slot - 1];
        w->n++;
        pthread_mutex_init(&m->live,NULL);
        m->owner = w;
        m->strict = (w->cc_n || w->xcc_n) && !strcmp(pk_key_str(po, "geo_policy") ?: "candidate_only", "enforce");
        m->verdict = -1;
        snprintf(m->name, sizeof m->name, "%s", nm);
        snprintf(m->device, sizeof m->device, "%s", pkj_str(pkj_get(mj, "device")) ? pkj_str(pkj_get(mj, "device")) : "");
        snprintf(m->over, sizeof m->over, "%s", pkj_str(pkj_get(mj, "over")) ? pkj_str(pkj_get(mj, "over")) : "");
        const char *sm = pkj_str(pkj_get(mj, "sock_mark"));
        m->sock_mark = sm ? (uint32_t)strtoul(sm, NULL, 0) : 0;
        int b = 0;
        if (pkj_bool(pkj_get(mj, "sock_mark_required"), &b) == 0) m->sock_req = b;
        pkj_bool(pkj_get(mj,"probe_underlay_safe"),&m->probe_safe);
        m->said = 2;
        /* Файлы члена — по имени группы и номеру члена ({etc}/warp/<группа>-<n>): у члена MASQUE файла
         * туннеля нет, и выводить путь из него нельзя. Тот же путь пишет разворот (cmd_warp_expand). */
        m->awg = !w->mq;
        if (m->awg) snprintf(m->conf_path, sizeof(m->conf_path), "%.500s/%.31s-%zu.conf", w->etc, group, slot);
        snprintf(m->reg_path, sizeof(m->reg_path), "%.500s/%.31s-%zu.reg", w->etc, group, slot);
    }
    snprintf(w->scan.name, sizeof w->scan.name, "%s", group);
    w->scan.owner=w; w->scan.sock_req=w->m[0].sock_req; w->scan.sock_mark=w->m[0].sock_mark;
    snprintf(w->scan.over,sizeof w->scan.over,"%s",w->m[0].over);
    w->scan.said = 2;
    snprintf(w->scan.reg_path, sizeof(w->scan.reg_path), "%.500s/%.31s-scan.reg", w->etc, group);
    return w->n ? 0 : 2;
}

static int64_t mono_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return ts.tv_sec;
}
static void diagnostic_point(void *arg, const struct wb_pt *p, int verdict) {
    struct wb_candidate v = {
        .port = p->port, .loss = p->loss, .rtt = p->rtt, .warp = p->warp_known ? p->warp : -1, .verdict = verdict};
    snprintf(v.ip, sizeof v.ip, "%s", p->ip);
    snprintf(v.colo, sizeof v.colo, "%s", p->colo);
    snprintf(v.cc, sizeof v.cc, "%s", p->cc);
    snprintf(v.seen, sizeof v.seen, "%s", p->seen);
    snprintf(v.city, sizeof v.city, "%s", p->city);
    wb_candidates_add(arg, &v);
}
struct probe_output {
    struct wb_candidates points;
    char error[32];
};
/* Private exec child (not a manifest command). Only a supervisor-owned owner
 * may initiate a diagnostic. In particular warp-scan never opens live caches. */
int wb_diag_child(const struct pk_args *a) {
    struct ucred peer;
    socklen_t len = sizeof peer;
    if (getsockopt(STDOUT_FILENO, SOL_SOCKET, SO_PEERCRED, &peer, &len) || peer.pid != getppid() ||
        peer.uid != geteuid())
        return 2;
    struct wb w = {0};
    if (load(&w, a->out))
        return 2;
    const char *v = pk_opt(a, "slot");
    char *end = NULL;
    long slot = v ? strtol(v, &end, 10) : 0;
    if (!slot || !end || *end || slot < 1 || (size_t)slot > w.n)
        return 2;
    struct member *m = &w.m[slot - 1];
    struct probe_output out = {0};
    const char *error = NULL;
    if ((m->over[0] || m->sock_req) && (!m->sock_mark || !m->probe_safe))
        error = "underlay_unavailable";
    else if (scan_profile(&w, m))
        error = "no_scan_registration";
    else if (w.mq) {
        size_t n = 0;
        struct mq_try *t = mq_probe_all(&w, m, &n);
        if (!t)
            error = "io_error";
        for (size_t i = 0; t && i < n; i++) {
            struct wb_candidate p = {.port = t[i].c.port,
                                     .verdict = t[i].rc     ? WB_UNREACHABLE
                                                : m->strict ? WB_UNKNOWN
                                                            : WB_ELIGIBLE,
                                     .loss = t[i].rc ? -1 : 0,
                                     .rtt = t[i].rc ? -1 : t[i].rtt,
                                     .warp = -1};
            snprintf(p.ip, sizeof p.ip, "%.47s", t[i].c.ep);
            wb_candidates_add(&out.points, &p);
        }
        mq_tries_free(t);
    } else if ((w.ns = wb_ns_new()) < 0)
        error = "missing_dependency";
    else {
        w.obfs = awg_kernel_has_awg();
        mask_load(&w);
        struct wb_scan sc;
        scan_setup(&w, &sc);
        sc.want = 8;
        sc.diagnostic = diagnostic_point;
        sc.arg = &out.points;
        wb_scan_run(&sc);
        for (size_t i = 0; i < sc.out_n; i++) {
            struct wb_pt *p = &sc.out[i];
            int verdict = p->cls <= WB_SAME ? WB_ELIGIBLE : WB_BAD_HTTPS;
            if (verdict == WB_ELIGIBLE && m->strict) {
                int g = wb_geo_verdict(p, w.cc, w.cc_n, w.xcc, w.xcc_n, 0);
                verdict = g == 1 ? WB_ELIGIBLE : g == 0 ? WB_REJECTED : WB_UNKNOWN;
            }
            diagnostic_point(&out.points, p, verdict);
        }
        out.points.torn = sc.torn;
        out.points.filtered = sc.rufilt;
        wb_scan_free(&sc);
        close(w.ns);
    }
    if (!error && sc_hash(SC_SHA256, &w.scan.reg, sizeof w.scan.reg, out.points.bind.profile))
        error = "io_error";
    if (error)
        snprintf(out.error, sizeof out.error, "%s", error);
    return send(1, &out, sizeof out, MSG_NOSIGNAL) == sizeof out ? 0 : 1;
}
static void run_scan(struct wb *w, const struct wb_work *work) {
    char slot[8];
    snprintf(slot, sizeof slot, "%d", work->t.slot);
    struct member *m = &w->m[work->t.slot - 1];
    struct wb_binding b = {.slot = work->t.slot, .mark = m->sock_mark, .transport = w->mq, .generation = m->generation};
    if (w->mq) {
        struct wb_mq_stats ms;
        wb_mq_stats(m->mq, &ms);
        b.generation = ms.generation;
    }
    strcpy(b.out, work->t.out);
    strcpy(b.rev, work->t.rev);
    strcpy(b.over, m->over);
    struct probe_output result = {0};
    const char *err = "io_error";
    struct wb_candidates *points = NULL;
    int sv[2];
    if (!w->snapshot || lseek(fileno(w->snapshot), 0, SEEK_SET) < 0 ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv))
        goto done;
    extern char **environ;
    size_t ne=0, used=0;
    while(environ[ne]) ne++;
    char **env=calloc(ne+1,sizeof *env);
    if (!env) { close(sv[0]); close(sv[1]); goto done; }
    for(size_t i=0;i<ne;i++) if(strncmp(environ[i],"STEER_EVENT_FD=",15) && strncmp(environ[i],"STEER_SUPD=",11) && strncmp(environ[i],"STEER_OWNER_RUN=",16)) env[used++]=environ[i];
    pid_t owner = getpid(), pid = fork();
    if (!pid) {
        int conf = fileno(w->snapshot);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner || dup2(conf, 0) < 0 || dup2(sv[1], 1) < 0)
            _exit(126);
        close(3);
        char *const argv[] = {"warpbox", "warp-diagnostic", "--slot", slot, "--conf", "-", NULL};
        execve("/proc/self/exe", argv, env);
        _exit(127);
    }
    free(env);
    close(sv[1]);
    if (pid > 0) {
        struct pollfd p = {sv[0], POLLIN, 0};
        int ok = 0;
        int64_t stop = mono_s() + 300;
        while (!g_stop && mono_s() < stop) {
            int rc = poll(&p, 1, 100);
            if (rc < 0 && errno == EINTR)
                continue;
            if (rc == 0)
                continue;
            ok = rc > 0 && recv(sv[0], &result, sizeof result, MSG_DONTWAIT | MSG_TRUNC) == sizeof result;
            break;
        }
        if (!ok) {
            kill(pid, SIGKILL);
            err = g_stop ? "cancelled_by_apply" : mono_s() >= stop ? "job_deadline" : "interrupted";
        }
        int status;
        pid_t waited;
        do {
            waited = waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (ok && waited == pid && WIFEXITED(status) && !WEXITSTATUS(status)) {
            memcpy(b.profile, result.points.bind.profile, sizeof b.profile);
            if (result.error[0])
                err = result.error;
            else if (!wb_candidates_finish(&result.points, &b, mono_s(), time(NULL))) {
                w->candidates = result.points;
                points = &w->candidates;
                err = points->n && points->pt[0].verdict == WB_ELIGIBLE ? NULL : "no_candidate";
            }
        }
    }
    close(sv[0]);
done:
    wb_finish_report(work, err ? "failed" : "succeeded", err, points);
}

/* One phase lease at a time: never sleep, probe a peer or await CONNECT with it held. */
static const char *phase(struct og_request *q, unsigned op, int *lease) {
    q->op = op;
    int rc;
    int64_t end = mono_s() + 3;
    do {
        rc = wb_gate(3, q, lease);
        if (rc != OG_BUSY)
            break;
        usleep(20000);
    } while (!g_stop && mono_s() < end);
    return rc == OG_OK      ? NULL
           : rc == OG_BUSY  ? "busy"
           : rc == OG_STALE ? "cancelled_by_apply"
           : rc == OG_LOST  ? "interrupted"
                            : "apply_failed";
}
struct proof {
    uint64_t ticket, gen;
    time_t start;
    unsigned idx;
    struct wb_pt geo;
};
static const char *activate(struct wb *w, struct member *m, struct og_request *q, int staged,
                            const struct wb_mq_cfg *cfg, struct proof *p) {
    int lease;
    memset(p, 0, sizeof *p);
    p->start = time(NULL);
    const char *err = phase(q, w->mq ? OG_COMMIT : staged ? OG_REFRESH_NEXT : OG_REFRESH, &lease);
    if (err)
        return err;
    if (w->mq) {
        if (m->mq && !if_nametoindex(m->device)) {
            close(lease);
            wb_mq_stop(m->mq);
            m->mq = NULL;
            if ((err = phase(q, OG_COMMIT, &lease)))
                return err;
        }
        if (m->mq)
            p->ticket = wb_mq_reconfigure(m->mq, cfg);
        else {
            char why[100];
            if (!wb_mq_start(cfg, &m->mq, why, sizeof why))
                p->ticket = 1;
        }
        if (!p->ticket)
            err = "apply_failed";
    }
    p->idx = if_nametoindex(m->device);
    close(lease);
    return !err && !p->idx ? "apply_failed" : err;
}
static int current_proof(struct member *m, struct proof *p) {
    if (!p->idx || if_nametoindex(m->device) != p->idx)
        return 0;
    if (m->awg) {
        int64_t hs;
        uint64_t rx, tx;
        return !awg_scan_stat(m->device, -1, &hs, &rx, &tx) && hs >= p->start && rx && tx;
    }
    struct wb_mq_stats s;
    wb_mq_stats(m->mq, &s);
    return s.connected_ms && s.connected_ticket == p->ticket && (!p->gen || s.generation == p->gen);
}
static const char *verify(struct wb *w, struct member *m, struct proof *p, int64_t limit) {
    int64_t end = mono_s() + 30;
    if (end > limit)
        end = limit;
    while (!g_stop && mono_s() < end) {
        struct wb_mq_stats a = {0}, b = {0};
        if (!m->awg) {
            wb_mq_stats(m->mq, &a);
            if (!a.connected_ms || a.connected_ticket != p->ticket) {
                usleep(150000);
                continue;
            }
            p->gen = a.generation;
        }
        struct wb_ping pg;
        int traffic = !wb_ping_dev(m->device, "1.1.1.1", 2, 100, 600, &pg) && pg.got;
        if (m->strict || !traffic) {
            if (mono_s() + 17 > end)
                return "verify_timeout";
            memset(&p->geo, 0, sizeof p->geo);
            int trace = !wb_trace_dev(m->device, &p->geo);
            if (!trace && m->strict)
                return "geo_unknown";
            int verdict = wb_geo_verdict(&p->geo, w->cc, w->cc_n, w->xcc, w->xcc_n, 0);
            if (m->strict && verdict != 1)
                return verdict ? "geo_unknown" : "geo_rejected";
            traffic |= trace;
        }
        if (!m->awg) {
            wb_mq_stats(m->mq, &b);
            traffic = traffic && a.rx < b.rx && a.tx < b.tx;
        }
        if (traffic && mono_s() <= end && current_proof(m, p))
            return NULL;
        usleep(100000);
    }
    return g_stop ? "cancelled_by_apply" : "verify_timeout";
}
static void restart_one(struct wb *w, struct member *m, const struct wb_work *work, struct wb_row *r,
                        int64_t deadline) {
    r->state = "failed";
    r->preserved = 1;
    if (!m->have_reg || !m->ip[0] || !m->port) {
        r->error = "no_active_config";
        return;
    }
    if ((m->over[0] || m->sock_req) && (!m->sock_mark || !m->probe_safe)) {
        r->error = "underlay_unavailable";
        return;
    }
    struct wb_mq_cfg cfg = {0};
    if (w->mq) {
        if (mq_cfg(w, m, &cfg)) {
            r->error = "no_active_config";
            return;
        }
        strcpy(cfg.ep, m->ip);
        cfg.port = m->port;
        if (m->strict) {
            cfg.session = geo_session;
            cfg.session_arg = m;
        }
    } else {
        char ep[96], expected[96];
        snprintf(expected, sizeof expected, strchr(m->ip, ':') ? "[%s]:%u" : "%s:%u", m->ip, m->port);
        if (wb_conf_endpoint(m->conf_path, ep, sizeof ep) || strcmp(ep, expected)) {
            r->error = "no_active_config";
            return;
        }
    }
    strcpy(r->old_ip, m->ip);
    r->old_port = m->port;
    struct og_request q = {.magic = OG_MAGIC, .generation = m->generation};
    strcpy(q.rev, work->t.rev);
    strcpy(q.member, m->name);
    strcpy(q.job, work->t.id);
    int lease;
    struct proof p;
    if ((r->error = phase(&q, OG_HOLD, &lease)))
        goto out;
    close(lease);
    geo_session(m, 0);
    m->generation++;
    m->ok = 0;
    m->said = 2;
    for (int attempt = 0; attempt < 2; attempt++) {
        const char *e = activate(w, m, &q, 0, &cfg, &p);
        if (!e)
            e = verify(w, m, &p, deadline);
        if (!e) {
            e = phase(&q, OG_COMMIT, &lease);
            if (!e) {
                if (!current_proof(m, &p))
                    e = "verify_timeout";
                close(lease);
            }
        }
        if (!e) {
            r->state = attempt ? "rolled_back" : "changed";
            strcpy(r->new_ip, m->ip);
            r->new_port = m->port;
            m->ok = 1;
            break;
        }
        r->error = attempt ? "rollback_failed" : e;
        if (!strcmp(e, "cancelled_by_apply") || !strcmp(e, "interrupted") || mono_s() >= deadline)
            break;
    }
    if (!m->ok)
        r->preserved = -1;
    if (phase(&q, OG_RELEASE, &lease)) {
        r->state = "failed";
        r->error = "interrupted";
        r->preserved = -1;
        m->ok = 0;
    } else
        close(lease);
    /* The independent strict monitor must re-admit the current generation. */
    if (m->strict) {
        if (m->awg)
            geo_session(m, m->ok);
    } else
        member_say(m, m->ok);
out:
    explicit_bzero(&cfg, sizeof cfg);
}
static void run_mutation(struct wb *w, const struct wb_work *work) {
    struct wb_row *rows = calloc(w->n, sizeof *rows);
    if (!rows) {
        wb_finish_report(work, "failed", "io_error", NULL);
        return;
    }
    int n = 0;
    const char *barrier = NULL;
    int64_t deadline = mono_s() + 900;
    for (int pass = 0; pass < 2; pass++)
        for (size_t i = 0; i < w->n; i++) {
            int slot = (int)i + 1;
            if ((work->t.slot && work->t.slot != slot) || (work->t.selected == slot) != pass)
                continue;
            struct wb_row *r = rows + n++;
            r->slot = slot;
            if (!barrier && mono_s() >= deadline)
                barrier = "job_deadline";
            if (barrier) {
                r->error = barrier;
                r->state = "skipped";
                r->preserved = 1;
                continue;
            }
            struct member *m = w->m + i;
            pthread_mutex_lock(&m->live);
            restart_one(w, m, work, r, deadline);
            pthread_mutex_unlock(&m->live);
            if (r->error && (!strcmp(r->error, "cancelled_by_apply") || !strcmp(r->error, "interrupted") ||
                             !strcmp(r->error, "underlay_unavailable")))
                barrier = r->error;
        }
    wb_rows_report(work, rows, n);
    free(rows);
}

/* Short local commit only. Never hold counters across registration/probes. */
static void *reset_worker(void *arg) {
    struct wb *w = arg;
    struct pollfd p = {3, POLLIN, 0};
    while (!g_stop) {
        if (poll(&p, 1, 250) <= 0)
            continue;
        int lease = -1;
        int peer = wb_owner_receive(p.fd, &lease);
        if (peer < 0) {
            if (p.revents & (POLLERR | POLLHUP | POLLNVAL))
                break;
            continue;
        }
        struct pollfd q = {peer, POLLIN, 0};
        int slot = -1, kind = -1;
        struct wb_work work = {0};
        if (poll(&q, 1, 500) > 0 && !(q.revents & POLLHUP))
            kind = wb_take(peer, &work, &slot);
        if (kind == 1) {
            if ((work.t.act == WB_SCAN || work.t.act==WB_RESTART) && work.t.n == (int)w->n && work.t.slot >= (work.t.act==WB_SCAN) && (size_t)work.t.slot <= w->n &&
                !strcmp(work.t.out, w->po->tun.name) && owner_enter(lease) == 0) {
                int busy = pthread_mutex_trylock(&w->mutation);
                owner_lock(lease, 1, F_UNLCK);
                send(peer, busy ? "B" : "A", 1, MSG_NOSIGNAL);
                if (!busy) {
                    if(work.t.act==WB_SCAN)run_scan(w, &work);else run_mutation(w,&work);
                    pthread_mutex_unlock(&w->mutation);
                }
            }
            close(work.active);
            close(work.dir);
        }
        if (kind == 0 && slot >= 0 && (size_t)slot <= w->n && owner_enter(lease) == 0) {
            unsigned char changed[256] = {0};
            pthread_mutex_lock(&w->counters);
            for (size_t i = 0; i < w->n; i++)
                if (!slot || i + 1 == (size_t)slot) {
                    changed[i + 1] = !!(w->m[i].fails || w->m[i].replaced);
                    w->m[i].fails = w->m[i].replaced = 0;
                }
            pthread_mutex_unlock(&w->counters);
            owner_lock(lease, 1, F_UNLCK);
            send(peer, changed, sizeof changed, MSG_NOSIGNAL);
        }
        close(lease);
        close(peer);
    }
    return NULL;
}

int cmd_warp(const struct pk_out *po) {
    evline_open();
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    struct wb w;
    memset(&w, 0, sizeof(w));
    int rc = load(&w, po);
    if (rc) return rc;
    w.ns = w.mq ? -1 : wb_ns_new();
    if (!w.mq && w.ns < 0) {
        char why[160];
        snprintf(why, sizeof(why), "своё пространство сети для подбора не создать: %s", strerror(errno));
        LOG("%s\n", why);
        evline_emit("down", "why", EVLINE_STR, why, (const char *)NULL);
        return 1;
    }
    w.obfs = !w.mq && awg_kernel_has_awg();
    if (!w.mq && !w.obfs) LOG("в ядре нет AmneziaWG — туннели WARP без обфускации (обычный WireGuard)\n");
    if (!w.mq) mask_load(&w);
    int *need = calloc(w.n, sizeof(*need));
    if (!need) return 1;
    w.snapshot=tmpfile();if(w.snapshot){fcntl(fileno(w.snapshot),F_SETFD,FD_CLOEXEC);wb_print_json(w.snapshot,po->doc);if(ferror(w.snapshot)||fflush(w.snapshot)){fclose(w.snapshot);w.snapshot=NULL;}}
    pthread_mutex_init(&w.mutation,NULL);
    pthread_mutex_init(&w.counters, NULL);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024); /* bounded per member even on glibc */
    for (size_t i = 0; i < w.n; i++)
        if (w.m[i].strict) {
            struct member *m = &w.m[i];
            pthread_mutex_init(&m->geo.mu, NULL);
            m->geo.verdict = -1;
            m->geo.started = !pthread_create(&m->geo.thread, &attr, geo_monitor, m);
            if (!m->geo.started) LOG("%s: нет потока проверки страны — член не допускается\n", m->name);
        }
    pthread_attr_destroy(&attr);
    pthread_t worker;
    int socktype;
    socklen_t sl = sizeof socktype;
    int has_worker = evline_enabled() && !getsockopt(3, SOL_SOCKET, SO_TYPE, &socktype, &sl) &&
                     !pthread_create(&worker, NULL, reset_worker, &w);
    int said_up = -1;
    w.opt_at = time(NULL) + opt_interval(&w);      /* подъём уже выбрал лучшую: первый замер — через срок */
    while (!g_stop) {
        int mut=!pthread_mutex_trylock(&w.mutation);
        /* Регистрации. */
        for (size_t i = 0; i < w.n && !g_stop; i++) {
            if (mut && !w.m[i].have_reg) member_reg(&w.m[i], 0);
        }
        /* Кто жив, кому нужна точка. */
        size_t alive = 0;
        for (size_t i = 0; i < w.n; i++) {
            struct member *m = &w.m[i];
            need[i] = 0;
            if(pthread_mutex_trylock(&m->live))continue;
            for(int locked=1;locked;locked=0,pthread_mutex_unlock(&m->live)){
            if (!m->have_reg) continue;
            if (w.mq && (!wb_reg_has_masque(&m->reg) || !m->mq || !m->ip[0])) {
                need[i] = wb_reg_has_masque(&m->reg);
                continue;
            }
            if (!w.mq && !m->ip[0]) {
                char ep[64];
                /* Файл уже есть (прошлый запуск) — сначала проверить его, а не подбирать заново. */
                if (wb_conf_endpoint(m->conf_path, ep, sizeof(ep)) == 0 && strchr(ep, ':')) {
                    char *c = strrchr(ep, ':');
                    m->port = (unsigned)atoi(c + 1);
                    *c = '\0';
                    snprintf(m->ip, sizeof(m->ip), "%.47s", ep);
                    pt_load(&w, m);
                } else { need[i] = 1; continue; }
            }
            int al = w.mq ? mq_alive(m) : member_alive(m);
            m->last_probe = time(NULL);
            if (al < 0) {
                m->ok = 0;
                member_say(m, -1);
                if (mut && !w.mq && (!w.repair_off || !m->had_device))
                    evline_emit("revive", "out", EVLINE_STR, m->name, (const char *)NULL);
                continue;
            }
            if (al && m->strict && m->verdict != 1) {
                m->ok = 0;
                member_say(m, 0);
                continue;
            }
            if (al) {
                member_say(m, 1);
                if (m->colo[0] && m->seen[0] && !m->pt_saved) { pt_save(&w, m); m->pt_saved = 1; }
                if (!m->ok) LOG("%s: работает (%s%s%s)\n", m->name, m->ip, m->colo[0] ? ", колония " : "", m->colo);
                m->ok = 1;
                pthread_mutex_lock(&w.counters); m->fails = m->replaced = 0; pthread_mutex_unlock(&w.counters);
                alive++;
                continue;
            }
            m->ok = 0;
            member_say(m, 0);           /* трафик — с него сразу; точку меняем после WB_FAILS проверок */
            if (!mut || w.repair_off) continue;
            pthread_mutex_lock(&w.counters);
            if (++m->fails < WB_FAILS) {
                pthread_mutex_unlock(&w.counters);
                continue;
            }
            m->fails = 0;
            if (++m->replaced >= WB_REKEY_AT && time(NULL) >= m->rekey_at) {
                LOG("%s: %d замены подряд не помогли — новые ключи\n", m->name, m->replaced - 1);
                m->rekey_at = time(NULL) + WB_REKEY_MIN_S;
                m->replaced = 0;
                pthread_mutex_unlock(&w.counters);
                if (m->strict) geo_session(m, 0);
                if (member_reg(m, 1) != 0) continue;
                if (w.mq) {
                    /* Новые ключи — новый туннель: у прежнего потока старый ключ клиента. */
                    wb_mq_stop(m->mq);
                    m->mq = NULL;
                }
            } else {
                pthread_mutex_unlock(&w.counters);
                LOG("%s: точка %s не отвечает — подбираю другую\n", m->name, m->ip);
            }
            snprintf(m->bad_ip, sizeof(m->bad_ip), "%s", m->ip);
            m->bad_port = m->port;
            m->bad_until = time(NULL) + WB_BAD_S;
            m->ip[0] = m->colo[0] = '\0';
            need[i] = 1;
            }
        }
        if (mut && (w.mq ? mq_assign(&w, need) : assign(&w, need)) == 0)
            for (size_t i = 0; i < w.n; i++) if (need[i] && w.m[i].ip[0] && !w.m[i].strict) alive++;
        int up = alive > 0;
        const char *why = up ? NULL : "ни один туннель WARP не работает";
        if (up != said_up) {
            if (up) evline_emit("up", (const char *)NULL);
            else evline_emit("down", "why", EVLINE_STR, why, (const char *)NULL);
            said_up = up;
        }
        state_write(&w, why);
        if (mut && up && w.optimization) opt_pass(&w);
        if(mut)pthread_mutex_unlock(&w.mutation);
        nap(WB_CHECK_S);
    }
    if (has_worker) pthread_join(worker, NULL);
    pthread_mutex_destroy(&w.counters);pthread_mutex_destroy(&w.mutation);if(w.snapshot)fclose(w.snapshot);
    free(need);
    for (size_t i = 0; i < w.n; i++) {
        if(w.m[i].strict && w.m[i].geo.started)pthread_join(w.m[i].geo.thread,NULL);
        wb_mq_stop(w.m[i].mq);
        if(w.m[i].strict)pthread_mutex_destroy(&w.m[i].geo.mu);
        wb_reg_wipe(&w.m[i].reg);
    }
    wb_reg_wipe(&w.scan.reg);
    return 0;
}

/* ---- служебные ------------------------------------------------------------------------------ */

int cmd_warp_reg(const char *path) {
    struct wb_reg r;
    char why[256] = "";
    if (wb_reg_load(path, &r) == 0) {
        puts("{\"ok\":true,\"cached\":true}");
        wb_reg_wipe(&r); return 0;
    }
    /* Standalone CLI may read but never populate the owner's managed directory. */
    char *copy=strdup(path), *parent=copy?realpath(dirname(copy),NULL):NULL;
    char managed[PATH_MAX]; snprintf(managed,sizeof managed,"%s/warp",plat()->etc_dir);
    free(copy);
    if(!parent || (!strncmp(parent,managed,strlen(managed)) && (parent[strlen(managed)]=='/' || !parent[strlen(managed)]))) {
        free(parent);puts("{\"ok\":false,\"error\":\"permission_denied\"}");return 1;
    }
    free(parent);
    if (wb_provision(plat()->etc_dir,path,NULL,-1,NULL,&r,why,sizeof why)) {
        printf("{\"ok\":false,\"error\":");jsonw_str(stdout,why);puts("}");return 1;
    }
    puts("{\"ok\":true,\"cached\":false,\"saved\":true}");
    wb_reg_wipe(&r);return 0;
}

int cmd_warp_scan(const struct pk_out *po) {
    return wb_cli_scan(po);
}
