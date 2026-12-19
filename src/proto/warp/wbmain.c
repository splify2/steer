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
 *   4. быстрый failover отдельно от ремонта; смена точки и ключа — транзакции слота,
 *      вручную или по политике legacy/scheduled, с общим бюджетом регистрации.
 * Интерфейсов (netifd) и правил фаервола помощник не заводит: устройства членов — выходы ядра, а
 * подбор идёт в своём пространстве сети (wbns.c). Состояние для человека — файл состояния выхода
 * (steer-api.md, 2.2: маска, причина, точки членов) и журнал. */
#define _GNU_SOURCE
#include "scrypto.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "awg.h"
#include "err.h"
#include "evline.h"
#include "jsonw.h"
#include "ownergate.h"
#include "ownerlease.h"
#include "platform.h"
#include "plugkit.h"
#include "wbclient.h"
#include "wbconf.h"
#include "wbcontrol.h"
#include "wbfix.h"
#include "wbhttps.h"
#include "wbmq.h"
#include "wbns.h"
#include "wbowner.h"
#include "wbping.h"
#include "wbpolicy.h"
#include "wbreg.h"
#include "wbregpolicy.h"
#include "wbscan.h"
#include "wbslot.h"
#include "wbtask.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>

#define LOG(...) fprintf(stderr, "steer-warpbox: " __VA_ARGS__)

#define WB_CHECK_S 30           /* проход сторожа: отказ туннеля ядро узнаёт отсюда (событие member) */
#define WB_FAILS 2              /* столько проходов подряд без признаков жизни — замена */
#define WB_RECOVERY_REFRESHES 2 /* сколько раз проверяем восстановленную точку вместо разведки */
#define WB_REKEY_AT 3           /* на какой замене подряд — новые ключи */
#define WB_REG_RETRY_S 120
#define WB_MQ_GRACE_S 15        /* туннелю MASQUE после новой точки — на рукопожатие и CONNECT */
#define WB_BAD_S 1800           /* снятая точка не возвращается полчаса: молчит она чаще всего не случайно */
#define WB_OPT_S 600            /* замер точек для смены на ходу, когда interval не задан (как у группы, v2.c) */
#define WB_LIVE_GEO_S 600

static volatile sig_atomic_t g_stop;
static void on_term(int sig) { (void)sig; g_stop = 1; }

/* Owner cancellation is local to background operations, not helper shutdown
 * (nor a cancellation of the incoming manual job). */
static _Thread_local const _Atomic int *owner_stop;
static const char *cancel_reason(void) {
    return g_stop ? "cancelled_by_apply" : owner_stop && *owner_stop ? WB_CANCEL_OWNER : NULL;
}

static void nap_until(int s, _Atomic int *wake) {
    for (int i = 0; i < s * 4 && !g_stop; i++) {
        if (wake && atomic_exchange(wake, 0)) break;
        struct timespec t = { 0, 250000000L };
        nanosleep(&t, NULL);
    }
}

void wb_wait_check(struct wb *w) { nap_until(WB_CHECK_S, &w->wake_check); }

static void nap(int s) { nap_until(s, NULL); }

static int mkdir_p(const char *d, mode_t m) {
    char b[512];
    snprintf(b, sizeof(b), "%s", d);
    for (char *p = b + 1; *p; p++)
        if (*p == '/') { *p = '\0'; mkdir(b, 0755); *p = '/'; }
    return mkdir(b, m) == 0 || errno == EEXIST ? 0 : -1;
}

/* sysupgrade восстанавливает файлы с их правами, но каталог может создать
 * заново как 0755. Проверяем и меняем один и тот же открытый каталог. */
static int warp_private_dir(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0 || fstat(fd, &st)) {
        LOG("не проверить каталог WARP %s: %s\n", path, strerror(errno));
        if (fd >= 0) close(fd);
        return -1;
    }
    int rc = -1;
    if (st.st_uid != geteuid()) {
        LOG("каталог WARP %s принадлежит uid %lu, ожидался %lu\n", path,
            (unsigned long)st.st_uid, (unsigned long)geteuid());
    } else if ((st.st_mode & 07777) == 0700) {
        rc = 0;
    } else if (fchmod(fd, 0700)) {
        LOG("не установить права 0700 на каталог WARP %s: %s\n", path, strerror(errno));
    } else {
        LOG("предупреждение: права каталога WARP %s исправлены с %04o на 0700\n",
            path, (unsigned)(st.st_mode & 07777));
        rc = 0;
    }
    close(fd);
    return rc;
}

static struct wb_pair mask_load(const struct wb *w) {
    char p[600];
    snprintf(p, sizeof(p), "%s/mask", w->st);
    FILE *f = fopen(p, "r");
    struct wb_pair pair = {0, 0};
    if (f) {
        int n = fscanf(f, "%d %d", &pair.mask, &pair.junk);
        fclose(f);
        if (n < 1 || !wb_pair_valid(pair)) pair = (struct wb_pair){0, 0};
    }
    return pair;
}

static int pair_index(struct wb_pair p) { return 1 + p.mask * WB_JUNKS + p.junk; }

static void mask_save(struct wb *w, struct wb_pair pair) {
    char p[600], tmp[600];
    snprintf(p, sizeof(p), "%s/mask", w->st);
    snprintf(tmp, sizeof(tmp), "%s/mask.XXXXXX", w->st);
    w->shape_hint = pair_index(pair);
    int fd = mkostemp(tmp, O_CLOEXEC);
    if (fd >= 0) {
        int bad = dprintf(fd, "%d %d\n", pair.mask, pair.junk) < 0;
        bad |= close(fd) != 0;
        if (!bad && !rename(tmp, p)) return;
        unlink(tmp);
    }
    LOG("не удалось сохранить маску и набор WARP\n");
}

/* Вызывается под live, в том числе когда соседний слот уже держит mutation. */
static void port_health(struct wb *w, struct member *m, int alive) {
    if (!m->awg) return;
    if (alive)
        m->had_traffic = 1;
    else if (m->had_traffic) {
        m->had_traffic = 0;
        w->ports_stale = 1;
        LOG("%s: ранее работавший туннель WARP замолчал — порты будут проверены заново\n", m->name);
    }
}

/* Только под mutation, перед запуском разведки. При ошибке unlink всё равно
 * не использовать старый файл; оставляем флаг для следующей попытки. */
static int reset_stale_ports(struct wb *w) {
    if (!atomic_exchange(&w->ports_stale, 0)) return 0;
    if (!wb_ports_reset(w->st)) {
        LOG("сброшен кэш warp-ports — полная разведка портов WARP\n");
        return 0;
    }
    LOG("не удалось удалить warp-ports: %s — разведка без кэша\n", strerror(errno));
    w->ports_stale = 1;
    return 1;
}

static const char *path_gate(struct member *m);
static int64_t mono_s(void);
static void opt_reset(const struct wb *w, struct member *m);
static const char *reg_error(const char *s) {
    static const char *const known[] = {
        "io_error", "rate_limited", "enrollment_failed", "register_outcome_unknown", "registration_failed",
        "busy", "job_deadline", "key_not_accepted", "verification_unavailable"};
    size_t n = strcspn(s, ":");
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (strlen(known[i]) == n && !strncmp(known[i], s, n))
            return known[i];
    return "registration_failed";
}
static int identity_free(const void *, const char *, const struct wb_reg *);
static int provision_member(struct member *m, int64_t deadline, const char *path, const char *rotate, struct wb *repair,
                            const char *ip, unsigned port, struct wb_pair pair, struct wb_reg *r, char *why, size_t wn);
/* Регистрация отложена не из-за ответа Cloudflare, а из-за пути: раньше молча, и журнал с статусом
 * ничего не объясняли. Пишем один раз на смену причины и не проверяем путь чаще раза в 30 с. */
static int reg_held(struct member *m, const char *code, const char *prev) {
    char text[sizeof m->reg_reason];
    if (*m->over)
        snprintf(text, sizeof text, "%s: путь через «%s» %s", code, m->over,
                 !strcmp(code, "underlay_unavailable") && (!m->sock_mark || !m->probe_safe) ? "ещё не готов"
                                                                                           : "не открывает Cloudflare (1.1.1.1)");
    else
        snprintf(text, sizeof text, "%s: нет связи с Cloudflare (1.1.1.1)", code);
    if (strcmp(text, prev)) LOG("%s: регистрация ждёт — %s\n", m->name, text + strlen(code) + 2);
    snprintf(m->reg_reason, sizeof m->reg_reason, "%s", text);
    m->reg_error = code;
    m->reg_retry = mono_s() + 30;
    return -1;
}
static int member_reg(struct member *m) {
    char why[256] = "";
    if (cancel_reason()) return -1;
    if (mono_s() < m->reg_retry) return -1;
    if ((m->sock_req || m->over[0]) && (!m->sock_mark || !m->probe_safe))
        return reg_held(m, "underlay_unavailable", m->reg_reason);
    struct wb_reg r;
    /* Bootstrap only. Never convert/enroll an existing active device in place. */
    int cached = !wb_reg_load(m->reg_path, &r);
    int convert = cached && (m->owner->mq ? !wb_reg_has_masque(&r) : !!r.mq_priv[0]);
    char prev[sizeof m->reg_reason];
    snprintf(prev, sizeof prev, "%s", m->reg_reason);
    m->reg_error = NULL;
    m->reg_reason[0] = 0;
    if (convert && m != &m->owner->scan) {
        wb_reg_wipe(&r);
        return -1;
    }
    if (!cached || convert) {
        struct stat st;
        if ((!cached && (!lstat(m->reg_path, &st) || errno != ENOENT)) || m->pin_since) {
            wb_reg_wipe(&r);
            return -1;
        }
        const char *gate = m->sock_req || m->over[0] ? path_gate(m) : NULL;
        if (gate) {
            wb_reg_wipe(&r);
            return reg_held(m, gate, prev);
        }
    }
    if (provision_member(m, 0, m->reg_path, NULL, NULL, m->ip, m->port, m->pair, &r, why, sizeof why)) {
        if (owner_stop && *owner_stop) {
            wb_reg_wipe(&r);
            return -1;
        }
        m->reg_error = reg_error(why);
        snprintf(m->reg_reason, sizeof m->reg_reason, "%s", why);
        LOG("%s: %s\n",m->name,why);
        m->reg_retry = mono_s() + WB_REG_RETRY_S;
        return -1;
    }
    wb_reg_wipe(&m->reg);
    m->reg = r;
    wb_reg_wipe(&r);
    m->have_reg = 1;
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
    /* CONNECT может завершиться до снятия recovery. Сохраняем состояние сессии,
     * а допуск к проверке и публикации контролирует сам монитор. */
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
        int enabled = m->geo.enabled && !m->recovery;
        pthread_mutex_unlock(&m->geo.mu);
        if (!enabled) {
            nap(1);
            continue;
        }
        struct wb_pt pt = {0};
        unsigned idx = if_nametoindex(m->device);
        int known = idx && !wb_trace_dev(m->device, &pt, NULL) && idx == if_nametoindex(m->device);
        int verdict = known ? wb_geo_verdict(&pt, w->cc, w->cc_n, w->xcc, w->xcc_n, 0) : -1;
        pthread_mutex_lock(&m->geo.mu);
        if (epoch == m->geo.epoch && !m->recovery) {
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
static void reset_live_geo(struct member *m) {
    m->observed_at = 0;
    m->geo_probe_at = 0;
    m->verdict = -1;
}

static void member_say(struct member *m, int v) {
    if (v == -1) {
        reset_live_geo(m);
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

static int ru_reserve(const struct member *m) {
    const struct wb *w = m->owner;
    return m->awg && wb_ru_reserve(w->cc, w->cc_n, w->xcc, w->xcc_n, !m->strict);
}
static int on_reserve(const struct member *m) {
    return !strcmp(m->country_reason ?: "", WB_COUNTRY_RESERVE);
}
static void set_reserve(struct member *m, int reserve) {
    if (reserve) {
        if (on_reserve(m)) return;
        LOG("%s: %s — %s\n", m->name, WB_COUNTRY_RESERVE, WB_COUNTRY_RESERVE_MSG);
        m->country_reason = WB_COUNTRY_RESERVE;
        m->geo_repick_at = mono_s() + m->owner->policy.delay;
    } else if (on_reserve(m)) {
        m->country_reason = NULL;
        m->geo_repick_at = 0;
    }
}

/* Поставить точку члену: файл и событие демону. */
static int member_set(struct wb *w, struct member *m, const struct wb_pt *p, int fresh, const struct wb_shape *shape) {
    char ep[40];
    snprintf(ep, sizeof(ep), "%s:%u", p->ip, p->port);
    struct wb_conf c = { .reg = &m->reg, .endpoint = ep, .shape = shape, .addr = 1, .keepalive = 25 };
    if (wb_conf_write(m->conf_path, &c) != 0) {
        LOG("%s: файл %s не записан: %s\n", m->name, m->conf_path, strerror(errno));
        return -1;
    }
    snprintf(m->ip, sizeof(m->ip), "%s", p->ip);
    m->port = p->port;
    opt_reset(w, m);
    m->country_reason = NULL;
    set_reserve(m, p->cls == WB_RU_FALLBACK);
    m->pair = shape ? shape->pair : (struct wb_pair){-1, -1};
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
static int same_key(const char *a, const char *b) {
    if (!*a || !*b)
        return 0;
    if (!strcmp(a, b))
        return 1;
    unsigned char x[32], y[32];
    int equal = wb_b64_decode(a, x, 32) == 32 && wb_b64_decode(b, y, 32) == 32 && !memcmp(x, y, 32);
    explicit_bzero(x, sizeof x);
    explicit_bzero(y, sizeof y);
    return equal;
}
/* Даже после потери .reg живой AWG продолжает использовать ключ из .conf.
 * При смене профиля wb_image_peer вставляет перед ключом блок J и длинную I1. */
static int conf_uses_key(int dir, const char *name, const char *key) {
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno != ENOENT;
    struct stat st;
    FILE *f = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size <= WB_IMAGE_MAX ? fdopen(fd, "r") : NULL;
    if (!f) { close(fd); return 1; }
    char buf[WB_I1_MAX + 32];
    int same = 0;
    while (fgets(buf, sizeof buf, f)) {
        if (strncmp(buf, "PrivateKey = ", sizeof "PrivateKey = " - 1)) continue;
        char *value = buf + sizeof "PrivateKey = " - 1;
        value[strcspn(value, " \t\r\n")] = 0;
        same = same_key(value, key);
        break;
    }
    same |= !!ferror(f);
    fclose(f);
    explicit_bzero(buf, sizeof buf);
    return same;
}
static int identity_free(const void *owner, const char *own_path, const struct wb_reg *r) {
    const struct wb *w = owner;
    DIR *d = opendir(w->etc);
    if (!d) return 0;
    int ok = 0;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) { ok = !errno; break; }
        size_t n = strlen(e->d_name);
        if (*r->priv && ((n > 5 && !strcmp(e->d_name + n - 5, ".conf")) ||
                         (n > 10 && !strcmp(e->d_name + n - 10, ".conf.next")))) {
            if (conf_uses_key(dirfd(d), e->d_name, r->priv)) break;
            continue;
        }
        int reg = n > 4 && !strcmp(e->d_name + n - 4, ".reg"), stage = n > 7 && !strcmp(e->d_name + n - 7, ".rotate"),
            partial = n > 8 && !strcmp(e->d_name + n - 8, ".pending");
        if (!reg && !stage && !partial)
            continue;
        char p[800];
        if (snprintf(p,sizeof p,"%s/%s",w->etc,e->d_name) >= (int)sizeof p) break;
        size_t z = strlen(own_path);
        if (!strncmp(p, own_path, z) && (!p[z] || !strcmp(p + z, ".pending")))
            continue;
        struct wb_reg live;
        wb_reg_load(p,&live); /* even incomplete profiles can contain an active key */
        int alias =
            (*r->id && !strcmp(live.id, r->id)) || same_key(live.priv, r->priv) || same_key(live.mq_priv, r->mq_priv);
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
    probe->pair = path->pair;
    snprintf(probe->over, sizeof probe->over, "%s", path->over);
    probe->probe_safe = path->probe_safe;
    probe->sock_req = path->sock_req;
    probe->sock_mark = path->sock_mark;
    struct wb_reg disk;
    char pending[640];
    snprintf(pending,sizeof pending,"%s.pending",probe->reg_path);
    wb_reg_load(pending,&disk);
    int safe = identity_free(w, probe->reg_path, &disk);
    wb_reg_wipe(&disk);
    int cached = !wb_reg_load(probe->reg_path, &disk);
    safe = safe && identity_free(w, probe->reg_path, &disk);
    struct stat st;
    int ready = cached && !strcmp(disk.verified, "1") && (w->mq ? wb_reg_has_masque(&disk) : !disk.mq_priv[0]) &&
                lstat(pending, &st) && errno == ENOENT;
    if (safe && ready) probe->reg=disk;
    wb_reg_wipe(&disk);
    probe->have_reg=safe && ready;
    if (!safe)
        return -1;
    if (!ready && (member_reg(probe) || !identity_free(w, probe->reg_path, &probe->reg))) {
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
    s->obfs = w->obfs;
    s->stop = &g_stop;
    s->owner_stop = owner_stop;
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
        if (need[i] && w->m[i].bad_ip[0] && mono_s() < w->m[i].bad_until)
            snprintf(bi[bin++], 16, "%.15s", w->m[i].bad_ip);
        if (need[i] || !w->m[i].ip[0]) continue;
        if (w->m[i].colo[0]) snprintf(bc[bcn++], 4, "%s", w->m[i].colo);
        snprintf(bi[bin++], 16, "%.15s", w->m[i].ip);
    }
    int rc = -1;
    if (!cancel_reason()) {
        struct wb_scan s;
        scan_setup(w, &s);
        struct wb_shape shape = {.pair = mask_load(w)};
        s.ignore_ports = reset_stale_ports(w);
        s.busy_colo = (const char (*)[4])bc;
        s.busy_colo_n = bcn;
        s.busy_ip = (const char (*)[16])bi;
        s.busy_ip_n = bin;
        s.want = nn + 1;
        s.allow_ru_fallback = !path->strict;
        for (size_t i = 0; i < w->n; i++) if (need[i]) { s.rot = (unsigned)i; break; }
        int scanned = wb_scan_profiles(&s, &shape);
        if (cancel_reason()) goto end;
        if (scanned != 0) {
            LOG("подбор: %s\n", s.why);
            for (size_t i = 0; i < w->n; i++)
                if (need[i]) w->m[i].country_reason = s.rufilt ? WB_COUNTRY_MISS : NULL;
            evline_emit("down", "why", EVLINE_STR, s.why, (const char *)NULL);
            goto end;
        }
        /* Разными колониями, пока их хватает; затем — разными адресами. */
        int *used = calloc(s.out_n, sizeof(*used));
        if (!used) goto end;
        for (int pass = 0; pass < 2; pass++)
            for (size_t i = 0; i < w->n; i++) {
                if (cancel_reason() || !need[i] || w->m[i].ip[0]) continue;
                for (size_t k = 0; k < s.out_n; k++) {
                    if (used[k]) continue;
                    int clash = 0;
                    for (size_t j = 0; j < w->n && !pass; j++)
                        if (j != i && w->m[j].ip[0] && !strcmp(w->m[j].colo, s.out[k].colo)) clash = 1;
                    if (clash) continue;
                    if (!member_set(w, &w->m[i], &s.out[k], 0, w->obfs ? &shape : NULL)) {
                        used[k] = 1;
                        rc = 0;
                    }
                    break;
                }
            }
        free(used);
        if (!rc && w->obfs) mask_save(w, shape.pair);
end:
        wb_scan_free(&s);
    }
    free(bc);
    free(bi);
    return rc;
}

static int live_geo_fresh(const struct member *m, time_t now) {
    return m->observed_at && now >= m->observed_at && now - m->observed_at < WB_LIVE_GEO_S;
}

static void observe_live_geo(struct member *m, const struct wb_pt *p) {
    const struct wb *w = m->owner;
    m->observed = *p;
    m->observed_at = time(NULL);
    m->verdict = p->warp ? wb_geo_verdict(p, w->cc, w->cc_n, w->xcc, w->xcc_n, 0) : -1;
    if (p->warp && *wb_colo_country(p))
        set_reserve(m, !strcmp(wb_colo_country(p), "RU") && (ru_reserve(m) || m->verdict == 0));
    if (m->verdict != 0 && !on_reserve(m)) m->geo_repick_at = 0;
    if (strcmp(m->colo, p->colo) || strcmp(m->seen, p->seen)) m->pt_saved = 0;
    strcpy(m->colo, p->colo);
    strcpy(m->seen, p->seen);
}

/* Для AWG нужны свежее рукопожатие и эхо хотя бы от одного адреса.
 * Сбой отправки отличаем от молчания при диагностике ключа. */
static int member_echo(struct member *m, int count, int step, int wait, int *sent) {
    const char *const dst[] = {"1.1.1.1", "8.8.8.8"};
    for (int i = 0; i < (m->awg ? 2 : 1) && !cancel_reason(); i++) {
        struct wb_ping pg;
        if (!wb_ping_dev(m->device, dst[i], count, step, wait, &pg)) {
            if (sent) *sent = 1;
            if (pg.got) return 1;
        }
    }
    return 0;
}

/* -1 — устройства ещё нет. У MASQUE при молчащем ICMP остаётся проверка HTTPS. */
static int member_alive(struct member *m) {
    int64_t hs = 0;
    uint64_t rx = 0, tx = 0;
    /* Устройство есть? У awg — спросом WireGuard (оно же «наше по виду»), у MASQUE — TUN модуля,
     * который держит сам поток туннеля (mq_alive зовёт сюда, только когда туннель поднят). */
    if (m->awg && awg_scan_stat(m->device, -1, &hs, &rx, &tx) != 0) return -1;
    int echo = member_echo(m, 3, 200, 1500, NULL);
    /* Эхо могло запустить первое рукопожатие или обновить старое. */
    if (m->awg && echo && (hs <= 0 || time(NULL) - hs > 300) &&
        awg_scan_stat(m->device, -1, &hs, &rx, &tx)) return -1;
    /* Старый handshake/RX — свидетельство после рестарта помощника, но
     * не повод сбрасывать кэш на каждом опросе. */
    if (m->awg) {
        if (hs > m->last_hs || rx > m->last_rx) m->had_traffic = 1;
        m->last_hs = hs;
        m->last_rx = rx;
    }
    m->had_device=1;
    if (m->awg && (!echo || hs <= 0 || time(NULL) - hs > 300)) {
        if (!cancel_reason()) {
            reset_live_geo(m);
            if (m->strict) geo_session(m, 0);
        }
        return 0;
    }

    if (m->strict) {
        pthread_mutex_lock(&m->geo.mu);
        if (m->awg) m->geo.enabled = 1;
        m->observed = m->geo.point;
        m->observed_at = m->geo.sampled;
        m->verdict = m->geo.verdict;
        pthread_mutex_unlock(&m->geo.mu);
        if (m->awg && m->verdict >= 0 && *wb_colo_country(&m->observed))
            set_reserve(m, m->verdict == 1 && ru_reserve(m) && !strcmp(wb_colo_country(&m->observed), "RU"));
        return echo || (m->observed_at && m->verdict >= 0);
    }
    if (echo && m->geo_probe_at && mono_s() < m->geo_probe_at) return 1;
    struct wb_pt p = {0};
    const struct wb *w = m->owner;
    unsigned idx = if_nametoindex(m->device);
    int64_t now = mono_s();
    if (idx && !cancel_reason() &&
        !wb_trace_live(m->device, &p, m->observed_at ? &m->observed : NULL, w->cc_n || w->xcc_n, owner_stop) &&
        !cancel_reason() && idx == if_nametoindex(m->device)) {
        if (p.colo[0]) {
            observe_live_geo(m, &p);
            /* Запас на очередной проход сторожа и сами пробы. */
            m->geo_probe_at = now + WB_LIVE_GEO_S - 2 * WB_CHECK_S;
        } else
            m->verdict = -1;
        return 1;
    }
    if (!cancel_reason()) m->verdict = -1;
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

static int mq_config(const struct wb_reg *reg, const struct member *m, struct wb_mq_cfg *c) {
    memset(c, 0, sizeof(*c));
    snprintf(c->dev, sizeof(c->dev), "%s", m->device);
    unsigned char b[128];
    if (wb_b64_decode(reg->mq_priv, b, sizeof(b)) != 32)
        return -1;
    memcpy(c->priv, b, 32);
    if (wb_b64_decode(reg->mq_peer, b, sizeof(b)) != WB_SPKI_P256)
        return -1;
    memcpy(c->spki, b, WB_SPKI_P256);
    memset(b, 0, sizeof(b));
    snprintf(c->v4, sizeof(c->v4), "%s", reg->v4);
    snprintf(c->v6, sizeof(c->v6), "%s", reg->v6);
    c->mark = m->sock_mark;
    return 0;
}

struct reg_probe {
    struct wb *repair;
    const struct member *m;
    const char *ip, *dir;
    unsigned port;
    int mq, obfs;
    struct wb_pair pair;
    unsigned boot_index;
    int boot_ns, old_ns;
    char boot_dev[16];
};

static void reg_boot_close(void *arg) {
    struct reg_probe *p = arg;
    wb_ns_leave(p->old_ns);
    awg_scan_down(p->boot_dev, p->boot_ns);
    close(p->boot_ns);
}
static int reg_boot_next(void *arg, const struct wb_reg *boot, int64_t end, struct wb_route *route) {
    struct reg_probe *p = arg;
    const struct member *m = p->m;
    if (cancel_reason()) return -1;
    p->boot_ns = wb_ns_new();
    if (p->boot_ns < 0) return -1;
    struct wb_scan sc = {.fwmark = m->sock_mark, .ns = p->boot_ns, .over = *m->over ? m->over : NULL,
                         .reg = boot, .dir = p->dir, .obfs = p->obfs, .deadline_ms = end,
                         .stop = &g_stop, .owner_stop = owner_stop};
    if (wb_scan_boot(&sc, p->boot_dev, &p->boot_index)) {
        close(p->boot_ns);
    } else if (wb_ns_enter(p->boot_ns, &p->old_ns)) {
        awg_scan_down(p->boot_dev, p->boot_ns);
        close(p->boot_ns);
    } else {
        *route = (struct wb_route){.dev = p->boot_dev};
        return 0;
    }
    return -1;
}

static int key_admitted(void *arg);

static int reg_verify(void *arg, const struct wb_reg *r, int64_t end) {
    const struct reg_probe *p = arg;
    const struct member *m = p->m;
    if (cancel_reason()) return -1;
    if (p->mq) {
        struct wb_mq_cfg c;
        if (mq_config(r, m, &c)) return 1;
        c.dev[0] = 0;
        int rc = 1;
        for (size_t i = 0; i < 4 && !cancel_reason(); i++) {
            const char *ep = i == 0 ? p->ip : i < 3 ? r->mq_ep4 : m->sock_req ? "" : r->mq_ep6;
            if (!ep || !*ep) continue;
            unsigned char bin[16];
            if (inet_pton(strchr(ep, ':') ? AF_INET6 : AF_INET, ep, bin) != 1) continue;
            c.port = i == 0 ? p->port : i == 2 ? 8443 : 443;
            if (!c.port || (i != 0 && p->ip && !strcmp(ep, p->ip) && c.port == p->port)) continue;
            snprintf(c.ep, sizeof c.ep, "%s", ep);
            struct timespec t;
            if (clock_gettime(CLOCK_BOOTTIME, &t)) { rc = -1; break; }
            int64_t left = end - ((int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000);
            if (left <= 0) break;
            char detail[160] = "";
            int rtt;
            if (!wb_mq_probe(&c, left < 3500 ? (int)left : 3500, &rtt, detail, sizeof detail)) { rc = 0; break; }
        }
        explicit_bzero(&c, sizeof c);
        return cancel_reason() ? -1 : rc;
    }
    int ns = wb_ns_new();
    if (ns < 0) return -1;
    struct wb_shape shape;
    struct wb_scan sc = {.fwmark = m ? m->sock_mark : 0, .ns = ns,
                         .over = m && *m->over ? m->over : NULL, .reg = r,
                         .dir = p->dir, .deadline_ms = end, .stop = &g_stop, .owner_stop = owner_stop};
    if (p->obfs) {
        shape.pair = wb_pair_valid(p->pair) ? p->pair : (struct wb_pair){0, 0};
        const char *name;
        if (!wb_mask(shape.pair.mask, shape.i1, sizeof shape.i1, &name)) { close(ns); return -1; }
        sc.shape = &shape;
    }
    int rc = wb_scan_reg_proof(&sc, p->ip, p->port);
    /* Молчат все точки — это ещё не «ключ не принят»: провайдер мог резать рукопожатие с этой маской.
     * Загрузочный туннель перебирает маски 0, 4 и 1, и на роутерах, где отвечала только одна из них,
     * каждый новый ключ (свой, через реле, santa-atmo) объявлялся отвергнутым, а бюджет регистраций
     * сгорал впустую. Проверка повторяется с другими масками, пока есть время. */
    static const int masks[] = {0, 4, 1};
    for (size_t i = 0; rc > 0 && p->obfs && i < sizeof masks / sizeof *masks && !cancel_reason(); i++) {
        if (masks[i] == (int)shape.pair.mask) continue;
        struct wb_shape alt = {0};
        const char *name;
        alt.pair = shape.pair;
        alt.pair.mask = masks[i];
        if (!wb_mask(masks[i], alt.i1, sizeof alt.i1, &name)) continue;
        sc.shape = &alt;
        int again = wb_scan_reg_proof(&sc, p->ip, p->port);
        if (again == 0) rc = 0;
    }
    close(ns);
    return rc;
}

static int provision_member(struct member *m, int64_t deadline, const char *path, const char *rotate, struct wb *repair,
                            const char *ip, unsigned port, struct wb_pair pair, struct wb_reg *r, char *why, size_t wn) {
    const struct wb *w = m->owner;
    const struct pkj *cfg = w->po ? w->po->output : NULL;
    const struct pkj *paths = pkj_get(cfg, "registration_paths");
    struct wb_reg_path *list = calloc(pkj_len(paths) + 2, sizeof *list);
    if (!list) { snprintf(why, wn, "io_error"); return -1; }
    long mark = 0;
    pkj_long(pkj_get(cfg, "registration_direct_mark"), &mark);
    struct wb_reg_path direct = {.name = "direct", .mark = (uint32_t)mark};
    size_t n = 1;
    list[0] = direct;
    for (size_t i = 0; i < pkj_len(paths); i++) {
        const struct pkj *row = pkj_at(paths, i);
        const char *name = pkj_str(pkj_get(row, "name"));
        long table, queue;
        if (!wb_reg_via_valid(name) || !strcmp(name, "direct") || pkj_long(pkj_get(row, "mark"), &mark) || mark <= 0 ||
            pkj_long(pkj_get(row, "table"), &table) || table < 0 || table > INT_MAX ||
            pkj_long(pkj_get(row, "queue"), &queue) || queue < 0 || queue > 65536 || ((table == 0) == (queue == 0))) continue;
        struct wb_reg_path p = {.mark = (uint32_t)mark, .table = (int)table, .queue = (int)queue};
        strcpy(p.name, name);
        if (!strcmp(name, m->over)) {
            memmove(&list[1], &list[0], n * sizeof *list);
            list[0] = p;
        } else list[n] = p;
        n++;
    }
    /* Compatibility with helper configs that predate the route list. */
    if (!paths && *m->over && m->probe_safe && m->sock_mark) {
        list[1] = direct;
        list[0] = (struct wb_reg_path){.mark = m->sock_mark};
        strcpy(list[0].name, m->over);
        n++;
    }
    struct reg_probe probe = {.repair = repair, .m = m, .ip = ip, .port = port, .dir = w->st, .obfs = w->obfs,
                              .mq = w->mq, .pair = pair};
    char boot_path[sizeof w->etc + sizeof "/bootstrap.reg"];
    snprintf(boot_path, sizeof boot_path, "%s/bootstrap.reg", w->etc);
    struct wb_reg_plan plan = {.paths = list, .n = n, .reregister = !!repair,
                               .boot_path = boot_path, .boot_next = reg_boot_next, .boot_close = reg_boot_close,
                               .on_admit = repair ? key_admitted : NULL,
                               .verify_cached = m == &w->scan || (!rotate && !m->ip[0]),
                               .verify = reg_verify, .arg = &probe, .owner_stop = owner_stop};
    struct wb_route rt = {.mark = m->sock_mark};
    int rc = wb_provision_until(deadline, plat()->etc_dir, path, rotate, w->mq, &rt, r, why, wn, identity_free, w, &plan);
    free(list);
    return rc;
}

static int mq_cfg(const struct wb *w, const struct member *m, struct wb_mq_cfg *c) {
    (void)w;
    return mq_config(&m->reg, m, c);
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
            if (m->bad_ip[0] && mono_s() < m->bad_until && !strcmp(m->bad_ip, ep) && m->bad_port == port) return 1;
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
    if (cancel_reason() || scan_profile(w, path)) return NULL;
    const struct member *key=&w->scan;
    size_t pn = sizeof(MQ_PORTS) / sizeof(MQ_PORTS[0]), tn = 0;
    struct mq_try *t = calloc(MQ_TRIES, sizeof(*t));
    if (!t) return NULL;
    for (size_t k = 0; k < pn + 1 && !cancel_reason(); k++) {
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
    if (cancel_reason()) {
        mq_tries_free(t);
        return -1;
    }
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
    for (size_t i = 0; okn && i < w->n && !cancel_reason(); i++) {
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
        opt_reset(w, m);
        struct wb_endpoint ep = {.port = m->port, .since = time(NULL)};
        strcpy(ep.ip, m->ip);
        int dir = open(w->etc, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (dir >= 0) {
            if (wb_point_set(dir, m->stem, 0, &ep))
                LOG("не сохранена точка %s\n", m->name);
            close(dir);
        }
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
        if (!m->strict) reset_live_geo(m);
        if ((long)time(NULL) - m->mq_set_ms < WB_MQ_GRACE_S) return -1;
        if (why[0] && m->ok) LOG("%s: туннель MASQUE не работает — %s\n", m->name, why);
        return 0;
    }
    struct wb_mq_stats before, after;
    wb_mq_stats(m->mq, &before);
    if (!m->strict && before.generation != m->mq_generation) reset_live_geo(m);
    int alive = member_alive(m);
    wb_mq_stats(m->mq, &after);
    m->mq_generation = after.generation;
    if (!after.connected_ms || before.generation != after.generation) {
        reset_live_geo(m);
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

/* ЗДОРОВЫЙ ТУННЕЛЬ ТОЧКУ НЕ ПЕРЕБИРАЕТ (владелец, 2026-12-09: «зачем он перебирает точки, если
 * всё работает?»). Раньше раз в interval (10 минут) каждый живой член заново мерил 25 точек входа
 * разом и почти всегда оставлял свою («unchanged» пять раз подряд): пакеты к Cloudflare и полэкрана
 * журнала каждые десять минут ради ничего. Теперь раз в interval — только дешёвая проба через сам
 * туннель (3 эха), а полный замер — если она хуже: потери или задержка выше лучшей замеченной на
 * этой точке больше чем на допуск; и раз в WB_OPT_FULL_S — на случай, если у Cloudflare появилась
 * заметно лучшая точка, а нынешняя не стала хуже. Мёртвого члена это не касается: его чинит
 * сторож (repair), как раньше. После полного замера лучшая задержка учится заново — точка могла
 * смениться. */
#define WB_OPT_FULL_S (6 * 3600)
static void opt_schedule(const struct wb *w, struct member *m, int64_t now) {
    int interval = opt_interval(w);
    m->opt_at = now + (interval < WB_OPT_FULL_S ? interval : WB_OPT_FULL_S);
    if (m->opt_full_at > now && m->opt_full_at < m->opt_at) m->opt_at = m->opt_full_at;
}
static void opt_reset(const struct wb *w, struct member *m) {
    int64_t now = mono_s();
    m->opt_full_at = now + WB_OPT_FULL_S;
    m->opt_base_rtt = -1;
    opt_schedule(w, m, now);
}
static int opt_needed(const struct wb *w, struct member *m) {
    int64_t now = mono_s();
    /* При отказе до замера повторим через interval, не откладывая ещё на шесть часов. */
    opt_schedule(w, m, now);
    int why = 0;
    struct wb_ping pg = {0};
    if (now >= m->opt_full_at) why = 1;
    else if (!wb_ping_dev(m->device, "1.1.1.1", 3, 100, 900, &pg) && pg.got) {
        if (m->opt_base_rtt < 0 || pg.rtt < m->opt_base_rtt) m->opt_base_rtt = pg.rtt;
        if (pg.loss >= 34) why = 2;
        else if (pg.rtt > m->opt_base_rtt + opt_tol(w)) why = 3;
    }
    if (!why) return 0;
    if (why == 1)
        LOG("%s: плановая проверка точек WARP (раз в %d ч)\n", m->name, WB_OPT_FULL_S / 3600);
    else
        LOG("%s: точка стала хуже (потери %d%%, %d мс при лучших %d мс) — ищу лучшую\n", m->name,
            pg.loss, pg.rtt, m->opt_base_rtt);
    return 1;
}

/* Лучше ли точка b текущей a (потери в процентах, задержка в мс) с допуском tol. */
static int opt_better(int a_loss, int a_rtt, int b_loss, int b_rtt, int tol) {
    if (b_loss > a_loss) return 0;
    return b_rtt + tol < a_rtt || (a_loss >= 30 && b_loss + 20 <= a_loss);
}

/* Состояние группы — файл состояния выхода (steer-api.md, 2.2): status ядра вкладывает его в
 * outputs.<группа>.plugin.state. Поля: mask — маска I1 (нет — обычный WireGuard), why — почему группа
 * не работает (нет — работает), members — по туннелю: out, ip, port, colo (колония Cloudflare), seen
 * (страна, которую видят сайты), ok (последний проход сторожа). Неизвестное — без поля. Файл и событие
 * state — только когда что-то изменилось. */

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

static int timed_repair(const struct wb *w) {
    return !w->repair_off && (!w->mq || w->scheduled);
}

static void fix_json(FILE *f, struct wb *w, size_t i) {
    struct member *m = w->m + i;
    pthread_mutex_lock(&w->counters);
    struct wf_state s = w->fix.slot[i];
    const char *why = w->fix_bad ? "io_error" : m->paused[0] ? m->paused : NULL;
    struct wb_clock c;
    struct wf_key k = w->fix.key[i];
    int key = !w->scheduled && !w->repair_off && !w->fix_bad && k.rejected;
    int waiting = timed_repair(w) && s.dead;
    const char *state = w->repair_off ? "off"
                        : w->fix_bad  ? "paused"
                        : s.running   ? "running"
                        : why         ? "paused"
                        : key || waiting ? "waiting"
                                      : "idle";
    fprintf(f, ",\"fix\":{\"state\":\"%s\",\"reason\":", state);
    nullable_str(f, why ?: (key && !s.running ? WB_KEY_REJECTED : NULL));
    fputs(",\"attempts\":", f);
    nullable_num(f, timed_repair(w) && !w->fix_bad, s.attempts);
    fputs(",\"dead_since\":", f);
    nullable_num(f, !w->fix_bad && s.dead, s.dead);
    fputs(",\"next_attempt_at\":", f);
    int known = !w->repair_off && !s.running && !w->fix_bad &&
                (key || waiting) && !wb_clock_read(&c);
    int64_t delay = known && waiting ? wf_wait(&s, &c) : 0;
    if (known && key && (!waiting || s.attempts >= 2) && wf_key_wait(&k, &c) > delay)
        delay = wf_key_wait(&k, &c);
    if (why) {
        known = known && m->retry_at > 0;
        if (known && m->retry_at - c.up > delay) delay = m->retry_at - c.up;
    }
    int64_t now = time(NULL);
    known = known && now >= 0 && delay <= INT64_MAX - now;
    nullable_num(f, known, known ? now + delay : 0);
    fputs(",\"last_result\":", f);
    nullable_str(f, w->fix_bad ? NULL : s.result);
    fputc('}', f);
    pthread_mutex_unlock(&w->counters);
}
/* Вызывается с live; fix хранится отдельно и может меняться даже во время подбора. */
static int write_live_json(FILE *f, struct wb *w, size_t i) {
    struct member *m = w->m + i;
    if (m->ip[0] && !m->country_withdrawn) { fputs(",\"ip\":", f); jsonw_str(f, m->ip); fprintf(f, ",\"port\":%u", m->port); }
    if (w->obfs && m->ip[0] && !m->country_withdrawn && wb_pair_valid(m->pair))
        fprintf(f, ",\"mask\":\"%s\",\"junk_profile\":\"%s\"", wb_mask_name(m->pair.mask), wb_junk_name(m->pair.junk));
    const char *via = m->have_reg && wb_reg_via_valid(m->reg.via) ? m->reg.via : NULL;
    const char *api = m->have_reg ? wb_reg_api_host(m->reg.api) : NULL;
    fputs(",\"registration\":{\"via\":", f); nullable_str(f, via);
    fputs(",\"api\":", f); nullable_str(f, api);
    fprintf(f, ",\"verified\":%s}", m->have_reg && !strcmp(m->reg.verified, "1") ? "true" : "false");
    if (m->pin_since)
        fprintf(f, ",\"pin_since\":%lld", m->pin_since);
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
    int fresh = observed && (m->strict ? now >= m->observed_at && now - m->observed_at < 180
                                      : live_geo_fresh(m, now));
    int ok = !m->recovery && !m->country_withdrawn && current && (m->strict ? fresh && m->verdict == 1 : m->ok);
    fprintf(f, ",\"member\":%zu,\"device\":", i + 1);
    jsonw_str(f, m->device);
    fprintf(f, ",\"ok\":%s,\"health\":", ok ? "true" : "false");
    jsonw_str(f, ok                                         ? "healthy"
                 : !m->last_probe                           ? "unknown"
                 : m->strict && (!fresh || m->verdict != 1) ? "ineligible"
                                                            : "down");
    fputs(",\"reason\":", f);
    pthread_mutex_lock(&w->counters);
    int rejected = !w->fix_bad && w->fix.key[i].rejected;
    pthread_mutex_unlock(&w->counters);
    const char *reason = m->country_reason;
    if (rejected) reason = WB_KEY_REJECTED;
    else if (!m->have_reg && *m->reg_reason) reason = m->reg_reason;
    else if (!reason && m->strict) reason = fresh && m->verdict == 0 ? "geo_rejected" : "geo_unknown";
    nullable_str(f, ok && (!reason || strcmp(reason, WB_COUNTRY_RESERVE)) ? NULL : reason);
    fputs(",\"geo\":{\"colo\":", f);
    nullable_str(f, observed ? m->observed.colo : NULL);
    fputs(",\"ip\":", f); nullable_str(f,observed ? m->observed.exit_ip : NULL);
    fputs(",\"colo_country\":", f);
    nullable_str(f, observed ? wb_colo_country(&m->observed) : NULL);
    fputs(",\"seen_country\":", f);
    nullable_str(f, observed ? m->observed.seen : NULL);
    fputs(",\"city\":", f);
    nullable_str(f, observed ? m->observed.city : NULL);
    fprintf(f, ",\"warp\":%s,\"observed_at\":",
            observed && m->observed.warp_known ? (m->observed.warp ? "true" : "false") : "null");
    nullable_num(f, observed, m->observed_at);
    const char *verdict = !w->cc_n && !w->xcc_n ? "not_enforced" :
                          !fresh || m->verdict < 0 ? "unknown" :
                          m->verdict ? "allowed" : "rejected";
    fprintf(f, ",\"verdict\":\"%s\"}", verdict);
    fputs(",\"generation\":", f);
    nullable_num(f, w->mq ? mq.generation != 0 : m->have_reg && m->ip[0], w->mq ? mq.generation : m->generation);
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
    fputc('}', f); /* metrics */
    return ok;
}
void wb_state_write(struct wb *w, const char *why) {
    char *buf = NULL;
    size_t bn = 0;
    FILE *f = open_memstream(&buf, &bn);
    if (!f) return;
    fprintf(f, "{\"pid\":%ld,\"run\":", (long)getpid()); nullable_str(f,getenv("STEER_OWNER_RUN"));
    int hint = w->shape_hint - 1;
    if (w->obfs && hint >= 0)
        fprintf(f, ",\"mask\":\"%s\",\"junk_profile\":\"%s\"", wb_mask_name(hint / WB_JUNKS), wb_junk_name(hint % WB_JUNKS));
    if (why && why[0]) { fputs(",\"why\":", f); jsonw_str(f, why); }
    fputs(",\"members\":[", f);
    for (size_t i = 0; i < w->n; i++) {
        struct member *m = &w->m[i];
        fprintf(f, "%s{\"out\":", i ? "," : "");
        jsonw_str(f, m->name);
        fix_json(f, w, i);
        if (!pthread_mutex_trylock(&m->live)) {
            char *fragment = NULL;
            size_t len = 0;
            FILE *live = open_memstream(&fragment, &len);
            if (live) {
                int ok = write_live_json(live, w, i);
                int bad = ferror(live);
                if (!fclose(live) && !bad) {
                    free(m->live_json);
                    m->live_json = fragment;
                    m->live_ok = ok;
                } else free(fragment);
            }
            pthread_mutex_unlock(&m->live);
            if (!m->live_json) { /* Ошибка записи — не свидетельство, что туннель поднимается. */
                fclose(f);
                free(buf);
                return;
            }
        }
        if (m->live_json) {
            fputs(m->live_json, f);
        } else {
            fprintf(f, ",\"member\":%zu,\"device\":", i + 1);
            jsonw_str(f, m->device);
            fputs(",\"ok\":false,\"health\":\"connecting\"", f);
        }
        fputc('}', f);
    }
    fputs("],\"fix_events\":[", f);
    pthread_mutex_lock(&w->counters);
    for (int k = 0; !w->fix_bad && k < w->fix.events && k < 5; k++) {
        struct wf_event *e = w->fix.log + k;
        fprintf(f, "%s{\"at\":%lld,\"member\":%d,\"code\":", k ? "," : "", (long long)e->at, e->slot);
        jsonw_str(f, e->code);
        fputs(",\"args\":{}}", f);
    }
    pthread_mutex_unlock(&w->counters);
    fputs("]}", f);
    int bad = ferror(f);
    if (fclose(f) || bad || !buf) {
        free(buf);
        return;
    }
    if ((!w->state_last || strcmp(w->state_last, buf)) && !pk_status_write(w->po, buf)) {
        free(w->state_last);
        w->state_last = buf;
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
    w->scheduled = mode && !strcmp(mode, "scheduled");
    long n;
    w->policy.delay = !pkj_long(pkj_path(po->keys, "repair.delay_s"), &n) ? n : 300;
    w->policy.max = !pkj_long(pkj_path(po->keys, "repair.max_attempts"), &n) ? n : 4;
    const struct pkj *rot = pkj_path(po->keys, "repair.rotate_from");
    w->policy.rotate = rot && rot->t == PKJ_NULL ? 0 : 3;

    w->tol_ms = (int)pk_key_long(po, "tolerance", -1);
    w->interval_s = (int)pk_key_long(po, "interval", 0);
    if (cc_load(po, "countries", &w->cc, &w->cc_n) != 0 || cc_load(po, "exclude_countries", &w->xcc, &w->xcc_n) != 0)
        return 2;
    const struct pkj *mem = pkj_get(po->output, "members");
    if (!mem || mem->t != PKJ_ARR || !mem->n || mem->n > 255) return 2;
    w->m = calloc(pkj_len(mem) ? pkj_len(mem) : 1, sizeof(*w->m));
    if (!w->m) return 2;
    const char *etc = po->etc ? po->etc : plat()->etc_dir;
    const char *state = po->plugin_state ? po->plugin_state : steer_state_dir();
    if ((size_t)snprintf(w->etc, sizeof w->etc, "%s/warp", etc) >= sizeof w->etc ||
        (size_t)snprintf(w->st, sizeof w->st, "%s/warp-%s", state, group) >= sizeof w->st) {
        LOG("слишком длинный путь к каталогу WARP для %s\n", group);
        return 2;
    }
    if (mkdir_p(w->etc, 0700) || mkdir_p(w->st, 0700)) {
        LOG("каталоги %s и %s не создать: %s\n", w->etc, w->st, strerror(errno));
        return 2;
    }
    if (warp_private_dir(w->etc)) return 2;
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
        snprintf(m->stem, sizeof m->stem, "%s-%zu", group, slot);
        if (m->awg) snprintf(m->conf_path, sizeof(m->conf_path), "%s/%s.conf", w->etc, m->stem);
        snprintf(m->reg_path, sizeof(m->reg_path), "%s/%s.reg", w->etc, m->stem);
    }
    snprintf(w->scan.name, sizeof w->scan.name, "%s", group);
    w->scan.owner=w; w->scan.sock_req=w->m[0].sock_req; w->scan.sock_mark=w->m[0].sock_mark;
    snprintf(w->scan.over,sizeof w->scan.over,"%s",w->m[0].over);
    w->scan.said = 2;
    snprintf(w->scan.reg_path, sizeof(w->scan.reg_path), "%s/%s-scan.reg", w->etc, group);
    return w->n ? 0 : 2;
}

static int64_t mono_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return ts.tv_sec;
}
static void diagnostic_point(void *arg, const struct wb_pt *p, int verdict) {
    struct wb_candidate v = {
        .port = p->port, .loss = p->loss, .rtt = p->rtt, .warp = p->warp_known ? p->warp : -1, .verdict = verdict,
        .seen_rank = p->seen_rank, .ru_fallback = p->cls == WB_RU_FALLBACK};
    snprintf(v.ip, sizeof v.ip, "%s", p->ip);
    snprintf(v.colo, sizeof v.colo, "%s", p->colo);
    snprintf(v.cc, sizeof v.cc, "%s", p->cc);
    snprintf(v.seen, sizeof v.seen, "%s", p->seen);
    snprintf(v.city, sizeof v.city, "%s", p->city);
    wb_candidates_add(arg, &v);
}
struct probe_output {
    struct wb_candidates points;
    struct wb_shape shape;
    char error[32];
};
/* Private exec child (not a manifest command). Only a supervisor-owned owner
 * may initiate a diagnostic. Live caches are compared for identity conflicts, never used for probes. */
static void mq_geo_point(struct wb *w, const struct wb_mq_cfg *probe, struct wb_candidate *p) {
    struct wb_mq_cfg c = *probe;
    strcpy(c.dev, "warp-probe");
    struct wb_mq *t = NULL;
    int ns;
    char why[96];
    if (!wb_mq_diagnostic(&c, &t, &ns, why, sizeof why)) {
        struct wb_mq_stats a = {0}, b;
        struct wb_pt pt = {0};
        int old;
        for (int i = 0; i < 50 && !a.connected_ms; i++) {
            usleep(100000);
            wb_mq_stats(t, &a);
        }
        if (a.connected_ms && !wb_ns_enter(ns, &old)) {
            int ok = !wb_trace_dev(c.dev, &pt, NULL);
            wb_ns_leave(old);
            wb_mq_stats(t, &b);
            if (ok && b.connected_ms && a.generation == b.generation && b.rx > a.rx && b.tx > a.tx) {
                int v = wb_geo_verdict(&pt, w->cc, w->cc_n, w->xcc, w->xcc_n, 0);
                p->verdict = v == 1 ? WB_ELIGIBLE : v == 0 ? WB_REJECTED : WB_UNKNOWN;
                strcpy(p->cc, pt.cc);
                strcpy(p->colo, pt.colo);
                strcpy(p->seen, pt.seen);
                strcpy(p->city, pt.city);
                p->warp = pt.warp_known ? pt.warp : -1;
                p->seen_rank = wb_seen_rank(&pt, w->xcc, w->xcc_n);
            }
        }
        wb_mq_stop(t);
        close(ns);
    }
    explicit_bzero(&c, sizeof c);
}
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
    if (!w.mq) w.obfs = awg_kernel_has_awg();
    if (w.obfs) wb_conf_pair(m->conf_path, &m->pair);
    LOG("%s: начинаю разведку точек WARP\n", m->name);
    struct probe_output out = {0};
    const char *error = NULL;
    if ((m->over[0] || m->sock_req) && (!m->sock_mark || !m->probe_safe))
        error = "underlay_unavailable";
    else if (m->over[0] || m->sock_req) {
        /* A cached probe identity says nothing about reachability of the
         * selected underlay. Do not start a batch or fall back to WAN. */
        error = path_gate(m);
    }
    int match_country = pk_opt_long(a, "match-country", 0, 0, 1);
    if (!error && scan_profile(&w, m))
        error = w.scan.reg_error ?: "no_scan_registration";
    else if (!error && w.mq) {
        size_t n = 0;
        struct mq_try *t = mq_probe_all(&w, m, &n);
        if (!t)
            error = "io_error";
        int filter = m->strict || match_country;
        for (size_t i = 0; t && i < n; i++) {
            struct wb_candidate p = {.port = t[i].c.port,
                                     .verdict = t[i].rc     ? WB_UNREACHABLE
                                                : filter    ? WB_UNKNOWN
                                                            : WB_ELIGIBLE,
                                     .loss = t[i].rc ? -1 : 0,
                                     .rtt = t[i].rc ? -1 : t[i].rtt,
                                     .warp = -1};
            snprintf(p.ip, sizeof p.ip, "%.47s", t[i].c.ep);
            if (!t[i].rc && filter)
                mq_geo_point(&w, &t[i].c, &p);
            if (p.verdict == WB_REJECTED) out.points.filtered++;
            wb_candidates_add(&out.points, &p);
        }
        out.points.country_miss = out.points.filtered != 0;
        mq_tries_free(t);
    } else if (!error && (w.ns = wb_ns_new()) < 0)
        error = "missing_dependency";
    else if (!error) {
        out.shape.pair = mask_load(&w);
        struct wb_pair current;
        if (!wb_conf_pair(m->conf_path, &current)) out.shape.pair = current;
        struct wb_scan sc;
        scan_setup(&w, &sc);
        sc.ignore_ports = pk_opt_long(a, "ignore-ports", 0, 0, 1);
        int64_t stop = pk_opt_long(a, "scan-until", 0, 0, LONG_MAX);
        if (stop && stop <= INT64_MAX / 1000) sc.deadline_ms = stop * 1000;
        sc.want = 8;
        sc.rot = (unsigned)(slot - 1);
        sc.diagnostic = diagnostic_point;
        sc.arg = &out.points;
        sc.allow_ru_fallback = !m->strict;
        sc.match_country = match_country;
        out.points.country_miss = wb_scan_profiles(&sc, &out.shape) != 0 && sc.rufilt;
        for (size_t i = 0; i < sc.out_n; i++)
            diagnostic_point(&out.points, &sc.out[i], WB_ELIGIBLE);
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
enum budget_use { BUDGET_SCAN, BUDGET_ROTATE, BUDGET_REPAIR };
static const char *check_budget(struct member *, enum budget_use, int64_t *);
static void run_scan(struct wb *w, const struct wb_work *work, char *error, int64_t deadline) {
    wb_work_phase(work, work->t.slot, "scan");
    char slot[8];
    snprintf(slot, sizeof slot, "%d", work->t.slot);
    struct member *m = &w->m[work->t.slot - 1];
    struct wb_binding b = {.slot = work->t.slot, .mark = m->sock_mark, .transport = w->mq, .generation = m->generation};
    if (w->mq) {
        struct wb_mq_stats ms;
        wb_mq_stats(m->mq, &ms);
        b.session_generation = ms.generation;
    }
    strcpy(b.out, work->t.out);
    strcpy(b.rev, work->t.rev);
    strcpy(b.over, m->over);
    struct probe_output result = {0};
    const char *err = "io_error";
    struct wb_candidates *points = NULL;
    int sv[2];
    if (cancel_reason()) goto done;
    w->candidates.n = 0; /* Even an unsuccessful replacement scan revokes old tokens. */
    if (!w->snapshot || lseek(fileno(w->snapshot), 0, SEEK_SET) < 0 ||
        socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv))
        goto done;
    extern char **environ;
    size_t ne=0, used=0;
    while(environ[ne]) ne++;
    char **env=calloc(ne+1,sizeof *env);
    if (!env) { close(sv[0]); close(sv[1]); goto done; }
    for(size_t i=0;i<ne;i++) if(strncmp(environ[i],"STEER_EVENT_FD=",15) && strncmp(environ[i],"STEER_SUPD=",11) && strncmp(environ[i],"STEER_OWNER_RUN=",16)) env[used++]=environ[i];
    int64_t stop = mono_s() + 300;
    if (stop > deadline) stop = deadline;
    int ignore_ports = !w->mq && reset_stale_ports(w);
    char scan_until[32];
    snprintf(scan_until, sizeof scan_until, "%lld", (long long)(stop - 2));
    if ((work->t.flags & WB_MATCH_COUNTRY) && on_reserve(m) && m->verdict == 1)
        LOG("%s: работает российский резерв — ищу зарубежную точку WARP\n", m->name);
    else if (work->t.flags & WB_MATCH_COUNTRY)
        LOG("%s: колония %s не проходит фильтр стран — ищу подходящую точку WARP\n", m->name, m->observed.colo);
    else if (work->dir >= 0)
        LOG("%s: разведка точек WARP по запросу пользователя\n", m->name);
    else if (!(work->t.flags & WB_IMPROVE))
        LOG("%s: подбираю точку WARP для восстановления туннеля\n", m->name);
    pid_t owner = getpid(), pid = fork();
    if (!pid) {
        int conf = fileno(w->snapshot);
        /* A service can start with stdin closed. Then tmpfile() uses fd 0
         * itself, and dup2(0, 0) alone leaves it close-on-exec. */
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner || dup2(conf, 0) < 0 || dup2(sv[1], 1) < 0 ||
            fcntl(0, F_SETFD, 0) < 0 || fcntl(1, F_SETFD, 0) < 0)
            _exit(126);
        close(3);
        char *const argv[] = {"warpbox", "warp-diagnostic", "--slot", slot, "--conf", "-",
                              "--scan-until", scan_until, "--ignore-ports", ignore_ports ? "1" : "0",
                              "--match-country", work->t.flags & WB_MATCH_COUNTRY ? "1" : "0", NULL};
        execve("/proc/self/exe", argv, env);
        _exit(127);
    }
    free(env);
    close(sv[1]);
    if (pid > 0) {
        struct pollfd p = {sv[0], POLLIN, 0};
        int ok = 0;
        while (!cancel_reason() && mono_s() < stop) {
            int rc = poll(&p, 1, 100);
            if (rc < 0 && errno == EINTR)
                continue;
            if (rc == 0)
                continue;
            ok = rc > 0 && recv(sv[0], &result, sizeof result, MSG_DONTWAIT | MSG_TRUNC) == sizeof result;
            break;
        }
        const char *cancel = cancel_reason();
        if (!ok || cancel) {
            kill(pid, SIGKILL);
            err = cancel ?: (mono_s() >= stop ? "job_deadline" : "interrupted");
            ok = 0;
        }
        int status;
        pid_t waited;
        do {
            waited = waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited == pid && WIFEXITED(status) && WEXITSTATUS(status))
            LOG("%s: процесс разведки завершился с кодом %d\n", m->name, WEXITSTATUS(status));
        if (waited == pid && WIFSIGNALED(status) && (ok || WTERMSIG(status) != SIGKILL))
            LOG("%s: процесс разведки завершён сигналом %d\n", m->name, WTERMSIG(status));
        if (ok && waited == pid && WIFEXITED(status) && !WEXITSTATUS(status)) {
            memcpy(b.profile, result.points.bind.profile, sizeof b.profile);
            if (result.error[0])
                err = result.error;
            else if (!wb_candidates_finish(&result.points, &b, mono_s(), time(NULL))) {
                /* Диагностика по запросу не меняет расписание владельца. */
                if (error) opt_reset(w, m);
                w->candidates = result.points;
                w->candidate_shape = result.shape;
                points = &w->candidates;
                err = points->n && points->pt[0].verdict == WB_ELIGIBLE ? NULL :
                      points->country_miss ? WB_COUNTRY_MISS : "no_candidate";
            }
        }
    }
    close(sv[0]);
done:
    if (cancel_reason()) err = cancel_reason();
    if (err)
        LOG("%s: разведка WARP завершилась: %s\n", m->name, err);
    if (error)
        snprintf(error, 32, "%s", err ? err : "");
    else {
        m->owner_active = 1;
        pthread_mutex_lock(&m->live);
        if (!m->ok && !m->country_withdrawn)
            m->country_reason = err && !strcmp(err, WB_COUNTRY_MISS) ? WB_COUNTRY_MISS : NULL;
        wb_member_done(w, m, 1);
        m->owner_active = 0;
        int64_t wait = 0;
        if (err && !strcmp(err, "rate_limited"))
            check_budget(m, BUDGET_SCAN, &wait);
        wb_finish_report(work, err ? "failed" : "succeeded", err, points, wait);
    }
}

/* One phase lease at a time: never sleep, probe a peer or await CONNECT with it held. */
static const char *phase(struct og_request *q, unsigned op, int *lease) {
    q->op = op;
    int rc;
    int64_t end = mono_s() + 3;
    do {
        /* Release bypasses the daemon's apply queue and must run on cancellation. */
        const char *cancel = cancel_reason();
        if (op != OG_RELEASE && cancel) return cancel;
        rc = wb_gate(3, q, lease);
        /* RELEASE привязан к заданию и поколению, повтор не снимет чужую блокировку. */
        if (rc != OG_BUSY && !(op == OG_RELEASE && (rc == OG_IO || rc == OG_LOST)))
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
    int64_t previous_hs;
    unsigned idx;
    struct wb_pt geo;
};
static const char *activate(struct wb *w, struct member *m, struct og_request *q, int staged,
                            const struct wb_mq_cfg *cfg, struct proof *p) {
    int lease;
    memset(p, 0, sizeof *p);
    if (m->awg && if_nametoindex(m->device)) {
        uint64_t rx, tx;
        if (awg_scan_stat(m->device, -1, &p->previous_hs, &rx, &tx))
            p->previous_hs = 0;
        /* Netlink exports whole seconds. A reconnect in the same second must
         * not borrow a handshake from the old session. Compare on the same
         * clock used for the bound; time() can lag CLOCK_REALTIME slightly. */
        for (int i = 0; i < 110 && !cancel_reason() && time(NULL) == p->previous_hs; i++)
            usleep(10000);
    }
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
/* A handshake/CONNECT is evidence about the key even when traffic or geo checks fail.
 * -1: device or counters unavailable, not evidence of a rejected key. */
static int session_proof(struct member *m, struct proof *p, int *traffic) {
    if (!p->idx || if_nametoindex(m->device) != p->idx)
        return -1;
    if (m->awg) {
        int64_t hs;
        uint64_t rx, tx;
        if (awg_scan_stat(m->device, -1, &hs, &rx, &tx)) return -1;
        *traffic = rx && tx;
        return hs != p->previous_hs && hs >= p->start;
    }
    struct wb_mq_stats s;
    wb_mq_stats(m->mq, &s);
    *traffic = 1;
    return s.connected_ms && s.connected_ticket == p->ticket && (!p->gen || s.generation == p->gen);
}
static int current_proof(struct member *m, struct proof *p) {
    int traffic;
    return session_proof(m, p, &traffic) > 0 && traffic;
}
enum verify_country { VERIFY_DEFAULT, VERIFY_RESERVE, VERIFY_MATCH, VERIFY_REPAIR };
static const char *verify(struct wb *w, struct member *m, struct proof *p, int64_t limit,
                          enum verify_country country, int *silent) {
    /* На подъём AWG даём минуту. Геопроверка после позднего эха
     * не должна отнимать время, оставленное для отката. */
    int repair = m->awg && country != VERIFY_DEFAULT;
    int64_t end = mono_s() + (repair ? 60 : 30);
    if (end > limit) {
        end = limit;
        silent = NULL; /* a shortened job deadline is not a full handshake test */
    }
    int saw_session = 0, sent = 0;
    while (!cancel_reason() && mono_s() < end) {
        struct wb_mq_stats a = {0}, b = {0};
        if (!m->awg) {
            wb_mq_stats(m->mq, &a);
            if (!a.connected_ms || a.connected_ticket != p->ticket) {
                usleep(150000);
                continue;
            }
            p->gen = a.generation;
            saw_session = 1;
        }
        int traffic = member_echo(m, 2, 100, 600, &sent);
        if (cancel_reason()) return cancel_reason();
        if (silent) {
            int counters;
            int session = session_proof(m, p, &counters);
            /* Даже если часы ушли назад и свежесть не доказать, полученное
             * эхо исключает диагноз «ключ молчит». */
            saw_session |= session > 0 || traffic;
            if (session < 0) return "verify_timeout";
            if (!session) { usleep(100000); continue; }
        }
        if ((m->awg && !traffic) || ((m->awg || country == VERIFY_MATCH) && !current_proof(m, p))) {
            usleep(100000);
            continue;
        }
        int64_t finish = end;
        if (m->strict || country || !traffic) {
            if (repair && mono_s() <= end) finish = limit;
            if (mono_s() + 20 > finish)
                return "verify_timeout";
            memset(&p->geo, 0, sizeof p->geo);
            int trace = !wb_trace_dev(m->device, &p->geo, owner_stop) && p->geo.warp_known && p->geo.warp;
            if (cancel_reason()) return cancel_reason();
            if (!trace && (m->strict || country))
                return "geo_unknown";
            int verdict = wb_geo_verdict(&p->geo, w->cc, w->cc_n, w->xcc, w->xcc_n, 0);
            const char *cc = wb_colo_country(&p->geo);
            int reserve = !strcmp(cc, "RU") && ru_reserve(m);
            if (country == VERIFY_MATCH && (!*cc || reserve)) return *cc ? "geo_rejected" : "geo_unknown";
            if ((m->strict || country) && verdict != 1 &&
                !((country == VERIFY_RESERVE || country == VERIFY_REPAIR) && reserve))
                return verdict ? "geo_unknown" : "geo_rejected";
            traffic |= trace;
        }
        if (!m->awg) {
            wb_mq_stats(m->mq, &b);
            traffic = traffic && a.rx < b.rx && a.tx < b.tx;
        }
        if (traffic && mono_s() <= finish && current_proof(m, p))
            return NULL;
        usleep(100000);
    }
    int counters;
    if (silent && !cancel_reason() && !saw_session && (!m->awg || sent) &&
        session_proof(m, p, &counters) == 0)
        *silent = 1;
    return cancel_reason() ?: "verify_timeout";
}
static int cache_dir(struct wb *w) { return open(w->etc, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC); }
static struct wb_endpoint endpoint(struct member *m) {
    struct wb_endpoint p = {.port = m->port, .since = time(NULL)};
    strcpy(p.ip, m->ip);
    return p;
}
static const char *path_gate(struct member *m) {
    if ((m->over[0] || m->sock_req) && (!m->probe_safe || !m->sock_mark))
        return "underlay_unavailable";
    struct wb_route rt = {.mark = m->sock_mark};
    struct wb_req q = {
        .host = "one.one.one.one", .addr = "1.1.1.1", .method = "GET", .path = "/cdn-cgi/trace", .timeout_ms = 2500};
    struct wb_resp resp;
    char why[120];
    if (!wb_https(&q, &rt, &resp, why, sizeof why)) {
        int ok = resp.status == 200 && resp.body &&
                 (strstr(resp.body, "\nwarp=off\n") || strstr(resp.body, "\nwarp=on\n") ||
                  strstr(resp.body, "\nwarp=plus\n"));
        wb_resp_free(&resp);
        if (ok)
            return NULL;
    }
    return m->over[0] || m->sock_req ? "underlay_unavailable" : "wan_unavailable";
}
static const struct wb_candidate *find_token(struct wb *w, struct member *m, const struct wb_work *work) {
    struct wb_binding b = {.slot = work->t.slot, .mark = m->sock_mark, .generation = m->generation, .transport = w->mq};
    if (w->mq) {
        struct wb_mq_stats ms;
        wb_mq_stats(m->mq, &ms);
        b.session_generation = ms.generation;
    }
    strcpy(b.rev, work->t.rev);
    strcpy(b.out, work->t.out);
    strcpy(b.over, m->over);
    struct wb_reg r;
    int ok = !wb_reg_load(w->scan.reg_path, &r) && !sc_hash(SC_SHA256, &r, sizeof r, b.profile);
    wb_reg_wipe(&r);
    const struct wb_candidate *c = ok ? wb_candidate_find(&w->candidates, &b, mono_s(), work->t.candidate) : NULL;
    return c && c->ru_fallback && (m->ok || !ru_reserve(m)) ? NULL : c;
}
static const struct wb_candidate *replacement(struct wb *w, struct member *m, int flags, int retry_current) {
    const struct wb_candidate *best = NULL, *cur = NULL;
    int rank = 6;
    for (int k = 0; k < w->candidates.n; k++) {
        const struct wb_candidate *c = &w->candidates.pt[k];
        if (c->verdict != WB_ELIGIBLE || (c->ru_fallback && (m->ok || !ru_reserve(m))))
            continue;
        if (flags & WB_MATCH_COUNTRY) {
            struct wb_pt p = {.warp = c->warp > 0};
            strcpy(p.colo, c->colo);
            strcpy(p.cc, c->cc);
            const char *cc = wb_colo_country(&p);
            if (!*cc || (!strcmp(cc, "RU") && ru_reserve(m))) continue;
            if (wb_geo_verdict(&p, w->cc, w->cc_n, w->xcc, w->xcc_n, 0) != 1) continue;
        }
        if (!strcmp(c->ip, m->ip) && c->port == m->port) {
            cur = c;
            continue;
        }
        if (mono_s() < m->bad_until && !strcmp(m->bad_ip, c->ip) && m->bad_port == c->port)
            continue;
        int busy = 0, same_colo = 0;
        for (size_t j = 0; j < w->n; j++) {
            struct member *other = w->m + j;
            if (other == m)
                continue; /* Only endpoint ownership mutates under group mutation. */
            if (*c->colo && !same_colo && !pthread_mutex_trylock(&other->live)) {
                same_colo = !strcmp(c->colo, other->colo);
                pthread_mutex_unlock(&other->live);
            }
            if (!strcmp(c->ip, other->ip) && c->port == other->port) {
                busy = 2;
                break;
            }
            if (!strcmp(c->ip, other->ip))
                busy = 1;
        }
        busy += 3 * same_colo; /* Prefer a distinct known colo; a shared one remains eligible. */
        if (busy < rank) {
            rank = busy;
            best = c;
        }
    }
    if ((flags & WB_IMPROVE) && m->ok && (!m->country_reason || strcmp(m->country_reason, WB_COUNTRY_RESERVE))) {
        if (!best)
            return NULL;
        if (cur) {
            if (!opt_better(cur->loss, cur->rtt, best->loss, best->rtt, opt_tol(w)))
                return NULL;
        } else {
            struct wb_ping pg;
            if (wb_ping_dev(m->device, "1.1.1.1", 3, 100, 900, &pg) || !pg.got ||
                !opt_better(pg.loss, pg.rtt, best->loss, best->rtt, opt_tol(w)))
                return NULL;
        }
    }
    /* Разведка видит только текущую точку. Перед заменой ключа ещё
     * раз поднимем её с ключом члена. Ручному repick нужна другая пара. */
    if (!best && cur && !m->ok && m->awg && retry_current) return cur;
    if (!best && cur && !m->ok && m->awg && w->candidate_shape.i1[0] && wb_pair_valid(w->candidate_shape.pair) &&
        (!wb_pair_valid(m->pair) || pair_index(m->pair) != pair_index(w->candidate_shape.pair)))
        return cur; /* тот же адрес с новым, проверенным сочетанием — не старая конфигурация */
    return best;
}
static int current_info(struct member *m, struct wb_work *work, int *in_use) {
    struct og_request q = {.magic = OG_MAGIC, .op = OG_INFO};
    memset(q.rev, '0', 32);
    strcpy(q.job, work->t.id);
    strcpy(q.member, m->name);
    struct og_ack a;
    int lease;
    if (wb_gate_info(3, &q, &lease, &a) != OG_OK)
        return -1;
    close(lease);
    if (!og_hex(a.rev))
        return -1;
    strcpy(work->t.rev, a.rev);
    *in_use = a.in_use;
    return 0;
}
/* Keep the recovery image on disk, but withdraw a confirmed dead AWG
 * endpoint under the owner lease. A later successful repick can refresh it. */
static void withdraw_country_dead(struct member *m, struct og_request *q) {
    if (!m->awg || m->ok || !m->transport_down || m->country_withdrawn || m->pin_since) return;
    int lease;
    const char *err = phase(q, OG_HOLD, &lease);
    if (err) {
        if (!strcmp(err, "interrupted") && !phase(q, OG_RELEASE, &lease)) close(lease);
        return;
    }
    geo_session(m, 0);
    awg_scan_down(m->device, -1);
    if (!if_nametoindex(m->device)) m->country_withdrawn = 1;
    close(lease);
    if (!phase(q, OG_RELEASE, &lease)) close(lease);
}
struct key_switch {
    const struct wb_candidate *point; /* from this member's scan, under mutation */
    const struct wb_shape *shape;
    int reregister;
};
static void change_one(struct wb *w, struct member *m, const struct wb_work *work, struct wb_row *r, int64_t deadline,
                       struct key_switch *key) {
    wb_work_phase(work, r->slot, "prepare");
    r->state = "failed";
    r->preserved = 1;
    if ((r->error = cancel_reason())) return;
    int64_t prepare = mono_s() + 300;
    if (prepare > deadline)
        prepare = deadline;
    int act = work->t.act;
    int recovering = m->recovery;
    int reregister = key && key->reregister;
    int repair = key && m->awg && !m->ok;
    /* В scheduled решение о ротации принимает только сама политика. */
    int detect_key = key && m->awg && !reregister && !w->scheduled && act == WB_REPICK && !m->ok;
    struct og_request q = {.magic = OG_MAGIC, .generation = m->generation};
    strcpy(q.rev, work->t.rev);
    strcpy(q.member, m->name);
    strcpy(q.job, work->t.id);
    int lease, dir = -1;
    if (recovering && (!m->recovery_ready || (!m->awg && !reregister) ||
                       (act != WB_REPICK && act != WB_APPLY && act != WB_ROTATE))) {
        r->error = "interrupted";
        r->preserved = -1;
        return;
    }
    if (act == WB_UNPIN) {
        if ((r->error = phase(&q, OG_CHECK, &lease)))
            return;
        if (!m->pin_since) {
            r->state = "unchanged";
            close(lease);
            return;
        }
        dir = cache_dir(w);
        if (dir >= 0 && !wb_point_set(dir, m->stem, 1, NULL)) {
            m->pin_since = 0;
            r->state = "changed";
        } else
            r->error = "io_error";
        if (dir >= 0)
            close(dir);
        close(lease);
        return;
    }
    const struct wb_candidate *cand = reregister ? key->point : act == WB_APPLY ? find_token(w, m, work) : NULL;
    if (act == WB_APPLY && !cand) {
        r->error = "stale_candidate";
        return;
    }
    if (!m->have_reg && act == WB_ROTATE && !reregister) {
        /* Туннель ещё ни разу не зарегистрирован: сменить нечего, но «Новые ключи» значат «получи ключ
         * сейчас». Фоновая регистрация ждала паузу WB_REG_RETRY_S — снимаем её, цикл начнёт сразу. */
        m->reg_retry = 0;
        r->state = "registration_started";
        LOG("%s: регистрация запущена вручную\n", m->name);
        return;
    }
    if (!m->have_reg || !m->ip[0] || !m->port || !wb_reg_matches_disk(m->reg_path, &m->reg)) {
        r->error = "no_active_config";
        return;
    }
    if ((m->over[0] || m->sock_req) && (!m->sock_mark || !m->probe_safe)) {
        r->error = "underlay_unavailable";
        return;
    }
    struct wb_mq_cfg cfg = {0};
    if (w->mq) {
        struct wb_endpoint disk;
        int fd = cache_dir(w);
        int present =
            fd >= 0 && !wb_point_get(fd, m->stem, 0, &disk) && !strcmp(disk.ip, m->ip) && disk.port == m->port;
        if (fd >= 0)
            close(fd);
        if (!present || mq_cfg(w, m, &cfg)) {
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
    struct wb_mq_cfg next = cfg;
    struct wb_slot *store = NULL;
    struct wb_reg rotated = {0};
    struct wb_endpoint pt = endpoint(m);
    long long pin = m->pin_since;
    char rotate_path[640] = {0};
    int own_rotation = 0;
    const struct wb_shape *shape = NULL;
    if (act != WB_RESTART) {
        if (act == WB_REPICK && pin && !(work->t.flags & WB_ALLOW_UNPIN)) {
            r->error = "pinned";
            goto out;
        }
        if ((r->error = phase(&q, OG_CHECK, &lease)))
            goto out;
        close(lease);
        if (act == WB_ROTATE && !reregister && (r->error = path_gate(m)))
            goto out;
        if (!reregister && (act == WB_REPICK ||
                            (act == WB_ROTATE && !m->ok && (!pin || (work->t.flags & WB_ALLOW_UNPIN))))) {
            struct wb_work probe = *work;
            probe.t.slot = r->slot;
            run_scan(w, &probe, r->detail, prepare);
            if (!strcmp(r->detail, WB_COUNTRY_MISS)) {
                if (!m->ok) {
                    m->country_reason = WB_COUNTRY_MISS;
                    withdraw_country_dead(m, &q);
                    if (m->country_withdrawn) r->preserved = 0;
                }
                r->error = WB_COUNTRY_MISS;
                goto out;
            }
            if (*r->detail && strcmp(r->detail, "no_candidate")) {
                if (act != WB_ROTATE || (key && m->awg && !w->scheduled) || !strcmp(r->detail, "rate_limited") ||
                    !strcmp(r->detail, "register_outcome_unknown") || !strcmp(r->detail, "cancelled_by_apply") ||
                    !strcmp(r->detail, WB_CANCEL_OWNER) ||
                    !strcmp(r->detail, "job_deadline")) {
                    r->error = r->detail;
                    goto out;
                }
            } else
                cand = replacement(w, m, work->t.flags, detect_key && m->transport_down);
            if (!cand && (act != WB_ROTATE || (key && m->awg && !w->scheduled))) {
                if (m->ok && (work->t.flags & WB_IMPROVE))
                    r->state = "unchanged";
                else
                    r->error = "no_candidate";
                goto out;
            }
        }
        if (cand) {
            const struct wb_shape *sc = reregister ? key->shape : &w->candidate_shape;
            if (m->awg && sc && sc->i1[0] && wb_pair_valid(sc->pair))
                shape = sc;
            strcpy(pt.ip, cand->ip);
            pt.port = cand->port;
            pin = act == WB_APPLY && (work->t.flags & WB_PIN_REQUEST) ? pt.since : 0;
        }
        dir = cache_dir(w);
        store = calloc(1, sizeof *store);
        if (!store || dir < 0 ||
            (recovering ? wb_slot_rebase(store, dir, m->stem, work->t.id, work->t.rev)
                        : wb_slot_start(store, dir, m->stem, work->t.id, work->t.rev))) {
            r->error = "io_error";
            goto out;
        }
        if (act == WB_ROTATE) {
            if (mono_s() >= prepare || mono_s() + 30 >= deadline) {
                r->error = "job_deadline";
                goto out;
            }
            if ((r->error = phase(&q, OG_CHECK, &lease)))
                goto out;
            close(lease);
            snprintf(rotate_path, sizeof rotate_path, "%s/%s.rotate", w->etc, m->stem);
            wb_work_phase(work, r->slot, "register");
            if (provision_member(m, prepare, rotate_path, m->name, reregister ? w : NULL, pt.ip, pt.port,
                                 shape ? shape->pair : m->pair,
                                 &rotated, r->detail, sizeof r->detail)) {
                r->error = cancel_reason() ?: reg_error(r->detail);
                r->message = r->detail;
                if (!strcmp(reg_error(r->detail), "rate_limited"))
                    check_budget(m, reregister ? BUDGET_REPAIR : BUDGET_ROTATE, &r->retry);
                goto out;
            }
            own_rotation = 1;
            size_t len = 0;
            const char *image = wb_slot_import_rotation(store) ? NULL : wb_slot_get(&store->r.next, WB_REGFILE, &len);
            if (!wb_reg_matches_image(image, len, &rotated) || (w->mq && mq_config(&rotated, m, &next))) {
                r->error = "io_error";
                goto out;
            }
            if (w->mq && strcmp(pt.ip, rotated.mq_ep4) && strcmp(pt.ip, rotated.mq_ep6) &&
                (!pin || (work->t.flags & WB_ALLOW_UNPIN))) {
                const char *ep = *rotated.mq_ep4 ? rotated.mq_ep4 : rotated.mq_ep6;
                unsigned char addr[16];
                if (strlen(ep) >= sizeof pt.ip || inet_pton(strchr(ep, ':') ? AF_INET6 : AF_INET, ep, addr) != 1 ||
                    ((m->sock_req || m->over[0]) && strchr(ep, ':'))) {
                    r->error = "underlay_unavailable";
                    goto out;
                }
                strcpy(pt.ip, ep);
                pin = 0;
            }
        }
        struct wb_endpoint fixed = pt;
        fixed.since = pin;
        if ((m->awg && wb_image_peer(&store->r.next, &pt, act == WB_ROTATE ? &rotated : NULL, shape)) ||
            wb_point_image(&store->r.next, 0, &pt) || wb_point_image(&store->r.next, 1, pin ? &fixed : NULL)) {
            r->error = "io_error";
            goto out;
        }
        strcpy(next.ep, pt.ip);
        next.port = pt.port;
        next.session = cfg.session;
        next.session_arg = cfg.session_arg;
    }
    if (mono_s() >= prepare || mono_s() + 30 >= deadline) {
        r->error = "job_deadline";
        goto out;
    }
    struct proof p;
    wb_work_phase(work, r->slot, "switch");
    if ((r->error = phase(&q, OG_HOLD, &lease))) {
        if (!strcmp(r->error, "interrupted") && !phase(&q, OG_RELEASE, &lease))
            close(lease);
        goto out;
    }
    int silent = 0, rollback_silent = 0;
    /* За время разведки или регистрации активный комплект мог смениться. */
    if (!wb_reg_matches_disk(m->reg_path, &m->reg)) {
        r->error = "no_active_config";
        close(lease);
        goto release;
    }
    if (store && (wb_slot_stage(store) || wb_slot_decide(store, WB_SWITCHING))) {
        r->error = "io_error";
        m->recovery = wb_slot_read(store, dir, m->stem) != 1;
        m->recovery_ready = 0;
        m->recovery_refreshes = 0;
        if (m->recovery)
            r->preserved = -1;
        close(lease);
        goto release;
    }
    close(lease);
    geo_session(m, 0);
    reset_live_geo(m);
    m->generation++;
    m->ok = 0;
    m->said = 2;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt)
            wb_work_phase(work, r->slot, "rollback");
        const char *e = activate(w, m, &q, store && !attempt, attempt ? &cfg : &next, &p);
        if (!e) {
            if (!attempt)
                wb_work_phase(work, r->slot, "verify");
            enum verify_country country = attempt ? VERIFY_DEFAULT :
                work->t.flags & WB_MATCH_COUNTRY ? VERIFY_MATCH :
                cand && cand->ru_fallback ? VERIFY_RESERVE : repair ? VERIFY_REPAIR : VERIFY_DEFAULT;
            /* Оба замера должны дойти до конца. Ошибка применения или
             * чтения счётчиков при откате ничего не говорит о ключе. */
            int *probe = attempt ? (silent ? &rollback_silent : NULL)
                                 : cand && detect_key && (!w->obfs || shape) ? &silent : NULL;
            e = verify(w, m, &p, deadline, country, probe);
        }
        if (!e) {
            e = phase(&q, OG_COMMIT, &lease);
            if (!e) {
                if (!current_proof(m, &p))
                    e = "verify_timeout";
                else if (store) {
                    if ((!attempt && wb_slot_decide(store, WB_COMMITTED)) || wb_slot_publish(store) ||
                        wb_slot_retire(store)) {
                        r->error = "io_error";
                        m->recovery = 1;
                        m->recovery_ready = 0;
                        m->recovery_refreshes = 0;
                        close(lease);
                        break; /* decision on disk wins, never blindly revert */
                    }
                    if (!attempt) {
                        if (strcmp(m->ip, pt.ip) || m->port != pt.port) {
                            strcpy(m->bad_ip, m->ip);
                            m->bad_port = m->port;
                            m->bad_until = mono_s() + WB_BAD_S;
                        }
                        strcpy(m->ip, pt.ip);
                        m->port = pt.port;
                        opt_reset(w, m);
                        m->pin_since = pin;
                        m->colo[0] = m->seen[0] = 0;
                        m->geo_repick_at = 0;
                        m->country_reason = NULL;
                        set_reserve(m, ru_reserve(m) && !strcmp(wb_colo_country(&p.geo), "RU"));
                        m->pt_saved = 0;
                        if (act == WB_ROTATE)
                            m->reg = rotated;
                        if (shape) {
                            m->pair = shape->pair;
                            mask_save(w, m->pair);
                        }
                    }
                    m->recovery = m->recovery_ready = m->recovery_refreshes = m->owner_rollback = 0;
                    m->recovery_retry = 0;
                }
                close(lease);
            }
        }
        if (!e) {
            r->state = attempt ? "rolled_back" : "changed";
            strcpy(r->new_ip, m->ip);
            r->new_port = m->port;
            if (store && !attempt)
                r->preserved = 0;
            m->country_withdrawn = m->transport_down = 0;
            if (m->country_reason && !strcmp(m->country_reason, WB_COUNTRY_MISS)) m->country_reason = NULL;
            m->ok = 1;
            break;
        }
        const char *cancel = cancel_reason();
        r->error = cancel ?: (attempt ? "rollback_failed" : e);
        if (cancel || !strcmp(e, "cancelled_by_apply") || !strcmp(e, "interrupted") || mono_s() >= deadline)
            break;
    }
    if (!m->ok) {
        r->preserved = r->error && !strcmp(r->error, "rollback_failed") ? 0 : -1;
        if (store) {
            m->recovery = 1;
            if (!recovering) {
                m->recovery_ready = 0;
                m->recovery_refreshes = 0;
            }
        }
    }
release:
    if (m->recovery && owner_stop && *owner_stop)
        m->owner_rollback = 1;
    if (m->recovery) {
        m->ok = 0;
        geo_session(m, 0);
    }
    if (phase(&q, OG_RELEASE, &lease)) {
        r->state = "failed";
        r->error = "interrupted";
        r->preserved = -1;
        m->ok = 0;
    } else {
        close(lease);
        if (silent && rollback_silent && r->error && !strcmp(r->error, "rollback_failed")) {
            key->point = cand;
            key->shape = shape;
            m->transport_down = 1;
            /* WB_SWITCHING still selects the unchanged old image on disk. A
             * key repair may rebase it; no need to refresh it two more times. */
            m->recovery_ready = 1;
        }
    }
    port_health(w, m, m->ok);
    m->said = 2; /* OG_HOLD withdrew even an unchanged healthy member. */
    /* The independent strict monitor must re-admit the current generation. */
    if (m->strict) {
        if (m->awg)
            geo_session(m, m->ok);
    } else
        member_say(m, m->ok);
out:
    if (dir >= 0)
        close(dir);
    if (store) {
        explicit_bzero(store, sizeof *store);
        free(store);
    }
    if (own_rotation && wb_reg_matches_disk(rotate_path, &rotated))
        unlink(rotate_path);
    wb_reg_wipe(&rotated);
    explicit_bzero(&next, sizeof next);
    explicit_bzero(&cfg, sizeof cfg);
}
static int fix_save(struct wb *);
/* Called by the current owner only. A durable decision selects one whole
 * image. A failed verification keeps the intent and slot out of service. */
static int saved_point(struct wb *w, struct member *m, int dir) {
    struct wb_endpoint a = {0}, pin = {0};
    int pa = wb_point_get(dir, m->stem, 0, &a), pp = wb_point_get(dir, m->stem, 1, &pin);
    if (pa < 0 || pp < 0)
        return -1;
    if (!w->mq) {
        char ep[96];
        if (!wb_conf_endpoint(m->conf_path, ep, sizeof ep)) {
            char *c = strrchr(ep, ':');
            if (!c)
                return -1;
            *c++ = 0;
            char *end;
            long port = strtol(c, &end, 10);
            if (*end || port < 1 || port > 65535)
                return -1;
            char *ip = ep;
            if (*ip == '[') {
                ip++;
                char *z = strchr(ip, ']');
                if (!z || z[1])
                    return -1;
                *z = 0;
            }
            unsigned char bytes[16];
            if (inet_pton(strchr(ip, ':') ? AF_INET6 : AF_INET, ip, bytes) != 1 || strlen(ip) >= sizeof a.ip)
                return -1;
            strcpy(a.ip, ip);
            a.port = port;
            pa = 0;
        } else if (!pa)
            return -1;
    }
    if (!pp && (pa || strcmp(pin.ip, a.ip) || pin.port != a.port))
        return -1;
    if (!pa) {
        strcpy(m->ip, a.ip);
        m->port = a.port;
        pt_load(w, m);
    }
    if (m->awg) wb_conf_pair(m->conf_path, &m->pair);
    m->pin_since = pp ? 0 : pin.since;
    return 0;
}
static int start_saved_mq(struct wb *w, struct member *m) {
    struct wb_mq_cfg c;
    if (mq_cfg(w, m, &c))
        return -1;
    strcpy(c.ep, m->ip);
    c.port = m->port;
    if (m->strict) {
        c.session = geo_session;
        c.session_arg = m;
    }
    char why[120];
    int rc = wb_mq_start(&c, &m->mq, why, sizeof why);
    explicit_bzero(&c, sizeof c);
    if (!rc)
        m->mq_set_ms = time(NULL);
    return rc;
}
static void recovery_run(struct wb *w, struct member *m, int replay_only) {
    m->transport_down = 0;
    int dir = cache_dir(w);
    if (dir < 0)
        return;
    struct wb_slot *s = calloc(1, sizeof *s);
    struct wb_work work = {0};
    struct wb_mq_cfg c = {0};
    int lease, used;
    if (!s || wb_slot_read(s, dir, m->stem) != 0)
        goto out;
    strcpy(work.t.id, s->r.id);
    if (current_info(m, &work, &used))
        goto out;
    struct og_request q = {.magic = OG_MAGIC, .generation = m->generation};
    strcpy(q.rev, work.t.rev);
    strcpy(q.job, work.t.id);
    strcpy(q.member, m->name);
    const char *hold = phase(&q, OG_HOLD, &lease);
    if (hold) {
        if (!strcmp(hold, "interrupted") && !phase(&q, OG_RELEASE, &lease))
            close(lease);
        goto out;
    }
    /* Уже восстановленный образ не переписываем во флеш при каждом
     * повторе рукопожатия. После смены решения ready всегда сбрасывается. */
    int bad = (!m->recovery_ready && wb_slot_publish(s)) || saved_point(w, m, dir) || !m->ip[0] ||
              (m->recovery_ready ? !wb_reg_matches_disk(m->reg_path, &m->reg) : wb_reg_load(m->reg_path, &m->reg));
    m->recovery_ready = !bad;
    close(lease);
    m->have_reg = !bad;
    if (!bad && w->mq) {
        bad = mq_cfg(w, m, &c);
        strcpy(c.ep, m->ip);
        c.port = m->port;
        if (m->strict) {
            c.session = geo_session;
            c.session_arg = m;
        }
    }
    struct proof p;
    geo_session(m, 0);
    reset_live_geo(m);
    m->generation++;
    if (!bad) {
        if (m->awg)
            m->recovery_refreshes++;
        if (!activate(w, m, &q, 0, &c, &p)) {
            const char *error = replay_only ? NULL : verify(w, m, &p, mono_s() + 31, VERIFY_DEFAULT, &m->transport_down);
            if (!error && !phase(&q, OG_COMMIT, &lease)) {
                if ((replay_only || current_proof(m, &p)) && !wb_slot_retire(s))
                    m->recovery = 0;
                close(lease);
            }
        }
        m->last_probe = time(NULL);
    }
    int released = !phase(&q, OG_RELEASE, &lease);
    if (released) close(lease);
    else m->transport_down = 0;
    /* После retire на диске нет задания для повторного восстановления.
     * При потере подтверждения живость установит следующая проверка. */
    if (!m->recovery) {
        m->recovery_ready = m->recovery_refreshes = m->owner_rollback = 0;
        opt_reset(w, m);
    } else if (owner_stop && *owner_stop) m->owner_rollback = 1;
    m->ok = !m->recovery && released && !replay_only;
    port_health(w, m, m->ok);
    if (m->ok) {
        m->fails = m->replaced = 0;
        m->key_point.port = 0;
        m->key_probe_at = 0;
        pthread_mutex_lock(&w->counters);
        m->paused[0] = 0;
        m->retry_at = 0;
        if (!w->fix_bad && wf_key_clear(w->fix.key + (m - w->m))) fix_save(w);
        pthread_mutex_unlock(&w->counters);
    }
    if (m->awg && m->recovery_ready && timed_repair(w)) {
        struct wb_clock c;
        pthread_mutex_lock(&w->counters);
        if (!w->fix_bad && !wb_clock_read(&c) &&
            wf_observe(w->fix.slot + (m - w->m), &w->policy, &c, m->last_probe, 0, &m->streak))
            fix_save(w);
        pthread_mutex_unlock(&w->counters);
    }
    m->said = 2;
    member_say(m, m->ok);
    if (m->strict && (m->awg || m->recovery))
        geo_session(m, m->ok);
out:
    explicit_bzero(&c, sizeof c);
    if (s) {
        explicit_bzero(s, sizeof *s);
        free(s);
    }
    close(dir);
}
static void recovery_one(struct wb *w, struct member *m) { recovery_run(w, m, 0); }
/* All callers hold counters while updating the durable snapshot. A storage
 * failure disables future automatic attempts; it is not permission to retry. */
static int fix_save(struct wb *w) {
    if (w->fix_bad)
        return -1;
    int dir = cache_dir(w);
    int bad = dir < 0 || wf_save(dir, w->po->tun.name, &w->fix);
    if (dir >= 0)
        close(dir);
    if (bad)
        w->fix_bad = 1;
    return bad ? -1 : 0;
}
static void record_result(struct wb *w, struct member *m, const struct wb_row *r, int manual) {
    if (!w->po)
        return; /* fixture without durable status */
    pthread_mutex_lock(&w->counters);
    if (!w->fix_bad) {
        int slot = (int)(m - w->m) + 1;
        struct wf_state *s = w->fix.slot + slot - 1;
        s->running = 0;
        snprintf(s->result, sizeof s->result, "%s", r->error ? r->error : r->state);
        if (m->ok) {
            wf_key_clear(w->fix.key + slot - 1);
            m->paused[0] = 0;
            m->retry_at = m->key_probe_at = 0;
            m->fails = m->replaced = 0;
            m->key_point.port = 0;
        }
        if (!r->error && (!strcmp(r->state, "changed") || !strcmp(r->state, "reregistered")) && m->ok &&
            (!manual || r->new_port)) {
            struct wb_clock c;
            if (!wb_clock_read(&c))
                wf_reset(s, &w->policy, &c, time(NULL), 0);
        }
        if (strcmp(s->result, WB_CANCEL_OWNER)) /* admission records this even for a scan without a repair row */
            wf_event(&w->fix, slot, time(NULL), s->result);
        fix_save(w);
    }
    pthread_mutex_unlock(&w->counters);
    (void)manual;
}
static const char *check_budget(struct member *m, enum budget_use use, int64_t *wait) {
    struct wb_reg_policy p;
    struct wb_clock c;
    struct wb_budget b;
    const char *etc = plat()->etc_dir;
    if (wb_read_policy(etc, &p) || wb_clock_read(&c))
        return "io_error";
    const char *e = wb_budget_lock(&b, etc, &c);
    if (e)
        return e;
    /* Продолжение .pending проходит общий барьер 429, но новый POST
     * не требуется. Повторный допуск в wb_provision_until обязателен. */
    char path[640];
    if (use == BUDGET_SCAN)
        snprintf(path, sizeof path, "%s.pending", m->owner->scan.reg_path);
    else
        snprintf(path, sizeof path, "%s/%s.rotate.pending", m->owner->etc, m->stem);
    struct stat st;
    int create = lstat(path, &st) != 0;
    if (create && errno != ENOENT)
        e = "io_error";
    else if (!create && (wb_reg_pending_abandoned(path) || wb_reg_pending_stuck(path)))
        create = 1; /* ответ на прошлый POST потерян: wb_provision_until начнёт заново */
    else if (!create) {
        struct wb_reg pending;
        if (wb_reg_load(path, &pending) || !strcmp(pending.step, "enrolling"))
            e = "register_outcome_unknown";
        wb_reg_wipe(&pending);
    }
    if (!e)
        e = wb_budget_peek(&b, create, create && use == BUDGET_ROTATE ? m->name : NULL, p.interval, p.daily, wait);
    wb_budget_end(&b);
    return e;
}
/* Между предварительной проверкой и регистрацией квитанцию может
 * забрать сосед. Записываем попытку только после фактического допуска. */
static int key_admitted(void *arg) {
    const struct reg_probe *p = arg;
    struct wb *w = p->repair;
    size_t i = p->m - w->m;
    struct wb_clock c;
    int bad = 1;
    pthread_mutex_lock(&w->counters);
    if (!w->fix_bad && !wb_clock_read(&c) && !wf_key_wait(w->fix.key + i, &c) &&
        wf_start(w->fix.slot + i, &w->policy, &c) && wf_key_start(w->fix.key + i, &c)) {
        wf_event(&w->fix, i + 1, time(NULL), "rotate_started");
        bad = fix_save(w);
    }
    pthread_mutex_unlock(&w->counters);
    if (!bad) LOG("%s: нет рукопожатия WARP — перерегистрирую\n", p->m->name);
    return bad;
}
static int64_t budget_retry(int64_t wait) {
    struct wb_clock c;
    return wait > 0 && !wb_clock_read(&c) && wait <= INT64_MAX - c.up ? c.up + wait : 0;
}
/* Нужен ли внеочередной проход сторожа после освобождения члена? */
static int auto_one(struct wb *w, size_t i, int optimize) {
    struct member *m = w->m + i;
    if (cancel_reason() || mono_s() < m->owner_retry)
        return 0;
    int slot = i + 1;
    pthread_mutex_lock(&w->counters);
    int rejected = !w->fix_bad && !w->scheduled && !w->repair_off && !m->ok && w->fix.key[i].rejected;
    pthread_mutex_unlock(&w->counters);
    struct wb_clock c;
    int timed = timed_repair(w) && !m->ok;
    if ((timed || m->recovery) && wb_clock_read(&c)) return 0;
    /* Пока есть intent, сторож пропускает слот. Проверяем старый комплект
     * даже в суточной паузе, не расходуя попыток и квитанций на регистрацию. */
    int recovering = m->recovery && m->recovery_ready &&
                     (rejected || (m->awg && m->recovery_refreshes >= WB_RECOVERY_REFRESHES));
    if (m->recovery && (!recovering || (rejected && c.up >= m->key_probe_at))) {
        uint64_t generation = m->generation;
        m->key_probe_at = c.up + WF_KEY_INTERVAL;
        recovery_one(w, m);
        if (!recovering || !m->recovery || !m->recovery_ready || cancel_reason())
            return generation != m->generation;
    }
    if (recovering && (w->repair_off || mono_s() < m->recovery_retry))
        return 0;
    if (!m->have_reg || !m->ip[0])
        return 0;
    int check_point = 0;
    int reserve = m->awg && on_reserve(m);
    int geo_rejected = m->ok && (reserve || (!m->strict && m->verdict == 0 && live_geo_fresh(m, time(NULL))));
    int action = 0;
    pthread_mutex_lock(&w->counters);
    struct wf_state *s = w->fix.slot + i;
    if (!w->fix_bad && !m->pin_since && !s->running) {
        if (timed && s->dead && !wf_wait(s, &c)) {
            int number = s->attempts < w->policy.max ? s->attempts + 1 : s->attempts;
            action = w->policy.rotate && number >= w->policy.rotate ? WB_ROTATE : WB_REPICK;
            /* При суточном запрете не делаем HTTPS-пробу WAN и запрос
             * владельцу каждые пять секунд. Сторож продолжает проверять слот. */
            if (action == WB_ROTATE && ((rejected && wf_key_wait(w->fix.key + i, &c)) ||
                                        (c.up < m->retry_at && !strcmp(m->paused, "rate_limited"))))
                action = 0;
        } else if (!m->ok && !timed && !w->repair_off && m->fails >= WB_FAILS)
            action = m->replaced + 1 >= WB_REKEY_AT ? WB_ROTATE : WB_REPICK;
        else if (geo_rejected) {
            if (!w->repair_off && mono_s() >= m->geo_repick_at) {
                action = WB_REPICK;
                m->geo_repick_at = mono_s() + (reserve ? w->policy.delay : WB_LIVE_GEO_S);
            }
        } else if (m->ok && optimize)
            check_point = 1;
    }
    if (m->pin_since)
        strcpy(m->paused, "pinned");
    else if ((!rejected && !s->dead) || !strcmp(m->paused, "pinned"))
        m->paused[0] = 0;
    pthread_mutex_unlock(&w->counters);
    /* Под live и mutation. Пока ждём эхо, счётчики доступны для статуса остальных членов. */
    if (check_point && opt_needed(w, m)) action = WB_REPICK;
    if (!action)
        return 0;
    if (recovering && !rejected && action == WB_REPICK) {
        m->recovery_retry = mono_s() + WB_CHECK_S;
        LOG("%s: сохранённая точка %s:%u не ожила после %u перенастроек — подбираю другую\n",
            m->name, m->ip, m->port, m->recovery_refreshes);
    }
    struct wb_work job = {.dir = -1, .active = -1, .t = {
        .act = action, .n = w->n, .slot = slot,
        .flags = geo_rejected ? WB_MATCH_COUNTRY : m->ok ? WB_IMPROVE : 0}};
    if (wb_random_id(job.t.id))
        return 0;
    strcpy(job.t.out, w->po->tun.name);
    int used = 0;
    const char *e = current_info(m, &job, &used) ? "not_applied" : w->scheduled && timed && !used ? "not_in_use" : NULL;
    if (cancel_reason()) return 0;
    struct key_switch key = {0};
    if (action == WB_ROTATE && rejected && m->transport_down) {
        key.reregister = 1;
        if (m->key_point.port) {
            key.point = &m->key_point;
            key.shape = &m->key_shape;
        }
    }
    int64_t wait = 0;
    if (!e)
        e = path_gate(m);

    int cached = 0;
    if (!e && action != WB_ROTATE) {
        struct wb_reg probe;
        cached = !wb_reg_load(w->scan.reg_path, &probe) && !strcmp(probe.verified, "1") && (w->mq ? wb_reg_has_masque(&probe) : !probe.mq_priv[0]);
        wb_reg_wipe(&probe);
    }
    if (!e && !cached)
        e = check_budget(m, key.reregister ? BUDGET_REPAIR : action == WB_ROTATE ? BUDGET_ROTATE : BUDGET_SCAN, &wait);
    struct og_request q = {.magic = OG_MAGIC, .generation = m->generation};
    strcpy(q.rev, job.t.rev);
    strcpy(q.member, m->name);
    strcpy(q.job, job.t.id);
    int lease = -1;
    if (!e)
        e = phase(&q, OG_CHECK, &lease);
    pthread_mutex_lock(&w->counters);
    snprintf(m->paused, sizeof m->paused, "%s", e ? e : "");
    m->retry_at = budget_retry(wait);
    if (!e && timed && !key.reregister) {
        if (wb_clock_read(&c) || !wf_start(s, &w->policy, &c))
            e = "busy";
        else {
            wf_event(&w->fix, slot, time(NULL), action == WB_ROTATE ? "rotate_started" : "repick_started");
            if (fix_save(w))
                e = "io_error";
        }
    }
    if (!e && !timed && !m->ok)
        m->fails = 0;
    pthread_mutex_unlock(&w->counters);
    if (lease >= 0)
        close(lease);
    if (e)
        return 0;
    struct wb_row row = {.slot = slot};
    uint64_t generation = m->generation;
    change_one(w, m, &job, &row, mono_s() + 420, &key);
    if (key.reregister) {
        pthread_mutex_lock(&w->counters);
        int started = s->running;
        if (!started && row.error) snprintf(m->paused, sizeof m->paused, "%s", row.error);
        pthread_mutex_unlock(&w->counters);
        if (!started) return 0;
        if (!row.error) row.state = "reregistered";
    } else if (key.point && !cancel_reason()) {
        /* Подтверждённое молчание не сокращает серию из двух смен точки. */
        m->key_point = *key.point;
        m->key_shape = key.shape ? *key.shape : (struct wb_shape){0};
        m->key_probe_at = c.up + WF_KEY_INTERVAL;
        pthread_mutex_lock(&w->counters);
        w->fix.key[i].rejected = 1;
        pthread_mutex_unlock(&w->counters);
        row.error = WB_KEY_REJECTED;
    }
    if (!timed && !m->ok && m->generation != generation && !cancel_reason())
        m->replaced = action == WB_ROTATE ? 0 : m->replaced + 1;
    if (recovering && m->recovery && timed)
        m->recovery_retry = 0; /* интервал уже записан в .wfix */
    if (row.retry > 0) {
        pthread_mutex_lock(&w->counters);
        strcpy(m->paused, "rate_limited");
        m->retry_at = budget_retry(row.retry);
        pthread_mutex_unlock(&w->counters);
    }
    record_result(w, m, &row, 0);
    return 1;
}
static int background_enter(struct wb *w) {
    if (w->owner_pending || pthread_mutex_trylock(&w->mutation)) return 0;
    w->background_cancel = 0;
    if (w->owner_pending) {
        pthread_mutex_unlock(&w->mutation);
        return 0;
    }
    owner_stop = &w->background_cancel;
    return 1;
}
static void background_leave(struct wb *w) {
    w->background_slot = 0;
    owner_stop = NULL;
    pthread_mutex_unlock(&w->mutation);
}
static void *automatic(void *arg) {
    struct wb *w = arg;
    while (!g_stop) {
        if (background_enter(w)) {
            for (size_t i = 0; i < w->n && !cancel_reason(); i++) {
                struct member *m = w->m + i;
                if (pthread_mutex_trylock(&m->live)) continue;
                w->background_slot = (int)i + 1;
                int refresh = auto_one(w, i, w->optimization && mono_s() >= m->opt_at);
                w->background_slot = 0;
                wb_member_done(w, m, refresh);
            }
            background_leave(w);
        }
        nap(5);
    }
    return NULL;
}

static void owner_member_enter(struct wb *w, struct member *m) {
    m->owner_active = 1;
    pthread_mutex_lock(&m->live);
    /* Restore the interrupted switch's durable image without waiting for a
     * peer or admitting it. A scan must bind tokens to the restored slot. */
    if (m->recovery && m->owner_rollback)
        recovery_run(w, m, 1);
}
static void owner_member_leave(struct wb *w, struct member *m) {
    wb_member_done(w, m, 1);
    m->owner_active = 0;
}

static void run_mutation(struct wb *w, const struct wb_work *work) {
    struct wb_row *rows = calloc(w->n, sizeof *rows);
    if (!rows) {
        wb_finish_report(work, "failed", "io_error", NULL, 0);
        return;
    }
    int n = 0;
    const char *barrier = NULL;
    int64_t delay = 0;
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
                r->retry = delay;
                r->state = "skipped";
                r->preserved = 1;
                continue;
            }
            struct member *m = w->m + i;
            owner_member_enter(w, m);
            change_one(w, m, work, r, deadline, NULL);
            record_result(w, m, r, 1);
            owner_member_leave(w, m);
            if (wb_checkpoint(work, rows, n))
                barrier = "io_error";
            if (r->error && (!strcmp(r->error, "register_outcome_unknown") || !strcmp(r->error, "cancelled_by_apply") ||
                             !strcmp(r->error, "interrupted") || !strcmp(r->error, "rate_limited") ||
                             !strcmp(r->error, "wan_unavailable") || !strcmp(r->error, "underlay_unavailable"))) {
                barrier = r->error;
                delay = r->retry;
            }
        }
    wb_rows_report(work, rows, n);
    free(rows);
}

/* Authenticate before cancelling; don't hold the lease across the wait.
 * The serialized worker and the ctl receipt marker exclude other manual jobs.
 * Background work only releases its own lock, after its normal cleanup. */
static char owner_admit(struct wb *w, int lease, int slot, int act) {
    if (owner_enter(lease)) return 'E';
    owner_lock(lease, 1, F_UNLCK);
    w->owner_pending = 1;
    int from = w->background_slot;
    w->background_cancel = 1;
    if (from)
        LOG("%s: ручное действие %s — отменяю автоподбор\n",
            from > 0 ? w->m[from - 1].name : slot ? w->m[slot - 1].name : w->po->tun.name, wb_action_name(act));
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    int64_t end = (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000 + WB_OWNER_DRAIN_MS;
    int locked;
    while (!(locked = !pthread_mutex_trylock(&w->mutation))) {
        clock_gettime(CLOCK_MONOTONIC, &t);
        if (g_stop || (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000 >= end) break;
        usleep(20000);
    }
    if (from) {
        pthread_mutex_lock(&w->counters);
        if (!w->fix_bad) {
            int target = from > 0 ? from : slot;
            for (size_t i = 0; i < w->n; i++)
                if (!target || (size_t)target == i + 1)
                    wf_event(&w->fix, (int)i + 1, time(NULL), WB_CANCEL_OWNER);
            fix_save(w);
        }
        pthread_mutex_unlock(&w->counters);
        w->wake_check = 1;
    }
    if (locked && !g_stop && !owner_enter(lease)) return 'A';
    if (locked) pthread_mutex_unlock(&w->mutation);
    w->owner_pending = 0;
    return locked ? 'E' : 'T';
}
static void owner_done(struct wb *w, int slot) {
    int64_t retry = mono_s() + WB_CHECK_S + 1; /* mono_s truncates the current second */
    for (size_t i = 0; i < w->n; i++)
        if (!slot || i + 1 == (size_t)slot)
            w->m[i].owner_retry = retry;
    pthread_mutex_unlock(&w->mutation);
    w->owner_pending = 0;
    w->wake_check = 1;
}

/* Never hold counters or the owner authorization lease across probes. */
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
            int admitted = 0;
            if ((work.t.act >= WB_SCAN && work.t.act <= WB_ROTATE) && work.t.n == (int)w->n &&
                work.t.slot >= (work.t.act == WB_SCAN || work.t.act == WB_APPLY || work.t.act == WB_UNPIN) &&
                (size_t)work.t.slot <= w->n && !strcmp(work.t.out, w->po->tun.name)) {
                char ack = owner_admit(w, lease, work.t.slot, work.t.act);
                admitted = ack == 'A';
                if (admitted) owner_lock(lease, 1, F_UNLCK);
                /* On a lost ACK, reconcile by marker/result as before. The
                 * current daemon lease was checked again after draining. */
                if (!admitted) flock(work.active, LOCK_UN);
                send(peer, &ack, 1, MSG_NOSIGNAL);
            }
            close(lease);
            close(peer);
            if (admitted) {
                if (work.t.act == WB_SCAN) {
                    struct member *m = &w->m[work.t.slot - 1];
                    if (m->recovery && m->owner_rollback) {
                        owner_member_enter(w, m);
                        owner_member_leave(w, m);
                    }
                    run_scan(w, &work, NULL, mono_s() + 300);
                } else
                    run_mutation(w, &work);
                owner_done(w, work.t.slot);
            }
            /* SCM_RIGHTS and fork share the flock description. Release it even
             * if a duplicate of this descriptor hasn't been closed yet. */
            flock(work.active, LOCK_UN);
            close(work.active);
            close(work.dir);
            continue;
        }
        if (kind == 0 && slot >= 0 && (size_t)slot <= w->n) {
            char ack = owner_admit(w, lease, slot, WB_RESET);
            if (ack != 'A') {
                send(peer, &ack, 1, MSG_NOSIGNAL);
                close(lease);
                close(peer);
                continue;
            }
            unsigned char changed[256] = {0};
            pthread_mutex_lock(&w->counters);
            for (size_t i = 0; i < w->n; i++)
                if (!slot || i + 1 == (size_t)slot) {
                    changed[i + 1] = !!(w->m[i].fails || w->m[i].replaced);
                    w->m[i].fails = w->m[i].replaced = 0;
                    if (!w->fix_bad) {
                        struct wb_clock c;
                        struct wf_state *s = w->fix.slot + i;
                        if (timed_repair(w) && !wb_clock_read(&c) && wf_reset(s, &w->policy, &c, time(NULL), !!s->dead))
                            changed[i + 1] = 1;
                        /* Возвращаем слот к обычной проверке. wf_key_clear
                         * сохраняет минимальный интервал, общий бюджет не трогаем. */
                        if (wf_key_clear(w->fix.key + i)) {
                            changed[i + 1] = 1;
                            w->m[i].paused[0] = 0;
                            w->m[i].retry_at = 0;
                        }
                        wf_event(&w->fix, (int)i + 1, time(NULL), "repair_reset");
                    }
                }
            int saved = !fix_save(w);
            pthread_mutex_unlock(&w->counters);
            owner_done(w, slot);
            if (!saved) {
                close(lease);
                close(peer);
                continue;
            }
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
    if (w.obfs) w.shape_hint = pair_index(mask_load(&w));
    int *need = calloc(w.n, sizeof(*need));
    if (!need) return 1;
    w.snapshot=tmpfile();if(w.snapshot){fcntl(fileno(w.snapshot),F_SETFD,FD_CLOEXEC);wb_print_json(w.snapshot,po->doc);if(ferror(w.snapshot)||fflush(w.snapshot)){fclose(w.snapshot);w.snapshot=NULL;}}
    pthread_mutex_init(&w.mutation,NULL);
    pthread_mutex_init(&w.counters, NULL);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    /* glibc charges static TLS from the host network/crypto DSOs against the
     * requested stack. musl allocates TLS separately from the usable stack. */
#ifdef __GLIBC__
    const size_t tls_room = 1024 * 1024;
#else
    const size_t tls_room = 0;
#endif
    pthread_attr_setstacksize(&attr, tls_room + 256 * 1024);
    for (size_t i = 0; i < w.n; i++)
        if (w.m[i].strict) {
            struct member *m = &w.m[i];
            pthread_mutex_init(&m->geo.mu, NULL);
            m->geo.verdict = -1;
            m->geo.started = !pthread_create(&m->geo.thread, &attr, geo_monitor, m);
            if (!m->geo.started) LOG("%s: нет потока проверки страны — член не допускается\n", m->name);
        }
    pthread_attr_setstacksize(&attr, tls_room + 512 * 1024); /* transaction snapshots and nested scan/registration */
    int dir = cache_dir(&w);
    if (dir < 0) LOG("не открыть каталог WARP %s: %s\n", w.etc, strerror(errno));
    struct wb_slot *intent = calloc(1, sizeof *intent);
    if (!intent) LOG("нет памяти для чтения состояния слотов WARP\n");
    for (size_t i = 0; i < w.n; i++) {
        struct member *m = &w.m[i];
        int rc = intent && dir >= 0 ? wb_slot_read(intent, dir, m->stem) : -1;
        m->recovery = rc != 1 || saved_point(&w, m, dir);
        if (rc < 0 && intent && dir >= 0)
            LOG("%s: не прочитать %s/%s.intent — проверьте владельца, права и содержимое\n",
                m->name, w.etc, m->stem);
        if (rc == 1 && m->recovery)
            LOG("%s: не прочитать сохранённую точку в %s\n", m->name, w.etc);
        if (m->recovery)
            member_say(m, 0);
    }
    w.fix_bad = dir < 0 || wf_load(dir, po->tun.name, &w.fix);
    if (dir >= 0 && w.fix_bad)
        LOG("ремонт приостановлен: не прочитать %s/%s.wfix — проверьте владельца, права и содержимое\n",
            w.etc, po->tun.name);
    int interrupted = 0;
    for (size_t i = 0; !w.fix_bad && i < w.n; i++) {
        struct wf_state *s = &w.fix.slot[i];
        /* Применяем изменённую паузу к прежней отметке времени. У старых
         * exhausted в файле записана обычная пауза, а не сутки. */
        if (timed_repair(&w) && s->dead)
            s->wait = s->attempts >= w.policy.max ? WB_DAY : w.policy.delay;
        if (s->running) {
            w.fix.slot[i].running = 0;
            strcpy(w.fix.slot[i].result, w.fix.key[i].rejected ? WB_KEY_REJECTED : "interrupted");
            wf_event(&w.fix, i + 1, time(NULL), "interrupted");
            interrupted = 1;
        }
    }
    if (interrupted)
        fix_save(&w);
    if (intent) {
        explicit_bzero(intent, sizeof *intent);
        free(intent);
    }
    if (dir >= 0)
        close(dir);
    for (size_t i = 0; i < w.n; i++) opt_reset(&w, w.m + i);
    pthread_t worker;
    int socktype;
    socklen_t sl = sizeof socktype;
    int has_worker = evline_enabled() && !getsockopt(3, SOL_SOCKET, SO_TYPE, &socktype, &sl) &&
                     !pthread_create(&worker, &attr, reset_worker, &w);
    int said_up = -1;
    pthread_t auto_worker;
    int have_auto = has_worker && !pthread_create(&auto_worker, &attr, automatic, &w);
    pthread_attr_destroy(&attr);
    while (!g_stop) {
        int mut = background_enter(&w);
        int64_t now = mono_s();
        /* Регистрации. */
        for (size_t i = 0; mut && i < w.n && !cancel_reason(); i++) {
            if (now >= w.m[i].owner_retry && !w.m[i].recovery && !w.m[i].have_reg) {
                w.background_slot = (int)i + 1;
                member_reg(&w.m[i]);
                w.background_slot = 0;
            }
        }
        /* Кто жив, кому нужна точка. */
        size_t alive = 0;
        int assign_needed = 0;
        for (size_t i = 0; i < w.n && !g_stop; i++) {
            struct member *m = &w.m[i];
            if (mut && cancel_reason()) break;
            if (!mut) owner_stop = &m->owner_active;
            int allow_repair = mut && now >= m->owner_retry;
            need[i] = 0;
            if (cancel_reason() || pthread_mutex_trylock(&m->live)) {
                alive += m->live_ok;
                continue;
            }
            for(int locked=1;locked;locked=0,pthread_mutex_unlock(&m->live)){
                if (m->recovery || !m->have_reg)
                    continue;
                if (w.mq && m->ip[0] && !m->mq) {
                    if (allow_repair && start_saved_mq(&w, m))
                        member_say(m, 0);
                    if (!m->mq && !m->last_probe)
                        m->last_probe = time(NULL);
                }
            if (w.mq && (!wb_reg_has_masque(&m->reg) || !m->mq || !m->ip[0])) {
                assign_needed |= need[i] = allow_repair && !m->ip[0] && wb_reg_has_masque(&m->reg);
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
                    wb_conf_pair(m->conf_path, &m->pair);
                } else { assign_needed |= need[i] = allow_repair; continue; }
            }
            int al = w.mq ? mq_alive(m) : member_alive(m);
            if (cancel_reason()) {
                alive += m->live_ok;
                continue;
            }
            port_health(&w, m, al > 0);
            if (al >= 0) m->transport_down = !al;
            if (m->country_withdrawn && al <= 0) {
                /* Missing device is intentional; keep retries in the normal repair path. */
                al = 0;
            } else if (al > 0) {
                m->country_withdrawn = 0;
                if (m->country_reason && !strcmp(m->country_reason, WB_COUNTRY_MISS)) m->country_reason = NULL;
            }
            m->last_probe = time(NULL);
            if (timed_repair(&w) && (al >= 0 || m->had_device)) {
                struct wb_clock c;
                pthread_mutex_lock(&w.counters);
                if (!w.fix_bad && !wb_clock_read(&c) &&
                    wf_observe(w.fix.slot + i, &w.policy, &c, m->last_probe, al > 0 && (!m->strict || m->verdict == 1),
                               &m->streak))
                    fix_save(&w);
                pthread_mutex_unlock(&w.counters);
            }
            if (al < 0) {
                m->ok = 0;
                member_say(m, -1);
                if (allow_repair && !w.mq && !m->had_device)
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
                m->key_point.port = 0;
                pthread_mutex_lock(&w.counters);
                m->fails = m->replaced = 0;
                if (!w.fix_bad && wf_key_clear(w.fix.key + i)) {
                    m->paused[0] = 0;
                    m->retry_at = m->key_probe_at = 0;
                    fix_save(&w);
                }
                pthread_mutex_unlock(&w.counters);
                alive++;
                continue;
            }
            m->ok = 0;
            member_say(m, 0);           /* трафик уходит сразу, ремонт ждёт своей очереди */
            if (timed_repair(&w) || m->pin_since || w.repair_off)
                continue;
            /* Without an authenticated owner channel we monitor but cannot safely change an existing slot. */
            if (has_worker) {
                pthread_mutex_lock(&w.counters);
                if (m->fails < WB_FAILS)
                    m->fails++;
                pthread_mutex_unlock(&w.counters);
            }
            }
        }
        if (assign_needed && !cancel_reason()) {
            w.background_slot = -1;
            if ((w.mq ? mq_assign(&w, need) : assign(&w, need)) == 0)
                for (size_t i = 0; i < w.n; i++) if (need[i] && w.m[i].ip[0] && !w.m[i].strict) alive++;
            w.background_slot = 0;
        }
        int cancelled = g_stop || (mut && cancel_reason());
        if (mut) background_leave(&w);
        else owner_stop = NULL;
        int up = alive > 0;
        const char *why = (cancelled ? said_up != 0 : up) ? NULL : "ни один туннель WARP не работает";
        if (!cancelled && up != said_up) {
            if (up) evline_emit("up", (const char *)NULL);
            else evline_emit("down", "why", EVLINE_STR, why, (const char *)NULL);
            said_up = up;
        }
        wb_state_write(&w, why);
        wb_wait_check(&w);
    }
    if (have_auto)
        pthread_join(auto_worker, NULL);
    if (has_worker) pthread_join(worker, NULL);
    pthread_mutex_destroy(&w.counters);pthread_mutex_destroy(&w.mutation);if(w.snapshot)fclose(w.snapshot);
    free(w.state_last);
    free(need);
    for (size_t i = 0; i < w.n; i++) {
        if(w.m[i].strict && w.m[i].geo.started)pthread_join(w.m[i].geo.thread,NULL);
        free(w.m[i].live_json);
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
    char tmp[] = "/tmp/warp-reg.XXXXXX";
    struct reg_probe probe = {.dir = tmp};
    const struct wb_reg_path direct = {.name = "direct"};
    const struct wb_reg_plan plan = {.paths = &direct, .n = 1, .verify = reg_verify, .arg = &probe};
    int rc = -1;
    if (mkdtemp(tmp)) {
        rc = wb_provision_until(0, plat()->etc_dir, path, NULL, -1, NULL, &r, why, sizeof why, NULL, NULL, &plan);
        rmdir(tmp);
    } else snprintf(why, sizeof why, "io_error");
    if (rc) {
        printf("{\"ok\":false,\"error\":"); jsonw_str(stdout, reg_error(why));
        printf(",\"message\":"); jsonw_str(stdout, why); puts("}"); return 1;
    }
    puts("{\"ok\":true,\"cached\":false,\"saved\":true}");
    wb_reg_wipe(&r);return 0;
}

int cmd_warp_scan(const struct pk_out *po) {
    return wb_cli_scan(po);
}
