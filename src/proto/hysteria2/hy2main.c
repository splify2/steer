/* Модуль hysteria2: подкоманды `steer hysteria2`, `hysteria2-nodes`, `hysteria2-probe`, слежка за
 * узлом и файл состояния для status/diag.
 *
 * ПОВТОРЯЕТ УСТРОЙСТВО vless (src/proto/vless/vlmain.c; слежка vless теперь — пул узлов src/tunnel/pool.c) и нарочно не выносит общего:
 * общее — «прочитать спеку, выбрать узел, поднять стек, следить», а различается всё внутри — что
 * такое узел, чем он проверяется, что значит «поднят». Вынос заставил бы протоколы знать друг
 * друга; пока их два, копия в сотню строк дешевле. Разница по существу одна: соединение с узлом у
 * hysteria2 постоянное (hy2conn.c), поэтому слежка меряет узел тем же, чем он выбирается, —
 * рукопожатием QUIC и авторизацией, — но НЕ мешает живому соединению: проба идёт своим сокетом, а
 * решение «узел потерян» принимает только после двух неудач подряд.
 *
 * Под демоном слежка говорит `up` с watch и dev, когда есть устройство и узел проверен, `down` с
 * причиной, когда узел перестал отвечать, и снова `up`, когда ответил; демон привязывает маршрут
 * по dev и принимает слово клиента о здоровье узла (docs/ctl.md). Смена узла на ходу невозможна —
 * соединение одно и несёт параметры одного узла, — поэтому, когда свой узел молчит, а другой
 * кандидат отвечает, процесс выходит, и супервизор поднимает его заново с тем же перебором. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "hy2.h"
#include "hy2conn.h"
#include "hy2dial.h"
#include "evline.h"
#include "jsonw.h"
#include "pool.h"
#include "thrstack.h"
#include "pktun.h"
#include "device_name.h"
#include "hy2cmd.h"
#include "peerpath.h"
#include "watchretry.h"

#define LOG_W2 "steer[warn]: "
#define LOG_I2 "steer[info]: "

/* Узлы подписки — в куче по числу узлов в файле (hy2_load_sub), а не массив на заданное число. */
static struct hy2_node *g_nodes;

/* Номера узлов для перебора: не больше, чем пригодных узлов и записей выбора nodes. */
static int *sel_alloc(const struct pk_tun *o, size_t cnt, size_t *cap) {
    size_t c = cnt;
    if (o && o->nodes_n > c) c = o->nodes_n;
    *cap = c;
    int *s = calloc(c + 1, sizeof(*s));
    if (!s) pk_fail("нет памяти под список узлов");
    return s;
}


/* ---- подписка --------------------------------------------------------------------------------- */

static int load_nodes_file(const char *path, size_t *cnt, struct hy2_sub_stats *st) {
    g_nodes = hy2_load_sub(path, cnt, st);
    if (!g_nodes) { fprintf(stderr, LOG_W2 "%s не читается (или больше 64 МиБ)\n", path); return 2; }
    return 0;
}

/* Выход — из {conf}: ключи вида проверены схемой манифеста, сочетания — pk_tun_check. */
static struct pk_tun g_t;
static const char *node_name_at(size_t i) { return g_nodes[i].name; }

static int load_nodes(const struct pk_out *o, size_t *cnt, struct hy2_sub_stats *st) {
    char err[400];
    if (strcmp(o->kind, "tunnel:hysteria2") != 0) {
        fprintf(stderr, LOG_W2 "выход %s не hysteria2 (kind %s)\n", o->tun.name, o->kind);
        return 2;
    }
    if (pk_tun_load(o, &g_t, err, sizeof err) != 0 || pk_tun_check(&g_t, err, sizeof err) != 0) {
        fprintf(stderr, LOG_W2 "outputs.%s: %s\n", o->tun.name, err);
        return 2;
    }
    int rc = load_nodes_file(g_t.sub_file, cnt, st);
    if (!rc) pk_nodes_resolve(&g_t, *cnt, node_name_at);
    return rc;
}

/* Метка сокета к узлу — до первого соединения: проба при подъёме и `hysteria2-probe` идут тем же
 * путём, что и сам туннель (иначе при `via` проба стучалась бы напрямую). Смысл метки — «вложенные
 * выходы» в spec.h; сокет QUIC метит обёртка (qc_cfg.sock_mark). */
static int nw_watch_path;
static uint32_t nw_peer_mark;
static void underlay_setup(const struct pk_out *o) {
    nw_peer_mark = pk_sock_mark(o);
    nw_watch_path = o && !o->sock_mark_required;
    hy2c_set_mark(nw_peer_mark, o && o->sock_mark_required);
    /* Срок простоя выхода нужен уже первой пробе, до выбора узла. */
    hy2c_set_idle(o ? g_t.pool.silence_s : 0);
}

/* x — исключение выхода; NULL — перечень по файлу. cc и excluded — как у vless (vlmain.c). */
static void node_json(const struct hy2_node *n, int index, const struct node_exclude *x) {
    printf("{\"index\":%d,\"name\":", index);
    jsonw_str(stdout, n->name);
    printf(",\"host\":");
    jsonw_str(stdout, n->host);
    printf(",\"port\":%u,\"type\":\"hysteria2\",\"security\":\"tls\",\"vision\":false", n->port);
    printf(",\"obfs\":%s,\"pinned\":%s,\"insecure\":%s,\"hop\":%s,\"up_bps\":%llu,\"down_bps\":%llu",
           n->obfs == 2 ? "\"gecko\"" : n->obfs ? "\"salamander\"" : "\"\"", n->has_pin ? "true" : "false",
           n->insecure ? "true" : "false", n->hop_n ? "true" : "false",
           (unsigned long long)n->up_bps, (unsigned long long)n->down_bps);
    char cc[3];
    if (node_cc(n->name, cc)) { printf(",\"cc\":"); jsonw_str(stdout, cc); }
    if (node_excluded(x, n->name)) printf(",\"excluded\":true");
    printf("}");
}

/* exclude, exclude_name (hy2_cfg.excl): исключённые уходят из кандидатов, номера не сдвигаются. Одна
 * функция на подъём и на `hysteria2-probe`. */
static size_t exclude_filter(const struct pk_tun *o, const struct hy2_node *nodes, int *sel, size_t n) {
    if (!o) return n;
    size_t k = 0;
    for (size_t i = 0; i < n; i++)
        if (!node_excluded(&o->excl, nodes[sel[i]].name)) sel[k++] = sel[i];
    return k;
}

static void skipped_json(const struct hy2_sub_stats *st) {
    printf(",\"skipped_reasons\":[");
    for (size_t i = 0; i < st->reasons_n; i++) {
        if (i) putchar(',');
        printf("{\"reason\":");
        jsonw_str(stdout, st->reasons[i].reason);
        printf(",\"count\":%zu,\"example\":", st->reasons[i].count);
        jsonw_str(stdout, st->reasons[i].example);
        printf("}");
    }
    printf("]");
    if (st->reasons_dropped) printf(",\"skipped_other\":%zu", st->reasons_dropped);
}

/* insecure — `--insecure` по файлу. У hysteria2 он ничего не меняет и принимается ради единого вызова
 * у всех протоколов: `insecure=1` здесь параметр ссылки узла, а не ключ выхода (kinds/hysteria2.c),
 * поэтому такие узлы пригодны всегда и номера по файлу с флагом и без него те же, что у выхода. */
int cmd_hysteria2_nodes(const struct pk_out *po, const char *out_name, int insecure) {
    (void)insecure;
    const struct pk_tun *o = NULL;
    size_t cnt = 0;
    struct hy2_sub_stats st;
    int by_file = out_name && out_name[0] == '/';
    if (!by_file && !po) { fprintf(stderr, LOG_W2 "выход %s: нужен --conf (steer hysteria2-nodes зовёт ядро)\n", out_name); return 2; }
    int rc = by_file ? load_nodes_file(out_name, &cnt, &st) : load_nodes(po, &cnt, &st);
    if (rc) return rc;
    if (!by_file) o = &g_t;
    printf("{\"output\":");
    jsonw_str(stdout, by_file ? "" : out_name);
    printf(",\"sub_file\":");
    jsonw_str(stdout, by_file ? out_name : o->sub_file);
    size_t chosen_n = o ? o->chosen_n : 0;
    printf(",\"node\":%d,\"chosen\":[", chosen_n == 1 ? o->chosen[0] : -1);
    for (size_t i = 0; i < chosen_n; i++) printf("%s%d", i ? "," : "", o->chosen[i]);
    printf("],\"usable\":%zu,\"skipped\":%zu,\"foreign\":%zu,\"nodes\":[", cnt, st.skipped, st.foreign);
    for (size_t i = 0; i < cnt; i++) {
        if (i) putchar(',');
        node_json(&g_nodes[i], (int)i, o ? &o->excl : NULL);
    }
    printf("]");
    pk_missing_names(o, stdout, 1);
    skipped_json(&st);
    printf("}\n");
    return 0;
}

int cmd_hysteria2_probe(const struct pk_out *po, const char *out_name, int node, int timeout_s,
                        int insecure) {
    (void)insecure;                                    /* см. cmd_hysteria2_nodes */
    const struct pk_tun *o = NULL;
    size_t cnt = 0;
    struct hy2_sub_stats st;
    int by_file = out_name && out_name[0] == '/';
    if (!by_file && !po) { fprintf(stderr, LOG_W2 "выход %s: нужен --conf (steer hysteria2-probe зовёт ядро)\n", out_name); return 2; }
    int rc = by_file ? load_nodes_file(out_name, &cnt, &st) : load_nodes(po, &cnt, &st);
    if (rc) return rc;
    if (!by_file) o = &g_t;
    underlay_setup(by_file ? NULL : po);
    if (!cnt) {
        printf("{\"ok\":false,\"error\":\"в подписке нет пригодных узлов hysteria2\",\"skipped\":%zu,"
               "\"foreign\":%zu", st.skipped, st.foreign);
        pk_missing_names(o, stdout, 1);
        skipped_json(&st);
        printf("}\n");
        return 1;
    }
    if (node >= (int)cnt) {
        printf("{\"ok\":false,\"error\":\"узла %d нет, всего %zu\"}\n", node, cnt);
        return 1;
    }
    size_t sel_cap;
    int *sel = sel_alloc(o, cnt, &sel_cap);
    size_t sel_n = 0;
    if (node >= 0) { sel[0] = node; sel_n = 1; }
    else if (by_file) {
        for (size_t i = 0; i < cnt; i++) sel[sel_n++] = (int)i;
    } else {
        sel_n = pk_node_list(o, cnt, sel, sel_cap);
        if (!sel_n) {
            printf("{\"ok\":false,\"error\":\"выбранных узлов нет в подписке, пригодных всего %zu\"", cnt);
            pk_missing_names(o, stdout, 1); puts("}");
            return 1;
        }
        sel_n = exclude_filter(o, g_nodes, sel, sel_n);
        if (!sel_n) {
            printf("{\"ok\":false,\"error\":\"все выбранные узлы исключены exclude, exclude_name, only или only_name\"");
            pk_missing_names(o, stdout, 1); puts("}");
            return 1;
        }
    }
    int found = -1;
    printf("{\"output\":");
    jsonw_str(stdout, by_file ? "" : out_name);
    printf(",\"sub_file\":");
    jsonw_str(stdout, by_file ? out_name : o->sub_file);
    printf(",\"results\":[");
    for (size_t k = 0; k < sel_n; k++) {
        size_t i = (size_t)sel[k];
        char why[256] = "";
        int hs = -1;
        int pr = hy2_probe(&g_nodes[i], timeout_s > 0 ? timeout_s : 8, why, sizeof(why), &hs);
        if (k) putchar(',');
        printf("{\"index\":%zu,\"name\":", i);
        jsonw_str(stdout, g_nodes[i].name);
        printf(",\"type\":\"hysteria2\",\"ok\":%s,\"handshake_ms\":%d,\"ttfb_ms\":-1,\"why\":",
               pr == 0 ? "true" : "false", hs);
        jsonw_str(stdout, why);
        printf("}");
        if (pr == 0) { found = (int)i; if (node < 0) break; }
    }
    printf("],\"working\":%d}\n", found);
    return found >= 0 ? 0 : 1;
}

/* ---- файл состояния для status и diag --------------------------------------------------------- */

static const struct hy2_node *g_cur;
/* До результата первого потока lazy готов принять трафик. Отсутствие
 * рабочего QUIC само по себе не является ни отказом, ни ответом узла. */
static int g_first_result, g_lazy_down, g_watch_on;
static int lazy_idle(const struct hy2_node *node) {
    return node->lazy && !__atomic_load_n(&g_first_result, __ATOMIC_ACQUIRE);
}

/* СТРАНА ВЫХОДА. node_cc — по флагу в имени узла, geo_cc — какую видят сайты через выход (одна проверка
 * geo.c после подъёма: узел у hysteria2 на ходу не меняется — клиент перезапускается). Поля состояния
 * читает сторож групп (only и exclude группы, daemon/fogroup.c) и status. geo.c — только в libsteer
 * (слабая ссылка): без него проверки нет. */
#include "geo.h"
extern __typeof__(geo_trace_exit) geo_trace_exit __attribute__((weak));
static int g_geo_state;             /* 0 — нет, 1 — страна получена, 2 — не вышло (атомарно) */
static struct exit_sample g_geo;

static void *geo_thread(void *arg) {
    char dev[16], why[200];
    snprintf(dev, sizeof(dev), "%s", (const char *)arg);
    for (int tries = 0; tries < 2; tries++) {
        char cc[3];
        if (geo_trace_exit(dev, &g_geo, why, sizeof(why),NULL,NULL) == 0) {
            __atomic_store_n(&g_geo_state, 1, __ATOMIC_RELEASE);
            if (node_cc(g_cur->name, cc) && strcmp(cc, g_geo.cc) != 0)
                fprintf(stderr, LOG_W2 "узел %s назван страной %s, а выход виден из %s\n", g_cur->name, cc,
                        g_geo.cc);
            return NULL;
        }
        if (tries == 0) sleep(20);
    }
    fprintf(stderr, LOG_I2 "страна выхода не определилась: %s\n", why);
    __atomic_store_n(&g_geo_state, 2, __ATOMIC_RELEASE);
    return NULL;
}

/* Файл состояния выхода (steer-api.md, 2.2): переписывается, только когда изменился, — каждое
 * изменение будит ядро событием state, а поля меняются реже, чем идёт опрос (раз в 3 с). */
static char *g_state_last;

static void state_write(void) {
    struct hy2c_status s;
    hy2c_status(&s);
    if (g_cur->lazy && !__atomic_load_n(&g_lazy_down, __ATOMIC_ACQUIRE) &&
        (lazy_idle(g_cur) || __atomic_load_n(&g_watch_on, __ATOMIC_ACQUIRE))) s.up = 1;
    char *buf = NULL;
    size_t bn = 0;
    FILE *f = open_memstream(&buf, &bn);
    if (!f) return;
    fprintf(f, "{\"pid\":%ld,\"node\":", (long)getpid());
    jsonw_str(f, g_cur->name);
    char ncc[3];
    int has = node_cc(g_cur->name, ncc);
    if (has) fprintf(f, ",\"node_cc\":\"%s\"", ncc);
    int gs = __atomic_load_n(&g_geo_state, __ATOMIC_ACQUIRE);
    if (gs == 1) {
        fprintf(f, ",\"geo_cc\":\"%s\"", g_geo.cc);
        fprintf(f,",\"geo_ip\":\"%s\",\"geo_at\":%lld,\"exits\":[{\"node\":",g_geo.ip,g_geo.at);
        jsonw_str(f,g_cur->name);
        fprintf(f,",\"ip\":\"%s\",\"cc\":\"%s\",\"at\":%lld}]",g_geo.ip,g_geo.cc,g_geo.at);
        if (has && strcmp(ncc, g_geo.cc) != 0) fputs(",\"geo_mismatch\":true", f);
    } else if (gs == 2) fputs(",\"geo_failed\":true", f);
    fprintf(f, ",\"up\":%s,\"hs_ms\":%u,\"cc\":\"%s\",\"brutal_bps\":%llu,\"udp\":%s,\"obfs\":\"%s\","
               "\"hop\":%s,\"rtt_ms\":%llu,\"flows\":%u,\"error\":",
            s.up ? "true" : "false", s.hs_ms, s.brutal ? "brutal" : g_cur->reno ? "reno" : "bbr",
            (unsigned long long)s.brutal_bps, s.udp_ok ? "true" : "false",
            g_cur->obfs == 2 ? "gecko" : g_cur->obfs ? "salamander" : "", g_cur->hop_n ? "true" : "false",
            (unsigned long long)(s.rtt_us / 1000), s.flows);
    jsonw_str(f, s.up ? "" : s.err);
    fputc('}', f);
    int failed = ferror(f);
    if (fclose(f) || failed || !buf) { free(buf); return; }
    if (!g_state_last || strcmp(g_state_last, buf) != 0) {
        /* После отказа записи повторяем попытку на следующем опросе,
         * даже если за эти три секунды ничего не изменилось. */
        if (pk_status_write(pk_out(), buf)) { free(buf); return; }
        free(g_state_last);
        g_state_last = buf;
    } else free(buf);
}

static char geo_dev[16];
static void start_geo(void) {
    pthread_t gt;
    if (pthread_create(&gt, NULL, geo_thread, geo_dev) == 0) pthread_detach(gt);
}

static void *state_thread(void *arg) {
    int deferred = g_cur->lazy && geo_dev[0];
    (void)arg;
    for (;;) {
        /* Имя узла разрешается тут, а не в цикле рабочего: getaddrinfo блокирует (hy2conn.c). */
        hy2c_refresh_addr();
        if (deferred && hy2c_alive()) {
            deferred = 0;
            start_geo();
        }
        state_write();
        struct timespec ts = { 3, 0 };
        nanosleep(&ts, NULL);
    }
    return NULL;
}

/* ---- слежка за узлом -------------------------------------------------------------------------- */

#define NW_PERIOD_S    60
/* Период проверки — ключ `interval` выхода (умолчание NW_PERIOD_S). */
static int g_nw_period_s = NW_PERIOD_S;
#define NW_CONFIRM_S   3
#define NW_EARLY_COOLDOWN_S 60
#define NW_STREAK      3
#define NW_TIMEOUT_S   8

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int streak, kick, path_lost, retry_kick;
    uint64_t retry_event_after, retry_not_before;
    struct peer_path path;
    const struct hy2_node *nodes;
    const int *sel;
    size_t sel_n;
    int cur, initial;          /* до первого приговора по узлу, взятому без пробы */
    char dev[16];
} g_nw = { .mu = PTHREAD_MUTEX_INITIALIZER };

static struct peer_watch nw_pathwatch = { .fd = -1, .wake = -1 };

static int nw_path_lost(void) {
    return __atomic_load_n(&g_nw.path_lost, __ATOMIC_ACQUIRE);
}

static void nw_signal_path_lost(void) {
    pthread_mutex_lock(&g_nw.mu);
    __atomic_store_n(&g_nw.path_lost, 1, __ATOMIC_RELEASE);
    pthread_cond_signal(&g_nw.cv);
    pthread_mutex_unlock(&g_nw.mu);
}

static void nw_signal_retry(void) {
    pthread_mutex_lock(&g_nw.mu);
    g_nw.retry_kick = 1;
    pthread_cond_signal(&g_nw.cv);
    pthread_mutex_unlock(&g_nw.mu);
}

static void nw_network(int event) {
    const struct hy2_node *cur = &g_nw.nodes[g_nw.cur];
    if (lazy_idle(cur)) return;
    struct peer_path old = g_nw.path, now = peer_route(cur->host, nw_peer_mark);
    if (now.state == PEER_UNKNOWN) return;
    int moved = old.state == PEER_UP && now.state == PEER_UP && old.ifindex != now.ifindex;
    int verdict = event ? peer_transition(old, now, moved ? peer_if_state(old.ifindex) : PEER_UNKNOWN)
                        : PEER_UNKNOWN;
    if (verdict == PEER_MOVED) {
        char why[256];
        if (hy2_probe(cur, 1, why, sizeof why, NULL) != 0 &&
            hy2_probe(cur, 1, why, sizeof why, NULL) != 0 && peer_if_state(old.ifindex) == PEER_DOWN)
            verdict = PEER_DOWN;
    }
    int restored = event && peer_restored(old, now);
    if (verdict == PEER_DOWN) {
        now = (struct peer_path){old.ifindex, PEER_DOWN};
        nw_signal_path_lost();
    } else if (restored) nw_signal_retry();
    else if (old.state == PEER_DOWN) now = old;
    g_nw.path = now; /* Только поток наблюдения за сетью. */
}

static void nw_up(int watch) {
    __atomic_store_n(&g_lazy_down, 0, __ATOMIC_RELEASE);
    if (g_nw.dev[0] && watch)
        evline_emit("up", "watch", EVLINE_INT, 1L, "dev", EVLINE_STR, g_nw.dev, (const char *)NULL);
    else if (g_nw.dev[0])
        evline_emit("up", "dev", EVLINE_STR, g_nw.dev, (const char *)NULL);
    else if (watch)
        evline_emit("up", "watch", EVLINE_INT, 1L, (const char *)NULL);
    else
        evline_emit("up", (const char *)NULL);
}

/* Исход открытия потока (от дайлера): серия отказов зовёт проверку раньше срока. */
void hy2_watch_seen(int rc) {
    int expected = 0;
    int first = !__atomic_load_n(&g_first_result, __ATOMIC_RELAXED) &&
                __atomic_compare_exchange_n(&g_first_result, &expected, rc ? -1 : 1, 0,
                                            __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    if (!__atomic_load_n(&g_watch_on, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&g_nw.mu);
    int kick;
    if (rc == 0) {
        g_nw.streak = 0;
        kick = g_nw.initial;   /* не приговор: разбудить слежку, пусть сверит QUIC */
    } else {
        kick = ++g_nw.streak >= NW_STREAK || (first && g_nw.nodes[g_nw.cur].lazy);
    }
    if (kick) {
        g_nw.kick = 1;
        pthread_cond_signal(&g_nw.cv);
    }
    pthread_mutex_unlock(&g_nw.mu);
}

static uint64_t nw_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int nw_wait(uint64_t due, int up) {
    int early = 0;
    for (;;) {
        uint64_t now = nw_now_ms(), at = due;
        if (up && (g_nw.kick || nw_path_lost())) break;
        if (!up && g_nw.retry_kick) {
            uint64_t gate = g_nw.retry_not_before > g_nw.retry_event_after
                          ? g_nw.retry_not_before : g_nw.retry_event_after;
            if (gate < at) at = gate;
            if (now >= at) {
                early = 1;
                g_nw.retry_event_after = now + WATCH_RETRY_EVENT_MS;
                break;
            }
        }
        if (now >= at) break;
        struct timespec ts = { .tv_sec = (time_t)(at / 1000), .tv_nsec = (long)(at % 1000) * 1000000L };
        pthread_cond_timedwait(&g_nw.cv, &g_nw.mu, &ts);
    }
    g_nw.kick = g_nw.retry_kick = 0;
    return early;
}

/* Причина в событии down — не длиннее записи линии событий (EVLINE_WRITE_MAX 480 байт, кириллица в
 * ней по шесть знаков на байт), обрезка по границе знака UTF-8. Довод — pl_down_event в src/tunnel/pool.c. */
#define NW_WHY_ESC 440
static void nw_down(const char *why) {
    __atomic_store_n(&g_lazy_down, 1, __ATOMIC_RELEASE);
    char w[160];
    size_t n = 0, esc = 0;
    for (const unsigned char *s = (const unsigned char *)why; *s && n + 1 < sizeof(w); ) {
        size_t len = *s >= 0xF0 ? 4 : *s >= 0xE0 ? 3 : *s >= 0xC0 ? 2 : 1;
        size_t cost = 0, k;
        for (k = 0; k < len && s[k]; k++)
            cost += s[k] >= 0x80 || s[k] < 0x20 ? 6 : (s[k] == '"' || s[k] == '\\') ? 2 : 1;
        if (k < len || n + len + 1 > sizeof(w) || esc + cost > NW_WHY_ESC) break;
        memcpy(w + n, s, len);
        n += len;
        esc += cost;
        s += len;
    }
    w[n] = '\0';
    evline_emit("down", "why", EVLINE_STR, w[0] ? w : "узел не отвечает", (const char *)NULL);
}

/* Проверка узла наперегонки (pool_race_first, I-535). Рукопожатие и авторизацию в мс несёт строка why. */
static int hy_probe_for(void *arg, int id, char *why, size_t n, int timeout) {
    int hs = 0;
    int rc = hy2_probe(&((const struct hy2_node *)arg)[id], timeout, why, n, &hs);
    if (rc == 0) snprintf(why, n, "рукопожатие и авторизация %d мс", hs);
    return rc;
}

static int hy_race_probe(void *arg, int id, char *why, size_t n) {
    return hy_probe_for(arg, id, why, n, NW_TIMEOUT_S);
}

/* Не результат /auth, а только факт запуска: при отказе выделения памяти/потока
 * в самом пуле не оставляем прежний узел без проверки и не повторяем уже сделанную. */
static int nw_cur_tried;
static int nw_race_probe(void *arg, int id, char *why, size_t n) {
    if (id == g_nw.cur) __atomic_store_n(&nw_cur_tried, 1, __ATOMIC_RELAXED);
    return hy_probe_for((void *)g_nw.nodes, id, why, n, *(const int *)arg);
}

/* Прежнему узлу — первый старт, остальным — порядок sel без повторов.
 * NULL: нет запасного или памяти на список; свой узел проверяется без гонки. */
static int *nw_race_ids(size_t *count) {
    size_t n = g_nw.sel_n;
    int cur = g_nw.cur, max = cur;
    if (!n || (n == 1 && g_nw.sel[0] == cur) || n >= SIZE_MAX / sizeof(int)) return NULL;
    for (size_t i = 0; i < n; i++)
        if (g_nw.sel[i] > max) max = g_nw.sel[i];
    int *ids = malloc((n + 1) * sizeof(*ids));
    if (!ids) return NULL;
    unsigned char *seen = calloc((size_t)max + 1, 1);
    if (!seen) { free(ids); return NULL; }
    size_t k = 0;
    ids[k++] = cur;
    seen[cur] = 1;
    for (size_t i = 0; i < n; i++) {
        int id = g_nw.sel[i];
        if (seen[id]) continue;
        ids[k++] = id;
        seen[id] = 1;
    }
    free(seen);
    if (k == 1) { free(ids); return NULL; }
    *count = k;
    return ids;
}

static int nw_recover(char *why, size_t cap, int slow) {
    static const int fast_timeout = 1, slow_timeout = NW_TIMEOUT_S;
    const int *timeout = slow ? &slow_timeout : &fast_timeout;
    size_t count;
    int *ids = nw_race_ids(&count);
    if (ids) {
        /* Пул копирует ids; проигравшим остаются только узлы, живущие до конца процесса.
         * До следующего круга доживают лишь запасные: победа не своего ведёт к exit. */
        struct pool_race pr = { .n = count, .ids = ids, .probe = nw_race_probe, .arg = (void *)timeout };
        __atomic_store_n(&nw_cur_tried, 0, __ATOMIC_RELAXED);
        int w = pool_race_first(&pr, why, cap);
        free(ids);
        if (w >= 0 || __atomic_load_n(&nw_cur_tried, __ATOMIC_RELAXED)) return w;
    }
    /* Один узел или не хватило ресурсов даже на его старт в гонке. */
    return hy_probe_for((void *)g_nw.nodes, g_nw.cur, why, cap, *timeout) == 0 ? g_nw.cur : -1;
}

/* sel already contains only usable, selected, non-excluded subscription IDs.
 * A repeated ID or another label on the same configured endpoint is not a
 * reason to accelerate. No DNS, probing or change to normal race membership. */
static int nw_has_spare(const struct hy2_node *cur) {
    for (size_t i = 0; i < g_nw.sel_n; i++) {
        const struct hy2_node *n = &g_nw.nodes[g_nw.sel[i]];
        if (n != cur && (n->port != cur->port || strcasecmp(n->host, cur->host))) return 1;
    }
    return 0;
}

static void *nw_thread(void *arg) {
    (void)arg;
    const struct hy2_node *cur = &g_nw.nodes[g_nw.cur];
    int up = 1, fails = 0, path_failure = 0;
    uint64_t retry = WATCH_RETRY_FIRST_MS;
    unsigned attempts = 0;
    uint64_t early_after = 0;  /* monotonic ms, deliberately not reset on up */
    uint64_t due = nw_now_ms() + (g_nw.initial ? 0 : (uint64_t)g_nw_period_s * 1000ull);
    char why[256];
    for (;;) {
        pthread_mutex_lock(&g_nw.mu);
        if (nw_wait(due, up)) retry = WATCH_RETRY_FIRST_MS;
        pthread_mutex_unlock(&g_nw.mu);
        if (up && lazy_idle(cur)) {
            due = nw_now_ms() + (uint64_t)g_nw_period_s * 1000ull;
            continue;
        }
        if (up) {
            /* Соединение туннеля с узлом живо (поднято, и узел отвечает на PING) — это и есть
             * ответ проверки: отдельное рукопожатие и авторизация раз в interval ничего к нему не
             * прибавили бы, а узлу — лишнее соединение каждую минуту. Проба — когда соединения
             * нет или узел замолчал. */
            int first = g_nw.initial;
            int path_lost = nw_path_lost();
            int ok = !path_lost && (hy2c_alive() ||
                     hy2_probe_watch(cur, NW_TIMEOUT_S, why, sizeof why, first, nw_path_lost) == 0);
            pthread_mutex_lock(&g_nw.mu);
            path_lost = __atomic_exchange_n(&g_nw.path_lost, 0, __ATOMIC_ACQ_REL);
            /* Рабочий QUIC мог ответить во время пробы. Но старый ACK
             * ничего не говорит о пути после подтверждённого обрыва линка. */
            if (path_lost) {
                snprintf(why, sizeof why, "потерян локальный путь к узлу");
                ok = 0;
            } else if (!ok) ok = hy2c_alive();
            if (!ok && !path_lost && ++fails < 2) {
                pthread_mutex_unlock(&g_nw.mu);
                due = nw_now_ms() + NW_CONFIRM_S * 1000ull;
                continue;
            }
            g_nw.initial = 0;
            if (ok) g_nw.streak = 0;
            pthread_mutex_unlock(&g_nw.mu);
            if (ok) {
                if (first) nw_up(1);
                fails = 0;
                due = nw_now_ms() + (uint64_t)g_nw_period_s * 1000ull;
                continue;
            }
            up = 0;
            path_failure = path_lost;
            fails = 0;
            nw_down(why);
            fprintf(stderr, LOG_W2 "узел %s не отвечает: %s — проверяю узлы\n", cur->name, why);
            due = nw_now_ms();
            retry = WATCH_RETRY_FIRST_MS;
            attempts = 0;
            if (due >= early_after && nw_has_spare(cur)) {
                early_after = due + NW_EARLY_COOLDOWN_S * 1000ull;
            } else due += retry; /* Fast flaps still have a minimum pause. */
            continue;
        }
        uint64_t start = nw_now_ms();
        /* A high-RTT path still gets a normal auth budget once in a while. */
        int w = nw_recover(why, sizeof(why), ++attempts % 8 == 0);
        uint64_t end = nw_now_ms();
        pthread_mutex_lock(&g_nw.mu);
        g_nw.retry_not_before = end + WATCH_RETRY_GAP_MS;
        pthread_mutex_unlock(&g_nw.mu);
        /* Рабочий QUIC мог ожить, пока шли отдельные пробы. Не рвать его
         * и открытые потоки, даже если запасной ответил первым. */
        if (w == g_nw.cur || (!path_failure && hy2c_alive())) {
            up = 1;
            pthread_mutex_lock(&g_nw.mu);
            g_nw.streak = 0;
            g_nw.kick = 0;
            pthread_mutex_unlock(&g_nw.mu);
            nw_up(1);
            fprintf(stderr, LOG_I2 "узел %s снова отвечает\n", cur->name);
            due = nw_now_ms() + (uint64_t)g_nw_period_s * 1000ull;
            continue;
        }
        if (w >= 0) {
            fprintf(stderr, LOG_W2 "вместо %s ответил %s — выхожу, чтобы выбрать узел заново\n",
                    cur->name, g_nw.nodes[w].name);
            /* Only the winner of this DOWN round, after its own successful /auth.
             * No up and no winning node passed on: the replacement must probe anew. */
            if (getenv("STEER_SUPD")) evline_emit(EVLINE_HY2_RESELECT, (const char *)NULL);
            exit(0);
        }
        due = watch_retry_due(start, end, retry);
        retry = watch_retry_next(retry, g_nw.sel_n);
    }
    return NULL;
}

#ifdef STEER_WATCH_FIXTURE
/* Синхронный запуск настоящего сторожа без устройства и сервера. */
void hy2_watch_path_lost_fixture(void) { nw_signal_path_lost(); }

void hy2_watch_fixture(const struct hy2_node *nodes, const int *sel, size_t count) {
    pthread_cond_init(&g_nw.cv, NULL);
    g_nw.nodes = nodes; g_nw.sel = sel; g_nw.sel_n = count; g_nw.cur = sel[0];
    g_nw.initial = 1;
    nw_thread(NULL);
}
#endif

static void watch_start(const struct hy2_node *nodes, const int *sel, size_t sel_n, int cur,
                        int checked, const char *dev) {
    snprintf(g_nw.dev, sizeof(g_nw.dev), "%s", dev ? dev : "");
    if (!evline_enabled()) { nw_up(0); return; }
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&g_nw.cv, &ca);
    pthread_condattr_destroy(&ca);
    g_nw.nodes = nodes;
    g_nw.sel = sel;
    g_nw.sel_n = sel_n;
    g_nw.cur = cur;
    checked |= nodes[cur].lazy;
    g_nw.initial = !checked;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, thread_stack(512 * 1024));
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    pthread_mutex_lock(&g_nw.mu);
    int err = pthread_create(&t, &a, nw_thread, NULL);
    pthread_attr_destroy(&a);
    if (err) {
        pthread_mutex_unlock(&g_nw.mu);
        fprintf(stderr, LOG_W2 "поток слежки за узлом не создался (%s) — потерю узла клиент "
                        "не заметит\n", strerror(err));
        /* Готово устройство, не обязательно узел: без watch здоровье проверяет демон. */
        nw_up(0);
        return;
    }
    if (nw_watch_path) peer_watch_start(&nw_pathwatch, nw_network);
    __atomic_store_n(&g_watch_on, 1, __ATOMIC_RELEASE);
    if (nodes[cur].lazy && __atomic_load_n(&g_first_result, __ATOMIC_ACQUIRE) < 0)
        g_nw.kick = 1;   /* рабочий мог получить отказ ещё до запуска сторожа */
    if (checked) nw_up(1);
    pthread_mutex_unlock(&g_nw.mu);
}

#ifdef STEER_HY2_INITIAL_READY_TEST
void hy2_test_retry_kick(void) { nw_signal_retry(); }

void hy2_test_watch_start(const struct hy2_node *nodes, const int *sel, size_t n, int cur,
                          int checked, const char *dev) {
    watch_start(nodes, sel, n, cur, checked, dev);
}
#endif

/* ---- подъём выхода ---------------------------------------------------------------------------- */

/* Ход перебора — в файл состояния выхода, пока его не переписало состояние туннеля (как у vless). */
static void h2_probe_report(const char *state, int node, int total) {
    char j[160];
    snprintf(j, sizeof j, "{\"pid\":%ld,\"up\":false,\"probe\":{\"state\":\"%s\",\"node\":%d,\"total\":%d}}",
             (long)getpid(), state, node, total);
    pk_status_write(pk_out(), j);
}

struct ready_arg {
    const struct hy2_node *nodes;
    const int *sel;
    size_t sel_n;
    int cur, checked;
};

/* Устройство поднято: завести слежку, не дожидаясь в ready проверки узла. Маршрут ставит демон по dev
 * (docs/ctl.md); без демона его не ставит никто — об этом одна строка в журнал. */
static void h2_ready(void *arg, const char *dev) {
    const struct ready_arg *ra = arg;
    if (geo_trace_exit && !getenv("STEER_NO_EXIT_TRACE") && dev && dev[0])
        snprintf(geo_dev, sizeof geo_dev, "%s", dev);
    pthread_t st;
    int err = pthread_create(&st, NULL, state_thread, NULL);
    if (!err) pthread_detach(st);
    else fprintf(stderr, LOG_W2 "поток состояния не создался (%s) — состояние и адрес узла "
                                "не будут обновляться\n", strerror(err));
    watch_start(ra->nodes, ra->sel, ra->sel_n, ra->cur, ra->checked, dev);
    if (!ra->nodes[ra->cur].lazy && geo_dev[0]) start_geo();
    if (!evline_enabled())
        fprintf(stderr, LOG_I2 "%s поднят; маршрут выхода к нему ставит демон — без демона "
                        "таблица выхода не тронута\n", dev);
}

#ifdef STEER_HY2_INITIAL_READY_TEST
void hy2_test_state(const struct hy2_node *node) {
    g_cur = node;
    state_write();
}
void hy2_test_underlay(int silence) {
    struct pk_out o = {0};
    g_t.pool.silence_s = silence;
    underlay_setup(&o);
}
void hy2_test_ready(const struct hy2_node *node, const int *id, const char *dev) {
    struct ready_arg args = { node, id, 1, 0, 0 };
    h2_ready(&args, dev);
}
#endif

static void hy_race_start(void *arg, int id, size_t k, size_t n) {
    (void)arg; (void)id;
    h2_probe_report("running", (int)k, (int)n);
    evline_emit("node", "n", EVLINE_INT, (long)k, "total", EVLINE_INT, (long)n, (const char *)NULL);
}
static void hy_race_fail(void *arg, int id, const char *why) {
    fprintf(stderr, LOG_I2 "%s — %s\n", ((const struct hy2_node *)arg)[id].name, why);
}

/* На холодном старте гоняются только обычные узлы. Первый lazy остаётся
 * запасным. После подтверждённого отказа нужна новая проверка всех кандидатов,
 * иначе пришлось бы вслепую снова выбрать тот же недоступный узел. */
static int hy_choose(struct hy2_node *nodes, const int *sel, size_t n) {
    const char *retry = getenv("STEER_HY2_RESELECT");
    int fallback = -1, *eager = NULL;
    if (!retry || strcmp(retry, "1")) {
        for (size_t i = 0; i < n; i++) {
            if (nodes[sel[i]].lazy) { fallback = sel[i]; break; }
        }
        if (fallback >= 0) {
            eager = calloc(n, sizeof *eager);
            if (!eager) return fallback;
            size_t k = 0;
            for (size_t i = 0; i < n; i++)
                if (!nodes[sel[i]].lazy) eager[k++] = sel[i];
            sel = eager;
            n = k;
        }
    }
    int chosen = -1;
    if (n) {
        char why[256];
        struct pool_race pr = { .n = n, .ids = sel, .probe = hy_race_probe, .arg = nodes,
                                .on_start = hy_race_start, .on_fail = hy_race_fail };
        chosen = pool_race_first(&pr, why, sizeof why);
        if (chosen >= 0) fprintf(stderr, LOG_I2 "выбран %s (%s)\n", nodes[chosen].name, why);
    }
    free(eager);
    return chosen >= 0 ? chosen : fallback;
}

#ifdef STEER_HY2_INITIAL_READY_TEST
int hy2_test_choose(struct hy2_node *nodes, const int *sel, size_t n) {
    return hy_choose(nodes, sel, n);
}
#endif

int cmd_hysteria2(const struct pk_out *po) {
    if (device_name_reserved(po->tun.device))
        pk_fail(DEVICE_RESERVED_MSG, po->tun.name, po->tun.device);
    evline_open();
    size_t cnt = 0;
    struct hy2_sub_stats st;
    int rc = load_nodes(po, &cnt, &st);
    if (rc) return rc;
    const struct pk_tun *o = &g_t;
    underlay_setup(po);
    struct hy2_node *nodes = g_nodes;
    pk_missing_names(o, stderr, 0);
    if (!cnt) {
        h2_probe_report("failed", 0, 0);
        evline_emit("down", "why", EVLINE_STR, "в подписке нет пригодных узлов hysteria2",
                    (const char *)NULL);
        fprintf(stderr, LOG_W2 "в подписке нет пригодных узлов hysteria2 (пропущено %zu, чужих %zu)\n",
                st.skipped, st.foreign);
        for (size_t i = 0; i < st.reasons_n; i++)
            fprintf(stderr, LOG_W2 "  %s — узлов %zu%s%s\n", st.reasons[i].reason, st.reasons[i].count,
                    st.reasons[i].example[0] ? ", например " : "", st.reasons[i].example);
        return 1;
    }
    fprintf(stderr, LOG_I2 "узлов %zu (пропущено %zu, чужих %zu)\n", cnt, st.skipped, st.foreign);

    size_t sel_cap;
    int *sel = sel_alloc(o, cnt, &sel_cap);          /* живёт до конца процесса: его читает сторож */
    size_t sel_n = pk_node_list(o, cnt, sel, sel_cap);
    if (!sel_n) {
        h2_probe_report("no_such_node", o->chosen_n ? o->chosen[0] : -1, (int)cnt);
        evline_emit("nonode", "node", EVLINE_INT, (long)(o->chosen_n ? o->chosen[0] : -1),
                    "total", EVLINE_INT, (long)cnt, (const char *)NULL);
        fprintf(stderr, LOG_W2 "выбранных узлов нет в подписке (пригодных всего %zu) — проверьте nodes\n", cnt);
        return 1;
    }
    size_t before = sel_n;
    sel_n = exclude_filter(o, g_nodes, sel, sel_n);
    if (!sel_n) {
        h2_probe_report("all_excluded", 0, (int)before);
        evline_emit("excluded", "total", EVLINE_INT, (long)before, (const char *)NULL);
        evline_emit("down", "why", EVLINE_STR, "все узлы-кандидаты исключены exclude, exclude_name, only или only_name", (const char *)NULL);
        fprintf(stderr, LOG_W2 "все %zu узлов-кандидатов исключены exclude, exclude_name, only или only_name — проверьте "
                        "исключение и подписку\n", before);
        return 1;
    }
    int chosen = pk_node_named(o) ? sel[0] : hy_choose(nodes, sel, sel_n);
    if (chosen < 0) {
        h2_probe_report("failed", 0, (int)sel_n);
        evline_emit("down", "why", EVLINE_STR, "ни один узел подписки не отвечает", (const char *)NULL);
        fprintf(stderr, LOG_W2 "ни один узел подписки не отвечает\n");
        return 1;
    }
    static struct ready_arg ra;
    ra.nodes = nodes;
    ra.sel = sel;
    ra.sel_n = sel_n;
    ra.cur = chosen;
    ra.checked = !pk_node_named(o);
    g_cur = &nodes[chosen];

    /* Ключи пула, которые у hysteria2 есть: период проверки узла и срок простоя QUIC. Метка, таблица и
     * порт слушателя — из {conf}. */
    if (o->pool.interval_s) g_nw_period_s = o->pool.interval_s;
    return hy2_tunnel_run(&po->tun, &nodes[chosen], h2_ready, &ra);
}
