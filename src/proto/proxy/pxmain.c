/* Модуль steer-proxy: подкоманды `steer proxy`, `proxy-nodes`, `proxy-probe`. Повторяет устройство
 * vlmain.c (общее — «прочитать спеку, выбрать узел, поднять стек на пуле узлов»), различается узлом
 * и мерой. Слежка за узлами и файл состояния для status/diag — у пула (src/tunnel/pool.c). */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "proxy.h"
#include "pxdial.h"
#include "sublink.h"
#include "evline.h"
#include "jsonw.h"
#include "pool.h"
#include "poolstart.h"

#include "pktun.h"
#include "device_name.h"
#include "pxcmd.h"
#include "log.h"
#include "../whyen.h"
#undef LOG_COMP
#define LOG_COMP LC_PROXY


static struct px_node *g_nodes;

static int *sel_alloc(const struct pk_tun *o, size_t cnt, size_t *cap) {
    size_t c = cnt;
    if (o && o->nodes_n > c) c = o->nodes_n;
    *cap = c;
    int *s = calloc(c + 1, sizeof(*s));
    if (!s) pk_fail("нет памяти под список узлов");
    return s;
}

static int load_nodes_file(const char *path, enum px_proto want, size_t *cnt, struct px_sub_stats *st) {
    free(g_nodes);
    g_nodes = px_load_sub(path, want, cnt, st);
    if (!g_nodes) { log_error("cannot read %s (or it is over 64 MiB)", path); return 2; }
    return 0;
}

/* Вид выхода → протокол: «tunnel:trojan» и соседи. 0 — не протокол прокси. */
static enum px_proto proto_of_kind(const char *kind) {
    static const struct { const char *k; enum px_proto p; } K[] = {
        { "tunnel:trojan", PX_TROJAN }, { "tunnel:shadowsocks", PX_SS }, { "tunnel:socks", PX_SOCKS },
        { "tunnel:http", PX_HTTP }, { "tunnel:vmess", PX_VMESS } };
    for (size_t i = 0; i < sizeof(K) / sizeof(K[0]); i++) if (!strcmp(K[i].k, kind)) return K[i].p;
    return 0;
}

/* Выход — из {conf}: ключи вида проверены схемой манифеста, сочетания — pk_tun_check. */
static struct pk_tun g_t;
static const char *node_name_at(size_t i) { return g_nodes[i].name; }

static int load_nodes(const struct pk_out *o, size_t *cnt, struct px_sub_stats *st) {
    char err[400];
    enum px_proto want = proto_of_kind(o->kind);
    if (!want) { log_error("output %s is not a proxy protocol (kind %s)", o->tun.name, o->kind); return 2; }
    if (pk_tun_load(o, &g_t, err, sizeof err) != 0 || pk_tun_check(&g_t, err, sizeof err) != 0) {
        log_error("outputs.%s: %s", o->tun.name, log_ascii(err, "bad settings, run 'steer apply --dry-run' for the reason"));
        return 2;
    }
    /* insecure выхода — до разбора подписки: от него зависит пригодность узлов с allowInsecure
     * (общий ключ sublink.c, как у vless). */
    vless_set_insecure(g_t.insecure);
    if (g_t.insecure)
        log_warn("output %s: insecure, certificates of nodes with security=tls are NOT checked", o->tun.name);
    int rc = load_nodes_file(g_t.sub_file, want, cnt, st);
    if (!rc) pk_nodes_resolve(&g_t, *cnt, node_name_at);
    return rc;
}

/* Метка сокетов к узлам — до соединения (как у vless): проба и туннель идут одним путём (over). */
static void underlay_setup(const struct pk_out *o) {
    transport_set_sock_mark(pk_sock_mark(o), o && o->sock_mark_required);
}

/* x — исключение выхода; NULL — перечень по файлу. cc и excluded — как у vless (vlmain.c). */
static void node_json(const struct px_node *n, int index, const struct node_exclude *x) {
    printf("{\"index\":%d,\"name\":", index);
    jsonw_str(stdout, n->name);
    printf(",\"host\":");
    jsonw_str(stdout, n->vn.host);
    printf(",\"port\":%u,\"type\":", n->vn.port);
    jsonw_str(stdout, px_proto_name(n->proto));
    printf(",\"security\":");
    jsonw_str(stdout, n->vn.security[0] ? n->vn.security : "none");
    printf(",\"transport\":");
    jsonw_str(stdout, n->vn.type[0] ? n->vn.type : "tcp");
    /* Для бейджей конфигурации — только у тех узлов, где поле что-то значит, поэтому прежние поля
     * прежних узлов не меняются. method — шифр shadowsocks; cipher — шифр тела vmess (scy: auto,
     * aes-128-gcm, chacha20-poly1305); fp — отпечаток браузера в ClientHello у узлов с TLS/Reality;
     * insecure — узел TLS несёт allowInsecure (в перечне он есть лишь при insecure выхода или
     * `--insecure` по файлу, и сертификат его не проверяется). */
    if (n->proto == PX_SS) { printf(",\"method\":"); jsonw_str(stdout, px_ss_method_name(n->ss_method)); }
    if (n->proto == PX_VMESS) { printf(",\"cipher\":"); jsonw_str(stdout, px_vmess_sec_name(n->vmess_sec)); }
    if (n->vn.fp[0] && n->vn.security[0] && strcmp(n->vn.security, "none") != 0) {
        printf(",\"fp\":"); jsonw_str(stdout, n->vn.fp);
    }
    if (n->vn.allow_insecure && !strcmp(n->vn.security, "tls")) printf(",\"insecure\":true");
    char cc[3];
    if (node_cc(n->name, cc)) { printf(",\"cc\":"); jsonw_str(stdout, cc); }
    if (node_excluded(x, n->name)) printf(",\"excluded\":true");
    printf("}");
}

/* exclude, exclude_name (proxy_cfg.excl): исключённые уходят из кандидатов, номера не сдвигаются.
 * Одна функция на подъём и на `proxy-probe`. */
/* Проверка узла наперегонки (pool_race_first, I-535). Рукопожатие в мс несёт строка why. */
static struct pool_start_checks startup;
static int px_race_probe(void *arg, int id, char *why, size_t n) {
    pool_start_check(&startup);
    int hs = 0;
    int rc = px_probe(&((const struct px_node *)arg)[id], 8, why, n, &hs, NULL);
    if (rc == 0) snprintf(why, n, "рукопожатие %d мс", hs);
    return rc;
}
static size_t exclude_filter(const struct pk_tun *o, const struct px_node *nodes, int *sel, size_t n) {
    if (!o) return n;
    size_t k = 0;
    for (size_t i = 0; i < n; i++)
        if (!node_excluded(&o->excl, nodes[sel[i]].name)) sel[k++] = sel[i];
    return k;
}

static void skipped_json(const struct px_sub_stats *st) {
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

int cmd_proxy_nodes(const struct pk_out *po, const char *out_name, int insecure) {
    const struct pk_tun *o = NULL;
    size_t cnt = 0;
    struct px_sub_stats st;
    int by_file = out_name && out_name[0] == '/';
    /* Пригодность узла TLS с allowInsecure решает insecure выхода (общий ключ sublink.c, как у vless);
     * без выхода — `--insecure`, тем же вызовом до того же разбора, что в load_nodes. Номера по файлу
     * с флагом поэтому совпадают с номерами выхода с `insecure: true` (у файла — сквозные по пяти
     * протоколам, у выхода — внутри его протокола: порядок внутри протокола один и тот же). */
    if (by_file) vless_set_insecure(insecure);
    if (!by_file && !po) { fprintf(stderr, "steer: выход %s: нужен --conf (steer proxy-nodes зовёт ядро)\n",
                                   out_name); return 2; }
    int rc = by_file ? load_nodes_file(out_name, 0, &cnt, &st) : load_nodes(po, &cnt, &st);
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
    for (size_t i = 0; i < cnt; i++) { if (i) putchar(','); node_json(&g_nodes[i], (int)i, o ? &o->excl : NULL); }
    printf("]");
    pk_missing_names(o, stdout, 1);
    skipped_json(&st);
    printf("}\n");
    return 0;
}

int cmd_proxy_probe(const struct pk_out *po, const char *out_name, int node, int timeout_s,
                    int insecure) {
    const struct pk_tun *o = NULL;
    size_t cnt = 0;
    struct px_sub_stats st;
    int by_file = out_name && out_name[0] == '/';
    if (by_file) vless_set_insecure(insecure);         /* как у proxy-nodes: номера те же */
    if (!by_file && !po) { fprintf(stderr, "steer: выход %s: нужен --conf (steer proxy-probe зовёт ядро)\n",
                                   out_name); return 2; }
    int rc = by_file ? load_nodes_file(out_name, 0, &cnt, &st) : load_nodes(po, &cnt, &st);
    if (rc) return rc;
    if (!by_file) o = &g_t;
    underlay_setup(by_file ? NULL : po);
    if (!cnt) {
        printf("{\"ok\":false,\"error\":\"в подписке нет пригодных узлов\",\"skipped\":%zu,\"foreign\":%zu",
               st.skipped, st.foreign);
        pk_missing_names(o, stdout, 1);
        skipped_json(&st);
        printf("}\n");
        return 1;
    }
    if (node >= (int)cnt) { printf("{\"ok\":false,\"error\":\"узла %d нет, всего %zu\"}\n", node, cnt); return 1; }
    size_t cap;
    int *sel = sel_alloc(o, cnt, &cap);
    size_t sel_n = 0;
    if (node >= 0) { sel[0] = node; sel_n = 1; }
    else if (by_file) { for (size_t i = 0; i < cnt; i++) sel[sel_n++] = (int)i; }
    else {
        sel_n = pk_node_list(o, cnt, sel, cap);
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
        int hs = -1, ttfb = -1;
        int pr = px_probe(&g_nodes[i], timeout_s > 0 ? timeout_s : 8, why, sizeof(why), &hs, &ttfb);
        if (k) putchar(',');
        printf("{\"index\":%zu,\"name\":", i);
        jsonw_str(stdout, g_nodes[i].name);
        printf(",\"type\":");
        jsonw_str(stdout, px_proto_name(g_nodes[i].proto));
        printf(",\"ok\":%s,\"handshake_ms\":%d,\"ttfb_ms\":%d,\"why\":", pr == 0 ? "true" : "false", hs, ttfb);
        jsonw_str(stdout, why);
        printf("}");
        if (pr == 0) { found = (int)i; if (node < 0) break; }
    }
    printf("],\"working\":%d}\n", found);
    return found >= 0 ? 0 : 1;
}

/* Файл состояния (proxy-<выход>, status и diag) и слежку за узлами ведёт пул узлов выхода
 * (src/tunnel/pool.c): N активных узлов сразу, проверка каждого, замена мёртвого без перезапуска
 * процесса. Прежде здесь жили своя слежка за одним узлом (копия vlwatch.c) и поток, переписывавший
 * файл состояния раз в три секунды. */

/* ---- подъём -------------------------------------------------------------------------------- */

/* Ход перебора — в файл состояния выхода, пока его не переписал пул (как у vless). */
static void px_probe_report(const char *state, int node, int total) {
    char j[160];
    snprintf(j, sizeof j, "{\"pid\":%ld,\"up\":false,\"probe\":{\"state\":\"%s\",\"node\":%d,\"total\":%d}}",
             (long)getpid(), state, node, total);
    pk_status_write(pk_out(), j);
}

/* Устройство поднято: up демону и слежку завёл пул; здесь — только строка о маршруте без демона. */
static void px_ready(void *arg, const char *dev) {
    (void)arg;
    if (!evline_enabled())
        log_info("%s is up, the daemon sets the route to it", dev);
}

/* Узел глазами пула: проверка — та же px_probe, что при подъёме и у `proxy-probe`. */
static int px_pool_probe(const void *node, int timeout_s, char *why, size_t why_n) {
    int hs;
    return px_probe(node, timeout_s, why, why_n, &hs, NULL);
}
static const char *px_pool_name(const void *node) { return ((const struct px_node *)node)->name; }

static void px_race_start(void *arg, int id, size_t k, size_t n) {
    startup.phase = POOL_START_LAUNCH;
    (void)arg; (void)id;
    px_probe_report("running", (int)k, (int)n);
    evline_emit("node", "n", EVLINE_INT, (long)k, "total", EVLINE_INT, (long)n, (const char *)NULL);
}
static void px_race_fail(void *arg, int id, const char *why) {
    log_info("node %s: %s", ((const struct px_node *)arg)[id].name, why_en(why));
}

int cmd_proxy(const struct pk_out *po) {
    if (device_name_reserved(po->tun.device))
        pk_fail(DEVICE_RESERVED_MSG, po->tun.name, po->tun.device);
    evline_open();
    const char *out_name = po->tun.name;
    size_t cnt = 0;
    struct px_sub_stats st;
    int rc = load_nodes(po, &cnt, &st);
    if (rc) return rc;
    const struct pk_tun *o = &g_t;
    underlay_setup(po);
    /* insecure — в diag ядра, как у vless (main_vless.c). */
    static char *diag;
    if (g_t.insecure) {
        char what[160];
        snprintf(what, sizeof(what), "выход %.40s: сертификат узла не проверяется", out_name);
        pk_diag_json(&diag, "insecure", "warn", what,
                     "у выхода стоит insecure: цепочку, имя и срок сертификата узла (security=tls) никто не "
                     "сверяет — уберите ключ");
    }
    struct px_node *nodes = g_nodes;
    pk_missing_names(o, stderr, 0);
    if (!cnt) {
        px_probe_report("failed", 0, 0);
        evline_emit("down", "why", EVLINE_STR, "в подписке нет пригодных узлов", (const char *)NULL);
        log_error("no usable nodes in the subscription (skipped %zu, other protocols %zu)", st.skipped,
                  st.foreign);
        for (size_t i = 0; i < st.reasons_n; i++)
            log_warn("nodes skipped: %zu%s%s; the reason is in 'steer proxy-nodes OUTPUT'", st.reasons[i].count,
                     st.reasons[i].example[0] ? ", for example " : "", st.reasons[i].example);
        return 1;
    }
    log_info("nodes: %zu (skipped %zu, other protocols %zu)", cnt, st.skipped, st.foreign);
    size_t cap;
    int *sel = sel_alloc(o, cnt, &cap);
    size_t sel_n = pk_node_list(o, cnt, sel, cap);
    if (!sel_n) {
        px_probe_report("no_such_node", o->chosen_n ? o->chosen[0] : -1, (int)cnt);
        evline_emit("nonode", "node", EVLINE_INT, (long)(o->chosen_n ? o->chosen[0] : -1),
                    "total", EVLINE_INT, (long)cnt, (const char *)NULL);
        log_error("none of the selected nodes is in the subscription (%zu usable in total), check nodes", cnt);
        return 1;
    }
    size_t before = sel_n;
    sel_n = exclude_filter(o, nodes, sel, sel_n);
    if (!sel_n) {
        px_probe_report("all_excluded", 0, (int)before);
        evline_emit("excluded", "total", EVLINE_INT, (long)before, (const char *)NULL);
        evline_emit("down", "why", EVLINE_STR, "все узлы-кандидаты исключены exclude, exclude_name, only или only_name", (const char *)NULL);
        log_error("all %zu candidate nodes are excluded by exclude, exclude_name, only or only_name; check them "
                  "and the subscription", before);
        return 1;
    }
    int chosen = -1;
    if (pk_node_named(o)) chosen = sel[0];
    else {
        /* Кандидаты — наперегонки (pool_race_first, I-535), как у VLESS. */
        char why[256];
        struct pool_race pr = { .n = sel_n, .ids = sel, .probe = px_race_probe, .arg = nodes,
                                .on_start = px_race_start, .on_fail = px_race_fail };
        chosen = pool_race_first(&pr, why, sizeof why);
        if (chosen >= 0) log_info("node %s chosen (%s)", nodes[chosen].name, why_en(why));
    }
    if (chosen < 0) {
        px_probe_report("failed", 0, (int)sel_n);
        char msg[POOL_START_REASON_CAP];
        const char *reason = pool_start_down(&startup, sel_n, msg);
        evline_emit("down", "why", EVLINE_STR, reason, (const char *)NULL);
        log_error("no node chosen: %s", why_en(reason));
        return 1;
    }
    /* Пул узлов (src/tunnel/pool.c), как у vless: первый активный — выбранный здесь, остальные
     * `active - 1` пул найдёт среди кандидатов сам. */
    static struct pool_proto proto;
    static char extra[48];
    snprintf(extra, sizeof extra, "\"protocol\":\"%s\"", px_proto_name(nodes[chosen].proto));
    proto.ops = px_dialer_for(nodes[chosen].proto);
    proto.probe = px_pool_probe;
    proto.name = px_pool_name;
    proto.tag = "proxy";
    proto.extra = extra;
    static struct pool_cfg pc;
    const struct pk_pool *tp = &o->pool;
    pc.proto = &proto;
    pc.nodes = nodes;
    pc.stride = sizeof(*nodes);
    pc.sel = sel;
    pc.sel_n = sel_n;
    pc.first = chosen;
    pc.checked = !pk_node_named(o);
    pc.active = tp->active ? tp->active : 1;
    pc.by = tp->by;
    pc.pick = tp->pick;
    pc.tolerance_ms = tp->tol_set ? tp->tolerance_ms : -1;
    pc.interval_s = tp->interval_s;         /* 0 — умолчание пула: у pick: latency своё */
    pc.silence_s = tp->silence_s < 0 ? 0 : tp->silence_s ? tp->silence_s : POOL_SILENCE_S;
    pc.out = out_name;
    pc.diag = diag;
    /* Метка, таблица и порт слушателя — из {conf}. */
    return px_tunnel_run(&po->tun, &pc, px_ready, NULL);
}
