/* МОДЕЛЬ → СПЕКА v2 (`steer spec convert`; docs/architecture.md, раздел 3; docs/spec-v2.md).
 *
 * Печатает модель — какой бы спекой она ни была прочитана — спекой v2 в стиле примера раздела 3:
 * разделы в том же порядке (version, lan, clients, lists, outputs, dns, rules), сущность — одной
 * строкой в потоковой записи `имя: { ключ: значение }`, имена выровнены. Главное назначение —
 * перевод v1: модель, собранная переводчиком v1 (model/v1.c), печатается так, что разбор v2
 * (model/v2.c) даёт из напечатанного тот же набор правил до байта (стенд tests/v2match.sh).
 *
 * ЧТО ПРИДУМЫВАЕТСЯ ПРИ ПЕРЕВОДЕ. У v1 клиенты и списки безымянные (по одному на канал), а пул
 * `devices` — группа из безымянных членов. В v2 всё названо, поэтому:
 *   - клиент и список канала получают имя канала, если оно годится в идентификатор (name_ok, до
 *     24 байт), иначе `rule<N>`; совпадение имён — суффикс `-2`, `-3`…;
 *   - список «весь трафик» без сужения печатается как `to: all`, с сужением — списком `all: true`;
 *   - член пула становится выходом kind: interface с именем `<группа>.<устройство>`. Такие выходы
 *     печатаются ПОСЛЕ всех выходов спеки: реестр раздаёт метки по порядку выходов, и прежние
 *     выходы сохраняют прежние метки;
 *   - ключи видов печатает вид (kind_ops.keys_of — обратное его разбору), выведенные из имени
 *     умолчания (путь conf, имя устройства) не печатаются. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "spec.h"
#include "awg.h"
#include "plugin.h"
#include "ynode.h"
#include "v2.h"

/* ---- скаляры ------------------------------------------------------------------------------- */

/* Годится ли строка в скаляр без кавычек: буквы, цифры и немного знаков, без пробелов и
 * служебных символов YAML, и не слово, которое YAML 1.1 прочёл бы логическим значением. */
static int json_plain_number(const char *s);

static int plain_ok(const char *s) {
    static const char *const RESERVED[] = { "true", "false", "null", "yes", "no", "on", "off", "y",
                                            "n", "~", NULL };
    if (!*s || *s == '-' || *s == ':' || *s == '.' || *s == '@' || json_plain_number(s)) return 0;
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '_' || c == '.' || c == '/' || c == '-' || c == '+' || c == '@' || c == ':'))
            return 0;
    }
    if (s[strlen(s) - 1] == ':') return 0;
    for (size_t i = 0; RESERVED[i]; i++)
        if (!strcasecmp(s, RESERVED[i])) return 0;
    return 1;
}

static void yq(FILE *f, const char *s) {
    if (plain_ok(s)) { fputs(s, f); return; }
    fputc('"', f);
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') fputc('\\', f);
        fputc(*p, f);
    }
    fputc('"', f);
}

/* Разделитель ключей внутри `{ … }`: перед первым — ничего. */
struct flow { FILE *f; int n; };

static void fk(struct flow *w, const char *key) {
    fprintf(w->f, "%s%s: ", w->n++ ? ", " : "", key);
}

static void fs(struct flow *w, const char *key, const char *v) {
    fk(w, key);
    yq(w->f, v);
}

static void fseq(struct flow *w, const char *key, const char *const *v, size_t n) {
    fk(w, key);
    fputc('[', w->f);
    for (size_t i = 0; i < n; i++) {
        if (i) fputs(", ", w->f);
        yq(w->f, v[i]);
    }
    fputc(']', w->f);
}

/* Перечень из массива строк одинаковой ширины (`char (*)[stride]` спеки): без промежуточного
 * массива указателей. */
static void fseq_s(struct flow *w, const char *key, const char *base, size_t stride, size_t n) {
    fk(w, key);
    fputc('[', w->f);
    for (size_t i = 0; i < n; i++) {
        if (i) fputs(", ", w->f);
        yq(w->f, base + i * stride);
    }
    fputc(']', w->f);
}

/* Имена выходов по номеру, каким его хранит модель: именованные — [0, named), безымянные члены
 * пулов (SPEC_ANON_BASE + k) — следом. */
struct onames { const char (*v)[32]; size_t named; };
static const char *oname_of(const struct onames *on, size_t idx) {
    return on->v[idx >= SPEC_ANON_BASE ? on->named + (idx - SPEC_ANON_BASE) : idx];
}

/* Апстрим DNS одним отображением `{ url: …, out: …, ips: […], bootstrap: […] }`, группа серверов —
 * `{ servers: […], mode: … }` (mode печатается всегда: умолчание failover в спеке не очевидно). */
static void dns_up_flow(FILE *f, const struct spec *s, const struct spec_dns_up *u,
                        const struct onames *oname) {
    struct flow w = { f, 0 };
    fputs("{ ", f);
    if (u->grp) {
        fk(&w, "servers");
        fputc('[', f);
        for (size_t k = 0; k < u->mem_n; k++) {
            if (k) fputs(", ", f);
            yq(f, s->dns.up[u->mem[k]].name);
        }
        fputc(']', f);
        fs(&w, "mode", u->grp == DNSG_RACE ? "race" : "failover");
        fputs(" }", f);
        return;
    }
    fs(&w, "url", u->url);
    if (u->out >= 0) fs(&w, "out", oname_of(oname, (size_t)u->out));
    if (u->ips_n) fseq_s(&w, "ips", u->ips[0], sizeof(u->ips[0]), u->ips_n);
    if (u->boot_n) fseq_s(&w, "bootstrap", u->boot[0], sizeof(u->boot[0]), u->boot_n);
    if (u->frag) { fk(&w, "fragment"); fputs("true", f); }
    fputs(" }", f);
}

/* ---- имена ----------------------------------------------------------------------------------- */

struct names { char (*v)[32]; size_t n, cap; int oom; };

static int name_used(const struct names *ns, const char *s) {
    for (size_t i = 0; i < ns->n; i++) if (!strcmp(ns->v[i], s)) return 1;
    return 0;
}

/* Свободное имя из base (с суффиксом при совпадении); reserved — занятое словом формата. */
static void name_take(struct names *ns, const char *base, const char *reserved, char *dst) {
    char b[32];
    snprintf(b, sizeof(b), "%.31s", base);
    snprintf(dst, 32, "%s", b);
    /* Суффикс — полным числом, а не k % 1000: на тысяче занятых имён с общим началом остаток
     * возвращался к уже занятым, и цикл не кончался (I-543). Основа ужимается ровно настолько,
     * чтобы с суффиксом в 32 байта (с нулём) помещались все его цифры. */
    for (int k = 2; name_used(ns, dst) || (reserved && !strcmp(dst, reserved)); k++) {
        int digits = 1;
        for (int t = k; t >= 10; t /= 10) digits++;
        int keep = 30 - digits;                 /* 32 - ноль - дефис - цифры */
        snprintf(dst, 32, "%.*s-%d", keep, b, k);
    }
    if (ns->n == ns->cap) {
        size_t nc = ns->cap ? ns->cap * 2 : 32;
        char (*nv)[32] = realloc(ns->v, nc * sizeof(*nv));
        if (!nv) { ns->oom = 1; return; }
        ns->v = nv;
        ns->cap = nc;
    }
    snprintf(ns->v[ns->n++], 32, "%s", dst);
}

/* Имя, которое сущность правила получит от правила: имя канала, если годится, иначе rule<N>. */
static void rule_base(const struct spec *s, size_t ri, char *dst, size_t n) {
    const char *rn = s->rule[ri].name;
    if (name_ok(rn) && strlen(rn) <= 24) snprintf(dst, n, "%s", rn);
    else snprintf(dst, n, "rule%zu", ri + 1);
}

/* Ширина имени в тексте — с кавычками, если без них нельзя. */
static size_t yq_len(const char *s) { return strlen(s) + (plain_ok(s) ? 0 : 2); }

static size_t width(const char (*v)[32], size_t n, const unsigned char *show) {
    size_t w = 0;
    for (size_t i = 0; i < n; i++)
        if ((!show || show[i]) && yq_len(v[i]) > w) w = yq_len(v[i]);
    return w;
}

static void key_pad(FILE *f, const char *name, size_t w) {
    fputs("  ", f);
    yq(f, name);
    fputc(':', f);
    for (size_t i = yq_len(name); i < w + 1; i++) fputc(' ', f);
}

/* ---- разделы --------------------------------------------------------------------------------- */

/* Записи клиента: адреса, MAC, приложения телефона (uid:N[-M]) и self. */
static void client_flow(FILE *f, const struct spec_client *c) {
    /* В одном клиенте записи одного вида. Печатаем сразу, без трёх временных массивов. */
    struct flow w = { f, 0 };
    fputs("{ ", f);
    if (c->from_n && !strcmp(c->from[0], "self")) {
        fk(&w, "self");
        fputs("true", f);
    } else if (c->from_n) {
        int mac = spec_is_mac(c->from[0]), uid = from_is_local(c->from[0]);
        fk(&w, mac ? "mac" : uid ? "uid" : "addr");
        fputc('[', f);
        for (size_t i = 0; i < c->from_n; i++) {
            const char *v = c->from[i];
            if (i) fputs(", ", f);
            if (mac && spec_is_mac(v)) {
                /* v1 допускает и одну цифру в октете, v2 требует две. */
                for (const char *p = v; *p; p++) {
                    if ((p == v || p[-1] == ':') && (p[1] == ':' || !p[1])) fputc('0', f);
                    fputc(*p, f);
                }
            } else if (uid && !strncmp(v, "uid:", 4)) yq(f, v + 4);
            else yq(f, v);
        }
        fputc(']', f);
    }
    fputs(" }", f);
}

/* ПУТИ — АБСОЛЮТНЫМИ. У v1 относительный путь — от рабочего каталога движка, у v2 — от каталога
 * файла спеки (v2.c, path_of); напечатать его как есть значило бы сменить файл. */
static const char *absp(char *buf, size_t n, const char *p) {
    char cwd[512];
    if (p[0] == '/' || !getcwd(cwd, sizeof(cwd))) return p;
    snprintf(buf, n, "%.511s/%.255s", cwd, p);
    return buf;
}

static void fpaths(struct flow *w, const char *key, const char *const *v, size_t n) {
    /* Путь за путём, без массива промежуточных строк: их число не ограничено. */
    fk(w, key);
    fputc('[', w->f);
    for (size_t i = 0; i < n; i++) {
        char b[800];
        if (i) fputs(", ", w->f);
        yq(w->f, absp(b, sizeof(b), v[i]));
    }
    fputc(']', w->f);
}

static void fpath(struct flow *w, const char *key, const char *v) {
    char b[800];
    fs(w, key, absp(b, sizeof(b), v));
}

static void list_flow(FILE *f, const struct spec_list *l) {
    struct flow w = { f, 0 };
    fputs("{ ", f);
    if (l->all) { fk(&w, "all"); fputs("true", f); }
    if (l->srs_n) fpaths(&w, "srs", l->srs_files, l->srs_n);
    if (l->prefixes_n) fpaths(&w, "prefixes_file", l->prefixes_files, l->prefixes_n);
    if (l->domains_n) fpaths(&w, "domains_file", l->domains_files, l->domains_n);
    if (l->l4.proto != CH_PROTO_ANY) fs(&w, "proto", l->l4.proto == CH_PROTO_TCP ? "tcp" : "udp");
    if (l->l4.override_port) { fk(&w, "override_port"); fprintf(f, "%u", l->l4.override_port); }
    if (l->l4.ports_n) {
        fk(&w, "ports");
        fputc('[', f);
        for (size_t i = 0; i < l->l4.ports_n; i++) {
            const struct port_range *r = &l->l4.ports[i];
            if (r->lo == r->hi) fprintf(f, "%s%u", i ? ", " : "", r->lo);
            else fprintf(f, "%s%u-%u", i ? ", " : "", r->lo, r->hi);
        }
        fputc(']', f);
    }
    fputs(" }", f);
}

static const char *on_fail_name(enum on_fail f) {
    return f == FAIL_DIRECT ? "direct" : f == FAIL_ZAPRET ? "zapret" : "drop";
}

static void json_qstr(FILE *f, const char *s);

/* Кавычки существенны: тег "123" остаётся строкой при convert и convert --json. */
static void ftags(struct flow *w, const char *key, struct tag_list tags) {
    fk(w,key);
    fputc('[',w->f);
    for (size_t i=0; i<tags.n; i++) {
        if (i) fputs(", ",w->f);
        json_qstr(w->f,tags.v[i]);
    }
    fputc(']',w->f);
}

/* Узел JSON ключей вида плагина — потоковым YAML: простой скаляр как есть, остальные строки в
 * кавычках (строка «5» не должна стать числом). */
static void flow_node(FILE *f, const struct ynode *n) {
    if (n->kind == YN_SCALAR) {
        /* Простой скаляр — как есть; строка в кавычках — без них, если читается обратно строкой
         * (не числом и не словом YAML): «abc», «sub/x» — так, «5» и «true» — в кавычках. */
        int plain_str = n->style != YS_PLAIN && plain_ok(n->str) && n->str[0] != '@' &&
                        !((n->str[0] >= '0' && n->str[0] <= '9') || n->str[0] == '+');
        if (n->style == YS_PLAIN || plain_str) fputs(n->str, f);
        else json_qstr(f, n->str);
    } else if (n->kind == YN_SEQ) {
        fputc('[', f);
        for (size_t i = 0; i < n->len; i++) {
            if (i) fputs(", ", f);
            flow_node(f, ynode_at(n, i));
        }
        fputc(']', f);
    } else {
        fputs("{ ", f);
        for (size_t i = 0; i < ynode_len(n); i++) {
            if (i) fputs(", ", f);
            json_qstr(f, ynode_key_at(n, i)->str);
            fputs(": ", f);
            flow_node(f, ynode_val_at(n, i));
        }
        fputs(" }", f);
    }
}

/* Выход вида плагина (и недоступного вида — его ключи записаны как есть): вид и ключи из keys_json.
 * Имя вида — как в манифесте: «tunnel:vless» пишется kind: tunnel, protocol: vless. */
static int plugin_flow(struct flow *w, const struct output *o, struct err *e) {
    const struct kind_ops *k = kind_of(o);
    const char *name = k == &kind_unavail ? (o->plg.shown ? o->plg.shown : "unavail")
                                          : k->plugin->name;
    if (!strncmp(name, "tunnel:", 7)) {
        fs(w, "kind", "tunnel");
        fs(w, "protocol", name + 7);
    } else fs(w, "kind", name);
    char dflt[32];
    awg_default_ifname(o->name, dflt, sizeof(dflt));
    if (out_has_device(o) && o->device[0] && strcmp(o->device, dflt) != 0) fs(w, "device", o->device);
    if (!o->plg.keys_json) return 0;
    struct err pe = {0};
    struct ydoc *d = ydoc_parse_buf(o->plg.keys_json, strlen(o->plg.keys_json), "keys", &pe);
    if (!d) { if (e) *e = pe; return -1; }
    const struct ynode *r = ydoc_root(d);
    if (!r || r->kind != YN_MAP) {
        ydoc_free(d);
        return e ? err_set(e, "выход %s: ключи вида должны быть отображением", o->name) : -1;
    }
    for (size_t i = 0; i < ynode_len(r); i++) {
        fk(w, ynode_key_at(r, i)->str);
        flow_node(w->f, ynode_val_at(r, i));
    }
    ydoc_free(d);
    return 0;
}

static int output_flow(FILE *f, struct err *e, const struct output *o, const struct onames *oname) {
    const struct kind_ops *k = kind_of(o);
    const struct group_cfg *g = out_group(o);
    struct flow w = { f, 0 };
    fputs("{ ", f);
    if (o->tags.n) ftags(&w, "tags", o->tags);
    if (g) {
        static const char *const PICK[] = { "order", "latency", "manual", "balance" };
        fs(&w, "kind", "group");
        fs(&w, "pick", PICK[g->pick]);
        if (g->members_tags.n) ftags(&w, "members_tags", g->members_tags);
        size_t explicit_n = g->members_tags.n ? g->explicit_n : g->members_n;
        fk(&w, "members");
        fputc('[', f);
        for (size_t i = 0; i < explicit_n; i++) {
            if (i) fputs(", ", f);
            yq(f, oname_of(oname, g->members[i]));
        }
        fputc(']', f);
        if (g->pick == PICK_MANUAL && g->def >= 0 && (size_t)g->def < g->members_n)
            fs(&w, "default", oname_of(oname, g->members[g->def]));
        if (g->pick == PICK_LATENCY && g->lat_tolerance_ms >= 0) {   /* ноль — заданный допуск, а не «нет» */
            fk(&w, "tolerance");
            fprintf(f, "%d", g->lat_tolerance_ms);
        }
        if (g->pick == PICK_LATENCY && g->lat_interval_s) {
            fk(&w, "interval");
            fprintf(f, "%d", g->lat_interval_s);
        }
        if (g->pick == PICK_LATENCY && g->url[0]) fs(&w, "url", g->url);
        if (g->pick == PICK_LATENCY && g->idle_timeout_s >= 0) {
            fk(&w, "idle_timeout");
            fprintf(f, "%d", g->idle_timeout_s);
        }
        if (g->ccsel.only_n) fseq_s(&w, "only", g->ccsel.only[0], 3, g->ccsel.only_n);
        if (g->ccsel.cc_n) fseq_s(&w, "exclude", g->ccsel.cc[0], 3, g->ccsel.cc_n);
        int weighted = 0;
        for (size_t i = 0; i < explicit_n; i++)
            if (g->weight[i] > 1) weighted = 1;
        if (g->pick == PICK_BALANCE && weighted) {
            fk(&w, "weights");
            fputc('[', f);
            for (size_t i = 0; i < explicit_n; i++)
                fprintf(f, "%s%u", i ? ", " : "", g->weight[i] ? g->weight[i] : 1u);
            fputc(']', f);
        }
        if (g->pick == PICK_BALANCE && g->by != BY_CONNECTION) fs(&w, "by", group_by_name(g->by));
    } else if (k->plugin || k == &kind_unavail) {
        if (plugin_flow(&w, o, e)) return -1;
    } else {
        struct out_keys kk;
        memset(&kk, 0, sizeof(kk));
        kk.v2 = 1;
        if (k->keys_of) k->keys_of(o, &kk);
        fs(&w, "kind", k->name);
        if (out_has_device(o) && o->device[0] && !kk.device_derived) fs(&w, "device", o->device);
        if (kk.userspace[0]) fs(&w, "userspace", kk.userspace);
        if (kk.conf[0]) fpath(&w, "conf", kk.conf);
        if (kk.opts_file[0]) fpath(&w, "strategy", kk.opts_file);
        if (kk.obfs.on) {
            char sv[96], lv[96];
            snprintf(sv, sizeof(sv), "%s:%d", kk.obfs.server, kk.obfs.server_port);
            snprintf(lv, sizeof(lv), "%s:%d", kk.obfs.listen, kk.obfs.listen_port);
            fk(&w, "obfs");
            struct flow ow = { f, 0 };
            fputs("{ ", f);
            fs(&ow, "server", sv);
            fs(&ow, "listen", lv);
            fputs(" }", f);
        }
    }
    if (o->over[0]) fs(&w, "over", o->over);
    if (o->on_fail != FAIL_DROP) fs(&w, "on_fail", on_fail_name(o->on_fail));
    /* Ключ ipv6 (шаг 8 выпуска 1.10) — как записан, а prefix — только записанный: выведенный из
     * адресов раздачи — состояние, а не настройка. Спека v1 ключа не знает, и её перевод печатается
     * прежним текстом. */
    if (o->ipv6 != OUT_V6_KIND) {
        static const char *const V6[] = { "", "routed", "nat", "off" };
        fs(&w, "ipv6", V6[o->ipv6]);
        if (o->ipv6 == OUT_V6_ROUTED && o->v6pfx_given) {
            char p[64];
            v6pfx_str(&o->v6pfx, p, sizeof(p));
            fs(&w, "prefix", p);
        }
    }
    fputs(" }", f);
    return 0;
}

/* Рабочие таблицы печати: имена всех сущностей модели — выходы (именованные и безымянные члены),
 * клиенты, списки. По числу сущностей спеки, а не на предельное число. */
struct pv2 {
    char (*oname)[32], (*cname)[32], (*lname)[32];
    unsigned char *cshow, *lshow;
    struct names on, cn, ln;
    size_t *anon_order;
};

static int spec_print_v2_body(FILE *f, const struct spec *s, struct err *e, struct pv2 *pv);

int spec_print_v2(FILE *f, const struct spec *s, struct err *e) {
    struct pv2 pv;
    memset(&pv, 0, sizeof(pv));
    pv.oname = calloc(s->out_n + s->anon_n + 1, sizeof(*pv.oname));
    pv.cname = calloc(s->client_n + 1, sizeof(*pv.cname));
    pv.lname = calloc(s->list_n + 1, sizeof(*pv.lname));
    pv.cshow = calloc(s->client_n + 1, 1);
    pv.lshow = calloc(s->list_n + 1, 1);
    pv.anon_order = calloc(s->anon_n + 1, sizeof(*pv.anon_order));
    int rc = -1;
    if (pv.oname && pv.cname && pv.lname && pv.cshow && pv.lshow && pv.anon_order)
        rc = spec_print_v2_body(f, s, e, &pv);
    else if (e) err_set(e, "%s", "недостаточно памяти для печати спеки");
    free(pv.oname); free(pv.cname); free(pv.lname); free(pv.cshow); free(pv.lshow);
    free(pv.anon_order); free(pv.on.v); free(pv.cn.v); free(pv.ln.v);
    return rc;
}

static int spec_print_v2_body(FILE *f, const struct spec *s, struct err *e, struct pv2 *pv) {
    char (*oname)[32] = pv->oname, (*cname)[32] = pv->cname, (*lname)[32] = pv->lname;
    unsigned char *cshow = pv->cshow, *lshow = pv->lshow;
    struct names *on = &pv->on, *cn = &pv->cn, *ln = &pv->ln;
    size_t *anon_order = pv->anon_order;
    struct onames onm = { (const char (*)[32])oname, s->out_n };

    for (size_t i = 0; i < s->out_n; i++) {
        const char *origin = out_derived_from(&s->out[i]);
        if (origin) snprintf(oname[i], sizeof oname[i], "%s", origin);
        else name_take(on, s->out[i].name, NULL, oname[i]);
    }
    /* Члены пулов — после именованных, в порядке групп. Имя члена лежит в oname за именованными
     * (oname_of): позиция = out_n + номер в sp->anon. */
    size_t anon_n = 0;
    for (size_t i = 0; i < s->out_n; i++) {
        const struct group_cfg *g = out_group(&s->out[i]);
        for (size_t k = 0; g && k < g->members_n; k++) {
            size_t m = g->members[k];
            if (spec_is_named(m)) continue;
            size_t slot = s->out_n + (m - SPEC_ANON_BASE);
            if (oname[slot][0]) continue;
            char base[64];
            snprintf(base, sizeof(base), "%.15s.%.15s", s->out[i].name, spec_out(s, m)->device);
            if (!name_ok(base)) {
                if (e) err_set(e, "выход %s: имя члена группы не складывается из имени и устройства",
                               s->out[i].name);
                return -1;
            }
            name_take(on, base, NULL, oname[slot]);
            anon_order[anon_n++] = slot;
        }
    }
    /* Клиенты и списки: свои имена (спека v2) или имя правила, которое на них ссылается первым. */
    for (size_t i = 0; i < s->client_n; i++)
        if (s->client[i].name[0]) { name_take(cn, s->client[i].name, "lan", cname[i]); cshow[i] = 1; }
    for (size_t i = 0; i < s->list_n; i++)
        if (s->list[i].name[0] && !s->list[i].l4.quic_block && !s->list[i].l4.torrent) {
            name_take(ln, s->list[i].name, "all", lname[i]);
            lshow[i] = 1;
        }
    /* Копия списка под `quic: block` или `torrent` носит имя оригинала (v2.c, rule_list_clone) и в
     * спеке не печатается: правило ссылается на оригинал и пишет ключ само. */
    for (size_t i = 0; i < s->list_n; i++) {
        if (!s->list[i].name[0] || !(s->list[i].l4.quic_block || s->list[i].l4.torrent)) continue;
        for (size_t k = 0; k < s->list_n; k++)
            if (lshow[k] && !strcmp(s->list[k].name, s->list[i].name)) {
                memcpy(lname[i], lname[k], sizeof(lname[i]));
                break;
            }
    }
    for (size_t r = 0; r < s->rule_n; r++) {
        const struct spec_rule *ru = &s->rule[r];
        char base[32];
        rule_base(s, r, base, sizeof(base));
        for (size_t k = 0; k < ru->clients_n; k++) {
            size_t c = ru->clients[k];
            if (cshow[c] || !s->client[c].from_n) continue;
            name_take(cn, base, "lan", cname[c]);
            cshow[c] = 1;
        }
        for (size_t k = 0; k < ru->lists_n; k++) {
            size_t l = ru->lists[k];
            const struct spec_list *li = &s->list[l];
            if (lshow[l] || lname[l][0]) continue;
            /* «Весь трафик» без сужения — это `to: all`, списка для него не нужно. */
            if (li->all && l4match_plain(&li->l4) && !li->srs_n && !li->prefixes_n && !li->domains_n)
                continue;
            name_take(ln, base, "all", lname[l]);
            lshow[l] = 1;
        }
    }

    if (on->oom || cn->oom || ln->oom)
        return e ? err_set(e, "%s", "недостаточно памяти для печати спеки") : -1;
    fputs("version: 2\n\n", f);

    /* lan */
    {
        struct flow w = { f, 0 };
        fputs("lan: { ", f);
        fseq_s(&w, "devices", s->lan_dev[0], sizeof(s->lan_dev[0]), s->lan_dev_n);
        if (s->lan.from_n)
            fseq_s(&w, "addr", s->lan.from[0], sizeof(s->lan.from[0]), s->lan.from_n);
        fputs(" }\n", f);
    }

    size_t cw = width(cname, s->client_n, cshow);
    if (cw) {
        fputs("\nclients:\n", f);
        for (size_t i = 0; i < s->client_n; i++) {
            if (!cshow[i]) continue;
            key_pad(f, cname[i], cw);
            client_flow(f, &s->client[i]);
            fputc('\n', f);
        }
    }

    size_t lw = width(lname, s->list_n, lshow);
    if (lw) {
        fputs("\nlists:\n", f);
        for (size_t i = 0; i < s->list_n; i++) {
            if (!lshow[i]) continue;
            key_pad(f, lname[i], lw);
            list_flow(f, &s->list[i]);
            fputc('\n', f);
        }
    }

    if (s->out_n) {
        size_t ow = width(oname, s->out_n, NULL);
        for (size_t i = 0; i < anon_n; i++)
            if (yq_len(oname[anon_order[i]]) > ow) ow = yq_len(oname[anon_order[i]]);
        fputs("\noutputs:\n", f);
        for (size_t i = 0; i < s->out_n; i++) {
            if (out_derived_from(&s->out[i]) || out_owned_by(&s->out[i], NULL, NULL)) continue;     /* выход плагина (разворот его хука expand) — часть записи владельца */
            key_pad(f, oname[i], ow);
            if (output_flow(f, e, &s->out[i], &onm)) return -1;
            fputc('\n', f);
        }
        for (size_t i = 0; i < anon_n; i++) {
            const struct output *m = spec_out(s, SPEC_ANON_BASE + (anon_order[i] - s->out_n));
            key_pad(f, oname[anon_order[i]], ow);
            if (output_flow(f, e, m, &onm)) return -1;
            fputc('\n', f);
        }
    }

    size_t named_up = 0;
    for (size_t i = 0; i < s->dns.up_n; i++) named_up += !s->dns.up[i].inl;
    if (s->traceroute_hops || s->dns.mesh_clients || s->dns.map_disabled || s->dns.cache || named_up || s->dns.boot_n) {
        fputs("\ndns:\n", f);
        if (s->dns.map_disabled) fputs("  export_map: false\n", f);
        if (s->dns.mesh_clients) fputs("  mesh_clients: true\n", f);
        if (s->traceroute_hops) fputs("  traceroute_hops: true\n", f);
        if (s->dns.cache) {
            fprintf(f, "  cache: %ld\n", s->dns.cache);
            if (s->dns.ttl_min != 10 || s->dns.ttl_max != 3600 || s->dns.ttl_neg != 30)
                fprintf(f, "  cache_ttl: { min: %ld, max: %ld, negative: %ld }\n", s->dns.ttl_min,
                        s->dns.ttl_max, s->dns.ttl_neg);
        }
        if (s->dns.boot_n) {
            struct flow w = { f, 0 };
            fputs("  ", f);
            fseq_s(&w, "bootstrap", s->dns.boot[0], sizeof(s->dns.boot[0]), s->dns.boot_n);
            fputc('\n', f);
        }
        if (s->dns.general && s->dns.general <= s->dns.up_n) {
            fputs("  upstream: ", f);
            yq(f, s->dns.up[s->dns.general - 1].name);
            fputc('\n', f);
        }
        if (s->dns.other && s->dns.other <= s->dns.up_n) {
            fputs("  other: ", f);
            yq(f, s->dns.up[s->dns.other - 1].name);
            fputc('\n', f);
        }
        if (named_up) {
            fputs("  upstreams:\n", f);
            for (size_t i = 0; i < s->dns.up_n; i++) {
                if (s->dns.up[i].inl) continue;
                fputs("    ", f);
                yq(f, s->dns.up[i].name);
                fputs(": ", f);
                dns_up_flow(f, s, &s->dns.up[i], &onm);
                fputc('\n', f);
            }
        }
    }

    if (s->rule_n) {
        fputs("\nrules:\n", f);
        for (size_t r = 0; r < s->rule_n; r++) {
            const struct spec_rule *ru = &s->rule[r];
            struct flow w = { f, 0 };
            fputs("  - { ", f);
            fs(&w, "name", ru->name);
            const char **refs = malloc((ru->clients_n + ru->lists_n + 1) * sizeof(*refs));
            if (!refs) return e ? err_set(e, "%s", "недостаточно памяти для печати спеки") : -1;
            size_t rn = 0;
            for (size_t k = 0; k < ru->clients_n; k++)
                if (cshow[ru->clients[k]]) refs[rn++] = cname[ru->clients[k]];
            if (rn) fseq(&w, "for", refs, rn);
            rn = 0;
            for (size_t k = 0; k < ru->lists_n; k++)
                if (lshow[ru->lists[k]] || lname[ru->lists[k]][0]) refs[rn++] = lname[ru->lists[k]];
            if (rn) fseq(&w, "to", refs, rn);
            else fs(&w, "to", "all");
            free(refs);
            fs(&w, "out", oname[ru->out]);
            if (ru->realip) fs(&w, "resolve", "realip");
            if (ru->dns && ru->dns <= s->dns.up_n) {
                const struct spec_dns_up *du = &s->dns.up[ru->dns - 1];
                if (du->inl) {
                    fk(&w, "dns");
                    dns_up_flow(f, s, du, &onm);
                } else {
                    fs(&w, "dns", du->name);
                }
            }
            if (ru->quic_block) fs(&w, "quic", "block");
            if (ru->torrent) fs(&w, "torrent", ru->torrent == TORRENT_DIRECT ? "direct" : "block");
            if (ru->family) { fk(&w, "family"); fprintf(f, "%d", ru->family); }
            if (ru->fam_block) fs(&w, "on_family_unavailable", "block");
            if (ru->dev_scope) fs(&w, "scope", "device");
            if (ru->disabled) { fk(&w, "enabled"); fputs("false", f); }
            fputs(" }\n", f);
        }
    }
    return ferror(f) ? (e ? err_set(e, "не удалось напечатать спеку", NULL) : -1) : 0;
}

/* ---- та же спека JSON-объектом (`steer spec convert --json`) -------------------------------------
 *
 * Зачем: управляющий слой на роутере (splify2: jsonfilter, ucode, ответы ubus) читает JSON, а спека на
 * диске — YAML (решение владельца 2026-10-13). Печать не вторая, а та же: текст spec_print_v2 разбирается
 * тем же ynode, и дерево выходит JSON-объектом. Так ключи, порядок и значения у двух печатей одни и не
 * могут разойтись, а YAML → JSON → YAML даёт тот же текст.
 *
 * Тип скаляра — по записи, как читает разбор спеки (YAML 1.2, базовая схема): в кавычках — строка;
 * без кавычек `true`/`false` — логическое, целое или десятичное число — число, `null`, `~` и пусто —
 * null; остальное — строка. spec_print_v2 берёт в кавычки всё, что без них прочлось бы не строкой
 * («NO», «1.0» в имени), поэтому строковые значения спеки здесь строками и остаются. */
#include <stdlib.h>
#include "ynode.h"

/* Строка JSON: кавычки, обратная косая и управляющие — экранируются, UTF-8 — как есть. Своя, а не
 * jsonw_str: модель компонуется и без src/lib/jsonw.c (стенды spec*match). */
static void json_qstr(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\') { fputc('\\', f); fputc(*p, f); }
        else if (*p == '\n') fputs("\\n", f);
        else if (*p == '\t') fputs("\\t", f);
        else if (*p == '\r') fputs("\\r", f);
        else if (*p < 0x20 || *p == 0x7f) fprintf(f, "\\u%04x", *p);
        /* libyaml не принимает сырые C1 и U+FFFE/FFFF, а NEL/LS/PS считает переносами. */
        else if (*p == 0xc2 && p[1] >= 0x80 && p[1] < 0xa0) fprintf(f, "\\u%04x", *++p);
        else if (*p == 0xe2 && p[1] == 0x80 && (p[2] == 0xa8 || p[2] == 0xa9)) {
            fputs(p[2] == 0xa8 ? "\\u2028" : "\\u2029", f); p += 2;
        } else if (*p == 0xef && p[1] == 0xbf && (p[2] == 0xbe || p[2] == 0xbf)) {
            fputs(p[2] == 0xbe ? "\\ufffe" : "\\uffff", f); p += 2;
        }
        else fputc(*p, f);
    }
    fputc('"', f);
}

static int json_plain_number(const char *s) {
    const char *p = s;
    if (*p == '-' || *p == '+') p++;
    if (!*p) return 0;
    int digits = 0, dot = 0;
    for (; *p; p++) {
        if (*p >= '0' && *p <= '9') digits++;
        else if (*p == '.' && !dot) dot = 1;
        else return 0;
    }
    if (!digits) return 0;
    /* Ведущий ноль у целого (`012`) JSON не принимает — пусть будет строкой (так спека его и не пишет). */
    const char *d = s + (*s == '-' || *s == '+');
    if (d[0] == '0' && d[1] && d[1] != '.') return 0;
    return 1;
}

/* Десятичный скаляр YAML в грамматике JSON. Не пропускаем через long/double:
 * длинная мантисса, целое и показатель степени должны дойти до редактора без округления. */
static int source_number(FILE *f, const char *s, int keep_spelling) {
    const char *whole = s + (*s == '+' || *s == '-');
    const char *dot = whole + strspn(whole, "0123456789");
    const char *frac = dot + (*dot == '.');
    const char *exp = frac + strspn(frac, "0123456789");
    if (whole == dot && frac == exp) return 0;
    if (*exp) {
        if (*exp != 'e' && *exp != 'E') return 0;
        const char *digits = exp + 1 + (exp[1] == '+' || exp[1] == '-');
        if (!*digits || digits[strspn(digits, "0123456789")]) return 0;
    }
    /* Уже JSON-число — сохраняем тип даже в поле, где v2 принимает также текст.
     * Но если запись придётся изменить, то для текста (имени, пути) это другое значение. */
    if (keep_spelling && (*s == '+' || dot == whole || (*whole == '0' && dot - whole > 1) ||
                          (frac != dot && exp == frac))) return 0;
    if (*s == '-') fputc('-', f);
    while (whole < dot && *whole == '0') whole++;
    if (whole == dot) fputc('0', f);
    else fwrite(whole, 1, (size_t)(dot - whole), f);
    if (frac != dot) {
        fputc('.', f);
        if (frac == exp) fputc('0', f);
        else fwrite(frac, 1, (size_t)(exp - frac), f);
    }
    fputs(exp, f);
    return 1;
}

static void json_node(FILE *f, const struct ynode *n, int source) {
    if (!n) { fputs("null", f); return; }
    if (n->kind == YN_MAP) {
        fputc('{', f);
        for (size_t i = 0; i < n->len; i++) {
            if (i) fputc(',', f);
            json_qstr(f, n->items[2 * i]->str);
            fputc(':', f);
            json_node(f, n->items[2 * i + 1], source);
        }
        fputc('}', f);
        return;
    }
    if (n->kind == YN_SEQ) {
        fputc('[', f);
        for (size_t i = 0; i < n->len; i++) {
            if (i) fputc(',', f);
            json_node(f, n->items[i], source);
        }
        fputc(']', f);
        return;
    }
    const char *s = n->str ? n->str : "";
    if (source) {
        int b;
        int text = n->text_use && *n->text_use;
        if (ynode_bool(n, &b) == 0 && (!text || !strcmp(s, b ? "true" : "false"))) {
            fputs(b ? "true" : "false", f); return;
        }
        if (ynode_is_null(n)) { fputs("null", f); return; }
        if (n->style == YS_PLAIN && source_number(f, s, text)) return;
    } else if (n->style == YS_PLAIN && !n->tag) {
        if (!strcmp(s, "true") || !strcmp(s, "false")) { fputs(s, f); return; }
        if (!*s || !strcmp(s, "null") || !strcmp(s, "~")) { fputs("null", f); return; }
        if (json_plain_number(s)) { fputs(*s == '+' ? s + 1 : s, f); return; }
    }
    json_qstr(f, s);
}

int spec_write_source_tree(FILE *f, const struct ynode *root, struct err *e) {
    json_node(f, root, 1);
    fputc('\n', f);
    return ferror(f) ? err_set(e, "не удалось напечатать спеку", NULL) : 0;
}

int spec_print_v2_json(FILE *f, const struct spec *s, struct err *e) {
    char *buf = NULL;
    size_t len = 0;
    FILE *m = open_memstream(&buf, &len);
    if (!m) return e ? err_set(e, "недостаточно памяти для печати спеки", NULL) : -1;
    int rc = spec_print_v2(m, s, e);
    if (fclose(m) != 0 && rc == 0) rc = e ? err_set(e, "недостаточно памяти для печати спеки", NULL) : -1;
    if (rc != 0) { free(buf); return rc; }
    struct err pe = {0};
    struct ydoc *d = ydoc_parse_buf(buf, len, "spec", &pe);
    free(buf);
    if (!d) return e ? err_set(e, "печать спеки не разобралась: %s", pe.msg) : -1;
    json_node(f, ydoc_root(d), 0);
    fputc('\n', f);
    ydoc_free(d);
    return ferror(f) ? (e ? err_set(e, "не удалось напечатать спеку", NULL) : -1) : 0;
}
