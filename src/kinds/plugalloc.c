/* Выдача ресурсов плагинам (plugalloc.h): alloc.json, порты, очереди, биты метки. */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "spec.h"
#include "plugin.h"
#include "plugalloc.h"
#include "plugutil.h"
#include "ynode.h"

/* ---- ресурсы: alloc.json ---------------------------------------------------------------------- */

/* Выданные номера хранятся в <данные менеджера>/alloc.json:
 *   {"schema":1,"outputs":{"<плагин>/<выход>":{"ports":[…],"queues":[…]}}}
 * и постоянны между перезагрузками и обновлениями плагина (steer-api.md, 6). */
void pal_free(struct pal *a) {
    for (size_t i = 0; i < a->n; i++) { free(a->e[i].owner); free(a->e[i].ports); free(a->e[i].queues); free(a->e[i].bits); }
    free(a->e);
    memset(a, 0, sizeof(*a));
}

static void alloc_path(char *buf, size_t n) {
    char etc[PATH_MAX];
    plugin_etc(etc, sizeof(etc));
    snprintf(buf, n, "%s/alloc.json", etc);
}

static int pal_nums(const struct ynode *l, uint32_t **dst, size_t *n, long lo, long hi) {
    if (!l) return 0;
    if (l->kind != YN_SEQ) return -1;
    if (!l->len) return 0;
    *dst = malloc(l->len * sizeof(**dst));
    if (!*dst) return -1;
    /* Номер подставляется по индексу: пропуск испорченного сдвинул бы все последующие. */
    for (size_t i = 0; i < l->len; i++) {
        long v;
        if (ynode_long(ynode_at(l, i), &v) != 0 || v < lo || v > hi) return -1;
        (*dst)[(*n)++] = (uint32_t)v;
    }
    return 0;
}

int pal_load(struct pal *a) {
    memset(a, 0, sizeof(*a));
    char p[PATH_MAX + 16];
    alloc_path(p, sizeof(p));
    size_t n;
    char *t = slurp(p, &n);
    if (!t) return errno == ENOENT ? 0 : -1;
    struct err e;
    memset(&e, 0, sizeof(e));
    struct ydoc *d = ydoc_parse_buf(t, n, p, &e);
    free(t);
    if (!d) return -1;
    const struct ynode *o = ynode_get(ydoc_root(d), "outputs");
    const struct ynode *schema = ynode_get(ydoc_root(d), "schema");
    long version;
    if (!o || o->kind != YN_MAP || (schema && (ynode_long(schema, &version) || version != 1))) {
        ydoc_free(d);
        return -1;
    }
    if (ynode_len(o) && !(a->e = calloc(ynode_len(o), sizeof(*a->e)))) { ydoc_free(d); return -1; }
    for (size_t i = 0; i < ynode_len(o); i++) {
        struct pal_ent *en = &a->e[a->n++];
        en->owner = strdup(ynode_key_at(o, i)->str);
        const struct ynode *v = ynode_val_at(o, i);
        if (!en->owner || v->kind != YN_MAP ||
            pal_nums(ynode_get(v, "ports"), &en->ports, &en->pn, 1, 65535) != 0 ||
            pal_nums(ynode_get(v, "queues"), &en->queues, &en->qn, 1, 65535) != 0 ||
            pal_nums(ynode_get(v, "mark_bits"), &en->bits, &en->bn, 0, 31) != 0) {
            ydoc_free(d);
            pal_free(a);
            return -1;
        }
    }
    ydoc_free(d);
    return 0;
}

int pal_save(const struct pal *a) {
    struct sbuf b = { 0 };
    sb_str(&b, "{\"schema\":1,\"outputs\":{");
    for (size_t i = 0; i < a->n; i++) {
        sb_printf(&b, "%s", i ? ",\n" : "\n");
        sb_json(&b, a->e[i].owner);
        sb_str(&b, ":{\"ports\":[");
        for (size_t k = 0; k < a->e[i].pn; k++) sb_printf(&b, "%s%u", k ? "," : "", a->e[i].ports[k]);
        sb_str(&b, "],\"queues\":[");
        for (size_t k = 0; k < a->e[i].qn; k++) sb_printf(&b, "%s%u", k ? "," : "", a->e[i].queues[k]);
        sb_str(&b, "]");
        if (a->e[i].bn) {
            sb_str(&b, ",\"mark_bits\":[");
            for (size_t k = 0; k < a->e[i].bn; k++) sb_printf(&b, "%s%u", k ? "," : "", a->e[i].bits[k]);
            sb_str(&b, "]");
        }
        sb_str(&b, "}");
    }
    sb_str(&b, "\n}}\n");
    int rc = -1;
    if (!b.oom && b.p) {
        char p[PATH_MAX + 16], etc[PATH_MAX];
        plugin_etc(etc, sizeof(etc));
        pu_mkdir_p(etc);
        alloc_path(p, sizeof(p));
        rc = pu_write_atomic(p, b.p, b.n, 0644);
    }
    free(b.p);
    return rc;
}

static struct pal_ent *pal_find(struct pal *a, const char *owner) {
    for (size_t i = 0; i < a->n; i++) if (!strcmp(a->e[i].owner, owner)) return &a->e[i];
    return NULL;
}

/* Номер порта или очереди — 16 бит, на весь диапазон хватает 8 КиБ. */
static void occupy(unsigned char *used, unsigned n) {
    used[n / 8] |= 1u << (n % 8);
}

/* Занятые порты: сокеты /proc/net/{tcp,udp}{,6}. */
static void sockets_used(unsigned char *used) {
    static const char *const F[] = { "/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6", NULL };
    for (size_t i = 0; F[i]; i++) {
        FILE *f = fopen(F[i], "r");
        if (!f) continue;
        char line[512];
        if (!fgets(line, sizeof(line), f)) { fclose(f); continue; }
        while (fgets(line, sizeof(line), f)) {
            const char *c = strchr(line, ':');          /* «  0: 0100007F:1F90 …»: после номера записи */
            if (!c) continue;
            c = strchr(c + 1, ':');                     /* порт — после двоеточия адреса */
            if (!c) continue;
            unsigned long p = strtoul(c + 1, NULL, 16);
            if (p < 65536) occupy(used, (unsigned)p);
        }
        fclose(f);
    }
}

/* Порты — от PLUGIN_PORT_FIRST (marks.h: там же объяснено, почему fw4 принимает перенаправленное к ним). */
#define PORT_FIRST  PLUGIN_PORT_FIRST
#define QUEUE_FIRST 4300

/* Один обход выдачи и один проход по номерам, в прежнем порядке. */
static int give_numbers(const struct pal *a, int ports, uint32_t **dst, size_t *count, size_t need,
                        int *changed, struct err *e) {
    if (*count >= need) return 0;
    unsigned char *used = calloc(65536 / 8, 1);
    if (!used) return err_set(e, "%s", "недостаточно памяти для выдачи ресурсов");
    if (ports) sockets_used(used);
    size_t taken = 0;
    for (size_t i = 0; i < a->n; i++) {
        const struct pal_ent *en = &a->e[i];
        const uint32_t *v = ports ? en->ports : en->queues;
        size_t n = ports ? en->pn : en->qn;
        for (size_t k = 0; k < n; k++) occupy(used, v[k]);
        taken += n;
    }
    if (need <= 65535) {
        uint32_t *v = realloc(*dst, need * sizeof(**dst));
        if (!v) { free(used); return err_set(e, "%s", "недостаточно памяти для выдачи ресурсов"); }
        *dst = v;
        for (unsigned p = ports ? PORT_FIRST : QUEUE_FIRST; p < 65536 && *count < need; p++) {
            if (used[p / 8] & (1u << (p % 8))) continue;
            v[(*count)++] = p;
            taken++;
            *changed = 1;
        }
    }
    free(used);
    if (*count == need) return 0;
    if (!ports) return err_set(e, "%s", "очереди NFQUEUE: свободных нет — выдано всё от 4300 до 65535");
    char msg[300];
    snprintf(msg, sizeof(msg), "порты: свободных нет — от %d до 65535 занято сокетами и выдано %zu "
             "портов выходам плагинов", PORT_FIRST, taken);
    return err_set(e, "%s", msg);
}

/* Выдать выходу owner n портов и m очередей (сколько уже есть — остаётся). 0 — готово; -1 — отказ,
 * называющий число свободных и занятых (steer-api.md, 6: «ресурс кончается только вместе с номерами»). */
int pal_ensure(struct pal *a, const char *owner, size_t n, size_t m, int *changed, struct err *e) {
    struct pal_ent *en = pal_find(a, owner);
    if (!en) {
        struct pal_ent *ne = realloc(a->e, (a->n + 1) * sizeof(*ne));
        if (!ne) return err_set(e, "%s", "недостаточно памяти для выдачи ресурсов");
        a->e = ne;
        en = &a->e[a->n];
        memset(en, 0, sizeof(*en));
        en->owner = strdup(owner);
        if (!en->owner) return err_set(e, "%s", "недостаточно памяти для выдачи ресурсов");
        a->n++;
        *changed = 1;
    }
    if (give_numbers(a, 1, &en->ports, &en->pn, n, changed, e) != 0) return -1;
    return give_numbers(a, 0, &en->queues, &en->qn, m, changed, e);
}

/* Биты метки, которые плагину нельзя отдавать: поле метки steer, бит туннеля платформы (телефон: бит 28 —
 * via, platform.h), 29 и 30 — zapret (DESYNC и пропуск), 16–23 — Tailscale и pbr, 8–13 — mwan3 (marks.h;
 * steer-api.md, 6). Бит 28 мини-сборки моста tgws на роутере свободен с 2.1: мост — плагин, а прежний
 * микропакет stgws плагин tgws при установке выводит из работы (plugins/tgws/scripts/postinst). */
static uint32_t bits_excluded(void) {
    uint32_t mask = plat()->mark_mask | plat()->tunnel_bit | 0x60000000u | 0x00ff0000u | 0x00003f00u;
    for (size_t i = 0; i < plugin_n(); i++) {
        const struct plugin *pl = plugin_at(i);
        for (size_t j = 0; pl->enabled && j < pl->kind_n; j++)
            mask |= pl->kind[j]->queue.probe | pl->kind[j]->queue.generated;
    }
    return mask;
}

/* «29–31 у recheck, 0–7 у foo» — кто какие биты держит: для отказа «свободных нет». */
static void bits_holders(const struct pal *a, struct sbuf *b) {
    size_t put = 0;
    for (size_t i = 0; i < a->n; i++) {
        if (!a->e[i].bn) continue;
        uint32_t m = 0;
        for (size_t k = 0; k < a->e[i].bn; k++) m |= 1u << a->e[i].bits[k];
        for (int lo = 0; lo < 32; lo++) {
            if (!(m >> lo & 1u)) continue;
            int hi = lo;
            while (hi + 1 < 32 && (m >> (hi + 1) & 1u)) hi++;
            if (put++) sb_str(b, ", ");
            if (hi > lo) sb_printf(b, "%d–%d", lo, hi); else sb_printf(b, "%d", lo);
            sb_printf(b, " у %s", a->e[i].owner);
            lo = hi;
        }
    }
}

/* Выдать плагину запрошенное (resources манифеста): порты, очереди, биты метки. Ключ — «plugin:<id>». */
int pal_ensure_plugin(struct pal *a, const struct plugin *pl, int *changed, struct err *e) {
    char owner[200];
    snprintf(owner, sizeof(owner), "plugin:%s", pl->id);
    if (pal_ensure(a, owner, pl->res_ports, pl->res_queues, changed, e) != 0) return -1;
    struct pal_ent *en = pal_find(a, owner);
    while (en->bn < pl->res_marks) {
        uint32_t held = bits_excluded();
        for (size_t i = 0; i < a->n; i++)
            for (size_t k = 0; k < a->e[i].bn; k++) held |= 1u << a->e[i].bits[k];
        int bit = 31;
        while (bit >= 0 && (held >> bit & 1u)) bit--;
        if (bit < 0) {
            struct sbuf b = { 0 };
            bits_holders(a, &b);
            char m[600];
            snprintf(m, sizeof(m), "бит метки: свободных нет — %s", b.p ? b.p : "все заняты соседями и полем метки steer");
            free(b.p);
            return err_set(e, "%s", m);
        }
        uint32_t *nb = realloc(en->bits, (en->bn + 1) * sizeof(uint32_t));
        if (!nb) return err_set(e, "%s", "недостаточно памяти для выдачи ресурсов");
        en->bits = nb;
        en->bits[en->bn++] = (uint32_t)bit;
        *changed = 1;
    }
    return 0;
}

/* Ресурсы плагина для подстановок ({mark}, {queue0}, {port0}): один разбор alloc.json на файл
 * (по файлу, размеру и времени), а не на каждое слово argv и правило nft. */
static struct pal g_res_cache;
static struct timespec g_res_mtime;
static dev_t g_res_dev;
static ino_t g_res_ino;
static off_t g_res_size = -1;
static int g_res_have;

int plugin_res_get(const struct plugin *pl, struct plugin_res *r) {
    memset(r, 0, sizeof(*r));
    char p[PATH_MAX + 16];
    alloc_path(p, sizeof(p));
    struct stat st;
    if (stat(p, &st) != 0) { if (g_res_have) pal_free(&g_res_cache); g_res_have = 0; g_res_size = -1; return -1; }
    if (!g_res_have || st.st_dev != g_res_dev || st.st_ino != g_res_ino ||
        st.st_size != g_res_size || st.st_mtim.tv_sec != g_res_mtime.tv_sec ||
        st.st_mtim.tv_nsec != g_res_mtime.tv_nsec) {
        if (g_res_have) pal_free(&g_res_cache);
        g_res_have = pal_load(&g_res_cache) == 0;
        g_res_dev = st.st_dev;
        g_res_ino = st.st_ino;
        g_res_size = st.st_size;
        g_res_mtime = st.st_mtim;
        if (!g_res_have) return -1;
    }
    char owner[200];
    snprintf(owner, sizeof(owner), "plugin:%s", pl->id);
    const struct pal_ent *en = pal_find(&g_res_cache, owner);
    if (!en || en->pn < pl->res_ports || en->qn < pl->res_queues || en->bn < pl->res_marks) return -1;
    r->ports = en->pn ? malloc(en->pn * sizeof(uint32_t)) : NULL;
    r->queues = en->qn ? malloc(en->qn * sizeof(uint32_t)) : NULL;
    r->bits = en->bn ? malloc(en->bn * sizeof(uint32_t)) : NULL;
    if ((en->pn && !r->ports) || (en->qn && !r->queues) || (en->bn && !r->bits)) { plugin_res_free(r); return -1; }
    if (en->pn) memcpy(r->ports, en->ports, en->pn * sizeof(uint32_t));
    if (en->qn) memcpy(r->queues, en->queues, en->qn * sizeof(uint32_t));
    if (en->bn) memcpy(r->bits, en->bits, en->bn * sizeof(uint32_t));
    r->ports_n = en->pn; r->queues_n = en->qn; r->bits_n = en->bn;
    return 0;
}

void plugin_res_free(struct plugin_res *r) {
    free(r->ports); free(r->queues); free(r->bits);
    memset(r, 0, sizeof(*r));
}

int plugin_alloc_lookup(struct spec *sp, const struct plugin_kind *pk, const char *out,
                        uint32_t **ports, size_t *pn, uint32_t **queues, size_t *qn) {
    *ports = *queues = NULL;
    *pn = *qn = 0;
    if (!pk->res_ports && !pk->res_queues) return 0;
    struct pal a;
    if (pal_load(&a) != 0) return -1;
    char owner[200];
    snprintf(owner, sizeof(owner), "%s/%s", pk->owner->id, out);
    const struct pal_ent *en = pal_find(&a, owner);
    int rc = -1;
    if (en && en->pn >= pk->res_ports && en->qn >= pk->res_queues) {
        if (en->pn) *ports = spec_memdup(sp, en->ports, en->pn * sizeof(uint32_t));
        if (en->qn) *queues = spec_memdup(sp, en->queues, en->qn * sizeof(uint32_t));
        if ((!en->pn || *ports) && (!en->qn || *queues)) {
            *pn = en->pn;
            *qn = en->qn;
            rc = 0;
        }
    }
    pal_free(&a);
    return rc;
}

int plugin_alloc_out(struct spec *sp, const struct plugin_kind *pk, const char *out,
                     uint32_t **ports, size_t *pn, uint32_t **queues, size_t *qn, struct err *e) {
    if (plugin_alloc_lookup(sp, pk, out, ports, pn, queues, qn) == 0) return 0;
    struct pal a;
    if (pal_load(&a) != 0) return err_set(e, "%s", "не прочитать выдачу ресурсов (alloc.json)");
    char owner[200];
    snprintf(owner, sizeof(owner), "%s/%s", pk->owner->id, out);
    int ch = 0;
    int rc = pal_ensure(&a, owner, pk->res_ports, pk->res_queues, &ch, e);
    if (rc == 0 && ch && pal_save(&a) != 0) rc = err_set(e, "ресурсы выхода %s не записаны (alloc.json)", out);
    pal_free(&a);
    if (rc != 0) return -1;
    if (plugin_alloc_lookup(sp, pk, out, ports, pn, queues, qn) != 0)
        return err_set(e, "ресурсы выхода %s не выданы (alloc.json)", out);
    return 0;
}
