/* Формат таблицы доменных каналов — см. шапку tabfmt.h.
 *
 * Файл НЕ включает proxy.c и ничего из него не зовёт: демону, которому нужна только сборка
 * таблицы (steerd, docs/architecture.md, раздел 4а), незачем линковать epoll резолвера, сеть
 * и fake-IP ради двух функций ниже — table.c (dch_build) и этот файл собираются отдельно от
 * DNSD_SRC переменной DNSD_TABLE_SRC (build/sources.mk). */
#include "dnsd_int.h"
#include "tabfmt.h"
#include "table_ack.h"
#include <errno.h>
#include <limits.h>
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_DNSD

/* ---- сборка: демон и `steer dnsd-table --spec` ------------------------------------------- */

static void join_list(FILE *out, const char (*v)[46], size_t n) {
    if (!n) { fputc('-', out); return; }
    for (size_t i = 0; i < n; i++) fprintf(out, "%s%s", i ? "," : "", v[i]);
}

/* Имя канала в строке таблицы. Это подпись человека (label_ok: любой UTF-8 без кавычки и
 * управляющих), и «|» в ней законен: правило «YouTube | Видео». Сырым оно делило строку на лишние
 * поля — хвост имени читался путём списка, а «x|/etc/hostname|dns:9» давало каналу чужой файл и
 * чужой апстрим. Запретить «|» в именах значило бы после обновления не загрузить спеку, которая
 * вчера работала, поэтому имя кодируется: «|», «%» и управляющие байты — как %XX; разбор ниже
 * (chan_decode) возвращает имя как было, и журнал имён называет правило по-прежнему. */
static void chan_encode(FILE *out, const char *s) {
    for (const unsigned char *q = (const unsigned char *)s; *q; q++) {
        if (*q == '|' || *q == '%' || *q < 0x20) fprintf(out, "%%%02X", *q);
        else fputc(*q, out);
    }
}

static int hexv(char c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 :
           c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* Обратное chan_encode, с усечением до dcap: «%» без двух шестнадцатеричных цифр остаётся как есть. */
static void chan_decode(char *dst, size_t dcap, const char *src, size_t flen) {
    size_t o = 0;
    for (size_t i = 0; i < flen && o + 1 < dcap; i++) {
        if (src[i] == '%' && i + 2 < flen && hexv(src[i + 1]) >= 0 && hexv(src[i + 2]) >= 0) {
            dst[o++] = (char)(hexv(src[i + 1]) * 16 + hexv(src[i + 2]));
            i += 2;
        } else {
            dst[o++] = src[i];
        }
    }
    dst[o] = '\0';
}

void tabfmt_build(const struct spec *sp, FILE *out) {
    dch_build(sp);
    /* Без апстримов, кэша и запрета выдачи dns-map оставляем короткий заголовок «N».
     * В расширенном заголовке для запрета нужно восьмое число, см. tabfmt.h. */
    int ext = g_dup_cfg_n || g_dcache_cfg.entries || g_dmap_disabled;
    if (!ext)
        fprintf(out, "%zu\n", g_dch_n);
    else
        fprintf(out, "%zu %zu %ld %ld %ld %ld", g_dch_n, g_dup_cfg_n, g_dcache_cfg.entries,
                g_dcache_cfg.ttl_min, g_dcache_cfg.ttl_max, g_dcache_cfg.ttl_neg);
    if (g_dup_other || g_dmap_disabled) fprintf(out, " %u", g_dup_other);
    if (g_dmap_disabled) fputs(" 0", out);
    if (ext) fputc('\n', out);
    for (size_t i = 0; i < g_dch_n; i++) {
        const struct dchan *c = &g_dch[i];
        /* family — по факту (1.9, IPv6): «46», когда у доменной группы есть половина IPv6
         * (dom6_ok — парный набор «<set>6» и v6-двойник у компилятора), «6» или «4» по политике
         * семейства правила (family); спека v1 с 2.1 решается так же, как v2 с теми же каналами
         * (решает dch_fam, table.c; docs/contract-v1.md, «ответ на AAAA»). */
        /* Режим: 0 — fake-IP, 1 — real-ip, 2 — блок (пустой адрес в ответ, kinds/block.c). */
        fprintf(out, "%s|%s|%d|%s|", c->set, c->out, c->block ? 2 : c->realip ? 1 : 0,
                (c->fam & DCH_V6) ? ((c->fam & DCH_V4) ? "46" : "6") : "4");
        chan_encode(out, c->chan);
        for (size_t k = 0; k < c->rules_n; k++)
            fprintf(out, "|%s", c->rules_path[k]);
        if (c->up) fprintf(out, "|dns:%d", c->up);
        fputc('\n', out);
    }
    /* Апстрим: имя|адрес|выход|метка|адреса сервера|серверы bootstrap[|frag]. «-» — пусто;
     * frag — `fragment: true` (ClientHello двумя записями TLS), поля нет — выключено. */
    for (size_t i = 0; i < g_dup_cfg_n; i++) {
        const struct dup_cfg *u = &g_dup_cfg[i];
        if (u->grp) {
            /* Группа: «имя|group:race|-|0|члены|-» — члены номерами строк апстримов с единицы. */
            fprintf(out, "%s|group:%s|-|0|", u->u.name, u->grp == DNSG_RACE ? "race" : "failover");
            for (size_t k = 0; k < u->gm_n; k++) fprintf(out, "%s%u", k ? "," : "", u->gm[k] + 1);
            fputs("|-\n", out);
            continue;
        }
        fprintf(out, "%s|%s|%s|%u|", u->u.name, u->u.url, u->via[0] ? u->via : "-", u->mark);
        join_list(out, u->u.ips, u->u.ips_n);
        fputc('|', out);
        join_list(out, u->u.boot, u->u.boot_n);
        if (u->u.frag) fputs("|frag", out);        /* седьмое поле — только когда оно есть */
        fputc('\n', out);
    }
}

/* ---- разбор: резолвер (--table-fd) --------------------------------------------------------- */

/* В режиме --table-fd пути и настройки апстримов принадлежат снимку. */
struct tabfmt_snapshot {
    struct dchan *dch;
    size_t n, cap;
    struct dup_cfg *dup;
    size_t dup_n, dup_cap;
    unsigned other;
    struct dcache_cfg cache;
    int map_disabled;
};

static void snapshot_free(struct tabfmt_snapshot *s) {
    for (size_t i = 0; i < s->n; i++) {
        struct dchan *d = &s->dch[i];
        ruleset_free(&d->rules);
        dch_parts_free(d->parts, d->parts_n);
        for (size_t k = 0; k < d->rules_n; k++) free((char *)d->rules_path[k]);
        free(d->rules_path);
    }
    free(s->dch);
    for (size_t i = 0; i < s->dup_n; i++) {
        if (s->dup[i].own) { free(s->dup[i].u.ips); free(s->dup[i].u.boot); }
        free(s->dup[i].gm);
    }
    free(s->dup);
    memset(s, 0, sizeof(*s));
}

/* Индекс первого '\n' в buf[from, len), или len — «не нашли» (len сам никогда не индекс
 * настоящего байта таблицы, поэтому сравнение результата с len у вызывающих однозначно). */
static size_t find_nl(const char *buf, size_t len, size_t from) {
    for (size_t i = from; i < len; i++)
        if (buf[i] == '\n') return i;
    return len;
}

/* Скопировать поле дли ины flen в dst[dcap] с усечением — то же truncate-по-построению, что и
 * dch_build (snprintf "%.31s" и соседи, table.c): поле от испорченной строки длиннее буфера
 * усекается, а не переполняет его. */
static void field_copy(char *dst, size_t dcap, const char *src, size_t flen) {
    if (flen >= dcap) flen = dcap - 1;
    memcpy(dst, src, flen);
    dst[flen] = '\0';
}

/* Разобрать одну строку канала buf[from, line_end) (без завершающего '\n') в *c и в family
 * (family_cap байт, включая '\0'). Возвращает 0 при успехе, -1 — меньше пяти полей
 * (set|out|realip|family|chan обязательны, путей может не быть вовсе). */
static int parse_chan_line(const char *buf, size_t from, size_t line_end, struct dchan *c,
                            char *family, size_t family_cap) {
    memset(c, 0, sizeof(*c));
    if (family_cap) family[0] = '\0';
    size_t pos = from;
    int field = 0;
    while (pos <= line_end) {
        size_t fend = pos;
        while (fend < line_end && buf[fend] != '|') fend++;
        size_t flen = fend - pos;
        switch (field) {
            case 0: field_copy(c->set, sizeof(c->set), buf + pos, flen); break;
            case 1: field_copy(c->out, sizeof(c->out), buf + pos, flen); break;
            case 2: {
                char digit[8];
                field_copy(digit, sizeof(digit), buf + pos, flen);
                int m = atoi(digit);
                c->realip = m == 1;
                c->block = m == 2;
                break;
            }
            case 3: field_copy(family, family_cap, buf + pos, flen); break;
            case 4: chan_decode(c->chan, sizeof(c->chan), buf + pos, flen); break;
            default:
                /* Поле «dns:N» — апстрим канала (1.11); остальное — пути списков. */
                if (flen > 4 && !memcmp(buf + pos, "dns:", 4)) {
                    char num[8];
                    field_copy(num, sizeof(num), buf + pos + 4, flen - 4);
                    c->up = atoi(num);
                    break;
                }
                {
                    /* Путей у канала — сколько прислал демон. */
                    char *p = malloc(flen + 1);
                    if (!p) return -1;
                    memcpy(p, buf + pos, flen);
                    p[flen] = '\0';
                    if (c->rules_n == c->rules_cap) {
                        size_t nc = c->rules_cap ? c->rules_cap * 2 : 8;
                        const char **np = realloc(c->rules_path, nc * sizeof(*np));
                        if (!np) { free(p); return -1; }
                        c->rules_path = np;
                        c->rules_cap = nc;
                    }
                    c->rules_path[c->rules_n++] = p;
                }
                break;
        }
        field++;
        if (fend >= line_end) break;
        pos = fend + 1;
    }
    return field >= 5 ? 0 : -1;
}

/* Первая строка: «N» (до 1.11) или «N U кэш min max neg [other [export_map]]». */
static int parse_header(const char *buf, size_t nl, long *want, long *upn, struct dcache_cfg *cc,
                        long *other, int *map_disabled) {
    char h[96];
    if (nl >= sizeof(h)) return -1;
    field_copy(h, sizeof(h), buf, nl);
    char *end = NULL;
    errno = 0;
    long n = strtol(h, &end, 10);
    *upn = 0;
    *other = 0;
    *map_disabled = 0;
    memset(cc, 0, sizeof(*cc));
    if (errno == ERANGE || end == h || n < 0 || n > TABFMT_FEED_MAX) return -1;
    *want = n;
    if (*end == '\0') return 0;
    if (*end != ' ') return -1;
    long u, e, mn, mx, ng, ot = 0;
    int used = 0, used2 = 0;
    if (sscanf(end + 1, "%ld %ld %ld %ld %ld%n", &u, &e, &mn, &mx, &ng, &used) != 5) return -1;
    if (end[1 + used] == ' ') {
        if (sscanf(end + 1 + used, " %ld%n", &ot, &used2) != 1 || ot < 0 || ot > u)
            return -1;
        const char *tail = end + 1 + used + used2;
        if (!strcmp(tail, " 0")) *map_disabled = 1;
        else if (*tail) return -1;
    } else if (end[1 + used] != '\0') {
        return -1;
    }
    if (u < 0 || u > TABFMT_FEED_MAX || e < 0 || e > 1000000 || mn < 0 || mx < 0 || ng < 0) return -1;
    *upn = u;
    *other = ot;
    cc->entries = e; cc->ttl_min = mn; cc->ttl_max = mx; cc->ttl_neg = ng;
    return 0;
}

/* Разбить строку по '|' на поля (до max); возвращает их число. */
static size_t split_fields(const char *buf, size_t from, size_t end, size_t (*f)[2], size_t max) {
    size_t n = 0, pos = from;
    while (n < max) {
        size_t e = pos;
        while (e < end && buf[e] != '|') e++;
        f[n][0] = pos; f[n][1] = e - pos;
        n++;
        if (e >= end) break;
        pos = e + 1;
    }
    return n;
}

/* Список адресов через запятую — в кучу по числу записей. */
static int list_into(const char *s, size_t n, char (**dst)[46], size_t *cnt) {
    *cnt = 0;
    *dst = NULL;
    if (n == 1 && s[0] == '-') return 0;
    size_t items = 1;
    for (size_t i = 0; i < n; i++) items += s[i] == ',';
    char (*a)[46] = calloc(items, sizeof(*a));
    if (!a) return -1;
    size_t pos = 0;
    while (pos <= n) {
        size_t e = pos;
        while (e < n && s[e] != ',') e++;
        if (e > pos && *cnt < items) {
            field_copy(a[*cnt], 46, s + pos, e - pos);
            (*cnt)++;
        }
        pos = e + 1;
    }
    if (*cnt) *dst = a; else free(a);
    return 0;
}

/* Строка апстрима «имя|адрес|выход|метка|адреса|bootstrap». Адрес, который не разбирается (таблицу
 * прислал демон другой версии), не роняет резолвер: апстрим остаётся с proto == DNSP_NONE и не
 * используется, а каналы на него отвечают прежним путём наверх. */
static int parse_up_line(const char *buf, size_t from, size_t end, struct dup_cfg *c) {
    size_t f[7][2];
    size_t nf = split_fields(buf, from, end, f, 7);
    if (nf != 6 && nf != 7) return -1;
    memset(c, 0, sizeof(*c));
    field_copy(c->u.name, sizeof(c->u.name), buf + f[0][0], f[0][1]);
    field_copy(c->u.url, sizeof(c->u.url), buf + f[1][0], f[1][1]);
    c->own = 1;
    if (!strncmp(c->u.url, "group:", 6)) {
        /* Группа: члены — номера строк апстримов с единицы через запятую; проверяются, когда
         * разобраны все строки (tabfmt_parse). Режим, которого этот резолвер не знает, — группа
         * без членов: каналы на неё получают отказ, а не чужой ответ. */
        const char *m = buf + f[4][0];
        size_t mlen = f[4][1], items = 1;
        for (size_t i = 0; i < mlen; i++) items += m[i] == ',';
        c->grp = !strcmp(c->u.url + 6, "race") ? DNSG_RACE
               : !strcmp(c->u.url + 6, "failover") ? DNSG_FAILOVER : 0;
        if (!c->grp) { c->u.url[0] = '\0'; return 0; }
        c->gm = calloc(items, sizeof(*c->gm));
        if (!c->gm) return -1;
        for (size_t pos = 0; pos < mlen;) {
            size_t e = pos;
            while (e < mlen && m[e] != ',') e++;
            char num[16];
            field_copy(num, sizeof(num), m + pos, e - pos);
            long v = strtol(num, NULL, 10);
            if (v > 0) c->gm[c->gm_n++] = (unsigned)(v - 1);
            pos = e + 1;
        }
        return 0;
    }
    if (!(f[2][1] == 1 && buf[f[2][0]] == '-')) {
        field_copy(c->via, sizeof(c->via), buf + f[2][0], f[2][1]);
        c->need_mark = 1;
    }
    char num[16];
    field_copy(num, sizeof(num), buf + f[3][0], f[3][1]);
    c->mark = (unsigned)strtoul(num, NULL, 10);
    c->u.frag = nf == 7 && f[6][1] == 4 && !strncmp(buf + f[6][0], "frag", 4);
    /* own = 1 (выше): массивы адресов ниже — куча этой записи (dup_cfg_list_reset) */
    if (list_into(buf + f[4][0], f[4][1], &c->u.ips, &c->u.ips_n) != 0 ||
        list_into(buf + f[5][0], f[5][1], &c->u.boot, &c->u.boot_n) != 0) {
        free(c->u.ips);
        free(c->u.boot);
        c->u.ips = c->u.boot = NULL;
        c->u.ips_n = c->u.boot_n = 0;
        return -1;
    }
    char why[96];
    struct spec_dns_up p;
    memset(&p, 0, sizeof(p));
    if (dnsurl_parse(c->u.url, &p, why, sizeof(why)) == 0) {
        c->u.proto = p.proto;
        c->u.port = p.port;
        snprintf(c->u.host, sizeof(c->u.host), "%s", p.host);
        snprintf(c->u.path, sizeof(c->u.path), "%s", p.path);
    }
    return 0;
}

static int tabfmt_parse_inner(const char *buf, size_t len, struct tabfmt_snapshot *s) {
    size_t nl = find_nl(buf, len, 0);
    if (nl >= len) return -1; /* нет даже строки-счётчика */
    long want, upn, other;
    struct dcache_cfg cc;
    if (parse_header(buf, nl, &want, &upn, &cc, &other, &s->map_disabled) != 0) return -1;

    s->cache = cc;

    size_t out_n = 0;
    size_t pos = nl + 1;
    for (long i = 0; i < want; i++) {
        size_t line_end = find_nl(buf, len, pos);
        if (line_end >= len) return -1; /* обещали want строк, а текст кончился раньше */
        struct dchan tmp;
        char family[8];
        if (parse_chan_line(buf, pos, line_end, &tmp, family, sizeof(family)) != 0) {
            for (size_t k = 0; k < tmp.rules_n; k++) free((char *)tmp.rules_path[k]);
            free(tmp.rules_path);
            return -1;
        }
        /* family — «4», «6» или «46» (1.9, IPv6): DCH_V6 — у канала есть парный набор «<set>6»,
         * и на AAAA его имён резолвер отвечает адресом (fake-IP v6 или настоящим) вместо
         * пустого ответа. Канал «6» (без IPv4) принимается так же: A его имён он не забирает
         * (proxy.c, match_for). */
        int has4 = !strcmp(family, "4") || !strcmp(family, "46");
        int has6 = !strcmp(family, "6") || !strcmp(family, "46");
        if (!has4 && !has6) {
            for (size_t k = 0; k < tmp.rules_n; k++) free((char *)tmp.rules_path[k]);
            free(tmp.rules_path);
            return -1;
        }
        tmp.fam = (has4 ? DCH_V4 : 0) | (has6 ? DCH_V6 : 0);
        if (s->n == s->cap) {
            size_t nc = s->cap ? s->cap * 2 : 16;
            struct dchan *p = realloc(s->dch, nc * sizeof(*p));
            if (p) { s->dch = p; s->cap = nc; }
        }
        struct dchan *nd = s->n < s->cap ? &s->dch[s->n] : NULL;
        if (!nd) {
            for (size_t k = 0; k < tmp.rules_n; k++) free((char *)tmp.rules_path[k]);
            free(tmp.rules_path);
            return -1;
        }
        *nd = tmp;
        s->n = ++out_n;
        pos = line_end + 1;
    }
    s->n = out_n;
    for (long i = 0; i < upn; i++) {
        size_t line_end = find_nl(buf, len, pos);
        if (line_end >= len) return -1;
        if (s->dup_n == s->dup_cap) {
            size_t nc = s->dup_cap ? s->dup_cap * 2 : 8;
            struct dup_cfg *np = realloc(s->dup, nc * sizeof(*np));
            if (!np) return -1;
            s->dup = np;
            s->dup_cap = nc;
        }
        if (parse_up_line(buf, pos, line_end, &s->dup[s->dup_n]) != 0) return -1;
        s->dup_n++;
        pos = line_end + 1;
    }
    /* Канал, чей апстрим в таблице не назван, спрашивает прежним путём. */
    for (size_t i = 0; i < s->n; i++)
        if (s->dch[i].up < 0 || (size_t)s->dch[i].up > s->dup_n) s->dch[i].up = 0;
    /* Член группы — сервер этой же таблицы, не группа: иначе он из группы выпадает. */
    for (size_t i = 0; i < s->dup_n; i++) {
        struct dup_cfg *c = &s->dup[i];
        size_t k = 0;
        for (size_t j = 0; j < c->gm_n; j++)
            if (c->gm[j] < s->dup_n && c->gm[j] != i && !s->dup[c->gm[j]].grp) c->gm[k++] = c->gm[j];
        c->gm_n = k;
    }
    s->other = (unsigned)other;
    return 0;
}

/* Принята ли уже хоть одна таблица со списками. До неё прежней конфигурации нет, и отказ из-за одного
 * списка оставил бы резолвер без каналов вовсе: он выходил бы и перезапускался по кругу (2.2.0–2.7.6,
 * «резолвер доменных каналов не запущен»). Первая таблица принимается и без незагрузившихся списков,
 * замена — по-прежнему только целиком. */
static int g_loaded_once;

void tabfmt_forget_loaded(void) { g_loaded_once = 0; }
void tabfmt_require_complete(void) { g_loaded_once = 1; }

static int tabfmt_apply(const char *buf, size_t len, int load) {
    struct tabfmt_snapshot fresh = {0};
    if (tabfmt_parse_inner(buf, len, &fresh) != 0) {
        snapshot_free(&fresh);
        return -1;
    }
    if (load) {
        int missing = 0;
        for (size_t i = 0; i < fresh.n; i++) {
            struct dchan *d = &fresh.dch[i];
            missing += dch_rules_load(d, &d->rules, &d->parts, &d->parts_n, &d->composite) != 0;
        }
        if (missing && g_loaded_once) {
            log_error("new table rejected, the previous DNS rules stay");
            snapshot_free(&fresh);
            return -1;
        }
        if (missing)
            log_warn("table accepted without the lists that did not load, their names go the usual way");
        g_loaded_once = 1;
    }
    struct tabfmt_snapshot old = { g_dch, g_dch_n, g_dch_cap, g_dup_cfg,
                                   g_dup_cfg_n, g_dup_cfg_cap, g_dup_other, g_dcache_cfg, g_dmap_disabled };
    g_dch = fresh.dch; g_dch_n = fresh.n; g_dch_cap = fresh.cap;
    g_dup_cfg = fresh.dup; g_dup_cfg_n = fresh.dup_n; g_dup_cfg_cap = fresh.dup_cap;
    g_dup_other = fresh.other; g_dcache_cfg = fresh.cache;
    g_dmap_disabled = fresh.map_disabled;
    snapshot_free(&old);
    return 0;
}

int tabfmt_parse(const char *buf, size_t len) {
    return tabfmt_apply(buf, len, 0);
}

/* ---- приёмник из трубы: буферизация между вызовами epoll ---------------------------------- */

void tabfmt_feed_reset(struct tabfmt_feed *st) {
    st->len = 0;
    st->scan_pos = 0;
    st->scan_lines = 0;
}

int tabfmt_feed(struct tabfmt_feed *st, const char *data, size_t n) {
    if (n) {
        if (n > TABFMT_FEED_MAX - st->len) return -1;
        if (st->len + n > st->cap) {
            size_t nc = st->cap ? st->cap : 16384;
            while (nc < st->len + n) nc *= 2;
            char *nb = realloc(st->buf, nc);
            if (!nb) return -1;
            st->buf = nb;
            st->cap = nc;
        }
        memcpy(st->buf + st->len, data, n);
        st->len += n;
    }

    size_t nl = find_nl(st->buf, st->len, 0);
    if (nl >= st->len) return 0; /* строка-счётчик ещё не дописана */
    long want, upn, other;
    struct dcache_cfg cc;
    int map_disabled;
    if (parse_header(st->buf, nl, &want, &upn, &cc, &other, &map_disabled) != 0) return -1;
    if (want > LONG_MAX - upn) return -1;
    want += upn;                 /* строки каналов и строки апстримов идут подряд */

    size_t pos = st->scan_pos ? st->scan_pos : nl + 1;
    for (long i = st->scan_pos ? st->scan_lines : 0; i < want; i++) {
        size_t line_end = find_nl(st->buf, st->len, pos);
        if (line_end >= st->len) {
            st->scan_pos = pos;                 /* досмотрим с этого места, когда придут байты */
            st->scan_lines = i;
            return 0;                           /* строк пока меньше, чем обещал счётчик */
        }
        pos = line_end + 1;
    }
    st->scan_pos = 0;
    /* pos — конец РОВНО ОДНОЙ таблицы: столько и передаётся в tabfmt_parse, остаток (начало
     * следующей, если демон прислал две таблицы одной записью в трубу) остаётся в буфере. */
    int rc = tabfmt_apply(st->buf, pos, st->load_rules);
    if (rc && !st->load_rules) return -1;
    memmove(st->buf, st->buf + pos, st->len - pos);
    st->len -= pos;
    return rc ? 2 : 1;
}

int tabfmt_read_first(int fd, struct tabfmt_feed *st) {
    /* st — буфер вызывающего (в run_proxy это то же состояние, которым потом кормит труба через
     * epoll): переполнение первой блокирующей записи демона второй таблицей — редкость, но
     * оставлять её хвост здесь и не отдать вызывающему значило бы потерять байты, уже прочитанные
     * с fd. Поэтому состояние ровно одно на весь процесс, а не своё у каждого вызова. */
    for (;;) {
        char chunk[4096];
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1; /* труба закрылась раньше первой таблицы — демон умер */
        int rc = tabfmt_feed(st, chunk, (size_t)r);
        if (rc < 0) return -1;
        if (rc == 2 && table_ack_emit(fd, rc) != 0) return -1;
        if (rc == 2) return -1;
        if (rc == 1) return 0; /* первая таблица разобрана; хвост (если демон прислал вторую
                                * следом же записью) остался в st — его доберёт та же tabfmt_feed
                                * из цикла epoll, без потери байт */
    }
}
