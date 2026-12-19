/* СПЕКА v2 → МОДЕЛЬ (docs/architecture.md, «3. Спека v2», «4в»; справочник формата —
 * docs/spec-v2.md).
 *
 * Спека v2 — YAML (или JSON: libyaml читает и его) с `version: 2` наверху. Дерево строит
 * src/lib/ynode.c, этот файл обходит его и собирает ту же модель, что перевод v1 (model/v1.c):
 * правила, списки, клиенты, выходы и группы. Остальной движок формата не видит.
 *
 * ЧЕМ ОТЛИЧАЕТСЯ ОТ v1 ПО ПОВЕДЕНИЮ РАЗБОРА:
 *   - НЕИЗВЕСТНЫЙ КЛЮЧ — ОТКАЗ. v1 пропускал незнакомые ключи ради совместимости вперёд внутри
 *     мажора, и цена этого известна: опечатка в ключе молча не действовала. У v2 совместимость
 *     вперёд держит `version`, а опечатка называется строкой и столбцом;
 *   - ключ чужого вида — тоже отказ, по битам kind_ops.keys, с тем же доводом;
 *   - все отказы — «файл:строка:столбец: …» (ynode_err): спеку v2 пишет человек руками, и
 *     сообщение без места в тексте заставляло бы искать;
 *   - ссылки по именам (`for`, `to`, `out`, `members`, `over`, `default`, `dns`) проверяются здесь
 *     же: несуществующее имя и круг в группах — отказ.
 *
 * КЛЮЧИ ВИДОВ разбирает не этот файл, а сам вид: здесь значения ключей раскладываются в struct
 * out_keys (то же, что делает v1.c из JSON), и kind_ops.parse проверяет и толкует их одинаково для
 * обоих форматов. Отказ вида приходит без места в тексте — его дополняет место выхода.
 *
 * ЧЕГО ДВИЖОК ЕЩЁ НЕ УМЕЕТ, разбор принимает, проверяет и хранит в модели, но спеку отвергает
 * отказом «ещё не поддерживается в этой версии движка: …» — ПОСЛЕ всех настоящих проверок, чтобы
 * ошибка в спеке называлась раньше, чем то, чего ждать выпуска: balance у правил на само
 * устройство (телефон); dns.cache и dns.upstreams
 * (выпуск 1.11); транспорт туннеля (1.10); встроенные domains/prefixes у списка и app у клиента
 * (потребители читают только файлы и UID); клиенты или списки, которые нельзя свести в одного
 * клиента или один список (компилятор пока берёт у правила одного клиента и один список). Молча
 * не игнорируется ничего. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>
#include <unistd.h>
#include <arpa/inet.h>

#include "spec.h"
#include "utf8text.h"
#include "ynode.h"
#include "check.h"
#include "grpurl.h"
#include "v2.h"
#include "v2keys.h"
#include "plugin.h"
#include "awg.h"

/* Протоколы вида `tunnel` (раздел 3: `kind: tunnel, protocol: vless`) — только из манифестов плагинов:
 * вид «tunnel:<протокол>» (kinds/plugin.c). Ядро протоколов не знает; здесь — их перечень для отказа. */
static void tunnel_protos(char *buf, size_t n) {
    size_t l = 0;
    buf[0] = '\0';
    for (size_t i = 0; i < plugin_kinds_n(); i++) {
        const struct plugin_kind *pk = plugin_kind_ops_at(i)->plugin;
        if (pk && pk->proto && l + 2 < n) l += (size_t)snprintf(buf + l, n - l, "%s%s", l ? ", " : "", pk->proto);
    }
    if (!l) snprintf(buf, n, "пока ни одного: протоколы приходят с плагинами");
}

/* Что о клиенте нужно правилам после его разбора. */
struct v2_client {
    unsigned addr : 1, mac : 1, local : 1, self : 1;
    unsigned hosts : 1;             /* все записи — одиночные хозяева (правило на устройство) */
};

struct v2 {
    const struct ydoc *d;
    struct spec *s;
    struct err *e;
    /* Первое «ещё не поддерживается»: место и что именно. */
    const struct ynode *un_node;
    struct err un;    /* что не поддерживается (текст, код и подстановки) */
    int realip_default;             /* dns.mode */
    char base[4096];                /* каталог файла спеки — для относительных путей (PATH_MAX) */
    int base_err;                   /* каталог определить не удалось: относительные пути не разрешить */
    /* Узлы выходов для сообщений и второго прохода. */
    /* Растут вместе с числом выходов (v2_room) — по ним ходит второй проход, и предельного числа
     * выходов у разбора нет: число выходов с меткой ограничивает раскладка метки (check_slots). */
    const struct ynode **out_key;
    const struct ynode **out_over;
    const struct ynode **out_members;
    const struct ynode **out_default;
    const struct ynode **out_weights;
    const struct ynode **out_ipv6, **out_prefix;
    const struct ynode **out_pm;    /* ключи вида плагина как записаны (проверка x-ref после всей спеки) */
    size_t out_cap;
    struct v2_client *cl;
    size_t cl_cap;
    size_t clients_named, lists_named;
};

/* ---- отказы -------------------------------------------------------------------------------- */

/* Слова-виды узла в подстановках отказа — английскими (текст отказа остаётся русским, а подстановка уходит
 * каркасу, который переводит текст по коду). */
static void shape_args_fix(struct err *t) {
    static const char *const ru[] = { "ничего", "отображение", "список", "пустое значение", "строка", "пустая строка" };
    static const char *const en[] = { "nothing", "a mapping", "a list", "an empty value", "a string", "an empty string" };
    for (size_t i = 0; i < sizeof(ru) / sizeof(*ru); i++) {
        char pat[64];
        snprintf(pat, sizeof(pat), "\":\"%s\"", ru[i]);
        char *h = strstr(t->args, pat);
        if (!h) continue;
        char rest[sizeof(t->args)];
        snprintf(rest, sizeof(rest), "%s", h + strlen(pat));
        snprintf(h, sizeof(t->args) - (size_t)(h - t->args), "\":\"%s\"%s", en[i], rest);
    }
}

/* Отказ с кодом (docs/errors.md): fmt — прежний русский текст, подстановки уходят в args по порядку ("1", "2", …),
 * «имя:строка:столбец» узла — подстановкой "at". */
__attribute__((format(printf, 4, 5)))
static int fail(struct v2 *x, const struct ynode *n, const char *code, const char *fmt, ...) {
    struct err t;
    va_list ap;
    va_start(ap, fmt);
    err_vsetc(&t, code, fmt, ap);
    va_end(ap);
    shape_args_fix(&t);
    return ynode_errc(x->e, x->d, n, &t);
}

/* Отказ, который уже сформулирован без места (вид, группа, сквозная проверка), — с местом. */
static int wrap(struct v2 *x, const struct ynode *n) {
    struct err t = *x->e;
    return ynode_errc(x->e, x->d, n, &t);
}

/* Отказ внутреннего разбора (ключи вида плагина) с путём «where: » спереди. Есть у него свой код — он остаётся, а путь
 * уходит подстановкой "in"; нет — код spec.key_rejected с подстановками «путь» и «причина». */
static int wrap_in(struct v2 *x, const struct ynode *n, const char *where) {
    struct err t = *x->e;
    snprintf(t.msg, sizeof(t.msg), "%s: %.900s", where, x->e->msg);
    if (t.code[0]) {
        err_args_add(t.args, sizeof(t.args), "in", where);
    } else {
        snprintf(t.code, sizeof(t.code), "spec.key_rejected");
        t.args[0] = 0;
        err_args_add(t.args, sizeof(t.args), "1", where);
        err_args_add(t.args, sizeof(t.args), "2", x->e->msg);
    }
    return ynode_errc(x->e, x->d, n, &t);
}

__attribute__((format(printf, 4, 5)))
static void unsup(struct v2 *x, const struct ynode *n, const char *code, const char *fmt, ...) {
    if (x->un_node) return;
    va_list ap;
    va_start(ap, fmt);
    err_vsetc(&x->un, code, fmt, ap);
    va_end(ap);
    x->un_node = n;
}

/* ---- значения ------------------------------------------------------------------------------ */

static const char *shape(const struct ynode *n) {
    if (!n) return "ничего";
    if (n->kind == YN_MAP) return "отображение";
    if (n->kind == YN_SEQ) return "список";
    return ynode_is_null(n) ? "пустое значение" : "строка";
}

static int want_map(struct v2 *x, const struct ynode *n, const char *where) {
    if (n && n->kind == YN_MAP) return 0;
    return fail(x, n, "spec.want_map", "%s — отображение «ключ: значение», а не %s", where, shape(n));
}

/* Строка: скаляр в любом стиле записи, но не пустое значение. */
static int str_of(struct v2 *x, const struct ynode *n, const char *where, const char **out) {
    if (!n || n->kind != YN_SCALAR || ynode_is_null(n))
        return fail(x, n, "spec.want_string", "%s — строка, а не %s", where, shape(n));
    if (!n->str[0]) return fail(x, n, "spec.empty_string", "%s: пустая строка", where);
    ynode_note_text(n);
    *out = n->str;
    return 0;
}

static int copy_to(struct v2 *x, const struct ynode *n, const char *where, const char *v, char *dst,
                   size_t cap) {
    if (strlen(v) >= cap) return fail(x, n, "spec.too_long", "%s: длиннее %zu байт", where, cap - 1);
    memcpy(dst, v, strlen(v) + 1);
    return 0;
}

static int bool_of(struct v2 *x, const struct ynode *n, const char *where, int *out) {
    if (ynode_bool(n, out) == 0) return 0;
    return fail(x, n, "spec.want_bool", "%s — true или false", where);
}

static int long_of(struct v2 *x, const struct ynode *n, const char *where, long lo, long hi,
                   long *out) {
    if (ynode_long(n, out) != 0) return fail(x, n, "spec.want_int", "%s — целое число без кавычек", where);
    if (*out < lo || *out > hi) return fail(x, n, "spec.int_range", "%s — от %ld до %ld", where, lo, hi);
    return 0;
}

/* То же, но границы — из таблицы ключей (v2keys.c): их же показывает схема. */
static int long_k(struct v2 *x, const struct ynode *n, const char *where, const struct v2key *k,
                  long *out) {
    return long_of(x, n, where, k->lo, k->hi, out);
}

static int long_sk(struct v2 *x, const struct ynode *n, const char *where, enum v2_scope sc,
                   const char *key, long *out) {
    return long_k(x, n, where, v2key_find(sc, key), out);
}

/* Перечень: список скаляров или один скаляр — сокращение для списка из одного (`to: youtube` и
 * `to: [youtube]` значат одно). Пустое значение — пустой перечень. */
static size_t n_items(const struct ynode *n) {
    if (!n || ynode_is_null(n)) return 0;
    if (n->kind == YN_SCALAR) return 1;
    return n->kind == YN_SEQ ? n->len : 0;
}

static const struct ynode *item(const struct ynode *n, size_t i) {
    return n->kind == YN_SCALAR ? n : ynode_at(n, i);
}

/* Число элементов перечня константой не ограничено: массивы под них берутся из арены спеки
 * ровно по n_items. */
static int check_items(struct v2 *x, const struct ynode *n, const char *where, int text) {
    if (n && n->kind == YN_MAP)
        return fail(x, n, "spec.want_list", "%s — список [a, b] или одно значение, а не отображение", where);
    size_t k = n_items(n);
    for (size_t i = 0; i < k; i++) {
        const struct ynode *it = item(n, i);
        if (it->kind != YN_SCALAR || ynode_is_null(it) || !it->str[0])
            return fail(x, it, "spec.list_item", "%s: элемент — непустая строка, а не %s", where,
                        it->kind == YN_SCALAR && !ynode_is_null(it) ? "пустая строка" : shape(it));
        if (text) ynode_note_text(it);
    }
    return 0;
}

static int items_ok(struct v2 *x, const struct ynode *n, const char *where) {
    return check_items(x, n, where, 1);
}

/* Ключи отображения — только из перечня. Перечень раздела — в таблице ключей (v2keys.c), общей с
 * схемой `steer spec-schema`; keys_in берёт перечень словами (owner плагина — не ключ схемы). */
static int keys_in(struct v2 *x, const struct ynode *map, const char *where,
                   const char *const *allowed) {
    for (size_t i = 0; i < ynode_len(map); i++) {
        const char *k = ynode_key_at(map, i)->str;
        size_t a = 0;
        while (allowed[a] && strcmp(allowed[a], k)) a++;
        if (allowed[a]) continue;
        char list[256];
        size_t l = 0;
        list[0] = '\0';
        for (a = 0; allowed[a] && l < sizeof(list); a++)
            l += (size_t)snprintf(list + l, sizeof(list) - l, "%s%s", a ? ", " : "", allowed[a]);
        return fail(x, ynode_key_at(map, i), "spec.unknown_key", "неизвестный ключ «%s» в %s (есть: %s)", k, where, list);
    }
    return 0;
}

static int keys_known(struct v2 *x, const struct ynode *map, const char *where, enum v2_scope sc) {
    for (size_t i = 0; i < ynode_len(map); i++) {
        const char *k = ynode_key_at(map, i)->str;
        if (v2key_known(sc, k)) continue;
        char list[256];
        v2keys_list(sc, list, sizeof(list));
        return fail(x, ynode_key_at(map, i), "spec.unknown_key", "неизвестный ключ «%s» в %s (есть: %s)", k, where, list);
    }
    return 0;
}

/* Имя сущности — ключ отображения раздела. */
static int name_of(struct v2 *x, const struct ynode *key, const char *section, char *dst) {
    const char *v = key->str;
    if (!name_ok(v))
        return fail(x, key, "spec.bad_name", "%s: имя «%s» — только буквы, цифры, _ - и точка", section, v);
    return copy_to(x, key, section, v, dst, 32);
}

/* ---- пути ----------------------------------------------------------------------------------
 *
 * ОТНОСИТЕЛЬНЫЙ ПУТЬ — ОТ КАТАЛОГА ФАЙЛА СПЕКИ. Пример раздела 3 пишет `srs: lists/youtube.srs`,
 * `subscription: sub/nl`, `strategy: recheck/yt.conf` — то есть файлы рядом со спекой, в {etc}. От
 * рабочего каталога такой путь значил бы разное у разных процессов (procd, клиент в шелле, init
 * телефона), а виды recheck, xsteer и awg по той же причине требуют абсолютного пути. Поэтому
 * разбор делает путь абсолютным сам, и вид получает уже готовый; в модель, status и diag уходит
 * абсолютный. Спека со стандартного ввода — от рабочего каталога. ctl apply проверяет тело во
 * временном файле рядом со спекой, так что каталог тот же. */
static int path_of(struct v2 *x, const struct ynode *n, const char *where, const char *v, char *dst,
                   size_t cap) {
    if (!spec_path_ok(v))
        return fail(x, n, "spec.bad_path", "%s: путь «%s» — в нём «|», управляющий символ или начало «dns:»; "
                    "переименуйте файл", where, v);
    if (v[0] == '/') return copy_to(x, n, where, v, dst, cap);
    /* Каталог не определился (слишком длинный путь, нет рабочего каталога): оставить путь
     * относительным значило бы тихо сменить смысл — от каталога процесса, а не спеки. */
    if (x->base_err)
        return fail(x, n, "spec.no_spec_dir", "%s: каталог файла спеки не определить — относительный путь «%s» не разрешить, "
                    "задайте абсолютный", where, v);
    if (!x->base[0]) return copy_to(x, n, where, v, dst, cap);
    /* Склейка без промежуточного буфера и без обрезки: обрезанный путь молча искал бы файл спеки
     * по другому имени (I-543). Не влезло — отказ с числом. */
    size_t need = strlen(x->base) + 1 + strlen(v);
    if (need >= cap) return fail(x, n, "spec.path_too_long", "%s: путь с каталогом спеки длиннее %zu байт", where, cap - 1);
    size_t bl = strlen(x->base);
    memcpy(dst, x->base, bl);
    dst[bl] = '/';
    memcpy(dst + bl + 1, v, strlen(v) + 1);
    return 0;
}

/* Каталог файла спеки — от него считаются относительные пути ключей (x-path: etc у видов плагинов
 * считает тот же каталог). 0 — определён (в buf; пусто — stdin, пути остаются как есть); -1 — не
 * определить (слишком длинный путь, нет рабочего каталога). */
int v2_base_dir(const char *name, char *buf, size_t n) {
    buf[0] = '\0';
    if (!name || !strcmp(name, "stdin")) return 0;
    const char *sl = strrchr(name, '/');
    char dir[4096], cwd[4096];
    int k;
    if (sl) k = snprintf(dir, sizeof(dir), "%.*s", (int)(sl - name), name);
    else k = snprintf(dir, sizeof(dir), ".");
    if (k < 0 || (size_t)k >= sizeof(dir)) return -1;
    if (!dir[0]) snprintf(dir, sizeof(dir), "/");
    if (dir[0] == '/') {
        k = snprintf(buf, n, "%s", dir);
        if (k < 0 || (size_t)k >= n) { buf[0] = '\0'; return -1; }
        return 0;
    }
    if (!getcwd(cwd, sizeof(cwd))) return -1;
    if (!strcmp(dir, ".")) k = snprintf(buf, n, "%s", cwd);
    else k = snprintf(buf, n, "%s/%s", cwd, dir);
    if (k < 0 || (size_t)k >= n) { buf[0] = '\0'; return -1; }
    return 0;
}

static void base_of(struct v2 *x, const char *name) {
    x->base_err = v2_base_dir(name, x->base, sizeof(x->base)) != 0;
}

/* ---- адреса клиентов ----------------------------------------------------------------------- */

static int hexd(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int mac_ok(const char *s) {
    for (int i = 0; i < 6; i++, s += 3) {
        if (!hexd(s[0]) || !hexd(s[1])) return 0;
        if (s[2] != (i < 5 ? ':' : '\0')) return 0;
    }
    return 1;
}

/* Адрес, подсеть или диапазон клиента — IPv4 или IPv6. С 1.9 адреса IPv6 законны
 * (docs/architecture.md, «4б»): правило IPv4 берёт записи IPv4, его v6-двойник — записи IPv6, и
 * смесь семейств в одном клиенте допустима. */
static int addr_check(struct v2 *x, const struct ynode *n, const char *where, const char *v) {
    if (!spec_line_family(v))
        return fail(x, n, "spec.bad_address", "%s: «%s» — не адрес IPv4 или IPv6, не подсеть и не диапазон", where, v);
    return 0;
}

/* Место клиенту под cnt записей «кто» вперёд (from_push только заполняет): один кусок арены. */
static int from_reserve(struct v2 *x, const struct ynode *n, struct spec_client *c, size_t cnt) {
    if (!cnt) return 0;
    c->from = (char (*)[64])spec_alloc(x->s, cnt * sizeof(*c->from));
    return c->from ? 0 : fail(x, n, "spec.no_memory", "недостаточно памяти для спеки (%zu записей клиента)", cnt);
}

static int from_push(struct v2 *x, const struct ynode *n, const char *where, struct spec_client *c,
                     const char *v) {
    return copy_to(x, n, where, v, c->from[c->from_n++], sizeof(c->from[0]));
}

/* ---- lan ---------------------------------------------------------------------------------- */

static int p_lan(struct v2 *x, const struct ynode *n) {
    struct spec *s = x->s;
    if (want_map(x, n, "lan") || keys_known(x, n, "lan", V2S_LAN)) return -1;
    const struct ynode *dv = ynode_get(n, "devices"), *ad = ynode_get(n, "addr");
    if (dv) {
        if (items_ok(x, dv, "lan.devices")) return -1;
        if (!n_items(dv)) return fail(x, dv, "spec.lan_devices_empty", "lan.devices: пустой список — некому адресовать правила");
        s->lan_dev_n = 0;
        s->lan_dev = (char (*)[64])spec_alloc(s, n_items(dv) * sizeof(*s->lan_dev));
        if (!s->lan_dev) return fail(x, dv, "spec.no_memory", "недостаточно памяти для спеки (lan.devices)");
        for (size_t i = 0; i < n_items(dv); i++) {
            const struct ynode *it = item(dv, i);
            if (!name_ok(it->str))
                return fail(x, it, "spec.lan_device_name", "lan.devices: «%s» — имя устройства негодного состава", it->str);
            for (size_t k = 0; k < s->lan_dev_n; k++)
                if (!strcmp(s->lan_dev[k], it->str))
                    return fail(x, it, "spec.lan_device_twice", "lan.devices: устройство %s указано дважды", it->str);
            if (copy_to(x, it, "lan.devices", it->str, s->lan_dev[s->lan_dev_n], sizeof(s->lan_dev[0])))
                return -1;
            s->lan_dev_n++;
        }
    }
    if (ad) {
        if (items_ok(x, ad, "lan.addr") || from_reserve(x, ad, &s->lan, n_items(ad))) return -1;
        for (size_t i = 0; i < n_items(ad); i++) {
            const struct ynode *it = item(ad, i);
            if (addr_check(x, it, "lan.addr", it->str) || from_push(x, it, "lan.addr", &s->lan, it->str))
                return -1;
        }
    }
    /* Клиентов по умолчанию описывают ЛИБО адреса, либо устройства — довод у той же проверки в
     * v1.c (from_default рядом с несколькими lan_devices). Одно устройство рядом с адресами —
     * законно: адреса выбирают клиентов, устройство тогда не участвует. */
    if (s->lan.from_n && s->lan_dev_n > 1)
        return fail(x, ad, "spec.lan_addr_and_devices", "lan: клиенты описаны дважды — и addr, и несколько devices. Уберите "
                    "addr — устройства опишут клиентов точнее");
    return 0;
}

/* ---- clients ------------------------------------------------------------------------------ */

/* owner: {plugin} у клиента, списка и правила — добавлено хуком pre_apply (steer-api.md, 3.4). Пишет
 * только подготовленная спека. */
static int owner_of(struct v2 *x, const struct ynode *val, const char *where, const char **dst) {
    const struct ynode *ow = ynode_get(val, "owner");
    if (!ow) return 0;
    if (!x->s->prepared)
        return fail(x, ow, "spec.owner_plugin_only", "%s: owner пишет только плагин — в спеке человека его нет", where);
    static const char *const OK[] = { "plugin", NULL };
    char w[160];
    snprintf(w, sizeof(w), "%s.owner", where);
    const char *pl;
    if (want_map(x, ow, w) || keys_in(x, ow, w, OK)) return -1;
    if (!ynode_get(ow, "plugin")) return fail(x, ow, "spec.no_plugin", "%s: нет plugin", w);
    snprintf(w, sizeof(w), "%s.owner.plugin", where);
    if (str_of(x, ynode_get(ow, "plugin"), w, &pl)) return -1;
    *dst = spec_strdup(x->s, pl);
    return *dst ? 0 : fail(x, ow, "spec.no_memory", "%s: недостаточно памяти для спеки", w);
}

static int p_client(struct v2 *x, const struct ynode *key, const struct ynode *val) {
    struct spec *s = x->s;
    if (spec_reserve_client(s, s->client_n + 1) != 0 ||
        spec_grow((void **)&x->cl, &x->cl_cap, s->client_n + 1, sizeof(*x->cl)) != 0)
        return fail(x, key, "spec.no_memory", "недостаточно памяти для спеки (клиентов: %zu)", s->client_n + 1);
    struct spec_client *c = &s->client[s->client_n];
    struct v2_client *f = &x->cl[s->client_n];
    memset(c, 0, sizeof(*c));
    memset(f, 0, sizeof(*f));
    if (name_of(x, key, "clients", c->name)) return -1;
    if (!strcmp(c->name, "lan"))
        return fail(x, key, "spec.client_lan_reserved", "clients: имя lan занято — так называются клиенты по умолчанию (раздел lan)");
    for (size_t i = 0; i < s->client_n; i++)
        if (!strcmp(s->client[i].name, c->name))
            return fail(x, key, "spec.client_twice", "clients: клиент %s описан дважды", c->name);
    char where[64];
    snprintf(where, sizeof(where), "clients.%s", c->name);
    if (want_map(x, val, where) || keys_known(x, val, where, V2S_CLIENT)) return -1;
    if (owner_of(x, val, where, &c->owner_plugin)) return -1;
    f->hosts = 1;
    const struct ynode *ad = ynode_get(val, "addr"), *mc = ynode_get(val, "mac"),
                       *ud = ynode_get(val, "uid"), *sf = ynode_get(val, "self"),
                       *ap = ynode_get(val, "app");
    char w[96];
    /* Записей «кто» у клиента — сколько написано в addr, mac, uid и self вместе: массив берётся
     * из арены ровно такой длины, предельного числа адресов у клиента нет. */
    if (from_reserve(x, key, c, n_items(ad) + n_items(mc) + n_items(ud) + 1)) return -1;
    if (ad) {
        snprintf(w, sizeof(w), "%s.addr", where);
        if (items_ok(x, ad, w)) return -1;
        for (size_t i = 0; i < n_items(ad); i++) {
            const struct ynode *it = item(ad, i);
            if (addr_check(x, it, w, it->str) || from_push(x, it, w, c, it->str)) return -1;
            if (!spec_one_host(it->str)) f->hosts = 0;
            f->addr = 1;
        }
    }
    if (mc) {
        snprintf(w, sizeof(w), "%s.mac", where);
        if (items_ok(x, mc, w)) return -1;
        for (size_t i = 0; i < n_items(mc); i++) {
            const struct ynode *it = item(mc, i);
            if (!mac_ok(it->str))
                return fail(x, it, "spec.bad_mac", "%s: «%s» — не MAC-адрес (шесть пар шестнадцатеричных цифр через "
                            "двоеточие)", w, it->str);
            if (from_push(x, it, w, c, it->str)) return -1;
            f->mac = 1;
        }
    }
    /* «Кто» на самом телефоне — см. from_is_local в spec.h. В модели это те же строки, что пишет
     * спека v1 в from: «uid:N», «uid:N-M», «self». */
    if (ud) {
        snprintf(w, sizeof(w), "%s.uid", where);
        if (!plat()->local_channels)
            return fail(x, ud, "spec.phone_only_uid", "%s: приложения (uid) — только на телефоне", w);
        if (check_items(x, ud, w, 0)) return -1;
        for (size_t i = 0; i < n_items(ud); i++) {
            const struct ynode *it = item(ud, i);
            char one[64];
            unsigned lo, hi;
            int len = snprintf(one, sizeof(one), "uid:%s", it->str);
            if (len < 0 || (size_t)len >= sizeof(one) || from_uid_range(one, &lo, &hi) != 0)
                return fail(x, it, "spec.bad_uid", "%s: «%s» — не UID приложения (нужно N или N-M)", w, it->str);
            if (lo == 0)
                return fail(x, it, "spec.uid_root", "%s: uid 0 — это root, то есть само ядро steer и системные демоны; их "
                            "трафик правилом не маршрутизируется", w);
            if (lo != hi) f->hosts = 0;
            if (from_push(x, it, w, c, one)) return -1;
            f->local = 1;
        }
    }
    if (sf) {
        int on = 0;
        snprintf(w, sizeof(w), "%s.self", where);
        if (bool_of(x, sf, w, &on)) return -1;
        if (on) {
            if (!plat()->local_channels)
                return fail(x, sf, "spec.phone_only_self", "%s: трафик самого устройства — только на телефоне", w);
            if (from_push(x, sf, w, c, "self")) return -1;
            f->local = f->self = 1;
        }
    }
    if (ap) {
        snprintf(w, sizeof(w), "%s.app", where);
        if (!plat()->local_channels)
            return fail(x, ap, "spec.phone_only_apps", "%s: приложения — только на телефоне", w);
        if (items_ok(x, ap, w)) return -1;
        unsup(x, ap, "spec.unsup_app_names", "%s — имена пакетов приложений; пока пишите uid", w);
    }
    if (!c->from_n && !ap)
        return fail(x, val, "spec.client_empty", "%s: пустой клиент — нужен addr, mac, uid или self", where);
    /* nft не умеет «или» внутри правила: смешанный клиент пришлось бы разбить на два правила
     * (порядок и приоритет разошлись бы с написанным) или взять половину молча. */
    if (f->addr && f->mac)
        return fail(x, val, "spec.client_addr_and_mac", "%s: и addr, и mac в одном клиенте — nft не умеет «или» внутри правила; "
                    "заведите два клиента", where);
    if (f->local && (f->addr || f->mac))
        return fail(x, val, "spec.client_phone_and_lan", "%s: сам телефон (uid, self) и клиенты раздачи (addr, mac) — разные пути "
                    "пакета; заведите два клиента", where);
    if (f->self && c->from_n > 1)
        return fail(x, sf, "spec.self_and_uid", "%s: self уже включает все приложения — уберите uid", where);
    s->client_n++;
    return 0;
}

/* ---- lists -------------------------------------------------------------------------------- */

static int files_of(struct v2 *x, const struct ynode *n, const char *where, const char ***dst,
                    size_t *cnt) {
    if (items_ok(x, n, where)) return -1;
    size_t k = n_items(n);
    if (!k) return 0;
    /* Массив путей и сами пути — в арене спеки: число файлов в списке не ограничено, и всё это
     * отдаётся вместе со спекой. */
    const char **a = (const char **)spec_alloc(x->s, k * sizeof(*a));
    if (!a) return fail(x, n, "spec.no_memory", "%s: недостаточно памяти для спеки (%zu путей)", where, k);
    for (size_t i = 0; i < k; i++) {
        const struct ynode *it = item(n, i);
        char p[256];
        if (path_of(x, it, where, it->str, p, sizeof(p))) return -1;
        const char *kept = spec_strdup(x->s, p);
        if (!kept) return fail(x, it, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
        a[i] = kept;
    }
    *dst = a;
    *cnt = k;
    return 0;
}

static int p_list(struct v2 *x, const struct ynode *key, const struct ynode *val) {
    struct spec *s = x->s;
    if (spec_reserve_list(s, s->list_n + 1) != 0)
        return fail(x, key, "spec.no_memory", "недостаточно памяти для спеки (списков: %zu)", s->list_n + 1);
    struct spec_list *l = &s->list[s->list_n];
    memset(l, 0, sizeof(*l));
    if (name_of(x, key, "lists", l->name)) return -1;
    if (!strcmp(l->name, "all"))
        return fail(x, key, "spec.list_all_reserved", "lists: имя all занято — to: all значит весь трафик");
    for (size_t i = 0; i < s->list_n; i++)
        if (!strcmp(s->list[i].name, l->name))
            return fail(x, key, "spec.list_twice", "lists: список %s описан дважды", l->name);
    char where[64], w[96];
    snprintf(where, sizeof(where), "lists.%s", l->name);
    if (want_map(x, val, where) || keys_known(x, val, where, V2S_LIST)) return -1;
    if (owner_of(x, val, where, &l->owner_plugin)) return -1;
    const struct ynode *n;
    if ((n = ynode_get(val, "srs"))) {
        snprintf(w, sizeof(w), "%s.srs", where);
        if (files_of(x, n, w, &l->srs_files, &l->srs_n)) return -1;
    }
    if ((n = ynode_get(val, "prefixes_file"))) {
        snprintf(w, sizeof(w), "%s.prefixes_file", where);
        if (files_of(x, n, w, &l->prefixes_files, &l->prefixes_n)) return -1;
    }
    if ((n = ynode_get(val, "domains_file"))) {
        snprintf(w, sizeof(w), "%s.domains_file", where);
        if (files_of(x, n, w, &l->domains_files, &l->domains_n)) return -1;
    }
    /* Встроенные адреса и домены (`work: { domains: [corp.example], prefixes: [10.20.0.0/16] }`
     * в примере раздела 3). Компилятор и резолвер читают списки только файлами — потоком, не
     * загружая больших списков в память, — и встроенным записям в модели пока нет места. Форма
     * проверяется сейчас, чтобы спека не оказалась битой в тот день, когда их начнут принимать. */
    size_t inl = 0;
    static const char *const INL[] = { "domains", "prefixes", NULL };
    for (size_t a = 0; INL[a]; a++) {
        if (!(n = ynode_get(val, INL[a]))) continue;
        snprintf(w, sizeof(w), "%s.%s", where, INL[a]);
        if (items_ok(x, n, w)) return -1;
        for (size_t i = 0; i < n_items(n); i++) {
            const struct ynode *it = item(n, i);
            if (a == 1 && !spec_line_family(it->str))
                return fail(x, it, "spec.list_bad_prefix", "%s: «%s» — не адрес, не подсеть и не диапазон", w, it->str);
            if (a == 0 && spec_line_is_addr(it->str))
                return fail(x, it, "spec.list_address_in_domains", "%s: «%s» — адрес, а не домен; ему место в prefixes", w, it->str);
        }
        inl += n_items(n);
        unsup(x, n, "spec.unsup_inline_list", "встроенные %s у списка — пока только файлами: prefixes_file, domains_file, srs",
              INL[a]);
    }
    if ((n = ynode_get(val, "all"))) {
        snprintf(w, sizeof(w), "%s.all", where);
        if (bool_of(x, n, w, &l->all)) return -1;
    }
    if ((n = ynode_get(val, "proto"))) {
        const char *v;
        snprintf(w, sizeof(w), "%s.proto", where);
        if (str_of(x, n, w, &v)) return -1;
        /* `both` — записанное умолчание, как в v1: сужения по протоколу из него не выходит. */
        if (!strcmp(v, "tcp")) l->l4.proto = CH_PROTO_TCP;
        else if (!strcmp(v, "udp")) l->l4.proto = CH_PROTO_UDP;
        else if (!strcmp(v, "both")) l->l4.proto = CH_PROTO_ANY;
        else return fail(x, n, "spec.list_bad_proto", "%s: «%s» — нужен tcp, udp или both", w, v);
    }
    if ((n = ynode_get(val, "ports"))) {
        snprintf(w, sizeof(w), "%s.ports", where);
        if (check_items(x, n, w, 0)) return -1;
        /* Один из оставленных пределов (L4_PORTS_MAX, spec.h): порты размножают адреса списка в
         * составном наборе ядра, поэтому число диапазонов ограничено, и отказ называет причину. */
        if (n_items(n) > L4_PORTS_MAX)
            return fail(x, n, "spec.list_ports_many", "%s: диапазонов портов %zu, а не больше %d — каждый диапазон размножает "
                        "все адреса списка в составном наборе nftables (адрес . протокол . порт), и "
                        "память роутера кончилась бы раньше", w, n_items(n), L4_PORTS_MAX);
        for (size_t i = 0; i < n_items(n); i++) {
            const struct ynode *it = item(n, i);
            struct port_range *r = &l->l4.ports[l->l4.ports_n];
            if (port_range_parse(it->str, r) != 0)
                return fail(x, it, "spec.list_bad_ports", "%s: «%s» — нужно 443 или 50000-65535, числа от 1 до 65535, начало "
                            "не больше конца", w, it->str);
            /* Пересечения ядро в множестве интервалов не примет, и отвергнет весь набор правил. */
            for (size_t k = 0; k < l->l4.ports_n; k++)
                if (l->l4.ports[k].lo <= r->hi && r->lo <= l->l4.ports[k].hi)
                    return fail(x, it, "spec.list_ports_overlap", "%s: диапазоны %u-%u и %u-%u пересекаются — сложите их в один",
                                w, l->l4.ports[k].lo, l->l4.ports[k].hi, r->lo, r->hi);
            l->l4.ports_n++;
        }
    }
    if ((n = ynode_get(val, "override_port"))) {
        long v;
        snprintf(w, sizeof(w), "%s.override_port", where);
        if (long_sk(x, n, w, V2S_LIST, "override_port", &v)) return -1;
        /* Подмена делается по карте fake-IP (поддельный адрес → настоящий с этим портом), то есть
         * только для имён. Список с подсетями или наборами .srs (у них свои адреса и свои
         * сужения в составном наборе) подменой не владеет. */
        if (!l->domains_n || l->prefixes_n || l->srs_n || l->all)
            return fail(x, n, "spec.list_override_port", "%s: подмена порта — только у списка имён (domains_file) без "
                        "prefixes_file, srs и all", w);
        l->l4.override_port = (uint16_t)v;
    }
    int files = l->srs_n || l->prefixes_n || l->domains_n;
    if (l->all && (files || inl))
        return fail(x, val, "spec.list_all_alone", "%s: all — весь трафик; источники рядом с ним ничего не значат", where);
    /* Порты источником совпадения не являются (довод — у той же проверки в v1.c): правило без
     * набора адресов безусловно, и «udp 50000-65535» ко всему интернету уехало бы в выход. */
    if (!l->all && !files && !inl)
        return fail(x, val, "spec.list_no_source", "%s: у списка нет источника — нужен srs, prefixes_file, domains_file или "
                    "all: true", where);
    s->list_n++;
    return 0;
}

/* Список стран ключей `exclude` и `only` (туннеля и группы): одно значение или список. Код — ровно
 * две заглавные латинские буквы, как в флаге: «ru» или «RUS» не совпали бы ни с одним узлом молча.
 * Пустой список — ключа нет. Массив — в арене спеки. */
static int cc_list(struct v2 *x, struct spec *s, const struct ynode *v, const char *w, char (**cc)[3],
                   size_t *ccn) {
    if (items_ok(x, v, w)) return -1;
    if (n_items(v)) {
        *cc = (char (*)[3])spec_alloc(s, n_items(v) * 3);
        if (!*cc) return fail(x, v, "spec.no_memory", "%s: недостаточно памяти для спеки", w);
    }
    for (size_t i2 = 0; i2 < n_items(v); i2++) {
        const struct ynode *it = item(v, i2);
        const char *c = it->str;
        if (strlen(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z')
            return fail(x, it, "spec.bad_country", "%s: «%s» — код страны: две заглавные латинские буквы "
                        "(ISO 3166-1), например RU", w, c);
        for (size_t b = 0; b < *ccn; b++)
            if (!strcmp((*cc)[b], c)) return fail(x, it, "spec.country_twice", "%s: %s указан дважды", w, c);
        memcpy((*cc)[(*ccn)++], c, 3);
    }
    return 0;
}

static int parse_tags(struct v2 *x, const struct ynode *v, const char *w, struct tag_list *tags) {
    if (!v || v->kind != YN_SEQ) return fail(x, v, "spec.want_list", "%s — список строк", w);
    if (items_ok(x, v, w)) return -1;
    tags->n = v->len;
    if (tags->n && !(tags->v = spec_alloc(x->s, tags->n * sizeof(*tags->v))))
        return fail(x,v,"spec.no_memory","%s: недостаточно памяти",w);
    for (size_t i = 0; i < tags->n; i++) {
        const struct ynode *it = item(v,i);
        if (it->style == YS_PLAIN) {
            int boolean;
            const char *s = it->str;
            char *end = NULL;
            if (strchr("+-0123456789.", *s)) (void)strtod(s, &end);
            if (!ynode_bool(it, &boolean) || (end && end != s && !*end))
                return fail(x,it,"spec.list_item","%s: нужен строковый тег; число или true/false возьмите в кавычки",w);
        }
        size_t count = 0;
        for (const unsigned char *p = (const unsigned char *)it->str; *p;) {
            size_t len = *p < 128 ? 1 : utf8_multibyte(p);
            if (!len || ++count > 32 || *p < 32 || *p == 127 || (*p == 0xc2 && p[1] < 0xa0))
                return fail(x,it,"spec.key_rejected","%s: тег — от 1 до 32 знаков без управляющих",w);
            p += len;
        }
        if (!(tags->v[i] = spec_strdup(x->s, it->str))) return fail(x,it,"spec.no_memory","%s: недостаточно памяти",w);
    }
    return 0;
}

static int tags_match(struct tag_list a, struct tag_list b) {
    for (size_t i = 0; i < a.n; i++)
        for (size_t j = 0; j < b.n; j++) if (!strcmp(a.v[i], b.v[j])) return 1;
    return 0;
}

/* ---- outputs ------------------------------------------------------------------------------ */

static int p_obfs(struct v2 *x, const struct ynode *n, const char *name, struct out_obfs *ob) {
    char where[64];
    snprintf(where, sizeof(where), "outputs.%s.obfs", name);
    if (want_map(x, n, where) || keys_known(x, n, where, V2S_OBFS)) return -1;
    const char *v[3] = { "", "", "" };
    /* mode, server, listen — в порядке таблицы ключей (obfs_set берёт их в этом порядке). */
    for (size_t i = 0; i < 3; i++) {
        const char *kn = v2key_name_at(V2S_OBFS, i);
        const struct ynode *it = ynode_get(n, kn);
        char w[96];
        snprintf(w, sizeof(w), "%s.%s", where, kn);
        if (it && str_of(x, it, w, &v[i])) return -1;
        if (strlen(v[i]) > 79) return fail(x, it, "spec.too_long_79", "%s: длиннее 79 байт", w);
    }
    if (obfs_set(name, v[0], v[1], v[2], ob, x->e) != 0) return wrap(x, n);
    return 0;
}

/* Место в семи массивах узлов выходов на n выходов; -1 — нехватка памяти. */
static int v2_room(struct v2 *x, size_t n) {
    if (n <= x->out_cap) return 0;
    size_t nc = x->out_cap ? x->out_cap * 2 : 8;
    while (nc < n) nc *= 2;
    const struct ynode ***f[] = { &x->out_key, &x->out_over, &x->out_members, &x->out_default,
                                  &x->out_weights, &x->out_ipv6, &x->out_prefix, &x->out_pm };
    for (size_t i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
        const struct ynode **p = realloc(*f[i], nc * sizeof(*p));
        if (!p) return -1;
        memset(p + x->out_cap, 0, (nc - x->out_cap) * sizeof(*p));
        *f[i] = p;
    }
    x->out_cap = nc;
    return 0;
}

/* Узел дерева в арене спеки (отображение ключей вида плагина, собранное из узлов спеки). */
static struct ynode *yn_new(struct v2 *x, const struct ynode *at, enum ynode_kind kind, size_t len) {
    struct ynode *n = (struct ynode *)spec_alloc(x->s, sizeof(*n));
    if (!n) return NULL;
    memset(n, 0, sizeof(*n));
    n->kind = kind;
    n->line = at ? at->line : 0;
    n->col = at ? at->col : 0;
    n->len = len;
    if (kind != YN_SCALAR && len) {
        size_t cnt = kind == YN_MAP ? 2 * len : len;
        n->items = (struct ynode **)spec_alloc(x->s, cnt * sizeof(*n->items));
        if (!n->items) return NULL;
    }
    return n;
}

/* Вид выхода недоступен (плагина нет или он отключён): при чтении для apply и check — отказ всей
 * спеки с причиной, при старте и reload — выход вида unavail, остальное работает (steer-api.md, 3.5).
 * Чей вид, ядро знает из реестра плагинов (отключённый плагин), из индекса семени (provides.kinds) или,
 * для официальных плагинов вне семени (tgws), из таблицы offkinds.h; каталога плагинов может и не быть. Возврат: 1 — недоступный выход (why, id
 * заполнены); 0 — вид никому не известен (отказ «неизвестный»); -1 — отказ с причиной уже записан. */
static int kind_unavailable(struct v2 *x, const struct ynode *at, const char *where, const char *vname,
                            char *why, size_t wn, const char **id) {
    *id = NULL;
    if (!plugin_kind_why(vname, why, wn, id)) return 0;
    if (x->s->load_flags & LOAD_STRICT) {
        fail(x, at, "spec.key_rejected", "%s: %s", where, why);
        return -1;
    }
    return 1;
}

/* Первый проход по выходу: вид, общие поля, ключи вида (разбор — у вида), настройка группы.
 * Ссылки на другие выходы (over, members, default) — во втором проходе: цель может стоять ниже. */
static int p_output(struct v2 *x, const struct ynode *key, const struct ynode *val) {
    struct spec *s = x->s;
    if (v2_room(x, s->out_n + 1) != 0 || spec_reserve_out(s, s->out_n + 1) != 0)
        return fail(x, key, "spec.no_memory", "недостаточно памяти для спеки (выходов: %zu)", s->out_n + 1);
    size_t idx = s->out_n;
    struct output o;
    memset(&o, 0, sizeof(o));
    if (name_of(x, key, "outputs", o.name)) return -1;
    for (size_t i = 0; i < s->out_n; i++)
        if (!strcmp(s->out[i].name, o.name))
            return fail(x, key, "spec.output_twice", "outputs: выход %s описан дважды", o.name);
    char where[64], w[128];
    snprintf(where, sizeof(where), "outputs.%s", o.name);
    if (want_map(x, val, where)) return -1;

    const struct ynode *kn = ynode_get(val, "kind"), *pn = ynode_get(val, "protocol");
    const char *kname, *proto = NULL;
    snprintf(w, sizeof(w), "%s.kind", where);
    if (!kn) return fail(x, val, "spec.no_kind", "%s: нет kind", where);
    if (str_of(x, kn, w, &kname)) return -1;
    const struct kind_ops *kd = NULL;
    const struct plugin_kind *pk = NULL;
    char uwhy[400], full[96] = "";
    const char *uid = NULL, *uname = NULL;
    int unav = 0;
    int tunnel = !strcmp(kname, "tunnel");
    if (tunnel) {
        snprintf(w, sizeof(w), "%s.protocol", where);
        char pl[300];
        tunnel_protos(pl, sizeof pl);
        if (!pn) return fail(x, val, "spec.tunnel_needs_protocol", "%s: kind: tunnel нужен protocol (протоколы: %s)", where, pl);
        if (str_of(x, pn, w, &proto)) return -1;
        snprintf(full, sizeof(full), "tunnel:%s", proto);
        /* Протокол — только из манифеста плагина. */
        pk = plugin_kind_find(full);
        if (pk) kd = &pk->ops;
        else {
            int u = kind_unavailable(x, pn, where, full, uwhy, sizeof(uwhy), &uid);
            if (u < 0) return -1;
            if (!u) return fail(x, pn, "spec.unknown_protocol", "%s: протокол «%s» не знаю (протоколы: %s)", w, proto, pl);
            unav = 1;
            uname = full;
        }
    } else if (!plugin_kind_find(kname) && strcmp(kname, "tunnel") != 0 &&
               (snprintf(full, sizeof(full), "tunnel:%s", kname), plugin_kind_find(full) || plugin_kind_why(full, uwhy, sizeof uwhy, &uid))) {
        return fail(x, kn, "spec.tunnel_kind_v2", "%s: в спеке v2 туннель пишется kind: tunnel, protocol: %s", where, kname);
    } else if (!strcmp(kname, kind_plugin_device.name)) {
        /* Устройство держит процесс плагина-владельца: вид заводит разворот (хук expand плагина — в
         * подготовленной спеке, с owner). Человек его не пишет. */
        if (!(s->prepared && ynode_get(val, "owner")))
            return fail(x, kn, "spec.kind_plugin_only", "%s: kind %s заводит только плагин — в подготовленной спеке и с owner", where,
                        kname);
        kd = &kind_plugin_device;
    } else {
        if (!strcmp(kname, "zapret"))
            return fail(x, kn, "spec.kind_zapret_removed", "%s: kind zapret убран из ядра steer: обход DPI — отдельный модуль recheck, без обхода выход заменяет kind: direct", where);
        pk = plugin_kind_find(kname);
        kd = pk ? &pk->ops : kind_by_name_v2(kname);
        if (!kd) {
            int u = kind_unavailable(x, kn, where, kname, uwhy, sizeof(uwhy), &uid);
            if (u < 0) return -1;
            if (!u) {
                char names[300] = "";
                size_t l = 0;
                for (size_t pi = 0; pi < plugin_kinds_n() && l + 40 < sizeof(names); pi++)
                    l += (size_t)snprintf(names + l, sizeof(names) - l, ", %s", plugin_kind_ops_at(pi)->plugin->name);
                return fail(x, kn, "spec.unknown_kind", "%s: неизвестный kind «%s» (есть direct, block, interface, tunnel, "
                            "awg, group%s)", where, kname, names);
            }
            unav = 1;
            uname = kname;
        }
    }
    if (kd && kd->absent && !pk) {
        int u = kind_unavailable(x, tunnel ? pn : kn, where, tunnel ? full : kname, uwhy, sizeof(uwhy), &uid);
        if (u < 0) return -1;
        if (!u) return fail(x, tunnel ? pn : kn, "spec.kind_absent", "%s: %s", where, kd->absent);
        unav = 1;
        uname = tunnel ? full : kname;
    }
    if (unav) {
        if (out_make_unavail(s, &o, uwhy, uid, uname) != 0)
            return fail(x, kn, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
        kd = &kind_unavail;
    }
    o.kind = kd;
    int group = out_group(&o) != NULL;
    unsigned caps = kd->caps;
    if (group) group_cfg_init(&o.grp);

    struct out_keys k;
    memset(&k, 0, sizeof(k));
    k.v2 = 1;
    /* Ключи группы, у которых свой pick: tolerance, interval, url, idle_timeout — latency; weights —
     * balance. Какой pick, известно только после всех ключей (pick может стоять последним). */
    const struct ynode *lat_key = NULL, *w_key = NULL, *by_key = NULL, *cc_key = NULL;
    struct ynode *pm = NULL;            /* ключи вида плагина: отображение из узлов спеки */
    for (size_t i = 0; i < ynode_len(val); i++) {
        const struct ynode *kk = ynode_key_at(val, i), *v = ynode_val_at(val, i);
        const char *ks = kk->str, *sv;
        snprintf(w, sizeof(w), "%s.%s", where, ks);
        if (!strcmp(ks, "kind")) continue;
        if (!strcmp(ks, "tags")) {
            if (parse_tags(x, v, w, &o.tags)) return -1;
            continue;
        }
        if (!strcmp(ks, "protocol")) {
            if (!tunnel) return fail(x, kk, "spec.protocol_tunnel_only", "%s: protocol есть только у kind: tunnel", where);
            continue;
        }
        if (!strcmp(ks, "owner")) {
            /* Кто завёл выход: пишет только подготовленная спека (spec_prepare), человек — нет. */
            if (!s->prepared) return fail(x, kk, "spec.owner_plugin_only", "%s: owner пишет только плагин — в спеке человека его нет", where);
            if (want_map(x, v, w)) return -1;
            static const char *const OK[] = { "plugin", "out", "kind", "keys", "verdict_ttl", "canonical_members", NULL };
            if (keys_in(x, v, w, OK)) return -1;
            ynode_bool(ynode_get(v,"canonical_members"), &o.canonical_members);
            long ttl = 0;
            const struct ynode *tn = ynode_get(v,"verdict_ttl");
            if (tn && (ynode_long(tn,&ttl) || ttl < 1 || ttl > 3600))
                return fail(x,tn,"spec.owner_plugin_only","%s: неверный verdict_ttl",w);
            o.verdict_ttl = (unsigned)ttl;
            const char *op, *oo = NULL;
            char w2[160];
            snprintf(w2, sizeof(w2), "%s.plugin", w);
            if (!ynode_get(v, "plugin")) return fail(x, v, "spec.no_plugin", "%s: нет plugin", w);
            if (str_of(x, ynode_get(v, "plugin"), w2, &op)) return -1;
            if (ynode_get(v, "out")) {
                snprintf(w2, sizeof(w2), "%s.out", w);
                if (str_of(x, ynode_get(v, "out"), w2, &oo)) return -1;
            }
            o.owner_plugin = spec_strdup(s, op);
            o.owner_out = oo ? spec_strdup(s, oo) : NULL;
            if (!o.owner_plugin || (oo && !o.owner_out))
                return fail(x, v, "spec.no_memory", "%s: недостаточно памяти для спеки", w);
            /* Вид и ключи, с которыми выход развернул плагин (plugprep.c, owner_self_json). */
            const struct ynode *okn = ynode_get(v, "kind"), *okk = ynode_get(v, "keys");
            if (okn && okn->kind == YN_SCALAR) o.owner_kind = spec_strdup(s, okn->str);
            if (okk) {
                char *kj;
                if (plugin_keys_raw(okk, &kj) != 0) return fail(x, v, "spec.no_memory", "%s: недостаточно памяти для спеки", w);
                o.owner_keys = spec_strdup(s, kj);
                free(kj);
            }
            continue;
        }
        /* Выход недоступного вида: ключи вида проверить нечем — пропускаются; on_fail и device
         * читаются, остальное общее (ipv6, prefix, over) без устройства ничего не значит. */
        if (unav && strcmp(ks, "on_fail") && strcmp(ks, "device")) {
            if (!pm) {
                pm = yn_new(x, val, YN_MAP, ynode_len(val));
                if (!pm) return fail(x, val, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
                pm->len = 0;
            }
            pm->items[2 * pm->len] = (struct ynode *)kk;
            pm->items[2 * pm->len + 1] = (struct ynode *)v;
            pm->len++;
            continue;
        }
        if (!strcmp(ks, "on_fail")) {
            /* Что делать, когда выход не работает, — у выхода с устройством, у группы и у видов
             * с меткой (tgws, модуль DPI). У direct отказывать нечему. */
            if (!v2key_applies(v2key_out_find("on_fail", W_FAIL), kd, group))
                return fail(x, kk, "spec.no_on_fail", "%s: у kind: %s нет on_fail — он не может отказать", where, kd->name);
            if (str_of(x, v, w, &sv)) return -1;
            if (!strcmp(sv, "drop")) o.on_fail = FAIL_DROP;
            else if (!strcmp(sv, "direct")) o.on_fail = FAIL_DIRECT;
            else if (!strcmp(sv, "zapret") && plat()->zapret) o.on_fail = FAIL_ZAPRET;
            else if (!strcmp(sv, "zapret"))
                return fail(x, v, "spec.on_fail_phone", "%s: zapret на телефоне нет — нужен drop или direct", w);
            else if (!plat()->zapret) return fail(x, v, "spec.on_fail_bad", "%s: «%s» — нужен drop или direct", w, sv);
            else return fail(x, v, "spec.on_fail_bad_zapret", "%s: «%s» — нужен drop, direct или zapret", w, sv);
            continue;
        }
        if (!strcmp(ks, "ipv6")) {
            /* IPv6 от хоста (шаг 8 выпуска 1.10, spec.h: enum out_ipv6). off — любому выходу, чей
             * вид IPv6 несёт (interface, awg, модуль DPI), и группе; routed и nat — только туннелю с
             * устройством (interface, awg): это свойство пира на том конце, а у группы его нет —
             * его пишут у члена. */
            if (str_of(x, v, w, &sv)) return -1;
            enum out_ipv6 m;
            if (!strcmp(sv, "routed")) m = OUT_V6_ROUTED;
            else if (!strcmp(sv, "nat")) m = OUT_V6_NAT;
            else if (!strcmp(sv, "off")) m = OUT_V6_OFF;
            else return fail(x, v, "spec.ipv6_bad", "%s: «%s» — нужен routed, nat или off", w, sv);
            if (!v2key_applies(v2key_out_find("ipv6", W_IPV6), kd, group))
                return fail(x, kk, "spec.ipv6_not_carried", "%s: kind: %s IPv6 не несёт — его правила IPv6 и так отвергаются, "
                            "ключ ipv6 ему не нужен", where, kd->name);
            if (m != OUT_V6_OFF && group)
                return fail(x, v, "spec.ipv6_group", "%s: %s — свойство туннеля на том конце, у группы его нет: "
                            "задайте его у члена", w, sv);
            /* Туннель, завершающий соединения у себя (vless, hysteria2, прокси: KC_TCP_REDIR), IPv6 несёт, но
             * хоста с префиксом на том конце у него нет, и подмены он не просит: ему доступен только off. */
            if (m != OUT_V6_OFF && (!(caps & KC_DEVICE) || (caps & KC_TCP_REDIR)))
                return fail(x, v, "spec.ipv6_tunnel_only", "%s: %s — только у выхода с туннелем (kind: interface, awg); "
                            "у kind: %s есть только off", w, sv, kd->name);
            o.ipv6 = m;
            x->out_ipv6[idx] = v;
            continue;
        }
        if (!strcmp(ks, "prefix")) {
            /* Префикс хоста у ipv6: routed. Что с ним не так — говорит разбор префикса; что он
             * стоит без routed — проверка после всех ключей (ipv6 может стоять и после). */
            if (str_of(x, v, w, &sv)) return -1;
            char why[200];
            if (v6pfx_parse(sv, &o.v6pfx, why, sizeof(why)) != 0) return fail(x, v, "spec.ipv6_rejected", "%s: %s", w, why);
            o.v6pfx_given = 1;
            x->out_prefix[idx] = v;
            continue;
        }
        if (!strcmp(ks, "over")) {
            if (str_of(x, v, w, &sv)) return -1;
            if (!name_ok(sv)) return fail(x, v, "spec.over_name", "%s: «%s» — имя другого выхода", w, sv);
            if (copy_to(x, v, w, sv, o.over, sizeof(o.over))) return -1;
            x->out_over[idx] = v;
            continue;
        }
        if (!strcmp(ks, "device")) {
            if (group)
                return fail(x, kk, "spec.group_no_device", "%s: у группы нет своего устройства — оно у членов (members)", where);
            if (!v2key_applies(v2key_out_find("device", W_DEVICE), kd, group))
                return fail(x, kk, "spec.kind_no_device", "%s: у kind: %s нет устройства — трафик никуда не уводится", where,
                            kd->name);
            if (str_of(x, v, w, &sv)) return -1;
            if (!name_ok(sv)) return fail(x, v, "spec.device_bad_name", "%s: «%s» — имя устройства негодного состава", w, sv);
            /* all и default ядро Linux устройству не даёт (/proc/sys/net/ipv4/conf/all, default). */
            if (!strcmp(sv, "all") || !strcmp(sv, "default"))
                return fail(x, v, "spec.device_reserved", "%s: «%s» — это имя ядро Linux устройству не даёт; "
                            "назовите иначе или уберите device", w, sv);
            if (copy_to(x, v, w, sv, o.device, sizeof(o.device))) return -1;
            continue;
        }
        /* Ключи вида плагина — всё, что не общее: по схеме из манифеста (plugin_keys_check). Раньше
         * пула туннеля и группы: interval, by, pick у протокола плагина — его собственные ключи. */
        if (pk) {
            if (!pm) {
                pm = yn_new(x, val, YN_MAP, ynode_len(val));
                if (!pm) return fail(x, val, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
                pm->len = 0;
            }
            pm->items[2 * pm->len] = (struct ynode *)kk;
            pm->items[2 * pm->len + 1] = (struct ynode *)v;
            pm->len++;
            continue;
        }
        const struct v2key *kkey = v2key_out_find(ks, W_KK), *gkey = v2key_out_find(ks, W_GROUP);
        /* Страна члена группы: exclude и only — у группы с выбором по порядку или задержке
         * (проверка после цикла). */
        if (group && gkey && (gkey->flags & VF_NOMSG)) {
            int only = !strcmp(ks, "only");
            if (cc_list(x, s, v, w, only ? &o.grp.ccsel.only : &o.grp.ccsel.cc,
                        only ? &o.grp.ccsel.only_n : &o.grp.ccsel.cc_n))
                return -1;
            cc_key = kk;
            continue;
        }
        if (gkey && !(gkey->flags & VF_NOMSG)) {
            if (!group) return fail(x, kk, "spec.group_only_key", "%s: %s есть только у kind: group", where, ks);
            long lv;
            if (!strcmp(ks, "pick")) {
                if (str_of(x, v, w, &sv)) return -1;
                if (!strcmp(sv, "order")) o.grp.pick = PICK_ORDER;
                else if (!strcmp(sv, "latency")) o.grp.pick = PICK_LATENCY;
                else if (!strcmp(sv, "manual")) o.grp.pick = PICK_MANUAL;
                else if (!strcmp(sv, "balance")) o.grp.pick = PICK_BALANCE;
                else return fail(x, v, "spec.pick_bad", "%s: «%s» — нужен order, latency, manual или balance", w, sv);
            } else if (!strcmp(ks, "members_tags")) {
                if (parse_tags(x, v, w, &o.grp.members_tags)) return -1;
            } else if (!strcmp(ks, "members")) {
                if (items_ok(x, v, w)) return -1;
                x->out_members[idx] = v;
            } else if (!strcmp(ks, "default")) {
                if (str_of(x, v, w, &sv)) return -1;
                x->out_default[idx] = v;
            } else if (!strcmp(ks, "tolerance")) {
                if (long_k(x, v, w, v2key_out_find("tolerance", W_GROUP), &lv)) return -1;
                o.grp.lat_tolerance_ms = (int)lv;
                lat_key = kk;
            } else if (!strcmp(ks, "interval")) {
                if (long_k(x, v, w, v2key_out_find("interval", W_GROUP), &lv)) return -1;
                o.grp.lat_interval_s = (int)lv;
                lat_key = kk;
            } else if (!strcmp(ks, "url")) {
                /* Адрес проверки urltest (docs/spec-v2.md). https — только там, где есть TLS: в
                 * статической сборке без него (микропакет tgws) его нет, и адрес, который замер не
                 * сможет спросить, лучше назвать при разборе, чем молча мерить им «не измерено» у
                 * всех членов. */
                struct urltest_url u;
                char why[160];
                if (str_of(x, v, w, &sv)) return -1;
                if (urltest_url_parse(sv, &u, why, sizeof(why)) != 0)
                    return fail(x, v, "spec.key_rejected", "%s: %s", w, why);
                if (u.https && urltest_https_refused())
                    return fail(x, v, "spec.no_tls_build", "%s: https:// в этой сборке нет (сборка без TLS) — нужен пакет "
                                "steer-core или адрес http://", w);
                if (copy_to(x, v, w, sv, o.grp.url, sizeof(o.grp.url))) return -1;
                lat_key = kk;
            } else if (!strcmp(ks, "idle_timeout")) {
                if (long_k(x, v, w, v2key_out_find("idle_timeout", W_GROUP), &lv)) return -1;
                o.grp.idle_timeout_s = (int)lv;
                lat_key = kk;
            } else if (!strcmp(ks, "by")) {
                /* Чем balance раздаёт новые соединения: случайно или хешем адресов (balance.c). */
                if (str_of(x, v, w, &sv)) return -1;
                int b = BY_CONNECTION;
                while (b <= BY_SITE_CLIENT && strcmp(group_by_name(b), sv)) b++;
                if (b > BY_SITE_CLIENT)
                    return fail(x, v, "spec.by_bad", "%s: «%s» — нужен connection, site или site_client", w, sv);
                o.grp.by = b;
                by_key = kk;
            } else {
                /* weights — число на каждого члена, по порядку members; сколько членов, станет
                 * известно во втором проходе — там и сверяется длина. */
                if (check_items(x, v, w, 0)) return -1;
                for (size_t i2 = 0; i2 < n_items(v); i2++)
                    if (long_k(x, item(v, i2), w, v2key_out_find("weights", W_GROUP), &lv)) return -1;
                x->out_weights[idx] = v;         /* веса ложатся в группу во втором проходе */
                w_key = kk;
            }
            continue;
        }
        if (!kkey) {
            /* Подсказка — ключи, которые у этого вида есть (таблица ключей, v2keys.c). */
            char list[300];
            v2keys_out_list(kd, group, tunnel, proto, list, sizeof(list));
            return fail(x, kk, "spec.unknown_key", "неизвестный ключ «%s» в %s (есть: %s)", ks, where, list);
        }
        if (!v2key_applies(kkey, kd, group))
            return fail(x, kk, "spec.key_owner_only", "%s: ключ %s есть только у %s", where, ks, kkey->owner);
        if (!strcmp(ks, "obfs")) {
            if (p_obfs(x, v, o.name, &k.obfs)) return -1;
        } else if (!strcmp(ks, "userspace")) {
            if (str_of(x, v, w, &sv)) return -1;
            if (strlen(sv) >= sizeof k.userspace || !*sv)
                return fail(x, v, "spec.awg_mode", "%s: нужен auto, required или off", w);
            strcpy(k.userspace, sv);
        } else if (!strcmp(ks, "conf")) {
            if (str_of(x, v, w, &sv) || path_of(x, v, w, sv, k.conf, sizeof(k.conf))) return -1;
        } else if (!strcmp(ks, "strategy")) {
            if (str_of(x, v, w, &sv) || path_of(x, v, w, sv, k.opts_file, sizeof(k.opts_file))) return -1;
        }
    }

    /* Недоступный вид: ключи записаны как есть — печать спеки (spec convert) их не теряет. */
    if (unav && pm) {
        char *raw;
        if (plugin_keys_raw(pm, &raw) != 0) return fail(x, val, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
        o.plg.keys_json = spec_strdup(s, raw);
        free(raw);
        if (!o.plg.keys_json) return fail(x, val, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
    }
    if (x->out_prefix[idx] && o.ipv6 != OUT_V6_ROUTED)
        return fail(x, x->out_prefix[idx], "spec.prefix_routed_only", "%s: prefix — префикс хоста, он есть только у ipv6: routed",
                    where);
    if (group) {
        if (!x->out_members[idx] && !o.grp.members_tags.n) return fail(x, val, "spec.group_needs_members", "%s: у группы нужен members или members_tags", where);
        if (lat_key && o.grp.pick != PICK_LATENCY)
            return fail(x, lat_key, "spec.latency_only", "%s: %s — замер задержки, он есть только у pick: latency", where,
                        lat_key->str);
        if (cc_key && o.grp.pick != PICK_LATENCY && o.grp.pick != PICK_ORDER)
            return fail(x, cc_key, "spec.country_pick_only", "%s: %s — выбор члена по стране, он есть только у pick: latency "
                        "и order", where, cc_key->str);
        for (size_t i2 = 0; i2 < o.grp.ccsel.only_n; i2++)
            for (size_t b = 0; b < o.grp.ccsel.cc_n; b++)
                if (!strcmp(o.grp.ccsel.only[i2], o.grp.ccsel.cc[b]))
                    return fail(x, ynode_get(val, "only"), "spec.country_both", "%s: %s — и в only, и в exclude", where,
                                o.grp.ccsel.cc[b]);
        if (w_key && o.grp.pick != PICK_BALANCE)
            return fail(x, w_key, "spec.weights_balance_only", "%s: weights — доли соединений, они есть только у pick: balance", where);
        if (by_key && o.grp.pick != PICK_BALANCE)
            return fail(x, by_key, "spec.by_balance_only", "%s: by — как раздавать соединения, он есть только у pick: balance",
                        where);
    } else {
        if (pk) {
            char conf[2 * 256], etc[256], *json;
            const struct ynode *at = NULL;
            plugin_etc(etc, sizeof(etc));
            snprintf(conf, sizeof(conf), "%s/conf/%s", etc, pk->owner->id);
            if (plugin_keys_check(pk, pm, x->base, conf, &json, &at, x->e) != 0) {
                return wrap_in(x, at ? at : val, where);
            }
            o.plg.pk = pk;
            o.plg.keys_json = spec_strdup(s, json);
            free(json);
            if (!o.plg.keys_json) return fail(x, val, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
            /* Ресурсы выхода (порты, очереди) — выданные при подготовке, alloc.json. */
            if (s->prepared && (pk->res_ports || pk->res_queues) &&
                plugin_alloc_lookup(s, pk, o.name, &o.plg.ports, &o.plg.ports_n, &o.plg.queues,
                                    &o.plg.queues_n) != 0)
                return fail(x, val, "spec.resources_not_allocated", "%s: ядро не выделило порты или очереди выхода. Примените конфигурацию заново (steer apply)", where);
            /* Выход вида с разворотом или ресурсами в неподготовленной спеке не готов: хук ещё не
             * исполнен, номера не выданы. Спека человека (LOAD_HUMAN) читается как написана. */
            if ((pk->expand.prog || pk->res_ports || pk->res_queues) && !s->prepared &&
                !(s->load_flags & LOAD_HUMAN)) {
                if (s->load_flags & LOAD_STRICT)
                    return fail(x, val, "spec.not_prepared", "%s: плагин ещё не подготовил выход. Примените конфигурацию заново (steer apply)", where);
                if (out_make_unavail(s, &o, "плагин ещё не подготовил выход. Примените конфигурацию заново", pk->owner->id, pk->name) != 0)
                    return fail(x, val, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
                kd = &kind_unavail;
            }
        }
        /* Разбор и проверка ключей — у вида (один разбор на оба формата, kind.h). */
        if (kd->parse && kd->parse(&o, &k, x->e) != 0) return wrap(x, key);
        if (kd->check && kd->check(s, &o, x->e) != 0) return wrap(x, key);
    }
    x->out_key[idx] = key;
    x->out_pm[idx] = pm;
    s->out[s->out_n++] = o;
    return 0;
}

static int out_idx(const struct spec *s, const char *name) {
    for (size_t i = 0; i < s->out_n; i++)
        if (!strcmp(s->out[i].name, name)) return (int)i;
    return -1;
}

/* Круг в группах: a → b → a. Обход в глубину по членам-группам; path — путь для сообщения. */
static int group_cycle(const struct spec *s, int at, int *state, int *path, int depth, int *len) {
    state[at] = 1;
    path[depth] = at;
    const struct group_cfg *g = out_group(&s->out[at]);
    for (size_t i = 0; g && i < g->members_n; i++) {
        int m = g->members[i];
        if (!spec_is_named((unsigned)m) || !out_group(&s->out[m])) continue;   /* безымянные — не группы */
        if (state[m] == 1) { path[depth + 1] = m; *len = depth + 2; return 1; }
        if (!state[m] && group_cycle(s, m, state, path, depth + 1, len)) return 1;
    }
    state[at] = 2;
    return 0;
}

/* Ключ экземпляра — выход подписки и множество допустимых стран группы, не порядок
 * кодов в YAML. Последняя позиция — отсутствие флага (допустимо при одном exclude).
 * Короткое имя годится и для IFNAMSIZ; равенство подтверждаем полным ключом. */
enum { CC_CODES = 26 * 26, CC_COUNT = CC_CODES + 1, CC_INSTANCES = 32 };
static int cc_slot(const char *cc) {
    return (cc[0] - 'A') * 26 + cc[1] - 'A';
}

/* Копируем уже проверенные ключи, заменяя только фильтр стран. Пересечение
 * без флага выражается одним only, с флагом «страна неизвестна допустима» — exclude.
 * Пустое пересечение НЕ пишется как only: [] (это значило бы «все»). */
static int instance_keys(struct v2 *x, struct output *o, const struct ynode *keys,
                         const unsigned char group[CC_COUNT]) {
    const struct plugin_kind *pk = out_plugin_kind(o);
    const struct ynode *only = ynode_get(keys,"only"), *exclude = ynode_get(keys,"exclude");
    unsigned char allow[CC_COUNT];
    memset(allow, !n_items(only), sizeof allow);
    for (int pass = 0; pass < 2; pass++) {
        const struct ynode *list = pass ? exclude : only;
        for (size_t j = 0; j < n_items(list); j++) {
            const char *cc = item(list,j)->str;
            if (!cc || strlen(cc) != 2 || strspn(cc,"ABCDEFGHIJKLMNOPQRSTUVWXYZ") != 2)
                return fail(x,item(list,j),"spec.bad_country","%s: нужен двухбуквенный код страны",o->name);
            allow[cc_slot(cc)] = !pass;
        }
    }
    for (size_t j = 0; j < CC_COUNT; j++) allow[j] &= group[j];
    if (!memchr(allow,1,sizeof allow)) {
        /* Тип туннеля известен: недоступный член не должен ломать over или отнимать
         * IPv6 у всей группы. Помощник при этом не запускается. */
        unsigned caps = out_caps(o);
        if (out_make_unavail(x->s,o,"фильтры стран группы и подписки не пересекаются",NULL,pk->name)) return -1;
        o->plg.unavailable_caps = caps;
        return 0;
    }

    struct ynode *map = yn_new(x,keys,YN_MAP,keys->len+1);
    if (!map) return -1;
    map->len = 0;
    for (size_t i = 0; i < keys->len; i++) {
        const char *k = ynode_key_at(keys,i)->str;
        if (!strcmp(k,"only") || !strcmp(k,"exclude")) continue;
        memcpy(map->items + 2*map->len++, keys->items + 2*i, 2*sizeof(*map->items));
    }
    size_t n = 0;
    for (int j = 0; j < CC_CODES; j++) n += allow[j] != allow[CC_CODES];
    if (n) {
        struct ynode *key = yn_new(x,keys,YN_SCALAR,0), *seq = yn_new(x,keys,YN_SEQ,n);
        if (!seq || !key) return -1;
        key->str = allow[CC_CODES] ? "exclude" : "only"; key->len = strlen(key->str);
        map->items[2*map->len] = key; map->items[2*map->len++ + 1] = seq;
        seq->len = 0;
        for (int j = 0; j < CC_CODES; j++) if (allow[j] != allow[CC_CODES]) {
            char cc[3] = { 'A'+j/26, 'A'+j%26, 0 };
            struct ynode *v = yn_new(x,keys,YN_SCALAR,2);
            if (!v || !(v->str = spec_strdup(x->s,cc))) return -1;
            v->style = YS_DOUBLE;
            seq->items[seq->len++] = v;
        }
    }
    char etc[256], conf[512], *json;
    plugin_etc(etc,sizeof etc);
    snprintf(conf,sizeof conf,"%s/conf/%s",etc,pk->owner->id);
    const struct ynode *at = NULL;
    if (plugin_keys_check(pk,map,x->base,conf,&json,&at,x->e)) return wrap_in(x,at ? at : keys,o->name);
    o->plg.keys_json = spec_strdup(x->s,json);
    free(json);
    return o->plg.keys_json ? 0 : -1;
}

static int country_instances(struct v2 *x) {
    struct spec *s = x->s;
    size_t original = s->out_n;
    const unsigned char *masks[CC_INSTANCES];
    for (size_t i = 0; i < original; i++) {
        const struct group_cfg *g = out_group(&s->out[i]);
        if (!g || (!g->ccsel.only_n && !g->ccsel.cc_n)) continue;
        unsigned char mask[CC_COUNT];
        memset(mask, !g->ccsel.only_n, sizeof mask);
        for (size_t j = 0; j < g->ccsel.only_n; j++) mask[cc_slot(g->ccsel.only[j])] = 1;
        for (size_t j = 0; j < g->ccsel.cc_n; j++) mask[cc_slot(g->ccsel.cc[j])] = 0;
        /* members лежит в арене, а сам sp->out может переехать при добавлении. */
        unsigned *members = g->members;
        size_t mn = g->members_n;
        for (size_t k = 0; k < mn; k++) {
            size_t base = members[k];
            const struct plugin_kind *pk = out_plugin_kind(&s->out[base]);
            if (!pk || !pk->proto || !ynode_get(x->out_pm[base],"subscription")) continue;
            const struct ynode *props = ynode_get(pk->schema,"properties");
            if (!ynode_get(props,"only") || !ynode_get(props,"exclude") || pk->res_ports || pk->res_queues || pk->expand.prog)
                return fail(x,x->out_key[i],"spec.country_instance_kind","%s: вид %s не поддерживает отдельный экземпляр подписки с фильтром стран",s->out[i].name,pk->name);
            struct output o = s->out[base];
            uint32_t h = 2166136261u;
            for (const char *p=o.name; *p; p++) h = (h ^ (unsigned char)*p) * 16777619u;
            for (size_t j=0; j<sizeof mask; j++) h = (h ^ mask[j]) * 16777619u;
            char name[16]; snprintf(name,sizeof name,"sc%08x",h);
            int idx = out_idx(s,name);
            if (idx >= 0 && (size_t)idx >= original && !strcmp(out_member_name(&s->out[idx]),o.name) &&
                !memcmp(mask,masks[idx-original],sizeof mask)) { members[k]=(unsigned)idx; continue; }
            for (size_t j=0; idx<0 && j<s->out_n; j++) if (!strcmp(name,s->out[j].device)) idx=(int)j;
            if (idx >= 0) return fail(x,x->out_key[i],"spec.country_instance_collision","%s: служебное имя или устройство %s уже занято",s->out[i].name,name);
            if (s->out_n-original >= CC_INSTANCES)
                return fail(x,x->out_key[i],"spec.country_instance_limit","%s: нужно более %d экземпляров подписок по странам; сократите число разных фильтров",s->out[i].name,CC_INSTANCES);
            unsigned char *saved = spec_alloc(s,sizeof mask);
            const char *origin = spec_strdup(s,o.name);
            if (!saved || !origin || v2_room(x,s->out_n+1) || spec_reserve_out(s,s->out_n+1)) goto oom;
            memcpy(saved,mask,sizeof mask); masks[s->out_n-original]=saved;
            snprintf(o.name,sizeof o.name,"%s",name); snprintf(o.device,sizeof o.device,"%s",name);
            o.tags = (struct tag_list){0}; o.on_fail = FAIL_DROP;
            /* Префикс LAN принадлежит исходному донору, а не второй сессии подписки. */
            if (o.ipv6 == OUT_V6_ROUTED) { o.ipv6 = OUT_V6_NAT; o.v6pfx_given = 0; o.v6pfx=(struct v6pfx){0}; }
            if (instance_keys(x,&o,x->out_pm[base],mask)) {
                if (x->e->msg[0]) return -1;
                goto oom;
            }
            o.plg.derived_from = origin;
            x->out_key[s->out_n] = x->out_key[base];
            members[k] = (unsigned)s->out_n;
            s->out[s->out_n++] = o;
        }
    }
    return 0;
oom:
    return fail(x,NULL,"spec.no_memory","недостаточно памяти для экземпляров подписок");
}

static int p_outputs_links_tail(struct v2 *x, int *state, int *path, unsigned char *sealed);

/* Второй проход: ссылки выходов друг на друга. */
static int p_outputs_links(struct v2 *x) {
    struct spec *s = x->s;
    for (size_t i = 0; i < s->out_n; i++) {
        struct output *o = &s->out[i];
        if (x->out_over[i] && out_idx(s, o->over) < 0)
            return fail(x, x->out_over[i], "spec.over_missing", "outputs.%s.over: выхода «%s» нет в outputs", o->name,
                        o->over);
        if (!out_group(o)) continue;
        const struct ynode *mn = x->out_members[i];
        /* Массивы группы (члены, веса, «жив», замеры) — из арены ровно на число членов. */
        size_t cap = n_items(mn);
        for (size_t j = 0; o->grp.members_tags.n && j < s->out_n; j++)
            cap += i != j && tags_match(o->grp.members_tags, s->out[j].tags);
        if (!cap) return fail(x, x->out_key[i], "spec.group_no_members", "outputs.%s: у группы нет членов после отбора", o->name);
        if (group_members_alloc(s, &o->grp, cap) != 0)
            return fail(x, mn, "spec.no_memory", "outputs.%s.members: недостаточно памяти для спеки (%zu членов)",
                        o->name, n_items(mn));
        for (size_t k = 0; k < n_items(mn); k++) {
            const struct ynode *it = item(mn, k);
            int m = out_idx(s, it->str);
            if (m < 0) return fail(x, it, "spec.member_missing", "outputs.%s.members: выхода «%s» нет в outputs", o->name, it->str);
            if (m == (int)i)
                return fail(x, it, "spec.member_self", "outputs.%s.members: группа не может быть членом самой себя", o->name);
            for (size_t b = 0; b < o->grp.members_n; b++)
                if (o->grp.members[b] == (unsigned)m)
                    return fail(x, it, "spec.member_twice", "outputs.%s.members: %s указан дважды", o->name, it->str);
            o->grp.members[o->grp.members_n++] = (unsigned)m;
        }
        o->grp.explicit_n = o->grp.members_n;
        for (size_t j = 0; o->grp.members_tags.n && j < s->out_n; j++) {
            if (i == j || !tags_match(o->grp.members_tags, s->out[j].tags)) continue;
            size_t k = 0;
            while (k < o->grp.explicit_n && o->grp.members[k] != j) k++;
            if (k == o->grp.explicit_n) o->grp.members[o->grp.members_n++] = (unsigned)j;
        }
        const struct ynode *dn = x->out_default[i];
        if (dn) {
            for (size_t b = 0; b < o->grp.members_n; b++)
                if (!strcmp(spec_out(s, o->grp.members[b])->name, dn->str)) o->grp.def = (int)b;
            if (o->grp.def < 0)
                return fail(x, dn, "spec.default_not_member", "outputs.%s.default: «%s» — не член группы", o->name, dn->str);
            if (o->grp.pick != PICK_MANUAL)
                return fail(x, dn, "spec.default_manual_only", "outputs.%s.default: default есть только у pick: manual", o->name);
        }
        const struct ynode *wn = x->out_weights[i];
        if (wn && n_items(wn) != o->grp.explicit_n)
            return fail(x, wn, "spec.weights_count", "outputs.%s.weights: весов %zu, а членов %zu — по весу на каждого члена, "
                        "по порядку members", o->name, n_items(wn), o->grp.explicit_n);
        for (size_t k = 0; wn && k < n_items(wn); k++) {
            long lv = 0;
            ynode_long(item(wn, k), &lv);        /* значение уже проверено в первом проходе */
            o->grp.weight[k] = (unsigned char)lv;
        }
    }
    if (!(s->load_flags & LOAD_HUMAN) && country_instances(x)) return -1;
    int *state = calloc(s->out_n ? s->out_n : 1, sizeof(int));
    int *path = malloc((s->out_n + 1) * sizeof(int));
    unsigned char *sealed = calloc(s->out_n ? s->out_n : 1, 1);
    if (!state || !path || !sealed) {
        free(state); free(path); free(sealed);
        return fail(x, NULL, "spec.no_memory", "недостаточно памяти для проверки спеки");
    }
    int rc = p_outputs_links_tail(x, state, path, sealed);
    free(state); free(path); free(sealed);
    return rc;
}

/* Второй проход, продолжение: круги в группах, члены без устройства, донор IPv6, замыкание групп.
 * Рабочие массивы приходят от p_outputs_links и живут по числу выходов. */
static int p_outputs_links_tail(struct v2 *x, int *state, int *path, unsigned char *sealed) {
    struct spec *s = x->s;
    int len = 0;
    for (size_t i = 0; i < s->out_n; i++) {
        if (!out_group(&s->out[i]) || state[i]) continue;
        if (group_cycle(s, (int)i, state, path, 0, &len)) {
            int start = 0;
            while (path[start] != path[len - 1]) start++;
            char p[400];
            size_t pl = 0;
            p[0] = '\0';
            for (int k = start; k < len && pl < sizeof(p); k++)
                pl += (size_t)snprintf(p + pl, sizeof(p) - pl, "%s%s", k > start ? " → " : "",
                                       s->out[path[k]].name);
            return fail(x, x->out_members[path[start]], "spec.group_cycle", "группы замыкаются в круг (%s) — выбор члена "
                        "не кончился бы никогда", p);
        }
    }
    /* Члены без устройства — отказ с местом члена; вложенные группы проверяются так же, когда
     * замкнутся (их устройство — устройство их членов). */
    for (size_t i = 0; i < s->out_n; i++) {
        const struct output *o = &s->out[i];
        if (!out_group(o)) continue;
        const struct ynode *mn = x->out_members[i];
        for (size_t k = 0; k < o->grp.members_n; k++) {
            const struct output *m = spec_out(s, o->grp.members[k]);
            if (!out_group(m) && !out_has_device(m))
                return fail(x, k < n_items(mn) ? item(mn, k) : x->out_key[i], "spec.member_no_device", "outputs.%s.members: %s — kind: %s, у него нет устройства, "
                            "выбирать группе нечего", o->name, m->name, out_kind_name(m));
        }
    }
    /* ДОНОР IPv6 ОДИН (ipv6: routed): у клиентов LAN адреса из префикса одного хоста, и адрес из
     * префикса второго первый не пропустит — какой из двух выбрать клиенту, решает его выбор адреса
     * источника, а не правило. Счёт — по записанному, а не по действующему (на телефоне routed не
     * действует): спека одна на оба случая и не должна быть годной только на одной платформе. */
    int donor = -1;
    for (size_t i = 0; i < s->out_n; i++) {
        if (s->out[i].ipv6 != OUT_V6_ROUTED) continue;
        if (donor >= 0)
            return fail(x, x->out_ipv6[i], "spec.ipv6_donor_twice", "outputs.%s.ipv6: routed уже у выхода %s — донор IPv6 в "
                        "спеке один: адрес из префикса одного хоста другой хост не пропустит",
                        s->out[i].name, s->out[donor].name);
        donor = (int)i;
    }
    /* Кому снять IPv6 — до замыкания групп: свойства группы — пересечение out_caps членов. */
    spec_v6_resolve(s);
    /* ЗАМЫКАНИЕ — ПО ВЛОЖЕННОСТИ: сначала группы, у которых среди членов групп нет, потом те, чьи
     * члены-группы уже замкнуты, и так до конца. Свойства внешней — пересечение свойств членов, и у
     * вложенной они обязаны быть посчитаны раньше; круги отвергнуты выше, так что каждый круг
     * этого цикла замыкает хотя бы одну группу. */
    for (int progress = 1; progress; ) {
        progress = 0;
        for (size_t i = 0; i < s->out_n; i++) {
            struct output *o = &s->out[i];
            if (!out_group(o) || sealed[i]) continue;
            int ready = 1;
            for (size_t k = 0; k < o->grp.members_n; k++) {
                size_t m = o->grp.members[k];
                if (spec_is_named(m) && out_group(&s->out[m]) && !sealed[m]) ready = 0;
            }
            if (!ready) continue;
            if (group_seal(s, o, x->e) != 0) return wrap(x, x->out_key[i]);
            /* Активное устройство до первого прохода сторожа — лист первого по предпочтению члена
             * (у вложенной группы — её собственное такое же, так же делает перевод v1 у пула). */
            snprintf(o->device, sizeof(o->device), "%s", spec_out(s, o->grp.members[0])->device);
            sealed[i] = 1;
            progress = 1;
        }
    }
    return 0;
}

/* ---- dns ---------------------------------------------------------------------------------- */

/* Список адресов IP (`ips`, `bootstrap`): не больше MAX_DNS_IPS, каждый — адрес IPv4 или IPv6. */
static int ips_of(struct v2 *x, const struct ynode *n, const char *where,
                  char (**dstp)[46], size_t *cnt) {
    if (items_ok(x, n, where)) return -1;
    size_t k = n_items(n);
    char (*dst)[46] = k ? (char (*)[46])spec_alloc(x->s, k * sizeof(*dst)) : NULL;
    if (k && !dst) return fail(x, n, "spec.no_memory", "%s: недостаточно памяти для спеки", where);
    for (size_t i = 0; i < k; i++) {
        const struct ynode *it = item(n, i);
        struct in6_addr a;
        if (inet_pton(AF_INET, it->str, &a) != 1 && inet_pton(AF_INET6, it->str, &a) != 1)
            return fail(x, it, "spec.need_ip", "%s: «%s» — нужен адрес IPv4 или IPv6", where, it->str);
        if (strlen(it->str) >= 46) return fail(x, it, "spec.address_too_long", "%s: адрес слишком длинный", where);
        snprintf(dst[i], 46, "%s", it->str);
    }
    *dstp = dst;
    *cnt = k;
    return 0;
}

/* Один апстрим: `url` обязателен; `out` — выход, через который уходит запрос (нет или выход без
 * устройства, kind=direct, — напрямую); `ips` — адреса сервера, чтобы имя не разрешалось;
 * `bootstrap` — серверы, которые разрешают имя сервера (иначе общие из dns.bootstrap). */
static int p_dns_up(struct v2 *x, const struct ynode *val, const char *where, const char *name,
                    struct spec_dns_up *u) {
    struct spec *s = x->s;
    char w[96];
    const char *sv;
    memset(u, 0, sizeof(*u));
    u->out = -1;
    snprintf(u->name, sizeof(u->name), "%s", name);
    if (want_map(x, val, where) || keys_known(x, val, where, V2S_DNS_UP)) return -1;
    const struct ynode *un = ynode_get(val, "url"), *on = ynode_get(val, "out");
    snprintf(w, sizeof(w), "%s.url", where);
    if (!un) return fail(x, val, "spec.no_url", "%s: нет url", where);
    if (str_of(x, un, w, &sv) || copy_to(x, un, w, sv, u->url, sizeof(u->url))) return -1;
    char why[160];
    if (dnsurl_parse(sv, u, why, sizeof(why)) != 0) return fail(x, un, "spec.url_rejected", "%s: «%s» — %s", w, sv, why);
    if (on) {
        snprintf(w, sizeof(w), "%s.out", where);
        if (str_of(x, on, w, &sv)) return -1;
        int oi = out_idx(s, sv);
        if (oi < 0 && strcmp(sv, "direct") != 0)
            return fail(x, on, "spec.output_missing_direct", "%s: выхода «%s» нет в outputs (или слово direct — напрямую)", w, sv);
        if (oi >= 0 && !out_over_target_ok(&s->out[oi])) {
            /* Выход без устройства (kind=direct) — то же «напрямую»; прочие без устройства
             * (tgws, группа) метке некуда вести. */
            if (strcmp(out_kind_name(&s->out[oi]), "direct") != 0)
                return fail(x, on, "spec.dns_output_no_device", "%s: выход «%s» (kind=%s) без своего устройства — запрос "
                            "к DNS нельзя направить через него; нужен interface, awg, tunnel или "
                            "xsteer, либо direct", w, sv, out_kind_name(&s->out[oi]));
            oi = -1;
        }
        u->out = oi;
    }
    const struct ynode *in = ynode_get(val, "ips"), *bn = ynode_get(val, "bootstrap");
    snprintf(w, sizeof(w), "%s.ips", where);
    if (in && ips_of(x, in, w, &u->ips, &u->ips_n)) return -1;
    snprintf(w, sizeof(w), "%s.bootstrap", where);
    if (bn && ips_of(x, bn, w, &u->boot, &u->boot_n)) return -1;
    const struct ynode *fn = ynode_get(val, "fragment");
    if (fn) {
        int fv = 0;
        snprintf(w, sizeof(w), "%s.fragment", where);
        if (bool_of(x, fn, w, &fv)) return -1;
        if (fv && u->proto != DNSP_DOT && u->proto != DNSP_DOH)
            return fail(x, fn, "spec.split_needs_tls", "%s: делить ClientHello можно только у DoT (tls://) и DoH (https://); "
                        "у этого сервера нет TLS поверх TCP", w);
        u->frag = fv ? 1 : 0;
    }
    return 0;
}

/* Апстрим по имени среди записанных в dns.upstreams (не своих серверов правил); -1 — нет. */
static int up_named(const struct spec *s, const char *name) {
    for (size_t k = 0; k < s->dns.up_n; k++)
        if (!s->dns.up[k].inl && !strcmp(s->dns.up[k].name, name)) return (int)k;
    return -1;
}

/* Группа серверов: `servers` — имена серверов из dns.upstreams по порядку (у failover — порядок
 * опроса), `mode` — race (спросить всех сразу, взять первый годный ответ) или failover (по очереди;
 * умолчание). Группа в группе — отказ: порядок и «сразу всех» у вложенной группы не определены, а
 * плоский список выражает то же. Число серверов не ограничено. Имена уже известны все: группы
 * разбираются после всех записей dns.upstreams. */
static int p_dns_grp(struct v2 *x, const struct ynode *val, const char *where, const char *name,
                     struct spec_dns_up *u) {
    struct spec *s = x->s;
    char w[96], nm[32];
    const char *sv;
    snprintf(nm, sizeof(nm), "%s", name);      /* name бывает самим u->name: memset ниже его стёр бы */
    memset(u, 0, sizeof(*u));
    u->out = -1;
    u->grp = DNSG_FAILOVER;
    snprintf(u->name, sizeof(u->name), "%s", nm);
    name = nm;
    if (want_map(x, val, where)) return -1;
    if (ynode_get(val, "url"))
        return fail(x, val, "spec.url_and_servers", "%s: url и servers вместе — это либо сервер (url), либо группа серверов "
                    "(servers)", where);
    if (keys_known(x, val, where, V2S_DNS_GRP)) return -1;
    const struct ynode *mn = ynode_get(val, "mode"), *sn = ynode_get(val, "servers");
    if (mn) {
        snprintf(w, sizeof(w), "%s.mode", where);
        if (str_of(x, mn, w, &sv)) return -1;
        if (!strcmp(sv, "race")) u->grp = DNSG_RACE;
        else if (strcmp(sv, "failover") != 0)
            return fail(x, mn, "spec.group_mode_bad", "%s: «%s» — нужен race (все сразу) или failover (по очереди)", w, sv);
    }
    snprintf(w, sizeof(w), "%s.servers", where);
    if (items_ok(x, sn, w)) return -1;
    size_t k = n_items(sn);
    if (!k) return fail(x, sn ? sn : val, "spec.servers_empty", "%s: пустой список — нужен хотя бы один сервер", w);
    u->mem = (unsigned *)spec_alloc(s, k * sizeof(*u->mem));
    if (!u->mem) return fail(x, sn, "spec.no_memory", "%s: недостаточно памяти для спеки", w);
    for (size_t i = 0; i < k; i++) {
        const struct ynode *it = item(sn, i);
        int m = up_named(s, it->str);
        if (m < 0) return fail(x, it, "spec.upstream_missing", "%s: сервера «%s» нет в dns.upstreams", w, it->str);
        if (!strcmp(it->str, name) && !s->dns.up[m].inl && s->dns.up[m].grp)
            return fail(x, it, "spec.upstream_self", "%s: группа не может входить сама в себя", w);
        if (s->dns.up[m].grp)
            return fail(x, it, "spec.upstream_group_nested", "%s: «%s» — группа; группа в группе не поддерживается — перечислите "
                        "её серверы", w, it->str);
        for (size_t j = 0; j < u->mem_n; j++)
            if (u->mem[j] == (unsigned)m) return fail(x, it, "spec.upstream_twice", "%s: сервер «%s» указан дважды", w, it->str);
        u->mem[u->mem_n++] = (unsigned)m;
    }
    return 0;
}

/* Имя сервера DoT, DoH и DoQ, не записанное адресом, нужно откуда-то разрешить: `ips` апстрима или
 * bootstrap (его или общий). Без них апстрим при первом же запросе не нашёл бы сервер. */
static int up_has_way(const struct spec *s, const struct spec_dns_up *u) {
    struct in6_addr a;
    if (u->proto != DNSP_DOT && u->proto != DNSP_DOH && u->proto != DNSP_QUIC &&
        u->proto != DNSP_DOH3) return 1;
    if (inet_pton(AF_INET, u->host, &a) == 1 || inet_pton(AF_INET6, u->host, &a) == 1) return 1;
    return u->ips_n || u->boot_n || s->dns.boot_n;
}

static int p_dns(struct v2 *x, const struct ynode *n) {
    struct spec *s = x->s;
    if (want_map(x, n, "dns") || keys_known(x, n, "dns", V2S_DNS)) return -1;
    const struct ynode *v;
    const char *sv;
    s->dns.ttl_min = 10;
    s->dns.ttl_max = 3600;
    s->dns.ttl_neg = 30;
    if ((v = ynode_get(n, "mode"))) {
        if (str_of(x, v, "dns.mode", &sv)) return -1;
        if (!strcmp(sv, "realip")) x->realip_default = 1;
        else if (strcmp(sv, "fakeip") != 0) return fail(x, v, "spec.dns_mode_bad", "dns.mode: «%s» — нужен fakeip или realip", sv);
    }
    if ((v = ynode_get(n, "mesh_clients")) && bool_of(x, v, "dns.mesh_clients", &s->dns.mesh_clients))
        return -1;
    if ((v = ynode_get(n, "export_map"))) {
        int enabled;
        if (bool_of(x, v, "dns.export_map", &enabled)) return -1;
        s->dns.map_disabled = !enabled;
    }
    if ((v = ynode_get(n, "traceroute_hops")) && bool_of(x, v, "dns.traceroute_hops", &s->traceroute_hops))
        return -1;
    if ((v = ynode_get(n, "cache")) && long_sk(x, v, "dns.cache", V2S_DNS, "cache", &s->dns.cache)) return -1;
    if ((v = ynode_get(n, "cache_ttl"))) {
        if (want_map(x, v, "dns.cache_ttl") || keys_known(x, v, "dns.cache_ttl", V2S_CACHE_TTL)) return -1;
        const struct ynode *t;
        if ((t = ynode_get(v, "min")) && long_sk(x, t, "dns.cache_ttl.min", V2S_CACHE_TTL, "min", &s->dns.ttl_min)) return -1;
        if ((t = ynode_get(v, "max")) && long_sk(x, t, "dns.cache_ttl.max", V2S_CACHE_TTL, "max", &s->dns.ttl_max)) return -1;
        if ((t = ynode_get(v, "negative")) &&
            long_sk(x, t, "dns.cache_ttl.negative", V2S_CACHE_TTL, "negative", &s->dns.ttl_neg)) return -1;
        if (s->dns.ttl_min > s->dns.ttl_max)
            return fail(x, v, "spec.cache_ttl", "dns.cache_ttl: min (%ld) больше max (%ld)", s->dns.ttl_min, s->dns.ttl_max);
    }
    if ((v = ynode_get(n, "bootstrap")) && ips_of(x, v, "dns.bootstrap", &s->dns.boot, &s->dns.boot_n))
        return -1;
    if ((v = ynode_get(n, "upstreams"))) {
        if (want_map(x, v, "dns.upstreams")) return -1;
        for (size_t i = 0; i < ynode_len(v); i++) {
            const struct ynode *key = ynode_key_at(v, i), *val = ynode_val_at(v, i);
            if (spec_reserve_up(s, s->dns.up_n + 1))
                return fail(x, key, "spec.no_memory", "dns.upstreams: недостаточно памяти для спеки (%zu апстримов)",
                            s->dns.up_n + 1);
            char nm[32], where[64];
            if (name_of(x, key, "dns.upstreams", nm)) return -1;
            for (size_t k = 0; k < s->dns.up_n; k++)
                if (!strcmp(s->dns.up[k].name, nm))
                    return fail(x, key, "spec.upstream_name_twice", "dns.upstreams: имя «%s» повторяется", nm);
            snprintf(where, sizeof(where), "dns.upstreams.%s", nm);
            struct spec_dns_up *u = &s->dns.up[s->dns.up_n];
            if (val && val->kind == YN_MAP && ynode_get(val, "servers")) {
                /* Группа: члены — после всех записей (имя может стоять ниже по разделу). */
                memset(u, 0, sizeof(*u));
                u->out = -1;
                u->grp = DNSG_FAILOVER;
                snprintf(u->name, sizeof(u->name), "%s", nm);
                s->dns.up_n++;
                continue;
            }
            if (p_dns_up(x, val, where, nm, u)) return -1;
            if (!up_has_way(s, u))
                return fail(x, val, "spec.dns_host_unresolvable", "%s: имя «%s» нечем разрешить — задайте ips (адреса сервера) или "
                            "bootstrap", where, u->host);
            s->dns.up_n++;
        }
        for (size_t i = 0, k = 0; i < ynode_len(v); i++) {
            const struct ynode *val = ynode_val_at(v, i);
            char where[64];
            while (k < s->dns.up_n && strcmp(s->dns.up[k].name, ynode_key_at(v, i)->str)) k++;
            if (k == s->dns.up_n || !s->dns.up[k].grp) continue;
            snprintf(where, sizeof(where), "dns.upstreams.%s", s->dns.up[k].name);
            if (p_dns_grp(x, val, where, s->dns.up[k].name, &s->dns.up[k])) return -1;
        }
    }
    /* Общий сервер правил и сервер имён вне правил — имя сервера или группы из dns.upstreams. */
    static const struct { const char *key; size_t off; } R[] = {
        { "upstream", offsetof(struct spec_dns, general) },
        { "other", offsetof(struct spec_dns, other) },
    };
    for (size_t r = 0; r < sizeof(R) / sizeof(R[0]); r++) {
        char w[32];
        snprintf(w, sizeof(w), "dns.%s", R[r].key);
        if (!(v = ynode_get(n, R[r].key))) continue;
        if (str_of(x, v, w, &sv)) return -1;
        int u = up_named(s, sv);
        if (u < 0) return fail(x, v, "spec.upstream_missing", "%s: апстрима «%s» нет в dns.upstreams", w, sv);
        *(unsigned *)((char *)&s->dns + R[r].off) = (unsigned)(u + 1);
    }
    return 0;
}

/* ---- rules -------------------------------------------------------------------------------- */

static int client_idx(const struct spec *s, size_t named, const char *name) {
    for (size_t i = 0; i < named; i++) if (!strcmp(s->client[i].name, name)) return (int)i;
    return -1;
}

static int list_idx(const struct spec *s, size_t named, const char *name) {
    for (size_t i = 0; i < named; i++) if (!strcmp(s->list[i].name, name)) return (int)i;
    return -1;
}

/* Несколько списков у правила. Компилятор пока берёт у правила один список (rule_list), и если
 * списки сводятся в один без потери смысла — одно сужение, ни одного «весь трафик», — правилу
 * достаётся безымянный список-объединение: ровно то, что спека v1 пишет несколькими файлами в
 * одном канале. Иначе ссылки хранятся как есть, а спека отвергается «ещё не поддерживается». */
static int merge_lists(struct v2 *x, struct spec_rule *r, const struct ynode *tn, const char *rn) {
    struct spec *s = x->s;
    const struct spec_list *a = &s->list[r->lists[0]];
    int same = 1;
    for (size_t i = 0; i < r->lists_n; i++) {
        const struct spec_list *b = &s->list[r->lists[i]];
        if (b->all || !l4match_same(&a->l4, &b->l4)) same = 0;
    }
    if (!same) {
        unsup(x, tn, "spec.unsup_mixed_lists", "правило %s: списки с разными proto/ports или с all в одном to — разнесите их по "
              "правилам", rn);
        return 0;
    }
    if (spec_reserve_list(s, s->list_n + 1) != 0)
        return fail(x, tn, "spec.no_memory", "правило %s: недостаточно памяти для спеки (списков: %zu)", rn, s->list_n + 1);
    a = &s->list[r->lists[0]];      /* массив мог переехать при росте */
    struct spec_list *m = &s->list[s->list_n];
    memset(m, 0, sizeof(*m));
    m->l4 = a->l4;
    /* Массивы объединения — ровно по сумме файлов входящих списков. */
    size_t ns = 0, np = 0, nd = 0;
    for (size_t i = 0; i < r->lists_n; i++) {
        const struct spec_list *b = &s->list[r->lists[i]];
        ns += b->srs_n;
        np += b->prefixes_n;
        nd += b->domains_n;
    }
    m->srs_files = ns ? (const char **)spec_alloc(s, ns * sizeof(*m->srs_files)) : NULL;
    m->prefixes_files = np ? (const char **)spec_alloc(s, np * sizeof(*m->prefixes_files)) : NULL;
    m->domains_files = nd ? (const char **)spec_alloc(s, nd * sizeof(*m->domains_files)) : NULL;
    if ((ns && !m->srs_files) || (np && !m->prefixes_files) || (nd && !m->domains_files))
        return fail(x, tn, "spec.no_memory", "правило %s: недостаточно памяти для спеки", rn);
    for (size_t i = 0; i < r->lists_n; i++) {
        const struct spec_list *b = &s->list[r->lists[i]];
        if (b->srs_n) memcpy(m->srs_files + m->srs_n, b->srs_files, b->srs_n * sizeof(b->srs_files[0]));
        m->srs_n += b->srs_n;
        if (b->prefixes_n)
            memcpy(m->prefixes_files + m->prefixes_n, b->prefixes_files,
                   b->prefixes_n * sizeof(b->prefixes_files[0]));
        m->prefixes_n += b->prefixes_n;
        if (b->domains_n)
            memcpy(m->domains_files + m->domains_n, b->domains_files,
                   b->domains_n * sizeof(b->domains_files[0]));
        m->domains_n += b->domains_n;
    }
    r->lists[0] = (unsigned)s->list_n++;
    r->lists_n = 1;
    return 0;
}

/* Несколько клиентов у правила — тот же приём: одного вида (все адреса, все MAC или все
 * приложения без self) сводятся в безымянного клиента-объединение, как `from` канала v1. */
static int merge_clients(struct v2 *x, struct spec_rule *r, const struct ynode *fn, const char *rn) {
    struct spec *s = x->s;
    const struct v2_client *a = &x->cl[r->clients[0]];
    int same = 1;
    for (size_t i = 0; i < r->clients_n; i++) {
        const struct v2_client *b = &x->cl[r->clients[i]];
        if (b->addr != a->addr || b->mac != a->mac || b->local != a->local || b->self) same = 0;
    }
    if (!same) {
        unsup(x, fn, "spec.unsup_mixed_clients", "правило %s: клиенты разных видов (адреса, MAC, телефон) в одном for — разнесите "
              "их по правилам", rn);
        return 0;
    }
    if (spec_reserve_client(s, s->client_n + 1) != 0 ||
        spec_grow((void **)&x->cl, &x->cl_cap, s->client_n + 1, sizeof(*x->cl)) != 0)
        return fail(x, fn, "spec.no_memory", "правило %s: недостаточно памяти для спеки (клиентов: %zu)", rn,
                    s->client_n + 1);
    a = &x->cl[r->clients[0]];      /* массив мог переехать при росте */
    struct spec_client *m = &s->client[s->client_n];
    memset(m, 0, sizeof(*m));
    struct v2_client *mf = &x->cl[s->client_n];
    *mf = *a;
    /* Записей объединения не больше суммы записей входящих клиентов; лишнее (повторы) остаётся
     * неиспользованным хвостом куска. */
    size_t total = 0;
    for (size_t i = 0; i < r->clients_n; i++) total += s->client[r->clients[i]].from_n;
    if (total) {
        m->from = (char (*)[64])spec_alloc(s, total * sizeof(*m->from));
        if (!m->from) return fail(x, fn, "spec.no_memory", "правило %s: недостаточно памяти для спеки", rn);
    }
    for (size_t i = 0; i < r->clients_n; i++) {
        const struct spec_client *b = &s->client[r->clients[i]];
        if (!x->cl[r->clients[i]].hosts) mf->hosts = 0;
        for (size_t k = 0; k < b->from_n; k++) {
            size_t d = 0;
            while (d < m->from_n && strcmp(m->from[d], b->from[k])) d++;
            if (d < m->from_n) continue;
            memcpy(m->from[m->from_n++], b->from[k], sizeof(m->from[0]));
        }
    }
    r->clients[0] = (unsigned)s->client_n++;
    r->clients_n = 1;
    return 0;
}

/* `quic: block` и `torrent`: правило получает КОПИЮ своего списка с признаками (l4.quic_block,
 * l4.torrent). Копия, а не признак на списке: список в lists общий, им могут пользоваться другие
 * правила, и у них QUIC и торренты остаются как были. Массивы файлов копия делит с оригиналом
 * (арена спеки живёт до конца процесса). Правило «весь трафик» (lists_n == 0) получает безымянный
 * список all, как у перевода v1. Копия одна на оба ключа. */
static int rule_list_clone(struct v2 *x, struct spec_rule *r, const struct ynode *qn, const char *rn) {
    struct spec *s = x->s;
    if (spec_reserve_list(s, s->list_n + 1) != 0)
        return fail(x, qn, "spec.no_memory", "правило %s: недостаточно памяти для спеки (списков: %zu)", rn, s->list_n + 1);
    struct spec_list *m = &s->list[s->list_n];
    if (r->lists_n) {
        *m = s->list[r->lists[0]];      /* имя остаётся: печать узнаёт по нему оригинал */
    } else {
        memset(m, 0, sizeof(*m));
        m->all = 1;
        /* r->lists выделен под число пунктов to (не меньше одного) — место есть. */
    }
    m->l4.quic_block = (uint8_t)r->quic_block;
    m->l4.torrent = (uint8_t)r->torrent;
    r->lists[0] = (unsigned)s->list_n++;
    r->lists_n = 1;
    return 0;
}

static int p_rule(struct v2 *x, const struct ynode *n, size_t no) {
    struct spec *s = x->s;
    if (spec_reserve_rule(s, s->rule_n + 1) != 0)
        return fail(x, n, "spec.no_memory", "rules: недостаточно памяти для спеки (правил: %zu)", s->rule_n + 1);
    struct spec_rule *r = &s->rule[s->rule_n];
    memset(r, 0, sizeof(*r));
    char where[64];
    snprintf(where, sizeof(where), "rules[%zu]", no);
    if (want_map(x, n, where) || keys_known(x, n, "правиле", V2S_RULE)) return -1;
    if (owner_of(x, n, where, &r->owner_plugin)) return -1;
    const struct ynode *v;
    const char *sv;
    /* Подпись, а не идентификатор: по-русски можно, кавычку нельзя (label_ok). Без имени —
     * номер правила: оно уходит в status и в журнал резолвера, и пустым быть не может. */
    if ((v = ynode_get(n, "name"))) {
        if (str_of(x, v, "name", &sv)) return -1;
        if (!label_ok(sv))
            return fail(x, v, "spec.rule_name_chars", "имя правила «%s»: нельзя кавычку, обратную косую и управляющие символы", sv);
        if (copy_to(x, v, "имя правила", sv, r->name, sizeof(r->name))) return -1;
    } else snprintf(r->name, sizeof(r->name), "rule-%zu", no + 1);
    const char *rn = r->name;
    char w[96];

    snprintf(w, sizeof(w), "правило %s: out", rn);
    if (!(v = ynode_get(n, "out"))) return fail(x, n, "spec.rule_no_out", "правило %s: нет out — куда вести трафик", rn);
    if (str_of(x, v, w, &sv)) return -1;
    if ((r->out = out_idx(s, sv)) < 0) return fail(x, v, "spec.rule_output_missing", "правило %s: выхода «%s» нет в outputs", rn, sv);
    const struct ynode *outn = v;

    snprintf(w, sizeof(w), "правило %s: to", rn);
    const struct ynode *tn = ynode_get(n, "to");
    if (!tn) return fail(x, n, "spec.rule_no_to", "правило %s: нет to — списки из lists или all (весь трафик)", rn);
    if (items_ok(x, tn, w)) return -1;
    if (!n_items(tn)) return fail(x, tn, "spec.rule_to_empty", "правило %s: to пустой — списки из lists или all", rn);
    r->lists = (unsigned *)spec_alloc(s, n_items(tn) * sizeof(unsigned));
    if (!r->lists) return fail(x, tn, "spec.no_memory", "правило %s: недостаточно памяти для спеки", rn);
    int all = 0;
    for (size_t i = 0; i < n_items(tn); i++) {
        const struct ynode *it = item(tn, i);
        if (!strcmp(it->str, "all")) { all = 1; continue; }
        int li = list_idx(s, x->lists_named, it->str);
        if (li < 0) return fail(x, it, "spec.rule_list_missing", "правило %s: списка «%s» нет в lists", rn, it->str);
        for (size_t b = 0; b < r->lists_n; b++)
            if ((int)r->lists[b] == li) return fail(x, it, "spec.rule_list_twice", "правило %s: список %s указан дважды", rn, it->str);
        r->lists[r->lists_n++] = (unsigned)li;
    }
    if (all && n_items(tn) > 1)
        return fail(x, tn, "spec.rule_all_alone", "правило %s: all — весь трафик; другие списки рядом с ним ничего не значат", rn);

    const struct ynode *fn = ynode_get(n, "for");
    int lan = 0;
    if (fn) {
        snprintf(w, sizeof(w), "правило %s: for", rn);
        if (items_ok(x, fn, w)) return -1;
        if (n_items(fn)) {
            r->clients = (unsigned *)spec_alloc(s, n_items(fn) * sizeof(unsigned));
            if (!r->clients) return fail(x, fn, "spec.no_memory", "правило %s: недостаточно памяти для спеки", rn);
        }
        for (size_t i = 0; i < n_items(fn); i++) {
            const struct ynode *it = item(fn, i);
            if (!strcmp(it->str, "lan")) { lan = 1; continue; }
            int ci = client_idx(s, x->clients_named, it->str);
            if (ci < 0) return fail(x, it, "spec.rule_client_missing", "правило %s: клиента «%s» нет в clients", rn, it->str);
            for (size_t b = 0; b < r->clients_n; b++)
                if ((int)r->clients[b] == ci)
                    return fail(x, it, "spec.rule_client_twice", "правило %s: клиент %s указан дважды", rn, it->str);
            r->clients[r->clients_n++] = (unsigned)ci;
        }
        if (lan && n_items(fn) > 1)
            return fail(x, fn, "spec.rule_lan_alone", "правило %s: lan — клиенты по умолчанию; с другими клиентами в одном for "
                        "не сочетается", rn);
    }

    r->realip = x->realip_default;
    if ((v = ynode_get(n, "resolve"))) {
        snprintf(w, sizeof(w), "правило %s: resolve", rn);
        if (str_of(x, v, w, &sv)) return -1;
        if (!strcmp(sv, "realip")) r->realip = 1;
        else if (!strcmp(sv, "fakeip")) r->realip = 0;
        else return fail(x, v, "spec.dns_mode_bad_at", "%s: «%s» — нужен fakeip или realip", w, sv);
    }
    if ((v = ynode_get(n, "dns"))) {
        snprintf(w, sizeof(w), "правило %s: dns", rn);
        if (v->kind == YN_MAP) {
            /* Свой сервер прямо в правиле: тот же набор ключей, что у dns.upstreams, — сервер или
             * группа серверов. Имя ему даёт правило (для status и журнала). */
            if (spec_reserve_up(s, s->dns.up_n + 1))
                return fail(x, v, "spec.no_memory", "%s: недостаточно памяти для спеки (%zu апстримов)", w,
                            s->dns.up_n + 1);
            struct spec_dns_up *u = &s->dns.up[s->dns.up_n];
            if (ynode_get(v, "servers")) {
                if (p_dns_grp(x, v, w, rn, u)) return -1;
            } else {
                if (p_dns_up(x, v, w, rn, u)) return -1;
                if (!up_has_way(s, u))
                    return fail(x, v, "spec.dns_host_unresolvable_ips", "%s: имя «%s» нечем разрешить — задайте ips или bootstrap", w, u->host);
            }
            u->inl = 1;
            r->dns = (unsigned)(++s->dns.up_n);
        } else {
            if (str_of(x, v, w, &sv)) return -1;
            int u = up_named(s, sv);
            if (u < 0) return fail(x, v, "spec.rule_upstream_missing", "правило %s: апстрима «%s» нет в dns.upstreams", rn, sv);
            r->dns = (unsigned)(u + 1);
        }
    }
    if ((v = ynode_get(n, "enabled"))) {
        int on = 1;
        snprintf(w, sizeof(w), "правило %s: enabled", rn);
        if (bool_of(x, v, w, &on)) return -1;
        r->disabled = !on;
    }
    const struct ynode *sn = ynode_get(n, "scope");
    if (sn) {
        snprintf(w, sizeof(w), "правило %s: scope", rn);
        if (str_of(x, sn, w, &sv)) return -1;
        if (!strcmp(sv, "device")) r->dev_scope = 1;
        else if (strcmp(sv, "global") != 0) return fail(x, sn, "spec.scope_bad", "%s: «%s» — нужен device или global", w, sv);
    }

    const struct ynode *qn = ynode_get(n, "quic");
    if (qn) {
        snprintf(w, sizeof(w), "правило %s: quic", rn);
        if (str_of(x, qn, w, &sv)) return -1;
        /* allow — записанное умолчание, как both у proto: QUIC не трогается. */
        if (!strcmp(sv, "block")) r->quic_block = 1;
        else if (strcmp(sv, "allow") != 0)
            return fail(x, qn, "spec.quic_bad", "%s: «%s» — нужен block (отвергать UDP/443) или allow", w, sv);
    }

    /* Торренты (BitTorrent) клиентов правила: block — отказ, direct — напрямую мимо выхода правила;
     * allow — записанное умолчание, как allow у quic. */
    const struct ynode *trn = ynode_get(n, "torrent");
    if (trn) {
        snprintf(w, sizeof(w), "правило %s: torrent", rn);
        if (str_of(x, trn, w, &sv)) return -1;
        if (!strcmp(sv, "block")) r->torrent = TORRENT_BLOCK;
        else if (!strcmp(sv, "direct")) r->torrent = TORRENT_DIRECT;
        else if (strcmp(sv, "allow") != 0)
            return fail(x, trn, "spec.torrent_bad", "%s: «%s» — нужен block (отвергать), direct (напрямую) или allow", w, sv);
    }

    /* Политика семейства IP (R-154). both — записанное умолчание, как allow у quic. */
    const struct ynode *fyn = ynode_get(n, "family");
    if (fyn) {
        snprintf(w, sizeof(w), "правило %s: family", rn);
        if (str_of(x, fyn, w, &sv)) return -1;
        if (!strcmp(sv, "4")) r->family = 4;
        else if (!strcmp(sv, "6")) r->family = 6;
        else if (strcmp(sv, "both") != 0) return fail(x, fyn, "spec.family_bad", "%s: «%s» — нужен 4, 6 или both", w, sv);
    }
    const struct ynode *ufn = ynode_get(n, "on_family_unavailable");
    if (ufn) {
        snprintf(w, sizeof(w), "правило %s: on_family_unavailable", rn);
        if (str_of(x, ufn, w, &sv)) return -1;
        if (!strcmp(sv, "block")) r->fam_block = 1;
        else if (strcmp(sv, "fallback") != 0)
            return fail(x, ufn, "spec.family_unavailable_bad", "%s: «%s» — нужен block или fallback", w, sv);
        /* Недоступным бывает только IPv6, и только у правила, которое просит именно его: у 4
         * семейство есть всегда, а у both правило без IPv6 остаётся по IPv4, как до политики. */
        if (r->fam_block && r->family != 6)
            return fail(x, ufn, "spec.family_unavailable_v6", "правило %s: on_family_unavailable: block действует только при "
                        "family: 6 — IPv4 у выхода есть всегда, а при both без IPv6 правило "
                        "остаётся по IPv4", rn);
    }

    /* Ссылки на клиентов правила до объединения — для проверок ниже. */
    size_t refs_n = r->clients_n;
    unsigned *refs = refs_n ? (unsigned *)spec_memdup(s, r->clients, refs_n * sizeof(unsigned)) : NULL;
    if (refs_n && !refs) return fail(x, n, "spec.no_memory", "правило %s: недостаточно памяти для спеки", rn);
    if (r->lists_n > 1 && merge_lists(x, r, tn, rn)) return -1;
    if (r->clients_n > 1 && merge_clients(x, r, fn, rn)) return -1;
    if (r->family == 6) {
        /* Доп. группа набора .srs (клиент, приложение, исключения) половины IPv6 не имеет
         * (group_has_set6), и IPv6-правило из неё получилось бы пустым — отказ, а не молчание. */
        for (size_t k = 0; k < r->lists_n; k++)
            if (s->list[r->lists[k]].srs_n)
                unsup(x, fyn, "spec.unsup_family6_srs", "правило %s: family: 6 со списком srs — пока со списками prefixes_file "
                      "и domains_file или с to: all", rn);
    }
    if (r->quic_block) {
        const struct spec_list *l = r->lists_n ? &s->list[r->lists[0]] : NULL;
        /* Проверки — и у выключенного правила: это не смысл правила, а применимость ключа. */
        if (l && l->srs_n) {
            unsup(x, qn, "spec.unsup_quic_srs", "правило %s: quic: block со списком srs — пока со списками prefixes_file и "
                  "domains_file или с to: all", rn);
        } else if (l && l->l4.proto == CH_PROTO_TCP) {
            return fail(x, qn, "spec.quic_tcp_list", "правило %s: quic: block, а список только tcp — QUIC это UDP", rn);
        } else if (l && l->l4.ports_n) {
            int has = 0;
            for (size_t i = 0; i < l->l4.ports_n; i++)
                if (l->l4.ports[i].lo <= 443 && 443 <= l->l4.ports[i].hi) has = 1;
            if (!has)
                return fail(x, qn, "spec.quic_no_443", "правило %s: quic: block, а порты списка не содержат 443", rn);
        }
        for (size_t i = 0; i < refs_n; i++)
            if (x->cl[refs[i]].local)
                return fail(x, qn, "spec.quic_phone", "правило %s: quic: block действует на трафик клиентов раздачи, а не "
                            "самого телефона (uid, self)", rn);
    }
    if (r->torrent) {
        const struct spec_list *l = r->lists_n ? &s->list[r->lists[0]] : NULL;
        const struct output *o = &s->out[r->out];
        /* Как и у quic: проверки применимости — и у выключенного правила. */
        if (out_is_block(o))
            return fail(x, trn, "spec.torrent_block_out", "правило %s: torrent у выхода block — его трафик и так не проходит", rn);
        /* Выход без метки (direct) и так оставляет пакету обычный путь: «напрямую» нечего менять. */
        if (r->torrent == TORRENT_DIRECT && !out_needs_mark(o))
            return fail(x, trn, "spec.torrent_direct_out", "правило %s: torrent: direct у выхода direct — его трафик и так идёт "
                        "напрямую", rn);
        if (l && l->srs_n)
            unsup(x, trn, "spec.unsup_torrent_srs", "правило %s: torrent со списком srs — пока со списками prefixes_file и "
                  "domains_file или с to: all", rn);
        for (size_t i = 0; i < refs_n; i++)
            if (x->cl[refs[i]].local)
                return fail(x, trn, "spec.torrent_phone", "правило %s: torrent действует на трафик клиентов раздачи, а не "
                            "самого телефона (uid, self)", rn);
    }
    {
        const struct spec_list *l = r->lists_n ? &s->list[r->lists[0]] : NULL;
        int srs = l && l->srs_n;
        if (!srs && (r->quic_block || r->torrent) && rule_list_clone(x, r, r->quic_block ? qn : trn, rn)) return -1;
    }

    /* Выключенное правило не проверяем по смыслу (довод — в v1.c: иначе сломанное правило нельзя
     * выключить, только удалить). Имена в нём всё равно обязаны существовать: ссылка хранится
     * номером. */
    if (!r->disabled) {
        /* Правило на устройство — приоритет ОДНОМУ хозяину, см. dev_scope в spec.h. */
        if (r->dev_scope) {
            if (!refs_n)
                return fail(x, sn, "spec.scope_device_no_clients", "правило %s объявлено правилом на устройство (scope: device), но в "
                            "for нет клиентов — назовите клиента с адресом или MAC", rn);
            for (size_t i = 0; i < refs_n; i++)
                if (!x->cl[refs[i]].hosts)
                    return fail(x, fn, "spec.scope_device_subnet", "правило %s: правило на устройство принимает только одиночных "
                                "хозяев, а у клиента %s подсеть или диапазон — приоритет достался бы не "
                                "одному устройству, а всем в нём", rn, s->client[refs[i]].name);
        }
        /* Выход только для клиентов раздачи (мост Telegram) у правила на сам телефон стоял бы
         * применённым, ничего не делая. Почему — говорит вид. */
        const struct output *o = &s->out[r->out];
        for (size_t i = 0; i < refs_n; i++)
            if (x->cl[refs[i]].local && kind_of(o)->lan_only)
                return fail(x, outn, "spec.kind_lan_only", "правило %s: выход kind=%s работает только для клиентов раздачи — %s",
                            rn, out_kind_name(o), kind_of(o)->lan_only);
        /* balance у правил на сам телефон: разметка там — на хуке output в цепочке type route, и
         * перемаршрутизация после метки члена из перехода по карте на телефоне не проверена. Пока —
         * честный отказ. group_seal запрещает balance внутри группы с другим
         * pick, поэтому достаточно проверить сам выход. */
        const struct group_cfg *g = out_group(o);
        for (size_t i = 0; g && g->pick == PICK_BALANCE && i < refs_n; i++)
            if (x->cl[refs[i]].local) {
                unsup(x, outn, "spec.unsup_balance_phone", "правило %s: pick: balance для трафика самого телефона (uid, self)", rn);
                break;
            }
    }
    s->rule_n++;
    return 0;
}

/* ---- документ ----------------------------------------------------------------------------- */

/* Есть ли в разделе спеки запись с таким именем — для x-ref ключей вида плагина. Спека разобрана
 * целиком: именованные клиенты и списки — первые *_named записей, остальные — безымянные вставки. */
static int plugin_ref_has(void *ctx, const char *section, const char *name) {
    struct v2 *xx = ctx;
    const struct spec *s = xx->s;
    if (!strcmp(section, "outputs")) return out_idx(s, name) >= 0;
    if (!strcmp(section, "lists")) return list_idx(s, xx->lists_named, name) >= 0;
    if (!strcmp(section, "clients")) return client_idx(s, xx->clients_named, name) >= 0;
    if (!strcmp(section, "dns.upstreams")) return up_named(s, name) >= 0;
    return 0;
}

static int plugin_refs_pass(struct v2 *xx) {
    for (size_t i = 0; i < xx->s->out_n; i++) {
        const struct plugin_kind *pk = xx->s->out[i].plg.pk;
        const struct ynode *at = NULL;
        if (!pk || !xx->out_pm[i]) continue;
        if (plugin_keys_refs(pk, xx->out_pm[i], plugin_ref_has, xx, &at, xx->e) != 0) {
            char w[128];
            snprintf(w, sizeof(w), "outputs.%s", xx->s->out[i].name);
            return wrap_in(xx, at ? at : xx->out_key[i], w);
        }
    }
    return 0;
}

static int v2_parse_doc(struct v2 *x);

int spec_parse_v2(const struct ydoc *d, struct spec *s, struct err *e) {
    /* У каждого разбора свои узлы и отложенные ошибки. Буфер пути и
     * диагностику держим вне стека, как и растущие массивы. */
    struct v2 *x = calloc(1, sizeof(*x));
    if (!x) return err_setc(e, "spec.no_memory", "%s", "недостаточно памяти для разбора спеки");
    x->d = d;
    x->s = s;
    x->e = e;
    int rc = v2_parse_doc(x);
    free(x->out_key); free(x->out_over); free(x->out_members); free(x->out_default);
    free(x->out_weights); free(x->out_ipv6); free(x->out_prefix); free(x->out_pm); free(x->cl);
    free(x);
    if (rc == 0) rc = check_mark_slots(s, e);
    return rc;
}

static int v2_parse_doc(struct v2 *x) {
    const struct ydoc *d = x->d;
    struct spec *s = x->s;
    struct err *e = x->e;
    base_of(x, ydoc_name(d));
    const struct ynode *root = ydoc_root(d), *v;
    if (want_map(x, root, "спека v2") || keys_known(x, root, "спеке", V2S_TOP)) return -1;
    long ver = 0;
    v = ynode_get(root, "version");
    if (!v) return fail(x, root, "spec.no_version", "нет version: 2");
    if (ynode_long(v, &ver) != 0 || ver != 2)
        return fail(x, v, "spec.version_unsupported", "version %s не поддерживается (эта сборка понимает 2)", v->str ? v->str : "?");

    if ((v = ynode_get(root, "lan")) && p_lan(x, v)) return -1;
    if ((v = ynode_get(root, "clients"))) {
        if (want_map(x, v, "clients")) return -1;
        for (size_t i = 0; i < ynode_len(v); i++)
            if (p_client(x, ynode_key_at(v, i), ynode_val_at(v, i))) return -1;
    }
    x->clients_named = s->client_n;
    if ((v = ynode_get(root, "lists"))) {
        if (want_map(x, v, "lists")) return -1;
        for (size_t i = 0; i < ynode_len(v); i++)
            if (p_list(x, ynode_key_at(v, i), ynode_val_at(v, i))) return -1;
    }
    x->lists_named = s->list_n;
    if ((v = ynode_get(root, "outputs"))) {
        if (want_map(x, v, "outputs")) return -1;
        for (size_t i = 0; i < ynode_len(v); i++)
            if (p_output(x, ynode_key_at(v, i), ynode_val_at(v, i))) return -1;
        if (p_outputs_links(x)) return -1;
    }
    if ((v = ynode_get(root, "dns")) && p_dns(x, v)) return -1;
    if ((v = ynode_get(root, "rules"))) {
        if (!ynode_is_null(v) && v->kind != YN_SEQ)
            return fail(x, v, "spec.rules_shape", "rules — список правил «- { to: …, out: … }», а не %s", shape(v));
        for (size_t i = 0; i < ynode_len(v); i++)
            if (p_rule(x, ynode_at(v, i), i)) return -1;
    }
    if (plugin_refs_pass(x)) return -1;
    /* Петля в локальную сеть, устройство дважды в группе, подложка — общие с v1 (check.c). */
    int bad = -1;
    if (spec_check_outputs(s, "over", &bad, e) != 0)
        return bad >= 0 && (size_t)bad < s->out_n && x->out_key[bad] ? wrap(x, x->out_key[bad]) : -1;
    if (x->un_node)
    {
        /* Код и подстановки — у самого места, а текст — с общей приставкой. */
        struct err t = x->un;
        snprintf(t.msg, sizeof(t.msg), "ещё не поддерживается в этой версии ядра steer: %.900s", x->un.msg);
        return ynode_errc(e, x->d, x->un_node, &t);
    }
    return 0;
}
