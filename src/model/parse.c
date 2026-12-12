/* Модель спеки — то, что общее у всех её читателей и не зависит от формата файла (see spec.h
 * for why this is shared): состав имён, имена наборов nftables, что такое строка списка и «кто»
 * на самом телефоне, поиск выхода по имени и точка входа load_spec.
 *
 * Разбор ФОРМАТА — не здесь. Спека v1 (JSON со `schema: 1` или `2`, до 2.0.0) разбирается и
 * переводится в модель v2 в model/v1.c; спека v2 (YAML или JSON с `version: 2`) — в model/v2.c
 * (docs/spec-v2.md). load_spec читает файл, узнаёт формат по содержимому и отдаёт текст нужному
 * разборщику, а всё остальное в движке видит только модель: правила, списки, клиенты, выходы и
 * группы. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "spec.h"
#include "plugin.h"
#include "srsplan.h"
#include "ynode.h"
#include "v1.h"
#include "v2.h"

/* Список правила без списков — весь трафик (rule_list в spec.h). Один на процесс: правило
 * ссылается на него, а не держит свой, и сужения у него нет. */
const struct spec_list spec_list_all = { .all = 1 };


/* Состав идентификатора, пришедшего из спеки: имя выхода, имя устройства, имя канала,
 * записи lan_devices.
 *
 * Заслон стоит В ПАРСЕРЕ, а не у каждого вызова оболочки, и это принципиально. Имена
 * отсюда подставляются в командные строки в нескольких разных местах — `pgrep -f 'steer
 * obfs %s'` и `nft list chain … o_%s` в diag, имя набора в set_count, — и проверять их по
 * месту значит проверять по разу в каждом и забыть в следующем. Забыли: спека с lan_device
 * вида «x;id>/tmp/pwned;#» уезжала в `ip -4 -o addr show %s` через popen и выполняла это от
 * root, причём у ЛЮБОЙ команды, читающей спеку, потому что автоопределение подсети
 * включалось штатно. Того вызова больше нет (клиенты выбираются по имени устройства, а не
 * по выведенной подсети), но проверка от этого не менее нужна: имя устройства теперь уходит
 * в текст правил nftables. Имя выхода с кавычкой давало то же самое через diag, а diag
 * дёргает rpcd интерфейса.
 *
 * Проверенное однажды при загрузке имя безопасно везде и навсегда, включая места,
 * которых ещё нет. Это то же решение, что с адресом в explain: там проверка формы стоит
 * до подстановки, и по той же причине — подстановка непроверенной строки уже была дырой.
 *
 * Состав нарочно уже, чем позволяет ядро: буквы, цифры, `_`, `-`, `.`. Имена интерфейсов
 * Linux этим и ограничены на практике, а имя выхода придумывает человек в интерфейсе —
 * ему хватает. Пустое имя отвергается тоже: оно ломает и набор, и pgrep. */
int name_ok(const char *s) {
    if (!s || !*s) return 0;
    /* Имя уходит ещё и аргументом программам плагинов и в имена файлов состояния: с дефиса оно
     * читалось бы ключом командной строки, а «.» и «..» — каталогом, а не файлом. */
    if (*s == '-' || !strcmp(s, ".") || !strcmp(s, "..")) return 0;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++)
        if (!((*q >= 'a' && *q <= 'z') || (*q >= 'A' && *q <= 'Z') ||
              (*q >= '0' && *q <= '9') || *q == '_' || *q == '-' || *q == '.'))
            return 0;
    return 1;
}

/* Имя КАНАЛА — не идентификатор, а подпись, которую человек читает в интерфейсе, и
 * требовать от неё латиницу нельзя: каналы в этом проекте называют по-русски, и стенд
 * с «адресами»/«доменами» — ровно тот случай. В оболочку это имя не попадает никогда:
 * комментарий в ruleset собирается из имени ГРУППЫ, а то выводится из имени выхода.
 * Дойти оно может до JSON у status и до текста ruleset, поэтому запрещено ровно то, что
 * ломает их разбор: кавычка, обратная косая и управляющие символы. Всё остальное, включая
 * любой UTF-8, разрешено. */
int label_ok(const char *s) {
    if (!s || !*s) return 0;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++)
        if (*q == '"' || *q == '\\' || *q < 0x20 || *q == 0x7F) return 0;
    return 1;
}

/* Путь из спеки (список, набор .srs, файл настроек): без «|», без управляющих символов и, если он
 * относительный, не с «dns:» в начале. Путь списка уходит резолверу полем строки таблицы доменных
 * каналов (src/dnsd/tabfmt.c), где поля разделяет «|», строки — перевод строки, а поле «dns:N» —
 * номер апстрима канала: путь «a.lst|/etc/shadow|dns:9» стал бы там ещё одним списком и чужим
 * апстримом. У файла такого имени на роутере нет причины быть — отказ, а не кодирование. */
int spec_path_ok(const char *s) {
    if (!s) return 0;
    if (!strncmp(s, "dns:", 4)) return 0;
    for (const unsigned char *q = (const unsigned char *)s; *q; q++)
        if (*q == '|' || *q < 0x20 || *q == 0x7F) return 0;
    return 1;
}

/* ---- имя набора группы -----------------------------------------------------
 *
 * Живёт ЗДЕСЬ, а не в компиляторе, потому что имя вычисляют двое: компилятор
 * (compile/groups.c), когда заводит набор, и резолвер (dnsd/table.c), когда решает, в какой
 * набор класть адрес разрешённого домена. Разойдись они — резолвер наполнял бы набор, которого нет, и доменная
 * маршрутизация молча переставала бы работать. Одна функция, два вызывающих.
 *
 * Почему у имени появился различитель. Раньше имя собиралось только из выхода и вида
 * (`vpn_ip`, `vpn_dom`), а группы компилятор разделяет ещё и по списку клиентов (`from`)
 * и по режиму резолвера. Две группы получали ОДНО имя, ядро сливало их наборы в один, и
 * список, заведённый «только для телевизора», уезжал в туннель для всей сети. Никакого
 * отказа при этом не было: nft принимает два объявления одного набора.
 *
 * Различитель — порядковый номер списка клиентов в спеке, а не хэш: номер точен, а хэш
 * мог бы совпасть у двух разных списков и вернуть ту же беду тихо. Номер считается по
 * правилам в порядке спеки, поэтому оба вызывающих получают одно и то же число, не
 * сговариваясь.
 *
 * Умолчания суффикса не получают: `vpn_ip` у обычной конфигурации остаётся `vpn_ip`, и
 * на уже установленных роутерах имена наборов (а с ними и перенос счётчиков) не меняются.
 */
static int from_same(const char (*a)[64], size_t an, const char (*b)[64], size_t bn) {
    if (an != bn) return 0;
    for (size_t i = 0; i < an; i++) if (strcmp(a[i], b[i]) != 0) return 0;
    return 1;
}

/* Действующий список клиентов правила — rule_who в spec.h: свой, а если его нет — клиенты по
 * умолчанию. Правило то же, что у компилятора при сборке групп. */
static const char (*rule_from(const struct spec *sp, const struct spec_rule *r, size_t *n))[64] {
    const struct spec_client *c = rule_who(sp, r);
    *n = c->from_n;
    return c->from;
}

/* Номер списка клиентов среди РАЗЛИЧНЫХ списков, встреченных в спеке, в порядке первого
 * появления. Список по умолчанию участвует в нумерации наравне с прочими: он всё равно
 * попадает в ветку без суффикса, кроме случая realip. */
static int from_disc(const struct spec *sp, const char (*from)[64], size_t from_n) {
    int idx = 0;
    for (size_t i = 0; i < sp->rule_n; i++) {
        size_t cn;
        const char (*cf)[64] = rule_from(sp, &sp->rule[i], &cn);
        if (from_same(cf, cn, from, from_n)) return idx;
        /* Считаем только первое появление каждого списка. */
        int seen = 0;
        for (size_t k = 0; k < i && !seen; k++) {
            size_t kn;
            const char (*kf)[64] = rule_from(sp, &sp->rule[k], &kn);
            seen = from_same(kf, kn, cf, cn);
        }
        if (!seen) idx++;
    }
    return idx;
}

int l4match_same(const struct l4match *a, const struct l4match *b) {
    int ae = l4match_empty(a), be = l4match_empty(b);
    if (ae || be) return ae && be;
    if (a->proto != b->proto || a->ports_n != b->ports_n || a->override_port != b->override_port ||
        a->quic_block != b->quic_block || a->torrent != b->torrent)
        return 0;
    /* ПОРЯДОК ЗНАЧИМ, и это сознательно. Два канала с одними диапазонами, записанными в
     * разном порядке, дадут разные группы и разные наборы — то есть лишнее правило вместо
     * слияния. Цена ошибки в эту сторону — одно правило; в другую (счесть разное одним) —
     * молча поделённый набор адресов. Сортировать перед сравнением значило бы завести
     * второй порядок помимо написанного человеком, а он виден в тексте правил. */
    for (size_t i = 0; i < a->ports_n; i++)
        if (a->ports[i].lo != b->ports[i].lo || a->ports[i].hi != b->ports[i].hi) return 0;
    return 1;
}

/* Номер СУЖЕНИЯ среди различных сужений, встреченных в спеке, в порядке первого появления.
 * Нуль — сужения нет.
 *
 * Тот же приём и та же причина, что у from_disc: ядро сливает одноимённые наборы МОЛЧА, и
 * два канала одного выхода с разными портами поделили бы один набор адресов. Тогда
 * ограничение по портам либо распространилось бы на чужие адреса (сузили то, чего не
 * просили), либо пропало бы вовсе (весь TCP к Cloudflare в туннель) — в зависимости от
 * того, чьё правило встанет первым. Номер, а не хэш: номер точен, а хэш мог бы совпасть у
 * двух разных сужений и вернуть ту же беду тихо.
 *
 * Считается по спискам правил в порядке спеки (у перевода v1 — по списку на канал), поэтому
 * компилятор и резолвер получают одно и то же число, не сговариваясь. */
/* Сужение i-го правила: сужение его списка (у правила без списков — пустое). */
static const struct l4match *rule_l4(const struct spec *sp, size_t i) {
    return &rule_list(sp, &sp->rule[i])->l4;
}

/* Различные сужения клауз наборов, которых нет среди сужений правил, — в порядке появления. */
struct l4seen { const struct spec *sp; struct l4match *v; size_t n, cap; };
static void l4seen_add(void *ctx, const struct l4match *m) {
    struct l4seen *c = ctx;
    for (size_t i = 0; i < c->sp->rule_n; i++)
        if (!l4match_empty(rule_l4(c->sp, i)) && l4match_same(rule_l4(c->sp, i), m)) return;
    for (size_t k = 0; k < c->n; k++) if (l4match_same(&c->v[k], m)) return;
    if (c->n == c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 64;
        struct l4match *v = realloc(c->v, cap * sizeof(*v));
        if (!v) return;             /* нет памяти: сужение не нумеруется, ниже вернётся «ничьё» число */
        c->v = v;
        c->cap = cap;
    }
    c->v[c->n++] = *m;
}

/* Прямой поиск — номер по сужению. Обратный нужен только для проверки
 * совпадения с именем парного набора: получить само сужение по номеру. */
static int l4_lookup(const struct spec *sp, const struct l4match *m, int num, struct l4match *out) {
    if (!out && l4match_empty(m)) return 0;
    int idx = 0;
    for (size_t i = 0; i < sp->rule_n; i++) {
        const struct l4match *c = rule_l4(sp, i);
        if (l4match_empty(c)) continue;
        int seen = 0;
        for (size_t k = 0; k < i && !seen; k++)
            seen = l4match_same(rule_l4(sp, k), c);
        if (seen) continue;                 /* посчитан при первом появлении */
        idx++;
        if (out ? idx == num : l4match_same(c, m)) {
            if (out) *out = *c;
            return idx;
        }
    }
    /* Сужение не из канала — значит из набора .srs (у клаузы набора своё сужение, см.
     * src/model/srsplan.c). Такие нумеруются ПОСЛЕ сужений каналов, в порядке каналов, файлов и
     * клауз: номера каналов тогда не сдвигаются от того, что в спеке появился набор, и имена
     * наборов у прежних каналов — а от них зависит перенос счётчиков — остаются прежними. */
    struct l4seen c = { sp, NULL, 0, 0 };
    for (size_t i = 0; i < sp->rule_n; i++) {
        if (sp->rule[i].disabled) continue;
        const struct spec_list *l = rule_list(sp, &sp->rule[i]);
        if (l->srs_n) srs_list_l4_each(l, l4seen_add, &c);
    }
    for (size_t k = 0; k < c.n; k++) {
        int id = idx + 1 + (int)k;
        if (out ? id == num : l4match_same(&c.v[k], m)) {
            if (out) *out = c.v[k];
            free(c.v);
            return id;
        }
    }
    free(c.v);
    if (out) return 0;
    /* Недостижимо: сужение приходит из спеки или её наборов. Возвращать здесь нуль значило бы
     * отдать имя без суффикса, то есть ровно то слияние наборов, от которого функция и
     * заведена, — поэтому число, которого ни у кого нет. */
    return idx + 1 + (int)c.n;
}

struct twin_check { struct l4match l4; int found; };

static void check_twin(void *ctx, const struct l4match *m) {
    struct twin_check *t = ctx;
    if (l4match_same(&t->l4, m)) t->found = 1;
}

/* Имя набора совпало бы с именем двойника IPv6 другого набора. Двойник — «<имя>6»
 * (group_set6_name): у набора с номером c1 это «_c16», то есть имя набора IPv4 у списка клиентов
 * номер 16 (так же _p1 и _p16), а nft отвергает правила с одноимёнными наборами целиком.
 *
 * Разводится только такое имя, и только когда сосед есть: в спеке есть правило того же выхода с
 * номером в десять раз меньше (c1 для c16, c2 для c26, c10 для c106; у сужений — p1 для p16 при
 * том же списке клиентов). Остальные имена остаются как были, до символа: от имени набора
 * зависит перенос счётчиков (см. комментарий в group_set_name), а прежнее решение — хвост «x»
 * всем номерам с шестёркой на конце — переименовало бы выпущенные наборы. Вид (ip/dom) и режим
 * real-ip соседа не сверяются: их знают только собранные группы, а имя вычисляют и резолвер, и
 * компилятор из одной спеки. Лишний хвост у набора, чей сосед другого вида, — цена за то, что
 * оба вызывающих получают одно имя. */
static int twin_clash(const struct spec *sp, const char *out, int cd, int pd) {
    int num = pd ? pd : cd;
    if (num < 16 || num % 10 != 6) return 0;
    int sib = num / 10;
    struct twin_check t = {0};
    if (pd && !l4_lookup(sp, NULL, sib, &t.l4)) return 1;
    for (size_t i = 0; i < sp->rule_n; i++) {
        const struct spec_rule *r = &sp->rule[i];
        const struct spec_list *l = rule_list(sp, r);
        if (r->disabled || l->all || strcmp(rule_out(sp, r)->name, out) != 0) continue;
        size_t fn;
        const char (*f)[64] = rule_from(sp, r, &fn);
        int rc = from_disc(sp, f, fn);
        if (!pd) {
            if (rc == sib && l4match_empty(&l->l4)) return 1;
        } else if (rc == cd) {
            if (l4match_same(&t.l4, &l->l4)) return 1;
            if (l->srs_n) srs_list_l4_each(l, check_twin, &t);
            if (t.found) return 1;
        }
    }
    return 0;
}

void set_name_famtag(char *name, size_t n, char tag) {
    size_t l = strlen(name);
    if (tag && l + 1 < n) { name[l] = tag; name[l + 1] = '\0'; }
}

/* Часть имени выхода в составном имени (набор nftables, устройство): не длиннее width. Имя, которое
 * влезает, идёт как есть — от имени набора зависит перенос счётчиков (counter_find), и короткие
 * имена меняться не должны. Длинное — начало и шесть шестнадцатеричных знаков FNV-1a полного
 * имени: голая обрезка сливала выходы с общим началом в один набор (I-518). */
void name_part(char *dst, size_t n, const char *name, size_t width) {
    size_t len = strlen(name);
    if (len <= width || width < 8) {
        snprintf(dst, n, "%.*s", (int)width, name);
        return;
    }
    uint32_t h = 2166136261u;
    for (const unsigned char *q = (const unsigned char *)name; *q; q++) h = (h ^ *q) * 16777619u;
    snprintf(dst, n, "%.*s%06x", (int)(width - 6), name, (unsigned)(h & 0xffffff));
}

/* Хвост имени набора по части группы (rule_segs): у части 0 его нет — имя прежнее до байта; у
 * следующих — «_s<номер>», номер с двух. Номер вида 16, 26, ... получает ещё «x»: иначе имя части
 * «_s1» плюс «6» двойника IPv6 совпало бы с именем части «_s16» (та же беда, что у twin_clash). */
static size_t seg_suffix(char *dst, size_t n, int seg) {
    dst[0] = '\0';
    if (seg <= 0) return 0;
    int num = seg + 1;
    snprintf(dst, n, "_s%d%s", num, num >= 16 && num % 10 == 6 ? "x" : "");
    return strlen(dst);
}

/* Ширина части имени выхода с хвостом части: имя обязано остаться в прежней длине (31 знак на
 * старых ядрах вместе с «6» двойника и буквой семейства), поэтому хвост отнимается у выхода. */
static size_t seg_width(size_t width, size_t sl) {
    return sl + 4 < width ? width - sl : 4;
}

void group_set_name(const struct spec *sp, char *dst, size_t n, const char *out, const char *kind,
                    const char (*from)[64], size_t from_n, int realip,
                    const struct l4match *l4, int seg) {
    char ss[16];
    size_t sl = seg_suffix(ss, sizeof ss, seg);
    /* realip различает только доменные группы: у адресных резолвер не участвует. */
    int rip = realip && !strcmp(kind, "dom");
    int pd = l4_lookup(sp, l4, 0, NULL);
    /* Ветки без сужения оставлены КАК БЫЛИ, до последнего символа формата. От имени набора
     * зависит перенос счётчиков между применениями (см. counter_find в compile/generate.c), и
     * переименование стоило бы обнулённых объёмов у каждого канала на каждом установленном
     * роутере — при обновлении движка, которое для человека выглядит как «ничего не менял». */
    if (!pd) {
        if (!rip && from_same(from, from_n, sp->lan.from, sp->lan.from_n)) {
            char o[32];
            name_part(o, sizeof o, out, seg_width(24, sl));
            snprintf(dst, n, "%s_%s%s", o, kind, ss);
            return;
        }
        /* Выход обрезается сильнее, чтобы имя с суффиксом осталось коротким: у наборов
         * nftables на старых ядрах предел длины 32 символа. */
        int cd = from_disc(sp, from, from_n);
        char o[32];
        name_part(o, sizeof o, out, seg_width(18, sl));
        snprintf(dst, n, "%s_%s_c%d%s%s%s", o, kind, cd, rip ? "r" : "",
                 !rip && twin_clash(sp, out, cd, 0) ? "x" : "", ss);
        return;
    }
    /* Выход обрезается ещё сильнее: суффиксов теперь два, а предел в 32 символа тот же. */
    int cd = from_disc(sp, from, from_n);
    char o[32];
    name_part(o, sizeof o, out, seg_width(14, sl));
    snprintf(dst, n, "%s_%s_c%d%s_p%d%s%s", o, kind, cd, rip ? "r" : "", pd,
             twin_clash(sp, out, cd, pd) ? "x" : "", ss);
}

/* Имя СОСТАВНОГО набора канала со смешанным сужением (src/model/srsplan.c): у элементов свои
 * протокол и порты, поэтому сужения в имени нет — только выход, вид, клиенты и режим, как у
 * группы без сужения, и свой хвост «_m», чтобы с ней не совпасть. Выход обрезается до 16:
 * имя обязано уложиться в 31 символ (старые ядра). */
void group_set_name_mixed(const struct spec *sp, char *dst, size_t n, const char *out,
                          const char *kind, const char (*from)[64], size_t from_n, int realip,
                          int seg) {
    int rip = realip && !strcmp(kind, "dom");
    char o[32], ss[16];
    size_t sl = seg_suffix(ss, sizeof ss, seg);
    name_part(o, sizeof o, out, seg_width(16, sl));
    snprintf(dst, n, "%s_%s_c%d%s_m%s", o, kind, from_disc(sp, from, from_n), rip ? "r" : "", ss);
}

/* Имя доп. группы канала — клауз набора с условиями, которых у канала нет (клиент, приложение,
 * исключения-подсети): номер id задаёт раскладка (номер канала * 100 + порядковый), и рядом с
 * ним остаётся место на «_x» набора исключений. */
void group_set_name_extra(const struct spec *sp, char *dst, size_t n, const char *out,
                          const char *kind, const char (*from)[64], size_t from_n, int realip,
                          unsigned id, int seg) {
    int rip = realip && !strcmp(kind, "dom");
    char o[32], ss[16];
    size_t sl = seg_suffix(ss, sizeof ss, seg);
    name_part(o, sizeof o, out, seg_width(12, sl));
    snprintf(dst, n, "%s_%s_c%d%s_e%u%s", o, kind, from_disc(sp, from, from_n),
             rip ? "r" : "", id, ss);
}

/* ---- ПОРЯДОК ПРАВИЛ ПРИ СЛИЯНИИ НАБОРОВ (rule_segs, объявление в spec.h) ------------------------
 *
 * Компилятор сливает правила одного выхода с одними клиентами (и тем же сужением, политикой
 * семейства) в одну группу — один набор и одно правило nft, — и место группы в цепочке у её ПЕРВОГО
 * правила. Пока между сливаемыми правилами нет правила с другим действием, это ничего не меняет. А
 * если есть — позднее правило молча поднималось выше него: [Insta→A, YouTube→B, Google→A], и
 * youtube.com из списка Google уходил в A, хотя YouTube→B стоит раньше (Zapret Manager ставит
 * «свой список» секции первым, и списки секций пересекаются). Первое совпавшее правило спеки
 * обязано решать и тут.
 *
 * Поэтому у каждого правила — номер ЧАСТИ его группы. Часть сменяется, когда между правилом и
 * предыдущим правилом той же группы стоит правило, которое может забрать те же пакеты (клиенты
 * могут пересечься) с другим действием: другой выход, quic, torrent, подмена порта, политика
 * семейства, режим резолвера или сервер DNS (протокол и порты сужения действия не меняют). Назначения такого правила считаются пересекающимися
 * всегда: списки меняются без пересборки, и доказать их непересечение здесь нечем. Правило того же
 * действия барьером не служит — перестановка двух правил в один выход трафика не меняет, и такие
 * правила сливаются, как раньше.
 *
 * Номер входит в имя набора (хвост «_s<номер>» у частей после первой), и группа сливает только
 * правила одной части. Считают его одной функцией и компилятор (build_groups), и резолвер
 * (dch_build): имена наборов у них совпадают без сговора, а первый канал резолвера для имени —
 * первое правило спеки. Порядок — тот же, что у компилятора: сначала правила на устройство, потом
 * остальные; выключенные правила не участвуют. */
static int rule_dns_eff(const struct spec *sp, const struct spec_rule *r) {
    return r->dns ? (int)r->dns : (int)sp->dns.general;
}

/* Одно ли действие у правил: что сделается с пакетом, совпавшим с обоими. Протокол и порты сужения
 * действия не меняют (пакет, совпавший с обоими правилами, уйдёт в тот же выход) — меняют отказ QUIC,
 * торренты и подмена порта. */
static int rule_same_action(const struct spec *sp, const struct spec_rule *a, const struct spec_rule *b) {
    if (strcmp(rule_out(sp, a)->name, rule_out(sp, b)->name) != 0) return 0;
    const struct l4match *la = &rule_list(sp, a)->l4, *lb = &rule_list(sp, b)->l4;
    if (la->quic_block != lb->quic_block || la->torrent != lb->torrent ||
        la->override_port != lb->override_port) return 0;
    if (a->family != b->family || a->fam_block != b->fam_block) return 0;
    if (a->realip != b->realip) return 0;
    return rule_dns_eff(sp, a) == rule_dns_eff(sp, b);
}

/* Вид записи клиента для проверки пересечения: 1 — MAC, 2 — один адрес IPv4, 3 — владелец сокета
 * (uid:N), 0 — прочее (подсеть, IPv6, устройство): про такое пересечение не решаем. */
static int who_kind(const char *s) {
    /* В v1 допускаются однозначные октеты MAC. Для такой записи сравнение
     * строк не доказывает, что это разные устройства. */
    if (spec_is_mac(s)) return strlen(s) == 17 ? 1 : 0;
    if (!strncmp(s, "uid:", 4)) return 3;
    if (strchr(s, '/') || strchr(s, ':')) return 0;
    struct in_addr a;
    return inet_pton(AF_INET, s, &a) == 1 ? 2 : 0;
}

/* Могут ли клиенты двух правил пересечься. Нет — только когда оба списка из записей одного
 * точного вида (MAC, одиночный IPv4, uid) и общих записей нет: MAC и адрес одного устройства, как и
 * подсеть с адресом, пересекаются. */
static int rule_who_overlap(const struct spec *sp, const struct spec_rule *a, const struct spec_rule *b) {
    const struct spec_client *wa = rule_who(sp, a), *wb = rule_who(sp, b);
    if (!wa->from_n || !wb->from_n) return 1;
    int k = who_kind(wa->from[0]);
    if (!k) return 1;
    for (size_t i = 0; i < wa->from_n; i++) if (who_kind(wa->from[i]) != k) return 1;
    for (size_t i = 0; i < wb->from_n; i++) if (who_kind(wb->from[i]) != k) return 1;
    for (size_t i = 0; i < wa->from_n; i++) {
        unsigned lo = 0, hi = 0;
        if (k == 3 && from_uid_range(wa->from[i], &lo, &hi)) return 1;
        for (size_t j = 0; j < wb->from_n; j++) {
            if (k == 3) {
                unsigned x, y;
                if (from_uid_range(wb->from[j], &x, &y) || (lo <= y && x <= hi)) return 1;
            } else if (!strcasecmp(wa->from[i], wb->from[j])) return 1;
        }
    }
    return 0;
}

/* Могут ли правила попасть в одну группу компилятора: выход, клиенты, политика семейства, «весь
 * трафик» и сужение — ключ build_groups. Режим резолвера сюда не входит: адресное правило компилятор
 * сливает и с доменным другого режима, и номер части у таких правил обязан быть общим. */
static int rule_same_key(const struct spec *sp, const struct spec_rule *a, const struct spec_rule *b) {
    if (strcmp(rule_out(sp, a)->name, rule_out(sp, b)->name) != 0) return 0;
    /* У .srs сужение задаёт ещё и каждая клауза. Разные сужения в спеке
     * не исключают общей группы после раскладки набора. */
    const struct spec_list *la = rule_list(sp, a), *lb = rule_list(sp, b);
    if (!la->srs_n && !lb->srs_n && !l4match_same(&la->l4, &lb->l4)) return 0;
    if (a->family != b->family || a->fam_block != b->fam_block) return 0;
    if (la->all != lb->all) return 0;
    const struct spec_client *wa = rule_who(sp, a), *wb = rule_who(sp, b);
    return from_same(wa->from, wa->from_n, wb->from, wb->from_n);
}

int *rule_segs(const struct spec *sp) {
    size_t n = sp->rule_n;
    int *seg = calloc(n ? n : 1, sizeof(*seg));
    size_t *ord = malloc((n ? n : 1) * sizeof(*ord));
    if (!seg || !ord) { free(seg); free(ord); return NULL; }
    size_t m = 0;
    for (int pass = 0; pass < 2; pass++)
        for (size_t i = 0; i < n; i++) {
            const struct spec_rule *r = &sp->rule[i];
            if ((pass == 0) != (r->dev_scope != 0) || r->disabled) continue;
            ord[m++] = i;
        }
    for (size_t p = 0; p < m; p++) {
        const struct spec_rule *c = &sp->rule[ord[p]];
        int barrier = 0, s = 0;
        for (size_t q = p; q-- > 0;) {
            const struct spec_rule *d = &sp->rule[ord[q]];
            int same = rule_same_action(sp, d, c);
            if (rule_same_key(sp, d, c)) {
                /* Часть не меньше, чем у любого прежнего правила того же ключа, и больше — если
                 * между ними барьер: компилятор сливает по ключу и правила разного режима (у
                 * адресного режима нет), и через барьер им сливаться нельзя. */
                int want = seg[ord[q]] + barrier;
                if (want > s) s = want;
                /* Обычное правило учло только своё сужение. Для .srs нужно
                 * проверить и остальные, вплоть до предыдущего .srs. */
                if (same && (!rule_list(sp, c)->srs_n || rule_list(sp, d)->srs_n)) break;
                /* Тот же ключ, другой режим резолвера или сервер DNS: у резолвера это другой канал,
                 * и для правил за ним он — барьер (первым для общих имён должен остаться он). */
            }
            if (!same && rule_who_overlap(sp, d, c)) barrier = 1;
        }
        seg[ord[p]] = s;
    }
    free(ord);
    return seg;
}

/* Доменный набор с половиной IPv6 — объяснение у объявления в spec.h. Условия — те же, по
 * которым компилятор даёт группе v6-двойника (generate.c: out_v6_ok, who6_ok): выход несёт IPv6
 * или метки не ставит вовсе (direct), а «кто» выражается для IPv6 — устройством, MAC, адресом
 * IPv6, клиентами по умолчанию или владельцем сокета на телефоне (uid и self). */
int dom6_ok(const struct spec *sp, const struct output *o, const char (*from)[64], size_t from_n) {
    if (out_needs_mark(o) && !out_has_cap(o, KC_IPV6)) return 0;
    /* IPv6 выхода снят (spec_v6_resolve): `ipv6: off` или выход рядом с донором. Отдельной
     * строкой ради direct — у него метки нет, и строка выше его не касается, а рядом с донором
     * IPv6 из префикса хоста напрямую не пускается (forward_v6), и адрес ему отвечать незачем. */
    if (o->v6_denied) return 0;
    int who = !from_n || from_is_local(from[0]) || spec_is_mac(from[0]) ||
              from_same(from, from_n, sp->lan.from, sp->lan.from_n);
    for (size_t i = 0; i < from_n && !who; i++) who = strchr(from[i], ':') != NULL;
    if (!who) return 0;
    return 1;
}

/* ---- IPv6 от хоста (spec.h, enum out_ipv6) ------------------------------------------------- */

int v6pfx_parse(const char *s, struct v6pfx *p, char *why, size_t n) {
    memset(p, 0, sizeof(*p));
    char buf[64];
    const char *sl = strchr(s, '/');
    if (!sl || (size_t)(sl - s) >= sizeof(buf)) {
        snprintf(why, n, "«%s» — нужен префикс IPv6 с длиной, например 2001:db8:1::/56", s);
        return -1;
    }
    memcpy(buf, s, (size_t)(sl - s));
    buf[sl - s] = '\0';
    char *end = NULL;
    long len = strtol(sl + 1, &end, 10);
    struct in6_addr a;
    if (!sl[1] || *end || inet_pton(AF_INET6, buf, &a) != 1) {
        snprintf(why, n, "«%s» — не префикс IPv6 (нужно вида 2001:db8:1::/56)", s);
        return -1;
    }
    /* Не длиннее /64: из префикса хоста netifd выдаёт LAN куски по /64 (ip6assign), и SLAAC
     * клиентов работает только в /64 — префикс длиннее раздать нечем. */
    if (len < 1 || len > 64) {
        snprintf(why, n, "«%s» — длина префикса от 1 до 64 (сеть клиентов — /64, раздавать её "
                 "нужно из префикса не длиннее)", s);
        return -1;
    }
    memcpy(p->a, &a, 16);
    p->len = (unsigned char)len;
    struct v6pfx m = *p;
    uint8_t lo[16], hi[16];
    v6pfx_range(&m, lo, hi);
    if (memcmp(lo, p->a, 16) != 0) {
        char net[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, lo, net, sizeof(net));
        snprintf(why, n, "«%s» — у префикса ненулевые биты хоста: сеть этой длины — %s/%ld", s, net,
                 len);
        memset(p, 0, sizeof(*p));
        return -1;
    }
    /* Служебные диапазоны префиксом хоста не бывают: link-local, multicast, петля и пул fake-IP
     * v6 движка (fdfe:dcba:9876::/96 — его адреса клиенты видят как настоящие назначения). */
    static const uint8_t fake6[12] = { FAKEIP6_PREFIX_BYTES };
    if (IN6_IS_ADDR_LINKLOCAL(&a) || IN6_IS_ADDR_MULTICAST(&a) || IN6_IS_ADDR_UNSPECIFIED(&a) ||
        IN6_IS_ADDR_LOOPBACK(&a) || !memcmp(p->a, fake6, sizeof(fake6))) {
        snprintf(why, n, "«%s» — служебный диапазон, префиксом хоста он быть не может", s);
        memset(p, 0, sizeof(*p));
        return -1;
    }
    return 0;
}

/* КОМУ СНЯТЬ IPv6. `ipv6: off` — самому выходу. Рядом с донором (`ipv6: routed`) — всем, кроме
 * донора и выходов с `ipv6: nat`: у клиентов LAN адреса из префикса хоста, и такой адрес в любом
 * другом выходе ответа не получит (другой сервер WireGuard отбросит его по AllowedIPs, провайдер —
 * по BCP38). Поэтому IPv6 правил в другие выходы отвергается сразу (forward_v6 по метке, а у
 * direct — правило «источник из префикса не мимо донора»), имена под ними получают пустой AAAA
 * (dom6_ok), и клиент идёт по IPv4 в нужный выход. Выход с `ipv6: nat` рядом с донором IPv6 несёт
 * (masquerade), но адрес из префикса и туда не уходит — это держит правило в forward_v6; с ULA
 * клиенты туда ходят. Группа — такой же выход: она не донор, и IPv6 её правил снят (адрес из
 * префикса нельзя отдать члену, который не донор, а выбор члена меняется без замены набора правил).
 *
 * Спека без ключа ipv6 (и спека v1) — ни одному выходу ничего не снимается: поведение 1.9. */
void spec_v6_resolve(struct spec *sp) {
    const struct output *donor = spec_v6_donor(sp);
    for (size_t i = 0; i < sp->out_n; i++) {
        struct output *o = &sp->out[i];
        enum out_ipv6 m = out_ipv6_mode(o);
        o->v6_denied = m == OUT_V6_OFF || (donor && o != donor && m != OUT_V6_NAT);
    }
}

/* Поддельный адрес IPv6 из поддельного IPv4: префикс пула и адрес IPv4 в младших 32 битах. */
void fakeip6_of(uint32_t fake4_host, uint8_t out[16]) {
    static const uint8_t pfx[12] = { FAKEIP6_PREFIX_BYTES };
    memcpy(out, pfx, 12);
    out[12] = (uint8_t)(fake4_host >> 24);
    out[13] = (uint8_t)(fake4_host >> 16);
    out[14] = (uint8_t)(fake4_host >> 8);
    out[15] = (uint8_t)fake4_host;
}

/* Обратное: адрес IPv6 из пула — его поддельный IPv4 (0 — не из пула). */
uint32_t fakeip6_to4(const uint8_t a[16]) {
    static const uint8_t pfx[12] = { FAKEIP6_PREFIX_BYTES };
    if (memcmp(a, pfx, 12) != 0) return 0;
    uint32_t v = ((uint32_t)a[12] << 24) | ((uint32_t)a[13] << 16) | ((uint32_t)a[14] << 8) | a[15];
    return (v & FAKEIP_POOL_MASK) == FAKEIP_POOL_BASE ? v : 0;
}

/* «адрес:порт» → адрес и порт. Живёт здесь, а не в obfs.c, потому что нужен обоим:
 * парсеру спеки при чтении и обфускатору при разборе своих аргументов, а линкуются
 * они всегда вместе. Порт по последнему двоеточию — чтобы форма не мешала будущему
 * IPv6-литералу. */
int obfs_split_hostport(const char *s, char *host, size_t hn, int *port) {
    const char *colon = strrchr(s, ':');
    if (!colon || colon == s) return -1;
    size_t hl = (size_t)(colon - s);
    if (hl + 1 > hn) return -1;
    memcpy(host, s, hl);
    host[hl] = '\0';
    char *end = NULL;
    long p = strtol(colon + 1, &end, 10);
    if (!end || *end || p < 1 || p > 65535) return -1;
    *port = (int)p;
    return 0;
}

/* Есть ли на верхнем уровне JSON-объекта ключ key. Читается только верхний уровень (значения
 * пропускаются js_skip), до первой неувязки: на битом тексте ответ — «что успели увидеть». Нужна
 * выбору формата, и дешевле разбора в дерево: v1 читают на каждый status. */
static int json_top_key(const char *text, const char *key) {
    struct err scratch = {0};
    struct js j = { text };
    if (js_lit(&j, '{') != 0) return 0;
    js_ws(&j);
    while (*j.p && *j.p != '}') {
        char k[64];
        if (js_str(&j, k, sizeof(k), &scratch) != 0 || js_lit(&j, ':') != 0) return 0;
        if (!strcmp(k, key)) return 1;
        if (js_skip(&j, &scratch) != 0) return 0;
        js_ws(&j);
        if (*j.p != ',') return 0;
        j.p++;
        js_ws(&j);
    }
    return 0;
}

static int spec_defaults(struct spec *s) {
    /* Прежняя загрузка в этот же экземпляр (цикл демона) отдаётся здесь, а не оставляется на
     * вызывающего: спека владеет своими массивами (spec.h, «память спеки»). */
    spec_release(s);
    s->lan_dev = (char (*)[64])spec_alloc(s, sizeof(*s->lan_dev));
    if (!s->lan_dev) return -1;
    snprintf(s->lan_dev[0], sizeof(s->lan_dev[0]), "br-lan");
    s->lan_dev_n = 1;
    return 0;
}

/* Спека v2 из текста: дерево YAML (JSON читается им же) и разбор v2. */
static int load_v2(const char *buf, size_t n, const char *name, struct spec *s, struct err *e,
                   FILE *source) {
    struct ydoc *d = ydoc_parse_buf(buf, n, name, e);
    if (!d) return -1;
    const struct ynode *root = ydoc_root(d);
    int rc;
    if (root && root->kind == YN_MAP && !ynode_get(root, "version") && ynode_get(root, "schema"))
        {
            struct err t;
            if (source) err_setc(&t, "spec.source_needs_v2", "%s",
                                 "spec source читает только v2; для перевода v1 используйте spec convert");
            else err_setc(&t, "spec.v1_in_yaml", "%s", "спека v1 пишется JSON-объектом "
                     "({\"schema\": 1, …}); спека YAML — это v2, и начинается она с version: 2");
            rc = ynode_errc(e, d, ynode_get(root, "schema"), &t);
        }
    else if (root && root->kind == YN_MAP && !ynode_get(root, "version"))
        {
            struct err t;
            err_setc(&t, "spec.no_version_yaml", "%s", "нет version: 2 — спека YAML — это спека v2 "
                     "(docs/spec-v2.md); спека v1 — JSON-объект со schema");
            rc = ynode_errc(e, d, root, &t);
        }
    else if (source && ydoc_track_text(d, e) < 0) rc = -1;
    else rc = spec_parse_v2(d, s, e);
    if (rc == 0 && source) rc = spec_write_source_tree(source, root, e);
    ydoc_free(d);
    return rc;
}

/* ФАЙЛ СПЕКИ ПО УМОЛЧАНИЮ: spec.json или spec.yaml рядом (plat_spec_default). Обе сразу — отказ,
 * а не правило старшинства: какая из двух настоящая, знает только тот, кто их положил, и
 * молча читать одну значило бы, что правки во второй не действуют, а понять это нечем. Так же
 * устроены device/devices и lan_device/lan_devices в v1. Путь, названный явно (--spec), кроме
 * этих двух, читается как есть. */
static int spec_pick_default(const char **path, struct err *e) {
    const char *js = plat()->spec_path, *ym = plat_spec_yaml();
    if (strcmp(*path, js) != 0 && strcmp(*path, ym) != 0) return 0;
    int hj = access(js, F_OK) == 0, hy = access(ym, F_OK) == 0;
    if (hj && hy) {
        char msg[640];
        snprintf(msg, sizeof(msg), "две спеки: %.255s и %.255s — ядро не выбирает между ними, "
                 "оставьте одну", js, ym);
        return err_set(e, "%s", msg);
    }
    if (!strcmp(*path, js) && !hj && hy) *path = ym;
    return 0;
}

#define SPEC_TEXT_MAX (16 << 20)
static int load_text(char *buf, size_t n, const char *path, struct spec *s, struct err *e);

int load_spec(const char *path, struct spec *s, struct err *e) {
    return load_spec_mode(path, s, e, LOAD_PREPARED);
}

/* Текст спеки по пути (с выбором между spec.json и spec.yaml, spec_pick_default) в кучу; "-" — stdin.
 * 0 — прочитан, *buf с нулём в конце, *n — длина; -1 — отказ в e. Тем же читают load_spec_mode и
 * шаг подготовки (plugprep.c): байты, по которым считается ключ, — ровно те, что разбирает ядро. */
static int spec_read_resolved(const char **selected, char **buf, size_t *n, struct err *e) {
    if (spec_pick_default(selected, e) != 0) return -1;
    const char *path = *selected;
    FILE *f = strcmp(path, "-") ? fopen(path, "r") : stdin;
    if (!f) return err_set(e, "%s: cannot open", path);
    /* Текст читается в кучу по мере надобности. Потолок — 16 МиБ: столько же,
     * сколько принимает ctl (CTL_FILE_MAX), — защита от файла-невпопад (лог вместо спеки), а не
     * размер спеки: спека на тысячи правил — сотни килобайт. */
    /* cap считает только байты текста. Место под завершающий нуль — отдельно. */
    size_t cap = 16384, len = 0;
    char *b = malloc(cap + 1);
    if (!b) { if (f != stdin) fclose(f); return err_set(e, "%s", "недостаточно памяти для спеки"); }
    for (;;) {
        if (len == cap) {
            if (cap >= SPEC_TEXT_MAX) {
                if (fgetc(f) == EOF) break;
                free(b);
                if (f != stdin) fclose(f);
                return err_set(e, "%s", "spec too large (max 16 MiB)");
            }
            char *nb = realloc(b, cap * 2 + 1);
            if (!nb) { free(b); if (f != stdin) fclose(f); return err_set(e, "%s", "недостаточно памяти для спеки"); }
            b = nb;
            cap *= 2;
        }
        size_t got = fread(b + len, 1, cap - len, f);
        if (!got) break;
        len += got;
    }
    if (ferror(f)) {
        free(b);
        if (f != stdin) fclose(f);
        return err_set(e, "%s: ошибка чтения спеки", path);
    }
    b[len] = '\0';
    if (f != stdin) fclose(f);
    *buf = b;
    *n = len;
    return 0;
}

int spec_read_text(const char *path, char **buf, size_t *n, struct err *e) {
    return spec_read_resolved(&path, buf, n, e);
}

/* Читаем один снимок: проверяется то самое дерево, которое затем увидит редактор. */
int spec_source_json(FILE *f, const char *path, struct spec *scratch, struct err *e) {
    char *buf;
    size_t n;
    if (spec_defaults(scratch) != 0) return err_set(e, "%s", "недостаточно памяти для спеки");
    scratch->load_flags = LOAD_HUMAN;
    if (spec_read_resolved(&path, &buf, &n, e) != 0) return -1;
    int rc = load_v2(buf, n, strcmp(path, "-") ? path : "stdin", scratch, e, f);
    free(buf);
    return rc;
}

/* Текст после префикса ynode «файл:строка:столбец: ». Имя пропускаем целиком:
 * в нём самом возможны двоеточия. У отказа без места нечего переносить. */
static const char *located_reason(const struct err *e, const char *name) {
    size_t n = strlen(name);
    if (strncmp(e->msg, name, n) || e->msg[n] != ':') return NULL;
    const char *p = e->msg + n + 1;
    for (int i = 0; i < 2; i++) {
        size_t digits = strspn(p, "0123456789");
        if (!digits || p[digits] != ':') return NULL;
        p += digits + 1;
    }
    return *p == ' ' && p[1] ? p + 1 : NULL;
}

int load_spec_mode(const char *path, struct spec *s, struct err *e, int flags) {
    /* Спека — значение (правило 6): экземпляр обнуляется здесь, а не оставляется на
     * совести вызывающего, и получает те же умолчания, что раньше стояли инициализаторами
     * глобалов — один br-lan клиентским устройством, всё остальное пусто/нуль. */
    if (spec_defaults(s) != 0) return err_set(e, "%s", "недостаточно памяти для спеки");
    s->load_flags = flags;
    char *buf = NULL;
    size_t n = 0;
    if (spec_read_resolved(&path, &buf, &n, e) != 0) return -1;
    /* ПОДГОТОВЛЕННАЯ СПЕКА (kinds/plugprep.c, steer-api.md 3.1): если хуки плагинов исполнены над
     * этой спекой и ключ совпал (байты спеки, версии и манифесты плагинов), читается она: выходы
     * видов с разворотом заведены, номера ресурсов выданы. Хуков load_spec не исполняет. Имя и
     * каталог для путей остаются спеки человека. */
    if (!(flags & LOAD_HUMAN)) {
        char *pt = NULL, key[65];
        size_t pn = 0;
        int pr = spec_prepared_text(path, buf, n, &pt, &pn, key);
        if (pr < 0) {
            free(buf);
            return err_set(e, "%s", "недостаточно памяти для спеки");
        }
        if (pr > 0) {
            /* Отказ по подготовленной спеке называл бы место в ней, а не в спеке человека (её ключ —
             * байты спеки, а не платформа: подготовленная телефоном спека с uid на роутере не
             * годится). Уточняем только место ТОГО ЖЕ отказа в спеке человека. */
            s->prepared = 1;
            memcpy(s->prepared_key, key, sizeof(key));
            int rc = load_text(pt, pn, path, s, e);
            free(pt);
            if (rc == 0) { free(buf); return 0; }
            const char *name = strcmp(path, "-") ? path : "stdin";
            const char *reason = located_reason(e, name);
            if (reason && spec_defaults(s) == 0) {
                struct err he = {0};
                s->load_flags = flags | LOAD_HUMAN;
                if (load_text(buf, n, path, s, &he) != 0 && !strcmp(he.code, e->code)) {
                    const char *human = located_reason(&he, name);
                    if (human && !strcmp(reason, human)) *e = he;
                }
            }
            free(buf);
            return -1;
        }
    }
    int rc = load_text(buf, n, path, s, e);
    free(buf);
    return rc;
}

static int load_text(char *buf, size_t n, const char *path, struct spec *s, struct err *e) {
    /* ФОРМАТ — ПО СОДЕРЖИМОМУ, а не по имени файла: ctl apply кладёт тело в тот файл, который
     * сейчас спека, каким бы форматом тело ни было записано.
     *
     *   - текст начинается с `{` (JSON-объект) или пуст: ключ `version` наверху — спека v2
     *     (JSON тоже YAML); иначе — спека v1, с прежними отказами разбора v1 слово в слово
     *     (их сверяет снимок генератора). И `version`, и `schema` — отказ: это два формата;
     *   - всё остальное — YAML, то есть спека v2.
     * Одна поблажка: потоковый YAML `{version: 2, …}` (ключи без кавычек) начинается со скобки,
     * а JSON-разбор его не прочтёт. Если v1 отказал, `schema` наверху нет, а слово version в
     * тексте есть, — ответ даёт разбор v2. */
    const char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    const char *name = strcmp(path, "-") ? path : "stdin";
    if (*p == '{' || !*p) {
        int ver = json_top_key(p, "version"), sch = json_top_key(p, "schema");
        if (ver && sch)
            return err_setc(e, "spec.both_formats", "в спеке и version, и schema — это два формата (version: 2 — спека v2, "
                           "schema — v1); оставьте одно", NULL);
        if (!ver) {
            int rc = spec_parse_v1(buf, s, e);
            if (rc == 0 || sch || !strstr(buf, "version")) return rc;
            int lf = s->load_flags, pr = s->prepared;
            char pk[65];
            memcpy(pk, s->prepared_key, sizeof(pk));
            if (spec_defaults(s) != 0) return err_set(e, "%s", "недостаточно памяти для спеки");
            s->load_flags = lf;
            s->prepared = pr;
            memcpy(s->prepared_key, pk, sizeof(pk));
            e->msg[0] = '\0';
        }
    }
    return load_v2(buf, n, name, s, e, NULL);
}

struct output *out_by_name(const struct spec *sp, const char *n) {
    /* Возврат — НЕ const: правило 6 просит sp константным параметром (эта функция только
     * ищет), а вызывающие с изменяемой спекой (load_spec, registry_assign) правят найденный
     * выход дальше — тем же способом, каким это делал g_out[i] до перехода на struct spec.
     * Приведение снимает константность указателя, а не массива за ним: массив мутабелен
     * ровно тогда, когда мутабелен *sp у вызывающего. */
    for (size_t i = 0; i < sp->out_n; i++)
        if (!strcmp(sp->out[i].name, n)) return (struct output *)&sp->out[i];
    return NULL;
}


/* ---- что такое строка списка -------------------------------------------------------
 *
 * ЖИВЁТ ЗДЕСЬ, А НЕ В КОМПИЛЯТОРЕ, потому что читателей стало двое. Компилятор набора правил
 * берёт из файла адресные строки (emit_elements в compile/print.c), резолвер — доменные
 * (ruleset_add в dnsd/rules.c), и с гибридными списками они читают ОДИН И ТОТ ЖЕ файл. Две копии этого правила означали бы
 * строку, которую не взял никто, или строку, которую взяли оба, — и ни то ни другое не
 * заметно снаружи: набор соберётся, резолвер запустится, а часть списка просто не будет
 * действовать.
 *
 * ТРИ ИСХОДА, а не два: адрес (семейство 4 или 6), имя и ИСПОРЧЕННЫЙ АДРЕС — строка, по форме
 * адресная, но адресом не являющаяся: `300.1.1.1`, `10.0.0.0/33`, `1.2.3.4/`, `1...2`, обрыв
 * загрузки `104.16.0.`, диапазон задом наперёд. Раньше здесь проверялась только форма, а значения
 * оставлялись nft — «там строка названа по имени». Но nft на одной такой строке отвергает НАБОР
 * ЦЕЛИКОМ: на работающем роутере оставался прежний набор, а после перезагрузки прежнего нет, и
 * маршрутизации не было вовсе, пока человек не чинил чужой список руками. Список — чужие данные;
 * одна строка в нём не должна решать судьбу набора. Поэтому значения разбираются здесь, строго:
 * компилятор испорченную строку пропускает и говорит о ней одной строкой на список
 * (check_address_lists), а резолвер не берёт её доменным правилом (spec_line_is_addr — «строка
 * адресная по форме», а не «годный адрес»): оба читателя по-прежнему согласны, чья строка. */

/* Форма половины IPv4: цифры, три точки, не больше одной косой черты. */
static int addr_half_shape(const char *s, const char *end) {
    int digits = 0, dots = 0, slash = 0;
    for (const char *p = s; p < end; p++) {
        if (*p >= '0' && *p <= '9') { digits++; continue; }
        if (*p == '.') { dots++; continue; }
        if (*p == '/') { slash++; continue; }
        return 0;                       /* буква, двоеточие — это не IPv4 */
    }
    return digits > 0 && dots == 3 && slash <= 1;
}

/* Половина IPv4 строго: четыре октета 0–255 и, если with_len, необязательная длина «/0–32»
 * (у половин диапазона длины нет). Октет — одна-три цифры без ведущего нуля: `010.1.1.1` разные
 * разборщики читают по-разному (восьмеричное у inet_aton, отказ у inet_pton), и какой из них стоит
 * за nft на этом роутере, отсюда не узнать — такая строка считается испорченной. *val — адрес. */
static int addr_half_ok(const char *s, const char *end, int with_len, uint32_t *val) {
    uint32_t a = 0;
    const char *p = s;
    for (int o = 0; o < 4; o++) {
        unsigned v = 0;
        int nd = 0;
        while (p < end && *p >= '0' && *p <= '9' && nd < 4) { v = v * 10 + (unsigned)(*p - '0'); p++; nd++; }
        if (nd < 1 || nd > 3 || v > 255 || (nd > 1 && p[-nd] == '0')) return 0;
        a = (a << 8) | v;
        if (o < 3) {
            if (p >= end || *p != '.') return 0;
            p++;
        }
    }
    if (p < end) {
        if (!with_len || *p != '/') return 0;
        p++;
        unsigned len = 0;
        int nd = 0;
        while (p < end && *p >= '0' && *p <= '9' && nd < 3) { len = len * 10 + (unsigned)(*p - '0'); p++; nd++; }
        if (nd < 1 || nd > 2 || len > 32 || p != end) return 0;
    }
    if (val) *val = a;
    return 1;
}

/* Половина IPv6: адрес с необязательной длиной префикса «/0-128» (with_len), без длины — у
 * половин диапазона «a-b». Здесь, в отличие от IPv4, проверка НЕ по форме, а разбором
 * (inet_pton): запись IPv6 со сжатием «::» и хвостом в точечной записи форме «цифры и
 * двоеточия» не опишешь без второго разборщика, а строк IPv6 в списках на порядки меньше, чем
 * IPv4, — цена разбора не заметна. Двоеточие обязательно: MAC («aa:bb:cc:dd:ee:ff») адресом
 * IPv6 не разбирается (шесть групп без «::»), и спутать их нельзя. *val (может быть NULL) —
 * адрес: по нему сверяется порядок концов диапазона. */
static int addr6_half_ok(const char *s, const char *end, int with_len, struct in6_addr *val) {
    char buf[64];
    size_t n = (size_t)(end - s);
    if (n == 0 || n >= sizeof(buf)) return 0;
    memcpy(buf, s, n);
    buf[n] = '\0';
    if (!strchr(buf, ':')) return 0;
    char *sl = strchr(buf, '/');
    if (sl) {
        if (!with_len || sl[1] < '0' || sl[1] > '9') return 0;
        *sl = '\0';
        char *e = NULL;
        long len = strtol(sl + 1, &e, 10);
        if (e == sl + 1 || *e || len < 0 || len > 128) return 0;
    }
    struct in6_addr a;
    if (inet_pton(AF_INET6, buf, &a) != 1) return 0;
    if (val) *val = a;
    return 1;
}

/* Диапазон здесь обязателен, и это не расширение ради полноты: `steer fit` сам ВЫДАЁТ
 * диапазоны — два соседних адреса, не складывающихся в выровненный префикс, объединяются
 * именно так (emit_range в aggregate.c). Раньше дефис отвергался, поэтому подогнанный
 * список, поданный каналу, терял такие строки целиком. */
/* Одиночный хозяин: адрес без маски, адрес с /32 или MAC. Всё остальное — подсеть или не
 * адрес вовсе.
 *
 * Нужно правилу на устройство: приоритет там даётся ОДНОМУ хозяину, и подсеть в этом месте
 * означала бы приоритет для всех в ней. Проверяется форма, а не значения октетов, — по той
 * же причине, что у spec_line_is_addr ниже. */
int spec_one_host(const char *s) {
    if (!s || !*s) return 0;
    /* MAC: шесть пар шестнадцатеричных через двоеточие. */
    if (spec_is_mac(s)) return 1;
    /* IPv6 (с 1.9): адрес без длины или /128. Раньше любое двоеточие считалось MAC-ом, и
     * подсеть IPv6 проходила бы здесь как одиночный хозяин. */
    if (strchr(s, ':')) {
        if (spec_line_family(s) != 6 || strchr(s, '-')) return 0;
        const char *l = strchr(s, '/');
        return !l || !strcmp(l, "/128");
    }
    const char *sl = strchr(s, '/');
    if (sl && strcmp(sl, "/32") != 0) return 0;
    char buf[64];
    size_t n = sl ? (size_t)(sl - s) : strlen(s);
    if (n >= sizeof(buf)) return 0;
    memcpy(buf, s, n);
    buf[n] = '\0';
    return spec_line_family(buf) == 4 && !strchr(buf, '-');
}

int from_is_local(const char *s) {
    return s && (!strcmp(s, "self") || !strncmp(s, "uid:", 4));
}

int from_uid_range(const char *s, unsigned *lo, unsigned *hi) {
    if (!s || strncmp(s, "uid:", 4)) return -1;
    const char *p = s + 4;
    unsigned long a, b;
    char *end;
    if (*p < '0' || *p > '9') return -1;
    a = strtoul(p, &end, 10);
    if (*end == '-') {
        p = end + 1;
        if (*p < '0' || *p > '9') return -1;
        b = strtoul(p, &end, 10);
    } else {
        b = a;
    }
    /* UID ядра — 32 бита, но (uid_t)-1 означает «нет» и в правило попадать не должен. */
    if (*end || a > 0x7fffffffUL || b > 0x7fffffffUL || a > b) return -1;
    *lo = (unsigned)a;
    *hi = (unsigned)b;
    return 0;
}

/* Поток принадлежит вызывающему. Даже при длинном комментарии читаем до
 * конца строки: его хвост никогда не должен становиться отдельным адресом. */
int spec_text_line(FILE *in, char *line, size_t cap) {
    size_t n = 0;
    int c = getc_unlocked(in);
    if (c == EOF) return 0;
    int bad = 0;
    for (; c != '\n' && c != EOF; c = getc_unlocked(in)) {
        if (!n && (c == ' ' || c == '\t')) continue;
        if (!c || n + 1 >= cap) bad = 1;
        else line[n++] = (char)c;
    }
    while (n && (line[n - 1] == '\r' || line[n - 1] == ' ' || line[n - 1] == '\t')) n--;
    line[n] = '\0';
    return bad ? -1 : 1;
}

/* Семейство адресной строки (docs/architecture.md, «4б»): 4 — IPv4 (адрес, подсеть, диапазон),
 * 6 — IPv6 (то же), 0 — не адрес (доменное правило, мусор). До 1.9 строки IPv6 адресами не
 * считались вовсе: компилятор их пропускал, а резолвер брал доменным правилом, которое не
 * совпадало ни с чем. Теперь они идут в парный набор ipv6_addr, а резолвер их не трогает. */
int spec_line_family(const char *s) {
    const char *dash = strchr(s, '-');
    const char *end = s + strlen(s);
    if (!dash) return addr_half_ok(s, end, 1, NULL) ? 4 : addr6_half_ok(s, end, 1, NULL) ? 6 : 0;
    /* Ровно один дефис, обе половины — адреса одного семейства без длины, и начало не больше
     * конца: диапазон задом наперёд nft отвергает вместе со всем набором. */
    if (strchr(dash + 1, '-')) return 0;
    uint32_t lo, hi;
    if (addr_half_ok(s, dash, 0, &lo) && addr_half_ok(dash + 1, end, 0, &hi)) return lo <= hi ? 4 : 0;
    struct in6_addr lo6, hi6;
    if (addr6_half_ok(s, dash, 0, &lo6) && addr6_half_ok(dash + 1, end, 0, &hi6))
        return memcmp(&lo6, &hi6, sizeof(lo6)) <= 0 ? 6 : 0;
    return 0;
}

/* Адресная ли строка ПО ФОРМЕ — то есть не имя. Шире, чем «годный адрес»: сюда входят и
 * испорченные адреса (шапка раздела). IPv4 — прежняя форма (цифры и три точки в каждой половине);
 * IPv6 — двоеточие и ничего, кроме шестнадцатеричных цифр, двоеточий, точек, косой черты и дефиса
 * (в имени двоеточия не бывает). Резолвер по ней решает, что строка не его; компилятор берёт из
 * таких только годные (spec_line_family). */
int spec_line_is_addr(const char *s) {
    if (spec_line_family(s) != 0) return 1;
    const char *end = s + strlen(s);
    const char *dash = strchr(s, '-');
    if (!dash) {
        if (addr_half_shape(s, end)) return 1;
    } else if (!strchr(dash + 1, '-') && addr_half_shape(s, dash) && addr_half_shape(dash + 1, end)) {
        return 1;
    }
    if (!strchr(s, ':')) return 0;
    for (const char *p = s; *p; p++) {
        int hex = (*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F');
        if (!hex && *p != ':' && *p != '.' && *p != '/' && *p != '-') return 0;
    }
    return 1;
}

/* MAC-адрес: шесть групп по одной-две шестнадцатеричные цифры через двоеточие. Группы
 * проверяются на длину — иначе «a::b:c:d:e» (пять двоеточий, законный IPv6) сошёл бы за MAC. */
int spec_is_mac(const char *s) {
    int groups = 0, len = 0;
    for (const char *p = s; ; p++) {
        if (*p == ':' || *p == '\0') {
            if (len < 1 || len > 2) return 0;
            groups++;
            len = 0;
            if (!*p) break;
            continue;
        }
        if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')))
            return 0;
        len++;
    }
    return groups == 6;
}

/* ---- пользуется ли резолвер апстримом (spec.h) --------------------------------------------- */

/* Назначение (номер плюс один) ведёт к апстриму u: это он сам или группа, где он член. */
static int dns_ref_hits(const struct spec *sp, unsigned ref, size_t u) {
    if (!ref || ref > sp->dns.up_n) return 0;
    if (ref == u + 1) return 1;
    const struct spec_dns_up *g = &sp->dns.up[ref - 1];
    for (size_t k = 0; g->grp && k < g->mem_n; k++)
        if (g->mem[k] == u) return 1;
    return 0;
}

int spec_dns_up_used(const struct spec *sp, size_t u) {
    if (dns_ref_hits(sp, sp->dns.general, u) || dns_ref_hits(sp, sp->dns.other, u)) return 1;
    for (size_t r = 0; r < sp->rule_n; r++)
        if (!sp->rule[r].disabled && dns_ref_hits(sp, sp->rule[r].dns, u)) return 1;
    return 0;
}

/* ---- адрес апстрима DNS (dns.upstreams, docs/spec-v2.md) ---------------------------------------
 *
 * Схема выбирает транспорт, и только она: `https://` — DoH (RFC 8484), `tls://` — DoT (RFC 7858),
 * `udp://` и `tcp://` — обычный DNS, `quic://` — DoQ (RFC 9250, порт 853 по UDP, ALPN `doq`), `h3://` — DoH по HTTP/3 (RFC 9114, порт 443 по UDP, ALPN `h3`). Так же
 * пишут DoQ AdGuard (dnsproxy, AdGuard Home) и sing-box (`quic://dns.adguard-dns.com`); Xray для
 * него пишет `quic+local://`, а `doq://` — не схема ни у одного из этих клиентов, поэтому её нет и
 * здесь. Имя в quic:// и tls:// — одного рода: SNI и проверка сертификата идут по нему, а адрес
 * находят `ips` или bootstrap.
 *
 * Имя или адрес сервера — до первого `:` или `/`; адрес IPv6 пишется в скобках, как в любом URL.
 * Для udp:// и tcp:// нужен адрес, а не имя: обычный DNS на имя потребовал бы разрешить его тем же
 * обычным DNS, то есть тем самым системным резолвером, от которого bootstrap и отвязывает
 * апстрим. Путь есть только у DoH и DoH3 (умолчание /dns-query, как у dns.google и cloudflare-dns.com).
 * Порт по умолчанию — у протокола: 53, 853, 443. Разбор один и тот же у спеки (demon) и у
 * резолвера: последнему демон передаёт адрес строкой, и разойтись им нечем. */
int dnsurl_parse(const char *url, struct spec_dns_up *u, char *why, size_t why_n) {
    static const struct { const char *scheme; int proto; unsigned short port; } S[] = {
        { "udp://", DNSP_UDP, 53 }, { "tcp://", DNSP_TCP, 53 }, { "tls://", DNSP_DOT, 853 },
        { "https://", DNSP_DOH, 443 }, { "quic://", DNSP_QUIC, 853 },
        { "h3://", DNSP_DOH3, 443 },
    };
    u->proto = DNSP_NONE;
    size_t k = 0;
    for (; k < sizeof(S) / sizeof(S[0]); k++)
        if (!strncmp(url, S[k].scheme, strlen(S[k].scheme))) break;
    if (k == sizeof(S) / sizeof(S[0])) {
        snprintf(why, why_n, "нужен адрес вида https://… (DoH), tls://… (DoT), quic://… (DoQ), h3://… (DoH по HTTP/3), udp://… или tcp://…");
        return -1;
    }
    const char *p = url + strlen(S[k].scheme);
    char host[128];
    size_t hn = 0;
    if (*p == '[') {
        const char *e = strchr(p, ']');
        if (!e || e == p + 1 || (size_t)(e - p) > sizeof(host)) {
            snprintf(why, why_n, "адрес IPv6 в скобках не разобрался");
            return -1;
        }
        hn = (size_t)(e - p - 1);
        memcpy(host, p + 1, hn);
        host[hn] = '\0';
        struct in6_addr a6;
        if (inet_pton(AF_INET6, host, &a6) != 1) {
            snprintf(why, why_n, "адрес IPv6 в скобках не разобрался");
            return -1;
        }
        p = e + 1;
    } else {
        while (p[hn] && p[hn] != ':' && p[hn] != '/') hn++;
        if (!hn || hn >= sizeof(host)) {
            snprintf(why, why_n, "нет имени сервера");
            return -1;
        }
        memcpy(host, p, hn);
        p += hn;
    }
    host[hn] = '\0';
    long port = S[k].port;
    if (*p == ':') {
        char *end;
        port = strtol(p + 1, &end, 10);
        if (p[1] < '0' || p[1] > '9' || port < 1 || port > 65535 || (*end && *end != '/')) {
            snprintf(why, why_n, "порт — число от 1 до 65535");
            return -1;
        }
        p = end;
    }
    const char *path = "/dns-query";
    if (*p == '/') {
        if (S[k].proto != DNSP_DOH && S[k].proto != DNSP_DOH3) {
            snprintf(why, why_n, "путь есть только у https:// и h3://");
            return -1;
        }
        path = p;
    } else if (*p) {
        snprintf(why, why_n, "лишнее после адреса: «%s»", p);
        return -1;
    }
    if (strlen(path) >= sizeof(u->path)) {
        snprintf(why, why_n, "путь длиннее %zu байт", sizeof(u->path) - 1);
        return -1;
    }
    for (const char *c = path; *c; c++)
        if ((unsigned char)*c <= ' ' || *c == 127 || *c == '#') {
            snprintf(why, why_n, "недопустимый символ в пути DNS");
            return -1;
        }
    for (const char *c = host; *c; c++)
        if ((unsigned char)*c <= ' ' || *c == 127 || strchr("|,\"@?#[]\\", *c)) {
            snprintf(why, why_n, "недопустимый символ в имени сервера");
            return -1;
        }
    struct in6_addr a;
    int lit = inet_pton(AF_INET, host, &a) == 1 || inet_pton(AF_INET6, host, &a) == 1;
    if ((S[k].proto == DNSP_UDP || S[k].proto == DNSP_TCP) && !lit) {
        snprintf(why, why_n, "для %s нужен адрес, а не имя: обычный DNS не может сам разрешить имя своего "
                 "сервера", S[k].scheme);
        return -1;
    }
    u->proto = (unsigned char)S[k].proto;
    u->port = (unsigned short)port;
    snprintf(u->host, sizeof(u->host), "%s", host);
    snprintf(u->path, sizeof(u->path), "%s", S[k].proto == DNSP_DOH || S[k].proto == DNSP_DOH3 ? path : "");
    return 0;
}
