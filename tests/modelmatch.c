/* Стенд модели спеки v2 (src/model/v2.c, src/kinds/group.c; docs/architecture.md, «4в»).
 *
 * Что проверяется: спека v2 из текста превращается в те правила, списки, клиенты, выходы и группы,
 * какие обещает разбор; имена наборов (клиенты, сужения, части группы, двойники IPv6); решения
 * выбора группы (замер с допуском, гистерезис); имена и пути из спеки, которые не должны стать
 * текстом набора правил; реестр меток и таблиц.
 * Что НЕ проверяется здесь: текст набора правил — это снимок генератора (tests/snapshot.sh).
 *
 * Модель линкуется отдельными объектами (MODEL_KINDS + awg.c, как у specmatch), без #include
 * чужого .c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "spec.h"
#include "device_check.h"
#include "unit.h"
#include "memcap.h"

static char g_tmp[256];
static struct spec g_spec;
static char g_msg[sizeof(((struct err *)0)->msg)];
static char g_code[sizeof(((struct err *)0)->code)];

/* Спека из текста: «TMP» заменяется каталогом стенда. 0 — разобрана (и метки розданы), -1 —
 * отказ, текст в g_msg. */
static int load(const char *tmpl) {
    char buf[16384], *o = buf;
    for (const char *s = tmpl; *s && o < buf + sizeof(buf) - 256; ) {
        if (!strncmp(s, "TMP", 3)) { o += sprintf(o, "%s", g_tmp); s += 3; }
        else *o++ = *s++;
    }
    *o = '\0';
    char p[512];
    snprintf(p, sizeof(p), "%s/spec.json", g_tmp);
    FILE *f = fopen(p, "w");
    if (!f) { perror(p); exit(2); }
    fputs(buf, f);
    fclose(f);
    struct err e = {0};
    g_msg[0] = g_code[0] = '\0';
    if (load_spec(p, &g_spec, &e) < 0 || registry_assign(&g_spec, &e) < 0) {
        snprintf(g_msg, sizeof(g_msg), "%s", e.msg);
        snprintf(g_code, sizeof(g_code), "%s", e.code);
        return -1;
    }
    return 0;
}

/* Второй разбор начинается посреди первого (сверка выходов). Контексты не должны освобождать
 * друг друга. */
static int nested;
int __real_spec_check_outputs(const struct spec *, const char *, int *, struct err *);
int __wrap_spec_check_outputs(const struct spec *sp, const char *word, int *bad, struct err *e) {
    if (nested) {
        int v = nested;
        nested = 0;
        struct spec inner = {0};
        char path[512];
        snprintf(path, sizeof(path), "%s/spec.json", g_tmp);
        if (v == 2) {
            FILE *f = fopen(path, "w");
            if (!f) exit(2);
            fputs("version: 2\n", f);
            fclose(f);
        }
        int rc = load_spec(path, &inner, e);
        spec_release(&inner);
        if (rc) return -1;
    }
    return __real_spec_check_outputs(sp, word, bad, e);
}

static int nested_parse(void *arg) {
    (void)arg;
    nested = 1;
    int rc = load("version: 2\noutputs: { d: { kind: direct } }\nrules: [ { name: a, to: all, out: d } ]\n");
    return rc || nested ? -1 : 0;
}

static int has(const char *needle) { return strstr(g_msg, needle) != NULL; }

static char g_reserved[80];

static void record_reserved(const char *out, const char *dev) {
    snprintf(g_reserved, sizeof(g_reserved), "%s/%s", out, dev);
}

static int reserved_devices(void) {
    int n = 0;
    g_reserved[0] = '\0';
    for (size_t i = 0; i < g_spec.out_n; i++)
        n += out_report_reserved_devices(&g_spec, &g_spec.out[i], record_reserved);
    return n;
}

static void t_reserved_device(void) {
    check("v2: all у AWG становится именем устройства, но спека принимается", 0,
          load("version: 2\noutputs:\n  all: { kind: awg }\n"));
    check("  одно предупреждение", 1, reserved_devices());
    check_str("  назван выход и его устройство", "all/all", g_reserved);
    check("v2: явный default принимается, в том числе у члена группы", 0,
          load("version: 2\noutputs:\n  vpn: { kind: interface, device: default }\n"
               "  pool: { kind: group, pick: order, members: [vpn] }\n"));
    check("  группа не дублирует предупреждение члена", 1, reserved_devices());
    check_str("  отдельно названы выход и устройство", "vpn/default", g_reserved);
    check("v2: важен device, а не имя выхода; сравнение точное", 0,
          load("version: 2\noutputs:\n  all: { kind: awg, device: All }\n"
               "  default: { kind: interface, device: default0 }\n"));
    check("  предупреждений нет", 0, reserved_devices());
    check("v2: имена выходов без устройства не ограничены", 0,
          load("version: 2\noutputs:\n  all: { kind: direct }\n  default: { kind: block }\n"));
    check("  предупреждений нет", 0, reserved_devices());
    check("v2: имя группы не становится устройством", 0,
          load("version: 2\noutputs:\n  default: { kind: group, pick: order, members: [vpn] }\n"
               "  vpn: { kind: interface, device: wg0 }\n"));
    check("  предупреждений нет", 0, reserved_devices());
}

/* ---- имена наборов -------------------------------------------------------------------------- */

static void t_rules(void) {
    check("спека с клиентом правила разобрана", 0, load(
        "version: 2\n"
        "lan: { addr: [192.168.1.0/24] }\n"
        "clients: { tv: { addr: [192.168.1.50] } }\n"
        "lists:\n"
        "  yt: { domains_file: [TMP/yt.lst] }\n"
        "  tv: { prefixes_file: [TMP/a.lst, TMP/b.lst] }\n"
        "outputs: { direct: { kind: direct }, vpn: { kind: interface, device: wg0 } }\n"
        "rules:\n"
        "  - { name: yt, to: [yt], out: vpn }\n"
        "  - { name: tv, for: [tv], to: [tv], out: direct, resolve: realip }\n"));
    if (g_msg[0]) printf("     %s\n", g_msg);
    check_str("клиент правила tv — его адрес", "192.168.1.50", rule_who(&g_spec, &g_spec.rule[1])->from[0]);

    /* Имена наборов считаются по правилам: клиенты по умолчанию — без суффикса, свой клиент —
     * номер различного списка клиентов в порядке правил (у tv — второй, c1). */
    char n0[64], n1[64];
    group_set_name(&g_spec, n0, sizeof(n0), "vpn", "dom", g_spec.lan.from, g_spec.lan.from_n, 0, NULL, 0);
    check_str("имя набора правила без своих клиентов", "vpn_dom", n0);
    const struct spec_client *tv = rule_who(&g_spec, &g_spec.rule[1]);
    group_set_name(&g_spec, n1, sizeof(n1), "direct", "ip", tv->from, tv->from_n, 0, NULL, 0);
    check_str("имя набора правила со своим клиентом", "direct_ip_c1", n1);

    /* I-518: выходы с общим началом длиннее места в имени набора не сливаются, а короткие имена
     * остаются прежними (от них зависит перенос счётчиков). */
    char l0[64], l1[64];
    group_set_name(&g_spec, l0, sizeof(l0), "provider-frankfurt-node-1", "ip", tv->from, tv->from_n, 0, NULL, 0);
    group_set_name(&g_spec, l1, sizeof(l1), "provider-frankfurt-node-2", "ip", tv->from, tv->from_n, 0, NULL, 0);
    check("длинные выходы с общим началом — разные наборы", 1, strcmp(l0, l1) != 0);
    check("имя набора длинного выхода не длиннее 31", 1, strlen(l0) <= 31 && strlen(l1) <= 31);

    /* Части группы (rule_segs): у первой имя прежнее, у следующих — хвост «_s<номер>», и имя с буквой
     * семейства и «6» двойника по-прежнему в 31 знаке; номер 16 — с «x», иначе имя части 1 плюс «6»
     * двойника совпало бы с ним. */
    char s1[64], s2[64], s16[64], s15[64], sl[64];
    group_set_name(&g_spec, s1, sizeof(s1), "vpn", "dom", g_spec.lan.from, g_spec.lan.from_n, 0, NULL, 1);
    check_str("часть 2 группы: хвост _s2", "vpn_dom_s2", s1);
    group_set_name(&g_spec, s2, sizeof(s2), "direct", "ip", tv->from, tv->from_n, 0, NULL, 1);
    check_str("часть 2 со своим клиентом", "direct_ip_c1_s2", s2);
    group_set_name(&g_spec, s15, sizeof(s15), "vpn", "dom", g_spec.lan.from, g_spec.lan.from_n, 0, NULL, 0);
    check_str("часть 1 (seg 0) — имя прежнее", "vpn_dom", s15);
    group_set_name(&g_spec, s16, sizeof(s16), "vpn", "dom", g_spec.lan.from, g_spec.lan.from_n, 0, NULL, 15);
    check_str("часть 16: с «x», не двойник IPv6 части 1", "vpn_dom_s16x", s16);
    int lmax = 1;
    for (int sg = 0; sg < 1200; sg += 7) {
        group_set_name(&g_spec, sl, sizeof(sl), "provider-frankfurt-node-1", "dom", tv->from, tv->from_n, 1,
                       NULL, sg);
        if (strlen(sl) + 2 > 31) lmax = 0;
        group_set_name(&g_spec, sl, sizeof(sl), "provider-frankfurt-node-1-very-long", "ip",
                       g_spec.lan.from, g_spec.lan.from_n, 0, NULL, sg);
        if (strlen(sl) + 2 > 31) lmax = 0;
    }
    check("имя части длинного выхода с буквой семейства и «6» — не длиннее 31", 1, lmax);
}

/* ---- спека v2 → модель (src/model/v2.c) --------------------------------------------------- */

static void t_v2(void) {
    check("v2: разобрана", 0, load(
        "version: 2\n"
        "lan: { devices: [br-lan, tailscale0] }\n"
        "clients:\n"
        "  kids: { mac: [aa:bb:cc:dd:ee:01] }\n"
        "  tv:   { mac: [aa:bb:cc:dd:ee:02] }\n"
        "lists:\n"
        "  a: { prefixes_file: TMP/a.lst }\n"
        "  b: { prefixes_file: [TMP/b.lst], domains_file: TMP/yt.lst }\n"
        "  v: { prefixes_file: TMP/a.lst, proto: udp, ports: [\"50000-65535\", 3478] }\n"
        "outputs:\n"
        "  wg0: { kind: interface, device: wg0 }\n"
        "  wg1: { kind: interface, device: wg1, on_fail: direct }\n"
        "  res: { kind: group, pick: latency, members: [wg1, wg0], tolerance: 70, interval: 60 }\n"
        "dns: { mode: realip }\n"
        "rules:\n"
        "  - { name: two, for: [kids, tv], to: [a, b], out: res }\n"
        "  - { to: v, out: wg0, resolve: fakeip, enabled: false }\n"
        "  - { name: all, for: lan, to: all, out: wg1 }\n"));
    if (g_msg[0]) printf("     %s\n", g_msg);
    check("v2: выходы — именованные, без безымянных", 3, (long)g_spec.out_n);
    check("v2: безымянных нет", 0, (long)g_spec.anon_n);
    const struct output *g = out_by_name(&g_spec, "res");
    const struct group_cfg *gc = g ? out_group(g) : NULL;
    check("v2: res — группа", 1, gc != NULL);
    if (gc) {
        check("v2: pick latency", PICK_LATENCY, gc->pick);
        check("v2: члены — именованные выходы по номеру", 1,
              gc->members_n == 2 && gc->members[0] == 1 && gc->members[1] == 0);
        check("v2: допуск и интервал", 1, gc->lat_tolerance_ms == 70 && gc->lat_interval_s == 60);
        check_str("v2: видна как group", "group", out_kind_name(g));
        check_str("v2: активное — первый член", "wg1", g->device);
        check("v2: метка у группы", 1, g->mark != 0);
    }
    check("v2: lan — два устройства", 2, (long)g_spec.lan_dev_n);
    const struct spec_rule *r = &g_spec.rule[0];
    check("v2: два клиента одного вида сведены в один безымянный", 1,
          r->clients_n == 1 && !rule_client(&g_spec, r)->name[0] && rule_client(&g_spec, r)->from_n == 2);
    check("v2: два списка без сужения сведены в один", 1, r->lists_n == 1 && !rule_list(&g_spec, r)->name[0]);
    check("v2: … файлы обоих", 1, rule_list(&g_spec, r)->prefixes_n == 2 && rule_list(&g_spec, r)->domains_n == 1);
    check("v2: dns.mode realip — умолчание правила", 1, r->realip);
    r = &g_spec.rule[1];
    check_str("v2: имя по умолчанию — номер", "rule-2", r->name);
    check("v2: resolve fakeip перекрывает dns.mode", 0, r->realip);
    check("v2: enabled: false", 1, r->disabled);
    check("v2: сужение списка", 1, rule_list(&g_spec, r)->l4.proto == CH_PROTO_UDP &&
          rule_list(&g_spec, r)->l4.ports_n == 2 && rule_list(&g_spec, r)->l4.ports[1].lo == 3478);
    r = &g_spec.rule[2];
    check("v2: to: all — весь трафик, без списка", 1, r->lists_n == 0 && rule_list(&g_spec, r)->all);
    check("v2: for: lan — клиенты по умолчанию", 1, r->clients_n == 0 && rule_who(&g_spec, r) == &g_spec.lan);

    /* Апстримы и кэш (с 1.11) читаются и хранятся в модели. */
    check("v2: dns.upstreams — принято", 0, load(
        "version: 2\n"
        "outputs: { vpn: { kind: interface, device: wg0 } }\n"
        "dns: { cache: 512, upstreams: { doh: { url: \"https://1.1.1.1/dns-query\", out: vpn } } }\n"
        "rules: [ { to: all, out: vpn, dns: doh } ]\n"));
    check("… протокол DoH, порт 443", 1, g_spec.dns.up[0].proto == DNSP_DOH && g_spec.dns.up[0].port == 443);
    check("… апстрим в модели", 1, g_spec.dns.up_n == 1 && g_spec.dns.up[0].out == 0 &&
          !strcmp(g_spec.dns.up[0].name, "doh"));
    check("… кэш в модели", 512, g_spec.dns.cache);
    check("… апстрим правила", 1, g_spec.rule_n == 1 && g_spec.rule[0].dns == 1);
}

/* ---- шаг 3: manual, balance, вложенность, urltest ----------------------------------------- */

static void t_groups_v2(void) {
    check("группы шага 3 разобраны", 0, load(
        "version: 2\n"
        "outputs:\n"
        "  a:   { kind: interface, device: wg0 }\n"
        "  b:   { kind: interface, device: wg1 }\n"
        "  res: { kind: group, members: [a, b] }\n"
        "  top: { kind: group, pick: order, members: [res, b] }\n"
        "  man: { kind: group, pick: manual, members: [a, top], default: top }\n"
        "  bal: { kind: group, pick: balance, members: [res, b], weights: [3, 1] }\n"
        "  lat: { kind: group, pick: latency, members: [a, b], url: \"http://example.net:8080/x\", idle_timeout: 90 }\n"
        "  strict: { kind: group, pick: latency, members: [a, b], tolerance: 0 }\n"));
    if (g_msg[0]) printf("     %s\n", g_msg);
    const struct output *top = out_by_name(&g_spec, "top"), *man = out_by_name(&g_spec, "man");
    const struct output *bal = out_by_name(&g_spec, "bal"), *lat = out_by_name(&g_spec, "lat");
    check("вложенная группа — член внешней, у внешней устройство (свойство членов)", 1,
          top && out_has_device(top) && out_needs_mark(top));
    check_str("активное устройство внешней — лист первого члена (вложенной)", "wg0", top ? top->device : "");
    check("manual: default — номер члена", 1, man && out_group(man)->def == 1 && group_named(out_group(man)));
    check("balance: веса по членам", 31, bal ? out_group(bal)->weight[0] * 10 + out_group(bal)->weight[1] : 0);
    check_str("latency: url", "http://example.net:8080/x", lat ? out_group(lat)->url : "");
    check("latency: idle_timeout", 90, lat ? out_group(lat)->idle_timeout_s : -1);
    const struct output *strict = out_by_name(&g_spec, "strict");
    check("latency: допуск не задан — умолчание", GROUP_TOL_DEFAULT_MS, lat ? group_tolerance_ms(out_group(lat)) : -1);
    check("latency: tolerance: 0 — настоящий ноль, а не умолчание", 0,
          strict ? group_tolerance_ms(out_group(strict)) : -1);
    check("без idle_timeout — умолчание платформы (-1)", -1, top ? out_group(top)->idle_timeout_s : 0);
    check("состояние сторожа до прохода — «нет»", 1,
          man && out_group(man)->cur == -1 && out_group(man)->sel == -1 && out_group(man)->lat_ms[0] == -1);

    check("balance без by — случайно (connection)", BY_CONNECTION, bal ? out_group(bal)->by : -1);

    /* by: как balance раздаёт новые соединения — случайно, по сайту, по сайту и устройству. */
    check("balance: by: site и site_client — приняты", 0, load(
        "version: 2\n"
        "outputs:\n"
        "  a:  { kind: interface, device: wg0 }\n"
        "  b:  { kind: interface, device: wg1 }\n"
        "  s:  { kind: group, pick: balance, by: site, members: [a, b] }\n"
        "  sc: { kind: group, pick: balance, by: site_client, members: [a, b] }\n"
        "  c:  { kind: group, pick: balance, by: connection, members: [a, b] }\n"));
    if (g_msg[0]) printf("     %s\n", g_msg);
    check("  by: site — BY_SITE", BY_SITE, out_by_name(&g_spec, "s") ? out_group(out_by_name(&g_spec, "s"))->by : -1);
    check("  by: site_client — BY_SITE_CLIENT", BY_SITE_CLIENT,
          out_by_name(&g_spec, "sc") ? out_group(out_by_name(&g_spec, "sc"))->by : -1);
    check("  by: connection — BY_CONNECTION", BY_CONNECTION,
          out_by_name(&g_spec, "c") ? out_group(out_by_name(&g_spec, "c"))->by : -1);
    check("by не у balance — отказ", -1, load(
        "version: 2\n"
        "outputs:\n"
        "  a: { kind: interface, device: wg0 }\n"
        "  b: { kind: interface, device: wg1 }\n"
        "  o: { kind: group, pick: order, by: site, members: [a, b] }\n"));
    check("… с объяснением", 1, has("by — как раздавать соединения, он есть только у pick: balance"));
    check("by неверный — отказ", -1, load(
        "version: 2\n"
        "outputs:\n"
        "  a: { kind: interface, device: wg0 }\n"
        "  b: { kind: interface, device: wg1 }\n"
        "  x: { kind: group, pick: balance, by: random, members: [a, b] }\n"));
    check("… со списком значений", 1, has("«random» — нужен connection, site или site_client"));
    check("by у выхода не-группы — отказ", -1, load(
        "version: 2\n"
        "outputs:\n"
        "  a: { kind: interface, device: wg0, by: site }\n"));
    check("… ключ группы", 1, has("by есть только у kind: group"));

    check("balance членом order — отказ", -1, load(
        "version: 2\n"
        "outputs:\n"
        "  a: { kind: interface, device: wg0 }\n"
        "  b: { kind: interface, device: wg1 }\n"
        "  x: { kind: group, pick: balance, members: [a, b] }\n"
        "  y: { kind: group, pick: order, members: [x, a] }\n"));
    check("… с объяснением", 1, has("членом группы pick: order она быть не может"));

    /* Слоты карты balance: по весам живых методом наибольшего остатка. */
    static struct spec gs;
    struct group_cfg g;
    group_cfg_init(&g);
    group_members_alloc(&gs, &g, 7);
    g.members_n = 3;
    g.weight[0] = 2;
    unsigned char own[GROUP_BAL_SLOTS];
    int cnt[4];
    const unsigned char alive3[3] = { 1, 1, 1 }, alive_no1[3] = { 0, 1, 1 };
    group_balance_slots(&g, alive3, own);
    memset(cnt, 0, sizeof(cnt));
    for (int s = 0; s < GROUP_BAL_SLOTS; s++) cnt[own[s] == 0xff ? 3 : own[s]]++;
    check("слоты: веса 2:1:1 — 60/30/30", 603030, cnt[0] * 10000L + cnt[1] * 100L + cnt[2]);
    group_balance_slots(&g, alive_no1, own);
    memset(cnt, 0, sizeof(cnt));
    for (int s = 0; s < GROUP_BAL_SLOTS; s++) cnt[own[s] == 0xff ? 3 : own[s]]++;
    check("слоты: первый упал — 0/60/60", 6060, cnt[0] * 10000L + cnt[1] * 100L + cnt[2]);
    g.members_n = 7;
    memset(g.weight, 0, 7);
    group_balance_slots(&g, NULL, own);                 /* NULL — все живы */
    memset(cnt, 0, sizeof(cnt));
    int mx = 0, mn = GROUP_BAL_SLOTS, per[7] = {0};
    for (int s = 0; s < GROUP_BAL_SLOTS; s++) per[own[s]]++;
    for (int k = 0; k < 7; k++) { if (per[k] > mx) mx = per[k]; if (per[k] < mn) mn = per[k]; }
    check("слоты: семь равных — 17 или 18 у каждого", 1718, mn * 100L + mx);
    /* Слоты живых при уходе члена не двигаются (by: site — слот это сайты): уходит b из трёх
     * равных — у a и c остаются ВСЕ их прежние слоты, и добирают они только слоты b; вернулся b —
     * карта снова та же, что при всех живых. */
    {
        unsigned char all[GROUP_BAL_SLOTS], nob[GROUP_BAL_SLOTS], back[GROUP_BAL_SLOTS];
        const unsigned char alive_b0[3] = { 1, 0, 1 }, alive3b[3] = { 1, 1, 1 };
        g.members_n = 3;
        memset(g.weight, 0, 7);
        group_balance_slots(&g, NULL, all);
        group_balance_slots(&g, alive_b0, nob);
        group_balance_slots(&g, alive3b, back);
        int moved = 0, got_b = 0, ca = 0, cc = 0;
        for (int s = 0; s < GROUP_BAL_SLOTS; s++) {
            if (all[s] != 1 && nob[s] != all[s]) moved++;
            if (all[s] == 1 && (nob[s] == 0 || nob[s] == 2)) got_b++;
            ca += nob[s] == 0;
            cc += nob[s] == 2;
        }
        check("слоты: b ушёл — слоты a и c на месте", 0, moved);
        check("  слоты b розданы живым поровну — 60/60", 6060, ca * 100L + cc);
        check("  все 40 слотов b — живым", 40, got_b);
        check("  b вернулся — карта как при всех живых", 0, memcmp(all, back, sizeof(all)));
        /* Веса 1:2:3, уходит a — c и b сохраняют свои слоты, доли живых — 40/80. */
        g.weight[0] = 1; g.weight[1] = 2; g.weight[2] = 3;
        const unsigned char alive_a0[3] = { 0, 1, 1 };
        group_balance_slots(&g, NULL, all);
        group_balance_slots(&g, alive_a0, nob);
        int cb = 0, kept = 0;
        moved = 0;
        for (int s = 0; s < GROUP_BAL_SLOTS; s++) {
            cb += nob[s] == 1;
            kept += all[s] != 0 && nob[s] == all[s];
            if (all[s] != 0 && nob[s] != all[s]) moved++;
        }
        check("слоты: веса 1:2:3, a ушёл — b 48 из 120, слоты b и c на месте", 4800, cb * 100L + moved);
        check("  у живых по-прежнему все 100 их слотов", 100, kept);
        memset(g.weight, 0, 7);
    }
    g.members_n = 7;
    const unsigned char none7[7] = { 0 };
    group_balance_slots(&g, none7, own);
    check("слоты: живых нет — карта пуста", 0xff, own[0] == 0xff && own[GROUP_BAL_SLOTS - 1] == 0xff ? 0xff : 0);
    /* Много членов: карта делится между шестьюдесятью — у каждого хотя бы слот; больше слотов, чем
     * их есть, balance не принимает (group_seal, предел — свойство карты). */
    group_cfg_init(&g);
    group_members_alloc(&gs, &g, 60);
    g.members_n = 60;
    group_balance_slots(&g, NULL, own);
    int empty = 0, over60 = 0;
    int per60[60] = {0};
    for (int s = 0; s < GROUP_BAL_SLOTS; s++) { if (own[s] >= 60) over60++; else per60[own[s]]++; }
    for (int k = 0; k < 60; k++) empty += per60[k] == 0;
    check("слоты: 60 членов — у каждого не меньше слота", 0, empty + over60);
    spec_release(&gs);
}

/* ---- решения выбора группы --------------------------------------------------------------- */

static void t_pick(void) {
    int best = 0;
    int ms1[] = { 200, 20 };
    check("замер: заметно быстрее — запас", 1, group_latency_pick(ms1, 2, 50, &best));
    check("… лучший 20", 20, best);
    int ms2[] = { 40, 20 };
    check("замер: внутри допуска — порядок", 0, group_latency_pick(ms2, 2, 50, &best));
    check("замер: свой допуск делает разницу значимой", 1, group_latency_pick(ms2, 2, 10, &best));
    int ms3[] = { -1, -1 };
    check("замер: никто не измерен", -1, group_latency_pick(ms3, 2, 50, &best));
    check("… лучшего нет", -1, best);
    int ms4[] = { -1, 30, 25 };
    check("замер: неизмеренный пропускается", 1, group_latency_pick(ms4, 3, 50, &best));
    check("с живого текущего — только за выигрыш больше допуска", 1, group_latency_keep(ms2, 1, 0, 50));
    check("… а за больший — уходим", 0, group_latency_keep(ms1, 0, 1, 50));

    /* По обоим семействам (group_latency_score): худший из двух, не ответивший по IPv6 выбывает;
     * по IPv6 не ответил никто — выбор по IPv4. */
    int a4[] = { 20, 60 }, a6[] = { 300, 70 }, sc[2];
    group_latency_score(a4, a6, 2, sc);
    check("IPv4+IPv6: у члена худший из двух", 1, sc[0] == 300 && sc[1] == 70);
    check("… и выбор — ровный по обоим, хоть он медленнее по IPv4", 1,
          group_latency_pick(sc, 2, 50, &best));
    int b4[] = { 20, 60 }, b6[] = { -1, 70 };
    group_latency_score(b4, b6, 2, sc);
    check("IPv6 у члена не ответил — член выбыл", 1, sc[0] == -1 && sc[1] == 70);
    int c4[] = { 20, 60 }, c6[] = { -1, -1 };
    group_latency_score(c4, c6, 2, sc);
    check("по IPv6 не ответил никто — по IPv4", 1, sc[0] == 20 && sc[1] == 60);
    int d4[] = { -1, 60 }, d6[] = { 30, 70 };
    group_latency_score(d4, d6, 2, sc);
    check("IPv4 у члена не ответил — член выбыл и по обоим", 1, sc[0] == -1 && sc[1] == 70);

    /* ПОЧЕМУ ГРУППА НА ЭТОМ ЧЛЕНЕ (status, group.why): «первый живой», о котором говорят
     * «самый быстрый не работает», — это либо допуск (in_tolerance), либо замера нет (no_measure). */
    int fa = -2;
    unsigned char al2[] = { 1, 1 }, al3[] = { 1, 0, 1 };
    int w1[] = { 200, 20 };
    check("why: выбран самый быстрый", GW_FASTEST, group_latency_why(w1, al2, 2, 1, 50, &fa));
    check("… он и назван", 1, fa);
    check("why: выбран не самый быстрый, но внутри допуска", GW_TOLERANCE,
          group_latency_why(ms2, al2, 2, 0, 50, &fa));
    check("… самый быстрый назван, хоть выбран не он", 1, fa);
    check("why: хуже самого быстрого больше допуска — ждёт прохода", GW_PENDING,
          group_latency_why(w1, al2, 2, 0, 50, &fa));
    check("why: допуск 0 — любая разница значима", GW_PENDING, group_latency_why(ms2, al2, 2, 0, 0, &fa));
    check("why: у равных по замеру — самый быстрый", GW_FASTEST,
          group_latency_why(ms2, al2, 2, 1, 0, &fa));
    check("why: замера нет ни у кого — по порядку", GW_NOMEASURE, group_latency_why(ms3, al2, 2, 0, 50, &fa));
    check("… самого быстрого нет", -1, fa);
    int w4[] = { 30, -1 };
    check("why: выбранный жив, но не измерен, другие измерены", GW_UNMEASURED,
          group_latency_why(w4, al2, 2, 1, 50, &fa));
    int w5[] = { 200, 5, 20 };
    check("why: упавший самый быстрый в счёт не идёт", GW_FASTEST, group_latency_why(w5, al3, 3, 2, 50, &fa));
    check("… самый быстрый — из живых", 2, fa);
    check("why: группа никого не выбрала", GW_NONE, group_latency_why(w1, al2, 2, -1, 50, &fa));
    check_str("имя: fastest", "fastest", group_why_name(GW_FASTEST));
    check_str("имя: in_tolerance", "in_tolerance", group_why_name(GW_TOLERANCE));
    check_str("имя: no_measure", "no_measure", group_why_name(GW_NOMEASURE));
    check_str("имя: pending", "pending", group_why_name(GW_PENDING));
    check_str("имя: unmeasured", "unmeasured", group_why_name(GW_UNMEASURED));
    check("имени у GW_NONE нет", 1, group_why_name(GW_NONE) == NULL);

    int ns = -1;
    check("гистерезис: держим живое текущее", 1, group_hysteresis(1, 0, 1, 0, 3, &ns));
    check("… серия растёт", 1, ns);
    check("… третий тик — возврат наверх", 0, group_hysteresis(1, 0, 1, 2, 3, &ns));
    check("… серия сброшена", 0, ns);
    check("гистерезис: мёртвое текущее — сразу вниз", 0, group_hysteresis(1, 0, 0, 1, 3, &ns));
    check("гистерезис: без порога — сразу", 0, group_hysteresis(1, 0, 1, 0, 0, &ns));
    check("гистерезис: несём лучшее — его и берём", 0, group_hysteresis(0, 0, 1, 5, 3, &ns));
}

/* Имя парного набора IPv6 — «<имя>6»: у набора с номером 1 это «..._c16» / «..._p16», то есть
 * имя IPv4-набора 16-го списка клиентов / 16-го сужения. Номера с шестёркой на конце (от 10)
 * получают хвост «x»; остальные имена — как были (от них зависит перенос счётчиков). */
static void t_set_name_twin(void) {
    char spec[8192], *o = spec;
    o += sprintf(o, "{\"version\":2,\"lan\":{\"addr\":[\"192.168.1.0/24\"]},\"clients\":{");
    for (int i = 1; i <= 16; i++) o += sprintf(o, "%s\"k%d\":{\"addr\":[\"10.0.0.%d\"]}", i > 1 ? "," : "", i, i);
    o += sprintf(o, "},\"lists\":{\"a\":{\"prefixes_file\":[\"TMP/a.lst\"]}},"
                    "\"outputs\":{\"vpn\":{\"kind\":\"interface\",\"device\":\"wg0\"}},\"rules\":[");
    o += sprintf(o, "{\"name\":\"k0\",\"to\":[\"a\"],\"out\":\"vpn\"}");
    for (int i = 1; i <= 16; i++)
        o += sprintf(o, ",{\"name\":\"k%d\",\"for\":[\"k%d\"],\"to\":[\"a\"],\"out\":\"vpn\"}", i, i);
    sprintf(o, "]}");
    check("17 списков клиентов разобраны", 0, load(spec));
    if (g_msg[0]) printf("     %s\n", g_msg);
    char a[64], b[64], b6[70];
    const struct spec_client *c1 = rule_who(&g_spec, &g_spec.rule[1]);
    const struct spec_client *c16 = rule_who(&g_spec, &g_spec.rule[16]);
    group_set_name(&g_spec, a, sizeof(a), "vpn", "ip", c1->from, c1->from_n, 0, NULL, 0);
    group_set_name(&g_spec, b, sizeof(b), "vpn", "ip", c16->from, c16->from_n, 0, NULL, 0);
    check_str("клиенты 1: имя прежнее", "vpn_ip_c1", a);
    snprintf(b6, sizeof(b6), "%s6", a);
    check("клиенты 16: имя не совпадает с двойником IPv6 набора 1", 1, strcmp(b, b6) != 0);
    check_str("клиенты 16: имя", "vpn_ip_c16x", b);
    const struct spec_client *c15 = rule_who(&g_spec, &g_spec.rule[15]);
    group_set_name(&g_spec, a, sizeof(a), "vpn", "ip", c15->from, c15->from_n, 0, NULL, 0);
    check_str("клиенты 15: имя прежнее", "vpn_ip_c15", a);

    o = spec;
    o += sprintf(o, "{\"version\":2,\"lan\":{\"addr\":[\"192.168.1.0/24\"]},\"lists\":{");
    for (int i = 1; i <= 16; i++)
        o += sprintf(o, "%s\"p%d\":{\"prefixes_file\":[\"TMP/a.lst\"],\"proto\":\"udp\",\"ports\":[\"%d\"]}",
                     i > 1 ? "," : "", i, 1000 + i);
    o += sprintf(o, "},\"outputs\":{\"vpn\":{\"kind\":\"interface\",\"device\":\"wg0\"}},\"rules\":[");
    for (int i = 1; i <= 16; i++)
        o += sprintf(o, "%s{\"name\":\"p%d\",\"to\":[\"p%d\"],\"out\":\"vpn\"}", i > 1 ? "," : "", i, i);
    sprintf(o, "]}");
    check("16 сужений разобраны", 0, load(spec));
    if (g_msg[0]) printf("     %s\n", g_msg);
    const struct l4match *l1 = &rule_list(&g_spec, &g_spec.rule[0])->l4;
    const struct l4match *l16 = &rule_list(&g_spec, &g_spec.rule[15])->l4;
    group_set_name(&g_spec, a, sizeof(a), "vpn", "ip", g_spec.lan.from, g_spec.lan.from_n, 0, l1, 0);
    group_set_name(&g_spec, b, sizeof(b), "vpn", "ip", g_spec.lan.from, g_spec.lan.from_n, 0, l16, 0);
    check_str("сужение 1: имя прежнее", "vpn_ip_c0_p1", a);
    snprintf(b6, sizeof(b6), "%s6", a);
    check("сужение 16: имя не совпадает с двойником IPv6 сужения 1", 1, strcmp(b, b6) != 0);
    check_str("сужение 16: имя", "vpn_ip_c0_p16x", b);

    /* Соседа нет — имя прежнее: список клиентов 1 ведёт в другой выход, и «vpn_ip_c16» ни с чьим
     * двойником IPv6 не совпадает. Переименование выпущенных наборов обнулило бы им счётчики. */
    o = spec;
    o += sprintf(o, "{\"version\":2,\"lan\":{\"addr\":[\"192.168.1.0/24\"]},\"clients\":{");
    for (int i = 1; i <= 16; i++) o += sprintf(o, "%s\"k%d\":{\"addr\":[\"10.0.0.%d\"]}", i > 1 ? "," : "", i, i);
    o += sprintf(o, "},\"lists\":{\"a\":{\"prefixes_file\":[\"TMP/a.lst\"]}},"
                    "\"outputs\":{\"vpn\":{\"kind\":\"interface\",\"device\":\"wg0\"},"
                    "\"other\":{\"kind\":\"interface\",\"device\":\"wg1\"}},\"rules\":[");
    o += sprintf(o, "{\"name\":\"k0\",\"to\":[\"a\"],\"out\":\"vpn\"}");
    for (int i = 1; i <= 16; i++)
        o += sprintf(o, ",{\"name\":\"k%d\",\"for\":[\"k%d\"],\"to\":[\"a\"],\"out\":\"%s\"}",
                     i, i, i == 1 ? "other" : "vpn");
    sprintf(o, "]}");
    check("17 списков клиентов, первый — в другой выход, разобраны", 0, load(spec));
    if (g_msg[0]) printf("     %s\n", g_msg);
    c16 = rule_who(&g_spec, &g_spec.rule[16]);
    group_set_name(&g_spec, b, sizeof(b), "vpn", "ip", c16->from, c16->from_n, 0, NULL, 0);
    check_str("клиенты 16 без соседа в том же выходе: имя прежнее", "vpn_ip_c16", b);
}

/* Строка списка: годный адрес, имя или испорченный адрес (parse.c, «что такое строка списка»).
 * Компилятор берёт только годные (spec_line_family), резолвер не берёт ничего адресного по форме
 * (spec_line_is_addr) — испорченную строку не берёт никто, и в текст nft она не попадает. */
static void t_overlap(void) {
    /* A, B, A: последнее правило нельзя поднимать над B у общего клиента. */
    char from[2][1][64] = { { "uid:10000-10010" }, { "uid:10010" } };
    struct output out[] = { { .name = "A" }, { .name = "B" } };
    struct spec_client clients[] = { { .from = from[0], .from_n = 1 }, { .from = from[1], .from_n = 1 } };
    unsigned idx[] = {0, 1};
    struct spec_rule rules[] = { { .clients = &idx[0], .clients_n = 1 },
                                 { .clients = &idx[1], .clients_n = 1, .out = 1 },
                                 { .clients = &idx[0], .clients_n = 1 } };
    struct spec s = { .rule = rules, .rule_n = 3, .client = clients, .out = out };
    int *seg = rule_segs(&s);
    check("UID на границе диапазона — правила A разделены", 1, seg ? seg[2] : -1);
    free(seg);
    strcpy(from[1][0], "uid:10011-10020");
    seg = rule_segs(&s);
    check("соседние диапазоны UID — одна группа A", 0, seg ? seg[2] : -1);
    free(seg);
}

static void t_dns_url(void) {
    static const char *const bad[] = {
        "tls://[dns.example]", "udp://[192.0.2.1]", "tcp://192.0.2.1:+53",
        "https://example.org: 443/dns-query", "tls://dns.example?test",
        "https://dns.example/dns query", "https://dns.example/a\r\nb",
        "https://dns.example/dns-query#tail", "h3://user@dns.example/x"
    };
    struct spec_dns_up u = {0};
    char why[160];
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++)
        check("испорченный адрес DNS — отказ", -1, dnsurl_parse(bad[i], &u, why, sizeof(why)));
    check("IPv6 в скобках и запрос в пути DoH", 0,
          dnsurl_parse("https://[2001:db8::1]:8443/dns-query?x=3", &u, why, sizeof(why)));
    check_str("запрос сохранён", "/dns-query?x=3", u.path);
}

static void t_line_class(void) {
    static const struct { const char *s; int fam, shaped; } T[] = {
        { "1.1.1.1", 4, 1 }, { "8.8.8.0/24", 4, 1 }, { "0.0.0.0/0", 4, 1 }, { "10.0.0.5/32", 4, 1 },
        { "10.0.0.1-10.0.0.9", 4, 1 }, { "10.0.0.1-10.0.0.1", 4, 1 },
        { "2001:db8::/32", 6, 1 }, { "::1", 6, 1 }, { "2001:db8::1-2001:db8::9", 6, 1 },
        { "::ffff:1.2.3.4", 6, 1 },
        /* испорченные: форма адреса, а адреса нет */
        { "1.2.3.4/", 0, 1 }, { "1...2", 0, 1 }, { "300.1.1.1", 0, 1 }, { "10.0.0.0/33", 0, 1 },
        { "104.16.0.", 0, 1 }, { "1.2.3.4/024", 0, 1 }, { "010.1.1.1", 0, 1 }, { "1.2.3.1234", 0, 1 },
        { ".1.2.3", 0, 1 }, { "1.2.3.4//", 0, 0 }, { "10.0.0.9-10.0.0.1", 0, 1 },
        { "10.0.0.0/24-10.0.1.0/24", 0, 1 }, { "1.2.3.4-", 0, 0 }, { "1.2.3.4-5.6.7.300", 0, 1 },
        { "2001:db8::/129", 0, 1 }, { "2001:db8::9-2001:db8::1", 0, 1 }, { "2001:db8:::1", 0, 1 },
        { "aa:bb:cc:dd:ee:ff", 0, 1 },
        /* имена */
        { "youtube.com", 0, 0 }, { "1.2.3", 0, 0 }, { "a.b.c.d", 0, 0 }, { "full:example.org", 0, 0 },
        { "xn--80ak6aa92e.com", 0, 0 }, { "1-2.example", 0, 0 },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        char w[160];
        snprintf(w, sizeof(w), "строка «%s»: семейство", T[i].s);
        check(w, T[i].fam, spec_line_family(T[i].s));
        snprintf(w, sizeof(w), "строка «%s»: адресная по форме", T[i].s);
        check(w, T[i].shaped, spec_line_is_addr(T[i].s));
    }
}

/* Имена и пути из спеки не становятся текстом набора правил, ключом командной строки и лишним
 * полем таблицы резолвера. */
static void t_names(void) {
    check("имя: обычное", 1, name_ok("vpn-1.nl_a"));
    check("имя: с дефиса — нет (ключ командной строки программы плагина)", 0, name_ok("-rf"));
    check("имя: «.» — нет", 0, name_ok("."));
    check("имя: «..» — нет", 0, name_ok(".."));
    check("имя: с точки, но не каталог — да", 1, name_ok(".a"));
    check("имя: дефис в середине — да", 1, name_ok("a-b"));
    check("подпись: «|» разрешён (имя правила — текст человека)", 1, label_ok("YouTube | Видео"));
    check("путь: обычный", 1, spec_path_ok("/etc/steer/lists/a.lst"));
    check("путь: с «|» — нет", 0, spec_path_ok("/tmp/a.lst|/etc/shadow|dns:9"));
    check("путь: с переводом строки — нет", 0, spec_path_ok("/tmp/a.lst\n1|x"));
    check("путь: относительный с «dns:» — нет", 0, spec_path_ok("dns:9"));

    /* lan.addr и адреса клиентов уходят в текст набора как есть — разбор берёт только адреса. */
    #define V2(lan, cl) "version: 2\nlan: { addr: [" lan "] }\nclients: { c: { addr: [" cl "] } }\n" \
                        "lists: { a: { prefixes_file: [TMP/a.lst] } }\n" \
                        "outputs: { vpn: { kind: interface, device: wg0 } }\n" \
                        "rules: [ { name: a, for: [c], to: [a], out: vpn } ]\n"
    check("v2: обычная спека читается", 0, load(V2("192.168.1.0/24", "192.168.1.5")));
    check("v2: lan.addr с текстом nft — отказ", -1, load(V2("'192.168.1.0/24 } accept; ip saddr { 1.1.1.1'", "192.168.1.5")));
    check("  назван", 1, has("lan.addr") && has("не адрес"));
    check("v2: lan.addr с длиной префикса 33 — отказ", -1, load(V2("192.168.1.0/33", "192.168.1.5")));
    check("v2: адрес, диапазон и IPv6 у клиента — читается", 0,
          load(V2("192.168.1.0/24, 'fd00::/8'", "192.168.1.5, 192.168.1.9-192.168.1.20, 'fd00::5'")));
    if (g_msg[0]) printf("     %s\n", g_msg);
    check("v2: адрес клиента с текстом nft — отказ", -1, load(V2("192.168.1.0/24", "'10.0.0.1, 10.0.0.2 } drop comment x {'")));
    check("  назван", 1, has("clients.c.addr") && has("не адрес"));
    #undef V2
    check("v2: путь списка с «|» — отказ", -1,
          load("version: 2\nlan: { devices: [br-lan] }\noutputs:\n  vpn: { kind: interface, device: wg0 }\n"
               "lists:\n  d: { domains_file: 'TMP/a.lst|/etc/hostname|dns:9' }\n"
               "rules:\n  - { name: d, to: d, out: vpn }\n"));
    check("  назван", 1, has("путь"));
    check("v2: имя правила с «|» — читается", 0,
          load("version: 2\nlan: { devices: [br-lan] }\noutputs:\n  vpn: { kind: interface, device: wg0 }\n"
               "lists:\n  d: { prefixes_file: 'TMP/a.lst' }\n"
               "rules:\n  - { name: 'YouTube | Видео', to: d, out: vpn }\n"));
    if (g_msg[0]) printf("     %s\n", g_msg);
    check("v2: выход с именем с дефиса — отказ", -1,
          load("version: 2\nlan: { devices: [br-lan] }\noutputs:\n  -vpn: { kind: interface, device: wg0 }\n"));
}

static void t_registry_bad(void) {
    char p[320];
    snprintf(p, sizeof(p), "%s/registry", g_tmp);
    FILE *f = fopen(p, "w");
    if (!f) exit(2);
    fputs("a 100000 305\nb 100000 306\nc 200000 305\nd 300000 -1\n"
          "e 400000 300лишнее\nоборвано\nf 500000 308\n", f);
    fclose(f);
    check("повреждённые записи не мешают загрузке", 0,
          load("version: 2\noutputs:\n"
               "  a: {kind: interface, device: wg0}\n  b: {kind: interface, device: wg1}\n"
               "  c: {kind: interface, device: wg2}\n  d: {kind: interface, device: wg3}\n"
               "  e: {kind: interface, device: wg4}\n  f: {kind: interface, device: wg5}\n"));
    if (g_spec.out_n != 6) return;
    const struct output *o = g_spec.out;
    check("первая пара сохранена", 1, o[0].mark == 0x100000 && o[0].table == 305);
    check("двум выходам не выдана одна метка", 1, o[0].mark != o[1].mark);
    check("двум выходам не выдана одна таблица", 1, o[0].table != o[2].table);
    check("отрицательная таблица отброшена", 1, o[3].table >= 300);
    check("часть числа не становится таблицей", 1, o[4].table != 300);
    check("после обрыва читается следующая пара", 1, o[5].mark == 0x500000 && o[5].table == 308);
}

static void t_registry_readers(void) {
    char p[320], q[320], line[128];
    snprintf(p, sizeof(p), "%s/registry", g_tmp);
    snprintf(q, sizeof(q), "%s/steer.conf", g_tmp);
    check("реестр первого выхода", 0, load("version: 2\noutputs: {old: {kind: interface, device: wg1}}\n"));
    FILE *reg = fopen(p, "r"), *rt = fopen(q, "r");
    if (!reg || !rt) exit(2);
    check("смена выхода в реестре", 0, load("version: 2\noutputs: {fresh: {kind: interface, device: wg2}}\n"));
    check("открытый реестр не меняется под читателем", 1,
          fgets(line, sizeof(line), reg) && !strncmp(line, "old ", 4));
    check("открытые имена таблиц не меняются под читателем", 1,
          fgets(line, sizeof(line), rt) && strstr(line, " steer_old\n"));
    fclose(reg);
    fclose(rt);
    reg = fopen(p, "r");
    rt = fopen(q, "r");
    if (!reg || !rt) exit(2);
    check("новый читатель видит новую пару", 1,
          fgets(line, sizeof(line), reg) && !strncmp(line, "fresh ", 6) &&
          fgets(line, sizeof(line), rt) && strstr(line, " steer_fresh\n"));
    fclose(reg);
    fclose(rt);
}

int main(void) {
    snprintf(g_tmp, sizeof(g_tmp), "/tmp/modelmatch-XXXXXX");
    if (!mkdtemp(g_tmp)) { perror("mkdtemp"); return 2; }
    steer_set_state_dir(g_tmp);
    steer_set_rt_tables_dir(g_tmp);
    check("независимые контексты разбора", 1, memcap_run(nested_parse, NULL, 32, 4) >= 0);
    nested = 2;
    check("второй разбор v2 сохраняет отложенный отказ первого", 1,
          load("version: 2\nlists: {a: {domains: [a.example]}}\n") == -1 &&
          !strcmp(g_code, "spec.unsup_inline_list") && !nested);
    t_reserved_device();
    t_rules();
    t_set_name_twin();
    t_overlap();
    t_v2();
    t_groups_v2();
    t_pick();
    t_dns_url();
    t_line_class();
    t_names();
    t_registry_bad();
    t_registry_readers();
    char long_dir[512];
    memset(long_dir, 'x', sizeof(long_dir)-1);
    long_dir[sizeof(long_dir)-1] = 0;
    steer_set_state_dir(long_dir);
    struct err e = {0};
    check("путь реестра не усекается", -1, registry_assign(&g_spec, &e));
    steer_set_state_dir(g_tmp);
    char cmd[320];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_tmp);
    if (system(cmd) != 0) fprintf(stderr, "modelmatch: не убран %s\n", g_tmp);
    return unit_done("modelmatch");
}
