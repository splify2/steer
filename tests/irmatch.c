/* Стенд дерева набора правил (src/lib/ir.h): генератор строит дерево по спеке, стенд
 * проверяет его СТРУКТУРУ запросами к дереву — какие таблицы, цепочки с каким хуком и
 * приоритетом, правило с каким комментарием смотрит в какой набор, какие у набора флаги и
 * откуда его элементы, — а не сравнением текста.
 *
 * Зачем, если есть снимок (tests/snapshot.sh). Снимок отвечает «текст не изменился» и молчит о
 * том, ЧТО в нём стоит: переделанное дерево, которое печатается тем же текстом, он пропустит, а
 * верное изменение текста потребует перезаписи снимка, после которой уже не видно, что именно
 * должно было остаться. Здесь записаны сами свойства — «у доменного набора в старой раскладке
 * две половины и по правилу на каждую», «nat уходит из inet в ip», — и они переживают любую
 * перезапись снимка.
 *
 * Модули линкуются (Makefile: MODEL_SRC и COMPILE_SRC), не подключаются #include.
 * Собирается дважды: роутер и телефон (-DSTEER_DEFAULT_PLATFORM=android — платформа телефона,
 * цепочки на output; выхода tgws у телефона нет, поэтому случаи с ним — только на
 * роутере). Какие случаи гонять, решает выбранная платформа, а не ключ сборки.
 *
 * Мост Telegram (kind tgws) — вид плагина tgws: стенд кладёт себе каталог плагинов с манифестом, схемой
 * ключей и шаблоном nft из plugins/tgws дерева (без программы — хуков спека v1 не зовёт). */
#include <errno.h>
#include <sys/wait.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "spec.h"
#include "check.h"
#include "plugin.h"
#include "groups.h"
#include "generate.h"
#include "nftdump.h"
#include "unit.h"
#include "memcap.h"

/* Проба nft -c. Подставляем только процесс пробы, без запуска nft и без прав. */
static int probe_wait, waits;
pid_t __real_fork(void);
pid_t __wrap_fork(void) { return probe_wait ? 123 : __real_fork(); }
pid_t __real_waitpid(pid_t pid, int *st, int opt);
pid_t __wrap_waitpid(pid_t pid, int *st, int opt) {
    if (!probe_wait) return __real_waitpid(pid, st, opt);
    waits++;
    if (probe_wait == 2) { errno = ECHILD; return -1; }
    if (waits == 1) { errno = EINTR; return -1; }
    *st = 1 << 8;   /* nft отверг пробную таблицу */
    return pid;
}

static void t_nft_probe(void) {
    unsetenv("STEER_NFT_INGRESS");
    unsetenv("STEER_NFT_CONCAT");
    probe_wait = 1;
    check("после сигнала учитывается отказ nft", 0, nft_ingress_ok());
    check("дождались конца пробы", 2, waits);
    probe_wait = 2;
    check("потеря статуса не подтверждает поддержку набора", 0, nft_concat_ok());
    probe_wait = 0;
}

static char g_tmp[256];
static struct spec g_spec;
static struct groups g_gr;

static void put(const char *name, const char *text) {
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", g_tmp, name);
    FILE *f = fopen(p, "w");
    if (!f) { perror(p); exit(2); }
    fputs(text, f);
    fclose(f);
}

/* Файл дерева src в каталог стенда dst (относительно g_tmp); «@VERSION@» — версией стенда. */
static void copy_in(const char *src, const char *dst) {
    FILE *in = fopen(src, "r");
    if (!in) { perror(src); exit(2); }
    char p[512];
    snprintf(p, sizeof(p), "%s/%s", g_tmp, dst);
    FILE *out = fopen(p, "w");
    if (!out) { perror(p); exit(2); }
    char line[1024];
    while (fgets(line, sizeof(line), in)) {
        char *v = strstr(line, "@VERSION@");
        if (v) { fwrite(line, 1, (size_t)(v - line), out); fputs("2.1.0", out); fputs(v + 9, out); }
        else fputs(line, out);
    }
    fclose(in);
    fclose(out);
}

/* Каталог плагинов стенда: плагин tgws дерева (манифест, схема ключей, шаблон nft). */
static void plugroot(void) {
    char p[512];
    const char *dirs[] = { "plugins", "plugins/tgws", "plugins/tgws/kinds", "plugins/tgws/nft", "plugetc" };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", g_tmp, dirs[i]);
        if (mkdir(p, 0755) != 0) { perror(p); exit(2); }
    }
    copy_in("plugins/tgws/plugin.json", "plugins/tgws/plugin.json");
    copy_in("plugins/tgws/kinds/tgws.schema.json", "plugins/tgws/kinds/tgws.schema.json");
    copy_in("plugins/tgws/nft/tgws.nft", "plugins/tgws/nft/tgws.nft");
    snprintf(p, sizeof(p), "%s/plugins", g_tmp);
    setenv("STEER_PLUGINS_ROOT", p, 1);
    snprintf(p, sizeof(p), "%s/plugetc", g_tmp);
    setenv("STEER_PLUGINS_ETC", p, 1);
}

/* Спека из текста: «TMP» заменяется каталогом стенда. Разбор, метки выходов, группы и
 * проверка списков — ровно те шаги, что делает cmd_apply перед генерацией. */
static int load(const char *tmpl) {
    char buf[4096], *o = buf;
    for (const char *s = tmpl; *s && o < buf + sizeof(buf) - 256; ) {
        if (!strncmp(s, "TMP", 3)) { o += sprintf(o, "%s", g_tmp); s += 3; }
        else *o++ = *s++;
    }
    *o = '\0';
    put("spec.json", buf);
    spec_release(&g_spec);              /* load_spec ставит умолчания (br-lan) сам */
    char p[512];
    snprintf(p, sizeof(p), "%s/spec.json", g_tmp);
    struct err e = {0};
    if (load_spec(p, &g_spec, &e) < 0 || registry_assign(&g_spec, &e) < 0 ||
        build_groups(&g_spec, &g_gr, &e) < 0 || check_address_lists(&g_gr, &e) < 0) {
        printf("спека не разобрана: %s\n", e.msg);
        return -1;
    }
    return 0;
}

/* ---- поиск в дереве (только стендам) ---- */
static struct nft_set *ir_set_find(const struct nft_table *t, const char *name) {
    for (struct nft_obj *o = t ? t->objs : NULL; o; o = o->next)
        if (o->k == NFT_OBJ_SET && o->name && !strcmp(o->name, name)) return ir_obj_set(o);
    return NULL;
}

static int comment_is(const struct nft_rule *r, const char *comment) {
    return !comment || (r->comment && !strcmp(r->comment, comment));
}

/* Первое правило с таким комментарием и сколько их (comment == NULL — все правила). */
static struct nft_rule *ir_rule_find(const struct nft_chain *c, const char *comment) {
    for (struct nft_rule *r = c ? c->rules : NULL; r; r = r->next)
        if (comment_is(r, comment)) return r;
    return NULL;
}

static size_t ir_rule_count(const struct nft_chain *c, const char *comment) {
    size_t n = 0;
    for (struct nft_rule *r = c ? c->rules : NULL; r; r = r->next)
        if (comment_is(r, comment)) n++;
    return n;
}

/* Первое выражение этого вида в правиле или NULL. */
static struct nft_expr *ir_expr_find(const struct nft_rule *r, enum nft_xk k) {
    for (struct nft_expr *x = r ? r->x : NULL; x; x = x->next)
        if (x->k == k) return x;
    return NULL;
}

/* Приоритет числом (mangle + 1 = -149); именованные — по таблице nft (doc/nft.txt, «PRIORITY»). */
static int ir_prio_value(const struct nft_chain *c) {
    static const struct { const char *name; int v; } names[] = {
        { "raw", -300 }, { "mangle", -150 }, { "dstnat", -100 }, { "filter", 0 },
        { "security", 50 }, { "srcnat", 100 },
    };
    int base = 0;
    if (c->prio_name)
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
            if (!strcmp(names[i].name, c->prio_name)) base = names[i].v;
    return base + c->prio_off;
}

static struct nat_facts test_nat;
static struct nat_facts probe_nat(const char *dev, void *ctx) {
    (void)dev;
    (void)ctx;
    return test_nat;
}

static int build_mode(struct nft_rs *rs, int live) {
    struct err e = {0};
    nft_rs_init(rs);
    if (nft_build(rs, &g_spec, &g_gr, probe_nat, NULL, live, &e) < 0) {
        printf("дерево не построено: %s\n", e.msg);
        return -1;
    }
    return 0;
}

static int build(struct nft_rs *rs) { return build_mode(rs, 0); }

/* По очереди отказываем каждому выделению при сборке правил. Список
 * устройств, карта группы и защита IPv6 должны попасть в дерево целиком. */
static int fail_at;
static int no_mem(void) {
    if (!fail_at || --fail_at) return 0;
    errno = ENOMEM;
    return 1;
}
void *__real_malloc(size_t);
void *__real_calloc(size_t, size_t);
void *__real_realloc(void *, size_t);
void *__wrap_malloc(size_t n) { return no_mem() ? NULL : __real_malloc(n); }
void *__wrap_calloc(size_t n, size_t sz) { return no_mem() ? NULL : __real_calloc(n, sz); }
void *__wrap_realloc(void *p, size_t n) { return no_mem() ? NULL : __real_realloc(p, n); }

/* Вместо дампа ядра даём счётчики с комментариями правил. */
static const char *counter_name;
static int partial_dump;
int __wrap_nfd_chain_rules(uint8_t family, const char *table, const char *const *chains,
                           size_t n, nfd_rule_fn fn, void *arg) {
    (void)family; (void)table; (void)chains; (void)n;
    if (counter_name) {
        char comment[96];
        snprintf(comment, sizeof(comment), "steer:%s", counter_name);
        fn(arg, comment, 1, 7, 700);
        return partial_dump ? ENOBUFS : 0;
    }
    for (int i = 0; i < 80; i++) {
        char comment[32];
        snprintf(comment, sizeof(comment), "steer:c%d", i);
        /* На 33-м имени вырос массив счётчиков, а под новый индекс памяти нет. */
        if (i == 32) fail_at = 2;
        fn(arg, comment, 1, i, 700);
    }
    return 0;
}

static int counter_growth(void *arg) {
    (void)arg;
    unsigned long p, b;
    counters_load();
    return counter_find("c79", 0, &p, &b) || p != 79;
}

static void t_counters(void) {
    check("после отказа роста индекса не зацикливаемся", 1,
          memcap_run(counter_growth, NULL, 16, 2) >= 0);
    unsigned long p, b;
    counter_name = "incomplete";
    partial_dump = 1;
    counters_load();
    check("счётчик из оборванного дампа не попал в сумму", -1, counter_find(counter_name, 0, &p, &b));
    partial_dump = 0;
    counters_load();
    check("полный дамп читается", 0, counter_find(counter_name, 0, &p, &b));
    counter_name = NULL;
}

static int rules_oom(void *arg) {
    (void)arg;
    g_nftc = NFTC_INGRESS;
    setenv("STEER_NFT_INGRESS", "all", 1);
    for (int i = 1; ; i++) {
        struct nft_rs rs;
        struct err e = {0};
        nft_rs_init(&rs);
        fail_at = i;
        int rc = nft_build(&rs, &g_spec, &g_gr, probe_nat, NULL, 0, &e);
        nft_rs_free(&rs);
        if (fail_at) return rc;
        if (rc != -1 || !e.msg[0]) return -1;
    }
}

static const struct group *group_of(const char *out, int domains) {
    for (size_t i = 0; i < g_gr.n; i++)
        if (!strcmp(g_gr.g[i].out, out) && g_gr.g[i].domains == domains) return &g_gr.g[i];
    return NULL;
}

static const char *cm(const char *pfx, const char *name) {
    static char b[4][96];
    static int k;
    k = (k + 1) % 4;
    snprintf(b[k], sizeof(b[k]), "%s%s", pfx, name);
    return b[k];
}

static const char *setref(const struct nft_rule *r) {
    const struct nft_expr *x = ir_expr_find(r, NFT_X_SETREF);
    return x ? x->arg : "";
}

static int nobjs(const struct nft_table *t, enum nft_objk k) {
    int n = 0;
    for (struct nft_obj *o = t ? t->objs : NULL; o; o = o->next) n += o->k == k;
    return n;
}


/* Правило с этим комментарием для семейства fam (4 и 6 — nft_rule.fam; у правил, семейство
 * которых задано выражением «ip …», fam 0 считается четвёркой). */
static struct nft_rule *rule_fam(const struct nft_chain *c, const char *comment, int fam) {
    for (struct nft_rule *r = c ? c->rules : NULL; r; r = r->next) {
        if (!r->comment || strcmp(r->comment, comment) != 0) continue;
        int f = r->fam ? r->fam : 4;
        if (f == fam) return r;
    }
    return NULL;
}

static const char *ctype(const struct nft_chain *c) { return c && c->type ? c->type : "-"; }
static const char *chook(const struct nft_chain *c) { return c && c->hook ? c->hook : "-"; }
static int cprio(const struct nft_chain *c) { return c ? ir_prio_value(c) : 9999; }

/* ---- 1. адресные каналы на роутере ---------------------------------------------------- */
static void t_router_basic(void) {
    printf("\n-- адресные каналы, современная раскладка --\n");
    put("a.lst", "203.0.113.0/24\n198.51.100.5\n");
    put("b.lst", "198.51.100.5\n");
    if (load("{ \"schema\": 1, \"from_default\": [\"192.168.1.0/24\"],"
             "  \"outputs\": { \"direct\": { \"kind\": \"direct\" },"
             "               \"vpn\": { \"kind\": \"interface\", \"device\": \"wg0\" } },"
             "  \"channels\": ["
             "    { \"name\": \"keep\", \"match\": { \"prefixes_file\": \"TMP/b.lst\" }, \"out\": \"direct\" },"
             "    { \"name\": \"blocked\", \"match\": { \"prefixes_file\": \"TMP/a.lst\" }, \"out\": \"vpn\" } ] }")) {
        check("спека разобрана", 0, 1);
        return;
    }
    struct nft_rs rs;
    if (build(&rs)) { check("дерево построено", 0, 1); return; }
    struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, NULL);
    check("есть таблица inet", 1, t != NULL);
    check_str("имя таблицы — nft_table()", nft_table(), t ? t->name : "");
    check("таблица одна", 1, rs.tables != NULL && rs.tables->next == NULL);

    struct nft_set *s = ir_set_find(t, "vpn_ip");
    check("набор vpn_ip есть", 1, s != NULL);
    check("у адресного набора flags interval без timeout", NFT_SET_INTERVAL, s ? (long)s->flags : -1);
    check("и auto-merge", 1, s ? s->auto_merge : 0);
    check("элементы — ссылкой на файл списка, не загружены", NFT_EL_ADDR_FILE,
          s && s->els ? (long)s->els->k : -1);
    char want[512];
    snprintf(want, sizeof(want), "%s/a.lst", g_tmp);
    check_str("это тот самый список", want, s && s->els ? s->els->s : "");

    struct nft_chain *pm = ir_chain_find(t, "prerouting_mark");
    check_str("prerouting_mark — filter", "filter", ctype(pm));
    check_str("на хуке prerouting", "prerouting", chook(pm));
    check("приоритет mangle + 1 = -149", -149, cprio(pm));
    struct nft_rule *r = ir_rule_find(pm, "steer:vpn_ip");
    check("правило steer:vpn_ip есть", 1, r != NULL);
    check_str("и смотрит в @vpn_ip", "vpn_ip", setref(r));
    check("ставит метку пакета", 1, ir_expr_find(r, NFT_X_MARKSET) != NULL);
    check("и считает", 1, ir_expr_find(r, NFT_X_COUNTER) != NULL);
    check("правило direct метку не ставит", 0,
          ir_expr_find(ir_rule_find(pm, "steer:direct_ip"), NFT_X_MARKSET) != NULL);
    check("правило на группу одно", 1, (long)ir_rule_count(pm, "steer:vpn_ip"));

    struct nft_chain *pd = ir_chain_find(t, "postrouting_down");
    check("postrouting_down — prio srcnat + 10 = 110", 110, cprio(pd));
    r = ir_rule_find(pd, "steer-down:vpn_ip");
    check("правило steer-down:vpn_ip есть", 1, r != NULL);
    check_str("встречный путь смотрит в ip saddr", "ip saddr",
              ir_expr_find(r, NFT_X_SETREF) ? ir_expr_find(r, NFT_X_SETREF)->text : "");

    struct nft_chain *dns = ir_chain_find(t, "prerouting_dns");
    check_str("заворот DNS — nat", "nat", ctype(dns));
    check("четыре правила: udp/tcp по подсети и по устройству", 4, (long)ir_rule_count(dns, NULL));
    check("карта fakeip без доменов не строится", 0, ir_set_find(t, "fakeip") != NULL);
    nft_rs_free(&rs);
}

/* ---- 2. домены, tgws: обе раскладки -------------------------------------------- */
static int nat_chains(const struct nft_table *t) {
    int n = 0;
    for (struct nft_obj *o = t ? t->objs : NULL; o; o = o->next) {
        struct nft_chain *c = ir_obj_chain(o);
        n += c && c->type && !strcmp(c->type, "nat");
    }
    return n;
}

static const char *mixed =
    "{ \"schema\": 2, \"from_default\": [\"192.168.1.0/24\"],"
    "  \"outputs\": { \"vpn\": { \"kind\": \"interface\", \"device\": \"wg0\" },"
    "               \"tg\": { \"kind\": \"tgws\", \"domain\": \"ex.co.uk\" } },"
    "  \"channels\": ["
    "    { \"name\": \"dom\", \"match\": { \"domains_files\": [\"TMP/d.lst\"], \"prefixes_files\": [\"TMP/a.lst\"] }, \"out\": \"vpn\" },"
    "    { \"name\": \"t\", \"match\": { \"prefixes_file\": \"TMP/b.lst\" }, \"out\": \"tg\" } ] }";

static void t_mixed_modern(void) {
    printf("\n-- домены и tgws, современная раскладка --\n");
    if (load(mixed)) { check("спека разобрана", 0, 1); return; }
    const struct group *dg = group_of("vpn", 1);
    check("доменная группа есть", 1, dg != NULL);
    if (!dg) return;
    struct nft_rs rs;
    if (build(&rs)) { check("дерево построено", 0, 1); return; }
    struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, NULL);
    struct nft_set *s = ir_set_find(t, dg->name);
    check("доменный набор — interval,timeout", NFT_SET_INTERVAL | NFT_SET_TIMEOUT,
          s ? (long)s->flags : -1);
    check("адресные строки списка — элементами из файла", NFT_EL_ADDR_FILE,
          s && s->els ? (long)s->els->k : -1);
    struct nft_set *m = ir_set_find(t, "fakeip");
    check("карта fakeip есть", 1, m != NULL);
    check_str("и это карта ipv4_addr : ipv4_addr", "ipv4_addr", m && m->data ? m->data : "");
    check("её элементы — из файла состояния резолвера", NFT_EL_FAKEIP_STATE,
          m && m->els ? (long)m->els->k : -1);
    struct nft_chain *dn = ir_chain_find(t, "prerouting_dnat");
    struct nft_rule *r = ir_rule_find(dn, NULL);
    check("правило fakeip — dnat по карте", 1, ir_expr_find(r, NFT_X_DNAT) != NULL);
    check("и помечено IPv4", 4, r ? r->fam : 0);

    struct nft_chain *tg = ir_chain_find(t, "plugin_prerouting-dnat");
    check_str("перехват Telegram — слот плагина prerouting-dnat, nat", "nat", ctype(tg));
    check("после трансляции адресов: dstnat + 1 = -99", -99, cprio(tg));
    check("в слоте — переход в цепочку плагина", 1, ir_rule_has(ir_rule_find(tg, NULL), "jump plugin_tgws_prerouting-dnat"));
    r = ir_rule_find(ir_chain_find(t, "plugin_tgws_prerouting-dnat"), "steer:plugin:tgws:tg");
    check("правило моста есть", 1, r != NULL);
    check("  по метке выхода на порт моста", 1, ir_rule_has(r, "tcp dport { 443, 80, 5222 } counter redirect to :10480"));
    check("nat-цепочек в inet четыре (слот tgws, dns, dnat, подмена IPv4 ядра у interface)", 4, nat_chains(t));
    struct nft_chain *n4 = ir_chain_find(t, "postrouting_nat4");
    check("postrouting_nat4: masquerade на устройстве выхода interface", 1,
          n4 && ir_rule_find(n4, "steer-nat4:vpn") && ir_rule_has(ir_rule_find(n4, "steer-nat4:vpn"), "masquerade"));
    nft_rs_free(&rs);
}

/* Меняем только факты о сети, компилируем то же дерево. Наличие внешнего
 * правила одного семейства не заменяет подмену другого. */
static void t_auto_nat(void) {
    if (load(mixed)) { check("спека для авто-NAT разобрана", 1, 0); return; }
    struct output *o = out_by_name(&g_spec, "vpn");
    const struct {
        enum out_ipv6 mode;
        struct nat_facts facts;
        int four, six;
        const char *label;
    } cases[] = {
        { OUT_V6_KIND, {0}, 1, 0, "ULA либо IPv6-аплинк: без NAT66" },
        { OUT_V6_KIND, {.auto6=1}, 1, 1, "GUA и туннель: обе подмены" },
        { OUT_V6_KIND, {.auto6=1,.masq4=1}, 0, 1, "masq зоны: только своё NAT66" },
        { OUT_V6_KIND, {.auto6=1,.masq6=1}, 1, 0, "masq6 зоны: только своё NAT4" },
        { OUT_V6_NAT, {.masq4=1,.masq6=1}, 0, 0, "зона подменяет оба семейства: без дублей" },
        { OUT_V6_NAT, {0}, 1, 1, "явный nat даже без GUA" },
        { OUT_V6_ROUTED, {.auto6=1}, 1, 0, "явный routed старше автоматики" },
        { OUT_V6_OFF, {.auto6=1}, 1, 0, "явный off старше автоматики" },
        { OUT_V6_KIND, {.auto6=1,.self_nat=1}, 0, 0, "владелец устройства с self-nat: без подмены" },
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); i++) {
        o->ipv6 = cases[i].mode;
        spec_v6_resolve(&g_spec);
        test_nat = cases[i].facts;
        struct nft_rs rs;
        if (build(&rs)) { check("дерево NAT построено", 1, 0); break; }
        struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, nft_table());
        int n4 = ir_rule_find(ir_chain_find(t, "postrouting_nat4"), "steer-nat4:vpn") != NULL;
        int n6 = ir_rule_find(ir_chain_find(t, "postrouting_nat6"), "steer-nat6:vpn") != NULL;
        check(cases[i].label, 10 * cases[i].four + cases[i].six, 10 * n4 + n6);
        nft_rs_free(&rs);
    }
    test_nat = (struct nat_facts){0};
}

/* ---- 3. каналы на сам телефон ------------------------------------------------------------ */
static const char *phone =
    "{ \"schema\": 2, \"lan_devices\": [\"rndis0\"],"
    "  \"outputs\": { \"vpn\": { \"kind\": \"interface\", \"device\": \"wg0\" } },"
    "  \"channels\": ["
    "    { \"name\": \"s\", \"from\": [\"self\"], \"match\": { \"any\": true, \"allow_all\": true, \"proto\": \"udp\", \"ports\": [\"50000-65535\"] }, \"out\": \"vpn\" },"
    "    { \"name\": \"d\", \"from\": [\"uid:10124\"], \"match\": { \"domains_files\": [\"TMP/d.lst\"] }, \"out\": \"vpn\" } ] }";

static void t_phone(void) {
    printf("\n-- каналы на сам телефон --\n");
    if (load(phone)) { check("спека разобрана", 0, 1); return; }
    /* Поддельные IPv6 (fake-IP v6) — всегда: nat в inet один на оба семейства. */
    const int f6 = 1;
    const struct group *all = NULL, *dom = group_of("vpn", 1);
    for (size_t i = 0; i < g_gr.n; i++) if (g_gr.g[i].all) all = &g_gr.g[i];
    if (!all || !dom) { check("группы телефона есть", 0, 1); return; }
    struct nft_rs rs;
    if (build(&rs)) { check("дерево построено", 0, 1); return; }
    struct nft_table *in = ir_table_find(&rs, NFT_FAM_INET, NULL);
    struct nft_chain *om = ir_chain_find(in, "output_mark");
    check_str("output_mark на хуке output", "output", chook(om));
    check_str("в современной — route", "route", ctype(om));
    /* Выход interface несёт IPv6 (KC_IPV6, 1.9): IPv6 «весь трафик» не отвергается, а метится
     * v6-двойником правила — под тем же именем, со своей сетью мимо. */
    check("отказа IPv6 у выхода с IPv6 нет", 0,
          ir_rule_find(om, cm("steer-v6:", all->name)) != NULL);
    check("у «весь трафик» два правила: IPv4 и IPv6", 2,
          (long)ir_rule_count(om, cm("steer:", all->name)));
    struct nft_rule *r = ir_rule_find(om, cm("steer:", all->name));
    struct nft_rule *r6 = rule_fam(om, cm("steer:", all->name), 6);
    struct nft_expr *fx = ir_expr_find(r6, NFT_X_FAMILY);
    check("двойник — про IPv6", 6, fx ? fx->fam : 0);
    check("двойник метит меткой выхода", 1, r6 && ir_expr_find(r6, NFT_X_MARKSET) != NULL);
    check("своя сеть IPv6 — мимо", 1, ir_rule_has(r6, "fe80::/10"));
    check("правило разметки группы есть", 1, r != NULL);
    check("бита перемаршрутизации нет", 0, ir_rule_has(r, "mark or 0x00200000"));
    check("и у двойника", 0, ir_rule_has(r6, "mark or 0x00200000"));
    check("скачанное — в input_down", 1,
          ir_rule_find(ir_chain_find(in, "input_down"), cm("steer-down:", all->name)) != NULL);
    {
        struct nft_chain *od = ir_chain_find(in, "output_dns");
        check_str("заворот DNS приложений — nat output", "output", chook(od));
        /* И по правилу «без подмены — drop» на семейство (steer-fakeip-local-nomap, generate.c). */
        check("udp, tcp, fakeip и fakeip6 (с правилами без подмены)", 6,
              (long)ir_rule_count(od, NULL));
        check("  правил без подмены — два", 2, (long)ir_rule_count(od, "steer-fakeip-local-nomap"));
        check("таблица одна", 1, rs.tables->next == NULL);
    }
    /* Доменная группа приложения: парный набор IPv6 и v6-двойник — там же, где fake-IP v6. */
    char d6[80];
    group_set6_name(dom, d6, sizeof(d6));
    check("доменный набор IPv6 приложения — только при fake-IP v6", f6, ir_set_find(in, d6) != NULL);
    check("и его v6-двойник в output_mark", f6,
          rule_fam(om, cm("steer:", dom->name), 6) != NULL);
    nft_rs_free(&rs);
}

static void t_phone_counter6(void) {
    if (load("version: 2\nclients: {me: {self: true}}\n"
             "lists: {site: {domains_file: TMP/d.lst}}\n"
             "outputs: {vpn: {kind: interface, device: wg0}}\n"
             "rules: [{name: six, for: me, to: site, family: 6, out: vpn}]\n") || !g_gr.n) {
        check("спека self с IPv6 разобрана", 1, 0);
        return;
    }
    counter_name = g_gr.g[0].name;
    counters_load();
    struct nft_rs rs;
    if (build(&rs)) { check("дерево self построено", 1, 0); return; }
    struct nft_chain *c = ir_chain_find(ir_table_find(&rs, NFT_FAM_INET, NULL), "output_mark");
    struct nft_rule *r = rule_fam(c, cm("steer:", counter_name), 6);
    check("self только по IPv6: перенесён исходящий счётчик", 700, r ? (long)r->bytes : -1);
    counter_name = NULL;
    nft_rs_free(&rs);
}

/* ---- 3б. IPv6 правил (docs/architecture.md, «4б») --------------------------------------------
 *
 * Строки IPv6 списков — в парный набор «<имя>6» (ipv6_addr), у правила — v6-двойник с тем же
 * именем; клиенты по умолчанию из подсетей IPv4 — для IPv6 по устройству; клиент с адресом IPv6 —
 * `ip6 saddr`; direct — двойник без метки; выход без IPv6 (tgws) — двойник метит, а forward_v6
 * отвергает IPv6 с его меткой (fail-closed); список без строк IPv6 — ни набора, ни двойника. */
static void t_router_v6(void) {
    printf("\n-- IPv6 правил на роутере --\n");
    put("v6a.lst", "203.0.113.0/24\n2001:db8:1::/48\n2001:db8:2::1-2001:db8:2::9\n");
    put("v6b.lst", "198.51.100.0/24\n");
    put("v6c.lst", "2001:db8:3::/48\n");
    if (load("{ \"schema\": 2, \"from_default\": [\"192.168.1.0/24\"],"
             "  \"outputs\": { \"vpn\": { \"kind\": \"interface\", \"device\": \"wg0\" },"
             "               \"tg\": { \"kind\": \"tgws\", \"domain\": \"example.com\" },"
             "               \"dir\": { \"kind\": \"direct\" } },"
             "  \"channels\": ["
             "    { \"name\": \"d\", \"match\": { \"prefixes_file\": \"TMP/v6c.lst\" }, \"out\": \"dir\" },"
             "    { \"name\": \"a\", \"match\": { \"prefixes_file\": \"TMP/v6a.lst\" }, \"out\": \"vpn\" },"
             "    { \"name\": \"b\", \"match\": { \"prefixes_file\": \"TMP/v6b.lst\" }, \"out\": \"vpn\","
             "      \"from\": [\"192.168.1.7\"] },"
             "    { \"name\": \"t\", \"match\": { \"prefixes_file\": \"TMP/v6c.lst\" }, \"out\": \"tg\","
             "      \"from\": [\"192.168.1.9\", \"fd00::9\"] },"
             "    { \"name\": \"all\", \"match\": { \"any\": true, \"allow_all\": true }, \"out\": \"vpn\" } ] }")) {
        check("спека разобрана", 0, 1);
        return;
    }
    struct nft_rs rs;
    if (build(&rs)) { check("дерево построено", 0, 1); return; }
    struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, NULL);
    struct nft_set *s6 = ir_set_find(t, "vpn_ip6");
    check("парный набор vpn_ip6 есть", 1, s6 != NULL);
    check_str("  тип ipv6_addr", "ipv6_addr", s6 ? s6->key : "");
    check("  flags interval (без timeout и в 4.9)", NFT_SET_INTERVAL, s6 ? (long)s6->flags : -1);
    check("  элементы — тот же файл списка", NFT_EL_ADDR_FILE, s6 && s6->els ? (long)s6->els->k : -1);
    struct nft_chain *pm = ir_chain_find(t, "prerouting_mark");
    check("у группы vpn_ip два правила", 2, (long)ir_rule_count(pm, "steer:vpn_ip"));
    struct nft_rule *r4 = rule_fam(pm, "steer:vpn_ip", 4), *r6 = rule_fam(pm, "steer:vpn_ip", 6);
    check_str("  IPv4 — прежний набор", "vpn_ip", setref(r4));
    check_str("  IPv6 — парный", "vpn_ip6", setref(r6));
    check("  двойник: ip6 daddr", 1, ir_rule_has(r6, "ip6 daddr"));
    check("  двойник: «кто» по устройству (from_default — подсети IPv4)", 1,
          ir_rule_has(r6, "iifname \"br-lan\""));
    check("  двойник метит той же меткой", 1, ir_rule_has(r6, "or 0x"));
    const struct group *gb = NULL, *gt = NULL, *ga = NULL, *gd = NULL;
    for (size_t i = 0; i < g_gr.n; i++) {
        const struct group *g = &g_gr.g[i];
        if (!strcmp(g->out, "vpn") && g->all) ga = g;
        else if (!strcmp(g->out, "vpn") && g->from_n == 1) gb = g;
        else if (!strcmp(g->out, "tg")) gt = g;
        else if (!strcmp(g->out, "dir")) gd = g;
    }
    if (!ga || !gb || !gt || !gd) { check("группы найдены", 0, 1); nft_rs_free(&rs); return; }
    char n6[80];
    group_set6_name(gb, n6, sizeof(n6));
    check("клиент из одного IPv4, список без IPv6 — одно правило", 1,
          (long)ir_rule_count(pm, cm("steer:", gb->name)));
    check("  и набора IPv6 нет", 0, ir_set_find(t, n6) != NULL);
    struct nft_rule *ra6 = rule_fam(pm, cm("steer:", ga->name), 6);
    check("«весь трафик» с from_default: двойник IPv6", 1, ra6 != NULL);
    struct nft_expr *fx = ir_expr_find(ra6, NFT_X_FAMILY);
    check("  двойник сужен до IPv6 (meta nfproto ipv6)", 6, fx ? fx->fam : 0);
    check("  «кто» — по устройству", 1, ir_rule_has(ra6, "iifname \"br-lan\""));
    struct nft_rule *rt6 = rule_fam(pm, cm("steer:", gt->name), 6);
    check("клиент с адресом IPv6: ip6 saddr", 1, ir_rule_has(rt6, "ip6 saddr { fd00::9 }"));
    check("  и в правиле IPv4 его нет", 0,
          ir_rule_has(rule_fam(pm, cm("steer:", gt->name), 4), "fd00::9"));
    struct nft_rule *rd6 = rule_fam(pm, cm("steer:", gd->name), 6);
    check("direct: двойник есть (первое совпадение и для IPv6)", 1, rd6 != NULL);
    check("  без метки", 0, rd6 && ir_expr_find(rd6, NFT_X_MARKSET) != NULL);
    check("  и с return", 1, ir_rule_has(rd6, "return"));
    struct nft_chain *pd = ir_chain_find(t, "postrouting_down");
    check("скачанное по IPv6 — тем же именем", 2, (long)ir_rule_count(pd, "steer-down:vpn_ip"));
    /* Выход без IPv6 (tgws): IPv6 его правила отвергается в forward, а не уходит напрямую. */
    struct nft_chain *fw = ir_chain_find(t, "forward_v6");
    check_str("forward_v6 — filter", "filter", ctype(fw));
    check_str("  на хуке forward", "forward", chook(fw));
    check("  одно правило — на выход tg", 1, (long)ir_rule_count(fw, NULL));
    struct nft_rule *rj = ir_rule_find(fw, "steer-v6drop:tg");
    check("  отказ, а не прямой путь", 1, ir_rule_has(rj, "reject"));
    char mk[64];
    snprintf(mk, sizeof(mk), "== 0x%08x", out_by_name(&g_spec, "tg")->mark);
    check("  по метке выхода tg", 1, ir_rule_has(rj, mk));
    struct nft_expr *jx = ir_expr_find(rj, NFT_X_FAMILY);
    check("  только IPv6", 6, jx ? jx->fam : 0);
    check("выходу с IPv6 отказа нет", 0, ir_rule_find(fw, "steer-v6drop:vpn") != NULL);
    nft_rs_free(&rs);

    /* Спека без IPv6 и без выходов без IPv6 — ни одного объекта IPv6. */
    if (load("{ \"schema\": 1, \"outputs\": { \"vpn\": { \"kind\": \"interface\", \"device\": \"wg0\" } },"
             "  \"channels\": [ { \"name\": \"b\", \"match\": { \"prefixes_file\": \"TMP/v6b.lst\" }, \"out\": \"vpn\" } ] }")) {
        check("спека без IPv6 разобрана", 0, 1);
        return;
    }
    if (build(&rs)) { check("дерево построено", 0, 1); return; }
    t = ir_table_find(&rs, NFT_FAM_INET, NULL);
    check("без IPv6: одно правило разметки", 1,
          (long)ir_rule_count(ir_chain_find(t, "prerouting_mark"), NULL));
    check("  ни набора IPv6, ни forward_v6", 0,
          ir_set_find(t, "vpn_ip6") != NULL || ir_chain_find(t, "forward_v6") != NULL);
    nft_rs_free(&rs);
}

/* ---- 4. само дерево: поиск, клон, арена ------------------------------------------------- */
/* ---- группы balance (шаг 3 из 1.9): переход в цепочку группы, карта numgen, метка соединения ---- */
static const struct output *oname(const char *n) {
    for (size_t i = 0; i < g_spec.out_n; i++)
        if (!strcmp(g_spec.out[i].name, n)) return &g_spec.out[i];
    return NULL;
}
static size_t nels(const struct nft_set *s) {
    size_t n = 0;
    for (const struct nft_elsrc *e = s ? s->els : NULL; e; e = e->next) n++;
    return n;
}
static int els_with(const struct nft_set *s, const char *needle) {
    int n = 0;
    for (const struct nft_elsrc *e = s ? s->els : NULL; e; e = e->next)
        n += e->k == NFT_EL_VALUE && strstr(e->s, needle) != NULL;
    return n;
}

/* У каждой группы общие подгруппы с соседней: выходов 43, путей к
 * двум устройствам — сотни миллионов. Обходим выходы по одному разу. */
static int nested_groups(void *arg) {
    char spec[3600];
    int n = snprintf(spec, sizeof(spec),
                     "version: 2\noutputs:\n"
                     "  g0: {kind: interface, device: wg0}\n"
                     "  g1: {kind: interface, device: wg1}\n"
                     "  up: {kind: interface, device: wg2}\n");
    for (int i = 2; i <= 41; i++)
        n += snprintf(spec + n, sizeof(spec) - n,
                      "  g%d: {kind: group, members: [g%d, g%d]}\n", i, i-2, i-1);
    snprintf(spec + n, sizeof(spec) - n,
             "%srules: [{name: all, to: all, out: g41%s}]\n",
             plat()->local_channels ? "clients: {me: {self: true}}\n" : "",
             plat()->local_channels ? ", for: me" : "");
    if (load(spec)) return -1;
    if (arg == &g_gr) {
        struct plugin pl = {.id = "warpbox", .dir = "/tmp", .version = "1"};
        struct plugin_kind pk = {.owner = &pl};
        for (int bad = 0; bad < 2; bad++) {
            if (bad) out_by_name(&g_spec, "g0")->owner_plugin = "warpbox";
            char *json = plugin_conf_json(&g_spec, oname("up"), &pk);
            const char *paths = json ? strstr(json, "\"registration_paths\":[") : NULL;
            int ok = paths && strstr(paths, "\"name\":\"g1\"") &&
                     (!!strstr(paths, "\"name\":\"g41\"") != bad);
            free(json);
            if (!ok) return -1;
        }
        return 0;
    }
    if (arg) {
        struct output *up = out_by_name(&g_spec, "up");
        up->kind = &kind_plugin_device;
        strcpy(up->over, "g41");
        struct err e = {0};
        if (spec_check_outputs(&g_spec, "over", NULL, &e)) return -1;
        strcpy(up->device, "wg1");
        return spec_check_outputs(&g_spec, "over", NULL, &e) != -1;
    }
    struct nft_rs rs;
    if (build(&rs)) return -1;
    struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, NULL);
    char chain[32];
    group_bal_chain(oname("g41"), chain, sizeof(chain));
    const struct nft_rule *guard = ir_rule_find(ir_chain_find(t, "postrouting_guard"), "steer-guard:g41");
    int ok = ir_rule_count(ir_chain_find(t, chain), NULL) == 4 &&
             ir_rule_has(guard, "wg0") && ir_rule_has(guard, "wg1");
    nft_rs_free(&rs);
    return ok ? 0 : -1;
}

static void t_balance(void) {
    printf("\n-- balance: карта numgen, метка соединения, вложенность --\n");
    put("bal.lst", "203.0.113.0/24\n");
    if (load("version: 2\n"
             "lists:\n  l: { prefixes_file: TMP/bal.lst }\n"
             "outputs:\n"
             "  a:   { kind: interface, device: wg0 }\n"
             "  b:   { kind: interface, device: wg1 }\n"
             "  c:   { kind: interface, device: wg2 }\n"
             "  res: { kind: group, pick: order, members: [a, b] }\n"
             "  in:  { kind: group, pick: balance, members: [b, c] }\n"
             "  top: { kind: group, pick: balance, members: [res, in, a], weights: [2, 1, 1] }\n"
             "rules:\n  - { name: t, to: [l], out: top }\n") < 0) {
        check("разбор balance", 0, 1);
        return;
    }
    struct nft_rs rs;
    if (build(&rs) < 0) { check("дерево balance построено", 0, 1); return; }
    struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, NULL);
    check("нехватка памяти при сборке правил — отказ без падения", 1,
          memcap_run(rules_oom, NULL, 32, 5) >= 0);
    const struct output *top = oname("top"), *in = oname("in"), *res = oname("res"),
                        *a = oname("a"), *b = oname("b"), *c = oname("c");
    char bc[32], bm[32], ic[32], rc[32], mres[32], ma[32], mb[32], mc[32], mtop[32];
    group_bal_chain(res, rc, sizeof(rc));
    group_bal_chain(top, bc, sizeof(bc));
    group_bal_map(top, bm, sizeof(bm));
    group_bal_chain(in, ic, sizeof(ic));
    group_mark_chain(res, mres, sizeof(mres));
    group_mark_chain(a, ma, sizeof(ma));
    group_mark_chain(b, mb, sizeof(mb));
    group_mark_chain(c, mc, sizeof(mc));
    group_mark_chain(top, mtop, sizeof(mtop));

    const struct group *g = group_of("top", 0);
    const struct nft_rule *r = g ? ir_rule_find(ir_chain_find(t, "prerouting_mark"), cm("steer:", g->name)) : NULL;
    check("правило канала — goto в цепочку группы, без метки", 1,
          r && ir_rule_has(r, cm("goto ", bc)) && !ir_expr_find(r, NFT_X_MARKSET) &&
          ir_expr_find(r, NFT_X_COUNTER) != NULL);
    const struct nft_set *m = ir_set_find(t, bm);
    check_str("карта: ключ — тип выражения поиска (numgen, jhash), значение — verdict", "typeof numgen inc mod 2 verdict",
              m ? ir_printf(&rs, "%s %s", m->key, m->data ? m->data : "-") : "-");
    check("  слотов 120 — все члены живы", GROUP_BAL_SLOTS, (long)nels(m));
    /* res — order с именованными членами, то есть закрепляющая (group_carded): её слоты ведут в её
     * цепочку, как у вложенной balance, и там соединение получает метку её текущего члена. */
    check("  по весам 2:1:1 — res 60 (в её цепочку), вложенная in 30, a 30", 603030,
          els_with(m, cm("goto ", rc)) * 10000L + els_with(m, cm("goto ", ic)) * 100L +
          els_with(m, cm("goto ", ma)));
    const struct nft_chain *ch = ir_chain_find(t, bc);
    check("цепочка группы: восстановление по метке соединения — по листу на правило", 3,
          (long)(ch ? ir_rule_count(ch, NULL) : 0) - 2);
    int rest = 0, numgen = 0, fall = 0;
    for (const struct nft_rule *q = ch ? ch->rules : NULL; q; q = q->next) {
        if (ir_rule_has(q, "ct mark and ")) rest++;
        if (ir_rule_has(q, ir_printf(&rs, "numgen random mod %d vmap @%s", GROUP_BAL_SLOTS, bm))) numgen++;
        if (ir_rule_has(q, cm("goto ", mtop)) && !q->next) fall++;
    }
    check("  листья: a, b, c (листья res и in вглубь, каждый один раз)", 3, rest);
    check("  затем numgen по карте и запасной goto в метку группы", 11, numgen * 10 + fall);
    const struct nft_rule *lr = ch ? ch->rules : NULL;
    int leaf_b = 0;
    for (; lr; lr = lr->next)
        if (ir_rule_has(lr, ir_printf(&rs, "== 0x%08x", b->mark)) && ir_rule_has(lr, cm("goto ", mb)))
            leaf_b = 1;
    check("  соединение на члене вложенной balance — сразу в его метку", 1, leaf_b);
    const struct nft_chain *mk = ir_chain_find(t, mres);
    const struct nft_rule *mr = mk ? mk->rules : NULL;
    check("цепочка метки: метка члена и ct mark set mark", 1,
          mr && ir_expr_find(mr, NFT_X_MARKSET) &&
          ir_rule_has(mr, ir_printf(&rs, "0x%08x", res->mark | ZAPRET_SKIP_MARK)) &&
          ir_rule_has(mr, "ct mark set mark"));
    /* res (order: a, b) — свой член карты top: её доля уходит в её цепочку, а не раскрывается в
     * карту top. Слоты a — только его собственные 30 (как члена top); b в карте top не бывает. */
    check("вложенная order — один член: её листья в карту не раскрываются", 1,
          els_with(m, cm("goto ", ma)) == 30 && els_with(m, cm("goto ", mb)) == 0);
    const struct nft_set *rm = ir_set_find(t, ir_printf(&rs, "balmap_%d", res->table));
    check("вложенная order — своя карта из одного слота: её первый член", 1,
          rm && nels(rm) == 1 && els_with(rm, cm("goto ", ma)) == 1);
    const struct nft_set *im = ir_set_find(t, ir_printf(&rs, "balmap_%d", in->table));
    check("вложенная balance — своя карта со своими членами", 1,
          im && els_with(im, cm("goto ", mb)) == 60 && els_with(im, cm("goto ", mc)) == 60);
    check("отказа памяти не было", 0, rs.oom);
    nft_rs_free(&rs);
}

static void t_manual_nested(int mesh) {
    char spec[1024];
    snprintf(spec, sizeof(spec), "version: 2\noutputs:\n"
             "  a: { kind: interface, device: wg1 }\n"
             "  b: { kind: interface, device: wg2 }\n"
             "  warp: { kind: group, pick: latency, members: [a, b] }\n"
             "  man: { kind: group, pick: manual, members: [a, warp], default: warp }\n"
             "dns:\n  mesh_clients: %s\n  other: resolver\n  upstreams:\n    resolver: { url: 'udp://192.0.2.1:53', out: man }\n"
             "rules: [{ name: main, to: all, out: man }]\n", mesh ? "true" : "false");
    if (load(spec)) { check("разбор manual", 1, 0); return; }
    struct output *man = out_by_name(&g_spec, "man"), *warp = out_by_name(&g_spec, "warp");
    char parent[32], child[32], child_chain[32], parent_chain[32], leaf[32];
    group_bal_map(man, parent, sizeof(parent)); group_bal_chain(man, parent_chain, sizeof(parent_chain));
    group_bal_map(warp, child, sizeof(child)); group_bal_chain(warp, child_chain, sizeof(child_chain));
    group_mark_chain(oname("b"), leaf, sizeof(leaf));
    man->grp.cur = 1; warp->grp.cur = 1;
    for (int pass = 0; pass < 4; pass++) {
        if (pass == 2) man->grp.cur = -1;
        if (pass == 3) { man->grp.cur = 1; warp->grp.cur = 0; }
        struct nft_rs rs;
        if (build_mode(&rs, pass != 0)) { check("дерево manual", 1, 0); return; }
        struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, NULL);
        check("manual: default/выбор ведёт в карту дочерней группы; отказ её очищает",
              pass != 2, els_with(ir_set_find(t, parent), cm("0 : goto ", child_chain)));
        check("подхват и отпечаток: сохранённый лист только при загрузке",
              pass == 1 || pass == 2, els_with(ir_set_find(t, child), cm("0 : goto ", leaf)));
        if (pass == 3) {
            char a[32]; group_mark_chain(oname("a"), a, sizeof(a));
            check("смена по задержке: новые соединения в a, прежний лист b остаётся в цепочке", 1,
                  els_with(ir_set_find(t, child), cm("0 : goto ", a)));
        }
        const struct nft_rule *local = ir_rule_find(ir_chain_find(t, "output_group"), NULL);
        check("SO_MARK DNS: только исходящее направление в ту же цепочку manual", 1,
              ir_rule_has(local, ir_printf(&rs, "ct direction original meta mark and 0x%08x == 0x%08x goto %s",
                                           spec_mark_write_mask(&g_spec), man->mark, parent_chain)));
        const struct nft_chain *c = ir_chain_find(t, parent_chain);
        int restored = 0, selected = 0;
        for (const struct nft_rule *q = c ? c->rules : NULL; q; q = q->next) {
            if (ir_rule_has(q, "numgen inc mod 1")) selected = 1;
            if (!selected && ir_rule_has(q, cm("goto ", leaf)) &&
                ir_rule_has(q, ir_printf(&rs, "ct mark and 0x%08x == 0x%08x",
                                         spec_mark_write_mask(&g_spec), oname("b")->mark))) restored++;
        }
        check("лист восстанавливается до карты, даже пустой", 1, selected && restored == 1);
        if (mesh) {
            const struct nft_rule *r = ir_rule_find(ir_chain_find(t, leaf), NULL);
            unsigned mark = oname("b")->mark | ZAPRET_SKIP_MARK;
            check("mesh: цепочка листа сохраняет чужие биты skb и ct", 1,
                  ir_rule_has(r, ir_printf(&rs, "meta mark set mark and 0xf0ffffff or 0x%08x", mark)) &&
                  ir_rule_has(r, ir_printf(&rs, "ct mark set ct mark and 0xb0ffffff or 0x%08x", mark)));
        }
        nft_rs_free(&rs);
    }
}

/* by: site, site_client — слот по хешу адресов вместо numgen: по правилу на семейство, семя —
 * номер таблицы группы (своё у каждой группы, постоянное между apply), карта и восстановление по
 * метке соединения — те же. */
static void t_balance_by(void) {
    printf("\n-- balance by: site и site_client — jhash по адресам --\n");
    put("bal.lst", "203.0.113.0/24\n");
    if (load("version: 2\n"
             "lists:\n  l: { prefixes_file: TMP/bal.lst }\n  m: { prefixes_file: TMP/bal.lst }\n"
             "outputs:\n"
             "  a:   { kind: interface, device: wg0 }\n"
             "  b:   { kind: interface, device: wg1 }\n"
             "  c:   { kind: interface, device: wg2 }\n"
             "  in:  { kind: group, pick: balance, by: site, members: [b, c] }\n"
             "  st:  { kind: group, pick: balance, by: site, members: [a, in] }\n"
             "  sc:  { kind: group, pick: balance, by: site_client, members: [a, b], weights: [1, 3] }\n"
             "rules:\n  - { name: t, to: [l], out: st }\n  - { name: u, to: [m], out: sc }\n") < 0) {
        check("разбор balance by", 0, 1);
        return;
    }
    struct nft_rs rs;
    if (build(&rs) < 0) { check("дерево balance by построено", 0, 1); return; }
    struct nft_table *t = ir_table_find(&rs, NFT_FAM_INET, NULL);
    const struct output *st = oname("st"), *in = oname("in"), *sc = oname("sc");
    char c_st[32], m_st[32], c_in[32], m_in[32], c_sc[32], m_sc[32];
    group_bal_chain(st, c_st, sizeof(c_st));
    group_bal_map(st, m_st, sizeof(m_st));
    group_bal_chain(in, c_in, sizeof(c_in));
    group_bal_map(in, m_in, sizeof(m_in));
    group_bal_chain(sc, c_sc, sizeof(c_sc));
    group_bal_map(sc, m_sc, sizeof(m_sc));
    const struct nft_chain *ch = ir_chain_find(t, c_st);
    int v4 = 0, v6 = 0, numgen = 0;
    for (const struct nft_rule *q = ch ? ch->rules : NULL; q; q = q->next) {
        if (q->fam == 4 && ir_rule_has(q, ir_printf(&rs, "jhash ip daddr mod %d seed 0x%x vmap @%s",
                                                   GROUP_BAL_SLOTS, (unsigned)st->table, m_st))) v4++;
        if (q->fam == 6 && ir_rule_has(q, ir_printf(&rs, "jhash ip6 daddr mod %d seed 0x%x vmap @%s",
                                                   GROUP_BAL_SLOTS, (unsigned)st->table, m_st))) v6++;
        if (ir_rule_has(q, "numgen")) numgen++;
    }
    check("by: site — jhash адреса назначения, IPv4 и IPv6 своим правилом, без numgen", 110,
          v4 * 100 + v6 * 10 + numgen);
    const struct nft_rule *last = ch ? ch->rules : NULL;
    while (last && last->next) last = last->next;
    check("  восстановление по метке соединения — до хеша, запасной goto — последним", 1,
          ch && ir_rule_has(ch->rules, "ct mark and ") && last && ir_rule_has(last, "goto mark_"));
    const struct nft_chain *ci = ir_chain_find(t, c_in);
    int in4 = 0;
    for (const struct nft_rule *q = ci ? ci->rules : NULL; q; q = q->next)
        if (ir_rule_has(q, ir_printf(&rs, "jhash ip daddr mod %d seed 0x%x vmap @%s", GROUP_BAL_SLOTS,
                                     (unsigned)in->table, m_in))) in4++;
    check("вложенная by: site — своё семя (номер своей таблицы), а не внешней", 1,
          in4 == 1 && in->table != st->table);
    const struct nft_chain *cs = ir_chain_find(t, c_sc);
    int sc4 = 0, sc6 = 0;
    for (const struct nft_rule *q = cs ? cs->rules : NULL; q; q = q->next) {
        if (q->fam == 4 && ir_rule_has(q, ir_printf(&rs, "jhash ip saddr . ip daddr mod %d seed 0x%x vmap @%s",
                                                   GROUP_BAL_SLOTS, (unsigned)sc->table, m_sc))) sc4++;
        if (q->fam == 6 && ir_rule_has(q, ir_printf(&rs, "jhash ip6 saddr . ip6 daddr mod %d seed 0x%x vmap @%s",
                                                   GROUP_BAL_SLOTS, (unsigned)sc->table, m_sc))) sc6++;
    }
    check("by: site_client — хеш пары «клиент, назначение» по обоим семействам", 11, sc4 * 10 + sc6);
    const struct nft_set *msc = ir_set_find(t, m_sc);
    check("  карта та же: 120 слотов по весам 1:3 — 30/90", 3090,
          els_with(msc, cm("goto ", "mark_")) == GROUP_BAL_SLOTS
              ? els_with(msc, ir_printf(&rs, "goto mark_%d", oname("a")->table)) * 100L +
                    els_with(msc, ir_printf(&rs, "goto mark_%d", oname("b")->table))
              : -1);
    check("отказа памяти не было", 0, rs.oom);
    nft_rs_free(&rs);
}

static void t_tree(void) {
    printf("\n-- дерево: построение и арена --\n");
    struct nft_rs rs;
    nft_rs_init(&rs);
    struct nft_table *t = ir_table_add(&rs, NFT_FAM_INET, "x");
    struct nft_chain *c = ir_base_chain_add(t, "c", "filter", "input", "filter", -5);
    struct nft_rule *r = ir_rule(c);
    ir_x(r, "tcp dport %d", 22);
    ir_counter(r, 7, 700);
    ir_comment(r, "k");
    ir_rule(c);
    check("правил два", 2, (long)ir_rule_count(c, NULL));
    check("по комментарию — одно", 1, (long)ir_rule_count(c, "k"));
    check("выражения по порядку", 1, r->x && r->x->k == NFT_X_RAW && r->x->next &&
                                     r->x->next->k == NFT_X_COUNTER && r->x_tail == &r->x->next->next);
    check("счётчик в правиле", 700, (long)r->bytes);
    char p[32];
    ir_prio_str(c, p, sizeof(p));
    check_str("приоритет словами", "filter - 5", p);
    struct nft_set *s1 = ir_set_add(t, "s1", "ipv4_addr");
    struct nft_set *s2 = ir_set_add(t, "s2", "ipv4_addr");
    check("объекты в порядке добавления", 1, c->o.next == &s1->o && s1->o.next == &s2->o &&
                                             t->objs_tail == &s2->o.next);
    check("поиск набора", 1, ir_set_find(t, "s2") == s2);
    check("наборов два, цепочка одна", 21, nobjs(t, NFT_OBJ_SET) * 10 + nobjs(t, NFT_OBJ_CHAIN));
    /* Строка длиннее куска арены — свой кусок, а не отказ. */
    char big[10000];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    check("длинная строка в арене", (long)sizeof(big) - 1, (long)strlen(ir_strdup(&rs, big)));
    check("отказа памяти не было", 0, rs.oom);
    nft_rs_free(&rs);
    check("после освобождения таблиц нет", 1, rs.tables == NULL && rs.arena == NULL);
}

int main(void) {
    const char *td = getenv("TMPDIR");
    snprintf(g_tmp, sizeof(g_tmp), "%s/irmatch.XXXXXX", td ? td : "/tmp");
    if (!mkdtemp(g_tmp)) { perror("mkdtemp"); return 2; }
    steer_set_state_dir(g_tmp);
    plugroot();
    put("d.lst", "example.com\n");
    if (!plat()->local_channels) t_nft_probe();
    t_counters();
    check("общие подгруппы: восстановление меток и все устройства", 1,
          memcap_run(nested_groups, NULL, 32, 3) >= 0);
    check("общие подгруппы: подложка и петля через её устройство", 1,
          memcap_run(nested_groups, &g_spec, 32, 3) >= 0);
    check("общие подгруппы: пути регистрации WARP", 1, memcap_run(nested_groups, &g_gr, 32, 3) >= 0);
    t_tree();
    t_router_basic();
    if (!plat()->local_channels) {
        t_mixed_modern();
        t_auto_nat();
        t_balance();
        t_manual_nested(0);
        t_manual_nested(1);
        t_balance_by();
        t_router_v6();
    } else {
        t_phone();
        t_phone_counter6();
    }
    groups_free(&g_gr);
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_tmp);
    if (system(cmd) != 0) printf("не удалось убрать %s\n", g_tmp);
    return unit_done(plat()->local_channels ? "irmatch-android" : "irmatch");
}
