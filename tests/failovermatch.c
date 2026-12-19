/* Стенд сторожа туннелей: уборка правила пробы и — главное — СВЕРКА фактической
 * маршрутизации выхода.
 *
 * Зачем сверка закрыта стендом. На живом роутере наблюдалось: выход kind=vless
 * поднимается, пинг через устройство идёт, splify2 показывает выход живым, а все каналы
 * через него молчат до перезапуска движка. Причина — состояние маршрутизации правилось
 * только по событию «сменилось устройство»: пока имя устройства то же, никто не смотрел,
 * что в таблице лежит на самом деле, и оставленный кем-то blackhole (или снесённое
 * правило fwmark) жил вечно. Регресс этой правки НЕ ВИДЕН ни в одной другой проверке:
 * движок работает, устройство отвечает, ошибок нет — просто трафик каналов мёртв. Поэтому
 * здесь она и стоит.
 *
 * Как это проверяется без роутера. run_quiet подменён и записывает команды вместо их
 * запуска, а состояние ядра — `ip rule show` и `ip route show table N`, которые сторож читает
 * сообщениями rtnetlink, — отдаёт шов g_ip_show из памяти, дословными дампами `ip`. Выход
 * берётся kind=xsteer: его проба здоровья — наличие устройства (см. hp_start), поэтому стенду
 * не нужны ни сеть, ни root, а устройством служит lo.
 *
 * Проход — автомат на цикле событий (failover.c, «ПРОХОД — КОНЕЧНЫЙ АВТОМАТ»), и стенд гоняет
 * ровно его: cmd_failover, revive и device_healthy_for заводят свой цикл и крутят автомат до
 * конца. Всё, чего автомат ждёт вовне, подменено швами failover_int.h: проба ICMP
 * (g_icmp_probe — пишет в журнал команд то, что сделала бы настоящая: правило пробы и эхо),
 * внешние команды оживления (g_cmd_hook — тот же run_quiet-журнал, что и у действий над
 * ядром), шаг ожидания подъёма (g_revive_step — считается и не ждётся). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include "platform.h"
#include "nftvmap.h"
#include "rtnl.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/rtnetlink.h>

/* Имитируем только однослотовую карту all; никакого сетевого сокета хоста. */
static char all_slot[NFV_CHAIN_MAX];
static int map_writes, map_fault;
int __wrap_nfv_map_read(uint8_t fam, const char *table, const char *map,
                        char (*v)[NFV_CHAIN_MAX], size_t n) {
    (void)fam; (void)table;
    if (strcmp(map, "balmap_301")) { errno = ENOENT; return -1; }
    if (n != 1) abort();
    strcpy(v[0], all_slot);
    return !!all_slot[0];
}
int __wrap_nfv_map_write(uint8_t fam, const char *table, const char *map,
                         const char (*want)[NFV_CHAIN_MAX], const char (*have)[NFV_CHAIN_MAX], size_t n) {
    (void)fam; (void)table;
    if (strcmp(map, "balmap_301") || n != 1 || strcmp(have[0], all_slot)) abort();
    if (map_fault) { errno = EIO; return -1; }
    strcpy(all_slot, want[0]);
    map_writes++;
    return 0;
}

/* Адреса для пробы и вывода префикса донора. */
static int donor_routes;
int __wrap_rtnl_main6_routes(struct rtnl_route6 **v) {
    *v = NULL;
    if (!donor_routes) return 0;
    *v = calloc(6, sizeof(**v));
    if (!*v) abort();
    for (int i = 0; i < 6; i++) {
        (*v)[i].type = RTN_UNREACHABLE;
        (*v)[i].dst_len = 48 + (donor_routes == 1 ? 0 : i);
        inet_pton(AF_INET6, "2001:db8::", (*v)[i].dst);
    }
    return 6;
}
int __wrap_getifaddrs(struct ifaddrs **v) {
    static struct sockaddr_in6 addr = { .sin6_family = AF_INET6 };
    static struct ifaddrs lan = { .ifa_name = "lan", .ifa_addr = (struct sockaddr *)&addr };
    inet_pton(AF_INET6, "2001:db8::1", &addr.sin6_addr);
    static struct sockaddr_in local = { .sin_family = AF_INET };
    static struct ifaddrs lo = { .ifa_name = "lo", .ifa_addr = (struct sockaddr *)&local };
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lo.ifa_next = donor_routes ? &lan : NULL;
    *v = &lo;
    return 0;
}
void __wrap_freeifaddrs(struct ifaddrs *v) { (void)v; }

/* main стенда, а не машины, на которой запустили тест. */
static int gw_error, defaults_error;
static const char *test_default, *gw4;
static char path_dev[32];
int __wrap_rtnl_device_path(int fam, const char *dev, struct rtnl_path *p) {
    snprintf(path_dev, sizeof(path_dev), "%s", dev);
    memset(p, 0, sizeof(*p));
    p->ifindex = 1;
    if (fam == 4 && gw4) { p->len = 4; inet_pton(AF_INET, gw4, p->via); }
    return gw_error;
}
static int wan_fail, wan_writes, wan_error;
int __wrap_rtnl_default_devs(void (*cb)(const char *, void *), void *ctx) {
    if (test_default) cb(test_default, ctx);
    if (wan_fail) cb("wan6", ctx);
    return defaults_error;
}
char *__real_strdup(const char *);
char *__wrap_strdup(const char *s) {
    if (wan_fail && !strcmp(s, "wan6")) return NULL;
    return __real_strdup(s);
}
int __wrap_nfv_ifnames_write(uint8_t family, const char *table, const char *set,
                             const char *const *names, size_t n) {
    (void)family; (void)table; (void)set; (void)names; (void)n;
    wan_writes++;
    errno = wan_error;
    return wan_error ? -1 : 0;
}

int rule_added = 0;
int rule_deleted = 0;

/* Записанные команды: одной строкой, чтобы искать подстрокой. */
static char g_cmd[64][256];
static int g_cmd_n;

/* Заставить `ip route replace default dev ...` отказать: устройство исчезло между
 * проверкой и привязкой, таблица занята, нет прав. Подделать это можно только здесь —
 * настоящего ядра у стенда нет. */
int g_route_add_fails = 0;
static int g_rule_add_fails;
static const char *g_blackhole_fault;
static int g_rule_appears;
static const char *g_rules = "";

int run_quiet(const char *const argv[]) {
    if (!argv || !argv[0]) return -1;
    /* Ядро изображается ровно в одном: `ip rule del` удаляет ПО ОДНОМУ правилу и в
     * какой-то момент обязан отказать. Привязка сливает дубликаты циклом
     * `while (run_quiet(del) == 0)`, поэтому мок, который всегда отвечает «удалил»,
     * подвесил бы стенд навсегда — а не поймал бы ошибку. Считаем, что правило было
     * одно: повторный тот же del отвечает отказом. */
    char joined[256];
    size_t jn = 0;
    for (int i = 0; argv[i] && jn < sizeof(joined) - 2; i++)
        jn += (size_t)snprintf(joined + jn, sizeof(joined) - jn, i ? " %s" : "%s", argv[i]);
    if (strstr(joined, " rule del") && g_cmd_n > 0 && !strcmp(g_cmd[g_cmd_n - 1], joined))
        return 1;
    if (g_cmd_n < (int)(sizeof(g_cmd) / sizeof(*g_cmd))) {
        snprintf(g_cmd[g_cmd_n], sizeof(g_cmd[0]), "%s", joined);
        g_cmd_n++;
    }
    /* Счётчики правил считают ОБЕ формы вызова: уборка пробы зовёт `ip -4 rule ...`,
     * а привязка выхода — `ip rule ...`. Раньше счёт шёл по argv[2] и видел только
     * первую, из-за чего добавление правила выхода стенду было невидимо. */
    if (!strcmp(argv[0], "ip")) {
        int i = 1;
        if (argv[i] && !strcmp(argv[i], "-4")) i++;
        if (argv[i] && !strcmp(argv[i], "rule") && argv[i + 1]) {
            if (!strcmp(argv[i + 1], "add")) rule_added++;
            if (!strcmp(argv[i + 1], "del")) rule_deleted++;
        }
    }
    /* Отказывает только привязка к устройству: blackhole в ту же таблицу обязан
     * пройти, иначе стенд проверял бы не то. */
    if (g_route_add_fails && strstr(joined, "route replace default dev")) return 2;
    if (g_blackhole_fault && !strcmp(joined, g_blackhole_fault)) return EACCES;
    if (g_rule_add_fails && strstr(joined, "rule add")) {
        if (g_rule_appears) g_rules = "100: from all fwmark 0x100000/0xff00000 lookup 301\n";
        return g_rule_add_fails;
    }
    return 0;
}

/* Запись реального решения table_bind, включая via, но не в таблицы машины. */
int __wrap_rtnl_put_path(int fam, int table, const struct rtnl_path *p) {
    char t[16], via[INET6_ADDRSTRLEN];
    const char *args[12];
    int n = 0;
    args[n++] = "ip";
    if (fam == 6) args[n++] = "-6";
    args[n++] = "route"; args[n++] = "replace"; args[n++] = "default";
    if (p->len) {
        inet_ntop(fam == 6 ? AF_INET6 : AF_INET, p->via, via, sizeof(via));
        args[n++] = "via"; args[n++] = via;
    }
    args[n++] = "dev"; args[n++] = path_dev;
    snprintf(t, sizeof(t), "%d", table);
    args[n++] = "table"; args[n++] = t; args[n] = NULL;
    return run_quiet(args);
}

static int cmd_seen(const char *needle) {
    for (int i = 0; i < g_cmd_n; i++)
        if (strstr(g_cmd[i], needle)) return 1;
    return 0;
}
/* Номер первой команды, содержащей NEEDLE, или -1: для проверок ПОРЯДКА — «новое поставлено
 * раньше, чем снято старое». */
static int cmd_at(const char *needle) {
    for (int i = 0; i < g_cmd_n; i++)
        if (strstr(g_cmd[i], needle)) return i;
    return -1;
}
/* Сколько команд РОВНО равны LINE. */
static int cmd_count(const char *line) {
    int n = 0;
    for (int i = 0; i < g_cmd_n; i++)
        if (!strcmp(g_cmd[i], line)) n++;
    return n;
}

/* Что «ответит» ядро на запросы состояния. */
static const char *g_routes = "";

/* Состояние ядра — из памяти: правила (table < 0) и таблица выхода. */
static int fake_ip_show(int table, char *out, size_t n) {
    snprintf(out, n, "%s", table < 0 ? g_rules : g_routes);
    return 0;
}

/* Проба ICMP целиком — то, что сделала бы настоящая: правило пробы (таблица 299) и эхо через
 * устройство. Ответ по умолчанию «дошло» — мёртвым устройство делает его отсутствие (lo есть
 * всегда, nodev — нет), а не проба. Стенд сомнения (ниже) задаёт ответ сам: g_icmp_ok — молчит
 * ли существующее устройство, g_icmp_after_ifup — отвечает ли оно после перезапуска. */
static int cmd_seen(const char *needle);
static int g_icmp_ok = 1, g_icmp_after_ifup;
static int slow_probe;
static int64_t probe_elapsed;
int64_t __real_loop_now_ms(void);
int64_t __wrap_loop_now_ms(void) { return __real_loop_now_ms() + probe_elapsed; }
static int fake_icmp_probe(const char *dev) {
    if (slow_probe && cmd_seen("ifup")) probe_elapsed += 6000;
    if (g_cmd_n + 2 <= (int)(sizeof(g_cmd) / sizeof(*g_cmd))) {
        snprintf(g_cmd[g_cmd_n++], sizeof(g_cmd[0]), "probe-rule from %s table 299", dev);
        snprintf(g_cmd[g_cmd_n++], sizeof(g_cmd[0]), "icmp-probe -I %s 1.1.1.1", dev);
    }
    if (g_icmp_after_ifup && cmd_seen("ifup")) return 1;
    return g_icmp_ok;
}

/* Путь наружу у самого роутера и счётчик принятого устройством — швы сомнения (failover_int.h):
 * без них проход читал бы таблицу main и /sys машины, на которой идёт стенд. -1 у счётчика —
 * «свидетельства нет». */
static int g_up = 1;
static int fake_upstream(void) { return g_up; }
static long long g_rx = -1;
static long long fake_rx(const char *dev) { (void)dev; return g_rx; }

/* Ожидание подъёма: revive ждёт десятью шагами по секунде, и настоящий шаг стоил бы десять
 * секунд на каждую проверку этой ветки, не добавляя к ней ничего: устройства в стенде по ходу
 * прохода не появляются и не исчезают. Шаг считается и длится ноль. */
static int g_slept;
static long fake_step(void) { g_slept++; return 0; }

#include "../src/model/spec.h"
#include "daemon.h"
#include "failover_int.h"
#include "fogroup.h"
#include "folat.h"
#include "foprobe.h"
#include "loop.h"
#include "wandev.h"

/* Срок фиксируем на границе запуска, команды на машине стенда не исполняем. */
static int down_ms, up_ms;
struct fospawn *__wrap_fospawn_start(struct loop *l, const char *const argv[], int timeout_ms,
                                     fospawn_cb cb, void *arg, int *rc) {
    (void)l; (void)cb; (void)arg;
    if (!strcmp(argv[0], "ifdown")) down_ms = timeout_ms;
    if (!strcmp(argv[0], "ifup")) up_ms = timeout_ms;
    *rc = run_quiet(argv);
    return NULL;
}

/* Виды туннелей стенда. В ядре видов протоколов нет — они приходят из манифестов плагинов (kinds/plugin.c);
 * сторожу важны только их свойства, и стенд держит записи с теми же свойствами, что у манифестов
 * xsteer (health: events — здоровье и задержку судит помощник) и tunnel:vless. */
static int owned_health(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o; (void)dev;
    return 1;
}
static int owned_latency(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o; (void)dev;
    return -1;
}
static const struct kind_ops kind_t_xsteer = {
    .name = "xsteer",
    .caps = KC_DEVICE | KC_MARK | KC_CTMARK | KC_ENGINE_OWNED | KC_SELF_NAT | KC_OVER | KC_SKIP_ZAPRET,
    .health = owned_health,
    .latency = owned_latency,
};
static const struct kind_ops kind_t_vless = {
    .name = "vless",
    .caps = KC_DEVICE | KC_MARK | KC_CTMARK | KC_ENGINE_OWNED | KC_SELF_NAT | KC_OVER | KC_SKIP_ZAPRET |
            KC_TCP_PROBE | KC_FLOW_UDP | KC_TCP_REDIR | KC_IPV6,
};
#define OUT_XSTEER (&kind_t_xsteer)
#define OUT_VLESS (&kind_t_vless)

static int helper_allocs;
static int test_helper(const struct spec *sp, const struct output *o, struct kind_helper *h) {
    (void)sp; (void)o;
    if (kind_helper_cmd(h, "obfs") || kind_helper_arg(h, "lo")) abort();
    helper_allocs++;
    return 0;
}
void __real_kind_helper_free(struct kind_helper *);
void __wrap_kind_helper_free(struct kind_helper *h) {
    if (h->cmd && !strcmp(h->cmd, "obfs")) helper_allocs--;
    __real_kind_helper_free(h);
}

/* Спека — значение, а не глобалы (правило 6, docs/architecture.md, раздел 2): один экземпляр
 * на весь стенд, ровно как в других стендах модели. load_spec/registry_assign здесь мокнуты —
 * они его не заполняют, наполняют его сами тестовые блоки ниже, напрямую полями g_spec.out[]. */
static struct spec g_spec;
/* cmd_failover держит СВОЙ static struct spec (правило 6) и заполняет его настоящим
 * load_spec — здесь подмена копирует туда фикстуру стенда, собранную в g_spec тестовыми
 * блоками (out_set и соседи), ровно как настоящий load_spec заполнил бы её из файла. */
int load_spec(const char *path, struct spec *s, struct err *e) {
    (void)path; (void)e;
    /* Своя копия выходов и состояния групп (spec_clone), как у настоящего load_spec: команда меняет
     * device и приговоры, и фикстура стенда от этого не должна меняться. */
    return spec_clone(s, &g_spec);
}
int registry_assign(struct spec *s, struct err *e) { (void)s; (void)e; return 0; }

/* Ход подъёма выхода читается из файла в state_dir (probe_read, src/model/probe.c). Здесь он задаётся прямо:
 * стенду нужен не разбор файла — его проверяет specmatch, — а поведение сторожа при каждом
 * из состояний. Особенно при «номер узла вне подписки»: ждать там нечего, и сторож обязан
 * это знать, а не обещать подъём. */
struct probe_status g_probe_stub;
struct probe_status probe_read(const char *out_name) { (void)out_name; return g_probe_stub; }

/* Снятие соединений самим движком (ctnl_evict_mark, src/lib/ctnl.c) подменено записью в тот же
 * журнал команд: настоящее полезло бы в conntrack машины, на которой идёт make test, и сняло
 * бы там записи с меткой из стенда. Ответ задаётся стендом: -1 — «ctnetlink недоступен»,
 * тогда сторож обязан взять внешний conntrack; 0 и больше — «снято», и внешний не нужен. По
 * умолчанию -1, чтобы проверки внешнего пути ниже видели ровно то, что видели до нативного. */
static int g_ctnl_ret = -1;
int ctnl_evict_mark(uint32_t val, uint32_t mask) {
    if (g_cmd_n < (int)(sizeof(g_cmd) / sizeof(*g_cmd)))
        snprintf(g_cmd[g_cmd_n++], sizeof(g_cmd[0]), "ctnl evict %u/%u", val, mask);
    return g_ctnl_ret;
}

/* Виды выхода компонуются объектами (src/kinds, кроме awg.c: стенду сторожа ядро не нужно, и
 * вида awg в его реестре нет). Разбор их ключей зовёт label_ok из парсера, а парсера здесь нет —
 * спеку стенд подставляет сам (load_spec выше), и до разбора дело не доходит. */
int label_ok(const char *s) { (void)s; return 1; }

static int g_fail;

/* Позвать revive и забрать то, что он сказал. Приговор здесь — половина поведения: сторож не
 * умеет ничего починить у выхода, которым владеет наш же процесс, и всё, что у него есть, —
 * это слова в журнале. Проверять их надо ровно так же, как код возврата. */
static int revive_with_stderr(const struct output *o, const char *dev, char *buf, size_t n) {
    buf[0] = '\0';
    char tmpl[] = "/tmp/failovermatch-err.XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) return -1;
    fflush(stderr);
    int saved = dup(fileno(stderr));
    dup2(fd, fileno(stderr));
    int rc = revive(&g_spec, o, dev, 0);
    fflush(stderr);
    dup2(saved, fileno(stderr));
    close(saved);
    lseek(fd, 0, SEEK_SET);
    ssize_t got = read(fd, buf, n - 1);
    if (got > 0) buf[got] = '\0';
    close(fd);
    unlink(tmpl);
    return rc;
}

static void check(const char *what, int got, int want) {
    if (got == want) return;
    fprintf(stderr, "failovermatch: %s: получено %d, ожидалось %d\n", what, got, want);
    g_fail++;
}

/* Дословный вывод `ip rule show` с живого роутера (10.8.1.87, OpenWrt 25.12, ядро 6.12):
 * правило выхода стоит между local и main, а метка и маска печатаются БЕЗ ведущих нулей —
 * мы задаём их как 0x00100000/0x0ff00000, ядро отвечает 0x100000/0xff00000. Форма взята
 * опытом, а не придумана: от неё зависит разбор. */
#define RULES_WITH \
    "0:\tfrom all lookup local\n" \
    "32764:\tfrom all fwmark 0x100000/0xff00000 lookup 300\n" \
    "32766:\tfrom all lookup main\n" \
    "32767:\tfrom all lookup default\n"
#define RULES_WITHOUT \
    "0:\tfrom all lookup local\n" \
    "32766:\tfrom all lookup main\n" \
    "32767:\tfrom all lookup default\n"
/* Только прежняя форма — без маски (так ядро печатает маску 0xffffffff): осталась от версии до
 * R-094. */
#define RULES_LEGACY \
    "0:\tfrom all lookup local\n" \
    "32764:\tfrom all fwmark 0x100000 lookup 300\n" \
    "32766:\tfrom all lookup main\n" \
    "32767:\tfrom all lookup default\n"

/* ---- разбор состояния (чистая функция) ------------------------------------- */
static void facts_cases(void) {
    struct route_facts f;

    f = route_facts_of(RULES_WITH, "default dev vl scope link \n", 0x100000, 300);
    check("живое состояние — правило", f.rule, 1);
    check("живое состояние — таблица", f.table == TBL_DEV, 1);
    check("живое состояние — устройство", strcmp(f.dev, "vl") == 0, 1);
    check("живое состояние годится", routing_live_ok(&f, "vl"), 1);
    check("живое состояние не годится для отказа", routing_failed_ok(&f, FAIL_DROP), 0);

    /* Ровно то, что оставляет apply_failed при on_fail=drop. Устройство при этом живое —
     * значит для живого выхода состояние НЕ годится и обязано быть исправлено. */
    f = route_facts_of(RULES_WITH, "blackhole default \n", 0x100000, 300);
    check("blackhole — таблица", f.table == TBL_BLACKHOLE, 1);
    check("blackhole не годится живому выходу", routing_live_ok(&f, "vl"), 0);
    check("blackhole годится отказу drop", routing_failed_ok(&f, FAIL_DROP), 1);
    check("blackhole не годится отказу direct", routing_failed_ok(&f, FAIL_DIRECT), 0);

    /* Ядро вычистило маршрут вместе с исчезнувшим TUN: таблица пуста, а это не «нет
     * пути», а «ищи дальше» — помеченный трафик утекает напрямую. */
    f = route_facts_of(RULES_WITH, "", 0x100000, 300);
    check("пустая таблица", f.table == TBL_EMPTY, 1);
    check("пустая таблица не годится живому выходу", routing_live_ok(&f, "vl"), 0);
    check("пустая таблица не годится отказу drop", routing_failed_ok(&f, FAIL_DROP), 0);

    f = route_facts_of(RULES_WITHOUT, "default dev vl scope link\n", 0x100000, 300);
    check("правила нет", f.rule, 0);
    check("без правила живому выходу не годится", routing_live_ok(&f, "vl"), 0);
    check("без правила отказ direct годится", routing_failed_ok(&f, FAIL_DIRECT), 1);

    /* default остался на прежнем устройстве после переключения. */
    f = route_facts_of(RULES_WITH, "default dev wg0 scope link\n", 0x100000, 300);
    check("чужое устройство в таблице", routing_live_ok(&f, "vl"), 0);

    /* Метка чужого выхода не должна считаться своей по совпадению префикса:
     * 0x1000000 начинается теми же цифрами, что 0x100000. */
    f = route_facts_of("32764:\tfrom all fwmark 0x1000000 lookup 301\n",
                       "default dev vl\n", 0x100000, 300);
    check("метка по префиксу не своя", f.rule, 0);

    /* Маска ЧУЖАЯ — правило не наше: `fwmark 0x100000/0xff` поймает не тот трафик, и
     * согласиться с ним значило бы не поставить своё. */
    f = route_facts_of("32764:\tfrom all fwmark 0x100000/0xff lookup 300\n",
                       "default dev vl\n", 0x100000, 300);
    check("метка с чужой маской не своя", f.rule, 0);

    /* Прежняя форма — БЕЗ маски — тоже не наша, и это не придирка, а способ обновления.
     * Правило без маски осталось в ядре от версии до R-094; считать его своим значило бы
     * оставить его там навсегда, потому что сторож не трогает то, что считает верным. Не
     * считая — он пересоздаёт привязку, а `rule_drop` снимает обе формы, и через минуту
     * после обновления в ядре остаётся только правило с маской. */
    f = route_facts_of("32764:\tfrom all fwmark 0x100000 lookup 300\n",
                       "default dev vl\n", 0x100000, 300);
    check("прежняя форма без маски не своя", f.rule, 0);

    /* Запасной запрет (STEER_BACKSTOP_METRIC) лежит у живого выхода с drop всегда — это не
     * «запрет в таблице». Один он остаётся, когда ядро вычистило маршрут исчезнувшего
     * устройства: живому выходу это не годится (надо привязать заново), отказу drop — годится
     * (трафик и так стоит). */
    f = route_facts_of(RULES_WITH, "default dev vl scope link \nblackhole default metric 65535 \n",
                       0x100000, 300);
    check("запасной запрет рядом с устройством — таблица на устройстве", f.table == TBL_DEV, 1);
    check("запасной запрет замечен", f.backstop, 1);
    check("запасной запрет не мешает живому выходу", routing_live_ok(&f, "vl"), 1);
    f = route_facts_of(RULES_WITH, "blackhole default metric 65535 \n", 0x100000, 300);
    check("один запасной запрет — маршрута в устройство нет", f.table == TBL_EMPTY, 1);
    check("один запасной запрет не годится живому выходу", routing_live_ok(&f, "vl"), 0);
    check("один запасной запрет годится отказу drop", routing_failed_ok(&f, FAIL_DROP), 1);
    f = route_facts_of(RULES_WITH, "blackhole default metric 655350 \n", 0x100000, 300);
    check("метрика по префиксу — не запасной запрет", f.backstop, 0);

    /* Своя метка, но правило смотрит в другую таблицу — правило пересоздать. */
    f = route_facts_of("32764:\tfrom all fwmark 0x100000 lookup 305\n",
                       "default dev vl\n", 0x100000, 300);
    check("правило смотрит не в свою таблицу", f.rule, 0);
}

/* ---- поведение прохода ------------------------------------------------------ */
static char g_dir[64];

/* Сбросить выходы спеки — и именованные, и безымянных членов групп. */
static void outs_reset(void) {
    spec_release(&g_spec);
    if (spec_reserve_out(&g_spec, 8) != 0) { perror("outs_reset"); exit(1); }
}

/* Пул устройств выхода — группа pick: order из безымянных членов (модель v2, «4в»), собранная тем
 * же group_of_devices, каким её собирает перевод спеки v1 из `devices`. */
static void out_pool(struct output *o, const char *d0, const char *d1) {
    char devs[2][32];
    snprintf(devs[0], sizeof(devs[0]), "%s", d0);
    snprintf(devs[1], sizeof(devs[1]), "%s", d1);
    struct err e = {0};
    if (group_of_devices(&g_spec, o, (const char (*)[32])devs, 2, &e) != 0) {
        fprintf(stderr, "out_pool: %s\n", e.msg);
        exit(1);
    }
}

/* То же из трёх устройств — стенду выбора по замеру, где у самого быстрого должен быть «второй по
 * скорости» запас. */
static void out_pool3(struct output *o, const char *d0, const char *d1, const char *d2) {
    char devs[3][32];
    snprintf(devs[0], sizeof(devs[0]), "%s", d0);
    snprintf(devs[1], sizeof(devs[1]), "%s", d1);
    snprintf(devs[2], sizeof(devs[2]), "%s", d2);
    struct err e = {0};
    if (group_of_devices(&g_spec, o, (const char (*)[32])devs, 3, &e) != 0) {
        fprintf(stderr, "out_pool3: %s\n", e.msg);
        exit(1);
    }
}

/* Настройка группы выхода o — для правки pick и допуска в стенде. */
static struct group_cfg *grp(struct output *o) { return &o->grp; }

static void state_write(const char *name, const char *text) {
    char path[128];
    snprintf(path, sizeof(path), "%s/%s", g_dir, name);
    FILE *f = fopen(path, "w");
    if (!f) { perror("state_write"); exit(1); }
    fputs(text, f);
    fclose(f);
}

/* Выход kind=xsteer с одним устройством: здоровье такого выхода — наличие устройства,
 * поэтому ни сети, ни root стенду не нужно. */
static void out_set(const char *dev, enum on_fail of) {
    outs_reset();
    g_spec.out_n = 1;
    snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "vl");
    g_spec.out[0].kind = OUT_XSTEER;
    g_spec.out[0].on_fail = of;
    snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", dev);
    g_spec.out[0].mark = 0x100000;
    g_spec.out[0].table = 300;
}

static void state_rm(const char *name) {
    char path[128];
    snprintf(path, sizeof(path), "%s/%s", g_dir, name);
    unlink(path);
}

/* Первое слово-другое записи name (пусто — записи нет или она пуста). */
static void state_read(const char *name, char *buf, size_t n) {
    char path[128];
    buf[0] = '\0';
    snprintf(path, sizeof(path), "%s/%s", g_dir, name);
    FILE *f = fopen(path, "r");
    if (!f) return;
    if (!fgets(buf, (int)n, f)) buf[0] = '\0';
    fclose(f);
    buf[strcspn(buf, "\n")] = '\0';
}

/* Выход kind=interface с одним устройством — туннель netifd (WireGuard, AmneziaWG): проба —
 * ICMP (шов g_icmp_probe), оживление — ifdown/ifup (шов g_cmd_hook). Устройство — lo: оно есть
 * на любой машине, а команды стенд только записывает. */
static void out_set_wg(const char *dev) {
    outs_reset();
    g_spec.out_n = 1;
    snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "wg");
    g_spec.out[0].kind = OUT_INTERFACE;
    g_spec.out[0].on_fail = FAIL_DROP;
    snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", dev);
    g_spec.out[0].mark = 0x100000;
    g_spec.out[0].table = 300;
}

/* Тот же выход членом группы v2 `all` (именованные члены): группа судит по приговору члена и
 * идёт в проходе после него. Карту подменяет стенд. */
static void out_set_wg_group(void) {
    out_set_wg("lo");
    g_spec.out_n = 2;
    struct output *g = &g_spec.out[1];
    snprintf(g->name, sizeof(g->name), "%s", "all");
    g->kind = OUT_GROUP;
    g->on_fail = FAIL_DROP;
    snprintf(g->device, sizeof(g->device), "%s", "lo");
    g->mark = 0x200000;
    g->table = 301;
    group_cfg_init(&g->grp);
    g->grp.pick = PICK_MANUAL;
    struct err e = {0};
    if (group_members_alloc(&g_spec, &g->grp, 1) != 0) { perror("out_set_wg_group"); exit(1); }
    g->grp.members[g->grp.members_n++] = 0;
    if (group_seal(&g_spec, g, &e) != 0) { fprintf(stderr, "out_set_wg_group: %s\n", e.msg); exit(1); }
}

/* Тронул ли проход трафик выхода: перезапуск интерфейса, снятие соединений, перезапись
 * маршрута в таблице. */
static int touched(void) {
    return cmd_seen("ifdown") + cmd_seen("ifup") + cmd_seen("ctnl evict") +
           cmd_seen("conntrack -D") + cmd_seen("ip route replace");
}

/* Здоровье пула «lo + ещё одно существующее устройство»: lo молчит, второе отвечает. */
static char g_spare_dev[32];
static int spare_health(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o;
    return !strcmp(dev, g_spare_dev);
}

/* Пул разнородных выходов: устройство создаёт и обслуживает выход-владелец (здесь
 * kind=xsteer — его проба не требует ни сети, ни root), а НАЗЫВАЕТ его в своём `devices`
 * другой выход, kind=interface, собирающий локацию подписки, wireguard и хаб в один список
 * с порядком предпочтения. Так пул собирает интерфейс splify2, и так его пишут руками.
 *
 * Пул стоит ПЕРВЫМ намеренно: revive не чаще раза в RESTART_COOLDOWN на устройство, и если
 * бы владелец шёл первым, он забирал бы попытку себе — проверка ниже проходила бы, ничего
 * не проверяя. */
static void out_set_pool(const char *dev) {
    outs_reset();
    g_spec.out_n = 2;

    snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "pool");
    g_spec.out[0].kind = OUT_INTERFACE;
    g_spec.out[0].on_fail = FAIL_DROP;
    snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", dev);
    g_spec.out[0].mark = 0x200000;
    g_spec.out[0].table = 301;

    snprintf(g_spec.out[1].name, sizeof(g_spec.out[1].name), "%s", "hub");
    g_spec.out[1].kind = OUT_XSTEER;
    g_spec.out[1].on_fail = FAIL_DROP;
    snprintf(g_spec.out[1].device, sizeof(g_spec.out[1].device), "%s", dev);
    g_spec.out[1].mark = 0x100000;
    g_spec.out[1].table = 300;
}

/* Пул из ДВУХ устройств одного выхода: первое — предпочтение, второе — запас. Здоровье
 * каждого задаётся стендом по тику через шов g_health_probe, поэтому ни /sys, ни сокеты не
 * нужны. Это ровно форма, на которой мелькал живой роутер: узел-предпочтение подхватывался
 * пробой на тик и снова падал. */
static int g_h_first = 1, g_h_second = 1, g_h_third = 1;
static int hyst_health(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o;
    if (!strcmp(dev, "vpref"))  return g_h_first;
    if (!strcmp(dev, "vspare")) return g_h_second;
    if (!strcmp(dev, "vthird")) return g_h_third;
    return 0;
}
/* Задержки кандидатов задаёт стенд — тем же приёмом, что и здоровье. Сокетов не надо:
 * device_latency в бою мерит соединением TCP через устройство, а здесь шов отдаёт число. */
static int g_ms_first = -1, g_ms_second = -1, g_ms_third = -1;
static int lat_probe(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o;
    if (!strcmp(dev, "vpref"))  return g_ms_first;
    if (!strcmp(dev, "vspare")) return g_ms_second;
    if (!strcmp(dev, "vthird")) return g_ms_third;
    return -1;
}
/* Файл замеров между проверками убираем: он живёт своим интервалом (умолчание 180 с), и
 * без этого второй прогон взял бы прежние числа как свежие. */
static void unlink_lat(void) {
    char pth[288];
    snprintf(pth, sizeof(pth), "%s/latency", steer_state_dir());
    unlink(pth);
}
/* ВЛОЖЕННЫЕ ВЫХОДЫ (`via`): туннель выхода «in» идёт через выход «outer». Внутренний стоит в
 * g_spec.out ПЕРВЫМ нарочно — сторож обязан спросить цель раньше него, а не полагаться на порядок
 * спеки. Здоровье задаёт стенд; счётчик проб внутреннего ловит пробу, которой быть не должно:
 * при лежащей цели она не нужна и стоила бы батареи на телефоне. */
static int g_outer_ok = 1, g_in_probes;
static int via_health(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o;
    if (!strcmp(dev, "vout")) return g_outer_ok;
    if (!strcmp(dev, "vin")) { g_in_probes++; return 1; }
    return 0;
}
static void out_set_via(void) {
    outs_reset();
    g_spec.out_n = 2;
    snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "in");
    g_spec.out[0].kind = OUT_XSTEER;
    g_spec.out[0].on_fail = FAIL_DROP;
    snprintf(g_spec.out[0].over, sizeof(g_spec.out[0].over), "%s", "outer");
    snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", "vin");
    g_spec.out[0].mark = 0x100000;
    g_spec.out[0].table = 300;
    snprintf(g_spec.out[1].name, sizeof(g_spec.out[1].name), "%s", "outer");
    g_spec.out[1].kind = OUT_INTERFACE;
    g_spec.out[1].on_fail = FAIL_DIRECT;
    snprintf(g_spec.out[1].device, sizeof(g_spec.out[1].device), "%s", "vout");
    g_spec.out[1].mark = 0x200000;
    g_spec.out[1].table = 301;
}

static void out_set_two(void) {
    outs_reset();
    g_spec.out_n = 1;
    snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "vl");
    g_spec.out[0].kind = OUT_INTERFACE;
    g_spec.out[0].on_fail = FAIL_DROP;
    g_spec.out[0].mark = 0x100000;
    g_spec.out[0].table = 300;
    out_pool(&g_spec.out[0], "vpref", "vspare");
}
/* Что записано активным устройством после прохода. */
static void active_dev(char *buf, size_t n) { active_get("vl", buf, n); }

static void tick(const char *rules, const char *routes) {
    g_cmd_n = 0;
    rule_added = rule_deleted = 0;
    g_rules = rules;
    g_routes = routes;
    cmd_failover("/dev/null", 0);
}

struct route_events {
    int switched, failed;
    char out[32], from[32], to[32], why[16], member[32], by[16];
};

static void route_event(void *arg, const struct fo_event *e) {
    struct route_events *ev = arg;
    if (e->kind == FO_EV_SWITCHED) ev->switched++;
    else if (e->kind == FO_EV_FAILED) ev->failed++;
    else return;
    snprintf(ev->out, sizeof(ev->out), "%s", e->out);
    snprintf(ev->by, sizeof(ev->by), "%s", e->by ? e->by : "");
    snprintf(ev->from, sizeof(ev->from), "%s", e->from ? e->from : "");
    snprintf(ev->to, sizeof(ev->to), "%s", e->to ? e->to : "");
    snprintf(ev->why, sizeof(ev->why), "%s", e->why);
    snprintf(ev->member, sizeof(ev->member), "%s", e->member ? e->member : "");
}

/* Два выхода на lo: карта различает их, маршрут группы — нет. */
static void pin_event(void *arg, const struct fo_event *e) {
    if (!strcmp(e->out, "all")) route_event(arg, e);
}

static void pin_pass(struct route_events *e) {
    g_cmd_n = 0;
    failover_pass(&g_spec, &fo_store_files, 0, pin_event, e);
}

static struct loop *lat_loop;
static struct loop_timer *lat_timer;
static long lat_delay;
static int lat_change, lat_calls;
void __real_loop_timer_set(struct loop_timer *, long);
void __wrap_loop_timer_set(struct loop_timer *t, long ms) {
    if (lat_loop) { lat_timer = t; lat_delay = ms; }
    __real_loop_timer_set(t, ms);
}
static const struct spec *lat_spec(void *arg) { (void)arg; return &g_spec; }
static int lat_changed(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o; (void)dev;
    if (++lat_calls == 1) {
        if (lat_change == 1) strcpy(g_spec.out[1].grp.url, "http://localhost/new");
        if (lat_change == 2) g_spec.out[0].mark++;
        if (lat_change == 3) state_write("active", "wg lo2 0\nbackup lo 0\n");
        if (lat_change == 4) strcpy(g_spec.out[0].device, "lo2");
        loop_stop(lat_loop, 0);
    }
    return lat_calls == 1 ? 250 : 5;
}
static void lat_expire(struct loop *l, struct loop_timer *t, void *arg) {
    (void)t; (void)arg;
    loop_stop(l, 1);
}

static int cache_probe(const struct spec *sp, const struct output *o, const char *dev) {
    (void)sp; (void)o; (void)dev;
    return ++lat_calls == 1 ? 200 : 1;
}

/* Между проходами изменили только цель замера, сохранив имена группы и членов. */
static void lat_after_apply(void) {
    struct output *go = &g_spec.out[1], *backup = &g_spec.out[2];
    unsigned char alive[] = {1, 1};
    struct route_events ev = {0};
    state_rm("select");
    state_rm("latency");
    g_latency_probe = cache_probe;
    lat_calls = 0;
    pin_pass(&ev);
    pin_pass(&ev);
    check("повторный проход без изменений берёт сохранённые замеры", lat_calls, 2);
    check("до apply быстрее второй член", fog_pick_known(&g_spec, &fo_store_files, go, alive, -1), 1);
    strcpy(go->grp.url, "http://localhost/changed");
    outputs_adopt_active_st(&g_spec, &fo_store_files);
    check("новый URL — status без прежних замеров", go->grp.lat_ms[0] == -1 && go->grp.lat_ms[1] == -1, 1);
    check("новый URL — подхват по порядку", fog_pick_known(&g_spec, &fo_store_files, go, alive, -1), 0);
    lat_calls = 0;
    pin_pass(&ev);
    check("новый URL — свежий замер в первом проходе", lat_calls, 2);
    strcpy(backup->device, "other0");
    outputs_adopt_active_st(&g_spec, &fo_store_files);
    check("новое устройство — устарел только замер второго члена",
          go->grp.lat_ms[0] == 200 && go->grp.lat_ms[1] == -1, 1);
    check("новое устройство — подхват без старого победителя",
          fog_pick_known(&g_spec, &fo_store_files, go, alive, -1), 0);
    strcpy(backup->device, "lo");
    go->grp.url[0] = 0;
    g_latency_probe = NULL;
}

static void lat_seed(int first, int second) {
    const struct output *go = &g_spec.out[1], *m[] = { &g_spec.out[0], &g_spec.out[2] };
    struct folat_rec rec[2] = { { .ms = first }, { .ms = second } };
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    for (int i = 0; i < 2; i++) {
        rec[i].at = (long)now.tv_sec;
        rec[i].ms4 = rec[i].ms6 = -2;
        rec[i].target = folat_target(go, m[i]->device);
    }
    folat_rec_put(&fo_store_files, go->name, m, rec, 2, 1);
}

/* Между ответами двух членов пришёл apply, имена остались прежними. */
static void lat_during_apply(void) {
    static const char *const checks[] = {
        "обычный замер записан", "замер с двумя URL отброшен",
        "замер со старой меткой отброшен", "замер с прежним активным устройством отброшен",
        "смена устройства в спеке до обновления active отменяет замер"
    };
    struct group_cfg *g = &g_spec.out[1].grp;
    g_latency_probe = lat_changed;
    state_write("groups", "all wg wg,backup\n");
    for (lat_change = 0; lat_change <= 4; lat_change++) {
        lat_seed(1, 200);
        state_write("active", "wg lo 0\nbackup lo 0\n");
        lat_loop = loop_new();
        struct folat_conf cf = {.l = lat_loop, .st = &fo_store_files, .spec = lat_spec};
        struct folat *f = folat_new(&cf);
        g->lat_interval_s = 180;
        folat_sync(f);
        g->lat_interval_s = 5;
        folat_sync(f);
        if (!lat_change) check("при сокращении интервала не ждём прежние 180 секунд", lat_delay, 5000);
        lat_calls = 0;
        __real_loop_timer_set(loop_timer_new(lat_loop, lat_expire, NULL), 500);
        __real_loop_timer_set(lat_timer, 0);
        int rc = loop_run(lat_loop);
        struct folat_rec rec;
        g->url[0] = 0;  /* проверяем запись для исходной цели */
        check(checks[lat_change], !rc && lat_calls &&
              folat_rec_get(&fo_store_files, &g_spec.out[1], &g_spec.out[0], "lo", &rec) &&
              rec.ms == (lat_change ? 1 : 250), 1);
        folat_stop(f);
        free(f);
        loop_free(lat_loop);
        lat_loop = NULL;
        g->lat_interval_s = 0;
        g_spec.out[0].mark = 0x100000;
        strcpy(g_spec.out[0].device, "lo");
    }
    g_latency_probe = NULL;
}

static void pin_events(void) {
    out_set_wg_group();
    struct output *group = &g_spec.out[1], *backup = &g_spec.out[2];
    *backup = g_spec.out[0];
    strcpy(backup->name, "backup");
    backup->mark = 0x300000; backup->table = 302;
    g_spec.out_n = 3;
    if (group_members_alloc(&g_spec, &group->grp, 2)) exit(1);
    group->grp.members[0] = 0; group->grp.members[1] = 2; group->grp.members_n = 2;
    group->grp.pick = PICK_LATENCY;
    g_rules = RULES_WITH "100: from all fwmark 0x200000/0xff00000 lookup 301\n"
                         "100: from all fwmark 0x300000/0xff00000 lookup 302\n";
    g_routes = "default dev lo scope link\nblackhole default metric 65535\n";
    char spec[128];
    snprintf(spec, sizeof(spec), "%s/spec", g_dir);
    steer_set_keep_dir_of(spec);
    state_write("active", "wg lo 0\nbackup lo 0\n");
    lat_seed(1, 200);
    strcpy(all_slot, "mark_300");   /* карту уже поставил apply */
    map_writes = 0;
    struct route_events ev = {0};
    pin_pass(&ev);
    check("первая привязка при готовой карте — switched start", ev.switched == 1 && !ev.from[0] &&
          !strcmp(ev.to, "lo") && !strcmp(ev.member, "wg") && !strcmp(ev.why, "start") &&
          !ev.by[0] && !map_writes && !cmd_seen("ctnl evict"), 1);
    /* Память уже указывает на wg, а карта пуста: первой реальной привязке
     * не нужна ни смена device, ни перепривязка стоящей таблицы. */
    all_slot[0] = '\0';
    ev = (struct route_events){0};
    pin_pass(&ev);
    check("первый слот при прежнем active: switched без bind", ev.switched == 1 && !ev.from[0] &&
          !strcmp(ev.why, "start") && !strcmp(ev.to, "lo") && !strcmp(ev.member, "wg") &&
          !strcmp(all_slot, "mark_300") && !touched(), 1);
    map_writes = 0;
    lat_seed(200, 1);
    map_fault = 1;
    pin_pass(&ev);
    check("карта отказала — событие и смена члена ждут", ev.switched == 1 &&
          fog_groups_cur(&fo_store_files, &g_spec, group) == 0 && !touched(), 1);
    map_fault = 0;
    pin_pass(&ev);
    check("тот же лист, но другой член по задержке", ev.switched == 2 && !strcmp(ev.from, "lo") &&
          !strcmp(ev.to, "lo") && !strcmp(ev.member, "backup") && !strcmp(ev.why, "latency") &&
          !ev.by[0] && !strcmp(all_slot, "mark_302") && !touched(), 1);
    pin_pass(&ev);
    check("стабильный выбор — без повтора", ev.switched == 2 && map_writes == 1, 1);
    /* Подхваченные записи опередили карту: событие сверки должно назвать
     * прежний слот, а не принять одинаковые active/groups за отсутствие смены. */
    strcpy(all_slot, "mark_300");
    pin_pass(&ev);
    check("смена только слота по замеру — один switched", ev.switched == 3 && !strcmp(ev.from, "lo") &&
          !strcmp(ev.to, "lo") && !strcmp(ev.member, "backup") && !strcmp(ev.why, "latency") &&
          !ev.by[0] && !strcmp(all_slot, "mark_302") && !touched(), 1);
    {   /* Строка выбора у группы, которой больше нет в спеке, снимается при следующем select. */
        char sp_path[320];
        snprintf(sp_path, sizeof(sp_path), "%s/select", steer_keep_dir());
        FILE *sf = fopen(sp_path, "a");
        if (sf) { fputs("man_gone wg\n", sf); fclose(sf); }
    }
    check("ручное закрепление wg", fog_select(&g_spec, &fo_store_files, "all", "wg", 1, pin_event, &ev, stdout), 0);
    {
        char sp_path[320], got[256] = "";
        snprintf(sp_path, sizeof(sp_path), "%s/select", steer_keep_dir());
        FILE *sf = fopen(sp_path, "r");
        size_t gn = sf ? fread(got, 1, sizeof(got) - 1, sf) : 0;
        if (sf) fclose(sf);
        got[gn] = '\0';
        check("select снимает строку исчезнувшей группы", !strstr(got, "man_gone") && !!strstr(got, "all wg"), 1);
    }
    check("select: метка и switched без смены устройства", ev.switched == 4 && !strcmp(ev.from, "lo") &&
          !strcmp(ev.to, "lo") && !strcmp(ev.member, "wg") && !strcmp(ev.why, "select") &&
          !strcmp(ev.by, "select") && !strcmp(all_slot, "mark_300") && !touched(), 1);
    strcpy(all_slot, "mark_302");
    check("select при опережающей записи", fog_select(&g_spec, &fo_store_files, "all", "wg", 1, pin_event, &ev, stdout), 0);
    check("select сообщает о смене фактического слота", ev.switched == 5 && !strcmp(ev.why, "select") &&
          !strcmp(ev.by, "select") && !strcmp(ev.member, "wg") && !strcmp(all_slot, "mark_300") && !touched(), 1);
    pin_pass(&ev);
    check("подтверждённый select сторож не повторяет", ev.switched, 5);
    g_spec.out[0].unavail = "нет плагина";
    pin_pass(&ev);
    check("отказ закреплённого: switched down, без evict группы", ev.switched == 6 && !ev.failed &&
          !strcmp(ev.from, "lo") && !strcmp(ev.to, "lo") && !strcmp(ev.member, "backup") &&
          !strcmp(ev.why, "down") && !ev.by[0] && !strcmp(all_slot, "mark_302") &&
          !cmd_seen("ctnl evict 2097152/") && !cmd_seen("ctnl evict 3145728/"), 1);
    g_spec.out[0].unavail = NULL;
    lat_after_apply();
    lat_during_apply();

    /* Вложенная группа прежде вела через other0. При apply её лист уже lo,
     * а запись active обновится только по окончании прохода. */
    backup->kind = OUT_GROUP;
    group_cfg_init(&backup->grp);
    backup->grp.pick = PICK_MANUAL;
    if (group_members_alloc(&g_spec, &backup->grp, 1)) exit(1);
    backup->grp.members[0] = 0;
    backup->grp.members_n = 1;
    struct err err = {0};
    if (group_seal(&g_spec, backup, &err) || group_seal(&g_spec, group, &err)) exit(1);
    strcpy(backup->device, "other0");
    lat_seed(200, 1);
    state_write("active", "wg lo 0\nbackup other0 0\n");
    state_rm("groups");
    outputs_adopt_active_st(&g_spec, &fo_store_files);
    check("новый лист вложенной группы — status без прежнего замера",
          !strcmp(backup->device, "lo") && group->grp.lat_ms[0] == 200 && group->grp.lat_ms[1] == -1, 1);
    check("новый лист вложенной группы — выбор по свежему замеру", group->grp.cur, 0);
    state_rm("groups"); state_rm("select"); state_rm("latency"); state_rm("active");
    steer_set_keep_dir_of(NULL);
}

/* A sampled ICMP success never substitutes for the current owner's country verdict. */
static enum fo_hs geo_fixture_health;
static int geo_fixture_state(struct fo_hsrc *src, const char *name, struct fo_hstate *h) {
    (void)src;
    if (strcmp(name, "wg")) return -1;
    *h = (struct fo_hstate){.st = geo_fixture_health, .watch = 1};
    return 0;
}
static void geo_fixture_done(void *l, int res) { loop_stop(l, res); }
static void strict_gate_pass(enum fo_hs health) {
    static const struct fo_hsrc_ops ops = {.state = geo_fixture_state, .respawn = "поднимет демон"};
    struct fo_hsrc src = {.ops = &ops};
    struct loop *l = loop_new();
    geo_fixture_health = health;
    g_cmd_n = 0;
    struct fo_run *pass = l ? fo_pass_start(l, &g_spec, &fo_store_files, 0, NULL, NULL, geo_fixture_done, l) : NULL;
    if (!pass) { fputs("strict_gate_pass: no loop/pass\n", stderr); exit(1); }
    fo_pass_helpers(pass, &src);
    loop_run(l);
    loop_free(l);
}

static char backup_cc[3]="FI";
static void blackhole_events(void) {
    g_rules = RULES_WITH;
    for (int live = 0; live <= 1; live++) {
        const char *op = live ? "ip route replace blackhole default metric 65535 table 300"
                              : "ip route replace blackhole default table 300";
        for (int fault = 0; fault <= 1; fault++) {
            out_set(live ? "lo" : "nodev", FAIL_DROP);
            state_write("active", live ? "vl - 0\n" : "vl lo 0\n");
            struct route_events events = {0};
            g_routes = "";
            g_cmd_n = 0;
            g_blackhole_fault = fault ? op : NULL;
            failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
            check("проход запросил нужный маршрут", cmd_seen(op), 1);
            check("событие перехода — только после подтверждения", events.switched + events.failed, !fault);
            if (live)
                check("отказ запаса не вызывает основной blackhole", cmd_seen("blackhole default table 300"), 0);
            if (fault) {
                char active[32];
                active_dev(active, sizeof(active));
                check("active отражает здоровье, включая неподтверждённый выбор", !strcmp(active, live ? "lo" : "-"), 1);
                /* Даже частичный успех уже виден в таблице. Больше active не подменяем. */
                g_routes = live ? "default dev lo scope link\n" : "blackhole default metric 65535\n";
                g_blackhole_fault = NULL;
                g_cmd_n = 0;
                failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
                check("повтор действительно подтвердил обязательный маршрут", cmd_seen(op), 1);
            }
            check("ровно один нужный переход", events.switched == live && events.failed == !live, 1);
            check("переход сохранил откуда, куда и почему", !strcmp(events.from, live ? "" : "lo") &&
                  !strcmp(events.to, live ? "lo" : "") && !strcmp(events.why, live ? "recovered" : "down"), 1);
            g_routes = live ? "default dev lo scope link\nblackhole default metric 65535\n"
                            : "blackhole default\nblackhole default metric 65535\n";
            g_cmd_n = 0;
            failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
            check("стабильный проход — без события и повторной привязки", events.switched + events.failed == 1 && !cmd_seen(op), 1);
        }
    }
    /* Не объявлять recovered, если предшествующий failed так и не был подтверждён. */
    struct route_events events = {0};
    out_set("nodev", FAIL_DROP);
    state_write("active", "vl lo 0\n");
    g_blackhole_fault = "ip route replace blackhole default table 300";
    failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
    g_blackhole_fault = NULL;
    out_set("lo", FAIL_DROP);
    g_cmd_n = 0;
    failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
    check("возврат к исходному выбору подтверждается без ложной пары событий",
          !events.switched && !events.failed && cmd_seen("default dev lo table 300"), 1);

    /* Член и группа имеют разные таблицы и подтверждаются независимо. */
    events = (struct route_events){0};
    out_set_wg_group();
    state_write("active", "wg - 0\nall - 0\n");
    g_rules = RULES_WITH;
    g_routes = "default dev lo scope link\nblackhole default metric 65535\n";
    g_blackhole_fault = "ip route replace blackhole default metric 65535 table 301";
    failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
    check("член уже переключён, группа ещё нет", events.switched == 1 && !strcmp(events.out, "wg"), 1);
    g_blackhole_fault = NULL;
    failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
    check("группа подтвердилась позже и называет своего живого члена", events.switched == 2 &&
          !strcmp(events.out, "all") && !strcmp(events.member, "wg") && !strcmp(events.why, "recovered"), 1);
    failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
    check("событие группы не дублируется", events.switched + events.failed, 2);

    /* В промежутке может прийти ручной select: даже если статус уже называет
     * этот лист, успех разрешён только после ACK. Следующий проход не дублирует его. */
    events = (struct route_events){0};
    char path[128];
    snprintf(path, sizeof(path), "%s/spec", g_dir);
    steer_set_keep_dir_of(path);
    state_write("active", "wg lo 0\nall - 0\n");
    g_blackhole_fault = "ip route replace blackhole default metric 65535 table 301";
    failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
    check("select не поглощает ожидающий переход при отказе",
          fog_select(&g_spec, &fo_store_files, "all", "wg", 1, route_event, &events, stdout), 1);
    check("до подтверждения select тоже молчит", events.switched + events.failed, 0);
    g_blackhole_fault = NULL;
    check("select подтвердил ожидающий переход",
          fog_select(&g_spec, &fo_store_files, "all", "wg", 1, route_event, &events, stdout), 0);
    check("один switched от select", events.switched == 1 && !strcmp(events.why, "select") && !strcmp(events.member, "wg"), 1);
    failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
    check("после select сторож не повторяет событие", events.switched + events.failed, 1);
    /* Сохранённое предпочтение применяется к живым членам, не заменяя pick при отказе. */
    struct output *group = &g_spec.out[1];
    g_spec.out_n=3;
    struct output *alternate=&g_spec.out[2];
    *alternate=g_spec.out[0]; strcpy(alternate->name,"backup");
    alternate->mark = 0x300000; alternate->table = 302;
    group_cfg_init(&group->grp);
    if (group_members_alloc(&g_spec,&group->grp,2)) exit(1);
    group->grp.members[0]=0; group->grp.members[1]=2; group->grp.members_n=2;
    group->grp.pick = PICK_MANUAL;
    struct err seal_err={0};
    if (group_seal(&g_spec,group,&seal_err)) exit(1);
    g_cmd_n = map_writes = 0;
    events = (struct route_events){0};
    map_fault = 1;
    check("select без ACK карты не принят", fog_select(&g_spec,&fo_store_files,"all","backup",1,route_event,&events,stdout),1);
    check("без ACK не сообщаем switch", events.switched, 0);
    map_fault = 0;
    check("select члена на том же устройстве", fog_select(&g_spec,&fo_store_files,"all","backup",1,route_event,&events,stdout),0);
    check("switched называет новый выход даже при том же устройстве", events.switched == 1 && !strcmp(events.member,"backup"),1);
    check("один слот — другая метка; без перепривязки и evict", map_writes == 1 && !strcmp(all_slot,"mark_302") && !touched(),1);
    check("повтор: карта не переписывается",fog_balance_sync(&g_spec,group,NULL,1,NULL),0);
    g_cmd_n = 0;
    fo_fail_apply(alternate);
    check("смерть backup снимает только его метку", cmd_seen("ctnl evict 3145728/") &&
          !cmd_seen("ctnl evict 1048576/") && !cmd_seen("ctnl evict 2097152/"),1);
    alternate->mark = 0x03000000; alternate->ct_mask = 0x0f000000;
    g_cmd_n = 0;
    fo_fail_apply(alternate);
    check("mesh: отказ листа игнорирует биты TS, не снимает записи соседей",
          cmd_seen("ctnl evict 50331648/251658240") && !cmd_seen("ctnl evict 1048576/") &&
          !cmd_seen("ctnl evict 2097152/"), 1);
    alternate->mark = 0x300000; alternate->ct_mask = 0;
    check("нет живых: пустой слот, on_fail группы",fog_balance_sync(&g_spec,group,NULL,-1,NULL) == 1 && !all_slot[0],1);
    for (int pick = PICK_ORDER; pick <= PICK_LATENCY; pick++) {
        group->grp.pick = pick;
        unsigned char both[]={1,1}, failed[]={1,0};
        check("закрепление принято", fog_select(&g_spec,&fo_store_files,"all","backup",0,NULL,NULL,stdout),0);
        check("закрепление важнее порядка",fog_pick_known(&g_spec,&fo_store_files,group,both,0),1);
        check("отказ закреплённого: другой живой член",fog_pick_known(&g_spec,&fo_store_files,group,failed,1),0);
        check("возвращение закреплённого после сбоя",fog_pick_known(&g_spec,&fo_store_files,group,both,0),1);
        check("снятие закрепления принято", fog_select(&g_spec,&fo_store_files,"all","--auto",0,NULL,NULL,stdout),0);
        check("сохранённого закрепления больше нет",fog_manual_pick(&g_spec,&fo_store_files,group),-1);
    }
    char fi[][3] = {"FI"};
    group->grp.ccsel.only=fi; group->grp.ccsel.only_n=1;
    g_latency_probe=lat_probe; /* замера нет; никакой сети */
    for (int pick = PICK_ORDER; pick <= PICK_LATENCY; pick++) {
        group->grp.pick=pick;
        strcpy(backup_cc,"FI");
        failover_pass(&g_spec,&fo_store_files,0,NULL,NULL);
        check("из двух живых выбран финский без замера задержки",fog_groups_cur(&fo_store_files,&g_spec,group),1);
        strcpy(backup_cc,"PL");
        failover_pass(&g_spec,&fo_store_files,0,NULL,NULL);
        check("смена страны снимает текущего без перезапуска",fog_groups_cur(&fo_store_files,&g_spec,group),-1);
    }
    g_latency_probe=NULL;
    group->grp.ccsel.only=NULL; group->grp.ccsel.only_n=0;
}

struct output *out_by_name(const struct spec *sp,const char *name) {
    for (size_t i=0;i<sp->out_n;i++) if (!strcmp(sp->out[i].name,name)) return &sp->out[i];
    return NULL;
}
static char measured[3]="DE";
int exitwatch_sample(const struct output *o,struct exit_sample *s) {
    const char *cc = !strcmp(o->name,"de") ? measured : !strcmp(o->name,"wg") ? "PL" : !strcmp(o->name,"backup") ? backup_cc : NULL;
    if (!cc) return 0;
    *s=(struct exit_sample){.ip="192.0.2.1",.at=1}; strcpy(s->cc,cc); return 1;
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "rule-fault")) {
        setenv("STEER_RULE_PREF", "100", 1);
        plat_select("openwrt");
        g_route_hook = run_quiet;
        g_ip_show = fake_ip_show;
        g_rules = "200: from all fwmark 0x100000/0xff00000 lookup 301\n";
        g_rule_add_fails = EACCES;
        if (rule_ensure(0x100000, 301) != EACCES ||
            !cmd_seen("rule add") || cmd_seen("rule del")) return 1;
        g_cmd_n = 0;
        g_rule_add_fails = EEXIST;
        if (rule_ensure(0x100000, 301) != EEXIST || cmd_seen("rule del")) return 2;
        g_cmd_n = 0;
        g_rule_appears = 1;
        if (rule_ensure(0x100000, 301) || !cmd_seen("rule del")) return 3;
        puts("rule-fault: OK");
        return 0;
    }
    /* Правила и запреты — в тот же журнал run_quiet, что и маршруты через устройство. */
    g_route_hook = run_quiet;
    /* Своя папка состояния, и ДО первого прохода: проход пишет active и метки
     * перезапусков, а делать это в общем /tmp значило бы и зависеть от того, что там
     * оставил кто-то другой, и оставлять следы самому. */
    snprintf(g_dir, sizeof(g_dir), "/tmp/failovermatch-XXXXXX");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
    steer_set_state_dir(g_dir);
    g_ip_show = fake_ip_show;
    g_icmp_probe = fake_icmp_probe;
    g_cmd_hook = run_quiet;
    g_revive_step = fake_step;
    g_upstream_probe = fake_upstream;
    g_dev_rx = fake_rx;

    test_default = "wan4";
    wan_fail = 1;
    wandev_sync(1);
    check("не заменять wan_dev частичным списком при нехватке памяти", wan_writes, 0);
    wan_fail = 0;
    for (int i = 0; i < 3; i++) {
        wandev_sync(1);
        defaults_error = i == 0 ? -1 : 0;
        wan_error = i == 1 ? ENOENT : i == 2 ? EIO : 0;
        wandev_sync(1);
        defaults_error = wan_error = wan_writes = 0;
        wandev_sync(0);
        wandev_sync(0);
        check("после неудачной сверки apply повторить запись wan_dev ровно раз", wan_writes, 1);
    }
    test_default = NULL;

    {
        char lan[][64] = { "lan" };
        struct spec sp = { .lan_dev = lan, .lan_dev_n = 1 };
        struct output d = {0};
        struct v6pfx p;
        donor_routes = 1;
        check("повторы одного префикса донора", v6donor_derive(&sp, &d, &p), 1);
        donor_routes = 6;
        check("шесть разных префиксов донора", v6donor_derive(&sp, &d, &p), -1);
        donor_routes = 0;
    }

    if (argc > 1 && !strcmp(argv[1], "blackhole4")) {
        blackhole_events();
        if (!g_fail) puts("blackhole4 events: OK");
        return !!g_fail;
    }
    pin_events();
    {
        char why[512];
        struct output wan = { .kind = &kind_interface };
        test_default = "wan0";
        revive_with_stderr(&wan, "wan0", why, sizeof(why));
        check("default роутера: предупреждение, без ifdown/ifup",
              strstr(why, "default роутера") && !cmd_seen("ifdown") && !cmd_seen("ifup"), 1);
        test_default = NULL;
        defaults_error = -1;
        revive_with_stderr(&wan, "wan0", why, sizeof(why));
        check("ошибка дампа main не разрешает ifdown", strstr(why, "проверить default") && !cmd_seen("ifdown"), 1);
        defaults_error = 0;
        gw_error = ENODATA;
        revive_with_stderr(&wan, "wan0", why, sizeof(why));
        check("без шлюза — не перезапускать", strstr(why, "нет шлюза") && !cmd_seen("ifdown"), 1);
        gw_error = 0;
    }
    {
        out_set_wg("lo");
        state_write("active", "wg lo 0\n");
        g_rules = RULES_WITH;
        g_routes = "default via 10.0.2.2 dev lo onlink\nblackhole default metric 65535\n";
        gw4 = "10.0.2.2";
        g_cmd_n = 0;
        failover_pass(&g_spec, &fo_store_files, 0, NULL, NULL);
        check("совпавший шлюз не переписываем", cmd_seen("route replace default"), 0);
        gw4 = "10.0.2.3";
        failover_pass(&g_spec, &fo_store_files, 0, NULL, NULL);
        check("DHCP сменил шлюз без смены устройства — перепривязка", cmd_seen("route replace default via 10.0.2.3 dev lo table 300"), 1);
        g_cmd_n = 0;
        gw_error = ENODATA;
        struct route_events events = {0};
        failover_pass(&g_spec, &fo_store_files, 0, route_event, &events);
        check("без шлюза — on_fail с причиной, без эха и перезапуска", events.failed &&
              !strcmp(events.why, "no_gateway") && cmd_seen("blackhole default table 300") &&
              !cmd_seen("icmp-probe") && !cmd_seen("ifdown"), 1);
        g_cmd_n = rule_deleted = rule_added = gw_error = 0;
        gw4 = NULL;
        g_rules = g_routes = "";
        state_rm("active");
        outs_reset();
        g_spec.out_n = 0;
    }
    /* Test sig_cleanup/cleanup_probe_rule indirectly by checking rule_deleted */
    cleanup_probe_rule();
    if (rule_deleted != 1) {
        fprintf(stderr, "FAIL: cleanup_probe_rule did not run ip rule del\n");
        return 1;
    }

    /* I-022: probe-rule снимается В НАЧАЛЕ прохода, а не только при завершении.
     * atexit/SIGTERM не покрывают SIGKILL и OOM-killer, поэтому проход обязан
     * прибрать за предыдущим процессом до того, как поставит своё правило.
     * Выходов нет — значит единственный `ip rule del` может прийти только из
     * уборки в начале, и его отсутствие означает регресс ровно этой строки. */
    rule_deleted = 0;
    /* Журнал команд сбрасывается: мок отвечает «нечего удалять» на ПОВТОРНЫЙ тот же
     * `rule del`, а уборка выше уже сделала точно такой же вызов. */
    g_cmd_n = 0;
    cmd_failover("/dev/null", 0);
    if (rule_deleted < 1) {
        fprintf(stderr, "FAIL: cmd_failover does not clean the stale probe rule up front\n");
        return 1;
    }

    facts_cases();

    /* 1. Устройство живое, имя не менялось, а в таблице blackhole (его оставил прошлый
     *    отказ или apply, не нашедший устройства). Сторож ОБЯЗАН вернуть маршрут: иначе
     *    ровно та неполадка с роутера — пинг идёт, каналы мертвы до перезапуска движка. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl lo\n");
    tick(RULES_WITH, "blackhole default \n");
    check("blackhole при живом устройстве — маршрут возвращён",
          cmd_seen("ip route replace default dev lo table 300"), 1);

    /* 1a. Смена маршрута обязана СНЯТЬ установленные соединения этого выхода.
     *
     * Замер на живом роутере (10.8.1.87, OpenWrt 25.12): при включённой выгрузке потоков
     * пакеты установленного соединения идут мимо нашей цепочки разметки — она видит 2-7
     * пакетов вместо одиннадцати тысяч, — и смена маршрута такому соединению безразлична:
     * в одном прогоне из трёх поток продолжал идти на 613-666 Мбит/с через таблицу, где уже
     * лежал запрет. То есть on_fail=drop для установленных соединений не гарантия.
     *
     * Лечится тем же приёмом, что у mwan3: записи conntrack с нашей меткой снимаются, и
     * следующий пакет соединения проходит обычным путём — то есть заново получает решение.
     * Возможно это стало только с `ct mark set mark` в правиле: до него запись conntrack про
     * выход не знала ничего (mark=0), и снять «соединения этого выхода» было нельзя. */
    check("смена маршрута снимает соединения выхода",
          cmd_seen("conntrack -D --mark 1048576/267386880"), 1);
    check("внешнему conntrack предшествует попытка через ctnetlink",
          cmd_seen("ctnl evict 1048576/267386880"), 1);

    /* 1b. Тот же проход, но ctnetlink ответил. Снимает сам движок — строго по метке выхода с
     *     маской движка, — а внешний conntrack не зовётся вовсе: в образе Android его нет, и
     *     попытка запуска была бы лишним fork на каждой смене выхода. */
    g_ctnl_ret = 0;
    out_set("lo", FAIL_DROP);
    state_write("active", "vl lo\n");
    tick(RULES_WITH, "blackhole default \n");
    check("ctnetlink ответил — соединения сняты самим движком",
          cmd_seen("ctnl evict 1048576/267386880"), 1);
    check("ctnetlink ответил — внешний conntrack не зовётся", cmd_seen("conntrack"), 0);
    g_ctnl_ret = -1;

    /* 2. Правило fwmark снято (так поступает apply_failed при on_fail=direct/zapret, и
     *    вернуть его было некому). Устройство живое, имя не менялось. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl lo\n");
    tick(RULES_LEGACY, "default dev lo scope link\n");
    check("снятое правило fwmark — возвращено",
          cmd_seen("ip rule add fwmark 0x00100000/0x0ff00000 table 300"), 1);
    /* Прежняя форма без маски (до R-094) больше не снимается (I-541): её не ставит ни одна
     * версия давно, а вслепую снимать правило по метке без маски нельзя. */
    check("прежняя форма без маски не трогается",
          cmd_seen("ip rule del fwmark 0x00100000/0xffffffff"), 0);
    check("  и никогда без маски", cmd_seen("ip rule del fwmark 0x00100000 table"), 0);

    /* 3. Таблица пуста: ядро вычистило маршрут вместе с TUN умершего процесса. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl lo\n");
    tick(RULES_WITH, "");
    check("пустая таблица — маршрут возвращён",
          cmd_seen("ip route replace default dev lo table 300"), 1);

    /* 4. Состояние в порядке — сторож не трогает НИЧЕГО. Иначе каждая минута означала бы
     *    flush таблицы живого выхода (то есть провал помеченного трафика на время
     *    перезаписи) и строку в журнале без новостей. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl lo\n");
    tick(RULES_WITH, "default dev lo scope link \n");
    check("целое состояние — маршрут не переписывается",
          cmd_seen("ip route replace default dev lo table 300"), 0);
    check("целое состояние — правило не переписывается", rule_added, 0);
    check("целое состояние — таблица не сбрасывается",
          cmd_seen("ip route flush table 300"), 0);

    /* 5. Живых устройств нет (устройства с таким именем не существует), об отказе уже
     *    сообщали (active хранит «-»), но в таблице кто-то оставил маршрут на мёртвое
     *    устройство — например, клиент туннеля поднялся и привязал таблицу к себе, а
     *    сам туннель не отвечает. При on_fail=drop запрет обязан вернуться.
     *
     *    Метка перезапуска пишется заранее: без неё revive ждёт устройство десять
     *    секунд, и стенд стоял бы это время впустую — проверяется здесь не ожидание. */
    out_set("nodev0", FAIL_DROP);
    state_write("active", "vl -\n");
    {
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%ld\n", (long)time(NULL));
        state_write("restart-nodev0", stamp);
    }
    tick(RULES_WITH, "default dev nodev0 scope link\n");
    check("мёртвый выход с маршрутом — запрет возвращён",
          cmd_seen("ip route replace blackhole default table 300"), 1);

    /* 6. То же, но состояние уже соответствует on_fail=drop: ни команд, ни строк. */
    out_set("nodev0", FAIL_DROP);
    state_write("active", "vl -\n");
    {
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%ld\n", (long)time(NULL));
        state_write("restart-nodev0", stamp);
    }
    tick(RULES_WITH, "blackhole default\n");
    check("мёртвый выход с запретом — ничего не делается",
          cmd_seen("ip route replace blackhole default table 300"), 0);
    check("мёртвый выход с запретом — таблица не сбрасывается",
          cmd_seen("ip route flush table 300"), 0);

    /* 7. Привязка отказала (I-110). Устройство отвечает, имя сменилось — сторож зовёт
     *    bind_device, а `ip route replace default dev lo table 300` не проходит: устройство
     *    исчезло между проверкой и привязкой, нет прав. В таблице осталось прежнее (здесь —
     *    ничего), а пустая таблица — это не «нет пути», а «ищи дальше»: помеченный пакет
     *    проваливается в следующую таблицу и уходит НАПРЯМУЮ, то есть ровно туда, куда его
     *    не пускали. При on_fail=drop обязан встать запрет. Ровно это решение принято в
     *    apply_routing (src/daemon/apply.c) — здесь оно обязано совпадать. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl -\n");
    g_route_add_fails = 1;
    tick(RULES_WITH, "");
    g_route_add_fails = 0;
    check("отказ привязки при on_fail=drop — таблица не остаётся пустой",
          cmd_seen("ip route replace blackhole default table 300"), 1);

    /* 8. Тот же отказ при on_fail=direct: запрет ставить НЕЛЬЗЯ — выход и объявлял, что
     *    при неудаче трафик идёт напрямую. Проверяется, что правка не подменила
     *    заявленный режим отказа заодно. */
    out_set("lo", FAIL_DIRECT);
    state_write("active", "vl -\n");
    g_route_add_fails = 1;
    tick(RULES_WITH, "");
    g_route_add_fails = 0;
    check("отказ привязки при on_fail=direct — запрет не ставится",
          cmd_seen("ip route replace blackhole default table 300"), 0);
    /* Пустая таблица при on_fail=direct уводит пакет в main — напрямую. Значит и бит «не
     * для zapret» ему больше не положен: трафик упавшего выхода обязан идти как обычный
     * трафик роутера, через общий обход (см. out_failopen_capable в spec.h). */
    check("отказ привязки при on_fail=direct — выход отмечен «пущен напрямую»",
          cmd_seen("nft add element inet steer failopen { 0x00100000 }"), 1);

    /* 9. Привязка прошла — запрета быть не должно ни при каком on_fail. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl -\n");
    tick(RULES_WITH, "");
    check("успешная привязка — запрет не ставится",
          cmd_seen("ip route replace blackhole default table 300"), 0);
    check("успешная привязка — маршрут поставлен",
          cmd_seen("ip route replace default dev lo table 300"), 1);
    /* Выход снова несёт трафик сам — отметка «пущен напрямую» снимается, иначе его
     * туннельные пакеты разбирал бы общий обход. */
    check("успешная привязка — отметка «пущен напрямую» снята",
          cmd_seen("nft delete element inet steer failopen { 0x00100000 }"), 1);
    check("успешная привязка — отметка не ставится",
          cmd_seen("nft add element inet steer failopen"), 0);

    /* 9a. Выход мёртв, on_fail=direct, а правило fwmark на месте (его вернул apply, который
     *     пересоздал таблицу с ПУСТЫМ набором failopen). Сверка обязана снять правило и
     *     заново отметить выход — иначе после каждого «Применить» трафик упавшего выхода
     *     снова шёл бы мимо общего обхода до его подъёма. */
    out_set("nodev0", FAIL_DIRECT);
    state_write("active", "vl -\n");
    {
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%ld\n", (long)time(NULL));
        state_write("restart-nodev0", stamp);
    }
    tick(RULES_WITH, "");
    check("мёртвый выход direct с правилом — правило снято",
          cmd_seen("ip rule del fwmark 0x00100000/0x0ff00000 table 300"), 1);
    check("мёртвый выход direct с правилом — выход отмечен «пущен напрямую»",
          cmd_seen("nft add element inet steer failopen { 0x00100000 }"), 1);
    check("повторная сверка direct сохраняет соединения",
          cmd_seen("ctnl evict") + cmd_seen("conntrack -D"), 0);
    state_write("active", "vl nodev0\n");
    tick(RULES_WITH, "");
    check("первый отказ direct снимает соединения", cmd_seen("ctnl evict"), 1);
    /* То же при on_fail=drop: напрямую ничего не идёт, отметка снимается, а не ставится. */
    out_set("nodev0", FAIL_DROP);
    state_write("active", "vl -\n");
    {
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%ld\n", (long)time(NULL));
        state_write("restart-nodev0", stamp);
    }
    tick(RULES_WITH, "default dev nodev0 scope link\n");
    check("мёртвый выход drop — отметка «пущен напрямую» не ставится",
          cmd_seen("nft add element inet steer failopen"), 0);
    check("мёртвый выход drop — прежняя отметка снимается",
          cmd_seen("nft delete element inet steer failopen { 0x00100000 }"), 1);
    check("повторная сверка drop снимает соединения", cmd_seen("ctnl evict"), 1);

    /* 9b. ПЕРЕПРИВЯЗКА БЕЗ ОКНА. Прежде bind_device делал `ip rule del` → `ip rule add` и
     *     `ip route flush` → `ip route add`: между командами у помеченного трафика не было ни
     *     правила, ни маршрута, и он уходил по main — напрямую, мимо туннеля (на стенде так
     *     утекло рукопожатие WireGuard). Теперь: маршрут — одной заменой, прежнее снимается
     *     ПОСЛЕ неё; стоящее правило не снимается вовсе. Живая проверка того же — стенд
     *     tests/rebindleak.sh (поток помеченных пакетов во время перепривязок, в WAN — ноль). */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl old0\n");
    tick(RULES_WITH, "default dev old0 scope link \n10.9.0.0/24 dev old0 proto kernel scope link src 10.9.0.1 \n");
    check("перепривязка: таблица не сбрасывается", cmd_seen("ip route flush table 300"), 0);
    check("перепривязка: маршрут заменой",
          cmd_seen("ip route replace default dev lo table 300"), 1);
    check("перепривязка: прежний default снят",
          cmd_seen("ip route del default dev old0 table 300"), 1);
    check("перепривязка: и прочее в таблице снято",
          cmd_seen("ip route del 10.9.0.0/24 dev old0 table 300"), 1);
    check("перепривязка: прежнее снято ПОСЛЕ замены",
          cmd_at("ip route replace default dev lo table 300") <
          cmd_at("ip route del default dev old0 table 300"), 1);
    check("перепривязка: новый маршрут не снимается",
          cmd_seen("ip route del default dev lo"), 0);
    check("перепривязка: стоящее правило не снимается",
          cmd_seen("ip rule del fwmark 0x00100000/0x0ff00000"), 0);
    check("перепривязка: стоящее правило не дублируется", rule_added, 0);
    /* Правила нет (прежний отказ в режиме direct) — добавляется. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl old0\n");
    tick(RULES_LEGACY, "default dev old0 scope link \n");
    check("правила нет — добавлено",
          cmd_seen("ip rule add fwmark 0x00100000/0x0ff00000 table 300"), 1);
    check("правила нет — форма с маской не снимается",
          cmd_seen("ip rule del fwmark 0x00100000/0x0ff00000"), 0);
    check("правила нет — маршрут раньше правила",
          cmd_at("ip route replace default dev lo table 300") <
          cmd_at("ip rule add fwmark 0x00100000/0x0ff00000 table 300"), 1);
    check("прежняя форма без маски не снимается",
          cmd_seen("ip rule del fwmark 0x00100000/0xffffffff"), 0);
    /* Прежней формы в дампе нет — снимать нечего, и вслепую ничего не снимается. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl old0\n");
    tick(RULES_WITHOUT, "default dev old0 scope link \n");
    check("прежней формы нет — ни одного снятия правила выхода", cmd_seen("ip rule del fwmark"), 0);
    /* Две копии правила (ip rule add дубликатов не проверяет) — снимается ровно лишняя, по её
     * приоритету; первая остаётся, новой не добавляется. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl old0\n");
    tick("0:\tfrom all lookup local\n"
         "32763:\tfrom all fwmark 0x100000/0xff00000 lookup 300\n"
         "32764:\tfrom all fwmark 0x100000/0xff00000 lookup 300\n"
         "32766:\tfrom all lookup main\n", "default dev old0 scope link \n");
    check("две копии — снята вторая по приоритету",
          cmd_count("ip rule del fwmark 0x00100000/0x0ff00000 table 300 priority 32764"), 1);
    check("две копии — первая остаётся",
          cmd_seen("priority 32763"), 0);
    check("две копии — новой не добавлено", rule_added, 0);
    /* Имя таблицы из rt_tables.d вместо номера — правило всё равно наше (как в сверке). */
    {
        struct rule_copies c = rule_copies_of(
            "32764:\tfrom all fwmark 0x100000/0xff00000 lookup steer_vl\n"
            "32765:\tfrom all fwmark 0x100000/0xff00000 lookup 305\n"
            "32766:\tfrom all fwmark 0x100000 lookup 300\n", 0x100000, 300);
        check("копии: имя таблицы — наше, чужой номер и форма без маски — нет", c.n, 1);
        rule_copies_free(&c);
    }
    /* Копий больше прежнего предела (8) и правило длиннее прежних 512 байт: считаются все. */
    {
        char many[4096] = "";
        size_t o = 0;
        for (int i = 0; i < 20; i++)
            o += (size_t)snprintf(many + o, sizeof(many) - o,
                "%d:\tfrom all fwmark 0x100000/0xff00000 lookup 300\n", 32000 + i);
        struct rule_copies c = rule_copies_of(many, 0x100000, 300);
        check("копии: 20 верных копий — все посчитаны (раньше не больше 8)", c.n, 20);
        check("копии: приоритет последней копии записан", c.n == 20 ? (int)c.pref[19] : -1, 32019);
        rule_copies_free(&c);
        char longl[2048];
        o = (size_t)snprintf(longl, sizeof(longl), "32764:\tfrom 10.0.0.0/8 ");
        for (int i = 0; i < 40; i++)
            o += (size_t)snprintf(longl + o, sizeof(longl) - o, "iif eth%d ", i);
        snprintf(longl + o, sizeof(longl) - o, "fwmark 0x100000/0xff00000 lookup 300\n");
        c = rule_copies_of(longl, 0x100000, 300);
        check("копии: правило длиннее 512 байт — копия найдена", c.n, 1);
        rule_copies_free(&c);
    }
    /* Отказ при on_fail=drop: запрет — заменой, а не сбросом и добавлением (между ними
     * таблица пуста и помеченное уходит напрямую). */
    out_set("nodev0", FAIL_DROP);
    state_write("active", "vl nodev0\n");
    {
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%ld\n", (long)time(NULL));
        state_write("restart-nodev0", stamp);
    }
    tick(RULES_WITH, "default dev nodev0 scope link \n");
    check("отказ drop: таблица не сбрасывается", cmd_seen("ip route flush table 300"), 0);
    check("отказ drop: запрет заменой",
          cmd_seen("ip route replace blackhole default table 300"), 1);
    check("отказ drop: мёртвый default снят после запрета",
          cmd_at("ip route replace blackhole default table 300") <
          cmd_at("ip route del default dev nodev0 table 300"), 1);
    check("отказ drop: правило не снимается",
          cmd_seen("ip rule del fwmark 0x00100000/0x0ff00000"), 0);

    /* 9c. ЗАПАСНОЙ ЗАПРЕТ у выхода с on_fail=drop: ставится ПЕРВЫМ при привязке и не
     *     снимается прополкой таблицы; у direct — снимается. Исчезни устройство (помощник
     *     умер, awg пересоздаётся) — ядро вычистит маршрут в него, а запрет останется, и
     *     помеченное не утечёт в main. Живая проверка — сценарий 5 tests/rebindleak.sh. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl old0\n");
    tick(RULES_WITH, "default dev old0 scope link \nblackhole default metric 65535 \n");
    check("drop: запасной запрет ставится",
          cmd_seen("ip route replace blackhole default metric 65535 table 300"), 1);
    check("drop: запасной запрет — раньше маршрута",
          cmd_at("ip route replace blackhole default metric 65535 table 300") <
          cmd_at("ip route replace default dev lo table 300"), 1);
    check("drop: прополка запасной запрет не снимает",
          cmd_seen("ip route del blackhole default metric 65535"), 0);
    out_set("lo", FAIL_DIRECT);
    state_write("active", "vl old0\n");
    tick(RULES_WITH, "default dev old0 scope link \nblackhole default metric 65535 \n");
    check("direct: запасной запрет не ставится",
          cmd_seen("ip route replace blackhole default metric"), 0);
    check("direct: оставшийся от drop запасной запрет снят",
          cmd_seen("ip route del blackhole default metric 65535 table 300"), 1);
    /* Маршрутизация цела, а запасного запрета нет (таблицу ставил движок до него) — он
     * возвращается одной командой, без перепривязки и без снятия соединений. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl lo\n");
    tick(RULES_WITH, "default dev lo scope link \n");
    check("целая таблица без запасного запрета — запрет возвращён",
          cmd_seen("ip route replace blackhole default metric 65535 table 300"), 1);
    check("  без перепривязки", cmd_seen("ip route replace default dev"), 0);
    check("  и без снятия соединений", cmd_seen("ctnl evict"), 0);
    /* Отказ drop, в таблице один запасной запрет (устройство исчезло, ядро вычистило маршрут) —
     * трафик и так стоит, сторож ничего не переписывает. */
    out_set("nodev0", FAIL_DROP);
    state_write("active", "vl -\n");
    {
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%ld\n", (long)time(NULL));
        state_write("restart-nodev0", stamp);
    }
    tick(RULES_WITH, "blackhole default metric 65535 \n");
    check("отказ drop на запасном запрете — таблица не трогается",
          cmd_seen("ip route replace"), 0);

    /* Контроль к проверке 1a: на тике, где состояние целое и менять нечего, соединения
     * трогать НЕЛЬЗЯ. Снятие записи установленного соединения — это разрыв закачки для
     * человека; делать это раз в минуту «на всякий случай» хуже самой болезни. */
    out_set("lo", FAIL_DROP);
    state_write("active", "vl lo\n");
    tick(RULES_WITH, "default dev lo scope link\n");
    check("целое состояние — соединения не снимаются",
          cmd_seen("conntrack -D"), 0);
    check("целое состояние — и через ctnetlink тоже", cmd_seen("ctnl evict"), 0);

    /* Первая привязка прохода (записи сторожа нет: старт демона, apply с новым выходом), а таблицу
     * в то же устройство уже поставил apply: маршрут не меняется — соединения не снимаются. Снятие
     * здесь убивало долгие соединения, где сервер пишет первым после молчания (SSE): его ответ без
     * записи conntrack обратно не развернуть (tests/nestlong.sh). */
    out_set("lo", FAIL_DROP);
    state_write("active", "");
    tick(RULES_WITH, "default dev lo scope link \nblackhole default metric 65535 \n");
    check("первая привязка в то же устройство — маршрут ставится",
          cmd_seen("ip route replace default dev lo table 300"), 1);
    check("  а соединения не снимаются", cmd_seen("ctnl evict") + cmd_seen("conntrack -D"), 0);
    /* Контроль к контролю: таблица уже в том же устройстве, но привязка отказала (устройство ушло
     * между проверкой и привязкой), и сторож сбросил таблицу (direct) или поставил запрет (drop):
     * трафик выхода больше не идёт в прежнее устройство — соединения снимаются, как при смене. */
    out_set("lo", FAIL_DIRECT);
    state_write("active", "");
    g_route_add_fails = 1;
    tick(RULES_WITH, "default dev lo scope link \nblackhole default metric 65535 \n");
    g_route_add_fails = 0;
    check("отказ привязки в то же устройство (direct) — таблица сброшена", cmd_seen("ip route flush table 300"), 1);
    check("  и соединения сняты", cmd_seen("ctnl evict") + cmd_seen("conntrack -D") > 0, 1);
    out_set("lo", FAIL_DROP);
    state_write("active", "");
    g_route_add_fails = 1;
    tick(RULES_WITH, "default dev lo scope link \nblackhole default metric 65535 \n");
    g_route_add_fails = 0;
    check("отказ привязки в то же устройство (drop) — запрет, и соединения сняты",
          cmd_seen("ip route replace blackhole default table 300") && cmd_seen("ctnl evict") > 0, 1);
    /* Контроль: первая привязка, а таблица вела в другое устройство — снимаются. */
    out_set("lo", FAIL_DROP);
    state_write("active", "");
    tick(RULES_WITH, "default dev old0 scope link \nblackhole default metric 65535 \n");
    check("первая привязка, таблица вела в другое устройство — соединения сняты",
          cmd_seen("ctnl evict 1048576/267386880"), 1);

    /* 10. Мера здоровья принадлежит УСТРОЙСТВУ, а не виду выхода, который его назвал.
     *
     * Устройство туннеля, названное в `devices` выхода kind=interface, проверялось пробой
     * назвавшего — то есть ICMP. Через VLESS-туннель ICMP не проходит принципиально, и
     * живая локация в пуле объявлялась мёртвой на первом же проходе: трафик уходил к
     * следующему кандидату или, при on_fail=drop по умолчанию, в blackhole — на полностью
     * исправном туннеле и молча. Регресса этой правки не видно ни в одной другой проверке:
     * стенду настоящий пинг подменён моком, который всегда отвечает «дошло», поэтому здесь
     * проверяется не приговор, а то, что ICMP для такого устройства НЕ ЗАПРАШИВАЛСЯ вовсе. */
    out_set_pool("lo");
    state_write("active", "hub lo\n");
    tick(RULES_WITH, "default dev lo scope link\n");
    check("устройство туннеля в пуле не проверяется пингом", cmd_seen("icmp-probe"), 0);
    check("устройство туннеля в пуле не заводит правило пробы", cmd_seen("table 299"), 0);
    check("пул привязан к устройству владельца",
          cmd_seen("ip route replace default dev lo table 301"), 1);
    check("живой пул не получает запрет",
          cmd_seen("ip route replace blackhole default table 301"), 0);

    /* 11. То же для оживления. Устройство vless и xsteer создаёт наш процесс, netifd про
     *     него не знает, и ifdown/ifup по нему — «Interface … not found» раз в минуту и
     *     ничего больше. Решение по виду НАЗВАВШЕГО выхода приводило сюда ровно этот
     *     холостой цикл, от которого выход kind=vless уже избавлен. */
    out_set_pool("nodev1");
    state_write("active", "pool -\nhub -\n");
    tick(RULES_WITH, "blackhole default\n");
    check("мёртвое устройство туннеля в пуле не перезапускается через ifdown",
          cmd_seen("ifdown"), 0);
    check("мёртвый пул получает запрет",
          cmd_seen("ip route replace blackhole default table 301"), 1);

    /* 12. Какое устройство выхода считать НЫНЕШНИМ вне процесса сторожа.
     *
     * Поле `device` объявлено активным устройством, но заполнял его только сторож и только
     * у себя внутри. apply, status и diag читают спеку своим процессом, и там в `device`
     * лежал первый кандидат — предпочтение, а не факт. Итог был виден у пула: сторож увёл
     * трафик на запасное устройство, а интерфейс рисовал основное с «up: false» и «выход
     * pool: устройства nodev0 нет», то есть поломку на работающем выходе; apply при этом
     * возвращал таблицу на неработающее устройство и при on_fail=drop ставил запрет.
     *
     * Проверяется здесь именно порядок ответа, потому что ошибиться можно в каждой из трёх
     * ступеней по отдельности. */
    {
        outs_reset();
        g_spec.out_n = 1;
        snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "pool");
        g_spec.out[0].kind = OUT_INTERFACE;
        g_spec.out[0].on_fail = FAIL_DROP;
        g_spec.out[0].mark = 0x100000;
        g_spec.out[0].table = 300;
        out_pool(&g_spec.out[0], "nodev0", "lo");

        /* Запись сторожа названа кандидатом и устройство на месте — берётся она. */
        snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", "nodev0");
        state_write("active", "pool lo\n");
        outputs_adopt_active(&g_spec);
        check("активное устройство берётся из записи сторожа",
              strcmp(g_spec.out[0].device, "lo"), 0);

        /* Записи нет вовсе: сторож ещё не проходил. Первый СУЩЕСТВУЮЩИЙ кандидат — то же
         * самое, к чему привяжет таблицу apply, и рассказывать надо о нём. */
        {
            char path[160];
            snprintf(path, sizeof(path), "%s/active", g_dir);
            unlink(path);
        }
        snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", "nodev0");
        outputs_adopt_active(&g_spec);
        check("без записи — первый существующий кандидат",
              strcmp(g_spec.out[0].device, "lo"), 0);

        /* Запись устарела: названное устройство больше не кандидат этого выхода (человек
         * переписал список). Идти по ней значило бы привязать таблицу к устройству, которого
         * в настройке нет вовсе. */
        snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", "nodev0");
        state_write("active", "pool lo0old\n");
        outputs_adopt_active(&g_spec);
        check("устаревшая запись не берётся",
              strcmp(g_spec.out[0].device, "lo"), 0);

        /* Отказ выхода записан как «-»: активного устройства нет. Существующих кандидатов
         * тоже нет — оставляем как было, и apply честно доложит отказ, а при on_fail=drop
         * поставит запрет. Гадать тут нечем и незачем. */
        {
            struct output *m1 = spec_out(&g_spec, grp(&g_spec.out[0])->members[1]);
            snprintf(m1->device, sizeof(m1->device), "%s", "nodev1");
        }
        snprintf(g_spec.out[0].device, sizeof(g_spec.out[0].device), "%s", "nodev0");
        state_write("active", "pool -\n");
        outputs_adopt_active(&g_spec);
        check("живых кандидатов нет — устройство не подменяется",
              strcmp(g_spec.out[0].device, "nodev0"), 0);
    }

    /* Уборка: файлы состояния и папка. */
    {
        char path[160];
        const char *names[] = { "active", "restart-nodev0", "restart-nodev1",
                                "restart-lo", NULL };
        for (int i = 0; names[i]; i++) {
            snprintf(path, sizeof(path), "%s/%s", g_dir, names[i]);
            unlink(path);
        }
        rmdir(g_dir);
    }

    /* ---- состояние прочитать не удалось --------------------------------------
     *
     * Самый дорогой промах сверки: если дамп правил пуст (нет `ip`, busybox не понял ключ,
     * отказал popen), то «разъехалось» будет ВСЕГДА — и сторож каждую минуту сносил бы
     * привязку живого выхода и поднимал заново, то есть сам устраивал бы провал трафика раз
     * в минуту. Пустой вывод `ip rule show` на живой коробке невозможен: там всегда лежат
     * три правила ядра. Поэтому пустота означает «спросить не получилось», и трогать ничего
     * нельзя. */
    {
        struct route_facts f = route_facts_of("", "", 0x1000000, 100);
        check("непрочитанное состояние: помечено как неизвестное", f.known, 0);
        struct route_facts g = route_facts_of("0:\tfrom all lookup local\n", "", 0x1000000, 100);
        check("пустая таблица при читаемых правилах: состояние известно", g.known, 1);
        check("пустая таблица при читаемых правилах: правила нашего нет", g.rule, 0);
        check("пустая таблица при читаемых правилах: таблица пуста", g.table, TBL_EMPTY);
    }

    /* ---- сторож не обещает подъём, которого не будет ---------------------------
     *
     * Снято с живого роутера. У выхода стоял `node: 31`, а в подписке было двадцать девять
     * узлов, и сторож писал «должен подняться заново через procd; жду» каждые пять минут —
     * часами. Ждать там нечего: номер вне подписки, procd поднимает клиента, тот выходит с
     * тем же отказом, и так до правки числа человеком. Строка «жду» обещает работу, которой
     * не будет, и этим она хуже молчания: по ней человек ждёт вместе со сторожем.
     *
     * Проверяется и поведение, и слова. Поведение — по числу ожиданий: обычная ветка ждёт
     * десятью шагами, эта не ждёт вовсе. Слова — потому что весь смысл правки в них: приговор
     * обязан назвать оба числа, иначе он снова отправит человека не туда. */
    {
        struct output o = {0};
        snprintf(o.name, sizeof(o.name), "vl");
        o.kind = OUT_VLESS;
        o.on_fail = FAIL_DROP;
        g_rules = "";
        g_routes = "";

        /* Приговора нет — прежнее поведение: сказать, что молчит, и подождать procd. */
        char dir[] = "/tmp/failovermatch.XXXXXX";
        char *d = mkdtemp(dir);
        steer_set_state_dir(d ? d : "/tmp");
        g_probe_stub = (struct probe_status){ PROBE_NONE, 0, 0, 0, "" };
        g_slept = 0;
        char err[4096] = "";
        int rc = revive_with_stderr(&o, "vlA", err, sizeof(err));
        check("нет приговора: сторож ждёт procd", g_slept, 10);
        check("нет приговора: возврат 0", rc, 0);
        check("нет приговора: сказано, что ждём", strstr(err, "жду") != NULL, 1);

        /* Ни один узел не ответил — ждать по-прежнему осмысленно: узлы есть, следующая
         * попытка procd может застать один из них живым. */
        g_probe_stub = (struct probe_status){ PROBE_FAILED, 0, 29, 0, "" };
        g_slept = 0;
        rc = revive_with_stderr(&o, "vlB", err, sizeof(err));
        check("узлы не ответили: сторож всё равно ждёт", g_slept, 10);

        /* А номер вне подписки не исправится сам никогда. */
        g_probe_stub = (struct probe_status){ PROBE_NO_SUCH_NODE, 31, 29, 0, "" };
        g_slept = 0;
        rc = revive_with_stderr(&o, "vlC", err, sizeof(err));
        check("номер вне подписки: не ждём вовсе", g_slept, 0);
        check("номер вне подписки: возврат 0", rc, 0);
        check("номер вне подписки: «жду» не обещаем", strstr(err, "жду") == NULL, 1);
        check("номер вне подписки: назван выбранный номер", strstr(err, "31") != NULL, 1);
        check("номер вне подписки: названо число пригодных", strstr(err, "29") != NULL, 1);
        check("номер вне подписки: сказано, что сам не поднимется",
              strstr(err, "сам не поднимется") != NULL, 1);

        if (d) {
            char path[512];
            for (const char *dev = "vlA"; dev; dev = !strcmp(dev, "vlA") ? "vlB"
                                              : !strcmp(dev, "vlB") ? "vlC" : NULL) {
                snprintf(path, sizeof(path), "%s/restart-%s", d, dev);
                unlink(path);
            }
            rmdir(d);
        }
        steer_set_state_dir("/tmp");
    }

    /* ---- гистерезис возврата на предпочтительное устройство --------------------------
     *
     * Живой роутер: пул из двух устройств, предпочтение (vpref) — флаки-узел, подхватывается
     * пробой на один тик и снова падает. Без гистерезиса трафик прыгал vpref↔vspare каждую
     * минуту, каждый прыжок — до минуты мёртвого трафика. С STEER_FAILOVER_HYST=3 возврат на
     * vpref происходит лишь после трёх подряд здоровых тиков; уход с упавшего — сразу. */
    setenv("STEER_FAILOVER_HYST", "3", 1);
    failover_hyst_reset_for_test();
    g_health_probe = hyst_health;
    out_set_two();
    /* Свежий каталог состояния: предыдущий тест свой удалил и увёл каталог состояния в /tmp, а
     * state_write пишет в g_dir. Держим оба на одном каталоге. */
    snprintf(g_dir, sizeof(g_dir), "/tmp/failovermatch-hyst-XXXXXX");
    if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
    steer_set_state_dir(g_dir);
    {
        char dev[32];
        /* Старт: оба здоровы — берём предпочтение. */
        g_h_first = 1; g_h_second = 1;
        state_write("active", "vl - 0\n");
        tick(RULES_WITH, "default dev vpref \n");
        active_dev(dev, sizeof(dev));
        check("оба здоровы — трафик на предпочтении", !strcmp(dev, "vpref"), 1);

        /* Предпочтение упало — уходим на запас СРАЗУ, без задержки. */
        g_h_first = 0; g_h_second = 1;
        tick(RULES_WITH, "default dev vpref \n");
        active_dev(dev, sizeof(dev));
        check("предпочтение упало — уход на запас немедленный", !strcmp(dev, "vspare"), 1);

        /* Предпочтение мелькнуло здоровым один тик — НЕ возвращаемся (держим запас). */
        g_h_first = 1; g_h_second = 1;
        tick(RULES_WITH, "default dev vspare \n");
        active_dev(dev, sizeof(dev));
        check("предпочтение ожило на 1 тик — держим запас", !strcmp(dev, "vspare"), 1);

        /* Второй здоровый тик — всё ещё держим (порог 3). */
        tick(RULES_WITH, "default dev vspare \n");
        active_dev(dev, sizeof(dev));
        check("два тика здоровья — всё ещё запас", !strcmp(dev, "vspare"), 1);

        /* Третий подряд здоровый тик — возвращаемся на предпочтение. */
        tick(RULES_WITH, "default dev vspare \n");
        active_dev(dev, sizeof(dev));
        check("три тика подряд — возврат на предпочтение", !strcmp(dev, "vpref"), 1);

        /* Мелькание не копится: два здоровых, падение, снова два — возврата нет. */
        g_h_first = 0; g_h_second = 1;
        tick(RULES_WITH, "default dev vpref \n");   /* ушли на запас */
        g_h_first = 1;
        tick(RULES_WITH, "default dev vspare \n");   /* тик 1 */
        tick(RULES_WITH, "default dev vspare \n");   /* тик 2 */
        g_h_first = 0;
        tick(RULES_WITH, "default dev vspare \n");   /* провал — счётчик сброшен */
        g_h_first = 1;
        tick(RULES_WITH, "default dev vspare \n");   /* снова тик 1 */
        active_dev(dev, sizeof(dev));
        check("прерванный ряд не копится — по-прежнему запас", !strcmp(dev, "vspare"), 1);

        /* Порог 0 (STEER_FAILOVER_HYST=0) — прежнее поведение: возврат сразу. */
        setenv("STEER_FAILOVER_HYST", "0", 1);
        failover_hyst_reset_for_test();
        g_h_first = 1; g_h_second = 1;
        state_write("active", "vl vspare 0\n");
        tick(RULES_WITH, "default dev vspare \n");
        active_dev(dev, sizeof(dev));
        check("порог 0 — возврат наверх сразу", !strcmp(dev, "vpref"), 1);
    }
    g_health_probe = NULL;

    /* ---- туннель xsteer, поднятый netifd, судится по СВОЕМУ файлу состояния ----------
     *
     * Снято с живого роутера (10.8.1.1): интерфейс `xs0` с proto xsteer, его устройство
     * `xs-xs0`, `ping 8.8.8.8 -I xs-xs0` идёт, а выход, в пул которого это устройство
     * записано, стоит на запасном туннеле и не переключается.
     *
     * ПРИЧИНА, КОТОРУЮ ЗАКРЫВАЕТ ЭТОТ СТЕНД. Особое обращение с xsteer (не пинговать наружу,
     * не звать ifdown/ifup) висело на `o->kind == OUT_XSTEER`, то есть на ВИДЕ ВЫХОДА. Но
     * splify2 поднимает туннель не выходом спеки, а обычным интерфейсом netifd
     * (splify2/files/lib/netifd/proto/xsteer.sh), и в спеке такой туннель — просто имя
     * устройства в пуле выхода kind=interface. Вида xsteer там нет нигде, поэтому сторож
     * судил исправный туннель пингом наружу (хаб полной звезды не обязан выпускать в
     * интернет) и «чинил» его ifdown по имени УСТРОЙСТВА, которого netifd не знает:
     * интерфейс зовётся xs0, устройство — xs-xs0.
     *
     * Признак здесь тот же, что у splify2 в методе xsteer_state: файл состояния, который
     * пишет сам клиент. Приставка «xs-» в признак не годится — это умолчание настройки
     * (device_name), а не правило. */
    {
        snprintf(g_dir, sizeof(g_dir), "/tmp/failovermatch-xs-XXXXXX");
        if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
        const char *xd = g_dir;
        steer_set_state_dir(g_dir);
        g_rules = "";
        g_routes = "";
        g_spec.out_n = 0;                    /* выхода kind=xsteer в спеке НЕТ — и не должно быть */

        struct output o = {0};
        snprintf(o.name, sizeof(o.name), "wg0");
        o.kind = OUT_INTERFACE;         /* ровно так splify2 и описывает такой туннель */
        o.on_fail = FAIL_DROP;
        snprintf(o.device, sizeof(o.device), "lo");
        o.mark = 0x100000;
        o.table = 300;

        char xs[512];
        snprintf(xs, sizeof(xs), "%s/xsteer-lo.json", xd);

        /* Файла нет: устройство не наше, и приговор прежний — проба ICMP. Эта проверка
         * стоит здесь затем, чтобы правка не отменила обычный путь заодно. */
        g_cmd_n = 0;
        device_healthy_for(&g_spec, &o, "lo");
        check("без файла состояния — обычная проба пингом", cmd_seen("icmp-probe -I lo"), 1);
        check("  с правилом пробы", cmd_seen("probe-rule from lo table 299"), 1);

        /* Файл свежий и говорит «поднят». Пинговать наружу нельзя: у хаба полной звезды
         * маршрута в интернет может не быть вовсе, и пинг объявил бы мёртвым работающий
         * туннель, а при on_fail=drop сторож поставил бы ему blackhole. */
        state_write("xsteer-lo.json",
                    "{\"schema\":1,\"out\":\"lo\",\"up\":true,\"handshake_age\":3}\n");
        g_cmd_n = 0;
        check("файл говорит «поднят» — устройство живо", device_healthy_for(&g_spec, &o, "lo"), 1);
        check("файл говорит «поднят» — наружу не пингуем", cmd_seen("icmp-probe"), 0);

        /* Файл свежий и говорит «не поднят» — приговор его, а не пинга: клиент знает про
         * рукопожатие с хабом то, чего пинг не знает. */
        state_write("xsteer-lo.json",
                    "{\"schema\":1,\"out\":\"lo\",\"up\":false,\"handshake_age\":-1}\n");
        g_cmd_n = 0;
        check("файл говорит «не поднят» — устройство мертво", device_healthy_for(&g_spec, &o, "lo"), 0);
        check("файл говорит «не поднят» — наружу тоже не пингуем", cmd_seen("icmp-probe"), 0);

        /* Файл устарел: писавшего процесса нет. Врать в сторону «сломано» здесь дороже
         * всего — при on_fail=drop это blackhole, — поэтому приговор отдаётся наличию
         * устройства, как и у выхода kind=xsteer. */
        {
            struct timespec ts[2];
            ts[0].tv_sec = ts[1].tv_sec = time(NULL) - 600;
            ts[0].tv_nsec = ts[1].tv_nsec = 0;
            if (utimensat(AT_FDCWD, xs, ts, 0) != 0) { perror("utimensat"); return 1; }
        }
        check("файл устарел — судим по наличию устройства", device_healthy_for(&g_spec, &o, "lo"), 1);

        /* И «починка»: ifdown по имени устройства netifd отвечает «Interface not found» —
         * интерфейс зовётся иначе. Сторожу здесь делать нечего, кроме как подождать. */
        state_write("xsteer-lo.json",
                    "{\"schema\":1,\"out\":\"lo\",\"up\":false,\"handshake_age\":-1}\n");
        g_cmd_n = 0;
        g_slept = 0;
        {
            char err[4096] = "";
            int rc = revive_with_stderr(&o, "lo", err, sizeof(err));
            check("xsteer от netifd: ifdown не зовётся", cmd_seen("ifdown"), 0);
            check("xsteer от netifd: ifup не зовётся", cmd_seen("ifup"), 0);
            check("xsteer от netifd: сторож ждёт", g_slept, 10);
            check("xsteer от netifd: возврат 0", rc, 0);
        }

        {
            char path[600];
            snprintf(path, sizeof(path), "%s/restart-lo", xd);
            unlink(path);
            unlink(xs);
            snprintf(path, sizeof(path), "%s/active", xd);
            unlink(path);
            rmdir(xd);
        }
        steer_set_state_dir("/tmp");
    }

    if (g_fail) {
        fprintf(stderr, "failovermatch: провалено проверок: %d\n", g_fail);
        return 1;
    }

    /* ---- ВТОРАЯ ОСЬ: выбор по замеру задержки ---------------------------------------
     *
     * До запуска 65 сторож отвечал только на «жив ли»: `devices` — порядок предпочтения, и
     * брался первый здоровый. Задержку мерил vless-probe, но его число не участвовало ни в
     * одном решении, только показывалось в таблице.
     *
     * Проверяется, что режим не сваливается ни в одну из двух крайностей: не игнорирует
     * замер (иначе он бесполезен) и не отменяет порядок человека (иначе включение режима
     * означало бы «мой список больше ничего не значит»).
     *
     * Здоровье обоих кандидатов держим единицей — ось здоровья проверена выше. */
    {
        setenv("STEER_FAILOVER_HYST", "0", 1);
        failover_hyst_reset_for_test();
        g_health_probe = hyst_health;
        g_latency_probe = lat_probe;
        g_h_first = g_h_second = 1;
        out_set_two();
        grp(&g_spec.out[0])->pick = PICK_LATENCY;
        snprintf(g_dir, sizeof(g_dir), "/tmp/failovermatch-lat-XXXXXX");
        if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
        steer_set_state_dir(g_dir);
        char dev[32];

        g_ms_first = 200; g_ms_second = 20;
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: уходим на заметно более быстрый запас", !strcmp(dev, "vspare"), 1);

        g_ms_first = 15; g_ms_second = 90;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: возвращаемся, когда предпочтение быстрее", !strcmp(dev, "vpref"), 1);

        /* Разница В ПРЕДЕЛАХ ДОПУСКА порядок не отменяет: 40 против 20 при допуске 50 —
         * это «не хуже», и решает список человека. Без этой ветки сторож дёргал бы
         * устройство на каждом дрожании, а смена устройства — это смена выходного адреса
         * и обрыв соединений через прежнее. */
        g_ms_first = 40; g_ms_second = 20;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: разница внутри допуска решается порядком", !strcmp(dev, "vpref"), 1);

        grp(&g_spec.out[0])->lat_tolerance_ms = 10;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: свой допуск делает ту же разницу значимой", !strcmp(dev, "vspare"), 1);
        grp(&g_spec.out[0])->lat_tolerance_ms = -1;     /* не задан — умолчание 50 */

        /* И ОБРАТНАЯ СТОРОНА ДОПУСКА: с текущего не уходим ради выигрыша внутри него.
         *
         * Это ОТДЕЛЬНАЯ ветка, а не та же: перебор кандидатов идёт по порядку и берёт
         * первого, кто не хуже лучшего на допуск, то есть при свободном выборе побеждает
         * предпочтение. Но когда трафик УЖЕ идёт через запас, «предпочтение чуть лучше» не
         * повод его двигать — смена устройства это смена выходного адреса и обрыв
         * соединений. Проверка ставится потому, что мутация ветки прошла незамеченной:
         * прежние проверки все шли из состояния «текущее и есть предпочтительное», где
         * ветка не исполняется вовсе.
         *
         * Сначала уводим трафик на запас настоящей разницей, потом делаем предпочтение
         * лучше В ПРЕДЕЛАХ допуска и ждём, что остались на запасе. */
        g_ms_first = 300; g_ms_second = 20;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: подготовка — трафик на запасе", !strcmp(dev, "vspare"), 1);
        g_ms_first = 20; g_ms_second = 40;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: с текущего не уходим ради выигрыша внутри допуска",
              !strcmp(dev, "vspare"), 1);
        /* А ради выигрыша БОЛЬШЕ допуска — уходим. */
        g_ms_first = 20; g_ms_second = 400;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: ради выигрыша больше допуска уходим", !strcmp(dev, "vpref"), 1);

        /* Здоровье СТАРШЕ замера: самый быстрый, но мёртвый, не выбирается. */
        g_ms_first = 5; g_ms_second = 300;
        g_h_first = 0; g_h_second = 1;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: мёртвый быстрый не выбирается", !strcmp(dev, "vspare"), 1);
        g_h_first = 1;

        /* Ни одного замера — режим молча становится прежним, по порядку. Ровно так выглядит
         * выход kind=xsteer, который не меряется никогда. */
        g_ms_first = -1; g_ms_second = -1;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: без замеров выбор по порядку", !strcmp(dev, "vpref"), 1);

        /* ДОПУСК 0 — НАСТОЯЩИЙ НОЛЬ. Раньше 0 читался как «не задан» и подменялся умолчанием 50:
         * человек, поставивший 0, чтобы выбирался строго самый быстрый, получал первого, пока
         * разница меньше 50 мс («самый быстрый» не работает — один первый живой). 40 против 20 —
         * в умолчании «не хуже», при допуске 0 — значимо. */
        g_ms_first = 40; g_ms_second = 20;
        grp(&g_spec.out[0])->lat_tolerance_ms = 0;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: допуск 0 — самый быстрый строго, а не умолчание 50", !strcmp(dev, "vspare"), 1);
        /* И уходим с текущего на любое улучшение: допуск 0 не держит его ради «почти равных». */
        g_ms_first = 19; g_ms_second = 20;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: допуск 0 — уходим с текущего и на выигрыш в 1 мс", !strcmp(dev, "vpref"), 1);
        grp(&g_spec.out[0])->lat_tolerance_ms = -1;
        g_ms_first = 40; g_ms_second = 20;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("замер: допуск не задан — умолчание 50 держит текущего", !strcmp(dev, "vpref"), 1);

        /* САМЫЙ БЫСТРЫЙ УПАЛ — берётся следующий по замеру, а не первый живой по порядку. Запись
         * замеров ещё свежая и называет упавшего лучшим; прежде выбор тут же упирался в его
         * здоровье и сваливался на первого живого (самого медленного из троих) до следующего
         * круга замера — то есть до interval. */
        {
            outs_reset();
            g_spec.out_n = 1;
            snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "vl");
            g_spec.out[0].kind = OUT_INTERFACE;
            g_spec.out[0].on_fail = FAIL_DROP;
            g_spec.out[0].mark = 0x100000;
            g_spec.out[0].table = 300;
            out_pool3(&g_spec.out[0], "vpref", "vspare", "vthird");
            grp(&g_spec.out[0])->pick = PICK_LATENCY;
            g_h_first = g_h_second = g_h_third = 1;
            g_ms_first = 300; g_ms_second = 5; g_ms_third = 100;
            unlink_lat();
            cmd_failover(NULL, 0);
            active_dev(dev, sizeof(dev));
            check("три устройства: самый быстрый выбран", !strcmp(dev, "vspare"), 1);
            g_h_second = 0;                         /* он упал; замеры в записи прежние */
            cmd_failover(NULL, 0);
            active_dev(dev, sizeof(dev));
            check("три устройства: самый быстрый упал — следующий по замеру, не первый по порядку",
                  !strcmp(dev, "vthird"), 1);
            g_h_third = 0;                          /* и следующий упал — остаётся единственный живой */
            cmd_failover(NULL, 0);
            active_dev(dev, sizeof(dev));
            check("три устройства: быстрые упали — остаётся единственный живой",
                  !strcmp(dev, "vpref"), 1);
            g_h_first = g_h_second = g_h_third = 1;
            g_ms_third = -1;
            outs_reset();
            out_set_two();
            grp(&g_spec.out[0])->pick = PICK_LATENCY;
        }

        grp(&g_spec.out[0])->pick = PICK_ORDER;
        g_ms_first = 500; g_ms_second = 5;
        unlink_lat();
        cmd_failover(NULL, 0);
        active_dev(dev, sizeof(dev));
        check("без режима замер не влияет", !strcmp(dev, "vpref"), 1);

        g_latency_probe = NULL;
        g_health_probe = NULL;
    }

    /* ---- only и exclude группы: страна ЖИВОГО узла члена из файла состояния его туннеля ----
     * Файл — состояния выхода плагина (steer-api.md, 2.2): <state>/plugin/<id>/<выход>.status.json.
     * Члены здесь — выходы, которые ведёт помощник плагина (owner — они сами, plugin_out_state). */
    {
        char d[] = "/tmp/failovermatch-cc-XXXXXX";
        if (!mkdtemp(d)) { perror("mkdtemp"); return 1; }
        steer_set_state_dir(d);
        struct { const char *tag, *out, *body; } F[] = {
            { "vless", "nl", "\"node_cc\":\"NL\"" },                        /* только заявленная */
            { "vless", "ru", "\"node_cc\":\"NL\",\"geo_cc\":\"RU\"" },      /* выход виден из другой страны */
            { "hysteria2", "de", "\"node_cc\":\"PL\"" },
            { "proxy", "nf", "\"up\":true" },                               /* страны у узла нет */
        };
        for (size_t i = 0; i < sizeof(F) / sizeof(F[0]); i++) {
            char path[300];
            snprintf(path, sizeof(path), "%s/plugin", d);
            mkdir(path, 0755);
            snprintf(path, sizeof(path), "%s/plugin/%s", d, F[i].tag);
            mkdir(path, 0755);
            snprintf(path, sizeof(path), "%s/plugin/%s/%s.status.json", d, F[i].tag, F[i].out);
            FILE *f = fopen(path, "w");
            fprintf(f, "{\"pid\":%ld,%s}\n", (long)getpid(), F[i].body);
            fclose(f);
        }
        struct output m[5], go;
        memset(m, 0, sizeof(m));
        const char *mn[5] = { "nl", "ru", "de", "nf", "gone" };
        const char *mp[5] = { "vless", "vless", "hysteria2", "proxy", "vless" };
        for (int i = 0; i < 5; i++) {
            snprintf(m[i].name, sizeof(m[i].name), "%s", mn[i]);
            m[i].owner_plugin = mp[i];
            m[i].owner_out = mn[i];
        }
        memset(&go, 0, sizeof(go));
        go.kind = OUT_GROUP;
        group_cfg_init(&go.grp);
        struct spec cs={.out=m,.out_n=5};
        struct exit_view *v=exit_views(&cs);
        const char *source;
        check("страна из имени", !strcmp(exit_country(v,&source),"NL") && !strcmp(source,"node"),1);
        check("замер важнее флага", !strcmp(exit_country(v+1,&source),"RU") && !strcmp(source,"exit"),1);
        check("замер устройства", !strcmp(exit_country(v+2,&source),"DE") && !strcmp(source,"exit"),1);
        int all = 1;
        for (int i = 0; i < 5; i++) all &= fog_cc_allowed(&go, v+i);
        check("без only и exclude группа берёт всех", all, 1);
        char only[2][3] = { "NL", "DE" }, ex[1][3] = { "RU" };
        go.grp.ccsel.only = only;
        go.grp.ccsel.only_n = 2;
        check("only [NL, DE]: берутся nl, de; ru (фактически RU), без страны и без файла — нет",
              fog_cc_allowed(&go, v+0) && !fog_cc_allowed(&go, v+1) && fog_cc_allowed(&go, v+2) &&
              !fog_cc_allowed(&go, v+3) && !fog_cc_allowed(&go, v+4), 1);
        go.grp.ccsel.only_n = 0;
        go.grp.ccsel.cc = ex;
        go.grp.ccsel.cc_n = 1;
        check("exclude [RU]: нет только ru; без страны и без файла — берутся",
              fog_cc_allowed(&go, v+0) && !fog_cc_allowed(&go, v+1) && fog_cc_allowed(&go, v+2) &&
              fog_cc_allowed(&go, v+3) && fog_cc_allowed(&go, v+4), 1);
        exit_views_free(v,5);
        strcpy(measured,"RU");
        v=exit_views(&cs);
        check("смена выхода без перезапуска",fog_cc_allowed(&go,v+2),0);
        /* Развёрнутая WARP-группа: есть две страны, но родителю нужна выбранная. */
        unsigned kids[]={0,1}; unsigned char alive[]={1,1};
        m[4].kind=OUT_GROUP; m[4].owner_plugin="warpbox"; group_cfg_init(&m[4].grp);
        m[4].grp.members=kids; m[4].grp.members_n=2; m[4].grp.alive=alive; m[4].grp.cur=1;
        check("WARP: страна выбранного, а не первого члена",exit_leaf(&cs,v,m+4,NULL)==v+1,1);
        alive[1]=0;
        check("WARP: не использовать страну умершего члена",exit_leaf(&cs,v,m+4,NULL)==NULL,1);
        exit_views_free(v,5);
        char pth[200];
        const char *rm[] = { "vless-nl", "vless-ru", "hy2-de", "proxy-nf", NULL };
        for (int i = 0; rm[i]; i++) { snprintf(pth, sizeof(pth), "%s/%s", d, rm[i]); unlink(pth); }
        rmdir(d);
        steer_set_state_dir(g_dir);
    }

    /* ---- сомнение: молчание устройства, которое несёт трафик ---------------------------------
     *
     * Снято с живого роутера: выход `wg0` (kind: interface, единственное устройство — туннель
     * AmneziaWG, on_fail: drop), через него идёт долгий поток UDP (голос). Поток «сам» рвался и
     * возвращался. Сторож перезапускал туннель по ОДНОМУ проходу без ответа: один эхо-запрос на
     * адрес, два потерянных пакета — и ifdown/ifup устройства, на которое ведёт таблица выхода;
     * вернувшийся маршрут (или вставший запрет) снимал ещё и записи conntrack. Так же кончался
     * короткий провал канала провайдера: проход через 5 с после события сети застаёт WAN ещё
     * лежащим, туннель молчит — и перезапускается исправный туннель.
     *
     * Устройство стенда — lo (есть и «поднято»), проба ICMP — шов с ответом стенда, счётчик
     * принятого и путь наружу — швы, ifdown/ifup и маршруты — журнал команд. */
    {
        char dev[32], rec[64];
        snprintf(g_dir, sizeof(g_dir), "/tmp/failovermatch-doubt-XXXXXX");
        if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
        steer_set_state_dir(g_dir);
        g_health_probe = NULL;
#define WG_ROUTES "default dev lo scope link \nblackhole default metric 65535 \n"
#define WG_RESET(active) do { \
            state_rm("doubt-wg"); state_rm("restart-lo"); state_rm("groups"); \
            state_write("active", active); \
            g_icmp_ok = 0; g_icmp_after_ifup = 0; g_up = 1; g_rx = -1; g_slept = 0; \
        } while (0)

        out_set_wg("lo");
        WG_RESET("wg lo 0\n");
        g_spec.out[0].verdict_ttl = 180;
        g_icmp_ok = 1;
        g_rules = RULES_WITH;
        g_routes = WG_ROUTES;
        strict_gate_pass(FO_HS_DOWN);
        active_get("wg", dev, sizeof(dev));
        check("strict: отзыв допуска сразу снимает живое устройство", !strcmp(dev, "-"), 1);
        check("strict: нет перезапуска при географическом отказе", cmd_seen("ifdown") + cmd_seen("ifup"), 0);
        check("strict: старые соединения члена сняты", !!(cmd_seen("ctnl evict") || cmd_seen("conntrack -D")), 1);
        g_routes = "blackhole default\n";
        strict_gate_pass(FO_HS_UNKNOWN);
        active_get("wg", dev, sizeof(dev));
        check("strict: неизвестная страна и рабочий ICMP не дают допуска", !strcmp(dev, "-"), 1);
        strict_gate_pass(FO_HS_UP);
        active_get("wg", dev, sizeof(dev));
        check("strict: новый допуск возвращает маршрут", !strcmp(dev, "lo"), 1);

        /* (а) Один проход без ответа: ни перезапуска, ни снятия соединений, ни запрета — выход
         *     остаётся на устройстве, серия записана. */
        out_set_wg("lo");
        WG_RESET("wg lo 0\n");
        tick(RULES_WITH, WG_ROUTES);
        check("сомнение: один проход без ответа — интерфейс не перезапускается",
              cmd_seen("ifdown") + cmd_seen("ifup"), 0);
        check("сомнение: один проход без ответа — соединения не снимаются",
              cmd_seen("ctnl evict") + cmd_seen("conntrack -D"), 0);
        check("сомнение: один проход без ответа — таблица не переписывается",
              cmd_seen("ip route replace"), 0);
        active_get("wg", dev, sizeof(dev));
        check("сомнение: один проход без ответа — выход остаётся на устройстве", !strcmp(dev, "lo"), 1);
        state_read("doubt-wg", rec, sizeof(rec));
        check("сомнение: серия записана (первый проход из трёх)", !strncmp(rec, "lo 1 ", 5), 1);
        /* Ответ пришёл — сомнения нет, запись стёрта, и снова ничего не тронуто. */
        g_icmp_ok = 1;
        tick(RULES_WITH, WG_ROUTES);
        state_read("doubt-wg", rec, sizeof(rec));
        check("сомнение: ответившая проба стирает серию", rec[0] == '\0', 1);
        check("сомнение: ответившая проба — ничего не тронуто", touched(), 0);
        /* Серия — ПОДРЯД: два провала, ответ, два провала — приговора нет. */
        {
            int t = 0;
            const int ok[] = { 0, 0, 1, 0, 0 };
            for (size_t i = 0; i < sizeof(ok) / sizeof(*ok); i++) {
                g_icmp_ok = ok[i];
                tick(RULES_WITH, WG_ROUTES);
                t += touched();
            }
            check("сомнение: прерванная серия не копится — выход не тронут", t, 0);
        }

        /* (б) Три прохода подряд без ответа, счётчик принятого стоит: на третьем — оживление
         *     (ifdown, потом ifup, десять шагов ожидания), не ожило — on_fail и снятие
         *     соединений, как и раньше. */
        out_set_wg("lo");
        WG_RESET("wg lo 0\n");
        g_rx = 5000;
        tick(RULES_WITH, WG_ROUTES);
        check("серия: первый проход — выход не тронут", touched(), 0);
        tick(RULES_WITH, WG_ROUTES);
        check("серия: второй проход — выход не тронут", touched(), 0);
        check("серия: до приговора шагов ожидания нет", g_slept, 0);
        g_cmd_hook = NULL;
        tick(RULES_WITH, WG_ROUTES);
        g_cmd_hook = run_quiet;
        check("срок ifdown, мс", down_ms, 25000);
        check("срок ifup, мс", up_ms, 25000);
        check("серия: третий проход — интерфейс перезапущен",
              cmd_seen("ifdown lo") && cmd_seen("ifup lo"), 1);
        check("серия: ifdown раньше ifup", cmd_at("ifdown lo") < cmd_at("ifup lo"), 1);
        check("серия: после перезапуска — десять шагов ожидания", g_slept, 10);
        check("серия: не ожил — запрет on_fail=drop",
              cmd_seen("ip route replace blackhole default table 300"), 1);
        check("серия: не ожил — соединения выхода сняты", cmd_seen("ctnl evict 1048576/267386880"), 1);
        active_get("wg", dev, sizeof(dev));
        check("серия: не ожил — выход записан в отказе", !strcmp(dev, "-"), 1);
        state_read("doubt-wg", rec, sizeof(rec));
        check("серия: приговор стирает запись сомнения", rec[0] == '\0', 1);
        /* Проба по двум молчащим адресам занимает шесть секунд. */
        out_set_wg("lo");
        WG_RESET("wg -\n");
        slow_probe = 1;
        tick(RULES_WITH, "blackhole default\n");
        check("оживление: время проб входит в десять секунд", g_slept, 2);
        slow_probe = 0;
        probe_elapsed = 0;

        out_set_wg("lo");
        g_spec.out[0].kind = OUT_XSTEER;
        WG_RESET("wg -\n");
        strict_gate_pass(FO_HS_STOPPED);
        check("оживление: завершившегося помощника поднимет супервизор", g_slept, 0);
        state_read("restart-lo", rec, sizeof(rec));
        check("оживление: не ставим отметку перезапуска за супервизор", rec[0], 0);

        struct kind_ops iface = *OUT_INTERFACE;
        iface.helper = test_helper;
        out_set_wg("lo");
        g_spec.out[0].kind = &iface;
        WG_RESET("wg -\n");
        tick(RULES_WITH, "blackhole default\n");
        check("оживление: обфускатор перезапущен", cmd_seen("ubus call service"), 1);
        check("оживление: параметры обфускатора освобождены", helper_allocs, 0);
        /* То же, но после перезапуска туннель отвечает: выход остаётся на устройстве, запрета
         * нет, а маршрут в таблице цел — соединения не снимаются. */
        out_set_wg("lo");
        WG_RESET("wg lo 0\n");
        g_rx = 5000;
        g_icmp_after_ifup = 1;
        tick(RULES_WITH, WG_ROUTES);
        tick(RULES_WITH, WG_ROUTES);
        check("серия с оживлением: до третьего прохода выход не тронут", touched(), 0);
        tick(RULES_WITH, WG_ROUTES);
        check("серия с оживлением: третий проход — интерфейс перезапущен", cmd_seen("ifdown lo"), 1);
        check("серия с оживлением: запрета нет",
              cmd_seen("ip route replace blackhole default table 300"), 0);
        active_get("wg", dev, sizeof(dev));
        check("серия с оживлением: выход на устройстве", !strcmp(dev, "lo"), 1);

        /* (в) Проба молчит, а устройство ПРИНИМАЕТ: счётчик растёт от прохода к проходу —
         *     туннель жив, перезапуска нет, сколько бы проходов ни молчал ICMP. Первый проход
         *     сравнивать не с чем — он первый в серии; дальше рост серию сбрасывает. */
        out_set_wg("lo");
        WG_RESET("wg lo 0\n");
        g_rx = 1000;
        {
            int t = 0;
            for (int i = 0; i < 8; i++) {
                tick(RULES_WITH, WG_ROUTES);
                t += touched();
                g_rx += 4000;
            }
            check("принимает трафик: восемь проходов без ответа ICMP — выход не тронут", t, 0);
        }
        active_get("wg", dev, sizeof(dev));
        check("принимает трафик: выход остаётся на устройстве", !strcmp(dev, "lo"), 1);
        state_read("doubt-wg", rec, sizeof(rec));
        check("принимает трафик: серия сброшена", !strncmp(rec, "lo 0 ", 5), 1);
        /* Счётчик встал — серия идёт с начала: два прохода ещё без приговора, третий — оживление. */
        g_rx -= 4000;
        tick(RULES_WITH, WG_ROUTES);
        check("трафик встал: первый проход серии — выход не тронут", touched(), 0);
        tick(RULES_WITH, WG_ROUTES);
        check("трафик встал: второй проход серии — выход не тронут", touched(), 0);
        tick(RULES_WITH, WG_ROUTES);
        check("трафик встал: третий проход серии — интерфейс перезапущен", cmd_seen("ifdown lo"), 1);

        /* (г) У самого роутера нет маршрута по умолчанию: туннель молчит, потому что молчит
         *     провайдер. Ни перезапуска, ни отказа, серия не считается — сколько бы это ни
         *     длилось; путь вернулся — серия идёт с начала. */
        out_set_wg("lo");
        WG_RESET("wg lo 0\n");
        g_up = 0;
        g_rx = 5000;
        {
            int t = 0;
            for (int i = 0; i < 5; i++) {
                tick(RULES_WITH, WG_ROUTES);
                t += touched();
            }
            check("нет пути наружу: пять проходов без ответа — выход не тронут", t, 0);
        }
        active_get("wg", dev, sizeof(dev));
        check("нет пути наружу: выход остаётся на устройстве", !strcmp(dev, "lo"), 1);
        g_up = 1;
        tick(RULES_WITH, WG_ROUTES);
        tick(RULES_WITH, WG_ROUTES);
        check("путь наружу вернулся: два прохода — ещё без приговора", touched(), 0);
        tick(RULES_WITH, WG_ROUTES);
        check("путь наружу вернулся: третий проход без ответа — оживление", cmd_seen("ifdown lo"), 1);
        /* Выход уже в отказе, пути наружу нет: оживление не делается и отметка перезапуска не
         * тратится — иначе вернувшийся провайдер застал бы оживление запрещённым на 300 с. */
        out_set_wg("lo");
        WG_RESET("wg -\n");
        g_up = 0;
        tick(RULES_WITH, "blackhole default \n");
        check("в отказе без пути наружу: интерфейс не перезапускается",
              cmd_seen("ifdown") + cmd_seen("ifup"), 0);
        state_read("restart-lo", rec, sizeof(rec));
        check("в отказе без пути наружу: отметка перезапуска не потрачена", rec[0] == '\0', 1);
        /* Путь есть — выход в отказе оживляется сразу, как и раньше: трафика через него нет. */
        g_up = 1;
        tick(RULES_WITH, "blackhole default \n");
        check("в отказе с путём наружу: оживление сразу, без серии", cmd_seen("ifdown lo"), 1);

        /* (д) Чего сомнение не меняет. Устройства нет вовсе — сомневаться не в чем: отказ и
         *     попытка оживления в том же проходе. */
        out_set_wg("nodev0");
        WG_RESET("wg nodev0 0\n");
        state_rm("restart-nodev0");
        tick(RULES_WITH, "default dev nodev0 scope link \n");
        check("устройства нет: оживление в том же проходе", cmd_seen("ifdown nodev0"), 1);
        check("устройства нет: on_fail в том же проходе",
              cmd_seen("ip route replace blackhole default table 300"), 1);
        state_rm("restart-nodev0");
        /* Пул: текущее устройство существует и молчит, запасное отвечает — уход на запасное в
         * том же проходе, без серии и без перезапуска. Запасным служит любое второе поднятое
         * устройство машины (команды только записываются); нет такого — проверка пропускается. */
        g_spare_dev[0] = '\0';
        {
            DIR *d = opendir("/sys/class/net");
            struct dirent *de;
            while (d && (de = readdir(d)) != NULL)
                if (de->d_name[0] != '.' && strcmp(de->d_name, "lo") != 0 &&
                    strlen(de->d_name) < sizeof(g_spare_dev) && device_present(de->d_name)) {
                    snprintf(g_spare_dev, sizeof(g_spare_dev), "%s", de->d_name);
                    break;
                }
            if (d) closedir(d);
        }
        if (g_spare_dev[0]) {
            outs_reset();
            g_spec.out_n = 1;
            snprintf(g_spec.out[0].name, sizeof(g_spec.out[0].name), "%s", "wg");
            g_spec.out[0].kind = OUT_INTERFACE;
            g_spec.out[0].on_fail = FAIL_DROP;
            g_spec.out[0].mark = 0x100000;
            g_spec.out[0].table = 300;
            out_pool(&g_spec.out[0], "lo", g_spare_dev);
            WG_RESET("wg lo 0\n");
            g_health_probe = spare_health;
            tick(RULES_WITH, WG_ROUTES);
            g_health_probe = NULL;
            active_get("wg", dev, sizeof(dev));
            check("пул: молчащее текущее, живое запасное — уход сразу", !strcmp(dev, g_spare_dev), 1);
            check("пул: уход на запасное — без перезапуска интерфейса",
                  cmd_seen("ifdown") + cmd_seen("ifup"), 0);
            state_read("doubt-wg", rec, sizeof(rec));
            check("пул: уход на запасное — серии нет", rec[0] == '\0', 1);
        } else {
            fprintf(stderr, "failovermatch: второго поднятого устройства нет — проверка ухода пула "
                            "на запасное при сомнении пропущена\n");
        }

        /* (е) Группа v2 из одного члена: член в сомнении — группа держится за него (уйти не на
         *     кого), её таблица не получает запрет, соединения группы не снимаются. Приговор
         *     члену на третьем проходе — отказ и члена, и группы. */
#define RULES_BOTH \
    "0:\tfrom all lookup local\n" \
    "32763:\tfrom all fwmark 0x200000/0xff00000 lookup 301\n" \
    "32764:\tfrom all fwmark 0x100000/0xff00000 lookup 300\n" \
    "32766:\tfrom all lookup main\n" \
    "32767:\tfrom all lookup default\n"
        out_set_wg_group();
        WG_RESET("");
        g_icmp_ok = 1;
        tick(RULES_BOTH, WG_ROUTES);                 /* оба привязаны, записи сторожа есть */
        active_get("all", dev, sizeof(dev));
        check("группа v2: подготовка — группа на устройстве члена", !strcmp(dev, "lo"), 1);
        g_icmp_ok = 0;
        g_rx = 5000;
        tick(RULES_BOTH, WG_ROUTES);
        check("группа v2: член в сомнении — никто не тронут", touched(), 0);
        active_get("all", dev, sizeof(dev));
        check("группа v2: член в сомнении — группа остаётся на нём", !strcmp(dev, "lo"), 1);
        tick(RULES_BOTH, WG_ROUTES);
        check("группа v2: второй проход серии — никто не тронут", touched(), 0);
        tick(RULES_BOTH, WG_ROUTES);
        check("группа v2: приговор члену — его интерфейс перезапущен", cmd_seen("ifdown lo"), 1);
        check("группа v2: приговор члену — запрет в таблице группы",
              cmd_seen("ip route replace blackhole default table 301"), 1);
        active_get("all", dev, sizeof(dev));
        check("группа v2: приговор члену — группа в отказе", !strcmp(dev, "-"), 1);

        g_icmp_ok = 1; g_icmp_after_ifup = 0; g_up = 1; g_rx = -1;
        {
            char path[160];
            const char *names[] = { "active", "groups", "doubt-wg", "doubt-all", "restart-lo",
                                    "restart-nodev0", "latency", NULL };
            for (int i = 0; names[i]; i++) {
                snprintf(path, sizeof(path), "%s/%s", g_dir, names[i]);
                unlink(path);
            }
            rmdir(g_dir);
        }
    }

    /* ---- via: отказ цели делает нерабочим и зависящий выход ------------------------------ */
    {
        char dev[32];
        g_health_probe = via_health;
        snprintf(g_dir, sizeof(g_dir), "/tmp/failovermatch-via-XXXXXX");
        if (!mkdtemp(g_dir)) { perror("mkdtemp"); return 1; }
        steer_set_state_dir(g_dir);
        /* Цель жива — оба выхода привязаны к своим устройствам. */
        g_outer_ok = 1;
        out_set_via();
        state_write("active", "");
        tick("", "");
        active_get("in", dev, sizeof(dev));
        check("via: цель жива — внутренний привязан", !strcmp(dev, "vin"), 1);
        check("via: цель жива — маршрут внутреннего в его устройство",
              cmd_seen("ip route replace default dev vin table 300"), 1);
        /* Цель легла — внутренний нерабочий, хотя его собственное устройство отвечает бы: его
         * on_fail (drop) встаёт в его таблицу, а его устройство даже не пробуется. */
        g_outer_ok = 0;
        g_in_probes = 0;
        out_set_via();
        tick("", "");
        active_get("in", dev, sizeof(dev));
        check("via: цель легла — внутренний нерабочий", !strcmp(dev, "-"), 1);
        check("via: цель легла — on_fail внутреннего (blackhole в его таблице)",
              cmd_seen("ip route replace blackhole default table 300"), 1);
        check("via: цель легла — внутренний не пробуется", g_in_probes, 0);
        check("via: цель легла — on_fail цели (direct: правило снято)",
              cmd_seen("ip rule del fwmark 0x00200000/0x0ff00000 table 301"), 1);
        /* Цель ожила — внутренний возвращается тем же проходом, без лишних тиков. */
        g_outer_ok = 1;
        out_set_via();
        tick("", "");
        active_get("in", dev, sizeof(dev));
        check("via: цель ожила — внутренний вернулся тем же проходом", !strcmp(dev, "vin"), 1);
        g_health_probe = NULL;
        char path[160];
        const char *names[] = { "active", "restart-vout", "restart-vin", NULL };
        for (int i = 0; names[i]; i++) {
            snprintf(path, sizeof(path), "%s/%s", g_dir, names[i]);
            unlink(path);
        }
        /* Группа из туннелей, записанная в спеке РАНЬШЕ членов: устройство она наследует от первого члена, а порт
         * слушателя — только у члена. Карта перенаправления TCP обязана вести и метку группы, и метку члена в порт
         * ЧЛЕНА; пока группа попадала в таблицу «устройство → порт», побеждала она, и TCP шёл в порт без слушателя. */
        {
            outs_reset();
            g_spec.out_n = 3;
            struct output *g = &g_spec.out[0], *m1 = &g_spec.out[1], *m2 = &g_spec.out[2];
            snprintf(g->name, sizeof(g->name), "%s", "zm_vpn");
            g->kind = OUT_GROUP;
            g->mark = 0x100000;
            g->on_fail = FAIL_DROP;
            group_cfg_init(&g->grp);
            g->grp.pick = PICK_MANUAL;
            snprintf(m1->name, sizeof(m1->name), "%s", "zmv_vless");
            m1->kind = OUT_VLESS;
            m1->mark = 0x200000;
            snprintf(m1->device, sizeof(m1->device), "%s", "zmv_vless");
            snprintf(m2->name, sizeof(m2->name), "%s", "zmv_hy2");
            m2->kind = OUT_VLESS;
            m2->mark = 0x300000;
            snprintf(m2->device, sizeof(m2->device), "%s", "zmv_hy2");
            struct err ge = {0};
            if (group_members_alloc(&g_spec, &g->grp, 2) != 0) { perror("group_members_alloc"); exit(1); }
            g->grp.members[g->grp.members_n++] = 1;
            g->grp.members[g->grp.members_n++] = 2;
            if (group_seal(&g_spec, g, &ge) != 0) { fprintf(stderr, "группа раньше членов: %s\n", ge.msg); exit(1); }
            /* Что у группы в живой спеке: устройство несущего члена и способности членов (так её видит демон). */
            snprintf(g->device, sizeof(g->device), "%s", "zmv_vless");
            g->grp.caps = kind_t_vless.caps;
            check("  у группы устройство члена и способность перенаправления (условие дефекта)",
                  !strcmp(g->device, "zmv_vless") && out_has_cap(g, KC_TCP_REDIR) && group_named(&g->grp), 1);
            tcp_redir_learn(&g_spec);
            check("группа раньше членов: порт устройства первого члена — порт члена, а не группы",
                  tcp_redir_port_of("zmv_vless"), out_tcp_port(m1));
            check("  порт члена и порт группы различны (иначе проверка ничего не ловит)",
                  out_tcp_port(m1) != out_tcp_port(g), 1);
            check("  второй член — свой порт", tcp_redir_port_of("zmv_hy2"), out_tcp_port(m2));
            outs_reset();
            tcp_redir_learn(&g_spec);
        }
        rmdir(g_dir);
        steer_set_state_dir("/tmp");
        if (g_fail) {
            fprintf(stderr, "failovermatch: провалено проверок: %d\n", g_fail);
            return 1;
        }
    }

    printf("OK\n");
    return 0;
}
