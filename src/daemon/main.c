/* steer — compile a channel spec into nftables rules and policy routing.
 *
 * Own table, not an fw4 include. Three reasons, all learned from splify:
 *   * an fw4 reload REPLACES table inet fw4, which drains every set living inside
 *     it — a separate `table inet steer` simply survives;
 *   * one `nft -f` is atomic: either the whole channel set applies or nothing does,
 *     with no window where a rule references a set that is not there yet;
 *   * uninstall is `nft delete table inet steer`, and nothing of ours can break
 *     someone else's firewall by being malformed.
 *
 * Precedence is expressed with `return` rather than a "mark is still zero" guard:
 * inside our own chain the first matching rule wins by construction, which is
 * exactly the ordered-channels semantics the spec promises.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <time.h>

#include "spec.h"
#include "awg.h"
#include "plugin.h"
#include "hwid.h"
#include "cli.h"
#include "srs.h"
#include "srsread.h"
#include "ctl.h"
#include "full_domain.h"
#include "daemon.h"
#include "groups.h"
#include "v2.h"
#include "fogroup.h"
#include "ctlcall.h"
#include "modcmd.h"

/* ПОДКОМАНДА ПРИ ЖИВОМ ДЕМОНЕ — ЕГО ОТВЕТОМ. status и diag подкомандой собирают тот же ответ, что
 * демон (status_answer, diag_emit), но без его памяти: хода перебора узлов vless (клиент с
 * трубой событий файлов probe-* не пишет), замеров групп latency (живут в памяти сторожа),
 * состояния помощников (отставленные пути моста tgws). Клиент steer и так идёт к демону, а
 * мимо него остаётся прямой вызов `steerd status` — так его делает rpcd на роутере. Поэтому
 * подкоманда сперва спрашивает демон ЭТИХ спеки и каталога состояния (version, как клиент) и
 * отдаёт его ответ байт в байт, а сама считает, только когда демона нет, он чужой или не
 * ответил.
 *
 * Сокет, а не запись демоном хода перебора в файл на tmpfs: файл закрыл бы один перебор узлов,
 * а память демона — это ещё замеры и помощники, и писать её в файл на каждое событие значило
 * бы держать вторую копию состояния, которая однажды разойдётся с первой. Цена сокета — два
 * коротких запроса к демону, который отвечает на них из памяти за миллисекунды.
 *
 * STEER_DAEMON_ASKED — клиент steer уже спрашивал демон и отдал команду движку, потому что тот
 * не ответил или чужой: спрашивать второй раз незачем (зависший демон стоил бы второго срока). */
static int ask_daemon(const char *line, const char *spec, const char *state_dir) {
    const char *asked = getenv("STEER_DAEMON_ASKED");
    if (asked && *asked) return -1;
    ctlcall_socket(NULL);
    return ctlcall_forward(line, spec, state_dir, 10);
}

int dnsd_main(int argc, char **argv, int (*retire)(pid_t));
int dnsd_retire_orphan(pid_t pid);
/* steer dns-probe — проверка DNS-серверов слоем апстримов резолвера (src/dnsd/dprobe.c). */
int dns_probe_main(int argc, char **argv);
void dns_probe_usage_flags(FILE *f);
int dns_resolve_main(int argc, char **argv);
void dns_resolve_usage_flags(FILE *f);

int cmd_failover(const char *spec, int verbose);
/* Свои флаги эти двое печатают сами — см. комментарии у объявлений. Справка по ним
 * склеивается из таблицы (что команда делает) и этих строк (чем ей управляют). */
void dnsd_usage_flags(FILE *out);
void aggregate_usage_flags(FILE *out);
/* Подпись таблицы доменных каналов: ею init-скрипт решает, хватит ли резолверу SIGHUP или
 * нужен перезапуск с пятисекундной паузой procd. Живёт в dnsd/table.c — там таблица. */
int dnsd_sig_print(const char *spec, FILE *out);
/* Та же таблица, которую демон шлёт резолверу трубой --table-fd (docs/architecture.md, раздел
 * 4а) — текстом в stdout, для стендов и ручной отладки. src/dnsd/tabfmt.c. */
void tabfmt_build(const struct spec *sp, FILE *out);
/* КОМАНДЫ, КОТОРЫХ В СБОРКЕ МОЖЕТ НЕ БЫТЬ (docs/architecture.md, раздел 2, правило 3).
 *
 * Модулей ядра больше нет: подкоманды протоколов и моста Telegram — плагинов (манифесты,
 * plugin_cmd_find). Здесь остался один хаб: он не модуль роутера, а отдельный архив для VPS
 * (профиль server).
 *
 * ЕДИНСТВЕННАЯ ПОДКОМАНДА «VLESS», КОТОРАЯ ОТВЕЧАЕТ БЕЗ МОДУЛЯ. Идентификатор роутера считает
 * src/tools/hwid.c, входящий в каждую сборку: читателей у него стало двое, и второй (телеметрия
 * splify2) работает на роутере, где расширенной части нет. Заглушки поэтому нет — есть
 * настоящая функция, объявленная в hwid.h. */
int cmd_xsteer_hub(const char *conf) __attribute__((weak));

static int no_hub(void) {
    /* ВТОРАЯ контрактная подстрока — «steer-hub». Она отличает «нужен другой пакет для
     * роутера» от «нужен артефакт для сервера», и без этого различия человека посылали бы
     * ставить steer-extended туда, где хаба всё равно не будет. */
    fprintf(stderr, "steer: хаб xsteer в этой сборке отсутствует — "
                    "он ставится на VPS из архива steer-hub\n");
    return 2;
}

int cmd_amnezia_import(const char *dir);
int aggregate_main(int argc, char **argv);

/* Менеджер плагинов (src/pluginmgr) — в steerd пакета steer-core, где есть HTTPS и проверка подписи.
 * Статическим сборкам без криптобиблиотеки (базовая, мини-сборка tgws, хаб, телефон) его не дают:
 * там команда отвечает отказом. */
int pm_main(int argc, char **argv) __attribute__((weak));
int pm_prefix_main(const char *prefix, int argc, char **argv) __attribute__((weak));
int pm_full_main(const char *,const char *,const char *,const char *,const char *) __attribute__((weak));
int pm_first_main(const char *,int,char **) __attribute__((weak));

static int no_plugin_mgr(void) {
    fprintf(stderr, "steer: менеджера плагинов в этой сборке нет — он в пакете steer-core\n");
    return 2;
}

/* Роль steer-tools (docs/architecture.md, раздел 2, «Процессы»): ссылка на steerd, и под этим
 * именем движок отвечает только на инструменты — то, что не трогает ни правил, ни демона и
 * нужно человеку и управляющему слою отдельно от движка. Отличается argv[0], а не сборкой: файл
 * один, и расходиться инструментам с движком негде. */
static const char *const TOOLS[] = {
    "fit", "srs-read", "sub-hwid", "dev-id", "xsteer-hub", "dnsd-table", NULL,
};

/* Программы плагинов, вкомпилированные в статический бинарник (телефон; src/plugkit, PK_PROGRAM): ядро
 * запускает их этим же бинарником с STEER_PK_BUILTIN=<id> (вкомпилированный плагин, kinds/plugin.h), а
 * под именем <id> (ссылка bin/<id> на бинарник) он — та же программа. В раскладке пакета их нет вовсе
 * (ссылки слабые). Имён протоколов ядро не знает: только раздел. */
struct pk_prog;
const struct pk_prog *pk_prog_find(const char *id) __attribute__((weak));
int pk_prog_run(const struct pk_prog *p, int argc, char **argv) __attribute__((weak));

static int tools_role(const char *argv0) {
    const char *b = strrchr(argv0, '/');
    return !strcmp(b ? b + 1 : argv0, "steer-tools");
}

static int is_tool(const char *cmd) {
    for (size_t i = 0; TOOLS[i]; i++)
        if (!strcmp(TOOLS[i], cmd)) return 1;
    return 0;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--supd-full-prefix") && strncmp(argv[i], "--supd-full-prefix=", 19)) continue;
        if (argc == 5 && i == 3 && !strcmp(argv[i], "--supd-full-prefix") &&
            !strcmp(argv[1], "daemon") && !strcmp(argv[2], "--supervise") && !tools_role(argv[0]))
            return supd_full_main(argv[4]);
        if (argc>=5 && i==1 && !strcmp(argv[i],"--supd-full-prefix") && !strcmp(argv[3],"plugin") &&
            (!strcmp(argv[4],"install-first") || !strcmp(argv[4],"confirm-first")) && !tools_role(argv[0]))
            return pm_first_main ? pm_first_main(argv[2],argc-4,argv+4) : no_plugin_mgr();
        if (argc==8 && i==1 && !strcmp(argv[i],"--supd-full-prefix") && !strcmp(argv[3],"plugin") && !tools_role(argv[0]))
            return pm_full_main ? pm_full_main(argv[2],argv[4],argv[5],argv[6],argv[7]) : no_plugin_mgr();
        fputs("steerd: daemon --supervise --supd-full-prefix PREFIX; "
              "либо --supd-full-prefix PREFIX plugin {remove,recover,inspect}-exact G BINDING TX,\n"
              "install-first TX ARCHIVE SHA256 TRUSTED_PUB HOST_SHA256 или confirm-first TX\n", stderr);
        return 2;
    }
    /* До platform, встроенных программ, поиска команд плагина и обращения к ctl. */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--managed-prefix") && strncmp(argv[i], "--managed-prefix=", 17)) continue;
        if (i != 1 || strcmp(argv[i], "--managed-prefix") || argc < 5 || strcmp(argv[3], "plugin") || tools_role(argv[0])) {
            fputs("steerd: требуется --managed-prefix /путь plugin <действие>; этот режим только для менеджера\n", stderr);
            return 2;
        }
        return pm_prefix_main ? pm_prefix_main(argv[2], argc-4, argv+4) : no_plugin_mgr();
    }
    if (pk_prog_find && pk_prog_run && argv[0]) {
        const char *bi = getenv("STEER_PK_BUILTIN");
        const struct pk_prog *p = bi && *bi ? pk_prog_find(bi) : NULL;
        /* Детям программы (ctl, steer) имя не передаётся: они — не она. */
        unsetenv("STEER_PK_BUILTIN");
        if (!p) {
            const char *b = strrchr(argv[0], '/');
            p = pk_prog_find(b ? b + 1 : argv[0]);
        }
        if (p) return pk_prog_run(p, argc, argv);
    }
    /* Платформа (src/platform/platform.h) — до всего остального (modcmd_platform_args): от неё зависят пути по умолчанию, справка и раскладка меток. */
    if (modcmd_platform_args(&argc, argv) != 0) return 2;
    plat();
    if (argc < 2) {
        cli_usage_short(stderr);
        return 2;
    }
    const char *cmd = argv[1];
    /* Подкоманды плагинов — свои программы, правил и демона не трогают: steer-tools их отдаёт тоже. */
    if (tools_role(argv[0]) && !is_tool(cmd) && !plugin_cmd_find(cmd) && strcmp(cmd, "help") && strcmp(cmd, "--help") &&
        strcmp(cmd, "-h") && strcmp(cmd, "version") && strcmp(cmd, "--version") &&
        strcmp(cmd, "-V")) {
        fprintf(stderr, "steer-tools: %s — не инструмент, а команда ядра: steer %s\n"
                        "       инструменты:", cmd, cmd);
        for (size_t i = 0; TOOLS[i]; i++) fprintf(stderr, " %s", TOOLS[i]);
        fputc('\n', stderr);
        return 2;
    }

    /* Справка и версия — до поиска команды: это не команды движка, а вопросы к нему.
     * Обе формы, и слово, и флаг: `steer --help` человек набирает не задумываясь, а
     * раньше получал «unknown command: --help» с кодом 2. */
    if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        if (argc > 2) {
            const struct plugin_cmd *pc = plugin_cmd_find(argv[2]);
            if (pc) {
                printf("steer %s — %s\n", pc->name, pc->help ? pc->help : "команда плагина");
                if (pc->usage) printf("\nИспользование:\n  steer %s %s\n", pc->name, pc->usage);
                printf("\nКоманда плагина %s.\n", pc->owner->id);
                return 0;
            }
            const struct cli_cmd *c = cli_lookup(argv[2]);
            if (!c) cli_unknown(argv[2]);
            cli_help(stdout, c);
        } else {
            cli_help(stdout, NULL);
        }
        return 0;
    }
    if (!strcmp(cmd, "version") || !strcmp(cmd, "--version") || !strcmp(cmd, "-V")) {
        if (argc > 2 && !strcmp(argv[2], "--json")) cli_version_json(stdout);
        else cli_version(stdout);
        return 0;
    }
    /* Флаг вместо команды. Отдельная строка, потому что «нет такой команды: --spec»
     * не объясняет, что именно не так с порядком слов. */
    if (cmd[0] == '-') {
        fprintf(stderr, "steer: флаги идут после команды, а не до неё: %s\n", cmd);
        fprintf(stderr, "       например: steer apply --spec %s\n"
                        "       список команд: steer help\n", plat()->spec_path);
        return 2;
    }

    /* Служебные подкоманды демона (apply-сверка, src/daemon/recon.c): их запускает только сам
     * демон, в справке и таблице команд их нет, и слова у них свои. */
    if (!strcmp(cmd, "apply-plan")) return cmd_apply_plan(argc - 2, argv + 2);
    if (!strcmp(cmd, "apply-commit")) return cmd_apply_commit(argc - 2, argv + 2);

    /* Подкоманда плагина (манифест, steer.commands): исполняется вместо этого процесса. Раньше
     * команд ядра — имя команды ядра плагин взять не может (plugin.c, resolve_conflicts). */
    {
        const struct plugin_cmd *pc = plugin_cmd_find(cmd);
        if (pc) return plugin_cmd_exec(pc, argc - 2, argv + 2);
    }

    const struct cli_cmd *c = cli_lookup(cmd);
    if (!c) cli_unknown(cmd);
    /* Просьба о справке перехватывается ДО разбора, одинаково для всех команд —
     * включая fit и dnsd, у которых свои парсеры аргументов. */
    if (cli_wants_help(argc - 2, argv + 2)) {
        cli_help(stdout, c);
        /* У команд со своим разбором список флагов знает только их парсер, поэтому
         * справка склеивается из двух половин. */
        if (c->passthru && strcmp(cmd, "plugin") != 0) {
            fputs("\nФлаги:\n", stdout);
            if (!strcmp(cmd, "fit")) aggregate_usage_flags(stdout);
            else if (!strcmp(cmd, "daemon") || !strcmp(cmd, "ctl-serve") || !strcmp(cmd, "ctl"))
                ctl_usage_flags(stdout);
            else if (!strcmp(cmd, "dns-probe")) dns_probe_usage_flags(stdout);
            else if (!strcmp(cmd, "resolve")) dns_resolve_usage_flags(stdout);
            else dnsd_usage_flags(stdout);
        }
        return 0;
    }

    /* У fit и dnsd свои аргументы, и общий разбор молча съел бы, например, --budget.
     * Такие команды помечены в таблице как passthru и получают argv как есть. */
    if (c->passthru) {
        if (!strcmp(cmd, "fit")) return aggregate_main(argc - 1, argv + 1);
        /* ctl-serve — прежнее имя демона, синоним daemon (таблица команд, src/cli/cli.c). */
        if (!strcmp(cmd, "daemon") || !strcmp(cmd, "ctl-serve"))
            return ctl_serve_main(argc - 2, argv + 2);
        if (!strcmp(cmd, "ctl")) return ctl_client_main(argc - 2, argv + 2);
        if (!strcmp(cmd, "dns-probe")) return dns_probe_main(argc - 2, argv + 2);
        if (!strcmp(cmd, "resolve")) return dns_resolve_main(argc - 2, argv + 2);
        if (!strcmp(cmd, "plugin")) return pm_main ? pm_main(argc - 2, argv + 2) : no_plugin_mgr();
        return dnsd_main(argc - 2, argv + 2, dnsd_retire_orphan);
    }

    struct cli_args a;
    /* Разбор спеки и раздача меток реестра возвращают отказ, а не завершают процесс сами
     * (правило 5, docs/architecture.md, раздел 2) — здесь, в точке входа, err_die довершает
     * то же самое: код 2, тот же текст, что раньше печатал die() изнутри load_spec. */
    struct err e = {0};
    /* Спека — значение, а не глобалы (правило 6): один экземпляр на весь диспетчер команд,
     * static — держать struct spec на стеке нельзя, он большой. */
    static struct spec cfg;
    static struct groups gr;
    cli_parse(c, argc, argv, 2, &a);
    if (a.state_dir) steer_set_state_dir(a.state_dir);
    /* Выбор человека (select) — рядом со спекой этого запуска (platform.h, steer_keep_dir). */
    steer_set_keep_dir_of(plat_spec_resolve(a.spec));
    const char *spec = a.spec, *arg = a.npos ? a.pos[0] : NULL;

    if (!strcmp(cmd, "amnezia-import")) return cmd_amnezia_import(arg);
    if (!strcmp(cmd, "awg-userspace")) {
        if (load_spec(spec,&cfg,&e)<0 || registry_assign(&cfg,&e)<0) err_die(&e);
        return awg_run_output(&cfg,arg);
    }
    if (!strcmp(cmd, "apply")) return cmd_apply(spec, a.dry_run);
    /* Карта nft для плагинов: таблица, базовые цепочки с приоритетами числом, слоты (steer-api.md, 5.1). */
    /* Схема спеки v2 (docs/spec-schema.md): таблицы ключей разбора, реестры видов и плагинов. */
    if (!strcmp(cmd, "spec-schema")) {
        if (v2_schema_print(stdout, a.json, &e) < 0) err_die(&e);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (!strcmp(cmd, "nft-map")) {
        plugin_nft_map(stdout, a.json);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    /* Эти две исполняет демон, а посылает клиент steer (src/client/main.c). Сюда они доходят,
     * только если движок позвали напрямую или клиент не нашёл демона своей спеки. */
    if (!strcmp(cmd, "reload") || !strcmp(cmd, "subscribe")) {
        fprintf(stderr, "steer: команду %s исполняет демон ядра (steerd daemon), а посылает "
                        "ему клиент steer\n", cmd);
        return 2;
    }
    /* Перевод спеки в v2 (docs/spec-v2.md): разбор тем же load_spec, что у всех, и печать модели
     * спекой v2 (src/model/v2print.c). Спеку на диске не трогает. */
    if (!strcmp(cmd, "spec")) {
        if (!strcmp(arg, "source")) {
            if (spec_source_json(stdout, spec, &cfg, &e) < 0) err_die(&e);
            return fflush(stdout) == 0 ? 0 : 1;
        }
        if (strcmp(arg, "convert") != 0)
            die("steer spec понимает convert и source, а не «%s»", arg);
        /* Спека человека, не подготовленная: выходы, заведённые хуками плагинов, в ней не печатаются. */
        if (load_spec_mode(spec, &cfg, &e, LOAD_HUMAN) < 0) err_die(&e);
        if ((a.json ? spec_print_v2_json(stdout, &cfg, &e) : spec_print_v2(stdout, &cfg, &e)) < 0)
            err_die(&e);
        return fflush(stdout) == 0 ? 0 : 1;
    }
    /* status и diag при живом демоне этой спеки — его ответом (ask_daemon): ход перебора узлов,
     * замеры групп и состояние помощников знает только он. --fast — снимок на диске, тот же у
     * обоих, спрашивать незачем. */
    if (!strcmp(cmd, "status")) {
        int rc = a.fast ? -1 : ask_daemon("status\n", spec, a.state_dir);
        return rc >= 0 ? rc : cmd_status(spec, a.fast);
    }
    if (!strcmp(cmd, "diag")) {
        int rc = ask_daemon("diag\n", spec, a.state_dir);
        return rc >= 0 ? rc : cmd_diag(spec);
    }
    if (!strcmp(cmd, "down")) return cmd_down();
    if (!strcmp(cmd, "supervise")) return cmd_supervise(spec);
    if (!strcmp(cmd, "failover"))
        return cmd_failover(spec, a.verbose);
    /* Без демона (клиент его не нашёл или движок позван напрямую): то же, что делает демон, но с
     * памятью сторожа в файлах каталога состояния (src/daemon/fogroup.c). */
    if (!strcmp(cmd, "select")) return cmd_select(spec, a.pos[0], a.pos[1]);
    if (!strcmp(cmd, "explain")) {
        /* Адрес ИЛИ имя. Проверка формы обязательна для обоих: аргумент подставляется в
         * вызов nft, и именно здесь однажды была дыра — адрес уходил в system(). */
        if (!addr_ok(arg) && !looks_like_name(arg))
            die("это не адрес и не имя: %s", arg);
        return cmd_explain(spec, arg);
    }
    /* Перечислить выходы заданного вида. Init-скрипту нужно знать, для каких выходов
     * поднимать процесс, и спрашивать об этом движок — то же правило, что с needs-dnsd:
     * grep по ключу в JSON ломается при первом же переименовании поля, причём молча. */
    if (!strcmp(cmd, "outputs")) {
        /* Вид проверяется по списку, а не сравнивается как есть: `--kind vles` (опечатка)
         * давал пустой вывод и код 0, а по этому выводу init-скрипт решает, каким выходам
         * поднимать процессы. Тишина вместо отказа означала бы не поднятый туннель без
         * единой строки о причине. */
        /* plugin-device — член выхода плагина (kind: warp): в реестре видов его нет (руками в спеке
         * не пишется), но управляющему слою устройства таких членов нужны так же, как awg, — для
         * зоны фаервола. Виды плагинов — по имени записи реестра (vless для tunnel:vless). */
        int kind_ok = !a.kind || kind_by_name_v2(a.kind) || !strcmp(a.kind, kind_plugin_device.name) ||
                      !strcmp(a.kind, kind_unavail.name);
        for (size_t pi = 0; !kind_ok && pi < plugin_kinds_n(); pi++)
            kind_ok = !strcmp(plugin_kind_ops_at(pi)->name, a.kind);
        if (!kind_ok)
            die("--kind: нужен вид выхода (direct, block, interface, awg, group или вид плагина), а не %s", a.kind);
        if (load_spec(spec, &cfg, &e) < 0) err_die(&e);
        for (size_t i = 0; i < cfg.out_n; i++) {
            const char *k = out_kind_name(&cfg.out[i]);
            if (a.kind && strcmp(a.kind, k) != 0) continue;
            /* --obfs — отдельный признак, а не вид: обфускация есть свойство выхода,
             * и init-скрипту нужен именно список тех, кому поднимать процесс. */
            if (a.obfs && !iface_obfs(&cfg.out[i])) continue;
            if (a.via) {
                if (cfg.out[i].over[0]) printf("%s\t%s\n", cfg.out[i].name, cfg.out[i].over);
                continue;
            }
            /* --devices печатает устройство, и выход без устройства (kind=direct) при этом
             * пропускается: пустая строка в списке для настройки фаервола хуже её отсутствия. */
            if (a.devices) {
                if (cfg.out[i].device[0]) printf("%s\n", cfg.out[i].device);
                continue;
            }
            printf("%s\n", cfg.out[i].name);
        }
        return 0;
    }
    /* Нужен ли этой спеке резолвер. Спрашивают у движка, а не угадывают по тексту
     * файла: init-скрипт когда-то искал в нём буквальное `"domains_file"`, спека
     * обзавелась множественным `domains_files`, и совпадение молча перестало
     * находиться — резолвер не поднимался, а apply при этом ставил перенаправление
     * DNS, и каждый запрос из LAN уходил в закрытый порт. Что будет сгенерировано,
     * знает только движок, поэтому отвечает он. */
    /* ХВАТИТ ЛИ РЕЗОЛВЕРУ SIGHUP. Печатает подпись таблицы каналов по текущей спеке; сам
     * резолвер положил такую же в каталог состояния при запуске. Совпали — init-скрипт
     * посылает HUP, и локальная сеть не теряет разрешение имён ни на секунду; разошлись —
     * нужен перезапуск, потому что состав каналов HUP не пересобирает.
     *
     * Отдельной командой, а не полем status: её читает оболочка построчно и сравнивает
     * целиком, а не разбирает. Тот же довод, что у needs-dnsd. */
    if (!strcmp(cmd, "dnsd-sig")) return dnsd_sig_print(spec, stdout);
    /* Та же таблица, которую резолвер получил бы трубой --table-fd — текстом в stdout, для
     * стендов (труба вместо файла спеки) и ручной отладки. Формат — src/dnsd/tabfmt.h. */
    if (!strcmp(cmd, "dnsd-table")) {
        if (load_spec(spec, &cfg, &e) < 0) err_die(&e);
        tabfmt_build(&cfg, stdout);
        return 0;
    }
    /* Эти команды не читают спеку. Соединения сопоставляются с выходами по реестру
     * меток применённой спеки (ctnl_conns_print), журнал и связки отдаёт сам резолвер.
     * --spec принимают ради управляющего сокета. */
    if (!strcmp(cmd, "conns")) return ctnl_conns_print(stdout);
    if (!strcmp(cmd, "dns-log")) return dlog_print(stdout);
    if (!strcmp(cmd, "dns-map")) return dmap_print(stdout, a.map.word);
    if (!strcmp(cmd, "needs-dnsd")) {
        /* ВСЕГДА 0 — решение владельца, и оно про устройство, а не про экономию.
         *
         * Спека всё равно загружается: команда обязана отвечать отказом на спеке, которую
         * движок не понимает, иначе init-скрипт поднял бы резолвер под конфигурацию,
         * которую applyиный проход отверг бы. Ответ же не зависит от её содержимого:
         * перенаправление DNS теперь стоит всегда (см. генератор набора правил), и
         * резолвер, к которому оно ведёт, обязан существовать всегда вместе с ним.
         *
         * Чем это лучше прежнего `has_domains() ? 0 : 1`: доменность канала стала
         * зависеть от содержимого файлов списков (домен и подсеть лежат в одном), то есть
         * могла бы перевернуться ночным обновлением. Раньше этот код отвечал на вопрос
         * «нужен ли», теперь — «поднимаем», и переворачиваться нечему. */
        if (load_spec(spec, &cfg, &e) < 0) err_die(&e);
        if (registry_assign(&cfg, &e) < 0) err_die(&e);
        if (build_groups(&cfg, &gr, &e) < 0) err_die(&e);
        return dnsd_wanted() ? 0 : 1;
    }
    if (!strcmp(cmd, "sub-hwid")) return cmd_sub_hwid();
    if (!strcmp(cmd, "dev-id")) return cmd_dev_id();
    if (!strcmp(cmd, "srs-read")) return srs_dump(arg, a.out_file, a.prefixes_out, a.meta_out);
    /* Хаб живёт на VPS: спека ему не нужна и не читается — там ни выходов, ни каналов, а
     * есть конфигурация звезды и порт. Прецедент тот же, что у obfs-server. */
    if (!strcmp(cmd, "xsteer-hub")) return cmd_xsteer_hub ? cmd_xsteer_hub(a.config) : no_hub();
    /* Сюда попасть нельзя: имя нашлось в таблице, значит ветка для него есть. Если
     * всё-таки попали — в таблицу добавили команду и забыли про диспетчер. */
    die("команда %s объявлена, но не подключена — это ошибка в ядре steer", cmd);
    return 2;
}
