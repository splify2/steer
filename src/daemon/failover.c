/* steer failover — выбрать живое устройство для каждого выхода.
 *
 * Один проход по вызову (failover_pass), состояние — в маршрутных таблицах ядра, в
 * реестре и в памяти сторожа между проходами (active, latency, restart-*). «Раз в минуту» —
 * дело того, кто проход зовёт: демон с --watch (watchd.c) или одиночный `steer failover`. Где лежит память между проходами — файлы или
 * память демона, — решает тот же вызывающий, см. fostate.h.
 *
 * Кандидаты выхода — у группы (kind: group, src/kinds/group.c) её члены по порядку, у выхода с
 * устройством — он сам (out_members). Порядок — приоритет: у pick: order первое здоровое
 * устройство побеждает, поэтому восстановление наверх происходит само: как только основной
 * туннель ожил, он снова оказывается первым здоровым, и следующий проход вернётся на него.
 * Решения выбора (по замеру, гистерезис) — функции группы; здесь — пробы и их порядок.
 *
 * Проверка НЕ трогает живой путь. Пинг уходит через отдельную таблицу с правилом
 * по адресу источника кандидата — иначе, чтобы проверить запасной туннель, пришлось
 * бы сначала переключиться на него, то есть уронить работающий ради вопроса
 * «работает ли другой».
 *
 * Проход не только выбирает устройство, но и СВЕРЯЕТ фактическую маршрутизацию выхода с
 * тем, какой она должна быть, — правило fwmark и содержимое таблицы. Состояние здесь
 * самовосстанавливающееся, а не поправляемое по событию, и почему именно так — подробно
 * в комментарии «сверка фактического состояния маршрутизации» ниже.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <time.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <poll.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/epoll.h>
#include <ctype.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include "spec.h"
#include "procscan.h"
#include "awg.h"
#include "run.h"
#include "rtnl.h"
#include "loop.h"
#include "foprobe.h"
#include "gaiw.h"
#include "failover_int.h"
#include "fostate.h"
#include "fogroup.h"
#include "folat.h"
#include "urltest.h"
#include "nftvmap.h"

/* Уровень в журнале приписывается КАЖДОЙ строке — это контракт, по которому управляющий
 * слой (splify2) раскрашивает журнал, и он разбирает именно префикс, а не текст. Базовый
 * движок его не ставил вовсе, хотя контракт обещал: интерфейс из-за этого подписывал все
 * свежие строки про переключение устройств как «от более старого движка». */
#define LOG_W "steer[warn] failover: "
#define LOG_I "steer[info] failover: "

/* Таблица и приоритет правила для проб. Далеко от 300+, которые раздаёт реестр:
 * проба обязана быть невидимой для боевой маршрутизации. */
#define PROBE_TABLE 299
/* Приоритет правила пробы — из spec.h (STEER_PROBE_PREF): на Android он обязан стоять ниже
 * лестницы правил netd, на роутере остаётся прежним 29999. */
#define PROBE_PRIO  STEER_PROBE_PREF

/* Куда пинговать. Два адреса, потому что один может быть заблокирован именно в
 * этом туннеле, и тогда здоровый путь выглядел бы мёртвым. */
static const char *PROBE_TARGETS[] = { "1.1.1.1", "8.8.8.8", NULL };

/* Чтение правил и таблицы — определено ниже, у сверки состояния; нужно и привязке таблицы. */
static void rules_show(char *out, size_t n);
static void routes_show(int table, char *out, size_t n);
static void rules6_show(char *out, size_t n);
static void routes6_show(int table, char *out, size_t n);
static char *rules_dump(int fam);
static char *routes_dump(int fam, int table);

/* Адрес источника устройства: без него правило пробы не к чему привязать, а само
 * отсутствие адреса уже означает, что устройство не готово нести трафик. */
static int device_src(const char *dev, char *out, size_t n) {
    struct ifaddrs *ifaddr, *ifa;
    int found = 0;

    if (getifaddrs(&ifaddr) == -1) return 0;

    for (ifa = ifaddr; ifa != NULL && !found; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;
        if (ifa->ifa_addr->sa_family == AF_INET && strcmp(ifa->ifa_name, dev) == 0) {
            struct sockaddr_in *s4 = (struct sockaddr_in *)ifa->ifa_addr;
            if (inet_ntop(AF_INET, &s4->sin_addr, out, n) != NULL) {
                found = 1;
            }
        }
    }
    freeifaddrs(ifaddr);
    return found;
}

int device_present(const char *dev) {
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/net/%s/operstate", dev);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char st[16] = "";
    int up = fgets(st, sizeof(st), f) && strncmp(st, "down", 4) != 0;
    fclose(f);
    return up;
}

/* ПРОБА TCP — доступен ли внешний адрес ПО TCP через данное устройство.
 *
 * Зачем отдельная проверка, а не ICMP: VLESS-туннель пропускает ТОЛЬКО TCP (клиент завершает
 * TCP у себя и соединяется с сервером обычным сокетом — ICMP сквозь него не идёт
 * принципиально). Проба ICMP отвечала «мёртв» на полностью рабочем туннеле kind=vless: на
 * живом роутере это выглядело как вечное «vl: не отвечает — перезапускаю интерфейс» в журнале
 * и гоняло ifdown/ifup по устройству, которым netifd вовсе не управляет.
 *
 * SO_BINDTODEVICE привязывает сокет именно к этому устройству, не полагаясь на метки и таблицы
 * маршрутизации: проба обязана идти тем путём, который мы проверяем. Соединение неблокирующее и
 * ждётся циклом событий со сроком (foprobe_tcp в foprobe.c) — на чёрной дыре проба стоит не
 * дольше срока и не держит при этом ни цикл демона, ни процесс.
 *
 * Задержка меряется там же, от начала соединения до установления: интересует время до
 * установления соединения, а не время работы функции (на неудачном кандидате разница между
 * ними — целый срок). CLOCK_MONOTONIC, а не время суток: подводка часов ntpd на только что
 * поднявшемся роутере — обычное дело, и замер по стенным часам дал бы отрицательную задержку.
 *
 * ПРОБА ICMP — живо ли устройство на самом деле. operstate у туннеля почти всегда "unknown" и
 * остаётся таким, когда пир давно молчит, — поэтому решает пакет, дошедший до настоящего
 * адреса, а не то, что о себе сообщает интерфейс. Нет адреса IPv4 у устройства — оно не готово
 * нести трафик, и проба отвечает «нет» сразу.
 *
 * Эхо-запрос шлёт сам процесс (foprobe_icmp: сырой сокет, ping-сокет, внешний ping — последним
 * откатом), с сокета, привязанного к устройству (SO_BINDTODEVICE) и к его адресу. И при этом
 * на время пробы по-прежнему ставится правило `from <адрес устройства> lookup 299` с
 * маршрутом через шлюз устройства (на туннеле — просто в устройство) в таблице 299.
 * SO_BINDTODEVICE его НЕ заменяет полностью, и вот почему. Привязка к устройству решает только
 * путь ТУДА: поиск маршрута с заданным устройством пропускает маршруты через другие устройства,
 * а не найдя ничего, считает адресата «за этим устройством». Путь ОБРАТНО она не решает: ответ
 * приходит с устройства туннеля от 1.1.1.1, и при строгой проверке обратного пути (rp_filter=1)
 * ядро спрашивает, ведёт ли маршрут к 1.1.1.1 с нашего адреса туда же, откуда пришёл пакет. По
 * таблице main он ведёт в WAN — ответ выбрасывается, и живой запасной туннель выглядел бы
 * мёртвым. Правило по адресу источника отвечает на этот вопрос «да, через устройство пробы», и
 * отвечает только для адреса самого устройства: живой путь им не задет. Так проверка НЕ трогает
 * живой путь — чтобы проверить запасной туннель, не нужно на него переключаться.
 *
 * Убрать правило обязательно: оставленное, оно пережило бы пробу и молча увело бы трафик
 * источника в таблицу, которую никто больше не наполняет. Снимается оно в конце пробы, при
 * отмене прохода (демон уходит) и — от прохода, убитого SIGKILL, — при старте сторожа
 * (cleanup_probe_rule). */

/* УСТРОЙСТВО XSTEER, ПОДНЯТОЕ NETIFD: как его узнать и что о нём известно.
 *
 * Один и тот же туннель бывает поднят двумя способами, и только один из них виден спеке.
 * Выход `kind: xsteer` поднимает сам движок — там всё понятно по виду выхода. Но splify2
 * поднимает туннель ИНАЧЕ: обычным интерфейсом netifd с proto xsteer
 * (splify2/files/lib/netifd/proto/xsteer.sh), и в спеке такой туннель значится просто
 * именем устройства в пуле выхода `kind: interface`. Слова «xsteer» в спеке при этом нет
 * нигде, и решение по `o->kind` до него не доходит.
 *
 * Чем это кончалось на живом роутере (10.8.1.1): интерфейс `xs0`, устройство `xs-xs0`,
 * `ping 8.8.8.8 -I xs-xs0` идёт, а выход, в пуле которого это устройство стоит первым, на
 * него не переключается. Сторож судил исправный туннель пингом наружу — той самой пробой,
 * которая для xsteer запрещена (см. device_healthy_for: хаб полной звезды имеет право
 * маршрутизировать только между пирами), — а «чинил» его `ifdown` по имени УСТРОЙСТВА,
 * которого netifd не знает вовсе: интерфейс зовётся xs0, устройство — xs-xs0, и ответ на
 * это один, «Interface not found».
 *
 * ПРИЗНАК — ФАЙЛ СОСТОЯНИЯ, а не имя. Клиент пишет <state_dir>/xsteer-<устройство>.json
 * (src/proto/xsteer/xsclient.c, state_write), и шапка там прямо говорит, что файл этот — для
 * сторожа. Файл есть — значит устройство создал наш процесс, каким бы способом его ни
 * подняли. Приставка «xs-» в признак не годится: имя устройства задаёт настройка
 * (device_name), а «xs-<интерфейс>» — всего лишь её умолчание. Тот же признак, тем же
 * путём и по тому же файлу, читает splify2 в методе xsteer_state.
 *
 * Выход `kind: xsteer` сюда не попадает и не должен: у него файл назван по имени ВЫХОДА, а
 * не устройства, и приговор ему выносится раньше, по виду. */
#define XS_STATE_STALE 30

/* 1 — файл состояния этого устройства есть. `up` получает «хотя бы одно соединение с хабом
 * живо», `fresh` — писался ли файл недавно. Оба указателя необязательны.
 *
 * Разбор — поиском подстроки, а не разбором JSON, и это не лень: файл пишет одна функция в
 * этом же дереве, одной строкой и без вложенности, а поле `up` в ней ровно одно. Тащить
 * сюда разборщик ради двух слов значило бы завести вторую схему того же файла. */
static int xs_state_read(const char *dev, int *up, int *fresh) {
    char path[320];
    snprintf(path, sizeof(path), "%s/xsteer-%.40s.json", steer_state_dir(), dev);
    struct stat sb;
    if (stat(path, &sb) != 0) return 0;
    if (fresh) *fresh = (long)(time(NULL) - sb.st_mtime) <= XS_STATE_STALE;
    if (up) {
        *up = 0;
        FILE *f = fopen(path, "r");
        if (f) {
            char line[1024] = "";
            if (fgets(line, sizeof(line), f)) *up = strstr(line, "\"up\":true") != NULL;
            fclose(f);
        }
    }
    return 1;
}

/* ---- источник здоровья помощника: файлы (fostate.h) ----------------------------------------
 *
 * Прежний путь, байт в байт те же вопросы: ход перебора узлов — запись probe-<выход>, которую
 * пишет клиент vless (probe_report); туннель xsteer, поднятый netifd, — его файл состояния;
 * оживление обфускатора — сигналом экземпляру procd (у прохода, restart здесь нет). Из записи
 * перебора проходу нужно то же, что и раньше: «идёт перебор» и «номера нет в подписке».
 * «Ни один узел не ответил» (PROBE_FAILED) проход не читал и не читает: устройства в этом случае
 * нет, и приговор ему выносит наличие устройства. */
static int files_state(struct fo_hsrc *s, const char *out, struct fo_hstate *h) {
    (void)s;
    struct probe_status pr = probe_read(out);
    h->node = pr.node;
    h->total = pr.total;
    h->watch = 0;           /* файлы пишет клиент без трубы, а он за узлом не следит */
    if (pr.state == PROBE_RUNNING) { h->st = FO_HS_PROBING; return 0; }
    if (pr.state == PROBE_NO_SUCH_NODE) { h->st = FO_HS_NONODE; return 0; }
    h->st = FO_HS_UNKNOWN;
    return -1;
}

static int files_xsdev(struct fo_hsrc *s, const char *dev, int *up, int *fresh) {
    (void)s;
    return xs_state_read(dev, up, fresh);
}

static const struct fo_hsrc_ops files_hops = {
    files_state, files_xsdev, NULL, "процесс туннеля должен подняться заново через procd",
};
struct fo_hsrc fo_hsrc_files = { &files_hops };

/* Живо ли устройство. Выход передаётся, но решает не он: чем проверять, определяет вид
 * ВЛАДЕЛЬЦА устройства (см. device_owner ниже), и только у устройства без владельца это
 * совпадает с видом выхода, который его назвал.
 *
 * Для kind=interface (wireguard, openvpn и т.п.)
 * ICMP годится: ядро проксирует его вместе с TCP/UDP. Для kind=vless ICMP НЕ проходит
 * вовсе — туннель завершает TCP у себя и наружу соединяется сокетом, поэтому пинг к
 * внешнему адресу через VLESS-устройство всегда теряется. Та же самая «не отвечает» на
 * рабочем туннеле, что и с masquerade для traceroute, только по отношению к ICMP целиком.
 *
 * Поэтому VLESS проверяем TCP-рукопожатием к знакомому адресату: это ровно то, что туннель
 * и пропускает, и ровно то, что делает реальный трафик. Два кандидата — на случай, когда
 * один адрес недоступен именно в этом туннеле (та же причина, что у PROBE_TARGETS). */
#define TCP_PROBE_PORT 80
#define TCP_PROBE_TIMEOUT 4

/* Шов замера — симметрично шву здоровья и по той же причине: стенду нужно задавать
 * задержки кандидатов, не поднимая сокетов. В бою указатель NULL и меряет folat_member (folat.c).
 * Объявление (extern) — в failover_int.h: его присваивает tests/failovermatch.c. */
int (*g_latency_probe)(const struct spec *, const struct output *, const char *);

/* ЗАДЕРЖКА КАНДИДАТА в миллисекундах, -1 — не измерилась.
 *
 * Меряется соединением TCP через само устройство (SO_BINDTODEVICE) к PROBE_TARGETS — тем же
 * механизмом, которым уже проверяется здоровье выхода kind=vless. Не ping'ом: тот идёт через
 * временное правило ip rule, и время его установки и снятия перекрыло бы измеряемое. И не
 * своим протоколом: время до установления соединения — ровно то, что меряет urltest у
 * sing-box запросом на generate_204.
 *
 * Берётся ЛУЧШИЙ из целей, а не первый ответивший: цели в разных сетях, и «первая ответила
 * за 300 мс» на канале, где вторая отвечает за 20, — это не задержка канала.
 *
 * Вид, которому такой замер не годится, отвечает сам (kind_ops.latency): xsteer не меряется
 * НИКОГДА — см. kinds/xsteer.c. */
/* Сама проба — hp_start (замер) ниже, в автомате прохода. */

/* Владелец устройства. Объяснение — у объявления в spec.h; там же сказано, почему функция
 * объявлена рядом со спекой, а живёт здесь (тот же случай, что bind_device). */
const struct output *device_owner(const struct spec *sp, const char *dev) {
    /* Устройство выхода, который его создаёт, — его собственное и единственное (у vless, xsteer
     * и awg пула не бывает). Сторож его не стирает и при отказе (out_finish), поэтому ответ не
     * зависит от того, прошёл ли уже этот выход в текущем проходе. */
    for (size_t i = 0; i < sp->out_n; i++) {
        const struct output *c = &sp->out[i];
        if (!out_engine_managed(c)) continue;
        if (!strcmp(c->device, dev)) return c;
    }
    return NULL;
}

const struct output *out_for_device(const struct spec *sp, const struct output *o, const char *dev) {
    const struct output *owner = device_owner(sp, dev);
    return owner ? owner : o;
}

/* Проба здоровья вызывается через указатель, а не напрямую, ровно ради одного: стенд
 * гистерезиса задаёт здоровье устройств по тику, не создавая интерфейсов в /sys и не открывая
 * сокетов. В бою указатель НИКОГДА не меняется и равен NULL — тогда спрашивается устройство
 * (hp_start ниже); ветка предсказуемая, той же природы, что швы путей для стендов в остальном
 * коде. Объявление (extern) — в failover_int.h: его присваивает tests/failovermatch.c.
 *
 * Мера здоровья принадлежит УСТРОЙСТВУ, а не виду выхода, который его назвал: у устройства с
 * владельцем спрашиваем так, как спросил бы владелец (out_for_device). Своя мера у вида
 * владельца (kind_ops.health): xsteer — наличие устройства (пинг наружу через хаб полной звезды
 * теряется на исправном туннеле, kinds/xsteer.c), awg — свежесть рукопожатия и счётчики пира в
 * ядре (kinds/awg.c). Туннель xsteer, поднятый netifd, судится своим файлом состояния (см.
 * xs_state_read выше): спека про него знает только имя устройства, а про рукопожатие с хабом
 * знает его собственный клиент. Устаревший файл (писавшего процесса нет) возвращает нас к
 * наличию устройства: врать в сторону «сломано» здесь дороже всего — при on_fail=drop это
 * blackhole работающему выходу. Туннель, который завершает TCP у себя (vless), — пробой TCP,
 * а под демоном, чей клиент сам следит за узлом, — словом клиента, без пробы (fostate.h, watch);
 * остальное — пробой ICMP. */
int (*g_health_probe)(const struct spec *, const struct output *, const char *);

/* Работает ли системный обход (любой nfqws) — нужен on_fail=zapret у выходов с устройством. */
static int zapret_running(void) { return proc_cmdline_find("nfqws", 0); }

/* Куда направить таблицу выхода, когда живых устройств нет.
 *
 * drop   — blackhole: трафик канала останавливается заметно и никуда не утекает;
 * direct — правило снимается, трафик идёт как обычный (осознанный выбор);
 * zapret — то же, что direct, но нужен работающий обход DPI, иначе это просто
 *          direct под другим именем, о чём и сообщаем. */

/* ---- правило маршрутизации выхода: одно место на четыре вызывающих ---------------
 *
 * Зачем функциями, а не строками на месте: команд четыре пары (apply, уборка мёртвых
 * правил, отказ выхода, привязка устройства), и добавление маски строками означало бы
 * четыре шанса забыть её в одном месте. Почему маска вообще — в spec.h у STEER_MARK_MASK.
 */
/* Команда `ip [-6] rule …` правила выхода. fam 4 — прежняя команда без ключа семейства, до
 * последнего слова (стенд failovermatch сверяет её строкой); fam 6 — `ip -6 rule` (маршрутизация
 * IPv6, docs/architecture.md, «4б»): та же метка, тот же номер таблицы — у IPv6 свой набор таблиц,
 * и номер не пересекается с таблицами IPv4 ничем, кроме числа. */
int (*g_route_hook)(const char *const argv[]);

static int rule_cmd(int fam, const char *verb, unsigned mark, const char *mask, int table,
                    const char *pref) {
    char m[40], t[16];
    snprintf(m, sizeof(m), "0x%08x/%s", mark, mask);
    snprintf(t, sizeof(t), "%d", table);
    const char *argv[12];
    int k = 0;
    argv[k++] = "ip";
    if (fam == 6) argv[k++] = "-6";
    argv[k++] = "rule";
    argv[k++] = verb;
    argv[k++] = "fwmark";
    argv[k++] = m;
    argv[k++] = "table";
    argv[k++] = t;
    if (pref) { argv[k++] = "priority"; argv[k++] = pref; }
    argv[k] = NULL;
    /* Сообщением rtnetlink, а не процессом ip (route_put ниже); слова команды — шву стенда. */
    if (g_route_hook) return g_route_hook(argv);
    return rtnl_rule_mark(!strcmp(verb, "add"), fam, mark, (uint32_t)strtoul(mask, NULL, 0), table,
                          pref ? atoi(pref) : 0);
}

static int rule_add_fam(int fam, unsigned mark, int table) {
    char mk[16];
    snprintf(mk, sizeof(mk), "0x%08x", STEER_MARK_MASK);
    /* Приоритет — только если сборка его задаёт (STEER_RULE_PREF, spec.h): на роутере его нет,
     * и команда остаётся прежней до последнего слова. rule_drop приоритета не называет и
     * снимает правило при любом. На телефоне приоритет тот же у обоих семейств: netd раскладывает
     * свои правила IPv4 и IPv6 по одним и тем же приоритетам. */
    if (STEER_RULE_PREF) {
        char pr[16];
        snprintf(pr, sizeof(pr), "%d", STEER_RULE_PREF);
        return rule_cmd(fam, "add", mark, mk, table, pr);
    }
    return rule_cmd(fam, "add", mark, mk, table, NULL);
}

void rule_add(unsigned mark, int table) {
    rule_add_fam(4, mark, table);
}

/* Снять установленные соединения ЭТОГО выхода.
 *
 * ЗАЧЕМ. Пакеты установленного соединения могут не доходить до нашей цепочки вовсе — так
 * работает выгрузка потоков (flow_offloading в firewall4): после установления соединение
 * идёт быстрым путём с ingress, то есть РАНЬШЕ prerouting. Замерено на живом роутере
 * (10.8.1.87, OpenWrt 25.12, ядро 6.12): цепочка разметки видит 2-7 пакетов вместо
 * одиннадцати тысяч, а поток после подмены таблицы на запрет в одном прогоне из трёх
 * продолжал идти на 613-666 Мбит/с. То есть смена устройства выхода и запрет on_fail=drop
 * для УЖЕ установленных соединений не срабатывают, а выключить выгрузку целиком дорого:
 * тот же замер дал 287-329 Мбит/с против 613-666.
 *
 * КАК. Снятие записи conntrack убирает и её выгрузку: следующий пакет соединения идёт
 * обычным путём, проходит нашу цепочку и получает решение заново. Отбор строго по НАШЕЙ
 * метке с НАШЕЙ маской — то есть по выходу; чужие соединения не трогаются. Возможно это
 * стало только с `ct mark set mark` в правиле (см. compile/generate.c). Тем же приёмом и по
 * той же причине пользуется mwan3.
 *
 * ЧЕМ. Сначала сам движок, через ctnetlink (ctnl_evict_mark в lib/ctnl.c): дамп записей с нашей
 * меткой и снятие каждой по её кортежу. Так на ЛЮБОЙ сборке, а не только на Android, где
 * инструмента conntrack в образе нет вовсе: один путь на всех проверяется каждым стендом, а
 * два пути, выбранных по сборке, расходились бы молча. И это дешевле — ни fork, ни exec, ни
 * разбора аргументов: сторож на телефоне работает на батарее.
 *
 * Внешний `conntrack -D --mark` остаётся запасным — на случай, когда ctnetlink недоступен:
 * на роутере без модуля nf_conntrack_netlink (в OpenWrt это отдельный kmod) сокет открывается,
 * а подсистема conntrack в нём не отвечает. Если нет и инструмента — предупреждаем ОДИН раз за
 * процесс и работаем как раньше: маршрутизация верна для новых соединений, а установленные
 * доживают свой век. Делать зависимость обязательной незачем: на роутере без выгрузки потоков
 * и без долгих соединений разница незаметна. */
void conntrack_evict(unsigned mark, unsigned mask) {
    static int warned;
    if (ctnl_evict_mark(mark, mask) >= 0) return;
    char sel[48];
    /* Десятичными, а не 0x: проверено на живом роутере — `conntrack -D --mark 1048576/267386880`
     * снимает записи, и это та форма, которая там сработала. */
    snprintf(sel, sizeof(sel), "%u/%u", mark, mask);
    const char *del[] = { "conntrack", "-D", "--mark", sel, NULL };
    if (run_quiet(del) == 0) return;
    /* Ненулевой код возврата означает и «инструмента нет», и «нечего было снимать» — второе
     * обычное дело, поэтому жалуемся только если инструмента действительно нет. */
    const char *probe[] = { "conntrack", "--version", NULL };
    if (run_quiet(probe) == 0 || warned) return;
    warned = 1;
    fprintf(stderr, LOG_W "снять соединения выхода нечем: ядро не отвечает по ctnetlink (нет "
                    "модуля nf_conntrack_netlink?), инструмента conntrack тоже нет. Смена "
                    "маршрута выхода не снимает уже установленные соединения: с включённой "
                    "выгрузкой потоков (flow_offloading) они продолжат идти прежним путём — "
                    "поставьте пакет conntrack\n");
}

static void evict_output(const struct output *o) {
    conntrack_evict(o->mark, o->ct_mask ? o->ct_mask : STEER_MARK_MASK);
}

void rule_drop(unsigned mark, int table) {
    char mk[16];
    snprintf(mk, sizeof(mk), "0x%08x", STEER_MARK_MASK);
    /* В цикле, потому что копий может быть несколько (их ставил прежний `ip rule add` без
     * проверки дубликатов); до отказа — он и означает «больше таких нет». */
    while (rule_cmd(4, "del", mark, mk, table, NULL) == 0) ;
}

/* Правило IPv6 выхода — снять все копии. */
void rule_drop6(unsigned mark, int table) {
    char mk[16];
    snprintf(mk, sizeof(mk), "0x%08x", STEER_MARK_MASK);
    for (int i = 0; i < 64 && rule_cmd(6, "del", mark, mk, table, NULL) == 0; i++) ;
}

/* `ip -6 route flush table N`: таблица IPv6 выхода пуста — трафик IPv6 выхода, если правило
 * стоит, уходит дальше по таблицам, то есть напрямую (обещанное on_fail=direct). */
void route6_flush(int table) {
    char t[16];
    snprintf(t, sizeof(t), "%d", table);
    const char *flush[] = { "ip", "-6", "route", "flush", "table", t, NULL };
    run_quiet(flush);
}

/* ---- таблица и правило выхода БЕЗ МГНОВЕНИЯ ПУСТОТЫ -----------------------------------
 *
 * ЧТО БЫЛО. Привязка выхода к устройству (bind_device, apply_routing, отказ drop в
 * apply_failed) делала `rule_drop` → `rule_add` и `ip route flush table N` → `ip route add
 * default dev X table N`. Каждая пара — это два запуска ip, то есть миллисекунды, и в эти
 * миллисекунды у помеченного трафика не было ни правила, ни маршрута в таблице. А нет правила
 * или пуста таблица — значит «ищи дальше»: пакет с меткой выхода уходит по таблице main, то
 * есть НАПРЯМУЮ, мимо туннеля. На стенде так утекло рукопожатие WireGuard, а при on_fail=drop
 * утекает ровно то, что человек запретил пускать мимо туннеля. Перепривязка случается не раз в
 * жизни: смена устройства пула, каждый apply, каждая починка разъехавшейся маршрутизации,
 * подъём TUN помощником.
 *
 * КАК ТЕПЕРЬ. Маршрут меняется одной командой `ip route replace` — ядро подменяет запись на
 * месте (и тип тоже: blackhole на устройство и обратно, проверено на 6.8 и 4.9), поэтому
 * таблица не бывает пустой ни на миг; всё лишнее, что в ней было, снимается ПОСЛЕ. Правило не
 * снимается вовсе, если оно уже стоит: недостающее добавляется, а лишние копии и прежние формы
 * (не на своём приоритете) снимаются после того, как верная копия есть. Одинаковые
 * правила в ядре ничего не решают друг за друга, так что «сначала добавить, потом снять» —
 * это и есть «ровно одна копия без мгновения, когда нет ни одной».
 *
 * Что нужно прочитать для этого — `ip -4 rule show` и `ip -4 route show table N` — сторож и
 * так читает на сверке; здесь это одно чтение на привязку, а привязка случается по событию. */

/* Сколько в ядре копий НАШЕГО правила: метка и маска наши, таблица наша (номер или имя, как у
 * route_facts_of — имя из rt_tables.d разрешить нечем, а метку с нашей маской ставим только
 * мы), на телефоне — и приоритет наш. pref[] — приоритеты найденных копий, чтобы лишние
 * снимались точно, по приоритету, а не «первая попавшаяся». wrong[] — наше правило на чужом
 * приоритете: осталось от сборки, где приоритет выбирало ядро. Чистая функция — стенд
 * failovermatch. */
/* struct rule_copies — в failover_int.h: их читает и стенд failovermatch. */
static void copies_add(unsigned long **v, int *n, unsigned long pref, int *oom) {
    unsigned long *g = realloc(*v, ((size_t)*n + 1) * sizeof(**v));
    if (!g) { *oom = 1; return; }
    *v = g;
    g[(*n)++] = pref;
}

void rule_copies_free(struct rule_copies *c) {
    free(c->pref);
    free(c->wrong);
    memset(c, 0, sizeof(*c));
}

struct rule_copies rule_copies_of(const char *rules, uint32_t mark, int table) {
    struct rule_copies c;
    memset(&c, 0, sizeof c);
    c.known = rules && rules[0] != '\0';
    if (!c.known) return c;
    char want_tbl[16];
    snprintf(want_tbl, sizeof(want_tbl), "%d", table);
    /* Строка правила копируется целиком в буфер, растущий по самой длинной: правило со многими
     * условиями не теряет хвост с «lookup» (раньше — 512 байт) и не перестаёт быть копией. */
    char *line = NULL;
    size_t lcap = 0;
    for (const char *ln = rules; ln && *ln; ) {
        const char *end = strchr(ln, '\n');
        size_t len = end ? (size_t)(end - ln) : strlen(ln);
        if (len + 1 > lcap) {
            char *g = realloc(line, len + 1);
            if (!g) { c.oom = 1; break; }
            line = g;
            lcap = len + 1;
        }
        memcpy(line, ln, len);
        line[len] = '\0';
        ln = end ? end + 1 : NULL;

        char *stop = NULL;
        unsigned long pref = strtoul(line, &stop, 10);
        if (!stop || *stop != ':') continue;
        const char *fm = strstr(line, "fwmark ");
        if (!fm) continue;
        unsigned long got = strtoul(fm + 7, &stop, 16);
        if (!stop || (uint32_t)got != mark) continue;
        /* Без маски — не наше правило (прежнюю форму без маски движок не ставит с R-094). */
        if (*stop != '/' || (uint32_t)strtoul(stop + 1, NULL, 16) != STEER_MARK_MASK) continue;
        const char *lk = strstr(line, "lookup ");
        if (!lk) continue;
        const char *t = lk + 7;
        size_t tl = strcspn(t, " \t");
        int numeric = tl > 0;
        for (size_t i = 0; i < tl; i++)
            if (!isdigit((unsigned char)t[i])) numeric = 0;
        if (numeric && (tl != strlen(want_tbl) || strncmp(t, want_tbl, tl) != 0)) continue;
        if (STEER_RULE_PREF && pref != (unsigned long)STEER_RULE_PREF) {
            copies_add(&c.wrong, &c.wrong_n, pref, &c.oom);
            continue;
        }
        copies_add(&c.pref, &c.n, pref, &c.oom);
    }
    free(line);
    return c;
}

/* Снять одну копию правила на данном приоритете. С приоритетом, а не «любую»: без него ядро
 * сняло бы первую попавшуюся, и это могла бы оказаться как раз та, что должна остаться. */
static void rule_del_at(int fam, unsigned mark, int table, unsigned long pref) {
    char mk[16], p[24];
    snprintf(mk, sizeof(mk), "0x%08x", STEER_MARK_MASK);
    snprintf(p, sizeof(p), "%lu", pref);
    rule_cmd(fam, "del", mark, mk, table, p);
}

/* Правило одного семейства — ровно одной копией (см. rule_ensure ниже). */
static int rule_ensure_fam(int fam, unsigned mark, int table) {
    /* Дамп в куче любой длины — по той же причине, что в route_facts_read: это ВСЕ правила
     * коробки, и обрезанный дамп значил бы «нашего нет» и лишнюю копию. */
    char *rules = rules_dump(fam);
    if (!rules) return ENOMEM;
    struct rule_copies c = rule_copies_of(rules, mark, table);
    free(rules);
    /* Нет памяти под список — копии неполны: добавляем, если верной нет, но ничего не снимаем. */
    if (c.oom) c.n = c.wrong_n = 0;
    /* Прочитать не вышло (нет ip, отказал popen) — добавляем, ничего не снимая: лишняя копия
     * того же правила ничего не меняет в маршрутизации, а снятие вслепую могло бы оставить
     * метку без правила — то есть ту самую утечку, ради которой всё это. */
    if (!c.known || c.n == 0) {
        int rc = rule_add_fam(fam, mark, table);
        if (rc == EEXIST) {
            char *again = rules_dump(fam);
            struct rule_copies found = rule_copies_of(again, mark, table);
            free(again);
            if (found.known && !found.oom && found.n > 0) rc = 0;
            rule_copies_free(&found);
        }
        if (rc) { rule_copies_free(&c); return rc; }
    }
    /* Верная копия есть (или только что добавлена) — теперь можно убирать лишнее. */
    for (int k = 1; k < c.n; k++) rule_del_at(fam, mark, table, c.pref[k]);
    for (int k = 0; k < c.wrong_n; k++) rule_del_at(fam, mark, table, c.wrong[k]);
    rule_copies_free(&c);
    return 0;
}

int rule_ensure(unsigned mark, int table) {
    return rule_ensure_fam(4, mark, table);
}

static int route6_required(const struct output *o) {
    if (!out_route6(o)) return 0;
    /* Отсутствие семейства — не ошибка Apply. Пустой дамп правил, отказ в доступе
     * и выключенный IPv6 отдельного устройства такого вывода не дают. */
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno != EAFNOSUPPORT;
    close(fd);
    return 1;
}

static int rule6_install(const struct output *o) {
    int rc = rule_ensure_fam(6, o->mark, o->table);
    if (rc) fprintf(stderr, LOG_W "выход %s: правило IPv6 таблицы %d не подтверждено: %s\n",
                    o->name, o->table, strerror(rc));
    return rc;
}

int rule_ensure6(const struct output *o) {
    return route6_required(o) ? rule6_install(o) : 0;
}

/* Одна строка `ip -4 route show table N`, разобранная на то, чем её можно снять точно: тип
 * (пусто — обычный unicast), назначение, устройство, метрика. */
struct rt_line {
    char type[16];
    char dst[64];
    char dev[32];
    unsigned long metric;
};

static int rt_line_parse(const char *line, struct rt_line *r) {
    static const char *const types[] = { "blackhole", "unreachable", "prohibit", "throw",
                                         "local", "broadcast", "multicast", "anycast", "nat",
                                         "unicast", NULL };
    memset(r, 0, sizeof *r);
    char buf[512];
    snprintf(buf, sizeof(buf), "%s", line);
    char *save = NULL;
    char *tok = strtok_r(buf, " \t", &save);
    if (!tok) return 0;
    for (int i = 0; types[i]; i++)
        if (!strcmp(tok, types[i])) {
            snprintf(r->type, sizeof(r->type), "%s", tok);
            tok = strtok_r(NULL, " \t", &save);
            break;
        }
    if (!tok) return 0;
    snprintf(r->dst, sizeof(r->dst), "%s", tok);
    while ((tok = strtok_r(NULL, " \t", &save)) != NULL) {
        int is_dev = !strcmp(tok, "dev"), is_metric = !strcmp(tok, "metric");
        if (!is_dev && !is_metric) continue;
        char *v = strtok_r(NULL, " \t", &save);
        if (!v) break;
        if (is_dev) snprintf(r->dev, sizeof(r->dev), "%s", v);
        else r->metric = strtoul(v, NULL, 10);
    }
    return 1;
}

/* Снять из таблицы всё, кроме одного маршрута по умолчанию — того, что только что поставлен
 * заменой (в dev, а при dev == NULL — запрет), — и запасного запрета, если он положен
 * (backstop; см. STEER_BACKSTOP_METRIC в spec.h). Снимается каждая запись по её ключу (тип,
 * назначение, устройство, метрика): «сбросить таблицу и поставить заново» здесь и есть то
 * окно, от которого эта функция избавляет. */
/* Метрика маршрута, поставленного без неё: у IPv4 — 0, у IPv6 ядро подставляет 1024
 * (IP6_RT_PRIO_USER) — нулевой метрики там не бывает. */
#define RT6_METRIC_DEFAULT 1024

/* ЗАПРЕТ В ТАБЛИЦЕ IPv6 — `prohibit`, А НЕ `blackhole` (шаг 8 выпуска 1.10, решение владельца).
 *
 * blackhole отбрасывает пакет молча: клиент, чей IPv6 стоит на запрете (туннель лёг, IPv6 на
 * устройстве выключен), ждёт таймаута соединения — у TCP это секунды повторов SYN, и только потом
 * браузер или приложение идёт по IPv4. prohibit отбрасывает тот же пакет, но ядро сразу отвечает
 * ICMPv6 «administratively prohibited» (пересылаемому — клиенту, своему — ошибкой сокету), и
 * клиент с двумя стеками переходит на IPv4 немедленно. Разведка шага 8 мерила это в netns:
 * blackhole — `nc -6 -w 3` ждёт все три секунды, prohibit — отказ за миллисекунды. Утечки нет ни
 * в одном случае: оба — маршрут-запрет, дальше по таблицам пакет не идёт.
 *
 * Только у IPv6. У IPv4 запрет остаётся blackhole: переходить клиенту с IPv4 некуда, и «сразу или
 * по таймауту» там ничего не меняет, а смена задела бы запрет каждого выхода на каждом роутере.
 * Сверка сторожа запрет любого вида читает одинаково (route_facts_of: blackhole, unreachable и
 * prohibit — «запрет»). */
static const char *table_bh_type(int fam) {
    return fam == 6 ? "prohibit" : "blackhole";
}

static void table_prune_fam(int fam, int table, const char *dev, int backstop) {
    char t[16];
    snprintf(t, sizeof(t), "%d", table);
    char *routes = routes_dump(fam, table);
    if (!routes) return;                /* не прочитать — не убираем вслепую */
    unsigned long main_metric = fam == 6 ? RT6_METRIC_DEFAULT : 0;
    int kept = 0;
    for (const char *ln = routes; ln && *ln; ) {
        const char *end = strchr(ln, '\n');
        size_t len = end ? (size_t)(end - ln) : strlen(ln);
        char line[512];
        size_t n = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
        memcpy(line, ln, n);
        line[n] = '\0';
        ln = end ? end + 1 : NULL;

        struct rt_line r;
        if (!rt_line_parse(line, &r)) continue;
        int is_main = !strcmp(r.dst, "default") && r.metric == main_metric &&
                      (dev ? (!r.type[0] || !strcmp(r.type, "unicast")) && !strcmp(r.dev, dev)
                           : !strcmp(r.type, table_bh_type(fam)));
        if (is_main && !kept) { kept = 1; continue; }
        int is_backstop = !strcmp(r.dst, "default") && !strcmp(r.type, table_bh_type(fam)) &&
                          r.metric == STEER_BACKSTOP_METRIC;
        if (is_backstop && backstop) { backstop = 0; continue; }
        char m[24];
        snprintf(m, sizeof(m), "%lu", r.metric);
        const char *argv[16];
        int k = 0;
        argv[k++] = "ip";
        if (fam == 6) argv[k++] = "-6";
        argv[k++] = "route"; argv[k++] = "del";
        if (r.type[0]) argv[k++] = r.type;
        argv[k++] = r.dst;
        if (r.dev[0]) { argv[k++] = "dev"; argv[k++] = r.dev; }
        if (r.metric) { argv[k++] = "metric"; argv[k++] = m; }
        argv[k++] = "table"; argv[k++] = t;
        argv[k] = NULL;
        run_quiet(argv);
    }
    free(routes);
}

/* Таблица выхода и таблица пробы должны получить один и тот же next hop. */
static int device_default(int fam, int table, const char *dev) {
    struct rtnl_path path;
    int rc = rtnl_device_path(fam, dev, &path);
    return rc ? rc : rtnl_put_path(fam, table, &path);
}

static int reject_default(int fam, int table, int metric) {
    if (!g_route_hook)
        return rtnl_route_default(fam, table, fam == 6 ? RTN_PROHIBIT : RTN_BLACKHOLE, 0, metric);
    char t[16], m[16];
    snprintf(t, sizeof(t), "%d", table);
    snprintf(m, sizeof(m), "%d", metric);
    const char *args[12];
    int n = 0;
    args[n++] = "ip";
    if (fam == 6) args[n++] = "-6";
    args[n++] = "route"; args[n++] = "replace"; args[n++] = table_bh_type(fam); args[n++] = "default";
    if (metric) { args[n++] = "metric"; args[n++] = m; }
    args[n++] = "table"; args[n++] = t; args[n] = NULL;
    return g_route_hook(args);
}

static int backstop_set_fam(int fam, int table) {
    return reject_default(fam, table, STEER_BACKSTOP_METRIC);
}

static int backstop_set(int table) {
    int rc = backstop_set_fam(4, table);
    if (rc) fprintf(stderr, LOG_W "таблица %d: запасной blackhole IPv4 не подтверждён: %s\n", table, strerror(rc));
    return rc;
}
static void table_prune(int table, const char *dev, int backstop) {
    table_prune_fam(4, table, dev, backstop);
}

enum table_bind_result table_bind(const struct output *o, const char *dev) {
    /* Запасной запрет — ПЕРВЫМ: с этого мгновения исчезновение устройства (помощник умер, awg
     * пересоздаётся) оставляет в таблице запрет, а не пустоту. */
    int backstop = o->on_fail == FAIL_DROP;
    int spare_failed = backstop && backstop_set(o->table);
    int rc = dev ? device_default(4, o->table, dev) : reject_default(4, o->table, 0);
    if (rc != 0) {
        if (rc == ENODATA && dev) fprintf(stderr, LOG_W "%s: у устройства нет шлюза IPv4 в main\n", dev);
        if (!dev) fprintf(stderr, LOG_W "таблица %d: основной blackhole IPv4 не подтверждён: %s\n", o->table, strerror(rc));
        return TABLE_MAIN_FAILED;
    }
    /* Без on_fail=drop запасной запрет снимается здесь же: режим мог смениться с drop, а
     * пустая таблица у direct/zapret — обещанное «напрямую», а не утечка. */
    table_prune(o->table, dev, backstop);
    /* TCP выхода — за маршрутом: к слушателю модуля этого устройства или никуда из карты. */
    tcp_redir_sync(o, dev);
    return spare_failed ? TABLE_BACKSTOP_FAILED : TABLE_BOUND;
}

/* ---- маршрутизация IPv6 выхода (docs/architecture.md, «4б») -------------------------------
 *
 * Выход с устройством и свойством KC_IPV6 (out_route6: interface, awg, группа из таких) получает
 * вторую половину привязки: `ip -6 rule fwmark <метка> table <таблица>` и в таблице IPv6 с тем же
 * номером — маршрут по умолчанию в устройство. Те же приёмы, что у IPv4 (замена без мгновения
 * пустоты, правило ровно одной копией), с одним отличием: запасной запрет в таблице IPv6 лежит
 * ВСЕГДА, а не только при on_fail=drop. У IPv4 пустая таблица при on_fail=direct — обещанное
 * «напрямую», но IPv6 бывает пуст и у ЖИВОГО выхода: маршрут в устройство не встаёт, если у
 * устройства выключен IPv6, или пропадает, когда IPv6 на нём выключили. Пустая таблица тогда
 * уводила бы IPv6 правила напрямую при работающем туннеле — утечка, которой у IPv4 нет. Запасной
 * запрет её закрывает: IPv6 такого выхода стоит, пока маршрута нет. При отказе с on_fail=direct
 * правило IPv6 снимается целиком (как у IPv4), и запрет там ничего не держит. */
static int table_bind6(const struct output *o, const char *dev) {
    int backstop_rc = backstop_set_fam(6, o->table);
    int rc = dev ? device_default(6, o->table, dev) : reject_default(6, o->table, 0);
    if (rc != 0 && dev) {
        /* Устройство IPv6 не несёт (выключен на нём IPv6) или исчезло. Прежний маршрут в
         * другое устройство оставлять нельзя — IPv6 ушёл бы не туда; запрет на его место. */
        rc = reject_default(6, o->table, 0);
        if (!rc)
            fprintf(stderr, LOG_W "выход %s: маршрут IPv6 в %s не встал — в таблице %d установлен prohibit\n",
                    o->name, dev, o->table);
        dev = NULL;
    }
    if (rc != 0) return rc;
    table_prune_fam(6, o->table, dev, 1);
    return backstop_rc;
}

int route6_bind(const struct output *o, const char *dev) {
    if (!route6_required(o)) return 0;
    /* Маршрут первым, правило вторым — как у IPv4 (bind_device). */
    int rc = table_bind6(o, dev);
    if (rc) fprintf(stderr, LOG_W "выход %s: маршруты IPv6 таблицы %d не подтверждены: %s\n",
                    o->name, o->table, strerror(rc));
    int rule_rc = rule6_install(o);
    return rule_rc ? rule_rc : rc;
}

/* Пущен ли выход напрямую — отметка в наборе FAILOPEN_SET нашей таблицы. Зачем она и почему
 * так, а не иначе, — у out_failopen_capable и out_releasable в spec.h: пока метка выхода в
 * наборе, цепочка prerouting_failopen снимает с его пакетов бит ZAPRET_SKIP_MARK, и трафик
 * упавшего выхода идёт как обычный трафик роутера — через общий обход, если тот запущен, — а
 * цепочка postrouting_guard пропускает его мимо устройств выхода (generate.c, «ПОМЕЧЕННЫЙ ПАКЕТ
 * НЕ ТУДА — НИКУДА»).
 *
 * С проверки на QEMU 04664a5 — на любой платформе, а не только там, где есть бит zapret: второму
 * читателю отметка нужна и на телефоне. Цена там — запуск nft на привязку выхода и на отказ, то
 * есть на событие, а не на проход (bind_device зовут, только когда маршрут выхода меняется).
 *
 * Молча: `add` существующего элемента nft принимает, а отказ `delete` отсутствующего — обычное
 * дело (выход и не был отмечен). Набора нет, если в спеке нет ни одного выхода, которому он
 * нужен, — тогда отказывает любая из двух команд, и это тоже ничего не значит. */
void failopen_mark(const struct output *o, int on) {
    if (!o->mark || !out_has_device(o)) return;
    if (on && !out_releasable(o)) on = 0;   /* on_fail=drop: напрямую не пускаем */
    char el[32];
    snprintf(el, sizeof(el), "{ 0x%08x }", o->mark);
    const char *cmd[] = { "nft", on ? "add" : "delete", "element", "inet", nft_table(),
                          FAILOPEN_SET, el, NULL };
    run_quiet(cmd);
}

/* ---- TCP клиентов — к слушателю модуля (R-152; правила — build_tcp_redir в generate.c) -------
 *
 * Карта TCP_REDIR_MAP: метка выхода → порт слушателя модуля, в чьё устройство таблица выхода
 * сейчас привязана. Элемент ведётся вместе с маршрутом: таблица выхода в устройство модуля с
 * KC_TCP_REDIR — элемент с его портом, в другое устройство, в запрет или пуста — элемента нет, и
 * TCP выхода идёт по маршруту (on_fail решает так же, как прежде). У группы метка своя, а порт —
 * члена, на котором она стоит, поэтому порт ищется по устройству, а не по выходу.
 *
 * Устройство → порт: из спеки этого процесса (tcp_redir_learn зовут там же, где спеку получают
 * метки реестра: демон, apply, команды сторожа). Копией, а не указателем: спеку демон меняет
 * целиком (steerd_load), и указатель пережил бы её. */
struct redir_dev {
    char dev[sizeof(((struct output *)0)->device)];
    int port;
};
static struct redir_dev *g_redir;
static size_t g_redir_n;
/* Что этот процесс поставил в карту: метка → порт. Нужно tcp_redir_dev_gone — снять элементы,
 * ведущие к слушателю умершего модуля, не перебирая выходы и маршруты. */
struct redir_el {
    unsigned mark;
    int port;
};
static struct redir_el *g_rel;
static size_t g_rel_n, g_rel_cap;

static void rel_note(unsigned mark, int port) {
    for (size_t i = 0; i < g_rel_n; i++)
        if (g_rel[i].mark == mark) {
            if (port) g_rel[i].port = port;
            else g_rel[i] = g_rel[--g_rel_n];
            return;
        }
    if (!port) return;
    if (g_rel_n == g_rel_cap) {
        size_t nc = g_rel_cap ? g_rel_cap * 2 : 8;
        struct redir_el *v = realloc(g_rel, nc * sizeof(*v));
        if (!v) return;
        g_rel = v;
        g_rel_cap = nc;
    }
    g_rel[g_rel_n++] = (struct redir_el){ mark, port };
}

/* Выход, чей модуль слушает порт: у него своё устройство и свой слушатель. ГРУППА сюда не входит: способность
 * KC_TCP_REDIR и имя устройства она наследует от членов (устройство — первого члена, group.c), а порт из её
 * собственной метки не слушает никто. Пока группа попадала в таблицу, записанная в спеке раньше членов она
 * отвечала на поиск по устройству первой — и метки группы и её члена вели на её порт: TCP клиентов получал
 * отказ, а reload и restart ничего не меняли (спека из подписки с vless и hysteria2, группа первой). */
static int redir_owner(const struct output *o) {
    const struct group_cfg *g = out_group(o);
    if (g && group_named(g)) return 0;
    return o->mark && o->device[0] && out_has_cap(o, KC_TCP_REDIR);
}

void tcp_redir_learn(const struct spec *sp) {
    size_t n = 0;
    for (size_t i = 0; i < sp->out_n; i++)
        if (redir_owner(&sp->out[i])) n++;
    struct redir_dev *v = n ? calloc(n, sizeof(*v)) : NULL;
    if (n && !v) return;                /* прежняя таблица остаётся: лучше старое, чем ничего */
    size_t k = 0;
    for (size_t i = 0; i < sp->out_n && k < n; i++) {
        const struct output *o = &sp->out[i];
        if (!redir_owner(o)) continue;
        snprintf(v[k].dev, sizeof(v[k].dev), "%s", o->device);
        v[k].port = out_tcp_port(o);
        k++;
    }
    free(g_redir);
    g_redir = v;
    g_redir_n = k;
}

static int redir_port(const char *dev) {
    for (size_t i = 0; dev && i < g_redir_n; i++)
        if (!strcmp(g_redir[i].dev, dev)) return g_redir[i].port;
    return 0;
}

int tcp_redir_port_of(const char *dev) { return redir_port(dev); }

/* Элемент выхода o — под таблицу, привязанную к dev (NULL — к запрету или пустая). Без выходов с
 * KC_TCP_REDIR в спеке карты нет, и nft не зовётся вовсе. Замена — одной транзакцией (delete и
 * add в одной команде nft): элемент с другим портом `add` не перепишет, а снятие отдельной
 * командой оставило бы миг, когда TCP выхода идёт мимо слушателя. Нет элемента — эта транзакция
 * отказывает целиком, и тогда простой add. */
static void redir_set(unsigned mark, int port) {
    char tbl[64], cmd[256];
    snprintf(tbl, sizeof(tbl), "inet %s " TCP_REDIR_MAP, nft_table());
    rel_note(mark, port);
    if (!port) {
        snprintf(cmd, sizeof(cmd), "delete element %s { 0x%08x }", tbl, mark);
        const char *del[] = { "nft", cmd, NULL };
        run_quiet(del);
        return;
    }
    snprintf(cmd, sizeof(cmd), "delete element %s { 0x%08x }; add element %s { 0x%08x : %d }", tbl,
             mark, tbl, mark, port);
    const char *swap[] = { "nft", cmd, NULL };
    if (run_quiet(swap) == 0) return;
    snprintf(cmd, sizeof(cmd), "add element %s { 0x%08x : %d }", tbl, mark, port);
    const char *add[] = { "nft", cmd, NULL };
    run_quiet(add);
}

void tcp_redir_sync(const struct output *o, const char *dev) {
    if (!g_redir_n || !o->mark || !out_has_device(o)) return;
    redir_set(o->mark, redir_port(dev));
}

/* Модуль устройства dev вышел: его слушателя больше нет. Ядро в тот же миг вычищает маршруты в
 * исчезнувшее устройство, и таблица выхода пустеет (или держит запасной запрет) до решения
 * сторожа; элементы карты, ведущие к этому порту, снимаются так же сразу — иначе до прохода
 * сторожа TCP выхода получал бы сброс от закрытого порта, а не то, что решает on_fail. */
void tcp_redir_dev_gone(const char *dev) {
    int port = redir_port(dev);
    if (!port) return;
    for (size_t i = g_rel_n; i-- > 0;)
        if (g_rel[i].port == port) redir_set(g_rel[i].mark, 0);
}

/* Новый набор правил приходит с пустой картой, а привязка apply идёт до его загрузки: элементы
 * возвращаются по таблицам выходов, как они стоят в ядре (тот же приём, что failopen_after_load
 * в apply.c). */
static struct route_facts route_facts_read(const struct output *o);

void tcp_redir_after_load(const struct spec *sp) {
    if (!g_redir_n) return;
    for (size_t i = 0; i < sp->out_n; i++) {
        const struct output *o = &sp->out[i];
        if (!o->mark || !out_has_device(o)) continue;
        struct route_facts f = route_facts_read(o);
        if (f.known && f.table == TBL_DEV) tcp_redir_sync(o, f.dev);
    }
}

/* ---- IPv6 от хоста: префикс донора (шаг 8 выпуска 1.10; устройство — spec.h, enum out_ipv6) ---
 *
 * ОТКУДА ПРЕФИКС, КОГДА `prefix:` НЕ ЗАПИСАН. Раздачу IPv6 ведёт netifd по настройке человека:
 * `ip6prefix` у интерфейса туннеля объявляет префикс хоста, `ip6assign` у LAN берёт из него кусок,
 * и netifd ставит на устройство раздачи адрес из этого куска. Кто владелец префикса, знает только
 * сам netifd (ubus); в ядре от этого остаются две приметы, и по ним префикс и выводится — без
 * процесса, чтением rtnetlink и адресов:
 *   - нуль-маршрут `unreachable P metric 2147483647` в main: netifd ставит его на КАЖДЫЙ префикс,
 *     который раздаёт (interface_ip_set_prefix: «null-route to avoid routing loops»);
 *   - адрес на устройстве раздачи внутри P (так же ищет «свой» префикс и odhcpd: parse_routes по
 *     unreachable-маршрутам, накрывающим адреса интерфейса).
 * Кандидат — нуль-маршрут не длиннее /64, накрывающий глобальный адрес устройства раздачи (не ULA:
 * у ula_prefix netifd тоже есть нуль-маршрут, но префиксом хоста ULA сама не выводится — её
 * пишут `prefix:` явно). Префикс провайдера (DHCPv6-PD на wan6) — такой же кандидат; его отличает
 * маршрут по умолчанию с источником `default from P … dev <wan>`, который netifd ставит на префикс
 * провайдера (sourcefilter), и кандидат с таким маршрутом через чужое устройство отбрасывается.
 * Остался ровно один — это префикс донора. Ни одного — префикса нет (у LAN нет адреса из префикса
 * хоста: diag говорит, чего не хватает). Больше одного — угадывать нельзя: префикс не выводится, и
 * diag просит записать `prefix:`.
 *
 * Выведенный префикс — состояние, как device: apply вписывает его в набор v6donor текстом
 * (v6donor_adopt), а сторож на каждом проходе выводит заново и переписывает элементы набора сам
 * (v6donor_sync), если они разошлись: netifd выдаёт LAN адрес из префикса, когда поднимется
 * интерфейс туннеля, — часто позже, чем встал движок, — а человек может сменить ip6prefix, не
 * трогая спеку. Проход идёт и по событию адреса IPv6 (watchd слушает RTMGRP_IPV6_IFADDR), так что
 * набор догоняет netifd за секунды. */
int v6donor_derive(const struct spec *sp, const struct output *d, struct v6pfx *p) {
    memset(p, 0, sizeof(*p));
    struct rtnl_route6 *rt = NULL;
    int n = rtnl_main6_routes(&rt);
    if (n <= 0) { free(rt); return 0; }
    uint8_t (*lan)[16] = NULL;
    size_t ln = 0, lcap = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) { free(rt); return 0; }
    for (struct ifaddrs *a = ifa; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET6 || !a->ifa_name) continue;
        const uint8_t *x = ((const struct sockaddr_in6 *)a->ifa_addr)->sin6_addr.s6_addr;
        if ((x[0] & 0xfe) == 0xfc || (x[0] == 0xfe && (x[1] & 0xc0) == 0x80) || x[0] == 0xff)
            continue;                        /* ULA, link-local, multicast */
        int ours = 0;
        for (size_t i = 0; i < sp->lan_dev_n && !ours; i++) ours = !strcmp(a->ifa_name, sp->lan_dev[i]);
        if (!ours) continue;
        if (ln == lcap) {
            uint8_t (*g)[16] = realloc(lan, (lcap ? lcap * 2 : 16) * sizeof(*lan));
            if (!g) { free(lan); free(rt); freeifaddrs(ifa); return 0; }
            lan = g;
            lcap = lcap ? lcap * 2 : 16;
        }
        memcpy(lan[ln++], x, 16);
    }
    freeifaddrs(ifa);
    int donor_if = d->device[0] ? (int)if_nametoindex(d->device) : 0;
    struct v6pfx found;
    int fn = 0;
    for (int i = 0; i < n; i++) {
        if (rt[i].type != RTN_UNREACHABLE || !rt[i].dst_len || rt[i].dst_len > 64) continue;
        struct v6pfx c;
        memcpy(c.a, rt[i].dst, 16);
        c.len = rt[i].dst_len;
        int covers = 0;
        for (size_t k = 0; k < ln && !covers; k++) covers = v6pfx_has(&c, lan[k]);
        if (!covers) continue;
        int isp = 0;
        for (int j = 0; j < n && !isp; j++) {
            if (!rt[j].src_len || rt[j].dst_len) continue;
            struct v6pfx s;
            memcpy(s.a, rt[j].src, 16);
            s.len = rt[j].src_len;
            /* Источник маршрута — сам кандидат или кусок из него, и ведёт не в туннель донора. */
            if ((v6pfx_has(&s, c.a) || v6pfx_has(&c, s.a)) && rt[j].oif && rt[j].oif != donor_if)
                isp = 1;
        }
        if (isp) continue;
        /* Достаточно двух разных префиксов, чтобы выбор был неоднозначным. */
        if (!fn) { found = c; fn = 1; }
        else if (found.len != c.len || memcmp(found.a, c.a, 16)) { fn = 2; break; }
    }
    free(lan);
    free(rt);
    if (fn == 1) { *p = found; return 1; }
    return fn ? -1 : 0;
}

void v6donor_adopt(struct spec *sp) {
    const struct output *cd = spec_v6_donor(sp);
    if (!cd || cd->v6pfx_given) return;
    struct output *d = &sp->out[cd - sp->out];
    v6donor_derive(sp, d, &d->v6pfx);
}

void v6donor_sync(const struct spec *sp) {
    const struct output *d = spec_v6_donor(sp);
    if (!d || !d->mark) return;
    struct v6pfx want = d->v6pfx;
    if (!d->v6pfx_given) v6donor_derive(sp, d, &want);
    struct nfv_range6 w[1], have[NFV_RANGES6_MAX];
    size_t wn = v6pfx_range(&want, w[0].lo, w[0].hi) == 0 ? 1 : 0;
    /* NFPROTO_INET — 1: наша таблица всегда inet (набор читает forward_v6 в filter). */
    int hn = nfv_ranges6_read(1, nft_table(), V6DONOR_SET, have, NFV_RANGES6_MAX);
    if (hn < 0) return;                     /* набора нет (набор правил ещё не стоит) — нечего */
    if ((size_t)hn == wn && (!wn || (!memcmp(have[0].lo, w[0].lo, 16) &&
                                     !memcmp(have[0].hi, w[0].hi, 16))))
        return;
    char ps[64];
    v6pfx_str(&want, ps, sizeof(ps));
    if (nfv_ranges6_write(1, nft_table(), V6DONOR_SET, w, wn) != 0)
        fprintf(stderr, LOG_W "выход %s: префикс хоста %s в набор %s не лёг: %s\n", d->name, ps,
                V6DONOR_SET, strerror(errno));
    else
        fprintf(stderr, LOG_I "выход %s: префикс хоста — %s\n", d->name,
                wn ? ps : "не найден (у LAN нет адреса из префикса хоста)");
}

/* При сверке причину расхождения уже напечатал вызывающий. Первый отказ без
 * шлюза тоже объявлен отдельно, но это всё же переход на другой путь. */
enum fail_action { FAIL_ENTER, FAIL_ENTER_QUIET, FAIL_REPAIR };
static int apply_failed(const struct output *o, enum fail_action action) {
    char tbl[16];
    snprintf(tbl, sizeof(tbl), "%d", o->table);

    if (o->on_fail == FAIL_DROP) {
        /* blackhole, а не отсутствие маршрута: без маршрута пакет с меткой
         * провалится в следующую таблицу и уйдёт напрямую — то есть ровно туда,
         * куда его не пускали.
         *
         * Заменой, а не «сбросить таблицу и добавить запрет»: между сбросом и добавлением
         * таблица пуста, и помеченный пакет в это мгновение уходил напрямую — ровно то, от
         * чего запрет и ставится (см. «без мгновения пустоты» у table_bind). */
        int rc4 = table_bind(o, NULL);
        /* Правило — и здесь: без него blackhole лежит в таблице, которую никто не
         * спрашивает, и помеченный пакет провалится дальше и уйдёт напрямую — то самое, от
         * чего on_fail=drop и защищает. А снять правило было кому: прежний отказ мог
         * случиться в режиме direct/zapret (ниже), и режим меняют в интерфейсе, не
         * перезапуская ничего. Стоящее правило не снимается (rule_ensure): снять и поставить
         * заново значило бы на миг открыть тот же путь напрямую. */
        if (rule_ensure(o->mark, o->table)) return 1;
        /* IPv6 выхода — тот же запрет в его таблице IPv6. */
        int rc6 = route6_bind(o, NULL);
        /* Режим мог смениться с direct/zapret на drop, пока выход лежал: отметка «пущен
         * напрямую» от прежнего отказа здесь больше не правда. */
        failopen_mark(o, 0);
        /* Запрет поставлен — теперь он обязан касаться и уже установленных соединений,
         * иначе on_fail=drop это обещание только для новых. */
        evict_output(o);
        if (action == FAIL_ENTER && !rc4 && !rc6)
            fprintf(stderr, LOG_W "выход %s: живых устройств нет, трафик остановлен "
                            "(on_fail=drop)\n", o->name);
        return rc4 || rc6;
    }

    /* direct и zapret: снимаем правило, чтобы помеченный трафик шёл обычным путём, — и
     * обычным он обязан стать целиком, то есть и для общего обхода DPI: отметка в наборе
     * снимает с него бит «не для zapret» (см. out_failopen_capable в spec.h). Отметка — ДО
     * снятия соединений: следующий пакет каждого из них пройдёт разметку заново и должен
     * застать её уже на месте. Таблица сбрасывается — здесь пустота и есть обещанное: трафик
     * выхода идёт напрямую, и порядок двух команд этого не меняет. */
    rule_drop(o->mark, o->table);
    const char *flush[] = { "ip", "route", "flush", "table", tbl, NULL };
    run_quiet(flush);
    tcp_redir_sync(o, NULL);
    /* IPv6 — так же: правило снято, таблица пуста, IPv6 выхода идёт напрямую, как и IPv4. */
    if (out_route6(o)) {
        rule_drop6(o->mark, o->table);
        route6_flush(o->table);
    }
    failopen_mark(o, 1);
    /* При повторной сверке direct соединения уже идут напрямую. Для drop
     * выше снятие обязательно и при сверке, иначе запрет коснётся не всех. */
    if (action != FAIL_REPAIR || o->on_fail != FAIL_DIRECT) evict_output(o);

    if (action != FAIL_ENTER) return 0;
    if (o->on_fail == FAIL_ZAPRET && !zapret_running())
        fprintf(stderr, LOG_W "выход %s: живых устройств нет, трафик пущен напрямую, "
                        "но zapret не запущен — обхода DPI не будет\n", o->name);
    else
        fprintf(stderr, LOG_W "выход %s: живых устройств нет, трафик пущен напрямую "
                        "(on_fail=%s)\n", o->name,
                o->on_fail == FAIL_ZAPRET ? "zapret" : "direct");
    return 0;
}

int fo_fail_apply(const struct output *o) {
    return apply_failed(o, FAIL_ENTER);
}

/* Привязать таблицу выхода к устройству. Правило проверяется и при нужде возвращается,
 * потому что режим отказа мог его снять.
 *
 * Не static: этим же пользуется супервизор демона (supd.c, route_up), когда помощник выхода
 * сказал up с именем устройства, которое поднял. Момент, когда TUN готов нести трафик, знает
 * только помощник, и ждать его снаружи невозможно: помощник поднимается уже после apply. До 1.10
 * функцию поэтому звали сами клиенты VLESS и xsteer, в своём процессе; с шага 3 они говорят о
 * моменте событием, а привязывает демон — рядом со стражем правил и сторожем, и код
 * маршрутизации не едет в бинарник модуля (шаг 4). Одна функция вместо второй копии тех же
 * команд — иначе привязка «по up» и «от сторожа» разъехались бы.
 *
 * Порядок — сначала маршрут, потом правило, и ни одного снятия до того, как новое стоит (см.
 * «без мгновения пустоты» у table_bind). Маршрут первым: если правила не было (прежний отказ
 * в режиме direct), то появившееся правило должно сразу найти в таблице устройство, а не
 * пустоту. */
static struct route_facts route_facts_read(const struct output *o);
static struct route_facts route6_facts_read(const struct output *o);

/* Трафик выхода уже идёт в dev — правило на месте, в таблице IPv4 маршрут в dev, а IPv6 не ведёт
 * в другое устройство (запрет или пустота IPv6 соединений через эту таблицу не несли вовсе).
 * Состояние не прочиталось — «не знаю», то есть не то же самое. */
static int routing_already(const struct output *o, const char *dev, int *carrying) {
    struct route_facts f = route_facts_read(o);
    *carrying = f.known && f.rule && f.table == TBL_DEV;
    if (!f.known || !f.rule || f.table != TBL_DEV || strcmp(f.dev, dev) != 0) return 0;
    if (out_route6(o)) {
        struct route_facts f6 = route6_facts_read(o);
        if (f6.known && f6.rule && f6.table == TBL_DEV && strcmp(f6.dev, dev) != 0) return 0;
    }
    return 1;
}

int bind_device(struct output *o, const char *dev) {
    char tbl[16];
    snprintf(tbl, sizeof(tbl), "%d", o->table);
    /* Был ли маршрут в dev ДО привязки — решает, снимать ли соединения (ниже). */
    int carrying, same = routing_already(o, dev, &carrying);

    /* Выход снова несёт трафик сам — бит «не для zapret» его пакетам опять нужен. Снимается
     * до привязки и до снятия соединений по той же причине, по какой в apply_failed
     * ставится до них. При отказе привязки ниже отметка возвращается. */
    failopen_mark(o, 0);
    enum table_bind_result rc = table_bind(o, dev);
    int rule_rc = rule_ensure(o->mark, o->table);
    int rc6 = rc != TABLE_MAIN_FAILED ? route6_bind(o, dev) : 0;
    /* Соединения снимаются ЗДЕСЬ, а не в сторожевом проходе целиком: bind_device зовут,
     * когда маршрут выхода действительно меняется (первая привязка, смена устройства,
     * расхождение состояния), а не каждую минуту. Снимать записи на здоровом тике значило бы
     * рвать людям закачки раз в минуту без всякой причины.
     *
     * И только если маршрут ДО привязки вёл не туда. Первая привязка прохода («start»: записи
     * сторожа ещё нет — после старта демона, после apply с новым выходом) чаще всего застаёт
     * таблицу уже в нужном устройстве: её поставил apply (outputs_adopt_active_st). Соединения
     * тогда идут ровно туда, куда ведёт решение, и снимать их не за что, а цена снятия — не
     * переоткрытие, а мёртвое соединение: ответ сервера, пришедший без записи conntrack, обратно
     * не развернуть (masquerade, fake-IP), и долгое соединение, где сервер пишет первым после
     * молчания (SSE, веб-сокет открытой страницы), висит до обновления страницы. Стенд
     * tests/nestlong.sh: группа all на vpn, первый проход через 4 с после открытия соединений
     * снимал их все — ответ сервера доходил до роутера и пропадал.
     *
     * Отказ привязки (rc != 0) — не «маршрут уже туда»: ниже таблица сбросится или встанет запрет,
     * и записи, шедшие в это устройство, уйдут напрямую или в пустоту — снимать их надо. */
    /* Переключение между устройствами группы на роутере: conntrack хранит лист.
     * Не обходим все соединения ради метки группы. Выход из on_fail и старый
     * путь локального трафика Android по-прежнему требуют пересмотра. */
    if (rc == TABLE_MAIN_FAILED || (!same && !(carrying && plat()->netifd && group_carded(o))))
        evict_output(o);
    if (rc == TABLE_MAIN_FAILED) {
        /* Замена не прошла: устройство исчезло между проверкой и привязкой (свой же процесс
         * туннеля умер), нет прав. В таблице осталось то, что было, — прежнее устройство,
         * запрет или ничего, — и оставлять это на волю случая нельзя: пустая таблица — это не
         * «нет маршрута», а «ищи дальше», то есть напрямую, куда пакет не пускали. То же
         * решение принято в apply_routing (apply.c) и в apply_failed выше; здесь оно обязано
         * совпадать, иначе один и тот же случай означает в трёх местах разное. */
        fprintf(stderr, LOG_W "выход %s: не удалось привязать таблицу %s к %s — "
                        "устройство ещё живо?\n", o->name, tbl, dev);
        if (o->on_fail == FAIL_DROP) {
            int rc4 = table_bind(o, NULL);
            rc6 = route6_bind(o, NULL);
            if (!rule_rc && !rc4 && !rc6)
                fprintf(stderr, LOG_W "выход %s: трафик остановлен до успешной привязки "
                            "(on_fail=drop)\n", o->name);
        } else {
            /* direct/zapret: пустая таблица уводит пакет в main, то есть напрямую, — пусть
             * и идёт как обычный, через общий обход. Сброс — потому что замена не прошла и в
             * таблице могло остаться прежнее (мёртвое) устройство. */
            const char *flush[] = { "ip", "route", "flush", "table", tbl, NULL };
            run_quiet(flush);
            if (out_route6(o)) route6_flush(o->table);
            tcp_redir_sync(o, NULL);
            failopen_mark(o, 1);
        }
    }
    return rc != TABLE_BOUND || rule_rc || rc6;
}

/* ---- сверка фактического состояния маршрутизации -----------------------------
 *
 * Зачем это вообще есть. На живом роутере наблюдалось так: выход kind=vless сторож
 * объявляет не отвечающим, интерфейс поднимается заново и действительно поднимается,
 * пинг через устройство идёт, splify2 показывает выход живым — а ВСЕ каналы и маршруты,
 * которые через этот выход ходили, молчат. Перезапуск движка возвращает всё мгновенно.
 * Это описание не оборванного туннеля, а разъехавшейся ПОЛИТИЧЕСКОЙ маршрутизации: у
 * выхода своя таблица и своя метка, помеченный трафик ходит через `ip rule fwmark`, и
 * пинг с роутера в эту таблицу не заглядывает вовсе — потому «пинг есть» и «каналы
 * мертвы» спокойно живут вместе.
 *
 * Причина была в том, что состояние правилось ТОЛЬКО ПО СОБЫТИЮ «сменилось устройство»:
 * при was == chosen проход не проверял ничего. Сломать состояние при неизменном имени
 * устройства может как минимум четыре обычных вещи:
 *   - apply_failed при on_fail=drop ставит в таблицу `blackhole default`. Устройство
 *     потом оживает под тем же именем (процесс туннеля поднимает procd) — и запрет
 *     остаётся лежать до перезапуска движка;
 *   - apply, не найдя устройства, ставит тот же blackhole (см. apply_routing в apply.c);
 *   - apply_failed при on_fail=direct/zapret СНИМАЕТ правило fwmark, а возвращал его
 *     только bind_device по событию смены устройства;
 *   - процесс туннеля умер вместе со своим TUN — ядро вычистило из таблицы маршрут,
 *     ссылавшийся на исчезнувшее устройство, и таблица осталась ПУСТОЙ. Пустая таблица
 *     означает не «нет пути», а «ищи дальше»: помеченный пакет уходит напрямую, то есть
 *     ровно туда, куда его не пускали. Для человека это те же «сервисы не работают» —
 *     прямым путём они как раз и заблокированы.
 * Плюс гонка, которая не нуждается ни в одной поломке снаружи: таблицу к устройству
 * помощника привязывают в момент готовности TUN (до 1.10 — сам клиент vless, с шага 3 — демон
 * по up помощника, см. bind_device выше), и если проход сторожа в это время уже ждал в revive,
 * его apply_failed ложится ПОВЕРХ только что сделанной живой привязки. В одном процессе с
 * проходом гонка не пропала: проход — автомат на цикле событий, и up помощника может прийти
 * между его решением и действием; следующий проход (его будит тот же up) возвращает привязку.
 *
 * Почему проба здоровья этого не замечает. И `ping -I dev`, и проба TCP с
 * SO_BINDTODEVICE не несут нашей метки, поэтому таблицу выхода не спрашивают; больше
 * того, при заданном устройстве ядро, не найдя маршрута, считает адресата «за этим
 * устройством» и всё равно отправляет пакет. То есть проба принципиально не видит того
 * состояния, за которое сторож отвечает, и врать в сторону «всё хорошо» будет всегда.
 *
 * Отсюда решение: проверять ФАКТ, а не помнить событие. Раз в тик читаются `ip rule
 * show` и `ip route show table N` выхода, и если действительность разошлась с тем, что
 * должно быть, она приводится в порядок тем же bind_device (или тем же apply_failed).
 * Два коротких чтения на выход раз в минуту не стоят ничего рядом с туннелем, который
 * иначе лежит до перезапуска движка. Перезапуск движка лечением НЕ является: он лечит
 * следствие, и лечит его ровно тем, что переписывает эти же правила заново.
 *
 * Про cleanup_stale_routing (apply.c): там устройство выхода нарочно не проверяется, и
 * это решение остаётся в силе. Оно про ДРУГОЙ вопрос — «жива ли метка», и ответ «правило
 * снять нельзя только потому, что TUN ещё не поднялся» здесь ничем не задет: сверка
 * ниже правило не снимает, а возвращает. */

/* enum tbl_state и struct route_facts (known — удалось ли вообще прочитать состояние ядра;
 * это не перестраховка, а защита от худшего исхода всей затеи — см. failover_int.h) — в
 * failover_int.h: их читает и стенд failovermatch.
 *
 * Разбор дословного вывода `ip rule show` и `ip route show table N`.
 *
 * Чистая функция, без единого вызова ip: иначе решение «состояние разъехалось» нельзя
 * было бы закрыть стендом, а ошибка именно здесь ничего не сломает заметно — она просто
 * оставит туннель мёртвым до перезапуска движка, то есть вернёт ту самую неполадку.
 * Стенд: tests/failovermatch.c. */
struct route_facts route_facts_of(const char *rules, const char *routes,
                                  uint32_t mark, int table) {
    struct route_facts f;
    f.known = rules && rules[0] != '\0';
    f.rule = 0;
    f.table = TBL_EMPTY;
    f.dev[0] = '\0';
    f.backstop = 0;
    if (!f.known) return f;

    char want_tbl[16];
    snprintf(want_tbl, sizeof(want_tbl), "%d", table);

    for (const char *ln = rules; ln && *ln; ) {
        const char *end = strchr(ln, '\n');
        size_t len = end ? (size_t)(end - ln) : strlen(ln);
        char line[512];
        size_t n = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
        memcpy(line, ln, n);
        line[n] = '\0';
        ln = end ? end + 1 : NULL;

        const char *fm = strstr(line, "fwmark ");
        if (!fm) continue;
        char *stop = NULL;
        unsigned long got = strtoul(fm + 7, &stop, 16);
        if (!stop) continue;
        /* Маска обязана быть НАШЕЙ, и это проверка в обе стороны.
         *
         * Чужая маска (`fwmark 0x100000/0xff`) поймает не тот трафик: согласиться с таким
         * правилом значило бы не поставить своё. Отсутствие маски — тоже не наше: движок
         * ставит правило только с маской.
         *
         * Ядро печатает маску без ведущих нулей (`0x100000/0xff00000`) — форма проверена
         * на живом роутере, см. RULES_WITH в tests/failovermatch.c. */
        if (*stop != '/') continue;
        char *mstop = NULL;
        unsigned long msk = strtoul(stop + 1, &mstop, 16);
        if ((uint32_t)msk != STEER_MARK_MASK) continue;
        if ((uint32_t)got != mark) continue;
        /* Куда правило смотрит. Номер таблицы iproute2 печатает как есть, но может
         * напечатать и ИМЯ, если оно заведено в /etc/iproute2/rt_tables кем-то ещё.
         * Имя здесь не разрешить, и в этом случае правило считается нашим: метка уже
         * наша, а ставит её только наш набор правил. Другой ЧИСЛОВОЙ номер — наоборот,
         * повод правило пересоздать. */
        const char *lk = strstr(line, "lookup ");
        if (lk) {
            const char *t = lk + 7;
            size_t tl = strcspn(t, " \t");
            int numeric = tl > 0;
            for (size_t i = 0; i < tl; i++)
                if (!isdigit((unsigned char)t[i])) numeric = 0;
            if (numeric && (tl != strlen(want_tbl) || strncmp(t, want_tbl, tl) != 0))
                continue;
        }
        f.rule = 1;
    }

    for (const char *ln = routes; ln && *ln; ) {
        const char *end = strchr(ln, '\n');
        size_t len = end ? (size_t)(end - ln) : strlen(ln);
        char line[512];
        size_t n = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
        memcpy(line, ln, n);
        line[n] = '\0';
        ln = end ? end + 1 : NULL;

        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        /* Интересует только запись про default: адресные маршруты в таблице выхода
         * никому не мешают (их кладёт, например, `ip addr` на само устройство). */
        int blocked = !strncmp(p, "blackhole ", 10) || !strncmp(p, "unreachable ", 12) ||
                      !strncmp(p, "prohibit ", 9);
        if (blocked) {
            if (!strstr(p, "default")) continue;
            /* Запасной запрет — не «запрет в таблице»: он лежит у живого выхода всегда (см.
             * STEER_BACKSTOP_METRIC в spec.h), и счесть его запретом значило бы объявлять
             * разъехавшейся каждую исправную таблицу. */
            {
                char bm[32];
                snprintf(bm, sizeof(bm), " metric %d", STEER_BACKSTOP_METRIC);
                const char *mp = strstr(p, bm);
                if (mp && (mp[strlen(bm)] == '\0' || mp[strlen(bm)] == ' ' ||
                           mp[strlen(bm)] == '\t')) {
                    f.backstop = 1;
                    continue;
                }
            }
            f.table = TBL_BLACKHOLE;
            f.dev[0] = '\0';
            continue;
        }
        if (strncmp(p, "default", 7) != 0) continue;
        const char *d = strstr(p, " dev ");
        if (!d) { f.table = TBL_OTHER; continue; }
        d += 5;
        size_t dl = strcspn(d, " \t");
        if (dl == 0 || dl >= sizeof(f.dev)) { f.table = TBL_OTHER; continue; }
        memcpy(f.dev, d, dl);
        f.dev[dl] = '\0';
        f.via[0] = '\0';
        const char *via = strstr(p, " via ");
        if (via) sscanf(via + 5, "%45s", f.via);
        f.table = TBL_DEV;
    }
    return f;
}

/* Годится ли фактическое состояние для «выход живёт через dev». */
int routing_live_ok(const struct route_facts *f, const char *dev) {
    return f->rule && f->table == TBL_DEV && strcmp(f->dev, dev) == 0;
}

/* Годится ли фактическое состояние для «живых устройств нет» при данном режиме отказа.
 * drop требует и правила, и запрета в таблице: запрет без правила — это утечка напрямую
 * (таблицу никто не спрашивает), правило без запрета — трафик в мёртвый туннель. */
int routing_failed_ok(const struct route_facts *f, enum on_fail of) {
    /* Запрет — основной или только запасной: второе остаётся, когда ядро вычистило маршрут
     * исчезнувшего устройства, и трафик при нём стоит ровно так же. */
    if (of == FAIL_DROP)
        return f->rule && (f->table == TBL_BLACKHOLE || (f->table == TBL_EMPTY && f->backstop));
    return !f->rule;
}

/* Чем разошлось состояние при отказе. Отдельно от facts_why, потому что при отказе
 * «правило есть» бывает не бедой, а самой бедой: в режимах direct и zapret оно ОБЯЗАНО
 * быть снято, и сказать про такую таблицу «пуста — трафик уходил напрямую» значило бы
 * назвать бедой обещанное поведение. */
static const char *failed_why(const struct route_facts *f, enum on_fail of) {
    if (of != FAIL_DROP)
        return f->rule ? "правило fwmark на месте, хотя трафик обещан прямым путём"
                       : "правило fwmark снято";
    if (!f->rule) return "правила fwmark нет — помеченный трафик уходил напрямую";
    if (f->table == TBL_BLACKHOLE) return "запрет на месте";
    if (f->table == TBL_DEV) return "в таблице default на устройство, которое не отвечает";
    return "в таблице нет запрета — помеченный трафик уходил напрямую";
}

/* Чем именно разошлось — для журнала. Человек по этой строке отличает «правило снесли»
 * от «в таблице остался запрет», а это разные причины с разной историей. */
static const char *facts_why(const struct route_facts *f, const char *dev) {
    static char buf[128];
    if (!f->rule) return "правила fwmark нет";
    switch (f->table) {
    case TBL_EMPTY:
        return f->backstop ? "маршрута в устройство нет — трафик стоял на запасном запрете"
                           : "таблица пуста — помеченный трафик уходил напрямую";
    case TBL_BLACKHOLE:
        return "в таблице остался запрет (blackhole или prohibit)";
    case TBL_OTHER:
        return "default в таблице без устройства";
    case TBL_DEV:
        if (dev && strcmp(f->dev, dev)) {
            snprintf(buf, sizeof(buf), "default ведёт на %s, а не на %s", f->dev, dev);
            return buf;
        }
        snprintf(buf, sizeof(buf), "в таблице default на %s", f->dev);
        return buf;
    }
    return "состояние не разобрано";
}

/* Прочитать состояние ядра: правила (`ip -4 rule show`) и таблицу (`ip -4 route show table N`)
 * — сообщениями rtnetlink, напечатанными в той же форме (src/lib/rtnl.h: почему текстом и в
 * чём отличие от iproute2). Раньше это был popen `ip`: два процесса на выход на каждом проходе,
 * а сторож в демоне работает без процессов на проход. Не прочиталось — пустой текст, то есть
 * «состояние не известно», и сверка ничего не трогает (см. route_facts.known).
 *
 * Шов g_ip_show — для стенда failovermatch: ему ядро не дают, и он отвечает дословными дампами
 * `ip` с живого роутера (table < 0 — правила). В бою NULL. */
int (*g_ip_show)(int table, char *out, size_t n);

static void rules_show(char *out, size_t n) {
    out[0] = '\0';
    if (g_ip_show) g_ip_show(-1, out, n);
}

static void routes_show(int table, char *out, size_t n) {
    out[0] = '\0';
    if (g_ip_show) g_ip_show(table, out, n);
}

/* IPv6 — тем же приёмом. Стенд с g_ip_show без g_ip6_show получает пустой текст («не прочитать»). */
int (*g_ip6_show)(int table, char *out, size_t n);

static void rules6_show(char *out, size_t n) {
    out[0] = '\0';
    if (g_ip6_show) g_ip6_show(-1, out, n);
}

static void routes6_show(int table, char *out, size_t n) {
    out[0] = '\0';
    if (g_ip6_show) g_ip6_show(table, out, n);
}

/* Дамп правил семейства fam (4 или 6) — строка в куче любой длины, free вызывающему (пустая
 * строка — «не прочитать»). Правил на коробке по одному-два на выход и десятки чужих (mwan3, fw4,
 * чужие туннели); обрезанный дамп значил бы «нашего правила нет» и лишнюю копию каждый проход.
 * Швы стенда (g_ip_show) отвечают в буфер, для них — мегабайт. */
static char *rules_dump(int fam) {
    if (g_ip_show || g_ip6_show) {
        size_t n = 1u << 20;
        char *b = malloc(n);
        if (!b) return NULL;
        if (fam == 6) rules6_show(b, n);
        else rules_show(b, n);
        return b;
    }
    char *b = rtnl_rules_dup(fam == 6);
    return b ? b : strdup("");
}

/* Маршруты таблицы выхода — так же: строка в куче любой длины, free вызывающему; пустая — таблица
 * пуста, NULL — «не прочитать» (ошибка ядра, нехватка памяти): пустой дамп вместо этого сторож
 * читал бы как опустевшую таблицу и перепривязывал выход. Обрезанный дамп был бы тем же. */
static char *routes_dump(int fam, int table) {
    if (g_ip_show || g_ip6_show) {
        size_t n = 1u << 20;
        char *b = malloc(n);
        if (!b) return NULL;
        if (fam == 6) routes6_show(table, b, n);
        else routes_show(table, b, n);
        return b;
    }
    return rtnl_routes_dup(table, fam == 6);
}

/* Включён ли IPv6 на устройстве: /proc/sys/net/ipv6/conf/<dev>/disable_ipv6. Файла нет — IPv6 в
 * ядре нет вовсе или устройства нет: «выключен». Чтение файла, а не процесс: зовёт сверка. */
static int dev_v6_enabled(const char *dev) {
    char path[128];
    snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/disable_ipv6", dev);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int c = fgetc(f);
    fclose(f);
    return c == '0';
}

int routing6_live_ok(const struct route_facts *f, const char *dev, int dev_v6) {
    if (!f->rule) return 0;
    if (f->table == TBL_DEV && !strcmp(f->dev, dev)) return 1;
    /* IPv6 на устройстве выключен — маршрута в него быть не может, и запрет (основной или
     * запасной) — верное состояние: IPv6 выхода стоит, а не уходит напрямую. */
    return !dev_v6 && (f->table == TBL_BLACKHOLE || (f->table == TBL_EMPTY && f->backstop));
}

/* Имя осталось тем же, но DHCP/RA могли заменить или снять шлюз. При ошибке
 * чтения main не меняем привязку по догадке; отсутствие шлюза — известный ответ. */
static int device_route_ok(const struct route_facts *f, int fam, const char *dev) {
    struct rtnl_path path;
    int rc = rtnl_device_path(fam, dev, &path);
    if (rc == ENODATA) return fam == 6 && routing6_live_ok(f, dev, 0) && f->table != TBL_DEV;
    int ok = fam == 6 ? routing6_live_ok(f, dev, dev_v6_enabled(dev)) : routing_live_ok(f, dev);
    if (!ok || rc || f->table != TBL_DEV) return ok;
    unsigned char via[16];
    return path.len ? inet_pton(fam == 6 ? AF_INET6 : AF_INET, f->via, via) == 1 &&
                      !memcmp(via, path.via, path.len) : !f->via[0];
}

static struct route_facts route6_facts_read(const struct output *o) {
    char *rules = rules_dump(6);
    char *routes = rules ? routes_dump(6, o->table) : NULL;
    struct route_facts f;
    if (rules && routes) f = route_facts_of(rules, routes, o->mark, o->table);
    else memset(&f, 0, sizeof(f));
    free(rules);
    free(routes);
    return f;
}

static struct route_facts route_facts_read(const struct output *o) {
    /* Вывод `ip rule show` — это ВСЕ правила коробки, а не только наши: рядом живут mwan3, fw4 и
     * чужие туннели, у которых правил бывают десятки. Обрезанный дамп означал бы «нашего правила
     * нет» и пересоздание живой привязки каждую минуту — то есть короткий провал помеченного
     * трафика на ровном месте. Поэтому дампы в куче и любой длины. */
    char *rules = rules_dump(4);
    char *routes = rules ? routes_dump(4, o->table) : NULL;
    struct route_facts f;
    if (rules && routes) f = route_facts_of(rules, routes, o->mark, o->table);
    else memset(&f, 0, sizeof(f));
    free(rules);
    free(routes);
    return f;
}

/* ---- хранилище состояния сторожа: файлы каталога состояния ---------------------------
 *
 * Шов и почему он — в fostate.h. Здесь прежний путь: запись — файл <state_dir>/<имя>.
 * Замена — через временный файл и rename: status и apply читают `active` в любой момент, и
 * половина строк означала бы для них «сторож не проходил» у половины выходов; половина
 * замеров `latency` хуже их отсутствия (по ней сторож переключился бы на кандидата, чей замер
 * уцелел). */
/* Запись `select` — выбор человека у pick: manual — лежит не в каталоге состояния, а рядом со
 * спекой (steer_keep_dir, platform.h): каталог состояния роутера — tmpfs, и выбор, переживший
 * перезапуск, пропадал бы при перезагрузке. Пишется она только при смене выбора (rec_set в
 * fogroup.c сравнивает текст), то есть флеш видит запись на команду человека, а не на проход. */
static int files_keep(const char *name) {
    return !strcmp(name, "select");
}

static void files_path(const char *name, char *path, size_t n) {
    snprintf(path, n, "%s/%s", files_keep(name) ? steer_keep_dir() : steer_state_dir(), name);
}

static FILE *files_open_r(struct fo_store *st, const char *name) {
    (void)st;
    char path[320];
    files_path(name, path, sizeof(path));
    FILE *f = fopen(path, "r");
    /* Выбор, сделанный движком до переноса записи, лежит в каталоге состояния, пока роутер не
     * перезагружен: взять его оттуда, а следующая команда select положит его на место. */
    if (!f && files_keep(name)) {
        snprintf(path, sizeof(path), "%s/%s", steer_state_dir(), name);
        f = fopen(path, "r");
    }
    return f;
}

static void files_put(struct fo_store *st, const char *name, const char *data, size_t n) {
    (void)st;
    char path[320], tmp[336];
    files_path(name, path, sizeof(path));
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    size_t w = n ? fwrite(data, 1, n, f) : 0;
    /* Постоянный носитель: данные — на флеш до rename, иначе отключение питания сразу после
     * команды оставило бы на месте выбора пустой файл (переименование на jffs2/ubifs и ext4
     * доходит до носителя раньше данных). Записи редкие — цена fsync не видна. */
    int bad = fflush(f) != 0 || (files_keep(name) && fsync(fileno(f)) != 0);
    if (fclose(f) != 0 || bad || w != n || rename(tmp, path) != 0) unlink(tmp);
}

static const struct fo_store_ops files_ops = { files_open_r, files_put };
struct fo_store fo_store_files = { &files_ops };

/* Гистерезис возврата: сколько тиков подряд более предпочтительное устройство обязано быть
 * здоровым, прежде чем пул вернётся к нему с запасного. Возврат наверх «мгновенно, как только
 * ожил» на живом роутере обернулся мельканием: узел-предпочтение №0 подхватывался пробой раз в
 * минуту, трафик прыгал на него и через минуту падал обратно — и так по кругу, каждый прыжок
 * это до минуты мёртвого трафика. УХОД с мёртвого устройства при этом мгновенен и гистерезисом
 * не задерживается: держать трафик на упавшем туннеле нельзя. 0 — прежнее поведение (без
 * задержки). Читается один раз: окружение процесса за его жизнь не меняется. */
static int g_hyst_cache = -2;
static int failover_hyst(void) {
    if (g_hyst_cache == -2) {
        const char *e = getenv("STEER_FAILOVER_HYST");
        g_hyst_cache = e ? atoi(e) : 3;
        if (g_hyst_cache < 0) g_hyst_cache = 0;
    }
    return g_hyst_cache;
}
/* Стенду нужно менять порог между проходами одного процесса; в бою это не зовётся.
 * Объявление — в failover_int.h. */
void failover_hyst_reset_for_test(void) { g_hyst_cache = -2; }

/* Счётчик подряд-здоровых тиков более предпочтительного устройства — рядом с активным, третьим
 * полем в том же файле. Строки читаются по отдельности: старый файл без счётчика даёт ноль. Серия
 * прохода — массив по выходам спеки у failover_pass, в хранилище она уходит с active_save. */

/* ---- состояние замеров задержки -----------------------------------------------------
 *
 * ОТДЕЛЬНЫМ ФАЙЛОМ: замер не обязан совпадать по времени с проходом. Файл необязателен:
 * нет его — значит не мерили, и это законное начальное состояние.
 *
 * Строка: `выход устройство мс отметка`. Отметка — CLOCK_MONOTONIC в секундах, то есть время
 * с загрузки: по стенным часам сравнивать нельзя, ntpd на только что поднявшемся роутере
 * подводит их на годы, и любой замер выглядел бы свежим или древним. Цена — перезагрузка
 * обнуляет отсчёт и первый тик после неё меряет заново, что и правильно. */
/* Чтение и запись — folat.c (folat_rec_get, folat_rec_put): у группы, меренной по обоим
 * семействам, строка несёт ещё замеры IPv4 и IPv6, а читают запись и проход, и расписание замеров
 * демона, и status. Запись — заменой целиком (у файлов — временный файл и rename, см. files_put):
 * обрыв на середине оставил бы половину строк. */

static long mono_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec;
}

void fo_active_read(struct fo_store *st, const char *out, struct fo_active_record *a) {
    memset(a, 0, sizeof(*a));
    FILE *f = st->ops->open_r(st, "active");
    if (!f) return;
    char line[160], name[32];
    while (fgets(line, sizeof(line), f)) {
        struct fo_active_record rec = {0};
        int fields = sscanf(line, "%31s %31s %d #%15s %31s", name, rec.dev, &rec.streak, rec.why, rec.from);
        if (fields < 2 || strcmp(name, out)) continue;
        if (fields != 5) rec.why[0] = '\0';
        if (!strcmp(rec.from, "?")) rec.from[0] = '\0';
        *a = rec;
        break;
    }
    fclose(f);
}

void active_get_st(struct fo_store *st, const char *out, char *dev, size_t n) {
    struct fo_active_record a;
    fo_active_read(st, out, &a);
    snprintf(dev, n, "%s", a.dev);
}

void active_get(const char *out, char *dev, size_t n) {
    active_get_st(&fo_store_files, out, dev, n);
}

/* Записать выбор прохода — ТОЛЬКО если он отличается от записанного.
 *
 * Файл пишется в конце каждого прохода, а проход на телефоне — раз в минуту и по каждому
 * событию сети. Каталог состояния там — /data, то есть флеш, и безусловная запись означала бы
 * запись во флеш каждую минуту круглые сутки ради одного и того же текста: выбор устройства
 * меняется редко (переключение, отказ, счётчик гистерезиса при возврате). Требование владельца —
 * батарея и сон — это исключает. Сравнивается будущий текст целиком, как у реестра меток
 * (registry_assign в model/registry.c): чтение не пишет ничего.
 *
 * Заменой целиком (у файлов — через временный файл и rename, см. files_put): status и apply
 * читают этот файл в любой момент. */
static void active_save(struct fo_store *st, const struct spec *sp, const struct fo_active_record *active,
                        const int *failed) {
    /* Только при незавершённом переходе дописываем `#причина откуда 0`. Старый
     * fscanf читает это как ещё одну полную тройку: имя с # не бывает выходом,
     * и следующая строка не сдвигается. «?» — до старта записи не было. */
    size_t wcap = sp->out_n * 160 + 1, wn = 0;
    char *want = malloc(wcap);
    if (!want) return;
    for (size_t i = 0; i < sp->out_n; i++) {
        if (!out_has_device(&sp->out[i])) continue;
        const struct fo_active_record *a = &active[i];
        char tail[64] = "";
        if (a->why[0]) snprintf(tail, sizeof(tail), " #%s %s 0", a->why, a->from[0] ? a->from : "?");
        int w = snprintf(want + wn, wcap - wn, "%s %s %d%s\n", sp->out[i].name,
                         !failed[i] && sp->out[i].device[0] ? sp->out[i].device : "-", a->streak, tail);
        if (w < 0 || (size_t)w >= wcap - wn) break;
        wn += (size_t)w;
    }
    FILE *f = st->ops->open_r(st, "active");
    if (f) {
        char *have = malloc(wn + 1);
        size_t hn = have ? fread(have, 1, wn + 1, f) : (size_t)-1;
        fclose(f);
        int same = have && hn == wn && memcmp(have, want, wn) == 0;
        free(have);
        if (same) { free(want); return; }
    }
    st->ops->put(st, "active", want, wn);
    free(want);
}

/* Взять устройство, которое НЕСЁТ ТРАФИК СЕЙЧАС, а не первое по списку кандидатов.
 *
 * Поле `device` объявлено активным устройством выхода (см. struct output в spec.h), но
 * заполнял его до сих пор один сторож и только внутри своего процесса. Всякая другая
 * команда читает спеку заново, а там `device` — это ПЕРВЫЙ кандидат, то есть
 * предпочтение, а не факт. На выходе с одним устройством разницы нет, и её не было
 * видно; у пула она видна сразу: сторож увёл трафик на запасное устройство, а `status`
 * показывает основное с `up: false`, `diag` говорит «устройства нет», и на исправно
 * работающем пуле интерфейс рисует поломку. Тем же промахом болел приговор про
 * masquerade, ради которого владелец устройства и заводился: `out_for_device` спрашивали
 * про устройство, которое трафик не несёт (I-160).
 *
 * Порядок ответа, и он один на всех спрашивающих:
 *   1) запись сторожа, если названное ею устройство всё ещё кандидат этого выхода и всё
 *      ещё есть на роутере, — это и есть факт, добытый пробами;
 *   2) иначе первый существующий кандидат — записи нет (сторож ещё не проходил) или она
 *      устарела, но связывать таблицу с устройством, которого нет, незачем, когда рядом
 *      есть существующее;
 *   3) иначе оставляем как было: не из чего выбирать, и apply честно доложит отказ, а
 *      при on_fail=drop поставит запрет.
 *
 * Одна функция на apply и на отчёты не ради краткости: apply ПРИВЯЗЫВАЕТ таблицу к тому,
 * что вернули здесь, а status и diag рассказывают о том же самом. Разойдись они — и
 * интерфейс снова показывал бы не то, что применено.
 *
 * ГРУППА СПЕКИ v2 (именованные члены) идёт не по этим ступеням, а по правилу своего pick — тому
 * же решению, что принимает проход, только без проб (fog_pick_known в fogroup.c): жив ли член —
 * его последний приговор (запись `active` члена не «-») и наличие его устройства; manual — член
 * из `select`, balance — первый живой, order и latency — живой текущий, иначе первый живой (у
 * latency — лучший по последнему замеру). Живого, которого можно взять, нет — `failed`, и apply
 * ставит группе её on_fail сразу (apply_routing_one), а не устройство до первого прохода. Прежние
 * ступени здесь не годились: запись сторожа у группы — это его прошлое решение, а не правило, и
 * после перезагрузки (каталог состояния — tmpfs) её нет вовсе. Группа manual с выбором,
 * пережившим перезагрузку в файле `select`, тогда до первого прохода вела трафик через первого
 * члена, а при лежащем выбранном — тоже через первого живого вместо on_fail; запись, оставшаяся от
 * прежнего выбора (select сменили при выключенном движке или правкой файла), вела бы через
 * прежний член. Подробно — у fog_pick_known. */
void outputs_adopt_active(struct spec *sp) {
    outputs_adopt_active_st(sp, &fo_store_files);
}

void outputs_adopt_active_st(struct spec *sp, struct fo_store *st) {
    /* Состояние групп из записей (выбранный член, живые, выбор человека) — первым: у
     * группы v2 ниже выбранный член и живые считаются заново и ложатся поверх записи. */
    fog_adopt(sp, st);
    /* В порядке прохода (fog_order): у вложенной группы устройство — лист её выбора, и внешней
     * оно нужно уже выбранным. */
    size_t *ord = malloc((sp->out_n ? sp->out_n : 1) * sizeof(*ord));
    if (!ord) return;
    size_t on = fog_order(sp, ord);
    struct exit_view *views = exit_country_views(sp);
    for (size_t oi = 0; oi < on; oi++) {
        struct output *o = &sp->out[ord[oi]];
        if (!out_has_device(o)) continue;
        /* Вид недоступен (нет плагина): устройства нет и не будет, выход живёт по on_fail. */
        if (o->unavail) { o->failed = 1; continue; }
        char rec[32];
        active_get_st(st, o->name, rec, sizeof(rec));
        /* «-» — сторож признал выход неработающим и поставил on_fail (out_finish): и у группы, и
         * у выхода с одним устройством. Устройство ниже всё равно выбирается — о нём и говорят
         * поля status, — но трафик через него не идёт, и status с diag обязаны это сказать, а не
         * рисовать живым поднятое устройство. */
        o->failed = (o->verdict_ttl && st==&fo_store_files) || !strcmp(rec, "-");
        /* Выбирать есть из чего только у группы: у выхода с одним устройством кандидат — он
         * сам, и ответ всегда его устройство. */
        if (!out_group(o)) continue;

        size_t mn = out_members_n(sp, o);
#define M(k) out_member(sp, o, (k))
        struct group_cfg *g = &o->grp;
        /* Устройство вложенной группы уже выбрано по новой спеке, в active
         * до следующего прохода ещё может стоять прежнее. Для status сверяем
         * замер с тем же листом, по которому ниже выбирает fog_pick_known. */
        for (size_t k = 0; g->pick == PICK_LATENCY && k < mn; k++) {
            struct folat_rec rc;
            if (!folat_rec_get(st, o, M(k), M(k)->device, &rc)) continue;
            g->lat_ms[k] = rc.ms;
            g->lat4_ms[k] = rc.ms4;
            g->lat6_ms[k] = rc.ms6;
        }
        if (group_named(g)) {
            /* Приговор члена — его проход в том же обходе, и член стоит в порядке раньше группы:
             * его failed и device (у вложенной группы — её лист) выше уже подхвачены. Живые —
             * байты прямо в g->alive (длина members_n): маска в 32 бита ограничивала группу
             * тридцатью двумя членами. */
            unsigned char *alive = g->alive;
            for (size_t k = 0; k < mn; k++)
                alive[k] = !M(k)->failed && device_present(M(k)->device) && fog_cc_allowed(o, exit_leaf(sp,views,M(k),NULL));
            /* Несущий член — как у прохода: по записи groups, пока группа не в отказе; записи
             * groups нет — по устройству из active. */
            int cur = -1;
            if (rec[0] && strcmp(rec, "-") != 0) {
                cur = g->cur;
                for (size_t k = 0; k < mn && cur < 0; k++)
                    if (!strcmp(M(k)->device, rec)) cur = (int)k;
            }
            int k = fog_pick_known(sp, st, o, alive, cur);
            g->cur = k;
            o->failed = k < 0;
            /* В отказе устройство — то, о котором status и diag скажут «не отвечает»: у manual —
             * лист выбранного члена (трафик группы ждёт именно его), у остальных — первый
             * существующий член, как прежде. */
            if (k < 0 && g->pick == PICK_MANUAL) k = fog_manual_pick(sp, st, o);
            for (size_t j = 0; j < mn && k < 0; j++)
                if (device_present(M(j)->device)) k = (int)j;
            if (k >= 0 && (size_t)k < mn) snprintf(o->device, sizeof(o->device), "%s", M(k)->device);
            continue;
        }
        const char *pick = NULL;
        if (rec[0] && strcmp(rec, "-") != 0 && device_present(rec))
            for (size_t k = 0; k < mn && !pick; k++)
                if (!strcmp(M(k)->device, rec)) pick = M(k)->device;
        for (size_t k = 0; k < mn && !pick; k++)
            if (device_present(M(k)->device)) pick = M(k)->device;
        if (pick) snprintf(o->device, sizeof(o->device), "%s", pick);
#undef M
    }
    exit_views_free(views,sp->out_n);
    free(ord);
}

/* Поднять залипший туннель.
 *
 * Обязательно ifdown+ifup, а не просто ifup: в netifd `ifup` на уже поднятом
 * интерфейсе — no-op, поэтому залипший туннель сам не оживёт НИКОГДА, и сторож
 * просидит в резерве даже после того, как сервер вернулся. Лечится этим то, что
 * иначе не лечится: netifd разрешает имя эндпоинта один раз при подъёме (переезд по
 * DDNS не подхватывается), сокет остаётся привязан к отмершему пути UDP/CGNAT, а
 * состояние proto-error само не снимается.
 *
 * БЕЗОПАСНЫМ ЭТО НЕ ЯВЛЯЕТСЯ. Оживляется устройство, на которое всё ещё указывает таблица
 * выхода: у выхода с одним устройством другого нет, а у пула до оживления доходит только когда
 * молчат все. Пока молчание не подтверждено, через это устройство могут идти соединения людей,
 * и ifdown рвёт их все: туннель лежит от нескольких секунд до ≈70 с (ifup, рукопожатие, шаги
 * ожидания), а вернувшийся маршрут или вставший on_fail ещё и снимает записи conntrack выхода.
 * Раньше сюда приводил ОДИН проход без ответа — один потерянный эхо-запрос на цель или
 * короткий провал канала провайдера, — и долгий поток UDP (голос) через исправный туннель
 * рвался «сам по себе». Поэтому оживление — только после подтверждённого молчания: см. «СОМНЕНИЕ»
 * ниже (серия проходов, счётчик принятого устройством, путь наружу у самого роутера).
 *
 * Отдельная защита от циклов: перезапуск не чаще раза в NN секунд на устройство.
 * Мёртвый пир иначе получал бы ifdown/ifup каждую минуту, и туннель никогда не
 * успевал бы завершить рукопожатие. */
#define RESTART_COOLDOWN 300

/* То же без записи: разрешил бы restart_allowed перезапуск сейчас (fo_pass_defer_revive). */
static int restart_due(struct fo_store *st, const char *dev) {
    char name[48];
    snprintf(name, sizeof(name), "restart-%.32s", dev);
    FILE *f = st->ops->open_r(st, name);
    long last = 0;
    if (f) { if (fscanf(f, "%ld", &last) != 1) last = 0; fclose(f); }
    return !last || (long)time(NULL) - last >= RESTART_COOLDOWN;
}

static int restart_allowed(struct fo_store *st, const char *dev) {
    char name[48];
    snprintf(name, sizeof(name), "restart-%.32s", dev);
    FILE *f = st->ops->open_r(st, name);
    long last = 0;
    if (f) { if (fscanf(f, "%ld", &last) != 1) last = 0; fclose(f); }
    long now = (long)time(NULL);
    if (last && now - last < RESTART_COOLDOWN) return 0;
    char txt[32];
    int tn = snprintf(txt, sizeof(txt), "%ld\n", now);
    if (tn > 0) st->ops->put(st, name, txt, (size_t)tn);
    return 1;
}

void cleanup_probe_rule(void) {
    char prio[16];
    snprintf(prio, sizeof(prio), "%d", PROBE_PRIO);
    const char *del[] = { "ip", "-4", "rule", "del", "priority", prio, NULL };
    run_quiet(del);
}

/* То же для `steer down`: правило пробы — все копии, и таблица пробы. Проход, убитый SIGKILL
 * (init Android гасит сервис так), не успевает ни того, ни другого. */
void probe_rule_cleanup(void) {
    char prio[16], tbl[16];
    snprintf(prio, sizeof(prio), "%d", PROBE_PRIO);
    snprintf(tbl, sizeof(tbl), "%d", PROBE_TABLE);
    const char *del[] = { "ip", "-4", "rule", "del", "priority", prio, NULL };
    for (int i = 0; i < 16 && run_quiet(del) == 0; i++) {}
    const char *flush[] = { "ip", "route", "flush", "table", tbl, NULL };
    run_quiet(flush);
}

static void sig_cleanup(int sig) {
    cleanup_probe_rule();
    _exit(128 + sig);
}

void failover_pass_guard(void) {
    signal(SIGINT, sig_cleanup);
    signal(SIGTERM, sig_cleanup);
    /* Снять probe-rule, оставшийся от ПРЕЖНЕГО прохода, прежде чем ставить свой.
     * Обработчики выше и отмена прохода закрывают обычное завершение, но не SIGKILL и не
     * OOM-killer (I-022): после жёсткого убийства правило жило в ядре до ручной
     * чистки. Уборка при старте сторожа восстанавливает состояние независимо от
     * того, как умер предыдущий процесс, и идемпотентна — нет правила, нет дела. */
    cleanup_probe_rule();
}

static const char *on_fail_name(enum on_fail of) {
    return of == FAIL_DROP ? "drop" : of == FAIL_ZAPRET ? "zapret" : "direct";
}

/* Сказать получателю о перемене, если он есть. */
static void fo_emit(fo_event_fn ev, void *arg, enum fo_ev_kind kind, const struct output *o,
                    const char *from, const char *to, const char *why, const char *member) {
    if (!ev) return;
    struct fo_event e = { .kind = kind, .out = o->name, .from = from, .to = to, .why = why,
                          .on_fail = on_fail_name(o->on_fail), .member = member };
    ev(arg, &e);
}

/* ==== ПРОХОД — КОНЕЧНЫЙ АВТОМАТ НА ЦИКЛЕ СОБЫТИЙ ===========================================
 *
 * Решение владельца: сторож в демоне работает без fork на проход (docs/architecture.md, «4а»).
 * Всё, чего проход ждёт, — пробы устройств, внешние команды оживления, подъём устройства,
 * разрешение имени Endpoint, — он ждёт не синхронно, а шагом автомата: начал ожидание,
 * вернул управление циклу, а по готовности дескриптора, срабатыванию таймера или выходу
 * ребёнка продолжил с того места, где остановился. Цикл при этом свободен: демон отвечает на
 * status и apply посреди пробы, которая ждёт свои три секунды.
 *
 * ЛОГИКА ОДНА. Автомат — это прежний проход, разложенный по шагам, а не второй проход рядом с
 * ним: порядок обхода по via, «первый живой по предпочтению», гистерезис возврата, выбор по
 * замеру с допуском, оживление по порядку, сверка маршрутизации и on_fail — те же решения в том
 * же порядке, с теми же пробами (и тем же их числом: проба, которой прежний код не делал из-за
 * короткого замыкания условия, не делается и здесь). Состояния ниже названы по местам прежнего
 * кода, где он ждал. Им же пользуются все, кто проход зовёт:
 *   - демон с --watch (watchd.c) — на своём цикле, fo_pass_start;
 *   - `steer failover` — failover_pass: заводит цикл, крутит его до конца прохода и выходит.
 *
 * Что по-прежнему синхронно: действия над ядром в конце шага выхода — привязка таблицы
 * (`ip route replace`, `ip rule`), снятие соединений, отметка в наборе nft. Это доли
 * миллисекунды у ядра и случаются только при перемене (привязка, отказ, починка разъехавшегося
 * состояния), а не на каждом проходе; откладывать их значило бы откладывать решения прохода
 * до его конца. Сверка же, которая идёт на каждом проходе, читает ядро сообщениями rtnetlink
 * без процессов (rules_show, routes_show выше). Итог: проход по исправной спеке не запускает
 * ни одного процесса; процесс появляется только на ДЕЙСТВИЕ — ifdown/ifup, сигнал помощнику
 * через ubus, перепривязку, — или на пробу там, где проба ICMP из процесса запрещена (foprobe.h).
 *
 * ОЖИДАНИЕ ПОДЪЁМА при оживлении — до десяти секунд вместе с пробами. Уже начатую пробу
 * доводим до конца, чтобы не потерять успешный ответ. Шаг в секунду — таймер
 * цикла, а не sleep; и событие netlink о самом устройстве (появилось, поднялось, получило
 * адрес) проверяет его сразу, не дожидаясь конца шага. Такая внеочередная проверка шагом не
 * считается — предел ожидания прежний, — и за шаг она одна: пачка событий от одного ifup не
 * превращается в пачку проб. */

#define ICMP_PROBE_TIMEOUT_MS 3000                     /* как у прежнего `ping -W 3` */
/* Эхо-запросов на цель за её срок: сразу, через секунду и через две. Одна датаграмма теряется и
 * на исправном туннеле (очередь под нагрузкой, смена ключей, предел ICMP у адресата), а цель,
 * записанная мёртвой по одной потере, — половина пути к перезапуску туннеля. Три потери подряд
 * у одной цели и три у другой — это уже не случайность. Срок цели и прохода не вырос. */
#define ICMP_PROBE_TRIES 3
#define TCP_PROBE_TIMEOUT_MS  (TCP_PROBE_TIMEOUT * 1000)
#define REVIVE_WAIT_STEPS 10
#define REVIVE_STEP_MS 1000
/* Между ifdown и завершением ifup проход нельзя прервать даже ради apply.
 * По 25 с на команду ограничивают ожидание пары 50 секундами. */
#define IF_CMD_MAX_MS 25000
#define UBUS_MAX_MS   60000

/* Швы для стенда failovermatch (объявления — в failover_int.h). В бою все NULL. */
int (*g_icmp_probe)(const char *dev);
int (*g_cmd_hook)(const char *const argv[]);
long (*g_revive_step)(void);
int (*g_upstream_probe)(void);
long long (*g_dev_rx)(const char *dev);

/* ==== СОМНЕНИЕ: МОЛЧАНИЕ УСТРОЙСТВА, КОТОРОЕ НЕСЁТ ТРАФИК ===================================
 *
 * Ни одно устройство выхода не ответило на пробу. Раньше это сразу значило «мёртв»: оживление
 * (ifdown/ifup) и, если не ожило, on_fail со снятием соединений. Но проба — два адреса в
 * интернете, спрошенные раз в минуту, и молчит она не только у мёртвого туннеля: потерялись
 * эхо-запросы, моргнул канал провайдера (PPPoE переподключился — событие сети зовёт проход
 * через 5 с, когда WAN ещё не вернулся), адресаты режут ICMP. Цена ложного приговора — обрыв
 * каждого соединения выхода на время от нескольких секунд до ≈70 с; цена позднего — столько же
 * лишнего простоя у туннеля, который и так лежит. Поэтому приговор устройству, НА КОТОРОЕ
 * СЕЙЧАС ВЕДЁТ ТАБЛИЦА ВЫХОДА, выносится не по одному проходу. Пока он не вынесен, выход
 * остаётся как есть: маршрут в устройстве, соединения не тронуты, запись `active` прежняя
 * (трафик при этом никуда не утекает: у мёртвого туннеля он пропадает в туннеле, как пропал бы
 * в запрете).
 *
 * Три причины не верить молчанию, по порядку:
 *
 *  1. У САМОГО РОУТЕРА НЕТ ПУТИ НАРУЖУ (upstream_up): ядро не находит маршрута к адресу пробы
 *     мимо устройств выходов, хотя раньше он был, — WAN лежит. Туннелю тогда отвечать не через
 *     что, и его молчание говорит о провайдере, а не о туннеле. Оживлять нечего и вредно: ifup
 *     без WAN не поднимет ничего, а отметка «перезапускали» отложила бы настоящее оживление на
 *     RESTART_COOLDOWN. Серия не считается. Так для любого выхода — и для того, что уже в
 *     отказе.
 *
 *  2. УСТРОЙСТВО ПРИНИМАЕТ (dev_rx_bytes): счётчик принятых байт вырос с прошлого прохода.
 *     Принятое туннелем — то, что прислал и расшифровал его пир: туннель жив, что бы ни говорил
 *     ICMP, и перезапуск оборвал бы ровно тот трафик, который счётчик и показал. Серия
 *     сбрасывается. Свидетельством счётчик служит только у устройств без ARP (WireGuard, TUN,
 *     PPP): у Ethernet он растёт и от широковещательного шума сегмента, в котором интернета нет.
 *     Счётчик читается из /sys, как и наличие устройства, — без процессов; в rtnl.c чтения
 *     счётчиков нет, и заводить ради одного числа разбор IFLA_STATS64 незачем.
 *
 *  3. МОЛЧАНИЕ НЕ ПОДТВЕРЖДЕНО: проходов без ответа подряд меньше FAIL_PASSES.
 *
 * FAIL_PASSES = 3 — то же число, что у гистерезиса возврата (STEER_FAILOVER_HYST), и по той же
 * причине: один и два провала подряд на живом канале случаются, три проверки, разнесённые во
 * времени, — уже состояние, а не помеха. Чтобы подтверждение не стоило трёх минут, проход с
 * начатой серией просит следующий раньше периода (итог FO_PASS_RETRY, у демона — через
 * WATCH_RETRY_S = 15 с): серия из трёх проходов по ≈6 с пробы с двумя паузами по 15 с — около
 * 45 с от первого молчания до оживления вместо мгновенного. Провал короче этого туннель
 * переживает без нашего участия (WireGuard повторяет рукопожатие сам каждые 5 с), а дольше
 * 45 с молчит обычно то, что действительно надо перезапускать. У `steer failover` проход один
 * на запуск, и серию там растягивает тот, кто его зовёт.
 *
 * ЧЕГО СОМНЕНИЕ НЕ МЕНЯЕТ. Уход с молчащего устройства на ЖИВОЕ запасное — по-прежнему сразу, в
 * том же проходе: и у пула, и у группы v2 (её член в сомнении для группы «не отвечает», и
 * группа уходит на живого; держится за него она, только когда живых нет вовсе). Устройство,
 * которого нет (operstate down, имя исчезло) или у которого нет адреса IPv4, — отказ сразу:
 * сомневаться не в чем. Так же — когда «не работает» сказала не проба в сеть (ICMP, TCP), а
 * помощник туннеля или мера вида: они знают туннель изнутри. Выход, уже стоящий в отказе, оживляется как раньше — трафика через
 * него нет.
 *
 * ПАМЯТЬ — запись `doubt-<выход>` (fostate.h): `устройство серия принято причина`. Есть только
 * пока выход в сомнении; ответившая проба или вынесенный приговор её стирают, так что на
 * здоровом выходе проход не пишет ничего. */
#define FAIL_PASSES 3

enum { DOUBT_NONE, DOUBT_STREAK, DOUBT_RX, DOUBT_UPSTREAM };

struct doubt_rec {
    char dev[32];
    int fails;                 /* проходов подряд без ответа и без свидетельств жизни */
    long long rx;              /* принято устройством на прошлом проходе; -1 — не знаем */
    int why;                   /* чем кончился прошлый проход (DOUBT_*) — строка журнала на перемене */
};

static int doubt_get(struct fo_store *st, const char *out, struct doubt_rec *d) {
    char name[48];
    snprintf(name, sizeof(name), "doubt-%.31s", out);
    FILE *f = st->ops->open_r(st, name);
    if (!f) return 0;
    int n = fscanf(f, "%31s %d %lld %d", d->dev, &d->fails, &d->rx, &d->why);
    fclose(f);
    return n == 4;
}

static void doubt_put(struct fo_store *st, const char *out, const struct doubt_rec *d) {
    char name[48], txt[96];
    snprintf(name, sizeof(name), "doubt-%.31s", out);
    int n = snprintf(txt, sizeof(txt), "%s %d %lld %d\n", d->dev, d->fails, d->rx, d->why);
    if (n > 0) st->ops->put(st, name, txt, (size_t)n);
}

/* Стереть — только если есть что: здоровый выход не должен писать в хранилище на каждом
 * проходе (у `steer failover` это файл). */
static void doubt_clear(struct fo_store *st, const char *out) {
    struct doubt_rec d;
    if (!doubt_get(st, out, &d)) return;
    char name[48];
    snprintf(name, sizeof(name), "doubt-%.31s", out);
    st->ops->put(st, name, "", 0);
}

/* Сколько байт приняло устройство; -1 — свидетельством жизни счётчик не служит (устройство с
 * ARP — см. «СОМНЕНИЕ», причина 2) или не читается. */
static long long dev_rx_bytes(const char *dev) {
    if (g_dev_rx) return g_dev_rx(dev);
    char path[128];
    unsigned fl = 0;
    snprintf(path, sizeof(path), "/sys/class/net/%s/flags", dev);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int ok = fscanf(f, "%x", &fl) == 1;
    fclose(f);
    if (!ok || !(fl & (IFF_POINTOPOINT | IFF_NOARP))) return -1;
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes", dev);
    f = fopen(path, "r");
    if (!f) return -1;
    long long rx = -1;
    if (fscanf(f, "%lld", &rx) != 1) rx = -1;
    fclose(f);
    return rx;
}

enum fo_state {
    S_START, S_OUT, S_SCAN, S_SCAN_R, S_LAT, S_LAT_M, S_LAT_M_R, S_LAT_C, S_LAT_CUR_R,
    S_LAT_PICK, S_LAT_PICK_R, S_HYST, S_HYST_R, S_REV0, S_REV, S_REV_R, S_FIN, S_END,
    S_PROBE_ONLY, S_PROBE_ONLY_R, S_REVIVE_ONLY, S_REVIVE_ONLY_R,
    RV_START, RV_UBUS_R, RV_PAUSE, RV_DOWN, RV_DOWN_R, RV_UP_R, RV_WAIT_INIT, RV_WAIT_ARM,
    RV_WAITING, RV_WAIT_PROBE, RV_WAIT_R, RV_EV_PROBE, RV_EV_R, RV_KIND, RV_KIND_GO,
};

/* Вид пробы: здоровье через шов стенда (в проходе), здоровье устройства без шва (ожидание
 * подъёма при оживлении — так было и раньше: там спрашивалось само устройство), замер. */
enum { HP_HEALTH, HP_HEALTH_REAL, HP_LATENCY };

enum { ALIVE_NO, ALIVE_YES, ALIVE_HELD };

struct fo_run {
    struct loop *l;
    struct spec *sp;
    struct fo_store *st;
    struct fo_hsrc *hs;               /* источник здоровья помощников (fostate.h) */
    int verbose;
    fo_event_fn ev;
    void *ev_arg;
    fo_done_fn done;
    void *done_arg;
    struct loop_timer *kick;          /* первый шаг — оборотом цикла, а не изнутри fo_pass_start */
    enum fo_state s;
    int res;                          /* итог последнего ожидания */

    /* ---- проход (прежние локальные переменные failover_pass) ---- */
    int changed;
    /* Рабочие массивы прохода — по числу выходов спеки (n_out) и по числу членов самой большой
     * группы (maxm), выделяются в run_new и отдаются run_free: раньше стояли статическими на 16
     * выходов и 16 членов. */
    size_t n_out, maxm;
    struct fo_active_record *active;
    /* Кто в ЭТОМ проходе нашёл живое устройство (ALIVE_YES) или удержан в сомнении
     * (ALIVE_HELD): трафик через удержанного идёт, как шёл, — выход поверх него (via) остаётся,
     * а группа v2 считает такого члена не отвечающим и держится за него, только если живых нет. */
    int *alive;
    /* Кто в этом проходе остался без живого устройства — в файл active он ложится «-». Отдельно
     * от device: устройство выхода проход не стирает (см. out_finish), иначе выход, чьё
     * устройство названо членом группы ниже по спеке, перестал бы быть его владельцем. */
    int *failed;
    size_t *ord, ord_n, oi;
    size_t i;
    struct output *o;
    /* Кандидаты текущего выхода: члены группы или он сам (out_members). */
    const struct output **cand;
    size_t cand_n;
    const struct output *via;
    int via_down;
    int cur, first_h;
    int prev_member;                   /* подтверждённый выбор из groups, до подбора по device */
    size_t k;
    const char *chosen;
    int streak, new_streak, by_latency, cur_dead;
    int tol;
    long iv;
    int *path_error;                   /* по кандидату: локальная ошибка до отправки пробы */
    int *ms;
    /* Замеры по семействам (folat.h): v6 — группа меряется и по IPv6 (folat_want_v6). */
    int *ms4, *ms6;
    int v6;
    /* fo_pass_lat_extern: замеры по сроку делает расписание демона (folat.c), проход меряет только
     * живых членов без замера вовсе. */
    int lat_extern;
    int best, pick;
    /* Сколько выбранных замером оказались неживыми и были отброшены (S_LAT_PICK_R), и стоит ли
     * замер группы на паузе без трафика (idle_timeout) — тогда «замера нет» не неудача. */
    int lat_dropped, lat_idle;
    /* Группа v2 (именованные члены, group_named): здоровье члена — приговор его прохода (alive),
     * своих проб и оживления у группы нет (fogroup.c, шапка). pk — номер выбранного члена, galive —
     * живые члены; по выходам — для записи groups в конце прохода. */
    int named;
    int pk;
    unsigned char *galive;            /* по байту на члена: 1 — жив (раньше маска в 32 бита) */
    struct exit_view *views;
    int *grp_cur;
    unsigned char **grp_alive;        /* по выходу — свои байты по числу членов (или NULL) */
    fo_traffic_fn traffic;            /* трафик через группу — idle_timeout (fostate.h); NULL — нет */
    void *traffic_arg;
    int defer_rev;                    /* fo_pass_defer_revive: членов групп v2 не оживлять здесь */
    int rev_wanted;                   /* ...и такое оживление отложено — итог FO_PASS_REVIVE */
    /* Сомнение (см. «СОМНЕНИЕ» выше): held — текущий выход удержан на молчащем устройстве без
     * приговора (DOUBT_*), retry — у кого-то в проходе идёт серия, итог FO_PASS_RETRY. */
    int held;
    int retry;
    int cur_net;                      /* молчание текущего устройства — ответ пробы в сеть (hp.net) */
    int up_now;                       /* путь наружу у роутера в этом проходе: -2 — не спрошен */
    int probe_ok;                     /* проба ICMP или TCP какого-то выхода дошла до интернета */
    fo_revive_fn on_revive;           /* кому сказать, какое устройство проход взялся оживлять */
    void *on_revive_arg;

    /* ---- идущая проба ---- */
    struct {
        int kind;
        char dev[32];
        int ti, best, rule, path_error;
        int net;                      /* приговор здоровья — от пробы в сеть (ICMP, TCP), а не от помощника или вида */
        char src[64];
        struct foprobe *p;
        unsigned mark;                /* проба TCP: метка выхода с KC_TCP_REDIR (0 — через устройство) */
        const struct output *m;       /* замер: член группы (метка — у именованного) */
        struct folat_m *fm;           /* замер: идущий urltest члена (IPv4 и, если надо, IPv6) */
        int ms6;                      /* замер: итог по IPv6 (-2 — не мерили) */
    } hp;

    /* ---- идущее оживление ---- */
    struct {
        enum fo_state ret;
        const struct output *o;
        const struct output *ow;
        char dev[32];
        int i, extra, timer_fired, preempted;
        int64_t deadline;
        struct loop_timer *tm;
        int nl;
        struct fospawn *sp;
        struct gaiw *gw;
        struct kind_name names[KIND_NAMES_MAX];
        size_t nn;
    } rv;
};

static void fo_step(struct fo_run *r);

/* ---- проба --------------------------------------------------------------------------------- */

/* Правило пробы — см. шапку «ПРОБА ICMP» выше, почему оно остаётся при SO_BINDTODEVICE. */
static int probe_rule_set(struct fo_run *r, const struct rtnl_path *path) {
    struct in_addr src;
    if (inet_aton(r->hp.src, &src) == 0) return EINVAL;
    rtnl_rule_from(0, src, PROBE_TABLE, PROBE_PRIO);
    int rc = rtnl_put_path(4, PROBE_TABLE, path);
    if (rc) return rc;
    rc = rtnl_rule_from(1, src, PROBE_TABLE, PROBE_PRIO);
    if (rc) { rtnl_table_flush(PROBE_TABLE); return rc; }
    r->hp.rule = 1;
    return 0;
}

static void probe_rule_clear(struct fo_run *r) {
    if (!r->hp.rule) return;
    struct in_addr src;
    if (inet_aton(r->hp.src, &src) != 0) rtnl_rule_from(0, src, PROBE_TABLE, PROBE_PRIO);
    rtnl_table_flush(PROBE_TABLE);
    r->hp.rule = 0;
}

/* Итог TCP-цели: 1 — решено (здоровье нашло живую цель). Замер спрашивает все цели и берёт
 * ЛУЧШУЮ, а не первую ответившую: цели в разных сетях, и «первая ответила за 300 мс» на
 * канале, где вторая отвечает за 20, — это не задержка канала. */
static int hp_tcp_take(struct fo_run *r, int ok, int ms) {
    if (r->hp.kind == HP_LATENCY) {
        if (ok && ms >= 0 && (r->hp.best < 0 || ms < r->hp.best)) r->hp.best = ms;
        return 0;
    }
    if (ok) { r->res = 1; r->probe_ok = 1; return 1; }
    return 0;
}

static void hp_tcp_cb(void *arg, int ok, int ms);

/* 1 — проба идёт; 0 — кончилась, итог в r->res. */
static int hp_tcp_next(struct fo_run *r) {
    for (; PROBE_TARGETS[r->hp.ti]; r->hp.ti++) {
        int ok = 0, ms = -1;
        r->hp.p = foprobe_tcp(r->l, r->hp.dev, r->hp.mark, PROBE_TARGETS[r->hp.ti], TCP_PROBE_PORT,
                              TCP_PROBE_TIMEOUT_MS, hp_tcp_cb, r, &ok, &ms);
        if (r->hp.p) return 1;
        if (hp_tcp_take(r, ok, ms)) return 0;
    }
    r->res = r->hp.kind == HP_LATENCY ? r->hp.best : 0;
    return 0;
}

static void hp_tcp_cb(void *arg, int ok, int ms) {
    struct fo_run *r = arg;
    r->hp.p = NULL;
    if (!hp_tcp_take(r, ok, ms)) {
        r->hp.ti++;
        if (hp_tcp_next(r)) return;
    }
    fo_step(r);
}

static void hp_icmp_cb(void *arg, int ok, int ms);

static int hp_icmp_next(struct fo_run *r) {
    for (; PROBE_TARGETS[r->hp.ti]; r->hp.ti++) {
        int ok = 0;
        r->hp.p = foprobe_icmp(r->l, r->hp.dev, r->hp.src, PROBE_TARGETS[r->hp.ti],
                               ICMP_PROBE_TIMEOUT_MS, ICMP_PROBE_TRIES, hp_icmp_cb, r, &ok);
        if (r->hp.p) return 1;
        if (ok) break;
    }
    r->res = PROBE_TARGETS[r->hp.ti] != NULL;
    probe_rule_clear(r);
    return 0;
}

static void hp_icmp_cb(void *arg, int ok, int ms) {
    (void)ms;
    struct fo_run *r = arg;
    r->hp.p = NULL;
    if (ok) {
        r->res = 1;
        r->probe_ok = 1;
        probe_rule_clear(r);
    } else {
        r->hp.ti++;
        if (hp_icmp_next(r)) return;
    }
    fo_step(r);
}

/* ЗАМЕР — urltest (решение владельца, docs/architecture.md, «4в»): HTTP(S)-запрос к url группы
 * через члена, время до первого байта ответа 204/200 (src/daemon/urltest.c). Прежняя мера —
 * рукопожатие TCP через устройство — у VLESS мерила его собственный TUN: клиент завершает TCP у
 * себя, и «соединилось» приходило за доли миллисекунды при любом пути за туннелем. Первый байт
 * ответа приходит только с того конца пути.
 *
 * Через члена — меткой именованного члена (SO_MARK: правило fwmark члена и его таблица, тот же
 * путь, что у трафика группы и у `over`, включая TUN и цепочки подложек); у безымянного члена
 * пула v1 метки нет — привязкой к устройству (SO_BINDTODEVICE), как мерила и прежняя проба.
 * Замер члена целиком — folat_member (folat.c): у группы, меренной по обоим семействам, он идёт
 * по IPv4 и IPv6 сразу, итог IPv4 — в r->res, IPv6 — в r->hp.ms6. */
static void hp_url_cb(void *arg, int ms4, int ms6) {
    struct fo_run *r = arg;
    r->hp.fm = NULL;
    r->res = ms4;
    r->hp.ms6 = ms6;
    fo_step(r);
}

/* Спросить устройство dev выхода o. Состояние, в котором продолжить, вызывающий ставит ДО
 * вызова. 1 — проба идёт (вызывающий возвращает управление циклу, продолжение — из обратного
 * вызова); 0 — ответ уже есть, в r->res (здоровье 1/0, замер — мс или -1). */
static int hp_start(struct fo_run *r, int kind, const struct output *o, const char *dev) {
    const struct spec *sp = r->sp;
    r->hp.kind = kind;
    snprintf(r->hp.dev, sizeof(r->hp.dev), "%s", dev);
    r->hp.ti = 0;
    r->hp.best = -1;
    r->hp.net = 0;
    r->hp.path_error = 0;
    if (kind == HP_HEALTH && g_health_probe) { r->res = g_health_probe(sp, o, dev); return 0; }
    if (kind == HP_LATENCY) {
        int ms4 = -1, ms6 = -2;
        r->hp.fm = folat_member(r->l, sp, o, r->hp.m, dev, r->hs, r->v6, hp_url_cb, r, &ms4, &ms6);
        if (r->hp.fm) return 1;
        r->res = ms4;
        r->hp.ms6 = ms6;
        return 0;
    }
    r->res = 0;
    if (!device_present(dev)) return 0;
    o = out_for_device(sp, o, dev);
    /* TCP выхода с KC_TCP_REDIR завершает ядро и отдаёт слушателю модуля по метке (R-152) — проба идёт тем
     * же путём, с меткой выхода устройства, а не через TUN. */
    r->hp.mark = out_has_cap(o, KC_TCP_REDIR) ? o->mark : 0;
    /* Устройство создаёт наш процесс — сначала спросить о нём источник здоровья (fostate.h):
     * «не поднят» — приговор без пробы, «поднят» — дальше прежняя мера устройства, а у
     * помощника, который сам следит за узлом (watch), «поднят» — уже приговор: устройство на
     * месте (проверено выше), и проба TCP узла за ним не мерила бы (fostate.h, «ПОМОЩНИК, КОТОРЫЙ
     * СЛЕДИТ САМ»). */
    if (o->verdict_ttl) {
        struct fo_hstate h = {0};
        r->res = r->hs != &fo_hsrc_files && r->hs->ops->state(r->hs, o->name, &h) == 0 &&
                 h.st == FO_HS_UP && h.watch;
        return 0;
    }
    if (out_engine_managed(o)) {
        struct fo_hstate h = { FO_HS_UNKNOWN, 0, 0, 0 };
        if (r->hs->ops->state(r->hs, o->name, &h) == 0 && h.st != FO_HS_UNKNOWN) {
            if (h.st != FO_HS_UP) return 0;
            if (h.watch) { r->res = 1; return 0; }
        }
    }
    const struct kind_ops *k = kind_of(o);
    if (k->health) { r->res = k->health(sp, o, dev); return 0; }
    {
        int up = 0, fresh = 0;
        if (r->hs->ops->xsdev(r->hs, dev, &up, &fresh)) { r->res = fresh ? up : 1; return 0; }
    }
    r->hp.net = 1;
    if (out_has_cap(o, KC_TCP_PROBE)) return hp_tcp_next(r);
    struct rtnl_path path;
    r->hp.path_error = rtnl_device_path(4, dev, &path);
    if (r->hp.path_error) { r->hp.net = 0; return 0; }
    if (g_icmp_probe) { r->res = g_icmp_probe(dev); return 0; }
    if (!device_src(dev, r->hp.src, sizeof(r->hp.src))) return 0;
    r->hp.path_error = probe_rule_set(r, &path);
    if (r->hp.path_error) { r->hp.net = 0; return 0; }
    return hp_icmp_next(r);
}

/* Здоровье кандидата k текущего выхода. У группы v2 — приговор прохода самого члена в этом же
 * обходе (член идёт раньше группы — fog_order): проба та же, via тот же, оживление — его, и
 * второй пробы того же устройства из-за группы нет. У пула v1 и выхода-одиночки — проба. */
static int cand_health(struct fo_run *r, size_t k) {
    if (r->named) {
        r->res = r->galive[k];
        return 0;
    }
    return hp_start(r, HP_HEALTH, r->o, r->cand[k]->device);
}

/* ---- внешняя команда оживления --------------------------------------------------------------- */

static void cmd_cb(void *arg, int rc) {
    struct fo_run *r = arg;
    r->rv.sp = NULL;
    r->res = rc;
    fo_step(r);
}

/* 1 — команда идёт; 0 — кончилась (итог в r->res). Шов g_cmd_hook — стенду: команда
 * «выполняется» его журналом и кончается сразу. */
static int cmd_start(struct fo_run *r, const char *const argv[], int timeout_ms) {
    if (g_cmd_hook) { r->res = g_cmd_hook(argv); return 0; }
    int rc = -1;
    r->rv.sp = fospawn_start(r->l, argv, timeout_ms, cmd_cb, r, &rc);
    if (r->rv.sp) return 1;
    r->res = rc;
    return 0;
}

/* ---- оживление: таймер шага и события netlink --------------------------------------------- */

static void rv_arm(struct fo_run *r) {
    long ms = g_revive_step ? g_revive_step() : REVIVE_STEP_MS;
    loop_timer_set(r->rv.tm, ms);
}

static void rv_timer(struct loop *l, struct loop_timer *t, void *arg) {
    (void)l; (void)t;
    struct fo_run *r = arg;
    switch (r->s) {
    case RV_PAUSE:                    /* пауза после сигнала помощнику */
        r->s = RV_DOWN;
        fo_step(r);
        return;
    case RV_WAITING:                  /* шаг ожидания кончился — проба */
        r->rv.i++;
        r->s = RV_WAIT_PROBE;
        fo_step(r);
        return;
    case RV_EV_R:                     /* шаг кончился посреди внеочередной пробы */
        r->rv.timer_fired = 1;
        return;
    default:
        return;
    }
}

static void rv_nl_close(struct fo_run *r) {
    if (r->rv.nl < 0) return;
    loop_fd_del(r->l, r->rv.nl);
    close(r->rv.nl);
    r->rv.nl = -1;
}

/* Событие о самом устройстве оживления (по номеру: у только что созданного он уже есть на
 * момент события) — внеочередная проба, одна за шаг. */
static void rv_nl(struct loop *l, int fd, uint32_t ev, void *arg) {
    (void)l; (void)ev;
    struct fo_run *r = arg;
    unsigned idx = if_nametoindex(r->rv.dev);
    int mine = 0;
    _Alignas(struct nlmsghdr) char buf[8192];
    ssize_t n;
    while ((n = recv(fd, buf, sizeof(buf), 0)) > 0 || (n < 0 && errno == ENOBUFS)) {
        if (n < 0) { mine = 1; continue; }   /* события потеряны — могли быть и наши */
        int left = (int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)left);
             h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_type == RTM_NEWLINK &&
                h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ifinfomsg))) {
                const struct ifinfomsg *ifi = NLMSG_DATA(h);
                if (idx && (unsigned)ifi->ifi_index == idx) mine = 1;
            } else if (h->nlmsg_type == RTM_NEWADDR &&
                       h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ifaddrmsg))) {
                const struct ifaddrmsg *ifa = NLMSG_DATA(h);
                if (idx && ifa->ifa_index == idx) mine = 1;
            }
        }
    }
    if (mine && r->s == RV_WAITING && !r->rv.extra) {
        r->rv.extra = 1;
        r->s = RV_EV_PROBE;
        fo_step(r);
    }
}

static void rv_nl_open(struct fo_run *r) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) return;
    struct sockaddr_nl a;
    memset(&a, 0, sizeof(a));
    a.nl_family = AF_NETLINK;
    a.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0 ||
        loop_fd_add(r->l, fd, EPOLLIN, rv_nl, r) != 0) {
        close(fd);
        return;
    }
    r->rv.nl = fd;
}

/* Клиент ищет узел сам либо супервизор запустит его заново. В обоих случаях up позовёт
 * проход сам. Спрашивается у ВЛАДЕЛЬЦА устройства, как и всё о здоровье. */
static enum fo_hs rv_async(struct fo_run *r, const struct output *o, const char *dev) {
    const struct output *ow = out_for_device(r->sp, o, dev);
    struct fo_hstate h = { FO_HS_UNKNOWN, 0, 0, 0 };
    if (out_engine_managed(ow) && r->hs->ops->state(r->hs, ow->name, &h) == 0 &&
        (h.st == FO_HS_STOPPED || (h.st == FO_HS_DOWN && h.watch))) return h.st;
    return FO_HS_UNKNOWN;
}

/* Начать оживление устройства dev выхода o; итог (1 — ожило) — в r->res в состоянии ret. */
static void rv_begin(struct fo_run *r, const struct output *o, const char *dev, enum fo_state ret) {
    r->rv.ret = ret;
    r->rv.o = o;
    r->rv.ow = NULL;
    if (dev != r->rv.dev) snprintf(r->rv.dev, sizeof(r->rv.dev), "%s", dev);
    r->rv.i = r->rv.extra = r->rv.timer_fired = 0;
    r->rv.nn = 0;
    r->s = RV_START;
}

static void rv_done(struct fo_run *r, int res) {
    rv_nl_close(r);
    loop_timer_stop(r->rv.tm);
    r->res = res;
    r->s = r->rv.ret;
}

static void rv_gai_cb(void *arg, const struct kind_name *names, size_t n) {
    struct fo_run *r = arg;
    r->rv.gw = NULL;
    if (n > KIND_NAMES_MAX) n = KIND_NAMES_MAX;
    memcpy(r->rv.names, names, n * sizeof(names[0]));
    r->rv.nn = n;
    fo_step(r);
}

/* ---- заведение и уход ----------------------------------------------------------------------- */

static void run_kick(struct loop *l, struct loop_timer *t, void *arg) {
    (void)l; (void)t;
    fo_step(arg);
}

static void run_free_arrays(struct fo_run *r) {
    if (r->grp_alive)
        for (size_t i = 0; i < r->n_out; i++) free(r->grp_alive[i]);
    exit_views_free(r->views,r->n_out);
    free(r->grp_alive);
    free(r->active); free(r->alive); free(r->failed); free(r->ord); free(r->grp_cur);
    free(r->path_error); free(r->cand); free(r->ms); free(r->ms4); free(r->ms6); free(r->galive);
}

static struct fo_run *run_new(struct loop *l, struct spec *sp, struct fo_store *st, int verbose,
                              fo_event_fn ev, void *ev_arg, fo_done_fn done, void *done_arg) {
    struct fo_run *r = calloc(1, sizeof(*r));
    if (!r) return NULL;
    /* Рабочие массивы: по выходу и по члену самой большой группы. */
    r->n_out = sp->out_n ? sp->out_n : 1;
    r->maxm = 1;
    for (size_t i = 0; i < sp->out_n; i++) {
        const struct group_cfg *g = out_group(&sp->out[i]);
        if (g && g->members_n > r->maxm) r->maxm = g->members_n;
    }
    r->active = calloc(r->n_out, sizeof(*r->active));
    r->alive = calloc(r->n_out, sizeof(int));
    r->failed = calloc(r->n_out, sizeof(int));
    r->ord = calloc(r->n_out, sizeof(size_t));
    r->grp_cur = calloc(r->n_out, sizeof(int));
    r->grp_alive = calloc(r->n_out, sizeof(*r->grp_alive));
    r->path_error = calloc(r->maxm, sizeof(int));
    r->cand = calloc(r->maxm, sizeof(*r->cand));
    r->ms = calloc(r->maxm, sizeof(int));
    r->ms4 = calloc(r->maxm, sizeof(int));
    r->ms6 = calloc(r->maxm, sizeof(int));
    r->galive = calloc(r->maxm, 1);
    if (!r->active || !r->alive || !r->failed || !r->ord || !r->grp_cur || !r->grp_alive ||
        !r->path_error || !r->cand || !r->ms || !r->ms4 || !r->ms6 || !r->galive) {
        run_free_arrays(r);
        free(r);
        return NULL;
    }
    r->l = l;
    r->sp = sp;
    r->st = st;
    r->hs = &fo_hsrc_files;
    r->verbose = verbose;
    r->ev = ev;
    r->ev_arg = ev_arg;
    r->done = done;
    r->done_arg = done_arg;
    r->rv.nl = -1;
    r->up_now = -2;
    r->kick = loop_timer_new(l, run_kick, r);
    r->rv.tm = loop_timer_new(l, rv_timer, r);
    if (!r->kick || !r->rv.tm) {
        loop_timer_free(r->kick);
        loop_timer_free(r->rv.tm);
        run_free_arrays(r);
        free(r);
        return NULL;
    }
    return r;
}

static void run_free(struct fo_run *r) {
    if (r->hp.p) foprobe_cancel(r->hp.p);
    if (r->hp.fm) folat_member_cancel(r->hp.fm);
    probe_rule_clear(r);
    if (r->rv.sp) fospawn_cancel(r->rv.sp);
    if (r->rv.gw) gaiw_cancel(r->rv.gw);
    rv_nl_close(r);
    loop_timer_free(r->rv.tm);
    loop_timer_free(r->kick);
    run_free_arrays(r);
    free(r);
}

static void run_end(struct fo_run *r, int res) {
    fo_done_fn done = r->done;
    void *arg = r->done_arg;
    run_free(r);
    if (done) done(arg, res);
}

struct fo_run *fo_pass_start(struct loop *l, struct spec *sp, struct fo_store *st, int verbose,
                             fo_event_fn ev, void *ev_arg, fo_done_fn done, void *done_arg) {
    struct fo_run *r = run_new(l, sp, st, verbose, ev, ev_arg, done, done_arg);
    if (!r) return NULL;
    r->s = S_START;
    loop_timer_set(r->kick, 0);
    return r;
}

void fo_pass_abort(struct fo_run *r) {
    if (r) run_free(r);
}

int fo_pass_preempt(struct fo_run *r) {
    if (r && (r->s == RV_DOWN_R || r->s == RV_UP_R)) {
        r->rv.preempted = 1;
        return 1;
    }
    fo_pass_abort(r);
    return 0;
}

#ifdef STEER_WATCH_FIXTURE
/* Между запуском ifdown и ответом netifd. */
void fo_fixture_down(struct fo_run *r) {
    r->s = RV_DOWN_R;
    strcpy(r->rv.dev, "fixture0");
}
void fo_fixture_down_done(struct fo_run *r) { cmd_cb(r, 0); }
#endif

void fo_pass_helpers(struct fo_run *r, struct fo_hsrc *hs) {
    if (r) r->hs = hs ? hs : &fo_hsrc_files;
}

void fo_pass_traffic(struct fo_run *r, fo_traffic_fn fn, void *arg) {
    if (!r) return;
    r->traffic = fn;
    r->traffic_arg = arg;
}

void fo_pass_defer_revive(struct fo_run *r) {
    if (r) r->defer_rev = 1;
}

void fo_pass_lat_extern(struct fo_run *r) {
    if (r) r->lat_extern = 1;
}

void fo_pass_on_revive(struct fo_run *r, fo_revive_fn fn, void *arg) {
    if (!r) return;
    r->on_revive = fn;
    r->on_revive_arg = arg;
}

/* ---- путь наружу у самого роутера («СОМНЕНИЕ», причина 1) --------------------------------
 *
 * Вопрос ядру — один поиск маршрута к первому адресу пробы без метки (`ip route get 1.1.1.1`):
 * так ушёл бы пакет самого роутера. 1 — путь есть: маршрут ведёт в поднятое устройство; 0 —
 * пути нет: ядро отвечает «сеть недостижима» или устройство маршрута лежит; -1 — судить нечем:
 * netlink отказал, маршрут ведёт в устройство одного из выходов (туннель, в который завёрнут
 * трафик самого роутера, себе путём наружу не служит, а маршрут к его серверу отсюда не
 * узнать) или платформа держит маршруты сетей не в main (телефон: netd).
 *
 * «Пути нет» значит «молчит провайдер» только там, где путь БЫЛ: у роутера без маршрута по
 * умолчанию в main (выход наружу только отдельным маршрутом к серверу туннеля; стенд в
 * пространстве имён без WAN) его нет никогда, и туннели при этом работают. Поэтому проход
 * помнит, что видел путь (запись `upstream`, fostate.h), и верит его отсутствию только после
 * этого. И забывает, когда видит обратное: проба выхода дошла до интернета, а пути по-прежнему
 * «нет» — значит по этому маршруту здесь судить нельзя (upstream_learn в конце прохода). */
static int upstream_now(const struct spec *sp) {
    if (!plat()->netifd) return -1;
    struct in_addr a;
    if (inet_aton(PROBE_TARGETS[0], &a) == 0) return -1;
    char dev[IF_NAMESIZE];
    int rc = rtnl_route_dev(a, dev, sizeof(dev));
    if (rc == ENETUNREACH || rc == EHOSTUNREACH) return 0;
    if (rc != 0) return -1;
    for (size_t i = 0; i < sp->out_n; i++)
        if (out_has_device(&sp->out[i]) && !strcmp(sp->out[i].device, dev)) return -1;
    for (size_t i = 0; i < sp->anon_n; i++)
        if (!strcmp(sp->anon[i].device, dev)) return -1;
    return device_present(dev) ? 1 : 0;
}

static int upstream_seen(struct fo_store *st) {
    FILE *f = st->ops->open_r(st, "upstream");
    if (!f) return 0;
    int v = 0;
    if (fscanf(f, "%d", &v) != 1) v = 0;
    fclose(f);
    return v == 1;
}

/* Есть ли у роутера путь наружу; не узнать — «есть»: по незнанию оживление не запрещаем. */
static int upstream_up(struct fo_run *r) {
    if (g_upstream_probe) return g_upstream_probe();
    if (r->up_now == -2) r->up_now = upstream_now(r->sp);
    return !(r->up_now == 0 && upstream_seen(r->st));
}

/* Конец прохода: запомнить, что путь наружу есть, или забыть, если проба выхода дошла до
 * интернета без него. Запись меняется только на перемене — здоровый проход ничего не пишет. */
static void upstream_learn(struct fo_run *r) {
    if (g_upstream_probe) return;
    if (r->up_now == -2) r->up_now = upstream_now(r->sp);
    int seen = upstream_seen(r->st);
    if (r->up_now == 1 && !seen) r->st->ops->put(r->st, "upstream", "1\n", 2);
    else if (r->up_now == 0 && seen && r->probe_ok) r->st->ops->put(r->st, "upstream", "", 0);
}

/* Ни одно устройство выхода не ответило: вынести ли приговор или удержать выход на устройстве,
 * которое несёт его трафик (см. «СОМНЕНИЕ»). DOUBT_NONE — приговор (оживление и on_fail);
 * иначе — причина удержания, и запись сомнения обновлена. up — есть ли путь наружу. */
static int doubt_judge(struct fo_run *r, const struct output *o, int up) {
    if (r->cur < 0 || (size_t)r->cur >= r->cand_n) return DOUBT_NONE;
    /* Сомневаться можно в пробе, ушедшей в сеть. «Не работает» от помощника, который сам следит
     * за узлом, от вида (awg: рукопожатие устарело) или от файла состояния туннеля — приговор
     * того, кто знает туннель изнутри и свои повторы уже сделал. */
    if (!r->cur_net) return DOUBT_NONE;
    const char *dev = r->cand[r->cur]->device;
    /* Устройства нет или у него нет адреса IPv4 — оно трафик не несёт (см. device_src), и
     * сомневаться не в чем. */
    char src[64];
    if (!device_present(dev) || !device_src(dev, src, sizeof(src))) return DOUBT_NONE;
    struct doubt_rec d;
    int have = doubt_get(r->st, o->name, &d) && !strcmp(d.dev, dev);
    if (!have) {
        memset(&d, 0, sizeof(d));
        snprintf(d.dev, sizeof(d.dev), "%s", dev);
        d.rx = -1;
    }
    long long rx = dev_rx_bytes(dev);
    int was = d.why, why;
    if (!up) {
        why = DOUBT_UPSTREAM;
        d.fails = 0;
    } else if (have && d.rx >= 0 && rx > d.rx) {
        why = DOUBT_RX;
        d.fails = 0;
    } else if (++d.fails < FAIL_PASSES) {
        why = DOUBT_STREAK;
    } else {
        return DOUBT_NONE;                  /* запись сотрёт S_FIN: приговор вынесен */
    }
    d.rx = rx;
    d.why = why;
    doubt_put(r->st, o->name, &d);
    /* Строка — на перемене причины и на каждом шаге серии (их не больше FAIL_PASSES - 1): выход,
     * чьи адресаты пробы режут ICMP, иначе писал бы одно и то же каждый проход. */
    if (why == DOUBT_STREAK)
        fprintf(stderr, LOG_W "выход %s: %s не отвечает (%d из %d подряд) — трафик пока не трогаю, "
                        "проверю ещё раз\n", o->name, dev, d.fails, FAIL_PASSES);
    else if (why != was || r->verbose)
        fprintf(stderr, LOG_W "выход %s: %s не отвечает на пробу, но %s — туннель не трогаю\n",
                o->name, dev,
                why == DOUBT_RX ? "принимает трафик"
                                : "у роутера нет пути наружу: молчит провайдер");
    return why;
}

/* Выход o — член группы спеки v2 (именованные члены)? */
static int named_member(const struct spec *sp, const struct output *o) {
    size_t idx = spec_out_idx(sp, o);
    if (idx == (size_t)-1) return 0;        /* безымянный член пула v1 — не член группы v2 */
    for (size_t j = 0; j < sp->out_n; j++) {
        const struct group_cfg *g = out_group(&sp->out[j]);
        if (!g || !group_named(g)) continue;
        for (size_t k = 0; k < g->members_n; k++)
            if (g->members[k] == idx) return 1;
    }
    return 0;
}

struct default_check { const char *dev; int found; };
static void check_default_dev(const char *dev, void *ctx) {
    struct default_check *c = ctx;
    if (!strcmp(dev, c->dev)) c->found = 1;
}

/* Проверяем оба семейства, включая multipath и default без via (PPPoE).
 * Не удалось убедиться, что это не WAN роутера, — тоже не перезапускаем. */
static int restart_protected(const char *dev) {
    struct default_check c = { .dev = dev };
    int rc = rtnl_default_devs(check_default_dev, &c);
    if (rc || c.found) {
        fprintf(stderr, LOG_W "%s: %s — интерфейс не перезапускаю\n", dev,
                rc ? "не удалось проверить default в main" : "через устройство идёт default роутера");
        return 1;
    }
    struct rtnl_path path;
    if (rtnl_device_path(4, dev, &path) == ENODATA) {
        fprintf(stderr, LOG_W "%s: у устройства нет шлюза IPv4 — жду маршрут в main\n", dev);
        return 1;
    }
    return 0;
}

/* ---- шаг выхода: действия после решения (прежний хвост тела цикла failover_pass) ----------- */

static void transition_pending(struct fo_active_record *a, const char *why) {
    if (!a->why[0]) snprintf(a->from, sizeof(a->from), "%s", a->dev);
    if (why != a->why) snprintf(a->why, sizeof(a->why), "%s", why);
}

static void out_finish(struct fo_run *r) {
    struct output *o = r->o;
    const char *chosen = r->chosen;
    struct fo_active_record *a = &r->active[r->i];
    int pending = a->why[0] != '\0';
    const char *was = pending ? a->from : a->dev;
    a->streak = r->new_streak;
    r->alive[r->i] = !chosen ? ALIVE_NO : r->held ? ALIVE_HELD : ALIVE_YES;
    /* Группа v2: выбранный член — в событие и в запись groups. */
    const char *member = NULL;
    const struct group_cfg *gcf = out_group(o);
    if (r->named) {
        r->grp_cur[r->i] = chosen ? r->pk : -1;
        free(r->grp_alive[r->i]);
        r->grp_alive[r->i] = r->cand_n ? malloc(r->cand_n) : NULL;
        if (r->grp_alive[r->i]) memcpy(r->grp_alive[r->i], r->galive, r->cand_n);
        if (chosen && r->pk >= 0 && (size_t)r->pk < r->cand_n) member = out_member_name(r->cand[r->pk]);
    }
    /* Причину назвать надо: иначе «живых устройств нет» стоит у выхода, чьё устройство на
     * месте и чья проба, спроси её, ответила бы «да». Строка — на переходе в отказ (как и
     * объявление apply_failed) или при -v, а не на каждом проходе. */
    if (r->via_down && (r->verbose || strcmp(was, "-") != 0))
        fprintf(stderr, LOG_W "выход %s: идёт через %s, а тот не работает — выход "
                        "считается нерабочим\n", o->name, r->via->name);

    int pin_map = r->named && gcf->pick != PICK_BALANCE;
    int transition = pending || strcmp(was, chosen ? chosen : "-");
    if (chosen) {
        int bound = 1;
        int prev = pin_map ? r->prev_member : r->cur;
        int member_changed = pin_map && prev != r->pk;
        /* У выхода-одиночки кандидат — он сам, и chosen указывает в его же device. */
        if (chosen != o->device) snprintf(o->device, sizeof(o->device), "%s", chosen);
        if (transition) {
            bound = !bind_device(o, chosen);
        } else {
            /* Имя устройства то же — и это НЕ значит, что маршрутизация цела.
             * Спрашиваем ядро, а не свою память: см. «сверка фактического
             * состояния» выше, там же почему пинг при этом идёт. */
            struct route_facts f = route_facts_read(o);
            if (!f.known) {
                /* Состояние прочитать не удалось. Оставляем как есть: переписать живую
                 * привязку по незнанию хуже, чем не заметить поломку — та лечится
                 * следующим проходом, а провал трафика уже случится. Строка на проход
                 * при -v: молча гадать тоже нельзя. */
                if (r->verbose)
                    fprintf(stderr, LOG_W "%s: состояние маршрутизации не прочитать "
                                    "— ничего не меняю\n", o->name);
            } else if (!device_route_ok(&f, 4, chosen)) {
                fprintf(stderr, LOG_W "выход %s: %s %s, но маршрутизация "
                                "разъехалась (%s) — возвращаю маршрут\n",
                        o->name, chosen, r->held ? "на месте" : "отвечает",
                        facts_why(&f, chosen));
                bound = !bind_device(o, chosen);
                r->changed = 1;
            } else {
                /* Маршрутизация цела, но у выхода с drop пропал запасной запрет (его снял
                 * кто-то снаружи, или таблицу ставил движок до этой версии). Возвращается
                 * одной командой, без перепривязки: соединения рвать не из-за чего. */
                if (o->on_fail == FAIL_DROP && !f.backstop && backstop_set(o->table)) bound = 0;
                /* Половина IPv6 — тоже по факту. Чинится одна она (route6_bind), без
                 * перепривязки IPv4 и без снятия соединений: у IPv4 всё цело. Не прочиталось
                 * (ядро без IPv6) — не трогаем, как и у IPv4. */
                if (out_route6(o)) {
                    struct route_facts f6 = route6_facts_read(o);
                    if (f6.known && !device_route_ok(&f6, 6, chosen)) {
                        fprintf(stderr, LOG_W "выход %s: маршрутизация IPv6 разъехалась (%s) — "
                                        "возвращаю маршрут\n",
                                o->name, facts_why(&f6, chosen));
                        if (route6_bind(o, chosen)) bound = 0;
                        r->changed = 1;
                    } else if (f6.known && !f6.backstop) {
                        if (backstop_set_fam(6, o->table)) bound = 0;
                    }
                }
                if (r->verbose && !r->held)
                    fprintf(stderr, LOG_I "%s: %s работает\n", o->name, chosen);
            }
        }
        /* Маршрут подтверждает устройство, карта — члена. Смена только члена не
         * требует bind_device; уже выставленный apply слот тоже подтверждает выбор. */
        if (bound && pin_map) {
            int map_from, sync = fog_balance_sync(r->sp, o, r->galive, r->pk, &map_from);
            if (sync < 0) bound = 0;
            /* Записи уже называют нужного члена, но до ACK трафик шёл по прежнему слоту. */
            if (sync > 0 && !transition && (!member_changed || prev < 0)) {
                prev = map_from;
                was = prev >= 0 ? r->cand[prev]->device : "";
                member_changed = 1;
            } else if (!transition && prev < 0) {
                was = ""; /* есть устройство, но подтверждённого члена ещё не было */
            }
        }
        if (transition || member_changed) {
            const char *why = !was[0] ? "start" : !strcmp(was, "-") ? "recovered"
                            : r->cur < 0 ? "spec" : r->by_latency ? "latency"
                            : r->cur_dead ? "down" : "preferred";
            /* Группа v2: тот же член, но у него сменился лист (вложенная группа переключилась) —
             * leaf; у manual смена члена — только выбором человека. */
            int had = was[0] && strcmp(was, "-") != 0;
            if (r->named && had && prev == r->pk) why = "leaf";
            else if (r->named && had && gcf && gcf->pick == PICK_MANUAL && r->cur >= 0)
                why = "select";
            else if (pin_map && had && prev >= 0 && !r->galive[prev]) why = "down";
            if (pending && !strcmp(a->dev, chosen)) why = a->why;
            if (!bound) {
                if (pin_map) r->grp_cur[r->i] = r->prev_member;
                if (transition) transition_pending(a, why);
            } else {
                if (strcmp(was, chosen) || member_changed) {
                    printf("steer: выход %s -> %s%s\n", o->name, chosen,
                           had ? " (переключение)" : "");
                    r->changed = 1;
                    fo_emit(r->ev, r->ev_arg, FO_EV_SWITCHED, o,
                            had ? was : NULL, chosen, why, member);
                }
                a->why[0] = '\0';
            }
        }
    } else {
        /* Устройство выхода не стирается — отказ записывает failed (в active он «-»). */
        r->failed[r->i] = 1;
        /* После подтверждения — сверка по факту. Запись «-» без ожидающего перехода
         * не гарантирует, что заявленный on_fail всё ещё стоит в
         * ядре: клиент туннеля мог с тех пор подняться и привязать таблицу к
         * устройству, которое не отвечает, — тогда трафик уходит в мёртвый туннель
         * вместо остановки, обещанной on_fail=drop. */
        if (pending || strcmp(was, "-") != 0) {
            int no_gateway = r->cand_n == 1 && r->path_error[0] == ENODATA;
            const char *why = r->via_down ? "via" : no_gateway ? "no_gateway" : "down";
            enum fail_action action = no_gateway || !strcmp(was, "-") ? FAIL_ENTER_QUIET : FAIL_ENTER;
            if (apply_failed(o, action) ||
                (pin_map && fog_balance_sync(r->sp, o, r->galive, -1, NULL) < 0)) {
                if (pin_map) r->grp_cur[r->i] = r->prev_member;
                transition_pending(a, why);
            } else {
                if (strcmp(was, "-")) {
                    r->changed = 1;
                    fo_emit(r->ev, r->ev_arg, FO_EV_FAILED, o, was[0] ? was : NULL, NULL, why, NULL);
                }
                a->why[0] = '\0';
            }
        } else {
            struct route_facts f = route_facts_read(o);
            if (!f.known) {
                /* То же, что в живой ветке: по незнанию не трогаем. Здесь цена ошибки
                 * даже выше — apply_failed при on_fail=drop останавливает трафик, и
                 * сделать это «на всякий случай» значило бы уронить работающий выход. */
                if (r->verbose)
                    fprintf(stderr, LOG_W "%s: состояние маршрутизации не прочитать "
                                    "— ничего не меняю\n", o->name);
            } else if (!routing_failed_ok(&f, o->on_fail)) {
                fprintf(stderr, LOG_W "выход %s: живых устройств по-прежнему нет, а "
                                "маршрутизация разъехалась (%s) — возвращаю "
                                "on_fail=%s\n",
                        o->name, failed_why(&f, o->on_fail), on_fail_name(o->on_fail));
                apply_failed(o, FAIL_REPAIR);
                r->changed = 1;
            } else if (out_route6(o)) {
                /* IPv4 в порядке — сверить IPv6 тем же правилом отказа. */
                struct route_facts f6 = route6_facts_read(o);
                if (f6.known && !routing_failed_ok(&f6, o->on_fail)) {
                    fprintf(stderr, LOG_W "выход %s: живых устройств по-прежнему нет, а "
                                    "маршрутизация IPv6 разъехалась (%s) — возвращаю "
                                    "on_fail=%s\n",
                            o->name, failed_why(&f6, o->on_fail), on_fail_name(o->on_fail));
                    apply_failed(o, FAIL_REPAIR);
                    r->changed = 1;
                }
            }
        }
    }
    if (!chosen && !transition && pin_map && fog_balance_sync(r->sp, o, r->galive, -1, NULL) == 1)
        r->changed = 1;
    /* balance: карта раздачи в ядре — по живым членам этого прохода (fogroup.c: по факту в ядре,
     * запись — только при расхождении). Переписана — событие balance с составом. */
    if (r->named && gcf && gcf->pick == PICK_BALANCE &&
        fog_balance_sync(r->sp, o, r->galive, -1, NULL) == 1) {
        /* Список имён — в куче по числу членов (имя ≤ 31 байт и запятая): раньше буфер был на 16. */
        size_t alc = r->cand_n * 33 + 1, l = 0;
        char *al = malloc(alc);
        if (!al) return;
        al[0] = '\0';
        for (size_t k = 0; k < r->cand_n; k++)
            if (r->galive[k])
                l += (size_t)snprintf(al + l, alc - l, "%s%s", l ? "," : "", r->cand[k]->name);
        fprintf(stderr, LOG_I "выход %s: раздача по членам — %s\n", o->name, al[0] ? al : "никого");
        r->changed = 1;
        if (r->ev) {
            struct fo_event e = { .kind = FO_EV_BALANCE, .out = o->name, .alive = al,
                                  .on_fail = on_fail_name(o->on_fail) };
            r->ev(r->ev_arg, &e);
        }
        free(al);
    }
}

/* ---- автомат ------------------------------------------------------------------------------ */

/* Крутить автомат, пока шаги отвечают сразу; вернуться, как только начато ожидание (его
 * обратный вызов позовёт fo_step снова) или проход кончился (run_end освободил r). */
static void fo_step(struct fo_run *r) {
    struct spec *sp = r->sp;
    for (;;) {
        struct output *o = r->o;
        switch (r->s) {

        /* ---- проход ---- */
        case S_START:
            /* ПОРЯДОК ОБХОДА — ПО ЗАВИСИМОСТЯМ `via`, а не по спеке.
             *
             * Выход, чей туннель идёт через другой выход (см. «вложенные выходы» в spec.h),
             * жив только пока жива его цель: соединение внутреннего туннеля с сервером едет в
             * устройство цели. Ответ «цель жива» сторож и так получает в этом же проходе —
             * нужно лишь спросить цель ПЕРВОЙ. Поэтому сначала выходы без via, затем те, чья
             * цель без via, и так до MAX_OVER_DEPTH: спека круги и цепочки длиннее не
             * пропускает (over_check в model/v1.c), так что каждый выход получает место ровно один
             * раз. Порядок внутри одного слоя — прежний, спековый: у спек без via обход тот
             * же, что был, до последнего прохода.
             *
             * Ни проб, ни таймеров ради этого не заводится — требование батареи на телефоне:
             * зависимость читается из уже известного ответа, а пробы внутреннего выхода при
             * лежащей цели и вовсе не делаются (см. via_down ниже).
             *
             * Та же зависимость — у группы v2 от её членов (и у вложенной группы от её членов):
             * группа судит по их приговорам в этом же проходе, поэтому идёт после них (fog_order;
             * для спеки без таких групп порядок тот же, что по одной глубине over). */
            exit_views_free(r->views,r->n_out);
            r->views = exit_country_views(sp);
            r->ord_n = fog_order(sp, r->ord);
            for (size_t i = 0; i < r->n_out; i++) {
                r->grp_cur[i] = -1;
                free(r->grp_alive[i]);
                r->grp_alive[i] = NULL;
            }
            r->oi = 0;
            r->s = S_OUT;
            continue;

        case S_OUT:
            if (r->oi >= r->ord_n) { r->s = S_END; continue; }
            r->i = r->ord[r->oi];
            r->o = o = &sp->out[r->i];
            if (!out_has_device(o)) { r->oi++; continue; }
            /* Цель via лежит — внутренний выход нерабочий, что бы ни говорила его собственная
             * проба. Проба тут и соврать может: устройство vless или xsteer остаётся на месте,
             * пока жив процесс, а до сервера его соединение через мёртвую цель не доедет. И
             * пробовать, и оживлять его бесполезно — поэтому ни того, ни другого, сразу ветка
             * отказа с ЕГО on_fail: каналы внутреннего выхода получают то, что человек для
             * них выбрал. */
            r->via = out_over(sp, o);
            r->via_down = r->via && !r->alive[r->via - sp->out];
            fo_active_read(r->st, o->name, &r->active[r->i]);
            r->cand_n = out_members_n(sp, o);
            for (size_t k = 0; k < r->cand_n; k++) r->cand[k] = out_member(sp, o, k);
            /* Где в списке предпочтения стоит несущее трафик сейчас. -1 — записи нет или её
             * устройство больше не кандидат: тогда гистерезису не за что держаться, берём
             * лучшее здоровое сразу. */
            r->cur = -1;
            for (size_t k = 0; k < r->cand_n; k++)
                if (!strcmp(r->cand[k]->device, r->active[r->i].dev)) { r->cur = (int)k; break; }
            /* Группа v2: несущий член — по записи groups (устройство листа у вложенных групп могут
             * делить два члена, а у вложенной лист меняется, пока член тот же). */
            r->named = group_named(out_group(o));
            r->pk = -1;
            memset(r->galive, 0, r->maxm);
            if (r->named) {
                /* Та же маска для первого живого, замеров, гистерезиса и закрепления. */
                for (size_t k = 0; k < r->cand_n; k++) {
                    size_t m = spec_out_idx(sp,r->cand[k]);
                    r->galive[k] = m < sp->out_n && r->alive[m] == ALIVE_YES &&
                        fog_cc_allowed(o,exit_leaf(sp,r->views,r->cand[k],r->grp_cur));
                }
                r->prev_member = fog_groups_cur(r->st, sp, o);
                if (r->prev_member >= 0 && strcmp(r->active[r->i].dev, "-") != 0) r->cur = r->prev_member;
            }
            memset(r->path_error, 0, r->cand_n * sizeof(int));
            r->first_h = -1;
            r->cur_net = 0;
            r->held = DOUBT_NONE;
            r->k = 0;
            r->s = S_SCAN;
            continue;

        case S_SCAN:
            /* Первое здоровое по предпочтению. Пробуем по порядку и ОСТАНАВЛИВАЕМСЯ на нём —
             * пробить пробой каждое устройство значило бы платить таймаут за каждый мёртвый
             * запас на каждом тике. Здоровье устройств 0..first_h тем самым известно. */
            if (r->k >= r->cand_n || r->via_down || o->unavail) { r->s = S_LAT; continue; }
            r->s = S_SCAN_R;
            if (cand_health(r, r->k)) return;
            continue;

        case S_SCAN_R:
            if (r->res) { r->first_h = (int)r->k; r->s = S_LAT; continue; }
            if ((int)r->k == r->cur) r->cur_net = r->hp.net;
            if (!r->named) r->path_error[r->k] = r->hp.path_error;
            if (r->path_error[r->k]) {
                if (r->verbose || strcmp(r->active[r->i].dev, "-"))
                    fprintf(stderr, LOG_W "%s: %s: %s\n", o->name, r->cand[r->k]->device,
                            r->hp.path_error == ENODATA ? "у устройства нет шлюза IPv4 в main" : strerror(r->hp.path_error));
            } else if (r->verbose)
                fprintf(stderr, LOG_W "%s: %s не отвечает\n", o->name, r->cand[r->k]->device);
            r->k++;
            r->s = S_SCAN;
            continue;

        case S_LAT:
            r->chosen = NULL;
            r->streak = r->active[r->i].streak;
            r->new_streak = 0;
            /* Для события switched: чем выбор объяснить. Устройства 0..first_h пробой уже
             * спрошены, поэтому «текущее мертво» при cur < first_h известно без новой пробы. */
            r->by_latency = 0;
            r->lat_dropped = r->lat_idle = 0;
            r->cur_dead = r->cur >= 0 && r->first_h >= 0 && r->cur < r->first_h;
            /* ---- ВЫБОР ПО ЗАМЕРУ, если выход этого просит ----------------------------
             *
             * Работает НЕ на каждом тике, и это главное в устройстве. Выше сторож нарочно
             * останавливается на первом здоровом: пробить пробой каждого мёртвого запаса
             * стоит таймаут, и на восьми кандидатах это двадцать секунд на тик. Замер же
             * требует опросить ВСЕХ — иначе сравнивать не с чем. Поэтому у него свой, длинный
             * интервал (умолчание 180 с против тика в 60), а между замерами выход ведёт себя
             * как прежде, то есть по порядку предпочтения.
             *
             * Допуск (умолчание 50 мс) — гистерезис в единицах самого замера. Без него сторож
             * менял бы устройство на каждом дрожании в пару миллисекунд, а смена устройства
             * здесь это смена выходного адреса и обрыв соединений через прежнее.
             *
             * Оба числа взяты у sing-box (interval 3m, tolerance 50), где эта задача решена
             * давно и проверена на несравнимо большем числе установок, чем наша.
             *
             * Порядок предпочтения человека НЕ отменяется, а становится решающим при
             * равенстве: кандидат, чей замер не хуже лучшего на допуск, считается равным, и
             * из таких берётся самый предпочтительный. Иначе включение режима означало бы
             * «мой список больше ничего не значит». */
            const struct group_cfg *g = out_group(o);
            /* manual — член, выбранный человеком (select), или default. Не отвечает — отказ группы
             * с её on_fail: переключиться на другого значило бы решить за человека.
             * balance — соединения раздаёт ядро по карте живых членов (fog_balance_sync в
             * out_finish); таблица самой группы — у первого живого члена: по ней идут сокеты с
             * меткой группы (over на группу). Живых нет — отказ группы, карта пуста.
             * Оба решения — fog_pick_known (fogroup.c): ту же функцию зовёт подхват
             * outputs_adopt_active_st, по которому apply привязывает таблицу группы до первого
             * прохода, и решение при старте не расходится с решением прохода. */
            int pin = g && r->named && g->pick != PICK_BALANCE ? fog_manual_pick(sp,r->st,o) : -1;
            if (g && r->named && (g->pick == PICK_MANUAL || g->pick == PICK_BALANCE || (pin >= 0 && r->galive[pin]))) {
                int k = fog_pick_known(sp, r->st, o, r->galive, r->cur);
                if (k >= 0 && (size_t)k < r->cand_n) {
                    r->chosen = r->cand[k]->device;
                    r->pk = k;
                }
                r->s = S_FIN;
                continue;
            }
            if (g && g->pick == PICK_LATENCY && r->first_h >= 0 && r->cand_n > 1) {
                r->tol = group_tolerance_ms(g);
                r->iv  = group_interval_s(g);
                int stale = 0;
                for (size_t k = 0; k < r->cand_n; k++) {
                    struct folat_rec rc;
                    r->ms[k] = -1;
                    if (folat_rec_get(r->st, o, r->cand[k], r->cand[k]->device, &rc)) {
                        long age = mono_now() - rc.at;
                        r->ms[k] = rc.ms;
                        /* У демона срок замера — его таймер (folat.c), а не проход. */
                        if (!r->lat_extern && (age > r->iv || age < 0)) stale = 1;
                    } else if (!r->named || r->galive[k]) stale = 1;
                    /* Замер члена, которого сейчас нет в живых, — от тех времён, когда он жил, и
                     * выбирать по нему нельзя: самый быстрый, но упавший, оставлял бы группу «на
                     * первом живом по порядку» (S_HYST) вместо самого быстрого из ЖИВЫХ — до
                     * следующего круга замера, а это interval. Подхват (fog_pick_known) так и
                     * решает, и проход обязан решать так же. У пула v1 живость члена здесь не
                     * известна — там то же делает S_LAT_PICK_R пробой выбранного. */
                    if (r->named && !r->galive[k]) r->ms[k] = -1;
                }
                r->v6 = r->named && folat_want_v6(sp, o, r->galive);
                /* Без трафика через группу замеров нет (idle_timeout): выбор — по тому, что уже
                 * измерено, а новый замер — когда трафик пойдёт. */
                if (stale && fog_idle(sp, o, fog_idle_limit(o), r->traffic, r->traffic_arg)) {
                    stale = 0;
                    r->lat_idle = 1;
                    if (r->verbose)
                        fprintf(stderr, LOG_I "%s: трафика через группу нет — замер отложен\n",
                                o->name);
                }
                /* Меряем ВСЕХ, включая тех, что ниже first_h: смысл режима ровно в том, чтобы
                 * узнать про них. У группы v2 — всех живых: мёртвому член замер не нужен, его
                 * всё равно не выбрать. */
                r->k = 0;
                r->s = stale ? S_LAT_M : S_LAT_C;
                continue;
            }
            r->s = S_HYST;
            continue;

        case S_LAT_M:
            if (r->k >= r->cand_n) {
                /* Выбор — по задержке члена (у группы, меренной по обоим семействам, — худшей из
                 * двух, group_latency_score); мёртвый член группы v2 не мерился (-2) и строки не
                 * получает. */
                folat_score(r->ms4, r->ms6, r->cand_n, r->v6, r->ms);
                struct folat_rec *rec = malloc(r->cand_n * sizeof(*rec));
                if (!rec) { r->s = S_LAT_C; continue; }     /* без памяти — без записи замеров */
                long now = mono_now();
                for (size_t k = 0; k < r->cand_n; k++) {
                    int mine = r->ms4[k] != -2;
                    rec[k].ms = mine ? r->ms[k] : -2;
                    rec[k].ms4 = mine && r->v6 ? r->ms4[k] : -2;
                    rec[k].ms6 = mine && r->v6 ? r->ms6[k] : -2;
                    rec[k].at = now;
                    rec[k].target = folat_target(o, r->cand[k]->device);
                }
                folat_rec_put(r->st, o->name, r->cand, rec, r->cand_n, r->lat_extern);
                free(rec);
                r->s = S_LAT_C;
                continue;
            }
            if (r->named && !r->galive[r->k]) {
                r->ms4[r->k] = r->ms6[r->k] = -2;
                r->ms[r->k++] = -1;
                continue;
            }
            r->hp.m = r->cand[r->k];
            r->s = S_LAT_M_R;
            if (hp_start(r, HP_LATENCY, o, r->cand[r->k]->device)) return;
            continue;

        case S_LAT_M_R:
            r->ms4[r->k] = r->res < 0 ? -1 : r->res;
            r->ms6[r->k] = r->hp.ms6;
            r->k++;
            r->s = S_LAT_M;
            continue;

        case S_LAT_C: {
            /* Лучший по замеру с допуском, при равенстве — самый предпочтительный
             * (group_latency_pick). Не измерен никто — выбор по порядку. */
            int best = -1;
            int pick = group_latency_pick(r->ms, r->cand_n, r->tol, &best);
            if (best < 0) {
                /* Ни один замер не удался — режим становится прежним, «первый живой». Сказать
                 * надо, и не только под -v: иначе человек думает, что выбор идёт по задержке, а он
                 * идёт по списку, и «самый быстрый» выглядит как не работающий. Строка — на
                 * переходе (fog_lat_note), а не на каждом проходе; причина «замера нет» видна и
                 * в status (group.why). Так бывает у выхода kind=xsteer, который не меряется
                 * никогда, и когда проверочный адрес не отвечает через членов (DNS, порт, часы
                 * у HTTPS) — повтор замера демон делает раньше срока (folat.h, FOLAT_RETRY_S).
                 * Если замеры были, но их члены оказались неживыми (r->lat_dropped), это не
                 * «замера нет»: решает первый живой, и говорить о замере нечего. */
                if (!r->lat_dropped && !r->lat_idle) {
                    if (fog_lat_note(o->name, 1))
                        fprintf(stderr, LOG_W "группа %s: ни у одного живого члена нет замера "
                                        "задержки — выбор по порядку (первый живой), пока замер не "
                                        "удастся\n", o->name);
                    else if (r->verbose)
                        fprintf(stderr, LOG_W "%s: задержку измерить не удалось ни у одного "
                                        "устройства — выбираю по порядку\n", o->name);
                }
                r->s = S_HYST;
                continue;
            }
            if (!r->lat_dropped && !r->lat_idle && fog_lat_note(o->name, 0))
                fprintf(stderr, LOG_I "группа %s: замеры снова есть — выбор по задержке\n", o->name);
            r->best = best;
            r->pick = pick;
            if (pick < 0) { r->s = S_HYST; continue; }
            /* Уходить с ЖИВОГО текущего только если выигрыш больше допуска. Мёртвое текущее
             * уступает сразу: здоровье старше замера. */
            if (r->cur >= 0 && r->cur != pick && r->ms[r->cur] >= 0) {
                r->s = S_LAT_CUR_R;
                if (cand_health(r, (size_t)r->cur)) return;
                continue;
            }
            r->s = S_LAT_PICK;
            continue;
        }

        case S_LAT_CUR_R:
            if (r->res && group_latency_keep(r->ms, r->cur, r->pick, r->tol)) r->pick = r->cur;
            r->s = S_LAT_PICK;
            continue;

        case S_LAT_PICK:
            r->s = S_LAT_PICK_R;
            if (cand_health(r, (size_t)r->pick)) return;
            continue;

        case S_LAT_PICK_R:
            if (!r->res) {
                /* Выбранный замером не отвечает на пробу здоровья — его замер от тех времён, когда
                 * он жил, или он умер за время круга. Берётся следующий по замеру, а не «первый
                 * живой по порядку» (S_HYST): тот мог быть заметно медленнее, и группа сидела бы
                 * на нём до следующего круга замера. Каждый отброшенный выходит из выбора, так что
                 * круг конечен; не осталось никого — S_LAT_C отдаёт выбор порядку. */
                r->ms[r->pick] = -1;
                r->lat_dropped++;
                r->s = S_LAT_C;
                continue;
            }
            {
                r->chosen = r->cand[r->pick]->device;
                r->pk = r->pick;
                /* Текущий член упал — причина смены «упал», а не «по замеру»: замер лишь выбрал
                 * из оставшихся. */
                int dead = r->cur_dead || (r->named && r->cur >= 0 && !r->galive[r->cur]);
                r->by_latency = !dead;
                if (dead) r->cur_dead = 1;
                if (r->verbose)
                    fprintf(stderr, LOG_I "%s: по замеру выбран %s (%d мс, лучший %d, "
                                    "допуск %d)\n",
                            o->name, r->cand[r->pick]->device, r->ms[r->pick], r->best, r->tol);
            }
            r->s = S_HYST;
            continue;

        case S_HYST:
            if (!r->chosen && r->first_h >= 0) {
                if (r->cur > r->first_h) {
                    /* Трафик сейчас на менее предпочтительном устройстве, а более
                     * предпочтительное ожило. Уходить с текущего, если оно ещё живо, спешить
                     * нельзя — это и есть мелькание. Держим его, пока верхнее не подтвердит
                     * здоровье STEER_FAILOVER_HYST тиков подряд. Мёртвое текущее — сразу вниз. */
                    r->s = S_HYST_R;
                    if (cand_health(r, (size_t)r->cur)) return;
                    continue;
                }
                /* first_h == cur (несём лучшее доступное) либо cur < first_h (текущее мертво —
                 * first_h это уход вниз): в обоих случаях берём first_h без задержки, счётчик
                 * сбрасываем. */
                r->chosen = r->cand[r->first_h]->device;
                r->pk = r->first_h;
            }
            r->s = S_REV0;
            continue;

        case S_HYST_R: {
            /* Гистерезис возврата — решение группы (group_hysteresis); проба текущего — здесь. */
            int k = group_hysteresis(r->cur, r->first_h, r->res, r->streak, failover_hyst(),
                                     &r->new_streak);
            r->chosen = r->cand[k]->device;
            r->pk = k;
            if (!r->res) r->cur_dead = 1;
            r->s = S_REV0;
            continue;
        }

        case S_REV0:
            /* Ни одно не ответило — вот теперь можно тратить время на оживление. Порядок
             * тот же, поэтому основной туннель получает попытку первым. Группа v2 своих членов
             * не оживляет: каждый член — выход со своим проходом, и оживление — в нём. */
            if (!r->chosen && !r->via_down && !r->named && !o->unavail) {
                /* Приговор или сомнение (см. «СОМНЕНИЕ»): устройство, которое несёт трафик
                 * выхода, по одному проходу без ответа не оживляется и в отказ не уходит. */
                if (o->verdict_ttl) { r->s = S_FIN; continue; } /* geo не лечится перезапуском */
                int up = upstream_up(r);
                r->held = doubt_judge(r, o, up);
                if (r->held != DOUBT_NONE) {
                    r->chosen = r->cand[r->cur]->device;
                    r->pk = r->cur;
                    if (r->held == DOUBT_STREAK) r->retry = 1;
                    r->s = S_FIN;
                    continue;
                }
                if (r->cur >= 0) r->cur_dead = 1;   /* ни одно не ответило — и текущее тоже */
                /* Пути наружу нет у самого роутера — оживлять нечем и незачем: выход уходит в
                 * отказ (или остаётся в нём), а отметка перезапуска не тратится — она нужна
                 * тому проходу, который застанет провайдера вернувшимся. */
                if (!up) {
                    if (r->verbose)
                        fprintf(stderr, LOG_I "%s: у роутера нет пути наружу — оживление "
                                        "отложено\n", o->name);
                    r->s = S_FIN;
                    continue;
                }
                /* Член группы v2 под сторожем демона — оживление следующим проходом
                 * (fo_pass_defer_revive): группа, которая идёт после него, не должна ждать
                 * его ifdown/ifup и шагов ожидания, чтобы уйти на живого члена. */
                if (r->defer_rev && named_member(sp, o)) {
                    /* Член с самостоятельным восстановлением не ждёт оживления (rv_async): его
                     * up позовёт проход сам, и лишний проход ради него ничего бы не сделал. */
                    for (size_t k = 0; k < r->cand_n; k++)
                        if (!r->path_error[k] && restart_due(r->st, r->cand[k]->device) &&
                            !rv_async(r, o, r->cand[k]->device))
                            r->rev_wanted = 1;
                    r->s = S_FIN;
                    continue;
                }
                r->k = 0;
                r->s = S_REV;
                continue;
            }
            r->s = S_FIN;
            continue;

        case S_REV:
            while (r->k < r->cand_n && r->path_error[r->k]) r->k++;
            if (r->k >= r->cand_n) { r->s = S_FIN; continue; }
            rv_begin(r, o, r->cand[r->k]->device, S_REV_R);
            continue;

        case S_REV_R:
            if (r->res) {
                r->chosen = r->cand[r->k]->device;
                r->pk = (int)r->k;
                fo_emit(r->ev, r->ev_arg, FO_EV_REVIVED, o, NULL, r->chosen, NULL, NULL);
                r->s = S_FIN;
                continue;
            }
            r->k++;
            r->s = S_REV;
            continue;

        case S_FIN:
            /* Группа v2 без живых членов, а её нынешний член удержан в сомнении: группа держится
             * за него — уйти не на кого, а отказ группы оборвал бы те же соединения, которые
             * сомнение члена бережёт. У manual — только если это и есть выбор человека. */
            if (r->named && !r->chosen && r->cur >= 0 && (size_t)r->cur < r->cand_n) {
                size_t m = spec_out_idx(sp, r->cand[r->cur]);
                const struct group_cfg *g = out_group(o);
                if (m != (size_t)-1 && r->alive[m] == ALIVE_HELD && fog_cc_allowed(o, exit_leaf(sp,r->views,r->cand[r->cur],r->grp_cur)) &&
                    (!g || g->pick != PICK_MANUAL || fog_manual_pick(sp, r->st, o) == r->cur)) {
                    r->chosen = r->cand[r->cur]->device;
                    r->pk = r->cur;
                    r->galive[r->cur] = 1;
                    r->held = DOUBT_STREAK;
                }
            }
            /* Выход ответил или получил приговор — сомнения больше нет. */
            if (r->held == DOUBT_NONE) doubt_clear(r->st, o->name);
            out_finish(r);
            r->oi++;
            r->s = S_OUT;
            continue;

        case S_END:
            active_save(r->st, sp, r->active, r->failed);
            fog_groups_save(r->st, sp, r->grp_cur, r->grp_alive);
            /* Префикс хоста у донора IPv6 — по ядру этого прохода (v6donor_sync: без спеки с
             * донором — ничего, два чтения netlink и getifaddrs — иначе). */
            v6donor_sync(sp);
            upstream_learn(r);
            if (!r->changed && r->verbose) fprintf(stderr, LOG_I "изменений нет\n");
            /* Строки о переключении — в stdout: у долгоживущего процесса он буферизован, а
             * читают его журнал сервиса и стенды — сразу после прохода. */
            fflush(stdout);
            run_end(r, (r->rev_wanted ? FO_PASS_REVIVE : 0) | (r->retry ? FO_PASS_RETRY : 0));
            return;

        /* ---- одна проба или одно оживление (синхронные обёртки для стенда) ---- */
        case S_PROBE_ONLY:
            r->s = S_PROBE_ONLY_R;
            if (hp_start(r, HP_HEALTH_REAL, r->rv.o, r->rv.dev)) return;
            continue;
        case S_PROBE_ONLY_R:
            run_end(r, r->res);
            return;
        case S_REVIVE_ONLY:
            rv_begin(r, r->rv.o, r->rv.dev, S_REVIVE_ONLY_R);
            continue;
        case S_REVIVE_ONLY_R:
            run_end(r, r->res);
            return;

        /* ---- оживление устройства r->rv.dev выхода r->rv.o ---- */
        case RV_START: {
            const struct output *ro = r->rv.o;
            const char *dev = r->rv.dev;
            /* Клиент жив и сам ищет потерянный узел (fostate.h, watch): ни перезапуска, ни
             * ожидания в проходе — выход вернёт внеочередной проход по его up. Раньше
             * restart_allowed: отметка «перезапускали» тут была бы неправдой и на пять минут
             * отложила бы настоящее оживление, если процесс потом упадёт. */
            enum fo_hs async = rv_async(r, ro, dev);
            if (async) {
                if (async == FO_HS_DOWN)
                    fprintf(stderr, LOG_W "%s: узел не отвечает — клиент ищет узел сам; жду его "
                                    "сообщения\n", dev);
                rv_done(r, 0);
                continue;
            }
            if (restart_protected(dev)) { rv_done(r, 0); continue; }
            if (!restart_allowed(r->st, dev)) {
                if (r->verbose)
                    fprintf(stderr, LOG_I "%s: перезапуск был недавно, пропускаю\n", dev);
                rv_done(r, 0);
                continue;
            }
            /* Дальше устройство перезапускается или ждётся — события сети о нём до конца
             * прохода будут следами этого оживления (watchd.c, «СОБЫТИЯ ВО ВРЕМЯ ПРОХОДА»). */
            if (r->on_revive) r->on_revive(r->on_revive_arg, dev);
            /* Устройство xsteer, поднятое netifd: клиент наш, а интерфейс — его, и зовётся
             * интерфейс НЕ так, как устройство (xs0 против xs-xs0). `ifdown xs-xs0` netifd
             * отвечает «Interface not found», то есть сторож писал бы в журнал отказ вместо
             * починки. Чинить здесь нечего и не нам: упавшего клиента поднимает заново netifd,
             * как любой обработчик протокола, и дело сторожа то же, что и с нашими собственными
             * процессами, — сказать и подождать.
             *
             * Устройство, о чьём помощнике источнику здоровья есть что сказать, сюда не
             * попадает: файл состояния по имени устройства мог остаться от прежнего запуска
             * клиента выхода kind=xsteer (он назван по имени выхода, а имя устройства у такого
             * выхода по умолчанию — то же). */
            const struct output *ow = out_for_device(sp, ro, dev);
            struct fo_hstate hst = { FO_HS_UNKNOWN, 0, 0, 0 };
            int hknown = out_engine_managed(ow) && r->hs->ops->state(r->hs, ow->name, &hst) == 0;
            if (!hknown && r->hs->ops->xsdev(r->hs, dev, NULL, NULL)) {
                fprintf(stderr, LOG_W "%s: не отвечает — клиента туннеля поднимет заново "
                                "служба сети; жду\n", dev);
                r->s = RV_WAIT_INIT;
                continue;
            }
            /* Устройство vless и xsteer создаёт НАШ процесс, а не netifd. ifdown/ifup здесь
             * бесполезны — netifd про это устройство не знает («Interface vl not found») — и
             * на живом роутере это выглядело как вечный холостой цикл перезапусков в журнале.
             * Падение процесса ловит procd (init-скрипт ставит respawn), и подъём заново
             * выбирает рабочий узел (vless) или заново здоровается с хабом (xsteer) сам. У
             * сторожа здесь одна задача: сообщить, что туннель молчит, и подождать — кому
             * именно ждать, тот поднимется сам.
             *
             * Вопрос задаётся УСТРОЙСТВУ, а не выходу, который его назвал, по той же причине,
             * что и проба здоровья (см. device_owner): в пуле разнородных туннелей устройство
             * vless названо выходом kind=interface, и решение по виду НАЗВАВШЕГО дало бы здесь
             * ifdown/ifup по устройству, которым netifd не управляет, — «Interface … not
             * found» раз в минуту и ничего больше.
             *
             * Вид, который чинит своё устройство сам (kind_ops.revive), — у ВЛАДЕЛЬЦА
             * устройства. Туннель kind=awg чинится не ожиданием: процесса, который поднял бы
             * его заново, нет — устройство живёт в ядре. Лечится то же, что у netifd лечит
             * ifdown/ifup: имя Endpoint разрешается заново (переезд сервера по DNS), настройка
             * ложится заново, а пропавшее устройство создаётся. Частоту уже ограничил
             * restart_allowed выше. */
            if (kind_of(ow)->revive) {
                r->rv.ow = ow;
                r->s = RV_KIND;
                continue;
            }
            if (out_engine_managed(ro) || device_owner(sp, dev)) {
                /* СНАЧАЛА спрашиваем, не известна ли уже причина, по которой ждать
                 * бессмысленно.
                 *
                 * Снято с живого роутера: у выхода с `node: 31` при двадцати девяти узлах в
                 * подписке сторож писал «должен подняться заново через procd; жду» раз в пять
                 * минут — часами. Ждать там нечего: номер вне подписки, procd поднимает
                 * клиента, тот выходит с тем же отказом, и так до правки числа человеком.
                 * Строка «жду» обещает работу, которой не будет, и этим она хуже молчания: по
                 * ней человек ждёт вместе со сторожем.
                 *
                 * Причину знает сам клиент и уже записал её (probe_report), поэтому здесь её
                 * не выводят заново, а читают. Спрашивается у ВЛАДЕЛЬЦА устройства — по той же
                 * причине, что и проба здоровья: в пуле разнородных туннелей запись пишет
                 * клиент под своим именем, а не выход, который его назвал. Откуда причина —
                 * из записи клиента или из памяти демона, — решает источник здоровья
                 * (fostate.h); сам вывод один. */
                if (hknown && hst.st == FO_HS_NONODE) {
                    fprintf(stderr, LOG_W "%s: выбран узел %d, а пригодных в подписке %d — сам "
                                    "не поднимется, поправьте номер узла\n", dev, hst.node,
                            hst.total);
                    rv_done(r, 0);
                    continue;
                }
                fprintf(stderr, LOG_W "%s: не отвечает — %s; жду\n", dev, r->hs->ops->respawn);
                r->s = RV_WAIT_INIT;
                continue;
            }
            /* Без netifd (телефон: ни ifdown/ifup, ни procd с ubus) интерфейс туннеля поднимает
             * тот, кто его завёл, — приложение VPN или наш же процесс, и перезапускать его
             * отсюда нечем. Дело сторожа то же, что у выходов, чьё устройство заводит движок:
             * сказать и подождать, не оживёт ли. */
            if (!plat()->netifd) {
                fprintf(stderr, LOG_W "%s: не отвечает — жду, не поднимется ли\n", dev);
                r->s = RV_WAIT_INIT;
                continue;
            }
            fprintf(stderr, LOG_W "%s: не отвечает — перезапускаю интерфейс\n", dev);
            /* Сначала помощник выхода (обфускатор), потом интерфейс, и порядок здесь — не
             * вкусовщина.
             *
             * У выхода с obfs датаграммы WireGuard идут не в сеть, а в свой процесс, и если
             * молчит он, то поднимать заново интерфейс бессмысленно: рукопожатие уйдёт в тот
             * же тупик. Обфускатор умеет чинить себя сам (тишина при активной отправке —
             * признак мёртвого пути), но узнаёт об этом только по факту отправки, а пока
             * туннель лежит, отправлять нечего. Отсюда явный сигнал: procd поднимет процесс
             * заново, и уже после этого ifdown/ifup даст WireGuard свежую попытку.
             *
             * Через ubus, а не kill: экземпляром владеет procd, и он же обязан поднять замену
             * (экземпляр зовётся «<помощник>_<выход>», как его заводит init-скрипт). Отказ
             * игнорируем. Помощника спрашиваем у вида: сюда доходит только устройство netifd,
             * то есть interface, а у него помощник — ровно обфускатор, когда obfs настроен. */
            struct kind_helper hp = { .sig = KIND_SIG_INIT };
            const struct kind_ops *hk = kind_of(ro);
            /* Помощник — ребёнок демона (--supervise): перезапускает его сам демон, без ubus
             * и procd (источник здоровья, fostate.h). Пауза на подъём и ifdown/ifup — те же. */
            int have_hp = hk->helper && hk->helper(sp, ro, &hp) == 0;
            if (have_hp && r->hs->ops->restart &&
                r->hs->ops->restart(r->hs, ro->name, hp.cmd) == 0) {
                kind_helper_free(&hp);
                r->s = RV_UBUS_R;
                continue;
            }
            if (have_hp) {
                /* С запасом: имя выхода до 24 символов плюс обрамление JSON — иначе
                 * -Wformat-truncation справедливо ругается, а сборка здесь обязана быть без
                 * предупреждений (I-007). */
                char inst[112];
                snprintf(inst, sizeof(inst), "{\"name\":\"steer\",\"instance\":\"%.7s_%.24s\","
                                             "\"signal\":15}", hp.cmd, ro->name);
                const char *sig[] = { "ubus", "call", "service", "signal", inst, NULL };
                kind_helper_free(&hp);
                r->s = RV_UBUS_R;
                if (cmd_start(r, sig, UBUS_MAX_MS)) return;
                continue;
            }
            kind_helper_free(&hp);
            r->s = RV_DOWN;
            continue;
        }

        case RV_UBUS_R:
            /* Секунда процессу помощника на подъём — таймером, а не sleep. */
            r->s = RV_PAUSE;
            rv_arm(r);
            return;

        case RV_PAUSE:
            return;                   /* ждём таймер (rv_timer) */

        case RV_DOWN: {
            /* За ожидание помощника (RV_PAUSE) default мог переехать сюда. */
            if (restart_protected(r->rv.dev)) { rv_done(r, 0); continue; }
            const char *down[] = { "ifdown", r->rv.dev, NULL };
            r->s = RV_DOWN_R;
            if (cmd_start(r, down, IF_CMD_MAX_MS)) return;
            continue;
        }

        case RV_DOWN_R: {
            const char *up[] = { "ifup", r->rv.dev, NULL };
            r->s = RV_UP_R;
            if (cmd_start(r, up, IF_CMD_MAX_MS)) return;
            continue;
        }

        case RV_UP_R:
            /* При отмене не возвращаемся к решениям по старой спеке. */
            if (r->rv.preempted) { run_end(r, FO_PASS_PREEMPTED); return; }
            /* Рукопожатию нужно время: проверить сразу — значит объявить мёртвым то, что ещё
             * поднимается. Ждём короткими шагами, чтобы не держать проход дольше нужного. */
            r->s = RV_WAIT_INIT;
            continue;

        case RV_WAIT_INIT:
            r->rv.i = 0;
            r->rv.deadline = loop_now_ms() + REVIVE_WAIT_STEPS * REVIVE_STEP_MS;
            rv_nl_open(r);
            r->s = RV_WAIT_ARM;
            continue;

        case RV_WAIT_ARM:
            if (r->rv.i >= REVIVE_WAIT_STEPS || loop_now_ms() >= r->rv.deadline) {
                rv_done(r, 0);
                continue;
            }
            r->rv.extra = 0;
            r->rv.timer_fired = 0;
            r->s = RV_WAITING;
            rv_arm(r);
            return;

        case RV_WAITING:
            return;                   /* ждём таймер шага или событие об устройстве */

        case RV_WAIT_PROBE:
            r->s = RV_WAIT_R;
            if (hp_start(r, HP_HEALTH_REAL, r->rv.o, r->rv.dev)) return;
            continue;

        case RV_WAIT_R:
            if (r->res) { rv_done(r, 1); continue; }
            r->s = RV_WAIT_ARM;
            continue;

        case RV_EV_PROBE:
            r->s = RV_EV_R;
            if (hp_start(r, HP_HEALTH_REAL, r->rv.o, r->rv.dev)) return;
            continue;

        case RV_EV_R:
            if (r->res) { rv_done(r, 1); continue; }
            if (loop_now_ms() >= r->rv.deadline) { rv_done(r, 0); continue; }
            if (r->rv.timer_fired) {
                r->rv.timer_fired = 0;
                r->rv.i++;
                r->s = RV_WAIT_PROBE;
                continue;
            }
            r->s = RV_WAITING;        /* таймер шага по-прежнему заведён */
            return;

        case RV_KIND: {
            /* Имена, которые починка вида разрешила бы getaddrinfo, — рабочим потоком
             * (gaiw.h), чтобы DNS не остановил цикл. */
            const struct kind_ops *k = kind_of(r->rv.ow);
            r->rv.nn = k->revive_names ? k->revive_names(sp, r->rv.ow, r->rv.names,
                                                         KIND_NAMES_MAX) : 0;
            r->s = RV_KIND_GO;
            if (r->rv.nn) {
                r->rv.gw = gaiw_start(r->l, r->rv.names, r->rv.nn, rv_gai_cb, r);
                if (r->rv.gw) return;
            }
            continue;
        }

        case RV_KIND_GO: {
            const struct kind_ops *k = kind_of(r->rv.ow);
            int ok = k->revive(sp, r->rv.ow, r->rv.dev, k->revive_names ? r->rv.names : NULL,
                               r->rv.nn);
            rv_done(r, ok);
            continue;
        }
        }
        return;
    }
}

/* ---- синхронно: свой цикл, прогон до конца ------------------------------------------------ */

struct fo_sync {
    struct loop *l;
    struct fo_run *r;
    int res;
};

static void sync_done(void *arg, int res) {
    struct fo_sync *s = arg;
    s->res = res;
    s->r = NULL;
    loop_stop(s->l, 0);
}

/* SIGTERM/SIGINT посреди прохода `steer failover`: снять правило пробы и выйти — то же, что
 * делал обработчик sig_cleanup, пока сигналы не шли через цикл. */
static void sync_sig(struct loop *l, int sig, void *arg) {
    (void)l;
    struct fo_sync *s = arg;
    if (s->r) fo_pass_abort(s->r);
    cleanup_probe_rule();
    _exit(128 + sig);
}

static int run_sync(enum fo_state first, struct spec *sp, struct fo_store *st, int verbose,
                    fo_event_fn ev, void *ev_arg, const struct output *o, const char *dev,
                    int fail) {
    /* loop_new блокирует сигналы цикла в процессе — вернуть маску, как была: вне прохода
     * `steer failover` живёт с обработчиками failover_pass_guard. */
    sigset_t old;
    sigprocmask(SIG_SETMASK, NULL, &old);
    struct loop *l = loop_new();
    if (!l) {
        fprintf(stderr, LOG_W "цикл событий не завёлся: %s\n", strerror(errno));
        sigprocmask(SIG_SETMASK, &old, NULL);
        return fail;
    }
    struct fo_sync s = { l, NULL, fail };
    loop_signal(l, SIGTERM, sync_sig, &s);
    loop_signal(l, SIGINT, sync_sig, &s);
    struct fo_run *r = run_new(l, sp, st, verbose, ev, ev_arg, sync_done, &s);
    if (r) {
        s.r = r;
        r->s = first;
        r->rv.o = o;
        if (dev) snprintf(r->rv.dev, sizeof(r->rv.dev), "%s", dev);
        loop_timer_set(r->kick, 0);
        loop_run(l);
        if (s.r) fo_pass_abort(s.r);
    }
    loop_free(l);
    sigprocmask(SIG_SETMASK, &old, NULL);
    return s.res;
}

int failover_pass(struct spec *sp, struct fo_store *st, int verbose, fo_event_fn ev, void *arg) {
    run_sync(S_START, sp, st, verbose, ev, arg, NULL, NULL, 0);
    return 0;
}

int device_healthy_for(const struct spec *sp, const struct output *o, const char *dev) {
    return run_sync(S_PROBE_ONLY, (struct spec *)sp, &fo_store_files, 0, NULL, NULL, o, dev, 0);
}

int revive(const struct spec *sp, const struct output *o, const char *dev, int verbose) {
    return run_sync(S_REVIVE_ONLY, (struct spec *)sp, &fo_store_files, verbose, NULL, NULL, o,
                    dev, 0);
}

int cmd_failover(const char *spec, int verbose) {
    /* Спека — значение, а не глобалы (правило 6): свой экземпляр у точки входа. */
    static struct spec cfg;
    atexit(cleanup_probe_rule);
    failover_pass_guard();

    /* Правило 5, docs/architecture.md, раздел 2: err_die здесь довершает то, что раньше делал
     * die() изнутри load_spec/registry_assign — «конец одного прохода», только через явную
     * проверку возврата, а не exit() из глубины разбора. */
    struct err e = {0};
    if (load_spec(spec, &cfg, &e) < 0) err_die(&e);
    if (registry_assign(&cfg, &e) < 0) err_die(&e);
    tcp_redir_learn(&cfg);
    return failover_pass(&cfg, &fo_store_files, verbose, NULL, NULL);
}
