#include "dnsd_int.h"
#include "table_ack.h"
#include "sindex.h"
#include "nftnl.h"
#include "tabfmt.h"
#include <sys/eventfd.h>
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_DNSD

#define MAX_PKT 4096

/* ---------------------------------------------------------------------- */
/* proxy state                                                           */
/* ---------------------------------------------------------------------- */

/* MAX_PENDING/PENDING_*, struct pending и g_pending — в dnsd_int.h: их читает
 * (без static) tests/dnsmatch.c. */

struct pending g_pending[MAX_PENDING];

/* ЕСТЬ ЛИ ЧТО СТОРОЖИТЬ ПО ВРЕМЕНИ: ожидания в пути, соединения TCP, снятый с epoll слушающий
 * сокет. Когда ничего этого нет, цикл событий спит без таймаута, а не просыпается раз в
 * секунду впустую: на телефоне это было 60 пробуждений в минуту при выключенном экране и
 * полной тишине, а требование к фоновой работе там — нормальный сон и ничего лишнего.
 *
 * Пересчитывается секундным тиком (pending_reap/tcp_reap и так обходят свои таблицы), а
 * ставится сразу там, где появляется то, что надо будет снять по сроку: занятый слот
 * ожидания и принятое соединение. Считать заново на каждом витке нельзя — обход таблицы
 * ожиданий на каждую пачку пакетов и есть то, от чего pending_reap унесли на тик. */
static int g_live;
int g_epfd = -1;
static int g_listen_fd = -1;
/* Единственный сокет к апстриму, живёт всё время работы процесса. Апстрим — это
 * 127.0.0.1, сокет connect'нут, поэтому отказ от случайного исходящего порта здесь
 * ничего не стоит: подделать ответ может только тот, кто уже на петле, а такой и так
 * может всё. */
static int g_up_fd = -1;
/* Порт резолвера наверху — только чтобы назвать его в жалобах: человеку, читающему
 * «запрос не ушёл наверх», нужно знать, куда именно мы не достучались. */
static int g_up_port;

/* ПЕРЕСПРАШИВАТЬ ТОГО, К КОМУ ШЁЛ ЗАПРОС: --upstream-origdst.
 *
 * На роутере наверху всегда dnsmasq на петле, и резолвер переспрашивает его. На телефоне на
 * петле никто не слушает: DNS приложений делает DnsResolver (модуль netd) — сам, к серверам
 * текущей сети, а раздачу обслуживает dnsmasq тетеринга на адресе интерфейса раздачи. Любой
 * фиксированный апстрим здесь был бы неправдой: серверы сети меняются вместе с сетью, и
 * движок о них не знает.
 *
 * Зато знает ядро. Запрос попадает к нам правилом `redirect` (nat), и в записи conntrack
 * лежит исходное назначение — тот сервер, к которому шёл запрос. По обратному кортежу
 * (наш адрес:порт -> клиент:порт, его видит recvmsg) ctnetlink отдаёт запись целиком, и
 * запрос уходит туда же, куда шёл, — от root, поэтому правило заворота (оно для всех, кроме
 * root) его не заворачивает снова.
 *
 * Сокет наверх в этом режиме не connect'нут (серверы разные), и ответ принимается только от
 * того адреса, куда ушёл запрос: иначе подделать ответ мог бы кто угодно, угадав номер
 * транзакции. Записи NAT нет (к нам обратились напрямую, мимо redirect) или назначение —
 * мы сами — запрос уходит на петлю, как в обычном режиме: так петли не бывает.
 *
 * IPv6 — ТАК ЖЕ, СВОИМ ПУЛОМ. Запрос приложения к серверу сети по IPv6 заворот на output
 * переводит на ::1 (redirect на выходе всегда даёт петлю своего семейства), запись conntrack
 * ищется в семействе AF_INET6, и переспрос уходит к тому же IPv6-серверу сокетом из пула
 * AF_INET6 (g_up_pool6). Отдельный пул, а не двойной стек на одном: у IPv4-пути остаются ровно
 * прежние сокеты и прежнее поведение, а ядро без IPv6 просто не откроет второй пул — тогда
 * IPv6-запрос уходит на петлю, как раньше.
 *
 * Сервер по адресу link-local (fe80::…, его раздаёт RDNSS в объявлении маршрутизатора) —
 * частый случай на Wi-Fi, и зоны (интерфейса) в записи conntrack нет. Переспрос уходит без
 * sin6_scope_id, и интерфейс выбирает маршрут: на Android — по метке сети (см. g_up_mark ниже),
 * которая ведёт в таблицу своей сети, где fe80::/64 указывает на её интерфейс. Без метки
 * решила бы основная таблица. */
/* Раскладка IPV6_PKTINFO и IP_PKTINFO — своя, а не из netinet/in.h: там их видно только с
 * _GNU_SOURCE, а этот файл включают и стенды со своим порядком заголовков. Поля и размеры —
 * ядра (include/uapi/linux/ipv6.h и in.h), от libc они не зависят. */
struct dnsd_in6_pktinfo { struct in6_addr addr; int ifindex; };
struct dnsd_in_pktinfo { int ifindex; struct in_addr spec_dst; struct in_addr addr; };
#ifndef IPV6_RECVPKTINFO
#define IPV6_RECVPKTINFO 49
#endif
#ifndef IPV6_PKTINFO
#define IPV6_PKTINFO 50
#endif
#ifndef IP_PKTINFO
#define IP_PKTINFO 8
#endif

int g_origdst;
int g_ct_fd = -1;
static int g_listen_port;

/* --table-fd N — объявление и рационале у tabfmt.h. Установлен ДО run_proxy: dnsd_main
 * разбирает флаги и читает первую таблицу первым (tabfmt_read_first), здесь читается только
 * для решения, заводить ли трубу в epoll. */
int g_table_fd = -1;
struct tabfmt_feed g_table_feed;

/* ЗАЩИТА ОТ ПОДДЕЛАННОГО ОТВЕТА В РЕЖИМЕ origdst. Пока наверху была петля, подделать ответ
 * мог только тот, кто уже на ней. Теперь наверху сервер Wi-Fi или оператора, по UDP, и
 * отравить ответ может любой в той же сети, подделав адрес сервера, — а ответ ляжет в общий
 * кэш DnsResolver на всё устройство. Проверка адреса источника от этого не спасает. Спасают
 * две вещи, те же, что у любого резолвера: случайный номер транзакции (вместо слота с
 * поколением — угадывался за десятки попыток) и случайный порт — пул сокетов на случайных
 * портах, запрос уходит случайным из них. Номер к слоту ведёт таблица g_txmap; устаревшая
 * запись безвредна — слот сверяется с номером. */
#define UP_POOL 8
static int g_up_pool[UP_POOL];
static int g_up_pool6[UP_POOL];
static int g_up_pool6_n;              /* открытые сокеты g_up_pool6 — первые g_up_pool6_n */
static int16_t g_txmap[65536];

/* ПЕРЕСПРОС С МЕТКОЙ СЕТИ ИСХОДНОГО ЗАПРОСА (только Android, только origdst).
 *
 * Где это есть: на платформе, где собственный трафик движка метится (plat()->self_mark не
 * ноль, src/platform/android.c). На роутере сокеты наверх не метятся вовсе.
 *
 * Зачем. netd метит каждый сокет fwmark'ом (Fwmark.h: номер сети — биты 0-15, explicitly
 * selected — 16, protectedFromVpn — 17, права — 18-19, uidBillingDone — 20), и маршрут на
 * телефоне выбирает не адрес, а эта метка: лестница ip rule netd сравнивает её поля масками и
 * отправляет пакет в таблицу своей сети. Приложение, привязанное к мобильной сети при живом
 * Wi-Fi, или DnsResolver, спрашивающий «по сети N» (у каждой сети свои серверы и свой кэш),
 * шлёт запрос с номером той сети. Переспрашивай мы все запросы одной меткой движка, запрос
 * ушёл бы по сети по умолчанию — к серверу мобильной сети через Wi-Fi (где он недоступен или
 * отвечает другое), а сервер link-local — вовсе в чужой интерфейс.
 *
 * Как метка до нас доходит. SO_RCVMARK появился в 5.19, и на ядрах телефонов старше
 * (GKI 5.10, 5.15) метку датаграммы принятым сокетом не узнать. Зато метку знает правило заворота: оно видит пакет с fwmark
 * приложения и пишет её в метку соединения (`ct mark set mark` в правиле steer-dns-local,
 * см. src/compile/generate.c). А запись conntrack dnsd и так берёт целиком — ради
 * исходного назначения (ct_origdst), — и CTA_MARK лежит в том же ответе ядра: ни одного
 * лишнего системного вызова на запрос.
 *
 * Что уходит наверх: метка соединения без поля движка (биты 22-27), плюс
 * STEER_SELF_MARK в поле движка. Всё прочее — поля netd и биты
 * vendor/ingress — копируется как есть: это их правила, и решать за них нечего. SELF в поле
 * обязателен: по нему правило заворота пропускает наш же переспрос (иначе он завернулся бы
 * к нам по кругу), и по нему же разметка каналов его не трогает. Поэтому канал движка у
 * исходного запроса (приложение «весь трафик», спрашивающее свой DNS само) на переспрос не
 * переносится — он уходит сетью netd, как и шёл бы DnsResolver.
 *
 * Метка ставится на сокет пула прямо перед sendto. Процесс однопоточный (один цикл epoll,
 * без потоков), поэтому между setsockopt и sendto на этот сокет никто не вклинится, а
 * метка у неподключённого UDP-сокета читается ядром на каждой отправке (udp_sendmsg берёт
 * sk_mark и для поиска маршрута, и для skb->mark) — кэша маршрута, который пришлось бы
 * сбрасывать, у него нет. Отдельный сокет на каждую сеть не нужен: ответ приходит на порт
 * сокета независимо от метки. Текущая метка сокета запоминается (g_up_mark), и setsockopt
 * зовётся только при смене — на телефоне с одной сетью это ноль вызовов сверх прежнего. */
static unsigned g_up_mark[UP_POOL], g_up_mark6[UP_POOL];

static unsigned up_mark_for(uint32_t ctmark, int have) {
    if (!have) return STEER_SELF_MARK;
    return (ctmark & ~STEER_MARK_MASK) | STEER_SELF_MARK;
}

static void up_mark_set(int fd, unsigned *cur, unsigned want) {
    if (!STEER_SELF_MARK || *cur == want) return;
    if (setsockopt(fd, SOL_SOCKET, SO_MARK, &want, sizeof(want)) == 0) *cur = want;
}

static uint16_t rand16(void) {
    uint16_t v = 0;
    if (getrandom(&v, sizeof(v), 0) != (ssize_t)sizeof(v)) v = (uint16_t)(rand() ^ time(NULL));
    return v;
}

/* Соединение TCP, чей запрос (или ответ на чей запрос) обрабатывается прямо сейчас, — или NULL,
 * если датаграмма пришла по UDP. Обработка запроса и ответа — одна на оба протокола (см.
 * dns_query и upstream_answer), и чтобы не протаскивать «куда отвечать» через каждую её ветку,
 * место ответа выставляется вокруг вызова, а reply_client и ct_origdst его читают. Цикл
 * однопоточный, так что это не гонка, а просто контекст вызова. */
struct tcpc;
struct tcpc *g_tcp_cur;
static void tcpc_reply(struct tcpc *c, const void *b, size_t n);
static int tcpu_open(struct pending *p, const uint8_t *q, size_t n, const union dnsd_sa *up,
                     uint16_t tag, uint32_t ctmark, int have_mark);

/* Ответ по UDP — с адреса назначения после redirect. Без явного источника wildcard-сокет
 * может ответить с другого адреса (например, с ULA вместо GUA на LAN). Conntrack не узнает
 * такой ответ и не сделает обратный NAT. Это важно и в origdst, и при обычной пересылке. */
static void reply_client(const void *b, size_t n, const struct sockaddr_storage *cl,
                         socklen_t cll, const struct dnsd_local *local, int have_local) {
    if (g_tcp_cur) { tcpc_reply(g_tcp_cur, b, n); return; }
    if (!have_local) {
        sendto(g_listen_fd, b, n, 0, (const struct sockaddr *)cl, cll);
        return;
    }
    struct iovec iov = { (void *)b, n };
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct dnsd_in6_pktinfo))]; } cb;
    memset(&cb, 0, sizeof(cb));
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_name = (void *)cl; mh.msg_namelen = cll;
    mh.msg_iov = &iov; mh.msg_iovlen = 1;
    mh.msg_control = cb.b;
    struct cmsghdr *c = (struct cmsghdr *)cb.b;
    if (local->af == AF_INET6) {
        struct dnsd_in6_pktinfo pi = { .addr = local->v6 };
        if (IN6_IS_ADDR_LINKLOCAL(&pi.addr)) pi.ifindex = local->ifindex;
        c->cmsg_level = IPPROTO_IPV6; c->cmsg_type = IPV6_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(pi));
        memcpy(CMSG_DATA(c), &pi, sizeof(pi));
        mh.msg_controllen = CMSG_SPACE(sizeof(pi));
    } else {
        /* IPv4, в том числе v4-mapped клиент сокета двойного стека. */
        struct dnsd_in_pktinfo pi = { .spec_dst = local->v4 };
        c->cmsg_level = IPPROTO_IP; c->cmsg_type = IP_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(pi));
        memcpy(CMSG_DATA(c), &pi, sizeof(pi));
        mh.msg_controllen = CMSG_SPACE(sizeof(pi));
    }
    sendmsg(g_listen_fd, &mh, 0);
}

/* Куда слать запрос наверх: исходное назначение (в режиме origdst), иначе петля. *mark — метка
 * исходного соединения (см. g_up_mark), *have_mark — узнали ли её. */
static void upstream_for(const struct sockaddr_storage *cli, const struct dnsd_local *local,
                         int have_local, union dnsd_sa *up, uint32_t *mark, int *have_mark) {
    memset(up, 0, sizeof(*up));
    up->v4.sin_family = AF_INET;
    up->v4.sin_port = htons((uint16_t)g_up_port);
    up->v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    *have_mark = 0;
    if (!g_origdst || !have_local) return;
    union dnsd_sa o;
    if (ct_origdst(cli, local, g_listen_port, &o, mark, have_mark) != 0) { *have_mark = 0; return; }
    /* IPv6-назначение, а пула AF_INET6 нет (ядро без IPv6) — на петлю, как раньше. */
    if (o.sa.sa_family == AF_INET6 && g_up_pool6_n == 0) { *have_mark = 0; return; }
    *up = o;
}

/* Поколение для нового ожидания. Оно ОБЯЗАНО быть усечённым здесь, а не только при
 * сборке номера: на приёме сравнивается целое поле p->gen с шестью битами, вынутыми из
 * номера транзакции, и всякое значение от 64 и выше не совпадёт ни с чем. Ответ сверху
 * тогда отбрасывается молча, клиент ждёт таймаута и спрашивает заново — это три запроса
 * из четырёх после первых шестидесяти четырёх, то есть «резолвит по 5-7 секунд» на любом
 * роутере, проработавшем пару минут. Отдельной функцией — чтобы тест проверял именно то
 * выражение, которым пользуется резолвер. */
uint8_t pending_next_gen(const struct pending *p) {
    /* У каждого места своё поколение: общий счётчик возвращался к прежнему значению
     * на каждой пачке из 64 вопросов, в том числе при вытеснении. */
    return (uint8_t)((p->gen + 1u) & PENDING_GEN_MASK);
}

/* Номер транзакции, под которым ожидание уходит наверх. */
uint16_t pending_tag(const struct pending *p) {
    return (uint16_t)(((uint16_t)(p->gen & PENDING_GEN_MASK) << PENDING_IDX_BITS) |
                      (uint16_t)((p - g_pending) & PENDING_IDX_MASK));
}


/* Сколько секунд подряд отказ ядра ещё считается окном пересборки таблицы.
 *
 * SERVFAIL вместо настоящего адреса (см. handle_upstream_response) оправдан ровно одним
 * состоянием: таблицы с картой ещё нет, и через секунду-другую она будет. Прежде так выглядел
 * каждый apply — он удалял таблицу и грузил новую двумя запусками nft; теперь замена идёт
 * одной транзакцией (см. cmd_apply в src/daemon/apply.c) и карта не пропадает, но окно осталось там, где
 * таблицы нет по-настоящему: резолвер поднят раньше первого apply (старт роутера, установка).
 *
 * Ещё раньше ветка срабатывала на ЛЮБОЙ отказ при открытом сокете netlink — и стойкий отказ
 * (карта не того типа, таблицу снесли и никто не применяет набор заново) превращал «сеть идёт
 * мимо туннеля» в «имена не разрешаются», вопреки fail-open из шапки файла (I-207).
 *
 * Различаются два признака. Код ошибки: в окне пересборки ядро отвечает ENOENT (нет таблицы
 * или карты), а если ответа не дождались — исход неизвестен (ETIMEDOUT), и занятое
 * загрузкой набора ядро похоже именно на это. Всё прочее (EINVAL на карту не того типа,
 * ENOMEM, EPERM) окном не бывает и сразу даёт настоящий ответ. И длительность: окно
 * пересборки — секунды даже на наборе в сотни тысяч элементов, поэтому ENOENT, длящийся
 * дольше MAP_WINDOW_SEC с первого отказа подряд, считается стойким. Серия обрывается первым
 * же принятым отображением. */
#define MAP_WINDOW_SEC 15
static time_t g_map_fail_since;

static int map_refusal_is_window(int rc, time_t now) {
    if (rc != -ENOENT && rc != -ETIMEDOUT) return 0;
    if (!g_map_fail_since) g_map_fail_since = now;
    return now - g_map_fail_since < MAP_WINDOW_SEC;
}

static volatile sig_atomic_t g_reload_pending;
static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_signal_fd = -1;

/* Одного EINTR мало: сигнал может прийти до входа в epoll_wait или
 * достаться потоку записи. Счётчик остаётся читаемым до пробуждения цикла. */
static void on_signal(int sig) {
    int saved = errno;
    if (sig == SIGHUP) g_reload_pending = 1;
    else g_running = 0;
    uint64_t one = 1;
    int fd = g_signal_fd;
    if (fd >= 0)
        while (write(fd, &one, sizeof(one)) < 0 && errno == EINTR) {}
    errno = saved;
}

/* Поколение правил: pending несёт результат матчинга, вычисленный на приёме
 * запроса, и ответ вправе переиспользовать его только пока правила те же.
 * SIGHUP посреди пятисекундного окна ожидания — редкость, но молча применить
 * старое решение к новым правилам — это класс ошибок, который снаружи не
 * виден вовсе. */
unsigned g_rules_gen;
/* Cache keys contain table-local upstream indices. A retained transport may
 * complete after its index has acquired a different meaning in a new table. */
static uint64_t g_cache_gen;

/* Перечитать списки всех каналов.
 *
 * Новый набор собирается РЯДОМ и подменяет текущий только целиком. Прежде текущий
 * освобождался первым, и HUP в тот миг, когда файла списка нет (его переписывают или
 * качают заново), оставлял канал без правил вовсе: имена канала до следующего HUP шли
 * настоящими адресами мимо туннеля — вопреки обещанию load_rules_into «missing file:
 * caller keeps what it has» (I-318). Теперь нет хотя бы одного файла канала — канал
 * остаётся с тем, что было. Исключение — пустой прежний набор (первая загрузка при
 * запуске): держаться там не за что, и канал берёт те файлы, что есть. Исчезнуть файлу
 * насовсем HUP не может: перечень файлов входит в подпись таблицы (dch_signature), и
 * его смена ведёт к перезапуску, а не к HUP. */
static void reload_rules(void) {
    g_rules_gen++;
    for (size_t i = 0; i < g_dch_n; i++) {
        struct ruleset fresh;
        struct dpart *parts;
        size_t parts_n;
        int composite;
        /* Источники канала — списки, наборы .srs и их выбор (dch_rules_load, rules.c). */
        int missing = dch_rules_load(&g_dch[i], &fresh, &parts, &parts_n, &composite);
        if (missing)
            log_warn("channel %s: %d lists cannot be read", g_dch[i].set, missing);
        if (missing && (g_dch[i].rules.n > 0 || g_dch[i].parts_n > 0)) {
            ruleset_free(&fresh);
            dch_parts_free(parts, parts_n);
            log_warn("channel %s: keeping the previous rules", g_dch[i].set);
            continue;
        }
        ruleset_free(&g_dch[i].rules);
        dch_parts_free(g_dch[i].parts, g_dch[i].parts_n);
        g_dch[i].rules = fresh;
        g_dch[i].parts = parts;
        g_dch[i].parts_n = parts_n;
        g_dch[i].composite = composite;
    }
    for (size_t i = 0; i < g_dch_n; i++) {
        size_t n = g_dch[i].rules.n;
        for (size_t k = 0; k < g_dch[i].parts_n; k++) n += g_dch[i].parts[k].rules.n;
        log_debug("channel %s: %zu rules", g_dch[i].set, n);
    }
}

/* Апстримы и кэш из свежей таблицы (dup.h, dcache.c). Кэш сбрасывается всегда: номера апстримов в
 * ключе — номера этой таблицы, и в новой они могли означать другие серверы. */
static void apply_upstreams(void) {
    g_cache_gen++;
    dup_apply(g_dup_cfg, g_dup_cfg_n);
    dcache_config(&g_dcache_cfg);
    if (g_dup_cfg_n || g_dcache_cfg.entries)
        log_info("upstreams with their own transport: %zu, cache: %ld entries", g_dup_cfg_n, g_dcache_cfg.entries);
}

/* Длинный сокет nf_tables (nftlk_open в run_proxy): 0 — открыт. */
static int g_nk_open = -1;

/* ПОСЛЕ НОВОЙ ТАБЛИЦЫ ИЛИ ПЕРЕЧИТАННЫХ СПИСКОВ — вернуть в ядро постоянные элементы fake-IP.
 *
 * apply заменяет таблицу nftables целиком (src/daemon/apply.c, «ЗАМЕНА ТАБЛИЦЫ»): карта fakeip
 * засевается в новом наборе из файла состояния, а наборы каналов приходят пустыми — постоянные
 * элементы поддельных адресов, которые кладёт резолвер, исчезают. Прежде они возвращались только
 * с запросом имени после дросселя (FAKEIP_ANSWER_TTL), а до того пакет клиента к поддельному
 * адресу из его кэша не метился, разворачивался картой в настоящий адрес и уходил напрямую —
 * после каждого «Применить», меняющего набор правил, и после каждого перезапуска службы (stop
 * снимает таблицу, резолвер поднимается раньше стартового apply и восстанавливает элементы в
 * пустоту). Демон присылает таблицу после каждой замены набора правил, даже неизменную
 * (supd_spec_changed), SIGHUP приходит после reload без демона — и этот проход ставит всё заново:
 * EEXIST на уцелевших элементах — желаемое состояние. Стоит по транзакции на имя, как проход при
 * запуске.
 *
 * Тем же проходом возвращаются элементы real-ip со сроком (realip.c): настоящие адреса из
 * ответов, которые клиент ещё держит в кэше, — с оставшимся сроком. */
/* Проход идёт частями из цикла (reassert_step): по REASSERT_SLICE_MS между событиями, чтобы
 * вопросы клиентов не ждали, пока он пройдёт тысячи имён. */
#define REASSERT_SLICE_MS 25

static void reassert_done(size_t restored, size_t routed) {
    if (restored || routed)
        log_debug("fake-IP: %zu map entries, %zu set elements restored", restored, routed);
    /* Карта ядра расходилась с памятью (засев из отставшего файла) — заменено по памяти. */
    if (g_fakeip_fixed)
        log_info("fake-IP: %zu names had an outdated address in the kernel map, replaced", g_fakeip_fixed);
    size_t ri = realip_reassert();
    if (ri) log_debug("real-ip: %zu elements restored with their remaining TTL", ri);
}

static void reassert_step(void) {
    size_t restored = 0, routed = 0;
    if (!fakeip_rehydrate_active()) return;
    if (fakeip_rehydrate_step(REASSERT_SLICE_MS, &restored, &routed) == 0) reassert_done(restored, routed);
}

static void reassert_routes(void) {
    if (g_nk_open != 0) return;
    /* Новая таблица посреди прохода — проход начинается заново: наборы снова пересозданы. */
    fakeip_rehydrate_begin(g_nk_open);
    reassert_step();
}

/* Труба таблицы (--table-fd) стала читаемой: дочитать её до EAGAIN (неблокирующая, как и
 * остальные сокеты цикла) и применить каждую полную таблицу вместе с файлами правил
 * в одном снимке (tabfmt_feed). Только успешная публикация поднимает
 * g_rules_gen — благодаря чему ожидания, уже стоящие в g_pending, досчитают
 * ответ по СТАРОМУ совпадению (см. rules_gen у struct pending, dnsd_int.h), а не будут молча
 * пересчитаны под таблицу, которой на момент их запроса ещё не было. Ни один считает их
 * протухшими и не трогает — это не в зоне ответственности замены таблицы вовсе.
 *
 * Возвращает 1 — труба открыта и дочитана; 0 — демон её закрыл (EOF: он вышел или убит, см.
 * table_pipe_lost ниже). При повреждённом framing граница следующего кадра неизвестна:
 * труба закрывается, а последняя таблица остаётся действующей на время ожидания демона. */
static int table_frames(int rc) {
    int got=0;
    while (rc == 1 || rc == 2) {
        if (rc == 1) {
            log_info("table from the daemon: %zu domain channels", g_dch_n);
            g_rules_gen++;
            apply_upstreams();
        } else {
            log_error("table rejected, the previous one stays");
        }
        got=1;
        if (table_ack_emit(g_table_fd, rc) != 0) return 0;
        rc = tabfmt_feed(&g_table_feed, NULL, 0);
    }
    if (got) reassert_routes();
    if (rc < 0) {
        log_error("table pipe: broken text");
        return 0;
    }
    return 1;
}
static int table_pipe_readable(void) {
    /* tabfmt_read_first can have already buffered further complete frames. */
    if (!table_frames(tabfmt_feed(&g_table_feed,NULL,0))) return 0;
    for (;;) {
        char chunk[4096];
        ssize_t r = read(g_table_fd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 1;
            if (errno == EINTR) continue;
            log_warn("table pipe: %s", strerror(errno));
            return 0;
        }
        if (r == 0) return 0;
        if (!table_frames(tabfmt_feed(&g_table_feed,chunk,(size_t)r))) return 0;
    }
}

/* РЕЗОЛВЕР ПЕРЕЖИВАЕТ ДЕМОНА (adopt.c — там доводы и протокол).
 *
 * Прежде закрытая демоном труба значила «выйти»: резолвер — ребёнок демона, и после kill -9
 * демона DNS клиентов, завёрнутый на резолвер, не отвечал до перезапуска procd (~5 с). Теперь
 * EOF трубы — «демона нет»: резолвер отвечает дальше с последней таблицей и ждёт нового демона
 * g_orphan_sec секунд. Новый демон отдаёт новую трубу через управляющий сокет
 * (table_pipe_take), и таблица снова идёт по ней. Не пришёл — резолвер выходит сам: демон
 * удалён или служба остановлена без него. Штатная остановка (stop, SIGTERM демону) гасит
 * резолвер явно, сигналом, как и прежде. g_orphan_sec == 0 — прежнее поведение: EOF — выход. */
int g_orphan_sec = 60;
static time_t g_orphan_since;           /* CLOCK_MONOTONIC, с; 0 — у резолвера есть демон */

static time_t mono_sec(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec;
}

static void table_pipe_lost(void) {
    epoll_ctl(g_epfd, EPOLL_CTL_DEL, g_table_fd, NULL);
    close(g_table_fd);
    g_table_fd = -1;
    table_ack_reset(-1);
    tabfmt_feed_reset(&g_table_feed);  /* недописанная таблица умершего демона — не наша */
    if (!g_running) return;           /* SIGTERM уже пришёл: это остановка, а не пропажа */
    if (g_orphan_sec <= 0 || g_adopt_fd < 0) {
        log_info("table pipe closed by the parent, exiting");
        g_running = 0;
        return;
    }
    g_orphan_since = mono_sec();
    if (!g_orphan_since) g_orphan_since = 1;
    stderr_rescue();            /* труба журнала procd могла уйти вместе с демоном (adopt.c) */
    log_warn("the daemon is gone (table pipe closed), answering from the last table, waiting %d s for a new "
             "daemon", g_orphan_sec);
}

int table_pipe_take(int fd, long *waited) {
    if (g_table_fd >= 0) {
        /* Прежний хозяин мог умереть только что, и EOF его трубы ещё ждёт в этой же пачке
         * событий: дочитать сейчас. Открыта — хозяин жив, и второму демону резолвер не отдаётся
         * (два демона на одном каталоге состояния — не наш случай, и молча уводить резолвер у
         * живого значило бы оставить того писать в пустоту). */
        int rc = table_pipe_readable();
        if (rc > 0) return -1;
        if (rc < 0) { g_running = 0; return -1; }
        table_pipe_lost();
        if (!g_running) return -1;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    struct epoll_event tev = {0};
    tev.events = EPOLLIN;
    tev.data.ptr = &g_table_fd;
    if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, fd, &tev) != 0) return -1;
    g_table_fd = fd;
    table_ack_reset(fd);
    tabfmt_feed_reset(&g_table_feed);
    *waited = g_orphan_since ? (long)(mono_sec() - g_orphan_since) : 0;
    g_orphan_since = 0;
    return 0;
}

int table_pipe_release(void) {
    if (g_table_fd >= 0) {
        /* Как в table_pipe_take: EOF умершего хозяина мог ещё не дойти до цикла. */
        int rc = table_pipe_readable();
        if (rc > 0) return -1;
        if (rc == 0) table_pipe_lost();
    }
    g_running = 0;
    return 0;
}

/* БУФЕР ПРИЁМА СОКЕТОВ. Без него сокет получает net.core.rmem_default — 208 КБ, а ядро считает
 * в буфере не байты датаграммы, а память её буфера (truesize): на роутере это килобайты на
 * вопрос в 40-60 байт, и в очередь помещалось около 30 вопросов. Телефон, открывая приложение,
 * шлёт A, AAAA и HTTPS на десятки имён разом; всё, что сверх очереди, ядро отбрасывало молча
 * (RcvbufErrors), резолвер вопроса не видел, а клиент ждал свой таймаут 1-5 с. Замер на
 * роутере: 60 вопросов разом — 31 потерян; при 1 МБ — ни одного. SO_RCVBUFFORCE обходит
 * потолок rmem_max (резолвер — root); без CAP_NET_ADMIN — обычный SO_RCVBUF до потолка.
 * Память буфера ядро берёт по мере наполнения очереди, а не сразу. */
void dnsd_rcvbuf(int fd) {
    int v = DNSD_RCVBUF;
    if (fd < 0) return;
    /* Linux возвращает удвоенное значение. Уже больший системный
     * буфер не уменьшаем ни принудительной установкой, ни запасной. */
    int have = 0;
    socklen_t len = sizeof(have);
    if (!getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &have, &len) && have >= 2 * v) return;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &v, sizeof(v)) == 0) return;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof(v));
}

/* Секция вопроса клиента — в ожидание, чтобы при отказе ответить SERVFAIL (pending_fail). */
static void pending_keep_question(struct pending *p, const uint8_t *buf, size_t n, size_t qend) {
    p->qlen = 0;
    p->qrd = (uint8_t)(buf[2] & 0x79);
    p->cd = buf[3] & 0x10;
    const uint8_t *opt = dns_query_opt(buf, n, qend);
    p->edns = opt != NULL;
    p->udp_max = opt ? (uint16_t)((opt[3] << 8) | opt[4]) : 512;
    if (p->udp_max < 512) p->udp_max = 512;
    p->dnssec_ok = opt ? opt[7] & 0x80 : 0;
    if (qend <= 12 || qend > n || qend - 12 > DNSD_QKEEP) return;
    memcpy(p->q, buf + 12, qend - 12);
    p->qlen = (uint16_t)(qend - 12);
}

/* Имя из сохранённой секции вопроса — для журнала. */
static void pending_qname(const struct pending *p, char *out, size_t cap) {
    size_t i = 0, o = 0;
    out[0] = 0;
    while (i < p->qlen && p->q[i]) {
        unsigned l = p->q[i++];
        if (l > 63 || i + l > p->qlen) break;
        if (o && o + 1 < cap) out[o++] = '.';
        for (unsigned k = 0; k < l && o + 1 < cap; k++) {
            unsigned char c = p->q[i + k];
            out[o++] = (c > 32 && c < 127) ? (char)c : '?';
        }
        i += l;
    }
    out[o] = 0;
    if (!o && cap > 1) { out[0] = '.'; out[1] = 0; }
}

/* ВОПРОС В ЖУРНАЛЕ (DEBUG): кто и что спросил, какой канал совпал, что и за сколько отвечено. Имена и адреса
 * клиентов — только на этом уровне (log.h). При выключенном DEBUG — чтение одного байта на ответ. */
#define QLOG(p, ...) do { if (log_debug_on()) q_log(p, __VA_ARGS__); } while (0)
__attribute__((format(printf, 2, 3), cold)) static void q_log(const struct pending *p, const char *fmt, ...) {
    char name[MAX_HOSTNAME], who[INET6_ADDRSTRLEN] = "?", ty[12], what[256], ms[48] = "";
    pending_qname(p, name, sizeof(name));
    unsigned t = p->qlen >= 5 ? (unsigned)(p->q[p->qlen - 4] << 8 | p->q[p->qlen - 3]) : 0;
    if (t == DNS_TYPE_A || t == DNS_TYPE_AAAA || t == DNS_TYPE_HTTPS || t == DNS_TYPE_SVCB)
        snprintf(ty, sizeof(ty), "%s", t == DNS_TYPE_A ? "A" : t == DNS_TYPE_AAAA ? "AAAA" : t == DNS_TYPE_HTTPS ? "HTTPS" : "SVCB");
    else snprintf(ty, sizeof(ty), "TYPE%u", t);
    if (p->client.ss_family == AF_INET)
        inet_ntop(AF_INET, &((const struct sockaddr_in *)&p->client)->sin_addr, who, sizeof(who));
    else if (p->client.ss_family == AF_INET6)
        inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&p->client)->sin6_addr, who, sizeof(who));
    const char *from = !strncmp(who, "::ffff:", 7) && strchr(who, '.') ? who + 7 : who;   /* клиент IPv4 сокета v6 */
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(what, sizeof(what), fmt, ap);
    va_end(ap);
    if (p->cached) snprintf(ms, sizeof(ms), ", from cache");
    else if (p->log_ms) snprintf(ms, sizeof(ms), ", %s, %lld ms", p->cup ? "own upstream" : "router DNS", (long long)(dup_now_ms() - p->log_ms));
    const char *ch = p->hit >= 0 && p->rules_gen == g_rules_gen ? g_dch[p->hit].chan[0] ? g_dch[p->hit].chan : g_dch[p->hit].set : NULL;
    log_debug("%s %s from %s: %s%s: %s%s%s", ty, name, from, ch ? "channel " : "", ch ? ch : "no channel", what, ms,
              p->quiet ? " (map refresh)" : "");
}

/* ОТКАЗ ВМЕСТО ТИШИНЫ. Ожидание, на которое сверху не пришёл ответ за PENDING_TTL_SEC, или
 * вытесненное долей клиента, прежде снималось молча: клиент узнавал об этом только по своему
 * таймауту и до него не спрашивал снова, а страница стояла. SERVFAIL — честный ответ «сейчас не
 * вышло»: резолвер клиента сразу пробует ещё раз или другой сервер и не кэширует отказ дольше пары
 * секунд. Тихому обновлению второй ответ не нужен. При снятии вопроса TCP отпускается и
 * ссылка на соединение клиента, даже если ответ апстрима придёт позднее.
 * Счёт и последнее имя — для строки журнала раз в минуту (pending_fail_report): какое имя и
 * каким путём не дождалось ответа, — без этого «клиент держит 128 вопросов» не объяснить. */
static unsigned long g_fail_timeout, g_fail_evict;
static char g_fail_name[MAX_HOSTNAME];
static const char *g_fail_path = "";
static void pending_fail(struct pending *p, int evicted);
static void pending_servfail(const struct pending *p) {
    if (p->quiet) return;
    uint8_t out[12 + DNSD_QKEEP + 11];
    out[0] = (uint8_t)(p->cli_id >> 8);
    out[1] = (uint8_t)(p->cli_id & 0xff);
    out[2] = (uint8_t)(0x80 | p->qrd);            /* QR */
    out[3] = 0x82 | p->cd;                       /* RA, CD, RCODE 2 — SERVFAIL */
    out[4] = 0; out[5] = p->qlen != 0;
    memset(out + 6, 0, 6);
    memcpy(out + 12, p->q, p->qlen);
    size_t n = 12 + p->qlen;
    if (p->edns) {
        const uint8_t opt[11] = { 0, 0, 41, MAX_PKT >> 8, MAX_PKT & 255, 0, 0, p->dnssec_ok };
        out[11] = 1;
        memcpy(out + n, opt, sizeof(opt));
        n += sizeof(opt);
    }
    reply_client(out, n, &p->client, p->client_len, &p->local, p->have_local);
}

static void pending_fail_note(const struct pending *p, int evicted) {
    if (evicted) g_fail_evict++; else g_fail_timeout++;
    QLOG(p, "SERVFAIL, %s", evicted ? "evicted by the client quota" : "no answer from upstream");
    pending_qname(p, g_fail_name, sizeof(g_fail_name));
    g_fail_path = p->sec ? (p->oth ? "dns.other" : "channel upstream") : "router DNS";
}

/* После последнего вопроса цикл может заснуть без срока. Если со времени первой
 * строки накопились ещё отказы, разбудить его ровно к следующей строке. */
static int pending_fail_report(time_t now) {
    static time_t next;
    if (!g_fail_timeout && !g_fail_evict) return -1;
    if (now < next) return (int)(next - now) * 1000;
    next = now + 60;
    log_warn("no answer from upstream to %lu queries in a minute, %lu evicted by the client quota, clients got "
             "SERVFAIL; last: %s via %s", g_fail_timeout, g_fail_evict, g_fail_name, g_fail_path);
    g_fail_timeout = g_fail_evict = 0;
    return -1;
}

/* Снятие протухших ожиданий. Вызывается из секундного тика цикла событий, а не
 * на каждом запросе: полный проход по таблице (256 записей по ~160 байт — это
 * ~40 КБ, весь L1 роутерного ядра) на каждый пакет вымывал из кеша и индекс
 * правил, и таблицу fake-IP. Тик же заодно закрывает случай, который прежний
 * реап «по дороге» не закрывал вовсе: на тихой сети слот запроса, чей upstream
 * так и не ответил, висел с открытым fd до следующего чужого запроса. */
static int pending_reap(time_t now) {
    int live = 0;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (g_pending[i].in_use && g_pending[i].expire < now) {
            pending_fail(&g_pending[i], 0);
        }
        live |= g_pending[i].in_use;
    }
    return live;
}

/* ДОЛЯ ТАБЛИЦЫ НА КЛИЕНТА (аудит 2.1.0, D6). Таблица одна на всех: 1024 места по 5 с — 204 вопроса
 * в секунду без ответа. Один клиент, засыпающий резолвер вопросами к молчащей зоне (или в упор в
 * dns-forward-max dnsmasq), прежде занимал все места, и вопросы остальных отбрасывались молча. Теперь
 * у клиента (fakeip_client_key: адрес IPv4 или /64 IPv6) не больше PENDING_PER_CLIENT мест; новый
 * вопрос сверх них вытесняет его же самый давний — не дождавшийся ответа дольше всех, — а места
 * остальных не трогает. Восьмая часть (128): это 25 вопросов в секунду без ответа от одного
 * устройства, а живой клиент за раз держит десятки (страница — 20-40 имён) и отпускает их за
 * миллисекунды ответа. Петля доли не имеет: за ней пересыльщики всей сети (коннектор, AdGuard Home).
 * Вытесненный вопрос — то же, что протухший (pending_reap): его ответ, если придёт, уже не
 * совпадёт ни поколением, ни секцией вопроса, ни номером вопроса своего транспорта.
 *
 * Счёт мест клиента — в g_pend_kc, и меняется он только парой pending_take/pending_drop: всякое
 * «занято/свободно» слота идёт через них. Проход по таблице ради подсчёта на каждый вопрос стоил бы
 * 200 КБ памяти на пакет (см. pending_reap); по таблице ходит только вытеснение, то есть клиент
 * уже у своей доли. */
#define PENDING_PER_CLIENT (MAX_PENDING / 8)
static struct kcount g_pend_kc;

void pending_take(struct pending *p) {
    if (p->in_use) return;
    static uint32_t order;
    p->order = ++order;
    p->in_use = 1;
    /* Нет памяти на счёт — место без счёта (ckey 0): доля не действует, но и не врёт. */
    if (p->ckey && kc_add(&g_pend_kc, p->ckey) != 0) p->ckey = 0;
}

void pending_drop(struct pending *p) {
    if (!p->in_use) return;
    if (g_origdst && !p->sec && p->tcp_up < 0 && g_txmap[p->txid] == p - g_pending)
        g_txmap[p->txid] = -1;
    p->in_use = 0;
    kc_sub(&g_pend_kc, p->ckey);
}

/* Мест у клиента сейчас (стенды). */
unsigned pending_client_count(uint64_t key) { return kc_get(&g_pend_kc, key); }

/* Не static ради tests/dnsmatch.c (см. struct pending в dnsd_int.h): доля проверяется там. Место
 * выдаётся свободным (in_use == 0) с ключом клиента; занятым его делает pending_take. */
struct pending *pending_alloc(const struct sockaddr_storage *from) {
    uint64_t key = from ? fakeip_client_key(from) : 0;
    if (key && kc_get(&g_pend_kc, key) >= PENDING_PER_CLIENT) {
        struct pending *own_old = NULL;
        for (int i = 0; i < MAX_PENDING; i++) {
            struct pending *q = &g_pending[i];
            if (!q->in_use || q->ckey != key) continue;
            if (!own_old || q->expire < own_old->expire ||
                (q->expire == own_old->expire && (int32_t)(q->order - own_old->order) < 0))
                own_old = q;
        }
        if (own_old) {
            static time_t said;
            if (warn_due(&said, time(NULL))) {
                char who[INET6_ADDRSTRLEN] = "?";
                if (from->ss_family == AF_INET6)
                    inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)from)->sin6_addr, who, sizeof(who));
                else if (from->ss_family == AF_INET)
                    inet_ntop(AF_INET, &((const struct sockaddr_in *)from)->sin_addr, who, sizeof(who));
                log_warn("client %s has %d unanswered queries (its share of %d), a new query evicts its oldest "
                         "one", who, PENDING_PER_CLIENT, MAX_PENDING);
            }
            pending_fail(own_old, 1);
            own_old->ckey = key;
            return own_old;
        }
    }
    /* Свободные места берём по кругу, чтобы и при одиночных запросах пройти все
     * номера транзакций до повтора, а не только 64 поколения нулевого места. */
    static unsigned cursor;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < MAX_PENDING; i++) {
            struct pending *p = &g_pending[cursor++ & PENDING_IDX_MASK];
            if (!p->in_use) {
                p->ckey = key;
                return p;
            }
        }
        /* Всё занято — прежде чем ронять запрос, попробовать вернуть протухшее:
         * редкий путь, но именно он сохраняет прежнюю ёмкость под всплеском. */
        if (pass == 0) pending_reap(mono_sec());
    }
    return NULL;
}

/* Ожидание, которое отвечает клиенту без похода по сети сокетом резолвера: из кэша или от апстрима
 * со своим транспортом (dup.h). Те же поля, что dns_query кладёт в слот после отправки. */
static uint32_t g_sec_seq;
static int upstream_answer(struct pending *p, uint8_t *buf, ssize_t n);
static void sec_bind(struct pending *p);
static void sec_done(void *ctx, const uint8_t *ans, size_t n, const uint8_t *q, size_t qn);

static void pending_init(struct pending *p, const struct sockaddr_storage *from, socklen_t fromlen,
                         const struct dnsd_local *local, int have_local, int hit, chm_t sets,
                         int quiet, const uint8_t *buf, size_t n, size_t qend) {
    p->cli_id = (uint16_t)((buf[0] << 8) | buf[1]);
    p->oth = 0;
    pending_keep_question(p, buf, n, qend ? qend : dns_question_end(buf, n));
    p->tcp_up = -1;
    p->sec = 0;
    p->sconn = -1;
    p->cput = 0;
    p->cup = 0;
    p->cache_gen = g_cache_gen;
    p->quiet = quiet;
    p->hit = hit;
    p->sets = sets;
    p->rules_gen = g_rules_gen;
    p->client = *from;
    p->client_len = fromlen;
    p->local = *local;
    p->have_local = have_local;
    p->log_ms = log_debug_on() ? dup_now_ms() : 0;
    p->cached = 0;
}

__attribute__((cold)) static void q_log_now(const struct sockaddr_storage *from, int hit, const uint8_t *buf, size_t n,
                                             size_t qend, const char *what) {
    struct pending p = {0};
    p.hit = hit;
    p.rules_gen = g_rules_gen;
    p.client = *from;
    pending_keep_question(&p, buf, n, qend);
    q_log(&p, "%s", what);
}
#define QNOW(what) do { if (log_debug_on()) q_log_now(&from, hit, buf, (size_t)n, qend, what); } while (0)

/* Каналы, которым принадлежит вопрос. Для A — только каналы с IPv4 (DCH_V4): канал «6» из
 * таблицы (без набора IPv4) ответ A не забирает. Остальные типы — все совпавшие. */
static int from_loopback(const struct sockaddr_storage *a) {
    if (a->ss_family == AF_INET)
        return (ntohl(((const struct sockaddr_in *)a)->sin_addr.s_addr) >> 24) == 127;
    if (a->ss_family == AF_INET6) {
        const struct in6_addr *v6 = &((const struct sockaddr_in6 *)a)->sin6_addr;
        if (IN6_IS_ADDR_LOOPBACK(v6)) return 1;
        return IN6_IS_ADDR_V4MAPPED(v6) && v6->s6_addr[12] == 127;
    }
    return 0;
}

/* КЛИЕНТ ДЛЯ ПРЕДЕЛОВ (выдача fake-IP — fakeip.c, FAKEIP_PER_CLIENT; места таблицы ожиданий —
 * pending_alloc): адрес IPv4 (и v4-mapped), у IPv6 — префикс /64. Устройство со SLAAC владеет всей
 * своей /64 и меняет адреса временных расширений (RFC 8981) сколько угодно: ключ по полному адресу
 * IPv6 предела бы не давал. Ключ IPv4 — 0xFFFF:адрес в верхних битах (префикса /64 «0:0:ffff:…» у
 * настоящего клиента IPv6 не бывает).
 *
 * Петля (127.0.0.0/8, ::1) — 0, «не считать»: с петли спрашивают пересыльщики самого устройства,
 * за каждым из которых — вся сеть (коннектор sing-box для podkop и forkop, AdGuard Home или
 * dnsmasq перед резолвером), и предел одного клиента стал бы пределом всей сети. Процессы
 * роутера — не чужие. */
uint64_t fakeip_client_key(const struct sockaddr_storage *a) {
    uint32_t v4;
    if (a->ss_family == AF_INET) {
        v4 = ntohl(((const struct sockaddr_in *)a)->sin_addr.s_addr);
    } else if (a->ss_family == AF_INET6) {
        const struct in6_addr *v6 = &((const struct sockaddr_in6 *)a)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(v6)) {
            memcpy(&v4, &v6->s6_addr[12], 4);
            v4 = ntohl(v4);
        } else if (IN6_IS_ADDR_LOOPBACK(v6)) {
            return 0;
        } else {
            uint64_t k = 0;
            for (int i = 0; i < 8; i++) k = (k << 8) | v6->s6_addr[i];
            return k ? k : 1;
        }
    } else {
        return 1;
    }
    if ((v4 >> 24) == 127) return 0;
    return (0xFFFFull << 32) | v4;
}

static chm_t match_for(const char *qname, uint16_t qtype) {
    chm_t m = dch_match_mask(qname);
    if (qtype == DNS_TYPE_A && m) {
        /* Канал «только IPv6» (family: 6 у правила) A не забирает; но если все каналы имени такие,
         * маску не сужаем: имя под правилом и A его — пустой ответ (dch_none_v4), а не настоящий
         * адрес мимо правила. */
        chm_t k = m;
        for (size_t i = 0; i < g_dch_n; i++)
            if (!(g_dch[i].fam & DCH_V4) && chm_has(k, i)) k = chm_andn(k, chm_one(i));
        if (k) m = k;
    }
    return m;
}

/* Возвращает 1, если датаграмма была и обработана, 0 — если читать нечего.
 * Слушающий сокет неблокирующий, и цикл событий дочитывает очередь до EAGAIN:
 * под всплеском (страница — это 20-40 запросов за миллисекунды) это один
 * epoll_wait на пачку вместо круга через ядро на каждую датаграмму. */
/* upstream_port больше не нужен на этом пути: сокет наверх открыт и connect'нут один раз
 * в run_proxy, порт задан там. */
static int dns_query(uint8_t *buf, ssize_t n, struct sockaddr_storage from, socklen_t fromlen,
                     struct dnsd_local local, int have_local);
static void forward_old(struct pending *p, uint8_t *buf, size_t n);

/* ИМЕНА СВОЕЙ СЕТИ — у DNS роутера, даже когда задан сервер для имён вне правил (`dns.other`):
 * имя без точки (имя устройства из DHCP), домены локальной сети (lan, local, home.arpa, internal,
 * localhost, localdomain, home) и обратные зоны (in-addr.arpa, ip6.arpa — PTR адресов своей сети
 * знает только dnsmasq, а публичные он и сам спросит наверху). Внешний сервер на них ответил бы
 * NXDOMAIN, и устройства локальной сети перестали бы находиться по имени. 1 — имя своей сети. */
int name_local(const char *q) {
    static const char *const SUF[] = { "lan", "local", "home.arpa", "internal", "localhost",
                                       "localdomain", "home", "in-addr.arpa", "ip6.arpa", NULL };
    size_t n = strlen(q);
    while (n && q[n - 1] == '.') n--;
    if (!n || !memchr(q, '.', n)) return 1;
    for (size_t i = 0; SUF[i]; i++) {
        size_t l = strlen(SUF[i]);
        if (n >= l && !strncasecmp(q + n - l, SUF[i], l) && (n == l || q[n - l - 1] == '.')) return 1;
    }
    return 0;
}

/* Сервер имён вне правил (`dns.other`): пауза после отказа и сколько вопросов ушло прежним путём
 * вместо него (dns-log, dlog.c). */
struct dpause g_other_pause;
unsigned long g_other_fallback;

static int handle_client_query(void) {
    uint8_t buf[MAX_PKT];
    /* Сохраняем адрес клиента как есть, включая sin6_scope_id для link-local. */
    struct sockaddr_storage from;
    struct iovec iov = { buf, sizeof(buf) };
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct dnsd_in6_pktinfo)) +
                                      CMSG_SPACE(sizeof(struct dnsd_in_pktinfo))]; } cb;
    struct msghdr mh = {
        .msg_name = &from, .msg_namelen = sizeof(from),
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = cb.b, .msg_controllen = sizeof(cb.b),
    };
    ssize_t n = recvmsg(g_listen_fd, &mh, 0);
    if (n <= 0) return 0;
    if (mh.msg_flags & MSG_TRUNC) return 1;
    struct dnsd_local local = {0};
    int have_local = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
            c->cmsg_len >= CMSG_LEN(sizeof(struct dnsd_in6_pktinfo))) {
            struct dnsd_in6_pktinfo pi;
            memcpy(&pi, CMSG_DATA(c), sizeof(pi));
            if (IN6_IS_ADDR_V4MAPPED(&pi.addr)) {
                local.af = AF_INET;
                memcpy(&local.v4, &pi.addr.s6_addr[12], 4);
            } else {
                local.af = AF_INET6;
                local.v6 = pi.addr;
                local.ifindex = pi.ifindex;
            }
            have_local = 1;
        } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO &&
                   c->cmsg_len >= CMSG_LEN(sizeof(struct dnsd_in_pktinfo))) {
            struct dnsd_in_pktinfo pi;
            memcpy(&pi, CMSG_DATA(c), sizeof(pi));
            local.af = AF_INET;
            local.v4 = pi.addr;
            have_local = 1;
        }
    }
    return dns_query(buf, n, from, mh.msg_namelen, local, have_local);
}

/* Запрос клиента — один путь для UDP и TCP: разбор, доменные каналы, быстрый путь, пересылка
 * наверх. Откуда пришёл запрос, решает g_tcp_cur (NULL — UDP). Аргументы по значению: так тело
 * осталось тем же, каким было внутри handle_client_query. Буфер переписывается (номер
 * транзакции наверх). Возвращает 1 — как handle_client_query, «запрос был». */
static int dns_query(uint8_t *buf, ssize_t n, struct sockaddr_storage from, socklen_t fromlen,
                     struct dnsd_local local, int have_local) {
    if (n < 12 || (buf[2] & 0x80)) return 1;
    /* Быстрый путь: на вопрос, ответ на который НЕ ЗАВИСИТ от upstream, отвечаем
     * прямо из запроса. Это и есть задержка fake-ip глазами клиента: раньше каждый
     * запрос — включая повторный A для уже выданного fake-IP и AAAA/HTTPS/SVCB,
     * ответ на которые для совпавшего домена всегда NODATA, — ждал полного круга
     * до резолвера и обратно. Теперь круг платит только первый A нового домена:
     * лишь ему нужен настоящий адрес, без которого нечего класть в DNAT. */
    char qname[MAX_HOSTNAME];
    uint16_t qtype = 0;
    size_t qend = 0;
    int quiet = 0;
    /* -2 = вопрос не разобрался; см. struct pending. Сюда же — имя с байтом, которому в строке не
     * место (0, '.', управляющие внутри метки — wire.c, label_byte_ok): такой вопрос уходит наверх
     * как есть, но без правил, кэша и fake-IP, и ответ на него ничему не учит. Не FORMERR: имена
     * экземпляров DNS-SD с пробелом законны и продолжают разрешаться, только мимо правил — как
     * любое имя вне их. */
    int hit = -2;
    chm_t sets = 0;
    if (parse_query(buf, (size_t)n, qname, sizeof(qname), &qtype, &qend) == 0 &&
        !(buf[2] & 0x78) && !buf[qend - 2] && buf[qend - 1] == 1) {
        /* Совпавшие каналы — ВСЕ, а решает ответ первый из них: он старший по
         * порядку правил, а ответ клиенту всё равно один. */
        sets = match_for(qname, qtype);
        hit = dch_first(sets);
        /* В журнал — каждый разобранный вопрос, до быстрого пути: ответ из быстрого пути —
         * тоже запрос приложения. Сюда приходят и UDP, и TCP (tcpc_read зовёт эту же функцию). */
        dlog_note(qname, hit);
        if (hit < 0 && from_loopback(&from) && query_noforward(buf, (size_t)n, qend)) {
            /* «Не пересылать» (DNSD_OPT_NOFORWARD): имени нет ни в одном канале — отказ сразу. */
            uint8_t out[512];
            size_t len = build_rewritten_response(buf, qend, out, sizeof(out), 0, 0);
            if (len) {
                out[3] = (uint8_t)((out[3] & 0xF0) | 5);   /* RCODE REFUSED */
                QNOW("refused, the client asked not to forward");
                reply_client(out, len, &from, fromlen, &local, have_local);
            }
            return 1;
        }
        /* Старший совпавший канал — «Блок» (kinds/block.c): пустой адрес сразу, апстрим не нужен.
         * A — 0.0.0.0, AAAA — ::, остальное (HTTPS, SVCB, MX…) — пустой ответ. Соединение к
         * 0.0.0.0 падает у клиента сразу, без повторных запросов и запасного резолвера. */
        if (hit >= 0 && g_dch[hit].block) {
            QNOW("blocked");
            uint8_t out[512];
            static const uint8_t zero6[16];
            size_t len = qtype == DNS_TYPE_A ? build_rewritten_response(buf, qend, out, sizeof(out), 1, 0)
                       : qtype == DNS_TYPE_AAAA ? build_rewritten_response6(buf, qend, out, sizeof(out), zero6)
                       : build_rewritten_response(buf, qend, out, sizeof(out), 0, 0);
            if (len) {
                make_response_flags(out);
                reply_client(out, len, &from, fromlen, &local, have_local);
            }
            return 1;
        }
        /* AAAA имени под правилом без половины IPv6 (хоть один совпавший канал без DCH_V6) —
         * пустой ответ в любом режиме: клиент с двумя стеками сразу идёт по IPv4. */
        int aaaa_empty = hit >= 0 && ((qtype == DNS_TYPE_AAAA && !dch_all_v6(sets)) ||
                                      (qtype == DNS_TYPE_A && dch_none_v4(sets)));
        if (hit >= 0 && (aaaa_empty || (!g_dch[hit].realip &&
                                        (qtype == DNS_TYPE_HTTPS || qtype == DNS_TYPE_SVCB)))) {
            /* Подавление — свойство правила, а не данных из ответа: NODATA
             * можно построить из самого вопроса, наверх не ходим вовсе. */
            uint8_t out[512];
            size_t len = build_rewritten_response(buf, qend, out, sizeof(out), 0, 0);
            if (len) {
                make_response_flags(out);
                QNOW("empty answer, this record type is not used by the channel");
                reply_client(out, len, &from, fromlen, &local, have_local);
                return 1;
            }
        } else if (hit >= 0 && !g_dch[hit].realip) {
            if (qtype == DNS_TYPE_AAAA) {
                /* fake-IP v6 — тот же быстрый путь, что у A: поддельный IPv6 выводится из
                 * записи домена, и ответ безопасен до похода наверх, только когда элемент
                 * карты fakeip6 уже стоит (has_real6 — после ack ядра или rehydrate). */
                char lname[MAX_HOSTNAME];
                snprintf(lname, sizeof(lname), "%s", qname);
                str_lower(lname);
                long at = fakeip_find(lname);
                if (at >= 0 && g_fakeip.entries[at].has_real6) {
                    fakeip_touch(&g_fakeip.entries[at], time(NULL));
                    uint8_t f6[16], out[512];
                    fakeip6_of(g_fakeip.entries[at].addr, f6);
                    size_t len = build_rewritten_response6(buf, qend, out, sizeof(out), f6);
                    if (len) {
                        make_response_flags(out);
                        QNOW("known fake IPv6, answered at once");
                        reply_client(out, len, &from, fromlen, &local, have_local);
                        fakeip_route_set6(lname, dch_fakeip_only(sets));
                        time_t now = time(NULL);
                        if (now - g_fakeip.entries[at].refreshed6 < FAKEIP_ANSWER_TTL)
                            return 1;
                        g_fakeip.entries[at].refreshed6 = now;
                        quiet = 1;
                    }
                }
            } else if (qtype == DNS_TYPE_A) {
                /* Ключи таблицы — всегда в нижнем регистре (ответ приводится
                 * перед вставкой), поэтому и искать нужно так же: клиент с
                 * рандомизацией регистра (DNS-0x20) обязан попадать в ту же
                 * запись, что и обычный. */
                char lname[MAX_HOSTNAME];
                snprintf(lname, sizeof(lname), "%s", qname);
                str_lower(lname);
                long at = fakeip_find(lname);
                if (at >= 0 && g_fakeip.entries[at].real_host) {
                    /* Имя спросили: по времени вопроса живёт привязка к настоящему адресу
                     * (fakeip_real_pick) и возвращаются адреса пула. */
                    fakeip_touch(&g_fakeip.entries[at], time(NULL));
                    /* DNAT для этого fake-IP уже стоит (real_host запоминается
                     * только после успешного ack от ядра либо восстановлен
                     * rehydrate-проходом) — значит, ответ клиенту безопасен до
                     * похода наверх. */
                    uint8_t out[512];
                    size_t len = build_rewritten_response(buf, qend, out, sizeof(out),
                                                          1, g_fakeip.entries[at].addr);
                    if (len) {
                        make_response_flags(out);
                        QNOW("known fake IP, answered at once");
                        reply_client(out, len, &from, fromlen, &local, have_local);
                        /* Маршрут переутверждается идемпотентно (fw4 reload
                         * смывает элементы наборов); дроссель внутри. */
                        fakeip_route_set(lname, dch_fakeip_only(sets));
                        /* Поход наверх — только ради свежести DNAT-карты, и
                         * чаще TTL ответа он ничего нового не узнаёт: клиент
                         * до истечения TTL и не переспросит. Без дросселя
                         * каждый повторный запрос оплачивал полный круг
                         * сокет-эполл-резолвер плюс работу dnsmasq — на том же
                         * единственном ядре. */
                        time_t now = time(NULL);
                        if (now - g_fakeip.entries[at].refreshed < FAKEIP_ANSWER_TTL)
                            return 1;
                        g_fakeip.entries[at].refreshed = now;
                        quiet = 1;
                    }
                }
            }
        }
    }

    /* ИМЯ ПОД ПРАВИЛОМ: КЭШ И СВОЙ АПСТРИМ КАНАЛА (dup.h, dcache.c). Обе ветки заканчиваются в
     * upstream_answer — том же месте, куда приходит ответ по сети, — поэтому fake-IP остаётся
     * строгим: подмена в ядре ставится там и раньше ответа клиенту, откуда бы ответ ни взялся. */
    unsigned cup = hit >= 0 ? (unsigned)g_dch[hit].up : 0;
    /* ИМЯ ВНЕ ПРАВИЛ И СЕРВЕР ДЛЯ НИХ (`dns.other`): вопрос уходит туда, а не прежним путём. Имена
     * своей сети (name_local) остаются у DNS роутера: их знает только он. Сервер на паузе после
     * отказа — прежний путь сразу; ответ из кэша годится и тогда. */
    int oth = hit == -1 && g_dup_other && !name_local(qname);
    if (oth) cup = g_dup_other;
    /* Номер 0 в origdst обозначает сразу несколько серверов разных сетей. */
    int cacheable = (hit >= 0 || oth) && dcache_on() && (cup || !g_origdst) &&
                    dcache_query(buf, (size_t)n, qend);
    if (cacheable) {
        uint8_t cbuf[MAX_PKT];
        size_t cn = dcache_get(cup, buf, (size_t)n, cbuf, sizeof(cbuf), (long)mono_sec());
        if (cn) {
            /* Готовый ответ не занимает место и не вытесняет чужой вопрос. */
            struct pending cached = {0};
            pending_init(&cached, &from, fromlen, &local, have_local, hit, sets, quiet, buf, n, qend);
            cached.cached = 1;
            upstream_answer(&cached, cbuf, (ssize_t)cn);
            return 1;
        }
    }
    struct pending *p = pending_alloc(&from);
    if (!p) {
        static time_t said_full;
        if (warn_due(&said_full, time(NULL)))
            log_error("query table is full (%d), queries are not sent, clients get SERVFAIL", MAX_PENDING);
        if (!quiet && qend) {
            struct pending refused = {0};
            pending_init(&refused, &from, fromlen, &local, have_local, hit, sets, 0, buf, n, qend);
            pending_servfail(&refused);
        }
        return 1;
    }
    pending_init(p, &from, fromlen, &local, have_local, hit, sets, quiet, buf, n, qend);
    p->gen = pending_next_gen(p);
    if (oth && dpause_on(&g_other_pause, dup_now_ms())) {
        cup = 0;
        cacheable = 0;
        g_other_fallback++;
    }
    p->cput = (uint8_t)cacheable;
    p->cup = cup;
    /* Своему апстриму канала запасного пути нет. Только для dns.other при отказе
     * sec_done отправит вопрос обычному резолверу роутера. */
    if (cup) {
        pending_take(p);
        p->expire = mono_sec() + PENDING_TTL_SEC;
        p->oth = (uint8_t)oth;
        if (oth) p->other_sent_ms = dup_now_ms();
        g_sec_seq = (g_sec_seq + 1) & 0x3FFFFF;
        if (!g_sec_seq) g_sec_seq = 1;
        p->sec = g_sec_seq;
        sec_bind(p);
        g_live = 1;
        void *sctx = (void *)(((uintptr_t)p->sec << PENDING_IDX_BITS) | (uintptr_t)(p - g_pending));
        if (dup_ask(cup - 1, buf, (size_t)n, sec_done, sctx) != 0)
            sec_done(sctx, NULL, 0, buf, (size_t)n);
        return 1;
    }
    forward_old(p, buf, (size_t)n);
    return 1;
}

/* ПРЕЖНИЙ ПУТЬ НАВЕРХ: вопрос — резолверу на петле (dnsmasq) или, в режиме origdst, тому, к кому
 * он шёл; по TCP, если пришёл по TCP. Слот p уже выдан (номер клиента и поколение в нём), здесь он
 * заполняется и объявляется занятым после удачной отправки. Зовёт его dns_query и запасной путь
 * имени вне правил, когда сервер dns.other не ответил (other_fallback). buf переписывается (номер
 * транзакции наверх). */
static void forward_old(struct pending *p, uint8_t *buf, size_t n) {
    uint16_t tag = pending_tag(p);
    int ufd = g_up_fd;
    union dnsd_sa up;
    uint32_t ctmark = 0;
    int have_mark = 0;
    upstream_for(&p->client, &p->local, p->have_local, &up, &ctmark, &have_mark);
    socklen_t uplen = up.sa.sa_family == AF_INET6 ? sizeof(up.v6) : sizeof(up.v4);
    if (g_origdst) {
        tag = rand16();
        /* Совпадение случайных номеров не должно отцепить ещё живой запрос.
         * В таблице не более MAX_PENDING номеров, свободный всегда есть. */
        while (g_txmap[tag] >= 0) tag++;
        p->txid = tag;
        /* Пул — по семейству сервера: IPv6-назначение upstream_for отдаёт, только если пул
         * AF_INET6 открыт (g_up_pool6_n > 0). */
        if (up.sa.sa_family == AF_INET6) {
            int i = rand16() % g_up_pool6_n;
            ufd = g_up_pool6[i];
            up_mark_set(ufd, &g_up_mark6[i], up_mark_for(ctmark, have_mark));
        } else {
            int i = rand16() % UP_POOL;
            ufd = g_up_pool[i];
            if (ufd < 0) ufd = g_up_fd;
            else up_mark_set(ufd, &g_up_mark[i], up_mark_for(ctmark, have_mark));
        }
    }
    (void)ctmark; (void)have_mark;
    p->up_fd = ufd;
    buf[0] = (uint8_t)(tag >> 8);
    buf[1] = (uint8_t)(tag & 0xFF);

    /* Запрос, пришедший по TCP, уходит наверх тоже по TCP (почему — у struct tcpu), к тому же
     * серверу и с той же меткой сети; тихий (клиенту уже ответили из быстрого пути, ответ нужен
     * только ради карты) — по UDP, как любой: ответ ему не нужен целиком, а круг по UDP дешевле
     * рукопожатия. */
    int tcpu = -1;
    if (g_tcp_cur && !p->quiet) {
        tcpu = tcpu_open(p, buf, (size_t)n, &up, tag, ctmark, have_mark);
        if (tcpu < 0) return;                  /* ответ SERVFAIL уже ушёл клиенту */
    } else if ((g_origdst ? sendto(ufd, buf, (size_t)n, 0, &up.sa, uplen)
                   : send(g_up_fd, buf, (size_t)n, 0)) < 0) {
        /* Чаще всего это ECONNREFUSED от петли: резолвер наверху не запущен или
         * перезапускается. Ядро отдаёт такую ошибку отложенно, следующим системным
         * вызовом, поэтому одна строка на десять секунд — ровно то, что нужно: увидеть
         * факт, не залив журнал. */
        static time_t said_send;
        time_t now = time(NULL);
        if (warn_due(&said_send, now))
            log_warn("query not sent upstream (127.0.0.1:%d): %s", g_up_port, strerror(errno));
        if (p->qlen) pending_servfail(p);
        return;
    }
    if (g_origdst && tcpu < 0) g_txmap[tag] = (int16_t)(p - g_pending);
    pending_take(p);
    g_live = 1;
    p->tcp_up = tcpu;
    p->up = up;
    p->expire = mono_sec() + PENDING_TTL_SEC;
}

/* Зону sin6_scope_id не сравниваем: запрос link-local уходит без неё, ответ
 * приходит с номером интерфейса. */
static int up_same(const union dnsd_sa *a, const union dnsd_sa *b) {
    if (a->sa.sa_family != b->sa.sa_family) return 0;
    if (a->sa.sa_family == AF_INET6)
        return !memcmp(&a->v6.sin6_addr, &b->v6.sin6_addr, 16) &&
               a->v6.sin6_port == b->v6.sin6_port;
    return a->v4.sin_addr.s_addr == b->v4.sin_addr.s_addr && a->v4.sin_port == b->v4.sin_port;
}

/* Возвращает 1, если датаграмма была прочитана (есть смысл читать дальше), 0 — если
 * очередь пуста. Ответы всех ожиданий приходят на один сокет, поэтому своё ожидание
 * находится по номеру транзакции, который мы же и проставили при отправке. */
static int upstream_answer(struct pending *p, uint8_t *buf, ssize_t n);
static int handle_upstream_response(int ufd) {
    uint8_t buf[MAX_PKT];
    union dnsd_sa src;
    socklen_t srclen = sizeof(src);
    memset(&src, 0, sizeof(src));
    ssize_t n = recvfrom(ufd, buf, sizeof(buf), MSG_TRUNC, &src.sa, &srclen);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;   /* очередь пуста */
        /* Прочая ошибка — это ОДНА отложенная ошибка сокета (обычно ECONNREFUSED с
         * петли), а не конец очереди: за ней в очереди могут лежать настоящие ответы, и
         * прежний `return 0` бросал их ждать следующего витка цикла. Читаем дальше. */
        static time_t said_recv;
        time_t now = time(NULL);
        if (warn_due(&said_recv, now))
            log_warn("cannot read the upstream answer (127.0.0.1:%d): %s", g_up_port, strerror(errno));
        return 1;
    }
    if (n < 12) return 1;                      /* короче заголовка DNS — не ответ */

    uint16_t tag = (uint16_t)((buf[0] << 8) | buf[1]);
    struct pending *p = &g_pending[tag & PENDING_IDX_MASK];
    if (g_origdst) {
        /* Случайный номер: слот — по таблице, и сверяется всё — номер, сокет, источник. */
        int slot = g_txmap[tag];
        if (slot < 0) return 1;
        p = &g_pending[slot];
        if (!p->in_use || p->txid != tag || p->up_fd != ufd) return 1;
    }
    /* Слот занят и поколение совпадает. Иначе датаграмма — запоздавший ответ на давно
     * закрытое ожидание или чужая подделка, и применять её к живому слоту нельзя. */
    if (!p->in_use ||
        (!g_origdst && p->gen != (uint8_t)((tag >> PENDING_IDX_BITS) & PENDING_GEN_MASK)))
        return 1;
    /* Режим origdst: сокет не connect'нут, и ответ обязан прийти оттуда, куда ушёл вопрос. */
    if (g_origdst && !up_same(&src, &p->up)) return 1;
    /* И ГЛАВНОЕ: ответ обязан отвечать на НАШ вопрос. Поколение когда-нибудь повторится
     * (шесть бит), и без этой проверки запоздавший ответ уехал бы клиенту как ответ на
     * другой вопрос — чужой адрес вместо нужного, молча и без единой строки в журнале. */
    if (p->tcp_up >= 0 || p->sec ||
        !dns_answer_matches(p->q, p->qlen, p->qrd, buf, (size_t)n)) return 1;
    if ((size_t)n > sizeof(buf)) {
        /* Обрыв на границе буфера — повод переспросить по TCP. */
        buf[2] |= 0x02;
        buf[5] = p->qlen != 0;
        buf[4] = 0;
        memset(buf + 6, 0, 6);
        n = 12 + p->qlen;
    }
    return upstream_answer(p, buf, n);
}

/* Поддельный адрес имени под правилом не выдан (пул исчерпан или клиент дошёл до своего предела,
 * fakeip_lookup_or_alloc_for): клиенту SERVFAIL, а не настоящий адрес — настоящий увёл бы имя мимо
 * выхода, который выбрал человек (аудит 2.1.0, D5: прежде так и было). SERVFAIL резолверы клиентов
 * держат секунды, и имя спросят снова, когда адрес найдётся. rc -2 — предел клиента: строка журнала
 * называет его адрес и число, не чаще раза в WARN_EVERY_SEC. */
static void fakeip_refuse(struct pending *p, int rc) {
    QLOG(p, "SERVFAIL, %s", rc == -2 ? "the client used its fake-IP limit" : "no free fake IP");
    if (rc == -2) {
        static time_t said;
        if (warn_due(&said, time(NULL))) {
            char who[INET6_ADDRSTRLEN] = "?";
            if (p->client.ss_family == AF_INET6)
                inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&p->client)->sin6_addr, who, sizeof(who));
            else if (p->client.ss_family == AF_INET)
                inet_ntop(AF_INET, &((const struct sockaddr_in *)&p->client)->sin_addr, who, sizeof(who));
            log_warn("client %s used its fake-IP limit (%u addresses, all asked for in the last %d s or held by "
                     "connections), its new names of channels get SERVFAIL", who, fakeip_per_client(),
                     g_fakeip_idle);
        }
    }
    pending_servfail(p);
}

/* Ответ сверху, уже сверенный со своим ожиданием, — один путь для UDP и TCP: доменные каналы,
 * fakeip, наборы, ответ клиенту. Кому отвечать, решает g_tcp_cur (см. reply_client). */
static int upstream_answer(struct pending *p, uint8_t *buf, ssize_t n) {
    /* Настоящий ответ — в кэш до переписывания. Номер upstream принадлежит таблице,
     * в которой начат запрос: сохранённый транспорт может ответить после её замены.
     * Из кэша выданный ответ приходит с cput == 0 и заново не кладётся. */
    if (p->cput && p->cache_gen == g_cache_gen && n > 0)
        dcache_put(p->cup, buf, (size_t)n, (long)mono_sec());
    /* Номер клиента возвращается на место ДО любой отправки вниз: клиент сопоставляет
     * ответ с запросом именно по нему, а дальше буфер уходит клиенту и как есть, и
     * переписанным. */
    buf[0] = (uint8_t)(p->cli_id >> 8);
    buf[1] = (uint8_t)(p->cli_id & 0xFF);

    if (p->qlen) memcpy(buf + 12, p->q, p->qlen);
    pending_drop(p);
    int quiet = p->quiet;
    /* Кэш и потоковый апстрим могут дать ответ больше предела клиента UDP.
     * Попросить переспросить по TCP, не отправляя обломок секции записей. */
    if (!quiet && !g_tcp_cur && p->qlen && n > p->udp_max) {
        buf[2] |= 0x02;
        memset(buf + 6, 0, 6);
        reply_client(buf, 12 + p->qlen, &p->client, p->client_len, &p->local, p->have_local);
        return 1;
    }

    /* Несовпавший домен (подавляющее большинство трафика): решение уже принято
     * на приёме запроса, имя вопроса в ответе — те же байты, а правила с тех
     * пор не менялись. Разбирать пакет и матчить его второй раз — значит
     * оплачивать разбор каждой RR и проход по индексам всех каналов ради
     * вывода, который уже известен: реле как есть. */
    /* Усечённый ответ и ошибка не дают адресов для маршрутизации. Иначе,
     * например, NXDOMAIN на HTTPS превращался в успешный пустой ответ. */
    if (p->hit == -2 || (buf[2] & 2) || (buf[3] & 15) ||
        (p->hit == -1 && p->rules_gen == g_rules_gen)) {
        QLOG(p, "passed as is, rcode %d%s", buf[3] & 15, buf[2] & 2 ? ", truncated" : "");
        if (!quiet)
            reply_client(buf, (size_t)n, &p->client, p->client_len, &p->local, p->have_local);
        return 1;
    }

    char qname[MAX_HOSTNAME];
    uint16_t qtype = 0;
    size_t qend = 0;
    /* Записей в ответе — сколько уместилось в пакет, а не «32 A и 16 AAAA»: меньше записи (имя —
     * один байт указателя, тип, класс, срок, длина, адрес) не бывает, значит запись A — не
     * меньше 15 байт, и верхняя граница известна заранее. Черновик общий и растёт до наибольшего
     * увиденного ответа; цикл однопоточный, а ответ разбирается до следующего. */
    static struct answer_ip *g_ans4;
    static struct answer_ip6 *g_ans6;
    static size_t g_ans_cap;
    size_t need = (size_t)n > 12 ? ((size_t)n - 12) / 15 + 1 : 1;
    if (need > g_ans_cap) {
        size_t nc = need < 64 ? 64 : need;
        struct answer_ip *a4 = realloc(g_ans4, nc * sizeof(*a4));
        if (a4) g_ans4 = a4;
        struct answer_ip6 *a6 = realloc(g_ans6, nc * sizeof(*a6));
        if (a6) g_ans6 = a6;
        if (a4 && a6) g_ans_cap = nc;
    }
    if (need > g_ans_cap) {
        /* Нет памяти на разбор — ответ уходит клиенту как есть (как неразобранный). */
        if (!quiet)
            reply_client(buf, (size_t)n, &p->client, p->client_len, &p->local, p->have_local);
        return 1;
    }
    struct answer_ip *ips = g_ans4;
    struct answer_ip6 *ips6 = g_ans6;
    int n6 = 0;
    int nips = parse_response(buf, (size_t)n, qname, sizeof(qname), &qtype, &qend, ips,
                              (int)g_ans_cap, ips6, (int)g_ans_cap, &n6);
    /* В нижний регистр СРАЗУ: дальше это имя — ключ таблицы fake-IP и вход
     * матчинга. Прежде вставка шла в регистре ответа (эхо запроса клиента), и
     * клиент с DNS-0x20 плодил второй fake-IP на тот же домен, а быстрый путь,
     * ищущий строчными, не находил такую запись никогда. */
    if (nips >= 0) str_lower(qname);

    /* Unparseable (malformed, or the rare qdcount != 1) or no rule match:
     * relay the real answer unchanged, exactly as before this feature. */
    /* Имя, названное в нескольких правилах, принадлежит ВСЕМ ним, а ответ клиенту
     * строит первое — старшее по порядку правил. Кто из правил заберёт пакет, решает
     * порядок цепочки, то есть тот же порядок, который человек видит в списке правил
     * и меняет стрелками (решение владельца: «победитель выше», а не «нижнее правило
     * отбрасываем»). Прежде поддельный адрес ложился в набор ОДНОГО канала, и для
     * клиентов остальных имя переставало открываться вовсе. */
    int hit = -1;
    chm_t sets = 0;
    if (nips >= 0) {
        if (p->hit >= 0 && p->rules_gen == g_rules_gen) {
            hit = p->hit; /* матчинг уже сделан на приёме запроса */
            sets = p->sets;
        } else {
            sets = match_for(qname, qtype);
            hit = dch_first(sets);
        }
    }
    if (nips < 0 || hit < 0) {
        QLOG(p, "passed as is%s", nips < 0 ? ", the answer cannot be parsed" : "");
        if (!quiet)
            reply_client(buf, (size_t)n, &p->client, p->client_len, &p->local, p->have_local);
        return 1;
    }

    /* Matched a rule. HTTPS (65) and SVCB (64) are suppressed outright (NODATA) rather than
     * relayed, and so is AAAA when the rule has no IPv6 half:
     * - AAAA: since 1.9 the resolver answers it for a rule whose group carries IPv6 (dom6_ok:
     *   the output routes IPv6 and the clients are expressible for IPv6) — with a fake IPv6
     *   (fake-IP) or with the real addresses put into the `<set>6` set (real-ip), see below.
     *   If ANY matched channel lacks the IPv6 half, a real AAAA would hand a dual-stack client
     *   an address no rule of that channel catches, bypassing its output; a fake IPv6 would
     *   be DNATed and go the same way. Empty answer: the client goes over IPv4 at once.
     * - HTTPS/SVCB: upstream HTTPS responses contain ipv4hint/ipv6hint (real IPs) and
     *   h3 (QUIC ALPN). Letting real IPv4/IPv6 hints through causes modern browsers to
     *   attempt direct connections to real IPs outside fake-IP DNAT/set, causing 1-3s delays.
     *   Rewriting the hints to fake addresses was considered and rejected: the record also
     *   carries ECH keys and ALPN tied to the real endpoint, and a browser that finds no
     *   HTTPS record simply falls back to A/AAAA — which we already answer correctly. */
    if (qtype == DNS_TYPE_HTTPS || qtype == DNS_TYPE_SVCB ||
        (qtype == DNS_TYPE_AAAA && !dch_all_v6(sets)) ||
        (qtype == DNS_TYPE_A && dch_none_v4(sets))) {
        QLOG(p, "empty answer, this record type is not used by the channel");
        if (!quiet) {
            uint8_t out[512];
            size_t len = build_rewritten_response(buf, qend, out, sizeof(out), 0, 0);
            reply_client(len ? out : buf, len ? len : (size_t)n, &p->client, p->client_len, &p->local, p->have_local);
        }
        return 1;
    }

    /* real-IP mode: the answer goes to the client untouched and every address in it
     * joins the channel's set with its own TTL. No DNAT is involved, so ICMP errors
     * are not rewritten and a traceroute shows the actual hops — which is the whole
     * reason this mode exists. The cost is precision: two domains behind one address
     * become one entry, and if they belong to different channels the first one to be
     * resolved decides for both. */
    if (g_dch[hit].realip) {
        QLOG(p, "real-ip, %d addresses to the channel sets", qtype == DNS_TYPE_AAAA ? n6 : qtype == DNS_TYPE_A ? nips : 0);
        /* Адреса кладутся в наборы ВСЕХ совпавших каналов реального адреса, а не
         * только первого: правило на устройство и правило на всю сеть спорят за одно
         * имя законно, и решать спор должен порядок цепочки. Каналы поддельного
         * адреса среди совпавших пропускаются — им поддельного адреса никто не
         * выдавал, класть в их набор нечего. */
        /* Каждый адрес ещё и запоминается со сроком (realip.c): замена набора правил
         * опустошает наборы, и после новой таблицы элементы возвращаются с оставшимся сроком,
         * а не ждут следующего ответа на это имя. */
        /* Срок: зажатый кэшем (realip_set_ttl) и не короче, чем уже был у элемента (realip_note) —
         * поэтому сначала запись в память, потом в наборы. */
        if (qtype == DNS_TYPE_A) {
            for (int k = 0; k < nips; k++) {
                uint32_t t = realip_note(qname, ntohl(ips[k].addr), realip_set_ttl(ips[k].ttl), hit);
                for (size_t c = 0; c < g_dch_n; c++)
                    if (chm_has(sets, c) && g_dch[c].realip) dch_add(c, qname, ntohl(ips[k].addr), t);
            }
        }
        /* real-ip v6: настоящие AAAA — в парные наборы «<канал>6» с тем же сроком ответа.
         * Сюда доходит только имя, у всех каналов которого половина IPv6 есть (выше). */
        if (qtype == DNS_TYPE_AAAA) {
            for (int k = 0; k < n6; k++) {
                uint32_t t = realip_note6(qname, ips6[k].addr, realip_set_ttl(ips6[k].ttl), hit);
                for (size_t c = 0; c < g_dch_n; c++)
                    if (chm_has(sets, c) && g_dch[c].realip) dch_add6(c, qname, ips6[k].addr, t);
            }
        }
        if (!quiet)
            reply_client(buf, (size_t)n, &p->client, p->client_len, &p->local, p->have_local);
        return 1;
    }

    /* fake-IP v6: поддельный IPv6 — пара поддельного IPv4 той же записи (fakeip.c). Порядок тот
     * же, что у A: сначала элемент карты fakeip6 с ack ядра, и только потом ответ клиенту.
     * Отличие — в отказе: у A отказ карты даёт настоящий ответ (fail-open) или SERVFAIL в окне
     * пересборки, а здесь — пустой ответ. Настоящий AAAA увёл бы клиента по IPv6 мимо выхода, а
     * пустой лишь отправляет его на IPv4, где у имени свой путь; SERVFAIL заставил бы клиента
     * переспросить и A тоже. Ответ без AAAA (NODATA, одни CNAME) уходит как есть — подменять в
     * нём нечего. */
    if (qtype == DNS_TYPE_AAAA) {
        uint32_t fake_addr;
        if (n6 == 0) {
            if (!quiet)
                reply_client(buf, (size_t)n, &p->client, p->client_len, &p->local, p->have_local);
            return 1;
        }
        /* Пустой адрес (::) вместо настоящего — имя заблокировано апстримом; см. то же у A ниже. */
        n6 = answer_drop_empty6(ips6, n6);
        if (n6 == 0) {
            static const uint8_t zero6[16];
            fakeip_entry_blocked(qname, 1);
            QLOG(p, "blocked by the upstream (empty address)");
            if (!quiet) {
                uint8_t out[512];
                size_t len = build_rewritten_response6(buf, qend, out, sizeof(out), zero6);
                reply_client(len ? out : buf, len ? len : (size_t)n, &p->client, p->client_len,
                             &p->local, p->have_local);
            }
            return 1;
        }
        int arc = fakeip_lookup_or_alloc_for(qname, fakeip_client_key(&p->client), &fake_addr);
        if (arc == -2) {
            /* Предел клиента: SERVFAIL, как у A, — пустой AAAA увёл бы его на A, которое
             * откажут тем же. Исчерпанный пул (-1) — пустой ответ ниже, как прежде. */
            fakeip_refuse(p, arc);
            return 1;
        }
        if (arc == 0) {
            /* «Установленное» — то, что знаем, а не только то, что подтвердило ядро: после
             * резолвера, поднятого до набора правил, в карте лежит засев из файла (real_saved,
             * struct fakeip_entry), и смена адреса обязана идти одной транзакцией «снять —
             * положить», а не простым add, на который ядро ответит EEXIST и оставит прежний. */
            const uint8_t *known = fakeip_entry_known_real6(qname);
            /* Какой адрес класть в подмену — см. то же у A ниже (fakeip_real_pick). */
            uint8_t f6[16], r6[16];
            fakeip_real_pick6(qname, ips6, n6, time(NULL), r6);
            fakeip6_of(fake_addr, f6);
            int maprc = nft_map_set_element6(g_fakeip6_map, f6, r6, known);
            if (log_debug_on()) {
                char f[INET6_ADDRSTRLEN] = "", rr[INET6_ADDRSTRLEN] = "";
                inet_ntop(AF_INET6, f6, f, sizeof(f));
                inet_ntop(AF_INET6, r6, rr, sizeof(rr));
                q_log(p, "fake-ip %s -> %s, kernel map %s", f, rr, maprc ? "refused" : "ok");
            }
            if (maprc == 0) {
                g_map_fail_since = 0;
                fakeip_entry_set_real6(qname, r6, time(NULL));
                fakeip_route_set6(qname, dch_fakeip_only(sets));
                if (quiet) return 1;
                uint8_t out[512];
                size_t len = build_rewritten_response6(buf, qend, out, sizeof(out), f6);
                if (len > 0) {
                    reply_client(out, len, &p->client, p->client_len, &p->local, p->have_local);
                    return 1;
                }
            } else if (g_nlk_fd >= 0) {
                static time_t warned6;
                time_t now = time(NULL);
                if (now - warned6 > 60) {
                    warned6 = now;
                    log_warn("IPv6 mapping not accepted by the kernel (rc %d), clients are answered without "
                             "AAAA", maprc);
                }
            }
        }
        if (!quiet) {
            uint8_t out[512];
            size_t len = build_rewritten_response(buf, qend, out, sizeof(out), 0, 0);
            reply_client(len ? out : buf, len ? len : (size_t)n, &p->client, p->client_len,
                         &p->local, p->have_local);
        }
        return 1;
    }

    /* ПУСТОЙ АДРЕС ВМЕСТО НАСТОЯЩЕГО: апстрим, который блокирует имя (AdGuard DNS), отвечает на него
     * 0.0.0.0. Это не адрес для подмены: клиент с поддельным адресом соединялся бы «в никуда» и
     * ждал своего срока, а 0.0.0.0 отказывает ему сразу. Клиенту уходит то же, что у выхода «Блок»
     * (dns_query), поддельный адрес не выдаётся, а уже стоящее под именем снимается
     * (fakeip_entry_blocked). Пустые адреса вперемешку с настоящими просто отбрасываются. */
    if (qtype == DNS_TYPE_A && nips > 0) {
        nips = answer_drop_empty4(ips, nips);
        if (nips == 0) {
            fakeip_entry_blocked(qname, 0);
            QLOG(p, "blocked by the upstream (empty address)");
            if (!quiet) {
                uint8_t out[512];
                size_t len = build_rewritten_response(buf, qend, out, sizeof(out), 1, 0);
                reply_client(len ? out : buf, len ? len : (size_t)n, &p->client, p->client_len,
                             &p->local, p->have_local);
            }
            return 1;
        }
    }

    if (qtype == DNS_TYPE_A && nips > 0) {
        uint32_t fake_addr;
        int arc = fakeip_lookup_or_alloc_for(qname, fakeip_client_key(&p->client), &fake_addr);
        if (arc != 0) {
            fakeip_refuse(p, arc);
            return 1;
        }
        {
            /* Какой адрес класть в DNAT. Порядок RR в ответе — не сигнал: CDN
             * тасуют записи в каждом ответе, и «первый A сменился» означало
             * delete+add транзакцию в ядре и перезапись state-файла на каждый
             * ре-резолв — вечно, пока домен спрашивают. Если установленный
             * backend всё ещё среди ответов, он всё ещё обслуживает домен —
             * оставляем его. Нет его в ответе — тоже оставляем, пока именем
             * пользуются: замена увела бы живые сеансы QUIC на другой сервер
             * (правило и сроки — fakeip_real_pick, fakeip.c). */
            /* Знаем, а не только стоит в ядре — см. то же у AAAA выше. */
            uint32_t known = fakeip_entry_known_real(qname);
            uint32_t real_host = fakeip_real_pick(qname, ips, nips, time(NULL));
            if (dbg())
                log_trace("matched qname=%s qtype=%u nips=%d fake=0x%08x real=0x%08x nlk_fd=%d", qname, qtype,
                          nips, fake_addr, real_host, g_nlk_fd);
            /* DNAT map FIRST, synchronously, and ONLY hand the client the fake
             * IP once the kernel has acked the fake->real mapping. This is the
             * fix for the "locks up the router" symptom: previously the fake IP
             * was returned immediately while the (fork/exec'd, OOM-prone) map
             * add raced asynchronously and usually lost, leaving clients with a
             * fake IP whose DNAT entry never landed — a SYN into the tunnel to
             * nowhere, hanging on TCP retries for minutes. Now a failed/missing
             * ack makes us relay the REAL answer instead (fail-open). */
            int maprc = nft_map_set_element(g_fakeip_map, fake_addr, real_host,
                                            known);
            if (dbg())
                log_trace("nft_map_set_element -> %d", maprc);
            if (log_debug_on()) {
                char f[INET_ADDRSTRLEN] = "", rr[INET_ADDRSTRLEN] = "";
                uint32_t fn = htonl(fake_addr), rn = htonl(real_host);
                inet_ntop(AF_INET, &fn, f, sizeof(f));
                inet_ntop(AF_INET, &rn, rr, sizeof(rr));
                q_log(p, "fake-ip %s -> %s, kernel map %s", f, rr, maprc ? "refused" : "ok");
            }
            if (maprc == 0) {
                g_map_fail_since = 0;               /* серия отказов ядра окончена */
                /* Record the real backend so a post-restart rehydrate can rebuild
                 * the DNAT map from state without re-resolving every domain. */
                fakeip_entry_set_real(qname, real_host, time(NULL));

                /* Route the fake IP into its channel's set as a PERMANENT element.
                 * This replaces the old `nft_add_element(..., ips[0].ttl)`: a TTL
                 * equal to the real answer's expired mid-session and the packet
                 * then bypassed the tunnel (see fakeip_route_set). Best-effort:
                 * a missing entry means default policy, which is fine. Наборов
                 * может быть несколько — по одному на каждое правило, назвавшее это
                 * имя; какая метка победит, решает порядок цепочки, и это ровно тот
                 * порядок, в котором правила стоят у человека. */
                fakeip_route_set(qname, dch_fakeip_only(sets));

                /* Клиенту из быстрого пути уже ушёл fake-IP; этот ответ был нужен
                 * только ради строк выше — обновить карту и реальный адрес. */
                if (quiet) return 1;

                uint8_t out[512];
                size_t len = build_rewritten_response(buf, qend, out, sizeof(out), 1, fake_addr);
                if (len > 0) {
                    reply_client(out, len, &p->client, p->client_len, &p->local, p->have_local);
                    return 1;
                }
            } else if (g_nlk_fd >= 0 && map_refusal_is_window(maprc, time(NULL))) {
                /* Ядро НЕ ПРИНЯЛО подмену при живом netlink в окне пересборки таблицы — apply
                 * пересобирает таблицу, и карты ещё нет (что считается окном, решает
                 * map_refusal_is_window; стойкий отказ идёт ниже, в fail-open). Прежний ответ здесь был
                 * fail-open: клиенту уходил настоящий адрес. Для домена, который человек велел
                 * вести в туннель, это не «открыто», а «мимо»: сайт идёт напрямую (у
                 * заблокированного — не идёт вовсе), и клиент запоминает настоящий адрес на
                 * весь TTL записи — минуты, а браузер ещё держит на нём соединения. Снято с
                 * живого роутера: после «Применить» посреди YouTube ролики не открывались до
                 * перезапуска браузера уже при исправном туннеле.
                 *
                 * SERVFAIL честнее: клиент повторит запрос через секунду-две, к этому времени
                 * карта на месте, и ответом будет поддельный адрес с работающей подменой.
                 * Кэшировать SERVFAIL резолверы не имеют права дольше пары секунд. Без
                 * netlink вовсе (g_nlk_fd < 0) поведение прежнее — там подмены нет и не
                 * будет, и настоящий адрес лучше тишины. */
                pending_servfail(p);
                static time_t warned;
                time_t now = time(NULL);
                if (now - warned > 60) {
                    warned = now;
                    log_warn("mapping not accepted by the kernel (rc %d), clients get SERVFAIL instead of the "
                             "real address", maprc);
                }
                return 1;
            } else if (g_nlk_fd >= 0) {
                /* Стойкий отказ — дальше fail-open настоящим ответом, как везде в файле. */
                static time_t warned_open;
                time_t now = time(NULL);
                if (now - warned_open > 60) {
                    warned_open = now;
                    log_error("mapping not accepted by the kernel (rc %d), clients get the real address and "
                              "bypass the channel", maprc);
                }
            }
        }
    }

    /* Fallback: matched but nothing to substitute (qtype outside A/AAAA/HTTPS/SVCB
     * — MX, TXT, PTR and the like — zero real A answers yet, or a persistent kernel
     * refusal of the map). Relay the real answer unchanged — fail open, never block the
     * DNS transaction. Исчерпанный пул сюда больше не приходит: это SERVFAIL (fakeip_refuse). */
    if (!quiet)
        reply_client(buf, (size_t)n, &p->client, p->client_len, &p->local, p->have_local);
    return 1;
}

/* ---------------------------------------------------------------------- */
/* DNS по TCP (RFC 7766)                                                  */
/* ---------------------------------------------------------------------- */

/* ЗАЧЕМ РЕЗОЛВЕРУ TCP. По TCP спрашивают три рода клиентов: получившие по UDP усечённый ответ
 * (TC=1 — большой ответ, DNSSEC, длинные цепочки CNAME), те, кому ответ заведомо велик, и
 * приложения, которые ходят по TCP сразу. Пока резолвер слушал только UDP, такие вопросы шли
 * мимо него: доменный канал имени не видел, поддельный адрес не выдавался, набор канала не
 * наполнялся, и соединение уходило по настоящему адресу — мимо туннеля, молча.
 *
 * Слушает резолвер TCP всегда, на том же адресе и порту, что и UDP, а заворачивает к нему
 * TCP/53 генератор правил рядом с UDP/53 (src/compile/generate.c: цепочка prerouting_dns, на
 * телефоне и правило steer-dns-local). Лишний
 * слушающий сокет без заворота к нему ничего не ломает: к порту 5300 по TCP никто, кроме
 * заворота, не обращается.
 *
 * УСТРОЙСТВО. Цикл однопоточный, и медленный клиент TCP не должен его останавливать: все сокеты
 * неблокирующие, чтение копится в буфере соединения, недописанный ответ — в его очереди, и ни
 * одна операция не ждёт. Каждое сообщение потока (два байта длины и сам запрос) идёт тем же
 * dns_query, что и датаграмма, — с теми же доменными каналами, быстрым путём, fakeip и
 * наборами. Несколько запросов подряд в одном соединении (конвейер) обрабатываются по мере
 * прихода, и ответы уходят в порядке готовности: RFC 7766 это разрешает, клиент сопоставляет
 * ответ с вопросом по номеру транзакции.
 *
 * ЛИМИТЫ. tcp_conn_max() соединений клиентов — не меньше 32, а у процесса с большим RLIMIT_NOFILE
 * до его четверти (остальное нужно апстримам, сокетам и наборам); места заводятся по мере нужды
 * и не двигаются (на них смотрит epoll). Новое сверх предела вытесняет самое давно молчащее из
 * тех, у кого нет запросов в пути и кто молчит хотя бы секунду. Секунда — не прихоть: на всплеске
 * соединений вытеснялись бы только что принятые, ещё не успевшие прислать вопрос, и из перегрузки
 * не выигрывал бы никто. Вытеснить некого — новое соединение не принимается вовсе, а ждёт в
 * очереди ядра (listen), пока место не освободится: слушающий сокет на это время снимается с
 * epoll (иначе уровневый epoll будил бы цикл впустую), а возвращается при закрытии соединения и
 * на секундном тике. Закрыть принятое сразу было бы хуже: клиент получил бы обрыв, а не ожидание
 * в полсекунды. Простой — TCP_IDLE_SEC,
 * и отсчитывается он от последнего ЦЕЛОГО запроса или сдвига очереди записи, а не от последнего
 * байта: иначе клиент, присылающий по байту раз в несколько секунд, держал бы место вечно.
 * Проверка простоя и сроков — на секундном тике цикла, который уже есть ради pending_reap: своих
 * таймеров у TCP нет, и будить устройство ему нечем — epoll_wait ждёт по CLOCK_MONOTONIC,
 * который во сне стоит. Если тик когда-нибудь станет «только пока есть ожидания», соединения
 * TCP тоже должны его держать — иначе простой не снимется до следующего события. */
#include <netinet/tcp.h>
#include <stddef.h>
#include <sys/resource.h>

#define TCP_MIN_CONN 32
#define TCP_MIN_UP   64
#define TCPC_MAGIC 0x54435043u
#define TCPU_MAGIC 0x54435055u
/* Предел — ресурс, а не константа: четверть дескрипторов процесса, не меньше прежних 32/64.
 * Соединению клиента нужен один дескриптор, запросу наверх — один. */
static int tcp_fd_quarter(void) {
    static long q;
    if (!q) {
        struct rlimit rl;
        long v = 1024;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) v = (long)rl.rlim_cur;
        q = v / 4 > 65536 ? 65536 : v / 4;
    }
    return (int)q;
}
static int tcp_conn_max(void) { int q = tcp_fd_quarter(); return q < TCP_MIN_CONN ? TCP_MIN_CONN : q; }
static int tcp_up_max(void) { int q = tcp_fd_quarter(); return q < TCP_MIN_UP ? TCP_MIN_UP : q; }
#define TCP_IDLE_SEC 10
/* Предел недописанных ответов одного соединения. Ответ — до 64 КБ; клиент, который не читает
 * и четыре таких, больше не клиент, а место в памяти. */
#define TCP_OUT_MAX  (256 * 1024)

/* Соединение клиента. Буфер чтения — на одно сообщение наибольшей длины, которую мы принимаем
 * (MAX_PKT, как у датаграммы): полный запрос в нём помещается всегда, и после его разбора
 * место под следующий есть. Запрос длиннее — не запрос, а мусор, и соединение закрывается. */
struct tcpc {
    uint32_t magic;                 /* TCPC_MAGIC — по нему цикл узнаёт место в epoll */
    int idx;                        /* номер места в g_tcpc */
    int fd;                         /* -1 — место свободно */
    uint32_t gen;                   /* растёт на каждом открытии: так запрос наверху узнаёт,
                                     * что его соединение закрыто и место отдано другому */
    int eof;                        /* клиент закрыл свою сторону: дописать ответы и закрыть */
    int inflight;                   /* его запросов наверху (g_tcpu) */
    uint32_t ev;                    /* интерес в epoll сейчас */
    time_t last;                    /* последний целый запрос или сдвиг записи */
    struct sockaddr_storage peer;
    socklen_t peer_len;
    struct dnsd_local local;        /* куда подключился клиент — для conntrack (origdst) */
    int have_local;
    size_t in_len;
    uint8_t in[2 + MAX_PKT];
    uint8_t *out;
    size_t out_len, out_cap;
};

/* ЗАПРОС НАВЕРХ ПО TCP — для вопроса, пришедшего по TCP. Почему не по UDP с повтором по TC=1:
 * по TCP клиент спрашивает в основном потому, что уже получил по UDP усечённый ответ, и тот же
 * вопрос наверх по UDP почти наверняка вернул бы TC снова — лишний круг перед тем же TCP. Ответ
 * по TCP бывает до 64 КБ, и ему незачем проходить через буфер датаграммы. Сервер видит тот же
 * протокол, что видел бы без нас: не умеет он TCP — клиент получил бы отказ и напрямую, и наш
 * SERVFAIL передаёт ровно это. И в режиме origdst, где наверху сервер чужой сети, рукопожатие
 * TCP само закрывает подделку ответа со стороны — то, что для UDP закрывают случайные номер и
 * порт.
 *
 * Соединение наверх — одно на запрос: так спрашивает и обычный клиент (DnsResolver открывает TCP
 * на вопрос), серверы наверху в режиме origdst разные, а держать постоянные соединения ради
 * редкого TCP — сложность без выигрыша. Срок — срок ожидания (PENDING_TTL_SEC): протухшее
 * ожидание закрывает соединение, и клиенту уходит SERVFAIL, а не тишина — по TCP он ждал бы
 * своего таймаута с занятым соединением. */
struct tcpu {
    uint32_t magic;                 /* TCPU_MAGIC */
    int idx;                        /* номер места в g_tcpu */
    int fd;                         /* -1 — место свободно */
    int slot;                       /* ожидание в g_pending */
    int conn;                       /* соединение клиента и его поколение */
    uint32_t conn_gen;
    uint16_t tag;                   /* номер транзакции, с которым вопрос ушёл наверх */
    int connected;
    uint8_t *q;                     /* вопрос с двумя байтами длины */
    size_t qlen, qoff;              /* сколько отправлять и сколько ушло */
    uint8_t hdr[2];                 /* длина ответа */
    uint8_t *r;                     /* ответ */
    size_t rlen, rgot;              /* rgot считает и два байта длины */
};

static int g_tcp_lfd = -1;
static int g_tcp_paused;            /* слушающий сокет снят с epoll: мест нет (см. «ЛИМИТЫ») */
/* Места — отдельные выделения, а массив указателей растёт: адрес места не меняется, пока
 * соединение в epoll. n — сколько заведено (а не лимит), свободное место — с fd < 0. */
static struct tcpc **g_tcpc;
static struct tcpu **g_tcpu;
static int g_tcpc_n, g_tcpc_cap, g_tcpu_n, g_tcpu_cap;
#define TCPC(i) (g_tcpc[i])
#define TCPU(i) (g_tcpu[i])
/* Куда отвечать, когда соединение клиента уже закрыто: ответ сверху всё равно доводится до
 * карты и наборов (они нужны и следующему вопросу), а tcpc_reply на закрытом месте молчит. */
static struct tcpc g_tcp_dead = { .fd = -1, .idx = -1 };

static void tcpc_set_ev(struct tcpc *c) {
    uint32_t want = (c->eof ? 0u : (uint32_t)EPOLLIN) | (c->out_len ? (uint32_t)EPOLLOUT : 0u);
    if (want == c->ev) return;
    struct epoll_event ev = {0};
    ev.events = want;
    ev.data.ptr = c;
    epoll_ctl(g_epfd, EPOLL_CTL_MOD, c->fd, &ev);
    c->ev = want;
}

static void tcp_listen_pause(int pause) {
    if (g_tcp_lfd < 0 || g_tcp_paused == pause) return;
    struct epoll_event ev = {0};
    ev.events = pause ? 0u : (uint32_t)EPOLLIN;
    ev.data.ptr = &g_tcp_lfd;
    if (epoll_ctl(g_epfd, EPOLL_CTL_MOD, g_tcp_lfd, &ev) == 0) g_tcp_paused = pause;
}

static void tcpc_close(struct tcpc *c) {
    if (c->fd < 0) return;
    tcp_listen_pause(0);                /* место освободилось — принимать снова */
    epoll_ctl(g_epfd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);
    c->fd = -1;
    free(c->out);
    c->out = NULL;
    c->out_len = c->out_cap = 0;
    c->in_len = 0;
    c->inflight = 0;
    c->eof = 0;
}

static void tcpc_maybe_close(struct tcpc *c) {
    if (c->fd >= 0 && c->eof && !c->inflight && !c->out_len) tcpc_close(c);
}

/* Положить байты в очередь записи. Сверх TCP_OUT_MAX — соединение закрывается: клиент не
 * читает, и копить для него дальше значит отдать ему память процесса. */
static int tcpc_queue(struct tcpc *c, const uint8_t *b, size_t n) {
    if (c->out_len + n > TCP_OUT_MAX) { tcpc_close(c); return -1; }
    if (c->out_len + n > c->out_cap) {
        size_t cap = c->out_cap ? c->out_cap : 1024;
        while (cap < c->out_len + n) cap *= 2;
        uint8_t *nb = realloc(c->out, cap);
        if (!nb) { tcpc_close(c); return -1; }
        c->out = nb;
        c->out_cap = cap;
    }
    memcpy(c->out + c->out_len, b, n);
    c->out_len += n;
    return 0;
}

/* Ответ клиенту TCP: два байта длины и сообщение. Сначала — сразу в сокет; что не влезло
 * (клиент читает медленно) — в очередь, и дописывается по EPOLLOUT. Вне очереди писать нельзя:
 * ответы в потоке обязаны идти целиком, один за другим. */
static void tcpc_reply(struct tcpc *c, const void *b, size_t n) {
    if (c->fd < 0 || n > 65535) return;
    uint8_t hdr[2] = { (uint8_t)(n >> 8), (uint8_t)n };
    size_t done = 0;
    if (!c->out_len) {
        struct iovec iov[2] = { { hdr, 2 }, { (void *)b, n } };
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = iov;
        mh.msg_iovlen = 2;
        ssize_t w = sendmsg(c->fd, &mh, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { tcpc_close(c); return; }
            w = 0;
        }
        done = (size_t)w;
        if (done) c->last = mono_sec();
        if (done == n + 2) return;
    }
    if (done < 2 && tcpc_queue(c, hdr + done, 2 - done) != 0) return;
    size_t boff = done > 2 ? done - 2 : 0;
    if (tcpc_queue(c, (const uint8_t *)b + boff, n - boff) != 0) return;
    tcpc_set_ev(c);
}

static void tcpc_flush(struct tcpc *c) {
    while (c->out_len) {
        ssize_t w = send(c->fd, c->out, c->out_len, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
            tcpc_close(c);
            return;
        }
        memmove(c->out, c->out + w, c->out_len - (size_t)w);
        c->out_len -= (size_t)w;
        c->last = mono_sec();
    }
    tcpc_set_ev(c);
}

/* Дочитать, что пришло, и отдать каждый целый запрос в dns_query. Не больше нескольких чтений
 * за событие: epoll уровневый и вернётся сам, а один болтливый клиент не должен заслонять
 * остальные события витка. */
static void tcpc_read(struct tcpc *c) {
    for (int k = 0; k < 8 && c->fd >= 0 && !c->eof; k++) {
        ssize_t r = recv(c->fd, c->in + c->in_len, sizeof(c->in) - c->in_len, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return;
            tcpc_close(c);
            return;
        }
        if (r == 0) {                   /* клиент дописал своё: ответить на начатое и закрыть */
            c->eof = 1;
            tcpc_set_ev(c);
            return;
        }
        c->in_len += (size_t)r;
        size_t off = 0;
        while (c->fd >= 0 && c->in_len - off >= 2) {
            size_t mlen = ((size_t)c->in[off] << 8) | c->in[off + 1];
            if (mlen < 12 || mlen > MAX_PKT) { tcpc_close(c); return; }
            if (c->in_len - off < 2 + mlen) break;
            uint8_t *msg = c->in + off + 2;
            off += 2 + mlen;
            c->last = mono_sec();
            /* Сообщение обрабатывается прямо в буфере: dns_query переписывает в нём только
             * номер транзакции, а байты эти уже прочитаны. Буфер статический, и закрытие
             * соединения посреди обработки (очередь записи переполнилась) его не освобождает. */
            g_tcp_cur = c;
            dns_query(msg, (ssize_t)mlen, c->peer, c->peer_len, c->local, c->have_local);
            g_tcp_cur = NULL;
        }
        if (c->fd < 0) return;
        memmove(c->in, c->in + off, c->in_len - off);
        c->in_len -= off;
    }
}

static struct tcpc *tcpu_conn(const struct tcpu *u) {
    struct tcpc *c = u->conn >= 0 && u->conn < g_tcpc_n ? TCPC(u->conn) : &g_tcp_dead;
    return (c->fd >= 0 && c->gen == u->conn_gen) ? c : &g_tcp_dead;
}

static void tcpu_close(struct tcpu *u) {
    if (u->fd < 0) return;
    epoll_ctl(g_epfd, EPOLL_CTL_DEL, u->fd, NULL);
    close(u->fd);
    u->fd = -1;
    free(u->q);
    free(u->r);
    u->q = u->r = NULL;
    struct tcpc *c = tcpu_conn(u);
    if (c->fd >= 0) {
        if (c->inflight > 0) c->inflight--;
        tcpc_maybe_close(c);
    }
}

/* Ожидание ещё наше? Протухшее (pending_reap) или отданное другому вопросу — уже нет. */
static struct pending *tcpu_pending(const struct tcpu *u) {
    struct pending *p = &g_pending[u->slot];
    return (p->in_use && p->tcp_up == u->idx) ? p : NULL;
}

/* Наверх не вышло (не соединился, оборвал, ответил не то) — SERVFAIL клиенту и конец. */
static void tcpu_fail(struct tcpu *u) {
    struct pending *p = tcpu_pending(u);
    if (p) {
        pending_drop(p);
        struct tcpc *cur = g_tcp_cur;
        g_tcp_cur = tcpu_conn(u);
        pending_servfail(p);
        g_tcp_cur = cur;
    }
    tcpu_close(u);
}

static int tcpu_open(struct pending *p, const uint8_t *q, size_t n, const union dnsd_sa *up,
                     uint16_t tag, uint32_t ctmark, int have_mark) {
    struct tcpc *c = g_tcp_cur;
    struct tcpu *u = NULL;
    int ui = -1;
    for (int i = 0; i < g_tcpu_n; i++)
        if (TCPU(i)->fd < 0) { u = TCPU(i); break; }
    if (u) ui = u->idx;
    if (!u && g_tcpu_n < tcp_up_max()) {
        if (g_tcpu_n == g_tcpu_cap) {
            int nc = g_tcpu_cap ? g_tcpu_cap * 2 : 16;
            struct tcpu **np = realloc(g_tcpu, (size_t)nc * sizeof(*np));
            if (np) { g_tcpu = np; g_tcpu_cap = nc; }
        }
        struct tcpu *nu = g_tcpu_n < g_tcpu_cap ? calloc(1, sizeof(*nu)) : NULL;
        if (nu) {
            nu->magic = TCPU_MAGIC;
            nu->idx = g_tcpu_n;
            nu->fd = -1;
            g_tcpu[g_tcpu_n++] = nu;
            u = nu;
            ui = nu->idx;
        }
    }
    int fd = -1;
    char whyb[192];
    snprintf(whyb, sizeof(whyb), "все %d соединений наверх заняты — предел (четверть дескрипторов процесса)", tcp_up_max());
    const char *why = whyb;
    if (u) {
        fd = socket(up->sa.sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        why = "сокет не открылся";
    }
    uint8_t *fq = fd >= 0 ? malloc(n + 2) : NULL;
    if (fd >= 0 && !fq) why = "нет памяти";
    if (fd >= 0 && fq) {
        /* Та же метка, что у переспроса по UDP (up_mark_for): поля netd исходного соединения —
         * чтобы запрос ушёл сетью, по которой спрашивал клиент, — и «сам движок» в поле
         * движка, без которого заворот TCP/53 на output вернул бы наш же запрос к нам. Ставится
         * до connect: SYN уже идёт по маршруту этой метки. Только там, где свой трафик
         * метится (STEER_SELF_MARK не ноль). */
        if (STEER_SELF_MARK) {
            unsigned mk = up_mark_for(ctmark, have_mark);
            setsockopt(fd, SOL_SOCKET, SO_MARK, &mk, sizeof(mk));
        }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int rc = connect(fd, &up->sa, up->sa.sa_family == AF_INET6 ? sizeof(up->v6)
                                                                     : sizeof(up->v4));
        if (rc == 0 || errno == EINPROGRESS) {
            fq[0] = (uint8_t)(n >> 8);
            fq[1] = (uint8_t)n;
            memcpy(fq + 2, q, n);
            memset(u, 0, sizeof(*u));
            u->magic = TCPU_MAGIC;
            u->idx = ui;
            u->fd = fd;
            u->slot = (int)(p - g_pending);
            u->conn = c->idx;
            u->conn_gen = c->gen;
            u->tag = tag;
            u->connected = rc == 0;
            u->q = fq;
            u->qlen = n + 2;
            struct epoll_event ev = {0};
            ev.events = EPOLLOUT;
            ev.data.ptr = u;
            if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, fd, &ev) == 0) {
                c->inflight++;
                return u->idx;
            }
            u->fd = -1;
            u->q = NULL;
        }
        why = strerror(errno);
    }
    free(fq);
    if (fd >= 0) close(fd);
    static time_t said;
    if (warn_due(&said, time(NULL)))
        log_warn("TCP query not sent upstream: %s, client gets SERVFAIL", why);
    pending_servfail(p);
    return -1;
}

/* Толкнуть запрос наверх дальше: соединиться, дописать вопрос, дочитать ответ. Решение — по
 * состоянию сокета, а не по маске события: событие могло остаться от прежнего сокета на этом
 * месте, а неготовый сокет просто отвечает EAGAIN. */
static void tcpu_poke(struct tcpu *u) {
    if (u->fd < 0) return;
    struct pending *p = tcpu_pending(u);
    if (!p) { tcpu_fail(u); return; }
    if (u->qoff < u->qlen) {
        if (!u->connected) {
            int err = 0;
            socklen_t el = sizeof(err);
            if (getsockopt(u->fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err) {
                tcpu_fail(u);
                return;
            }
        }
        ssize_t w = send(u->fd, u->q + u->qoff, u->qlen - u->qoff, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR || errno == ENOTCONN)
                return;
            tcpu_fail(u);
            return;
        }
        u->connected = 1;
        u->qoff += (size_t)w;
        if (u->qoff < u->qlen) return;
        struct epoll_event ev = {0};
        ev.events = EPOLLIN;
        ev.data.ptr = u;
        epoll_ctl(g_epfd, EPOLL_CTL_MOD, u->fd, &ev);
        return;
    }
    for (;;) {
        uint8_t *dst;
        size_t want;
        if (u->rgot < 2) { dst = u->hdr + u->rgot; want = 2 - u->rgot; }
        else { dst = u->r + (u->rgot - 2); want = u->rlen - (u->rgot - 2); }
        ssize_t r = recv(u->fd, dst, want, MSG_DONTWAIT);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        if (r <= 0) { tcpu_fail(u); return; }
        u->rgot += (size_t)r;
        if (u->rgot == 2) {
            u->rlen = ((size_t)u->hdr[0] << 8) | u->hdr[1];
            if (u->rlen < 12 || !(u->r = malloc(u->rlen))) { tcpu_fail(u); return; }
        }
        if (u->rgot >= 2 && u->rgot - 2 == u->rlen) break;
    }
    /* Ответ целиком. Сверка — та же, что у датаграммы: наш номер и НАШ вопрос. Соединение
     * наше собственное, так что чужой ответ здесь — это сбой сервера, а не подделка, и клиент
     * получает SERVFAIL, а не молчание. */
    if (((u->r[0] << 8) | u->r[1]) != u->tag ||
        !dns_answer_matches(p->q, p->qlen, p->qrd, u->r, u->rlen)) {
        tcpu_fail(u);
        return;
    }
    g_tcp_cur = tcpu_conn(u);
    upstream_answer(p, u->r, (ssize_t)u->rlen);
    g_tcp_cur = NULL;
    tcpu_close(u);
}

/* ---- вопросы к апстримам со своим транспортом (dup.h) ---------------------------------------- */

/* Запомнить, кому из клиентов TCP уйдёт ответ (если вопрос пришёл по TCP), и не давать закрыть его
 * соединение, пока ответ в пути: тот же счётчик inflight, что у запроса наверх по TCP (tcpu). */
static void sec_bind(struct pending *p) {
    p->sconn = -1;
    if (!g_tcp_cur || p->quiet) return;
    p->sconn = g_tcp_cur->idx;
    p->sgen = g_tcp_cur->gen;
    g_tcp_cur->inflight++;
}

static struct tcpc *sec_client(const struct pending *p) {
    if (p->sconn < 0) return NULL;
    struct tcpc *c = p->sconn < g_tcpc_n ? TCPC(p->sconn) : &g_tcp_dead;
    return c->fd >= 0 && c->gen == p->sgen ? c : &g_tcp_dead;
}

static void sec_release(struct tcpc *c) {
    if (c && c->fd >= 0) {
        if (c->inflight > 0) c->inflight--;
        tcpc_maybe_close(c);
    }
}

static void pending_fail(struct pending *p, int evicted) {
    if (!p->in_use) return;
    if (p->tcp_up >= 0 && p->tcp_up < g_tcpu_n && tcpu_pending(TCPU(p->tcp_up)) == p) {
        if (p->qlen) pending_fail_note(p, evicted);
        tcpu_fail(TCPU(p->tcp_up));
        return;
    }
    /* Вытеснение может идти внутри обработки другого клиента TCP. */
    struct tcpc *cur = g_tcp_cur;
    struct tcpc *tc = p->sec ? sec_client(p) : NULL;
    pending_drop(p);
    if (p->sec) {
        uintptr_t tag = ((uintptr_t)p->sec << PENDING_IDX_BITS) | (uintptr_t)(p - g_pending);
        dup_cancel(sec_done, (void *)tag);
    }
    if (!p->quiet && p->qlen && tc != &g_tcp_dead) {
        pending_fail_note(p, evicted);
        g_tcp_cur = tc;
        pending_servfail(p);
        g_tcp_cur = cur;
    }
    sec_release(tc);
}

/* Ответ апстрима (или отказ, ans == NULL). ctx — слот ожидания и порядковый номер вопроса: слот
 * мог тем временем протухнуть (pending_reap) и достаться другому вопросу. */
static void sec_done(void *ctx, const uint8_t *ans, size_t n, const uint8_t *q, size_t qn) {
    uintptr_t v = (uintptr_t)ctx;
    struct pending *p = &g_pending[v & PENDING_IDX_MASK];
    if (!p->in_use || p->sec != (uint32_t)(v >> PENDING_IDX_BITS)) return;
    struct tcpc *cur = g_tcp_cur;
    struct tcpc *tc = sec_client(p);
    g_tcp_cur = tc;
    /* Ответ обязан отвечать на НАШ вопрос (как у ответа по UDP, handle_upstream_response). */
    int ok = ans && dns_answer_matches(p->q, p->qlen, p->qrd, ans, n);
    if (p->oth) {
        /* Имя вне правил, сервер dns.other: годный ответ снимает паузу; нет ответа — пауза (следующие
         * имена сразу идут прежним путём); SERVFAIL или REFUSED — без паузы (сервер жив, не смог с
         * одним именем). В обоих случаях вопрос уходит прежним путём, а не SERVFAIL клиенту. */
        if (ok && dup_ans_good(ans, n)) {
            dpause_ok_at(&g_other_pause, p->other_sent_ms);
        } else {
            if (!ok) dpause_fail_at(&g_other_pause, p->other_sent_ms, dup_now_ms());
            else g_other_pause.fail++;
            g_other_fallback++;
            QLOG(p, "dns.other %s, asking the router DNS", ok ? "refused" : "did not answer");
            uint8_t qb[MAX_PKT];
            pending_drop(p);
            p->sec = 0;
            p->oth = 0;
            if (tc != &g_tcp_dead && qn >= 12 && qn <= sizeof(qb)) {
                memcpy(qb, q, qn);
                p->sconn = -1;
                p->cput = 0;
                p->cup = 0;
                forward_old(p, qb, qn);
            }
            ok = -1;
        }
    }
    if (ok > 0) {
        p->sec = 0;
        upstream_answer(p, (uint8_t *)(uintptr_t)ans, (ssize_t)n);
    } else if (!ok) {
        pending_drop(p);
        p->sec = 0;
        QLOG(p, "SERVFAIL, channel upstream did not answer");
        static time_t said;
        if (warn_due(&said, time(NULL)))
            log_warn("channel upstream did not answer, client gets SERVFAIL");
        pending_servfail(p);
    }
    g_tcp_cur = cur;
    sec_release(tc);
}

/* Место под новое соединение: свободное, иначе — давно молчащее без запросов в пути и без
 * начатого запроса в буфере (см. «ЛИМИТЫ» выше); NULL — вытеснить некого. Само место не
 * освобождается: вытеснять стоит, только когда соединение и правда принято. */
static struct tcpc *tcpc_pick(void) {
    struct tcpc *old = NULL;
    time_t now = mono_sec();
    for (int i = 0; i < g_tcpc_n; i++) {
        struct tcpc *c = TCPC(i);
        if (c->fd < 0) return c;
        if (!c->inflight && !c->in_len && !c->out_len && now - c->last >= 1 &&
            (!old || c->last < old->last))
            old = c;
    }
    /* Вытесняют только когда таблица упёрлась в предел: пока места растут, молчащее соединение
     * живёт до своего простоя (иначе первый же новый клиент закрывал бы любое, молчавшее секунду). */
    if (g_tcpc_n >= tcp_conn_max()) return old;
    if (g_tcpc_n == g_tcpc_cap) {
        int nc = g_tcpc_cap ? g_tcpc_cap * 2 : 16;
        struct tcpc **np = realloc(g_tcpc, (size_t)nc * sizeof(*np));
        if (!np) return NULL;
        g_tcpc = np;
        g_tcpc_cap = nc;
    }
    struct tcpc *nc = calloc(1, sizeof(*nc));
    if (!nc) return NULL;
    nc->magic = TCPC_MAGIC;
    nc->idx = g_tcpc_n;
    nc->fd = -1;
    g_tcpc[g_tcpc_n++] = nc;
    return nc;
}

static void tcp_accept(void) {
    for (int k = 0; k < tcp_conn_max(); k++) {
        struct tcpc *c = tcpc_pick();
        if (!c) {
            static time_t said;
            tcp_listen_pause(1);
            if (warn_due(&said, time(NULL)))
                log_warn("%d TCP connections, all busy, new ones wait in the queue", tcp_conn_max());
            return;
        }
        struct sockaddr_storage peer;
        socklen_t pl = sizeof(peer);
        int fd = accept(g_tcp_lfd, (struct sockaddr *)&peer, &pl);
        if (fd < 0) return;
        if (c->fd >= 0) tcpc_close(c);  /* вытеснение — теперь, когда новое точно есть */
        fcntl(fd, F_SETFL, O_NONBLOCK);
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        uint32_t gen = c->gen + 1;
        int idx = c->idx;
        memset(c, 0, offsetof(struct tcpc, in));
        c->magic = TCPC_MAGIC;
        c->idx = idx;
        c->fd = fd;
        g_live = 1;
        c->gen = gen;
        c->peer = peer;
        c->peer_len = pl;
        c->last = mono_sec();
        /* Адрес, к которому подключился клиент: после redirect это наш адрес (петля или адрес
         * интерфейса раздачи), и по нему вместе с адресом клиента conntrack находит исходное
         * назначение — как для датаграммы по IP_PKTINFO. */
        struct sockaddr_storage ls;
        socklen_t ll = sizeof(ls);
        if (getsockname(fd, (struct sockaddr *)&ls, &ll) == 0) {
            /* Как у датаграммы (handle_client_query): IPv4 двойного стека приходит v4-mapped и
             * хранится как v4 — в conntrack это IPv4-соединение. */
            const struct sockaddr_in6 *l6 = (const struct sockaddr_in6 *)&ls;
            if (ls.ss_family == AF_INET) {
                c->local.af = AF_INET;
                c->local.v4 = ((struct sockaddr_in *)&ls)->sin_addr;
                c->have_local = 1;
            } else if (ls.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&l6->sin6_addr)) {
                c->local.af = AF_INET;
                memcpy(&c->local.v4, &l6->sin6_addr.s6_addr[12], 4);
                c->have_local = 1;
            } else if (ls.ss_family == AF_INET6) {
                c->local.af = AF_INET6;
                c->local.v6 = l6->sin6_addr;
                c->have_local = 1;
            }
        }
        struct epoll_event ev = {0};
        ev.events = EPOLLIN;
        ev.data.ptr = c;
        if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, fd, &ev) != 0) { close(fd); c->fd = -1; continue; }
        c->ev = EPOLLIN;
    }
}

static void tcpc_event(struct tcpc *c, uint32_t evs) {
    if (c->fd < 0) return;
    if (evs & (EPOLLERR | EPOLLHUP)) {
        /* Ошибка или обе стороны закрыты: дописать некому. Сверка с сокетом — на случай, если
         * событие осталось от прежнего соединения на этом месте. */
        int err = 0;
        socklen_t el = sizeof(err);
        char b;
        getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el);
        if (err || ((evs & EPOLLHUP) && recv(c->fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) == 0)) {
            tcpc_close(c);
            return;
        }
    }
    if (c->out_len) tcpc_flush(c);
    if (c->fd >= 0 && !c->eof) tcpc_read(c);
    tcpc_maybe_close(c);
}

/* Событие epoll, если оно TCP: 1 — обработано здесь, 0 — не наше. */
static int tcp_event(void *ptr, uint32_t evs) {
    if (ptr == &g_tcp_lfd) { tcp_accept(); return 1; }
    /* Чужие указатели epoll (сокеты апстримов, dtag) тоже начинаются с четырёх байт — их и читаем. */
    uint32_t m = ptr ? *(const uint32_t *)ptr : 0;
    if (m == TCPC_MAGIC) { tcpc_event((struct tcpc *)ptr, evs); return 1; }
    if (m == TCPU_MAGIC) { tcpu_poke((struct tcpu *)ptr); return 1; }
    return 0;
}

/* Секундный тик: запросы наверх, чьё ожидание протухло, — SERVFAIL и закрыть; соединения
 * клиентов без дела дольше TCP_IDLE_SEC — закрыть. */
static int tcp_reap(time_t now) {
    int live = 0;
    /* Место могло стать вытесняемым без закрытия (соединение отмолчало секунду) — пусть
     * следующий приём проверит заново; мест нет — tcp_accept снимет сокет снова. */
    tcp_listen_pause(0);
    for (int i = 0; i < g_tcpu_n; i++) {
        if (TCPU(i)->fd >= 0 && !tcpu_pending(TCPU(i))) tcpu_fail(TCPU(i));
        live |= TCPU(i)->fd >= 0;
    }
    for (int i = 0; i < g_tcpc_n; i++) {
        struct tcpc *c = TCPC(i);
        if (c->fd >= 0 && !c->inflight && now - c->last >= TCP_IDLE_SEC) tcpc_close(c);
        live |= c->fd >= 0;
    }
    return live | g_tcp_paused;
}

/* Слушать TCP на том же порту, что и UDP, двойным стеком так же. Не вышло — не отказ: UDP
 * работает, а запросы по TCP пройдут тем путём, каким шли до этого. */
static void tcp_listen_open(int port) {
    int on = 1, off = 0;
    int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        struct sockaddr_in6 a6;
        memset(&a6, 0, sizeof(a6));
        a6.sin6_family = AF_INET6;
        a6.sin6_port = htons((uint16_t)port);
        a6.sin6_addr = in6addr_any;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off)) != 0 ||
            bind(fd, (struct sockaddr *)&a6, sizeof(a6)) != 0) {
            close(fd);
            fd = -1;
        }
    }
    if (fd < 0) {
        fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        struct sockaddr_in a4;
        memset(&a4, 0, sizeof(a4));
        a4.sin_family = AF_INET;
        a4.sin_port = htons((uint16_t)port);
        a4.sin_addr.s_addr = htonl(INADDR_ANY);
        if (fd >= 0) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (fd >= 0 && bind(fd, (struct sockaddr *)&a4, sizeof(a4)) != 0) { close(fd); fd = -1; }
    }
    if (fd < 0 || listen(fd, tcp_conn_max() > SOMAXCONN ? SOMAXCONN : tcp_conn_max()) != 0) {
        log_warn("cannot listen on TCP port %d (%s), TCP queries bypass domain channels", port, strerror(errno));
        if (fd >= 0) close(fd);
        return;
    }
    struct epoll_event ev = {0};
    ev.events = EPOLLIN;
    ev.data.ptr = &g_tcp_lfd;
    if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, fd, &ev) != 0) { close(fd); return; }
    g_tcp_lfd = fd;
}

static void tcp_close_all(void) {
    for (int i = 0; i < g_tcpu_n; i++) { tcpu_close(TCPU(i)); free(TCPU(i)); }
    for (int i = 0; i < g_tcpc_n; i++) { tcpc_close(TCPC(i)); free(TCPC(i)); }
    free(g_tcpu); free(g_tcpc);
    g_tcpu = NULL; g_tcpc = NULL;
    g_tcpu_n = g_tcpu_cap = g_tcpc_n = g_tcpc_cap = 0;
    if (g_tcp_lfd >= 0) close(g_tcp_lfd);
    g_tcp_lfd = -1;
    g_tcp_paused = 0;
}

int run_proxy(int listen_port, int upstream_port) {
    /* Dual-stack on ONE socket (AF_INET6 with IPV6_V6ONLY off), because an
     * IPv4-only listener silently loses most of the LAN's DNS.
     *
     * OpenWrt advertises the router as an IPv6 resolver by default (odhcpd RA +
     * DHCPv6), and Windows/Android/iOS then prefer the IPv6 server. Measured on a
     * real client: 15 of its DNS packets went to the router over IPv6 against 20
     * over IPv4, and `nslookup claude.ai` answered with the REAL address via
     * fdd6:...::1 while the same query forced to 192.168.1.1 answered 198.18.0.5.
     * Both stacks get asked and the first reply wins, so the unproxied one wins
     * essentially always — domain routing appeared to do nothing at all.
     *
     * MUST bind the wildcard address, not loopback: nft's `redirect` DNATs the
     * destination to the box's own address on the inbound (LAN) interface, not to
     * 127.0.0.1 — only LAN-sourced traffic ever reaches this port because
     * splify-apply scopes the redirect rule to the LAN.
     *
     * Falls back to AF_INET if the kernel has no IPv6 at all, so a build for a
     * v4-only box keeps working exactly as before. */
    int exit_code = 1;
    for (int i = 0; i < UP_POOL; i++) g_up_pool[i] = g_up_pool6[i] = -1;
    g_up_pool6_n = 0;
    int reuse = 1, on = 1;
    g_listen_fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (g_listen_fd >= 0) {
        int v6only = 0;
        setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        if (setsockopt(g_listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) != 0) {
            /* Can't serve IPv4 through it -> a v4 client would break. Drop back. */
            close(g_listen_fd);
            g_listen_fd = -1;
        } else {
            struct sockaddr_in6 a6 = {0};
            a6.sin6_family = AF_INET6;
            a6.sin6_port = htons((uint16_t)listen_port);
            a6.sin6_addr = in6addr_any;
            if (bind(g_listen_fd, (struct sockaddr *)&a6, sizeof(a6)) != 0) {
                close(g_listen_fd);
                g_listen_fd = -1;
            } else {
                setsockopt(g_listen_fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on));
            }
        }
    }
    if (g_listen_fd < 0) {
        g_listen_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (g_listen_fd < 0) { log_error("socket: %s", strerror(errno)); goto done; }
        setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons((uint16_t)listen_port);
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind(g_listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
            log_error("bind to port %d: %s", listen_port, strerror(errno));
            goto done;
        }
        log_info("no IPv6 in the kernel, listening on IPv4 only");
    }
    /* IPv4 PKTINFO нужен и на сокете двойного стека. */
    setsockopt(g_listen_fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on));
    dnsd_rcvbuf(g_listen_fd);
    /* Неблокирующий: цикл событий дочитывает очередь датаграмм до EAGAIN, и
     * готовность от epoll перестаёт быть обещанием, что recvmsg не повиснет. */
    if (fcntl(g_listen_fd, F_SETFL, O_NONBLOCK) < 0) { log_error("O_NONBLOCK: %s", strerror(errno)); goto done; }
    g_listen_port = listen_port;
    g_epfd = epoll_create1(0);
    if (g_epfd < 0) { log_error("epoll_create1: %s", strerror(errno)); goto done; }
    struct epoll_event ev = {0};
    ev.events = EPOLLIN;
    ev.data.ptr = NULL; /* NULL marks the listen socket */
    if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, g_listen_fd, &ev) != 0) goto ep_error;
    /* И TCP на том же порту — см. «DNS по TCP» выше. */
    tcp_listen_open(listen_port);
    dnsd_local_listen(&g_dlog_sock, "dnsd.sock", SOCK_STREAM);
    dnsd_local_listen(&g_dmap_sock, DMAP_SOCK, SOCK_SEQPACKET);
    /* Управляющий сокет — только резолверу на таблице: забирать его есть смысл лишь демону. */
    if (g_table_fd >= 0) adopt_listen();
    /* --table-fd: первая таблица уже разобрана (dnsd_main, tabfmt_read_first, ДО этой функции)
     * — здесь труба заводится в epoll только ради СЛЕДУЮЩИХ. Неблокирующая по той же причине,
     * что и остальные сокеты цикла: готовность epoll не обещает, что read не заблокируется. */
    if (g_table_fd >= 0) {
        if (fcntl(g_table_fd, F_SETFL, O_NONBLOCK) < 0) { log_error("O_NONBLOCK: %s", strerror(errno)); goto done; }
        struct epoll_event tev = {0};
        tev.events = EPOLLIN;
        tev.data.ptr = &g_table_fd;
        if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, g_table_fd, &tev) != 0) goto ep_error;
    }

    /* Один сокет наверх на весь процесс — см. комментарий у struct pending. Открывается
     * здесь, а не при первом запросе, чтобы отказ был виден сразу, а не превращался в
     * «DNS иногда не работает». Неблокирующий, как и слушающий: готовность epoll не
     * гарантирует, что recv не заблокируется, а блокировка стоит всего цикла. */
    g_up_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_up_fd < 0) { log_error("upstream socket: %s", strerror(errno)); goto done; }
    dnsd_rcvbuf(g_up_fd);
    struct sockaddr_in up = {0};
    up.sin_family = AF_INET;
    g_up_port = upstream_port;
    up.sin_port = htons((uint16_t)upstream_port);
    up.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    /* Собственный запрос наверх помечен значением «сам движок» (STEER_SELF_MARK, marks.h) —
     * там, где оно есть: заворот DNS на output берёт всех, включая root, — DnsResolver шлёт
     * запросы приложений от root, — и без метки наш же запрос к серверу сети завернулся бы
     * обратно к нам. */
    if (STEER_SELF_MARK) {
        unsigned mk = STEER_SELF_MARK;
        if (setsockopt(g_up_fd, SOL_SOCKET, SO_MARK, &mk, sizeof(mk)) != 0)
            log_error("SO_MARK on the upstream socket failed (%s), upstream queries will loop back to dnsd",
                      strerror(errno));
    }
    /* В режиме origdst серверы наверху разные — сокет не connect'нут (см. g_origdst). */
    if (!g_origdst && connect(g_up_fd, (struct sockaddr *)&up, sizeof(up)) != 0) {
        log_error("upstream connect: %s", strerror(errno));
        goto done;
    }
    if (fcntl(g_up_fd, F_SETFL, O_NONBLOCK) < 0) { log_error("O_NONBLOCK: %s", strerror(errno)); goto done; }
    struct epoll_event uev = {0};
    uev.events = EPOLLIN;
    uev.data.ptr = &g_up_fd;            /* не NULL — значит это ответ сверху */
    if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, g_up_fd, &uev) != 0) goto ep_error;
    /* Пул сокетов наверх на случайных портах — только в режиме origdst (см. g_up_pool).
     * bind на порт 0: ядро выдаёт эфемерный порт случайно. */
    memset(g_txmap, 0xff, sizeof(g_txmap));
    if (g_origdst) {
        for (int i = 0; i < UP_POOL; i++) {
            int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd < 0) continue;
            struct sockaddr_in any = { .sin_family = AF_INET };
            if (bind(fd, (struct sockaddr *)&any, sizeof(any)) != 0) { close(fd); continue; }
            dnsd_rcvbuf(fd);
            if (STEER_SELF_MARK) {
                unsigned mk = STEER_SELF_MARK;
                setsockopt(fd, SOL_SOCKET, SO_MARK, &mk, sizeof(mk));
                g_up_mark[i] = mk;
            }
            g_up_pool[i] = fd;
            struct epoll_event pev = {0};
            pev.events = EPOLLIN;
            pev.data.ptr = &g_up_pool[i];
            if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, fd, &pev) != 0) {
                close(fd);
                g_up_pool[i] = -1;
            }
        }
        /* Пул AF_INET6 — для запросов по IPv6 (см. g_origdst). Только IPv6 (V6ONLY): IPv4
         * ходит своим пулом. Не открылся ни один — IPv6-запросы уходят на петлю. */
        for (int i = 0; i < UP_POOL; i++) {
            int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
            if (fd < 0) break;
            int on = 1;
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
            struct sockaddr_in6 any6 = { .sin6_family = AF_INET6 };
            if (bind(fd, (struct sockaddr *)&any6, sizeof(any6)) != 0) { close(fd); break; }
            dnsd_rcvbuf(fd);
            int k = g_up_pool6_n++;
            if (STEER_SELF_MARK) {
                unsigned mk = STEER_SELF_MARK;
                setsockopt(fd, SOL_SOCKET, SO_MARK, &mk, sizeof(mk));
                g_up_mark6[k] = mk;
            }
            g_up_pool6[k] = fd;
            struct epoll_event pev = {0};
            pev.events = EPOLLIN;
            pev.data.ptr = &g_up_pool6[k];
            if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, fd, &pev) != 0) {
                close(fd);
                g_up_pool6[k] = -1;
                g_up_pool6_n--;
                break;
            }
        }
    }

    g_signal_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (g_signal_fd < 0) { log_error("eventfd: %s", strerror(errno)); goto done; }
    struct epoll_event sev = { .events = EPOLLIN, .data.ptr = (void *)&g_signal_fd };
    if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, g_signal_fd, &sev) != 0) goto ep_error;
    signal(SIGHUP, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGPIPE, SIG_IGN);

    /* Open the long-lived nfnetlink socket BEFORE we load state, so the
     * rehydrate pass below can re-install the DNAT map synchronously. A
     * failure here is not fatal: we still proxy DNS, we just can't install
     * fake-IP mappings — every matched domain then relays its real answer
     * (fail-open), exactly as if the rules never matched. */
    int nk_open = nftlk_open();
    g_nk_open = nk_open;

    if (g_table_fd < 0) reload_rules();
    apply_upstreams();
    if (g_table_fd >= 0 && table_ack_emit(g_table_fd, 1) != 0) goto done;
    if (g_table_fd >= 0 && g_table_feed.len && !table_pipe_readable()) table_pipe_lost();
    if (g_fakeip_state_path) fakeip_state_load(g_fakeip_state_path);

    /* Rehydrate the DNAT map AND the channel sets after a (re)start. fw4 reload /
     * a daemon restart wipes the live splify_fakeip_map contents AND the fake-IP
     * elements in each channel set (the schema is reinstalled by splify-apply,
     * but the elements are gone). For every domain we already know a real backend
     * for (from the extended 3-field state), re-insert fake->real now, so clients
     * don't have to re-resolve to un-wedge an existing fake IP.
     *
     * The channel set is re-installed for EVERY domain we have (real backend
     * known or not): the route must match for the whole lifetime of the
     * allocation, and waiting for a re-resolve after a restart would reopen the
     * same window the permanent element exists to close. The channel is
     * re-derived here by matching the stored domain against the freshly loaded
     * rules — reload_rules() above already built them. Best-effort throughout: a
     * failed insert just leaves that domain to be re-resolved on demand. */
    size_t routed = 0;
    size_t restored = fakeip_rehydrate(nk_open, &routed);
    char upd[64];
    if (g_origdst) snprintf(upd, sizeof(upd), "original destination (else 127.0.0.1:%d)",
                            upstream_port);
    else snprintf(upd, sizeof(upd), "127.0.0.1:%d", upstream_port);
    log_info("listening on :%d, upstream %s (netlink %s, fake-IP: %zu loaded, %zu in the map, %zu set elements "
             "restored)", listen_port, upd, nk_open == 0 ? "ok" : "FAILED", g_fakeip.n, restored, routed);

    struct epoll_event events[32];
    time_t last_reap = 0;
    while (g_running) {
        if (g_reload_pending) { g_reload_pending = 0; reload_rules(); reassert_routes(); }
        dup_tick();
        time_t tick = mono_sec();
        if (tick != last_reap) {
            /* Секундный тик: снять протухшие ожидания (см. pending_reap). */
            g_live = pending_reap(tick);
            g_live |= tcp_reap(tick);
            last_reap = tick;
        }
        if (g_fakeip_dirty) {
            /* Перезапись — O(таблица) и с fsync, но в фоновом потоке (fakeip.c): цикл её не
             * ждёт. Не чаще раза в FAKEIP_STATE_DEBOUNCE_S — пачка новых имён ложится одной
             * записью. Там, где из файла читают, он пишется сразу: перед засевом по просьбе
             * загрузчика и при выходе (fakeip_state_flush, fakeip.c). */
            if (tick - g_fakeip_last_rewrite >= FAKEIP_STATE_DEBOUNCE_S) fakeip_state_flush_async();
        }
        /* В тишине спим до события, в том числе сигнала через eventfd.
         * Грязная таблица fake-IP — проснуться к сроку её перезаписи. */
        int timeout = -1;
        if (fakeip_state_pending() || g_live) timeout = 1000;
        else if (g_fakeip_dirty) {
            time_t left = g_fakeip_last_rewrite + FAKEIP_STATE_DEBOUNCE_S - tick;
            timeout = left > 0 ? (int)left * 1000 : 0;
        }
        /* Вопросы к апстримам со своим транспортом: проснуться к ближайшему сроку (dup.h). */
        int report = pending_fail_report(tick);
        if (report >= 0 && (timeout < 0 || timeout > report)) timeout = report;
        int dw = dup_wait_ms();
        if (dw >= 0 && (timeout < 0 || timeout > dw)) timeout = dw ? dw : 1;
        /* Без демона — проснуться к концу срока ожидания нового (table_pipe_lost). */
        if (g_orphan_since) {
            time_t left = g_orphan_since + g_orphan_sec - mono_sec();
            if (left <= 0) {
                /* Службу, скорее всего, остановили: труба журнала procd закрыта (adopt.c). */
                stderr_rescue();
                log_warn("no new daemon in %d s, exiting", g_orphan_sec);
                break;
            }
            if (timeout < 0 || timeout > (int)left * 1000) timeout = (int)left * 1000;
        }
        int lf = log_flush();          /* отложенные строки журнала (log.h) */
        if (lf >= 0 && (timeout < 0 || timeout > lf)) timeout = lf;
        if (fakeip_rehydrate_active()) timeout = 0; /* проход восстановления не кончен */
        int n = epoll_wait(g_epfd, events, 32, timeout);
        reassert_step();
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            if (events[i].data.ptr == NULL) {
                /* Дочитать очередь до конца (сокет неблокирующий), но не более
                 * пачки: один разговорчивый клиент не должен заслонять ответы
                 * upstream, которые ждут в этом же массиве событий. */
                for (int k = 0; k < 64; k++)
                    if (!handle_client_query()) break;
            } else if (events[i].data.ptr == &g_signal_fd) {
                uint64_t count;
                while (read(g_signal_fd, &count, sizeof(count)) < 0 && errno == EINTR) {}
            } else if (events[i].data.ptr == &g_dlog_sock) {
                dlog_serve();
            } else if (dmap_event(events[i].data.ptr)) {
                /* Одна просьба или один приём соединения, без ожидания собеседника. */
            } else if (events[i].data.ptr == &g_table_fd) {
                /* Труба могла смениться в этой же пачке (adopt_conn_event раньше по массиву):
                 * событие прежней — не повод читать новую, но и вреда от чтения нет. */
                if (g_table_fd < 0) continue;
                int rc = table_pipe_readable();
                if (rc < 0) g_running = 0;
                else if (rc == 0) table_pipe_lost();
            } else if (events[i].data.ptr == &g_adopt_fd) {
                adopt_accept();
            } else if (events[i].data.ptr == &g_adopt_conn || events[i].data.ptr == &g_adopt_owner) {
                adopt_conn_event(events[i].data.ptr);
            } else if (tcp_event(events[i].data.ptr, events[i].events)) {
                /* соединение TCP — клиента или наверх; всё сделано внутри */
            } else if (dup_event(events[i].data.ptr, events[i].events)) {
                /* сокет апстрима со своим транспортом (dup.c) */
            } else {
                /* Ответы всех ожиданий приходят на один сокет, поэтому очередь тоже
                 * дочитывается до конца пачкой — иначе на всплеске за один виток цикла
                 * забирался бы ровно один ответ. */
                int ufd = *(int *)events[i].data.ptr;
                for (int k = 0; k < 64; k++)
                    if (!handle_upstream_response(ufd)) break;
            }
        }
    }

    /* Выход (SIGTERM от демона или procd, срок без демона, просьба «down»): дописать файл
     * состояния — его прочитают следующий резолвер и засев следующей загрузки набора правил, и
     * имена последней минуты иначе терялись бы (fakeip_state_flush, fakeip.c). */
    fakeip_state_flush();
    exit_code = 0;
    goto done;

ep_error:
    log_error("cannot add a descriptor to epoll: %s", strerror(errno));
done:
    if (g_signal_fd >= 0) {
        int fd = g_signal_fd;
        g_signal_fd = -1;
        close(fd);
    }
    tcp_close_all();
    dup_close_all();
    dnsd_local_close(&g_dlog_sock);
    dmap_close();
    if (g_nlk_fd >= 0) close(g_nlk_fd);
    if (g_up_fd >= 0) close(g_up_fd);
    if (g_table_fd >= 0) close(g_table_fd);
    if (g_listen_fd >= 0) close(g_listen_fd);
    if (g_ct_fd >= 0) close(g_ct_fd);
    for (int i = 0; i < UP_POOL; i++) {
        if (g_up_pool[i] >= 0) close(g_up_pool[i]);
        if (g_up_pool6[i] >= 0) close(g_up_pool6[i]);
    }
    g_ct_fd = g_listen_fd = g_up_fd = g_table_fd = g_nlk_fd = -1;
    /* EOF подтверждает преемнику, что порт уже свободен (dnsd_retire_orphan). */
    adopt_close();
    if (g_epfd >= 0) close(g_epfd);
    g_epfd = -1;
    for (size_t i = 0; i < g_dch_n; i++) {
        ruleset_free(&g_dch[i].rules);
        dch_parts_free(g_dch[i].parts, g_dch[i].parts_n);
        g_dch[i].parts = NULL;
        g_dch[i].parts_n = 0;
    }
    return exit_code;
}
