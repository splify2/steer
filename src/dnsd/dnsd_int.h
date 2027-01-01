#ifndef STEER_DNSD_INT_H
#define STEER_DNSD_INT_H

/* Общий внутренний заголовок резолвера: структуры и объявления, которые нужны нескольким
 * файлам src/dnsd (rules.c, wire.c, fakeip.c, table.c, dlog.c, proxy.c, main.c, origdst.c). До
 * пересборки всё это было статикой одного файла, dnsd.c; здесь — только то подмножество,
 * которое пересекает границу нового файла. Имена не менялись при переносе. */

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <netinet/in.h>
#include <regex.h>
#include <signal.h>
#include <stdint.h>
#include "spec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sindex.h"
#include "dup.h"

#define MAX_HOSTNAME 256

/* СЧЁТ ПО КЛИЕНТАМ — для пределов резолвера на клиента (выдача fake-IP, fakeip.c; места таблицы
 * ожиданий, proxy.c). Ключ — fakeip_client_key (никогда не 0: 0 — «не считать»). Открытая
 * адресация, размер — степень двойки, заполнение не больше половины; удаление сдвигом назад, без
 * надгробий: счёт клиента, дошедший до нуля, уходит сразу, и таблица держит только тех, у кого
 * что-то есть сейчас. Нет памяти на рост — kc_add отвечает -1, и вызывающий решает, считать ли
 * это отказом. */
struct kcount_e { uint64_t key; uint32_t n; };
struct kcount { struct kcount_e *t; size_t cap, n; };

static inline size_t kc_slot(const struct kcount *m, uint64_t key) {
    return (size_t)((key * 0x9E3779B97F4A7C15ull) >> 32) & (m->cap - 1);
}

static inline struct kcount_e *kc_find(const struct kcount *m, uint64_t key) {
    if (!m->cap || !key) return NULL;
    for (size_t i = kc_slot(m, key);; i = (i + 1) & (m->cap - 1)) {
        if (!m->t[i].key) return NULL;
        if (m->t[i].key == key) return &m->t[i];
    }
}

static inline uint32_t kc_get(const struct kcount *m, uint64_t key) {
    const struct kcount_e *e = kc_find(m, key);
    return e ? e->n : 0;
}

static inline int kc_add(struct kcount *m, uint64_t key) {
    if (!key) return 0;
    struct kcount_e *e = kc_find(m, key);
    if (e) { e->n++; return 0; }
    if ((m->n + 1) * 2 > m->cap) {
        size_t nc = m->cap ? m->cap * 2 : 64;
        struct kcount_e *nt = calloc(nc, sizeof(*nt));
        if (!nt) return -1;
        struct kcount old = *m;
        m->t = nt;
        m->cap = nc;
        for (size_t i = 0; i < old.cap; i++) {
            if (!old.t[i].key) continue;
            size_t j = kc_slot(m, old.t[i].key);
            while (m->t[j].key) j = (j + 1) & (m->cap - 1);
            m->t[j] = old.t[i];
        }
        free(old.t);
    }
    size_t i = kc_slot(m, key);
    while (m->t[i].key) i = (i + 1) & (m->cap - 1);
    m->t[i].key = key;
    m->t[i].n = 1;
    m->n++;
    return 0;
}

static inline void kc_sub(struct kcount *m, uint64_t key) {
    struct kcount_e *e = kc_find(m, key);
    if (!e || --e->n) return;
    /* Последнее у клиента: место уходит, и записи той же цепочки за ним сдвигаются назад —
     * поиск не обрывается на дыре. Запись j встаёт в дыру i, если её место h не лежит в (i, j]
     * по кругу. */
    size_t i = (size_t)(e - m->t);
    m->t[i].key = 0;
    m->n--;
    for (size_t j = (i + 1) & (m->cap - 1); m->t[j].key; j = (j + 1) & (m->cap - 1)) {
        size_t h = kc_slot(m, m->t[j].key);
        if ((j > i && (h <= i || h > j)) || (j < i && h <= i && h > j)) {
            m->t[i] = m->t[j];
            m->t[j].key = 0;
            i = j;
        }
    }
}

/* FAKEIP_ANSWER_TTL is independent of the real record's TTL — the fake IP
 * itself never needs to expire from the client's cache the way a real
 * record does (it's a stable, persistent allocation); this just needs to be
 * short enough that the client re-queries periodically, e.g. after a NAT-map
 * refresh. It is also the natural refresh cadence for everything derived
 * from the answer (the DNAT map, the route element): the client cannot act
 * on anything newer until its cached answer expires, so re-checking more
 * often than the TTL buys nothing — see the throttles that reference it. */
#define FAKEIP_ANSWER_TTL 60

/* Через сколько секунд после изменения таблицы fake-IP пишется её файл состояния (I-541). Запись идёт
 * в фоновом потоке (fakeip_state_rewrite_async), цикл резолвера её не ждёт; секунда — чтобы пачка
 * новых имён (страница тянет десятки доменов сразу) легла одной записью, а не десятком. Раньше было
 * 60 с «ради флеша»: файл отставал на минуту, и соединение к только что названному домену не
 * находило его в файле (stack.c, fake_load). */
#define FAKEIP_STATE_DEBOUNCE_S 1

/* Жалоба не чаще раза в WARN_EVERY_SEC на каждое место.
 *
 * Все три случая ниже (таблица ожиданий полна, апстрим не принял запрос, пул fake-IP
 * исчерпан) прежде происходили МОЛЧА, и это их главное свойство: снаружи они выглядят как
 * «DNS тормозит» или «сайт пошёл мимо туннеля», а в журнале нет ни строки. Молчать о них
 * нельзя, но и печатать на каждый пакет тоже — на всплеске это тысячи строк в syslog на
 * роутере с единственным ядром.
 *
 * static inline, а не extern: нужна нескольким файлам резолвера, а не одна копия на всех —
 * см. рационале у static inline в nlbuf.h. */
#define WARN_EVERY_SEC 10
static inline int warn_due(time_t *last, time_t now) {
    if (now - *last < WARN_EVERY_SEC) return 0;
    *last = now;
    return 1;
}

/* static inline по той же причине, что warn_due: нужна нескольким файлам резолвера. */
static inline void str_lower(char *s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

#define DNS_TYPE_A     1
#define DNS_TYPE_AAAA  28
#define DNS_TYPE_SVCB  64
#define DNS_TYPE_HTTPS 65

struct answer_ip {
    uint32_t addr; /* network byte order */
    uint32_t ttl;
};

/* Запись AAAA ответа: адрес в порядке сети и её срок. */
struct answer_ip6 {
    uint8_t addr[16];
    uint32_t ttl;
};

enum rule_type { RULE_EXACT, RULE_NAMESPACE, RULE_WILDCARD, RULE_REGEX };

/* Шаблон или регулярное выражение. Точных и доменных правил здесь нет: они лежат в ruleset.text. */
struct rule {
    enum rule_type type;
    char *pattern;   /* в нижнем регистре; у RULE_REGEX — исходный текст */
    regex_t re;      /* только у RULE_REGEX */
};

/* Метки типа в индексе: одно и то же имя может быть задано и точным правилом, и доменным. */
#define RTAG_EXACT     1u
#define RTAG_NAMESPACE 2u

/* НАБОР КАНАЛОВ ИМЕНИ — число, а не битовая маска: набор — номер записи в таблице различных наборов
 * (table.c, chm_*), которая хранит их битовыми строками любой длины. Нуль — пустой набор. Число
 * различных наборов — единицы (имя обычно под одним правилом, редко под двумя), поэтому запись
 * fake-IP несёт четыре байта, а не восемь, а число каналов ничем не ограничено. Таблица только
 * растёт и живёт до конца процесса: номера выданы записям, которые могут пережить перезагрузку
 * таблицы каналов. */
typedef uint32_t chm_t;
chm_t chm_one(size_t ch);                       /* набор из одного канала */
chm_t chm_or(chm_t a, chm_t b);
chm_t chm_andn(chm_t a, chm_t b);               /* a без каналов b */
chm_t chm_upto(chm_t m, size_t n);              /* только каналы с номером < n */
int chm_has(chm_t m, size_t ch);

/* ПАМЯТЬ НА ПРАВИЛО. Списки рекламы — сотни тысяч имён, и запись на каждое (тип, указатель, место под
 * regex_t, отдельный кусок кучи под строку) стоила 120 байт при двадцати байтах самого имени: 242
 * тысячи имён занимали 40 МБ. Поэтому имена лежат подряд в одном буфере, каждое — байт типа,
 * строка, нуль; отдельной записи у правила нет, а индекс хранит смещение строки в буфере. */
struct ruleset {
    size_t n;                   /* всего правил */
    char *text;                 /* точные и доменные: [тип][имя в нижнем регистре]\0 … */
    size_t text_n, text_cap;
    /* Точные и доменные правила — через индекс: их тысячи, и перебирать их на каждый запрос
     * незачем, имя проверяется по своим суффиксам (см. ruleset_match). */
    struct sindex idx;
    /* Шаблоны и регулярные выражения перебираются: по суффиксу их не найти, а бывает их единицы
     * на список. */
    struct rule *fancy;
    size_t fancy_n, fancy_cap;
};
/* Обход точных и доменных правил: for (pos = 0; (pat = ruleset_plain(rs, &pos, &type)); ). */
const char *ruleset_plain(const struct ruleset *rs, size_t *pos, enum rule_type *type);

/* Адрес сервера наверху в режиме origdst — IPv4 или IPv6 (см. g_origdst). Объединение, а не
 * sockaddr_storage: слотов MAX_PENDING, и 128 байт на слот ради 28 нужных незачем. */
union dnsd_sa { struct sockaddr sa; struct sockaddr_in v4; struct sockaddr_in6 v6; };

/* Адрес, на который пришёл запрос: с него уходит ответ клиенту, а в режиме origdst по нему
 * ищется запись conntrack. af — AF_INET, AF_INET6 или 0 («не узнали»). IPv4 у двойного стека
 * хранится как v4; ifindex нужен для зоны локального IPv6 link-local адреса при ответе по UDP. */
struct dnsd_local { int af; struct in_addr v4; struct in6_addr v6; unsigned int ifindex; };

struct fakeip_entry {
    char *domain; /* lowercased, matches the ruleset's own lowercasing */
    uint32_t addr;      /* host byte order */
    /* Когда имя спрашивали в последний раз (или когда запись загружена из файла): по нему пул
     * возвращает адреса (fakeip_reclaim, fakeip.c). Не пишется в файл — после перезапуска у всех
     * записей срок простоя начинается заново. */
    time_t last_used;
    uint32_t real_host; /* last-seen real backend, host order; 0 if unknown */
    /* НАСТОЯЩИЙ АДРЕС, КОТОРЫЙ ЗНАЕМ, — отдельно от того, что стоит в ядре (проверка на QEMU
     * 04664a5). real_host — это «подмена в карте ядра стоит»: на
     * нём держится быстрый путь (ответ поддельным адресом без похода наверх), и при отказе ядра
     * он обязан обнуляться (fakeip_rehydrate). Но прежде он был и единственной памятью о
     * настоящем адресе: резолвер, поднятый раньше набора правил (steer restart: таблицы ещё нет,
     * отказ ENOENT), обнулял real_host у всех имён, первая же перезапись файла состояния писала
     * их без настоящего адреса, и следующая замена набора правил засевала карту уже без них —
     * клиент с поддельным адресом в кэше DNS упирался в «без подмены — никуда». real_saved —
     * то, что пришло из файла или из последнего ответа, и неудачная запись в ядро его не
     * трогает: его пишет файл состояния, по нему подмену ставит rehydrate, когда таблица
     * появилась (reassert после загрузки), и его же видит карта как «установленное» значение
     * (map_set: смена адреса одной транзакцией). has_real6_saved — то же для real6. */
    uint32_t real_saved;
    int has_real6_saved;
    /* ПРИВЯЗКА ПОДДЕЛЬНОГО АДРЕСА К НАСТОЯЩЕМУ (fakeip_real_pick, fakeip.c). real_seen и
     * real6_seen — когда настоящий адрес записи в последний раз был среди адресов ответа (или
     * выбран из реального ответа upstream). ACK установки карты сам по себе наблюдением не является.
     * idle4 и idle6 — имя спросили после простоя дольше g_fakeip_real_idle, и ответа
     * на этот вопрос ещё не было: ставит fakeip_touch, снимает первый разобранный ответ своего
     * семейства. В файл не пишутся: после перезапуска наблюдение backend неизвестно. */
    time_t real_seen, real6_seen;
    /* Timestamp zero is valid (e.g. a cold boot without RTC); these flags distinguish it from
     * a backend loaded without any observation time. */
    uint8_t real_seen_valid, real6_seen_valid;
    uint8_t idle4, idle6;
    /* В КАКИХ наборах доменных каналов сейчас лежит этот поддельный адрес — по биту
     * на канал (0 = ни в одном). Набор битов, а не один номер, и это разница по
     * существу: имя, названное в ДВУХ правилах сразу, обязано попасть в оба набора.
     *
     * Пока здесь стоял номер одного канала, поддельный адрес ложился в набор ПЕРВОГО
     * совпавшего правила и только туда. Для клиентов второго правила его в наборе не
     * было, значит ни одно правило их пакет не забирало, а адрес у них на руках был
     * поддельный — то есть домен переставал открываться совсем. Ровно это и пришло
     * обраткой: два правила на YouTube (одно на телевизор, другое на всю сеть), и
     * общее имя не работает ни там, ни там.
     *
     * Кто победит, когда наборов несколько, решает ПОРЯДОК ЦЕПОЧКИ — то есть порядок
     * правил, который человек видит и меняет стрелками. Это и есть «победитель —
     * который выше» (решение владельца), а не «нижнее правило отбрасываем».
     *
     * Набор каналов — chm_t (выше): число каналов не ограничено 64 битами.
     *
     * NOT persisted to the state file: it is re-derived on (re)query and on the
     * rehydrate pass, so the 2-field/3-field formats on disk stay unchanged. The
     * whole reason this field exists is the fake-IP route fix: a fake IP used to
     * expire from its channel set (timeout = DNS TTL) while the conntrack session
     * it belonged to lived for minutes, and the packet then fell through to the
     * main route — i.e. the WAN — silently bypassing the tunnel. Now the fake IP
     * is a PERMANENT element of its channel set, exactly like it is permanent in
     * the DNAT map, so the path stays stable for the whole lifetime of the flow. */
    chm_t sets;
    /* Дроссели горячего пути, оба — время последнего действия (0 = никогда).
     * Не сохраняются: после рестарта первый запрос всё сделает заново, это
     * и есть желаемое поведение.
     *
     * route_asserted — когда элемент канала последний раз переутверждался в
     * ядре. Переутверждение — страховка от fw4 reload, смывшего наборы, а не
     * рабочий путь: без дросселя каждый повторный запрос платил блокирующей
     * nf_tables-транзакцией (sendmsg + recv ack, до 100 мс под commit mutex)
     * за EEXIST, который ядро отвечало на уже стоящий элемент.
     *
     * refreshed — когда мы последний раз ходили за доменом к upstream ради
     * обновления DNAT-карты. Клиент не может переспросить раньше, чем истечёт
     * выданный ему TTL, поэтому фоновая сверка чаще FAKEIP_ANSWER_TTL не
     * узнаёт ничего нового, а стоит полного круга сокет-эполл-резолвер. */
    time_t route_asserted;
    time_t refreshed;
    /* Половина IPv6 той же записи (fake-IP v6, docs/architecture.md, «4б»). Поддельный IPv6 не
     * хранится: он выводится из addr (fakeip6_of — префикс пула и поддельный IPv4 в младших
     * 32 битах), поэтому выдача у обоих семейств одна и пул один. real6 — настоящий адрес из
     * ответа AAAA, под которым стоит элемент карты fakeip6 (has_real6 — ядро его подтвердило
     * или восстановил rehydrate; четвёртое поле файла состояния). sets6, route6_asserted,
     * refreshed6 — то же, что sets/route_asserted/refreshed, для наборов «<канал>6» и ответа
     * AAAA; на диск не пишутся. */
    uint8_t real6[16];
    int has_real6;
    chm_t sets6;
    time_t route6_asserted;
    time_t refreshed6;
    /* Клиент, по вопросу которого адрес выдан (fakeip_client_key, proxy.c), — для предела выдачи
     * на клиента (FAKEIP_PER_CLIENT, fakeip.c); 0 — не знаем (запись из файла, команда --fakeip).
     * На диск не пишется: после перезапуска счёт начинается заново. */
    uint64_t owner;
};

struct fakeip_table {
    struct fakeip_entry *entries;
    size_t n, cap;
};

/* struct tcpc — соединение по TCP; полное определение приватно для proxy.c. Здесь достаточно
 * неполного типа: origdst.c (ct_origdst) и dnsd_int.h сверяют только истинность указателя. */
struct tcpc;

/* One entry per channel that matches domains, in SPEC ORDER. */
/* Часть правил доменного канала со своим сужением или своими исключениями — из наборов
 * sing-box (src/model/srs.c). Имя совпадает, если совпало с rules и не совпало с excl; адрес
 * такого имени ложится в составной набор с сужением l4 (у обычного набора сужение у правила). */
struct dpart {
    struct ruleset rules;
    struct ruleset excl;
    int has_excl;
    struct l4match l4;
};

struct dchan {
    char set[64];               /* the nft set the compiler generated for it */
    /* Источники правил: путь к списку (`.lst` или `.srs` — различается подписью файла) либо
     * выбор из набора и сужение для составного набора — формы разбирает dch_rules_load
     * (rules.c): «srs:<клаузы>:<путь>», «cl:<сужение>:<путь>». */
    const char **rules_path;    /* куча, растёт по числу путей (dch_src): раньше — 64 места */
    size_t rules_n, rules_cap;
    struct ruleset rules;
    struct dpart *parts;        /* правила со своим сужением или исключениями */
    size_t parts_n;
    int composite;              /* набор составной: элемент — адрес . протокол . порты */
    int realip;                 /* put the real answers in the set, do not fake */
    /* Выход канала — «Блок» (kinds/block.c): на имена канала резолвер отвечает сам пустым адресом
     * (A 0.0.0.0, AAAA ::), апстрим не спрашивается, наборы и fake-IP не трогаются. */
    int block;
    /* Правило спеки, от имени которого набор показывается в журнале имён (dns-log), и его
     * выход: человеку нужно имя правила с экрана, а не имя набора nft. Набор бывает общим у
     * нескольких правил (тот же выход, те же клиенты и режим, см. dch_build), и тогда
     * называется первое ДОМЕННОЕ из них (с domains_files) — старшее по порядку, то есть то,
     * что человек видит выше. Адресное правило попадает в группу только ради гибридных
     * списков (dch_join_domain_group), и назвать его — значило бы приписать имя из доменного
     * списка соседа правилу «подсети Discord»; оно называется, лишь пока доменного в группе
     * нет. Выход у всех правил группы один — он входит в имя набора. */
    char chan[32];
    char out[32];
    int chan_dom;               /* chan — правило с domains_files */
    /* Семейства канала (поле family таблицы, tabfmt.h): DCH_V4 — набор `set` и ответы A, DCH_V6 —
     * парный набор «<set>6» и ответы AAAA (fake-IP v6 или настоящие адреса). Без DCH_V6 AAAA имён
     * канала гасится пустым ответом: у правила нет половины IPv6 (dom6_ok, spec.h). */
    int fam;
    /* Апстрим доменных правил канала: номер в g_dup_cfg плюс один (dup.h); 0 — прежний путь наверх
     * (петля на dnsmasq или исходный сервер запроса). Его задаёт правило, давшее каналу имя, а
     * правила с разными апстримами в один канал не сливаются (dch_slot, table.c). */
    int up;
};
#define DCH_V4 1
#define DCH_V6 2

/* ---------------------------------------------------------------------- */
/* глобалы, пересекающие границу файла (были static в одном dnsd.c)       */
/* ---------------------------------------------------------------------- */

/* fake-ip: таблица, файл состояния (fakeip.c) */
extern struct fakeip_table g_fakeip;
extern const char *g_fakeip_state_path;
extern int g_fakeip_dirty;
extern time_t g_fakeip_last_rewrite;
extern const char *g_fakeip_map;
/* Пул 198.18.0.0/15 (RFC 2544) — см. шапку fakeip.c. Индекс домен->запись и «следующий
 * свободный» — static в fakeip.c для всех, кроме tests/dnsmatch.c: стенду нужно сбрасывать
 * их между случаями, изображая свежий процесс. */
/* FAKEIP_POOL_BASE/SIZE — в spec.h. */
extern struct sindex g_fakeip_idx;
extern size_t g_fakeip_next;
/* Возврат адресов пула (fakeip.c): запись, которую не спрашивали дольше g_fakeip_idle секунд и
 * на чей адрес нет живых соединений, отдаёт адрес заново — пул кончается только тогда, когда
 * все 131070 адресов заняты именами, которые спрашивают или держат соединения. Жив ли адрес,
 * говорит g_fakeip_live (по умолчанию — conntrack; стенд подставляет свой): 0 — биты живых
 * адресов (бит на индекс пула) заполнены, -1 — узнать нельзя, тогда решает один срок простоя.
 * fakeip_reclaim — сколько адресов вернулось. fakeip_pool_reset — забыть список свободных
 * (таблицу сбросили целиком, fpseed.c). */
#define FAKEIP_IDLE_DEFAULT 1800
extern int g_fakeip_idle;
extern int (*g_fakeip_live)(uint8_t *bits);
size_t fakeip_reclaim(time_t now);
void fakeip_pool_reset(void);

/* каналы: таблица «канал → набор» (table.c) */
extern struct dchan *g_dch;     /* куча, растёт по числу доменных каналов */
extern size_t g_dch_n, g_dch_cap;
extern int g_dmap_disabled;
/* Место под ещё один канал (обнулённый). NULL — нет памяти. Указатель на элемент живёт до
 * следующего dch_new: держат индекс. */
struct dchan *dch_new(void);

/* proxy: адрес назначения из conntrack, метка соединения, контекст TCP (proxy.c) */
extern int g_origdst;
extern int g_ct_fd;
extern struct tcpc *g_tcp_cur;
/* g_table_fd / g_table_feed (--table-fd) — объявлены в tabfmt.h вместе со struct tabfmt_feed:
 * файлу, которому они нужны, нужен и разбор трубы (tabfmt_feed/tabfmt_parse), так что тащить
 * их сюда неполным типом смысла не было бы. */

/* Сокеты чтения состояния резолвера (dlog.c, dmap.c). */
struct dnsd_local_sock {
    int fd;
    ino_t ino;
    struct sockaddr_un addr;
};
extern struct dnsd_local_sock g_dlog_sock, g_dmap_sock;
void dnsd_local_listen(struct dnsd_local_sock *s, const char *name, int type);
void dnsd_local_close(struct dnsd_local_sock *s);
int dnsd_local_accept(const struct dnsd_local_sock *s);

/* цикл событий (proxy.c) */
extern int g_epfd;

/* ---------------------------------------------------------------------- */
/* функции, пересекающие границу файла (были static в одном dnsd.c)       */
/* ---------------------------------------------------------------------- */

/* rules.c */
extern int g_dch_stale;   /* ruleset_add/ruleset_free: индекс подбора каналов устарел */
int ruleset_add(struct ruleset *rs, const char *raw);
void ruleset_free(struct ruleset *rs);
int ruleset_match(const struct ruleset *rs, const char *host);
int load_rules(const char *path, struct ruleset *rs);
int load_rules_into(const char *path, struct ruleset *rs);
/* Правила канала из его источников — рядом с текущими (main, parts): вызывающий подменяет
 * целиком. Возвращает число непрочитанных источников; *composite — есть ли сужение у
 * источников (набор канала составной). */
int dch_rules_load(const struct dchan *d, struct ruleset *main, struct dpart **parts,
                   size_t *parts_n, int *composite);
void dch_parts_free(struct dpart *parts, size_t n);
/* Совпадает ли имя с правилами канала (основными или частями). */
int dch_matches(const struct dchan *d, const char *host);
/* Положить адрес имени в набор канала i (или убрать): у составного набора — ящиками по
 * сужению совпавших частей. ttl — как у nft_add_element. */
int dch_add(size_t i, const char *domain, uint32_t addr_host, uint32_t ttl);
void dch_del(size_t i, const char *domain, uint32_t addr_host);
/* То же для адреса IPv6 — в парный набор «<set>6» канала i (составной — ключом IPv6). */
int dch_add6(size_t i, const char *domain, const uint8_t addr[16], uint32_t ttl);
void dch_del6(size_t i, const char *domain, const uint8_t addr[16]);

/* Опция EDNS «не пересылать» (код из частного диапазона RFC 6891, 65001..65534). Её ставит
 * steer-box-connector — sing-box для podkop и forkop, — когда спрашивает у резолвера имя, которому
 * его правила DNS дают fake-IP (BOX_CONNECTOR.md в хабе, S3). Имя вне доменных каналов получает
 * REFUSED сразу, а не уходит прежним путём наверх: путь наверх на роутере — dnsmasq, а dnsmasq у
 * podkop смотрит на 127.0.0.42, то есть обратно в коннектор, и вопрос ходил бы по кругу.
 * Принимается только с петли: снаружи этот флаг ничего не значит. */
#define DNSD_OPT_NOFORWARD 65001

/* wire.c */
size_t dns_question_end(const uint8_t *pkt, size_t len);
int dns_answer_matches(const uint8_t *q, size_t qlen, uint8_t flags, const uint8_t *ans, size_t n);
/* Имя-строка из тех, что может дать разбор вопроса (метки без байтов 0x00-0x20, '.' и 0x7F, без
 * пустых меток, не длиннее MAX_HOSTNAME - 1): 1 — да. Им проверяются имена, пришедшие не из провода
 * (файл состояния fake-IP, команда --fakeip). Корень (пустое имя) — нет: fake-IP его не получает. */
int dns_name_ok(const char *s);
const uint8_t *dns_query_opt(const uint8_t *pkt, size_t len, size_t qend);
int query_noforward(const uint8_t *pkt, size_t len, size_t qend);
int parse_query(const uint8_t *pkt, size_t len, char *out_qname,
                 size_t qname_len, uint16_t *out_qtype, size_t *out_qend);
/* ips6/max_ips6/n6 — записи AAAA ответа (ips6 == NULL — не нужны; *n6 — сколько найдено). */
int parse_response(const uint8_t *pkt, size_t len, char *out_qname,
                    size_t qname_len, uint16_t *out_qtype,
                    size_t *out_qend, struct answer_ip *ips,
                    int max_ips, struct answer_ip6 *ips6, int max_ips6, int *n6);
size_t dns_build_query(const char *name, uint16_t type, uint8_t *q, size_t cap);
void make_response_flags(uint8_t *pkt);
int answer_drop_empty4(struct answer_ip *ips, int n);
int answer_drop_empty6(struct answer_ip6 *ips, int n);
size_t build_rewritten_response(const uint8_t *orig, size_t qend,
                                 uint8_t *out, size_t out_cap,
                                 int with_answer, uint32_t fake_addr_host);
/* Ответ с одной записью AAAA (поддельный IPv6) — тем же сборщиком, что и A. */
size_t build_rewritten_response6(const uint8_t *orig, size_t qend,
                                  uint8_t *out, size_t out_cap, const uint8_t fake6[16]);

/* fakeip.c */
long fakeip_find(const char *domain);
int fakeip_lookup_or_alloc(const char *domain_in, uint32_t *out_addr);
/* То же с клиентом, по вопросу которого выдаётся адрес (owner, 0 — не считать). -1 — пул
 * исчерпан, -2 — клиент исчерпал свой предел (fakeip_per_client): вызывающий обязан отказать
 * (SERVFAIL), а не отдать настоящий адрес имени под правилом. */
int fakeip_lookup_or_alloc_for(const char *domain_in, uint64_t owner, uint32_t *out_addr);
unsigned fakeip_per_client(void);
/* proxy.c: ключ клиента для пределов — адрес IPv4 или префикс /64 IPv6; 0 — петля, не считать. */
uint64_t fakeip_client_key(const struct sockaddr_storage *a);
/* Сколько записей сейчас числится за клиентом (стенды и explain). */
unsigned fakeip_owner_count(uint64_t owner);
void fakeip_state_load(const char *path);
void fakeip_state_rewrite(void);
/* Файл состояния — сейчас, если в памяти есть незаписанное (g_fakeip_dirty): просьба «flush»
 * загрузчика набора правил (adopt.c), выход резолвера и срок перезаписи в цикле (proxy.c). */
void fakeip_state_flush(void);
/* То же, но запись на носитель идёт в фоне (поток; цикл резолвера не ждёт fsync) — для срока перезаписи в цикле.
 * fakeip_state_wait дожидается фона: перед чтением файла и при выходе. */
void fakeip_state_flush_async(void);
int fakeip_state_pending(void);
void fakeip_state_wait(void);
/* Сколько подмен последний fakeip_rehydrate нашёл в ядре с другим значением и заменил. */
extern size_t g_fakeip_fixed;
/* Имя спросили (и быстрый путь, и долгий): время последнего вопроса и отметка «после простоя». */
void fakeip_touch(struct fakeip_entry *e, time_t now);
/* КАКОЙ НАСТОЯЩИЙ АДРЕС СТОИТ ПОД ПОДДЕЛЬНЫМ после ответа с адресами ips[0..nips): прежний, пока
 * именем пользуются, даже если его нет в ответе; первый из ответа — когда прежнего нет, именем
 * давно не пользовались или прежний давно не встречался в ответах (правило и сроки — fakeip.c).
 * Адрес — в порядке хоста; nips > 0. Вариант 6 пишет выбранный адрес в out. */
#define FAKEIP_REAL_IDLE_DEFAULT 600
#define FAKEIP_REAL_ABSENT_DEFAULT 1800
extern int g_fakeip_real_idle, g_fakeip_real_absent;
uint32_t fakeip_real_pick(const char *domain, const struct answer_ip *ips, int nips, time_t now);
void fakeip_real_pick6(const char *domain, const struct answer_ip6 *ips, int nips, time_t now,
                       uint8_t out[16]);
/* Апстрим ответил на имя пустым адресом (0.0.0.0 или ::, v6 — какое семейство): подмены под
 * поддельным адресом этого семейства больше нет; запись без обеих половин уходит из таблицы. */
void fakeip_entry_blocked(const char *domain, int v6);
uint32_t fakeip_entry_get_real(const char *domain);
/* Настоящий адрес, который знаем: стоящий в ядре, а если не стоит — из файла или прошлого ответа
 * (real_saved). 0 — не знаем. Им сверяется новый ответ и смена значения в карте. */
uint32_t fakeip_entry_known_real(const char *domain);
void fakeip_entry_set_real(const char *domain, uint32_t real_host, time_t now);
void fakeip_route_set(const char *domain, chm_t want);
size_t fakeip_rehydrate(int nk_open, size_t *routed_out);
/* Тот же проход по частям (цикл резолвера): begin — начать заново, step — до budget_ms мс (<0 — до
 * конца), 1 — осталось ещё; active — проход начат и не кончен. */
void fakeip_rehydrate_begin(int nk_open);
int fakeip_rehydrate_step(long budget_ms, size_t *restored, size_t *routed);
int fakeip_rehydrate_active(void);
/* fake-IP v6: настоящий адрес под элементом карты fakeip6 (NULL — не знаем), его запись и
 * постоянный элемент поддельного IPv6 в наборах «<канал>6» из want. */
const uint8_t *fakeip_entry_get_real6(const char *domain);
/* То же, что fakeip_entry_known_real, для IPv6: стоящий в карте fakeip6 или сохранённый. */
const uint8_t *fakeip_entry_known_real6(const char *domain);
void fakeip_entry_set_real6(const char *domain, const uint8_t real6[16], time_t now);
void fakeip_route_set6(const char *domain, chm_t want);
extern const char *g_fakeip6_map;

/* table.c */
chm_t dch_match_mask(const char *host);
int dch_first(chm_t mask);
chm_t dch_fakeip_only(chm_t mask);
/* Все ли каналы из mask несут IPv6 (DCH_V6) — отвечать ли на AAAA имени адресом, а не пустым
 * ответом. Все, а не первый: канал без IPv6 среди совпавших не забрал бы поддельный IPv6 своих
 * клиентов, и их соединение ушло бы мимо его выхода. Пустой mask — 0. */
int dch_all_v6(chm_t mask);
/* Ни у одного канала из mask нет IPv4 (DCH_V4): A такого имени — пустой ответ. Пустой mask — 0. */
int dch_none_v4(chm_t mask);
void dch_build(const struct spec *sp);
void dch_sig_write(void);

/* dlog.c */
extern unsigned g_rules_gen;    /* proxy.c: поколение правил для поля dns журнала */
void dlog_note(const char *qname, int hit);
size_t dlog_count(void);
void dlog_serve(void);

/* dmap.c */
#define DMAP_PAGE_MAX (16 * 1024)
#define DMAP_SOCK "dns-map.sock"
int dmap_render(const char *query, char page[DMAP_PAGE_MAX]);
int dmap_event(void *tag);
void dmap_close(void);

/* realip.c — память элементов real-ip со сроком: после новой таблицы (замена набора правил)
 * они возвращаются в наборы с оставшимся сроком, а не ждут следующего ответа DNS. */
struct realip_ent {
    char *domain;
    uint32_t hash;
    unsigned rules_gen;         /* без netlink прохода reassert после смены правил нет */
    signed int hit : 31;        /* старший канал для dns-map, обновляется при reassert */
    unsigned int v6 : 1;
    uint8_t addr[16];           /* IPv4 — первые 4 байта, порядок сети */
    time_t expires;             /* CLOCK_MONOTONIC, секунды */
};
uint32_t realip_note(const char *qname, uint32_t addr_host, uint32_t ttl, int hit);
uint32_t realip_note6(const char *qname, const uint8_t addr[16], uint32_t ttl, int hit);
/* Срок элемента real-ip в наборе из TTL ответа: зажат между dns.cache_ttl.min и .max, если кэш
 * включён, — как у записи кэша (#47 steer: первый ответ с TTL апстрима выпадал из набора раньше). */
uint32_t realip_set_ttl(uint32_t ttl);
const struct realip_ent *realip_at(size_t i);
size_t realip_reassert(void);
size_t realip_count(void);

/* adopt.c — управляющий сокет резолвера на таблице: новый демон забирает живой резолвер
 * (труба таблицы через SCM_RIGHTS). adopt_listen — после того, как epoll заведён. */
extern int g_adopt_fd;
extern int g_adopt_conn;
extern int g_adopt_owner;
void adopt_listen(void);
void adopt_accept(void);
void adopt_conn_event(int *slot);
void adopt_close(void);
/* proxy.c: взять новую трубу таблицы от демона (adopt.c). 0 — взята, *waited — сколько секунд
 * резолвер был без демона; -1 — у резолвера есть живой хозяин (труба открыта), и чужой демон её
 * не получит. */
int table_pipe_take(int fd, long *waited);
/* proxy.c: просьба `steerd down` (adopt.c) — выйти, если хозяина нет. 0 — хозяина нет, резолвер
 * выходит (цикл кончится на этом обороте); -1 — хозяин жив (труба открыта), резолвер остаётся. */
int table_pipe_release(void);
/* adopt.c: stderr резолвера сломан (труба журнала procd закрыта: службу остановили, а резолвер пережил
 * демона) — журнал уходит в syslog, fd 2 — в /dev/null. */
void stderr_rescue(void);

/* Раскладка ответа SO_PEERCRED — своя, по той же причине, что dnsd_in6_pktinfo: struct ucred
 * libc показывает только с _GNU_SOURCE, а файлы резолвера включают стенды со своим порядком
 * заголовков. Поля — ядра (include/linux/socket.h), от libc не зависят. */
struct dnsd_ucred { pid_t pid; uid_t uid; gid_t gid; };

/* proxy.c */
int run_proxy(int listen_port, int upstream_port);

/* proxy.c — таблица ожиданий: номер транзакции (слот+поколение) и секция вопроса, чем
 * ответ апстрима сверяется со своим запросом. "static" снят только с этого подмножества —
 * tests/dnsmatch.c проверяет круг «собрать — разобрать» номера транзакции по ВСЕМ слотам и
 * ВСЕМ поколениям (правило юнит-стендов, docs/architecture.md, раздел 4): обе стороны ломаются
 * молча, и добраться до них иначе, кроме добавления кода в движок ради теста, нельзя.
 *
 * ЧИСЛО СЛОТОВ — ЭТО ПРОПУСКНАЯ СПОСОБНОСТЬ ПРИ МЕДЛЕННОМ АПСТРИМЕ, а не «сколько бывает».
 * Ожидание живёт PENDING_TTL_SEC, значит таблица на N мест держит N/TTL запросов в секунду:
 * при 256 это 51 запрос/с. Пока резолвер наверху отвечает за миллисекунды, столько и не
 * нужно; но когда он начинает отвечать за секунды (DoH через туннель, а туннель просел),
 * таблица заполняется, и КАЖДЫЙ следующий запрос отбрасывается молча. Снаружи это выглядит
 * как «интернет тормозит через несколько часов работы»: клиент ждёт свой таймаут и
 * переспрашивает, а переспросы добивают ту же таблицу. 1024 места дают 204 запроса/с и
 * стоят ~180 КБ — на роутере, где свободно мегабайты, это дёшево.
 *
 * РАСКЛАДКА номера транзакции: младшие PENDING_IDX_BITS — номер слота, старшие — поколение.
 * Прежде было 8 и 8, и это ровно та арифметика, из-за которой защита от запоздавшего ответа
 * переставала работать именно под нагрузкой: слот переиспользуется примерно через
 * MAX_PENDING выдач, а поколение — байт, то есть при 256 слотах оно возвращалось к тому же
 * значению РОВНО тогда, когда слот шёл по второму кругу. Теперь поколения мало (6 бит), и
 * оно больше не единственная защита — главная проверка в том, что ответ обязан отвечать на
 * наш вопрос (см. dns_answer_matches). */
/* ПРЕДЕЛ ЗДЕСЬ НАСТОЯЩИЙ: номер транзакции DNS — 16 бит, из них PENDING_IDX_BITS идут на слот.
 * Каждый лишний бит слота — бит поколения меньше (и вдвое ёмче таблица), а ответ на общий сокет
 * опознаётся именно по номеру. Переполнение не молчит: строка журнала называет число мест. */
#define MAX_PENDING 1024
/* Буфер приёма сокетов резолвера (proxy.c, dnsd_rcvbuf). */
#define DNSD_RCVBUF (1 << 20)
void dnsd_rcvbuf(int fd);
/* Место под секцию вопроса в ожидании: имя до 255 байт и тип с классом. */
#define DNSD_QKEEP 260
#define PENDING_IDX_BITS 10
#define PENDING_IDX_MASK ((1u << PENDING_IDX_BITS) - 1u)
#define PENDING_GEN_MASK (0xFFFFu >> PENDING_IDX_BITS)
#define PENDING_TTL_SEC 5

/* sockaddr_storage, not sockaddr_in: the listen socket is dual-stack, so a client can be
 * IPv6. See run_proxy's socket setup for why that matters. */
struct pending {
    /* Ни сокета, ни дескриптора: наверх ходит ОДИН постоянный сокет на весь процесс
     * (g_up_fd), а ответ к своему ожиданию привязывается переписанным номером транзакции —
     * см. pending_tag. Раньше на каждый пересланный запрос открывался свой сокет: socket +
     * connect + fcntl + send + epoll_ctl ADD на запрос и epoll_ctl DEL + close на ответ,
     * шесть системных вызовов и отдельная структура сокета в ядре — на пути КАЖДОГО запроса
     * из локальной сети. Замер: 19,1 мкс на запрос против 7,5. На mipsel, где системный
     * вызов дороже в разы, разница заметна на глаз при загрузке страницы (20-40 запросов). */
    /* Номер транзакции, с которым запрос пришёл ОТ КЛИЕНТА. Наверх уходит другой, наш, и в
     * ответе его надо вернуть на место: клиент сопоставляет ответ с запросом именно по нему. */
    uint16_t cli_id;
    /* Поколение слота: младшие биты номера транзакции — индекс слота, а старшие —
     * поколение. Без него запоздавший ответ на давно закрытое ожидание попал бы в чужой
     * слот, переиспользовавший тот же индекс. */
    uint8_t gen;
    int in_use;
    /* Клиенту уже ответили из быстрого пути: ответ upstream нужен только чтобы обновить
     * DNAT-карту и реальный адрес, отправлять его клиенту нельзя — второй ответ на тот же id
     * клиент в лучшем случае выбросит, а в худшем (другой адрес в A) примет за подмену. */
    int quiet;
    /* Результат матчинга, вычисленный на приёме запроса: -2 — вопрос не разобрался (ответ
     * пойдёт по полному пути), -1 — ни один канал не совпал, >=0 — номер канала. Ответ
     * upstream несёт то же имя вопроса, что и запрос, поэтому повторять разбор и матчинг в
     * ответе незачем — а для несовпавшего домена (подавляющее большинство трафика) это
     * снимает с ответа и parse_response, и проход по всем каналам. Действителен, только пока
     * rules_gen == g_rules_gen. */
    int hit;
    /* Полный набор совпавших каналов — тот же, что посчитал приём запроса (см.
     * dch_match_mask). Хранится рядом с `hit` по той же причине, по какой хранится `hit`:
     * ответ несёт то же имя, и второй проход по каналам ничего не узнаёт. */
    chm_t sets;
    unsigned rules_gen;
    /* Запрос наверх по TCP (номер в g_tcpu) или -1 — по UDP. Ответ по TCP приходит на свой
     * сокет, и датаграмма с тем же номером транзакции на сокет UDP этому ожиданию не ответ
     * (см. dns over TCP, struct tcpu в proxy.c). */
    int tcp_up;
    struct sockaddr_storage client;
    socklen_t client_len;
    /* Куда ушёл запрос наверх — только в режиме --upstream-origdst (см. g_origdst): ответ
     * принимается лишь от этого адреса. В обычном режиме сокет connect'нут к петле, и
     * сравнивать нечего. */
    union dnsd_sa up;
    /* Режим origdst: сокет пула, которым ушёл запрос, номер транзакции наверх (случайный, см.
     * g_txmap) и адрес, на который пришёл запрос, — с него обязан уйти ответ клиенту. */
    int up_fd;
    uint16_t txid;
    struct dnsd_local local;
    int have_local;
    /* Клиент для доли таблицы (pending_alloc, fakeip_client_key; 0 — петля, доли нет). Ставит
     * pending_alloc при выдаче места: вопрос этого места — его. */
    uint64_t ckey;
    time_t expire; /* CLOCK_MONOTONIC */
    uint32_t order; /* порядок выдачи внутри одной секунды */
    /* Запрос ушёл на апстрим со своим транспортом (dup.h): его порядковый номер (0 — нет), чтобы
     * запоздалый ответ на прежнее содержимое слота не принять за ответ на нынешнее; соединение
     * клиента TCP (номер и поколение), которому ответ уйдёт; и признак «ответ положить в кэш» с
     * апстримом ключа (номер настройки плюс один, 0 — прежний путь наверх). */
    uint32_t sec;
    int sconn;
    uint32_t sgen;
    uint8_t cput;
    unsigned cup;
    int64_t log_ms;     /* начало вопроса для журнала DEBUG; 0 — журнал был выключен */
    uint8_t cached;     /* ответ из кэша — для журнала */
    uint64_t cache_gen; /* table whose upstream index was used for this question */
    /* Имя вне правил ушло на сервер `dns.other`: не ответит — вопрос уходит прежним путём
     * (proxy.c, sec_done), а не SERVFAIL клиенту. */
    uint8_t oth;
    int64_t other_sent_ms;      /* старый ответ не снимает новую паузу dns.other */
    /* Вопрос клиента (секция вопроса без заголовка) и флаги opcode/RD/CD, EDNS и DO — чтобы ответить SERVFAIL, если
     * ответ сверху так и не пришёл (pending_fail в proxy.c): протухшее или вытесненное ожидание
     * прежде снималось молча, и клиент ждал свой таймаут (1-5 с), не зная, что спрашивать снова.
     * qlen 0 — вопрос не сохранён (не разобрался или длиннее места): тогда, как раньше, молча. */
    uint16_t qlen, udp_max;
    uint8_t qrd, cd, edns, dnssec_ok;
    uint8_t q[DNSD_QKEEP];
};

/* Сервер имён вне правил (`dns.other`, proxy.c): пауза после отказа и сколько вопросов ушло прежним
 * путём вместо него — для dns-log (dlog.c). */
extern struct dpause g_other_pause;
extern unsigned long g_other_fallback;
/* Имя своей сети: остаётся у DNS роутера и при `dns.other` (proxy.c). */
int name_local(const char *q);

extern struct pending g_pending[MAX_PENDING];
uint8_t pending_next_gen(const struct pending *p);
/* Место таблицы для вопроса клиента from (доля на клиента — proxy.c, PENDING_PER_CLIENT); NULL —
 * мест нет. pending_client_count — сколько мест клиента занято. */
struct pending *pending_alloc(const struct sockaddr_storage *from);
unsigned pending_client_count(uint64_t key);
/* Место занято / свободно — только через них: они ведут счёт мест клиента. */
void pending_take(struct pending *p);
void pending_drop(struct pending *p);
uint16_t pending_tag(const struct pending *p);


/* origdst.c */
int ct_origdst(const struct sockaddr_storage *cli, const struct dnsd_local *local,
               int lport, union dnsd_sa *out, uint32_t *mark, int *have_mark);

#endif
