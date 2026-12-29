/* Пул узлов выхода: N узлов подписки работают сразу, новые соединения делятся между ними, за каждым
 * узлом — своя слежка, и мёртвый заменяется следующим кандидатом без перезапуска процесса.
 *
 * ОТКУДА. Слежка за узлом жила в модуле VLESS (vlwatch.c) и держала ОДИН узел: потерян — проверить
 * остальных кандидатов и, если ответил другой, ВЫЙТИ, чтобы супервизор поднял процесс заново. Довод
 * был «сменить узел на ходу нельзя, каждое соединение несёт параметры своего узла». Довод верен ровно
 * наоборот: раз параметры узла берутся на КАЖДОЙ отправке, узел можно выбирать на каждое НОВОЕ
 * соединение, и соединения разных узлов живут в одном процессе рядом. Выход же стоил дорого: устройство
 * пропадало, соединения приложений оставались висеть до их таймаута (новый процесс их не знает), а
 * маршрут выхода демон привязывал заново.
 *
 * ГДЕ. Пул — обёртка дайлера (dialer.h), а не часть протокола: протоколу (VLESS, прокси) он не
 * меняет ничего — ctx его таблицы по-прежнему узел, только узел теперь свой у каждого соединения и
 * лежит в шапке сессии пула. Стеку пул отвечает на четыре необязательных вопроса таблицы (peer_of,
 * match, stale, lost), и стек про узлы не знает по-прежнему.
 *
 * СЛОТЫ. Активных узлов — `active` (ключ выхода, умолчание 1 — прежнее поведение одного узла).
 * Слот — место активного узла: узел (или пусто), жив ли, поколение. Поколение меняется, когда узел
 * слота признан мёртвым или заменён: соединения прежнего поколения стек сбрасывает (stale, RST
 * клиенту), а соединения живых слотов не трогаются. Кандидат занят, если он узел хоть одного слота —
 * два слота на одном узле не бывают.
 *
 * РАЗДАЧА (`by`, имена — как у `by` группы balance): connection — каждое новое соединение на
 * случайный живой слот; site — слот по хешу адреса назначения («сайт на одном узле»; слот мёртв —
 * следующий живой по кругу, и сайты живых слотов при этом не переезжают); site_client — по хешу пары
 * «клиент, адрес». Соединение остаётся на своём узле до конца. Адрес — тот, что в пакете: после fake-IP
 * это уже настоящий адрес сайта.
 *
 * ЗАПАСНЫЕ СВЯЗИ стека (DC_PRECONNECT) — к своему узлу: запасная наполняется к живым слотам по кругу,
 * а берёт её соединение, которому годится её узел (match): при connection — любое (соединение
 * переезжает на узел запасной, раз выбор был случайным), при site — только того же слота. Связь к узлу,
 * который больше не активен, выбрасывается.
 *
 * СЛЕЖКА — та же мера и тот же ритм, что у прежней слежки vlwatch.c, только на каждый слот. Мера —
 * проверка узла протоколом (у VLESS — vless_probe: соединение, TLS/Reality, запрос через узел и
 * первый байт ответа), та же, по которой узел выбран при подъёме: down и up меряются одной линейкой.
 * Исходы соединений живого трафика приговором НЕ служат, они только зовут проверку раньше срока: пачка
 * SYN при открытии страницы отказывает вся разом на одной потере пакетов, а удачное рукопожатие не
 * говорит, что узел пропускает трафик дальше себя. SYN-ACK клиенту стек отдаёт сам, до рукопожатия с
 * узлом, поэтому проба TCP сторожа через устройство узла не мерит — жив ли узел, знает только клиент:
 *   - живой узел проверяется раз в `interval` (умолчание 60 с); неудача — повтор через 3 с, две
 *     подряд — узел мёртв (после обрыва связи по порогу молчания хватает одной: узел и так молчал
 *     дольше порога);
 *   - раньше срока проверку зовут: три отказа установления связи подряд (как прежде) и ОБРЫВ живого
 *     соединения ядром (lost): порог молчания `silence` (stack.c, node_sock_silence) — отправленное
 *     узлу не подтверждено или узел не ответил на проверку keepalive дольше порога. Это и есть узел,
 *     умерший под длинной закачкой или звонком: новых соединений нет, и прежде его замечала только
 *     плановая проверка — до минуты;
 *   - мёртвый узел: соединения слота — в сброс (поколение), и сразу поиск замены среди свободных
 *     кандидатов по порядку предпочтения. Нашёлся — слот на новом узле. Не нашёлся — круг через 15 с:
 *     прежний узел стартует первым в общей гонке со свободными; с каждым пустым кругом вдвое дольше, до 30 с.
 *     Пустой слот (кандидатов при подъёме ответило меньше `active`) ищет узел тем же кругом.
 *
 * ДЕМОНУ — как прежде (evline.h): up с dev и watch, когда устройство поднято; down с причиной, когда
 * живых слотов не осталось (не раньше первой неудачной попытки замены — иначе выход мигал бы на каждой
 * замене, которая удаётся за доли секунды); снова up, когда живой нашёлся. И новое событие `active`
 * — номера активных живых узлов через запятую (поле nodes): демон показывает их в `helper`. Файл
 * состояния <tag>-<выход> (status, diag) — тем же составом, с именами; пишется на перемене, а не по
 * таймеру: флеш телефона.
 *
 * Без демона трубы нет, а слежка всё равно идёт: замена узла и сброс соединений нужны и там.
 *
 * САМЫЕ БЫСТРЫЕ (`pick: latency`, решение владельца 2026-10-12 — «самый быстрый, не держа кучу
 * интерфейсов»). Узлы подписки — в одном туннеле и одном устройстве, выбор — замером, как у url-test
 * sing-box и Mihomo: раз в `interval` (умолчание POOL_LAT_INTERVAL_S) отдельный поток меряет всех
 * кандидатов той же проверкой узла (соединение, рукопожатие, запрос через узел, первый байт ответа —
 * время проверки целиком), по PL_LAT_PAR разом. Соединение проверки разовое: в покое к узлам ничего
 * не открыто. Слоты затем пересаживаются на самых быстрых: узел слота меняется, только если свободный
 * кандидат быстрее его больше чем на допуск (`tolerance`, умолчание 50 мс) или узел слота не ответил.
 * Сброс соединений привязан к смерти УЗЛА, а не к смене узла слота (pl_stale, dead_at): при пересадке
 * соединения прежнего узла доживают на нём (сессия держит свой узел), а новые идут на быстрый —
 * пересадка соединений не рвёт. Поколение слота при пересадке новое: запасные связи, серии отказов и
 * обрывы прежнего узла новому не приписываются (match, seen, lost).
 * Замена мёртвого узла берёт кандидатов по последнему замеру (быстрые первыми, без замера — по
 * порядку, не ответившие — последними).
 *
 * ОЦЕНКА УЗЛА — НЕ ОДИН ЗАМЕР. Узел мерится PL_LAT_SAMPLES раз, все пробы круга идут разом (потоков
 * PL_LAT_PAR на каждую пробу), поэтому круг по времени прежний: самая долгая проба — те же восемь
 * секунд. Из ответивших считаются среднее, джиттер (среднее отклонение от среднего) и доля потерь, а
 * оценка — среднее + 2 · джиттер + 1000 мс · доля потерь (latscore.h, docs/spec-v2.md). Допуск
 * `tolerance` — в единицах оценки. Узел, не ответивший ни разу, — мёртв (-1), как прежде.
 *
 * СТРАНА УЗЛА. В файл состояния — заявленная страна первого активного узла (флаг в имени, поле
 * node_cc) и, после проверки выхода (geo.c), фактическая (geo_cc). Проверка — один запрос через
 * устройство туннеля на подъём и на смену узла, поток pl_geo_thread; в пуле проверочный сокет
 * закрепляется за конкретным живым слотом. Эти поля читает сторож групп
 * (daemon/fogroup.c) для only и exclude группы.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/random.h>

#include "pool.h"
#include "evline.h"
#include "jsonw.h"
#include "platform.h"
#include "transport.h"
#include "thrstack.h"
#include "nodesel.h"
#include "geo.h"
#include "latscore.h"
#include "peerpath.h"
#include "watchretry.h"
#include "log.h"
#include "../proto/whyen.h"
#undef LOG_COMP
#define LOG_COMP LC_TUNNEL

/* Имя раздачи `by` для status и описания. Своя копия трёх строк kinds/group.c (group_by_name), а не
 * вызов: стек живёт и в библиотеке-плагине net1, которая с реестром видов ядра не связана
 * (build/sources.mk, «РАСКЛАДКА 2.1»). Порядок — enum раздачи группы (spec.h). */
/* Файл состояния, заданный помощником плагина (pool_set_status_path); NULL — прежнее место. */
static char *g_status_path;

void pool_set_status_path(const char *path) {
    free(g_status_path);
    g_status_path = path && *path ? strdup(path) : NULL;
}

static const char *pl_by_name(int b) {
    static const char *const N[] = { "connection", "site", "site_client" };
    return b >= 0 && (size_t)b < sizeof(N) / sizeof(N[0]) ? N[b] : "connection";
}

/* geo.c — только там, где есть TLS (libsteer, телефон): стенды пула без него собираются, и проверки
 * страны у них нет. */
extern __typeof__(geo_trace_exit) geo_trace_exit __attribute__((weak));


#define PL_CONFIRM_S   3
#define PL_RETRY_S     15
#define PL_RETRY_MAX_S 30
#define PL_STREAK      3
/* Проверок, прошедших подряд при том, что живые соединения так и не открылись (каждая — после
 * PL_STREAK отказов подряд), после которых узел всё равно мёртв. */
#define PL_UNPROVEN    2
#define PL_TIMEOUT_S   8
#define PL_HEAP_MIN    1024
/* Обрыв соединения зовёт проверку не чаще, чем раз в столько: обрывы приходят пачкой (все соединения
 * умершего узла рвутся по одному сроку), а проверке хватает одной. */
#define PL_LOST_GAP_MS 5000
/* pick: latency — проверок кандидатов разом (на каждую пробу круга) и проб на узел за круг (latscore.h). */
#define PL_LAT_PAR     4
#define PL_LAT_SAMPLES LAT_SAMPLES
/* Повтор проверки страны после неудачи, с (переменная — стенд ставит ноль). */
#define PL_GEO_RETRY_S 20
static int g_geo_retry_s = PL_GEO_RETRY_S;
static struct peer_watch g_peerwatch = { .fd = -1, .wake = -1 };

/* Шапка сессии пула; за ней, с отступом PL_HDR, — сессия протокола. 128: ключ потока несёт адреса IPv6. */
struct pl_sess {
    const void *node;           /* узел соединения; NULL — запасная, ещё ничья */
    unsigned gen;               /* поколение слота на момент выбора */
    unsigned ep;                /* счёт смертей узлов на момент выбора (pl_stale) */
    int slot;                   /* -1 — нет */
    int nidx;                   /* индекс узла node; -1 — нет */
    uint8_t retry_spare;              /* запасная закрыта или не открылась */
    uint8_t udp, opened, trace;        /* flow_open был, k — его ключ */
    struct flow_key k;
};
#define PL_HDR 128
_Static_assert(sizeof(struct pl_sess) <= PL_HDR, "шапка сессии пула больше отступа");
#define INNER(s) ((void *)((unsigned char *)(s) + PL_HDR))
#define CINNER(s) ((const void *)((const unsigned char *)(s) + PL_HDR))

struct pl_slot {
    struct exit_sample geo;
    unsigned geo_gen;
    int geo_index, geo_attempts;
    int node;                   /* индекс узла; -1 — пусто */
    int up;                     /* жив: новые соединения идут сюда */
    unsigned gen;
    int fails;                  /* неудачных проверок подряд */
    int streak;                 /* отказов установления подряд */
    int unproven;               /* проверок, прошедших после серии отказов, без удачного соединения между */
    unsigned rx_at;             /* время последней доставки, мс (mod 2^32); под mu */
    int rx_check;               /* 0 — нет health-пробы, 1 — идёт, 2 — за это время доставлены данные */
    struct peer_path path;
    int replace_now;            /* потеря маршрута: первый круг без прежнего узла */
    int degraded;               /* транспорт отвечает, цели не подтверждены */
    int kick;                   /* проверить сейчас */
    int lost;                   /* позвал обрыв связи по порогу молчания: одной неудачи хватит */
    uint64_t due;               /* срок следующей проверки, мс CLOCK_MONOTONIC */
    uint64_t retry;             /* пауза круга мёртвого или пустого слота, с */
    uint64_t quick_retry_ms;    /* текущая пауза после отказа узла VLESS */
    uint64_t event_after;       /* предел пробуждений от восстановления маршрута */
    unsigned recovery_attempts;
    unsigned route_epoch;       /* изменение пути во время круга восстановления */
    uint64_t checked_at;        /* когда проверялся в последний раз */
};

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int *heap;                  /* [n] slot IDs, then [n] inverse positions; optional, under mu */
    uint64_t recover_after;     /* общий минимальный интервал запуска кругов */
    uint64_t wait_due;          /* absolute monotonic deadline while the single watcher sleeps */
    struct pool_cfg cf;
    struct pool_watch_extensions watch;
    const struct dialer_ops *in;
    struct pl_slot *slot;
    int *live;                  /* индексы живых слотов по возрастанию; всё под mu */
    int live_valid, live_n, first_assigned;
    int n;                      /* слотов: active, но не больше кандидатов */
    unsigned rr;                /* круг запасных связей */
    int said_up;                /* -1: явный узел ждёт первого приговора, 0: down, 1: up; g_pub_mu */
    int initial_pending;        /* слот доступен для трафика, но ещё не проверен; g_pl.mu */
    int watch_failed;           /* нет потока слежки — не обещать watch; g_pub_mu */
    char why[256];              /* причина последней неудачной проверки — для down; под mu */
    char dev[16];
    /* Снимок номеров УЗЛОВ в порядке слотов, под g_pub_mu. Для обычного пула куча не нужна. */
    int pub_small[64], *pub_large, pub_n; /* pub_n == -1: полного снимка ещё нет */
    int oom_count;              /* нет памяти на снимок: сказали incomplete, повторить на проверке */
    int state_pending;          /* файл не заменён целиком, не считать его записанным */
    int *lat;                   /* pick: latency — оценка узла по последнему кругу, мс; -1 не ответил, -2 не мерили */
    int *smp;                   /* пробы круга: lat_n * PL_LAT_SAMPLES, мс; -1 — проба не прошла */
    struct pl_lstat { int ms, jitter, loss; } *lst;    /* среднее, джиттер (мс) и потери (%) узла */
    size_t lat_n;               /* по индексу узла: наибольший кандидат + 1 */
    size_t lat_next;            /* следующий кандидат замера (sel) — общий для потоков замера */
    unsigned *dead_at;          /* по индексу узла (lat_n): счёт deaths, когда узел признан мёртвым */
    unsigned deaths;            /* смертей узлов всего */
    unsigned lat_round;         /* кругов замера: файл состояния переписывается и по ним */
    unsigned health_ver, sig_health; /* состояние целей, под mu / g_pub_mu соответственно */
    unsigned sig_round;         /* круг замера, уже записанный в файл */
    /* Проверка страны выхода (geo.c): для какого узла сделана и что вышло. */
    int geo_busy;               /* поток проверки жив */
    int geo_slot, geo_seen;
    unsigned short geo_port; /* локальный порт зарезервирован сокетом HTTPS до connect */
    unsigned geo_ver, sig_geo;  /* результат менялся / уже записан в файл */
} g_pl = { .mu = PTHREAD_MUTEX_INITIALIZER };

static const void *pl_node(int i) {
    return (const unsigned char *)g_pl.cf.nodes + (size_t)i * g_pl.cf.stride;
}

/* Последний замер узла, мс; -1 — не ответил, -2 — не мерили. Под g_pl.mu или g_scores_mu. */
static int pl_lat_of(int node) {
    return node >= 0 && (size_t)node < g_pl.lat_n ? g_pl.lat[node] : -2;
}

static uint64_t pl_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

/* ---- раздача ---------------------------------------------------------------------------------- */

static uint32_t pl_mix(uint32_t h) {
    h ^= h >> 16;
    h *= 0x7feb352du;
    h ^= h >> 15;
    h *= 0x846ca68bu;
    h ^= h >> 16;
    return h;
}

/* Случайное на поток цикла: равномерность «поровну» не требует криптостойкости. */
static unsigned pl_rand(void) {
    static __thread uint32_t x;
    if (!x) {
        if (getrandom(&x, sizeof x, GRND_NONBLOCK) != (ssize_t)sizeof x || !x)
            x = (uint32_t)pl_now_ms() ^ (uint32_t)getpid() ^ 0x9e3779b9u;
        if (!x) x = 1;
    }
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

/* Назначение узла слоту и его доступность после запуска менять только здесь, под mu.
 * Пока состав не менялся, все новые соединения используют тот же индекс. */
static void pl_slot_set(struct pl_slot *sl, int node, int up) {
    g_pl.live_valid = 0;
    sl->node = node;
    sl->up = up;
}

static void pl_index_live(void) {
    g_pl.live_n = 0;
    g_pl.first_assigned = -1;
    for (int i = 0; i < g_pl.n; i++) {
        if (g_pl.slot[i].node < 0) continue;
        if (g_pl.first_assigned < 0) g_pl.first_assigned = i;
        if (g_pl.slot[i].up) g_pl.live[g_pl.live_n++] = i;
    }
    g_pl.live_valid = 1;
}

/* First live slot at or after at, wrapping to the first. Valid, nonempty index; under mu. */
static int pl_live_from(int at, int nl) {
    int lo = 0, hi = nl;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (g_pl.live[mid] < at) lo = mid + 1;
        else hi = mid;
    }
    return g_pl.live[lo == nl ? 0 : lo];
}

/* Слот нового соединения по раздаче. Под замком. -1 — ни у одного слота нет узла. Живых нет — мёртвый
 * слот с узлом: соединение откажет быстро (RST), а выход к этому времени уже в отказе у демона. */
static int pl_pick(const struct flow_key *k) {
    if (!g_pl.live_valid) pl_index_live();
    int nl = g_pl.live_n;
    if (!nl) return g_pl.first_assigned;
    if (g_pl.cf.by == POOL_BY_CONNECTION || !k) return g_pl.live[pl_rand() % (unsigned)nl];
    /* IPv6: слова адреса сворачиваются исключением в одно число, дальше хэш тот же. */
    uint32_t sa = k->src, da = k->dst;
    if (k->v6) {
        uint32_t w[8];
        memcpy(w, k->src6, 16);
        memcpy(w + 4, k->dst6, 16);
        sa = w[0] ^ w[1] ^ w[2] ^ w[3];
        da = w[4] ^ w[5] ^ w[6] ^ w[7];
    }
    uint32_t h = g_pl.cf.by == POOL_BY_SITE_CLIENT ? pl_mix(sa * 0x9e3779b1u) ^ da : da;
    int at = (int)(pl_mix(h) % (uint32_t)g_pl.n);
    /* Слот сайта мёртв или пуст — следующий живой по кругу: сайты живых слотов остаются на месте. */
    if (g_pl.slot[at].node >= 0 && g_pl.slot[at].up) return at;
    return pl_live_from(at, nl);
}

static void pl_bind(struct pl_sess *s, int slot) {
    s->retry_spare = 0;
    s->slot = slot;
    s->node = slot >= 0 ? pl_node(g_pl.slot[slot].node) : NULL;
    s->gen = slot >= 0 ? g_pl.slot[slot].gen : 0;
    s->nidx = slot >= 0 ? g_pl.slot[slot].node : -1;
    s->ep = g_pl.deaths;
}

/* ---- слежка: события и файл состояния -------------------------------------------------------- */

static void pl_up_event(void) {
    if (g_pl.watch_failed) {
        evline_emit("up", "dev", EVLINE_STR, g_pl.dev, (const char *)NULL);
        return;
    }
    if (g_pl.dev[0])
        evline_emit("up", "watch", EVLINE_INT, 1L, "dev", EVLINE_STR, g_pl.dev, (const char *)NULL);
    else
        evline_emit("up", "watch", EVLINE_INT, 1L, (const char *)NULL);
}

/* down с причиной проверки — обрезанной по границе знака UTF-8 так, чтобы запись влезла в
 * EVLINE_WRITE_MAX (EVLINE_WRITE_MAX — 480 байт, evline.c, и каждый байт вне ASCII идёт в ней шестью знаками \u00XX:
 * кириллицы влезает меньше восьмидесяти байт; длиннее — событие потерялось бы целиком). */
#define PL_WHY_ESC 440
static void pl_down_event(const char *why) {
    char w[160];
    size_t n = 0, esc = 0;
    for (const unsigned char *s = (const unsigned char *)why; *s && n + 1 < sizeof(w); ) {
        size_t len = *s >= 0xF0 ? 4 : *s >= 0xE0 ? 3 : *s >= 0xC0 ? 2 : 1;
        size_t cost = 0, k;
        for (k = 0; k < len && s[k]; k++)
            cost += s[k] >= 0x80 || s[k] < 0x20 ? 6 : (s[k] == '"' || s[k] == '\\') ? 2 : 1;
        if (k < len || n + len + 1 > sizeof(w) || esc + cost > PL_WHY_ESC) break;
        memcpy(w + n, s, len);
        n += len;
        esc += cost;
        s += len;
    }
    w[n] = '\0';
    evline_emit("down", "why", EVLINE_STR, w[0] ? w : "узел не отвечает", (const char *)NULL);
}

static void pl_geo_kick(void);

/* Страна узла по флагу в его имени: 1 — есть (cc — две буквы). */
static int pl_node_cc(int node, char cc[3]) {
    return node_cc(g_pl.cf.proto->name(pl_node(node)), cc);
}

/* Состав и здоровье выхода — демону и в файл состояния, только на перемене. Не под замком слотов:
 * читает слоты под ним сам.
 *
 * Зовут её несколько потоков (слежка, проверка страны, замер, подъём), и целиком она идёт под своим
 * замком g_pub_mu: снимок слотов, решение «сказать up или down» по said_up и само событие — одно
 * целое. Без него поток со снимком «живых нет», взятым ДО того, как другой поток вернул узел и сказал
 * up, говорил down поверх — и демон держал выход в отказе при живом узле: удачная проверка живого
 * узла публикации не зовёт, и поправить это было некому до следующей перемены (снаружи это видно как
 * «туннель отвечает, а выход выключен», панель перезапускала службу). */
static pthread_mutex_t g_pub_mu = PTHREAD_MUTEX_INITIALIZER;
/* The sampler writes computed scores while holding scores_mu then g_pl.mu.
 * Flow selection reads under g_pl.mu; file output reads under scores_mu. Never
 * wait for publication or scores_mu with the flow lock held. Raw probe samples
 * remain independent and may be collected during status formatting. */
static pthread_mutex_t g_scores_mu = PTHREAD_MUTEX_INITIALIZER;
static void pl_publish_locked(void);
static void pl_publish(void) {
    pthread_mutex_lock(&g_pub_mu);
    pl_publish_locked();
    pthread_mutex_unlock(&g_pub_mu);
}

/* На удачной проверке поправить down или повторить незавершённую публикацию. В обычном случае
 * не собираем снимок и не пишем файл. Путь открытия соединения сюда вовсе не заходит. */
static void pl_publish_if_down(void) {
    pthread_mutex_lock(&g_pub_mu);
    if (g_pl.said_up != 1 || g_pl.oom_count || g_pl.state_pending) pl_publish_locked();
    pthread_mutex_unlock(&g_pub_mu);
}

/* Поле nodes всегда ПОЛНОЕ; "" значит ровно ноль живых. Когда CSV не помещается с обрамлением
 * или нет снимка из-за OOM, nodes отсутствует. Новый читатель сбрасывает прежний список и хранит
 * count до следующего полного active; прежний читатель маркер пропускает (его список устаревает).
 * Полный файл не ограничен трубой. Ни размер сообщения, ни OOM не меняют здоровье выхода. */
static void pl_active_incomplete(int ni) {
    evline_emit("active", "incomplete", EVLINE_INT, 1L, "count", EVLINE_INT, (long)ni, (const char *)NULL);
}

static void pl_active_event(const int *idx, int ni) {
    if (!evline_enabled()) return;
    /* Только десятичные цифры и запятые: evline_emit ничего в CSV не экранирует. */
    char nodes[EVLINE_LINE_MAX - (sizeof("{\"ev\":\"active\",\"nodes\":\"\"}\n") - 1) + 1];
    if ((size_t)ni > sizeof nodes / 2) { pl_active_incomplete(ni); return; } /* даже однозначные не влезут */
    size_t n = 0;
    nodes[0] = '\0';
    for (int i = 0; i < ni; i++) {
        int k = snprintf(nodes + n, sizeof nodes - n, "%s%d", i ? "," : "", idx[i]);
        if (k < 0 || (size_t)k >= sizeof nodes - n) { pl_active_incomplete(ni); return; }
        n += (size_t)k;
    }
    evline_emit("active", "nodes", EVLINE_STR, nodes, (const char *)NULL);
}

/* Под mu, только для слота нынешнего поколения. */
static void pl_degraded(struct pl_slot *sl, int val) {
    if (sl->degraded == val) return;
    sl->degraded = val;
    g_pl.health_ver++;
}

static void pl_publish_locked(void) {
    char why[sizeof g_pl.why];
    pthread_mutex_lock(&g_pl.mu);
    if (!g_pl.live_valid) pl_index_live();
    /* Setup-time watch index, not a health verdict. Omit for small pools. */
    const char *watch_index = g_pl.n < PL_HEAP_MIN ? NULL : (g_pl.heap ? "heap" : "scan");
    unsigned health = g_pl.health_ver;
    int pending = g_pl.initial_pending;
    int ni = pending ? 0 : g_pl.live_n, moved = ni != g_pl.pub_n, target_miss = 0;
    if (g_pl.watch.health) for (int i = 0; i < g_pl.live_n; i++)
        target_miss += g_pl.slot[g_pl.live[i]].degraded;
    int *idx = g_pl.pub_large ? g_pl.pub_large : g_pl.pub_small;
    if (!g_pl.pub_large && (size_t)ni > sizeof g_pl.pub_small / sizeof *idx)
        idx = g_pl.pub_large = malloc((size_t)g_pl.n * sizeof *idx);
    if (idx) {
        for (int i = 0; i < ni; i++) {
            int node = g_pl.slot[g_pl.live[i]].node;
            if (!moved && idx[i] == node) continue;
            idx[i] = node;
            moved = 1;
        }
    }
    if (!pending && !ni && g_pl.said_up) memcpy(why, g_pl.why, sizeof why);
    pthread_mutex_unlock(&g_pl.mu);

    /* A first confirmed failure has the same empty active list as the pending
     * snapshot. Rewrite the file even though no slot number changed. */
    int first_down = !pending && !ni && g_pl.said_up < 0;
    if (ni && g_pl.said_up != 1) {
        g_pl.said_up = 1;
        pl_up_event();
    } else if (!pending && !ni && g_pl.said_up) {
        g_pl.said_up = 0;
        pl_down_event(why);
    }
    if (!idx) {
        if (!g_pl.oom_count) log_warn("out of memory for the active node snapshot, will publish it again");
        if (ni != g_pl.oom_count) pl_active_incomplete(ni);
        g_pl.oom_count = ni;
        g_pl.pub_n = -1;        /* даже возврат к прежнему составу должен снять incomplete */
        return;
    }
    g_pl.oom_count = 0;
    g_pl.pub_n = ni;
    unsigned round = __atomic_load_n(&g_pl.lat_round, __ATOMIC_RELAXED);
    /* Изменился состав — измерить только новые поколения живых слотов. */
    if (moved && ni) pl_geo_kick();
    unsigned gver = __atomic_load_n(&g_pl.geo_ver, __ATOMIC_ACQUIRE);
    if (!moved && !first_down && !g_pl.state_pending && round == g_pl.sig_round && gver == g_pl.sig_geo && health == g_pl.sig_health) return;
    g_pl.sig_round = round;
    g_pl.sig_health = health;
    g_pl.sig_geo = gver;
    if (moved) pl_active_event(idx, ni);

    /* Файл состояния одной строкой: {"pid","up","node","want","slots","by","active":[{"index","name"}]}
     * (pick: latency — ещё "pick" и "latency")
     * и поля протокола (extra). up — есть живой узел; node — имя первого активного (прежнее поле
     * файла proxy-*: один узел); want — сколько просили (active), slots — сколько держим (не больше
     * кандидатов). Верен, пока жив pid (как у hy2-*): kill -9 убрать за собой не даст. */
    if (!g_pl.cf.out || !g_pl.cf.proto->tag) return;
    g_pl.state_pending = 1;
    char path[4096], tmp[4200];
    if (g_status_path) snprintf(path, sizeof path, "%s", g_status_path);
    else snprintf(path, sizeof path, "%s/%s-%.32s", steer_state_dir(), g_pl.cf.proto->tag, g_pl.cf.out);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "{\"pid\":%ld,\"up\":%s,\"node\":", (long)getpid(), ni ? "true" : "false");
    jsonw_str(f, ni ? g_pl.cf.proto->name(pl_node(idx[0])) : "");
    if (pending) fputs(",\"health_pending\":true", f);
    if (target_miss) fprintf(f, ",\"target_unconfirmed_slots\":%d", target_miss);
    /* Страна первого активного узла: node_cc — по флагу в имени (обещание продавца), geo_cc — какую
     * видят сайты через выход (проверка geo.c; для этого узла, а не для прежнего), geo_failed —
     * проверка не вышла, geo_mismatch — они разошлись. Поля аддитивны: прежний читатель их пропускает. */
    if (ni) {
        char ncc[3];
        int has = pl_node_cc(idx[0], ncc);
        if (has) fprintf(f, ",\"node_cc\":\"%s\"", ncc);
    }
    fputs(",\"exits\":[",f);
    int emitted = 0;
    for (int i = 0; i < ni; i++) {
        pthread_mutex_lock(&g_pl.mu);
        if (!g_pl.live_valid) pl_index_live();
        struct pl_slot *sl = i < g_pl.live_n ? &g_pl.slot[g_pl.live[i]] : NULL;
        int valid = sl && sl->node == idx[i] && sl->geo_index == sl->node && sl->gen == sl->geo_gen;
        struct exit_sample obs = valid ? sl->geo : (struct exit_sample){0};
        pthread_mutex_unlock(&g_pl.mu);
        if (!obs.at) continue;
        fprintf(f,"%s{\"node\":",emitted++ ? "," : ""); jsonw_str(f,g_pl.cf.proto->name(pl_node(idx[i])));
        fprintf(f,",\"ip\":\"%s\",\"cc\":\"%s\",\"at\":%lld}",obs.ip,obs.cc,obs.at);
    }
    fputc(']',f);
    if (ni) {
        pthread_mutex_lock(&g_pl.mu);
        if (!g_pl.live_valid) pl_index_live();
        struct pl_slot *sl = g_pl.live_n ? &g_pl.slot[g_pl.live[0]] : NULL;
        int valid = sl && sl->node == idx[0] && sl->geo_index == sl->node && sl->geo_gen == sl->gen;
        struct exit_sample obs = valid ? sl->geo : (struct exit_sample){0};
        int failed = valid && sl->geo_attempts >= 2 && !obs.at;
        pthread_mutex_unlock(&g_pl.mu);
        if (obs.at) {
            char ncc[3];
            fprintf(f,",\"geo_cc\":\"%s\",\"geo_ip\":\"%s\",\"geo_at\":%lld",obs.cc,obs.ip,obs.at);
            if (pl_node_cc(idx[0],ncc) && strcmp(ncc,obs.cc)) fputs(",\"geo_mismatch\":true",f);
        } else if (failed) fputs(",\"geo_failed\":true",f);
    }
    if (watch_index) fprintf(f, ",\"watch_index\":\"%s\"", watch_index);
    if (g_pl.cf.proto->extra) fprintf(f, ",%s", g_pl.cf.proto->extra);
    fprintf(f, ",\"want\":%d,\"slots\":%d,\"by\":\"%s\",\"active\":[", g_pl.cf.active, g_pl.n,
            pl_by_name(g_pl.cf.by));
    for (int i = 0; i < ni; i++) {
        fprintf(f, "%s{\"index\":%d,\"name\":", i ? "," : "", idx[i]);
        jsonw_str(f, g_pl.cf.proto->name(pl_node(idx[i])));
        char acc[3];
        if (pl_node_cc(idx[i], acc)) fprintf(f, ",\"cc\":\"%s\"", acc);
        fputc('}', f);
    }
    fputc(']', f);
    if (g_pl.cf.pick == POOL_PICK_LATENCY) {
        /* Последний замер кандидатов: {"<индекс узла>": мс}, -1 — не ответил; не мерили — нет.
         * Объект, а не список с "index": по "index" diag считает активные узлы (tunpool.h). */
        fputs(",\"pick\":\"latency\",\"latency\":{", f);
        int first = 1;
        pthread_mutex_lock(&g_scores_mu);
        for (size_t k = 0; k < g_pl.cf.sel_n; k++) {
            int c = g_pl.cf.sel[k], l = pl_lat_of(c);
            if (l == -2) continue;
            fprintf(f, "%s\"%d\":%d", first ? "" : ",", c, l);
            first = 0;
        }
        fputc('}', f);
        /* Из чего сложена оценка: среднее и джиттер ответивших проб (мс) и потери (%) по узлам;
         * samples — проб на узел за круг. */
        fprintf(f, ",\"lat_stat\":{\"samples\":%d,\"nodes\":{", PL_LAT_SAMPLES);
        first = 1;
        for (size_t k = 0; k < g_pl.cf.sel_n; k++) {
            int c = g_pl.cf.sel[k];
            if (pl_lat_of(c) == -2) continue;
            fprintf(f, "%s\"%d\":{\"ms\":%d,\"jitter\":%d,\"loss\":%d}", first ? "" : ",", c,
                    g_pl.lst[c].ms, g_pl.lst[c].jitter, g_pl.lst[c].loss);
            first = 0;
        }
        pthread_mutex_unlock(&g_scores_mu);
        fputs("}}", f);
    }
    /* diag ядра для этого выхода (steer-api.md, 2.3): строки протокола и своя — сколько узлов держим. */
    fputs(",\"diag\":[", f);
    int dn = 0;
    if (g_pl.cf.diag && *g_pl.cf.diag) { fputs(g_pl.cf.diag, f); dn = 1; }
    if (g_pl.cf.active > 1) {
        char what[160], hint[400];
        snprintf(what, sizeof what, "выход %.40s: активных узлов %d из %d", g_pl.cf.out, ni, g_pl.cf.active);
        if (g_pl.n < g_pl.cf.active)
            snprintf(hint, sizeof hint, "кандидатов в подписке всего %d — больше узлов сразу держать нечем; "
                     "уменьшите active или расширьте nodes", g_pl.n);
        else
            snprintf(hint, sizeof hint, "остальные кандидаты не отвечают — клиент ищет им замену сам; какие "
                     "узлы живы, покажет steer %s-probe %.40s", g_pl.cf.proto->tag, g_pl.cf.out);
        fprintf(f, "%s{\"id\":\"nodes\",\"verdict\":\"%s\",\"what\":", dn ? "," : "",
                ni >= g_pl.cf.active ? "ok" : "warn");
        jsonw_str(f, what);
        fputs(",\"why\":", f);
        jsonw_str(f, ni >= g_pl.cf.active ? "" : hint);
        fputc('}', f);
    }
    fputs("]}\n", f);
    int failed = ferror(f);
    if (fclose(f) != 0 || failed || rename(tmp, path) != 0) { unlink(tmp); return; }
    g_pl.state_pending = 0;
    /* Помощник плагина говорит ядру, что файл состояния переписан (событие state, steer-api.md 2.2). */
    if (g_status_path) evline_emit("state", (const char *)NULL);
}

/* ---- проба кандидатов наперегонки (pool.h) ------------------------------------------------------ */

struct race_ctx {
    pthread_mutex_t mu;
    pthread_cond_t cv;                  /* на CLOCK_MONOTONIC: ждём срока следующего старта */
    size_t running;
    int *ids;
    int (*probe)(void *arg, int id, char *why, size_t why_n);
    void (*on_fail)(void *arg, int id, const char *why);
    void *arg;
    /* Только до выбора победителя, под mu: claim_arg нужен лишь до возврата из гонки. */
    int (*claim)(void *, int);
    void *claim_arg;
    int winner;                         /* id победителя; -1 — пока нет */
    char why[256];
    int refs;                           /* вызывающий и каждый поток пробы */
};

struct race_job { struct race_ctx *rc; size_t k; };

static void race_unref(struct race_ctx *rc) {
    pthread_mutex_lock(&rc->mu);
    int last = --rc->refs == 0;
    pthread_mutex_unlock(&rc->mu);
    if (!last) return;
    pthread_cond_destroy(&rc->cv);
    pthread_mutex_destroy(&rc->mu);
    free(rc->ids);
    free(rc);
}

static void race_probe_one(struct race_ctx *rc, int id) {
    char why[256];
    why[0] = '\0';
    uint64_t t0 = pl_now_ms();
    int ok = rc->probe(rc->arg, id, why, sizeof why) == 0;
    pthread_mutex_lock(&rc->mu);
    rc->running--;
    if (ok && rc->winner < 0) {
        if (!rc->claim || rc->claim(rc->claim_arg, id)) {
            rc->winner = id;
            snprintf(rc->why, sizeof rc->why, "%s", why);
        } else {
            snprintf(rc->why, sizeof rc->why, "узел уже занят другим слотом");
        }
    } else if (!ok && rc->winner < 0) {
        snprintf(rc->why, sizeof rc->why, "%s", why);
    }
    pthread_cond_broadcast(&rc->cv);
    pthread_mutex_unlock(&rc->mu);
    log_debug("node #%d checked: %s, %lld ms", id, ok ? "ok" : why_en(why), (long long)(pl_now_ms() - t0));
    if (!ok && rc->on_fail) rc->on_fail(rc->arg, id, why);
}

static void *race_thread(void *p) {
    struct race_job *j = p;
    struct race_ctx *rc = j->rc;
    int id = rc->ids[j->k];
    free(j);
    race_probe_one(rc, id);
    race_unref(rc);
    return NULL;
}

static uint64_t race_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static int race_first(const struct pool_race *r, char *why, size_t why_n,
                      int (*claim)(void *, int), void *claim_arg) {
    if (why_n) why[0] = '\0';
    if (!r->n) return -1;
    struct race_ctx *rc = calloc(1, sizeof(*rc));
    if (rc && r->n <= SIZE_MAX / sizeof(*rc->ids)) rc->ids = malloc(r->n * sizeof(*rc->ids));
    if (!rc || !rc->ids) {
        if (why_n) snprintf(why, why_n, "нет памяти для гонки проверок");
        free(rc);
        return -1;
    }
    memcpy(rc->ids, r->ids, r->n * sizeof(*rc->ids));
    pthread_mutex_init(&rc->mu, NULL);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&rc->cv, &ca);
    pthread_condattr_destroy(&ca);
    rc->probe = r->probe;
    rc->on_fail = r->on_fail;
    rc->arg = r->arg;
    rc->claim = claim;
    rc->claim_arg = claim_arg;
    rc->winner = -1;
    rc->refs = 1;
    int stagger = r->stagger_ms > 0 ? r->stagger_ms : POOL_RACE_STAGGER_MS;
    size_t par = r->max_par > 0 ? (size_t)r->max_par : POOL_RACE_PAR;

    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, thread_stack(512 * 1024));      /* как у слежки: соединение на стеке */
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    uint64_t next = 0;
    pthread_mutex_lock(&rc->mu);
    /* Одна неудача запуска не держит следующий старт. Но не откладываем реальную
     * пробу пропущенного до конца длинной подписки: смотрим вперёд на один старт,
     * затем даём текущим работникам победить или освободить место для пробы здесь.
     * При постоянном отказе бюджет синхронных проб общий на всю гонку. */
    enum { INLINE_MAX = 2 };
    size_t cursor = 0, deferred[INLINE_MAX];
    int saved = 0, tried = 0, limited = 0;
    while (rc->winner < 0) {
        int catch_up = tried < saved && (saved == INLINE_MAX || cursor - deferred[tried] >= 2);
        if (cursor == r->n || limited || catch_up) {
            if (rc->running) { pthread_cond_wait(&rc->cv, &rc->mu); continue; }
            if (tried < saved) {
                int id = rc->ids[deferred[tried++]];
                rc->running++;
                pthread_mutex_unlock(&rc->mu);
                race_probe_one(rc, id);      /* вызывающий держит свою ссылку; claim тот же */
                pthread_mutex_lock(&rc->mu);
                continue;
            }
            if (limited) snprintf(rc->why, sizeof rc->why,
                                  "не удалось запустить проверку: проверены %zu из %zu", cursor - 1, r->n);
            break;
        }
        if (rc->running < par && (!rc->running || race_now_ms() >= next)) {
            size_t k = cursor++;
            struct race_job *j = malloc(sizeof(*j));
            pthread_t t;
            if (j) { j->rc = rc; j->k = k; rc->refs++; rc->running++; }
            pthread_mutex_unlock(&rc->mu);
            if (r->on_start) r->on_start(r->arg, rc->ids[k], k + 1, r->n);
            int err = !j || pthread_create(&t, &a, race_thread, j) != 0;
            pthread_mutex_lock(&rc->mu);
            if (err) {
                if (j) { free(j); rc->refs--; rc->running--; }
                if (saved < INLINE_MAX) deferred[saved++] = k;
                else limited = 1;
            }
            next = race_now_ms() + (uint64_t)stagger;
            continue;
        }
        if (rc->running < par) {
            struct timespec ts;
            uint64_t at = next;
            ts.tv_sec = (time_t)(at / 1000ull);
            ts.tv_nsec = (long)(at % 1000ull) * 1000000L;
            pthread_cond_timedwait(&rc->cv, &rc->mu, &ts);
        } else {
            pthread_cond_wait(&rc->cv, &rc->mu);
        }
    }
    pthread_attr_destroy(&a);
    int w = rc->winner;
    if (why_n) snprintf(why, why_n, "%s", rc->why);
    pthread_mutex_unlock(&rc->mu);
    race_unref(rc);
    return w;
}

int pool_race_first(const struct pool_race *r, char *why, size_t why_n) {
    return race_first(r, why, why_n, NULL, NULL);
}

/* Watch scheduler. Do not index the common small pool. A heap entry is a SLOT
 * (including down/empty), not a node. An eligible kick compares by slot only;
 * otherwise compare (due, slot), exactly as the ascending scan below. */
static int pl_urgent(int i) {
    const struct pl_slot *s = &g_pl.slot[i];
    return s->kick && s->up && s->node >= 0;
}

static int pl_before(int a, int b) {
    int ka = pl_urgent(a), kb = pl_urgent(b);
    if (ka != kb) return ka > kb;
    if (!ka && g_pl.slot[a].due != g_pl.slot[b].due) return g_pl.slot[a].due < g_pl.slot[b].due;
    return a < b;
}

static void pl_heap_put(int pos, int i) {
    g_pl.heap[pos] = i;
    (g_pl.heap + g_pl.n)[i] = pos;
}

static void pl_sift_down(int pos, int i) {
    while (pos < g_pl.n / 2) {
        int c = 2 * pos + 1;
        if (c + 1 < g_pl.n && pl_before(g_pl.heap[c+1], g_pl.heap[c])) ++c;
        if (!pl_before(g_pl.heap[c], i)) break;
        pl_heap_put(pos, g_pl.heap[c]);
        pos = c;
    }
    pl_heap_put(pos, i);
}

static void pl_heap_fix(int i) {
    int pos = (g_pl.heap + g_pl.n)[i];
    if (pos && pl_before(i, g_pl.heap[(pos-1)/2])) {
        do {
            int parent = (pos-1)/2;
            pl_heap_put(pos, g_pl.heap[parent]);
            pos = parent;
        } while (pos && pl_before(i, g_pl.heap[(pos-1)/2]));
        pl_heap_put(pos, i);
    } else pl_sift_down(pos, i);
}

/* Once, with the final initial keys, before starting the watcher. Allocation
 * failure is not a pool failure: use scan for this run; never retry on a flow. */
static void pl_heap_setup(void) {
    free(g_pl.heap);
    g_pl.heap = NULL;
    size_t n = (size_t)g_pl.n;
    if (n < PL_HEAP_MIN || n > SIZE_MAX / 2 / sizeof(int)) return;
    g_pl.heap = malloc(2 * n * sizeof(int));
    if (!g_pl.heap) return;
    for (int i = 0; i < g_pl.n; ++i) pl_heap_put(i, i);
    for (int i = g_pl.n / 2; i-- > 0;) pl_sift_down(i, g_pl.heap[i]);
}

/* Commit the completed (node, up, kick, due) mutation under mu. A writer
 * outside the watcher can advance a deadline even without setting kick. */
static void pl_rescheduled(int i) {
    if (g_pl.heap) pl_heap_fix(i);
    if (g_pl.wait_due && (pl_urgent(i) || g_pl.slot[i].due < g_pl.wait_due))
        pthread_cond_signal(&g_pl.cv);
}

/* ---- слежка: проверки ---------------------------------------------------------------------------- */

static int pl_probe(int node, char *why, size_t n) {
    return g_pl.cf.proto->probe(pl_node(node), PL_TIMEOUT_S, why, n);
}

/* Stable preference for a single recovery: sort snapshot keys, never live scores. */
struct pl_ordkey { int score; size_t pos; };
static int pl_order_cmp(const void *a, const void *b) {
    const struct pl_ordkey *x = a, *y = b;
    if (x->score != y->score) return x->score < y->score ? -1 : 1;
    return x->pos < y->pos ? -1 : x->pos > y->pos;
}

/* Проверка кандидата в потоке гонки (pool_race_first). Отказы в журнал не пишутся: круг повторяется каждые
 * 15-30 с, и подписка на сотню узлов залила бы его. */
static int pl_race_probe(void *arg, int c, char *why, size_t n) {
    /* arg is a scalar sentinel, not storage owned by the returning watcher. */
    return arg ? g_pl.cf.proto->probe(pl_node(c), 1, why, n) : pl_probe(c, why, n);
}

/* Узел признан мёртвым: соединения, выбравшие его раньше, — в сброс (pl_stale). Под замком. */
static void pl_mark_dead(int node) {
    unsigned d = ++g_pl.deaths;
    if (node >= 0 && (size_t)node < g_pl.lat_n) __atomic_store_n(&g_pl.dead_at[node], d, __ATOMIC_RELEASE);
}

/* Занят ли кандидат c другим слотом (живым или мёртвым, который его ещё ждёт). Под замком. */
static int pl_taken(int c, int except) {
    for (int i = 0; i < g_pl.n; i++)
        if (i != except && g_pl.slot[i].node == c) return 1;
    return 0;
}

struct pl_recovery { int i, prev; unsigned gen, route_epoch; int installed; };

/* Снимок ещё наш? Замер мог занять слот, пока шли пробы. Под замком. */
static int pl_still_dead(const struct pl_slot *sl, const struct pl_recovery *r) {
    return !sl->up && sl->node == r->prev && sl->gen == r->gen;
}

/* Успешная проба и занятие слота — один выбор победителя. Если кандидат теперь занят,
 * та же гонка продолжится: вторая гонка дублировала бы ещё идущие пробы первой. */
static int pl_claim(void *arg, int c) {
    struct pl_recovery *r = arg;
    struct pl_slot *sl = &g_pl.slot[r->i];
    pthread_mutex_lock(&g_pl.mu);
    if (!pl_still_dead(sl, r)) { pthread_mutex_unlock(&g_pl.mu); return 1; } /* уже не наш круг */
    if (pl_taken(c, r->i)) { pthread_mutex_unlock(&g_pl.mu); return 0; }
    pl_slot_set(sl, c, 1);
    if (c != r->prev) sl->path = (struct peer_path){0};
    sl->replace_now = 0;
    sl->quick_retry_ms = sl->recovery_attempts = 0;
    pl_degraded(sl, 0);
    __atomic_store_n(&sl->rx_at, 0, __ATOMIC_RELAXED);
    if (c != r->prev) {
        __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
        sl->unproven = 0;
    }
    sl->fails = sl->streak = sl->kick = sl->lost = 0;
    if (!sl->unproven) sl->retry = PL_RETRY_S;
    sl->checked_at = pl_now_ms();
    sl->due = sl->checked_at + (uint64_t)g_pl.cf.interval_s * 1000ull;
    pl_rescheduled(r->i);
    r->installed = 1;
    peer_watch_kick(&g_peerwatch);
    pthread_mutex_unlock(&g_pl.mu);
    return 1;
}

/* Повторный круг: прежнему узлу — первый старт, а не отдельный таймаут перед запасными.
 * В первом круге после смерти (own=0) он по-прежнему не проверяется. */
static int pl_refill(int i, int own) {
    char why[256] = "";
    /* Configuration and node IDs are immutable after setup. Reserve before
     * taking the flow lock; own needs room even when prev is outside sel. */
    size_t n = g_pl.cf.sel_n, extra = !!own;
    int *cand = n && n <= SIZE_MAX / sizeof(*cand) - extra ? malloc((n + extra) * sizeof(*cand)) : NULL;
    unsigned char *used = cand ? calloc(g_pl.lat_n, 1) : NULL;
    struct pl_ordkey *kv = used && g_pl.cf.pick == POOL_PICK_LATENCY && n > 1 && n <= SIZE_MAX / sizeof(*kv)
                           ? malloc(n * sizeof(*kv)) : NULL;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    if (sl->up) {
        pthread_mutex_unlock(&g_pl.mu);
        free(kv); free(used); free(cand);
        return 1;
    }
    uint64_t start = pl_now_ms();
    int quick = sl->node >= 0 && g_pl.watch.health;
    if (quick && start < g_pl.recover_after) {
        if (!own) sl->replace_now = 1;
        sl->due = g_pl.recover_after;
        pl_rescheduled(i);
        pthread_mutex_unlock(&g_pl.mu);
        free(kv); free(used); free(cand);
        return 0;
    }
    if (quick) g_pl.recover_after = start + WATCH_RETRY_GAP_MS;
    static int quick_probe;
    void *probe_arg = quick && ++sl->recovery_attempts % 8 != 0 ? &quick_probe : NULL;
    struct pl_recovery r = { .i = i, .prev = sl->node, .gen = sl->gen, .route_epoch = sl->route_epoch };
    size_t first = own && r.prev >= 0, cn = first;
    /* Snapshot occupied/duplicate IDs and the latest scores together. Without
     * keys retain config preference; without membership still try prev alone. */
    if (used) {
        for (int j = 0; j < g_pl.n; j++)
            if (g_pl.slot[j].node >= 0) used[g_pl.slot[j].node] = 1;
        if (first) cand[0] = r.prev;
        for (size_t k = 0; k < n; k++) {
            int c = g_pl.cf.sel[k];
            if (c < 0 || used[c]) continue;
            used[c] = 1;
            if (kv) {
                int score = pl_lat_of(c);
                kv[cn-first] = (struct pl_ordkey){score >= 0 ? score : score == -2 ? 0x7ffffff0 : 0x7fffffff, k};
            }
            cand[cn++] = c;
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    free(used);
    if (kv && cn-first > 1) {
        qsort(kv, cn-first, sizeof(*kv), pl_order_cmp);
        for (size_t k = 0; k < cn-first; k++) cand[first+k] = g_pl.cf.sel[kv[k].pos];
    }
    free(kv);

    int c = -1;
    if (first && cn == 1) {
        if (pl_race_probe(probe_arg, r.prev, why, sizeof why) == 0 && pl_claim(&r, r.prev)) c = r.prev;
    } else if (cn) {
        struct pool_race pr = { .n = cn, .ids = cand, .probe = pl_race_probe, .arg = probe_arg };
        c = race_first(&pr, why, sizeof why, pl_claim, &r);
    }
    free(cand);
    if (c >= 0) {
        if (!r.installed) return 1;
        if (c == r.prev)
            log_info("node %s answers again", g_pl.cf.proto->name(pl_node(c)));
        else if (r.prev >= 0)
            log_warn("node %s does not answer, using %s instead", g_pl.cf.proto->name(pl_node(r.prev)),
                     g_pl.cf.proto->name(pl_node(c)));
        else
            log_info("active node %d of %d: %s", i + 1, g_pl.n, g_pl.cf.proto->name(pl_node(c)));
        if (c != r.prev) stack_nodes_changed();
        pl_publish();
        return 1;
    }
    pthread_mutex_lock(&g_pub_mu);
    pthread_mutex_lock(&g_pl.mu);
    int missed = pl_still_dead(sl, &r);
    if (missed) {
        if (*why && (first || !g_pl.why[0])) snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
        uint64_t end = pl_now_ms();
        if (quick) {
            uint64_t delay = sl->quick_retry_ms ? sl->quick_retry_ms : WATCH_RETRY_FIRST_MS;
            if (r.route_epoch != sl->route_epoch) {
                delay = WATCH_RETRY_FIRST_MS;
                sl->due = end + WATCH_RETRY_GAP_MS;
            } else sl->due = watch_retry_due(start, end, delay);
            sl->quick_retry_ms = watch_retry_next(delay, g_pl.cf.sel_n);
        } else {
            sl->due = end + sl->retry * 1000ull;
            sl->retry = sl->retry * 2 > PL_RETRY_MAX_S ? PL_RETRY_MAX_S : sl->retry * 2;
        }
        pl_rescheduled(i);
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (missed) pl_publish_locked();
    pthread_mutex_unlock(&g_pub_mu);
    log_debug("slot %d: no node answers, last reason: %s", i + 1, why_en(why));
    return !missed;
}

/* Под mu. Поколение защищает от результата пробы, начатой до потери маршрута. */
static void pl_dead(struct pl_slot *sl, int i, int node, int unproven, const char *why) {
    /* Мёртв: соединения этого узла — в сброс сейчас же (поколение), не дожидаясь замены. */
    g_pl.initial_pending = 0;
    pl_slot_set(sl, node, 0);
    pl_degraded(sl, 0);
    __atomic_store_n(&sl->rx_at, 0, __ATOMIC_RELAXED);
    pl_rescheduled(i);
    sl->fails = 0;
    __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
    pl_mark_dead(node);
    /* Узел, который оживал и снова не нёс соединения, ищется всё реже, а не заново с 15 с. */
    if (!unproven) sl->retry = PL_RETRY_S;
    snprintf(g_pl.why, sizeof g_pl.why, "%s", why);
}

struct pl_check_gen { struct pl_slot *sl; unsigned gen; };
static int pl_check_cancel(void *arg) {
    const struct pl_check_gen *g = arg;
    return __atomic_load_n(&g->sl->gen, __ATOMIC_ACQUIRE) != g->gen;
}

/* Одна проверка слота i: живой — обычная проверка, мёртвый или пустой — круг поиска. */
static void pl_check(int i) {
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[i];
    int node = sl->node, up = sl->up, lost = sl->lost, kicked = sl->kick, replace = sl->replace_now;
    unsigned gen = sl->gen;
    int health = g_pl.watch.health != NULL;
    if (health && up && node >= 0) __atomic_store_n(&sl->rx_check, 1, __ATOMIC_RELAXED);
    sl->kick = sl->lost = sl->replace_now = 0;
    if (kicked) pl_rescheduled(i);
    pthread_mutex_unlock(&g_pl.mu);
    log_flush();
    if (node < 0 || !up) {
        log_debug("slot %d has no working node, looking for one", i + 1);
        pl_refill(i, !replace);
        return;
    }
    uint64_t t0 = pl_now_ms();

    char why[256];
    struct pl_check_gen guard = { sl, gen };
    int rc = health ? g_pl.watch.health(pl_node(node), PL_TIMEOUT_S, why, sizeof why, pl_check_cancel, &guard)
                    : pl_probe(node, why, sizeof why);
    log_debug("node %s checked%s: %s, %lld ms", g_pl.cf.proto->name(pl_node(node)),
              lost ? " (its connection was lost)" : kicked ? " (connections fail in a row)" : "",
              rc == 0 ? "ok" : why_en(why), (long long)(pl_now_ms() - t0));
    pthread_mutex_lock(&g_pl.mu);
    /* Один поток проверок; доставку за время пробы отличаем даже в той же мс,
     * не отключая обычное ограничение частоты записи rx_at на каждом сегменте. */
    int rx_during_check = health && __atomic_exchange_n(&sl->rx_check, 0, __ATOMIC_RELAXED) == 2;
    /* Пока шла проба, слот мог пересесть и вернуться на тот же узел. */
    if (sl->node != node || sl->gen != gen) { pthread_mutex_unlock(&g_pl.mu); return; }
    sl->checked_at = pl_now_ms();
    /* Проверку позвала серия отказов установления, а она прошла: узел принимает проверку и не несёт
     * соединения (сервер с ограничением соединений отвечает на одиночный запрос и молчит на
     * параллельные ClientHello). Прежде удачная проверка обнуляла счёт, и такой узел оставался
     * «жив» навсегда: выход числился up, а группа не уходила на запасного члена. Первый такой
     * случай — только счёт, второй подряд, без удачного соединения между, — приговор. */
    int refused = health && rc == POOL_HEALTH_REFUSED;
    unsigned rx_at = __atomic_load_n(&sl->rx_at, __ATOMIC_RELAXED);
    /* Трафик ДО пробы не опровергает явный отказ: узел мог только что упасть. */
    int fresh = health && (refused ? rx_during_check : rx_at && (unsigned)sl->checked_at - rx_at <= 2000u);
    /* У протокола со своей проверкой (health) — так же: ответившая цель доказывает одиночное соединение,
     * а не параллельные. Неподтверждённая цель (rc > 0) приговором не бывает, а узел, который прямо
     * сейчас несёт полезные байты, жив, что бы ни случилось с новыми соединениями. */
    int unproven = rc == 0 && kicked && !lost && !fresh && ++sl->unproven >= PL_UNPROVEN;
    if ((rc == 0 && !unproven) || (health && (rc > 0 || fresh))) {
        /* Получение полезных байтов важнее отрицательной синтетической пробы.
         * Только транспорт не подтверждает начальное подключение с явным UUID. */
        int changed = sl->degraded != (rc != 0);
        pl_degraded(sl, rc != 0);
        if (rc == 0 || fresh) g_pl.initial_pending = 0;
        sl->fails = sl->streak = 0;
        sl->due = sl->checked_at + (uint64_t)g_pl.cf.interval_s * 1000ull;
        pl_rescheduled(i);
        pthread_mutex_unlock(&g_pl.mu);
        if (changed) pl_publish();
        else pl_publish_if_down();
        return;
    }
    if (unproven)
        snprintf(why, sizeof why, "проверка проходит, а соединения не открываются (отказов подряд: %d)",
                 PL_STREAK * sl->unproven);
    /* Две неудачи подряд — против одной потери на радиоканале. Проверку, которую позвал обрыв связи
     * ядром, первая неудача уже подтверждает: узел и так молчал дольше порога silence. */
    if (!refused && !unproven && ++sl->fails < 2 && !lost) {
        sl->due = sl->checked_at + PL_CONFIRM_S * 1000ull;
        pl_rescheduled(i);
        pthread_mutex_unlock(&g_pl.mu);
        return;
    }
    pl_dead(sl, i, node, unproven, why);
    pthread_mutex_unlock(&g_pl.mu);
    log_warn("node %s does not answer: %s; looking for a replacement", g_pl.cf.proto->name(pl_node(node)),
             why_en(why));
    stack_nodes_changed();
    /* Сразу — замена среди свободных; отказавший узел — в следующем круге. */
    pl_refill(i, 0);
}

static void pl_path_commit(int i, int node, unsigned gen, struct peer_path cur, int verdict, int restored) {
    static const char why[] = "потерян локальный путь к узлу";
    struct pl_slot *sl = &g_pl.slot[i];
    pthread_mutex_lock(&g_pl.mu);
    int dead = sl->gen == gen && sl->up && verdict == PEER_DOWN;
    if (sl->gen == gen) {
        sl->path = cur;
        if (restored && !sl->up) {
            uint64_t now = pl_now_ms();
            uint64_t when = now >= sl->event_after ? now : sl->event_after;
            sl->route_epoch++;
            if (when < sl->due) {
                sl->event_after = when + WATCH_RETRY_EVENT_MS;
                sl->due = when;
                sl->quick_retry_ms = WATCH_RETRY_FIRST_MS;
                pl_rescheduled(i);
            }
        }
    }
    if (dead) {
        pl_dead(sl, i, node, 0, why);
        sl->replace_now = 1;
        sl->due = pl_now_ms();
        pl_rescheduled(i);
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (dead) {
        log_warn("node %s does not answer: %s; looking for a replacement", g_pl.cf.proto->name(pl_node(node)),
                 why_en(why));
        stack_nodes_changed();
        pl_publish();
    }
}

/* Отдельно от последовательных HTTP-проб. Не ждать их таймаутов, чтобы
 * исключить слот из выдачи и опубликовать отказ локального пути. */
static void pl_network(int event) {
    const struct pool_proto *proto = g_pl.cf.proto;
    for (int i = 0; i < g_pl.n; i++) {
        struct pl_slot *sl = &g_pl.slot[i];
        pthread_mutex_lock(&g_pl.mu);
        int node = sl->node;
        unsigned gen = sl->gen;
        struct peer_path old = sl->path;
        pthread_mutex_unlock(&g_pl.mu);
        if (node < 0) continue;
        const void *p = pl_node(node);
        const char *host = proto->ops->peer(p);
        if (!host) continue;
        struct peer_path cur = peer_route(host, g_pl.watch.peer_mark);
        if (cur.state == PEER_UNKNOWN) continue;
        int moved = old.state == PEER_UP && cur.state == PEER_UP && old.ifindex != cur.ifindex;
        int verdict = event ? peer_transition(old, cur, moved ? peer_if_state(old.ifindex) : PEER_UNKNOWN)
                            : PEER_UNKNOWN;
        if (verdict == PEER_MOVED &&
            peer_tcp(host, g_pl.watch.peer_port(p), g_pl.watch.peer_mark) == PEER_DOWN &&
            peer_tcp(host, g_pl.watch.peer_port(p), g_pl.watch.peer_mark) == PEER_DOWN &&
            peer_if_state(old.ifindex) == PEER_DOWN) verdict = PEER_DOWN;
        int restored = event && peer_restored(old, cur);
        if (verdict == PEER_DOWN) cur = (struct peer_path){old.ifindex, PEER_DOWN};
        else if (old.state == PEER_DOWN && !restored) cur = old;
        pl_path_commit(i, node, gen, cur, verdict, restored);
    }
}

/* Слот, который пора проверять: с просьбой проверить сейчас — первым, иначе с ближайшим сроком.
 * Под замком; ждёт до срока. */
static int pl_next(void) {
    for (;;) {
        uint64_t now = pl_now_ms(), due = UINT64_MAX;
        int best = -1;
        if (g_pl.heap) {
            best = g_pl.heap[0];
            if (pl_urgent(best)) return best;
            due = g_pl.slot[best].due;
        } else for (int i = 0; i < g_pl.n; i++) {
            const struct pl_slot *sl = &g_pl.slot[i];
            if (pl_urgent(i)) return i;
            if (sl->due < due) { due = sl->due; best = i; }
        }
        if (best >= 0 && due <= now) return best;
        struct timespec ts = { .tv_sec = (time_t)(due / 1000), .tv_nsec = (long)(due % 1000) * 1000000L };
        g_pl.wait_due = due;
        pthread_cond_timedwait(&g_pl.cv, &g_pl.mu, &ts);
        g_pl.wait_due = 0;
    }
}

static void *pl_thread(void *arg) {
    (void)arg;
    /* pl_ready_cb сначала публикует начальный снимок (при checked — выбранный
     * при запуске узел), затем разрешает проверять/заполнять слоты. */
    pthread_mutex_lock(&g_pub_mu);
    pthread_mutex_unlock(&g_pub_mu);
    for (;;) {
        pthread_mutex_lock(&g_pl.mu);
        int i = pl_next();
        pthread_mutex_unlock(&g_pl.mu);
        pl_check(i);
    }
    return NULL;
}

/* Проверить слот сейчас (исход соединения или обрыв). Под замком. */
static void pl_kick(int i) {
    if (!g_pl.slot[i].kick) {
        g_pl.slot[i].kick = 1;
        if (g_pl.heap) pl_heap_fix(i);
    }
    pthread_cond_signal(&g_pl.cv);
}

/* ---- страна выхода ---------------------------------------------------------------------------- */

/* Один проверочный сокет за раз. bind(0) резервирует порт до connect;
 * только поток к адресу trace с этим портом принудительно идёт в нужный слот.
 * Без подтверждения от flow_open (например, маршрут ещё не установлен) ответа не публикуем. */
static int pl_geo_bind(int fd, void *arg) {
    (void)arg;
    struct sockaddr_in a = {.sin_family=AF_INET};
    socklen_t len = sizeof a;
    if (bind(fd,(void *)&a,len) || getsockname(fd,(void *)&a,&len)) return -1;
    pthread_mutex_lock(&g_pl.mu);
    g_pl.geo_port = ntohs(a.sin_port);
    pthread_mutex_unlock(&g_pl.mu);
    return 0;
}
static void *pl_geo_thread(void *arg) {
    (void)arg;
    for (;;) {
        int slot = -1;
        pthread_mutex_lock(&g_pl.mu);
        for (int i=0;g_pl.dev[0] && i<g_pl.n;i++) {
            struct pl_slot *sl=&g_pl.slot[i];
            if (!sl->up || sl->node<0) continue;
            if (sl->geo_gen!=sl->gen || sl->geo_index!=sl->node) {
                sl->geo_gen=sl->gen; sl->geo_index=sl->node;
                sl->geo_attempts=0; sl->geo.at=0;
            }
            if (!sl->geo.at && sl->geo_attempts<2) { slot=i; break; }
        }
        if (slot<0) { g_pl.geo_busy=0; pthread_mutex_unlock(&g_pl.mu); return NULL; }
        struct pl_slot *sl=&g_pl.slot[slot];
        int node=sl->node; unsigned gen=sl->gen;
        char dev[sizeof g_pl.dev],why[200]="";
        memcpy(dev,g_pl.dev,sizeof dev);
        g_pl.geo_slot=slot; g_pl.geo_seen=0;
        pthread_mutex_unlock(&g_pl.mu);
        struct exit_sample obs={0};
        int rc=geo_trace_exit(dev,&obs,why,sizeof why,pl_geo_bind,NULL);
        pthread_mutex_lock(&g_pl.mu);
        int retry=0;
        g_pl.geo_port=0;
        if (sl->node==node && sl->gen==gen && sl->up) {
            sl->geo_attempts++;
            if (!rc && g_pl.geo_seen) sl->geo=obs;
            else retry=sl->geo_attempts<2;
        }
        pthread_mutex_unlock(&g_pl.mu);
        __atomic_add_fetch(&g_pl.geo_ver,1,__ATOMIC_RELEASE);
        pl_publish();
        if (retry) sleep(g_geo_retry_s);
    }
}

/* Позвать проверку страны на перемене узла. Поток один: идущий сам перепроверит, если узел сменился. */
static void pl_geo_kick(void) {
    if (!geo_trace_exit || getenv("STEER_NO_EXIT_TRACE")) return;                         /* сборка без TLS */
    pthread_mutex_lock(&g_pl.mu);
    int run = !g_pl.geo_busy;
    g_pl.geo_busy = 1;
    pthread_mutex_unlock(&g_pl.mu);
    if (!run) return;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, thread_stack(512 * 1024));      /* HTTPS-клиент держит буферы на стеке */
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    int err = pthread_create(&t, &a, pl_geo_thread, NULL);
    pthread_attr_destroy(&a);
    if (err) {
        pthread_mutex_lock(&g_pl.mu);
        g_pl.geo_busy = 0;
        pthread_mutex_unlock(&g_pl.mu);
    }
}

/* ---- самые быстрые (pick: latency) ------------------------------------------------------------- */

/* Поток замера: берёт следующую пробу (кандидат × номер пробы), пока они есть. Время — проверка
 * целиком: соединение, рукопожатие, запрос через узел и первый байт ответа (у url-test sing-box без
 * unified-delay — так же). */
static void *pl_lat_worker(void *arg) {
    (void)arg;
    char why[256];
    for (;;) {
        size_t k = __atomic_fetch_add(&g_pl.lat_next, 1, __ATOMIC_RELAXED);
        if (k >= g_pl.cf.sel_n * PL_LAT_SAMPLES) break;
        int node = g_pl.cf.sel[k / PL_LAT_SAMPLES];
        uint64_t t0 = pl_now_ms();
        int rc = pl_probe(node, why, sizeof why);
        int ms = rc == 0 ? (int)(pl_now_ms() - t0) : -1;
        pthread_mutex_lock(&g_pl.mu);
        if ((size_t)node < g_pl.lat_n) g_pl.smp[(size_t)node * PL_LAT_SAMPLES + k % PL_LAT_SAMPLES] = ms;
        pthread_mutex_unlock(&g_pl.mu);
    }
    return NULL;
}

/* Оценка узла из его проб круга (latscore.h): среднее, джиттер, потери и сама оценка — в g_pl.lat.
 * Под замком. */
static void pl_lat_score(int node) {
    struct pl_lstat *st = &g_pl.lst[node];
    g_pl.lat[node] = lat_score(g_pl.smp + (size_t)node * PL_LAT_SAMPLES, PL_LAT_SAMPLES, &st->ms,
                               &st->jitter, &st->loss);
}

static void pl_lat_measure(void) {
    __atomic_store_n(&g_pl.lat_next, 0, __ATOMIC_RELAXED);
    /* Пробы круга разом: потоков PL_LAT_PAR на каждую пробу узла — круг идёт столько же, сколько шёл
     * с одной пробой. Потоков не больше проб. */
    size_t want = (size_t)PL_LAT_PAR * PL_LAT_SAMPLES, items = g_pl.cf.sel_n * PL_LAT_SAMPLES;
    if (want > items) want = items;
    pthread_t *t = malloc((want ? want : 1) * sizeof *t);
    size_t nt = 0;
    if (t) {
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setstacksize(&a, thread_stack(512 * 1024));      /* как у слежки: соединение на стеке */
        for (size_t i = 0; i < want; i++)
            if (pthread_create(&t[nt], &a, pl_lat_worker, NULL) == 0) nt++;
        pthread_attr_destroy(&a);
    }
    if (!nt) pl_lat_worker(NULL);
    for (size_t i = 0; i < nt; i++) pthread_join(t[i], NULL);
    free(t);
    pthread_mutex_lock(&g_scores_mu);
    pthread_mutex_lock(&g_pl.mu);
    for (size_t k = 0; k < g_pl.cf.sel_n; k++)
        if ((size_t)g_pl.cf.sel[k] < g_pl.lat_n) pl_lat_score(g_pl.cf.sel[k]);
    pthread_mutex_unlock(&g_pl.mu);
    pthread_mutex_unlock(&g_scores_mu);
}

/* One latency round owns these optional tournament trees. The root is the
 * smallest (rank, original position); ties never depend on the layout of the
 * tree, including non-power-of-two sizes. No index is kept on the flow path. */
#define PL_LAT_INDEX_MIN 128
#define PL_LAT_INDEX_MAX 65536
struct pl_lat_ref { int pos1, holders; }; /* first preference position + 1; down owners also count */
struct pl_lat_index { uint64_t *worst, *best; struct pl_lat_ref *ref; };

static int pl_lat_slot_score(int i) {
    const struct pl_slot *sl = &g_pl.slot[i];
    int lm = sl->up && sl->node >= 0 ? pl_lat_of(sl->node) : -1;
    return lm == -2 ? -1 : lm < 0 ? INT32_MAX : lm;
}

static uint64_t pl_lat_key(int rank, int pos) {
    return ((uint64_t)(unsigned)rank << 32) | (unsigned)pos;
}
static uint64_t pl_lat_min(const uint64_t *t, int i) {
    return t[2*i] < t[2*i+1] ? t[2*i] : t[2*i+1];
}
static void pl_lat_update(uint64_t *t, int leaf, uint64_t value) {
    for (;;) {
        if (t[leaf] == value) break;
        t[leaf] = value;
        if (leaf == 1) break;
        leaf /= 2;
        value = pl_lat_min(t, leaf);
    }
}

/* Config sizes are immutable. Allocate outside the common lock and keep a
 * hard scratch bound even for a sparse subscription. OOM uses the old scan. */
static struct pl_lat_index pl_lat_alloc(void) {
    struct pl_lat_index x = {0};
    size_t n = (size_t)g_pl.n, m = g_pl.cf.sel_n, ids = g_pl.lat_n;
    if (n < PL_LAT_INDEX_MIN || m < PL_LAT_INDEX_MIN || !ids ||
        n > PL_LAT_INDEX_MAX || m > PL_LAT_INDEX_MAX || ids > PL_LAT_INDEX_MAX) return x;
    x.worst = calloc(1, 2 * (n + m) * sizeof *x.worst + ids * sizeof *x.ref);
    if (x.worst) {
        x.best = x.worst + 2*n;
        x.ref = (void *)(x.best + 2*m);
    }
    return x;
}

/* Initialize while holding mu: all assignments and scores belong to one round. */
static void pl_lat_build(struct pl_lat_index *x) {
    int n = g_pl.n, m = (int)g_pl.cf.sel_n;
    for (int i = 0; i < n; ++i) {
        int id = g_pl.slot[i].node, score = pl_lat_slot_score(i);
        if ((size_t)id < g_pl.lat_n) ++x->ref[id].holders;
        x->worst[n+i] = score < 0 ? UINT64_MAX : pl_lat_key(INT32_MAX - score, i);
    }
    for (int j = 0; j < m; ++j) {
        int id = g_pl.cf.sel[j], score = pl_lat_of(id);
        x->best[m+j] = UINT64_MAX;
        if (score < 0 || x->ref[id].pos1) continue;
        x->ref[id].pos1 = j+1;
        if (!x->ref[id].holders) x->best[m+j] = pl_lat_key(score, j);
    }
    for (int i = n - 1; i > 0; --i) x->worst[i] = pl_lat_min(x->worst, i);
    for (int i = m - 1; i > 0; --i) x->best[i] = pl_lat_min(x->best, i);
}

static void pl_lat_moved(struct pl_lat_index *x, int ws, int old, int best) {
    int m = (int)g_pl.cf.sel_n;
    ++x->ref[best].holders;
    pl_lat_update(x->best, m + x->ref[best].pos1 - 1, UINT64_MAX);
    if ((size_t)old < g_pl.lat_n && !--x->ref[old].holders && x->ref[old].pos1) {
        int j = x->ref[old].pos1 - 1;
        pl_lat_update(x->best, m+j, pl_lat_key(pl_lat_of(old), j));
    }
    pl_lat_update(x->worst, g_pl.n+ws, pl_lat_key(INT32_MAX - pl_lat_of(best), ws));
}

/* Пересадить слоты на самых быстрых: худший слот (не отвечающий или пустой — худший всех) получает
 * лучшего свободного кандидата, если тот быстрее больше чем на допуск. Поколение слота меняется,
 * но прежний узел не помечается мёртвым — его открытые соединения доживают на нём. */
static void pl_lat_rebalance(void) {
    int tol = g_pl.cf.tolerance_ms >= 0 ? g_pl.cf.tolerance_ms : POOL_LAT_TOLERANCE_MS;
    char msg[4][480];
    int nmsg = 0, changed = 0;
    struct pl_lat_index x = pl_lat_alloc();
    pthread_mutex_lock(&g_pl.mu);
    if (x.worst) pl_lat_build(&x);
    for (int round = 0; round < g_pl.n; round++) {
        int ws = -1, wms = -1, best = -1;
        if (x.worst) {
            if (x.worst[1] == UINT64_MAX || x.best[1] == UINT64_MAX) break;
            ws = (int)(uint32_t)x.worst[1];
            wms = pl_lat_slot_score(ws);
            best = g_pl.cf.sel[(uint32_t)x.best[1]];
        } else {
            for (int i = 0; i < g_pl.n; i++) {
                int score = pl_lat_slot_score(i);
                if (score > wms) { wms = score; ws = i; }
            }
            for (size_t k = 0; k < g_pl.cf.sel_n; k++) {
                int c = g_pl.cf.sel[k], lc = pl_lat_of(c);
                if (lc < 0 || pl_taken(c, -1)) continue;
                if (best < 0 || lc < pl_lat_of(best)) best = c;
            }
        }
        if (ws < 0 || best < 0) break;
        if (wms != INT32_MAX && wms - pl_lat_of(best) <= tol) break;
        struct pl_slot *sl = &g_pl.slot[ws];
        int old = sl->node;
        if (nmsg < 4) {
            if (old >= 0 && wms != INT32_MAX)
                snprintf(msg[nmsg++], sizeof msg[0], "node %s: %d ms -> %s: %d ms (new connections)",
                         g_pl.cf.proto->name(pl_node(old)), wms, g_pl.cf.proto->name(pl_node(best)),
                         pl_lat_of(best));
            else if (old >= 0)
                snprintf(msg[nmsg++], sizeof msg[0], "node %s did not answer the latency check, new connections go to "
                         "%s: %d ms", g_pl.cf.proto->name(pl_node(old)), g_pl.cf.proto->name(pl_node(best)),
                         pl_lat_of(best));
            else
                snprintf(msg[nmsg++], sizeof msg[0], "active node %d of %d: %s, %d ms", ws + 1, g_pl.n,
                         g_pl.cf.proto->name(pl_node(best)), pl_lat_of(best));
        }
        pl_slot_set(sl, best, 1);
        sl->path = (struct peer_path){0};
        sl->replace_now = 0;
        sl->quick_retry_ms = sl->recovery_attempts = 0;
        pl_degraded(sl, 0);
        __atomic_store_n(&sl->rx_at, 0, __ATOMIC_RELAXED);
        /* Поколение — новое: запасные связи, серии отказов и обрывы прежнего узла этому слоту больше
         * не счёт (match, seen, lost). Соединения прежнего живого узла не рвутся — pl_stale. */
        __atomic_add_fetch(&sl->gen, 1, __ATOMIC_RELEASE);
        sl->fails = sl->streak = sl->kick = sl->lost = sl->unproven = 0;
        sl->retry = PL_RETRY_S;
        sl->checked_at = pl_now_ms();
        sl->due = sl->checked_at + (uint64_t)g_pl.cf.interval_s * 1000ull;
        pl_rescheduled(ws);
        if (x.worst) pl_lat_moved(&x, ws, old, best);
        changed = 1;
    }
    pthread_mutex_unlock(&g_pl.mu);
    free(x.worst);
    for (int i = 0; i < nmsg; i++) log_info("%s", msg[i]);
    if (changed) {
        peer_watch_kick(&g_peerwatch);
        stack_nodes_changed();      /* запасные связи к прежнему узлу — выбросить */
        pl_publish();
    }
}

static void *pl_lat_thread(void *arg) {
    (void)arg;
    for (;;) {
        pl_lat_measure();
        __atomic_add_fetch(&g_pl.lat_round, 1, __ATOMIC_RELAXED);
        pl_lat_rebalance();
        pl_publish();
        struct timespec ts = { (time_t)g_pl.cf.interval_s, 0 };
        while (nanosleep(&ts, &ts) != 0) {}
    }
    return NULL;
}

static int pl_lat_start(void) {
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setstacksize(&a, thread_stack(512 * 1024));      /* без потоков замера проверяет сам */
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    int err = pthread_create(&t, &a, pl_lat_thread, NULL);
    pthread_attr_destroy(&a);
    return err;
}

/* ---- дайлер пула --------------------------------------------------------------------------------- */

static const char *pl_peer(const void *ctx) {
    (void)ctx;
    const void *node = NULL;
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n; i++) {
        int id = g_pl.slot[i].node;
        if (id >= 0) { node = pl_node(id); break; }
    }
    pthread_mutex_unlock(&g_pl.mu);
    /* Слот меняется, узлы в конфигурации неизменны. Не звать протокол под замком. */
    return node ? g_pl.in->peer(node) : "?";
}

static const char *pl_peer_of(const void *ctx, const void *sess) {
    const struct pl_sess *s = sess;
    return s->node ? g_pl.in->peer(s->node) : pl_peer(ctx);
}

static void pl_describe(const void *ctx, char *out, size_t n) {
    (void)ctx;
    size_t w = 0;
    out[0] = '\0';
    pthread_mutex_lock(&g_pl.mu);
    for (int i = 0; i < g_pl.n && w + 2 < n; i++) {
        if (g_pl.slot[i].node < 0) continue;
        if (w) w += (size_t)snprintf(out + w, n - w, ", ");
        if (w < n) {
            g_pl.in->describe(pl_node(g_pl.slot[i].node), out + w, n - w);
            w += strlen(out + w);
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
    if (g_pl.cf.active > 1 && w < n)
        snprintf(out + w, n - w, ", %d active, by %s", g_pl.cf.active, pl_by_name(g_pl.cf.by));
}

static const char *pl_strerror(int rc) { return g_pl.in->strerror(rc); }

/* Исход установления — слежке слота: серия отказов зовёт его проверку раньше срока. */
static void pl_seen(const struct pl_sess *s, int rc) {
    if (s->slot < 0) return;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[s->slot];
    if (sl->gen == s->gen) {
        if (rc == 0) sl->streak = sl->unproven = 0;
        else if (++sl->streak >= PL_STREAK) {
            /* Серия отсчитана заново: иначе каждый следующий отказ звал бы проверку ещё раз, и
             * пока клиенты повторяют соединения, проверки шли бы одна за другой. */
            sl->streak = 0;
            pl_kick(s->slot);
        }
    }
    pthread_mutex_unlock(&g_pl.mu);
}

/* Slow path for a spare, under mu. A valid index can skip the gap. A dirty
 * one must not cause a full rebuild: stop as soon as the next live slot is met. */
static int pl_spare_tail(unsigned d, unsigned i) {
    unsigned n = (unsigned)g_pl.n, rr = g_pl.rr;
    if (g_pl.live_valid && rr <= n) { /* normally rr == last pick + 1 */
        int nl = g_pl.live_n;
        return nl ? pl_live_from((int)i, nl) : -1;
    }
    /* Continue (rr + d) % n without dividing at every remaining slot. Preserve
     * unsigned overflow before modulo even for an out-of-range initial rr. */
    rr += d;
    while (++d < n) {
        if (++rr == 0 || ++i == n) i = 0;
        if (g_pl.slot[i].node >= 0 && g_pl.slot[i].up) return (int)i;
    }
    return -1;
}

static int pl_connect(const void *ctx, void *sess, int timeout_s) {
    (void)ctx;
    struct pl_sess *s = sess;
    if (!s->node || s->retry_spare) {
        /* Привязка потока задаётся в pl_flow_open. У запасной после истечения
         * срока или отказа остаётся старый node, выбираем живой слот заново. */
        pthread_mutex_lock(&g_pl.mu);
        int pick = -1;
        for (int d = 0; d < g_pl.n && pick < 0; d++) {
            int i = (int)((g_pl.rr + (unsigned)d) % (unsigned)g_pl.n);
            if (g_pl.slot[i].node >= 0 && g_pl.slot[i].up) pick = i;
            else if (d == 3) { /* keep the common short walk */
                pick = pl_spare_tail((unsigned)d, (unsigned)i);
                break;
            }
        }
        if (pick >= 0) {
            g_pl.rr = (unsigned)pick + 1;
            pl_bind(s, pick);
        }
        pthread_mutex_unlock(&g_pl.mu);
        if (pick < 0) return TR_ECONNECT;
    }
    int rc = g_pl.in->connect(s->node, INNER(s), timeout_s);
    if (rc && !s->opened) s->retry_spare = 1;
    pl_seen(s, rc);
    return rc;
}

/* Запасная связь — соединению. Узел запасной другой (раздача connection) — соединение переезжает на
 * него: состояние потока заводится заново под новый узел (у VLESS — UUID и Vision), потом связь. */
static void pl_take(void *dst, void *src) {
    struct pl_sess *d = dst, *s = src;
    int changed_node = d->node != s->node;
    /* Это поколение взятой связи, не первоначального выбора потока:
     * между flow_open и выдачей запасной тот же узел мог умереть и вернуться. */
    d->node = s->node;
    d->slot = s->slot;
    d->gen = s->gen;
    d->ep = s->ep;
    d->nidx = s->nidx;
    if (changed_node && d->opened) g_pl.in->flow_open(d->node, INNER(d), &d->k, d->udp);
    g_pl.in->take(INNER(d), INNER(s));
    s->node = NULL;
    s->slot = -1;
    s->nidx = -1;
}

static void pl_close(void *sess) {
    struct pl_sess *s = sess;
    g_pl.in->close(INNER(sess));
    if (!s->opened) s->retry_spare = 1;
}

static void pl_clear(void *sess) {
    struct pl_sess *s = sess;
    s->node = NULL;
    s->slot = -1;
    s->nidx = -1;
    s->opened = 0;
    s->retry_spare = 0;
    g_pl.in->clear(INNER(s));
}

static int pl_fd(const void *sess) { return g_pl.in->fd(CINNER(sess)); }
static int pl_has_data(const void *sess) { return g_pl.in->has_data(CINNER(sess)); }
static int pl_aux_fd(const void *sess) { return g_pl.in->aux_fd ? g_pl.in->aux_fd(CINNER(sess)) : -1; }
static int pl_aux_drain(void *sess) { return g_pl.in->aux_drain ? g_pl.in->aux_drain(INNER(sess)) : -1; }
static size_t pl_aux_pending(const void *sess) { return g_pl.in->aux_pending ? g_pl.in->aux_pending(CINNER(sess)) : 0; }

static int pl_flow_open(const void *ctx, void *sess, const struct flow_key *k, int udp) {
    (void)ctx;
    struct pl_sess *s = sess;
    pthread_mutex_lock(&g_pl.mu);
    s->trace = !udp && !k->v6 && g_pl.geo_port && k->sport == g_pl.geo_port &&
               k->dport == 443 && k->dst == htonl(0x01010101);
    if (s->trace) g_pl.geo_seen = 1;
    int slot = s->trace ? g_pl.geo_slot : pl_pick(k);
    pl_bind(s, slot >= 0 && g_pl.slot[slot].node >= 0 ? slot : -1);
    pthread_mutex_unlock(&g_pl.mu);
    if (!s->node) return -1;
    s->k = *k;
    s->udp = (uint8_t)udp;
    s->opened = 1;
    return g_pl.in->flow_open(s->node, INNER(s), k, udp);
}

static int pl_send(const void *ctx, void *sess, const struct flow_key *k, int udp,
                   const unsigned char *d, size_t n) {
    (void)ctx;
    struct pl_sess *s = sess;
    return g_pl.in->send(s->node, INNER(s), k, udp, d, n);
}

static long pl_room(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    if (!g_pl.in->room || !s->node) return -1;
    return g_pl.in->room(s->node, INNER(s));
}

/* Живая запись (dialer_ops.live/out_pending/out_flush, I-534) — узлу сессии. */
static void pl_live(void *sess) {
    struct pl_sess *s = sess;
    if (s->node) g_pl.in->live(INNER(s));
}

static size_t pl_out_pending(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    return s->node ? g_pl.in->out_pending(s->node, INNER(s)) : 0;
}

static int pl_out_flush(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    return s->node ? g_pl.in->out_flush(s->node, INNER(s)) : 0;
}

static size_t pl_up_max(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    return s->node ? g_pl.in->up_max(s->node, INNER(s)) : 0;
}

/* Таблица старого модуля короче: raw_fd читается только при DC_RAW_FD (dialer.h). */
static int pl_raw_fd(const void *ctx, void *sess) {
    (void)ctx;
    struct pl_sess *s = sess;
    return s->node ? g_pl.in->raw_fd(s->node, INNER(s)) : -1;
}

static size_t pl_dgram_frame(const unsigned char *p, size_t n, unsigned char *out, size_t cap) {
    return g_pl.in->dgram_frame(p, n, out, cap);
}

static int pl_read(void *sess, unsigned char *buf, size_t cap, const unsigned char **data, size_t *got) {
    return g_pl.in->read(INNER(sess), buf, cap, data, got);
}

struct pl_delivery {
    dialer_emit_fn emit;
    void *arg;
    int useful;
};

static int pl_emit(void *arg, const unsigned char *p, size_t n) {
    struct pl_delivery *d = arg;
    if (n) d->useful = 1;
    return d->emit(d->arg, p, n);
}

static int pl_deliver(const void *ctx, void *sess, int udp, const unsigned char *d, size_t n,
                      dialer_emit_fn emit, void *arg) {
    (void)ctx;
    struct pl_sess *s = sess;
    if (!g_pl.watch.health || s->slot < 0)
        return g_pl.in->deliver(s->node, INNER(s), udp, d, n, emit, arg);
    struct pl_delivery delivery = { .emit = emit, .arg = arg };
    int rc = g_pl.in->deliver(s->node, INNER(s), udp, d, n, pl_emit, &delivery);
    if (delivery.useful) {
        unsigned now = (unsigned)pl_now_ms();
        /* Один общий timestamp на слот; не брать мьютекс на каждый сегмент. */
        struct pl_slot *sl = &g_pl.slot[s->slot];
        unsigned at = __atomic_load_n(&sl->rx_at, __ATOMIC_RELAXED);
        if (!at || now - at >= 250u || __atomic_load_n(&sl->rx_check, __ATOMIC_RELAXED) == 1) {
            pthread_mutex_lock(&g_pl.mu);
            if (sl->gen == s->gen) {
                __atomic_store_n(&sl->rx_at, now, __ATOMIC_RELAXED);
                if (__atomic_load_n(&sl->rx_check, __ATOMIC_RELAXED) == 1)
                    __atomic_store_n(&sl->rx_check, 2, __ATOMIC_RELAXED);
            }
            pthread_mutex_unlock(&g_pl.mu);
        }
    }
    return rc;
}

static int pl_match(const void *ctx, const void *dst, const void *src) {
    (void)ctx;
    const struct pl_sess *d = dst, *s = src;
    if (!s->node || s->slot < 0) return -1;
    pthread_mutex_lock(&g_pl.mu);
    const struct pl_slot *sl = &g_pl.slot[s->slot];
    int live = sl->gen == s->gen && sl->up;
    pthread_mutex_unlock(&g_pl.mu);
    if (!live) return -1;
    if (!d->trace && g_pl.cf.by == POOL_BY_CONNECTION) return 1;
    return d->slot == s->slot;
}

static int pl_stale(const void *ctx, const void *sess) {
    (void)ctx;
    const struct pl_sess *s = sess;
    if (s->slot < 0 || !s->node || s->nidx < 0 || (size_t)s->nidx >= g_pl.lat_n) return 0;
    /* Сбрасывается только узел, признанный мёртвым после выбора. Слот, пересевший на быстрый узел
     * (pick: latency), соединения прежнего не рвёт: тот жив, они доживают на нём. */
    return (int)(__atomic_load_n(&g_pl.dead_at[s->nidx], __ATOMIC_ACQUIRE) - s->ep) > 0;
}

static void pl_lost(const void *ctx, const void *sess) {
    (void)ctx;
    const struct pl_sess *s = sess;
    if (s->slot < 0) return;
    pthread_mutex_lock(&g_pl.mu);
    struct pl_slot *sl = &g_pl.slot[s->slot];
    if (sl->gen == s->gen && sl->up && pl_now_ms() - sl->checked_at >= PL_LOST_GAP_MS) {
        sl->lost = 1;
        pl_kick(s->slot);
    }
    pthread_mutex_unlock(&g_pl.mu);
}

static struct dialer_ops g_pl_ops;

/* ---- подъём -------------------------------------------------------------------------------------- */

struct pl_ready { stack_ready_fn ready; void *arg; };

/* Явный узел принимает соединения сразу. Привязка маршрута — не приговор здоровью:
 * up с watch будет только после пробы и лишь при работающем потоке слежки. */
static void pl_ready_cb(void *arg, const char *dev) {
    const struct pl_ready *r = arg;
    snprintf(g_pl.dev, sizeof g_pl.dev, "%s", dev ? dev : "");
    pthread_mutex_lock(&g_pub_mu);
    if (g_pl.initial_pending)
        evline_emit(EVLINE_POOL_DEVICE, "dev", EVLINE_STR, g_pl.dev, (const char *)NULL);
    pthread_attr_t a;
    pthread_attr_init(&a);
    /* Проверка держит соединение (struct transport, ~40 КБ) на своём стеке. */
    pthread_attr_setstacksize(&a, thread_stack(512 * 1024));
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_t t;
    if (g_pl.watch.watch_peer_path && g_pl.watch.peer_port && g_pl.cf.proto->ops->peer)
        peer_watch_start(&g_peerwatch, pl_network);
    int err = pthread_create(&t, &a, pl_thread, NULL);
    pthread_attr_destroy(&a);
    if (err) {
        log_error("node watch thread not created (%s), a lost node will not be noticed", strerror(err));
    }
    g_pl.watch_failed = err != 0;
    pl_publish_locked();
    pthread_mutex_unlock(&g_pub_mu);
    if (g_pl.cf.pick == POOL_PICK_LATENCY && pl_lat_start() != 0)
        log_warn("node latency thread not created, nodes are taken in order");
    if (r->ready) r->ready(r->arg, dev);
}

/* Слоты и таблица пула по настройке pc; дайлер для стека или NULL — нет памяти. Отдельно от pool_run
 * ради стенда (tests/poolmatch.c): он заводит пул без устройства. */
/* Размер каждого поля проверяется отдельно: в старом/неполном хвосте
 * нельзя читать даже часть указателя. Не копировать пользовательский хвост. */
#define PL_EXT_HAS(n, field) ((n) >= offsetof(struct pool_watch_extensions, field) + sizeof(out->field))
static int pl_watch_copy(struct pool_watch_extensions *out, const struct pool_watch_extensions *ext) {
    *out = (struct pool_watch_extensions){0};
    if (!ext) return 0;
    size_t n = ext->size;
    if (!PL_EXT_HAS(n, version) || ext->version != POOL_WATCH_EXT_VERSION) return -1;
    if (PL_EXT_HAS(n, health)) out->health = ext->health;
    if (PL_EXT_HAS(n, peer_port)) out->peer_port = ext->peer_port;
    if (PL_EXT_HAS(n, peer_mark)) out->peer_mark = ext->peer_mark;
    if (PL_EXT_HAS(n, watch_peer_path)) out->watch_peer_path = ext->watch_peer_path;
    return 0;
}
#undef PL_EXT_HAS

static const struct dialer *pool_setup_watch(const struct pool_cfg *pc,
                                            const struct pool_watch_extensions *watch) {
    /* Сроки слежки — по CLOCK_MONOTONIC: во сне телефона эти часы стоят, и слежка его не будит. */
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&g_pl.cv, &ca);
    pthread_condattr_destroy(&ca);
    g_pl.cf = *pc;
    g_pl.watch = watch ? *watch : (struct pool_watch_extensions){0};
    g_pl.recover_after = 0;
    g_pl.initial_pending = !pc->checked && pc->sel_n == 1;
    g_pl.said_up = g_pl.initial_pending ? -1 : 0;
    g_pl.watch_failed = 0;
    free(g_pl.pub_large);
    g_pl.pub_large = NULL;
    g_pl.pub_n = -1;
    g_pl.oom_count = g_pl.state_pending = 0;
    g_pl.in = pc->proto->ops;
    if (g_pl.cf.interval_s <= 0)
        g_pl.cf.interval_s = g_pl.cf.pick == POOL_PICK_LATENCY ? POOL_LAT_INTERVAL_S : POOL_INTERVAL_S;
    if (g_pl.cf.tolerance_ms < 0) g_pl.cf.tolerance_ms = POOL_LAT_TOLERANCE_MS;
    /* Замер и смерть — по индексу узла: таблицы до наибольшего кандидата. */
    g_pl.lat_n = 0;
    for (size_t k = 0; k < pc->sel_n; k++)
        if (pc->sel[k] >= 0 && (size_t)pc->sel[k] + 1 > g_pl.lat_n) g_pl.lat_n = (size_t)pc->sel[k] + 1;
    if (pc->first >= 0 && (size_t)pc->first + 1 > g_pl.lat_n) g_pl.lat_n = (size_t)pc->first + 1;
    free(g_pl.lat);
    free(g_pl.dead_at);
    g_pl.lat = malloc((g_pl.lat_n ? g_pl.lat_n : 1) * sizeof *g_pl.lat);
    g_pl.dead_at = calloc(g_pl.lat_n ? g_pl.lat_n : 1, sizeof *g_pl.dead_at);
    free(g_pl.smp);
    free(g_pl.lst);
    g_pl.smp = malloc((g_pl.lat_n ? g_pl.lat_n : 1) * PL_LAT_SAMPLES * sizeof *g_pl.smp);
    g_pl.lst = calloc(g_pl.lat_n ? g_pl.lat_n : 1, sizeof *g_pl.lst);
    if (!g_pl.lat || !g_pl.dead_at || !g_pl.smp || !g_pl.lst) {
        log_warn("out of memory for node latency");
        return NULL;
    }
    for (size_t k = 0; k < g_pl.lat_n; k++) g_pl.lat[k] = -2;
    for (size_t k = 0; k < g_pl.lat_n * PL_LAT_SAMPLES; k++) g_pl.smp[k] = -1;
    g_pl.geo_port = 0;
    g_pl.deaths = 0;
    if (g_pl.cf.active < 1) g_pl.cf.active = 1;
    /* Слотов — не больше кандидатов: держать активными больше узлов, чем их есть, нечем. */
    g_pl.n = g_pl.cf.active;
    if ((size_t)g_pl.n > pc->sel_n) {
        log_warn("%d active nodes requested, only %zu candidates, all of them are active", g_pl.cf.active,
                 pc->sel_n);
        g_pl.n = (int)pc->sel_n;
    }
    if (g_pl.n < 1) g_pl.n = 1;
    g_pl.slot = calloc((size_t)g_pl.n, sizeof *g_pl.slot);
    free(g_pl.live);
    g_pl.live = malloc((size_t)g_pl.n * sizeof *g_pl.live);
    if (!g_pl.slot || !g_pl.live) { log_error("out of memory for node slots"); return NULL; }
    uint64_t now = pl_now_ms();
    for (int i = 0; i < g_pl.n; i++) {
        g_pl.slot[i].node = -1;
        g_pl.slot[i].retry = PL_RETRY_S;
        g_pl.slot[i].due = now;            /* пустой слот ищет узел сразу */
    }
    /* Первый слот — узел, выбранный при подъёме. Проверен перебором — следующая проверка через
     * период; назван человеком — сразу. */
    pl_slot_set(&g_pl.slot[0], pc->first, 1);
    g_pl.slot[0].checked_at = now;
    g_pl.slot[0].due = pc->checked ? now + (uint64_t)g_pl.cf.interval_s * 1000ull : now;

    g_pl_ops = *g_pl.in;
    g_pl_ops.sess_size = PL_HDR + g_pl.in->sess_size;
    g_pl_ops.peer = pl_peer;
    g_pl_ops.describe = pl_describe;
    g_pl_ops.strerror = pl_strerror;
    g_pl_ops.connect = pl_connect;
    g_pl_ops.take = pl_take;
    g_pl_ops.close = pl_close;
    g_pl_ops.clear = pl_clear;
    g_pl_ops.fd = pl_fd;
    g_pl_ops.has_data = pl_has_data;
    g_pl_ops.aux_fd = g_pl.in->aux_fd ? pl_aux_fd : NULL;
    g_pl_ops.aux_drain = g_pl.in->aux_drain ? pl_aux_drain : NULL;
    g_pl_ops.aux_pending = g_pl.in->aux_pending ? pl_aux_pending : NULL;
    g_pl_ops.flow_open = pl_flow_open;
    g_pl_ops.send = pl_send;
    g_pl_ops.room = pl_room;
    g_pl_ops.live = g_pl.in->live ? pl_live : NULL;
    g_pl_ops.out_pending = g_pl.in->out_pending ? pl_out_pending : NULL;
    g_pl_ops.out_flush = g_pl.in->out_flush ? pl_out_flush : NULL;
    g_pl_ops.up_max = g_pl.in->up_max ? pl_up_max : NULL;
    g_pl_ops.raw_fd = (g_pl.in->caps & DC_RAW_FD) && g_pl.in->raw_fd ? pl_raw_fd : NULL;
    if (!g_pl_ops.raw_fd) g_pl_ops.caps &= ~(unsigned)DC_RAW_FD;
    g_pl_ops.dgram_frame = pl_dgram_frame;
    g_pl_ops.read = pl_read;
    g_pl_ops.deliver = pl_deliver;
    g_pl_ops.peer_of = pl_peer_of;
    g_pl_ops.match = pl_match;
    g_pl_ops.stale = pl_stale;
    g_pl_ops.lost = pl_lost;

    /* Статический: стек держит указатель до конца процесса. */
    static struct dialer d;
    d.ops = &g_pl_ops;
    d.ctx = &g_pl;
    d.silence_s = pc->silence_s;
    pl_heap_setup();
    return &d;
}

static const struct dialer *pool_setup(const struct pool_cfg *pc) {
    return pool_setup_watch(pc, NULL);
}

int pool_run(const struct tun_out *o, const struct pool_cfg *pc, stack_ready_fn ready, void *arg) {
    const struct dialer *d = pool_setup(pc);
    if (!d) return 1;
    static struct pl_ready r;
    r.ready = ready;
    r.arg = arg;
    return stack_run(o, d, pl_ready_cb, &r);
}

/* Run-scoped adapter forwards the selected node and the inner session. */
static int pl_shutdown_write(void *context, const void *ctx, void *sess) {
 (void)ctx;
 const struct stack_flow_extensions *ext = context;
 struct pl_sess *s = sess;
 return s->node && ext->shutdown_write ?
 ext->shutdown_write(ext->context, s->node, INNER(s)) : SEND_UNSUPPORTED;
}
static int pl_read_end(void *context, const void *sess) {
 const struct stack_flow_extensions *ext = context;
 return ext->read_end ? ext->read_end(ext->context, CINNER(sess)) : STACK_FLOW_END_UNKNOWN;
}
static int pl_can_halfclose(void *context, const void *ctx, const void *sess) {
 (void)ctx;
 const struct stack_flow_extensions *ext = context;
 const struct pl_sess *s = sess;
 return s->node && ext->can_halfclose ?
 ext->can_halfclose(ext->context, s->node, CINNER(s)) : 0;
}
int pool_run_ex(const struct tun_out *o, const struct pool_cfg *pc,
                const struct stack_flow_extensions *ext, stack_ready_fn ready, void *arg) {
    return pool_run_with_extensions(o, pc, ext, NULL, ready, arg);
}

int pool_run_with_extensions(const struct tun_out *o, const struct pool_cfg *pc,
                             const struct stack_flow_extensions *ext, const struct pool_watch_extensions *watch,
                             stack_ready_fn ready, void *arg) {
    struct pool_watch_extensions cfg;
    if (pl_watch_copy(&cfg, watch) != 0) {
        log_error("unsupported version or size of the pool watch extension");
        return 1;
    }
    if (!ext && !watch) return pool_run(o, pc, ready, arg);
    if (ext && (ext->size < sizeof(*ext) || ext->version != STACK_FLOW_EXT_VERSION)) return 1;
    const struct dialer *d = pool_setup_watch(pc, &cfg);
    if (!d) return 1;
    struct pl_ready r = { .ready = ready, .arg = arg };
    if (!ext) return stack_run(o, d, pl_ready_cb, &r);
    const struct stack_flow_extensions adapter = {
        sizeof(adapter), STACK_FLOW_EXT_VERSION, (void *)ext, pl_shutdown_write, pl_read_end, pl_can_halfclose
    };
    return stack_run_ex(o, d, &adapter, pl_ready_cb, &r);
}
