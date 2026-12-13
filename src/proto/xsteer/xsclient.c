/* xsteer: цикл пира. TUN с одной стороны, поддельный TCP до хаба с другой.
 *
 * УСТРОЙСТВО ЦИКЛА. Один поток, один poll на два дескриптора, ни одного блокирующего вызова.
 * Наружу: чтение TUN → шифрование НА МЕСТЕ → заголовки записи и TCP ПЕРЕД нагрузкой в том же
 * буфере → отправка. Обратно: recvmmsg пачкой → разбор сегмента → окно приёма → расшифровка
 * на месте → запись в TUN. Копий нагрузки нет ни одной в обе стороны.
 *
 * ПОЧЕМУ ОДИН ПОТОК В ЭТОЙ ВЕРСИИ. Замер (tests/xsbench.c) показал, что 95% стоимости пакета
 * — это AEAD, а всё остальное вместе 4,6%. Значит второй поток даёт почти ровно второе ядро,
 * и на роутере с одним ядром давать нечего. Многопоточность здесь выражается не потоками
 * внутри одного соединения (там общий номер последовательности, то есть общее изменяемое
 * состояние), а НЕСКОЛЬКИМИ СОЕДИНЕНИЯМИ — по одному на поток, каждое со своими ключами и
 * своим смещением. Это следующий шаг, и он не потребует ломать ничего здесь: цикл уже
 * оперирует одним соединением как единицей владения.
 *
 * ЧЕГО В ЭТОЙ ВЕРСИИ НЕТ, СКАЗАНО ПРЯМО. Смены ключей «поднять новое, потом отпустить
 * старое» (make-before-break) ещё нет: при достижении порога соединение поднимается заново, и
 * туннель молчит один круг обмена. Порог — гигабайт или двадцать минут, то есть на обычной
 * скорости это раз в двадцать минут; но назвать это надо, а не оставить читателю.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <netinet/tcp.h>

#include "xsconn.h"
#include "xsconf.h"
#include "xslink.h"
#include "xsinvite.h"
#include <sys/stat.h>
#include "wipe.h"
#include "xsepoch.h"
#include "xshake.h"
#include "xsprovider.h"
#include "xsservice.h"
#include "xschannel.h"
#include "xsquic.h"
#include "xsroute.h"
#include "xsstream.h"
#include "tun.h"
#include "reality.h"
#include "run.h"
#include "evline.h"
#include "ctlcall.h"

#include "plugkit.h"
#include "device_name.h"
#include "xscmd.h"
#include "platform.h"
#include "err.h"

#define LOG_W "steer[warn] xsteer: "
#define LOG_I "steer[info] xsteer: "

/* Пачка на приёме: до XSC_BATCH сегментов за один системный вызов. Шестнадцать, как в
 * obfs.c, и по той же причине — пачка больше упирается уже не в вызовы, а в задержку. */
#define XSC_BATCH 16

/* Обратная связь по сборке разрезанных записей. Десять секунд везём по одному кадру после жалобы
 * той стороны — достаточно, чтобы всплеск потерь прошёл, и мало, чтобы надолго терять выигрыш
 * пачек; сообщаем не чаще раза в две секунды; наращиваем обратно раз в три. */
/* ---- режим потока (xsstream.h) ---------------------------------------------
 *
 * Проба живости раз в две секунды. В потоке согласовывать MTU нечем — сегментацией
 * распоряжается ядро, — но проба нужна не ради размера: хаб отвечает на неё эхом, и это
 * ЕДИНСТВЕННЫЙ признак того, что канал несёт трафик в обратную сторону. Без него полный
 * туннель не отличил бы работающий хаб от хаба, который принимает всё и не отвечает ничем, а
 * разница между ними для человека — это разница между «VPN» и «нет интернета». Кадр
 * крохотный (четыре байта) и стоит столько же, сколько один keepalive.
 *
 * Столько же (2000) стоит в реализации на Go, и по той же причине: сторож считает канал живым,
 * пока кадры от хаба не старше пяти секунд, так что три пропущенные подряд пробы — уже не
 * случайность. */
#define XSC_STREAM_PROBE_MS 2000
/* Сколько ждать установления соединения TCP и рукопожатия. Раздельно: «порт не отвечает» и
 * «отвечает, но не наш хаб» — разные отказы, и человеку полезно знать, какой из них. */
#define XSC_STREAM_DIAL_MS  10000
#define XSC_STREAM_HS_MS    15000

#define XSC_REASM_COOL_MS   10000
#define XSC_REASM_REPORT_MS 2000
#define XSC_REASM_GROW_MS   3000

/* Буферы приёма и отправки лежат В СТРУКТУРЕ ВОРКЕРА, а не рядом с файлом: соединений у пира
 * несколько, каждое обслуживает свой поток, и общий буфер означал бы, что два потока пишут в
 * одну строку. Цена — около 50 КБ на воркера; на роутере с 128 МБ это ничто по сравнению с
 * тем, что общий буфер сломался бы только под нагрузкой и только иногда. */
/* Исходящая пачка. Отдельные строки, а не одна: пока пачка не отправлена, каждый сегмент
 * должен лежать целиком — sendmmsg читает их все за один вызов.
 *
 * Зачем пачка. Первый живой замер дал 0,64 Гбит/с при том, что один проход AEAD на этом
 * железе стоит вчетверо меньше: время уходило не в шифр, а в системные вызовы — по send() на
 * каждый пакет. Приём пачкой был с самого начала, отправка — нет, и перекос был виден именно
 * по замеру, а не по коду. */


/* ТЕКУЩИЙ MTU туннеля — общий на все воркеры, потому что устройство одно. Ставит его воркер 0
 * (он же ведёт пробой пути), остальные ЧИТАЮТ: им это нужно для подрезки MSS и для предела
 * чтения из TUN. Тип int и одно слово: чтение и запись целого слова на всех наших
 * архитектурах неделимы, а согласовывать больше нечего — значение меняется раз в минуты. */
static _Atomic int g_mtu_now;
/* И отдельно — ПОДТВЕРЖДЁННОЕ пробоем значение. Разница нужна: g_mtu_now в начале равен
 * безопасному низу, и остальные соединения, назвав его хабу, заставляли бы хаб опускать MTU
 * устройства на низ, пока пробой не закончится. Хабу называется только подтверждённое. */
static _Atomic int g_mtu_pub;

/* Название `spoke` в коде оставлено НАРОЧНО, хотя в текстах, журнале и настройках эта сторона
 * называется ПИРОМ. Причина простая: `xs_peer` в xsconf.h — уже занято, там это пир ИЗ
 * КОНФИГУРАЦИИ, и два разных `peer` в одном файле читались бы хуже, чем одно историческое имя.
 * Здесь `spoke` — состояние НАШЕЙ стороны (соединение, ключи, буферы одного воркера). */
struct rhythm {
    uint8_t key[13], score[2];
    long long at[2];
};

struct spoke {
    long long priority_until;
    struct xs_datagrams packets;
    int dg;
    /* Конфигурация и секреты — ОДНИ на все воркеры, по указателю. Копия у каждого означала бы
     * четыре копии приватного ключа в памяти вместо одной. */
    const struct xs_conf *conf;
    struct xs_secrets *sec;
    struct tun_dev tun;
    struct xs_conn conn;
    struct tls13_keys tx, rx;
    struct xs_win win;
    int up;                       /* рукопожатие прошло, данные можно нести */
    /* Номер этого соединения у пира. Пока соединение одно, он равен нулю; хаб по нему
     * различает соединения одной и той же пира и не вытесняет соседнее (см. xshake.h). */
    int conn_id;
    int mtu;
    uint8_t hub_pub[32];
    uint32_t hub_addr;
    int hub_port;
    long long handshake_at;
    /* Сколько раз это соединение поднималось ЗАНОВО за жизнь процесса, и почему в последний раз.
     *
     * ЗАЧЕМ СЧИТАТЬ. Восстановление туннеля после обрыва теперь происходит само и быстро — и
     * ровно поэтому снаружи его не видно: человек смотрит на работающий туннель и не знает, что
     * он за час переподнялся сорок раз. Один счётчик отличает «работает» от «работает, потому что
     * его чинят каждую минуту», а второй говорит, что именно чинят. Без них разбор жалобы «иногда
     * тормозит» начинается с догадок. */
    unsigned resets;
    const char *last_down;
    unsigned long long up_pkts, down_pkts, up_bytes, down_bytes, dropped;
    long long last_drop_warn;
    /* ---- согласование MTU (см. xswire.h) --------------------------------------
     * mtu_cap — предел, заданный человеком в конфигурации: его не превышаем никогда.
     * mtu_limit — наш предел по каналу; agreed — минимум с пределом хаба.
     * confirmed — размер, ПОДТВЕРЖДЁННЫЙ пробой; до подтверждения несём безопасный низ. */
    int mtu_cap, mtu_limit, mtu_agreed, mtu_confirmed;
    /* Границы поиска: lo заведомо проходит, hi заведомо нет (0 — пока неизвестно), cur —
     * размер, который проверяется сейчас. p_verify — стадия «проверяю прежнее значение»
     * повторного пробоя (см. probe_start). */
    int p_lo, p_hi, p_cur, p_tries, p_steps, p_verify;
    long long probe_sent, probe_next;
    int probing;
    char link_if[32];
    char state_path[320];
    const char *out_name;
    const char *dev;
    int managed;
    /* ---- пачки и сборка разрезанных записей (см. xswire.h) ----
     *
     * rb — буфер ОДНОЙ записи вместе с местом под заголовок TCP впереди: кадры читаются из TUN
     * прямо в него, на свои места, поэтому пачка собирается без единой лишней копии. hdrs, siov и
     * smm — заголовки сегментов и векторы для sendmmsg: сегмент собирается из двух кусков (свой
     * заголовок и часть записи), и копировать нагрузку не приходится вовсе. */
    uint8_t rb[20 + XS_REC_HDR + XS_MAX_RECORD + XS_TAG];
    uint8_t hdrs[XS_BATCH_FRAMES_MAX + 8][20];
    struct iovec siov[2 * (XS_BATCH_FRAMES_MAX + 8)];
    struct mmsghdr smm[XS_BATCH_FRAMES_MAX + 8];
    struct xs_reasm reasm;
    unsigned long long last_drops;
    /* batch_max — сколько кадров класть в одну запись СЕЙЧАС. Не постоянная величина: разрезанная
     * запись гибнет целиком при потере любого сегмента, поэтому на рваном пути пачка обязана
     * схлопываться до одного кадра. Растёт по чистой обратной связи, падает мгновенно. */
    int batch_max;
    int peer_split;               /* хаб объявил сборку разрезанных записей (XS_FLAG_SPLIT, I-556) */
    long long cool_until, last_report, last_grow, keep_next;

    /* Приём и отправка: свои у каждого воркера (см. выше). */
    uint8_t rx_buf[XSC_BATCH][XS_ROW_RX];
    struct mmsghdr mm[XSC_BATCH];
    struct iovec iov[XSC_BATCH];
    /* Буфер отправки одиночного кадра И сборки Hello. Больше строки пакета намеренно: с
     * постквантовым обменом ClientHello занимает около 1760 байт (столько же, сколько браузерный),
     * и в XS_ROW он не влезает — первая версия получала на этом XS_ESMALL с сообщением
     * «рукопожатие не собралось», не называя причину. */
    uint8_t txb[2560];
    /* Какой MTU этот воркер уже назвал хабу: своя сессия у каждого соединения, и хаб должен
     * знать размер по каждой — иначе подрезка MSS на обратном пути её пропустит. */
    int mtu_told;

    /* ---- режим потока (xsstream.h) ----------------------------------------------
     *
     * stream — режим выбран человеком (ключ --stream или поле спеки). Тогда поддельный TCP не
     * поднимается вовсе: ни сырого сокета, ни правила против RST, ни окна приёма, ни сборки
     * разрезанных записей, ни проб пути.
     *
     * st выделяется НА ВРЕМЯ соединения, а не лежит в структуре: в нём буфер чтения на 64 КБ,
     * и платить их в каждом воркере при поддельном TCP, где поток не используется, незачем —
     * на роутере с 128 МБ четыре таких буфера это уже заметно. */
    int stream, stream_port;
    struct xs_stream *st;
    struct xs_channel channel;
    uint32_t sock_mark;
    int mark_required, quic;
    long long retry_udp;
    /* Ратчет эпох: по одному на направление. Включается только в потоке — почему, сказано в
     * шапке xsepoch.h (в поддельном TCP смещение выбирает отправитель сегмента). */
    struct xs_epoch ep_tx, ep_rx;
    long long stream_rx;          /* когда последний раз пришла запись: тишина здесь = обрыв */
    /* Склейка соседних сегментов одного потока в одну запись в устройство (см. tun.h).
     * Буферов не держит: кадры внутри расшифрованной записи уже лежат подряд, и склейка
     * ссылается на них векторами. Отдаётся ВСЕГДА в конце обработки записи — пакет не живёт
     * дольше одного круга цикла, то есть задержки не появляется. */
    struct tun_gro gro;
};

/* Воркеры пира. Статические, а не на стеке: в каждом по 50 КБ буферов. */
static struct spoke g_sp[XS_CONNS_MAX];
static int g_conns = 1;
/* Обновление идёт по отдельной сессии, цикл TUN не ждёт сеть и диск. */
static pthread_mutex_t profile_lock=PTHREAD_MUTEX_INITIALIZER;
static struct xs_trust current_trust;
static _Atomic int signed_port, blocked;
static char *profile_path;

static void *profile_loop(void *arg);
/* Единственный читатель TUN раздаёт целые IP-пакеты по хешу потока.
 * Вторичные очереди существуют только внутри процесса. */
static int flow_pair[XS_CONNS_MAX][2];
static _Atomic int flow_live[XS_CONNS_MAX], flow_target = 1, updating;
struct plateau {
    long long since, last, low;
    uint64_t lo, hi;
    int expanded;
};

static int scale_sample(struct plateau *p, long long now, uint64_t rate, int limited) {
    if (now - p->last > 6000) *p = (struct plateau){0};
    p->last = now;
    if (p->expanded) {
        if (limited || rate*100 < p->lo*80 || rate*100 > p->hi*XS_CONNS_MAX*112) {
            if (!p->low) p->low = now;
            if (now - p->low >= 6000) *p = (struct plateau){0};
        } else p->low = 0;
    } else if (rate < 256 || limited) {
        *p = (struct plateau){0};
    } else {
        uint64_t lo = rate < p->lo ? rate : p->lo, hi = rate > p->hi ? rate : p->hi;
        if (!p->since || hi*100 > lo*112) {
            p->since = now;
            p->lo = p->hi = rate;
        } else {
            p->lo = lo;
            p->hi = hi;
        }
        p->expanded = now - p->since > 30000;
    }
    return p->expanded ? XS_CONNS_MAX : 1;
}

static int interactive(const uint8_t *p, size_t n, int rx, long long now);

static ssize_t flow_read(struct spoke *s, uint8_t *b, size_t cap, long long now, int *priority) {
    *priority = 0;
    if (!s->conf->trust.enabled) return tun_read_packet(&s->tun, b, cap);
    if (s->conn_id) return recv(flow_pair[s->conn_id][1], b, cap, MSG_DONTWAIT);
    for (unsigned i=0; i<32; i++) {
        ssize_t n = tun_read_packet(&s->tun, b, cap);
        if (n <= 0) return n;
        /* Классификация выполняется один раз, до распределения потоков.
         * Срочный пакет остаётся на основном пути и может уйти DATAGRAM. */
        if (interactive(b, (size_t)n, 0, now)) {
            s->priority_until = now + 2000;
            *priority = 1;
            return n;
        }
        if (flow_target == 1) return n;
        unsigned ids[XS_CONNS_MAX], count = 0;
        if (now >= s->priority_until) ids[count++] = 0;
        for (unsigned j = 1; j < XS_CONNS_MAX; j++)
            if (flow_live[j]) ids[count++] = j;
        if (!count) return n;
        unsigned id = ids[xs_flow_hash(b, (size_t)n) % count];
        if (!id) return n;
        if (send(flow_pair[id][0],b,(size_t)n,MSG_DONTWAIT|MSG_NOSIGNAL) != n) s->dropped++;
    }
    return -1;
}

/* Конфигурация и секреты — по одному экземпляру на процесс. */
static struct xs_conf g_cf;
static struct xs_secrets g_sc;

/* Состояние на диск: его читают сторож (жив ли туннель) и status. Отдельным файлом, а не
 * через опрос процесса, потому что проверка процесса — это запуск процесса, а status
 * опрашивают раз в пять секунд. */
/* Помощник выхода (есть {conf}) пишет файл состояния выхода (steer-api.md, 2.2): status ядра
 * вкладывает его в outputs.<имя>.plugin.state, `steer xsteer-peers` печатает. Событием state ядро
 * будится только на смене заметного — связь, MTU, соединения, хаб, разгрузка, обрывы, — а не на
 * счётчиках, которые меняются каждые две секунды: их status читает из файла сам, когда спросят. */
static char *g_state_key;

/* Снимки передаются при смене состояния и по таймеру. Так даже на 32-битном
 * роутере счётчик читается целиком, без блокировки на каждом пакете. */
static pthread_mutex_t g_stats_lock = PTHREAD_MUTEX_INITIALIZER;
static struct spoke_stats {
    unsigned long long up_pkts, up_bytes, down_pkts, down_bytes, dropped, resets;
    long long handshake_at;
    int up;
} g_stats[XS_CONNS_MAX];

static void stats_publish(const struct spoke *s) {
    pthread_mutex_lock(&g_stats_lock);
    g_stats[s->conn_id] = (struct spoke_stats){
        s->up_pkts, s->up_bytes, s->down_pkts, s->down_bytes, s->dropped, s->resets,
        s->handshake_at, s->up
    };
    pthread_mutex_unlock(&g_stats_lock);
}

static void state_write(struct spoke *s) {
    stats_publish(s);
    /* Файл и ключ последнего события принадлежат только первому воркеру. */
    if (s->conn_id) return;
    const struct pk_out *po = pk_out();
    /* Без {conf}: ребёнок демона с трубой событий файла не пишет (демон знает здоровье из up/down);
     * клиент, поднятый netifd или руками, пишет xsteer-<устройство>.json, как раньше. */
    if (!po && evline_enabled()) return;
    char *buf = NULL;
    size_t bn = 0;
    FILE *f = open_memstream(&buf, &bn);
    if (!f) return;
    char fp[12];
    xs_key_fp(s->hub_pub, fp);
    /* Туннель работает, пока живо хотя бы одно соединение. */
    unsigned long long tp = 0, tb2 = 0, rp = 0, rb = 0, dr = 0, resets = 0;
    int any_up = 0;
    long long hs_at = 0;
    pthread_mutex_lock(&g_stats_lock);
    for (int i = 0; i < g_conns; i++) {
        const struct spoke_stats *v = &g_stats[i];
        tp += v->up_pkts;   tb2 += v->up_bytes;
        rp += v->down_pkts; rb  += v->down_bytes;
        dr += v->dropped;
        resets += v->resets;
        if (v->up) any_up++;
        if (v->handshake_at > hs_at) hs_at = v->handshake_at;
    }
    pthread_mutex_unlock(&g_stats_lock);
    /* Разгрузка сегментации: что УДАЛОСЬ договориться с ядром, а не что просили.
     *
     * ЗАЧЕМ ЭТО СНАРУЖИ. Разгрузка — самая крупная прибавка к скорости из всего, что здесь есть
     * (на отдаче в устройство 3920 нс на пакет против 269 в склеенном кадре), и она НЕОБЯЗАТЕЛЬНА:
     * устройство без multi_queue, ядро без TUNSETOFFLOAD, переменная STEER_TUN_NOGSO в окружении —
     * и туннель работает ровно так же, только в разы медленнее. Отличить «медленно, потому что
     * канал» от «медленно, потому что разгрузка не встала» изнутри интерфейса иначе нечем: оба
     * состояния выглядят как работающий туннель.
     *
     * Берётся у ПЕРВОЙ очереди: флаги у всех очередей одни (tun_open открывает их одним набором),
     * а очередь ноль есть всегда. */
    const struct tun_dev *t0 = &g_sp[0].tun;
    const char *last_down = s->last_down;
    fprintf(f, "{\"schema\":1,\"out\":\"%s\",\"up\":%s,\"mtu\":%d,\"conns\":%d"
               ",\"hub\":\"%s:%d\""
               ",\"hub_key\":\"%s\",\"handshake_age\":%lld"
               ",\"stream\":%s,\"offload\":{\"gso\":%s,\"gro\":%s,\"rx\":%s}"
               ",\"mtu_confirmed\":%d,\"resets\":%llu"
               ",\"tx_packets\":%llu,\"tx_bytes\":%llu"
               ",\"rx_packets\":%llu,\"rx_bytes\":%llu,\"dropped\":%llu",
            s->out_name, any_up ? "true" : "false", s->mtu, s->conf->trust.enabled ? any_up : g_conns,
            s->conf->peer[0].endpoint,
            /* Порт называется ТОТ, к которому мы на самом деле подключены: в режиме потока он
             * может быть задан отдельно, и «в состоянии один порт, в журнале другой» — верный
             * способ искать причину не там. */
            s->stream && s->stream_port ? s->stream_port : s->conf->peer[0].endpoint_port, fp,
            hs_at ? (xs_now_ms() - hs_at) / 1000 : -1,
            s->stream ? "true" : "false",
            t0->gso ? "true" : "false", t0->gro ? "true" : "false",
            t0->rx_gso ? "true" : "false",
            s->mtu_confirmed, resets,
            tp, tb2, rp, rb, dr);
    /* Причина последнего обрыва — только если он был. Пустая строка вместо отсутствия поля
     * читалась бы как «обрыв был, причина неизвестна», а это другое утверждение. */
    if (s->conf->trust.enabled)
        fprintf(f, ",\"protocol\":2,\"service\":\"xtun\",\"hub_role\":%u,\"valid_until\":%llu",
                s->channel.peer.role, (unsigned long long)s->channel.until);
    if (s->conf->trust.enabled) fprintf(f, ",\"transport\":\"%s\"", s->quic ? "quic" : "tcp");
    xs_identity_json(f,s->conf);
    if (last_down) fprintf(f, ",\"last_down\":\"%s\"", last_down);
    fprintf(f, "}");
    fclose(f);
    if (!buf) return;
    /* Секретов в файле нет — печатает его тот же код, что xs_conf_json, и приватного ключа он не
     * видит по построению. */
    if (po) {
        char key[400];
        snprintf(key, sizeof key, "%d|%d|%d|%s|%d|%d%d%d|%d|%llu|%s", any_up, s->mtu, s->conf->trust.enabled ? any_up : g_conns,
                 s->conf->peer[0].endpoint, s->stream, t0->gso, t0->gro, t0->rx_gso, s->mtu_confirmed, resets,
                 last_down ? last_down : "");
        int changed = !g_state_key || strcmp(g_state_key, key) != 0;
        if (changed) { free(g_state_key); g_state_key = strdup(key); }
        /* Файл — всегда (счётчики свежие), событие — только на смене заметного. */
        char tmp[4200];
        snprintf(tmp, sizeof tmp, "%s.tmp", po->status_path);
        FILE *w = fopen(tmp, "w");
        if (w) {
            fputs(buf, w);
            fputc('\n', w);
            if (fclose(w) == 0 && rename(tmp, po->status_path) == 0) {
                if (changed) evline_emit("state", (const char *)NULL);
            } else unlink(tmp);
        }
        free(buf);
        return;
    }
    char tmp[336];
    snprintf(tmp, sizeof(tmp), "%s.tmp", s->state_path);
    FILE *w = fopen(tmp, "w");
    if (w) {
        fputs(buf, w);
        fputc('\n', w);
        fclose(w);
        /* Переименование, а не запись на месте: читатель не должен увидеть половину файла. */
        rename(tmp, s->state_path);
    }
    free(buf);
}

/* Поднять TUN. Два режима, и разница между ними — В ТОМ, КТО ВЛАДЕЕТ УСТРОЙСТВОМ.
 *
 * managed == 0 (выход спеки): устройство создаём и настраиваем мы — адрес из конфигурации,
 * MTU из накладных, — как это делает клиент VLESS.
 *
 * managed == 1 (режим netifd; обработчик протокола и страница LuCI едут в пакете
 * luci-app-splify2, потому что это часть интерфейса, а не движка): устройство уже создано,
 * адрес, MTU и
 * зону firewall ему даёт netifd. Мы его только ОТКРЫВАЕМ и ничего не трогаем: две стороны,
 * настраивающие одно устройство, — это гонка, в которой проигрывает та, что настроила первой,
 * и заметно это будет как «MTU иногда не тот». Но MTU мы ПРОВЕРЯЕМ: если netifd дал больше,
 * чем влезает в конверт, большие пакеты будут пропадать молча — худший класс отказов. */
static int tun_up_queues(struct spoke *s, struct tun_dev *q, int want, const char *dev,
                         int managed) {
    int n = tun_open(q, want, dev);
    if (n < 0) {
        fprintf(stderr, LOG_W "нет %s — %s\n", plat()->tun_dev, plat()->tun_hint);
        return -1;
    }
    s->tun = q[0];
    /* TUN переводится в НЕБЛОКИРУЮЩИЙ режим, и это не тонкая настройка, а условие
     * работоспособности. Пакеты читаются пачкой, до XS*_BATCH за одно событие poll: на
     * блокирующем дескрипторе второе чтение, когда пакетов больше нет, останавливает весь
     * цикл НАВСЕГДА. Именно так и вышло при первом живом прогоне — хаб печатал «слушаю» и
     * замолкал, не отвечая на SYN, и снаружи это выглядело как «сеть не доходит». */
    for (int i = 0; i < n; i++) {
        int fl = fcntl(q[i].fd, F_GETFL, 0);
        fcntl(q[i].fd, F_SETFL, fl | O_NONBLOCK);
    }

    if (managed) {
        char path[128], buf[32];
        snprintf(path, sizeof(path), "/sys/class/net/%.32s/mtu", dev);
        FILE *mf = fopen(path, "r");
        int dev_mtu = 0;
        if (mf) {
            if (fgets(buf, sizeof(buf), mf)) dev_mtu = atoi(buf);
            fclose(mf);
        }
        /* Зажимаем, а не только предупреждаем: по этому числу считается предельный сегмент. */
        if (dev_mtu > 0) s->mtu = xs_mtu_clamp(dev_mtu);
        fprintf(stderr, LOG_I "%s: устройством владеет netifd, MTU %d (накладные %d)\n",
                dev, s->mtu, XS_OVERHEAD);
        if (dev_mtu > XS_MTU_DEF)
            fprintf(stderr, LOG_W "%s: MTU %d больше предела %d для канала 1500 — большие "
                                  "пакеты будут пропадать; поставьте mtu %d в настройках "
                                  "интерфейса\n", dev, dev_mtu, XS_MTU_DEF, XS_MTU_DEF);
        return n;
    }

    char addr[24], mtu[8];
    struct in_addr in;
    in.s_addr = htonl(s->conf->addr);
    snprintf(addr, sizeof(addr), "%s/%d", inet_ntoa(in), s->conf->addr_plen);
    snprintf(mtu, sizeof(mtu), "%d", s->mtu);
    const char *a1[] = { "ip", "addr", "replace", addr, "dev", dev, NULL };
    const char *a2[] = { "ip", "link", "set", "dev", dev, "mtu", mtu, "up", NULL };
    if (run_quiet(a1) != 0 || run_quiet(a2) != 0) {
        fprintf(stderr, LOG_W "не удалось настроить %s\n", dev);
        return -1;
    }
    fprintf(stderr, LOG_I "%s: MTU %d (накладные %d)\n", dev, s->mtu,
            XS_OVERHEAD);
    return n;
}

/* Рукопожатие прошло — up демону, с именем устройства (поле dev, evline.h).
 *
 * По первому такому up за жизнь процесса демон привязывает к устройству маршрут выхода
 * (daemon/supd.c, route_up) — это не работа клиента: bind_device — код демона, и в бинарник
 * модуля на libsteer он не едет. Следующие up (второе соединение, новое
 * рукопожатие после обрыва) несут то же dev, и демон их за привязку не считает: маршрут после
 * отказа возвращает сторож, как и раньше.
 *
 * Привязка по up, а не по подъёму устройства (как было, когда клиент звал bind_device сам в
 * spoke_run): пока рукопожатия нет, устройство трафик не несёт — send_frame без s->up его
 * выбрасывает, — и таблица, привязанная к нему, уводила бы трафик выхода в пустоту даже при
 * on_fail=direct, а при хабе, который не отвечает, так до решения сторожа. Теперь до up таблица
 * держит то, что поставили apply или сторож. */
static void xs_emit_up(const struct spoke *s) {
    if (s->dev && s->dev[0])
        evline_emit("up", "dev", EVLINE_STR, s->dev, (const char *)NULL);
    else
        evline_emit("up", (const char *)NULL);
}

/* Одно рукопожатие целиком. Блокирующее по существу: до его конца нести нечего, а
 * усложнять цикл ради параллельности с самим собой незачем. Ждём с таймаутом, потому что
 * молчащий хаб не должен подвесить процесс — procd поднимет заново. */
static int do_handshake(struct spoke *s) {
    struct xs_hs hs;
    size_t hn = 0;
    /* В рукопожатие уходит НАШ ПРЕДЕЛ, а не текущий MTU устройства: согласовывать надо
     * возможности сторон, а не то, что случайно стоит на интерфейсе прямо сейчас. */
    int rc = xs_hs_client_hello(&hs, s->sec, s->hub_pub, s->conf->sni,
                               s->mtu_limit ? s->mtu_limit : s->mtu, s->conn_id,
                               s->txb, sizeof(s->txb), &hn);
    if (rc != 0) { fprintf(stderr, LOG_W "рукопожатие не собралось: %d\n", rc); return rc; }
    /* Hello уезжает ПО СЕГМЕНТАМ, как у браузера: с постквантовым обменом он больше одного
     * сегмента по построению (1759 байт против 537 без него — столько же, сколько у настоящего
     * Chrome). Отправлять его одним куском нельзя: такой пакет либо не дойдёт, либо приедет
     * фрагментированным, и то и другое видно на проводе сразу. */
    {
        size_t max_seg = (size_t)XS_MTU_DEF + XS_OVERHEAD - 40;
        for (size_t off = 0; off < hn; off += max_seg) {
            size_t part = hn - off;
            if (part > max_seg) part = max_seg;
            if (xs_conn_send(&s->conn, 0x18 /* PSH|ACK */, s->txb + off, part, 0) != 0) goto failed;
        }
    }

    long long deadline = xs_now_ms() + 5000;
    uint8_t in[XS_ROW * 2];
    size_t got = 0;
    for (;;) {
        long long left = deadline - xs_now_ms();
        if (left <= 0) {
            fprintf(stderr, LOG_W "хаб не ответил на рукопожатие\n");
            goto failed;
        }
        struct pollfd p = { s->conn.fd, POLLIN, 0 };
        int n = poll(&p, 1, (int)left);
        if (!n || (n < 0 && errno == EINTR)) continue;
        if (n < 0 || !(p.revents & POLLIN)) goto failed;
        uint8_t pkt[XS_ROW];
        ssize_t r = recv(s->conn.fd, pkt, sizeof(pkt), MSG_DONTWAIT);
        if (r < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) goto failed;
        if (r <= 0) continue;
        struct obfs_seg seg;
        if (obfs_parse(pkt, (size_t)r, &seg) != 0) continue;
        if (seg.sport != s->conn.dport || seg.dport != s->conn.sport) continue;
        int action = xs_conn_on_seg(&s->conn, &seg, xs_now_ms());
        if (action < 0) goto failed;
        if (!action) continue;
        /* Рукопожатие: тега у сегмента нет, ответ проверяет Noise целиком — номер подтверждения двигаем сразу. */
        xs_conn_rx_ok(&s->conn, seg.seq, seg.plen);
        /* Ответ хаба приходит одним сегментом: он собран так, чтобы влезть (см. xshake.c).
         * Но склеить два сегмента мы всё равно умеем — дешевле, чем однажды не понять почему
         * рукопожатие не проходит на канале с меньшим MSS. */
        if (got + seg.plen > sizeof(in)) goto failed;
        memcpy(in + got, seg.payload, seg.plen);
        got += seg.plen;
        /* ГРАНИЦУ ОТВЕТА ОПРЕДЕЛЯЕТ РАМКА ЗАПИСЕЙ, А НЕ КОД ОТКАЗА РАЗБОРА.
         *
         * Прежде здесь стояло «позвать finish и, если он сказал XS_EFORMAT, ждать остаток».
         * Это работало ровно потому, что ответ хаба всегда влезал в один сегмент, — а на
         * канале с меньшим MSS сломалось бы скрытно: xs_hs_client_finish ВБИРАЕТ прочитанное в
         * транскрипт по мере разбора, поэтому на неполном ответе он успевает вобрать
         * ServerHello, а повторный вызов на дособранном ответе вбирает его ВТОРОЙ РАЗ. Тег
         * подтверждения после этого не сходится при совершенно верной криптографии, и выглядит
         * это как «хаб не признал нас» — то есть причину искали бы в ключах и конфигурации.
         * Теперь finish зовётся один раз и только на целом ответе. */
        /* Фатальное оповещение TLS — это ОТВЕТ, и он говорит больше, чем тишина: хаб нас не
         * признал (не тот ключ, нас нет в его конфигурации). Без этой ветки ждать пришлось бы
         * до конца срока, а человек увидел бы «не ответил на рукопожатие» — то есть неправду. */
        if (got >= 2 && in[0] == 0x15) {
            fprintf(stderr, LOG_W "хаб ответил отказом TLS: нас нет в его конфигурации "
                                  "или публичный ключ не тот\n");
            goto failed;
        }
        if (!xs_hs_response_complete(in, got)) continue;
        size_t used = 0;
        rc = xs_hs_client_finish(&hs, in, got, &s->tx, &s->rx, &used);
        if (rc != 0) {
            fprintf(stderr, LOG_W "хаб не признал нас или ответил не тем: %d\n", rc);
            xs_hs_wipe(&hs);
            return rc;
        }
        break;
    }
    size_t fn = 0;
    rc = xs_hs_client_confirm(&hs, &s->tx, s->txb, sizeof(s->txb), &fn);
    if (rc == 0) rc = xs_conn_send(&s->conn, 0x18, s->txb, fn, 0);
    int peer_mtu = hs.peer.mtu;
    s->peer_split = xs_peer_splits(&hs.peer);   /* до xs_hs_wipe: он затирает рукопожатие целиком */
    xs_hs_wipe(&hs);
    if (rc != 0) return rc;

    /* СОГЛАСОВАНИЕ MTU, ступень первая: минимум из пределов сторон — «максимальное для обоих
     * устройств». Ступень вторая (проверка самого пути пробами) начинается ниже, потому что
     * канал у обоих может быть шире, чем путь между ними. */
    s->mtu_agreed = s->mtu_limit ? s->mtu_limit : XS_MTU_DEF;
    if (peer_mtu > 0 && peer_mtu < s->mtu_agreed) s->mtu_agreed = peer_mtu;
    if (s->mtu_cap > 0 && s->mtu_cap < s->mtu_agreed) s->mtu_agreed = s->mtu_cap;
    fprintf(stderr, LOG_I "предел согласован: %d (наш канал %s даёт %d, хаб называет %d%s)\n",
            s->mtu_agreed, s->link_if[0] ? s->link_if : "?",
            s->mtu_limit ? s->mtu_limit : XS_MTU_DEF, peer_mtu,
            s->mtu_cap ? ", в настройках задан предел" : "");
    xs_win_reset(&s->win);
    xs_reasm_reset(&s->reasm);
    /* Пачка начинается с двух кадров и растёт по чистой обратной связи: начинать с восьми значило
     * бы платить на рваном пути с первой же секунды.
     *
     * STEER_XS_COMPAT=1 оставляет один кадр в записи навсегда — это аварийный выключатель нового
     * формата на время обновления. Хаб предыдущей версии не умеет ни собирать разрезанную запись,
     * ни разбирать контейнер пачки, и пока он где-то работает, туннель к нему поднимается только
     * так. Переменной, а не настройкой в конфигурации: это временная мера на один рабочий день, а
     * не свойство выхода, и в spec.json ей места нет. */
    s->batch_max = (getenv("STEER_XS_COMPAT") || !s->peer_split) ? 1 : 2;
    s->cool_until = 0;
    s->last_drops = s->reasm.dropped;
    s->up = 1;
    xs_emit_up(s);
    s->handshake_at = xs_now_ms();
    fprintf(stderr, LOG_I "рукопожатие с хабом прошло, порт %u, шифр %s\n", s->conn.sport,
            s->tx.aead == TLS13_AEAD_AES128 ? "AES-128-GCM" : "ChaCha20-Poly1305");
    return 0;

failed:
    xs_hs_wipe(&hs);
    return -1;
}

/* Отправить один кадр открытого текста как запись. Служебные кадры (проба, эхо, итог) уходят
 * тем же путём, что данные: у них нет своего канала, и это нарочно — иначе появился бы второй
 * путь на проводе, который DPI различал бы по размеру и ритму. */
static int send_frame(struct spoke *s, const uint8_t *pt, size_t pn, long long now) {
    if (!s->up || pn > (size_t)XS_MTU_DEF) return -1;
    uint32_t rel = xs_conn_rel_next(&s->conn);
    uint8_t *rec = s->txb + XS_HDR_ROOM - XS_REC_HDR;
    memcpy(s->txb + XS_HDR_ROOM, pt, pn);
    if (xs_rec_build(rec, pn + XS_TAG) != 0) return -1;
    if (tls13_aead_seal(&s->tx, rel, rec, XS_REC_HDR, s->txb + XS_HDR_ROOM, pn,
                        s->txb + XS_HDR_ROOM + pn) != 0) return -1;
    size_t seglen = 0;
    uint8_t *seg = xs_conn_ahead(&s->conn, s->txb, XS_REC_HDR + pn + XS_TAG, &seglen, now);
    return send(s->conn.fd, seg, seglen, MSG_NOSIGNAL) < 0 ? -1 : 0;
}

/* Поставить устройству новый MTU. Делает это САМ движок в обоих режимах — и в режиме netifd
 * тоже, потому что согласование по определению узнаёт правильное значение позже, чем netifd
 * поднял интерфейс. Значение, заданное человеком в конфигурации, при этом никогда не
 * превышается: если он написал 1380, мы не поставим 1431, даже если путь его несёт. */
static void mtu_apply(struct spoke *s, const char *dev, int mtu, const char *why) {
    /* Тем же потолком, что и остальные два входа: пробой пути число ОПУСКАЕТ, но приходит оно
     * из провода, и проверять его надо против своих пределов, а не только против другого числа
     * из настроек. */
    mtu = xs_mtu_clamp(mtu);
    if (mtu == s->mtu) return;
    /* Устройство одно на все соединения, поэтому МЕНЯЕТ его только воркер 0 — тот же, что ведёт
     * пробой пути. Иначе несколько потоков дёргали бы `ip link` с разными числами, и на
     * устройстве оставалось бы то, чей вызов пришёл последним. */
    if (s->conn_id) return;
    char val[8];
    snprintf(val, sizeof(val), "%d", mtu);
    const char *a[] = { "ip", "link", "set", "dev", dev, "mtu", val, NULL };
    if (run_quiet(a) != 0) {
        fprintf(stderr, LOG_W "%s: не удалось поставить MTU %d\n", dev, mtu);
        return;
    }
    fprintf(stderr, LOG_I "%s: MTU %d → %d (%s)\n", dev, s->mtu, mtu, why);
    s->mtu = mtu;
    /* Публикуем остальным воркерам: им это нужно для подрезки MSS и для предела чтения из TUN.
     * Читать чужое поле s->mtu они не могут — своё у каждого. */
    g_mtu_now = mtu;
}

/* Начать проверку пути.
 *
 * ПОЧЕМУ ПОВТОРНЫЙ ПРОБОЙ НАЧИНАЕТСЯ С ПРОВЕРКИ УЖЕ НАЙДЕННОГО, А НЕ С ПОПЫТКИ ПОДНЯТЬ.
 * Путь меняется под живой сессией — оператор переключил канал, сменился маршрут, добавился
 * ещё один туннель по дороге, — и меняется он в обе стороны. Поиск, который умеет только
 * поднимать предел, при сузившемся пути оставит нас на прежнем значении: мелкие пакеты
 * ходят, большие пропадают целиком и молча. Поэтому сначала стадия «прежний размер ещё
 * проходит?» (для неизменившегося пути это одна проба и почти нулевая цена), и лишь потом
 * попытка вырасти; не прошла проверка — предел немедленно опускается на безопасный низ, и
 * поиск идёт ВНИЗ от прежнего значения. */
static void probe_start(struct spoke *s, long long now) {
    /* Путь у всех соединений один — тот же канал, тот же хаб, — поэтому проверяет его ОДИН
     * воркер. Четыре независимых пробоя дали бы вчетверо больше служебных кадров и четыре
     * мнения об одном и том же числе. */
    if (s->conn_id) { s->probing = 0; return; }
    s->probe_next = 0;
    /* После переподключения предел хаба или исходящего интерфейса мог
     * стать меньше уже проверенного размера. Его нельзя превышать даже пробой. */
    if (s->mtu_confirmed > s->mtu_agreed) {
        s->mtu_confirmed = 0;
        g_mtu_pub = 0;
    }
    if (s->mtu_agreed <= XS_MTU_FLOOR) {
        s->probing = 0;
        mtu_apply(s, s->dev, s->mtu_agreed, "согласованный предел не требует проб");
        /* Хаб принимает объявления начиная с XS_MTU_FLOOR. */
        if (s->mtu_agreed == XS_MTU_FLOOR) {
            g_mtu_pub = XS_MTU_FLOOR;
            uint8_t fin[8];
            size_t n = xs_mtu_build(fin, sizeof(fin), XS_MTU_FLOOR);
            if (n) send_frame(s, fin, n, now);
        }
        return;
    }
    if (!s->mtu_confirmed && s->mtu > XS_MTU_FLOOR)
        mtu_apply(s, s->dev, XS_MTU_FLOOR, "начинаю с безопасного низа, проверяю путь");
    s->p_tries = 0;
    s->p_steps = 0;
    s->probe_sent = 0;
    if (s->mtu_confirmed > XS_MTU_FLOOR) {
        s->p_verify = 1;
        s->p_cur = s->mtu_confirmed;
        s->p_lo = XS_MTU_FLOOR;
        s->p_hi = 0;
        s->probing = 1;
    } else {
        s->p_verify = 0;
        s->p_lo = XS_MTU_FLOOR;
        s->p_hi = 0;
        s->p_cur = xs_mtu_next(s->p_lo, s->p_hi, s->mtu_agreed);
        s->probing = s->p_cur > 0;
    }
}

/* Как часто перепроверять путь. Переменной окружения хватает ровно для стенда: живая звезда
 * меняет путь раз в дни, а стенду нужно увидеть сужение за секунды, и ждать в нём две минуты
 * значило бы, что проверку сужения выключат первой. В настройки это не выносится: числу неоткуда
 * взяться у человека, а неверное сделает пробои заметной долей трафика. */
static long long probe_every(void) {
    const char *e = getenv("STEER_XS_PROBE_MS");
    if (!e) return XS_PROBE_EVERY_MS;
    long v = strtol(e, NULL, 10);
    return v >= 1000 ? (long long)v : 1000;
}

/* Проверка закончена: применить найденное и сообщить хабу. */
static void probe_done(struct spoke *s, const char *dev, long long now) {
    s->probing = 0;
    s->p_verify = 0;
    s->probe_next = now + probe_every();
    if (s->p_lo <= XS_MTU_FLOOR) {
        /* Не подтвердился ни один размер выше низа. Остаёмся на нём — и ГОВОРИМ об этом:
         * молча работать вдвое медленнее возможного это ровно тот отказ, который никто не
         * заметит. Пробы не доходят вовсе либо путь действительно такой узкий. */
        fprintf(stderr, LOG_W "путь не подтвердил ни один размер выше %d — остаюсь на нём. "
                              "Похоже, пробы не доходят вовсе\n", XS_MTU_FLOOR);
        mtu_apply(s, dev, XS_MTU_FLOOR, "путь не подтвердил ничего выше низа");
        s->mtu_confirmed = 0;
        /* И ВСЕМ СОЕДИНЕНИЯМ. Кадр ниже уходит только по этому, нулевому; остальные называют хабу
         * g_mtu_pub, и только когда он сменился. Без этой строки их сессии на хабе оставались с
         * прежним размером — та же дыра, что закрыта в Go-клиенте (I-278). Низ, а не ноль: при
         * нуле остальные не назвали бы ничего. */
        g_mtu_pub = XS_MTU_FLOOR;
        /* ХАБУ ГОВОРИМ И ЭТОТ ИСХОД. Прежде кадр итога уходил только при удачном пробое, и
         * сторона, спустившаяся на безопасный низ, оставляла хаб с прежним согласованным
         * размером: тот продолжал подрезать MSS по 1431 и слать полноразмерные записи в путь,
         * который мы только что признали узким. Молчание здесь означало «ничего не изменилось»,
         * а изменилось как раз то, ради чего согласование и существует. */
        uint8_t fin[8];
        size_t fn3 = xs_mtu_build(fin, sizeof(fin), XS_MTU_FLOOR);
        if (fn3) send_frame(s, fin, fn3, now);
        return;
    }
    /* Сравнение — с тем, что СТОИТ НА УСТРОЙСТВЕ, а не с прошлым подтверждённым значением.
     * Разница стоила живого туннеля: после переподключения устройство сидело на безопасном
     * низу, подтверждённое значение осталось прежним, проверка «ничего не изменилось»
     * срабатывала — и туннель оставался на 1200 при пути, несущем 1387, до перезапуска. Ни
     * одной строки в журнале при этом не появлялось. */
    int grew = s->p_lo > s->mtu;
    s->mtu_confirmed = s->p_lo;
    g_mtu_pub = s->p_lo;
    mtu_apply(s, dev, s->p_lo, grew ? "путь подтвердил пробой" : "путь сузился");
    uint8_t fin[8];
    size_t fn2 = xs_mtu_build(fin, sizeof(fin), s->p_lo);
    if (fn2) send_frame(s, fin, fn2, now);
}

/* КЛЮЧИ ОСВОБОЖДАЮТСЯ БЕЗ ОГЛЯДКИ НА s->up, и это не перестраховка. Ключи выводит
 * xs_hs_client_finish, а s->up ставится ПОЗЖЕ — после отправки подтверждения. Значит между
 * этими двумя точками есть отказы (подтверждение хаба не сошлось, само подтверждение не
 * ушло), после которых контексты шифра уже выделены, а условие «if (s->up)» их не
 * освобождает. Следующая попытка входит в split_keys, тот делает memset ключа — указатель на
 * прежний контекст AES теряется, и это утечка, а не отложенное освобождение. Цена: 576 байт
 * на попытку, попытки идут каждые 5 секунд, воркер запасного соединения не сдаётся никогда
 * (worker_give_up). Мерено стендом tests/spokematch.c под LeakSanitizer.
 *
 * Условие лишнее и без этого: tls13_keys_free сам выходит на !ctx_ready. */
/* why — короткая причина для файла состояния; NULL оставляет прежнюю. Строка ЛИТЕРАЛЬНАЯ (хранится
 * указателем): причин конечное число, они названы в коде рядом с местом, где случились, и копировать
 * их в буфер значило бы завести второе место, где они пишутся. */
static void session_down_why(struct spoke *s, const char *why) {
    /* Считаем ПАДЕНИЯ поднятой сессии, а не попытки подъёма: попытка, не дошедшая до рукопожатия,
     * ничего не роняла, и складывать её с обрывом значило бы получить число, которое ничего не
     * означает. Событие — по той же оговорке: сессия была живой, теперь нет. */
    if (s->up)
        evline_emit("down", "why", EVLINE_STR, why ? why : "пересборка сессии",
                     (const char *)NULL);
    if (s->up) s->resets++;
    if (why) s->last_down = why;
    tls13_keys_free(&s->tx);
    tls13_keys_free(&s->rx);
    memset(&s->tx, 0, sizeof(s->tx));
    memset(&s->rx, 0, sizeof(s->rx));
    s->up = 0;
    s->mtu_told = 0;
    if (s->conn_id) stats_publish(s);
    xs_conn_close(&s->conn);
}

static void session_down(struct spoke *s) { session_down_why(s, NULL); }

/* Общий цикл обеих ролей вынесен, чтобы «поднять для выхода спеки» и «поднять на готовом
 * устройстве» отличались ровно тем, чем отличаются: владением устройством. Маршрутизацией не владеет
 * ни та, ни другая: у выхода спеки маршрут ставит демон по up (xs_emit_up), в
 * режиме netifd — netifd. Скопировать цикл во второй раз значило бы два места для одной ошибки в
 * пути данных. */
static int spoke_run(struct spoke *s, const char *dev, const char *chain_label, int managed);
static int cmd_xsteer_out(const struct pk_out *po, const char *conf_path, int stream, int stream_port);

int cmd_xsteer(const struct pk_out *po, const char *conf_path, const char *device, int stream,
               int stream_port) {
    if (po && device_name_reserved(po->tun.device))
        pk_fail(DEVICE_RESERVED_MSG, po->tun.name, po->tun.device);
    evline_open();
    static struct spoke sd;
    /* Режим транспорта задаётся ключом и только здесь: дальше он едет полем spoke, потому что
     * его читает и цикл, и подъём устройства, и файл состояния.
     *
     * Ключ трёхзначен: 1 — «--stream», -1 — «--no-stream», 0 — не назван. В режиме netifd
     * спеки нет вовсе, поэтому «не назван» и «выключен» здесь одно и то же; различие нужно
     * ниже, где ключ спорит с полем спеки. */
    sd.stream = stream > 0;
    sd.stream_port = stream_port;
    /* Без имени выхода спека не читается ВОВСЕ: на маршрутизаторе, где туннелем владеет
     * netifd, выходов и каналов может не быть, а требовать спеку ради того, чтобы её не
     * использовать, значило бы требовать настройку, которая ни на что не влияет. */
    if (!po) {
        if (!conf_path || !device) {
            fprintf(stderr, "steer: без имени выхода нужны --config и --device "
                            "(подсказка: steer xsteer --help)\n");
            return 2;
        }
        char err2[256];
        /* load_any, а не load: --config принимает и ссылку xs://, и «-». Ровно то же делает
         * половина на Go (conf.LoadAny во всех её подкомандах), и разница здесь означала бы, что
         * ссылку, поднимающую туннель на десктопе, роутер не понимает. */
        if (xs_conf_load_any(conf_path, XS_ROLE_SPOKE, &g_cf, &g_sc, NULL, 0, NULL,
                             err2, sizeof(err2)) != 0) {
            fprintf(stderr, LOG_W "%s\n", err2);
            return 2;
        }
        if (g_cf.trust.enabled) profile_path=strdup(conf_path);
        sd.conf = &g_cf;
        sd.sec = &g_sc;
        sd.out_name = device;
        snprintf(sd.state_path, sizeof(sd.state_path), "%s/xsteer-%.40s.json",
                 steer_state_dir(), device);
        return spoke_run(&sd, device, device, 1);
    }
    return cmd_xsteer_out(po, conf_path, stream, stream_port);
}

/* Путь конфигурации выхода: ключ conf или {etc}/xsteer/<выход>.conf (умолчание вида). В куче. */
static int xs_load_out(const struct pk_out *po, const char *path, struct xs_conf *conf,
                       struct xs_secrets *sec, char *err, size_t errlen) {
    char *own = NULL;
    if (!path) path = pk_key_str(po, "conf");
    if (!path) {
        if (asprintf(&own, "%s/xsteer/%s.conf", po->etc ? po->etc : "/etc/steer", po->tun.name) < 0)
            pk_fail("нет памяти");
        path = own;
    }
#ifdef STEER_NET1_PLUGIN_xsteer
    const char *invite_path = pk_key_str(po,"bootstrap_file");
    if (invite_path && access(path,F_OK) && errno==ENOENT) {
        struct stat st;
        char link[XS_INVITE_MAX+2] = {0};
        int fd=open(invite_path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        ssize_t size = fd>=0 && !fstat(fd,&st) && S_ISREG(st.st_mode) && !(st.st_mode&077)
            ? read(fd,link,sizeof(link)-1) : -1;
        if (fd>=0) close(fd);
        link[strcspn(link,"\r\n")]=0;
        int failed = size<=0 || xs_bootstrap(link,path);
        steer_wipe(link,sizeof link);
        if (failed) {
            snprintf(err,errlen,"не удалось завершить начальную настройку xsteer");
            free(own);
            return -1;
        }
    }
#endif
    int rc = xs_conf_load_any(path, XS_ROLE_SPOKE, conf, sec, NULL, 0, NULL, err, errlen);
    if (!rc && conf==&g_cf && conf->trust.enabled) profile_path=strdup(path);
    free(own);
    if (rc) return rc;
    const char *root = pk_key_str(po, "provider_root"), *cert = pk_key_str(po, "certificate");
    const char *path_mode = pk_key_str(po, "transport");
    if (root || cert) {
        if (!root || !cert || conf->trust.enabled || xs_key_decode(root, conf->trust.root) ||
            xs_chain_decode(&conf->trust, cert)) {
            snprintf(err, errlen, "задайте корень и сертификат один раз, вместе");
            xs_conf_wipe(sec);
            return -1;
        }
        sec->provider = conf->trust.enabled = 1;
    }
    if (path_mode) {
        if (!sec->provider || (strcmp(path_mode,"tcp") && strcmp(path_mode,"quic") && strcmp(path_mode,"auto"))) {
            snprintf(err, errlen, "для transport требуется профиль провайдера и tcp, quic или auto");
            xs_conf_wipe(sec);
            return -1;
        }
        strcpy(conf->transport, path_mode);
    }
    return 0;
}

static int cmd_xsteer_out(const struct pk_out *po, const char *conf_path, int stream, int stream_port) {
    if (strcmp(po->kind, "xsteer") != 0) pk_fail("выход %s не kind=xsteer (kind %s)", po->tun.name, po->kind);
    int xs_stream = pk_key_bool(po, "stream", 0);
    int xs_stream_port = (int)pk_key_long(po, "stream_port", 0);
    /* Порт без режима — настройка, которая ничего не делает: сказать «настроено», не настроив, хуже,
     * чем отказать (тот же довод, что у хука check вида). */
    if (xs_stream_port && !xs_stream)
        pk_fail("outputs.%s: stream_port без stream: транспорт остался бы поддельным TCP", po->tun.name);
    /* Метка соединения с хабом — метка своих сокетов из {conf}: метка выхода-подложки при over,
     * иначе «мимо каналов». Ставят её obfs_raw_open (поддельный TCP) и stream_dial (поток). */
    obfs_set_sock_mark(pk_sock_mark(po), po->sock_mark_required);

    static struct spoke s;
    s.sock_mark = pk_sock_mark(po);
    s.mark_required = po->sock_mark_required;
    s.out_name = po->tun.name;
    /* Ключ командной строки СИЛЬНЕЕ спеки, а не наоборот: спека описывает постоянную
     * настройку выхода, а ключом человек проверяет руками — и «проверил ключом, а работало по
     * спеке» это потерянный час. Отсутствие ключа (0) при заданном в спеке потоке оставляет
     * поток: выключить его руками можно --no-stream, который приезжает сюда как -1. */
    s.stream = stream ? stream > 0 : xs_stream;
    s.stream_port = stream_port ? stream_port : xs_stream_port;
    char err[256];
    if (xs_load_out(po, conf_path, &g_cf, &g_sc, err, sizeof(err)) != 0) {
        fprintf(stderr, LOG_W "%s\n", err);
        return 2;
    }
    s.conf = &g_cf;
    s.sec = &g_sc;
    /* Публичный ключ хаба берётся из конфигурации как есть — он там и лежит публичной
     * половиной, в отличие от нашего собственного. */
    memcpy(s.hub_pub, g_cf.peer[0].pub, 32);
    s.hub_port = g_cf.peer[0].endpoint_port;
    struct in_addr hin;
    if (inet_pton(AF_INET, g_cf.peer[0].endpoint, &hin) != 1) {
        fprintf(stderr, LOG_W "адрес хаба не разобран\n");
        return 2;
    }
    s.hub_addr = hin.s_addr;
    /* Через xs_mtu_clamp, а не как есть. Разбор конфигурации принимает MTU до XS_LINK_MAX
     * (1500) — это предел КАНАЛА, — а здесь число означает MTU ТУННЕЛЯ, у которого потолок
     * XS_MTU_DEF (1439): по нему считается предельный сегмент (mtu + XS_OVERHEAD - 40), и при
     * 1500 в файле он выходил 1521 байт, то есть больше кадра канала. Большие пакеты при этом
     * пропадали молча. «MTU канала вместо MTU туннеля» — обычная описка, и разбор её не ловит;
     * остальные входы MTU через эту функцию уже идут (строки с dev_mtu, mtu_apply и вторым
     * подъёмом), а этот — главный путь `steer xsteer <выход>` — остался. */
    s.mtu = xs_mtu_clamp(g_cf.mtu);

    /* Момент готовности устройства знает только тот, кто его создал, — мы. Говорим о нём демону
     * — up с именем устройства после рукопожатия (xs_emit_up), — а привязывает таблицу он, тем же
     * bind_device в своём процессе (тот же довод, что у клиента VLESS в vlmain.c, vl_ready). В
     * режиме netifd маршрутизацией владеет он, а выход описывается в спеке как обычный interface. */
    return spoke_run(&s, po->tun.device, po->tun.name, 0);
}

/* Сколько соединений открывать. По одному на ядро, но не больше XS_CONNS_MAX.
 *
 * ЗАЧЕМ ИХ НЕСКОЛЬКО. Одно поддельное соединение обслуживается одним потоком целиком — так
 * счётчик nonce остаётся его личным, без атомиков и замков в самом опасном месте протокола, —
 * и потому упирается ровно в одно ядро (замерено: около 0,6 Гбит/с на этой машине). Второе
 * соединение — второе ядро.
 *
 * И ВТОРАЯ, НЕ МЕНЕЕ ВАЖНАЯ ПРИЧИНА: хаб раскладывает соединения по своим воркерам по младшим
 * битам порта источника, а порт случайный. При одном соединении на пир два пира с
 * вероятностью 1/2 попадают в один воркер хаба, и его многопоточность не работает вовсе —
 * именно это и показал стенд (0,57 Гбит/с вместо 1,18 на том же коде). Соединения с РАЗНЫМИ
 * младшими битами закрывают это: каждый пир занимает все воркеры хаба поровну. */
static int spoke_conns(void) {
    long cores = sysconf(_SC_NPROCESSORS_ONLN);
    int n = cores > 0 ? (int)cores : 1;
    const char *e = getenv("STEER_XS_CONNS");
    if (e) { long v = strtol(e, NULL, 10); if (v >= 1) n = (int)v; }
    if (n > XS_CONNS_MAX) n = XS_CONNS_MAX;
    if (n < 1) n = 1;
    return n;
}

static void *worker_main(void *arg);

/* Что делать соединению, которое не поднялось.
 *
 * Воркер 0 УХОДИТ, и процесс с ним: подъём заново — дело procd, и его пауза respawn заодно не
 * даёт молотить сеть, которой ещё нет. Это поведение было единственным, пока соединение было
 * одно, и менять его нельзя — на нём стоит и сторож, и respawn.
 *
 * Остальные ЖДУТ и пробуют снова: уронить процесс из-за второго соединения значило бы, что
 * лишний поток сделал туннель ХУЖЕ, чем без него — работающее соединение 0 умерло бы вместе с
 * ним. Пауза та же, что у respawn у procd, чтобы ритм попыток был одинаковым. */
static int worker_give_up(struct spoke *s) {
    if (!s->conn_id) return 1;
    struct timespec ts = { 5, 0 };
    nanosleep(&ts, NULL);
    return 0;
}

/* Установка: одно устройство, одно правило nft — и N воркеров. Привязку таблицы выхода к
 * устройству делает демон по первому up (xs_emit_up). */
static int spoke_run(struct spoke *s, const char *dev, const char *chain_label, int managed) {
    if (s->conf->trust.enabled) {
        uint8_t pub[32];
        struct xs_cert me;
        const struct xs_trust *t = &s->conf->trust;
        if (*t->expected && s->stream_port && s->stream_port!=s->conf->peer[0].endpoint_port) {
            fprintf(stderr, LOG_W "порт именованной ноды задан подписанным каталогом\n");
            return 2;
        }
        if (xc_x25519_public(s->sec->priv, pub) ||
            xs_cert_verify(t, t->chain, t->chain_n, pub, 0, XS_TUN, (uint64_t)time(NULL), &me)) {
            fprintf(stderr, LOG_W "для xtun нужен действующий сертификат устройства с правом xtun\n");
            return 2;
        }
        s->stream = 1;
#ifndef STEER_NET1_PLUGIN_xsteer
        if (!strcmp(s->conf->transport, "quic")) {
            fprintf(stderr, LOG_W "для QUIC требуется плагин xsteer с net1\n");
            return 2;
        }
#endif
    }
    if (!s->hub_port) {
        /* Режим netifd: подготовка проще, но те же три величины обязаны быть посчитаны. */
        memcpy(s->hub_pub, s->conf->peer[0].pub, 32);
        s->hub_port = s->conf->peer[0].endpoint_port;
        struct in_addr h2;
        if (inet_pton(AF_INET, s->conf->peer[0].endpoint, &h2) != 1) {
            fprintf(stderr, LOG_W "адрес хаба не разобран\n");
            return 2;
        }
        s->hub_addr = h2.s_addr;
        s->mtu = xs_mtu_clamp(s->conf->mtu);
    }
    /* DNS из конфигурации разбор принимает, но применить его здесь нельзя: именами на
     * роутере распоряжается dnsmasq, и вырывать резолвер у него из туннеля значило бы
     * ломать доменные каналы движка. Сказать об этом надо ОДИН РАЗ и прямо — иначе человек,
     * написавший DNS, будет считать, что запросы идут в туннель (см. xsconf.c). */
    if (s->conf->dns_n)
        fprintf(stderr, LOG_W "в конфигурации задан DNS (%d адр.): здесь он НЕ применяется — "
                              "именами распоряжается dnsmasq, заведите доменный канал\n",
                s->conf->dns_n);
    g_conns = s->conf->trust.enabled ? XS_CONNS_MAX : spoke_conns();
    /* Очереди TUN: по одной на воркера. Ядро раскладывает пакеты по очередям симметричным
     * хэшем потока, поэтому обе половины одного соединения всегда достаются одному воркеру. */
    struct tun_dev tq[XS_CONNS_MAX];
    int nq = tun_up_queues(s, tq, s->conf->trust.enabled ? 1 : g_conns, dev, managed);
    if (nq < 0) return 1;
    /* MTU, заданный человеком, — это ПРЕДЕЛ, а не значение: согласование никогда не поднимет
     * выше него. Если он не задан, предел ставит только канал и путь. */
    s->mtu_cap = s->conf->mtu;
    g_mtu_now = s->mtu;
    /* Правило против RST собственного ядра: без него стек роутера сам рвёт нашу сессию.
     * Цепочка своя (вид 'x'), таблица общая с обфускатором — имя её историческое. Правило одно
     * на все соединения: оно описано портом ХАБА, а не нашим.
     *
     * В режиме потока правило НЕ НУЖНО, и это ровно то, чем он и ценен: соединением владеет
     * само ядро, RST на живой сессии оно не пошлёт, и права CAP_NET_ADMIN на nft здесь не
     * требуются вовсе. Ставить его всё равно значило бы просить прав и трогать firewall без
     * причины. */
    if (!s->stream && obfs_guard_up('x', chain_label, s->conf->peer[0].endpoint,
                                    s->hub_port, 0) != 0)
        fprintf(stderr, LOG_W "%s: правило против RST не встало — сессию может оборвать "
                              "собственное ядро (нет nft?)\n", chain_label);
    /* Без демона (трубы событий нет) маршрут выхода не привязывает никто из этого процесса —
     * доводы те же, что у клиента VLESS (vlmain.c, vl_ready): без демона клиент в бою не
     * запускается, а ручной запуск и стенды ставят маршрут в устройство сами. В режиме netifd
     * маршрут и не наш. */
    if (!managed && !evline_enabled())
        fprintf(stderr, LOG_I "%s поднят; маршрут выхода к нему ставит демон — без демона "
                              "таблица выхода не тронута\n", dev);

    /* Воркер 0 — этот же поток: при одном соединении процесс ведёт себя ровно так, как до
     * появления потоков, и отладка одного потока остаётся возможной. */
    for (int i = 0; i < g_conns; i++) {
        if (i) {
            g_sp[i] = *s;                       /* общие величины: конфигурация по указателю */
            memset(&g_sp[i].conn, 0, sizeof(g_sp[i].conn));
            g_sp[i].up = 0;
            g_sp[i].up_pkts = g_sp[i].down_pkts = g_sp[i].up_bytes = g_sp[i].down_bytes = 0;
            g_sp[i].dropped = 0;
            g_sp[i].probing = 0;
            g_sp[i].probe_next = 0;
            g_sp[i].mtu_confirmed = 0;
        } else {
            g_sp[0] = *s;
        }
        g_sp[i].conn_id = i;
        g_sp[i].tun = tq[i % nq];
        g_sp[i].dev = dev;
        g_sp[i].managed = managed;
    }
    if (g_conns > 1)
        fprintf(stderr, LOG_I "%s: соединений к хабу %d (по одному на ядро), очередей TUN %d\n",
                dev, g_conns, nq);
    current_trust=s->conf->trust;
    pthread_t th[XS_CONNS_MAX];
    if (current_trust.enabled && s->conf->nodes_n>=58 && !memcmp(s->conf->nodes,"XSN4",4)) {
        pthread_t updater;
        if (!pthread_create(&updater,NULL,profile_loop,&g_sp[0])) pthread_detach(updater);
        else fprintf(stderr,LOG_W "не запущено обновление xlink\n");
    }
    for (int i = 1; i < g_conns; i++)
        if ((s->conf->trust.enabled && socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,flow_pair[i])) ||
            pthread_create(&th[i], NULL, worker_main, &g_sp[i]) != 0) {
            fprintf(stderr, LOG_W "поток соединения %d не создался: работаем меньшим числом\n", i);
            g_sp[i].conn_id = -1;
        }
    return (int)(intptr_t)worker_main(&g_sp[0]);
}

/* ---- один кадр открытого текста -------------------------------------------
 *
 * Вынесено в функцию, потому что кадр теперь приходит двумя путями: одиночной записью и внутри
 * пачки, которую разбор отдаёт по одному через обратный вызов. Две копии этой обработки означали бы
 * два места, где можно по-разному ошибиться в том, что делать с внутренним пакетом. */
/* Адреса и порты упорядочены относительно локального устройства.
 * Прямая адресация ограничивает память, коллизия сбрасывает оценку. */
static int interactive(const uint8_t *p, size_t n, int rx, long long now) {
    /* Ответ на пакет может прийти через другое соединение. */
    static struct rhythm flows[256];
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    if (n<28 || p[0]!=0x45 || (p[6]&63) || p[7] || (p[9]!=6 && p[9]!=17)) return 0;
    uint8_t key[13]={p[9]};
    for (int i=0;i<2;i++) {
        memcpy(key+1+4*i,p+12+4*(i^rx),4);
        memcpy(key+9+2*i,p+20+2*(i^rx),2);
    }
    unsigned h=0;
    for (unsigned i=0;i<sizeof key;i++) h=h*31+key[i];
    struct rhythm *r=&flows[h%256];
    pthread_mutex_lock(&lock);
    if (memcmp(key,r->key,sizeof key)) {
        memset(r,0,sizeof *r);
        memcpy(r->key,key,sizeof key);
    }
    long long gap=now-r->at[rx];
    r->at[rx]=now;
    if (gap>250 || n>768) r->score[rx]=0;
    else if (gap>=5 && gap<=50 && r->score[rx]<20) r->score[rx]++;
    else if ((gap<5 || gap>50) && r->score[rx]) r->score[rx]--;
    int fast = n<=768 && r->score[0]>=6 && r->score[1]>=6 && now-r->at[1-rx]<250;
    pthread_mutex_unlock(&lock);
    return fast;
}

static void spoke_frame(struct spoke *s, const uint8_t *pt, size_t pn, const char *dev,
                        long long now) {
    enum xs_kind kind = xs_frame_kind(pt, pn);
    if (kind == XS_IPV4 || kind == XS_IPV6) {
        if (s->conf && s->conf->trust.enabled) interactive(pt,pn,1,now);
        xs_mss_clamp((uint8_t *)(uintptr_t)pt, pn, s->mtu);
        /* Отдача идёт через склейку: восемь пакетов одного потока уезжают одной записью, и
         * ядро проходит стек один раз вместо восьми. Условия склейки строгие, всё
         * несклеиваемое (ICMP, UDP, голые подтверждения, чужой поток) уходит отдельной
         * записью ровно как раньше — см. tun.h. */
        tun_gro_push(&s->tun, &s->gro, (uint8_t *)(uintptr_t)pt, pn);
        s->down_pkts++;
        s->down_bytes += pn;
        return;
    }
    /* Служебный кадр закрывает набор: за ним в устройство ничего не поедет, а держать
     * накопленное дольше записи нельзя. */
    tun_gro_flush(&s->tun, &s->gro);
    if (kind != XS_CTL) return;
    int acked = xs_pack_size(pt, pn);
    if (acked > 0) {
        if (s->probing && acked == s->p_cur) {
            /* Размер вернулся эхом — путь его несёт. Двигаем нижнюю границу и спрашиваем, есть ли
             * смысл проверять дальше. */
            s->p_lo = acked;
            s->p_tries = 0;
            s->p_verify = 0;
            s->p_cur = xs_mtu_next(s->p_lo, s->p_hi, s->mtu_agreed);
            if (!s->p_cur || ++s->p_steps > XS_MTU_TRIES_MAX) probe_done(s, dev, now);
            else s->probe_sent = 0;
        }
        return;
    }
    int lost = xs_loss_value(pt, pn);
    if (lost > 0) {
        /* Хаб не собирает наши записи: путь рвёт сегменты. Схлопываем пачку немедленно — на рваном
         * пути она делает хуже, а не лучше, а восстанавливать потерянное мы не будем (это
         * UDP-туннель под видом TCP). */
        s->batch_max = 1;
        s->cool_until = now + XSC_REASM_COOL_MS;
        fprintf(stderr, LOG_W "хаб не собрал %d записей — везу по одному кадру\n", lost);
    }
}

struct spoke_fctx { struct spoke *s; const char *dev; long long now; };

static void spoke_frame_cb(void *ctx, const uint8_t *f, size_t n) {
    struct spoke_fctx *c = ctx;
    spoke_frame(c->s, f, n, c->dev, c->now);
}

/* ---- режим потока: записи по НАСТОЯЩЕМУ соединению TCP ----------------------
 *
 * Зачем он есть — в шапке xsstream.h. Коротко: поддельный TCP требует сырого сокета и правила
 * против RST собственного ядра, и там, где их нет, недоступен весь протокол целиком; а хаб
 * реализации на Go принимает пиров и так, и так.
 *
 * Чего в этом режиме НЕТ и почему:
 *
 *   - проб ПУТИ. Внешним MTU распоряжается ядро (оно само делает обнаружение MTU пути и режет
 *     поток на сегменты), а размер записи ему безразличен. Первая ступень согласования —
 *     минимум пределов сторон из рукопожатия — остаётся, вторая теряет смысл;
 *   - окна приёма и сборки разрезанных записей. Поток доставляет всё и по порядку, поэтому и
 *     пачка всегда полного размера;
 *   - ретайра по объёму. Он существовал ровно для того, чтобы 32-битное смещение не
 *     завернулось и не повторило nonce; здесь смещение 64-битное, заворот недостижим, а
 *     ключи меняются эпохами — без разрыва внутренних сессий TCP (xsepoch.h).
 */

/* Отдать поток и ключи. Отдельно от session_down: там закрывается поддельное соединение,
 * которого здесь нет вовсе. */
static void stream_down_why(struct spoke *s, const char *why) {
    if (s->conn_id) flow_live[s->conn_id] = 0;
    else if (s->conf && s->conf->trust.enabled) flow_target = 1;
    if (s->packets.service) xs_datagrams_stop(&s->packets);
    if (s->quic && s->dg>=0) close(s->dg);
    s->dg=-1;
    /* Счётчик и причина — те же, что у поддельного TCP, и по тем же основаниям: снаружи режим
     * транспорта не виден, а «сколько раз чинилось» человек спрашивает одинаково про оба.
     * Событие — тоже по факту смены состояния (s->up был установлен). */
    if (s->up)
        evline_emit("down", "why", EVLINE_STR, why ? why : "пересборка потока",
                     (const char *)NULL);
    if (s->up) s->resets++;
    if (why) s->last_down = why;
    /* Без оглядки на s->up — по той же причине, что в session_down. */
    tls13_keys_free(&s->tx);
    tls13_keys_free(&s->rx);
    memset(&s->tx, 0, sizeof(s->tx));
    memset(&s->rx, 0, sizeof(s->rx));
    /* Прошлые ключи эпох живут в ратчете, и освободить их обязан он: у них свой контекст
     * шифра в куче. Затирается там же и корень — из него выводятся все будущие ключи. */
    xs_epoch_stop(&s->ep_tx);
    xs_epoch_stop(&s->ep_rx);
    s->up = 0;
    if (s->conn_id) stats_publish(s);
    if (s->st) {
        if (s->st->fd >= 0) close(s->st->fd);
        free(s->st);
        s->st = NULL;
    }
}

static void stream_down(struct spoke *s) { stream_down_why(s, NULL); }

/* Порт хаба для потока: назван ключом или тот же, что у поддельного TCP.
 *
 * ПОЧЕМУ ЭТО МОЖЕТ БЫТЬ РАЗНЫЙ ПОРТ. Слушающий сокет ядра на хабе отвечает SYN-ACK всякому,
 * кто постучится, — включая пиров, которые ведут ПОДДЕЛЬНЫЙ TCP. Тогда на один их SYN
 * приходит два ответа с разными начальными номерами, и сессия рассыпается. Поэтому у хаба,
 * который держит оба режима, они живут на разных портах, и какой из них поставить на :443,
 * решает оператор. */
static int stream_port(const struct spoke *s) {
    if (signed_port) return signed_port;
    return s->stream_port ? s->stream_port : s->hub_port;
}

/* Открыть соединение к хабу.
 *
 * Неблокирующий connect с ожиданием по poll, а не блокирующий: блокирующий висит до таймаута
 * ядра (это минуты), а нам надо вернуться, сказать причину и попробовать снова — ровно как в
 * половине поддельного TCP, где ожидание ограничено числом попыток SYN. */
static int stream_dial(struct spoke *s) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    /* Без задержки Нейгла: мелкий кадр (внутреннее подтверждение, проба, keepalive) не должен
     * ждать, пока наберётся сегмент. Задержка здесь стоила бы кругов внутреннему TCP, который
     * едет внутри и своего ожидания уже не понимает.
     *
     * Размеры буферов сокета при этом НЕ задаются — почему, сказано в шапке xsstream.h: любой
     * явный setsockopt отключает автоподстройку окна и режется по net.core.{r,w}mem_max. */
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    /* СВОЁ соединение к хабу из туннеля исключать НЕ НУЖНО, и это свойство раскладки правил, а
     * не удача. Метку, по которой трафик уходит в таблицу выхода, ставит цепочка в хуке
     * prerouting по адресу ИСТОЧНИКА из локальной сети (см. src/compile/generate.c); пакеты, рождённые
     * самим роутером, prerouting не проходят вовсе, поэтому метки не получают и в туннель не
     * попадают — даже при полном туннеле 0.0.0.0/0. Ни привязки к устройству, ни обхода /32 к
     * адресу хаба здесь поэтому нет. На Windows у реализации на Go всё иначе (там маршрутами
     * владеет система, и сокет приходится привязывать через IP_UNICAST_IF), и разница между
     * платформами объяснена там же, в tun/pin_other.go.
     *
     * SO_MARK же ставится, но не ради исключения, а ради `via`: метка выхода-цели уводит это
     * соединение в его устройство (см. «вложенные выходы» в spec.h). До connect() — маршрут
     * выбирается там. Без via метка нулевая на роутере и «сам движок» на телефоне. */
    if (obfs_mark_sock(fd) != 0) { close(fd); return -1; }
    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_port = htons((uint16_t)stream_port(s));
    to.sin_addr.s_addr = s->hub_addr;
    if (connect(fd, (struct sockaddr *)&to, sizeof(to)) != 0 && errno != EINPROGRESS) {
        fprintf(stderr, LOG_W "поток к хабу не открылся: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    struct pollfd p = { fd, POLLOUT, 0 };
    int n = poll(&p, 1, XSC_STREAM_DIAL_MS);
    int err = 0;
    socklen_t el = sizeof(err);
    if (n <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) {
        /* Причина называется вслух и разными словами: «не ответил вовсе» это закрытый порт
         * или фильтр, а «отказал» — как правило, никого нет на порту. Без этого различия
         * снаружи видно только «туннель не поднялся». */
        if (n == 0)
            fprintf(stderr, LOG_W "хаб не отвечает на SYN (%d мс): хаб не запущен, порт "
                                  "закрыт или режим потока на хабе не включён\n", XSC_STREAM_DIAL_MS);
        else
            fprintf(stderr, LOG_W "поток к хабу не открылся: %s\n", strerror(err ? err : errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* Дождаться n байт подряд, но не дольше срока. 1 — есть, 0 — время вышло, -1 — обрыв. */
static int replace_profile(const struct xs_conf *before,struct xs_conf *after,struct xs_secrets *sec) {
    if (!profile_path || !strcmp(profile_path,"-")) return 0;
    struct stat st;
    if (lstat(profile_path,&st) || !S_ISREG(st.st_mode)) return -1;
    struct xs_conf *disk=calloc(1,sizeof *disk);
    struct xs_secrets key={0};
    char err[256], *tmp=NULL;
    int rc=-1;
    if (!disk || xs_conf_load(profile_path,XS_ROLE_SPOKE,disk,&key,err,sizeof err) ||
        memcmp(sec->priv,key.priv,32) || memcmp(disk->trust.root,before->trust.root,32) ||
        disk->nodes_n!=before->nodes_n || memcmp(disk->nodes,before->nodes,before->nodes_n) ||
        disk->trust.chain_n!=before->trust.chain_n ||
        memcmp(disk->trust.chain,before->trust.chain,before->trust.chain_n) ||
        memcmp(disk->peer->pub,before->peer->pub,32)) goto done;
    memcpy(disk->trust.root,after->trust.root,32);
    disk->trust.chain_n=after->trust.chain_n;
    memcpy(disk->trust.chain,after->trust.chain,disk->trust.chain_n);
    disk->nodes_n=after->nodes_n;
    memcpy(disk->nodes,after->nodes,disk->nodes_n);
    disk->peer->endpoint_port=after->peer->endpoint_port;
    if (asprintf(&tmp,"%s.next.%ld",profile_path,(long)getpid())<0) goto done;
    if (!xs_save_settings(disk,&key,tmp)) {
        rc=rename(tmp,profile_path);
        if (rc) unlink(tmp);
    }
done:
    xs_conf_wipe(&key);
    free(tmp);
    free(disk);
    return rc;
}

static void *profile_loop(void *arg) {
    struct spoke *s=arg;
    struct xs_conf *cfg=malloc(sizeof *cfg), *next=malloc(sizeof *next);
    if (!cfg || !next) { free(cfg); free(next); return NULL; }
    *cfg=*s->conf;
    uint64_t revision=0;
    while (!blocked) {
        long long start=xs_now_ms();
        updating=1;
        if (flow_live[XS_CONNS_MAX-1]) usleep(400000);
        int fd=-1;
        *next=*cfg;
#ifdef STEER_NET1_PLUGIN_xsteer
        if (strcmp(cfg->transport,"tcp")) {
            struct qc_cfg q={ .host=cfg->peer->endpoint, .port=(uint16_t)stream_port(s),
                .sni=cfg->sni, .insecure=1, .brutal_bps=cfg->brutal_bps,
                .sock_mark=s->sock_mark, .mark_required=s->mark_required };
            fd=xs_quic_profile(cfg,&q,NULL);
        }
#endif
        if (fd<0 && strcmp(cfg->transport,"quic"))
            fd=xs_tcp_profile(cfg,stream_dial(s));
        int rc=fd<0 ? -1 : xs_fetch_update(fd,next,s->sec,&revision);
        if (fd>=0) close(fd);
        updating=0;
        if (rc==-2) { blocked=1; break; }
        if (!rc && !strcmp(cfg->peer->endpoint,next->peer->endpoint) &&
            (cfg->nodes_n!=next->nodes_n || memcmp(cfg->nodes,next->nodes,cfg->nodes_n) ||
             cfg->trust.chain_n!=next->trust.chain_n ||
             memcmp(cfg->trust.chain,next->trust.chain,cfg->trust.chain_n))) {
            if (replace_profile(cfg,next,s->sec))
                fprintf(stderr,LOG_W "не удалось сохранить обновление профиля xlink\n");
            *cfg=*next;
            pthread_mutex_lock(&profile_lock);
            current_trust=cfg->trust;
            signed_port=cfg->peer->endpoint_port;
            pthread_mutex_unlock(&profile_lock);
        }
        while (xs_now_ms()-start<60000) usleep(200000);
    }
    free(cfg); free(next);
    return NULL;
}

static int stream_need(struct spoke *s, size_t n, const uint8_t **p, long long deadline) {
    for (;;) {
        int rc = xs_stream_peek(s->st, n, p);
        if (rc != 0) return rc;
        long long left = deadline - xs_now_ms();
        if (left <= 0) return 0;
        struct pollfd pf = { s->st->fd, POLLIN, 0 };
        poll(&pf, 1, (int)(left > XSC_TICK_MS * 5 ? XSC_TICK_MS * 5 : left));
    }
}

/* Одно рукопожатие по потоку целиком.
 *
 * Хореография та же, что в поддельном TCP (do_handshake), и различается только рамкой: Hello
 * уходит одним вызовом — резать его на сегменты дело ядра, — а ответ собирается ПО ЗАПИСЯМ,
 * ни байтом больше. Последнее обязательно: данные, приехавшие вплотную за рукопожатием, должны
 * остаться в буфере потока, иначе первая же запись данных пропадёт, а выглядеть это будет как
 * «туннель поднялся и молчит».
 *
 * xs_hs_client_finish зовётся РОВНО ОДИН РАЗ и только на целом ответе — см. xs_hs_response_complete. */
static int stream_handshake(struct spoke *s, const char *dev) {
    struct xs_hs hs;
    size_t hn = 0;
    /* Свой предел называется так же, как в поддельном TCP: не больше XS_MTU_DEF и не больше
     * заданного человеком. MTU канала здесь НЕ спрашивается, и это не упущение: наружу поток
     * режет ядро, оно же ведёт обнаружение MTU пути, поэтому канал в 1492 байта не обязывает
     * нас уменьшать внутренний размер — он обязывает ядро сделать сегмент короче. То же самое
     * и в тех же числах называет реализация на Go. */
    int say = XS_MTU_DEF;
    if (s->mtu_cap > 0 && s->mtu_cap < say) say = s->mtu_cap;
    int rc = xs_hs_client_hello(&hs, s->sec, s->hub_pub, s->conf->sni, say,
                                s->conn_id | (s->quic && s->dg>=0 ? XS_FLAG_DATAGRAM : 0),
                                s->txb, sizeof(s->txb), &hn);
    if (rc != 0) {
        fprintf(stderr, LOG_W "рукопожатие не собралось: %d\n", rc);
        return rc;
    }
    if (xs_stream_write_raw(s->st, s->txb, hn) != 0) {
        fprintf(stderr, LOG_W "Hello не ушёл: %s\n", strerror(errno));
        xs_hs_wipe(&hs);
        return -1;
    }
    /* Ответ хаба заведомо меньше двух строк: ServerHello, фальшивый ChangeCipherSpec, запись
     * «сертификата» правдоподобной длины и подтверждение. Больше этого — не наш собеседник или
     * порча; копить дальше значило бы позволить чужому раздуть память. */
    uint8_t acc[2 * XS_ROW];
    size_t an = 0;
    long long deadline = xs_now_ms() + (s->quic ? 2000 : XSC_STREAM_HS_MS);
    while (!xs_hs_response_complete(acc, an)) {
        const uint8_t *h;
        int pr = stream_need(s, XS_REC_HDR, &h, deadline);
        if (pr <= 0) {
            fprintf(stderr, LOG_W "хаб %s на рукопожатие\n", pr == 0 ? "не ответил" : "оборвал соединение");
            xs_hs_wipe(&hs);
            return -1;
        }
        /* Фатальное оповещение TLS в ответ — это ОТВЕТ, и он говорит больше, чем тишина: хаб
         * нас не признал (не тот ключ, не тот пир в конфигурации). Ждать после него до конца
         * срока значило бы показать человеку «не отвечает» там, где ответ был. */
        if (an == 0 && h[0] == 0x15) {
            fprintf(stderr, LOG_W "хаб ответил отказом TLS: нас нет в его конфигурации "
                                  "или публичный ключ не тот\n");
            xs_hs_wipe(&hs);
            return -1;
        }
        size_t rn = ((size_t)h[3] << 8) | h[4];
        if (an + XS_REC_HDR + rn > sizeof(acc) || rn > XS_MAX_RECORD) {
            fprintf(stderr, LOG_W "хаб ответил не тем: %zu байт без узнаваемого конца "
                                  "рукопожатия\n",
                    an + rn);
            xs_hs_wipe(&hs);
            return -1;
        }
        pr = stream_need(s, XS_REC_HDR + rn, &h, deadline);
        if (pr <= 0) {
            fprintf(stderr, LOG_W "ответ хаба приехал не весь\n");
            xs_hs_wipe(&hs);
            return -1;
        }
        memcpy(acc + an, h, XS_REC_HDR + rn);
        an += XS_REC_HDR + rn;
        xs_stream_drop(s->st, XS_REC_HDR + rn);
    }
    size_t used = 0;
    rc = xs_hs_client_finish(&hs, acc, an, &s->tx, &s->rx, &used);
    if (rc != 0) {
        fprintf(stderr, LOG_W "хаб не признал нас или ответил не тем: %d\n", rc);
        xs_hs_wipe(&hs);
        return rc;
    }
    size_t fn = 0;
    rc = xs_hs_client_confirm(&hs, &s->tx, s->txb, sizeof(s->txb), &fn);
    if (rc == 0 && xs_stream_write_raw(s->st, s->txb, fn) != 0) rc = -1;
    if (!rc && s->conf->trust.enabled) {
        s->channel = (struct xs_channel){ .mask = XS_TUN };
        pthread_mutex_lock(&profile_lock);
        struct xs_trust trust=current_trust;
        pthread_mutex_unlock(&profile_lock);
        rc = xs_upgrade(s->st, &hs, &trust, &s->channel, &s->tx, &s->rx);
        if (rc) fprintf(stderr, LOG_W "отказ xsteer 2 при проверке цепочки, прав или ключей\n");
    }
    int peer_mtu = hs.peer.mtu;
    /* Корни эпох забираются ДО xs_hs_wipe: он затирает состояние рукопожатия целиком, и
     * первая версия этой правки читала уже занулённые байты — ратчет пошёл бы от нуля у обеих
     * сторон одинаково, то есть отказ не проявился бы вовсе, а прямая секретность исчезла. */
    uint8_t troot[32], rroot[32];
    xs_hs_roots(&hs, troot, rroot);
    if (!rc && s->quic && s->dg>=0 && (hs.peer.flags & XS_FLAG_DATAGRAM))
        rc=xs_tun_datagrams(&s->packets,troot,rroot,s->tx.aead,s->channel.until);
    xs_hs_wipe(&hs);
    if (rc != 0) {
        volatile uint8_t *a = troot, *b = rroot;
        for (int i = 0; i < 32; i++) { a[i] = 0; b[i] = 0; }
        return rc;
    }
    /* Ратчет включается ДО первой записи данных и на ОБОИХ направлениях: номер эпохи считается
     * из смещения, и сторона, включившая его позже, разошлась бы с другой на те записи, что
     * успели уехать. На проводе от этого не меняется ни один байт. */
    xs_epoch_start(&s->ep_tx, troot);
    xs_epoch_start(&s->ep_rx, rroot);
    {
        volatile uint8_t *a = troot, *b = rroot;
        for (int i = 0; i < 32; i++) { a[i] = 0; b[i] = 0; }
    }

    /* СОГЛАСОВАНИЕ MTU: только первая ступень — минимум пределов сторон. Второй (проверки
     * самого пути пробами) в потоке нет, потому что сегментацией распоряжается ядро. */
    s->mtu_agreed = say;
    if (peer_mtu > 0 && peer_mtu < s->mtu_agreed) s->mtu_agreed = peer_mtu;
    s->mtu_confirmed = s->mtu_agreed;
    s->up = 1;
    xs_emit_up(s);
    s->handshake_at = xs_now_ms();
    s->stream_rx = s->handshake_at;
    s->batch_max = XS_BATCH_FRAMES_MAX;
    fprintf(stderr, LOG_I "рукопожатие с хабом прошло потоком, шифр %s, MTU %d, ключи меняются "
                          "каждые %llu МиБ\n",
            s->tx.aead == TLS13_AEAD_AES128 ? "AES-128-GCM" : "ChaCha20-Poly1305",
            s->mtu_agreed, (unsigned long long)(XS_EPOCH_BYTES >> 20));
    /* Устройство и общее значение для остальных воркеров: тот же путь, что после пробоя в
     * поддельном TCP, только значение известно сразу. */
    mtu_apply(s, dev, s->mtu_agreed, "согласовано в рукопожатии (поток)");
    if (!s->conn_id) g_mtu_pub = s->mtu_agreed;
    return 0;
}

/* Одна запись наружу: собрать заголовок, зашифровать смещением и отдать потоку.
 *
 * Смещение спрашивается ровно перед шифрованием и отправкой: выдать его, зашифровать им и
 * отправить нужно как одно действие, иначе две записи уедут под одним nonce. То же неделимое
 * правило, что у xs_conn_rel_next в поддельном TCP. */
static int stream_record(struct spoke *s, uint8_t *rec, size_t pn) {
    /* Пока не ушёл хвост, смещение следующей записи занимать нельзя. */
    if (xs_stream_busy(s->st)) return -2;
    if (s->conf->trust.enabled) {
        if ((uint64_t)time(NULL) >= s->channel.until) return -1;
        rec -= XS_CHANNEL_HDR;
        xs_frame_put(rec + XS_REC_HDR, 1, 1, 0);
        pn += XS_CHANNEL_HDR;
    }
    uint64_t off = xs_stream_tx_next(s->st);
    if (xs_rec_build(rec, pn + XS_TAG) != 0) return -1;
    if (xs_epoch_seal(&s->ep_tx, &s->tx, off, rec, XS_REC_HDR, rec + XS_REC_HDR, pn,
                      rec + XS_REC_HDR + pn) != 0)
        return -1;
    return xs_stream_send(s->st, rec, XS_REC_HDR + pn + XS_TAG);
}

/* Служебный кадр (проба, итог согласования, keepalive) одиночной записью. Тем же путём, что
 * данные: своего канала у них нет, и это нарочно — иначе появился бы второй путь на проводе,
 * который DPI различал бы по размеру и ритму. */
static int stream_frame(struct spoke *s, const uint8_t *pt, size_t pn) {
    if (!s->up || pn > (size_t)XS_MTU_DEF) return -1;
    uint8_t *rec = s->txb + 20;
    if (pn) memcpy(rec + XS_REC_HDR, pt, pn);
    return stream_record(s, rec, pn);
}

/* Цикл одного соединения в режиме потока. */
static void *stream_main(struct spoke *s) {
    const char *dev = s->dev;
    long long last_state = 0, last_probe = 0, last_tx = 0;
    int resume_rx = 0;
    int keepalive_ms = s->conf->peer[0].keepalive * 1000;

    struct plateau plateau = {0};
    long long sample_at = xs_now_ms();
    unsigned long long up = 0, down = 0;
    int adaptive = s->conf->trust.enabled;
    int input = adaptive && s->conn_id ? flow_pair[s->conn_id][1] : s->tun.fd;
    for (;;) {
        if (adaptive && blocked) break;
        if (adaptive && s->conn_id >= flow_target - (updating && flow_target == XS_CONNS_MAX) && s->conn_id) {
            if (s->up) stream_down(s);
            while (recv(input,s->txb,sizeof(s->txb),MSG_DONTWAIT)>0) {}
            usleep(100000);
            continue;
        }
        if (!s->up) {
            if (!s->st) {
                s->st = calloc(1, sizeof(*s->st));
                if (!s->st) {
                    fprintf(stderr, LOG_W "не хватило памяти на буфер потока\n");
                    if (worker_give_up(s)) return (void *)1;
                    continue;
                }
                s->st->fd = -1;
            }
            fprintf(stderr, LOG_I "подключаюсь к хабу в режиме потока\n");
            int fd = -1;
            s->quic = 0;
            s->dg=-1;
#ifdef STEER_NET1_PLUGIN_xsteer
            if (s->conf->trust.enabled && strcmp(s->conf->transport, "tcp") &&
                (xs_now_ms() >= s->retry_udp || !strcmp(s->conf->transport, "quic"))) {
                struct qc_cfg q = { .host = s->conf->peer[0].endpoint, .port = (uint16_t)stream_port(s),
                    .sni = s->conf->sni, .insecure = 1, .brutal_bps = s->conf->brutal_bps,
                    .sock_mark = s->sock_mark, .mark_required = s->mark_required };
                fd = xs_quic_profile(s->conf, &q, &s->dg);
                s->quic = fd >= 0;
                s->retry_udp = xs_now_ms() + 60000;
            }
#endif
            if (fd < 0 && strcmp(s->conf->transport, "quic"))
                fd = xs_tcp_profile(s->conf,stream_dial(s));
            if (fd < 0) {
                stream_down(s);
                if (!s->conn_id) state_write(s);
                if (worker_give_up(s)) return (void *)1;
                continue;
            }
            xs_stream_init(s->st, fd);
            if (stream_handshake(s, dev) != 0) {
                stream_down(s);
                if (s->quic && strcmp(s->conf->transport, "quic")) continue;
                if (!s->conn_id) state_write(s);
                if (worker_give_up(s)) return (void *)1;
                continue;
            }
            /* Хабу называется рабочий размер тем же служебным кадром, что в поддельном TCP: по
             * нему он подрезает MSS обратного трафика ДЛЯ ЭТОЙ сессии. Не сказав, мы получили
             * бы «через одно соединение большие пакеты ходят, через другое нет». */
            uint8_t fin[8];
            size_t fnn = xs_mtu_build(fin, sizeof(fin), s->mtu_agreed);
            if (fnn && stream_frame(s, fin, fnn) == 0) s->mtu_told = s->mtu_agreed;
            last_tx = xs_now_ms();
            if (adaptive && s->conn_id) flow_live[s->conn_id] = 1;
            if (!s->conn_id) plateau = (struct plateau){0};
            state_write(s);
        }

        /* Хвост недописанной записи — единственная причина ждать готовности к записи: пока он
         * не уехал, следующую запись отправлять нельзя (половина записи в потоке это не
         * потерянный пакет, а разъехавшийся поток). */
        int busy = xs_stream_busy(s->st);
        struct pollfd fds[3] = { { input, busy ? 0 : POLLIN, 0 },
                                 { s->st->fd, (short)(POLLIN | (busy ? POLLOUT : 0)), 0 },
                                 { s->packets.service ? s->dg : -1, POLLIN, 0 } };
        int n = poll(fds, 3, resume_rx ? 0 : XSC_TICK_MS);
        long long now = xs_now_ms();
        if (n < 0 && errno != EINTR) break;
        /* DATAGRAM обслуживается до очереди потока, не более восьми за круг. */
        if (n>0 && (fds[2].revents&POLLIN)) {
            uint8_t pkt[1133];
            for (int i=0;i<8;i++) {
                ssize_t k=recv(s->dg,pkt,sizeof pkt,MSG_DONTWAIT);
                if (k<0) break;
                if (xs_datagram_open(&s->packets,pkt,(size_t)k) ||
                    xs_frame_kind(pkt+16,(size_t)k-32)!=XS_IPV4) { s->dropped++; continue; }
                s->stream_rx=now;
                spoke_frame(s,pkt+16,(size_t)k-32,dev,now);
                tun_gro_flush(&s->tun,&s->gro);
            }
        }
        if (busy && xs_stream_flush(s->st) < 0) {
            fprintf(stderr, LOG_W "поток оборвался при досылке записи\n");
            stream_down(s);
            continue;
        }

        /* ---- наружу: TUN → поток ------------------------------------------------
         *
         * Кадры читаются ПРЯМО в буфер записи, на свои места в контейнере пачки: пачка
         * собирается без единой лишней копии. Резать запись на сегменты не нужно — это работа
         * ядра, и она же снимает предел «запись не длиннее сегмента»: здесь запись живёт своей
         * длиной до восьми килобайт, ровно как у настоящего TLS. */
        if (s->up && !xs_stream_busy(s->st) && n > 0 && (fds[0].revents & POLLIN)) {
            uint8_t *rec = s->rb + 20;
            uint8_t *pay = rec + XS_REC_HDR;
            size_t off = XS_BATCH_HDR;
            int frames = 0;
            unsigned long long payload = 0;
            /* Пачка всегда полного размера: разрезанных записей в потоке не бывает, поэтому
             * обратной связи по сборке (и схлопывания пачки) здесь нет вовсе. */
            int urgent=0;
            while (frames < XS_BATCH_FRAMES_MAX && urgent<8) {
                if (frames > 0 && off + 2 + (size_t)s->mtu + XS_TAG + XS_CHANNEL_HDR > XS_MAX_RECORD) break;
                int priority;
                ssize_t r = flow_read(s, pay + off + 2, (size_t)s->mtu, now, &priority);
                if (r <= 0) break;
                xs_mss_clamp(pay + off + 2, (size_t)r, s->mtu);
                if (s->packets.service && priority) {
                    uint8_t pkt[1132];
                    memcpy(pkt+16,pay+off+2,(size_t)r);
                    if (!xs_datagram_seal(&s->packets,pkt,(size_t)r) &&
                        send(s->dg,pkt,(size_t)r+32,MSG_DONTWAIT|MSG_NOSIGNAL)==r+32) {
                        s->up_pkts++; s->up_bytes+=(unsigned long long)r;
                        last_tx=now;
                    } else s->dropped++;
                    urgent++;
                    continue;
                }
                pay[off] = (uint8_t)((size_t)r >> 8);
                pay[off + 1] = (uint8_t)((size_t)r & 0xFF);
                off += 2 + (size_t)r;
                payload += (unsigned long long)r;
                frames++;
            }
            if (frames > 0) {
                size_t pn;
                if (frames == 1) {
                    pn = off - XS_BATCH_HDR - 2;
                    /* Заголовок записи помещается перед одиночным кадром. */
                    rec += XS_BATCH_HDR + 2;
                } else {
                    pay[0] = XS_CTL_BATCH;
                    pn = off;
                }
                int rc = stream_record(s, rec, pn);
                if (rc == 0) {
                    s->up_pkts += (unsigned long long)frames;
                    s->up_bytes += payload;
                    last_tx = now;
                } else if (rc == -2) {
                    /* Очередь сокета переполнена посреди прошлой записи. Кадры отбрасываются, а
                     * не копятся: повторных передач у нас нет по построению, а очередь означала
                     * бы задержку вместо потери — то есть подмену одного класса отказов другим,
                     * менее заметным. Внутренний TCP разберётся с потерей сам. */
                    s->dropped += (unsigned long long)frames;
                } else {
                    fprintf(stderr, LOG_W "поток оборвался при отправке: %s\n", strerror(errno));
                    stream_down(s);
                    continue;
                }
            }
        }

        /* ---- обратно: поток → TUN ----------------------------------------------- */
        if (s->up && (resume_rx || (n > 0 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))))) {
            resume_rx = 0;
            /* Записей за один круг — не больше предела, и это не микрооптимизация.
             *
             * Поток надёжен и при насыщенной загрузке приносит байты быстрее, чем мы успеваем
             * их разобрать; цикл «читать, пока приходит» в таком режиме не кончается вовсе, и
             * чтение TUN не получает управления — то есть отдача встаёт целиком, пока идёт
             * приём. Здесь и в цикле recvmmsg один предел. Сто двадцать восемь записей это
             * около мегабайта за круг: и накладные на poll остаются незаметными, и обратное
             * направление не голодает. */
            int left_recs = XSC_BATCH * XS_BATCH_FRAMES_MAX;
            while (left_recs-- > 0) {
                const uint8_t *hdr, *body;
                size_t bn;
                uint64_t rel;
                int rc = xs_stream_recv(s->st, &hdr, &body, &bn, &rel);
                if (rc == 0) break;
                if (rc < 0) {
                    /* И обрыв, и «в потоке не запись xsteer» кончаются одним: соединением
                     * пользоваться больше нельзя. Границы следующей записи известны только из
                     * длины, которой мы уже не верим, — пропустить один кадр, как в поддельном
                     * TCP, здесь невозможно. */
                    fprintf(stderr, LOG_W "поток закрылся%s\n",
                            rc == -2 ? ": пришла не запись xsteer" : "");
                    stream_down_why(s, rc == -2 ? "в потоке не запись xsteer" : "поток закрылся");
                    break;
                }
                uint8_t *ct = (uint8_t *)(uintptr_t)body;
                if (xs_epoch_open(&s->ep_rx, &s->rx, rel, hdr, XS_REC_HDR, ct, bn) != 0) {
                    fprintf(stderr, LOG_W "запись не расшифровалась — поднимаю соединение "
                                          "заново\n");
                    stream_down(s);
                    break;
                }
                s->stream_rx = now;
                size_t pn = bn - XS_TAG;
                if (s->conf->trust.enabled) {
                    if ((uint64_t)time(NULL) >= s->channel.until || xs_frame_read(ct, pn, 1, 1, 0)) {
                        stream_down(s);
                        break;
                    }
                    ct += XS_CHANNEL_HDR;
                    pn -= XS_CHANNEL_HDR;
                }
                struct spoke_fctx fc = { s, dev, now };
                if (pn && ct[0] == XS_CTL_BATCH) {
                    if (xs_batch_iter(ct, pn, spoke_frame_cb, &fc) != 0) s->dropped++;
                } else {
                    spoke_frame(s, ct, pn, dev, now);
                }
                /* Склеенное отдаётся ЗДЕСЬ, до следующей записи: её буфер будет
                 * переиспользован, а склейка ссылается на кадры в нём. Заодно это и есть
                 * обещание «ни миллисекунды задержки» — накопленное не переживает обработку
                 * одной записи. */
                tun_gro_flush(&s->tun, &s->gro);
            }
            /* recv мог уже вычитать сокет целиком. После исчерпания бюджета
             * дадим ход TUN и продолжим без ожидания нового POLLIN. */
            if (left_recs < 0 && s->up && s->st->rn > s->st->roff) resume_rx = 1;
        }

        if (!s->up) continue;

        /* Проба живости. Ответ на неё — единственный признак того, что канал несёт трафик в
         * обратную сторону: сам поток TCP о смерти хаба узнаёт через минуты, а туннель к тому
         * времени уже «не работает, и непонятно почему». */
        if (now - last_probe >= XSC_STREAM_PROBE_MS) {
            uint8_t probe[XS_PROBE_MIN];
            if (xs_probe_build(probe, sizeof(probe), XS_PROBE_MIN) == XS_PROBE_MIN &&
                stream_frame(s, probe, XS_PROBE_MIN) == 0)
                last_tx = now;
            last_probe = now;
        }
        /* Тишина при активной отправке — это обрыв, и признаётся он так же, как в поддельном
         * TCP (xs_conn_tick): «мы отправили ПОСЛЕ того, как получили». Иначе туннель на покое,
         * однажды отправивший пакет, считался бы мёртвым навсегда. */
        if (last_tx > s->stream_rx && now - s->stream_rx >= XSC_DEAD_MS) {
            fprintf(stderr, LOG_W "поток молчит %d мс при активной отправке — поднимаю "
                                  "соединение заново\n", XSC_DEAD_MS);
            stream_down_why(s, "поток молчит");
            continue;
        }
        /* Keepalive: пустая запись. Пир за NAT обязана поддерживать отображение живым, потому
         * что дозвониться до неё хаб не может; настоящий TCP держит соединение своими
         * средствами лишь через часы, а отображение NAT живёт минуты.
         *
         * ИНТЕРВАЛ С РАЗБРОСОМ, а не ровный: пакет одного и того же размера ровно каждые
         * keepalive секунд не встречается ни в одном браузерном соединении и находится
         * подсчётом пауз между мелкими пакетами. */
        if (keepalive_ms && !s->keep_next) s->keep_next = keepalive_ms;
        if (keepalive_ms && now - last_tx >= s->keep_next) {
            if (stream_frame(s, NULL, 0) == 0) last_tx = now;
            uint32_t j = 0;
            xc_random((unsigned char *)&j, sizeof(j));
            s->keep_next = keepalive_ms * 8 / 10 +
                           (long long)(j % (uint32_t)(keepalive_ms * 4 / 10 + 1));
        }
        /* Соединения кроме нулевого: подхватываем согласованный MTU и называем его хабу — у
         * каждого соединения на хабе своя сессия, и подрезку MSS обратного трафика он делает по
         * MTU ТОЙ сессии, в которую отправляет. */
        if (s->conn_id) {
            int current = g_mtu_now, confirmed = g_mtu_pub;
            if (current > 0) s->mtu = current;
            if (confirmed > 0 && s->mtu_told != confirmed) {
                uint8_t fin[8];
                size_t fnn = xs_mtu_build(fin, sizeof(fin), confirmed);
                if (fnn && stream_frame(s, fin, fnn) == 0) s->mtu_told = confirmed;
            }
        }
        if (now - last_state >= 2000) {
            state_write(s);
            last_state = now;
            if (adaptive && !s->conn_id && now > sample_at) {
                unsigned long long a=0, b=0;
                pthread_mutex_lock(&g_stats_lock);
                for (int i=0; i<g_conns; i++) {
                    a += g_stats[i].up_bytes;
                    b += g_stats[i].down_bytes;
                }
                pthread_mutex_unlock(&g_stats_lock);
                uint64_t delta = a-up > b-down ? a-up : b-down;
                uint64_t rate = delta*8/(uint64_t)(now-sample_at);
                int limited = s->conf->link_kbps && rate*10 >= (uint64_t)s->conf->link_kbps*9;
                flow_target = scale_sample(&plateau,now,rate,limited);
                up=a; down=b; sample_at=now;
            }
        }
    }
    stream_down(s);
    if (!s->conn_id) xs_conf_wipe(s->sec);
    return (void *)1;
}

/* Цикл одного соединения. */
static void *worker_main(void *arg) {
    struct spoke *s = arg;
    /* Режим потока — отдельный цикл, а не ветки внутри этого. Общего у них ровно рамка
     * (устройство, MTU, keepalive, файл состояния), а различается ВСЁ на пути данных: там нет
     * ни окна приёма, ни сборки записей, ни проб пути, ни ретайра, зато есть досылка хвоста и
     * ратчет эпох. Ветки на каждом шаге сделали бы оба пути труднее для чтения, чем каждый по
     * отдельности. Так же разделены они и в реализации на Go (client/stream.go). */
    if (s->stream) return stream_main(s);
    const char *dev = s->dev;
    long long last_state = 0;
    int keepalive_ms = s->conf->peer[0].keepalive * 1000;

    for (;;) {
        if (!s->up) {
            if (s->conn.state == XSC_CLOSED &&
                xs_conn_open(&s->conn, s->hub_addr, s->hub_port, s->conn_id) != 0) {
                fprintf(stderr, LOG_W "сырой сокет недоступен: %s\n", strerror(errno));
                if (worker_give_up(s)) return (void *)1;
                continue;
            }
            /* Печатается ВСЕГДА и до ожидания. Первая версия молчала до конца рукопожатия,
             * и «пир ничего не делает» было не отличить от «SYN не уходит»: ровно на это
             * ушёл первый прогон живого стенда. Знать надо до замеров, а не после. */
            fprintf(stderr, LOG_I "подключаюсь к хабу с порта %u\n", s->conn.sport);
            /* Ждём установления поддельного TCP, потом здороваемся. */
            long long deadline = xs_now_ms() + XSC_SYN_RETRY_MS * XSC_SYN_RETRIES;
            while (s->conn.state != XSC_EST && xs_now_ms() < deadline) {
                struct pollfd p = { s->conn.fd, POLLIN, 0 };
                poll(&p, 1, XSC_TICK_MS);
                if (p.revents & POLLIN) {
                    uint8_t pkt[XS_ROW];
                    ssize_t r = recv(s->conn.fd, pkt, sizeof(pkt), 0);
                    struct obfs_seg seg;
                    if (r > 0 && obfs_parse(pkt, (size_t)r, &seg) == 0 &&
                        seg.sport == s->conn.dport && seg.dport == s->conn.sport) {
                        if (xs_conn_on_seg(&s->conn, &seg, xs_now_ms()) < 0) {
                            /* RST на поддельный SYN — это ОТВЕТ, и он говорит больше, чем
                             * тишина: на порту либо нет нашего хаба, либо у него не встало
                             * правило против RST, и его же ядро рвёт нам сессию. Сказать это
                             * надо здесь: иначе видно только «не отвечает». */
                            fprintf(stderr, LOG_W "хаб ответил RST — на этом порту не наш "
                                                  "хаб, либо у него не встало правило против "
                                                  "RST собственного ядра\n");
                            break;
                        }
                    }
                }
                xs_conn_tick(&s->conn, xs_now_ms(), 0);
            }
            if (s->conn.state == XSC_EST) {
    /* Предел по каналу считается от НАСТОЯЩЕГО интерфейса, через который мы уходим, а не от
     * предположения «1500»: на PPPoE это 1492, и разница в 8 байт — ровно тот случай, когда
     * большие пакеты пропадают молча. */
    s->mtu_limit = 0;
    {
        char ifn[32] = "";
        int link = xs_egress_mtu(s->conn.saddr, ifn, sizeof(ifn));
        if (link > 0) {
            s->mtu_limit = xs_mtu_clamp(xs_mtu(link));
            snprintf(s->link_if, sizeof(s->link_if), "%s", ifn);
        }
    }
            }
            if (s->conn.state != XSC_EST) {
                /* Молчаливого выхода здесь быть не должно. Первая версия просто возвращала 1,
                 * и на живом роутере это выглядело так: «подключаюсь…» — и всё, процесса нет,
                 * причины нет. А причина типовая: на той стороне никто не слушает, либо её
                 * ядро отвечает RST (у хаба не встало правило против RST), либо путь режут. */
                fprintf(stderr, LOG_W "хаб не отвечает на поддельный SYN (%d попыток): "
                                      "хаб не запущен, порт закрыт, или у хаба не встало "
                                      "правило против RST собственного ядра\n", XSC_SYN_RETRIES);
                session_down_why(s, "хаб не ответил на SYN");
                if (!s->conn_id) state_write(s);
                if (worker_give_up(s)) return (void *)1;
                continue;
            }
            if (do_handshake(s) != 0) {
                session_down_why(s, "рукопожатие не прошло");
                if (!s->conn_id) state_write(s);
                if (worker_give_up(s)) return (void *)1;
                continue;
            }
            /* НАЧИНАЕМ С БЕЗОПАСНОГО НИЗА, и это главный урок, взятый у veil (engine/pmtu.go):
             * пока проба не подтвердила размер, каждый полноразмерный пакет рискует уйти в ту
             * самую чёрную дыру, которую мы ищем. Низ несёт любой реальный путь, поэтому
             * туннель работает сразу, просто пока не на полную.
             *
             * НО ТОЛЬКО НА ПЕРВОМ рукопожатии. Переподключение к тому же хабу по тому же
             * каналу происходит по причинам, к пути не относящимся (тишина, смена ключей,
             * перезапуск хаба), и путь при этом тот самый, который мы уже измерили. Ронять
             * MTU на низ при каждом переподключении значило бы платить провалом скорости за
             * событие, которое к MTU отношения не имеет; проверку прежнего значения делает
             * первая же проба и стоит она 300 мс. Риск назван прямо: если путь всё-таки
             * сузился ИМЕННО в этот момент, полноразмерные пакеты пропадают эти 300 мс. */
            probe_start(s, xs_now_ms());
            state_write(s);
        }

        struct pollfd fds[2] = { { s->tun.fd, POLLIN, 0 }, { s->conn.fd, POLLIN, 0 } };
        int n = poll(fds, 2, XSC_TICK_MS);
        long long now = xs_now_ms();
        if (n < 0 && errno != EINTR) break;

        /* ---- наружу: TUN → поддельный TCP ----------------------------------
         *
         * Кадры читаются ПРЯМО в буфер записи, на свои места в контейнере пачки: так пачка
         * собирается без единой лишней копии. Ждать ради неё нечего — берётся только то, что уже
         * лежит в очереди устройства, поэтому при потоковой загрузке кадры набираются сами, а при
         * интерактивном трафике в пачке один кадр, и он едет без контейнера, как раньше.
         *
         * Зачем это всё и чем оплачено — в xswire.h. Коротко: у настоящего TLS запись не кончается
         * на границе сегмента, а у нас кончалась всегда. */
        if (n > 0 && (fds[0].revents & POLLIN)) {
            int max = s->batch_max;
            if (now < s->cool_until) max = 1;
            if (max < 1) max = 1;
            if (max > XS_BATCH_FRAMES_MAX) max = XS_BATCH_FRAMES_MAX;
            uint8_t *rec = s->rb + 20;
            uint8_t *pay = rec + XS_REC_HDR;
            size_t off = XS_BATCH_HDR;
            int frames = 0;
            unsigned long long payload = 0;
            while (frames < max) {
                /* Проверка ДО чтения: прочитанный кадр девать некуда, если он не влезет, а
                 * откладывать его до следующего круга значило бы менять порядок пакетов. */
                if (frames > 0 && off + 2 + (size_t)s->mtu + XS_TAG + XS_CHANNEL_HDR > XS_MAX_RECORD) break;
                ssize_t r = tun_read_packet(&s->tun, pay + off + 2, (size_t)s->mtu);
                if (r <= 0) break;
                /* Подрезка MSS в ОБОИХ направлениях, и это не перестраховка: сюда приходят SYN от
                 * узлов локальной сети, а из туннеля — SYN-ACK от узлов интернета, которые
                 * объявляют MSS по СВОЕМУ каналу и ничего не знают про наш. */
                xs_mss_clamp(pay + off + 2, (size_t)r, s->mtu);
                pay[off] = (uint8_t)((size_t)r >> 8);
                pay[off + 1] = (uint8_t)((size_t)r & 0xFF);
                off += 2 + (size_t)r;
                payload += (unsigned long long)r;
                frames++;
            }
            if (frames > 0) {
                size_t pn;
                if (frames == 1) {
                    /* Одиночный кадр едет БЕЗ контейнера: он дешевле на три байта, и таких записей
                     * большинство. Сдвиг на месте стоит одной копии на кадр и только тогда, когда
                     * пачка не собралась. */
                    pn = off - XS_BATCH_HDR - 2;
                    memmove(pay, pay + XS_BATCH_HDR + 2, pn);
                } else {
                    pay[0] = XS_CTL_BATCH;
                    pn = off;
                }
                uint32_t rel = xs_conn_rel_next(&s->conn);
                int segs = -1;
                if (xs_rec_build(rec, pn + XS_TAG) == 0 &&
                    tls13_aead_seal(&s->tx, rel, rec, XS_REC_HDR, pay, pn, pay + pn) == 0) {
                    size_t max_seg = (size_t)s->mtu + XS_OVERHEAD - 40;
                    segs = xs_conn_split_mm(&s->conn, rec, XS_REC_HDR + pn + XS_TAG, max_seg,
                                            s->hdrs, s->siov, s->smm,
                                            sizeof(s->hdrs) / sizeof(s->hdrs[0]), now);
                }
                if (segs <= 0) {
                    s->dropped += (unsigned long long)frames;
                } else {
                    /* ЧАСТИЧНАЯ ОТПРАВКА ДОСЫЛАЕТСЯ, А НЕ СЧИТАЕТСЯ ПОТЕРЕЙ.
                     *
                     * sendmmsg отправляет сколько смог и возвращает это число: очередь сокета
                     * заполняется, и на скорости это происходит постоянно. Первая версия молча
                     * записывала остаток в потери — и это стоило 0,25 Мбит/с при канале 200 на
                     * живом роутере: у нас нет повторной передачи, каждая недосланная датаграмма
                     * это дырка во внутреннем TCP, а теперь ещё и половина разрезанной записи.
                     * «Нет прогресса дважды подряд» считаем настоящей потерей — иначе один
                     * неотправляемый сегмент заклинил бы цикл навсегда. */
                    int sent_off = 0, stuck = 0, gone = 0;
                    while (sent_off < segs) {
                        int sent = sendmmsg(s->conn.fd, &s->smm[sent_off],
                                            (unsigned)(segs - sent_off), 0);
                        if (sent > 0) { sent_off += sent; stuck = 0; continue; }
                        /* ПУТИ НАРУЖУ БОЛЬШЕ НЕТ — это ответ ядра, а не неудача отправки: ждать
                         * тишины XSC_DEAD_MS незачем, соединение надо поднимать заново. Прежде эта
                         * ошибка была неотличима от прочих и лишь растила счётчик потерь, то есть
                         * при пропавшем интернете пир молотил в мёртвый сокет весь порог. */
                        if (xs_path_gone(errno)) { gone = errno; break; }
                        if (++stuck >= 3) break;
                        if (errno != EAGAIN && errno != ENOBUFS && errno != EINTR) break;
                    }
                    if (gone) {
                        /* Снимаем сессию ТЕМ ЖЕ способом, что смена ключей ниже: break вышел бы
                         * только из цикла добора кадров, и мы продолжили бы молотить в мёртвый
                         * сокет — то есть исправление не исправляло бы ничего. */
                        fprintf(stderr, LOG_W "путь наружу пропал (%s) — поднимаю соединение "
                                              "заново, когда он вернётся\n", strerror(gone));
                        session_down_why(s, "путь наружу пропал");
                    }
                    if (sent_off < segs) {
                        s->dropped += (unsigned long long)frames;
                        if (now - s->last_drop_warn >= 1000) {
                            fprintf(stderr, LOG_W "отправка не прошла (%s): %d из %d сегментов "
                                                  "записи\n", strerror(errno), segs - sent_off, segs);
                            s->last_drop_warn = now;
                        }
                    } else {
                        s->up_pkts += (unsigned long long)frames;
                        s->up_bytes += payload;
                    }
                }
            }
            if (s->up && xs_retire_due(xs_conn_rel_next(&s->conn), now - s->conn.born)) {
                fprintf(stderr, LOG_I "смена ключей: поднимаю соединение заново\n");
                session_down_why(s, "смена ключей");
            }
        }

        /* ---- обратно: поддельный TCP → TUN --------------------------------- */
        if (s->up && n > 0 && (fds[1].revents & POLLIN)) {
            /* Как в потоке, не ждём опустошения очереди при непрерывном приёме. */
            for (int batch = 0; batch < XS_BATCH_FRAMES_MAX && s->up; batch++) {
                for (int i = 0; i < XSC_BATCH; i++) {
                    s->iov[i].iov_base = s->rx_buf[i];
                    s->iov[i].iov_len = XS_ROW_RX;
                    memset(&s->mm[i].msg_hdr, 0, sizeof(s->mm[i].msg_hdr));
                    s->mm[i].msg_hdr.msg_iov = &s->iov[i];
                    s->mm[i].msg_hdr.msg_iovlen = 1;
                }
                int got = recvmmsg(s->conn.fd, s->mm, XSC_BATCH, MSG_DONTWAIT, NULL);
                if (got <= 0) break;
                for (int i = 0; i < got; i++) {
                    struct obfs_seg seg;
                    if (obfs_parse(s->rx_buf[i], s->mm[i].msg_len, &seg) != 0) continue;
                    if (seg.sport != s->conn.dport || seg.dport != s->conn.sport) continue;
                    int what = xs_conn_on_seg(&s->conn, &seg, now);
                    if (what < 0) { session_down(s); break; }
                    if (what != 1) continue;
                    int authed = 0;            /* в сегменте сошёлся тег хотя бы одной записи */
                    /* Сборка записи, которая могла быть разрезана между сегментами. Она же
                     * предфильтр: сегмент, не начинающийся с заголовка записи и не продолжающий
                     * начатую, отбрасывается до всякой криптографии.
                     *
                     * ЦИКЛОМ по нагрузке, а не по одной записи на сегмент: в сырой сокет ядро
                     * отдаёт склеенное GRO, и записей в одной нагрузке бывает несколько
                     * (см. xs_reasm_feed). */
                    for (size_t poff = 0; poff < seg.plen; ) {
                    const uint8_t *body, *hdr;
                    size_t body_n, used = 0;
                    uint32_t rel;
                    int have = xs_reasm_feed(&s->reasm, seg.seq + (uint32_t)poff, s->conn.isn_rx,
                                             seg.payload + poff, seg.plen - poff,
                                             &body, &body_n, &hdr, &rel, &used);
                    if (!used) break;          /* защита от вечного цикла */
                    poff += used;
                    if (!have) continue;
                    if (xs_win_check(&s->win, rel) != 0) continue;
                    uint8_t *ct = (uint8_t *)(uintptr_t)body;
                    /* AAD — заголовок записи, и у разрезанной это байты ПЕРВОГО сегмента: возьми мы
                     * его из последнего, тег не сошёлся бы при верной криптографии. */
                    if (tls13_aead_open(&s->rx, rel, hdr, XS_REC_HDR, ct, body_n) != 0)
                        continue;
                    /* Коммит окна ТОЛЬКО после сошедшегося тега: иначе подделанный пакет с
                     * далёким смещением выбил бы из окна весь честный поток. */
                    xs_win_commit(&s->win, rel);
                    authed = 1;
                    size_t pn = body_n - XS_TAG;
                    struct spoke_fctx fc = { s, dev, now };
                    if (pn && ct[0] == XS_CTL_BATCH) {
                        if (xs_batch_iter(ct, pn, spoke_frame_cb, &fc) != 0) s->dropped++;
                    } else {
                        spoke_frame(s, ct, pn, dev, now);
                    }
                    tun_gro_flush(&s->tun, &s->gro);   /* см. пояснение выше */
                    /* keepalive молча учтён: он уже обновил last_rx. */
                    }
                    /* Подтверждаем только проверенное: номер подтверждения — то, на что принимается RST
                     * (xs_conn_rx_ok). Кусок записи без сошедшегося тега ждёт продолжения — его покроет
                     * подтверждение сегмента, который запись допишет. */
                    if (authed) xs_conn_rx_ok(&s->conn, seg.seq, seg.plen);
                }
                if (got < XSC_BATCH) break;
            }
        }

        if (!s->up) continue;

        /* ---- согласование MTU: проверка пути пробами ------------------------
         *
         * Пока проба не подтвердила размер, на устройстве стоит безопасный низ: до этого
         * момента любой полноразмерный пакет рискует уйти в чёрную дыру, которую мы и ищем.
         * Порядок «сначала опустить, потом поднимать» взят у veil (engine/pmtu.go) — там это
         * уже проходили, и обратный порядок стоил им как раз тех потерь. */
        if (s->probing) {
            if (!s->probe_sent || now - s->probe_sent >= XS_PROBE_WAIT_MS) {
                if (s->probe_sent && ++s->p_tries >= XS_PROBE_TRIES) {
                    /* Не подтвердился после повторов — считаем размер непроходящим. Повторы
                     * обязательны: у пробы нет повторной передачи, и одна случайная потеря не
                     * должна означать «путь этого не несёт». */
                    s->p_hi = s->p_cur;
                    s->p_tries = 0;
                    if (s->p_verify) {
                        /* Прежнее значение больше не проходит. Опускаемся НЕМЕДЛЕННО, не
                         * дожидаясь конца поиска: пока он идёт, каждый полный пакет пропадал
                         * бы. Дальше поиск сам поднимет до нового настоящего предела. */
                        s->p_verify = 0;
                        fprintf(stderr, LOG_W "путь больше не несёт %d — опускаюсь на %d и "
                                              "ищу новый предел\n", s->p_cur, XS_MTU_FLOOR);
                        mtu_apply(s, dev, XS_MTU_FLOOR, "путь сузился, ищу новый предел");
                    }
                    s->p_cur = xs_mtu_next(s->p_lo, s->p_hi, s->mtu_agreed);
                    if (!s->p_cur || ++s->p_steps > XS_MTU_TRIES_MAX) {
                        probe_done(s, dev, now);
                        continue;
                    }
                }
                /* ОТКАЗ СОБСТВЕННОЙ ОТПРАВКИ — НЕ ПРИГОВОР ПУТИ. Прежде возврат send_frame
                 * здесь отбрасывался, и кадр, который не ушёл из нашего же сокета (ENOBUFS на
                 * всплеске, EMSGSIZE при узком канале, пропавший маршрут), считался «путь этого
                 * размера не несёт». Человек получал строку про недошедшие пробы, а пробы никуда
                 * и не отправлялись — самый дорогой вид неправды в журнале. */
                static uint8_t probe[XS_ROW];
                if (xs_probe_build(probe, sizeof(probe), s->p_cur) == s->p_cur &&
                    send_frame(s, probe, (size_t)s->p_cur, now) != 0) {
                    fprintf(stderr, LOG_W "проба %d байт не ушла из сокета (%s) — это наш отказ, "
                                          "а не путь; проверю ещё раз\n",
                            s->p_cur, strerror(errno));
                    s->probe_sent = now;
                    s->p_tries = 0;      /* попытка не состоялась: путь о ней не спрашивали */
                    continue;
                }
                s->probe_sent = now;
            }
        } else if (s->probe_next && now >= s->probe_next) {
            /* Повторная проверка под живой сессией: путь меняется (смена маршрута у
             * провайдера, переход между точками WiFi), и без этого суженный путь глотал бы
             * полноразмерные кадры до конца сессии. */
            probe_start(s, now);
        }
        /* Соединения кроме нулевого: подхватываем согласованный MTU и НАЗЫВАЕМ его хабу.
         * Назвать обязательно: у каждого соединения на хабе своя сессия, и подрезку MSS для
         * обратного трафика хаб делает по MTU ТОЙ сессии, в которую отправляет. Не сказав, мы
         * получили бы «через одно соединение большие пакеты ходят, через другое нет». */
        if (s->conn_id) {
            int current = g_mtu_now, confirmed = g_mtu_pub;
            if (current > 0) s->mtu = current;
            if (confirmed > 0 && s->mtu_told != confirmed) {
                uint8_t fin[8];
                size_t fn = xs_mtu_build(fin, sizeof(fin), confirmed);
                if (fn && send_frame(s, fin, fn, now) == 0) s->mtu_told = confirmed;
            }
        }
        /* «Активная отправка» — это «мы отправили НАГРУЗКУ после того, как получили», а не «мы
         * вообще когда-нибудь отправляли» и не «мы отправили хоть что-нибудь». Оба уточнения
         * оплачены ошибками: со вторым условием туннель на покое, однажды отправивший пакет,
         * считался бы мёртвым навсегда; с третьим голое подтверждение сходило за разговор, и
         * сторона, только подтвердившая принятое, убивала живой путь через порог (см.
         * last_data_tx в xsconn.h). */
        if (xs_conn_tick(&s->conn, now, s->conn.last_data_tx > s->conn.last_rx)) {
            fprintf(stderr, LOG_W "путь молчит %d мс при активной отправке — поднимаю "
                                  "соединение заново\n", XSC_DEAD_MS);
            session_down_why(s, "путь молчит");
            continue;
        }
        /* Обратная связь по сборке: если у НАС не собираются записи, сказать об этом обязаны мы —
         * уменьшить пачку может только та сторона. Молча терпеть значило бы, что на рваном пути
         * пачки делают хуже, а не лучше, и никто об этом не узнает. */
        if (s->reasm.dropped > s->last_drops && now - s->last_report >= XSC_REASM_REPORT_MS) {
            uint8_t lf[8];
            size_t ln = xs_loss_build(lf, sizeof(lf), (int)(s->reasm.dropped - s->last_drops));
            if (ln && send_frame(s, lf, ln, now) == 0) {
                s->last_drops = s->reasm.dropped;
                s->last_report = now;
            }
        }
        /* Рост пачки на чистом пути: медленно вверх, мгновенно вниз (см. spoke_frame). */
        if (!getenv("STEER_XS_COMPAT") && s->peer_split && now >= s->cool_until &&
            now - s->last_grow >= XSC_REASM_GROW_MS && s->batch_max < XS_BATCH_FRAMES_MAX) {
            s->batch_max *= 2;
            if (s->batch_max > XS_BATCH_FRAMES_MAX) s->batch_max = XS_BATCH_FRAMES_MAX;
            s->last_grow = now;
        }

        /* Keepalive: пустая запись. Пир за NAT обязана поддерживать отображение живым,
         * потому что дозвониться до неё хаб не может.
         *
         * ИНТЕРВАЛ С РАЗБРОСОМ, а не ровный: пакет одного и того же размера ровно каждые
         * keepalive секунд не встречается ни в одном браузерном соединении и находится подсчётом
         * пауз между мелкими пакетами. Разброс ±20% не стоит ничего. */
        if (keepalive_ms && !s->keep_next) s->keep_next = keepalive_ms;
        if (xs_conn_need_keepalive(&s->conn, keepalive_ms ? s->keep_next : 0, now)) {
            uint32_t rel = xs_conn_rel_next(&s->conn);
            uint8_t *rec = s->txb + XS_HDR_ROOM - XS_REC_HDR;
            if (xs_rec_build(rec, XS_TAG) == 0 &&
                tls13_aead_seal(&s->tx, rel, rec, XS_REC_HDR, s->txb + XS_HDR_ROOM, 0,
                                s->txb + XS_HDR_ROOM) == 0) {
                size_t seglen = 0;
                uint8_t *seg = xs_conn_ahead(&s->conn, s->txb, XS_REC_HDR + XS_TAG, &seglen, now);
                (void)!send(s->conn.fd, seg, seglen, MSG_NOSIGNAL);
            }
            uint32_t j = 0;
            xc_random((unsigned char *)&j, sizeof(j));
            s->keep_next = keepalive_ms * 8 / 10 + (long long)(j % (uint32_t)(keepalive_ms * 4 / 10 + 1));
        }
        if (now - last_state >= 2000) { state_write(s); last_state = now; }
    }
    session_down(s);
    if (!s->conn_id) xs_conf_wipe(s->sec);
    return (void *)1;
}

/* ---- пиры и ключи ----------------------------------------------------------- */

int cmd_xsteer_peers(const struct pk_out *po, const char *conf_path) {
    if (strcmp(po->kind, "xsteer") != 0) pk_fail("выход %s не kind=xsteer (kind %s)", po->tun.name, po->kind);
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    if (xs_load_out(po, conf_path, &c, &sec, err, sizeof(err)) != 0) {
        fprintf(stderr, LOG_W "%s\n", err);
        return 2;
    }
    /* Секреты не нужны для печати и потому затираются СРАЗУ, до вывода: так «в выводе нет
     * приватного ключа» становится свойством порядка операций, а не обещанием. */
    xs_conf_wipe(&sec);
    xs_conf_json(stdout, &c);
    printf("\n");
    /* Живое состояние лежит рядом, в файле, который пишет сам процесс. Печатаем его как есть
     * — разбирать нечего, а склеивать два JSON в один значило бы завести формат, который
     * придётся согласовывать с интерфейсом отдельно. */
    /* Файл состояния выхода — в своём каталоге плагина (steer-api.md, 2.2). */
    FILE *f = fopen(po->status_path, "r");
    if (!f) {
        /* Клиент — ребёнок демона с трубой событий: файла он не пишет, и живое состояние — у
         * демона в памяти (команда сокета helper: процесс, up, причина отказа, перезапуски).
         * Счётчиков и рукопожатия там нет — клиент сообщает только смену состояния. Демона нет
         * или помощник не его — состояния нет: рукопожатий не было. */
        char line[64];
        snprintf(line, sizeof(line), "helper %.31s\n", po->tun.name);
        /* Сокет демона — из окружения программы плагина (STEER_CTL_SOCK, steer-api.md, 1.2). */
        ctlcall_socket(getenv("STEER_CTL_SOCK"));
        char *r = ctlcall_roundtrip(line, NULL, 0, 10);
        struct ctlcall_resp cr;
        memset(&cr, 0, sizeof cr);
        int rc = 1;
        if (r && ctlcall_parse(r, &cr) == 0 && cr.has_code) {
            if (cr.out.p) fputs(cr.out.p, stdout);
            if (cr.err.p) fputs(cr.err.p, stderr);
            rc = cr.code;
        }
        ctlcall_resp_free(&cr);
        free(r);
        return rc;
    }
    char line[4096];
    if (fgets(line, sizeof(line), f)) fputs(line, stdout);
    fclose(f);
    return 0;
}
