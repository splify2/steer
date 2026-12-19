/* Клиент xsteer 1 и 2. У соединения свой воркер, шифры и счётчики.
 * В версии 1 доступны поддельный TCP и поток. В версии 2 один читатель
 * TUN раздаёт пакеты потокам TCP или QUIC. Обновление профиля и пробы
 * xlink живут отдельно от цикла пакетов. Смена эпох обходится без нового
 * рукопожатия. Устройством приложения владеет хост. */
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
#include <sys/eventfd.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <netinet/tcp.h>

#include "xsconn.h"
#include "xsconf.h"
#include "xslink.h"
#include "xsinvite.h"
#include <sys/stat.h>
#include <dirent.h>
#include "wipe.h"
#include "xsepoch.h"
#include "xshake.h"
#include "xsprovider.h"
#include "xsservice.h"
#include "xschannel.h"
#include "xsfd.h"
#include "xsipc.h"
#include "xsqos.h"
#include "xsrate.h"
#include <sys/uio.h>
#include "xsquic.h"
#include "xsmesh.h"
#include <stdatomic.h>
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
 * Проверка обратного направления каждые две секунды. На пути xlink
 * получаем ответ 8 на отчёт. Если предыдущий отчёт остался без ответа
 * или измерения выключены, посылаем отдельную пробу с эхом. */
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

/* Измерения кандидатов и новое рукопожатие не задерживают poll устройства.
 * До публикации done пробой и её ключами владеет только фоновый поток. */
struct path_job {
    struct xs_conf cfg;
    struct xp_dial dial;
    struct xp_path current, paths[3], best;
    struct xp_report report;
    struct xp_quality quality;
    int conn_id, dg, tcp, renew, preparing;
    uint8_t mode;
    unsigned profile, count;
    uint32_t demand;
    enum xp_reason reason;
    uint64_t series;
    long long generation;
    struct xs_session *next;
    pthread_t thread;
    _Atomic int done, cancelled;
    _Atomic int *stop;
};

struct path_state {
    int tcp; /* только TCP_INFO внешнего TLS */
    struct xp_assembly assembly;
    struct xp_meter meter;
    struct xp_path current, home;
    struct xp_route route;
    enum xp_reason pending;
    struct xp_list list;
    struct xp_report report;
    struct xp_cap remote;
    struct xp_clock clock;
    uint32_t round, sample, delivered, target, loss, mode;
    int backoff;
    uint64_t chosen_at, retry;
    long long sent, log_after, renew_at, refresh_at;
    struct path_job *job;
    struct xs_session *active;
};
static struct xp_quality quality(const struct xp_report *r) {
    return (struct xp_quality){r->rate,r->rtt,r->loss};
}
static int path_probe(void *arg,unsigned i,struct xp_quality *q) {
    struct path_job *j=arg;
    if (*j->stop || j->cancelled) return -1;
    return xp_probe(&j->dial,&j->paths[i],0,&j->report,q);
}
static void *path_search(void *arg) {
    struct path_job *j=arg;
    int i=xp_pick(j->count,path_probe,j,quality(&j->report),j->demand,&j->quality);
    if (i>=0) j->best=j->paths[i];
    j->done=1;
    return NULL;
}
/* Номер экземпляра для рукопожатия с хабом key: 0 или XS_CONNS_MAX (см. sibling_busy ниже). */
static int conn_base(const uint8_t key[32]);
static void *prepare_path(void *arg) {
    struct path_job *j=arg;
    int fd=*j->stop || j->cancelled ? -1 : xp_dial_tun(&j->dial,&j->best,&j->dg,&j->tcp);
    if (fd>=0) {
        int offer=j->dg>=0 ? xs_quic_offer(fd) : 0;
        if (offer>=0) j->next=calloc(1,sizeof(*j->next));
        int flags=(j->conn_id+conn_base(j->best.key)) | XS_FLAG_CLASSES | (offer>0 ? XS_FLAG_DATAGRAM|XS_FLAG_XLOSS : 0);
        if (!j->next || xs_session_open(flags,j->next,fd,j->dial.conf,j->dial.sec,0,XS_TUN,j->mode)) {
            close(fd);
            free(j->next);
            j->next=NULL;
        }
    }
    j->done=1;
    return NULL;
}
static void path_free(struct xs_session *s) {
    close(s->stream.fd);
    xs_session_stop(s);
    free(s);
}

/* Название `spoke` в коде оставлено НАРОЧНО, хотя в текстах, журнале и настройках эта сторона
 * называется ПИРОМ. Причина простая: `xs_peer` в xsconf.h — уже занято, там это пир ИЗ
 * КОНФИГУРАЦИИ, и два разных `peer` в одном файле читались бы хуже, чем одно историческое имя.
 * Здесь `spoke` — состояние НАШЕЙ стороны (соединение, ключи, буферы одного воркера). */
enum { TUN_PENDING=128 };
struct tun_packet { size_t n; long long at; uint8_t data[]; };
struct spoke {
    struct tun_packet *pending[TUN_PENDING];
    unsigned pending_head, pending_n;
    struct xq_table *flows;
    struct xq_fec fec;
    uint64_t dg_sent,dg_received;
    const struct xs_fd_options *app;
    struct xs_runtime *run;
    unsigned generation;
    struct xs_datagrams packets;
    int dg, fast, packet_input;
    struct xs_quic_state feedback;
    uint64_t dg_at;
    unsigned ack_run;
    /* Остаток одного чтения TUN при обратном давлении на TCP. */
    struct {
        unsigned head, count;
        uint64_t at, deadline;
        struct xq_decision decision;
        struct { size_t n; uint8_t ip[XS_MTU_DEF]; } row[XSC_BATCH];
    } deferred;
    struct xs_quic_dg outgoing[XSC_BATCH];
    unsigned outgoing_n;
    /* За один проход ставим на запись до восьми записей STREAM.
     * При частичной записи сохраняем границы до следующего POLLOUT. */
    struct {
        uint64_t queued,start;
        size_t end;
    } writes[8];
    unsigned writes_n,writes_done;
    struct path_state path;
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
    uint32_t hello_rtt_us;
    /* Сколько раз это соединение поднималось ЗАНОВО за жизнь процесса, и почему в последний раз.
     *
     * ЗАЧЕМ СЧИТАТЬ. Восстановление туннеля после обрыва теперь происходит само и быстро — и
     * ровно поэтому снаружи его не видно: человек смотрит на работающий туннель и не знает, что
     * он за час переподнялся сорок раз. Один счётчик отличает «работает» от «работает, потому что
     * его чинят каждую минуту», а второй говорит, что именно чинят. Без них разбор жалобы «иногда
     * тормозит» начинается с догадок. */
    unsigned resets;
    char last_down[160];
    int last_down_code;
    uint64_t down_order;
    struct xs_fd_drops drops;
    struct xs_quic_monitor *monitor;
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
struct spoke_stats {
    unsigned long long up_pkts, up_bytes, down_pkts, down_bytes, dropped, resets;
    long long handshake_at;
    int up, monitored;
    struct xp_report path;
    struct xp_cap remote;
    struct xs_fd_drops drops;
    uint64_t down_order;
    char last_down[160];
    int last_down_code;
};

/* Состояние ограничено временем одного запуска. Внешний дескриптор
 * управления можно использовать повторно после возврата xs_run_fd_ex. */
struct xs_runtime {
    pthread_mutex_t lock;
    pthread_cond_t changed;
    struct xs_conf published;
    struct xp_capacity capacity;
    struct xp_history history;
    struct xp_path entries[XS_CONNS_MAX];
    uint8_t exits[XS_CONNS_MAX][32];
    unsigned manual;
    const struct xs_conf *initial;
    struct xs_deny crl;
    struct spoke_stats stats[XS_CONNS_MAX];
    const struct xs_fd_events *events;
    const char *cache;
    int wake[XS_CONNS_MAX][2];
    _Atomic unsigned generation;
    unsigned network;
    int rebuilding, reply_fd; /* под lock, только основной путь клиента роутера */
    _Atomic int history_dirty;
    _Atomic int target, updating, stop, blocked, busy, refresh, dirty;
    _Atomic int live[XS_CONNS_MAX];
    /* Опубликованный адрес прямого пути с подтверждёнными потерями. */
    _Atomic uint32_t seed_ip[XS_CONNS_MAX];
};
/* Все переходы, разрешающие работу спящему потоку, публикуются
 * под тем же замком, что и проверка условия перед ожиданием. */
static int parked(const struct xs_runtime *r,int id) {
    int target=r->target;
    return id && id>=target-(r->updating && target==XS_CONNS_MAX);
}

/* Управление и отзыв прерывают poll основного пути даже без трафика.
 * Полная труба уже означает, что поток будет разбужен. */
static void wake_main(struct xs_runtime *r) {
    if (r->wake[0][0]<0) return;
    ssize_t n;
    do { n=write(r->wake[0][1],"x",1); } while (n<0 && errno==EINTR);
}

struct xs_fd_control {
    char initial[254];
    pthread_mutex_t lock;
    struct xs_runtime *run;
    int ipc, incoming, stop_fd; /* канал роутера, сокет ответа и остановка обработчика */
};
static char *profile_path;
static int run_group(struct spoke *,struct xs_fd_control *,const struct xs_fd_events *);
static void *profile_loop(void *arg);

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

/* Единственный читатель TUN. Труба будит писателя при переходе от
 * пустой очереди к непустой, сами пакеты остаются в очередях классов. */
static int enqueue_packet(struct spoke *s,const uint8_t *pkt,size_t n,uint64_t us) {
    int wake=0;
    struct xq_decision d=s->deferred.deadline ? s->deferred.decision :
        xq_decide(s->flows,s->conf,pkt,n,(long long)(us/1000),0);
    uint64_t now=s->deferred.deadline ? xp_us() : us;
    int id=xq_admit(s->flows,d,xs_flow_hash(pkt,n),pkt,n,us,now,&s->deferred.deadline,&wake);
    if (id==-2) {
        s->deferred.decision=d;
        return -1;
    }
    s->deferred.deadline=0;
    if (id<0) s->drops.queue++;
    else if (id && wake) {
        ssize_t rc;
        do rc=write(s->run->wake[id][1],"x",1); while (rc<0 && errno==EINTR);
    }
    return d.kind==XQ_FAST && id>=0 && xq_full(s->flows,(unsigned)id);
}

/* SteerUI передаёт конец SOCK_DGRAM своего маршрутизатора. Обычный
 * IFF_NO_PI отдаёт один IP за read. Оба fd неблокирующие. Чтение,
 * приём DATAGRAM и отправка используют строки rx_buf по очереди. */
static void enqueue(struct spoke *s) {
    unsigned left=32;
    while (s->deferred.count) {
        unsigned i=s->deferred.head;
        if (!s->deferred.deadline) s->deferred.at=xp_us();
        int full=enqueue_packet(s,s->deferred.row[i].ip,s->deferred.row[i].n,s->deferred.at);
        if (full<0) return;
        s->deferred.head++;
        s->deferred.count--;
        if (full || !--left) return;
    }
    while (s->packet_input && left) {
        /* На DATAGRAM заполненная очередь одного класса не должна
         * останавливать Fast и другие пути. Ждёт только конкретный TCP. */
        unsigned count=s->packets.service ? XSC_BATCH : xq_read_limit(s->flows,0);
        if (!count) return;
        if (count>XSC_BATCH) count=XSC_BATCH;
        if (count>left) count=left;
        for (unsigned i=0;i<count;i++) {
            s->iov[i]=(struct iovec){s->rx_buf[i],XS_MTU_DEF};
            s->mm[i]=(struct mmsghdr){.msg_hdr={.msg_iov=s->iov+i,.msg_iovlen=1}};
        }
        int got;
        do got=recvmmsg(s->tun.fd,s->mm,count,MSG_DONTWAIT,NULL); while (got<0 && errno==EINTR);
        if (got<0 && (errno==ENOTSOCK || errno==ENOSYS || errno==EPERM || errno==EINVAL)) {
            s->packet_input=0;
            break;
        }
        if (got<=0) return;
        uint64_t us=xp_us();
        int full=0;
        for (int i=0;i<got;i++) {
            if (s->mm[i].msg_hdr.msg_flags&MSG_TRUNC || !s->mm[i].msg_len) { s->dropped++; continue; }
            int rc=enqueue_packet(s,s->rx_buf[i],s->mm[i].msg_len,us);
            if (rc<0) {
                s->deferred.head=0;
                s->deferred.at=us;
                for (;i<got;i++) {
                    if (s->mm[i].msg_hdr.msg_flags&MSG_TRUNC || !s->mm[i].msg_len) { s->dropped++; continue; }
                    unsigned j=s->deferred.count++;
                    s->deferred.row[j].n=s->mm[i].msg_len;
                    memcpy(s->deferred.row[j].ip,s->rx_buf[i],s->mm[i].msg_len);
                }
                return;
            }
            full|=rc;
        }
        if (full || (unsigned)got<count) return;
        left-=(unsigned)got;
    }
    uint8_t pkt[2048];
    while (left--) {
        ssize_t n;
        do n=tun_read_packet(&s->tun,pkt,XS_MTU_DEF); while (n<0 && errno==EINTR);
        if (n<=0) break;
        uint64_t us=xp_us();
        int rc=enqueue_packet(s,pkt,(size_t)n,us);
        if (rc<0) {
            s->deferred.head=0;
            s->deferred.count=1;
            s->deferred.at=us;
            s->deferred.row[0].n=(size_t)n;
            memcpy(s->deferred.row[0].ip,pkt,(size_t)n);
        }
        if (rc) break;
    }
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
static struct spoke_stats g_stats[XS_CONNS_MAX];

static void engine_log(const struct spoke *s,int warn,int code,const char *why) {
    char line[384];
    snprintf(line,sizeof line,"xsteer %s #%d [%d] %s",s->quic ? "QUIC" : "TCP",s->conn_id,code,why);
    const struct xs_fd_events *e=s->app && s->run ? s->run->events : NULL;
    if (e && e->log) e->log(s->app->arg,line);
    else fprintf(stderr,"steer[%s] %s\n",warn ? "warn" : "info",line);
}

/* Не смешиваем аварии рабочих соединений, неудачные попытки и штатную
 * остановку. Номер события определяет последнее среди всех воркеров. */
static void record_down(struct spoke *s,int code,const char *why) {
    if (!s->up) return;
    if (code) {
        static uint64_t order;
        pthread_mutex_lock(&g_stats_lock);
        s->down_order=++order;
        pthread_mutex_unlock(&g_stats_lock);
        snprintf(s->last_down,sizeof s->last_down,"%s",why);
        s->last_down_code=code;
        s->resets++;
    }
    /* В xsteer 2 дополнительные соединения при смене пути засыпают.
     * Их поздний down не должен отменять up основного соединения. */
    if (!s->app && (!s->run || !s->conn_id))
        evline_emit("down","why",EVLINE_STR,why,"code",EVLINE_INT,(long)code,(const char *)NULL);
    engine_log(s,!!code,code,why);
}

static void add_drops(struct xs_fd_drops *a,struct xs_fd_drops b) {
    a->late+=b.late;
    a->duplicate+=b.duplicate;
    a->expired+=b.expired;
    a->decrypt+=b.decrypt;
    a->queue+=b.queue;
    a->kernel+=b.kernel;
    a->tun+=b.tun;
    a->other+=b.other;
}

static void untrack(struct spoke *s) {
    struct xs_quic_loss loss=xs_quic_loss(s->monitor,1);
    s->monitor=NULL;
    s->drops.queue+=loss.queue;
    s->drops.kernel+=loss.kernel;
}

static void stats_publish(const struct spoke *s) {
    struct xs_quic_loss loss=xs_quic_loss(s->monitor,0);
    struct xs_fd_drops d=s->drops;
    d.other+=s->dropped;
    d.queue+=loss.queue;
    d.kernel+=loss.kernel;
    d.tun+=s->gro.dropped;
    uint64_t total=d.late+d.duplicate+d.expired+d.decrypt+d.queue+d.kernel+d.tun+d.other;
    pthread_mutex_lock(&g_stats_lock);
    struct spoke_stats *v=s->app ? s->run->stats : g_stats;
    v[s->conn_id] = (struct spoke_stats){
        s->up_pkts, s->up_bytes, s->down_pkts, s->down_bytes, total, s->resets,
        s->handshake_at, s->up, s->channel.mode == XS_PATH, s->path.report, s->path.remote,
        d,s->down_order,{0},s->last_down_code
    };
    memcpy(v[s->conn_id].last_down,s->last_down,sizeof s->last_down);
    pthread_mutex_unlock(&g_stats_lock);
}

static uint64_t stat_number(const uint8_t *p,unsigned n) {
    uint64_t v=0;
    while (n--) v=(v<<8)|*p++;
    return v;
}

static void app_stats(struct spoke *s) {
    const struct xs_fd_events *events=s->run->events;
    if (s->conn_id || !events || !events->stats) return;
    uint64_t order=0;
    struct xs_fd_stats out={.channel_until=s->up ? s->channel.until : 0,.mtu=s->up?s->mtu:0,.quic=s->quic,.datagram=!!s->packets.service,
        .classes=s->channel.classes,.requested=s->channel.receive_kbps,.target=s->path.target,
        .delivered=s->path.delivered,.mode=(int)s->path.mode,.loss=s->path.loss,
        .rtt_us=s->path.report.rtt,.catalog_serial=s->path.list.serial};
    out.pinned=s->conf->pinned;
    pthread_mutex_lock(&s->run->lock);
    const struct xp_history *h=&s->run->history;
    if (h->count) {
        const struct xp_switch *last=&h->events[(h->next+XP_HISTORY-1)%XP_HISTORY];
        strcpy(out.last_switch_reason,xp_reason(last->reason));
        out.last_switch_conn=last->conn;
        out.last_switch_ms=last->unix_ms;
    }
    pthread_mutex_unlock(&s->run->lock);
    strcpy(out.node,s->conf->trust.expected);
    strcpy(out.entry,*s->path.current.name ? s->path.current.name : out.node);
    const uint8_t *leaf=xs_leaf(&s->conf->trust,NULL);
    if (leaf) out.certificate_until=stat_number(leaf+16,8);
    if (s->flows) {
        uint8_t b[44];
        xq_report(s->flows,b,xs_now_ms());
        out.normal=(uint32_t)stat_number(b,4);
        out.fast=(uint32_t)stat_number(b+4,4);
        out.bulk=(uint32_t)stat_number(b+8,4);
        out.recovered=stat_number(b+28,8);
        out.queue_us=stat_number(b+36,8);
    }
    pthread_mutex_lock(&g_stats_lock);
    for (unsigned i=0;i<XS_CONNS_MAX;i++) {
        const struct spoke_stats *v=s->run->stats+i;
        out.up+=v->up;
        out.tx_packets+=v->up_pkts;
        out.rx_packets+=v->down_pkts;
        out.tx_bytes+=v->up_bytes;
        out.rx_bytes+=v->down_bytes;
        out.dropped+=v->dropped;
        out.resets+=v->resets;
        add_drops(&out.drops,v->drops);
        if (v->down_order>order) {
            order=v->down_order;
            out.last_down_conn=(int)i;
            out.last_down_code=v->last_down_code;
            snprintf(out.last_down,sizeof out.last_down,"%s",v->last_down);
        }
    }
    pthread_mutex_unlock(&g_stats_lock);
    events->stats(s->app->arg,&out);
}

/* Соседние выходы одного устройства (один профиль на несколько выходов). Нода держит устройство
 * одним набором соединений, поэтому двум выходам на ОДНОЙ ноде не ужиться: они занимают одни и те
 * же места и выбивают друг друга. Кто кому уступает: закреплённый выход (нода или fixed_endpoint)
 * сильнее выбранного по стране, тот сильнее автоматического, при равенстве — меньшее имя выхода.
 * Соседей видно по их файлам состояния: устройство, нода, живой pid. */
static const char *choice_kind(const struct xs_conf *c) {
    return c->pinned || c->fixed_endpoint ? "node" : *c->country ? "country" : "auto";
}
static int choice_rank(const char *kind) {
    return !strcmp(kind,"node") ? 0 : !strcmp(kind,"country") ? 1 : 2;
}
static struct { char device[12], out[64]; int rank; } g_self;
static int status_field(const char *buf,const char *key,char *out,size_t n) {
    char pat[40];
    snprintf(pat,sizeof pat,"\"%s\":",key);
    const char *p=strstr(buf,pat);
    if (!p) return -1;
    p+=strlen(pat);
    size_t k=0;
    if (*p=='"') { p++; while (*p && *p!='"' && k+1<n) out[k++]=*p++; if (*p!='"') return -1; }
    else while (*p && *p!=',' && *p!='}' && k+1<n) out[k++]=*p++;
    out[k]=0;
    return 0;
}
static int sibling_busy(const uint8_t key[32]) {
    const struct pk_out *po=pk_out();
    if (!po || !po->status_path || !*g_self.device) return 0;
    char dir[4096],fp[12];
    if (snprintf(dir,sizeof dir,"%s",po->status_path)>=(int)sizeof dir) return 0;
    char *slash=strrchr(dir,'/');
    if (!slash) return 0;
    *slash=0;
    xs_key_fp(key,fp);
    DIR *d=opendir(dir);
    if (!d) return 0;
    int busy=0;
    struct dirent *e;
    while (!busy && (e=readdir(d))) {
        size_t n=strlen(e->d_name);
        if (n<13 || strcmp(e->d_name+n-12,".status.json")) continue;
        char path[4352],v[64],out[64],kind[16];
        static char buf[65536];
        if (snprintf(path,sizeof path,"%s/%s",dir,e->d_name)>=(int)sizeof path || !strcmp(path,po->status_path)) continue;
        int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) continue;
        ssize_t got=read(fd,buf,sizeof buf-1);
        close(fd);
        if (got<=0) continue;
        buf[got]=0;
        if (status_field(buf,"device_id",v,sizeof v) || strcmp(v,g_self.device)) continue;
        if (status_field(buf,"hub_key",v,sizeof v) || strcmp(v,fp)) continue;
        if (status_field(buf,"up",v,sizeof v) || strcmp(v,"true")) continue;
        if (status_field(buf,"out",out,sizeof out) || !strcmp(out,g_self.out)) continue;
        if (status_field(buf,"pid",v,sizeof v)) continue;
        long pid=strtol(v,NULL,10);
        if (pid<=1 || pid==(long)getpid() || (kill((pid_t)pid,0) && errno!=EPERM)) continue;
        int rank=status_field(buf,"choice",kind,sizeof kind) ? 2 : choice_rank(kind);
        busy=rank<g_self.rank || (rank==g_self.rank && strcmp(out,g_self.out)<0);
    }
    closedir(d);
    return busy;
}
/* Второй экземпляр устройства на ноде. Если более сильный сосед уже на этой ноде, мы называем
 * номера соединений 4..7: нода (xsteer с экземплярами) держит их отдельной половиной ряда и
 * отдаёт обратный трафик по потокам. Номер запоминается, чтобы заметить, что сосед пришёл позже. */
static atomic_int g_base_used;
static int conn_base(const uint8_t key[32]) {
    int base=xp_busy && sibling_busy(key) ? XS_CONNS_MAX : 0;
    atomic_store(&g_base_used,base);
    return base;
}
static void self_init(const struct xs_conf *c,const char *out,const char *kind) {
    const uint8_t *leaf=c->trust.enabled ? xs_leaf(&c->trust,NULL) : NULL;
    if (!leaf || !out) return;
    xs_key_fp(leaf+32,g_self.device);
    snprintf(g_self.out,sizeof g_self.out,"%s",out);
    g_self.rank=choice_rank(kind);
    xp_busy=sibling_busy;
}
/* Выход на ноде более сильного соседа уступает. Автоматический — переезжает: завершается,
 * супервизор поднимает его снова, и выбор при старте обходит занятую ноду (если свободная есть).
 * Остальные остаются и переходят на второй экземпляр, если подключились первым: тоже через
 * перезапуск, потому что номер соединения едет в рукопожатии. Две проверки подряд с паузой,
 * чтобы сосед, который сам сейчас переезжает, не выгнал нас зря. */
static void yield_check(struct spoke *s,int up) {
    static uint64_t last;
    static int strikes;
    uint64_t now=xs_now_ms();
    if (!xp_busy || !up) { strikes=0; return; }
    if (now-last<15000) return;
    last=now;
    if (!sibling_busy(s->hub_pub)) { strikes=0; return; }
    if (++strikes<2) return;
    int automatic=g_self.rank==2 && !s->conf->pinned && !*s->conf->country && !s->conf->fixed_endpoint;
    if (automatic && xp_has_free(s->conf)) {
        fprintf(stderr, LOG_W "нода занята соседним выходом этого же устройства: перезапуск, чтобы выбрать другую\n");
        exit(75);
    }
    if (!atomic_load(&g_base_used)) {
        fprintf(stderr, LOG_W "на ноде соседний выход этого же устройства: перезапуск вторым экземпляром\n");
        exit(75);
    }
}

static void state_write(struct spoke *s) {
    stats_publish(s);
    if (s->app) { app_stats(s); return; }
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
    struct xs_fd_drops drops={0};
    uint64_t order=0;
    int code=0,conn=0;
    char last_down[160]="";
    long long hs_at = 0;
    pthread_mutex_lock(&g_stats_lock);
    for (int i = 0; i < g_conns; i++) {
        const struct spoke_stats *v = &g_stats[i];
        tp += v->up_pkts;   tb2 += v->up_bytes;
        rp += v->down_pkts; rb  += v->down_bytes;
        dr += v->dropped;
        resets += v->resets;
        add_drops(&drops,v->drops);
        if (v->down_order>order) {
            order=v->down_order;
            code=v->last_down_code;
            conn=i;
            memcpy(last_down,v->last_down,sizeof last_down);
        }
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
    if (s->channel.receive) fprintf(f,",\"receive_kbps\":%u,\"delivered_kbps\":%u,\"target_kbps\":%u",
            s->channel.receive_kbps,s->path.delivered,s->path.target);
    if (s->conf->trust.enabled) fprintf(f, ",\"transport\":\"%s\"", s->quic ? "quic" : "tcp");
    if (s->flows) {
        uint8_t q[44];
        xq_report(s->flows,q,xs_now_ms());
        fprintf(f,",\"datagram\":%s,\"mode\":%u,\"loss_permille\":%u,"
                "\"normal\":%u,\"fast\":%u,\"bulk\":%u,\"queue_us\":%llu,\"recovered\":%llu",
                s->packets.service ? "true" : "false",s->path.mode,s->path.loss,
                (unsigned)stat_number(q,4),(unsigned)stat_number(q+4,4),(unsigned)stat_number(q+8,4),
                (unsigned long long)stat_number(q+36,8),(unsigned long long)stat_number(q+28,8));
    }
    xs_identity_json(f,s->conf);
    uint64_t switched=0;
    if (s->run && s->conf->trust.enabled) {
        char device[12]="";
        const uint8_t *leaf=xs_leaf(&s->conf->trust,NULL);
        if (leaf) xs_key_fp(leaf+32,device);
        pthread_mutex_lock(&s->run->lock);
        struct xp_history history=s->run->history;
        pthread_mutex_unlock(&s->run->lock);
        const struct xp_switch *last=&history.events[(history.next+XP_HISTORY-1)%XP_HISTORY];
        switched=last->unix_ms;
        fprintf(f,",\"device_id\":\"%s\",\"pinned\":%s,\"choice\":\"%s\",\"last_switch_reason\":\"%s\",\"route\":",
                device,s->conf->pinned ? "true" : "false",choice_kind(s->conf),xp_reason(last->reason));
        xp_route_json(f,&s->path.route);
        fputc(',',f);
        xp_history_json(f,&history,XP_HISTORY);
    }
    if (s->channel.mode==XS_PATH) {
        struct spoke_stats snapshot[XS_CONNS_MAX];
        pthread_mutex_lock(&g_stats_lock);
        memcpy(snapshot,g_stats,sizeof(snapshot));
        pthread_mutex_unlock(&g_stats_lock);
        fprintf(f,",\"pid\":%ld,\"paths\":[",(long)getpid());
        int selected=0, comma=0;
        for (int i=0;i<g_conns;i++) {
            const struct spoke_stats *v=&snapshot[i];
            if (!v->monitored || !v->up) continue;
            fprintf(f,"%s{\"connection\":%d,",comma?",":"",i);
            xp_status(f,&v->path,v->remote);
            fputc('}',f);
            comma=1;
            if (v->path.kind==XP_SHELF || (!snapshot[selected].path.kind &&
                (v->path.kind || v->path.action))) selected=i;
        }
        const struct spoke_stats *v=&snapshot[selected];
        char msg[512];
        xp_describe(msg,sizeof(msg),&v->path,v->remote);
        fprintf(f,"],\"path_summary\":\"%s\",\"path_warning\":%s,",msg,
                v->path.kind==XP_SHELF?"true":"false");
        xp_status(f,&v->path,v->remote);
    }
    if (*last_down) fprintf(f,",\"last_down\":\"%s\",\"last_down_code\":%d,\"last_down_conn\":%d",last_down,code,conn);
    if (s->conf->trust.enabled)
        fprintf(f,",\"drops\":{\"late\":%llu,\"duplicate\":%llu,\"expired\":%llu,\"decrypt\":%llu,"
                  "\"queue\":%llu,\"kernel\":%llu,\"tun\":%llu,\"other\":%llu}",
                (unsigned long long)drops.late,(unsigned long long)drops.duplicate,
                (unsigned long long)drops.expired,(unsigned long long)drops.decrypt,
                (unsigned long long)drops.queue,(unsigned long long)drops.kernel,
                (unsigned long long)drops.tun,(unsigned long long)drops.other);
    fprintf(f, "}");
    fclose(f);
    if (!buf) return;
    /* Секретов в файле нет — печатает его тот же код, что xs_conf_json, и приватного ключа он не
     * видит по построению. */
    if (po) {
        char key[400];
        snprintf(key, sizeof key, "%d|%d|%d|%s|%d|%d%d%d|%d|%llu|%llu|%s", any_up, s->mtu, s->conf->trust.enabled ? any_up : g_conns,
                 s->conf->peer[0].endpoint, s->stream, t0->gso, t0->gro, t0->rx_gso, s->mtu_confirmed, resets,
                 (unsigned long long)switched,last_down);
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
        yield_check(s, any_up);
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
                               s->mtu_limit ? s->mtu_limit : s->mtu, s->conn_id+conn_base(s->hub_pub),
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
    if (!s->app) xs_emit_up(s);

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
    if (s->app) {
        s->mtu=mtu;
        if (!s->conn_id && s->app->state) s->app->state(s->app->arg,mtu);
        return;
    }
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
static void session_down_why(struct spoke *s,int code,const char *why) {
    record_down(s,code,why);
    tls13_keys_free(&s->tx);
    tls13_keys_free(&s->rx);
    memset(&s->tx, 0, sizeof(s->tx));
    memset(&s->rx, 0, sizeof(s->rx));
    s->up = 0;
    s->mtu_told = 0;
    if (s->conn_id || s->app) stats_publish(s);
    xs_conn_close(&s->conn);
}

static void session_down(struct spoke *s) { session_down_why(s,XS_DOWN_POLL,"остановлен цикл приёма"); }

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
#if defined(STEER_NET1_PLUGIN_xsteer) || defined(STEER_XS_QUIC) || defined(STEER_XS_TCP_ONLY)
    const char *invite_path = pk_key_str(po,"bootstrap_file");
    if (conf==&g_cf && invite_path && access(path,F_OK) && errno==ENOENT) {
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
    const char *tls=pk_key_str(po,"tls_name"), *mode=pk_key_str(po,"tls_mode");
    const char *ca=pk_key_str(po,"tls_ca_file"), *node=pk_key_str(po,"node");
    long receive=pk_key_long(po,"receive_kbps",-1);
    int fixed=pk_key_bool(po,"fixed_endpoint",0);
    if (root || cert || mode || ca || tls) {
        int legacy=mode && !strcmp(mode,"legacy");
        if ((mode && !legacy && strcmp(mode,"required")) || (legacy && (tls || ca)) ||
            (!legacy && (!tls || !*tls || strlen(tls)>=sizeof conf->tls_name || strpbrk(tls," \t/*@"))) ||
            (ca && (*ca!='/' || strlen(ca)>=sizeof conf->tls_ca_file))) {
            snprintf(err,errlen,"для пары provider_root и certificate нужен tls_name или явный tls_mode legacy");
            xs_conf_wipe(sec);
            return -1;
        }
        if (!root || !cert || conf->trust.enabled || xs_key_decode(root, conf->trust.root) ||
            xs_chain_decode(&conf->trust, cert)) {
            snprintf(err, errlen, "задайте корень и сертификат один раз, вместе");
            xs_conf_wipe(sec);
            return -1;
        }
        if (tls) strcpy(conf->tls_name,tls);
        if (ca) strcpy(conf->tls_ca_file,ca);
        strcpy(conf->transport,"auto");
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
    if (conf==&g_cf && sec->provider)
        self_init(conf,po->tun.name,fixed || (node && strlen(node)!=2) ? "node" : node ? "country" : "auto");
    if (((node || fixed || receive>=0) && !sec->provider) || receive>10000000 ||
        (node && xs_select_node(conf,node))) {
        snprintf(err,errlen,"проверьте профиль провайдера, транспорт и имя ноды или код страны");
        xs_conf_wipe(sec);
        return -1;
    }
    if (receive>=0) conf->receive_kbps=(uint32_t)receive;
    conf->fixed_endpoint=fixed;
    if (conf==&g_cf && sec->provider) {
        /* Автоматический выход не садится на ноду, занятую соседом того же устройства. */
        if (!node && !fixed && xp_busy && xp_busy(conf->peer->pub) && xp_has_free(conf)) xs_select_node(conf,"auto");
    }
    conf->probe_ms=(uint32_t)pk_key_long(po,"probe_ms",XP_RETRY_MS);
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

/* RTT берём у нового транспорта после рукопожатия. В каталоге хранится
 * оценка провайдера, она нужна для выбора, а не для отчёта о связи. */
static void router_reply(int fd, unsigned result, const struct spoke *s) {
    struct xsipc_reply a = {.magic=XSIPC_MAGIC, .result=result};
    if (s) {
        const struct xp_list *list=&s->path.list;
        for (unsigned i=0;i<list->count;i++)
            if (!memcmp(list->node[i].key,s->hub_pub,32)) {
                strcpy(a.country,list->node[i].country);
                break;
            }
        if (*s->conf->trust.expected) strcpy(a.node,s->conf->trust.expected);
        else for (int i=0;i<6;i++) snprintf(a.node+2*i,3,"%02x",s->hub_pub[i]);
        a.quic=s->quic;
        a.reason=s->path.report.last.reason;
        a.pinned=(uint8_t)s->conf->pinned;
        a.rtt_us=xp_stats(s->st->fd).rtt;
        /* TLS отдаёт локальную пару, на ней нет TCP_INFO. */
        if (!a.rtt_us) a.rtt_us=s->hello_rtt_us;
    }
    send(fd,&a,sizeof a,MSG_NOSIGNAL|MSG_DONTWAIT);
    close(fd);
}

/* Выбор мог поступить во время предыдущего рукопожатия. Ответить можно
 * только за поколение, которое уже принял основной воркер. */
static int path_attempt(struct spoke *s) {
    struct xs_runtime *r=s->run;
    if (!r || s->app || s->conn_id) return 0;
    int fd=-1;
    pthread_mutex_lock(&r->lock);
    int retry=r->rebuilding;
    if (retry && s->generation==r->generation && !r->stop) {
        fd=r->reply_fd;
        r->reply_fd=-1;
        if (s->up) r->rebuilding=0;
    }
    pthread_mutex_unlock(&r->lock);
    if (fd>=0) router_reply(fd,s->up ? XSIPC_OK : XSIPC_CONNECT,s->up ? s : NULL);
    return retry;
}

/* При обычном отказе основного соединения процесс перезапускает
 * супервизор. Дополнительные воркеры всегда повторяют попытку сами. */
static int worker_give_up(struct spoke *s) {
    if (s->run && s->conf->trust.enabled) {
        if (!s->conn_id && !s->app && !path_attempt(s) && !s->path.route.transport) return 1;
        /* Повтор от 250 мс до 5 с. Новый выбор и смена сети будят
         * основной поток, даже когда соединения ещё нет. */
        struct pollfd f[]={{s->run->wake[s->conn_id][0],POLLIN,0},{s->app ? s->app->stop : -1,POLLIN,0}};
        int ms=s->path.backoff ? s->path.backoff : 250;
        s->path.backoff=ms>=2500 ? 5000 : ms*2;
        if (poll(f,2,ms)>0 && (f[0].revents&POLLIN)) {
            char buf[128];
            while (read(f[0].fd,buf,sizeof buf)>0) {}
        }
        return 0;
    }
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
#if !defined(STEER_NET1_PLUGIN_xsteer) && !defined(STEER_XS_QUIC)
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
    if (s->conf->trust.enabled) {
        struct xs_fd_control *ctl=NULL;
        const char *event=getenv("STEER_EVENT_FD");
        if (!managed && event && evline_enabled()) {
            int fd=atoi(event), type;
            socklen_t len=sizeof type;
            if (!getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len) && type==SOCK_SEQPACKET) {
                ctl=xs_fd_new();
                if (ctl) ctl->ipc=fd;
                else fprintf(stderr,LOG_W "нет памяти для управления путём\n");
            }
        }
        int rc=run_group(g_sp,ctl,NULL);
        xs_fd_free(ctl);
        return rc;
    }
    pthread_t th[XS_CONNS_MAX];
    for (int i = 1; i < g_conns; i++)
        if (xs_thread(&th[i], worker_main, &g_sp[i]) != 0) {
            fprintf(stderr, LOG_W "поток соединения %d не создался: работаем меньшим числом\n", i);
            g_sp[i].conn_id = -1;
        }
    return (int)(intptr_t)worker_main(&g_sp[0]);
}

/* Android отдаёт либо IFF_NO_PI, либо пакетную пару маршрутизатора.
 * EAGAIN не должен обрывать TCP внутри туннеля. До POLLOUT храним
 * только целые пакеты, без ожидания под блокировкой очереди xq. */
static int tun_try(struct spoke *s,const uint8_t *p,size_t n) {
    ssize_t k;
    uint64_t start=xp_us();
    do k=write(s->tun.fd,p,n); while (k<0 && errno==EINTR);
    int blocked=k<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
    xq_measure(s->flows,XQ_DEVICE,start,xp_us());
    if (blocked) return 0;
    if (k!=(ssize_t)n) s->drops.tun++;
    else { s->down_pkts++; s->down_bytes+=n; }
    return 1;
}
static void tun_submit(struct spoke *s,const uint8_t *p,size_t n,long long now) {
    if (!s->pending_n && tun_try(s,p,n)) return;
    struct tun_packet *v;
    if (s->pending_n>=TUN_PENDING || !(v=malloc(sizeof *v+n))) {
        s->drops.tun++;
        return;
    }
    v->at=now;
    v->n=n;
    memcpy(v->data,p,n);
    s->pending[(s->pending_head+s->pending_n++)%TUN_PENDING]=v;
}
static void tun_drain(struct spoke *s,long long now,int discard) {
    while (s->pending_n) {
        struct tun_packet *v=s->pending[s->pending_head];
        if (discard || now-v->at>=40) s->drops.tun++;
        else if (!tun_try(s,v->data,v->n)) break;
        free(v);
        s->pending_head=(s->pending_head+1)%TUN_PENDING;
        s->pending_n--;
    }
}

static void device_flush(struct spoke *s) {
    if (!s->gro.frames) return;
    uint64_t start=s->flows ? xp_us() : 0;
    tun_gro_flush(&s->tun,&s->gro);
    if (s->flows) xq_measure(s->flows,XQ_DEVICE,start,xp_us());
}

/* Одиночная запись и кадр внутри пачки проходят одну обработку. */
static void spoke_frame(struct spoke *s, const uint8_t *pt, size_t pn, const char *dev,
                        long long now) {
    enum xs_kind kind = xs_frame_kind(pt, pn);
    if (kind == XS_IPV4 || kind == XS_IPV6) {
        if (s->conf && s->conf->trust.enabled) xq_observe(s->flows,s->conf,pt,pn,now);
        xs_mss_clamp((uint8_t *)(uintptr_t)pt, pn, s->mtu);
        if (s->app) {
            tun_submit(s,pt,pn,now);
            return;
        }
        /* Отдача идёт через склейку: восемь пакетов одного потока уезжают одной записью, и
         * ядро проходит стек один раз вместо восьми. Условия склейки строгие, всё
         * несклеиваемое (ICMP, UDP, голые подтверждения, чужой поток) уходит отдельной
         * записью ровно как раньше — см. tun.h. */
        uint64_t start=s->flows ? xp_us() : 0;
        tun_gro_push(&s->tun, &s->gro, (uint8_t *)(uintptr_t)pt, pn);
        if (s->flows) xq_measure(s->flows,XQ_DEVICE,start,xp_us());
        s->down_pkts++;
        s->down_bytes += pn;
        return;
    }
    /* Служебный кадр закрывает набор: за ним в устройство ничего не поедет, а держать
     * накопленное дольше записи нельзя. */
    device_flush(s);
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

/* Данные очереди и восстановленного кадра живут только до возврата
 * обработчика. Вектора GRO не должны пережить эту границу. */
static void deliver_packet(void *arg,const uint8_t *p,size_t n) {
    struct spoke_fctx *c=arg;
    if (xs_frame_kind(p,n)!=XS_IPV4) { c->s->dropped++; return; }
    spoke_frame_cb(arg,p,n);
    device_flush(c->s);
}
static void deliver_bulk(void *arg,const uint8_t *p,size_t n) {
    struct spoke_fctx *ctx=arg;
    struct spoke *s=ctx->s;
    if (p[0]!=XQ_ORDERED) { deliver_packet(arg,p,n); return; }
    int rc=xq_order(s->flows,p,n,ctx->now,deliver_packet,arg);
    if (rc==-2) s->drops.queue++;
    else if (rc) s->dropped++;
}

/* Пробы и эхо не проходят через пользовательские счётчики xlink.
 * Буфер отдельный, т.к. вызывается также внутри разбора recvmmsg. */
static int send_control(struct spoke *s,const uint8_t *p,size_t n) {
    uint8_t pkt[1241];
    memcpy(pkt+16,p,n);
    if (xs_datagram_seal(&s->packets,pkt,n)) return 0;
    uint64_t ignored=0;
    struct xs_quic_dg dg={pkt,n+32,1,xp_us()};
    return !xs_quic_send(s->st->fd,s->dg,&dg,1,&ignored);
}

static void update_feedback(struct spoke *s) {
    struct xs_datagrams *d=&s->packets;
    s->feedback=xs_quic_state(s->st->fd,s->ack_run,d->path.measured);
    if (d->wide && s->feedback.failed) {
        d->path.blocked=1;
        s->fec.bulk=(struct xq_bulk_tx){.id=s->fec.bulk.id};
    }
}

static void refresh_datagrams(struct spoke *s,long long now) {
    struct xs_datagrams *d=&s->packets;
    struct xs_xloss *p=&d->path;
    update_feedback(s);
    if (d->wide && now>=p->due) {
        uint8_t probe[1209];
        xs_probe_make(d,probe,now);
        if (!send_control(s,probe,sizeof probe)) p->blocked=1;
    }
    int protect=d->wide && xp_us()*1000<s->feedback.bulk_until;
    xq_update(s->flows,s->conn_id,s->feedback.bdp,protect,p->blocked,s->feedback.max);
    if (d->wide) {
        int seed=!p->blocked && (protect || (p->measured>=4 && s->path.report.loss>=3));
        s->run->seed_ip[s->conn_id]=seed ? s->path.current.addr.s_addr : 0;
    }
}

static uint32_t bulk_loss(struct spoke *s,uint64_t us) {
    struct xs_xloss *p=&s->packets.path;
    if (!p->seeded) {
        p->seeded=1;
        uint32_t addr=s->path.current.addr.s_addr;
        for (int i=0;addr && i<XS_CONNS_MAX;i++)
            if (i!=s->conn_id && s->run->seed_ip[i]==addr && !p->measured)
                p->initial_until=(long long)(us/1000)+3000;
    }
    int local=us*1000<s->feedback.bulk_until;
    if (!local && (long long)(us/1000)>=p->initial_until) return 0;
    if (p->measured>=4) return p->measured-1;
    return local && s->feedback.permille>=3 ? s->feedback.permille : 3;
}

/* Копия для отката нужна только до приёма транспортом. Проверочные
 * строки не дублируют оригинал и никогда не попадают в поток. */
static int write_datagram(void *arg,const uint8_t *p,size_t n) {
    struct spoke *s=arg;
    uint8_t sealed[1250];
    int row=p[0]==XQ_BULK_REPAIR;
    int parity=row && p[5]>=p[6];
    size_t off=row ? 9 : 0;
    memcpy(sealed+16,p,n);
    if (xs_datagram_seal(&s->packets,sealed,n) ||
        !xs_quic_write(s->st->fd,s->dg,sealed,n+32,s->dg_at,p+off,parity ? 0 : n-off)) {
        if (parity) s->drops.queue++;
        return 0;
    }
    s->feedback.room--;
    s->dg_sent+=n;
    return 1;
}

static int send_data(struct spoke *s,int kind,const uint8_t *p,size_t n,uint64_t at,uint64_t now) {
    struct xs_datagrams *d=&s->packets;
    if (!d->service || kind==XQ_FAST) return 0;
    uint32_t loss=d->wide && kind!=XQ_ACK ? bulk_loss(s,now) : 0;
    if (d->path.blocked ||
        (kind==XQ_ACK && !d->wide) || n>(d->wide ? 1200u : 1100u)) return 0;
    int tcp=n>=20 && p[0]>>4==4 && p[9]==6;
    if (!d->wide && (kind!=XQ_NORMAL || tcp)) return 0;
    if (!(kind==XQ_ACK && p[0]==XS_CTL_BATCH) && xs_frame_kind(p,n)!=XS_IPV4) return 0;
    if (d->wide) s->ack_run=kind==XQ_ACK ? s->ack_run+1 : 0;
    int bulk=kind==XQ_BULK || (kind==XQ_NORMAL && tcp);
    if (bulk && !loss && !s->fec.bulk.index) return 0;
    s->dg_at=at;
    int ok=bulk ? xq_bulk_send(&s->fec.bulk,p,n,loss,write_datagram,s) : write_datagram(s,p,n);
    if (!ok && d->wide) {
        d->path.blocked=1;
        xq_update(s->flows,s->conn_id,s->feedback.bdp,0,1,s->feedback.max);
    }
    return ok;
}

static void flush_datagrams(struct spoke *s) {
    if (!s->outgoing_n) return;
    s->drops.queue+=xs_quic_send(s->st->fd,s->dg,s->outgoing,s->outgoing_n,&s->dg_sent);
    s->outgoing_n=0;
}
static void send_datagram(void *arg,const uint8_t *p,size_t n) {
    struct spoke *s=arg;
    uint8_t *pkt=s->rx_buf[s->outgoing_n];
    memcpy(pkt+16,p,n);
    uint64_t at=s->dg_at;
    int rc=xs_datagram_seal(&s->packets,pkt,n);
    if (rc) xq_measure(s->flows,XQ_DATAGRAM,at,xp_us());
    if (rc==XS_DG_EXPIRED) s->drops.expired++;
    else if (rc) s->dropped++;
    else {
        s->outgoing[s->outgoing_n++]=(struct xs_quic_dg){pkt,n+32,s->fast,at};
        if (s->outgoing_n==XSC_BATCH) flush_datagrams(s);
    }
}

static void datagram_delay(void *t,uint64_t start,uint64_t end) {
    xq_measure(t,XQ_DATAGRAM,start,end);
}

/* Владельцу ключей не нужен свободный STREAM. Единственный писатель
 * DATAGRAM знает и длину обычной очереди, и ещё не переданные ей ACK. */
static void send_direct(struct spoke *s,long long now,long long *last_tx) {
    uint8_t ip[1200];
    uint32_t loss=s->path.report.loss;
    unsigned normal=xs_quic_pending(s->st->fd,&loss);
    for (unsigned i=0;i<32;i++) {
        int ack;
        int n=xq_fast(s->flows,(unsigned)s->conn_id,ip,sizeof ip,xp_us(),normal,&ack,&s->dg_at);
        if (!n) break;
        if (n<0) { s->drops.queue++; continue; }
        if (xs_frame_kind(ip,(size_t)n)!=XS_IPV4) { s->dropped++; continue; }
        xs_mss_clamp(ip,(size_t)n,s->mtu);
        s->fast=ack ? 2 : 1;
        if (s->channel.classes && !ack)
            xq_encode(&s->fec,ip,(size_t)n,loss,send_datagram,s);
        else send_datagram(s,ip,(size_t)n);
        if (ack) normal++;
        s->up_pkts++;
        s->up_bytes+=(unsigned)n;
        *last_tx=now;
    }
    flush_datagrams(s);
}

/* На внутреннем SOCK_DGRAM нет сегментации UDP. Внешний UDP_GRO
 * разобран в qc_on_readable. Обычные IP живут до конца пачки, поэтому
 * на роутере допускают GRO. У FEC собственный срок жизни буфера. */
static void receive_datagrams(struct spoke *s,long long now) {
    struct spoke_fctx ctx={s,s->dev,now};
    for (unsigned i=0;i<XSC_BATCH;i++) {
        s->iov[i]=(struct iovec){s->rx_buf[i],1251};
        s->mm[i]=(struct mmsghdr){.msg_hdr={.msg_iov=s->iov+i,.msg_iovlen=1}};
    }
    for (int batch=0;batch<8;batch++) {
        int got;
        do got=recvmmsg(s->dg,s->mm,XSC_BATCH,MSG_DONTWAIT,NULL); while (got<0 && errno==EINTR);
        if (got<=0) break;
        for (int i=0;i<got;i++) {
            uint8_t *pkt=s->rx_buf[i];
            size_t k=s->mm[i].msg_len;
            if (!k) continue; /* pump освободил место */
            int rc=xs_datagram_open(&s->packets,pkt,k);
            if (rc) {
                switch (rc) {
                case XS_DG_LATE: s->drops.late++; break;
                case XS_DG_DUPLICATE: s->drops.duplicate++; break;
                case XS_DG_EXPIRED: s->drops.expired++; break;
                case XS_DG_AUTH: s->drops.decrypt++; break;
                default: s->dropped++; break;
                }
                continue;
            }
            size_t size=k-32;
            int wide=s->packets.wide;
            uint8_t *body=pkt+16;
            if (wide) {
                uint8_t reply[11];
                int control=xs_probe_control(&s->packets,body,size,now,reply);
                if (control==2 && !send_control(s,reply,sizeof reply)) s->drops.queue++;
                if (control) continue;
            }
            if (wide && body[0]==XS_CTL_BATCH) {
                /* Сначала проверяем ВСЕ вложения. */
                if (!xq_ack_batch(body,size) || xs_batch_iter(body,size,spoke_frame_cb,&ctx)) {
                    s->dropped++;
                    continue;
                }
            } else if (wide && body[0]==XQ_BULK_REPAIR) {
                if (xq_bulk_receive(s->flows,&s->fec,body,size,now,deliver_bulk,&ctx)) {
                    s->dropped++;
                    continue;
                }
            } else if (wide && body[0]==XQ_ORDERED && size>=29 && size<=1209 && body[9]>>4==4) {
                deliver_bulk(&ctx,body,size);
            } else if (s->channel.classes && pkt[16]==XQ_REPAIR) {
                if (xq_decode(s->flows,&s->fec,pkt+16,size,now,deliver_packet,&ctx)) {
                    s->dropped++;
                    continue;
                }
            } else if (size<=(wide ? 1200u : 1100u) && xs_frame_kind(body,size)==XS_IPV4)
                spoke_frame_cb(&ctx,body,size);
            else { s->dropped++; continue; }
            s->dg_received+=size;
            s->stream_rx=now;
        }
        device_flush(s);
        if (got<XSC_BATCH) break;
    }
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
static void stream_down_why(struct spoke *s,int code,const char *why) {
    if (s->path.job) s->path.job->cancelled=1;
    char message[128];
    if ((code==XS_DOWN_EOF || code==XS_DOWN_WRITE) && s->monitor) {
        struct xs_quic_loss loss=xs_quic_loss(s->monitor,0);
        switch (loss.reason) {
        case QC_CLOSE_PEER:
            snprintf(message,sizeof message,"хаб закрыл QUIC%s%s",*loss.peer_code ? ", код " : "",loss.peer_code);
            code=XS_DOWN_EOF;
            why=message;
            break;
        case QC_CLOSE_IDLE: code=XS_DOWN_TIMEOUT; why="истёк тайм-аут QUIC"; break;
        case QC_CLOSE_ERROR: code=XS_DOWN_QUIC; why="ошибка протокола или сокета QUIC"; break;
        }
    }
    untrack(s);
    s->drops.queue+=s->deferred.count;
    s->deferred.count=s->deferred.head=0;
    s->deferred.deadline=0;
    tun_drain(s,0,1);
    if (s->run) {
        s->run->seed_ip[s->conn_id]=0;
        s->run->live[s->conn_id]=0;
        /* При обрыве основного пути остальные входы ещё могут работать.
         * Сохраняем их для path_restore, включая повторные попытки IK. */
        if (!s->conn_id && s->up && !code) s->run->target=1;
        if (s->flows) s->drops.queue+=xq_lane(s->flows,(unsigned)s->conn_id,0);
    }
    if (s->flows) xq_reset(s->flows,&s->fec);
    if (s->packets.service) xs_datagrams_stop(&s->packets);
    if (s->quic && s->dg>=0) close(s->dg);
    if (s->run && s->path.tcp>=0) { close(s->path.tcp); s->path.tcp=-1; }
    s->dg=-1;
    int notify=s->up && !s->conn_id && s->app;
    record_down(s,code,why);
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
    if (s->conn_id || s->app) stats_publish(s);
    if (notify) {
        if (code) app_stats(s);
        if (s->app->state) s->app->state(s->app->arg,0);
    }
    if (s->path.active) {
        path_free(s->path.active);
        s->path.active=NULL;
        s->st=NULL;
    }
    if (s->st) {
        if (s->st->fd >= 0) close(s->st->fd);
        free(s->st);
        s->st = NULL;
    }
}

static void stream_down(struct spoke *s) { stream_down_why(s,XS_DOWN_NONE,"остановка"); }

/* Порт хаба для потока: назван ключом или тот же, что у поддельного TCP.
 *
 * ПОЧЕМУ ЭТО МОЖЕТ БЫТЬ РАЗНЫЙ ПОРТ. Слушающий сокет ядра на хабе отвечает SYN-ACK всякому,
 * кто постучится, — включая пиров, которые ведут ПОДДЕЛЬНЫЙ TCP. Тогда на один их SYN
 * приходит два ответа с разными начальными номерами, и сессия рассыпается. Поэтому у хаба,
 * который держит оба режима, они живут на разных портах, и какой из них поставить на :443,
 * решает оператор. */
static int stream_port(const struct spoke *s) {
    if (*s->conf->trust.expected) return s->conf->peer->endpoint_port;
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
    if (s->app ? (s->app->protect && s->app->protect(s->app->arg,fd)) : obfs_mark_sock(fd) != 0) { close(fd); return -1; }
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

/* Перед заменой сверяем ключ и подписанные поля с предыдущей версией. */
static int replace_profile(const struct xs_conf *before,struct xs_conf *after,struct xs_secrets *sec) {
    if (!profile_path || !strcmp(profile_path,"-")) return 0;
    /* Один файл может питать несколько выходов. Выбор в запущенном
     * клиенте локален, на диск по-прежнему идут обновления xlink. */
    if (!memcmp(before->trust.root,after->trust.root,32) && !strcmp(before->sni,after->sni) &&
        before->trust.chain_n==after->trust.chain_n && !memcmp(before->trust.chain,after->trust.chain,after->trust.chain_n) &&
        before->nodes_n==after->nodes_n && !memcmp(before->nodes,after->nodes,after->nodes_n)) return 0;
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
        (!*disk->trust.expected && memcmp(disk->peer->pub,before->peer->pub,32))) goto done;
    memcpy(disk->trust.root,after->trust.root,32);
    disk->trust.chain_n=after->trust.chain_n;
    memcpy(disk->trust.chain,after->trust.chain,disk->trust.chain_n);
    disk->nodes_n=after->nodes_n;
    memcpy(disk->nodes,after->nodes,disk->nodes_n);
    strcpy(disk->sni,after->sni);
    if (xs_bind_node(disk)) goto done;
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

static int save_mobile(const struct spoke *s,const struct xs_conf *c) {
    const struct xs_fd_events *e=s->run->events;
    if (!e || !e->profile) return 0;
    char *text=malloc(XS_CONF_MAX+1),err[256];
    if (!text) return -1;
    int rc=xs_conf_render(c,s->sec,text,XS_CONF_MAX+1,err,sizeof err);
    if (!rc) rc=e->profile(s->app->arg,text,strlen(text));
    steer_wipe(text,XS_CONF_MAX+1);
    free(text);
    return rc;
}

/* Вызов сети и запись профиля — без блокировки. Выбор из UI во время
 * запроса имеет приоритет над ответом предыдущей ноды. */
static void *profile_loop(void *arg) {
    struct spoke *s=arg;
    struct xs_runtime *r=s->run;
    struct xs_conf *cfg=malloc(sizeof *cfg), *next=malloc(sizeof *next), *saved=malloc(sizeof *saved);
    if (!cfg || !next || !saved) { r->stop=1; goto done; }
    *saved=*r->initial;
    saved->trust.network=&r->crl;
    uint64_t revision=0;
    long long local_at=0,remote_at=0,save_at=0;
    while (!r->stop || ((r->dirty || r->history_dirty) && !r->blocked)) {
        long long now=xs_now_ms();
        int refresh=atomic_exchange(&r->refresh,0);
        if (!refresh && now<local_at && now<remote_at && !r->dirty && !r->history_dirty && now<save_at) {
            long long due=local_at<remote_at ? local_at : remote_at;
            if (save_at<due) due=save_at;
            struct timespec end={.tv_sec=due/1000,.tv_nsec=(due%1000)*1000000};
            pthread_mutex_lock(&r->lock);
            if (!r->stop && !r->refresh && !r->dirty && !r->history_dirty)
                pthread_cond_timedwait(&r->changed,&r->lock,&end);
            pthread_mutex_unlock(&r->lock);
            continue;
        }
        pthread_mutex_lock(&r->lock);
        *cfg=r->published;
        unsigned gen=r->generation;
        if (r->dirty) save_at=0;
        r->dirty=0;
        int store=atomic_exchange(&r->history_dirty,0);
        pthread_mutex_unlock(&r->lock);
        if (store) xs_history_save(cfg,r->cache);
        if (refresh || now>=local_at) {
            local_at=now+30000;
            int local=xs_refresh_revoked(cfg);
            if (local<0) fprintf(stderr,LOG_W "ошибка RevokedFile, сохраняю прежние запреты\n");
            if (local>0) {
                pthread_mutex_lock(&r->lock);
                if (gen==r->generation) {
                    r->published=*cfg;
                    gen=++r->generation;
                    wake_main(r);
                }
                pthread_mutex_unlock(&r->lock);
            }
        }
        /* CRL и история скорости не входят в текст профиля. */
        saved->cached_kbps=cfg->cached_kbps;
        saved->measured=cfg->measured;
        saved->trust.generation=cfg->trust.generation;
        /* Не сохранять непригодный профиль при снятии выбранного ключа. */
        int detached=cfg->nodes_n && cfg->nodes[3]=='5' && !cfg->node_modes;
        if (!detached && memcmp(saved,cfg,sizeof *cfg) && (save_at<=now || refresh)) {
            int rc=s->app ? save_mobile(s,cfg) : replace_profile(saved,cfg,s->sec);
            if (!rc) *saved=*cfg;
            else fprintf(stderr,LOG_W "не удалось сохранить обновление профиля xlink\n");
            save_at=rc ? now+60000 : 0;
        }
        if (!save_at || now>=save_at) save_at=now+60000;
        if (r->stop || (!refresh && now<remote_at)) continue;
        remote_at=now+60000;
        if (cfg->nodes_n<58 || cfg->nodes[3]<'4' || detached ||
            xs_revoked(&cfg->trust,cfg->peer->pub,(uint64_t)time(NULL))) continue;
        r->updating=1;
        for (int i=0;i<10 && r->live[XS_CONNS_MAX-1] && !r->stop;i++) usleep(100000);
        struct xp_dial d={cfg,s->sec,s->sock_mark,s->mark_required};
        struct xp_path path={.port=(uint16_t)cfg->peer->endpoint_port};
        memcpy(path.key,cfg->peer->pub,32);
        if (inet_pton(AF_INET,cfg->peer->endpoint,&path.addr)!=1) break;
        int rc=-1;
        for (int tr=1;tr<=2 && !r->stop;tr++) {
            if ((cfg->node_modes && !(cfg->node_modes&tr)) ||
                (tr==2 && !strcmp(cfg->transport,"tcp")) ||
                (tr==1 && !strcmp(cfg->transport,"quic"))) continue;
            *next=*cfg;
            path.transport=(uint8_t)tr;
            int fd=xp_dial(&d,&path);
            if (fd<0) continue;
            rc=xs_fetch_update(fd,next,s->sec,&revision);
            close(fd);
            if (rc!=-1) break;
        }
        pthread_mutex_lock(&r->lock);
        if (rc==-2) {
            r->blocked=1;
            r->stop=1;
            wake_main(r);
        } else if (!rc && memcmp(cfg,next,sizeof *cfg)) {
            if (gen==r->generation) {
                r->published=*next;
                r->generation++;
                wake_main(r);
                r->dirty=1;
                save_at=0;
            } else r->refresh=1;
        }
        r->updating=0;
        pthread_cond_broadcast(&r->changed);
        pthread_mutex_unlock(&r->lock);
        if (rc==-2) break;
    }
done:
    free(saved);
    free(cfg);
    free(next);
    return NULL;
}

static int stream_need(struct spoke *s, size_t n, const uint8_t **p, long long deadline) {
    for (;;) {
        if (s->run && s->conf->trust.enabled &&
            (s->run->stop || s->generation!=s->run->generation)) return -1;
        int rc = xs_stream_peek(s->st, n, p);
        if (rc != 0) return rc;
        long long left = deadline - xs_now_ms();
        if (left <= 0) return 0;
        struct pollfd pf = { s->st->fd, POLLIN, 0 };
        poll(&pf, 1, (int)(left > XSC_TICK_MS * 5 ? XSC_TICK_MS * 5 : left));
    }
}

static int stream_record(struct spoke *, uint8_t *, size_t);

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
    int offer=s->flows && s->quic && s->dg>=0 ? xs_quic_offer(s->st->fd) : 0;
    if (offer<0) return -1;
    int rc = xs_hs_client_hello(&hs, s->sec, s->hub_pub, s->conf->sni, say,
                                (s->conn_id+conn_base(s->hub_pub)) | (s->flows ? XS_FLAG_CLASSES : 0) |
                                (offer ? XS_FLAG_DATAGRAM|XS_FLAG_XLOSS : 0),
                                s->txb, sizeof(s->txb), &hn);
    if (rc != 0) {
        fprintf(stderr, LOG_W "рукопожатие не собралось: %d\n", rc);
        return rc;
    }
    uint64_t hello_at=xp_us();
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
    long long deadline = xs_now_ms() + XSC_STREAM_HS_MS;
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
    uint64_t elapsed=xp_us()-hello_at;
    s->hello_rtt_us=elapsed>UINT32_MAX ? UINT32_MAX : (uint32_t)elapsed;
    size_t used = 0;
    rc = xs_hs_client_finish(&hs, acc, an, &s->tx, &s->rx, &used);
    if (rc != 0) {
        fprintf(stderr, LOG_W "хаб не признал нас или ответил не тем: %d\n", rc);
        xs_hs_wipe(&hs);
        return rc;
    }
    if (!s->conf->trust.enabled) {
        size_t fn = 0;
        rc = xs_hs_client_confirm(&hs, &s->tx, s->txb, sizeof(s->txb), &fn);
        if (!rc && xs_stream_write_raw(s->st, s->txb, fn)) rc = -1;
    } else {
        s->channel = (struct xs_channel){ .classes = s->flows && (hs.peer.flags & XS_FLAG_CLASSES), .mask = XS_TUN, .receive = 1, .receive_kbps = xs_tun_rate(s->conf,time(NULL)) };
        if ((hs.peer.flags & XS_FLAG_PATH) && xs_path_allowed(&s->conf->trust)) s->channel.mode=XS_PATH;
        rc = xs_upgrade(s->st, &hs, &s->conf->trust, &s->channel, &s->tx, &s->rx);
        if (rc) fprintf(stderr, LOG_W "отказ xsteer 2 при проверке цепочки, прав или ключей\n");
    }
    int peer_mtu = hs.peer.mtu;
    /* Корни эпох забираются ДО xs_hs_wipe: он затирает состояние рукопожатия целиком, и
     * первая версия этой правки читала уже занулённые байты — ратчет пошёл бы от нуля у обеих
     * сторон одинаково, то есть отказ не проявился бы вовсе, а прямая секретность исчезла. */
    uint8_t troot[32], rroot[32];
    xs_hs_roots(&hs, troot, rroot);
    if (!rc && offer && (hs.peer.flags & XS_FLAG_DATAGRAM)) {
        rc=xs_tun_datagrams(&s->packets,troot,rroot,s->tx.aead,s->channel.until);
        if (!rc) s->packets.wide=hs.xloss;
    }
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
    if (s->run && s->conf->trust.enabled &&
        (s->generation!=s->run->generation || s->run->stop)) return -1;
    /* Объявляем рабочий путь только после отправки MTU. */
    uint8_t *rec=s->txb+20;
    size_t nmtu=xs_mtu_build(rec+XS_REC_HDR,8,s->mtu_agreed);
    if (!nmtu || stream_record(s,rec,nmtu) ||
        (s->conf->trust.enabled && xs_stream_flush(s->st)!=1)) return -1;
    s->mtu_told=s->mtu_agreed;
    s->up = 1;
    if (!s->app && (!s->run || !s->conn_id)) xs_emit_up(s);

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
    if (!s->conn_id && !s->app) g_mtu_pub = s->mtu_agreed;
    return 0;
}

/* Одна запись наружу: собрать заголовок, зашифровать смещением и отдать потоку.
 *
 * Смещение спрашивается ровно перед шифрованием и отправкой: выдать его, зашифровать им и
 * отправить нужно как одно действие, иначе две записи уедут под одним nonce. То же неделимое
 * правило, что у xs_conn_rel_next в поддельном TCP. */
static int stream_write_op(struct spoke *s, uint8_t *rec, size_t pn, uint8_t op, uint32_t id,int stage) {
    if (s->st->dead) return -1;
    if (!stage && xs_stream_busy(s->st)) return -2;
    if (s->conf->trust.enabled) {
        if ((uint64_t)time(NULL) >= s->channel.until) return -1;
        rec -= XS_CHANNEL_HDR;
        xs_frame_put(rec + XS_REC_HDR, op==1?1:2, op, id);
        pn += XS_CHANNEL_HDR;
    }
    uint64_t off = xs_stream_tx_next(s->st);
    if (xs_rec_build(rec, pn + XS_TAG) != 0) return -1;
    struct xs_session *a=s->path.active;
    if (xs_epoch_seal(a?&a->et:&s->ep_tx, a?&a->tx:&s->tx, off, rec, XS_REC_HDR, rec + XS_REC_HDR, pn,
                      rec + XS_REC_HDR + pn) != 0) {
        s->st->dead=1;
        return -1;
    }
    if (stage) return xs_stream_stage(s->st,rec,XS_REC_HDR+pn+XS_TAG);
    return xs_stream_send(s->st, rec, XS_REC_HDR + pn + XS_TAG);
}

static int stream_record(struct spoke *s, uint8_t *rec, size_t pn) {
    return stream_write_op(s,rec,pn,1,0,0);
}

static int lane_mode(const struct spoke *s) {
    return s->packets.wide ? XQ_XLD1 : s->packets.service ? XQ_LEGACY : XQ_STREAM_ONLY;
}

/* Событие фиксируется только после успешной записи MTU. Адрес выхода
 * для другого порта того же ключа совпадает с адресом прямого входа. */
static void path_start(struct spoke *s,struct xp_path entry,struct xp_quality q,enum xp_reason reason) {
    struct path_state *p=&s->path;
    if (s->quic) s->monitor=xs_quic_track(s->st->fd,datagram_delay,s->flows);
    if (s->packets.service) xs_quic_tun(s->st->fd,s->packets.wide);
    if (s->run) s->run->seed_ip[s->conn_id]=0;
    s->feedback=(struct xs_quic_state){0};
    s->ack_run=0;
    s->writes_n=s->writes_done=s->outgoing_n=0;
    if (!s->conf->trust.enabled) return;
    s->dg_sent=s->dg_received=0;
    p->meter=(struct xp_meter){0};
    p->remote=(struct xp_cap){0};
    p->clock=(struct xp_clock){0};
    p->sample=p->delivered=p->target=p->mode=p->loss=0;
    p->sent=xs_now_ms();
    p->backoff=0;
    p->renew_at=p->refresh_at=0;
    p->assembly.used=p->assembly.total=0;
    struct xp_switch last=p->report.last;
    p->report=(struct xp_report){0};
    if (!p->active) {
        p->home.addr.s_addr=s->hub_addr;
        p->home.port=(uint16_t)stream_port(s);
        p->home.transport=entry.transport;
        memcpy(p->home.key,s->hub_pub,32);
        strcpy(p->home.name,s->conf->trust.expected);
    }
    p->current=entry;
    struct xp_report *r=&p->report;
    r->ip=ntohl(entry.addr.s_addr);
    r->port=entry.port;
    r->transport=entry.transport;
    int relay=memcmp(entry.key,p->home.key,32)!=0;
    const struct xp_path *exit=relay ? &p->home : &entry;
    struct xp_route route={r->ip,ntohl(exit->addr.s_addr),entry.port,exit->port,entry.transport,q};
    if (!p->route.transport || !xp_same_route(&p->route,&route)) {
        p->chosen_at=(uint64_t)p->sent;
        p->retry=p->round=0;
        if (p->route.transport) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME,&ts);
            uint64_t stamp=(uint64_t)ts.tv_sec*1000+(uint64_t)ts.tv_nsec/1000000;
            last=(struct xp_switch){stamp,(uint8_t)s->conn_id,reason ? reason : XP_UNAVAILABLE,p->route,route};
            r->action=relay ? 2 : xp_same_path(&entry,&p->home) ? 3 : 1;
            r->result=q.rate;
            p->sent-=2000;
            char msg[512],from[INET_ADDRSTRLEN],to[INET_ADDRSTRLEN];
            const struct xp_route *a=&last.from;
            uint32_t addr=htonl(a->entry);
            inet_ntop(AF_INET,&addr,from,sizeof from);
            inet_ntop(AF_INET,&entry.addr,to,sizeof to);
            snprintf(msg,sizeof msg,"xlink #%d %s %s:%u/%s (%u мкс, %u ‰, %u кбит/с) → "
                     "%s:%u/%s (%u мкс, %u ‰, %u кбит/с)",s->conn_id,xp_reason(last.reason),
                     from,a->port,a->transport==2 ? "QUIC" : "TCP",a->q.rtt,a->q.loss,a->q.rate,
                     to,route.port,route.transport==2 ? "QUIC" : "TCP",q.rtt,q.loss,q.rate);
            engine_log(s,0,0,msg);
            pthread_mutex_lock(&s->run->lock);
            xp_remember(&s->run->history,&last);
            pthread_mutex_unlock(&s->run->lock);
        }
    } else if (!q.rtt) route.q=p->route.q;
    p->pending=XP_NONE;
    p->route=route;
    r->last=last;
    r->rtt=route.q.rtt;
    pthread_mutex_lock(&s->run->lock);
    s->run->entries[s->conn_id]=entry;
    memcpy(s->run->exits[s->conn_id],p->home.key,32);
    pthread_mutex_unlock(&s->run->lock);
    if (s->channel.mode!=XS_PATH) return;
    r->cap.cpu=xp_cpu(p->active?p->active->tx.aead:s->tx.aead);
    r->cap.limit=s->conf->link_kbps;
    uint32_t brutal=s->conf->brutal_bps/125;
    if (s->quic && brutal && (!r->cap.limit || brutal<r->cap.limit)) r->cap.limit=brutal;
}

static uint32_t path_demand(struct spoke *s) {
    uint8_t b[XP_CLASSES_SIZE];
    unsigned bulk=xq_report(s->flows,b,xs_now_ms());
    return bulk && !stat_number(b+4,4) ? s->path.report.rate : 0;
}
static int path_room(const struct xs_runtime *r) {
    return r->target<XS_CONNS_MAX && !r->live[XS_CONNS_MAX-1] && !r->updating;
}
static void path_launch(struct spoke *s,long long now,int renew) {
    struct path_state *p=&s->path;
    struct xp_detector *d=&p->meter.detector;
    if (p->job || (!renew && (!path_room(s->run) ||
        !xp_due(d,(uint64_t)now,p->chosen_at,p->retry,s->conf->pinned || s->conf->fixed_endpoint)))) return;
    if (atomic_exchange(&s->run->busy,1)) return;
    struct path_job *j=calloc(1,sizeof *j);
    if (!j) { s->run->busy=0; return; }
    j->renew=j->preparing=renew;
    j->mode=s->channel.mode;
    j->profile=s->generation;
    j->cfg=*s->conf;
    j->dial=(struct xp_dial){&j->cfg,s->sec,s->sock_mark,s->mark_required};
    j->tcp=j->dg=-1;
    j->current=p->current;
    j->report=p->report;
    j->conn_id=s->conn_id;
    j->generation=s->handshake_at;
    j->stop=&s->run->stop;
    if (renew) {
        p->renew_at=now+5000;
        j->best=p->current;
    } else {
        p->retry=xp_retry((uint64_t)now,s->conf->probe_ms ? s->conf->probe_ms : XP_RETRY_MS);
        j->reason=d->reason;
        j->series=xp_series_start(d);
        j->demand=path_demand(s);
        /* При рабочем DATAGRAM в auto сравниваем только входы QUIC.
         * Ограничение относится к поиску по качеству, при обрыве остаётся TCP. */
        if (p->current.transport==2 && s->packets.service && !s->packets.path.blocked &&
            !strcmp(j->cfg.transport,"auto")) strcpy(j->cfg.transport,"quic");
        j->count=xp_alternatives(&j->cfg,&p->list,&p->home,&p->current,p->round++,j->demand,j->paths);
    }
    if ((!renew && !j->count) || xs_thread(&j->thread,renew ? prepare_path : path_search,j)) {
        free(j);
        s->run->busy=0;
    } else p->job=j;
}

/* Поток сессии сверяет результат дважды, до набора и до первой записи.
 * Детектор и текущий каталог никогда не читаются из фонового потока. */
static int path_valid(struct spoke *s,const struct path_job *j) {
    struct path_state *p=&s->path;
    struct xp_detector *d=&p->meter.detector;
    if (!s->up || s->run->stop || j->cancelled || !j->best.transport || j->generation!=s->handshake_at ||
        j->profile!=s->run->generation || s->channel.mode!=j->mode || !xp_same_path(&j->current,&p->current) ||
        !xp_allowed(s->conf,&p->list,&p->home,&j->best,0)) return 0;
    if (j->renew) return 1;
    return path_room(s->run) && d->reason==j->reason && xp_series_start(d)==j->series &&
           xp_due(d,(uint64_t)xs_now_ms(),p->chosen_at,0,s->conf->fixed_endpoint || s->conf->pinned) &&
           xp_better(j->quality,quality(&p->report),path_demand(s));
}
/* until — минимум сроков обоих удостоверений, а не таймер ратчета.
 * Локальный сертификат сначала продлевает XSU2. У хаба новый срок
 * виден только в следующем Upgrade. Не переоткрываем тот же короткий
 * сертификат на каждом проходе poll. */
static void path_renew(struct spoke *s,long long now,uint64_t wall) {
    struct path_state *p=&s->path;
    if (s->channel.until>wall+60 || s->channel.until<=wall) return;
    const uint8_t *leaf=xs_leaf(&s->conf->trust,NULL);
    if (!leaf || stat_number(leaf+16,8)<=s->channel.until) {
        if (!s->conn_id && s->conf->nodes_n && now>=p->refresh_at) {
            p->refresh_at=now+15000;
            pthread_mutex_lock(&s->run->lock);
            s->run->refresh=1;
            pthread_cond_broadcast(&s->run->changed);
            pthread_mutex_unlock(&s->run->lock);
        }
        return;
    }
    /* Старый хаб без XS_PATH активирует слот уже при Upgrade.
     * Если истекает его сертификат, пробуем один раз ближе к границе. */
    if (!s->channel.mode && s->channel.peer.end==s->channel.until && wall+10<s->channel.until) return;
    /* Дождаться публикации уже запрошенного XSU2. Иначе новое IK
     * использует прежний сертификат и устаревает до активации. */
    if (wall+10<s->channel.until && (s->run->updating || s->run->refresh ||
                                   s->generation!=s->run->generation)) return;
    if (!p->job && now>=p->renew_at) path_launch(s,now,1);
}

static int path_answer(struct spoke *s, const uint8_t *ct, size_t n, long long now) {
    struct path_state *p=&s->path;
    if (n<XS_CHANNEL_HDR+XP_SIZE || n>XS_CHANNEL_HDR+XP_SIZE+XP_UPDATE_MAX) return -1;
    uint32_t id;
    memcpy(&id,ct+4,4);
    id=ntohl(id);
    struct xp_report peer;
    uint32_t rtt;
    if (xp_rtt(&p->clock,id,xp_us(),&rtt) || xs_frame_read(ct,n,2,XP_REPLY,id) ||
        xp_decode(&peer,ct+XS_CHANNEL_HDR,XP_SIZE) || peer.received>s->st->tx_off+s->dg_sent) return -1;
    const uint8_t *extra = ct + XS_CHANNEL_HDR + XP_SIZE;
    n -= XS_CHANNEL_HDR + XP_SIZE;
    if (s->channel.receive) {
        uint32_t fields[4];
        if (n < 17 || extra[16]>2) return -1;
        memcpy(fields,extra,sizeof(fields));
        p->target=ntohl(fields[1]);
        p->delivered=ntohl(fields[2]);
        if (ntohl(fields[0])>10000000 || p->target>ntohl(fields[0]) ||
            ntohl(fields[3])>1000 || (extra[16]==2)!=(p->target!=0)) return -1;
        p->loss=ntohl(fields[3]);
        p->mode=extra[16];
        if (!s->conf->receive_kbps && !s->conf->node_kbps) {
            uint32_t rate=xq_rate(&p->sample,p->delivered,xq_report(s->flows,NULL,now)!=0);
            if (rate<=s->channel.receive_kbps) rate=0;
            if (rate) s->channel.receive_kbps=rate;
            /* У приложения нет команды xdown. Только при явном выборе
             * каталога сохраняем замер основного пути в том же формате. */
            struct xs_runtime *run=s->run;
            if (rate && !s->conn_id && run->cache && *run->cache) {
                pthread_mutex_lock(&run->lock);
                if (s->generation==run->generation) {
                    xs_record(&run->published,time(NULL),rate);
                    run->history_dirty=1;
                    pthread_cond_broadcast(&run->changed);
                }
                pthread_mutex_unlock(&run->lock);
            }
        }
        extra+=17;
        n-=17;
    }
    if (n) {
        extra=xp_fragment(&p->assembly,extra,&n);
        struct xp_list next;
        if (extra && !xp_update(&next,extra,n,&s->conf->trust,(uint64_t)time(NULL)) &&
            xp_successor(&p->list,&next)) {
            if (!p->list.sni_n && !next.sni_n && !next.serial) {
                p->list=next;
                if (!xp_allowed(s->conf,&p->list,&p->home,&p->current,1)) {
                    p->pending=XP_REMOVED;
                    return 1;
                }
            } else if (p->list.sni_n && next.serial>p->list.serial && n<=sizeof s->conf->nodes) {
                struct xs_runtime *run=s->run;
                pthread_mutex_lock(&run->lock);
                struct xs_conf *c=&run->published;
                if (s->generation==run->generation) {
                    unsigned index=0;
                    while (index<next.sni_n && strcmp(next.sni[index],c->sni)) index++;
                    if (index==next.sni_n || !strcmp(c->sni,p->list.first_sni))
                        strcpy(c->sni,next.first_sni);
                    memcpy(c->nodes,extra,n);
                    c->nodes_n=n;
                    c->node_modes=0;
                    c->node_kbps=0;
                    for (unsigned i=0;i<next.count;i++) {
                        const struct xp_node *v=next.node+i;
                        if (!memcmp(v->key,c->peer->pub,32) && !strcmp(v->name,c->trust.expected)) {
                            xp_bind(c,v);
                            break;
                        }
                    }
                    run->generation++;
                    if (s->conn_id) wake_main(run);
                    run->dirty=1;
                    pthread_cond_broadcast(&run->changed);
                }
                pthread_mutex_unlock(&run->lock);
            }
        }
    }
    p->remote=peer.cap;
    struct xp_report *r=&p->report;
    unsigned previous=r->kind;
    struct xp_stats stats=xp_stats(p->tcp>=0 ? p->tcp : s->st->fd);
    stats.rtt=rtt;
    xp_measure(&p->meter,r,(uint64_t)now,peer.received,s->st->rx_off+s->dg_received,stats);
    xp_capacity(&s->run->capacity,&r->cap,(unsigned)s->conn_id,p->meter.outgoing,r->rate,(uint64_t)now);
    if (peer.loss>r->loss) r->loss=peer.loss;
    xp_classify(&p->meter.detector,r,p->remote,(uint64_t)now);
    if (p->job && !p->job->renew && (p->job->reason!=p->meter.detector.reason ||
        p->job->series!=xp_series_start(&p->meter.detector))) p->job->cancelled=1;
    p->route.q=quality(r);
    if (r->kind && previous!=r->kind && now>=p->log_after) {
        char msg[512];
        xp_describe(msg,sizeof(msg),r,p->remote);
        engine_log(s,0,0,msg);
        p->log_after=now+60000;
    }
    if (s->generation==s->run->generation) path_launch(s,now,0);
    return 0;
}

static void discard_path(struct path_job *j) {
    if (j->tcp>=0) close(j->tcp);
    if (j->dg>=0) close(j->dg);
    if (j->next) path_free(j->next);
    free(j);
}

/* Не оставляем общий запрет поиска за спящим работником. */
static void path_cancel(struct spoke *s) {
    struct path_job *j=s->path.job;
    if (!j) return;
    j->cancelled=1;
    pthread_join(j->thread,NULL);
    discard_path(j);
    s->path.job=NULL;
    s->run->busy=0;
}

static int path_switch(struct spoke *s) {
    struct path_state *p=&s->path;
    struct path_job *j=p->job;
    if (!j || !j->done || xs_stream_busy(s->st)) return 0;
    p->job=NULL;
    pthread_join(j->thread,NULL);
    if (!j->preparing && path_valid(s,j)) {
        j->preparing=1;
        j->done=0;
        if (!xs_thread(&j->thread,prepare_path,j)) { p->job=j; return 0; }
    }
    s->run->busy=0;
    if (!j->next) {
        if (j->renew) engine_log(s,1,0,"не удалось обновить канал, прежний ещё действует");
        discard_path(j);
        return 0;
    }
    if (path_valid(s,j) &&
        (!j->renew || j->next->channel.until>s->channel.until ||
         (!j->mode && j->next->channel.until==s->channel.until))) {
        int same_expiry=j->renew && j->next->channel.until==s->channel.until;
        /* Новая очередь принадлежит новому IK. Старый путь отдаём лишь
         * после того, как готовы оба направления DATAGRAM. */
        struct xs_datagrams packets={0};
        struct xs_session *next=j->next;
        if (next->datagram && j->dg>=0 &&
            xs_tun_datagrams(&packets,next->et.root,next->er.root,
                             next->tx.aead,next->channel.until)) goto discard;
        packets.wide=packets.service && next->xloss;
        /* Go активирует слот пути по первому кадру. Подготовим и
         * отправим MTU под новыми ключами до закрытия прежнего fd. */
        uint8_t fin[8];
        size_t k=xs_mtu_build(fin,sizeof fin,next->mtu);
        if (!k || xs_session_send(next,1,0,fin,k) || xs_stream_flush(&next->stream)!=1) {
            if (packets.service) xs_datagrams_stop(&packets);
            goto discard;
        }
        untrack(s);
        if (p->active) path_free(p->active);
        else {
            tls13_keys_free(&s->tx);
            tls13_keys_free(&s->rx);
            xs_epoch_stop(&s->ep_tx);
            xs_epoch_stop(&s->ep_rx);
            close(s->st->fd);
            free(s->st);
        }
        xq_reset(s->flows,&s->fec);
        if (s->packets.service) xs_datagrams_stop(&s->packets);
        if (s->dg>=0) close(s->dg);
        if (p->tcp>=0) close(p->tcp);
        p->tcp=j->tcp;
        s->dg=j->dg;
        s->packets=packets;
        steer_wipe(&packets,sizeof packets);
        p->active=j->next;
        s->st=&j->next->stream;
        s->channel=j->next->channel;
        s->quic=j->best.transport==2;
        s->stream_rx=s->handshake_at=xs_now_ms();
        path_start(s,j->best,j->quality,j->reason);
        if (same_expiry) p->renew_at=xs_now_ms()+11000;
        if (j->renew) engine_log(s,same_expiry,0,same_expiry ? "хаб выдал прежний срок сертификата" :
                                 "сертификат канала обновлён без отключения");
        s->mtu_agreed=s->mtu_confirmed=j->next->mtu;
        if (s->mtu!=s->mtu_agreed) mtu_apply(s,s->dev,s->mtu_agreed,"переход xlink");
        if (!j->renew) {
            s->drops.queue+=s->deferred.count;
            s->deferred.count=s->deferred.head=0;
            s->deferred.deadline=0;
        }
        if (j->renew) xq_resume(s->flows,(unsigned)s->conn_id,lane_mode(s));
        else s->drops.queue+=xq_lane(s->flows,(unsigned)s->conn_id,lane_mode(s));
        if (!s->conn_id && !s->app) g_mtu_pub=s->mtu_agreed;
        free(j);
        return 1;
    }
discard:
    if (j->renew && j->profile!=s->run->generation) p->renew_at=0;
    discard_path(j);
    return 0;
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

/* Изменение метрик, Serial, адреса или отзыв постороннего ключа сами
 * по себе не отменяют уже аутентифицированную сессию. */
static int exit_allowed(const struct xs_conf *c,const struct xp_list *l) {
    if (xs_revoked(&c->trust,c->peer->pub,(uint64_t)time(NULL))) return 0;
    if (!c->nodes_n || c->nodes[3]!='5') return 1;
    for (unsigned i=0;i<l->count;i++) {
        const struct xp_node *v=l->node+i;
        if (!memcmp(v->key,c->peer->pub,32) && !strcmp(v->name,c->trust.expected) &&
            (!*c->country || !strcmp(v->country,c->country))) return 1;
    }
    return 0;
}

static int compatible_path(const struct spoke *s,const struct xs_conf *c) {
    const struct xs_trust *a=&s->conf->trust,*b=&c->trust;
    const uint8_t *x=xs_leaf(a,NULL),*y=xs_leaf(b,NULL);
    uint64_t now=(uint64_t)time(NULL);
    if (memcmp(a->root,b->root,32) || !x || !y || memcmp(x+4,y+4,4) || memcmp(x+32,y+32,32) ||
        xs_revoked(b,y+32,now) || xs_revoked(b,b->root,now) || xs_revoked(b,s->channel.peer.issuer,now) ||
        strcmp(a->expected,b->expected) || memcmp(s->hub_pub,c->peer->pub,32) ||
        !exit_allowed(c,&s->path.list)) return 0;
    return xp_allowed(c,&s->path.list,&s->path.home,&s->path.current,1);
}

static struct xp_path direct_path(const struct spoke *s) {
    struct xp_path p={.addr.s_addr=s->hub_addr,.port=(uint16_t)stream_port(s),
                      .transport=!strcmp(s->conf->transport,"tcp") ? 1 : 2};
    memcpy(p.key,s->hub_pub,32);
    strcpy(p.name,s->conf->trust.expected);
    return p;
}

static int path_connect(struct spoke *s,const struct xp_path *entry) {
    if (s->run->stop || s->generation!=s->run->generation) return -1;
    if (s->app) {
        struct pollfd stop={.fd=s->app->stop,.events=POLLIN};
        if (poll(&stop,1,0)>0) return -1;
    }
#if !defined(STEER_NET1_PLUGIN_xsteer) && !defined(STEER_XS_QUIC)
    if (entry->transport==2) return -1;
#endif
    struct xp_dial d={s->conf,s->sec,s->sock_mark,s->mark_required};
    int fd=xp_dial_tun(&d,entry,&s->dg,&s->path.tcp);
    if (fd<0) return -1;
    s->quic=entry->transport==2;
    s->st=calloc(1,sizeof *s->st);
    if (!s->st) { close(fd); stream_down(s); return -1; }
    xs_stream_init(s->st,fd);
    if (stream_handshake(s,s->dev)) {
        stream_down(s);
        return -1;
    }
    path_start(s,*entry,(struct xp_quality){.rtt=s->hello_rtt_us},s->path.pending);
    return 0;
}

/* Пробуем прежний маршрут, затем рабочие входы остальных соединений
 * того же выхода, прямые транспорты и до трёх соседей. */
static int path_restore(struct spoke *s) {
    struct xs_runtime *run=s->run;
    struct path_state *p=&s->path;
    /* При изменении адреса в XSN5 живой сокет остаётся на месте.
     * Новый набор уже обязан использовать действующую запись. */
    if (p->list.serial && !s->conf->fixed_endpoint &&
        inet_pton(AF_INET,s->conf->peer->endpoint,&s->hub_addr)!=1) return -1;
    struct xp_path home=direct_path(s), options[XS_CONNS_MAX+5], others[3];
    unsigned n=0;
    int previous=p->route.transport && !memcmp(home.key,p->home.key,32);
    if (previous) options[n++]=p->current;
    pthread_mutex_lock(&run->lock);
    for (int i=0;i<XS_CONNS_MAX;i++) {
        if (i!=s->conn_id && run->live[i] && !memcmp(run->exits[i],home.key,32))
            options[n++]=run->entries[i];
    }
    pthread_mutex_unlock(&run->lock);
    if (exit_allowed(s->conf,&p->list)) {
        options[n++]=home;
        options[n]=home;
        options[n++].transport=(uint8_t)(3-home.transport);
        unsigned count=xp_alternatives(s->conf,&p->list,&home,NULL,0,0,others);
        for (unsigned i=0;i<count;i++) options[n++]=others[i];
        for (unsigned i=0;i<n;i++) {
            unsigned k=0;
            while (k<i && !xp_same_path(&options[k],&options[i])) k++;
            if (k<i || !xp_allowed(s->conf,&p->list,&home,&options[i],0)) continue;
            if (!path_connect(s,&options[i])) return 0;
        }
    } else p->pending=XP_REMOVED;
    if (s->conn_id || s->conf->pinned || s->conf->fixed_endpoint ||
        !p->list.serial || p->list.end<=(uint64_t)time(NULL)) return -1;
    for (int i=1;i<XS_CONNS_MAX;i++) if (run->live[i]) return -1;
    run->target=1;

    /* Смену общего выхода публикует только нулевое соединение после
     * активации. Явный пир файла CLI при этом не переписывается. */
    const struct xs_conf *old=s->conf;
    struct xs_conf *next=malloc(sizeof *next);
    if (!next) return -1;
    int rc=-1;
    /* Сначала ноды, свободные от соседних выходов этого устройства, потом остальные. */
    for (int pass=0;pass<2 && rc;pass++)
    for (unsigned i=0;i<p->list.count && !run->stop && s->generation==run->generation;i++) {
        const struct xp_node *v=p->list.node+i;
        if (v->load==100 || !memcmp(v->key,old->peer->pub,32) ||
            (*old->country && strcmp(old->country,v->country)) ||
            (xp_busy && xp_busy(v->key))!=pass) continue;
        *next=*old;
        if (xp_bind(next,v)) continue;
        s->conf=next;
        memcpy(s->hub_pub,v->key,32);
        s->hub_addr=v->addr.s_addr;
        s->hub_port=v->port;
        home=direct_path(s);
        for (int tr=2;tr;tr--) {
            home.transport=(uint8_t)tr;
            if (!xp_allowed(next,&p->list,&home,&home,0) || path_connect(s,&home)) continue;
            pthread_mutex_lock(&run->lock);
            if (s->generation==run->generation) {
                run->published=*next;
                run->generation++;
                pthread_cond_broadcast(&run->changed);
            }
            pthread_mutex_unlock(&run->lock);
            rc=0;
            break;
        }
        if (!rc) break;
    }
    s->conf=old;
    if (rc) {
        memcpy(s->hub_pub,old->peer->pub,32);
        inet_pton(AF_INET,old->peer->endpoint,&s->hub_addr);
        s->hub_port=old->peer->endpoint_port;
    }
    free(next);
    return rc;
}

/* stage лишь положил шифротекст в буфер. Измерение записи кончается,
 * когда последний её байт принят сокетом, в том числе после EAGAIN. */
static int flush_stream(struct spoke *s) {
    int rc=xs_stream_flush(s->st);
    if (s->writes_done<s->writes_n) {
        uint64_t end=xp_us();
        while (s->writes_done<s->writes_n) {
            unsigned i=s->writes_done;
            if (!rc && s->writes[i].end>s->st->woff) break;
            xq_measure(s->flows,XQ_WRITE,s->writes[i].start,end);
            xq_measure(s->flows,XQ_STREAM,s->writes[i].queued,end);
            s->writes_done++;
        }
    }
    if (rc) s->writes_done=s->writes_n=0;
    return rc;
}

/* Цикл одного соединения в режиме потока. */
static void *stream_main(struct spoke *s) {
    const char *dev = s->dev;
    long long last_state = 0, last_probe = 0, last_tx = 0, last_tick = 0;
    int resume_rx = 0;
    int keepalive_ms = s->conf->peer[0].keepalive * 1000;

    struct plateau plateau = {0};
    long long sample_at = xs_now_ms();
    unsigned long long up = 0, down = 0;
    struct xs_runtime *run=s->run;
    int adaptive=s->conf->trust.enabled;
    void *result=(void *)1;
    unsigned generation=0,network=0,manual=0;
    struct xs_conf *snapshot=NULL;
    int input = adaptive && s->conn_id ? run->wake[s->conn_id][0] : s->tun.fd;
    for (;;) {
        if (!s->up && s->app) {
            struct pollfd stop={.fd=s->app->stop,.events=POLLIN};
            if (poll(&stop,1,0)>0) { result=NULL; break; }
        }
        if (run && run->stop) break;
        if (adaptive && generation!=run->generation) {
            if (!snapshot && !(snapshot=malloc(sizeof *snapshot))) break;
            pthread_mutex_lock(&run->lock);
            const struct xs_conf *next=&run->published;
            int moved=network!=run->network;
            int selected=manual!=run->manual;
            if (moved || selected) s->path.backoff=0;
            manual=run->manual;
            network=run->network;
            if (next->nodes_n && xp_verify(&s->path.list,next->nodes,next->nodes_n,
                                           &next->trust,(uint64_t)time(NULL)))
                memset(&s->path.list,0,sizeof s->path.list);
            int allowed=s->up && compatible_path(s,next);
            *snapshot=*next;
            s->generation=generation=run->generation;
            pthread_mutex_unlock(&run->lock);
            s->conf=snapshot;
            if (allowed && !moved) {
                if (snapshot->node_kbps && !snapshot->receive_kbps) s->channel.receive_kbps=0;
                state_write(s);
                path_attempt(s);
                continue;
            }
            if (selected) s->path.pending=XP_MANUAL;
            else if (s->up && !allowed) s->path.pending=XP_REMOVED;
            if (s->up) stream_down_why(s,XS_DOWN_NONE,moved ? "перестроение пути" : "смена выхода или политики доверия");
            if (inet_pton(AF_INET,snapshot->peer->endpoint,&s->hub_addr)!=1) break;
            s->hub_port=snapshot->peer->endpoint_port;
            memcpy(s->hub_pub,snapshot->peer->pub,32);
            resume_rx=0;
        }
        if (adaptive && parked(run,s->conn_id)) {
            if (s->up) stream_down_why(s,XS_DOWN_NONE,"отключён дополнительный путь");
            path_cancel(s);
            pthread_mutex_lock(&run->lock);
            while (!run->stop && parked(run,s->conn_id))
                pthread_cond_wait(&run->changed,&run->lock);
            pthread_mutex_unlock(&run->lock);
            continue;
        }
        if (!s->up) {
            if (adaptive) {
                if (s->path.job && s->path.job->done) path_cancel(s);
                if (path_restore(s)) {
                    if (generation!=run->generation) continue;
                    engine_log(s,1,0,"не удалось установить соединение с хабом");
                    if (!s->conn_id) state_write(s);
                    if (worker_give_up(s)) break;
                    continue;
                }
                /* После аварийной смены выхода получим общий снимок. */
                if (generation!=run->generation) {
                    pthread_mutex_lock(&run->lock);
                    if (!memcmp(s->hub_pub,run->published.peer->pub,32)) *snapshot=run->published;
                    pthread_mutex_unlock(&run->lock);
                }
            } else {
                s->st=calloc(1,sizeof *s->st);
                if (!s->st) break;
                int fd=stream_dial(s);
                xs_stream_init(s->st,fd);
                if (fd<0 || stream_handshake(s,dev)) {
                    stream_down(s);
                    if (!s->conn_id) state_write(s);
                    if (worker_give_up(s)) break;
                    continue;
                }
            }
            engine_log(s,0,0,s->packets.service ? "туннель подключён, DATAGRAM включён" : "туннель подключён");
            /* Чтение последнего подтверждения могло захватить первый кадр. */
            resume_rx=s->st->rn>s->st->roff;
            last_tx = xs_now_ms();
            if (s->channel.mode==XS_PATH) last_probe=last_tx;
            if (adaptive) {
                s->drops.queue+=xq_lane(s->flows,(unsigned)s->conn_id,lane_mode(s));
                run->live[s->conn_id]=1;
            }
            if (!s->conn_id) plateau = (struct plateau){0};
            state_write(s);
            path_attempt(s);
            last_state=xs_now_ms();
            if (adaptive && generation!=run->generation) continue;
        }

        /* Хвост недописанной записи — единственная причина ждать готовности к записи: пока он
         * не уехал, следующую запись отправлять нельзя (половина записи в потоке это не
         * потерянный пакет, а разъехавшийся поток). */
        if (path_switch(s)) {
            resume_rx=1;
            last_probe=last_tx=xs_now_ms();
            state_write(s);
        }
        if (adaptive) {
            uint64_t wall=(uint64_t)time(NULL);
            if (wall>=s->channel.until) {
                stream_down_why(s,XS_DOWN_EXPIRED,"истёк срок сертификата канала");
                continue;
            }
            path_renew(s,xs_now_ms(),wall);
        }
        int busy = xs_stream_busy(s->st);
        if (s->packets.service) refresh_datagrams(s,xs_now_ms());
        int waiting=s->packets.service && !s->feedback.failed && !s->packets.path.blocked &&
                    s->feedback.room<4;
        int pending=adaptive && ((busy || waiting) ?
                     s->packets.service && xq_direct(s->flows,(unsigned)s->conn_id) :
                     s->feedback.failed || xq_ready(s->flows,(unsigned)s->conn_id));
        int throttle=adaptive && !s->conn_id && (s->deferred.count ||
                     (!s->packets.service && xq_full(s->flows,0)));
        struct pollfd fds[6] = { { input, (busy && !adaptive) || throttle ? 0 : POLLIN, 0 },
                                 { s->st->fd, (short)(POLLIN | (busy ? POLLOUT : 0)), 0 },
                                 { s->packets.service ? s->dg : -1, POLLIN, 0 },
                                 { s->app ? s->app->stop : -1, POLLIN, 0 },
                                 { adaptive && !s->conn_id ? run->wake[0][0] : -1, POLLIN, 0 },
                                 { s->pending_n ? s->tun.fd : -1, POLLOUT, 0 } };
        int paused=s->pending_n>=TUN_PENDING-XS_BATCH_FRAMES_MAX;
        if (paused) fds[1].events&=~POLLIN;
        int wait=(!paused && resume_rx) || pending ? 0 : XSC_TICK_MS;
        if (wait && adaptive && !s->conn_id) {
            if (run->target==1 && !s->path.job) wait=200;
            wait=xq_wait(s->flows,xs_now_ms(),wait);
        }
        if (s->deferred.count && wait>1) wait=1;
        if (s->packets.wide) {
            long long clock=xs_now_ms(), left=s->packets.path.due-clock;
            if (left<wait) wait=left<=0 ? 0 : (int)left;
            wait=xq_bulk_wait(&s->fec,clock,wait);
        }
        if (s->pending_n && wait>10) wait=10;
        int n = poll(fds, 6, wait);
        if (n>0 && fds[3].revents) { result=NULL; break; }
        if (n>0 && (fds[4].revents&POLLIN)) {
            uint8_t signal[128];
            while (read(fds[4].fd,signal,sizeof signal)>0) {}
        }
        if (adaptive && (run->stop || generation!=run->generation ||
                         (uint64_t)time(NULL)>=s->channel.until)) continue;
        if (n>0 && (fds[0].revents & (POLLERR|POLLNVAL|POLLHUP))) {
            stream_down_why(s,XS_DOWN_TUN,"пакетный канал недоступен");
            break;
        }
        long long now = xs_now_ms();
        /* После сна телефона время без исполнения не доказывает обрыв.
         * Детектор независимо сбросит серию при разрыве отчётов. */
        if (adaptive && last_tick && now-last_tick>2000 && last_tick>=s->stream_rx)
            s->stream_rx+=now-last_tick;
        last_tick=now;
        if (n < 0 && errno != EINTR) break;
        if (s->pending_n) tun_drain(s,now,0);
        if (s->packets.wide) {
            struct spoke_fctx ctx={s,dev,now};
            xq_bulk_tick(s->flows,&s->fec,now,deliver_bulk,&ctx);
        }
        if (n>0 && (fds[2].revents&POLLIN)) receive_datagrams(s,now);
        if (s->packets.service && (wait || fds[2].revents)) refresh_datagrams(s,now);
        int readable=(n>0 && (fds[0].revents&POLLIN)) || s->deferred.count;
        if (adaptive && readable) {
            if (!s->conn_id) enqueue(s);
            else {
                uint8_t signal[128];
                while (read(input,signal,sizeof signal)>0) {}
            }
        }
        if (s->packets.service && xq_direct(s->flows,(unsigned)s->conn_id))
            send_direct(s,now,&last_tx);
        if (busy && flush_stream(s)<0) {
            stream_down_why(s,XS_DOWN_WRITE,"не удалось дослать запись");
            continue;
        }
        /* Не занимаем поток следующей пачкой перед готовой заменой. */
        if (busy && !xs_stream_busy(s->st) && s->path.job && s->path.job->done) continue;

        /* За одно чтение TUN поступает до 32 пакетов. Одна запись
         * вмещает лишь пять больших IP. Дадим выходу сопоставимый бюджет. */
        /* Записи xtun собираем сразу в буфере отправки. Не ждём
         * заполнения пары, если очередь IP уже опустела. */
        int writing=!xs_stream_busy(s->st) && (pending || readable || (busy && adaptive) ||
                    (adaptive && (s->feedback.failed || xq_ready(s->flows,s->conn_id))));
        for (int batch=0;writing && s->up && batch<(adaptive ? 8 : 1);batch++) {
            if (adaptive && sizeof s->st->wpend-s->st->wn<XS_STREAM_REC_MAX) {
                int rc=flush_stream(s);
                if (rc<0) stream_down_why(s,XS_DOWN_WRITE,"ошибка отправки данных");
                if (rc<=0) { writing=0; break; }
            }
            uint8_t *rec = adaptive ? s->st->wpend+s->st->wn+XS_CHANNEL_HDR : s->rb+20;
            uint8_t *pay = rec + XS_REC_HDR;
            size_t off = XS_BATCH_HDR;
            int frames = 0;
            unsigned long long payload = 0;
            /* Пачка всегда полного размера: разрезанных записей в потоке не бывает, поэтому
             * обратной связи по сборке (и схлопывания пачки) здесь нет вовсе. */
            int datagrams=0, first=-1, fallback=0;
            uint64_t queued=0, start=0;
            if (s->feedback.failed) {
                int len=xs_quic_fallback(s->st->fd,pay+off+2,&queued,&s->dg_sent);
                if (len>0) {
                    start=xp_us();
                    frames=fallback=1;
                    off+=2+(unsigned)len;
                } else s->feedback.failed=0;
            }
            while (!fallback && frames < s->batch_max && datagrams<8) {
                if (!frames && s->packets.service && !s->packets.path.blocked && s->feedback.room<4) {
                    update_feedback(s);
                    if (s->feedback.failed || s->feedback.room<4) break;
                }
                size_t room=adaptive ? XS_MTU_DEF : (size_t)s->mtu;
                size_t reserve=adaptive ? 2048 : room;
                if (frames > 0 && off + 2 + reserve + XS_TAG + XS_CHANNEL_HDR > XS_MAX_RECORD) break;
                int priority=XQ_NORMAL;
                uint64_t at=0, selected=adaptive ? xp_us() : 0;
                ssize_t r=adaptive ? xq_next(s->flows,(unsigned)s->conn_id,pay+off+2,room,
                                              &priority,selected,first,&at)
                                   : tun_read_packet(&s->tun,pay+off+2,(size_t)s->mtu);
                if (adaptive && r<0) { s->drops.queue++; continue; }
                if (r <= 0) break;
                xs_mss_clamp(pay + off + 2, (size_t)r, s->mtu);
                /* 05 из ACK собирается до выбора DATAGRAM. Для остальных
                 * решение о носителе принимает первый пакет записи. */
                if (!frames && priority!=XQ_ACK && send_data(s,priority,pay+off+2,(size_t)r,at,selected)) {
                    s->up_pkts++;
                    s->up_bytes+=(unsigned long long)r;
                    last_tx=now;
                    datagrams++;
                    continue;
                }
                if (!frames && adaptive) {
                    first=priority;
                    queued=at;
                    start=selected;
                }
                pay[off] = (uint8_t)((size_t)r >> 8);
                pay[off + 1] = (uint8_t)((size_t)r & 0xFF);
                off += 2 + (size_t)r;
                payload += (unsigned long long)r;
                frames++;
                if (priority==XQ_FAST || (adaptive && !s->channel.classes)) break;
                /* Не увлекать готовые UDP в STREAM за слишком большим IP. */
                if (first==XQ_NORMAL && s->packets.service && !s->packets.path.blocked &&
                    !(r>=20 && pay[off-r+9]==6)) break;
            }
            if (!frames && !datagrams) break;
            if (frames > 0) {
                flush_datagrams(s);
                size_t pn;
                if (frames == 1) {
                    pn = off - XS_BATCH_HDR - 2;
                    /* Заголовок записи помещается перед одиночным кадром. */
                    rec += XS_BATCH_HDR + 2;
                } else {
                    pay[0] = XS_CTL_BATCH;
                    pn = off;
                }
                if (first==XQ_ACK && send_data(s,first,rec+XS_REC_HDR,pn,queued,start)) {
                    s->up_pkts+=(unsigned)frames;
                    s->up_bytes+=payload;
                    last_tx=now;
                    continue;
                }
                int rc=stream_write_op(s,rec,pn,1,0,adaptive);
                if (rc == 0) {
                    if (adaptive) {
                        unsigned i=s->writes_n++;
                        s->writes[i].queued=queued;
                        s->writes[i].start=start;
                        s->writes[i].end=s->st->wn;
                    }
                    if (!fallback) {
                        s->up_pkts += (unsigned long long)frames;
                        s->up_bytes += payload;
                    }
                    last_tx = now;
                } else if (rc == -2) {
                    /* Очередь сокета переполнена посреди прошлой записи. Кадры отбрасываются, а
                     * не копятся: повторных передач у нас нет по построению, а очередь означала
                     * бы задержку вместо потери — то есть подмену одного класса отказов другим,
                     * менее заметным. Внутренний TCP разберётся с потерей сам. */
                    s->drops.queue += (unsigned long long)frames;
                } else {
                    stream_down_why(s,XS_DOWN_WRITE,"ошибка отправки данных");
                    continue;
                }
            }
        }

        if (s->up) flush_datagrams(s);
        if (s->up && adaptive && writing && xs_stream_busy(s->st) && flush_stream(s)<0)
            stream_down_why(s,XS_DOWN_WRITE,"ошибка отправки данных");

        /* ---- обратно: поток → TUN ----------------------------------------------- */
        if (s->up && !paused && (resume_rx || (n > 0 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))))) {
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
                if (s->pending_n>=TUN_PENDING-XS_BATCH_FRAMES_MAX) { resume_rx=1; break; }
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
                    stream_down_why(s,rc==-2 ? XS_DOWN_RECORD : XS_DOWN_EOF,rc == -2 ? "в потоке не запись xsteer" : "поток закрылся");
                    break;
                }
                uint8_t *ct = (uint8_t *)(uintptr_t)body;
                struct xs_session *a=s->path.active;
                if (xs_epoch_open(a?&a->er:&s->ep_rx, a?&a->rx:&s->rx, rel, hdr, XS_REC_HDR, ct, bn) != 0) {
                    fprintf(stderr, LOG_W "запись не расшифровалась — поднимаю соединение "
                                          "заново\n");
                    s->drops.decrypt++;
                    stream_down_why(s,XS_DOWN_AUTH,"ошибка расшифровки записи");
                    break;
                }
                s->stream_rx = now;
                size_t pn = bn - XS_TAG;
                if (s->conf->trust.enabled) {
                    if ((uint64_t)time(NULL)>=s->channel.until) {
                        s->drops.expired++;
                        stream_down_why(s,XS_DOWN_EXPIRED,"истёк срок сертификата канала");
                        break;
                    }
                    if (s->channel.mode==XS_PATH && pn && ct[0]==2) {
                        int answer=path_answer(s,ct,pn,now);
                        if (answer) {
                            if (answer>0) stream_down_why(s,XS_DOWN_ROUTE,"вход исключён из каталога");
                            else stream_down_why(s,XS_DOWN_REPORT,"неверный ответ xlink");
                            break;
                        }
                        if (s->app) app_stats(s);
                        continue;
                    }
                    if (xs_frame_read(ct, pn, 1, 1, 0)) {
                        stream_down_why(s,XS_DOWN_RECORD,"неверный заголовок xtun");
                        break;
                    }
                    ct += XS_CHANNEL_HDR;
                    pn -= XS_CHANNEL_HDR;
                }
                struct spoke_fctx fc = { s, dev, now };
                if (s->channel.classes && pn && ct[0]==XQ_ORDERED) {
                    int ordered=xq_order(s->flows,ct,pn,now,deliver_packet,&fc);
                    if (ordered==-2) s->drops.queue++;
                    else if (ordered) s->dropped++;
                } else if (pn && ct[0] == XS_CTL_BATCH) {
                    if (xs_batch_iter(ct, pn, spoke_frame_cb, &fc) != 0) s->dropped++;
                } else {
                    spoke_frame(s, ct, pn, dev, now);
                }
                /* Склеенное отдаётся ЗДЕСЬ, до следующей записи: её буфер будет
                 * переиспользован, а склейка ссылается на кадры в нём. Заодно это и есть
                 * обещание «ни миллисекунды задержки» — накопленное не переживает обработку
                 * одной записи. */
                device_flush(s);
            }
            /* recv мог уже вычитать сокет целиком. После исчерпания бюджета
             * дадим ход TUN и продолжим без ожидания нового POLLIN. */
            if (left_recs < 0 && s->up && s->st->rn > s->st->roff) resume_rx = 1;
        }

        if (!s->up) continue;

        /* Отчёт или проба проверяют обратное направление даже на простое.
         * Сам TCP может узнавать об обрыве несколько минут. */
        if (s->flows && !s->conn_id) {
            now=xs_now_ms();
            struct spoke_fctx ctx={s,dev,now};
            xq_tick(s->flows,now,deliver_packet,&ctx);
        }
        if (s->channel.mode==XS_PATH && now-s->path.sent>=2000 && !xs_stream_busy(s->st)) {
            uint8_t *rec=s->txb+20;
            uint8_t classes[XP_CLASSES_SIZE];
            if (s->channel.classes) xq_report(s->flows,classes,now);
            size_t len=xp_report_body(rec+XS_REC_HDR,&s->path.report,&s->channel,classes,s->path.list.serial);
            struct xp_clock *clock=&s->path.clock;
            int answered=clock->reply==clock->seq;
            if (stream_write_op(s,rec,len,XP_REPORT,xp_stamp(clock,xp_us()),0)) {
                stream_down_why(s,XS_DOWN_WRITE,"не удалось отправить отчёт xlink");
                continue;
            }
            s->path.sent=last_tx=now;
            /* Ответ 8 тоже проверяет обратное направление. При пропуске
             * предыдущего ответа оставляем обычную пробу. */
            if (answered) last_probe=now;
        }
        if (now - last_probe >= XSC_STREAM_PROBE_MS) {
            uint8_t probe[XS_PROBE_MIN];
            if (xs_probe_build(probe, sizeof(probe), XS_PROBE_MIN) == XS_PROBE_MIN) {
                int rc=stream_frame(s, probe, XS_PROBE_MIN);
                if (rc==-1) {
                    stream_down_why(s,XS_DOWN_WRITE,"не удалось отправить пробу");
                    continue;
                }
                if (!rc) last_tx=now;
            }
            last_probe = now;
        }
        /* Тишина при активной отправке — это обрыв, и признаётся он так же, как в поддельном
         * TCP (xs_conn_tick): «мы отправили ПОСЛЕ того, как получили». Иначе туннель на покое,
         * однажды отправивший пакет, считался бы мёртвым навсегда. */
        if (last_tx > s->stream_rx && now - s->stream_rx > XSC_DEAD_MS) {
            fprintf(stderr, LOG_W "поток молчит %d мс при активной отправке — поднимаю "
                                  "соединение заново\n", XSC_DEAD_MS);
            stream_down_why(s,XS_DOWN_TIMEOUT,"хаб перестал отвечать");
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
        if (s->conn_id && !s->app) {
            int current = g_mtu_now, confirmed = g_mtu_pub;
            if (s->packets.wide) {
                if (current>s->mtu_agreed) current=s->mtu_agreed;
                if (confirmed>s->mtu_agreed) confirmed=s->mtu_agreed;
            }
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
                struct spoke_stats *stats=s->app ? run->stats : g_stats;
                for (int i=0; i<XS_CONNS_MAX; i++) {
                    a += stats[i].up_bytes;
                    b += stats[i].down_bytes;
                }
                pthread_mutex_unlock(&g_stats_lock);
                uint64_t delta = a-up > b-down ? a-up : b-down;
                uint64_t rate = delta*8/(uint64_t)(now-sample_at);
                int limited = s->conf->link_kbps && rate*10 >= (uint64_t)s->conf->link_kbps*9;
                if (s->path.report.kind==XP_ENDPOINT || s->path.report.kind==XP_CONGESTION) limited=1;
                int target=scale_sample(&plateau,now,rate,limited);
                if (target!=run->target) {
                    pthread_mutex_lock(&run->lock);
                    run->target=target;
                    pthread_cond_broadcast(&run->changed);
                    pthread_mutex_unlock(&run->lock);
                }
                up=a; down=b; sample_at=now;
            }
        }
    }
    if (run && !s->conn_id) run->stop=1;
    if (run && run->blocked && !s->conn_id)
        stream_down_why(s,XS_DOWN_REVOKED,"получен подписанный отзыв");
    else if (result && (!run || !s->conn_id))
        stream_down_why(s,XS_DOWN_POLL,"ошибка ожидания событий");
    else stream_down(s);
    path_cancel(s);
    if (s->app) app_stats(s);
    else if (adaptive && !s->conn_id) state_write(s);
    if (run) s->conf=run->initial;
    free(snapshot);
    return result;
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
                session_down_why(s,XS_DOWN_TIMEOUT,"хаб не ответил на SYN");
                if (!s->conn_id) state_write(s);
                if (worker_give_up(s)) return (void *)1;
                continue;
            }
            if (do_handshake(s) != 0) {
                session_down_why(s,XS_DOWN_AUTH,"рукопожатие не прошло");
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
                        session_down_why(s,XS_DOWN_ROUTE,"путь наружу пропал");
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
                session_down_why(s,XS_DOWN_NONE,"смена ключей");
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
                    if (what < 0) { session_down_why(s,XS_DOWN_EOF,"хаб закрыл соединение"); break; }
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
            session_down_why(s,XS_DOWN_TIMEOUT,"путь молчит");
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
    while (fgets(line, sizeof(line), f)) fputs(line, stdout);
    fclose(f);
    return 0;
}

/* Системный TUN и пакетный выход Steer имеют одинаковую границу пакета.
 * В этот вход не попадают tun_open, ip link, nft и поддельный TCP. */
struct xs_fd_control *xs_fd_new(void) {
    struct xs_fd_control *c=calloc(1,sizeof *c);
    if (c && pthread_mutex_init(&c->lock,NULL)) { free(c); return NULL; }
    if (c) c->ipc=c->incoming=c->stop_fd=-1;
    return c;
}
void xs_fd_free(struct xs_fd_control *c) {
    if (!c) return;
    if (c->stop_fd>=0) close(c->stop_fd);
    pthread_mutex_destroy(&c->lock);
    free(c);
}

int xs_fd_initial(struct xs_fd_control *ctl,const char *choice) {
    if (!ctl || !choice || !*choice || strlen(choice)>=sizeof ctl->initial) return -1;
    pthread_mutex_lock(&ctl->lock);
    int rc=ctl->run ? -1 : 0;
    if (!rc) strcpy(ctl->initial,choice);
    pthread_mutex_unlock(&ctl->lock);
    return rc;
}

static int command(struct xs_fd_control *ctl,const char *choice,int reconnect) {
    if (!ctl) return -1;
    int rc=-1;
    pthread_mutex_lock(&ctl->lock);
    struct xs_runtime *r=ctl->run;
    if (r && !r->stop) {
        pthread_mutex_lock(&r->lock);
        struct xs_conf *selected=NULL;
        if (choice && (selected=malloc(sizeof *selected))) *selected=r->published;
        if (!r->stop && (!choice || (selected && !xp_select_node(selected,choice,0)))) {
            if (choice) {
                r->manual++;
                r->history_dirty=0;
                r->published=*selected;
                xs_history_load(&r->published,r->cache);
                r->dirty=1;
            }
            if (reconnect) {
                /* Повторный выбор той же ноды на роутере тоже требует
                 * нового рукопожатия, даже если compatible_path вернул бы 1. */
                if (!choice || ctl->incoming>=0) r->network++;
                if (ctl->incoming>=0) {
                    if (r->reply_fd>=0) close(r->reply_fd);
                    r->reply_fd=ctl->incoming;
                    ctl->incoming=-1;
                    r->rebuilding=1;
                }
                r->generation++;
                wake_main(r);
            }
            r->refresh=1;
            pthread_cond_broadcast(&r->changed);
            rc=0;
        }
        free(selected);
        pthread_mutex_unlock(&r->lock);
    }
    pthread_mutex_unlock(&ctl->lock);
    return rc;
}
int xs_fd_select(struct xs_fd_control *c,const char *choice) {
    return choice && *choice ? command(c,choice,1) : -1;
}
int xs_fd_network_changed(struct xs_fd_control *c) { return command(c,NULL,1); }
int xs_fd_refresh(struct xs_fd_control *c) { return command(c,NULL,0); }

/* Только этот поток читает обратное направление STEER_EVENT_FD.
 * После принятия команды сокетом ответа владеет run под его lock. */
static void *router_commands(void *arg) {
    struct xs_fd_control *ctl=arg;
    struct pollfd fds[]={{ctl->ipc,POLLIN,0},{ctl->stop_fd,POLLIN,0}};
    for (;;) {
        if (poll(fds,2,-1)<0) {
            if (errno==EINTR) continue;
            break;
        }
        if (fds[1].revents) break;
        struct xsipc_request q;
        struct iovec iov={&q,sizeof q};
        union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } buf;
        struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=buf.data,.msg_controllen=sizeof buf.data};
        ssize_t n=recvmsg(ctl->ipc,&m,MSG_CMSG_CLOEXEC);
        if (n<0) {
            if (errno==EINTR || errno==EAGAIN) continue;
            break;
        }
        int fd=-1,extra=0;
        for (struct cmsghdr *ch=CMSG_FIRSTHDR(&m); ch; ch=CMSG_NXTHDR(&m,ch)) {
            if (ch->cmsg_level!=SOL_SOCKET || ch->cmsg_type!=SCM_RIGHTS) continue;
            for (size_t i=0;i+sizeof(int)<=ch->cmsg_len-CMSG_LEN(0);i+=sizeof(int)) {
                int right;
                memcpy(&right,CMSG_DATA(ch)+i,sizeof right);
                if (fd<0) fd=right;
                else { close(right); extra=1; }
            }
        }
        if (n<=0) { if (fd>=0) close(fd); break; }
        if (fd<0) continue;
        struct pollfd peer={fd,0,0};
        if (extra || n!=sizeof q || (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) ||
            q.magic!=XSIPC_MAGIC || q.choice[sizeof q.choice-1] || poll(&peer,1,0)!=0) {
            close(fd);
            continue;
        }
        ctl->incoming=fd;
        int rc=*q.choice ? xs_fd_select(ctl,q.choice) : xs_fd_network_changed(ctl);
        if (rc) {
            ctl->incoming=-1;
            router_reply(fd,*q.choice ? XSIPC_CHOICE : XSIPC_STOP,NULL);
        }
    }
    return NULL;
}

static int run_group(struct spoke *sp,struct xs_fd_control *ctl,const struct xs_fd_events *events) {
    struct xs_runtime *r=calloc(1,sizeof *r);
    if (!r) return 1;
    if (pthread_mutex_init(&r->lock,NULL)) { free(r); return 1; }
    if (pthread_mutex_init(&r->crl.lock,NULL)) { pthread_mutex_destroy(&r->lock); free(r); return 1; }
    int rc=1;
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr)) goto fail_cond;
    int err=pthread_condattr_setclock(&attr,CLOCK_MONOTONIC);
    if (!err) err=pthread_cond_init(&r->changed,&attr);
    pthread_condattr_destroy(&attr);
    if (err) goto fail_cond;
    r->events=events;
    r->cache=sp->app ? (events && events->cache_dir ? events->cache_dir : "") : NULL;
    r->initial=sp->conf;
    r->published=*sp->conf;
    r->target=1;
    r->generation=1;
    r->reply_fd=-1;
    int active=0, updater=0, count=sp->conf->trust.enabled ? XS_CONNS_MAX : 1;
    int listening=0;
    pthread_t workers[XS_CONNS_MAX],th,listener;
    struct xq_table *flows=count>1 ? xq_create() : NULL;
    r->wake[0][0]=-1;
    if (count>1 && (!flows || pipe2(r->wake[0],O_NONBLOCK|O_CLOEXEC))) goto done;
    if (count>1) {
        r->published.trust.network=&r->crl;
        if (sp->app && !r->published.pinned && !*r->published.country && !r->published.fixed_endpoint && *r->published.trust.expected)
            xs_select_node(&r->published,"auto");
        xs_history_load(&r->published,r->cache);
    }
    for (int i=0;i<count;i++) {
        sp[i].flows=flows;
        sp[i].run=r;
        sp[i].path.tcp=sp[i].dg=-1;
        if (!i) continue;
        if (pipe2(r->wake[i],O_NONBLOCK|O_CLOEXEC)) goto done;
        if (xs_thread(workers+i,worker_main,sp+i)) {
            close(r->wake[i][0]);
            close(r->wake[i][1]);
            goto done;
        }
        active=i;
    }
    if (ctl) {
        pthread_mutex_lock(&ctl->lock);
        if (ctl->run) rc=2;
        else ctl->run=r;
        pthread_mutex_unlock(&ctl->lock);
        if (rc==2) goto done;
    }
    if (count>1 && (*r->initial->revoked_file || r->initial->nodes_n || (r->cache && *r->cache))) {
        if (xs_thread(&th,profile_loop,sp)) goto done;
        updater=1;
    }
    if (ctl && ctl->ipc>=0) {
        ctl->stop_fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
        listening=ctl->stop_fd>=0 && !xs_thread(&listener,router_commands,ctl);
        if (listening) evline_emit(XSIPC_READY,"v",EVLINE_INT,1L,(const char *)NULL);
        else fprintf(stderr,LOG_W "не удалось запустить обработчик xsteer-path\n");
    }
    rc=stream_main(sp) ? 1 : 0;
done:
    pthread_mutex_lock(&r->lock);
    r->stop=1;
    pthread_cond_broadcast(&r->changed);
    pthread_mutex_unlock(&r->lock);
    if (listening) {
        uint64_t one=1;
        while (write(ctl->stop_fd,&one,sizeof one)<0 && errno==EINTR) {}
        pthread_join(listener,NULL);
    }
    if (r->reply_fd>=0) router_reply(r->reply_fd,XSIPC_STOP,NULL);
    if (ctl) {
        pthread_mutex_lock(&ctl->lock);
        if (ctl->run==r) ctl->run=NULL;
        pthread_mutex_unlock(&ctl->lock);
    }
    if (updater) pthread_join(th,NULL);
    for (int i=1;i<=active;i++) {
        pthread_join(workers[i],NULL);
        close(r->wake[i][0]);
        close(r->wake[i][1]);
    }
    if (r->wake[0][0]>=0) {
        close(r->wake[0][0]);
        close(r->wake[0][1]);
    }
    if (r->blocked) rc=3;
    xq_destroy(flows);
    free(r->crl.entries);
    pthread_cond_destroy(&r->changed);
fail_cond:
    pthread_mutex_destroy(&r->crl.lock);
    pthread_mutex_destroy(&r->lock);
    free(r);
    return rc;
}

int xs_run_fd_ex(const struct xs_fd_options *opt,const char *profile,size_t len,
                 struct xs_fd_control *ctl,const struct xs_fd_events *events) {
    if (!opt || !profile || opt->tun<0 || opt->stop<0 || opt->stop==opt->tun) return 2;
    int flags=fcntl(opt->tun,F_GETFL);
    if (flags<0 || !(flags&O_NONBLOCK) || fcntl(opt->stop,F_GETFD)<0) return 2;
    struct spoke *sp=calloc(XS_CONNS_MAX,sizeof *sp);
    struct xs_conf *c=calloc(1,sizeof *c);
    struct xs_secrets sec={0};
    struct xs_cert me;
    char err[256];
    uint8_t pub[32];
    int rc=2;
    if (!sp || !c || xs_conf_parse(profile,len,XS_ROLE_SPOKE,c,&sec,err,sizeof err)) goto done;
    if (xs_refresh_revoked(c)<0) goto done;
    if (c->trust.enabled && (xc_x25519_public(sec.priv,pub) ||
        xs_cert_verify(&c->trust,c->trust.chain,c->trust.chain_n,pub,0,XS_TUN,(uint64_t)time(NULL),&me)))
        goto done;
#if !defined(STEER_XS_QUIC) && !defined(STEER_NET1_PLUGIN_xsteer)
    if (!strcmp(c->transport,"quic")) goto done;
#endif
    if (ctl) {
        char choice[254];
        pthread_mutex_lock(&ctl->lock);
        strcpy(choice,ctl->initial);
        *ctl->initial=0;
        pthread_mutex_unlock(&ctl->lock);
        if (*choice && xs_select_node(c,choice)) goto done;
    }
    c->protect=opt->protect;
    c->protect_arg=opt->arg;
    for (int i=0;i<XS_CONNS_MAX;i++) {
        struct spoke *s=sp+i;
        s->conn_id=i;
        s->app=opt;
        s->conf=c;
        s->sec=&sec;
        s->stream=1;
        s->tun.fd=opt->tun;
        s->out_name=s->dev="VpnService";
        s->mtu_cap=c->mtu;
        s->mtu=xs_mtu_clamp(c->mtu);
        s->hub_port=c->peer->endpoint_port;
        memcpy(s->hub_pub,c->peer->pub,32);
        if (inet_pton(AF_INET,c->peer->endpoint,&s->hub_addr)!=1) goto done;
    }
    /* Для VpnService/TUN опция неприменима. У UNIX-пары маршрутизатора
     * на Android она даёт запас на время планирования второго потока. */
    int cap=1<<20;
    (void)setsockopt(opt->tun,SOL_SOCKET,SO_SNDBUF,&cap,sizeof cap);
    int type=0;
    socklen_t len_type=sizeof type;
    sp->packet_input=!getsockopt(opt->tun,SOL_SOCKET,SO_TYPE,&type,&len_type) && type==SOCK_DGRAM;
    rc=run_group(sp,ctl,events);
done:
    xs_conf_wipe(&sec);
    if (sp) steer_wipe(sp,XS_CONNS_MAX*sizeof *sp);
    free(sp);
    free(c);
    return rc;
}
int xs_run_fd(const struct xs_fd_options *opt,const char *profile,size_t len) {
    return xs_run_fd_ex(opt,profile,len,NULL,NULL);
}

int xs_fd_nodes(const char *profile,size_t len,void (*visit)(void *,const struct xs_fd_node *),void *arg) {
    struct xs_conf *c=malloc(sizeof *c);
    struct xp_list *list=malloc(sizeof *list);
    struct xs_secrets sec={0};
    char err[256];
    int rc=-1;
    if (!profile || !c || !list || xs_conf_parse(profile,len,XS_ROLE_SPOKE,c,&sec,err,sizeof err) ||
        !c->trust.enabled || xs_refresh_revoked(c)<0 ||
        xp_verify(list,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL))) goto done;
    rc=(int)list->count;
    if (visit) for (unsigned i=0;i<list->count;i++) {
        const struct xp_node *v=list->node+i;
        struct xs_fd_node info={v->name,v->display,v->country,v->rate,v->rtt,
                                v->modes,v->load,!memcmp(v->key,c->peer->pub,32)};
        visit(arg,&info);
    }
done:
    xs_conf_wipe(&sec);
    free(list);
    free(c);
    return rc;
}

int xs_fd_probe(const struct xs_fd_options *o,const char *profile,size_t len,
                const char *choice,uint32_t *kbps,uint32_t *rtt_us) {
    struct xs_conf *c=calloc(1,sizeof *c);
    struct xs_secrets sec={0};
    char err[256];
    int rc=-1;
    if (!profile || !c || !kbps || !rtt_us || xs_conf_parse(profile,len,XS_ROLE_SPOKE,c,&sec,err,sizeof err) ||
        !c->trust.enabled || xs_refresh_revoked(c)<0 || (choice && xs_select_node(c,choice))) goto done;
    if (o) { c->protect=o->protect; c->protect_arg=o->arg; }
    struct xp_dial d={.conf=c,.sec=&sec};
    struct xp_path path={.port=(uint16_t)c->peer->endpoint_port};
    if (inet_pton(AF_INET,c->peer->endpoint,&path.addr)!=1) goto done;
    memcpy(path.key,c->peer->pub,32);
    for (int tr=2;tr;tr--) {
        if ((c->node_modes && !(c->node_modes&tr)) ||
            (tr==2 && !strcmp(c->transport,"tcp")) || (tr==1 && !strcmp(c->transport,"quic"))) continue;
        struct xp_quality q;
        struct xp_report report={.transport=(unsigned)tr,.ip=ntohl(path.addr.s_addr),.port=path.port};
        path.transport=(uint8_t)tr;
        if (!xp_probe(&d,&path,0,&report,&q)) {
            xp_note_probe(c,(unsigned)tr,q.rtt);
            *kbps=q.rate;
            *rtt_us=q.rtt;
            rc=0;
            break;
        }
    }
done:
    xs_conf_wipe(&sec);
    free(c);
    return rc;
}
