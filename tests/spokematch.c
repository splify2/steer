/* Освобождение ключей пира при неудачном рукопожатии.
 *
 * ЗАЧЕМ. Транспортные ключи выводит xs_hs_client_finish, а флаг s->up ставится позже —
 * после того, как подтверждение уехало хабу. Между этими двумя точками есть отказы:
 * подтверждение хаба не сошлось (версии разошлись), само подтверждение не ушло (ошибка
 * записи). После них контексты шифра уже выделены, а закрытие сессии смотрело на s->up и
 * поэтому их не освобождало. Следующая попытка входит в split_keys, тот делает memset
 * ключа — указатель на прежний контекст AES теряется. Это утечка, а не отложенное
 * освобождение, и она повторяется каждые 5 секунд, пока воркер переподключается.
 *
 * Стенду не нужны ни сеть, ни хаб: проверяется ровно закрытие сессии, а не рукопожатие.
 * Целиком протокол проверяет tests/xsloop.c.
 *
 * Утекало при mbedtls именно выделенное в куче: контекст AES внутри GCM библиотека держала там,
 * и потерянный указатель на него и был I-067. У wolfCrypt за слоем src/lib/scrypto.h контексты
 * шифра лежат внутри самой структуры ключа (struct sc_aead), и потерять их указателем уже
 * нельзя, — но стенд по-прежнему проверяет, что ключи освобождаются и затираются (ctx_ready
 * снят) и что куча не течёт: путь рукопожатия выделяет память и сейчас, и утечка на нём
 * повторялась бы так же, раз в 5 секунд.
 *
 * Нужна настоящая криптобиблиотека (ключи разворачиваются настоящим tls13_keys_setup), поэтому
 * в make test стенд не входит, как и xsloop; собирает и прогоняет его tests/ext-test.sh
 * (make ext-test), под AddressSanitizer, когда тот на месте. Список исходников живёт там, а не
 * здесь: модель и виды выхода он берёт из манифеста сборки (build/sources.mk), и копия списка в
 * этой шапке отставала бы от него молча. Криптография — build/wolfssl-host/scrypto-cc.a и
 * build/wolfssl-host/libwolfssl-cc.a, которые ext-test.sh собирает перед стендами.
 */
/* До любого include: xsclient.c просит расширения GNU (sendmmsg), а первый
 * подключённый заголовок фиксирует набор. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>

#include <poll.h>
#include <errno.h>
static int turns, second_wait, rx_before_close, tun_events;
static int model_poll(struct pollfd *fds, nfds_t n, int ms);

#include "xshake.h"
#include "reality.h"

static int wipes, hs_polls, fail_first;
static void model_wipe(struct xs_hs *h) {
    wipes++;
    xs_hs_wipe(h);
}
#define xs_hs_wipe model_wipe
#include <sys/socket.h>
static int raw_turns, batches;
static int model_recv(int fd, struct mmsghdr *mm, unsigned count, int flags, struct timespec *tm) {
    (void)fd; (void)flags; (void)tm;
    if (++batches > 9) return 0;
    for (unsigned i = 0; i < count; i++) mm[i].msg_len = 0;
    return (int)count;
}
#define xs_quic_send model_quic_send
#define recvmmsg model_recv
#define poll model_poll
#include "../src/proto/xsteer/xsclient.c"
#undef xs_quic_send
#undef poll
#undef recvmmsg
#undef xs_hs_wipe

static int model_poll(struct pollfd *fds, nfds_t n, int ms) {
    if (raw_turns) {
        if (raw_turns++ == 1) { fds[1].revents = POLLIN; return 1; }
        errno = EIO;
        return -1;
    }
    if (n == 1) {
        if (++hs_polls == 1 && fail_first) { errno = EIO; return -1; }
        if (hs_polls > 3) abort();
        fds[0].revents = POLLIN;
        return 1;
    }
    if (++turns == 1) { tun_events = fds[0].events; fds[1].revents = POLLIN; return 1; }
    if (turns == 2) { second_wait = ms; return 0; }
    rx_before_close = (int)g_sp[1].st->rx_off;
    errno = EIO;
    return -1;
}
#include "unit.h"

/* Заглушка того, что живёт в src/lib/run.c: ни команд, ни устройств стенду не нужно. Заглушки
 * bind_device (src/daemon/failover.c) нет: с 1.10 (шаг 3) клиент xsteer маршрут не привязывает. */
int run_quiet(const char *const argv[]) { (void)argv; return 0; }

/* Ключи в том виде, в каком их оставляет split_keys: AES-128, контекст развёрнут.
 * Именно AES, а не ChaCha: при mbedtls в куче лежал контекст только у AES внутри GCM, и на нём
 * I-067 и был пойман; стенд держится того же ключа, чтобы проверять ровно тот путь. */
static int keys_up(struct tls13_keys *k) {
    memset(k, 0, sizeof(*k));
    k->aead = TLS13_AEAD_AES128;
    k->key_n = 16;
    return tls13_keys_setup(k);
}

static void save_stats(void *arg,const struct xs_fd_stats *v) {
    *(struct xs_fd_stats *)arg=*v;
}

static struct xs_datagrams receiver;
static unsigned urgent_packets, legacy_acks;
unsigned model_quic_send(int fd,int dg,const struct xs_quic_dg *v,unsigned count,uint64_t *bytes) {
    (void)fd; (void)dg;
    for (unsigned i=0;i<count;i++) {
        uint8_t pkt[1132];
        if (v[i].n>sizeof pkt) abort();
        memcpy(pkt,v[i].data,v[i].n);
        if (xs_datagram_open(&receiver,pkt,v[i].n)) abort();
        if (v[i].fast==1 && pkt[16]==XQ_REPAIR) urgent_packets++;
        if (v[i].fast==2 && xq_pure_ack(pkt+16,v[i].n-32)) legacy_acks++;
        *bytes+=v[i].n-32;
    }
    return 0;
}

static void busy_stream(void) {
    static struct spoke s;
    static struct xs_stream stream;
    uint8_t key[32]={1},game[80]={0x45,[3]=80,[9]=17,[22]=12,[23]=2};
    uint8_t ack[40]={0x45,[3]=40,[9]=6,[32]=0x50,[33]=0x10};
    s.st=&stream;
    s.st->wn=1;
    s.mtu=1400;
    s.conf=&g_cf;
    s.flows=xq_create();
    if (!s.flows || xs_tun_datagrams(&s.packets,key,key,TLS13_AEAD_AES128,UINT64_MAX) ||
        xs_tun_datagrams(&receiver,key,key,TLS13_AEAD_AES128,UINT64_MAX)) abort();
    xq_lane(s.flows,0,XQ_LEGACY);
    s.channel.classes=1;
    s.path.report.loss=50;
    uint64_t us=xp_us();
    long long now=(long long)(us/1000), last=0;
    for (int i=0;i<6;i++) enqueue_packet(&s,ack,sizeof ack,us);
    for (int i=0;i<2;i++) enqueue_packet(&s,game,sizeof game,us);
    send_direct(&s,now,&last);
    check("DATAGRAM при занятом потоке, два IP и XOR",3,urgent_packets);
    check("ACK без XOR в отдельной очереди DATAGRAM",4,legacy_acks);
    check("ожидающая запись не затронута",1,s.st->wn);
    check("два ACK переданы писателю",2,xq_lane(s.flows,0,0));
    xs_datagrams_stop(&receiver);
    xs_datagrams_stop(&s.packets);
    xq_destroy(s.flows);
}

int main(void) {
    busy_stream();
    /* Обратные пакеты видны всем воркерам, а выбор выполняет читатель TUN. */
    struct xq_table *table=xq_create();
    if (!table) return 1;
    uint8_t a[28] = { [0]=0x45, [9]=17, [12]=1, [16]=2, [21]=3, [23]=4 };
    uint8_t b[28] = { [0]=0x45, [9]=17, [12]=2, [16]=1, [21]=4, [23]=3 };
    for (int i=0; i<10; i++) {
        xq_observe(table,NULL,a,sizeof a,1000+i*20);
        xq_observe(table,NULL,b,sizeof b,1010+i*20);
    }
    check("класс срочного потока", 1, xq_observe(table,NULL,a,sizeof a,1200));
    check("короткий пакет срочный и после паузы", 1, xq_observe(table,NULL,a,sizeof a,3200));
    uint8_t report[44];
    xq_report(table,report,3200);
    check("после паузы поток обычный", 1, report[3]);
    xq_destroy(table);
    struct plateau test = {0};
    for (int ms=1000; ms<=31000; ms+=2000)
        if (scale_sample(&test,ms,1000,0)!=1) return 1;
    if (scale_sample(&test,33000,1001,0)!=4) return 1;
    for (int ms=35000; ms<=39000; ms+=2000)
        if (scale_sample(&test,ms,0,0)!=4) return 1;
    if (scale_sample(&test,41000,0,0)!=1) return 1;

    /* I-278: пробой, не подтвердивший ничего выше низа. Устройство опускается на низ, и этот
     * размер обязаны назвать хабу ВСЕ соединения, а не только нулевое, — прочие называют
     * g_mtu_pub и только когда он сменился. Прежде ветка низа его не трогала, и сессии
     * соединений кроме нулевого оставались на хабе с прежним размером. */
    {
        static struct spoke s;
        s.conn.fd = -1;
        s.mtu = 1439;
        g_mtu_pub = 1439;
        s.probing = 1;
        s.p_lo = XS_MTU_FLOOR;
        probe_done(&s, "xs-test", 0);
        check("пробой на низу: низ опубликован всем соединениям", XS_MTU_FLOOR, g_mtu_pub);
        check("пробой на низу: устройство на низу", XS_MTU_FLOOR, s.mtu);
    }

    /* Поддельный TCP: рукопожатие не дошло до конца, s->up остался нулём. */
    {
        static struct spoke s;
        s.conn.fd = -1;
        if (keys_up(&s.tx) != 0 || keys_up(&s.rx) != 0) return 2;
        session_down(&s);
        check("поддельный TCP: ключ к хабу освобождён при up=0", 0, s.tx.ctx_ready);
        check("поддельный TCP: ключ от хаба освобождён при up=0", 0, s.rx.ctx_ready);
    }

    /* Режим потока: та же точка отказа, другое закрытие. */
    {
        static struct spoke s;
        s.conn.fd = -1;
        if (keys_up(&s.tx) != 0 || keys_up(&s.rx) != 0) return 2;
        stream_down(&s);
        check("поток: ключ к хабу освобождён при up=0", 0, s.tx.ctx_ready);
        check("поток: ключ от хаба освобождён при up=0", 0, s.rx.ctx_ready);
    }

    /* Поднятая сессия закрывается как прежде: снятие условия не должно было ничего изменить
     * на пути, который работал. */
    {
        static struct spoke s;
        s.conn.fd = -1;
        if (keys_up(&s.tx) != 0 || keys_up(&s.rx) != 0) return 2;
        s.up = 1;
        session_down(&s);
        check("поднятая сессия: ключи освобождены", 0, s.tx.ctx_ready);
        check("поднятая сессия: флаг снят", 0, s.up);
    }

    /* Двойное закрытие не должно ни падать, ни освобождать дважды: закрытие зовётся и по
     * отказу подключения, и по выходу воркера. */
    {
        static struct spoke s;
        s.conn.fd = -1;
        if (keys_up(&s.tx) != 0 || keys_up(&s.rx) != 0) return 2;
        session_down(&s);
        session_down(&s);
        check("двойное закрытие: ключи освобождены один раз", 0, s.tx.ctx_ready);
    }

    /* САМА УТЕЧКА, а не только флаг: двадцать попыток подряд, каждая выводит ключи заново
     * ровно так же, как split_keys. Под LeakSanitizer прежний код давал 10944 байта в 38
     * объектах; починенный не даёт ничего, и это видно по коду возврата стенда. */
    {
        static struct spoke s;
        s.conn.fd = -1;
        for (int attempt = 0; attempt < 20; attempt++) {
            if (keys_up(&s.tx) != 0 || keys_up(&s.rx) != 0) return 2;
            s.up = 0;
            session_down(&s);
        }
        check("двадцать попыток: контекст не остался развёрнутым", 0, s.tx.ctx_ready);
    }

    /* Один вызов recv забрал всё, а бюджет цикла закончился за запись до конца. */
    {
        struct spoke *s = &g_sp[1];
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair) != 0) return 2;
        s->conn_id = 1;
        s->conf = &g_cf;
        s->tun.fd = -1;
        s->st = calloc(1, sizeof(*s->st));
        if (!s->st || keys_up(&s->tx) || keys_up(&s->rx)) return 2;
        xs_stream_init(s->st, pair[0]);
        for (int i = 0; i <= XSC_BATCH * XS_BATCH_FRAMES_MAX; i++) {
            uint8_t *h = s->st->rbuf + s->st->rn;
            if (xs_rec_build(h, XS_TAG) ||
                tls13_aead_seal(&s->tx, 1 + s->st->rn, h, XS_REC_HDR,
                                h + XS_REC_HDR, 0, h + XS_REC_HDR)) return 2;
            s->st->rn += XS_REC_HDR + XS_TAG;
        }
        int end = (int)s->st->rn + 1;
        s->up = 1;
        s->stream_rx = xs_now_ms();
        s->st->wn = 1;
        uint8_t rec[64] = {0};
        check("поток: при занятой очереди проба ждёт", -2, stream_record(s, rec, 1));
        check("поток: проба не зашифрована заранее", 0, rec[0]);
        s->st->wn = 1;
        stream_main(s);
        check("поток: занятая очередь не будится по TUN", 0, tun_events & POLLIN);
        check("поток: продолжение без ожидания", 0, second_wait);
        check("поток: последняя запись без нового POLLIN", end, rx_before_close);
        close(pair[1]);
    }

    /* Два воркера делят путь и файл .tmp. Пишет только нулевой,
     * второй публикует снимок счётчиков и продолжает работу. */
    {
        char dir[] = "/tmp/spokematch.XXXXXX", line[2048];
        if (!mkdtemp(dir)) return 2;
        g_conns = 2;
        for (int i = 0; i < g_conns; i++) {
            g_sp[i].conf = &g_cf;
            g_sp[i].out_name = "xs-test";
            snprintf(g_sp[i].state_path, sizeof(g_sp[i].state_path), "%s/state", dir);
        }
        g_sp[1].up = 1;
        g_sp[1].up_bytes = 4294967297ULL;
        state_write(&g_sp[1]);
        check("общий файл пишет только первый воркер", -1, access(g_sp[0].state_path, F_OK));
        g_sp[1].up_bytes++;
        g_sp[0].flows=xq_create();
        if (!g_sp[0].flows) return 2;
        uint8_t echo[28]={0x45,[9]=1,[20]=8};
        long long now=xs_now_ms();
        xq_observe(g_sp[0].flows,NULL,echo,sizeof echo,now);
        xq_observe(g_sp[0].flows,NULL,a,sizeof a,now);
        state_write(&g_sp[0]);
        FILE *f = fopen(g_sp[0].state_path, "r");
        if (!f || !fgets(line, sizeof(line), f)) return 2;
        fclose(f);
        check("состояние взято из последнего снимка", 1,
              strstr(line, "\"tx_bytes\":4294967297,") && strstr(line, "\"up\":true,"));
        check("счётчики потоков в состоянии выхода",1,
              strstr(line,"\"normal\":1,\"fast\":1,\"bulk\":0,")!=NULL);
        struct xs_fd_stats stats={0};
        const struct xs_fd_options app={.arg=&stats};
        const struct xs_fd_events events={.stats=save_stats};
        static struct xs_runtime run;
        run.events=&events;
        g_sp[0].run=&run;
        g_sp[0].app=&app;
        state_write(&g_sp[0]);
        check("мобильный API, ICMP в Играх и звонках",1,stats.fast);
        check("мобильный API, первый короткий UDP остаётся Normal",1,stats.normal);
        g_sp[0].run=NULL;
        g_sp[0].app=NULL;
        xq_destroy(g_sp[0].flows);
        g_sp[0].flows=NULL;
        unlink(g_sp[0].state_path);
        rmdir(dir);
    }

    {
        static struct spoke s;
        s.dev = "xs-test";
        s.conn.fd = -1;
        s.mtu = s.mtu_confirmed = g_mtu_pub = 1439;
        s.mtu_agreed = 1339;
        probe_start(&s, 1000);
        check("новый предел ограничил первую пробу", 1339, s.p_cur);
        check("после сужения пришли к безопасному размеру", XS_MTU_FLOOR, s.mtu);
        check("прежний размер не публикуется", 0, g_mtu_pub);
        s.mtu = 1439;
        s.mtu_agreed = XS_MTU_FLOOR;
        s.probe_next = 99;
        probe_start(&s, 1100);
        check("предел ровно на нижней границе применён", XS_MTU_FLOOR, s.mtu);
        check("публикация нижней границы без проб", XS_MTU_FLOOR, g_mtu_pub);
        check("старый таймер проб снят", 0, s.probe_next);
        s.conn_id = 1;
        s.mtu_told = 1400;
        session_down(&s);
        check("новая сессия снова объявит MTU", 0, s.mtu_told);
    }

    {
        static struct spoke s;
        s.conf = &g_cf;
        s.sec = &g_sc;
        s.mtu = 1400;
        uint8_t priv[32], pub[32];
        if (xc_x25519_keypair(priv, s.hub_pub) || xc_x25519_keypair(g_sc.priv, pub)) return 2;
        s.conn.fd = -1;
        s.conn.state = XSC_EST;
        check("не удалось отправить приветствие", -1, do_handshake(&s));
        check("после ошибки отправки рукопожатие затёрто", 1, wipes);
        for (fail_first = 0; fail_first <= 1; fail_first++) {
            int pair[2];
            if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair) != 0) return 2;
            s.conn.fd = pair[0];
            /* За отказом положим ещё одну запись, до неё читать уже нельзя. */
            uint8_t pkt[64] = {0x45}, alert[] = {0x15, 3};
            pkt[9] = 6;
            for (int i = 0; i < 2; i++) {
                size_t len = 20 + obfs_build(pkt + 20, 0, 0, 0, 0, s.conn.ack, 0,
                                             i ? 0x18 : 0x04, 0, alert, i ? sizeof(alert) : 0);
                pkt[3] = (uint8_t)len;
                if (send(pair[1], pkt, len, 0) != (ssize_t)len) return 2;
            }
            hs_polls = wipes = 0;
            check("отказ в ходе рукопожатия", -1, do_handshake(&s));
            check(fail_first ? "ошибка poll без вращения" : "принятый RST завершает ожидание",
                  1, hs_polls);
            check("после отказа рукопожатие затёрто", 1, wipes);
            close(pair[0]);
            close(pair[1]);
        }
    }

    {
        struct pk_out po = { .kind = "xsteer", .etc = "/dev/null" };
        check("нет файла конфигурации для списка пиров", 2, cmd_xsteer_peers(&po, NULL));
        check("нет файла конфигурации для запуска", 2, cmd_xsteer_out(&po, NULL, 0, 0));
    }
    {
        static struct spoke s;
        s.conf = &g_cf;
        s.up = s.conn_id = 1;
        s.conn.fd = s.tun.fd = -1;
        s.conn.state = XSC_EST;
        s.conn.last_rx = xs_now_ms();
        s.mtu_told = g_mtu_pub;
        raw_turns = 1;
        worker_main(&s);
        check("очередь пира уступила место таймерам", 1, batches > 0 && batches <= XS_BATCH_FRAMES_MAX);
    }

    return unit_done("spokematch");
}
