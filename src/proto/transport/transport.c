/* Транспорт до узла: сборка ярусов, ввод-вывод связи и транспорт tcp. Ярусы — в transport.h.
 *
 * Транспорт — таблица (struct transport_ops): новый (ws, httpupgrade) — это новая таблица, а не
 * ещё одна ветка в каждой функции обмена. Порядок шагов установления, кто и чем закрывается на
 * каждом отказе, ALPN, нулевую копию на tcp держат стенды vlessmatch (ветви отказа под
 * AddressSanitizer), xhupmatch (ответы на выгрузку xhttp) и ext-test на настоящей библиотеке.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>

#include "rxdrain.h"
#include "transport.h"
#include "trxmux.h"
#include "reality.h"
#include "ech.h"
#include "log.h"
#include "../whyen.h"
#undef LOG_COMP
#define LOG_COMP LC_TUNNEL

/* ---- ввод-вывод связи ----------------------------------------------------------------- */
int transport_can_halfclose(const struct transport *t) {
    if(t->enc)return 0;
    if(t->fr==&tr_grpc)return 1;
    if(t->fr==&tr_xhttp || t->fr==&tr_xmux)return t->xh.req.mode!=XH_PACKET_UP;
    return t->fr==&tr_tcp && (t->link.plain || (!t->link.tls.v12 && t->link.tls.post.phase==TLS13_POST_PHASE));
}
int transport_shutdown_write(struct transport *t) {
    if (!transport_can_halfclose(t)) return 2;
    struct tr_link *link=&t->link;
    struct h2 *h=NULL;
    if(t->fr==&tr_grpc || t->fr==&tr_xhttp) {
        h=&t->h2;
        if(t->fr==&tr_xhttp && t->xh.req.mode==XH_STREAM_UP){link=&t->xh.up.link;h=&t->xh.up.h2;}
        if(!(link->live & TR_LINK_WRITE_END)) {
            if(h2_end_stream(h))return -1;
            link->live|=TR_LINK_WRITE_END;t->link.live|=TR_LINK_WRITE_END;
        }
        int rc=tr_link_flush(link);return rc>0?1:rc<0?-1:0;
    }
    if(!link->plain) {
        int rc=tls13_shutdown_write(&link->tls);
        if(!rc)link->live|=TR_LINK_WRITE_END;
        return rc>=0?rc:-1;
    }
    if(link->live & TR_LINK_WRITE_END)return 0;
    int rc=tr_link_flush(link);
    if(rc)return rc>0?1:-1;
    do {rc=shutdown(link->fd,SHUT_WR);} while(rc<0 && errno==EINTR);
    if(!rc)link->live|=TR_LINK_WRITE_END;
    return rc<0?-1:0;
}
int transport_read_end(const struct transport *t,int result) {
    if(!result)return 0;
    if(t->enc)return 2;
    if(t->fr==&tr_xmux) return result == TR_ECLOSED ? 1 : 2;
    if(t->fr==&tr_tcp) {
        if(t->link.plain || t->link.rx_direct)return result==TR_ECLOSED?1:2;
        return result==TLS13_ECLOSED && t->link.tls.post.phase==TLS13_POST_PHASE && t->link.tls.post.read_closed?1:2;
    }
    if(t->fr==&tr_grpc || t->fr==&tr_xhttp) {
        const struct h2 *h=&t->h2;
        if(result!=H2_ERESET || h->done!=1 || h->pend_err || h->status!=200 || h->frame_left)return 2;
        if(h->why[0] && (!(t->link.live & TR_LINK_WRITE_END) || strcmp(h->why,"RST_STREAM NO_ERROR")))return 2;
        if(t->fr==&tr_grpc && (t->de.hdr_n||t->de.msg_left||t->de.pb_n||t->de.field_left||
           !(h->frame_peeked & H2_GRPC_STATUS_OK)||(h->frame_peeked & H2_GRPC_STATUS_ERROR)))return 2;
        if(t->fr==&tr_xhttp && t->xh.drain_err)return 2;
        return 1;
    }
    return 0;
}

int tr_link_write(void *ctx, const unsigned char *d, size_t n) {
    struct tr_link *l = ctx;
    if (l->tx_direct && !l->plain) {
        if (l->live) return outq_send(l->fd, &l->tls.oq, d, n) == 0 ? 0 : TR_EIO;
        if (tls13_pending(&l->tls) && tls13_flush(&l->tls) < 0) return TR_EIO;
    }
    if (l->plain || l->tx_direct) {
        if (l->live && l->plain) return outq_send(l->fd, &l->oq, d, n) == 0 ? 0 : TR_EIO;
        size_t sent = 0;
        while (sent < n) {
            /* При обрыве возвращаем ошибку даже в процессе с обычной обработкой SIGPIPE. */
            ssize_t w = send(l->fd, d + sent, n - sent, MSG_NOSIGNAL);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) continue;
                return TR_EIO;
            }
            sent += (size_t)w;
        }
        return 0;
    }
    return tls13_write(&l->tls, d, n);
}

/* Прочитать у голого сокета, НЕ ЖДА: данных нет — 0 байт и код 0, как «пока нечего» у tls13_read. Сокет
 * узла блокирующий и со сроком (trdial.c), и обычный read на пустом ждал бы до его конца — восьми секунд
 * на весь цикл туннеля. Поэтому цикл (stack.c, drain_conn_reads) прежде каждого чтения спрашивал poll;
 * теперь чтение само не ждёт, и спрашивать незачем: один вызов вместо двух на каждое чтение у узла. */
RXDRAIN_DEFINE;

int tr_sock_read(int fd, unsigned char *d, size_t cap, size_t *got) {
    *got = 0;
    /* С EPOLLET нового события после прерванного чтения может уже не быть. */
    ssize_t r;
    do r = recv(fd, d, cap, MSG_DONTWAIT); while (r < 0 && errno == EINTR);
    if (r > 0) { *got = (size_t)r; return 0; }
    if (r == 0) return TR_ECLOSED;
    if (errno == EAGAIN || errno == EWOULDBLOCK) { g_rx_eagain = 1; return 0; }
    return TR_EIO;
}

int tr_link_read(void *ctx, unsigned char *d, size_t cap, size_t *got) {
    struct tr_link *l = ctx;
    /* Прямое копирование: сервер перестал шифровать в нашу сторону, и расшифровывать
     * теперь нечего — в сокете лежит поток целевого соединения. Читаем как есть.
     *
     * Но СНАЧАЛА отдаём то, что уже прочитано у сокета в буфер записей: переход в прямой
     * режим случается посреди потока, и начало сырых данных к этому моменту обычно уже у
     * нас. Прочитать сокет, не отдав их, значит выбросить кусок и разъехаться с сервером —
     * узлы с Vision отдавали ровно ноль байт. */
    if (l->rx_direct && !l->plain) {
        size_t pending = tls13_take_pending(&l->tls, d, cap);
        if (pending) { *got = pending; return 0; }
    }
    if (l->plain || l->rx_direct) return tr_sock_read(l->fd, d, cap, got);
    return tls13_read(&l->tls, d, cap, got);
}

void tr_link_live(struct tr_link *l) {
    l->live |= 1;
    l->tls.live = 1;
}

size_t tr_link_pending(const struct tr_link *l) {
    /* После перехода вверх своих записей TLS больше нет: ответ на KeyUpdate сервера не шлётся (запись
     * TLS посреди сырого потока его испортила бы), и в очереди только байты. */
    if (l->tx_direct && !l->plain) return outq_pending(&l->tls.oq);
    return l->plain ? outq_pending(&l->oq) : tls13_pending(&l->tls);
}

int tr_link_flush(struct tr_link *l) {
    if (l->fd < 0) return -1;
    if (l->tx_direct && !l->plain) return outq_flush(l->fd, &l->tls.oq);
    return l->plain ? outq_flush(l->fd, &l->oq) : tls13_flush(&l->tls);
}

void tr_link_close(struct tr_link *l) {
    /* Последнее слово, без ожидания: ws шлёт при закрытии кадр close, и в живом режиме он мог остаться в
     * очереди. Не ушёл — не страшно, закрытие сокета скажет то же. */
    if (l->fd >= 0 && l->live && tr_link_pending(l)) (void)tr_link_flush(l);
    outq_free(&l->oq);
    l->live = 0;
    if (l->fd >= 0) close(l->fd);
    l->fd = -1;
    /* Контексты шифров живут в куче: без освобождения туннель за час работы утекает на
     * тысячах соединений. Зовётся и для связи, до TLS не дошедшей: освобождение пустого
     * состояния безвредно, а знать здесь, докуда дошло рукопожатие, незачем. */
    if (!l->plain) tls13_free(&l->tls);
    l->tls.ready = 0;
}

/* ---- транспорт tcp: поток протокола прямо в связи ------------------------------------- */

static int tcp_write(struct transport *t, const unsigned char *d, size_t n) {
    return tr_link_write(&t->link, d, n);
}

static int tcp_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    return tr_link_read(&t->link, d, cap, got);
}

/* Plain TCP writes directly to the live socket/outq, with no record framing. */
static int tcp_big_write(const struct transport *t) { return t->link.plain || t->link.tx_direct; }

const struct transport_ops tr_tcp = {
    .big_write = tcp_big_write,
    .name = "tcp", .alpn = NULL, .zc = 1,
    .open = NULL, .write = tcp_write, .read = tcp_read, .moved = NULL, .close = NULL,
};

/* Транспорт по полю ссылки. Неподдержанное отсеивает разбор подписки (sub.c), поэтому сюда
 * доходят только эти пять; всё прочее — tcp, как было всегда. */
static const struct transport_ops *transport_of(const char *type) {
    if (!strcmp(type, "grpc")) return &tr_grpc;
    if (!strcmp(type, "xhttp")) return &tr_xmux;
    if (!strcmp(type, "ws")) return &tr_ws;
    if (!strcmp(type, "httpupgrade")) return &tr_httpupgrade;
    return &tr_tcp;
}

/* Лежит ли у транспорта своё непрочитанное (transport_ops.pending). */
static int fr_pending(const struct transport *t) {
    return t->fr && t->fr->pending && t->fr->pending(t);
}

/* Разбирает ли транспорт ещё своё поверх записей TLS (transport_ops.busy). */
static int fr_busy(const struct transport *t) {
    return t->fr && t->fr->busy && t->fr->busy(t);
}

/* Шифрование VLESS (encryption узла) — последний ярус: поверх готового транспорта, до запроса VLESS. */
static int tr_venc_after(struct transport *t, const struct tr_node *n, int timeout_s) {
    if (!n->encryption || !n->encryption[0]) return 0;
    int rc = tr_venc_open(t, n, timeout_s);
    if (rc) transport_close(t);
    return rc;
}

/* ---- сборка ярусов -------------------------------------------------------------------- */

static int transport_open_go(struct transport *t, const struct tr_node *n, int timeout_s);
int transport_open(struct transport *t, const struct tr_node *n, int timeout_s) {
    if (!log_debug_on()) return transport_open_go(t, n, timeout_s);
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    int rc = transport_open_go(t, n, timeout_s);
    clock_gettime(CLOCK_MONOTONIC, &b);
    log_debug("%s:%u: transport %s over %s %s%s in %lld ms", n->host, (unsigned)n->port, n->type[0] ? n->type : "tcp",
              n->security, rc ? "failed: " : "is ready", rc ? why_en(transport_strerror(rc)) : "",
              (long long)(b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000);
    return rc;
}

static int transport_open_go(struct transport *t, const struct tr_node *n, int timeout_s) {
    /* Транспорт определяется ЗДЕСЬ, один раз: дальше он читается и при открытии, и при каждой
     * отправке, и независимые разборы строки разошлись бы. */
    const struct transport_ops *fr = transport_of(n->type);
    if (fr == &tr_xmux || (fr == &tr_tcp && !strcmp(n->security, "none") &&
                           (!n->encryption || !n->encryption[0]))) {
        /* У xmux здесь только локальная пара. Оба буфера TLS, как и у голого TCP,
         * не нужны. plain нужен и на отказе открытия, чтобы close не трогал TLS. */
        memset(&t->link, 0, offsetof(struct tr_link, tls));
        t->link.plain = 1;
        t->enc = NULL;
    } else {
        memset(t, 0, sizeof(*t));
    }
    t->fr = fr;
    if (fr == &tr_xmux) {
        t->link.fd = -1;
        t->xh.mux = NULL;
        t->h2.status = 0;
        int rc = fr->open(t, n, timeout_s);
        return rc ? rc : tr_venc_after(t, n, timeout_s);
    }
    int rc = tr_link_open(&t->link, n, t->fr->alpn, timeout_s);
    if (rc) return rc;
    if (!t->fr->open) return tr_venc_after(t, n, timeout_s);

    /* ALPN здесь НЕ обязателен, и это важно понять правильно.
     *
     * Сервер Reality, признавший клиента, обслуживает соединение сам — с
     * `NextProtos: nil` (так и написано в config.go Xray), то есть ALPN не выбирает
     * вовсе и присылает пустые EncryptedExtensions. Признаком «h2 согласован» служит
     * не ответ, а сама конфигурация узла: Xray для reality решает версию HTTP тем же
     * способом — decideHTTPVersion возвращает «2» при reality, ни на что не глядя.
     *
     * Проверено на живом узле: openssl с -alpn h2 получает «h2», потому что его
     * НЕ признали и проксировали на настоящий сайт. Наше соединение ALPN не получает
     * именно потому, что признали. Требование ALPN отвергало бы ровно те узлы,
     * которые работают, — и первая версия этой проверки так и делала.
     *
     * Поэтому ошибка остаётся только на противоречие: сервер назвал протокол, и это
     * не тот, что просили. Тогда мы точно знаем, что говорить по нему бессмысленно.
     *
     * Отказы ПОСЛЕ удавшегося рукопожатия закрываются через transport_close, а не одним
     * close(fd), и это не стилистика. К этому месту ключи уже развёрнуты, и контексты
     * шифров живут в КУЧЕ. Дескриптор их не держит, вызывающие тоже не убирают: проверка узла
     * возвращается сразу, пул запасных сессий лишь помечает слот пустым.
     *
     * Стреляет это на узле grpc/xhttp с security=reality, которого Reality не признал:
     * маскировочный сайт выбирает ALPN http/1.1, ENOH2 приходит на КАЖДОЙ попытке, а пул
     * пополняется на каждый SYN. Процесс живёт неделями — RSS растёт до OOM-killer, и в
     * журнале при этом только «поток к узлу не открылся». */
    if (!t->link.plain && t->fr->alpn && t->link.tls.alpn[0] &&
        strcmp(t->link.tls.alpn, t->fr->alpn) != 0) {
        transport_close(t);
        /* Код — по тому, ЧТО просили: ws и httpupgrade просят только http/1.1, и «не согласился
         * на HTTP/2» у них было бы неправдой, отправляющей человека не туда. */
        return strcmp(t->fr->alpn, "h2") ? TR_ENOH1 : TR_ENOH2;
    }
    /* security=none с транспортом поверх HTTP/2: прежде единственная ветка отказа, которая
     * дескриптор НЕ закрывала. Узел, который не отвечает по h2, за сутки опроса упирал
     * процесс в RLIMIT_NOFILE. Теперь отказ открытия закрывается одним путём при любой
     * безопасности. */
    rc = t->fr->open(t, n, timeout_s);
    if (rc) { transport_close(t); return rc; }
    return tr_venc_after(t, n, timeout_s);
}

int transport_write(struct transport *t, const unsigned char *d, size_t n) {
    if(t->link.live & TR_LINK_WRITE_END)return TR_ECLOSED;
    if (t->enc) return tr_venc_write(t, d, n);
    return t->fr->write(t, d, n);
}

int transport_big_write(const struct transport *t) {
    return !t->enc && t->fr && t->fr->big_write && t->fr->big_write(t);
}

long transport_room(struct transport *t) {
    if(t->link.live & TR_LINK_WRITE_END)return 0;
    long r = -1;
    if (t->fr && t->fr->room) {
        r = t->fr->room(t);
        /* Шифрование VLESS оборачивает каждую запись в запись AEAD: длина и метка. Берём запас, а не
         * точную надбавку: она зависит от того, как данные разбиты на записи. */
        if (t->enc) r -= r / 32 + 64;
        if (r < 0) r = 0;
    }
    /* Обратное давление живой записи (I-534): узел не успевает принимать — очередь связи растёт, и пока
     * в ней TR_OUT_HIWAT байт и больше, новых данных клиента не берём. Окно клиента от этого сужается само
     * (conn_room), а чтение его сокета ждёт события записи узла. */
    size_t p = tr_link_pending(&t->link);
    if (p) {
        long cap = p >= TR_OUT_HIWAT ? 0 : (long)(TR_OUT_HIWAT - p);
        if (r < 0 || cap < r) r = cap;
    }
    return r;
}

void transport_live(struct transport *t) {
    tr_link_live(&t->link);
    if (t->fr && t->fr->live) t->fr->live(t);
}
size_t transport_out_pending(const struct transport *t) { return tr_link_pending(&t->link); }
int transport_out_flush(struct transport *t) { return tr_link_flush(&t->link); }

int transport_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    *got = 0;
    if (t->enc) return tr_venc_read(t, d, cap, got);
    return t->fr->read(t, d, cap, got);
}

int transport_read_zc(struct transport *t, unsigned char *buf, size_t cap,
                      const unsigned char **data, size_t *got) {
    *got = 0;
    *data = buf;
    /* Без копии — только там, где данные лежат в записях TLS как есть (transport_ops.zc).
     * Прямое копирование (rx_direct) и security=none читают сокет сами. Своё непрочитанное у
     * транспорта (остаток после ответа 101 у httpupgrade) — раньше записей TLS: оно раньше
     * их и приехало. */
    if (!t->enc && t->fr->zc && !t->link.plain && !t->link.rx_direct && !fr_pending(t) && !fr_busy(t))
        return tls13_read_ref(&t->link.tls, data, got);
    return transport_read(t, buf, cap, got);
}

/* Есть ли у нас непрочитанное, о чём ядро не расскажет.
 *
 * Спрашивает туннель, прежде чем уйти ждать событий: данные, уже вынутые из сокета в буфер
 * записей, для epoll не существуют. Зачем это важно — в tls13.h у tls13_has_record.
 *
 * Три режима, а не один. Без TLS буфера нет вовсе. В прямом копировании нет и границ
 * записей — значимо просто «есть байты». В обычном режиме — только ЦЕЛАЯ запись: по части
 * записи мы всё равно ничего не сможем отдать, и считать её готовностью значило бы крутить
 * цикл впустую до прихода остатка.
 *
 * И четвёртое, раньше всех: своё непрочитанное у транспорта (transport_ops.pending) — остаток
 * после ответа 101 и конец потока ws, о котором сокет уже ничего не скажет. */
int transport_has_data(const struct transport *t) {
    /* Шифрованный поток: расшифрованное и целая запись во входе слоя (trvenc.c) — раньше всего. */
    if (t->enc && tr_venc_pending(t)) return 1;
    if (fr_pending(t)) return 1;
    if (t->link.plain) return 0;
    if (t->link.rx_direct) return tls13_buffered(&t->link.tls) > 0;
    return tls13_has_record(&t->link.tls);
}

void transport_direct(struct transport *t) { t->link.rx_direct = 1; }
int transport_can_direct_tx(const struct transport *t) {
    return t->fr == &tr_tcp && !t->enc && !t->link.plain && !t->link.tx_direct && !t->link.tls.v12 &&
           t->link.tls.post.phase == TLS13_POST_PHASE && !t->link.tls.post.key_update_pending &&
           !t->link.tls.post.write_closed;
}
/* Запись TLS помечается закрытой: ответ на KeyUpdate сервера и close_notify при закрытии половины
 * (tls13_shutdown_write) после перехода не пишутся — запись TLS посреди сырого потока его испортила бы. */
void transport_direct_tx(struct transport *t) {
    t->link.tx_direct = 1;
    t->link.tls.post.write_closed = 1;
}

int transport_aux_fd(const struct transport *t) {
    if (!t->fr || !t->fr->aux_fd) return -1;
    return t->fr->aux_fd(t);
}

int transport_aux_drain(struct transport *t) {
    if (!t->fr || !t->fr->aux_drain) return -1;
    return t->fr->aux_drain(t);
}

size_t transport_aux_pending(const struct transport *t) {
    if (!t->fr || !t->fr->aux_pending) return 0;
    return t->fr->aux_pending(t);
}

void transport_moved(struct transport *t) {
    if (t->fr && t->fr->moved) t->fr->moved(t);
}

void transport_close(struct transport *t) {
    /* Своё транспорт закрывает ПЕРВЫМ, пока связь жива: ws шлёт при закрытии кадр close, как
     * Xray, и шифровать его после tr_link_close было бы нечем. Вторая связь xhttp закрывается
     * ЗДЕСЬ ЖЕ и по тому же доводу (transport_ops.close). Забыть её значило бы утечку ровно вдвое
     * злее обычной: на соединение приходится и лишний дескриптор, и лишний набор контекстов
     * шифра. fr пуст, если открытие не дошло до выбора транспорта — тогда и второй связи не было. */
    if (t->enc) tr_venc_close(t);
    if (t->fr && t->fr->close) t->fr->close(t);
    tr_link_close(&t->link);
}

const char *transport_strerror(int rc) {
    switch (rc) {
        case 0: return "ok";
        case TR_EDNS: return "имя не разрешилось";
        case TR_ESOCK: return "нет сокета";
        case TR_ECONNECT: return "TCP не соединился";
        case TR_EREFUSED: return "TCP: все адреса узла отклонили соединение";
        case TR_EIO: return "обрыв ввода-вывода";
        case TR_ECLOSED: return "сервер закрыл соединение";
        case TR_ENOH2: return "сервер не согласился на HTTP/2 (нужен для grpc и xhttp)";
        case TR_EGRPC: return "поток gRPC в неожиданной форме";
        case TR_ENOH1: return "сервер выбрал не HTTP/1.1 (нужен для ws и httpupgrade)";
        /* Код ответа — в тексте: 404 и 400 почти всегда значат не тот path или host (сервер Xray
         * так отвечает на чужой путь), 403 и 5xx — посредника или CDN перед сервером. */
        case TR_EUPSTATUS: {
            static __thread char why[96];
            snprintf(why, sizeof why, "сервер ответил %d вместо 101 (проверьте path и host)",
                     tr_h1_last_status());
            return why;
        }
        case TR_ENOUPGRADE: return "ответ 101 без Upgrade: websocket";
        case TR_EWSACCEPT: return "ответ 101 с неверным Sec-WebSocket-Accept";
        case TR_EUPTIMEOUT: return "сервер не ответил на запрос Upgrade (таймаут)";
        case TR_EUPTOOBIG: return "ответ на запрос Upgrade не разобрался";
        case TR_EWSFRAME: return "кадр WebSocket не по RFC 6455";
        case TR_EVENC: {
            static __thread char why[128];
            snprintf(why, sizeof why, "VLESS encryption: %s", tr_venc_reason());
            return why;
        }
        case TR_EVENCAUTH: return "VLESS encryption: ключи разошлись с сервером (проверьте строку encryption)";
        case TR_EVENC0RTT: return "VLESS encryption: сервер отклонил билет 0-RTT";
        case H2_EIO: case H2_EPROTO: case H2_ESTATUS:
        case H2_ERESET: case H2_ETOOBIG: case H2_EWINDOW: return h2_strerror(rc);
        case REALITY_EBADKEY: return "pbk или sid не разобрались";
        case REALITY_ECRYPTO: return "сбой криптографии";
        case REALITY_ETOOBIG: return "ClientHello не влез";
        case TLS13_EAUTH: return "AEAD не сошёлся (ключи разъехались)";
        case TLS13_EFINISHED: return "Finished не совпал";
        case TLS13_ENOKEYSHARE: return "ServerHello без key_share";
        case TLS13_EBADSUITE: return "сервер выбрал неподдержанный шифр";
        case TLS13_EBADREC: return "испорченная TLS-запись";
        case TLS13_EECH: return "сервер не принял ECH (ключ ECH в ссылке устарел или сервер его не знает)";
        case ECH_EPARSE: return "ECH: ECHConfigList из ссылки не разобрался";
        case ECH_ENOCONFIG: return "ECH: в ECHConfigList нет записи, которую мы умеем (нужен X25519, HKDF-SHA256, AES-128-GCM или ChaCha20)";
        case ECH_ECRYPTO: return "ECH: сбой криптографии";
        case ECH_ETOOBIG: return "ECH: ClientHello не влез";
        case TLS13_ECLOSED: return "TLS закрыт сервером";
        case TLS13_EIO: return "ошибка чтения TLS";
        /* «Молчит», а не «ошибка»: соединение TCP встало, а на ClientHello ответа нет. Так
         * выглядит блокировка по имени в SNI, лежачий узел и потерянный пакет — то есть
         * причина снаружи движка, и текст обязан отправлять смотреть туда. */
        case TLS13_ETIMEOUT: return "узел не ответил на ClientHello (таймаут)";
        case TLS13_EHS_TIMEOUT: return "узел начал отвечать, но не завершил TLS-рукопожатие (таймаут)";
        /* Причина у отказа проверки одна на код, но РАЗНАЯ по сути — «нечем проверить» это
         * не то же самое, что «проверили и не сошлось». Точный текст приносит tls13.c, и
         * общее слово добавляется здесь, чтобы человек видел, о чём вообще речь. */
        case TLS13_ECERT: {
            static __thread char why[128];
            const char *d = tls13_verify_reason();
            snprintf(why, sizeof why, "сервер не доказал подлинность%s%s",
                     d && d[0] ? ": " : "", d && d[0] ? d : "");
            return why;
        }
        default: return "неизвестная ошибка";
    }
}
