/* Состояние потока HTTP/2. Зачем и с какими границами — в h2.c. */
#ifndef STEER_H2_H
#define STEER_H2_H
#include <stdint.h>
#include <stddef.h>

#define H2_EIO      (-50)
#define H2_EPROTO   (-51)   /* кадр, которого здесь быть не может */
#define H2_ESTATUS  (-52)   /* сервер ответил не 200 */
#define H2_ERESET   (-53)   /* RST_STREAM или GOAWAY */
#define H2_ETOOBIG  (-54)
#define H2_EWINDOW  (-55)   /* окно закрыто, а отдать данные некуда */

/* Ввод-вывод под нами. Абстракция, а не прямой вызов tls13_*, потому что транспорт
 * бывает и без TLS (security=none), а HTTP/2 к этому безразличен. */
struct h2_io {
    void *ctx;
    int (*write)(void *ctx, const unsigned char *d, size_t n);
    int (*read)(void *ctx, unsigned char *d, size_t cap, size_t *got);
};

#define H2_OPEN_MAX 16
#define H2_GRPC_STATUS_OK 16u
#define H2_GRPC_STATUS_ERROR 32u

/* Состояние держится МАЛЕНЬКИМ сознательно: по одному такому на соединение VLESS, а их
 * до 64. Буфера на кадр здесь нет — записи читаются в общий буфер, а через вызовы
 * переносится только то, что нельзя разобрать сразу: обрывок заголовка кадра и счётчик
 * непрочитанного тела. 16 КБ на соединение × 64 — это мегабайт на коробке с 15. */
struct h2 {
    struct h2_io io;
    int started;
    int status;                 /* validated HTTP status,0 until complete */
    int done;                   /* 1 END_STREAM received,2 terminal error (both truthy) */
    /* Отказ сервера на ПРЕЖНЕМ потоке этого соединения: код не-200 из HEADERS потока, который
     * уже не текущий. Так бывает только у packet-up — ответ на кусок приходит, когда открыт
     * следующий, — и без этого поля отказ терялся: кадр «не наш» и не разбирался (I-219).
     * h2_next его НЕ сбрасывает: отказанный кусок уже потерян, и поток VLESS за ним цел
     * не будет. 0 — отказа не видели. */
    int old_status;
    unsigned char frame_peeked; /* private header-block phase + validated gRPC trailer flags */

    /* Обрывок заголовка кадра, не поместившийся в прошлую запись. */
    unsigned char pend[9];
    size_t pend_n;

    /* Текущий кадр: сколько тела осталось и что это за кадр. */
    uint32_t frame_left;
    unsigned char frame_type;
    unsigned char frame_flags;
    int frame_ours;             /* тело этого кадра адресовано нашему потоку */
    uint32_t frame_sid;         /* поток кадра: 0 — соединение, h->sid — наш, иное — уже закрытый */
    /* Конец, о котором h2_read узнал, УЖЕ набрав данные в этом же вызове: RST_STREAM, GOAWAY,
     * разбор которого вернул отказ. Данные при этом отдаются (код 0), а сам отказ — следующим
     * вызовом. Иначе вызывающий видел только отказ, а прочитанное выбрасывалось: последний кусок
     * ответа Xray едет в той же записи TLS, что концевые HEADERS и RST_STREAM(NO_ERROR), и при
     * быстром ответе цели (проба узла идёт на 1.1.1.1:80 с «Connection: close») ответ пропадал
     * целиком — «ответа нет: поток закрыт сервером (RST/GOAWAY)» на исправном узле. 0 — нет. */
    int pend_err;
    /* Пришёл GOAWAY (RFC 9113 §6.8): новых потоков на этом соединении сервер не примет, а текущий
     * — если его номер не больше last_stream_id и код NO_ERROR — досылается до конца. */
    unsigned char goaway;
    char why[56];               /* чем кончился поток от сервера: «RST_STREAM CANCEL», «GOAWAY NO_ERROR»… */
    /* Обрамление тела DATA и HEADERS, которое данными не является (RFC 7540 §6.1, §6.2):
     * pad_wait — впереди ещё байт длины набивки (PADDED), skip_left — сколько байт
     * приоритета HEADERS осталось пропустить (PRIORITY), pad_left — длина набивки в конце
     * кадра. Переносятся через вызовы: граница записи TLS может пройти где угодно. */
    unsigned char pad_wait;
    unsigned char pad_left;
    unsigned char skip_left;

    /* Тело служебного кадра собирается здесь: WINDOW_UPDATE, SETTINGS, PING и RST надо
     * увидеть ЦЕЛИКОМ, чтобы на них ответить, а границы записи TLS и кадра HTTP/2 не
     * совпадают. Все они короткие — 64 байта хватает на десяток настроек. */
    unsigned char ctl[64];
    unsigned char ctl_n;

    /* Управление потоком. Наше окно приёма пополняется по мере чтения; окно ОТПРАВКИ
     * принадлежит серверу, и переполнить его — значит получить RST_STREAM. */
    /* Сколько прочитано с последнего WINDOW_UPDATE. Счётчиков ДВА, потому что окон приёма
     * два: у потока и у соединения (RFC 7540 §6.9.1). Общий на оба врал в обе стороны.
     *
     * Потоку зачитывается только то, что пришло по ТЕКУЩЕМУ потоку, и h2_next обнуляет этот
     * счётчик: прежний поток закрыт, растить его окно незачем.
     *
     * Соединению — ВСЁ, включая кадры уже закрытых потоков прежних кусков packet-up: байты
     * потрачены из общего окна независимо от того, кому они были адресованы, и вернуть их
     * обязаны мы. Один счётчик на оба уровня терял их дважды: кадр чужого потока не считался
     * вовсе, а h2_next обнулял и то, что уже накопилось. Окно, объявленное серверу,
     * монотонно сходилось к нулю — и он замолкал тем позже, чем окно больше. */
    int32_t recv_credit;
    int32_t recv_credit_conn;
    int32_t send_win;           /* окно потока, которое дал сервер */
    int32_t send_win_conn;      /* окно соединения */
    /* Прошлое значение SETTINGS_INITIAL_WINDOW_SIZE. Нужно, потому что по RFC 7540 §6.9.2
     * окно сдвигается на разницу с ПРЕДЫДУЩИМ значением, а не с 65535: сервер, приславший
     * одинаковые SETTINGS дважды, иначе получал бы сдвиг дважды. Стартовое значение —
     * 65535, его ставит h2_open вместе с окнами. */
    int32_t peer_init_win;

    /* Номер ТЕКУЩЕГО потока. Раньше он был единицей на всё время жизни соединения, и это
     * было правдой ровно до packet-up: там выгрузка идёт чередой коротких запросов, а номер
     * потока HTTP/2 переиспользовать нельзя — он растёт на два (RFC 7540 §5.1.1).
     *
     * В прямом режиме packet-up здесь состояние последнего запроса.
     * При xmux у каждого открытого запроса отдельная struct h2. */
    uint32_t sid;
    /* Потоки, которые мы открыли и ответ на которые не закончился (END_STREAM или RST_STREAM от
     * сервера), по номерам, до H2_OPEN_MAX. packet-up оставляет запрос каждого куска открытым до
     * его 200, и число таких кусков — то, что он обязан ограничивать (см. packet-up в trxhttp.c). */
    uint32_t open_sid[H2_OPEN_MAX];
    unsigned char open_n;

    /* Каким клиентом представляться в заголовках: 0 — gRPC (te: trailers и его User-Agent),
     * 1 — браузер (облик Chrome для xhttp, см. put_headers в h2.c). Живёт в СОСТОЯНИИ, а не
     * в аргументах: у packet-up запросов череда, и передавать признак в каждый значило бы
     * место, где однажды забудут. Ставится один раз при открытии соединения. */
    int browser;
};

/* Облик Chrome в заголовках запроса: xhttp (put_headers в h2.c — там же, откуда набор) и
 * запрос Upgrade у ws и httpupgrade (proto/transport/trupgrade.c). Одно место на оба, чтобы
 * версия браузера у разных транспортов не разошлась.
 *
 * ЧИСЛО ЗАШИТО, А НЕ СЧИТАЕТСЯ ОТ ЧАСОВ. Xray считает версию от даты (common/utils/browser.go:
 * 144 на 13.01.2026 плюс единица за 35 дней, со сдвигом от процессора), но роутер с уехавшими
 * часами (а на роутере без батарейки это обычное дело) представлялся бы тогда Chrome из будущего
 * или из позапрошлого года — приметнее, чем слегка отставшая версия. Обновляется вместе с
 * остальными приметами облика, когда обновляют ClientHello. */
#define UA_CHROME_MAJOR "149"
#define UA_CHROME \
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) " \
    "Chrome/" UA_CHROME_MAJOR ".0.0.0 Safari/537.36"
#define UA_FIREFOX \
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:153.0) Gecko/20100101 Firefox/153.0"
#define UA_EDGE UA_CHROME "Edg/" UA_CHROME_MAJOR ".0.0.0"
#define UA_CH_CHROME \
    "\"Google Chrome\";v=\"" UA_CHROME_MAJOR "\", \"Chromium\";v=\"" UA_CHROME_MAJOR \
    "\", \"Not)A;Brand\";v=\"24\""

#define UA_SAFARI \
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) " \
    "Version/26.6 Safari/605.1.15"
#define UA_CH_EDGE \
    "\"Microsoft Edge\";v=\"" UA_CHROME_MAJOR "\", \"Chromium\";v=\"" UA_CHROME_MAJOR \
    "\", \"Not)A;Brand\";v=\"24\""
#define UA_CURL "curl/8.20.0"

/* Сколько места обязан дать вызывающий h2_read. В одной записи TLS приезжает до 16384
 * байт, и все они могут оказаться телом DATA — плюс перенесённый обрывок заголовка.
 * Меньший буфер означал бы H2_ETOOBIG на совершенно законном кадре. */
#define H2_MIN_READ_CAP (16384 + 16)

/* Метод запроса. GET — только для скачивающего потока xhttp (stream-down): у него нет тела,
 * и сервер отличает выгрузку от загрузки именно методом (hub.go в Xray). */
#define H2_POST 0
#define H2_GET  1

/* Открыть поток: преамбула, SETTINGS, HEADERS. content_type может быть NULL.
 * referer нужен xhttp (в нём едет набивка), gRPC его не посылает. */
int h2_start(struct h2 *h, const struct h2_io *io, const char *authority,
             const char *path, const char *content_type, const char *referer);

/* Постоянный POST gRPC с выбранным User-Agent. */
int h2_grpc(struct h2 *h, const struct h2_io *io, const char *authority,
            const char *path, const char *user_agent);

/* То же, но с выбором метода и с возможностью сразу закрыть свою половину потока.
 * end_stream нужен GET: у него нет тела, и сервер ждёт END_STREAM прямо на HEADERS. */
int h2_start_ex(struct h2 *h, const struct h2_io *io, const char *authority,
                const char *path, const char *content_type, const char *referer,
                int method, int end_stream, int browser);

/* СЛЕДУЮЩИЙ запрос на том же соединении: новый номер потока, свежее состояние потока,
 * настройки и окно соединения не пересылаются. Нужен packet-up, где каждый кусок выгрузки —
 * отдельный запрос POST. Предыдущий поток к этому моменту обязан быть закрыт с нашей
 * стороны (h2_end_stream), иначе сервер увидит два открытых и это будет уже не «череда». */
int h2_next(struct h2 *h, const char *authority, const char *path,
            const char *content_type, const char *referer, int method);

/* Браузерный запрос xhttp: io для первого запроса, NULL для следующего. Список
 * дополнительных полей заканчивается именем NULL. end_stream означает отсутствие DATA. */
struct h2_header { const char *name, *value; };
int h2_packet(struct h2 *h, const struct h2_io *io, const char *authority, const char *path,
              const char *referer, int method, int end_stream, const struct h2_header *headers);

/* Закрыть свою половину текущего потока: пустой DATA с END_STREAM. */
int h2_end_stream(struct h2 *h);

/* Отдать данные одним DATA-кадром (при необходимости несколькими). */
int h2_write(struct h2 *h, const unsigned char *d, size_t n);
/* Потоки, открытые и ещё не отвеченные до конца (см. open_sid). */
int h2_open_streams(const struct h2 *h);
/* Самый старый из них (с наименьшим номером), 0 — если таких нет. */
uint32_t h2_oldest_open(const struct h2 *h);
/* Наибольший n, который h2_write принимает сейчас: меньшее из окон потока и соединения, 0 — если
 * какое-то закрыто (или отрицательно, RFC 7540 §6.9.2). */
long h2_room(const struct h2 *h);

/* Прочитать тело ответа. cap должен быть не меньше максимальной записи TLS: кадр целиком
 * влезает в запись, и тогда за один вызов отдаётся всё, что пришло. */
int h2_read(struct h2 *h, unsigned char *out, size_t cap, size_t *got);

/* Внутренний интерфейс владельца XHTTP. В feed передаётся ровно
 * один кадр с заголовком, out вмещает H2_MIN_READ_CAP. */
/* Окно приёма потока, которое мы объявляем серверу (SETTINGS_INITIAL_WINDOW_SIZE), и окно соединения.
 * Потолок скорости потока — «окно / RTT»: при 64 КиБ общего XHTTP это 10 Мбит/с на 50 мс, при прежнем
 * мегабайте — 168. Клиент Go (x/net/http2, им ходят Xray и mihomo) объявляет 4 МиБ на поток и 1 ГиБ на
 * соединение. Берём 4 МиБ, но не больше 1/128 памяти устройства (на 128 МБ — 1 МиБ, не меньше 512 КиБ):
 * память тратит только медленный читатель — кредит потоку возвращается по мере слива его очереди.
 * Окно соединения — 16 окон потока. */
uint32_t h2_stream_window(void);
uint32_t h2_conn_window(void);
int h2_mux_begin(struct h2 *h, const struct h2_io *io);
int h2_mux_feed(struct h2 *h, const unsigned char *frame, size_t len,
                unsigned char *out, size_t *got);
int h2_mux_control(struct h2 *h, unsigned type, uint32_t sid, uint32_t value);
void h2_restore_error(int status, const char *why);
const char *h2_strerror(int rc);

#endif
