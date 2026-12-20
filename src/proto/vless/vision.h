/* XTLS-Vision: кадры с набивкой поверх VLESS. Подробности формата — в vision.c. */
#ifndef STEER_VISION_H
#define STEER_VISION_H
#include <stddef.h>
#include <stdint.h>

#define VISION_CMD_CONTINUE 0
#define VISION_CMD_END      1
#define VISION_CMD_DIRECT   2

/* Больше не возвращается: начало потока копится в rx_pre, и нехватка данных перестала
 * быть ошибкой. Значение оставлено, чтобы старый разбор кода возврата не начал считать
 * -1 чем-то другим. */
#define VISION_EAGAIN (-1)
#define VISION_EPROTO (-2)

struct vision {
    unsigned char uuid[16];
    /* UUID идёт только в первом кадре: он и есть признак начала потока, а повторять его
     * значило бы отдавать наблюдателю неизменную последовательность байт. */
    int need_uuid;
    /* Набивка закончилась и на ОТПРАВКУ. После кадра с командой end сервер перестаёт
     * ждать обёртку, и продолжать её ставить — значит вписывать пять байт заголовка
     * прямо в поток данных. На одном коротком запросе это незаметно (кадр всего один),
     * а на любой передаче побольше ломает выгрузку молча. */
    int sent_end;
    int recv_uuid_seen;      /* UUID в первом кадре от сервера уже снят */
    int recv_done;           /* набивка кончилась — дальше поток как есть */
    /* Сервер прислал команду direct: он переходит на ПРЯМОЕ копирование и дальше пишет в
     * сокет не свои записи TLS, а поток целевого соединения как есть. Это не оптимизация
     * поверх того же формата — это конец нашего TLS в направлении «к нам». Читающая
     * сторона обязана про это узнать, иначе продолжит разбирать чужие записи как свои.
     *
     * Xray включает такой режим, когда видит внутри туннеля TLS 1.3 (см. XtlsFilterTls):
     * то есть на любом https он включается почти сразу. */
    int recv_direct;         /* только после полного DIRECT payload + padding */

    /* Разбор идёт ПОТОКОМ: кадр может приехать несколькими записями TLS, и требовать его
     * целиком значило бы либо держать буфер на 128 КБ на каждое соединение, либо терять
     * данные. Поэтому между вызовами переносятся только счётчики. */
    unsigned char rx_hdr[5];
    unsigned char rx_hdr_n;
    /* Самое начало потока от сервера: 16 байт UUID и 5 байт первого заголовка. Копится
     * ЗДЕСЬ ровно потому же, почему копится rx_hdr, — запись TLS не обязана содержать их
     * целиком. Раньше при нехватке возвращался VISION_EAGAIN, и байты пропадали: у
     * вызывающего для них буфера нет, он их просто отбрасывал. Дальше UUID сравнивался по
     * сдвинутому смещению, не совпадал, разбор решал, что обёртки нет вовсе, и отдавал
     * клиенту служебные байты кадров как данные. Проявлялось не обрывом, а порчей
     * содержимого посреди страницы. */
    unsigned char rx_pre[21];
    unsigned char rx_pre_n;
    uint32_t rx_data_left;   /* сколько осталось от данных текущего кадра */
    uint32_t rx_pad_left;    /* сколько осталось от набивки текущего кадра */
    int rx_end_after;        /* 0 / VISION_CMD_END / VISION_CMD_DIRECT */

    unsigned long sent_frames;

    /* Автомат набивки, как у Xray (proxy.go: XtlsFilterTls, VisionWriter). Выгрузка набивается кадрами
     * continue, пока в ней не появится внутренняя запись данных TLS (17 03 03); с ней уходит direct, если
     * внутри TLS 1.3 (виден по ServerHello в загрузке) и связь умеет писать мимо своего TLS, иначе end.
     * Нетлсовый поток кончает набивку, когда счётчик пакетов фильтра дошёл до одного. */
    int filter_left;          /* пакетов, которые ещё смотрит фильтр (обе стороны), с 8 */
    int is_tls;               /* увиден ClientHello или ServerHello */
    int tls12plus;            /* увиден ServerHello */
    int enable_xtls;          /* внутри TLS 1.3 не с TLS_AES_128_CCM_8: можно direct */
    long sh_left;             /* сколько байт ServerHello ещё смотреть */
    int sent_direct;          /* наш кадр direct ушёл: дальше выгрузка мимо своего TLS */
};

void vision_init(struct vision *v, const unsigned char uuid[16]);
size_t vision_wrap(struct vision *v, const unsigned char *data, size_t n,
                   unsigned char *out, size_t cap);
/* Фильтр TLS одного пакета (выгрузки или уже развёрнутой загрузки). */
void vision_filter(struct vision *v, const unsigned char *b, size_t n);
/* Обернуть запись выгрузки потока TCP по автомату Xray: кадры не больше 8171 байт данных, команда
 * continue / end / direct. can_direct — связь умеет писать мимо своего TLS. Возврат — длина или 0. */
size_t vision_wrap_stream(struct vision *v, const unsigned char *data, size_t n,
                          unsigned char *out, size_t cap, int can_direct);
int vision_unwrap(struct vision *v, const unsigned char *in, size_t n,
                  size_t *consumed, const unsigned char **payload, size_t *payload_n);
#endif
