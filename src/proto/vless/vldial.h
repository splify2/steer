/* Дайлер VLESS для стека туннеля (dialer.h). Подробности — в vldial.c. */
#ifndef STEER_VLDIAL_H
#define STEER_VLDIAL_H
#include <stdint.h>
#include "vless.h"
#include "dialer.h"
#include "transport.h"
#include "vision.h"
#include "vless_proto.h"

/* Сессия VLESS на одно соединение клиента: состояние потока и связь с узлом.
 *
 * ПОРЯДОК ПОЛЕЙ НЕ КОСМЕТИКА. Всё, что стек трогает на каждом освобождении слота и при
 * заводе таблицы (dialer_ops.clear), — счётчики, флаги, дескриптор связи — лежит в первых
 * сотнях байт, то есть на одной странице. Буферы TLS внутри связи и буфер сборки датаграммы
 * идут дальше: их страницы берутся только теми соединениями, по которым реально идёт
 * ввод-вывод, как и прежде у `struct sess` в tunnel.c. */
struct vl_sess {
    /* ---- поток: VLESS и Vision ---- */
    uint8_t header_sent;       /* заголовок запроса VLESS уже ушёл узлу */
    uint8_t established;       /* заголовок ответа VLESS снят */
    int16_t tail_error;        /* отказ досылки, замеченный при чтении ответа */
    struct vless_response_stream response;   /* заголовок ответа, пока не снят целиком (vless_response_feed) */
    /* ---- сборка датаграммы UDP (только у потоков UDP) ----
     *
     * VLESS несёт датаграммы потоком: [длина(2)][данные] и снова. Записи TLS про эти
     * границы не знают ничего — датаграмма может приехать двумя записями, а одна запись
     * принести полторы, — поэтому недособранное приходится держать между чтениями.
     *
     * dg_want == 0 означает «ждём длину». lenb хранит первый байт длины, если запись
     * кончилась ровно между двумя байтами длины: случай редкий, но молча теряющий
     * синхронизацию потока навсегда.
     *
     * dg_skip — сколько байт слишком большой датаграммы осталось выбросить. Выбросить её
     * НАДО ЦЕЛИКОМ и точно: оборвав отсчёт, мы приняли бы её хвост за длину следующей. */
    unsigned char lenb, lenb_n;
    uint16_t dg_want, dg_have;
    uint8_t xudp;               /* формат обеих сторон потока, выбран в vl_flow_open */
    uint32_t dg_skip;
    /* Буфер под датаграмму крупнее dg: из кучи, при первой такой датаграмме потока, и обратно
     * при закрытии сессии. Датаграммы до 4 КБ (почти все) собираются в dg и кучи не трогают,
     * поэтому на 320 потоков память растёт только у тех, по кому реально идёт крупное. */
    unsigned char *dgbig;
    /* Остаток крупной датаграммы, не вошедший в окно h2 (vl_write): уйдёт перед следующей записью. */
    unsigned char *utail;
    size_t utail_n, utail_off;
    /* Разобранный UUID узла: нужен один раз на соединение — в заголовке запроса VLESS и
     * при заводе Vision. */
    unsigned char uuid[16];
    struct vision vis;
    /* ---- разбор кадров XUDP (см. xudp_downstream в vldial.c) ----
     * xs — что читаем сейчас (XS_*), xneed — длина метаданных кадра, xdiscard — данные кадра
     * KeepAlive читаются и выбрасываются. Длины двух байт используют lenb/lenb_n, буфер — dg. */
    uint8_t xs, xdiscard;
    uint16_t xneed;
    /* ---- связь с узлом ---- */
    struct transport t;
    unsigned char dg[UDP_DGRAM_MAX];
};

extern const struct dialer_ops vless_dialer;
struct stack_flow_extensions;
const struct stack_flow_extensions *vless_flow_extensions(void);

/* Поднять туннель выхода на пуле узлов pc (src/tunnel/pool.h; узлы — struct vless_node, первый
 * активный — pc->first): проверка узла, которую нельзя отложить до первого соединения, и стек с
 * дайлером VLESS под пулом (pool_run). ready — как у stack_run (stack.h, stack_ready_fn): устройство
 * поднято; up демону говорит пул, модуль — только своё; NULL — ничего. Возвращает код выхода
 * процесса, всегда ненулевой — успешного выхода у цикла нет. */
struct tun_out;
struct pool_cfg;
struct pool_watch_extensions;
int vless_tunnel_run(const struct tun_out *o, const struct pool_cfg *pc,
                     const struct pool_watch_extensions *watch, void (*ready)(void *arg, const char *dev), void *arg);

#endif
