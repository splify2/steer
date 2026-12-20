/* Клиент HTTP/2. У каждого запроса своё состояние потока.
 *
 * Зачем он здесь. Транспорты grpc и xhttp — это не «другой способ упаковать байты», а
 * HTTP/2: сервер ждёт преамбулу, кадры и управление потоком, и без них соединение просто
 * висит. Восемь узлов подписки из двадцати шести говорят по grpc и восемь по xhttp, то
 * есть без HTTP/2 две трети узлов недоступны. Это и есть причина писать его.
 *
 * Чего здесь сознательно НЕТ, и почему это можно:
 *
 *   - распределения запросов по соединениям. Этим занимается trxmux.c,
 *     он же передаёт сюда кадры по номерам потоков и ведёт общее окно.
 *     Отдельные соединения gRPC и XHTTP по-прежнему читаются через h2_read;
 *   - динамической таблицы HPACK на приём. Ограниченный scanner проверяет :status и grpc-status,
 *     статические индексы и длины остальных литералов; известные имена/цифры допускают Huffman.
 *     (Go-сервер пишет так 502, 401, 301 — см. status_huff). Полный HPACK
 *     потребовал бы динамической таблицы, то есть памяти на соединение и кода, который
 *     исполняется один раз за соединение;
 *   - PUSH_PROMISE. Выключается в SETTINGS, поэтому его не может быть;
 *   - приоритетов и TRAILERS. Первое ничего не решает, второе только закрывает поток.
 *
 * Память. По одному такому состоянию на соединение VLESS, а их до 64, поэтому буфера на
 * кадр здесь нет: записи читаются в общий буфер, а между вызовами переносится только то,
 * что нельзя разобрать сразу — обрывок заголовка кадра (9 байт), тело служебного кадра
 * (64) и счётчик непрочитанного тела. 16 КБ на соединение означали бы мегабайт на
 * коробке с пятнадцатью.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/random.h>

#include "h2.h"
#include "tls13.h"

#define FR_DATA          0x00
#define FR_HEADERS       0x01
#define FR_RST_STREAM    0x03
#define FR_SETTINGS      0x04
#define FR_PING          0x06
#define FR_GOAWAY        0x07
#define FR_WINDOW_UPDATE 0x08
#define FR_CONTINUATION  0x09

/* frame_peeked is ABI-existing storage for a contiguous header-block phase. */
#define HP_HAVE 1u
#define HP_CONT 2u
#define HP_END  4u
#define HP_TRAILER 8u

#define FLAG_END_STREAM  0x01
#define FLAG_ACK         0x01
#define FLAG_END_HEADERS 0x04
#define FLAG_PADDED      0x08
#define FLAG_PRIORITY    0x20


/* Наше окно приёма. Большое намеренно: при 65535 по умолчанию каждые 64 КБ загрузки
 * требуют обмена WINDOW_UPDATE, и на канале с задержкой 100 мс это режет скорость до
 * ~5 Мбит независимо от полосы. Мегабайт стоит нам ничего — это лишь разрешение серверу
 * присылать, память под данные мы не держим. */
#include <sys/sysinfo.h>
uint32_t h2_stream_window(void) {
#ifdef H2_TEST_WINDOW
    return H2_TEST_WINDOW;          /* стенды tests/xhttp-mux.py: пороги пополнения не зависят от памяти машины */
#endif
    static uint32_t w;
    uint32_t v = __atomic_load_n(&w, __ATOMIC_RELAXED);
    if (v) return v;
    struct sysinfo si;
    uint64_t ram = sysinfo(&si) == 0 ? (uint64_t)si.totalram * (si.mem_unit ? si.mem_unit : 1) : 0;
    uint64_t x = ram ? ram / 128 : (1u << 20);
    if (x > (4u << 20)) x = 4u << 20;
    if (x < (512u << 10)) x = 512u << 10;
    v = (uint32_t)(x & ~(uint64_t)0xffff);
    __atomic_store_n(&w, v, __ATOMIC_RELAXED);
    return v;
}
uint32_t h2_conn_window(void) { return h2_stream_window() * 16; }
#define OUR_WINDOW       h2_stream_window()
/* Когда пополнять: раз в 32 КБ, а не на каждый кадр. Пополнение на каждый кадр — это
 * лишняя запись TLS на каждые 16 КБ данных, то есть заметный признак в потоке. */
#define WINDOW_REFILL    (32 * 1024)

/* Максимум, который сервер обязан принимать по умолчанию (RFC 7540 §4.2). Больше можно
 * только если сервер сам разрешил в SETTINGS. */
#define DEFAULT_MAX_FRAME 16384

/* Причина последнего конца потока от сервера — для h2_strerror. В потоке: соединители работают
 * параллельно (как и g_last_status ниже). */
static __thread char g_reset_why[64];

static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}
static uint32_t get32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* ---- HPACK на отправку ------------------------------------------------------
 *
 * Только «литеральное поле без индексации»: имя берётся из статической таблицы по
 * индексу, значение едет строкой как есть. Динамической таблицы у нас нет вовсе, и это
 * законно — HPACK разрешает не индексировать ничего. Huffman тоже не применяется: он
 * сэкономил бы десятки байт на соединение и потребовал бы таблицы кодов.
 *
 * Индексы статической таблицы (RFC 7541, приложение A) выписаны числами, потому что
 * таблица неизменна — это часть протокола, а не настройка. */
#define HP_AUTHORITY   1
#define HP_METHOD_GET  2   /* статическая таблица HPACK, RFC 7541 приложение A */
#define HP_METHOD_POST 3
#define HP_PATH        4
#define HP_SCHEME_HTTPS 7
#define HP_CONTENT_TYPE 31
#define HP_REFERER     51
#define HP_USER_AGENT  58
#define HP_ACCEPT      19
#define HP_ACCEPT_LANG 17
#define HP_CACHE_CTRL  24

/* ---- облик браузера для xhttp -------------------------------------------------------
 *
 * ЗАЧЕМ ЭТО ЗДЕСЬ. Транспорт xhttp — это обычный HTTP-запрос к обычному на вид адресу, и
 * ходить по нему полагается тем, кем мы уже притворились в ClientHello, — браузером. Мы же
 * до сих пор слали в КАЖДОМ запросе `te: trailers` и `user-agent: grpc-go/1.60.0`: заголовки
 * gRPC, к xhttp отношения не имеющие.
 *
 * Чем это плохо не в теории. Снято на живой подписке: четыре узла xhttp из четырёх отвечали
 * RST/GOAWAY, притом что Reality нас признавал — то есть сервер наш, а запрос отвергался уже
 * после. Путь у этих узлов вида `/static/v1/cache/<хеш>`, то есть сделан похожим на путь
 * кеша CDN; `grpc-go` в такой не стучится никто, и что-то перед сервером это резало.
 *
 * Набор взят у Xray (transport/internet/splithttp/config.go: GetRequestHeader →
 * TryDefaultHeadersWith(header, "fetch") → applyMasqueradedHeaders(chrome, fetch)) и повторён
 * поимённо. Версия Chrome у Xray считается от даты: 144 на 13.01.2026 плюс единица за 35
 * дней; на сентябрь 2026 это 149. Заголовок sec-ch-ua собран его же правилом — три марки,
 * одна поддельная, перемешанные по номеру версии (seed=149 даёт именно такой порядок).
 *
 * Сами строки (UA_CHROME, UA_CH_CHROME) — в h2.h: тем же обликом представляются и запросы
 * Upgrade у ws и httpupgrade (proto/transport/trupgrade.c), и версия браузера у двух
 * транспортов одного узла расходиться не должна. */

struct wbuf { unsigned char *p; size_t n, cap; };

static void wb(struct wbuf *b, const void *d, size_t n) {
    if (b->n + n <= b->cap) memcpy(b->p + b->n, d, n);
    b->n += n;
}
static void wb8(struct wbuf *b, unsigned v) {
    unsigned char c = (unsigned char)v;
    wb(b, &c, 1);
}

/* Целое HPACK с префиксом в N бит. Нужно и для индексов, и для длин строк: длина пути с
 * набивкой xhttp доходит до тысячи, а в семь бит влезает только 126. */
static void hp_int(struct wbuf *b, unsigned prefix, unsigned bits, uint32_t v) {
    uint32_t max = (1u << bits) - 1;
    if (v < max) { wb8(b, prefix | v); return; }
    wb8(b, prefix | max);
    v -= max;
    while (v >= 128) { wb8(b, (v & 0x7F) | 0x80); v >>= 7; }
    wb8(b, v);
}

static void hp_str(struct wbuf *b, const char *s, size_t n) {
    hp_int(b, 0x00, 7, (uint32_t)n);     /* без Huffman: старший бит нулевой */
    wb(b, s, n);
}

/* Поле с именем из статической таблицы и своим значением. */
static void hp_field(struct wbuf *b, unsigned name_index, const char *value) {
    hp_int(b, 0x00, 4, name_index);      /* 0000 — литерал без индексации */
    hp_str(b, value, strlen(value));
}

/* Поле с именем, которого в таблице нет. */
static void hp_new(struct wbuf *b, const char *name, const char *value) {
    wb8(b, 0x00);
    hp_str(b, name, strlen(name));
    hp_str(b, value, strlen(value));
}

/* Индексированное поле: имя И значение из статической таблицы. */
static void hp_indexed(struct wbuf *b, unsigned index) {
    hp_int(b, 0x80, 7, index);
}

/* ---- кадры ------------------------------------------------------------------ */
static int frame_out(struct h2 *h, unsigned char type, unsigned char flags, uint32_t sid,
                     const unsigned char *body, size_t n) {
    unsigned char hdr[9];
    hdr[0] = (unsigned char)(n >> 16); hdr[1] = (unsigned char)(n >> 8); hdr[2] = (unsigned char)n;
    hdr[3] = type;
    hdr[4] = flags;
    put32(hdr + 5, sid);
    /* Заголовок и тело одной записью: разделение их по записям TLS создаёт узнаваемый
     * рисунок длин (9 + N, 9 + N, …), ради избавления от которого и существует Vision. */
    static __thread unsigned char one[9 + DEFAULT_MAX_FRAME];
    if (n > DEFAULT_MAX_FRAME) return H2_ETOOBIG;
    memcpy(one, hdr, 9);
    if (n) memcpy(one + 9, body, n);
    return h->io.write(h->io.ctx, one, 9 + n);
}

/* Следим за ответом потока: открыт (open_add), закончен (open_end). Номера сверх H2_OPEN_MAX не
 * отслеживаются: вызывающие, ограничивающие их число, до этого не доходят. */
static void open_add(struct h2 *h, uint32_t sid) {
    if (h->open_n < H2_OPEN_MAX) h->open_sid[h->open_n++] = sid;
}

static void open_end(struct h2 *h, uint32_t sid) {
    for (unsigned i = 0; i < h->open_n; i++)
        if (h->open_sid[i] == sid) { h->open_sid[i] = h->open_sid[--h->open_n]; return; }
}

int h2_open_streams(const struct h2 *h) { return h->open_n; }

uint32_t h2_oldest_open(const struct h2 *h) {
    uint32_t m = 0;
    for (unsigned i = 0; i < h->open_n; i++)
        if (!m || h->open_sid[i] < m) m = h->open_sid[i];
    return m;
}

#define H2_PACKET_HEADERS_MAX 9216

static const char *header_value(const struct h2_header *fields, const char *name) {
    for (const struct h2_header *f = fields; f && f->name; f++)
        if (!strcmp(f->name, name)) return f->value;
    return NULL;
}

/* HEADERS одного запроса. Псевдозаголовки обязаны идти первыми и в этом порядке.
 *
 * Вынесено из h2_start потому, что запросов на соединении стало больше одного: packet-up
 * шлёт череду коротких POST, и заголовки для второго и дальше собираются тем же кодом. Два
 * места, собирающих заголовки, однажды разошлись бы — и симптомом был бы не отказ сборки, а
 * сервер, который на первый запрос отвечает, а на второй нет. */
static int put_headers(struct h2 *h, struct wbuf *b, const char *authority,
                       const char *path, const char *content_type, const char *referer,
                       int method, int end_stream, const struct h2_header *headers) {
    const int browser = h->browser;
    /* 4 КБ, а не 2: облик браузера — это дюжина заголовков, и рядом с ними едет Referer с
     * набивкой до 1400 байт. В прежние 2 КБ они вместе не влезали, а отказ по размеру
     * выглядел бы как «узел не работает». Буфер свой на поток, платится он один раз. */
    static __thread unsigned char hb[H2_PACKET_HEADERS_MAX];
    struct wbuf hp = { hb, 0, headers ? sizeof(hb) : 4096 };
    hp_indexed(&hp, method == H2_GET ? HP_METHOD_GET : HP_METHOD_POST);
    hp_indexed(&hp, HP_SCHEME_HTTPS);
    hp_field(&hp, HP_PATH, path);
    hp_field(&hp, HP_AUTHORITY, authority);
    if (content_type) hp_field(&hp, HP_CONTENT_TYPE, content_type);
    if (browser) {
        /* TryDefaultHeadersWith(..., "fetch"). Если User-Agent задан
         * буквально, Xray оставляет только заголовки из конфига и набивку. */
        const char *ua = header_value(headers, "user-agent");
        int chrome = !ua || !strcmp(ua, "chrome");
        int edge = ua && !strcmp(ua, "edge");
        int firefox = ua && !strcmp(ua, "firefox");
        int safari = ua && !strcmp(ua, "safari");
        int defaults = chrome || edge || firefox || safari;
        if (chrome || edge) {
            if (!header_value(headers, "sec-ch-ua")) hp_new(&hp, "sec-ch-ua", edge ? UA_CH_EDGE : UA_CH_CHROME);
            if (!header_value(headers, "sec-ch-ua-mobile")) hp_new(&hp, "sec-ch-ua-mobile", "?0");
            if (!header_value(headers, "sec-ch-ua-platform")) hp_new(&hp, "sec-ch-ua-platform", "\"Windows\"");
        }
        if (defaults && !safari && !header_value(headers, "dnt")) hp_new(&hp, "dnt", "1");
        if (chrome) ua = UA_CHROME;
        else if (edge) ua = UA_EDGE;
        else if (firefox) ua = UA_FIREFOX;
        else if (safari) ua = UA_SAFARI;
        else if (!strcmp(ua, "curl")) ua = UA_CURL;
        else if (!strcmp(ua, "golang")) ua = "Go-http-client/2.0";
        hp_field(&hp, HP_USER_AGENT, ua);
        if (defaults) {
            if (!header_value(headers, "accept")) hp_field(&hp, HP_ACCEPT, "*/*");
            if (!header_value(headers, "sec-fetch-site")) hp_new(&hp, "sec-fetch-site", "same-origin");
            if (!header_value(headers, "sec-fetch-mode")) hp_new(&hp, "sec-fetch-mode", "cors");
            if (!header_value(headers, "sec-fetch-dest")) hp_new(&hp, "sec-fetch-dest", "empty");
        }
        if (referer) hp_field(&hp, HP_REFERER, referer);
        if (defaults) {
            if (!header_value(headers, "accept-language"))
                hp_field(&hp, HP_ACCEPT_LANG, firefox ? "en-US,en;q=0.5" : "en-US,en;q=0.9");
            if (!header_value(headers, "priority")) hp_new(&hp, "priority", firefox ? "u=4" : safari ? "u=3, i" : "u=1, i");
            if (!header_value(headers, "cache-control")) hp_field(&hp, HP_CACHE_CTRL, "no-cache");
            if (!header_value(headers, "pragma")) hp_new(&hp, "pragma", "no-cache");
        }
    } else {
        if (referer) hp_field(&hp, HP_REFERER, referer);
        /* te: trailers — единственный заголовок из «запрещённых для HTTP/2», который
         * разрешён явно, и gRPC его требует. */
        hp_new(&hp, "te", "trailers");
        if (!headers) hp_field(&hp, HP_USER_AGENT, "grpc-go/1.60.0");
    }
    for (const struct h2_header *f = headers; f && f->name; f++)
        if (!browser || strcmp(f->name, "user-agent")) hp_new(&hp, f->name, f->value);
    if (hp.n > hp.cap) return -1;

    /* END_STREAM по требованию вызывающего. У постоянного потока его нет: тело запроса —
     * это канал наверх, и он живёт всё соединение. У GET-запроса скачивания тела нет вовсе,
     * и сервер ждёт закрытия прямо здесь. END_HEADERS ставим всегда: продолжений не бывает,
     * заголовки короткие. */
    unsigned char hdr[9];
    hdr[0] = (unsigned char)(hp.n >> 16); hdr[1] = (unsigned char)(hp.n >> 8);
    hdr[2] = (unsigned char)hp.n;
    hdr[3] = FR_HEADERS;
    hdr[4] = (unsigned char)(FLAG_END_HEADERS | (end_stream ? FLAG_END_STREAM : 0));
    put32(hdr + 5, h->sid);
    wb(b, hdr, 9);
    wb(b, hb, hp.n);
    return 0;
}

static void h2_preface(struct wbuf *b, uint32_t stream_window) {
    /* Преамбула. Байт в байт из RFC 7540 §3.5 — сервер сверяет её дословно. */
    wb(b, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24);

    /* SETTINGS: запретить push (нам он не нужен и только усложнил бы разбор) и объявить
     * своё окно потока. */
    {
        unsigned char s[18];
        s[0] = 0; s[1] = 0x02; put32(s + 2, 0);              /* ENABLE_PUSH = 0 */
        s[6] = 0; s[7] = 0x04; put32(s + 8, stream_window);     /* INITIAL_WINDOW_SIZE */
        s[12] = 0; s[13] = 0x01; put32(s + 14, 0);         /* HEADER_TABLE_SIZE = 0 */
        unsigned char hdr[9] = { 0, 0, 18, FR_SETTINGS, 0, 0, 0, 0, 0 };
        wb(b, hdr, 9);
        wb(b, s, sizeof(s));
    }

    /* Окно СОЕДИНЕНИЯ настройками не задаётся — только этим кадром. Без него сервер
     * пришлёт 65535 байт и остановится, а выглядеть это будет как «скачивание зависает
     * на 64 килобайтах». */
    {
        unsigned char wu[4];
        put32(wu, h2_conn_window() - 65535);
        unsigned char hdr[9] = { 0, 0, 4, FR_WINDOW_UPDATE, 0, 0, 0, 0, 0 };
        wb(b, hdr, 9);
        wb(b, wu, 4);
    }
}

/* Владелец нескольких запросов отправляет преамбулу только один раз.
 * Окно отдельного потока ограничивает память медленного читателя. */
int h2_mux_begin(struct h2 *h, const struct h2_io *io) {
    unsigned char buf[64];
    struct wbuf b = {buf, 0, sizeof buf};
    h2_preface(&b, h2_stream_window());
    *h = (struct h2){.io = *io, .started = 1, .sid = UINT32_MAX,
                     .send_win = 65535, .send_win_conn = 65535, .peer_init_win = 65535};
    return b.n > b.cap ? H2_ETOOBIG : io->write(io->ctx, buf, b.n);
}

int h2_mux_control(struct h2 *h, unsigned type, uint32_t sid, uint32_t value) {
    unsigned char body[8] = {0};
    put32(body, value);
    return frame_out(h, (unsigned char)type, 0, sid, body, type == FR_PING ? 8 : 4);
}

static int start_headers(struct h2 *h, const struct h2_io *io, const char *authority,
                const char *path, const char *content_type, const char *referer,
                int method, int end_stream, int browser, const struct h2_header *headers) {
    memset(h, 0, sizeof(*h));
    h->io = *io;
    h->browser = browser;
    h->sid = 1;                          /* первый поток клиента — всегда первый нечётный */
    h->open_n = 0;
    open_add(h, h->sid);
    h->send_win = 65535;                 /* до SETTINGS сервера — значение по умолчанию */
    h->send_win_conn = 65535;
    h->peer_init_win = 65535;            /* то же умолчание, от него считается сдвиг */

    static __thread unsigned char buf[H2_PACKET_HEADERS_MAX];
    struct wbuf b = { buf, 0, headers ? sizeof(buf) : 4096 };

    h2_preface(&b, OUR_WINDOW);
    if (put_headers(h, &b, authority, path, content_type, referer, method, end_stream, headers) != 0)
        return H2_ETOOBIG;

    if (b.n > b.cap) return H2_ETOOBIG;
    /* Всё одной записью: преамбула, настройки и запрос уезжают вместе, как это делает
     * любой браузер. Порознь они дали бы три записи подряд характерных длин.
     *
     * Ответа НЕ ждём. Сервер пришлёт свои SETTINGS и HEADERS, но ждать их здесь значило
     * бы добавить круг задержки перед первым байтом данных — а данные можно отправлять
     * сразу, HTTP/2 это разрешает. Статус узнаем при первом чтении. */
    h->started = 1;
    return h->io.write(h->io.ctx, buf, b.n);
}

int h2_grpc(struct h2 *h, const struct h2_io *io, const char *authority,
            const char *path, const char *user_agent) {
    const struct h2_header fields[] = {{"user-agent", user_agent}, {NULL, NULL}};
    return start_headers(h, io, authority, path, "application/grpc", NULL, H2_POST, 0, 0, fields);
}

int h2_start_ex(struct h2 *h, const struct h2_io *io, const char *authority,
                const char *path, const char *content_type, const char *referer,
                int method, int end_stream, int browser) {
    return start_headers(h, io, authority, path, content_type, referer, method, end_stream, browser, NULL);
}

int h2_start(struct h2 *h, const struct h2_io *io, const char *authority,
             const char *path, const char *content_type, const char *referer) {
    /* Прежнее поведение слово в слово: POST с открытым телом. Так ходят grpc, xhttp в
     * режиме stream-one и выгружающий поток stream-up. */
    return h2_start_ex(h, io, authority, path, content_type, referer, H2_POST, 0, 0);
}

static int next_headers(struct h2 *h, const char *authority, const char *path,
            const char *content_type, const char *referer, int method,
                        int end_stream, const struct h2_header *headers) {
    if (!h->started) return H2_EPROTO;
    /* После GOAWAY сервер новых потоков не принимает (RFC 9113 §6.8): запрос ушёл бы в пустоту, а
     * ответ на него никогда не пришёл. Отказ сейчас — это переподключение сразу, а не по таймауту. */
    if (h->goaway) {
        snprintf(h->why, sizeof(h->why), "GOAWAY: новых потоков нет");
        snprintf(g_reset_why, sizeof(g_reset_why), "%s", h->why);
        return H2_ERESET;
    }
    if (h->pend_err) return h->pend_err;

    /* Номер растёт на два: у клиента потоки нечётные (RFC 7540 §5.1.1), а переиспользовать
     * номер закрытого потока нельзя — сервер ответит на такое ошибкой соединения, а не
     * потока, и связь оборвётся целиком. */
    h->sid += 2;
    h->frame_ours=(h->frame_sid==h->sid);
    h->frame_peeked &= (unsigned char)~(H2_GRPC_STATUS_OK|H2_GRPC_STATUS_ERROR);
    open_add(h, h->sid);

    /* Состояние ПОТОКА свежее, состояние СОЕДИНЕНИЯ нетронуто. Разница существенная: окно
     * соединения и настройки сервера общие для всех запросов, а окно потока сервер выдаёт
     * заново — начальным значением из его же SETTINGS. Сбросить общее вместе с частным
     * значило бы забыть, сколько нам уже разрешили, и переполнить окно соединения. */
    h->status = 0;
    h->done = 0;
    h->send_win = h->peer_init_win;
    /* Обнуляется долг перед окном ПОТОКА: прежний поток закрыт, растить его окно незачем.
     * recv_credit_conn при этом НЕ трогается — он про соединение, и переходит вместе с ним;
     * обнулить его здесь значило бы не вернуть серверу уже потраченное окно. */
    h->recv_credit = 0;

    /* Столько же, сколько у h2_start_ex: заголовки те же (облик браузера и Referer с
     * набивкой до 1400 байт), и в 2 КБ второй кусок с длинным путём узла не влезал, хотя
     * первый с теми же заголовками уходил. */
    static __thread unsigned char buf[H2_PACKET_HEADERS_MAX];
    struct wbuf b = { buf, 0, headers ? sizeof(buf) : 4096 };
    if (put_headers(h, &b, authority, path, content_type, referer, method, end_stream, headers) != 0)
        return H2_ETOOBIG;
    if (b.n > b.cap) return H2_ETOOBIG;
    return h->io.write(h->io.ctx, buf, b.n);
}

int h2_next(struct h2 *h, const char *authority, const char *path,
            const char *content_type, const char *referer, int method) {
    return next_headers(h, authority, path, content_type, referer, method, 0, NULL);
}

int h2_packet(struct h2 *h, const struct h2_io *io, const char *authority, const char *path,
              const char *referer, int method, int end_stream, const struct h2_header *headers) {
    if (io) return start_headers(h, io, authority, path, NULL, referer, method, end_stream, 1, headers);
    return next_headers(h, authority, path, NULL, referer, method, end_stream, headers);
}

int h2_end_stream(struct h2 *h) {
    if (!h->started) return H2_EPROTO;
    /* Пустой DATA с END_STREAM. Отдельным кадром, а не признаком на последнем куске данных:
     * кусок мог не влезть в окно и уехать по частям, и тогда END_STREAM оказался бы не на
     * последней из них. */
    return frame_out(h, FR_DATA, FLAG_END_STREAM, h->sid, NULL, 0);
}

/* Пополнить окно приёма, если накопилось достаточно. Оба уровня сразу: соединение и
 * поток считаются отдельно, и забыть один — значит остановиться на его пределе. */
static int window_refill(struct h2 *h) {
    unsigned char wu[4];
    /* Порог у каждого уровня СВОЙ, и прибавка тоже: у соединения долг больше, потому что в
     * него входят и кадры закрытых потоков. Прежде оба кадра уходили с одним числом —
     * числом потока, — и окно соединения пополнялось на меньше, чем было потрачено. */
    if (h->recv_credit >= WINDOW_REFILL) {
        put32(wu, (uint32_t)h->recv_credit);
        int rc = frame_out(h, FR_WINDOW_UPDATE, 0, h->sid, wu, 4);
        if (rc) return rc;
        h->recv_credit = 0;
    }
    if (h->recv_credit_conn >= WINDOW_REFILL) {
        put32(wu, (uint32_t)h->recv_credit_conn);
        int rc = frame_out(h, FR_WINDOW_UPDATE, 0, 0, wu, 4);
        if (rc) return rc;
        h->recv_credit_conn = 0;
    }
    return 0;
}

/* Имя кода ошибки HTTP/2 (RFC 9113 §7) — для причины в журнале. «Поток закрыт сервером» без кода
 * не отличает отмену (CANCEL: сервер закончил обработчик) от FLOW_CONTROL_ERROR (мы вышли за окно) и
 * от ENHANCE_YOUR_CALM (слишком частые PING) — а это три разных разговора с владельцем узла. */
static const char *h2_err_name(uint32_t code) {
    static const char *const n[] = {
        "NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT",
        "STREAM_CLOSED", "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR",
        "CONNECT_ERROR", "ENHANCE_YOUR_CALM", "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED",
    };
    return code < sizeof(n) / sizeof(n[0]) ? n[code] : "неизвестный код";
}

/* Запомнить, чем кончился поток, и вернуть H2_ERESET. Текст — в состоянии соединения, а не в
 * переменной потока: между обнаружением конца и возвратом его вызывающему могут пройти чтения
 * других соединений того же потока цикла. */
static int h2_reset(struct h2 *h, const char *what, uint32_t code) {
    snprintf(h->why, sizeof(h->why), "%s %s", what, h2_err_name(code));
    return H2_ERESET;
}

/* Разобрать служебный кадр, тело которого собрано целиком. */
static int ctl_handle(struct h2 *h) {
    switch (h->frame_type) {
        case FR_SETTINGS:
            if (h->frame_flags & FLAG_ACK) return 0;
            /* Настройки сервера, которые нас касаются. INITIAL_WINDOW_SIZE меняет окно
             * ОТПРАВКИ уже открытого потока на разницу — так требует RFC 7540 §6.9.2, и
             * без этого мы либо не используем данное нам окно, либо переполняем его. */
            for (size_t i = 0; i + 6 <= h->ctl_n; i += 6) {
                unsigned id = ((unsigned)h->ctl[i] << 8) | h->ctl[i + 1];
                uint32_t v = get32(h->ctl + i + 2);
                /* MAX_FRAME_SIZE сервера сознательно не читается: по RFC он не может быть
                 * меньше 16384, а больше нам не нужно — крупные кадры не дают ничего,
                 * зато потребовали бы буфер под них на каждое соединение. Мы всегда
                 * отправляем не больше 16384, и это законно при любых его настройках. */
                if (id == 0x04) {
                    /* Окно ПОТОКА сдвигается на разницу; окно соединения настройками не
                     * меняется вовсе — только кадром WINDOW_UPDATE.
                     *
                     * Разница считается с ПРЕДЫДУЩИМ значением, а не с 65535 (RFC 7540
                     * §6.9.2): вторые такие же SETTINGS применяли сдвиг ещё раз, и окно
                     * уезжало на величину, которой сервер не давал. */
                    if (v > 0x7FFFFFFFu) return H2_ERESET;
                    int64_t w = (int64_t)h->send_win + ((int64_t)v - h->peer_init_win);
                    if (w > 0x7FFFFFFF || w < -0x7FFFFFFF) return H2_ERESET;
                    h->send_win = (int32_t)w;
                    h->peer_init_win = (int32_t)v;
                }
            }
            h->ctl_n = 0;
            if (h->frame_left) return 0;  /* ответ один на все части SETTINGS */
            return frame_out(h, FR_SETTINGS, FLAG_ACK, 0, NULL, 0);

        case FR_PING:
            if (h->frame_flags & FLAG_ACK) return 0;
            /* Ответить обязательно: сервер шлёт PING как keep-alive и молчание считает
             * мёртвым соединением. Xray ставит период по образцу Chrome. */
            return frame_out(h, FR_PING, FLAG_ACK, 0, h->ctl, h->ctl_n);

        case FR_WINDOW_UPDATE: {
            int32_t inc = (int32_t)(get32(h->ctl) & 0x7FFFFFFF);
            /* Предел 2^31-1 обязателен (RFC 7540 §6.9.1), и это не педантизм: прибавление
             * без проверки — знаковое переполнение, то есть неопределённое поведение, а на
             * практике окно уходит в МИНУС и больше не возвращается. Дальше h2_write
             * навсегда отвечает H2_EWINDOW, и отправка наверх по этому соединению встаёт
             * насмерть — от сервера для этого достаточно нескольких WINDOW_UPDATE,
             * близких к 0x7FFFFFFF. Превышение предела RFC велит считать ошибкой потока,
             * поэтому рвём соединение, а не подрезаем окно молча: подрезанное окно
             * разошлось бы с тем, что считает сервер, и встало бы всё равно — но уже
             * непонятно почему. */
            /* Три адресата, а не два. Кадр на закрытый поток прежнего куска (packet-up) приходит с
             * его номером, а «не наш» прежде значило «окно соединения»: прибавка чужого потока
             * раздувала общее окно, и мы отправляли больше, чем сервер разрешил, — сервер отвечал
             * FLOW_CONTROL_ERROR и рвал соединение целиком. Закрытому потоку окно уже не нужно
             * (RFC 9113 §6.9: кадр на закрытый поток игнорируется). */
            if (h->frame_sid != 0 && !h->frame_ours) return 0;
            if (!inc) return H2_EPROTO;
            int64_t w = (int64_t)(h->frame_ours ? h->send_win : h->send_win_conn) + inc;
            if (w > 0x7FFFFFFF) return h2_reset(h, "окно за пределом,", 3);
            if (h->frame_ours) h->send_win = (int32_t)w;
            else h->send_win_conn = (int32_t)w;
            return 0;
        }

        case FR_RST_STREAM: {
            unsigned before = h->open_n;
            open_end(h, h->frame_sid);
            /* Сброс ЗАКРЫТОГО потока — не наш конец. Go-сервер шлёт RST_STREAM(NO_ERROR) на
             * поток, обработчик которого уже отработал, и у packet-up он приходит по прежнему
             * куску, когда открыт следующий. Раньше такой кадр рвал всё соединение. */
            uint32_t code = get32(h->ctl);
            if (!h->frame_ours && (!code || before == h->open_n)) return 0;
            return h2_reset(h, "RST_STREAM", code);
        }

        case FR_GOAWAY: {
            /* Номер потока у GOAWAY всегда нулевой: это конец СОЕДИНЕНИЯ, чужим он не бывает.
             * Новых потоков по нему сервер не примет — это запоминается (h2_next откажет), — но
             * текущий НЕ обязательно погиб: last_stream_id говорит, до какого номера сервер
             * довёл дело (RFC 9113 §6.8). Go-сервер закрывает так соединение милосердно:
             * сначала GOAWAY с последним возможным номером и NO_ERROR, потом PING и второй GOAWAY
             * уже с настоящим, а идущие потоки дослуживает. Рвать поток на первом кадре значило
             * бросить закачку, которую сервер собирался доотдать. Рвём, когда потоку конец
             * объявлен всерьёз: код не NO_ERROR (ENHANCE_YOUR_CALM, PROTOCOL_ERROR… — сервер
             * закроет соединение сразу) или наш номер больше last_stream_id (до него не дошли). */
            uint32_t last = get32(h->ctl) & 0x7FFFFFFFu;
            uint32_t code = get32(h->ctl + 4);
            h->goaway = 1;
            if (code != 0) return h2_reset(h, "GOAWAY", code);
            if (h->sid > last) {
                snprintf(h->why, sizeof(h->why), "GOAWAY: поток не принят");
                return H2_ERESET;
            }
            return 0;
        }
    }
    return 0;
}

/* Bounded response status scanner: malformed/unsupported prefixes fail closed.
 * Header blocks may span arbitrary transport reads and CONTINUATION frames. */
/* Код последнего чужого статуса — для объяснения отказа. В потоке: соединители работают
 * параллельно, и общий на всех перетирался бы. */
static __thread int g_last_status;

/* Три цифры статуса, записанные кодом Хаффмана HPACK (RFC 7541, приложение B). Go-сервер
 * (Xray) кодирует значение так всякий раз, когда это короче: «502», «401», «301» — два байта
 * вместо трёх. Без этого разбора статус такого ответа оставался -1, и отказ сервера выглядел
 * не отказом, а ответом без данных.
 *
 * Нужны только цифры: у «0», «1», «2» пятибитные коды 00000…00010, у «3»…«9» шестибитные
 * 011001…011111. Любой другой символ значит, что это не код ответа, — тогда -1. После трёх
 * цифр допускается только набивка единицами короче байта (§5.2). */
static int digits_huff(const unsigned char *p, size_t n,int digits) {
    uint32_t acc = 0;
    unsigned bits = 0;
    size_t i = 0;
    int v = 0;
    for (int d = 0; d < digits; d++) {
        while (bits < 6 && i < n) { acc = (acc << 8) | p[i++]; bits += 8; }
        if (bits < 5) return -1;
        unsigned c5 = (acc >> (bits - 5)) & 0x1F;
        if (c5 <= 2) { v = v * 10 + (int)c5; bits -= 5; }
        else {
            if (bits < 6) return -1;
            unsigned c6 = (acc >> (bits - 6)) & 0x3F;
            if (c6 < 0x19 || c6 > 0x1f) return -1;
            v = v * 10 + (int)(c6 - 0x19 + 3);
            bits -= 6;
        }
        acc &= (1u << bits) - 1;
    }
    if (i != n || bits >= 8 || acc != (1u << bits) - 1) return -1;
    return v;
}
static int status_huff(const unsigned char *p,size_t n){return digits_huff(p,n,3);}

#include "h2status.h"
static int header_finish(struct h2 *h) {
    if(!(h->frame_flags & FLAG_END_HEADERS)) {h->frame_peeked|=HP_CONT;return 0;}
    if(!status_complete(h) || !(h->frame_peeked & (HP_HAVE|HP_TRAILER)))return H2_EPROTO;
    h->frame_peeked &= (unsigned char)~HP_CONT;
    if(h->frame_peeked & HP_END) {
        if(h->frame_ours && h->status<200)return H2_EPROTO;
        open_end(h,h->frame_sid);if(h->frame_ours)h->done=1;
    }
    return 0;
}

/* Остановить разбор записи отказом rc. Если данные этого вызова уже лежат в out, они ОТДАЮТСЯ, а
 * отказ откладывается до следующего вызова (pend_err в h2.h): возврат кода выбрасывал их вместе с
 * записью, потому что вызывающие смотрят на код раньше, чем на got. */
#define H2_STOP(code) do { int e_ = (code); if (*got) { h->pend_err = e_; goto deliver; } return e_; } while (0)

static int h2_read_in(struct h2 *h, unsigned char *out, size_t cap, size_t *got,
                      const unsigned char *frame, size_t avail) {
    *got = 0;
    if (!h->started) return H2_EPROTO;
    if (h->pend_err) {
        int e = h->pend_err;
        h->pend_err = 0;
        if(!h->done)h->done=2;       /* Preserve an independently observed END_STREAM. */
        return e;
    }
    if (h->done) return H2_ERESET;
    /* Договор проверяется ДО чтения. Отказ посреди кадра (ниже) выбрасывал уже прочитанную
     * запись вместе с хвостом, а счётчик тела оставался — и следующий кадр читался как
     * продолжение прежнего. Отказ здесь не трогает ни сети, ни состояния. */
    if (cap < H2_MIN_READ_CAP) return H2_ETOOBIG;

    /* Общий буфер на всех: разбор идёт в один поток, и держать по 16 КБ на соединение
     * значило бы мегабайт там, где хватает одного буфера. */
    int rc;
    const unsigned char *rec = frame;
    if (!frame) {
        static __thread unsigned char buf[TLS13_MAX_PLAIN + sizeof(h->pend)];
        rec = buf;
        avail = h->pend_n;
        if (avail) memcpy(buf, h->pend, avail);
        h->pend_n = 0;
        size_t r = 0;
        rc = h->io.read(h->io.ctx, buf + avail, sizeof buf - avail, &r);
        if (rc) return rc;
        avail += r;
    }

    size_t p = 0;
    while (p < avail) {
        if (h->frame_left) {
            if (h->pad_wait) {
                /* Байт длины набивки. Набивка вместе с приоритетом обязана уместиться в
                 * остаток кадра, иначе это ошибка протокола (RFC 7540 §6.1), а не повод
                 * читать за край. */
                h->pad_wait = 0;
                if ((uint32_t)rec[p] + h->skip_left > h->frame_left - 1) H2_STOP(H2_EPROTO);
                h->pad_left = rec[p];
                if (h->frame_type == FR_DATA) {
                    h->recv_credit_conn += 1;
                    if (h->frame_ours) h->recv_credit += 1;
                }
                p++;
                h->frame_left--;
            }
            if (h->skip_left) {
                /* Приоритет HEADERS: пять байт, которые нам ни к чему. Не доехали целиком —
                 * остаток пропустится в следующей записи, а take ниже выйдет нулём. */
                size_t sk = h->skip_left < avail - p ? h->skip_left : avail - p;
                h->skip_left = (unsigned char)(h->skip_left - sk);
                p += sk;
                h->frame_left -= (uint32_t)sk;
            }
            size_t take = h->frame_left < avail - p ? h->frame_left : avail - p;
            /* Содержимое — то, что до набивки; сама набивка только пропускается. Когда граница
             * записи прошла внутри набивки, frame_left уже меньше pad_left: содержимого не
             * осталось вовсе, и беззнаковая разность ушла бы через ноль — остаток набивки
             * попал бы в тело. */
            size_t body = h->frame_left > h->pad_left ? h->frame_left - h->pad_left : 0;
            size_t real = take < body ? take : body;
            if (h->frame_type == FR_DATA) {
                /* Окну СОЕДИНЕНИЯ байты зачитываются всегда, даже когда кадр пришёл от уже
                 * закрытого потока прежнего куска: из общего окна они вычтены, и вернуть их
                 * обязаны мы. Раньше такой кадр не считался нигде — он попадал в ветку
                 * служебных, где его тело копировалось в h->ctl и выбрасывалось.
                 *
                 * Зачитывается и набивка: окно тратит весь кадр (RFC 7540 §6.9.1). */
                h->recv_credit_conn += (int32_t)take;
                if (h->frame_ours) {
                    if (h->status != 200) H2_STOP(H2_EPROTO);
                    if (*got + real > cap) H2_STOP(H2_ETOOBIG);
                    memcpy(out + *got, rec + p, real);
                    *got += real;
                    h->recv_credit += (int32_t)take;
                }
            } else if (h->frame_type == FR_HEADERS || h->frame_type == FR_CONTINUATION) {
                rc=status_append(h,rec+p,real);if(rc)H2_STOP(rc);
            } else {
                /* Служебный кадр: собираем тело, пока влезает. Не влезло — значит это
                 * SETTINGS с десятком настроек, из которых нас интересуют первые. */
                /* SETTINGS может быть длиннее ctl. Разбираем полными шестёрками. */
                if (h->frame_type == FR_SETTINGS) {
                    size_t batch = sizeof(h->ctl) / 6 * 6;
                    if (take > batch - h->ctl_n) take = batch - h->ctl_n;
                }
                size_t room = sizeof(h->ctl) - h->ctl_n;
                size_t cp = take < room ? take : room;
                if (cp) memcpy(h->ctl + h->ctl_n, rec + p, cp);
                h->ctl_n = (unsigned char)(h->ctl_n + cp);
            }
            p += take;
            h->frame_left -= (uint32_t)take;
            if (h->frame_left && h->frame_type == FR_SETTINGS && h->ctl_n == sizeof(h->ctl) / 6 * 6) {
                rc = ctl_handle(h);
                if (rc) H2_STOP(rc);
            }
            if (h->frame_left == 0) {
                if(h->frame_type==FR_HEADERS||h->frame_type==FR_CONTINUATION) {
                    rc=header_finish(h);if(rc)H2_STOP(rc);
                } else if (h->frame_type != FR_DATA) {
                    rc = ctl_handle(h);
                    if (rc) H2_STOP(rc);
                }
                if ((h->frame_flags & FLAG_END_STREAM) &&
                    h->frame_type == FR_DATA) {
                    open_end(h, h->frame_sid);
                    if (h->frame_ours) h->done = 1;
                }
                h->frame_type = 0xFF;
            }
            continue;
        }

        if (avail - p < 9) {
            /* Заголовок кадра разорван границей записи. Девять байт — весь перенос
             * состояния, который для этого нужен. */
            h->pend_n = avail - p;
            memcpy(h->pend, rec + p, h->pend_n);
            break;
        }

        uint32_t len = ((uint32_t)rec[p] << 16) | ((uint32_t)rec[p + 1] << 8) | rec[p + 2];
        unsigned char next_type=rec[p+3];
        uint32_t next_sid=get32(rec+p+5)&0x7fffffff;
        int continuing=(h->frame_peeked & HP_CONT)!=0;
        if(continuing && (next_type!=FR_CONTINUATION||next_sid!=h->frame_sid))H2_STOP(H2_EPROTO);
        if(!continuing && next_type==FR_CONTINUATION)H2_STOP(H2_EPROTO);
        h->frame_type = next_type;
        h->frame_flags = rec[p + 4];
        uint32_t sid = next_sid;
        /* Проверяем заголовок до ожидания тела и изменения окон. */
        if (len > DEFAULT_MAX_FRAME ||
            (next_type == FR_DATA && !sid) ||
            (next_type == FR_SETTINGS && (sid || len % 6 || ((h->frame_flags & FLAG_ACK) && len))) ||
            (next_type == FR_WINDOW_UPDATE && len != 4) ||
            (next_type == FR_RST_STREAM && (!sid || len != 4)) ||
            (next_type == FR_PING && (sid || len != 8)) ||
            (next_type == FR_GOAWAY && (sid || len < 8))) H2_STOP(H2_EPROTO);
        /* «Наш» — только ТЕКУЩИЙ поток. У packet-up позади остаются закрытые потоки
         * прежних кусков, и сервер вправе досылать по ним HEADERS и END_STREAM уже после
         * того, как мы открыли следующий. Такие кадры считаются в окно соединения (это
         * делает общий разбор ниже) и отбрасываются: их содержимое — пустой ответ 200 на
         * выгрузку, читать в нём нечего. */
        h->frame_ours = (sid == h->sid);
        if(h->frame_ours && h->done && (h->frame_type==FR_DATA || h->frame_type==FR_HEADERS))H2_STOP(H2_EPROTO);
        if (h->frame_type == FR_DATA && h->frame_ours && h->status != 200) {
            /* HEADERS и тело ошибки могут прийти в одной записи TLS.
             * Сохраняем код ответа, как при раздельном чтении. */
            if (h->status >= 200) goto deliver;
            H2_STOP(H2_EPROTO);
        }
        h->frame_sid = sid;
        if(!continuing) {
            h->frame_peeked &= H2_GRPC_STATUS_OK|H2_GRPC_STATUS_ERROR;h->ctl_n=0;
            if(h->frame_type==FR_HEADERS) {
                if(!sid)H2_STOP(H2_EPROTO);
                if(h->frame_flags & FLAG_END_STREAM)h->frame_peeked|=HP_END;
                if(h->frame_ours && h->status>=200)h->frame_peeked|=HP_TRAILER;
            }
        }
        h->frame_left = len;
        p += 9;
        h->pad_left = 0;
        h->pad_wait = 0;
        h->skip_left = 0;
        if (h->frame_type == FR_DATA || h->frame_type == FR_HEADERS) {
            h->pad_wait = (h->frame_flags & FLAG_PADDED) != 0;
            if (h->frame_type == FR_HEADERS && (h->frame_flags & FLAG_PRIORITY))
                h->skip_left = 5;
            if (h->pad_wait + h->skip_left > len) H2_STOP(H2_EPROTO);
        }

        /* Кадр без тела обрабатывается сразу: цикл выше ждёт байт, которых не будет. */
        if (len == 0) {
            if(h->frame_type==FR_HEADERS||h->frame_type==FR_CONTINUATION) {
                rc=header_finish(h);if(rc)H2_STOP(rc);
            } else if (h->frame_type != FR_DATA) {
                rc = ctl_handle(h);
                if (rc) H2_STOP(rc);
            }
            if ((h->frame_flags & FLAG_END_STREAM) &&
                h->frame_type == FR_DATA) {
                open_end(h, h->frame_sid);
                if (h->frame_ours) h->done = 1;
            }
            h->frame_type = 0xFF;
        }
    }

deliver:
    if (h->status >= 200 && h->status != 200) { g_last_status = h->status; return H2_ESTATUS; }
    if (h->old_status) { g_last_status = h->old_status; return H2_ESTATUS; }
    /* Поток закончен отказом, который ждёт следующего вызова: растить его окно незачем. */
    /* При разделении потоков кредит возвращает владелец, когда потребитель
     * забрал данные. Чужой поток не может распоряжаться общим окном. */
    if (h->pend_err || frame) return 0;
    rc = window_refill(h);
    /* Сокет мог закрыться сразу после ответа. Уже принятые DATA отдаём
     * на тех же условиях, что и при RST_STREAM в конце записи. */
    if (rc) H2_STOP(rc);
    /* Ноль байт — это законный результат: в записи мог приехать только PING или SETTINGS.
     * Возвращать при этом ошибку значило бы рвать рабочее соединение из-за служебного
     * кадра, а закрытие — потерять его. Вызывающий обязан отличать «нечего отдать» от
     * «конец потока», и именно поэтому конец приходит кодом, а не нулём. */
    return 0;
}

int h2_mux_feed(struct h2 *h, const unsigned char *frame, size_t len,
                unsigned char *out, size_t *got) {
    return h2_read_in(h, out, H2_MIN_READ_CAP, got, frame, len);
}

void h2_restore_error(int status, const char *why) {
    g_last_status = status;
    snprintf(g_reset_why, sizeof g_reset_why, "%s", why);
}

int h2_read(struct h2 *h, unsigned char *out, size_t cap, size_t *got) {
    int rc = h2_read_in(h, out, cap, got, NULL, 0);
    if (rc == H2_ERESET) snprintf(g_reset_why, sizeof(g_reset_why), "%s", h->why[0] ? h->why : "конец потока");
    return rc;
}

/* Отправить данные ЦЕЛИКОМ или не отправлять вовсе.
 *
 * «Или ничего» — не упрощение, а единственный вариант без буфера. Выше нас лежит Vision,
 * и половина кадра, ушедшая в сеть, ломает поток безвозвратно. Значит либо мы держим
 * недоотправленный остаток у себя (16 КБ на каждое из 64 соединений), либо не отправляем
 * ничего и говорим об этом вызывающему.
 *
 * Второе к тому же честнее по отношению к TCP: закрытое окно означает, что сервер не
 * успевает, и правильная реакция — НЕ подтверждать пакет клиенту. Клиент повторит его
 * сам, ровно так, как повёл бы себя при потере, а память под это не нужна вовсе. Именно
 * поэтому здесь нет ни ожидания окна, ни чтения: и то и другое означало бы, что кто-то
 * должен куда-то деть уже прочитанные данные. */
int h2_write(struct h2 *h, const unsigned char *d, size_t n) {
    if (!h->started) return H2_EPROTO;
    /* Сравнение ЗНАКОВОЕ. send_win/send_win_conn — int32_t и законно уходят в минус:
     * SETTINGS с INITIAL_WINDOW_SIZE меньше 65535 вычитает разницу из уже выданного
     * окна (RFC 7540 §6.9.2). Приведение к size_t превращало -60000 в 1,8·10^19, и
     * проверка окна не срабатывала никогда — кадр уходил за пределы окна, а сервер
     * отвечал RST_STREAM с FLOW_CONTROL_ERROR. */
    if (n > INT32_MAX) return H2_ETOOBIG;
    if ((int32_t)n > h->send_win || (int32_t)n > h->send_win_conn) return H2_EWINDOW;

    while (n) {
        size_t chunk = n > DEFAULT_MAX_FRAME ? DEFAULT_MAX_FRAME : n;
        int rc = frame_out(h, FR_DATA, 0, h->sid, d, chunk);
        if (rc) return rc;
        h->send_win -= (int32_t)chunk;
        h->send_win_conn -= (int32_t)chunk;
        d += chunk;
        n -= chunk;
    }
    return 0;
}

long h2_room(const struct h2 *h) {
    if (!h->started) return 0;
    int32_t w = h->send_win < h->send_win_conn ? h->send_win : h->send_win_conn;
    return w > 0 ? w : 0;
}

const char *h2_strerror(int rc) {
    switch (rc) {
        case H2_EIO: return "обрыв HTTP/2";
        case H2_EPROTO: return "неожиданный кадр HTTP/2";
        /* КОД НАЗЫВАЕТСЯ, а не прячется за словами «не 200». Разница между 404, 403 и 502
         * — это разница между «путь не тот», «нас не пустили» и «за сервером ничего нет», то
         * есть между тремя совершенно разными разговорами с владельцем узла. Без кода все
         * три выглядели одинаково, и на живом узле пришлось гадать. */
        case H2_ESTATUS: {
            static __thread char st[64];
            if (g_last_status > 0) snprintf(st, sizeof st, "сервер ответил %d, а не 200", g_last_status);
            else                   snprintf(st, sizeof st, "сервер ответил не 200");
            return st;
        }
        case H2_ERESET: {
            static __thread char rs[112];
            if (g_reset_why[0]) snprintf(rs, sizeof rs, "поток закрыт сервером (%s)", g_reset_why);
            else                snprintf(rs, sizeof rs, "поток закрыт сервером (RST/GOAWAY)");
            return rs;
        }
        case H2_ETOOBIG: return "кадр не влез";
        case H2_EWINDOW: return "окно HTTP/2 закрыто";
        default: return "неизвестная ошибка HTTP/2";
    }
}
