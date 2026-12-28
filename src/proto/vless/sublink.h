/* Ссылка узла в форме Xray: строки ссылки и поля транспорта (sublink.c).
 *
 * Вынесено из разбора подписки VLESS (sub.c), когда тем же полям понадобился второй хозяин — модуль
 * steer-proxy (src/proto/proxy): ссылка trojan:// и JSON vmess:// несут ровно те же поля транспорта и
 * безопасности, что vless:// (type, security, sni, fp, pbk, sid, path, host, serviceName, mode,
 * extra, pcs, vcn, ech, allowInsecure, pqv, headerType), и годность их обязана решаться одним
 * правилом: узел, пригодный у одного протокола и непригодный с тем же транспортом у другого, —
 * это два правила, которые разойдутся. Поэтому файл живёт в libsteer и общий у модулей steer-vless
 * и steer-proxy, как общий у них сам транспорт (src/proto/transport).
 *
 * Узел — struct vless_node: его половина транспорта и безопасности здесь, а VLESS-своё (flow,
 * encryption, UUID) разбирает и проверяет sub.c. Чего здесь нет — подписок целиком (список ссылок,
 * конфиги Xray и sing-box, YAML Clash): это знание VLESS, оно осталось в sub.c.
 *
 * Ни сети, ни криптографии: стенды подписки собирают файл без библиотек. */
#ifndef STEER_SUBLINK_H
#define STEER_SUBLINK_H
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "vless.h"
#include "reality.h"
#include "transport.h"
#include "utf8text.h"

/* ---- строки ссылки -------------------------------------------------------------------------- */

/* Адрес, по которому собеседника не бывает в принципе (0.0.0.0, ::, петля, широковещательный). */
int sl_host_leads_nowhere(const char *h);
/* Имя это (1) или адрес IPv4/IPv6 (0) — строкой, без разрешения имён. */
int sl_host_is_name(const char *h);
void sl_pct_decode(char *s);
void sl_set_field(char *dst, size_t n, const char *src, size_t len);

/* Поле узла, которое не обрезается молча: не влезло — узел помечается (vless_node.trunc_what), и
 * sl_link_usable_pre отвергает его с названием поля и шириной. Обрезанный пароль, путь или SNI —
 * не «длинное имя», а другой ключ: узел шёл на сервер и не работал без слова причины (I-526).
 * Встроенные, а не экспортные: поверх sl_set_field и sl_pct_decode, лишних символов libsteer нет. */
static inline void sl_mark_cut(struct vless_node *n, const char *what, size_t cap) {
    if (!n->trunc_what) { n->trunc_what = what; n->trunc_cap = (uint16_t)(cap - 1); }   /* cap 1 — «без ширины» */
}
static inline void sl_set_nf(struct vless_node *n, const char *what, char *dst, size_t cap,
                             const char *src, size_t len) {
    if (len >= cap) sl_mark_cut(n, what, cap);
    sl_set_field(dst, cap, src, len);
}
#define SL_SET(n, f, v, l) sl_set_nf((n), #f, (n)->f, sizeof((n)->f), (v), (l))
static inline int sl_pct_hex(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Читаем ровно один параметр, в том числе без завершающего нуля.
 * Память нужна только под результат. Возвращаем cap при переполнении,
 * SIZE_MAX при нулевом байте внутри строки. */
static inline size_t sl_pct_copy(char *dst, size_t cap, const char *src, size_t len) {
    if (!cap) return 0;
    size_t off = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = src[i];
        if (c == '%' && len - i >= 3) {
            int hi = sl_pct_hex(src[i+1]), lo = sl_pct_hex(src[i+2]);
            if (hi >= 0 && lo >= 0) {
                c = (unsigned char)((hi << 4) | lo);
                i += 2;
            }
        }
        if (!c || off + 1 == cap) {
            dst[off] = 0;
            return c ? cap : SIZE_MAX;
        }
        dst[off++] = (char)c;
    }
    dst[off] = 0;
    return off;
}
static inline void sl_set_pct_nf(struct vless_node *n, const char *what, char *dst, size_t cap,
                                 const char *src, size_t len) {
    size_t used = sl_pct_copy(dst, cap, src, len);
    if (used == SIZE_MAX) sl_mark_cut(n, "нулевой байт в параметре", 1);
    else if (used >= cap) sl_mark_cut(n, what, cap);
}
#define SL_SET_PCT(n, f, v, l) sl_set_pct_nf((n), #f, (n)->f, sizeof((n)->f), (v), (l))
static inline void sl_lower(char *s) {
    for (; *s; s++) if (*s >= 'A' && *s <= 'Z') *s += 'a' - 'A';
}

/* Имена транспортов ссылок и streamSettings разбираются одинаково. */
static inline void sl_normalize_type(struct vless_node *n) {
    sl_lower(n->type);
    if (!strcmp(n->type, "raw")) strcpy(n->type, "tcp");
    if (!strcmp(n->type, "splithttp")) strcpy(n->type, "xhttp");
    if (!strcmp(n->type, "websocket")) strcpy(n->type, "ws");
}

/* Полные имена uTLS длиннее поля fp. Храним короткое имя того же профиля. */
static inline void sl_set_fp(struct vless_node *n, const char *fp) {
    fp = reality_fp_name(fp);
    sl_set_field(n->fp, sizeof n->fp, fp, strlen(fp));
}

/* Снять с конца строки неполную последовательность UTF-8. */
void sl_utf8_trim_tail(char *s);
/* Значения из ссылки могут содержать произвольные байты. В журнале
 * и JSON показываем одну строку UTF-8, не меняя длины буфера. */
static inline void sl_one_line(char *s) {
    unsigned char *p = (unsigned char *)s;
    while (*p) {
        size_t n = *p < 0x80 ? 1 : utf8_multibyte(p);
        if (!n || *p < 0x20 || *p == 0x7f) { *p++ = '?'; continue; }
        p += n;
    }
}
/* Имя узла: процентная форма, обрезка по буферу без оборванных знаков. */
void sl_set_name(char *dst, size_t n, const char *src);
/* Escape-последовательность строки JSON или YAML в двойных кавычках: p указывает на знак ПОСЛЕ
 * обратной косой черты (текст оканчивается нулём). В out (до 4 байт) пишется UTF-8, в *olen — сколько;
 * возвращается, сколько знаков после косой черты прочитано. \uXXXX с суррогатной парой
 * (\ud83d\udcf1 — эмодзи) даёт один знак, одинокий суррогат — U+FFFD; yaml включает \xXX и
 * \UXXXXXXXX. Непонятая последовательность отдаёт сам знак, как и раньше. */
size_t sl_unescape(const char *p, int yaml, char out[4], size_t *olen);
/* Порт из строки цифр: 1..65535, иначе 0. */
uint16_t sl_port_of(const char *s);
/* UUID (16 байт) из строки: 32 шестнадцатеричных знака, дефисы необязательны (форма vmess id). 0 —
 * разобран, -1 — не UUID. Короткую строку хэшем (как делает VLESS, vless_uuid_form) здесь НЕ
 * выводим: vmess id всегда полный UUID. */
int sl_uuid_parse(const char *s, unsigned char out[16]);
/* 1, true, yes — «включено». */
int sl_truthy(const char *v);
/* Значение параметра в куче, процентная форма раскрыта; NULL — нет памяти. */
char *sl_param_dup(const char *v, size_t vlen);

/* ---- длинные значения и проверка сертификата ------------------------------------------------ */

/* Метки непригодных значений: указатель сравнивается с адресом, поэтому они — одни на libsteer. */
extern const char SL_BAD_PQV[], SL_BAD_PIN[], SL_BAD_ECH[], SL_ECH_DNS[];
#ifdef STEER_NET1_PLUGIN_vless
/* Без копии в программе: net1 сравнивает эту метку по адресу. Наличие проверяет s2pcheck.c. */
__attribute__((weak))
#endif
extern const char SL_FULL[];
/* Общая таблица длинных строк (pqv, encryption, отпечатки): одинаковые значения — один экземпляр. */
const char *sl_intern(const char *v, size_t n);
void sl_set_pqv(struct vless_node *n, const char *v);
/* Отпечатки поля через запятую → n->pcs (spki 0) или n->pks (spki 1), повторы отсеяны; поле, заданное
 * снова, заменяет прежний список. Массив склеивает вызывающий: один вызов на поле (см. sublink.c). */
void sl_add_pins(struct vless_node *n, const char *v, int spki);
void sl_set_vcn(struct vless_node *n, const char *v);
void sl_set_ech(struct vless_node *n, const char *v);
/* SplitHTTPConfig.Build и GetNormalizedScMinPostsIntervalMs в Xray.
 * Для обычного узла не нужны разбор пустого JSON и запись в таблице строк. */
static inline const struct xh_config *sl_xh_defaults(void) {
    static const struct xh_config cfg = {
        .connections = {3, 3}, .requests = {600, 900}, .seconds = {1800, 3000},
        .interval = {30, 30}
    };
    return &cfg;
}

/* xhttp: длина набивки «512» или «50-150» и поле extra ссылки (JSON). */
void sl_pad_range(struct vless_node *n, const char *v);
void sl_post_range(struct vless_node *n, const char *v);
/* 1: значение этой настройки xhttp требует запросов, которых клиент не делает (см. sublink.c). */
int sl_xh_setting_bad(const char *key, const char *val);
/* Для xhttp поле headers несёт проверенные настройки пакетной выгрузки. Строковая форма
 * сохраняет размер vless_node и ABI tr_node. Для ws/httpupgrade headers по-прежнему HTTP. */
/* Как и у двух профилей packet-up, признак хранится в поле headers.
 * Структуры на границе с net1 остаются прежними. */
#define SL_XH_NO_GRPC "#xhttp-no-grpc1\n"
#define SL_XH_PAD_PREFIX "#xhttp-pad1 "
#define SL_XH_SESSION_PREFIX "#xhttp-session1 "
#define SL_XH_QUERY_PREFIX "#xhttp-query1 "
#define SL_XH_HEADERS_PREFIX "#xhttp-header1 "
enum sl_xh_layout { SL_XH_DEFAULT, SL_XH_HEADER, SL_XH_QUERY };
static inline enum sl_xh_layout sl_xh_layout_of(const char *stored) {
    if (stored && !strncmp(stored, SL_XH_SESSION_PREFIX, sizeof(SL_XH_SESSION_PREFIX) - 1)) return SL_XH_QUERY;
    if (stored && !strncmp(stored, SL_XH_QUERY_PREFIX, sizeof(SL_XH_QUERY_PREFIX) - 1)) return SL_XH_QUERY;
    if (stored && !strncmp(stored, SL_XH_HEADERS_PREFIX, sizeof(SL_XH_HEADERS_PREFIX) - 1)) return SL_XH_HEADER;
    return SL_XH_DEFAULT;
}
static inline int xh_header_forbidden(const char *name) {
    const char *const forbidden[] = { "connection", "content-length", "host", "keep-alive",
                                      "proxy-connection", "te", "transfer-encoding", "upgrade" };
    for (size_t i = 0; i < sizeof forbidden / sizeof *forbidden; i++)
        if (!strcmp(name, forbidden[i])) return 1;
    return 0;
}

/* У обычного XHTTP после необязательного признака noGRPCHeader хранятся
 * пары «имя:значение». Имена на проводе HTTP/2 только в нижнем регистре. */
static inline int sl_xh_add_header(struct vless_node *n, const char *name, const char *value) {
    char key[sizeof n->headers];
    int special = sl_xh_layout_of(n->headers) != SL_XH_DEFAULT;
    char extra[sizeof n->headers];
    char *dst = n->headers;
    if (special) {
        strcpy(extra, n->packet_headers ? n->packet_headers : "");
        dst = extra;
    }
    size_t len = strlen(name), used = strlen(dst);
    if (!len || used + len + strlen(value) + 2 >= sizeof n->headers) return -1;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = name[i];
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') &&
            !strchr("!#$%&'*+-.^_`|~", c)) return -1;
        key[i] = (char)c;
    }
    key[len] = 0;
    if (xh_header_forbidden(key)) return -1;
    for (const unsigned char *p = (const unsigned char *)value; *p; p++)
        if (*p < 0x20 || *p == 0x7f) return -1;
    for (const char *p = dst; *p; ) {
        if (!strncmp(p, key, len) && p[len] == ':') return -1;
        p = strchr(p, '\n');
        if (!p) return -1;
        p++;
    }
    memcpy(dst + used, key, len);
    dst[used + len] = ':';
    strcpy(dst + used + len + 1, value);
    strcat(dst, "\n");
    if (special) {
        const char *saved = sl_intern(dst, strlen(dst));
        if (saved == SL_FULL) return -1;
        n->packet_headers = saved;
    }
    return 0;
}

struct sl_xh_headers {
    char session[32], seq[32], uplink[32], padding[32], padding_header[32];
    char alphabet;         /* A, a, m — верхний, нижний, оба регистра, u — UUID */
    unsigned id_len;
    char method, pad_method;  /* g/p — GET/POST, t/x — tokenish/repeat-x */
};
static inline int sl_xh_headers_decode(const char *stored, struct sl_xh_headers *out) {
    char tail;
    enum sl_xh_layout layout = sl_xh_layout_of(stored);
    memset(out, 0, sizeof *out);
    if (layout == SL_XH_DEFAULT) return layout;
    if (layout == SL_XH_QUERY && !strncmp(stored, SL_XH_SESSION_PREFIX, sizeof(SL_XH_SESSION_PREFIX) - 1)) {
        if (sscanf(stored + sizeof(SL_XH_SESSION_PREFIX) - 1, "%c%c%c %2u %31s %31s %31s %c",
                   &out->method, &out->pad_method, &out->alphabet, &out->id_len,
                   out->session, out->seq, out->padding, &tail) != 7 ||
            (out->method != 'g' && out->method != 'p') ||
            (out->pad_method != 't' && out->pad_method != 'x') ||
            !strchr("Aamu", out->alphabet) || out->id_len > 39 ||
            (out->alphabet == 'u') != (out->id_len == 0)) return -1;
        return layout;
    }
    if (layout == SL_XH_QUERY)
        return sscanf(stored + sizeof(SL_XH_QUERY_PREFIX) - 1, "%c %31s %31s %c",
                      &out->pad_method, out->seq, out->padding, &tail) == 3 &&
               (out->pad_method == 't' || out->pad_method == 'x') ? SL_XH_QUERY : -1;
    return sscanf(stored + sizeof(SL_XH_HEADERS_PREFIX) - 1, "%c%c %31s %31s %31s %31s %31s %c",
                  &out->method, &out->pad_method, out->session, out->seq, out->uplink,
                  out->padding, out->padding_header, &tail) == 7 &&
           (out->method == 'g' || out->method == 'p') &&
           (out->pad_method == 't' || out->pad_method == 'x') ? SL_XH_HEADER : -1;
}
void sl_parse_extra(struct vless_node *n, const char *extra);

/* ---- ссылка целиком ------------------------------------------------------------------------- */

/* Свой параметр протокола: 1 — разобран (дальше не смотреть), 0 — не его. */
typedef int (*sl_own_fn)(struct vless_node *n, const char *k, size_t klen, const char *v, size_t vlen);

/* Зона link-local в адресе из ссылки: в URL знак «%» пишется «%25» (RFC 6874), `[fe80::1%25br-lan]`.
 * getaddrinfo ждёт «fe80::1%br-lan», поэтому «%25» перед зоной сворачивается в «%», на месте. Только у
 * адреса с двоеточием: в имени «%25» — процентное кодирование, им занимается sl_pct_decode. Встроенная,
 * а не экспортная функция libsteer: её зовут и ядро, и модуль steer-proxy (pxsub.c), и лишний символ
 * в списке экспорта (build/libsteer.map) ради четырёх строк не нужен. */
static inline void sl_host_zone_decode(char *h) {
    if (!strchr(h, ':')) return;
    char *z = strstr(h, "%25");
    if (z) memmove(z + 1, z + 3, strlen(z + 3) + 1);
}

/* схема://секрет@хост:порт?параметры#имя. Хост — имя, IPv4 или `[IPv6]` (скобки в поле не попадают). Узел обнуляется; секрет (до '@', как есть) ложится в
 * n->uuid, а его начало и длина в ссылке — в *secret и *secret_n (для протокола, которому нужен
 * длиннее поля или раскодированным). Параметры: сначала own (может быть NULL), затем поля
 * транспорта и безопасности (sl_link_param). type по умолчанию — tcp. 0 — разобрана (годность ещё
 * не проверена), -1 — не эта схема или ссылка не разбирается. */
int sl_link_parse(const char *url, const char *scheme, struct vless_node *n, sl_own_fn own,
                  const char **secret, size_t *secret_n);
/* Поле транспорта или безопасности ссылки: 1 — разобрано, 0 — не из них. */
int sl_link_param(struct vless_node *n, const char *k, size_t klen, const char *v, size_t vlen);

/* Годность транспорта и безопасности узла, в две половины — между ними протокол проверяет своё
 * (у VLESS — идентификатор), чтобы порядок причин у VLESS остался прежним. 0 — годен, 1 — нет
 * (причина в skip_reason). pre: значения, которые не разобрались (pqv, отпечатки, ech), tcp
 * headerType=http, обфускация xhttp, проверка сертификата и allowInsecure. post: security,
 * tls без sni, reality без pbk, транспорт и его путь, адрес «отвечать некому», режим xhttp. */
int sl_link_usable_pre(struct vless_node *n);
int sl_link_usable_post(struct vless_node *n);

/* Ключ `insecure` выхода — vless_set_insecure (vless.h): им же решается allowInsecure у узлов
 * протоколов steer-proxy. */

/* ---- причины пропуска ----------------------------------------------------------------------- */

/* Отнести непригодный узел к его причине (группировка по тексту, пример — имя узла или хост:порт). */
void sl_skip_note(struct vless_sub_stats *st, const struct vless_node *n, const char *reason);

/* ---- узел глазами транспорта ---------------------------------------------------------------- */

/* Указатели в узел, без копий. Проверка сертификата — только у security=tls: у reality эти поля
 * ничего не значат. Встроена здесь, а не в sublink.c, чтобы разбору подписки (стенды без
 * транспорта) не тянуть за собой transport.c. */
static inline void sl_tr_node(const struct vless_node *n, struct tr_node *t) {
    t->host = n->host;
    t->port = n->port;
    t->type = n->type;
    t->security = n->security;
    t->sni = n->sni;
    t->fp = n->fp;
    t->fm_hello = n->fm_hello;
    if (!strcmp(n->security, "tls")) t->alpn = n->alpn;
    else t->pbk = n->pbk;
    t->sid = n->sid;
    t->path = n->path;
    t->service = n->service;
    t->mode = n->mode;
    t->pad_from = n->pad_from;
    t->pad_to = n->pad_to;
    t->pad_set = n->pad_set;
    t->post_from = n->post_from;
    t->post_to = n->post_to;
    t->http_host = n->http_host;
    t->headers = n->headers;
    t->pqv = n->pqv;
    int tls = !strcmp(n->security, "tls");
    t->pcs = tls ? n->pcs : NULL;
    t->pks = tls ? n->pks : NULL;
    t->vcn = tls ? n->vcn : NULL;
    t->ech = tls ? n->ech : NULL;
    t->insecure = tls && n->insecure;
    t->encryption = n->encryption;
    t->xh = n->xh;
    t->packet_headers = n->packet_headers;
}

#endif
