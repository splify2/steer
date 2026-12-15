/* Узлы hysteria2 из ссылок, JSON Xray-core и sing-box, YAML Clash и Mihomo (docs/hysteria2.md).
 *
 * ЭТАЛОНЫ. Ссылка — «URI Scheme» документации apernet/hysteria: hysteria2://[auth@]хост[:порт[,порты]]
 * /?sni=&insecure=&pinSHA256=&obfs=salamander&obfs-password=. Ключи up, down, mport и hop-interval
 * в документации эталона нет: их пишут панели и клиенты подписок (v2rayN, NekoBox, Hiddify), и мы
 * читаем их так же — иначе узел с прыжками по портам приходил бы без прыжков и без единой жалобы.
 * Конфиг — Xray-core: outbound protocol «hysteria» (infra/conf/hysteria.go, transport_method.go,
 * transport_finalmask.go, transport_security.go): settings.address/port, streamSettings.
 * hysteriaSettings.auth, tlsSettings.serverName и pinnedPeerCertSha256, finalmask.udp с масками
 * salamander (password) и udphop (remotePorts, interval), finalmask.quicParams.brutalUp/brutalDown.
 * В Xray allowInsecure снят. У него используем отпечаток или проверку цепочки.
 *
 * ЧТО ДЕЛАЕМ С ЧУЖИМ. Ссылки других протоколов считаются («foreign») и не мешают: подписка
 * бывает общая, с VLESS и hysteria2 в одном списке. Узел hysteria2, которого мы не потянем
 * (неизвестный вид obfs, негодный отпечаток), не выбрасывается молча, а идёт в причины пропуска —
 * по тому же приёму, что у подписки VLESS. */
#define _GNU_SOURCE
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <yaml.h>

#include "hy2.h"

/* ---- мелочи ---------------------------------------------------------------------------------- */

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void pct_decode(char *s) {
    char *w = s;
    for (char *r = s; *r; r++) {
        if (*r == '%' && hexv(r[1]) >= 0 && hexv(r[2]) >= 0) {
            *w++ = (char)(hexv(r[1]) * 16 + hexv(r[2]));
            r += 2;
        } else {
            *w++ = *r;
        }
    }
    *w = '\0';
}

/* Отрезать хвост до границы знака UTF-8: строка, обрезанная посреди знака, ломает JSON статуса. */
static void utf8_trim(char *s) {
    size_t n = strlen(s), i = n;
    while (i > 0 && ((unsigned char)s[i - 1] & 0xc0) == 0x80) i--;
    if (i > 0) {
        unsigned char lead = (unsigned char)s[i - 1];
        size_t need = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : lead >= 0xc0 ? 2 : 1;
        if (n - (i - 1) < need) s[i - 1] = '\0';        /* знак оборван — отрезать целиком */
    }
}

static void set_str(char *dst, size_t cap, const char *src, size_t len) {
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
    utf8_trim(dst);
}

/* Поле узла без молчаливой обрезки: не влезло — узел помечается, node_check его отвергнет (hy2wire.h
 * обещает именно это: «пароль длиннее обрезается: узел с таким паролем отвергает разбор»). */
static void set_fld(struct hy2_node *n, const char *what, char *dst, size_t cap, const char *src, size_t len) {
    if (len >= cap && !n->trunc_what) { n->trunc_what = what; n->trunc_cap = (uint16_t)(cap - 1); }
    set_str(dst, cap, src, len);
}

static uint64_t bandwidth(const char *s, double default_mul) {
    while (*s == ' ') s++;
    char *end;
    double v = strtod(s, &end);
    /* !(v > 0), а не v <= 0: «nan» разбирается strtod и на сравнении с нулём ложен в обе стороны,
     * то есть проходил, а приведение NaN к целому не определено (I-543). */
    if (end == s || !(v > 0) || v > 1e300) return 0;   /* «inf» — тоже не скорость */
    while (isspace((unsigned char)*end)) end++;
    double mul = default_mul;
    if (*end) {
        size_t len = strlen(end);
        while (len && isspace((unsigned char)end[len-1])) len--;
        if (len >= 3 && !strncasecmp(end + len - 3, "bps", 3)) len -= 3;
        else if (len && tolower((unsigned char)end[len-1]) == 'b') len--;
        if (!len) mul = 1;
        else if (len != 1) return 0;
        else switch (tolower((unsigned char)*end)) {
        case 'k': mul = 1e3; break;
        case 'm': mul = 1e6; break;
        case 'g': mul = 1e9; break;
        case 't': mul = 1e12; break;
        default: return 0;
        }
    }
    double bps = v * mul / 8.0;
    if (bps > 4e9) bps = 4e9;           /* предел подписки, отдельно от ограничения отправки в ngtcp2 */
    return (uint64_t)bps;
}

uint64_t hy2_parse_bandwidth(const char *s) {
    return bandwidth(s, 1e6);       /* без единицы в ссылках — Мбит/с, в Xray — бит/с */
}

int hy2_parse_ports(const char *s, uint16_t *first, uint16_t *hop, unsigned *hop_n) {
    *hop_n = 0;
    *first = 0;
    unsigned parts = 0, ranges = 0;
    const char *p = s;
    while (*p) {
        char *e;
        long a = strtol(p, &e, 10);
        if (e == p || a < 1 || a > 65535) return -1;
        long b = a;
        if (*e == '-') {
            const char *q = e + 1;
            b = strtol(q, &e, 10);
            if (e == q || b < a || b > 65535) return -1;
        }
        if (*e && (*e != ',' || !e[1])) return -1;
        if (!parts) *first = (uint16_t)a;
        parts++;
        /* Диапазонов в списке портов — не больше HY2_HOP_RANGES (8): они лежат в самой записи
         * узла и в настройках соединения QUIC (QC_HOP_RANGES), а порт прыжка выбирается по
         * случайному числу из всех. У панелей и эталона — один-два диапазона. -2 — «слишком
         * много», вызывающий называет число. */
        if (ranges >= HY2_HOP_RANGES) return -2;
        hop[2 * ranges] = (uint16_t)a;
        hop[2 * ranges + 1] = (uint16_t)b;
        ranges++;
        p = *e == ',' ? e + 1 : e;
    }
    if (!parts) return -1;
    /* Один порт без диапазона — не прыжки. */
    *hop_n = (parts == 1 && hop[0] == hop[1]) ? 0 : ranges;
    return 0;
}

/* В mport и remotePorts даже единственный порт заменяет основной. */
static int node_ports(struct hy2_node *n, const char *ports, const char *key) {
    uint16_t first;
    int rc = hy2_parse_ports(ports, &first, n->hop, &n->hop_n);
    if (rc == -2) snprintf(n->skip_reason, sizeof n->skip_reason, "%s: диапазонов больше %d", key, HY2_HOP_RANGES);
    else if (rc) snprintf(n->skip_reason, sizeof n->skip_reason, "%s не разбирается", key);
    else if (!n->hop_n || !n->port) n->port = first;
    return rc;
}

static int number(const char *s, unsigned limit, unsigned *out) {
    if (!*s || s[strspn(s, "0123456789")]) return -1;
    unsigned long v = strtoul(s, NULL, 10);
    if (v > limit) return -1;
    *out = (unsigned)v;
    return 0;
}

static int gecko_size(struct hy2_node *n, const char *value, int max) {
    unsigned v;
    if (number(value, 2048, &v)) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "неверный размер пакета Gecko");
        return -1;
    }
    if (max) n->gecko_max = (uint16_t)v;
    else n->gecko_min = (uint16_t)v;
    return 0;
}

/* 3x-ui передаёт все отпечатки через запятую, Xray допускает пробелы вокруг них. */
static int add_pins(struct hy2_node *n, const char *s) {
    for (;;) {
        if (n->extra_n >= HY2_PINS_MAX - 1) return -1;
        uint8_t *pin = n->has_pin ? n->extra_pins[n->extra_n++] : n->pin;
        size_t k = 0;
        while (*s == ' ') s++;
        while (*s && *s != ',' && *s != ' ') {
            if (*s == ':' || *s == '-') { s++; continue; }
            int hi = hexv(s[0]), lo = hexv(s[1]);
            if (hi < 0 || lo < 0 || k == 32) return -1;
            pin[k++] = (uint8_t)(hi * 16 + lo);
            s += 2;
        }
        if (k != 32) return -1;
        n->has_pin = 1;
        while (*s == ' ') s++;
        if (!*s) return 0;
        if (*s++ != ',') return -1;
    }
}

static int truthy(const char *v) {
    return !strcmp(v, "1") || !strcasecmp(v, "true") || !strcasecmp(v, "yes");
}

/* Целые секунды, длительности Go с единицей и размеры окон sing-box. */
static int quantity(const char *s, int bytes, unsigned *out) {
    if (!isdigit((unsigned char)*s)) return -1;
    char *end;
    unsigned long v = strtoul(s, &end, 10);
    while (*end == ' ') end++;
    unsigned unit = bytes ? 1 : 1000;
    if (bytes) {
        if (!strcasecmp(end,"KiB")) unit = 1024;
        else if (!strcasecmp(end,"MiB")) unit = 1048576;
        else if (!strcasecmp(end,"KB")) unit = 1000;
        else if (!strcasecmp(end,"MB")) unit = 1000000;
        else if (*end && strcasecmp(end,"B")) return -1;
    } else {
        if (!strcmp(end, "ms")) unit = 1;
        else if (!strcmp(end,"m")) unit = 60000;
        else if (!strcmp(end,"h")) unit = 3600000;
        else if (*end && strcmp(end,"s")) return -1;
    }
    if (v > UINT32_MAX / unit) return -1;
    *out = (unsigned)v * unit;
    return 0;
}

static int hop_period(struct hy2_node *n, char *s, int maximum) {
    char *dash = strchr(s, '-');
    if (dash && !maximum) {
        *dash++ = '\0';
        if (hop_period(n, dash, 1)) return -1;
    }
    unsigned ms;
    if (quantity(s, 0, &ms) || ms % 1000 || (ms && (ms < 5000 || ms > 3600000))) return -1;
    if (maximum) n->hop_max_s = ms / 1000;
    else n->hop_s = ms ? ms / 1000 : 30;
    return 0;
}

/* Ключи URI повторяют имена конфигов. Разбор единиц и границ общий для всех форматов. */
static const struct {
    const char *name, *alias;
    size_t off;
    unsigned min, max;
    int bytes;
} options[] = {
    {"initStreamReceiveWindow", NULL, offsetof(struct hy2_node,init_stream), 16384, 64u<<20, 1},
    {"maxStreamReceiveWindow", "stream_receive_window", offsetof(struct hy2_node,max_stream), 16384, 64u<<20, 1},
    {"initConnReceiveWindow", "initConnectionReceiveWindow", offsetof(struct hy2_node,init_conn), 16384, 64u<<20, 1},
    {"maxConnReceiveWindow", "maxConnectionReceiveWindow", offsetof(struct hy2_node,max_conn), 16384, 64u<<20, 1},
    {"maxIdleTimeout", "idle_timeout", offsetof(struct hy2_node,idle_ms), 4000, 120000, 0},
    {"keepAlivePeriod", "keep_alive_period", offsetof(struct hy2_node,keepalive_ms), 2000, 60000, 0},
};

static int option_set(struct hy2_node *n, const char *key, const char *val) {
    uint8_t *flag = NULL;
    if (!strcasecmp(key,"disablePathMTUDiscovery") || !strcasecmp(key,"disable_path_mtu_discovery") ||
        !strcasecmp(key,"disable-mtu-discovery")) flag = &n->no_pmtud;
    else if (!strcasecmp(key,"disableGSO")) flag = &n->no_gso;
    else if (!strcasecmp(key,"lazy")) flag = &n->lazy;
    if (flag) {
        if (truthy(val)) *flag = 1;
        else if (!strcmp(val,"0") || !strcasecmp(val,"false") || !strcasecmp(val,"no")) *flag = 0;
        else {
            snprintf(n->skip_reason, sizeof n->skip_reason, "неверно задан %.36s", key);
            return -1;
        }
        return 1;
    }
    if (!strcasecmp(key,"congestion")) {
        n->reno = !strcasecmp(val,"reno");
        return 1;
    }
    if (!strcasecmp(key,"connection_receive_window")) key = "maxConnReceiveWindow";
    for (size_t i = 0; i < sizeof options / sizeof *options; i++) {
        if (strcasecmp(key, options[i].name) &&
            (!options[i].alias || strcasecmp(key, options[i].alias))) continue;
        unsigned v;
        if (quantity(val, options[i].bytes, &v) ||
            (v && (v < options[i].min || v > options[i].max))) {
            snprintf(n->skip_reason, sizeof n->skip_reason, "неверно задан %s", options[i].name);
            return -1;
        }
        *(unsigned *)((char *)n + options[i].off) = v;
        return 1;
    }
    return 0;
}

static void finish_name(struct hy2_node *n) {
    if (!n->name[0]) {
        char label[sizeof n->host + 8];
        snprintf(label, sizeof label, "%s:%u", n->host, n->port);
        set_str(n->name, sizeof n->name, label, strlen(label));
    }
    utf8_trim(n->name);
    /* SNI по умолчанию — хост, если это имя, а не адрес: сертификат на IP-адрес выпускают редко, и
     * SNI с адресом не разрешён стандартом. */
    if (!n->sni[0] && n->host[0] && !strchr(n->host, ':') && strspn(n->host, "0123456789.") != strlen(n->host))
        snprintf(n->sni, sizeof n->sni, "%s", n->host);
}

/* Итоговая проверка узла: 0 — годен, 1 — негоден (skip_reason). */
static int node_check(struct hy2_node *n) {
    if (n->skip_reason[0]) return 1;
    if ((n->max_conn && n->init_conn > n->max_conn) ||
        (n->max_stream && n->init_stream > n->max_stream) ||
        (n->hop_max_s && n->hop_s > n->hop_max_s)) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "минимум больше максимума");
        return 1;
    }
    if (n->trunc_what) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "%s длиннее %u байт", n->trunc_what, (unsigned)n->trunc_cap);
        return 1;
    }
    if (!n->host[0] || !n->port) { snprintf(n->skip_reason, sizeof n->skip_reason, "нет адреса или порта"); return 1; }
    if (n->obfs == 2 && (n->gecko_min ? n->gecko_min : HY2_GECKO_MIN_DEF) >
                        (n->gecko_max ? n->gecko_max : HY2_GECKO_MAX_DEF)) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "диапазон Gecko перевёрнут");
        return 1;
    }
    if (n->obfs && !n->obfs_pass[0]) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "salamander без пароля");
        return 1;
    }
    /* Эталон (extras/obfs, ErrPSKTooShort) не принимает пароль короче четырёх байт: сервер с таким
     * не запустится, и узел с ним — ошибка панели, а не рабочий узел. */
    if (n->obfs && strlen(n->obfs_pass) < 4) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "пароль salamander короче 4 знаков");
        return 1;
    }
    return 0;
}

/* ---- ссылка ---------------------------------------------------------------------------------- */

static int parse_url_buf(char *buf, struct hy2_node *n);
static int parse_mask(const char *text, struct hy2_node *n);

/* Длина ссылки не ограничена: рабочая копия (её режут разбором на части) — на стеке, если
 * короткая, иначе в куче по длине. Поля узла свои и режутся по ширине. */
int hy2_parse_url(const char *url, struct hy2_node *n) {
    static const char *const schemes[] = { "hysteria2://", "hy2://" };
    size_t sl = 0;
    for (size_t i = 0; i < 2; i++)
        if (!strncasecmp(url, schemes[i], strlen(schemes[i]))) sl = strlen(schemes[i]);
    if (!sl) return -1;
    memset(n, 0, sizeof *n);
    n->hop_s = 30;

    char sbuf[1536];
    size_t ul = strcspn(url + sl, " \t\r\n");
    char *buf = ul < sizeof sbuf ? sbuf : malloc(ul + 1);
    if (!buf) { snprintf(n->skip_reason, sizeof n->skip_reason, "нет памяти под ссылку"); return 1; }
    memcpy(buf, url + sl, ul);
    buf[ul] = '\0';
    int rc = parse_url_buf(buf, n);
    if (buf != sbuf) free(buf);
    return rc;
}

static int parse_url_buf(char *buf, struct hy2_node *n) {
    char *frag = strchr(buf, '#');
    if (frag) { *frag++ = '\0'; pct_decode(frag); set_str(n->name, sizeof n->name, frag, strlen(frag)); }
    char *query = strchr(buf, '?');
    if (query) *query++ = '\0';
    if (strstr(buf, "%00")) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "нулевой байт в ссылке");
        return 1;
    }
    char *slash = strchr(buf, '/');
    if (slash) *slash = '\0';

    char *host = buf;
    char *at = strrchr(buf, '@');
    if (at) {
        *at = '\0';
        host = at + 1;
        pct_decode(buf);
        set_fld(n, "auth", n->auth, sizeof n->auth, buf, strlen(buf));
    }
    const char *ports = NULL;
    if (host[0] == '[') {
        char *rb = strchr(host, ']');
        if (!rb) { snprintf(n->skip_reason, sizeof n->skip_reason, "адрес в скобках не закрыт"); return 1; }
        *rb = '\0';
        set_fld(n, "host", n->host, sizeof n->host, host + 1, strlen(host + 1));
        if (rb[1] == ':') ports = rb + 2;
        else if (rb[1]) { snprintf(n->skip_reason, sizeof n->skip_reason, "мусор после адреса"); return 1; }
    } else {
        char *colon = strchr(host, ':');
        if (colon) { *colon = '\0'; ports = colon + 1; }
        pct_decode(host);
        set_fld(n, "host", n->host, sizeof n->host, host, strlen(host));
    }
    if (ports && *ports) {
        int prc = hy2_parse_ports(ports, &n->port, n->hop, &n->hop_n);
        if (prc != 0) {
            snprintf(n->skip_reason, sizeof n->skip_reason, prc == -2 ?
                     "порты: диапазонов больше %d" : "порт не разбирается", HY2_HOP_RANGES);
            return 1;
        }
    } else {
        n->port = 443;                  /* умолчание эталона */
    }

    char obfs[32] = "";
    const char *fm = NULL;
    for (char *kv = query; kv && *kv; ) {
        char *amp = strchr(kv, '&');
        if (amp) *amp = '\0';
        char *eq = strchr(kv, '=');
        char *k = kv, *val = eq ? eq + 1 : kv + strlen(kv);
        if (eq) *eq = '\0';
        /* net/url.QueryUnescape: плюс означает пробел только в query, до раскрытия %2B.
         * Неизвестный ключ можно пропустить и с двоичными данными в значении. */
        int nul = strstr(val, "%00") != NULL;
        if (strstr(k, "%00")) { kv = amp ? amp + 1 : NULL; continue; }
        pct_decode(k);
        for (char *p = val; *p; p++) if (*p == '+') *p = ' ';
        pct_decode(val);
        if (!strcasecmp(k, "sni")) set_fld(n, "sni", n->sni, sizeof n->sni, val, strlen(val));
        else if (!strcasecmp(k, "insecure")) n->insecure = truthy(val) || !strcasecmp(val,"t");
        else if (!strcasecmp(k, "pinSHA256")) {
            if (val[0]) {
                if (n->has_pin || add_pins(n, val)) {
                    snprintf(n->skip_reason, sizeof n->skip_reason, "pinSHA256 не разбирается");
                    return 1;
                }
            }
        } else if (!strcasecmp(k, "obfs")) set_str(obfs, sizeof obfs, val, strlen(val));   /* имя вида: длинное — «не поддержан» */
        else if (!strcasecmp(k, "obfs-password") || !strcasecmp(k, "obfs_password"))
            set_fld(n, "obfs-password", n->obfs_pass, sizeof n->obfs_pass, val, strlen(val));
        else if (!strcasecmp(k, "up")) n->up_bps = hy2_parse_bandwidth(val);
        else if (!strcasecmp(k, "down")) n->down_bps = hy2_parse_bandwidth(val);
        else if (!strcasecmp(k, "minPacketSize") || !strcasecmp(k, "maxPacketSize")) {
            if (gecko_size(n, val, !strcasecmp(k, "maxPacketSize"))) return 1;
        } else if (!strcasecmp(k, "mport") || !strcasecmp(k, "ports")) {
            if (*val && node_ports(n, val, "mport")) return 1;
        } else if (!strcasecmp(k, "hop-interval") || !strcasecmp(k, "hop_interval") ||
                   !strcasecmp(k, "hopInterval") || !strcasecmp(k, "minHopInterval")) {
            if (*val && hop_period(n, val, 0)) goto bad_hop;
        } else if (!strcasecmp(k,"maxHopInterval") || !strcasecmp(k,"hop_interval_max")) {
            if (*val && hop_period(n, val, 1)) goto bad_hop;
        } else if (!strcasecmp(k,"fastOpen") || !strcasecmp(k,"fast-open")) n->fast_open = truthy(val);
        else if (!strcasecmp(k,"fm")) fm = val;
        else if (!option_set(n,k,val)) nul = 0;
        if (nul) {
            snprintf(n->skip_reason, sizeof n->skip_reason, "нулевой байт в ссылке");
            return 1;
        }
        kv = amp ? amp + 1 : NULL;
    }
    if (obfs[0] && strcasecmp(obfs, "plain")) {
        if (!strcasecmp(obfs, "salamander")) n->obfs = 1;
        else if (!strcasecmp(obfs, "gecko")) n->obfs = 2;
        else {
            obfs[20] = 0;
            utf8_trim(obfs);
            snprintf(n->skip_reason, sizeof n->skip_reason, "obfs %.20s не поддержан", obfs);
            return 1;
        }
    }
    if (fm && *fm && parse_mask(fm,n)) return 1;
    finish_name(n);
    return node_check(n);
bad_hop:
    snprintf(n->skip_reason, sizeof n->skip_reason, "неверный интервал прыжков");
    return 1;
}

/* ---- JSON конфигов          ------------------------------------------------------------------ */

/* Разбор без дерева: лексер в духе jsmn — плоский массив токенов, у контейнеров размер (число
 * элементов). Конфиг подписки — сотни узлов и десятки тысяч токенов, но нужна из него
 * малая часть, и дерево с указателями стоило бы больше, чем сам разбор. */
enum { J_OBJ = 1, J_ARR, J_STR, J_PRIM };
struct jt { uint8_t type; int start, end, size; };
struct js {
    const char *s;
    struct jt *t;
    int n, cap;
};

static int jt_new(struct js *j, int type, int start) {
    if (j->n == j->cap) {
        /* Числа токенов не ограничивает константа (было 131072: подписка крупнее давала ноль узлов
         * без слова причины); растёт, пока хватает памяти. */
        if (j->cap >= (1 << 28)) return -1;
        int nc = j->cap ? j->cap * 2 : 1024;
        struct jt *nt = realloc(j->t, (size_t)nc * sizeof *nt);
        if (!nt) return -1;
        j->t = nt;
        j->cap = nc;
    }
    j->t[j->n] = (struct jt){ type, start, -1, 0 };
    return j->n++;
}

/* Разобрать одно значение с позиции *p; возвращает индекс токена или -1. */
static int j_value(struct js *j, const char **p, const char *e, int depth) {
    while (*p < e && isspace((unsigned char)**p)) (*p)++;
    if (*p >= e || depth > 24) return -1;
    char c = **p;
    if (c == '{' || c == '[') {
        int me = jt_new(j, c == '{' ? J_OBJ : J_ARR, (int)(*p - j->s));
        if (me < 0) return -1;
        (*p)++;
        for (;;) {
            while (*p < e && isspace((unsigned char)**p)) (*p)++;
            if (*p >= e) return -1;
            if (**p == (c == '{' ? '}' : ']')) { (*p)++; break; }
            if (j->t[me].size && **p == ',') { (*p)++; continue; }
            if (c == '{') {
                if (**p != '"' || j_value(j, p, e, depth + 1) < 0) return -1;
                while (*p < e && isspace((unsigned char)**p)) (*p)++;
                if (*p >= e || **p != ':') return -1;
                (*p)++;
            }
            if (j_value(j, p, e, depth + 1) < 0) return -1;
            j->t[me].size++;
        }
        j->t[me].end = (int)(*p - j->s);
        return me;
    }
    if (c == '"') {
        int me = jt_new(j, J_STR, (int)(*p - j->s) + 1);
        if (me < 0) return -1;
        (*p)++;
        while (*p < e && **p != '"') {
            if ((unsigned char)**p < 0x20) return -1;
            if (*(*p)++ != '\\') continue;
            if (*p == e || !strchr("\"\\/bfnrtu", **p)) return -1;
            if (*(*p)++ == 'u') {
                for (int q = 0; q < 4; q++)
                    if (*p == e || hexv(*(*p)++) < 0) return -1;
            }
        }
        if (*p >= e) return -1;
        j->t[me].end = (int)(*p - j->s);
        (*p)++;
        return me;
    }
    int me = jt_new(j, J_PRIM, (int)(*p - j->s));
    if (me < 0) return -1;
    while (*p < e && !strchr(",]} \t\r\n", **p)) (*p)++;
    j->t[me].end = (int)(*p - j->s);
    /* Примитив нулевой длины — не значение, а чужая скобка или запятая на месте значения («[}»,
     * «[,»). Принятый, он не сдвигал *p, и цикл контейнера звал j_value снова на том же месте:
     * подписка из двух байт «[}» наращивала токены до 4 ГБ. Теперь каждый токен съедает хотя бы
     * байт входа, и токенов не больше, чем байт в файле. */
    if (j->t[me].end == j->t[me].start) return -1;
    return me;
}

/* Индекс токена, следующего за поддеревом i. */
static int j_next(const struct js *j, int i) {
    int k = i + 1;
    if (j->t[i].type == J_OBJ)
        for (int c = 0; c < j->t[i].size; c++) k = j_next(j, k + 1);     /* ключ + значение */
    else if (j->t[i].type == J_ARR)
        for (int c = 0; c < j->t[i].size; c++) k = j_next(j, k);
    return k;
}

/* Строка или примитив → текст (escape-последовательности JSON раскрываются в объёме, нужном
 * ссылкам и паролям: \" \\ \/ \n \t \uXXXX). */
/* Строка не влезла в out (j_str): флаг на поток, сбрасывает и читает j_fld. */
static __thread int g_jcut;

static int j_str(const struct js *j, int i, char *out, size_t cap) {
    if (i < 0 || (j->t[i].type != J_STR && j->t[i].type != J_PRIM)) return -1;
    size_t o = 0;
    int p;
    for (p = j->t[i].start; p < j->t[i].end && o + 1 < cap; p++) {
        char c = j->s[p];
        if (c == '\\' && j->t[i].type == J_STR && p + 1 < j->t[i].end) {
            c = j->s[++p];
            if (c == 'n') c = '\n';
            else if (c == 'r') c = '\r';
            else if (c == 'b') c = '\b';
            else if (c == 'f') c = '\f';
            else if (c == 't') c = '\t';
            else if (c == 'u' && p + 4 < j->t[i].end) {
                unsigned u = 0;
                for (int q = 1; q <= 4; q++) u = u * 16 + (unsigned)hexv(j->s[p + q]);
                p += 4;
                /* Суррогатная пара \ud83d\udcf1 — один знак вне BMP (эмодзи), а не два трёхбайтовых. */
                if (!u) { out[0] = 0; return -2; }
                if (u >= 0xd800 && u <= 0xdbff && p + 6 < j->t[i].end && j->s[p + 1] == '\\' && j->s[p + 2] == 'u') {
                    unsigned lo = 0;
                    for (int q = 3; q <= 6; q++) lo = lo * 16 + (unsigned)hexv(j->s[p + q]);
                    if (lo >= 0xdc00 && lo <= 0xdfff) {
                        unsigned cp = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
                        if (o + 4 >= cap) break;
                        p += 6;
                        out[o++] = (char)(0xf0 | (cp >> 18)); out[o++] = (char)(0x80 | ((cp >> 12) & 63));
                        out[o++] = (char)(0x80 | ((cp >> 6) & 63)); out[o++] = (char)(0x80 | (cp & 63));
                        continue;
                    }
                }
                if (u >= 0xd800 && u <= 0xdfff) u = 0xfffd;      /* одинокий суррогат */
                if (o + (u < 0x80 ? 1u : u < 0x800 ? 2u : 3u) >= cap) break;
                if (u < 0x80) out[o++] = (char)u;
                else if (u < 0x800) { out[o++] = (char)(0xc0 | (u >> 6)); out[o++] = (char)(0x80 | (u & 63)); }
                else { out[o++] = (char)(0xe0 | (u >> 12)); out[o++] = (char)(0x80 | ((u >> 6) & 63)); out[o++] = (char)(0x80 | (u & 63)); }
                continue;
            }
        }
        out[o++] = c;
    }
    if (p < j->t[i].end) g_jcut = 1;
    out[o] = '\0';
    return 0;
}

/* Ключ JSON — тоже строка. Экранированный символ не должен
 * превращать известное поле (например, отпечаток) в неизвестное. */
static const char *j_key(const struct js *j, int i, char buf[64], size_t *len) {
    const char *key = j->s + j->t[i].start;
    *len = (size_t)(j->t[i].end - j->t[i].start);
    if (!memchr(key,'\\',*len)) return key;
    int cut = g_jcut;
    g_jcut = 0;
    int bad = j_str(j,i,buf,64) || g_jcut;
    g_jcut = cut;
    if (bad) return NULL;
    *len = strlen(buf);
    return buf;
}

static int j_get(const struct js *j, int obj, const char *key) {
    if (obj < 0 || j->t[obj].type != J_OBJ) return -1;
    size_t len = strlen(key);
    int k = obj + 1;
    for (int c = 0; c < j->t[obj].size; c++, k = j_next(j,k+1)) {
        char buf[64];
        size_t kl;
        const char *name = j_key(j,k,buf,&kl);
        if (name && kl == len && !memcmp(name,key,len)) return k+1;
    }
    return -1;
}

static int j_get_str(const struct js *j, int obj, const char *key, char *out, size_t cap) {
    out[0] = '\0';
    return j_str(j, j_get(j, obj, key), out, cap);
}

/* Поле узла из конфига Xray без молчаливой обрезки (как set_fld у ссылки). */
static void j_fld(const struct js *j, int obj, const char *key, struct hy2_node *n, char *dst, size_t cap) {
    g_jcut = 0;
    if (j_get_str(j, obj, key, dst, cap) == -2)
        snprintf(n->skip_reason, sizeof n->skip_reason, "нулевой байт в поле %s", key);
    if (g_jcut && !n->trunc_what) { n->trunc_what = key; n->trunc_cap = (uint16_t)(cap - 1); }
    g_jcut = 0;
}

/* Пустое поле при отсутствии ключа. Обрыв строки или чужой тип — ошибка. */
static int j_option(const struct js *j, int obj, const char *key, char *s, size_t cap) {
    int t = j_get(j,obj,key);
    *s = 0;
    g_jcut = 0;
    return t >= 0 && (j_str(j,t,s,cap) || g_jcut);
}

static int json_options(const struct js *j, int obj, struct hy2_node *n) {
    if (obj < 0 || j->t[obj].type != J_OBJ) return 0;
    int k = obj + 1;
    for (int c = 0; c < j->t[obj].size; c++, k = j_next(j,k+1)) {
        char key[48], val[64];
        g_jcut = 0;
        if (j_str(j,k,key,sizeof key) || g_jcut) continue;
        g_jcut = 0;
        if (j_str(j,k+1,val,sizeof val) || g_jcut) *val = 0;
        if (option_set(n,key,val) < 0) return 1;
    }
    return 0;
}

static int json_hop(const struct js *j, int obj, const char *key, struct hy2_node *n) {
    char s[128];
    if (j_option(j,obj,key,s,sizeof s) || (*s && node_ports(n,s,key))) return 1;
    return j_option(j,obj,"interval",s,sizeof s) || (*s && hop_period(n,s,0));
}

/* В ссылке Remnawave fm несёт те же настройки, что streamSettings.finalmask.
 * Маска с packetSize уточняет присланный отдельно obfs=salamander. */
static int final_mask(const struct js *j, int fm, struct hy2_node *n) {
    int modern_hop = 0;
    int udp = j_get(j, fm, "udp");
    if (udp >= 0 && j->t[udp].type == J_ARR) {
        int k = udp + 1;
        for (int c = 0; c < j->t[udp].size; c++, k = j_next(j, k)) {
            char type[32];
            j_get_str(j, k, "type", type, sizeof type);
            int set = j_get(j, k, "settings");
            if (!strcasecmp(type, "salamander")) {
                n->obfs = 1;
                j_fld(j, set, "password", n, n->obfs_pass, sizeof n->obfs_pass);
                /* packetSize у маски salamander в Xray-core — это Gecko (transport_finalmask.go:
                 * To > 0 даёт GeckoConfig): та же Salamander плюс нарезка пакетов рукопожатия. */
                char rng[48];
                if (j_option(j,set,"packetSize",rng,sizeof rng)) goto invalid;
                if (*rng && strcmp(rng,"0") && strcmp(rng,"0-0")) {
                    char *dash = strchr(rng,'-');
                    if (dash) *dash++ = 0;
                    if (gecko_size(n,rng,0) || gecko_size(n,dash ? dash : rng,1)) return 1;
                    if (!n->gecko_min || !n->gecko_max) goto invalid;
                    n->obfs = 2;
                }
            } else if (!strcasecmp(type, "udphop")) {
                if (json_hop(j,set,"remotePorts",n)) goto invalid;
                modern_hop = 1;
            } else {
                type[20] = 0;
                utf8_trim(type);
                snprintf(n->skip_reason, sizeof n->skip_reason, "маска %.20s не поддержана", type);
                return 1;
            }
        }
    }
    int qp = j_get(j, fm, "quicParams");
    if (qp >= 0) {
        if (!modern_hop && json_hop(j,j_get(j,qp,"udpHop"),"ports",n)) goto invalid;
        char bw[64];
        if (j_option(j,qp,"brutalUp",bw,sizeof bw)) goto invalid;
        if (*bw) n->up_bps = bandwidth(bw, 1);
        if (j_option(j,qp,"brutalDown",bw,sizeof bw)) goto invalid;
        if (*bw) n->down_bps = bandwidth(bw, 1);
        if (j_option(j,qp,"congestion",bw,sizeof bw)) goto invalid;
        /* В Xray явно выбранные Reno и BBR имеют приоритет над brutalUp. */
        if (!strcasecmp(bw,"bbr") || !strcasecmp(bw,"reno")) n->up_bps = 0;
        if (json_options(j,qp,n)) return 1;
    }
    return 0;
invalid:
    snprintf(n->skip_reason, sizeof n->skip_reason, "ошибка в finalmask");
    return 1;
}

static int parse_mask(const char *text, struct hy2_node *n) {
    struct js j = { .s = text };
    const char *p = text, *end = text + strlen(text);
    int rc = j_value(&j,&p,end,0);
    while (p < end && isspace((unsigned char)*p)) p++;
    if (rc < 0 || p != end || j.t[0].type != J_OBJ) {
        snprintf(n->skip_reason, sizeof n->skip_reason, "неверный JSON в fm");
        rc = 1;
    } else rc = final_mask(&j,0,n);
    free(j.t);
    return rc;
}

/* outbound Xray → узел. 0 — годен, 1 — негоден, -1 — не hysteria. */
static int xray_outbound(const struct js *j, int ob, struct hy2_node *n) {
    char tmp[256];
    if (j_get_str(j, ob, "protocol", tmp, sizeof tmp) != 0 || strcasecmp(tmp, "hysteria")) return -1;
    memset(n, 0, sizeof *n);
    n->hop_s = 30;
    int st = j_get(j, ob, "settings");
    j_fld(j, st, "address", n, n->host, sizeof n->host);
    g_jcut = 0;
    if (j_get_str(j, st, "port", tmp, sizeof tmp) || g_jcut || !tmp[0] ||
        strspn(tmp, "0123456789") != strlen(tmp)) return node_check(n);
    unsigned long port = strtoul(tmp, NULL, 10);
    if (!port || port > 65535) return node_check(n);
    n->port = (uint16_t)port;
    j_get_str(j, st, "version", tmp, sizeof tmp);
    if (tmp[0] && strcmp(tmp, "2")) {
        tmp[4] = 0;
        utf8_trim(tmp);
        snprintf(n->skip_reason, sizeof n->skip_reason, "hysteria версии %.4s не поддержан", tmp);
        return 1;
    }
    j_get_str(j, ob, "tag", n->name, sizeof n->name);
    utf8_trim(n->name);

    int ss = j_get(j, ob, "streamSettings");
    int hs = j_get(j, ss, "hysteriaSettings");
    j_fld(j, hs, "auth", n, n->auth, sizeof n->auth);
    int tls = j_get(j, ss, "tlsSettings");
    j_fld(j, tls, "serverName", n, n->sni, sizeof n->sni);
    int pins = j_get(j, tls, "pinnedPeerCertSha256");
    if (pins >= 0) {
        int array = j->t[pins].type == J_ARR;
        int count = array ? j->t[pins].size : 1;
        int t = pins + array;
        for (int i = 0; i < count; i++, t = j_next(j,t)) {
            char part[HY2_PINS_MAX * 100];
            g_jcut = 0;
            if (j->t[t].type != J_STR || j_str(j,t,part,sizeof part) || g_jcut ||
                ((array || *part) && add_pins(n, part))) {
                snprintf(n->skip_reason, sizeof n->skip_reason, "pinnedPeerCertSha256 не разбирается");
                return 1;
            }
        }
    }
    int fm = j_get(j, ss, "finalmask");
    if (fm < 0) fm = j_get(j,ss,"finalMask");
    if (final_mask(j,fm,n)) return 1;
    finish_name(n);
    return node_check(n);
}

static int sb_uint(const struct js *j, int t, unsigned max, unsigned *out) {
    if (t < 0 || j->t[t].type != J_PRIM) return -1;
    unsigned v = 0;
    for (int i = j->t[t].start; i < j->t[t].end; i++) {
        unsigned d = (unsigned)(j->s[i] - '0');
        if (d > 9 || v > (max - d) / 10) return -1;
        v = v * 10 + d;
    }
    *out = v; return 0;
}

static int sb_bool(const struct js *j, int t) {
    if (t < 0 || j->t[t].type != J_PRIM) return -1;
    int n = j->t[t].end-j->t[t].start;
    const char *v = j->s+j->t[t].start;
    return n == 4 && !memcmp(v,"true",4) ? 1 : n == 5 && !memcmp(v,"false",5) ? 0 : -1;
}

/* Дополнительные поля панелей допустимы. Явное ограничение пути или проверки
 * сертификата терять нельзя. Повтор известного поля тоже неоднозначен. */
static int sb_fields(const struct js *j, int obj, const char *const *keys, size_t count) {
    static const char *const blocked[] = {
        "detour","bind_interface","inet4_bind_address","inet6_bind_address","routing_mark",
        "bind_address","netns","realm","disable_sni","certificate","certificate_path",
        "certificate_public_key_sha256","client_certificate","client_certificate_path",
        "client_key","client_key_path","reality","ech","utls","min_version","max_version",
        "cipher_suites","curve_preferences","tls_certificate_sha256","pin_sha256"
    };
    if (obj < 0 || j->t[obj].type != J_OBJ) return 0;
    uint64_t seen = 0;
    int k = obj + 1;
    for (int c = 0; c < j->t[obj].size; c++, k = j_next(j,k+1)) {
        char buf[64];
        size_t len;
        const char *key = j_key(j,k,buf,&len);
        if (!key) continue;
        for (size_t i = 0; i < sizeof blocked / sizeof *blocked; i++)
            if (strlen(blocked[i]) == len && !memcmp(key,blocked[i],len)) return 0;
        for (size_t i = 0; i < count; i++) {
            if (strlen(keys[i]) != len || memcmp(key,keys[i],len)) continue;
            if (i >= 64 || (seen & (1ull << i))) return 0;
            seen |= 1ull << i;
            break;
        }
    }
    return 1;
}

static int sb_ports(const struct js *j, int t, struct hy2_node *n) {
    int array = j->t[t].type == J_ARR;
    int count = array ? j->t[t].size : 1;
    if (count < 1 || count > HY2_HOP_RANGES) return -1;
    char ports[HY2_HOP_RANGES * 12];
    size_t off = 0;
    int i = t + array;
    for (int c = 0; c < count; c++, i = j_next(j,i)) {
        if (c) ports[off++] = ',';
        g_jcut = 0;
        if (j->t[i].type != J_STR || j_str(j,i,ports+off,sizeof ports-off) || g_jcut || !ports[off]) return -1;
        for (; ports[off]; off++) if (ports[off] == ':') ports[off] = '-';
        if (off == sizeof ports-1 && c+1 < count) return -1;
    }
    return node_ports(n,ports,"server_ports");
}

static int sb_network(const struct js *j, int t, struct hy2_node *n) {
    if (t < 0) return 1;
    int array = j->t[t].type == J_ARR;
    int count = array ? j->t[t].size : 1;
    if (!count) return 1;
    n->no_tcp = n->no_udp = 1;
    int k = t + array;
    for (int c = 0; c < count; c++, k = j_next(j,k)) {
        char net[16];
        if (j->t[k].type != J_STR || j_str(j,k,net,sizeof net)) return 0;
        if (!strcmp(net,"tcp")) n->no_tcp = 0;
        else if (!strcmp(net,"udp")) n->no_udp = 0;
        else return 0;
    }
    return 1;
}

static int sb_outbound(const struct js *j, int ob, struct hy2_node *n) {
    static const char *const keys[] = {"type","tag","server","server_port","server_ports","password","tls","obfs",
        "up_mbps","down_mbps","hop_interval","hop_interval_max","network","idle_timeout","keep_alive_period",
        "stream_receive_window","connection_receive_window","disable_path_mtu_discovery","disableGSO","congestion","lazy"};
    static const char *const tlskeys[] = {"enabled","server_name","insecure","alpn"};
    static const char *const obkeys[] = {"type","password","min_packet_size","max_packet_size"};
    char type[32];
    if (j_get_str(j, ob, "type", type, sizeof type) || strcmp(type, "hysteria2")) return -1;
    memset(n,0,sizeof *n);
    n->hop_s = 30;
    j_get_str(j, ob, "tag", n->name, sizeof n->name);
    int tls = j_get(j, ob, "tls"), obfs = j_get(j, ob, "obfs");
    if (!sb_fields(j,ob,keys,sizeof keys/sizeof *keys) ||
        !sb_fields(j,tls,tlskeys,sizeof tlskeys/sizeof *tlskeys) || sb_bool(j,j_get(j,tls,"enabled")) != 1)
        goto unsupported;
    int insecure = j_get(j,tls,"insecure");
    if (insecure >= 0) {
        int v = sb_bool(j,insecure); if (v < 0) goto unsupported;
        n->insecure = (uint8_t)v;
    }
    unsigned v;
    int ports = j_get(j,ob,"server_ports");
    if (ports >= 0 && (j->t[ports].type != J_ARR || j->t[ports].size)) {
        if (sb_ports(j,ports,n)) goto unsupported;
    } else {
        if (sb_uint(j,j_get(j,ob,"server_port"),65535,&v) || !v) goto unsupported;
        n->port = (uint16_t)v;
    }
    char tmp[64];
    if (!sb_network(j,j_get(j,ob,"network"),n) ||
        j_option(j,ob,"hop_interval",tmp,sizeof tmp) || (*tmp && hop_period(n,tmp,0)) ||
        j_option(j,ob,"hop_interval_max",tmp,sizeof tmp) || (*tmp && hop_period(n,tmp,1))) goto unsupported;
    if (json_options(j,ob,n)) return 1;
    int host = j_get(j,ob,"server"), pw = j_get(j,ob,"password"), sni = j_get(j,tls,"server_name");
    if (host < 0 || j->t[host].type != J_STR || pw < 0 || j->t[pw].type != J_STR ||
        (sni >= 0 && j->t[sni].type != J_STR)) goto unsupported;
    j_fld(j, ob,"server",n,n->host,sizeof n->host);
    j_fld(j, ob,"password",n,n->auth,sizeof n->auth);
    j_fld(j, tls,"server_name",n,n->sni,sizeof n->sni);
    for (int down = 0; down < 2; down++) {
        int t = j_get(j,ob,down ? "down_mbps" : "up_mbps");
        if (t < 0) continue;
        if (sb_uint(j,t,32000,&v)) goto unsupported;
        if (down) n->down_bps = (uint64_t)v * 125000; else n->up_bps = (uint64_t)v * 125000;
    }
    if (obfs >= 0) {
        if (!sb_fields(j,obfs,obkeys,sizeof obkeys/sizeof *obkeys) ||
            j_get_str(j,obfs,"type",type,sizeof type)) goto unsupported;
        if (!strcmp(type,"salamander")) n->obfs = 1;
        else if (!strcmp(type,"gecko")) {
            n->obfs = 2;
            if (j_option(j,obfs,"min_packet_size",tmp,sizeof tmp) || (*tmp && gecko_size(n,tmp,0)) ||
                j_option(j,obfs,"max_packet_size",tmp,sizeof tmp) || (*tmp && gecko_size(n,tmp,1))) goto unsupported;
        } else goto unsupported;
        int t = j_get(j,obfs,"password"); if (t < 0 || j->t[t].type != J_STR) goto unsupported;
        j_fld(j,obfs,"password",n,n->obfs_pass,sizeof n->obfs_pass);
    }
    finish_name(n);
    return node_check(n);
unsupported:
    snprintf(n->skip_reason,sizeof n->skip_reason,"sing-box: неверный выход или TLS");
    return 1;
}

/* ---- подписка -------------------------------------------------------------------------------- */

static void skip_note(struct hy2_sub_stats *st, const struct hy2_node *n) {
    st->skipped++;
    const char *ex = n->name[0] ? n->name : n->host;
    for (size_t i = 0; i < st->reasons_n; i++)
        if (!strcmp(st->reasons[i].reason, n->skip_reason)) { st->reasons[i].count++; return; }
    if (st->reasons_n < HY2_SKIP_REASONS) {
        struct hy2_skip *r = &st->reasons[st->reasons_n++];
        snprintf(r->reason, sizeof r->reason, "%s", n->skip_reason);
        set_str(r->example, sizeof r->example, ex, strlen(ex));
        r->count = 1;
    } else {
        st->reasons_dropped++;
    }
}

struct node_list {
    struct hy2_node *out;
    size_t n, cap;
    int grow, failed;
};

static void take(struct node_list *list, struct hy2_node *n, int rc, struct hy2_sub_stats *st) {
    if (rc == 1) { skip_note(st, n); return; }
    if (rc != 0 || list->failed) return;
    if (list->n == list->cap) {
        if (!list->grow) return;
        size_t cap = list->cap ? list->cap * 2 : 4;
        if (cap < list->cap || cap > SIZE_MAX / sizeof(*n)) { list->failed = 1; return; }
        struct hy2_node *out = realloc(list->out, cap * sizeof(*n));
        if (!out) { list->failed = 1; return; }
        list->out = out;
        list->cap = cap;
    }
    list->out[list->n++] = *n;
}

static void parse_json_doc(const char *text, struct node_list *list, struct hy2_sub_stats *st) {
    struct js j = { text, NULL, 0, 0 };
    const char *p = text, *e = text + strlen(text);
    int parsed = j_value(&j, &p, e, 0);
    while (p < e && isspace((unsigned char)*p)) p++;
    if (parsed < 0 || p != e) {
        /* Конфиг не разобрался (оборван, глубже 24 уровней, нет памяти): прежде это был ноль узлов
         * без единого слова. Теперь — одна запись о пропуске с причиной. */
        struct hy2_node bad;
        memset(&bad, 0, sizeof bad);
        snprintf(bad.skip_reason, sizeof bad.skip_reason, "конфиг подписки не разобран");
        snprintf(bad.name, sizeof bad.name, "JSON, %zu байт", (size_t)(e - text));
        skip_note(st, &bad);
        free(j.t);
        return;
    }
    /* Только исходящие на верхнем уровне и outbounds. Вложенные inbounds пропускаем. */
    int top_array = j.t[0].type == J_ARR;
    int root = top_array ? 1 : 0;
    for (int a = 0; a < (top_array ? j.t[0].size : 1); a++, root = j_next(&j, root)) {
        int arr = j_get(&j, root, "outbounds");
        if (arr >= 0 && j.t[arr].type != J_ARR) continue;
        char remarks[sizeof(((struct hy2_node *)0)->name)] = "";
        if (arr >= 0) j_get_str(&j,root,"remarks",remarks,sizeof remarks);
        int i = arr >= 0 ? arr + 1 : root;
        size_t ord = 0;
        for (int k = 0; k < (arr >= 0 ? j.t[arr].size : 1); k++, i = j_next(&j,i)) {
            struct hy2_node nd;
            int rc = xray_outbound(&j,i,&nd);
            if (rc < 0) rc = sb_outbound(&j,i,&nd);
            if (rc < 0) continue;
            if (remarks[0]) {
                if (!ord) snprintf(nd.name,sizeof nd.name,"%s",remarks);
                else {
                    char label[sizeof nd.name + 32];
                    snprintf(label,sizeof label,"%s (%zu)",remarks,ord+1);
                    set_str(nd.name,sizeof nd.name,label,strlen(label));
                }
                utf8_trim(nd.name);
            }
            ord++;
            take(list, &nd, rc, st);
        }
    }
    free(j.t);
}

/* ---- Clash / Mihomo --------------------------------------------------------------------------
 * Храним только очередной узел. Вложенные данные других протоколов и proxy-groups
 * пропускаем целиком, не раскрывая якоря и не строя дерево всей подписки. */
static int looks_clash(const char *p) {
    while (p) {
        if (!strncmp(p,"proxies:",8) || !strncmp(p,"Proxy:",6)) return 1;
        p = strchr(p, '\n');
        if (p) p++;
    }
    return 0;
}

static int yaml_next(yaml_parser_t *p, yaml_event_t *e) {
    yaml_event_delete(e);
    return yaml_parser_parse(p,e) ? e->type : YAML_NO_EVENT;
}

static char *scalar(yaml_event_t *e) {
    if (e->type != YAML_SCALAR_EVENT) return NULL;
    char *s = (char *)e->data.scalar.value;
    return strlen(s) == e->data.scalar.length ? s : NULL;
}

static int yaml_skip(yaml_parser_t *p, yaml_event_t *e) {
    int depth = 0;
    for (;;) {
        switch (e->type) {
        case YAML_SEQUENCE_START_EVENT: case YAML_MAPPING_START_EVENT:
            if (++depth > 64) return -1;
            break;
        case YAML_SEQUENCE_END_EVENT: case YAML_MAPPING_END_EVENT: depth--; break;
        case YAML_SCALAR_EVENT: case YAML_ALIAS_EVENT: break;
        default: return -1;
        }
        if (depth <= 0) return depth;
        if (!yaml_next(p,e)) return -1;
    }
}

static int clash_node(yaml_parser_t *p, yaml_event_t *e, struct node_list *list, struct hy2_sub_stats *st) {
    static const char *const keys[] = {
        "type","name","server","port","password","sni","skip-cert-verify","fingerprint",
        "obfs","obfs-password","obfs-min-packet-size","obfs-max-packet-size",
        "ports","hop-interval","up","down","fast-open","dialer-proxy","ca","ca-str","<<","udp",
        "disable-mtu-discovery","disablePathMTUDiscovery","disableGSO","congestion","lazy",NULL
    };
    struct hy2_node n = {.hop_s=30};
    unsigned seen = 0, port = 0;
    int ours = 0, bad = 0;
    while (yaml_next(p,e) != YAML_MAPPING_END_EVENT) {
        const char *key = scalar(e);
        if (!key) return -1;
        unsigned i = 0;
        while (keys[i] && strcmp(key,keys[i])) i++;
        if (!yaml_next(p,e)) return -1;
        char *v = scalar(e);
        if (!keys[i] || !v) {
            if (keys[i]) bad = 1;
            if (yaml_skip(p,e)) return -1;
            continue;
        }
        if (seen & (1u << i)) bad = 1;
        seen |= 1u << i;
        key = keys[i];
        if (!strcmp(key,"type")) ours |= !strcmp(v,"hysteria2") || !strcmp(v,"hy2");
        else if (!strcmp(key,"name")) set_str(n.name,sizeof n.name,v,strlen(v));
        else if (!strcmp(key,"server")) set_fld(&n,key,n.host,sizeof n.host,v,strlen(v));
        else if (!strcmp(key,"port")) bad |= number(v,65535,&port);
        else if (!strcmp(key,"password")) set_fld(&n,key,n.auth,sizeof n.auth,v,strlen(v));
        else if (!strcmp(key,"sni")) set_fld(&n,key,n.sni,sizeof n.sni,v,strlen(v));
        else if (!strcmp(key,"skip-cert-verify")) n.insecure = truthy(v);
        else if (!strcmp(key,"fingerprint")) bad |= *v && add_pins(&n,v);
        else if (!strcmp(key,"obfs")) {
            if (!strcasecmp(v,"salamander")) n.obfs = 1;
            else if (!strcasecmp(v,"gecko")) n.obfs = 2;
            else if (*v && strcasecmp(v,"plain")) bad = 1;
        } else if (!strcmp(key,"obfs-password")) set_fld(&n,key,n.obfs_pass,sizeof n.obfs_pass,v,strlen(v));
        else if (!strcmp(key,"obfs-min-packet-size")) bad |= gecko_size(&n,v,0);
        else if (!strcmp(key,"obfs-max-packet-size")) bad |= gecko_size(&n,v,1);
        else if (!strcmp(key,"ports")) bad |= *v && node_ports(&n,v,key);
        else if (!strcmp(key,"hop-interval")) bad |= hop_period(&n,v,0);
        else if (!strcmp(key,"up")) n.up_bps = hy2_parse_bandwidth(v);
        else if (!strcmp(key,"down")) n.down_bps = hy2_parse_bandwidth(v);
        else if (!strcmp(key,"fast-open")) n.fast_open = truthy(v);
        else if (!strcmp(key,"udp")) {
            if (!strcasecmp(v,"false") || !strcmp(v,"0")) n.no_udp = 1;
            else if (!truthy(v)) bad = 1;
        }
        else if (option_set(&n,key,v) != 1 && *v) bad = 1;
    }
    if (!ours) { st->foreign++; return 0; }
    if (!n.port || (n.hop_n && port)) n.port = (uint16_t)port;
    if (bad && !n.skip_reason[0]) snprintf(n.skip_reason,sizeof n.skip_reason,"неверное поле Mihomo");
    finish_name(&n);
    take(list,&n,node_check(&n),st);
    return 0;
}

static void parse_clash(const char *text, struct node_list *list, struct hy2_sub_stats *st) {
    yaml_parser_t p;
    yaml_event_t e = {0};
    int found = 0;
    if (!yaml_parser_initialize(&p)) { list->failed = 1; return; }
    yaml_parser_set_input_string(&p,(const unsigned char *)text,strlen(text));
    if (yaml_next(&p,&e) != YAML_STREAM_START_EVENT || yaml_next(&p,&e) != YAML_DOCUMENT_START_EVENT ||
        yaml_next(&p,&e) != YAML_MAPPING_START_EVENT) goto bad;
    while (yaml_next(&p,&e) != YAML_MAPPING_END_EVENT) {
        char *k = scalar(&e);
        if (!k) goto bad;
        int proxies = !strcmp(k,"proxies") || !strcmp(k,"Proxy");
        if (!yaml_next(&p,&e)) goto bad;
        if (!proxies) {
            if (yaml_skip(&p,&e)) goto bad;
            continue;
        }
        if (found++ || e.type != YAML_SEQUENCE_START_EVENT) goto bad;
        while (yaml_next(&p,&e) != YAML_SEQUENCE_END_EVENT) {
            if (e.type == YAML_MAPPING_START_EVENT) {
                if (clash_node(&p,&e,list,st)) goto bad;
            } else if (yaml_skip(&p,&e)) goto bad;
        }
    }
    if (yaml_next(&p,&e) != YAML_DOCUMENT_END_EVENT || yaml_next(&p,&e) != YAML_STREAM_END_EVENT) goto bad;
    goto done;
bad:
    list->n = 0;
    memset(st,0,sizeof *st);
    skip_note(st,&(struct hy2_node){.name="YAML",.skip_reason="подписка Mihomo не разобрана"});
done:
    yaml_event_delete(&e);
    yaml_parser_delete(&p);
}

static void parse_sub(const char *text, struct node_list *list, struct hy2_sub_stats *st) {
    memset(st, 0, sizeof *st);
    const char *s = text;
    while (isspace((unsigned char)*s)) s++;
    if (*s == '{' || *s == '[') {
        parse_json_doc(s, list, st);
        return;
    }
    if (looks_clash(s)) { parse_clash(s,list,st); return; }
    /* Список ссылок: разделители — перевод строки и пробел. */
    while (*s) {
        while (*s && isspace((unsigned char)*s)) s++;
        const char *e = s + strcspn(s, " \t\r\n");
        if (e > s) {
            struct hy2_node nd;
            int rc = hy2_parse_url(s, &nd);
            if (rc < 0) { if (memmem(s, (size_t)(e-s), "://", 3)) st->foreign++; }
            else take(list, &nd, rc, st);
        }
        s = e;
    }
}

size_t hy2_parse_sub(const char *text, struct hy2_node *out, size_t max, struct hy2_sub_stats *st) {
    struct node_list list = {.out=out, .cap=max};
    parse_sub(text, &list, st);
    return list.n;
}

/* base64 (обычный и URL-безопасный алфавиты, с набивкой и без). */
static size_t b64(const char *in, size_t n, char *out, size_t cap) {
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        int v;
        char c = in[i];
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+' || c == '-') v = 62;
        else if (c == '/' || c == '_') v = 63;
        else if (c == '=' || isspace((unsigned char)c)) continue;
        else return 0;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o + 1 >= cap) return 0;
            out[o++] = (char)((acc >> bits) & 0xff);
        }
    }
    out[o] = '\0';
    return o;
}

const char *hy2_sub_text(const char *raw, size_t raw_n, char *dec, size_t dec_n) {
    if (raw_n >= 3 && !memcmp(raw, "\xef\xbb\xbf", 3)) { raw += 3; raw_n -= 3; }
    if (strstr(raw, "://")) return raw;
    const char *s = raw;
    while (isspace((unsigned char)*s)) s++;
    if (!dec_n || *s == '{' || *s == '[' || looks_clash(s)) return raw;
    size_t o = b64(raw, raw_n, dec, dec_n);
    if (o && !memchr(dec, 0, o)) {
        char *text = dec;
        if (o >= 3 && !memcmp(text, "\xef\xbb\xbf", 3)) text += 3;
        s = text;
        while (isspace((unsigned char)*s)) s++;
        if (strstr(text, "://") || *s == '{' || *s == '[' || looks_clash(s)) return text;
    }
    return raw;
}

/* Подписка из файла целиком: буферы и массив узлов — в куче по размеру файла и числу узлов в нём
 * (как vless_load_sub). Массив растёт только для пригодных узлов. Потолок файла — 64 МиБ: защита от файла-не-подписки под этим
 * именем, а не размер подписки (тысяча узлов — сотни килобайт). NULL — файл не открылся, слишком
 * велик или нет памяти; иначе массив (free), *cnt — пригодных узлов. */
#define HY2_SUB_FILE_MAX ((size_t)64 << 20)
struct hy2_node *hy2_load_sub(const char *path, size_t *cnt, struct hy2_sub_stats *st) {
    *cnt = 0;
    if (st) memset(st, 0, sizeof(*st));
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END)) { fclose(f); return NULL; }
    long fl = ftell(f);
    if (fseek(f, 0, SEEK_SET) || fl < 0 || (size_t)fl > HY2_SUB_FILE_MAX) { fclose(f); return NULL; }
    size_t sz = (size_t)fl;
    char *raw = malloc(sz + 1);
    if (!raw) { fclose(f); return NULL; }
    size_t n = fread(raw, 1, sz + 1, f);
    int failed = ferror(f);
    if (fclose(f) || failed || n != sz || memchr(raw, 0, n)) { free(raw); return NULL; }
    raw[n] = '\0';
    /* Второй буфер нужен только когда возможна обёртка base64. */
    char *dec = NULL;
    if (!strpbrk(raw,":{[")) {
        dec = malloc(n + 1);
        if (!dec) { free(raw); return NULL; }
    }
    const char *text = hy2_sub_text(raw,n,dec,dec ? n+1 : 0);
    /* Grow only for supported nodes. A mixed feed need not reserve one large
     * hy2_node for every foreign URL (or every nested JSON type field). */
    struct hy2_sub_stats tmp;
    struct node_list list = {.grow=1};
    parse_sub(text, &list, st ? st : &tmp);
    if (list.failed) { free(list.out); list.out = NULL; }
    else if (!list.out) list.out = calloc(1, sizeof(*list.out)); /* empty, not I/O failure */
    else *cnt = list.n;
    free(raw);
    free(dec);
    return list.out;
}
