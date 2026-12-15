/* Общий разбор wg-quick для ядра, net1 и импорта. Здесь нет netlink, DNS и запуска команд. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "awg.h"
#include "wipe.h"

static const char *const U16_NAME[AWG_U16_N] = { "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4" };
static const char *const R16_NAME[AWG_R16_N] = {
    "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
    "KeepaliveTimeout", "MaxHandshakeAttempts",
};
static const char *const U8_NAME[AWG_U8_N] = { "RandomTrailers", "DisableCookies" };

void awg_secrets_wipe(struct awg_secrets *s) {
    if (s) steer_wipe(s, sizeof(*s));
}

void awg_conf_free(struct awg_conf *c) {
    if (!c) return;
    for (int i = 0; i < 5; i++) if (c->istr[i]) {
        steer_wipe(c->istr[i],strlen(c->istr[i]));
        free(c->istr[i]); c->istr[i] = NULL;
    }
}

/* ---- разбор файла ------------------------------------------------------------------- */

/* base64 ключа: ровно 44 знака, последний '=', 32 байта. Своя функция, а не общая из
 * расширенной сборки (xsconf.c): awg живёт в БАЗОВОМ движке, где ext нет. Строгость как у
 * wg: лишние биты в последнем знаке — отказ, иначе два разных текста давали бы один ключ,
 * и сверка «тот ли ключ» глазами обманывала бы. */
static int b64v(int ch) {
    if (ch >= 'A' && ch <= 'Z') return ch - 'A';
    if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9') return ch - '0' + 52;
    if (ch == '+') return 62;
    if (ch == '/') return 63;
    return -1;
}

int awg_key_from_b64(uint8_t out[AWG_KEY_LEN], const char *s) {
    if (strlen(s) != 44 || s[43] != '=') return -1;
    uint32_t acc = 0;
    size_t o = 0;
    for (int i = 0; i < 43; i++) {
        int v = b64v((unsigned char)s[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        if (i % 4 == 3) {
            out[o++] = (uint8_t)(acc >> 16);
            out[o++] = (uint8_t)(acc >> 8);
            out[o++] = (uint8_t)acc;
            acc = 0;
        }
    }
    /* Хвост: 3 знака = 18 бит, из них 16 — два последних байта, 2 младших обязаны быть 0. */
    if (acc & 3u) return -1;
    out[o++] = (uint8_t)(acc >> 10);
    out[o++] = (uint8_t)(acc >> 2);
    return o == AWG_KEY_LEN ? 0 : -1;
}

char *awg_dev_trim(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r') s++;
    size_t n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

/* Десятичное число в [lo, hi], вся строка. */
static int parse_num(const char *s, unsigned long lo, unsigned long hi, unsigned long *out) {
    if (!*s) return -1;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return -1;
    if (strlen(s) > 10) return -1;
    errno = 0;
    unsigned long v = strtoul(s, NULL, 10);
    if (errno || v < lo || v > hi) return -1;
    *out = v;
    return 0;
}

/* «N» или «N-M» с N ≤ M ≤ max. Так модуль записывает H1..H4 и параметры AmneziaWG 3. */
static int parse_range(const char *s, unsigned long max, unsigned long *lo, unsigned long *hi) {
    char buf[32];
    if (strlen(s) >= sizeof buf) return -1;
    snprintf(buf, sizeof buf, "%s", s);
    char *dash = strchr(buf, '-');
    if (dash) *dash = '\0';
    if (parse_num(awg_dev_trim(buf), 0, max, lo) != 0) return -1;
    if (!dash) { *hi = *lo; return 0; }
    if (parse_num(awg_dev_trim(dash + 1), 0, max, hi) != 0 || *hi < *lo) return -1;
    return 0;
}

static int parse_bool(const char *s, int *out) {
    if (!strcasecmp(s, "true") || !strcasecmp(s, "on") || !strcasecmp(s, "yes") || !strcmp(s, "1"))
        { *out = 1; return 0; }
    if (!strcasecmp(s, "false") || !strcasecmp(s, "off") || !strcasecmp(s, "no") || !strcmp(s, "0"))
        { *out = 0; return 0; }
    return -1;
}

/* «адрес[/префикс]». Без префикса — один хозяин (/32 или /128), как у wg-quick. */
int awg_prefix_parse(const char *s, struct awg_prefix *p) {
    char buf[64];
    if (strlen(s) >= sizeof buf) return -1;
    snprintf(buf, sizeof buf, "%s", s);
    char *sl = strchr(buf, '/');
    if (sl) *sl = '\0';
    memset(p, 0, sizeof(*p));
    if (inet_pton(AF_INET, buf, p->addr) == 1) { p->family = AF_INET; p->cidr = 32; }
    else if (inet_pton(AF_INET6, buf, p->addr) == 1) { p->family = AF_INET6; p->cidr = 128; }
    else return -1;
    if (sl) {
        unsigned long v;
        if (parse_num(sl + 1, 0, p->cidr, &v) != 0) return -1;
        p->cidr = (uint8_t)v;
    }
    return 0;
}

/* Endpoint: «хост:порт», «[v6]:порт». Литерал IPv6 без скобок — отказ: где кончается адрес и
 * начинается порт, в «fd00::1:51820» не решить, и любое угадывание однажды угадает не так. */
static int parse_endpoint(const char *s, struct awg_peer *pe) {
    char host[256];
    const char *port;
    if (*s == '[') {
        const char *rb = strchr(s, ']');
        if (!rb || rb[1] != ':' || (size_t)(rb - s - 1) >= sizeof host) return -1;
        memcpy(host, s + 1, (size_t)(rb - s - 1));
        host[rb - s - 1] = '\0';
        struct in6_addr a6;
        if (inet_pton(AF_INET6, host, &a6) != 1) return -1;
        port = rb + 2;
    } else {
        const char *c = strrchr(s, ':');
        if (!c || c == s || (size_t)(c - s) >= sizeof host) return -1;
        memcpy(host, s, (size_t)(c - s));
        host[c - s] = '\0';
        if (strchr(host, ':')) return -1;
        port = c + 1;
    }
    unsigned long v;
    if (parse_num(port, 1, 65535, &v) != 0) return -1;
    snprintf(pe->ep_host, sizeof pe->ep_host, "%s", host);
    pe->ep_port = (uint16_t)v;
    pe->has_ep = 1;
    return 0;
}

#define PERR(...) do { snprintf(err, errn, __VA_ARGS__); goto fail; } while (0)

int awg_conf_parse(const char *text, size_t n, struct awg_conf *c, struct awg_secrets *s,
                   char *err, size_t errn) {
    memset(c, 0, sizeof(*c));
    memset(s, 0, sizeof(*s));
    if (errn) err[0] = '\0';
    enum { SEC_NONE, SEC_IF, SEC_PEER } sec = SEC_NONE;
    int line_no = 0, seen_if = 0;
    struct awg_peer *pe = NULL;
    size_t pos = 0;
    /* Строка разбора — своя копия: файл читается целиком в буфер вызывающего, и резать его
     * нулями на месте значило бы портить чужой буфер. Размер строки ограничен — I1..I5 самые
     * длинные, и предел у них свой. */
    char *line = malloc(AWG_MAX_ISTR + 256);
    if (!line) { snprintf(err, errn, "нет памяти"); return -1; }

    while (pos < n) {
        size_t e = pos;
        while (e < n && text[e] != '\n') e++;
        line_no++;
        size_t len = e - pos;
        if (len >= AWG_MAX_ISTR + 256) PERR("строка %d длиннее допустимого", line_no);
        if (memchr(text + pos, 0, len)) PERR("строка %d: нулевой байт", line_no);
        memcpy(line, text + pos, len);
        line[len] = '\0';
        pos = e + 1;
        /* Комментарий — от '#' до конца строки, как у wg. Внутри I1..I5 решётки не бывает
         * (там теги <b 0x…>, <r N>, <t>). */
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *l = awg_dev_trim(line);
        if (!*l) continue;
        if (*l == '[') {
            if (!strcasecmp(l, "[Interface]")) {
                if (seen_if) PERR("строка %d: второй раздел [Interface]", line_no);
                sec = SEC_IF; seen_if = 1;
            } else if (!strcasecmp(l, "[Peer]")) {
                if (c->peer_n >= AWG_MAX_PEERS) PERR("строка %d: пиров больше %d", line_no, AWG_MAX_PEERS);
                pe = &c->peer[c->peer_n++];
                pe->aip_first = c->aips_n;
                sec = SEC_PEER;
            } else PERR("строка %d: неизвестный раздел", line_no);
            continue;
        }
        char *eq = strchr(l, '=');
        if (!eq) PERR("строка %d: нет знака «=»", line_no);
        *eq = '\0';
        char *key = awg_dev_trim(l), *val = awg_dev_trim(eq + 1);
        if (!*key) PERR("строка %d: пустое имя параметра", line_no);
        /* Если ключ по ошибке вставили вместо имени параметра, знак
         * заполнения base64 выглядит как разделитель. Не печатаем даже начало. */
        const char *kn=strlen(key)<=32 && !key[strspn(key,
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")] ? key : "?";
        if (sec == SEC_NONE) PERR("строка %d: параметр %s вне раздела", line_no, kn);
        unsigned long v, lo, hi;

        if (sec == SEC_IF) {
            if (!strcasecmp(key, "PrivateKey")) {
                if (awg_key_from_b64(s->priv, val) != 0)
                    PERR("строка %d: PrivateKey — не ключ WireGuard (44 знака base64)", line_no);
                s->has_priv = 1;
            } else if (!strcasecmp(key, "Address")) {
                /* Через запятую и повторными строками — оба способа wg-quick. */
                char *save;
                for (char *t = strtok_r(val, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
                    t = awg_dev_trim(t);
                    if (!*t) continue;
                    if (c->addr_n >= AWG_MAX_ADDRS) PERR("строка %d: адресов больше %d", line_no, AWG_MAX_ADDRS);
                    if (awg_prefix_parse(t, &c->addr[c->addr_n]) != 0)
                        PERR("строка %d: Address — не адрес или адрес/префикс", line_no);
                    c->addr_n++;
                }
            } else if (!strcasecmp(key, "MTU")) {
                /* 1280 — меньше IPv6 не живёт, а адрес v6 внутри туннеля обычен. */
                if (parse_num(val, 1280, 65535, &v) != 0) PERR("строка %d: MTU — число от 1280 до 65535", line_no);
                c->mtu = (int)v;
            } else if (!strcasecmp(key, "ListenPort")) {
                if (parse_num(val, 0, 65535, &v) != 0) PERR("строка %d: ListenPort — число от 0 до 65535", line_no);
                c->listen_port = (uint16_t)v;
                c->has_listen_port = 1;
            } else if (!strcasecmp(key, "DNS")) {
                /* Не применяется: DNS телефона и клиентов раздачи — дело резолвера движка и
                 * каналов, а не туннеля, и wg-quick, переписывающий resolv.conf, здесь был бы
                 * вторым хозяином одного и того же. Считаем, чтобы предупредить. */
                c->dns_n++;
            } else if (!strcasecmp(key, "Table")) {
                c->ignored |= AWG_IGN_TABLE;
            } else if (!strcasecmp(key, "FwMark")) {
                c->ignored |= AWG_IGN_FWMARK;
            } else if (!strcasecmp(key, "PreUp") || !strcasecmp(key, "PostUp") ||
                       !strcasecmp(key, "PreDown") || !strcasecmp(key, "PostDown")) {
                c->ignored |= AWG_IGN_SCRIPTS;
            } else if (!strcasecmp(key, "SaveConfig")) {
                c->ignored |= AWG_IGN_SAVE;
            } else if (!strcasecmp(key, "H1") || !strcasecmp(key, "H2") ||
                       !strcasecmp(key, "H3") || !strcasecmp(key, "H4")) {
                int k = key[1] - '1';
                if (parse_range(val, 0xffffffffUL, &lo, &hi) != 0)
                    PERR("строка %d: %s — число или диапазон N-M до 4294967295", line_no, kn);
                c->h[k] = (uint64_t)lo | ((uint64_t)hi << 32);
                c->h_has |= 1u << k;
            } else if ((key[0] == 'I' || key[0] == 'i') && key[1] >= '1' && key[1] <= '5' && !key[2]) {
                int k = key[1] - '1';
                if (!*val) continue;    /* пустое значение — как отсутствие */
                if (strlen(val) >= AWG_MAX_ISTR) PERR("строка %d: %s длиннее допустимого", line_no, kn);
                free(c->istr[k]);
                c->istr[k] = strdup(val);
                if (!c->istr[k]) PERR("нет памяти");
            } else if (!strcasecmp(key, "HeaderProtectionKey")) {
                if (awg_key_from_b64(s->hpk, val) != 0)
                    PERR("строка %d: HeaderProtectionKey — не ключ (44 знака base64)", line_no);
                c->has_hpk = 1;
            } else {
                int hit = 0;
                for (int k = 0; k < AWG_U16_N && !hit; k++)
                    if (!strcasecmp(key, U16_NAME[k])) {
                        if (parse_num(val, 0, 65535, &v) != 0)
                            PERR("строка %d: %s — число от 0 до 65535", line_no, kn);
                        c->u16[k] = (uint16_t)v; c->u16_has |= 1u << k; hit = 1;
                    }
                for (int k = 0; k < AWG_R16_N && !hit; k++)
                    if (!strcasecmp(key, R16_NAME[k])) {
                        if (parse_range(val, 65535, &lo, &hi) != 0)
                            PERR("строка %d: %s — число или диапазон N-M до 65535", line_no, kn);
                        c->r16[k] = (uint32_t)lo | ((uint32_t)hi << 16); c->r16_has |= 1u << k; hit = 1;
                    }
                for (int k = 0; k < AWG_U8_N && !hit; k++)
                    if (!strcasecmp(key, U8_NAME[k])) {
                        int b;
                        if (parse_bool(val, &b) != 0) PERR("строка %d: %s — true или false", line_no, kn);
                        c->u8v[k] = (uint8_t)b; c->u8_has |= 1u << k; hit = 1;
                    }
                if (!hit) PERR("строка %d: неизвестный параметр %s в [Interface]", line_no, kn);
            }
        } else {
            size_t pi = (size_t)(pe - c->peer);
            if (!strcasecmp(key, "PublicKey")) {
                if (awg_key_from_b64(pe->pub, val) != 0)
                    PERR("строка %d: PublicKey — не ключ WireGuard (44 знака base64)", line_no);
                /* Ключ пира — не секрет и лежит в conf. Отдельного признака «задан» нет:
                 * нулевой ключ WireGuard недопустим, по нему и проверяется в конце разбора. */
            } else if (!strcasecmp(key, "PresharedKey")) {
                if (awg_key_from_b64(s->psk[pi], val) != 0)
                    PERR("строка %d: PresharedKey — не ключ (44 знака base64)", line_no);
                pe->has_psk = 1;
            } else if (!strcasecmp(key, "Endpoint")) {
                if (parse_endpoint(val, pe) != 0)
                    PERR("строка %d: Endpoint — хост:порт или [IPv6]:порт", line_no);
            } else if (!strcasecmp(key, "AllowedIPs")) {
                /* Пир обязан владеть непрерывным срезом общего массива: AllowedIPs после
                 * следующего [Peer] сюда не попадает по построению (pe — последний пир). */
                char *save;
                for (char *t = strtok_r(val, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
                    t = awg_dev_trim(t);
                    if (!*t) continue;
                    if (c->aips_n >= AWG_MAX_AIPS)
                        PERR("строка %d: AllowedIPs больше %d на файл", line_no, AWG_MAX_AIPS);
                    if (awg_prefix_parse(t, &c->aips[c->aips_n]) != 0)
                        PERR("строка %d: AllowedIPs — адрес или адрес/префикс", line_no);
                    c->aips_n++;
                    pe->aip_n++;
                }
            } else if (!strcasecmp(key, "PersistentKeepalive")) {
                if (!strcasecmp(val, "off")) { lo = hi = 0; }
                else if (parse_range(val, 65535, &lo, &hi) != 0)
                    PERR("строка %d: PersistentKeepalive — секунды, диапазон N-M или off", line_no);
                pe->keepalive = (uint32_t)lo | ((uint32_t)hi << 16);
            } else if (!strcasecmp(key, "RelayKey")) {
                if (awg_key_from_b64(s->relay[pi], val)) PERR("строка %d: неверный RelayKey", line_no);
                pe->has_relay = 1;
            } else if (!strcasecmp(key, "RelayPath")) {
                size_t len = strlen(val);
                if (len > 128 || len % 2 || strspn(val, "0123456789abcdefABCDEF") != len)
                    PERR("строка %d: RelayPath — до 64 байт в hex", line_no);
                pe->relay_len = len / 2;
                for (size_t j = 0; j < len; j += 2) {
                    char pair[] = {val[j], val[j+1], 0};
                    s->path[pi][j/2] = strtoul(pair, NULL, 16);
                }
            } else if (!strcasecmp(key, "AdvancedSecurity")) {
                int b;
                if (parse_bool(val, &b) != 0) PERR("строка %d: AdvancedSecurity — true или false", line_no);
                pe->adv_sec = b; pe->has_adv_sec = 1;
            } else PERR("строка %d: неизвестный параметр %s в [Peer]", line_no, kn);
        }
    }

    if (!seen_if) PERR("нет раздела [Interface]");
    if (!s->has_priv) PERR("в [Interface] нет PrivateKey");
    if (!c->peer_n) PERR("нет ни одного [Peer]");
    static const uint8_t zero[AWG_KEY_LEN];
    for (size_t i = 0; i < c->peer_n; i++) {
        if (!memcmp(c->peer[i].pub, zero, AWG_KEY_LEN))
            PERR("у [Peer] №%zu нет PublicKey", i + 1);
        for (size_t k = 0; k < i; k++)
            if (!memcmp(c->peer[i].pub, c->peer[k].pub, AWG_KEY_LEN))
                PERR("PublicKey [Peer] №%zu повторяет №%zu", i + 1, k + 1);
    }
    /* Проверки, которые ядро делает само, но отвечает на них одним EINVAL без объяснения (а
     * причину пишет только в отладочный журнал ядра). Здесь их называют словами. */
    if ((c->u16_has & (1u << AWG_JMIN)) && (c->u16_has & (1u << AWG_JMAX)) &&
        c->u16[AWG_JMIN] > c->u16[AWG_JMAX])
        PERR("Jmin больше Jmax");
    for (int a = 0; a < 4; a++)
        for (int b = a + 1; b < 4; b++) {
            if (!((c->h_has >> a) & 1) || !((c->h_has >> b) & 1)) continue;
            uint32_t alo = (uint32_t)c->h[a], ahi = (uint32_t)(c->h[a] >> 32);
            uint32_t blo = (uint32_t)c->h[b], bhi = (uint32_t)(c->h[b] >> 32);
            if (alo <= bhi && blo <= ahi) PERR("H%d и H%d пересекаются — модуль их не примет", a + 1, b + 1);
        }
    steer_wipe(line, AWG_MAX_ISTR + 256);
    free(line);
    return 0;
fail:
    steer_wipe(line, AWG_MAX_ISTR + 256);
    free(line);
    awg_conf_free(c);
    awg_secrets_wipe(s);
    return -1;
}

int awg_conf_load(const char *path, struct awg_conf *c, struct awg_secrets *s,
                  char *err, size_t errn) {
    memset(c, 0, sizeof(*c));
    memset(s, 0, sizeof(*s));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { snprintf(err, errn, "%s: %s", path, strerror(errno)); return -1; }
    struct stat st;
    /* Предел размера — от худшего законного файла: пять I по 16 КБ и тысяча AllowedIPs. */
    if (fstat(fd, &st) != 0) {
        snprintf(err, errn, "%s: %s", path, strerror(errno));
        close(fd);
        return -1;
    }
    if (st.st_size < 0 || st.st_size > 256 * 1024) {
        close(fd);
        snprintf(err, errn, "%s: файл слишком большой для конфигурации туннеля", path);
        return -1;
    }
    size_t cap = (size_t)st.st_size + 1, got = 0;
    char *buf = malloc(cap);
    if (!buf) { close(fd); snprintf(err, errn, "нет памяти"); return -1; }
    int rc = -1;
    /* Один запасной байт отличает EOF от роста файла после fstat. */
    while (got < cap) {
        ssize_t r = read(fd, buf + got, cap - got);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { snprintf(err, errn, "%s: %s", path, strerror(errno)); goto out; }
        if (!r) break;
        got += (size_t)r;
    }
    if (got != cap - 1) {
        snprintf(err, errn, "%s: размер файла изменился при чтении", path);
        goto out;
    }
    rc = awg_conf_parse(buf, got, c, s, err, errn);
out:
    close(fd);
    steer_wipe(buf, cap);   /* в буфере был текст с приватным ключом */
    free(buf);
    return rc;
}

/* Задан ли H со значением, отличным от поведения WireGuard. Типы сообщений WireGuard — 1..4,
 * и H1=1, H2=2, H3=3, H4=4 одним числом — это обычный WireGuard, записанный явно (так
 * выглядят файлы Amnezia с выключенной обфускацией). */
static int h_nondefault(const struct awg_conf *c, int k) {
    if (!((c->h_has >> k) & 1)) return 0;
    return c->h[k] != (uint64_t)(k + 1) * 0x100000001ull;
}

int awg_conf_needs_awg(const struct awg_conf *c) {
    for (int k = 0; k < AWG_U16_N; k++)
        if (((c->u16_has >> k) & 1) && c->u16[k]) return 1;
    for (int k = 0; k < 4; k++)
        if (h_nondefault(c, k)) return 1;
    for (int k = 0; k < 5; k++)
        if (c->istr[k]) return 1;
    for (int k = 0; k < AWG_R16_N; k++)
        if (((c->r16_has >> k) & 1) && c->r16[k]) return 1;
    for (int k = 0; k < AWG_U8_N; k++)
        if (((c->u8_has >> k) & 1) && c->u8v[k]) return 1;
    if (c->has_hpk) return 1;
    for (size_t i = 0; i < c->peer_n; i++) {
        if (c->peer[i].has_relay || c->peer[i].relay_len) return 1;
        if (c->peer[i].has_adv_sec && c->peer[i].adv_sec) return 1;
        /* Диапазон keepalive — только у AmneziaWG 3; одно число понимает и WireGuard. */
        if ((c->peer[i].keepalive & 0xffff) != (c->peer[i].keepalive >> 16)) return 1;
    }
    return 0;
}

/* Версии семейства: см. объявление. Сверено с историей uapi модуля: версия 1 — J*, S1, S2,
 * H1..H4 одним u32 (2024); версия 2 — S3, S4, I1..I5 и H строкой «lo-hi» (2025, e939553);
 * версия 3 — параметры AmneziaWG 3, H как u64, keepalive диапазоном (2026, b6ca11f). */
int awg_conf_min_version(const struct awg_conf *c, const char **why) {
    const char *w = NULL;
    int v = 1;
    for (int k = 0; k < AWG_R16_N; k++)
        if ((c->r16_has >> k) & 1) { v = 3; w = R16_NAME[k]; }
    for (int k = 0; k < AWG_U8_N; k++)
        if ((c->u8_has >> k) & 1) { v = 3; w = U8_NAME[k]; }
    if (c->has_hpk) { v = 3; w = "HeaderProtectionKey"; }
    for (size_t i = 0; i < c->peer_n; i++)
        if ((c->peer[i].keepalive & 0xffff) != (c->peer[i].keepalive >> 16)) {
            v = 3; w = "диапазон PersistentKeepalive";
        }
    if (v < 2) {
        if (c->u16_has & ((1u << AWG_S3) | (1u << AWG_S4))) { v = 2; w = "S3/S4"; }
        for (int k = 0; k < 5; k++) if (c->istr[k]) { v = 2; w = "I1..I5"; }
        for (int k = 0; k < 4; k++)
            if (((c->h_has >> k) & 1) && (uint32_t)c->h[k] != (uint32_t)(c->h[k] >> 32)) {
                v = 2; w = "диапазон H1..H4";
            }
    }
    if (why) *why = w;
    return v;
}

