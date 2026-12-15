/* Значение по пути в ответе JSON — для ответов API Cloudflare и проверок через туннель.
 *
 * Читатель спеки (src/lib/jsonr.c) ходит по документу известной формы и отказывает на чужой; здесь
 * форма чужая и меняется без спроса, поэтому нужен поиск: пройти к значению по пути, пропуская всё
 * остальное (js_skip). Поверх тех же js_*, своего разбора не заводим. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "jsonr.h"
#include "wbjson.h"

/* Пропустить значение под j, не копируя строк: у js_skip строка внутри значения ограничена буфером
 * в 512 байт, а в ответе API бывают строки длиннее (ключи, лицензии) — на них обход обрывался, и
 * поля после них не находились (включение MASQUE, 2026-10-12). */
static int skip_str(struct js *j) {
    if (*j->p != '"') return -1;
    for (j->p++; *j->p; j->p++) {
        if (*j->p == '\\') { if (!*++j->p) return -1; continue; }
        if (*j->p == '"') { j->p++; return 0; }
    }
    return -1;
}

static int skip_val(struct js *j) {
    js_ws(j);
    if (*j->p == '"') return skip_str(j);
    if (*j->p == '{' || *j->p == '[') {
        int depth = 0;
        do {
            if (*j->p == '"') { if (skip_str(j)) return -1; continue; }
            if (*j->p == '{' || *j->p == '[') depth++;
            else if (*j->p == '}' || *j->p == ']') depth--;
            if (!*j->p) return -1;
            j->p++;
        } while (depth > 0);
        return 0;
    }
    while (*j->p && *j->p != ',' && *j->p != '}' && *j->p != ']') j->p++;
    return 0;
}

/* Четыре шестнадцатеричные цифры с p в *v. 0 — они. */
static int hex4(const char *p, unsigned *v) {
    unsigned r = 0;
    for (int i = 0; i < 4; i++) {
        int d = p[i] >= '0' && p[i] <= '9' ? p[i] - '0' : p[i] >= 'a' && p[i] <= 'f' ? p[i] - 'a' + 10
              : p[i] >= 'A' && p[i] <= 'F' ? p[i] - 'A' + 10 : -1;
        if (d < 0) return -1;
        r = r << 4 | (unsigned)d;
    }
    *v = r;
    return 0;
}

/* Строка с позиции p (кавычка) в out: экранирования JSON целиком (\\n — перевод строки, а не «n»:
 * так ключ PEM в ответе API терял переводы строк и получал лишние буквы). \\uXXXX — в UTF-8. */
static int get_str(const char *p, char *out, size_t n) {
    if (*p++ != '"') return -1;
    size_t o = 0;
    while (*p && *p != '"') {
        unsigned c = (unsigned char)*p++;
        if (c < 0x20) return -1;
        if (c == '\\') {
            switch (*p++) {
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'u': {
                unsigned v = 0;
                if (hex4(p, &v) != 0 || !v) return -1;
                p += 4;
                /* Суррогатная пара \uD83D\uDE00 — один знак за пределами BMP (эмодзи в имени
                 * устройства, в названии точки). Кодировать половины порознь значило писать CESU-8,
                 * которое не UTF-8, а потом отдавать его в JSON статуса (I-543). Одиночная половина
                 * — U+FFFD, как делают разборщики JSON. */
                if (v >= 0xD800 && v < 0xDC00) {
                    unsigned w = 0;
                    if (p[0] == '\\' && p[1] == 'u' && hex4(p + 2, &w) == 0 && w >= 0xDC00 && w < 0xE000) {
                        v = 0x10000 + ((v - 0xD800) << 10) + (w - 0xDC00);
                        p += 6;
                    } else v = 0xFFFD;
                } else if (v >= 0xDC00 && v < 0xE000) v = 0xFFFD;
                char u[4];
                size_t ul = v < 0x80 ? 1 : v < 0x800 ? 2 : v < 0x10000 ? 3 : 4;
                if (ul == 1) u[0] = (char)v;
                else if (ul == 2) { u[0] = (char)(0xc0 | v >> 6); u[1] = (char)(0x80 | (v & 0x3f)); }
                else if (ul == 3) { u[0] = (char)(0xe0 | v >> 12); u[1] = (char)(0x80 | ((v >> 6) & 0x3f)); u[2] = (char)(0x80 | (v & 0x3f)); }
                else { u[0] = (char)(0xf0 | v >> 18); u[1] = (char)(0x80 | ((v >> 12) & 0x3f)); u[2] = (char)(0x80 | ((v >> 6) & 0x3f)); u[3] = (char)(0x80 | (v & 0x3f)); }
                if (o + ul >= n) return -1;
                memcpy(out + o, u, ul);
                o += ul;
                continue;
            }
            default: return -1;
            }
        }
        if (o + 1 >= n) return -1;
        out[o++] = (char)c;
    }
    if (*p != '"') return -1;
    out[o] = '\0';
    return 0;
}

/* Встать на значение под ключом key в объекте под j. 0 — стоим на значении. */
static int obj_key(struct js *j, const char *key, size_t kn, struct err *e) {
    if (js_lit(j, '{') != 0) return -1;
    js_ws(j);
    if (*j->p == '}') return -1;
    for (;;) {
        js_ws(j);
        /* Ключ — сравнением на месте: ключи ответа короткие и без экранирования, а длинный чужой ключ
         * просто не совпадёт. */
        const char *k = j->p + 1;
        if (skip_str(j) != 0) return -1;
        size_t klen = (size_t)(j->p - k) - 1;        /* без закрывающей кавычки */
        if (js_lit(j, ':') != 0) return -1;
        if (klen == kn && !memcmp(k, key, kn)) { js_ws(j); return 0; }
        (void)e;
        if (skip_val(j) != 0) return -1;
        if (js_lit(j, ',') != 0) return -1;
    }
}

/* Встать на элемент idx массива под j. */
static int arr_idx(struct js *j, unsigned long idx, struct err *e) {
    if (js_lit(j, '[') != 0) return -1;
    js_ws(j);
    if (*j->p == ']') return -1;
    for (unsigned long i = 0;; i++) {
        js_ws(j);
        if (i == idx) return 0;
        (void)e;
        if (skip_val(j) != 0 || js_lit(j, ',') != 0) return -1;
    }
}

static int get_value(const char *doc, const char *path, char *out, size_t n, int string_only) {
    if (!doc || !n) return -1;
    struct js j = { doc };
    struct err e;
    e.msg[0] = '\0';
    for (const char *s = path; *s;) {
        size_t sl = strcspn(s, ".");
        js_ws(&j);
        char *end;
        unsigned long idx = strtoul(s, &end, 10);
        int r = *j.p == '[' && end == s + sl && sl ? arr_idx(&j, idx, &e) : obj_key(&j, s, sl, &e);
        if (r != 0) return -1;
        s += sl;
        if (*s == '.') s++;
    }
    js_ws(&j);
    if (*j.p == '"') {
        if (!get_str(j.p, out, n)) return 0;
        out[0] = 0; /* необязательное поле не должно оставить обрывок адреса или города */
        return -1;
    }
    if (string_only || *j.p == '{' || *j.p == '[' || !*j.p) return -1;
    size_t vl = strcspn(j.p, ",}] \t\r\n");
    if (!vl || vl >= n) return -1;
    memcpy(out, j.p, vl);
    out[vl] = '\0';
    return 0;
}

int wb_json_get(const char *doc, const char *path, char *out, size_t n) {
    return get_value(doc, path, out, n, 0);
}

int wb_json_string(const char *doc, const char *path, char *out, size_t n) {
    return get_value(doc, path, out, n, 1);
}

/* Разобрать ответ целиком: статус, заголовки, тело (Content-Length, chunked или до закрытия). Тело
 * пишется на место в buf (chunked сжимается). 0 — разобрано; -1 — не HTTP; -2 — ответ оборван:
 * тела меньше Content-Length или у chunked нет завершающего куска. Раньше обрыв считался концом
 * ответа, и усечённое тело принималось за целое (I-543). Без Content-Length и chunked концом тела
 * служит закрытие соединения — вызывающий обязан отличить его от обрыва сам. */
int wb_http_split(char *buf, size_t n, int *status, size_t *body_off, size_t *body_n) {
    if (n < 12 || memcmp(buf, "HTTP/1.", 7) || (buf[7] != '0' && buf[7] != '1') || buf[8] != ' ') return -1;
    *status = 0;
    for (int i = 9; i < 12; i++) {
        if (buf[i] < '0' || buf[i] > '9') return -1;
        *status = *status * 10 + buf[i] - '0';
    }
    const char *end = memmem(buf, n, "\r\n\r\n", 4);
    if (!end || (buf[12] != '\r' && buf[12] != ' ')) return -1;
    size_t hoff = (size_t)(end - buf) + 4, clen = 0;
    int chunked = 0, have_len = 0;
    /* Ответ ограничен n байтами и не обязан оканчиваться нулём. */
    const char *line = memmem(buf, hoff, "\r\n", 2);
    while (line < end) {
        const char *h = line + 2;
        line = memmem(h, (size_t)(end + 2 - h), "\r\n", 2);
        if (!line) return -1;
        const char *last = line;
        while (last > h && (last[-1] == ' ' || last[-1] == '\t')) last--;
        if (last - h >= 18 && !strncasecmp(h, "Transfer-Encoding:", 18)) {
            h += 18;
            while (h < last && (*h == ' ' || *h == '\t')) h++;
            if (last - h != 7 || strncasecmp(h, "chunked", 7)) return -1;
            chunked = 1;
        } else if (last - h >= 15 && !strncasecmp(h, "Content-Length:", 15)) {
            h += 15;
            while (h < last && (*h == ' ' || *h == '\t')) h++;
            if (h == last) return -1;
            size_t len = 0;
            for (; h < last; h++) {
                unsigned d = (unsigned)(*h - '0');
                if (d > 9 || len > (SIZE_MAX - d) / 10) return -1;
                len = len * 10 + d;
            }
            if (have_len && len != clen) return -1;
            clen = len;
            have_len = 1;
        }
    }
    *body_off = hoff;
    if (!chunked) {
        if (clen > n - hoff) return -2;
        *body_n = have_len ? clen : n - hoff;
        return 0;
    }
    size_t r = hoff, w = hoff;
    for (;;) {
        const char *nl = memmem(buf + r, n - r, "\r\n", 2);
        if (!nl) return -2;
        size_t len = 0;
        const char *p = buf + r;
        for (; p < nl && *p != ';'; p++) {
            int d = *p >= '0' && *p <= '9' ? *p - '0' : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10
                  : *p >= 'A' && *p <= 'F' ? *p - 'A' + 10 : -1;
            if (d < 0 || len > (SIZE_MAX - d) / 16) return -1;
            len = len * 16 + d;
        }
        if (p == buf + r) return -1;
        r = (size_t)(nl - buf) + 2;
        if (!len) {
            /* После нулевого куска идут необязательные трейлеры и пустая строка. */
            if (!memmem(nl, n - r + 2, "\r\n\r\n", 4)) return -2;
            *body_n = w - hoff;
            return 0;
        }
        if (len > n - r || n - r - len < 2) return -2;
        if (memcmp(buf + r + len, "\r\n", 2)) return -1;
        memmove(buf + w, buf + r, len);
        w += len;
        r += len + 2;
    }
}
