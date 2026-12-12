/* Общий обход JSON для конфигураций подписки и поля extra ссылки. */
#ifndef STEER_SUBJSON_H
#define STEER_SUBJSON_H
#include "sublink.h"

/* cut — ширина первой строки, не влезшей в свой буфер (sj_str): значение с обрезкой — уже другое значение
 * (ключ, путь, имя сервера), и узел с ним объявляется непригодным (xray_outbound), а не уходит урезанным
 * (I-526). Имена и пропускаемые значения читает sj_str_soft — им обрезка не вредит. */
struct sj { const char *p; size_t cut; };

static inline void sj_ws(struct sj *j) {
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r') j->p++;
}

/* Строка в buf. Экранирование раскрывается целиком (sl_unescape): имена узлов приходят из панели
 * и содержат что угодно, а панели на Python и PHP пишут не-ASCII как \uXXXX, эмодзи — суррогатной
 * парой (\ud83d\udcf1). Прежний разбор снимал косую черту и оставлял «ud83dudcf1». Знак, которому
 * в buf не хватило места, не пишется вовсе: строка кончается на границе знака, а не посреди него.
 * Непонятая последовательность попадает в buf знаком без косой черты, и это лучше отказа: имя —
 * единственное поле, которому позволено быть любым. */
static inline int sj_str_x(struct sj *j, char *buf, size_t n, int soft) {
    sj_ws(j);
    if (n) buf[0] = 0;
    if (*j->p != '"') return -1;
    j->p++;
    size_t i = 0;
    int full = 0;
    while (*j->p && *j->p != '"') {
        char o[4] = { *j->p, 0, 0, 0 };
        size_t ol = 1;
        if (*j->p == '\\' && j->p[1]) {
            j->p += 1 + sl_unescape(j->p + 1, 0, o, &ol);
        } else {
            j->p++;
        }
        if (!soft && !o[0]) j->cut = SIZE_MAX;
        if (full || i + ol >= n) { full = 1; continue; }
        memcpy(buf + i, o, ol);
        i += ol;
    }
    if (*j->p != '"') {
        if (n) buf[0] = 0;
        if (!soft) j->cut = 1;
        return -1;
    }
    j->p++;
    if (n) buf[i] = '\0';
    if (full && !soft && !j->cut) j->cut = n;
    return 0;
}
static inline int sj_str(struct sj *j, char *buf, size_t n) { return sj_str_x(j, buf, n, 0); }
static inline int sj_str_soft(struct sj *j, char *buf, size_t n) { return sj_str_x(j, buf, n, 1); }

/* Пропустить одно значение любого типа. Нужен за тем же, за чем js_skip ридеру спеки
 * (src/lib/jsonr.c): чтобы незнакомый ключ
 * не толковался молча, а именно пропускался. */
static inline void sj_skip(struct sj *j) {
    sj_ws(j);
    if (*j->p == '"') { char t[8]; sj_str_soft(j, t, sizeof(t)); return; }
    if (*j->p == '{' || *j->p == '[') {
        char open = *j->p, close = open == '{' ? '}' : ']';
        int depth = 0;
        do {
            if (*j->p == '"') { char t[8]; sj_str_soft(j, t, sizeof(t)); continue; }
            if (*j->p == open) depth++;
            else if (*j->p == close) depth--;
            j->p++;
        } while (*j->p && depth > 0);
        return;
    }
    while (*j->p && *j->p != ',' && *j->p != '}' && *j->p != ']') j->p++;
}

/* Войти в объект и отдавать его ключи по одному. 0 — ключ в key, 1 — объект кончился,
 * -1 — это не объект. Значение читает вызывающий; не прочитал — обязан позвать sj_skip. */
static inline int sj_obj_key_raw(struct sj *j, int *first, char *key, size_t key_n) {
    sj_ws(j);
    if (*first) {
        if (*j->p != '{') return -1;
        j->p++;
        *first = 0;
    } else {
        sj_ws(j);
        if (*j->p == ',') j->p++;
    }
    sj_ws(j);
    if (*j->p == '}') { j->p++; return 1; }
    if (sj_str_soft(j, key, key_n) != 0) return -1;
    sj_ws(j);
    if (*j->p != ':') return -1;
    j->p++;
    return 0;
}

/* Панель может оставить пустой ключ (authority, flow, tls и другие) со
 * значением null. Для необязательного поля это то же, что отсутствие ключа.
 * Съедаем null здесь, иначе читатель строки или объекта остановится на нём. */
static inline int sj_obj_key(struct sj *j, int *first, char *key, size_t key_n) {
    for (;;) {
        int rc = sj_obj_key_raw(j, first, key, key_n);
        if (rc) return rc;
        sj_ws(j);
        if (strncmp(j->p, "null", 4)) return 0;
        j->p += 4;
    }
}

/* Тот же приём для массива: 0 — элемент начинается здесь, 1 — массив кончился. */
static inline int sj_arr_next(struct sj *j, int *first) {
    sj_ws(j);
    if (*first) {
        if (*j->p != '[') return -1;
        j->p++;
        *first = 0;
    } else {
        sj_ws(j);
        if (*j->p == ',') j->p++;
        /* После элемента бывает только запятая или конец массива. Всё прочее — брак, и на
         * нём разбор обязан ОСТАНОВИТЬСЯ: прежде он отвечал «есть следующий элемент», не
         * сдвигая указатель, а читатель элемента на не-объекте тоже не сдвигался — и цикл
         * крутился вечно на `[null]`, `[}`, порте строкой и ещё четырёх формах кривого JSON,
         * который приходит из интернета (подписка с панели). Висел и процесс туннеля, и
         * интерфейс. */
        else if (*j->p != ']') return -1;
    }
    sj_ws(j);
    if (*j->p == ']') { j->p++; return 1; }
    return 0;
}

/* В старых конфигах Xray закрепляли всю цепочку. Подмена проверкой
 * отдельного сертификата (pcs) меняла бы требование подписки. */
#define CHAIN_PIN "pinnedPeerCertificateChainSha256"
static inline void reject_chain_pin(struct vless_node *n) {
    static const char why[] = CHAIN_PIN ": хеш цепочки не поддержан";
    _Static_assert(sizeof why <= sizeof n->skip_reason, "причина отказа обрезана");
    memcpy(n->skip_reason, why, sizeof why);
}

static inline int ci_eq(const char *a, const char *b) {
    for (; *a && *b; a++, b++) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
    }
    return *a == *b;
}

static inline int sj_bool(struct sj *j) {
    sj_ws(j);
    if (!strncmp(j->p, "true", 4)) { j->p += 4; return 1; }
    if (!strncmp(j->p, "false", 5)) { j->p += 5; return 0; }
    sj_skip(j);
    return 0;
}

/* Панели передают ALPN и массивом, и строкой с запятыми. Длинный
 * неизвестный список оставляем отпечатку, целиком пропустив его в JSON. */
static inline void json_alpn(struct sj *j, char *out, size_t cap) {
    int first = 1;
    int r = sj_arr_next(j, &first);
    out[0] = 0;
    int full = 0;
    while (r != 1) {
        char value[64];
        if (sj_str_soft(j, value, sizeof value)) sj_skip(j);
        else if (value[0] && !full) {
            size_t len = strlen(out);
            if (len + !!len + strlen(value) >= cap) full = 1;
            else {
                if (len) out[len++] = ',';
                strcpy(out + len, value);
            }
        }
        if (r < 0 || (r = sj_arr_next(j, &first)) < 0) break;
    }
    if (full) out[0] = 0;
}

static inline void xray_security(struct sj *j, struct vless_node *n) {
    int reality = !strcmp(n->security, "reality");
    const char *public_key = NULL;
    int f2 = 1;
    char k2[64];
    while (sj_obj_key(j, &f2, k2, sizeof(k2)) == 0) {
        sj_ws(j);
        if (!strcmp(k2, "serverName")) sj_str(j, n->sni, sizeof(n->sni));
        else if (!strcmp(k2, "fingerprint")) {
            char fp[48];
            if (!sj_str_soft(j, fp, sizeof fp)) sl_set_fp(n, fp);
            else sj_skip(j);
        }
        else if (reality && !strcmp(k2, "password")) sj_str(j, n->pbk, sizeof n->pbk);
        else if (reality && !strcmp(k2, "publicKey")) { public_key = j->p; sj_skip(j); }
        else if (reality && !strcmp(k2, "shortId")) sj_str(j, n->sid, sizeof(n->sid));
        else if (reality && (!strcmp(k2, "mldsa65Verify") || !strcmp(k2, "pqv"))) {
            char *pv = malloc(4096);
            if (pv) { pv[0] = '\0'; sj_str(j, pv, 4096); sl_set_pqv(n, pv); free(pv); }
            else { n->pqv = SL_FULL; sj_skip(j); }
        }
        else if (reality) sj_skip(j);
        else if (!strcmp(k2, "alpn")) json_alpn(j, n->alpn, sizeof n->alpn);
        else if (ci_eq(k2, CHAIN_PIN)) { reject_chain_pin(n); sj_skip(j); }
        else if (!strcmp(k2, "pinnedPeerCertSha256") || !strcmp(k2, "pcs")) {
            char pv[1100] = "";
            sj_str(j, pv, sizeof pv);
            sl_add_pins(n, pv, 0);
        }
        else if (!strcmp(k2, "verifyPeerCertByName") || !strcmp(k2, "vcn")) {
            char vv[300] = "";
            sj_str(j, vv, sizeof vv);
            sl_set_vcn(n, vv);
        }
        else if (!strcmp(k2, "allowInsecure")) { if (sj_bool(j)) n->allow_insecure = 1; }
        else if (!strcmp(k2, "echConfigList")) {
            char ev[1400] = "";
            sj_str(j, ev, sizeof ev);
            sl_set_ech(n, ev);
        }
        else sj_skip(j);
    }
    /* У REALITY непустой password заменяет publicKey независимо от порядка ключей. */
    if (public_key && !n->pbk[0]) {
        const char *end = j->p;
        j->p = public_key;
        sj_str(j, n->pbk, sizeof n->pbk);
        j->p = end;
    }
}

static inline const char *xray_xhttp(struct sj *j, struct vless_node *n, const char *settings) {
    int first = 1;
    char k[64];
    const char *extra = NULL;
    j->p = settings;
    while (sj_obj_key(j, &first, k, sizeof k) == 0) {
        if (!strcmp(k, "path")) sj_str(j, n->path, sizeof n->path);
        else if (!strcmp(k, "mode")) sj_str(j, n->mode, sizeof n->mode);
        else if (!strcmp(k, "host")) sj_str(j, n->http_host, sizeof n->http_host);
        else {
            sj_ws(j);
            if (!strcmp(k, "extra") && *j->p == '{') extra = j->p;
            sj_skip(j);
        }
    }
    /* В Xray extra заменяет настройки, кроме host, path и mode. */
    return extra ? extra : settings;
}
#endif
