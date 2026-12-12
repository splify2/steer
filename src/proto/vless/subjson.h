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

#endif
