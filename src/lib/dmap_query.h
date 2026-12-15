#ifndef STEER_DMAP_QUERY_H
#define STEER_DMAP_QUERY_H

#include <string.h>

/* Одно необязательное слово протокола v1. Вместе с «dns-map » и переводом строки
 * укладывается в 512 байт. Клиент steer и прямая подкоманда кодируют флаги одинаково. */
struct dmap_query { char word[504]; };

static inline int dmap_query_add(struct dmap_query *q, const char *flag, const char *value) {
    if (strcmp(flag, "--name") && strcmp(flag, "--ip") && strcmp(flag, "--channel") &&
        strcmp(flag, "--limit") && strcmp(flag, "--cursor")) return -1;
    static const char hex[] = "0123456789ABCDEF";
    size_t n = strlen(q->word), len = strlen(flag + 2);
    if (n + len + 2 >= sizeof(q->word)) return -1;
    if (n) q->word[n++] = '&';
    memcpy(q->word + n, flag + 2, len);
    n += len;
    q->word[n++] = '=';
    for (const unsigned char *p = (const unsigned char *)value; *p; p++) {
        int escape = *p <= ' ' || *p >= 127 || *p == '%' || *p == '&' || *p == '=';
        if (n + (escape ? 3 : 1) >= sizeof(q->word)) return -1;
        if (escape) {
            q->word[n++] = '%';
            q->word[n++] = hex[*p >> 4];
            q->word[n++] = hex[*p & 15];
        } else q->word[n++] = (char)*p;
    }
    q->word[n] = '\0';
    return 0;
}

#endif
