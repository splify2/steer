#ifndef STEER_EXITTRACE_H
#define STEER_EXITTRACE_H
#include <arpa/inet.h>
#include <string.h>
#include <time.h>

struct exit_sample { char ip[INET6_ADDRSTRLEN], cc[3]; long long at; };

/* В TLS-профиле: HTTPS с привязкой к указанному пути. Колбэк до connect — для слота пула. */
int http_exit_trace(const char *dev, uint32_t mark, int v6, struct exit_sample *s, char *why,
                    size_t wn, int (*prepare)(int, void *), void *arg);

/* Не урезать: префикс длинной испорченной строки может быть валидным IP. */
static inline int exit_field(const char *text, const char *key, char *out, size_t cap) {
    size_t k = strlen(key);
    out[0] = 0;
    for (const char *p = text; p && *p;) {
        size_t n = strcspn(p,"\r\n");
        if (n > k && p[k] == '=' && !memcmp(p,key,k)) {
            size_t len = n-k-1;
            if (!len || len >= cap) return -1;
            memcpy(out,p+k+1,len); out[len]=0;
            return 0;
        }
        p += n; p += strspn(p,"\r\n");
    }
    return -1;
}
static inline int exit_parse(const char *body, struct exit_sample *s) {
    struct exit_sample v = {0};
    unsigned char addr[16];
    if (exit_field(body,"ip",v.ip,sizeof v.ip) ||
        (inet_pton(AF_INET,v.ip,addr)!=1 && inet_pton(AF_INET6,v.ip,addr)!=1) ||
        exit_field(body,"loc",v.cc,sizeof v.cc) || v.cc[0]<'A' || v.cc[0]>'Z' || v.cc[1]<'A' || v.cc[1]>'Z') return -1;
    v.at = time(NULL); *s = v; return 0;
}
#endif
