/* Снимок связок DNSD для локального монитора (docs/ctl.md, dns-map).
 *
 * Читаем сами таблицы, без копии, сортировки, очистки и повторного матчинга правил.
 * Ни указатели, ни состояние читателя между страницами не храним. Курсор называет
 * следующую ячейку, а не число совпадений с начала. Даже запрос с редким фильтром
 * занимает один короткий проход. Уплотнение таблиц между запросами может сдвинуть
 * запись, поэтому монитор периодически начинает новый обход. */
#include "dnsd_int.h"
#include "dmap_query.h"
#include "jsonw.h"
#include "utf8text.h"
#include <poll.h>

#define DMAP_SCAN 512
#define DMAP_LIMIT 128

struct map_filter {
    struct dmap_query query;
    const char *name, *channel;
    int af;
    uint8_t ip[16];
    unsigned limit;
    int fake;
    size_t pos;              /* real-ip — индекс, fake-IP — 2 * индекс + признак IPv6 */
};

static int digit16(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* В одном слове ctl допускаются пробелы и UTF-8 в имени канала через %XX.
 * Отдельно проверяем раскодированное значение, в том числе у прямого клиента DNSD. */
static int decode(char *s) {
    char *dst = s;
    while (*s) {
        unsigned char c = *s++;
        if (c < '!' || c > '~' || c == '=') return -1;
        if (c == '%') {
            if (digit16(s[0]) < 0 || digit16(s[1]) < 0) return -1;
            c = digit16(s[0]) * 16 + digit16(s[1]);
            if (c < ' ' || c == 127) return -1;
            s += 2;
        }
        *dst++ = (char)c;
    }
    *dst = '\0';
    return 0;
}

static int number(const char *s, size_t *n) {
    if (!*s || s[strspn(s, "0123456789")]) return -1;
    errno = 0;
    unsigned long long v = strtoull(s, NULL, 10);
    if (errno || v > SIZE_MAX) return -1;
    *n = (size_t)v;
    return 0;
}

static int parse_filter(struct map_filter *f, const char *query) {
    memset(f, 0, sizeof(*f));
    if (strlen(query) >= sizeof(f->query.word)) return -1;
    strcpy(f->query.word, query);
    int cursor = 0;
    char *p = f->query.word;
    while (*p) {
        char *next = strchr(p, '&');
        if (next) {
            *next++ = '\0';
            if (!*next) return -1;
        }
        char *v = strchr(p, '=');
        if (!v) return -1;
        *v++ = '\0';
        if (!*v || decode(v)) return -1;
        if (!strcmp(p, "name") && !f->name) {
            size_t n = strlen(v);
            if (v[n - 1] == '.') v[n - 1] = '\0';
            if (!dns_name_ok(v)) return -1;
            str_lower(v);
            f->name = v;
        } else if (!strcmp(p, "channel") && !f->channel) {
            if (strlen(v) >= sizeof(g_dch->chan) || !label_ok(v)) return -1;
            f->channel = v;
        } else if (!strcmp(p, "ip") && !f->af) {
            f->af = strchr(v, ':') ? AF_INET6 : AF_INET;
            if (inet_pton(f->af, v, f->ip) != 1) return -1;
        } else if (!strcmp(p, "limit") && !f->limit) {
            size_t n;
            if (number(v, &n) || !n || n > DMAP_LIMIT) return -1;
            f->limit = (unsigned)n;
        } else if (!strcmp(p, "cursor") && !cursor) {
            if ((*v != 'r' && *v != 'f') || number(v + 1, &f->pos)) return -1;
            f->fake = *v == 'f';
            cursor = 1;
        } else return -1;
        if (!next) break;
        p = next;
    }
    if (!f->limit) f->limit = 64;
    return 0;
}

int dmap_valid(const char *query) {
    struct map_filter f;
    return parse_filter(&f, query) == 0;
}

struct map_row {
    const char *name;
    int hit, v6;
    uint8_t ip[16], backend[16];
    uint32_t ttl;            /* положительный у real-ip, у подмены срока нет */
};

static int map_row(const struct map_filter *f, time_t now, struct map_row *row) {
    if (!f->fake) {
        const struct realip_ent *e = realip_at(f->pos);
        if (!e || e->expires <= now) return 0;
        row->name = e->domain;
        row->hit = e->rules_gen == g_rules_gen ? e->hit : -1;
        row->v6 = e->v6;
        memcpy(row->ip, e->addr, sizeof(row->ip));
        row->ttl = (uint32_t)(e->expires - now);
    } else {
        /* Номер пула общий. Само резервирование номера не означает, что клиенту
         * выдавались оба семейства. Показываем только известные подмены, включая
         * сохранённые на время пересборки таблицы (как fakeip_state_serialize). */
        const struct fakeip_entry *e = &g_fakeip.entries[f->pos / 2];
        row->name = e->domain;
        row->ttl = 0;
        row->v6 = f->pos & 1;
        if (row->v6) {
            if (!e->has_real6 && !e->has_real6_saved) return 0;
            fakeip6_of(e->addr, row->ip);
            memcpy(row->backend, e->real6, 16);
            row->hit = dch_first(e->sets6);
        } else {
            uint32_t real = e->real_host ? e->real_host : e->real_saved;
            if (!real) return 0;
            uint32_t a = htonl(e->addr), b = htonl(real);
            memcpy(row->ip, &a, 4);
            memcpy(row->backend, &b, 4);
            row->hit = dch_first(e->sets);
        }
    }
    if (f->name && strcmp(f->name, row->name)) return 0;
    if (f->af) {
        size_t len = row->v6 ? 16 : 4;
        if (f->af != (row->v6 ? AF_INET6 : AF_INET)) return 0;
        if (memcmp(row->ip, f->ip, len) && (!f->fake || memcmp(row->backend, f->ip, len))) return 0;
    }
    return 1;
}

static int map_next(struct map_filter *f) {
    if (!f->fake && f->pos >= realip_count()) {
        f->fake = 1;
        f->pos = 0;
    }
    return !f->fake || f->pos / 2 < g_fakeip.n;
}

/* В метке DNS встречается и UTF-8, и произвольная последовательность байт.
 * Сохраняем читаемый текст, а при неверной кодировке экранируем байты как dns-log. */
static void map_string(FILE *out, const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    while (*p) {
        size_t n = *p < 128 ? 1 : utf8_multibyte(p);
        if (!n) { jsonw_str_ascii(out, s); return; }
        p += n;
    }
    jsonw_str(out, s);
}

int dmap_render(const char *query, char page[DMAP_PAGE_MAX]) {
    struct map_filter f;
    if (g_dmap_disabled || parse_filter(&f, query)) return -1;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return -1;
    FILE *out = fmemopen(page, DMAP_PAGE_MAX, "w");
    if (!out) return -1;
    fputs("{\"schema\":1,\"running\":true,\"entries\":[", out);
    unsigned count = 0;
    for (unsigned scan = 0; scan < DMAP_SCAN && count < f.limit && map_next(&f); scan++, f.pos++) {
        struct map_row row;
        if (!map_row(&f, ts.tv_sec, &row)) continue;
        const struct dchan *ch = row.hit >= 0 && (size_t)row.hit < g_dch_n ? &g_dch[row.hit] : NULL;
        if (f.channel && (!ch || strcmp(ch->chan, f.channel))) continue;
        /* Резервируем даже для худшего экранирования (шесть байт на байт имени,
         * канала и выхода), двух IPv6, ключей и хвоста с курсором. */
        size_t need = 6 * (strlen(row.name) + (ch ? strlen(ch->chan) + strlen(ch->out) : 0)) + 320;
        long offset = ftell(out);
        if (offset < 0) { fclose(out); return -1; }
        if ((size_t)offset + need >= DMAP_PAGE_MAX) break;
        char ip[INET6_ADDRSTRLEN], backend[INET6_ADDRSTRLEN];
        int af = row.v6 ? AF_INET6 : AF_INET;
        if (!inet_ntop(af, row.ip, ip, sizeof(ip)) ||
            (f.fake && !inet_ntop(af, row.backend, backend, sizeof(backend)))) {
            fclose(out);
            return -1;
        }
        if (count++) fputc(',', out);
        fputs("{\"name\":", out);
        map_string(out, row.name);
        fprintf(out, ",\"ip\":\"%s\",\"family\":%d,\"source\":\"%s\",\"ttl\":",
                ip, row.v6 ? 6 : 4, f.fake ? "fake-ip" : "real-ip");
        if (f.fake) fprintf(out, "null,\"backend\":\"%s\"", backend);
        else fprintf(out, "%u,\"backend\":null", row.ttl);
        fputs(",\"channel\":", out);
        if (ch) {
            map_string(out, ch->chan);
            fputs(",\"out\":", out);
            jsonw_str_ascii(out, ch->out);
        } else fputs("null,\"out\":null", out);
        fputc('}', out);
    }
    fputs("],\"next\":", out);
    if (map_next(&f)) fprintf(out, "\"%c%zu\"", f.fake ? 'f' : 'r', f.pos);
    else fputs("null", out);
    fputs("}\n", out);
    long n = ftell(out);
    int failed = ferror(out);
    if (fclose(out) || failed || n <= 0 || n >= DMAP_PAGE_MAX || page[n - 1] != '\n') return -1;
    return (int)n;
}

/* Сокет внутри каталога состояния. У dnsd.sock нет запроса, у dnsd-ctl.sock
 * единственное место для смены хозяина, которое монитор занимать не должен.
 * SOCK_SEQPACKET даёт границы обоих сообщений. Если ответ не помещается в
 * очередь целиком, чтение не удалось. Ждать свободного места DNSD не будет. */
struct dnsd_local_sock g_dmap_sock = { .fd = -1 };
static int clients[] = { -1, -1, -1, -1 };
#define DMAP_CLIENTS (sizeof(clients) / sizeof(clients[0]))

static void map_accept(void) {
    int fd = dnsd_local_accept(&g_dmap_sock);
    if (fd < 0) return;
    /* Молчащие клиенты занимают не больше четырёх fd и уступают место новым.
     * Адреса ячеек epoll постоянны, оставшееся событие безопасно (MSG_DONTWAIT). */
    static size_t hand;
    for (size_t i = 0; i < DMAP_CLIENTS && clients[hand] >= 0; i++)
        hand = (hand + 1) % DMAP_CLIENTS;
    int *slot = &clients[hand];
    hand = (hand + 1) % DMAP_CLIENTS;
    if (*slot >= 0) close(*slot);
    *slot = fd;
    struct epoll_event ev = { .events = EPOLLIN, .data.ptr = slot };
    if (epoll_ctl(g_epfd, EPOLL_CTL_ADD, fd, &ev)) {
        close(fd);
        *slot = -1;
    }
}

static void map_reply(int *slot) {
    if (*slot < 0) return;
    struct dmap_query q;
    ssize_t n = recv(*slot, q.word, sizeof(q.word), MSG_DONTWAIT | MSG_TRUNC);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (n > 0 && (size_t)n <= sizeof(q.word) && q.word[n - 1] == '\n' && !memchr(q.word, 0, n)) {
        q.word[n - 1] = '\0';
        char page[DMAP_PAGE_MAX];
        int len = g_dmap_disabled ? snprintf(page, sizeof(page), "disabled\n") : dmap_render(q.word, page);
        if (len > 0) {
            ssize_t sent = send(*slot, page, (size_t)len, MSG_NOSIGNAL | MSG_DONTWAIT);
            (void)sent;
        }
    }
    close(*slot);
    *slot = -1;
}

int dmap_event(void *tag) {
    if (tag == &g_dmap_sock) { map_accept(); return 1; }
    for (size_t i = 0; i < DMAP_CLIENTS; i++)
        if (tag == &clients[i]) { map_reply(&clients[i]); return 1; }
    return 0;
}

void dmap_close(void) {
    for (size_t i = 0; i < DMAP_CLIENTS; i++) {
        if (clients[i] >= 0) close(clients[i]);
        clients[i] = -1;
    }
    dnsd_local_close(&g_dmap_sock);
}

/* Клиент сокета DNSD в steerd. Отсутствие резолвера — состояние, как у dns-log.
 * При отказе, таймауте или обрезанном сообщении в stdout не попадает ничего. */
static int map_error(int rc, const char *code, const char *message) {
    struct err e = {0};
    err_setc(&e, code, message, NULL);
    err_print(&e);
    return rc;
}

int dmap_refuse(void) {
    return map_error(1, "dnsmap.disabled", "dns-map: выдача отключена в спеке (dns.export_map)");
}

int dmap_print(FILE *out, const char *query) {
    if (!dmap_valid(query))
        return map_error(2, "dnsmap.query", "dns-map: неверный фильтр, курсор или предел (1–128)");
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    if ((size_t)snprintf(a.sun_path, sizeof(a.sun_path), "%s/" DMAP_SOCK, steer_state_dir()) >= sizeof(a.sun_path))
        return map_error(1, "dnsmap.path_long", "dns-map: путь сокета слишком длинный");
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof(a))) {
        int saved = errno;
        if (fd >= 0) close(fd);
        if (saved == ENOENT || saved == ECONNREFUSED) {
            fputs("{\"schema\":1,\"running\":false,\"entries\":[],\"next\":null}\n", out);
            return 0;
        }
        struct err e = {0};
        err_setf(&e, "dnsmap.socket", "dns-map: %s: %s", a.sun_path, strerror(saved));
        err_print(&e);
        return 1;
    }
    char page[DMAP_PAGE_MAX];
    size_t len = strlen(query) + 1;
    memcpy(page, query, len - 1);
    page[len - 1] = '\n';
    ssize_t n = -1;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    if (send(fd, page, len, MSG_NOSIGNAL) == (ssize_t)len && poll(&p, 1, 1000) > 0)
        n = recv(fd, page, sizeof(page), MSG_TRUNC);
    close(fd);
    if (n == 9 && !memcmp(page, "disabled\n", 9)) return dmap_refuse();
    if (n < 3 || (size_t)n > sizeof(page) || page[0] != '{' || memcmp(page + n - 2, "}\n", 2))
        return map_error(1, "dnsmap.no_reply", "dns-map: резолвер не отдал страницу целиком");
    return fwrite(page, 1, (size_t)n, out) == (size_t)n ? 0 : 1;
}
