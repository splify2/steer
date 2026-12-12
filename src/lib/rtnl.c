/* rtnetlink в процессе — устройство и доводы в rtnl.h. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/fib_rules.h>

#include "nlbuf.h"
#include "rtnl_internal.h"

static uint32_t g_rtnl_seq;
/* Семейство дампа правил и маршрутов: AF_INET или AF_INET6 (маршрутизация IPv6 выходов). Переменной, а не параметром колбэков: вызов синхронный и
 * однопоточный (см. rtnl.h), и так печатник у обоих семейств один. */
static int g_fam = AF_INET;

/* Адрес семейства g_fam текстом; полная длина префикса — 32 или 128. */
static int fam_alen(void) { return g_fam == AF_INET6 ? 16 : 4; }
static unsigned fam_full(void) { return g_fam == AF_INET6 ? 128u : 32u; }

static int rtnl_open(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    /* Страховка от вечного recv: ядро отвечает внутри того же вызова, и в работе срок не
     * срабатывает (тот же приём, что у nl_open в kinds/awg.c). */
    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

typedef void (*rtnl_cb)(const struct nlmsghdr *h, void *ctx);

/* Отправить одно сообщение и дочитать ответ: до подтверждения, до NLMSG_DONE у дампа. Каждое
 * сообщение ответа, кроме служебных, — в cb. 0 или errno; у дампа ещё код из NLMSG_DONE (дамп
 * оборван, nl_done_errno) и EINTR — таблица менялась посреди дампа (NLM_F_DUMP_INTR): ответ не из
 * одного мгновения, повторяет rtnl_dump. */
static int rtnl_talk(void *msg, size_t len, rtnl_cb cb, void *ctx) {
    int fd = rtnl_open();
    if (fd < 0) return errno ? errno : EIO;
    struct nlmsghdr *req = msg;
    int rc = EIO, intr = 0;
    if (nl_send_kernel(fd, msg, len) < 0) {
        rc = errno;
        close(fd);
        return rc;
    }
    static _Alignas(8) uint8_t rbuf[65536];
    for (int done = 0; !done; ) {
        ssize_t n = nl_recv_packet(fd, rbuf, sizeof(rbuf));
        if (n < 0) { rc = errno; break; }
        if (n == 0) break;
        for (struct nlmsghdr *h = (struct nlmsghdr *)rbuf; n > 0 && NLMSG_OK(h, (size_t)n);
             h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_seq != req->nlmsg_seq) continue;
            if (h->nlmsg_flags & NLM_F_DUMP_INTR) intr = 1;
            if (h->nlmsg_type == NLMSG_ERROR) {
                const struct nlmsgerr *e = NLMSG_DATA(h);
                rc = h->nlmsg_len < NLMSG_LENGTH(sizeof(*e)) ? EPROTO : -e->error;
                done = 1;
                break;
            }
            if (h->nlmsg_type == NLMSG_DONE) { rc = nl_done_errno(h); done = 1; break; }
            if (cb) cb(h, ctx);
        }
    }
    close(fd);
    return rc == 0 && intr ? EINTR : rc;
}

/* Дамп с повтором. Ядро помечает часть дампа NLM_F_DUMP_INTR, когда таблица (правила, маршруты,
 * адреса) поменялась, пока её отдавали: в ответе может не быть записи, которая стоит, или быть
 * снятая. Раньше такой ответ принимался как есть — сверка видела «нет маршрута по умолчанию» на
 * мгновение смены и чинила то, что стоит, а сброс таблицы по неполному дампу оставлял маршруты.
 * Повтор — с чистого листа (reset обнуляет собранное колбэком), до RTNL_DUMP_TRIES раз; таблица,
 * которая меняется без передышки и после этого, — отказ EINTR: решать по смеси двух мгновений
 * хуже, чем не решать (вызывающий повторит своим следующим проходом). */
#define RTNL_DUMP_TRIES 5

static int rtnl_dump(void *msg, size_t len, rtnl_cb cb, void *ctx, void (*reset)(void *ctx)) {
    int rc = EINTR;
    for (int i = 0; i < RTNL_DUMP_TRIES && rc == EINTR; i++) {
        if (i && reset) reset(ctx);
        rc = rtnl_talk(msg, len, cb, ctx);
    }
    return rc;
}

static struct nlmsghdr *msg_begin(struct nlbuf *b, void *mem, size_t cap, uint16_t type,
                                  uint16_t flags, const void *hdr, size_t hl) {
    memset(mem, 0, cap);
    nlbuf_init(b, mem, cap);
    struct nlmsghdr *nh = mem;
    nh->nlmsg_type = type;
    nh->nlmsg_flags = flags;
    nh->nlmsg_seq = ++g_rtnl_seq;
    b->p += NLMSG_HDRLEN;
    memcpy(b->p, hdr, hl);
    b->p += NLMSG_ALIGN(hl);
    return nh;
}

static size_t msg_end(struct nlbuf *b, struct nlmsghdr *nh) {
    nh->nlmsg_len = (uint32_t)(b->p - b->base);
    return nh->nlmsg_len;
}

static void attrs_parse(const void *p, size_t len, const struct rtattr **tb, int max) {
    for (int i = 0; i <= max; i++) tb[i] = NULL;
    const struct rtattr *a = p;
    int left = (int)len;
    for (; RTA_OK(a, left); a = RTA_NEXT(a, left))
        if (a->rta_type <= max) tb[a->rta_type] = a;
}

static uint32_t rta_u32(const struct rtattr *a) {
    uint32_t v = 0;
    if (a && RTA_PAYLOAD(a) >= 4) memcpy(&v, RTA_DATA(a), 4);
    return v;
}

/* ---- печать в форме `ip` ----------------------------------------------------------------- */

struct textbuf {
    char *p;
    size_t n, len;
    int full;               /* не хватило памяти: текст неполон, и отдавать его нельзя */
};

/* Одна строка целиком или никак: обрезанная строка разобралась бы как другая. Буфер растёт, пока
 * дамп не влезет: размер таблицы правил и маршрутов задаёт коробка (по правилу на выход и
 * семейство, чужие туннели, mwan3), а не мы, и обрезка по числу молча давала бы сверке неполное
 * состояние. */
static void tb_line(struct textbuf *t, const char *line) {
    size_t l = strlen(line);
    if (t->full) return;
    if (t->len + l + 1 > t->n) {
        size_t n = t->n ? t->n : 4096;
        while (t->len + l + 1 > n) {
            if (n > SIZE_MAX / 2) { t->full = 1; return; }
            n *= 2;
        }
        char *g = realloc(t->p, n);
        if (!g) { t->full = 1; return; }
        t->p = g;
        t->n = n;
    }
    memcpy(t->p + t->len, line, l);
    t->len += l;
    t->p[t->len] = '\0';
}

/* Итог печати в куче: пустая строка, если ядро ничего не прислало, NULL — не вышло. */
/* Повтор дампа (rtnl_dump): собранное прерванным проходом — выбросить, буфер оставить. */
static void tb_reset(void *ctx) {
    struct textbuf *t = ctx;
    t->len = 0;
    t->full = 0;
    if (t->p) t->p[0] = '\0';
}

static char *tb_result(struct textbuf *t) {
    if (t->full) { free(t->p); return NULL; }
    if (!t->p) return strdup("");
    return t->p;
}

static const char *table_name(uint32_t t, char *buf, size_t n) {
    if (t == RT_TABLE_LOCAL) return "local";
    if (t == RT_TABLE_MAIN) return "main";
    if (t == RT_TABLE_DEFAULT) return "default";
    snprintf(buf, n, "%u", t);
    return buf;
}

static void rule_cb(const struct nlmsghdr *h, void *ctx) {
    struct textbuf *t = ctx;
    if (h->nlmsg_type != RTM_NEWRULE) return;
    const struct fib_rule_hdr *fr = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*fr));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl || fr->family != g_fam) return;
    const struct rtattr *tb[FRA_MAX + 1];
    attrs_parse((const uint8_t *)fr + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, FRA_MAX);
    char line[512], a[INET6_ADDRSTRLEN], tn[16];
    size_t k = 0;
#define PUT(...) do { int w_ = snprintf(line + k, sizeof(line) - k, __VA_ARGS__); \
                      if (w_ > 0) k += (size_t)w_ < sizeof(line) - k ? (size_t)w_ : sizeof(line) - k - 1; } while (0)
    PUT("%u:\tfrom ", tb[FRA_PRIORITY] ? rta_u32(tb[FRA_PRIORITY]) : 0u);
    if (fr->src_len && tb[FRA_SRC] && RTA_PAYLOAD(tb[FRA_SRC]) >= (size_t)fam_alen()) {
        inet_ntop(g_fam, RTA_DATA(tb[FRA_SRC]), a, sizeof(a));
        if (fr->src_len != fam_full()) PUT("%s/%u", a, fr->src_len); else PUT("%s", a);
    } else PUT("all");
    if (fr->dst_len && tb[FRA_DST] && RTA_PAYLOAD(tb[FRA_DST]) >= (size_t)fam_alen()) {
        inet_ntop(g_fam, RTA_DATA(tb[FRA_DST]), a, sizeof(a));
        if (fr->dst_len != fam_full()) PUT(" to %s/%u", a, fr->dst_len); else PUT(" to %s", a);
    }
    /* Метка — как у iproute2: маска печатается, только если она не 0xffffffff. Этим
     * отличается прежняя форма правила без маски, и разбор на это рассчитывает. */
    if (tb[FRA_FWMARK] || tb[FRA_FWMASK]) {
        uint32_t mark = rta_u32(tb[FRA_FWMARK]);
        uint32_t mask = tb[FRA_FWMASK] ? rta_u32(tb[FRA_FWMASK]) : 0xffffffffu;
        if (mask != 0xffffffffu) PUT(" fwmark 0x%x/0x%x", mark, mask);
        else PUT(" fwmark 0x%x", mark);
    }
    if (tb[FRA_IIFNAME]) PUT(" iif %.16s", (const char *)RTA_DATA(tb[FRA_IIFNAME]));
    if (tb[FRA_OIFNAME]) PUT(" oif %.16s", (const char *)RTA_DATA(tb[FRA_OIFNAME]));
    uint32_t table = tb[FRA_TABLE] ? rta_u32(tb[FRA_TABLE]) : fr->table;
    switch (fr->action) {
    case FR_ACT_TO_TBL:      PUT(" lookup %s", table_name(table, tn, sizeof(tn))); break;
    case FR_ACT_GOTO:        PUT(" goto %u", tb[FRA_GOTO] ? rta_u32(tb[FRA_GOTO]) : 0u); break;
    case FR_ACT_NOP:         PUT(" nop"); break;
    case FR_ACT_BLACKHOLE:   PUT(" blackhole"); break;
    case FR_ACT_UNREACHABLE: PUT(" unreachable"); break;
    case FR_ACT_PROHIBIT:    PUT(" prohibit"); break;
    default:                 PUT(" action %u", fr->action); break;
    }
    PUT("\n");
#undef PUT
    tb_line(t, line);
}

char *rtnl_rules_dup(int v6) {
    uint8_t buf[64];
    struct nlbuf b;
    struct fib_rule_hdr fr;
    int saved = g_fam;
    g_fam = v6 ? AF_INET6 : AF_INET;
    memset(&fr, 0, sizeof(fr));
    fr.family = (uint8_t)g_fam;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETRULE,
                                    NLM_F_REQUEST | NLM_F_DUMP, &fr, sizeof(fr));
    struct textbuf t;
    memset(&t, 0, sizeof(t));
    char *res = NULL;
    if (rtnl_dump(buf, msg_end(&b, nh), rule_cb, &t, tb_reset) != 0) free(t.p);
    else res = tb_result(&t);
    g_fam = saved;
    return res;
}

struct route_ctx {
    uint32_t table;
    struct textbuf t;
    /* Для сброса таблицы: сами сообщения дампа — их же и отправляют обратно с RTM_DELROUTE,
     * как делает `ip route flush`. */
    uint8_t *raw;
    size_t raw_n, raw_cap;
    int raw_on, raw_full;
};

static const char *rt_type_name(unsigned t) {
    switch (t) {
    case RTN_BLACKHOLE:   return "blackhole";
    case RTN_UNREACHABLE: return "unreachable";
    case RTN_PROHIBIT:    return "prohibit";
    case RTN_THROW:       return "throw";
    case RTN_LOCAL:       return "local";
    case RTN_BROADCAST:   return "broadcast";
    case RTN_MULTICAST:   return "multicast";
    case RTN_ANYCAST:     return "anycast";
    case RTN_NAT:         return "nat";
    default:              return NULL;
    }
}

static void route_cb(const struct nlmsghdr *h, void *ctx) {
    struct route_ctx *c = ctx;
    if (h->nlmsg_type != RTM_NEWROUTE) return;
    const struct rtmsg *rt = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*rt));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl || rt->rtm_family != g_fam) return;
    if (rt->rtm_flags & RTM_F_CLONED) return;
    const struct rtattr *tb[RTA_MAX + 1];
    attrs_parse((const uint8_t *)rt + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, RTA_MAX);
    uint32_t table = tb[RTA_TABLE] ? rta_u32(tb[RTA_TABLE]) : rt->rtm_table;
    if (table != c->table) return;
    if (c->raw_on) {
        size_t need = c->raw_n + NLMSG_ALIGN(h->nlmsg_len);
        if (c->raw_full) return;
        if (need > c->raw_cap) {
            size_t cap = c->raw_cap ? c->raw_cap : 16384;
            while (need > cap) cap *= 2;
            uint8_t *g = realloc(c->raw, cap);
            if (!g) { c->raw_full = 1; return; }
            c->raw = g;
            c->raw_cap = cap;
        }
        memcpy(c->raw + c->raw_n, h, h->nlmsg_len);
        c->raw_n = need;
        return;
    }
    char line[512], a[INET6_ADDRSTRLEN], dev[IF_NAMESIZE];
    size_t k = 0;
#define PUT(...) do { int w_ = snprintf(line + k, sizeof(line) - k, __VA_ARGS__); \
                      if (w_ > 0) k += (size_t)w_ < sizeof(line) - k ? (size_t)w_ : sizeof(line) - k - 1; } while (0)
    const char *type = rt_type_name(rt->rtm_type);
    size_t al = (size_t)fam_alen();
    if (type) PUT("%s ", type);
    if (!rt->rtm_dst_len) PUT("default");
    else if (tb[RTA_DST] && RTA_PAYLOAD(tb[RTA_DST]) >= al) {
        inet_ntop(g_fam, RTA_DATA(tb[RTA_DST]), a, sizeof(a));
        if (rt->rtm_dst_len != fam_full()) PUT("%s/%u", a, rt->rtm_dst_len); else PUT("%s", a);
    } else PUT("%s/%u", g_fam == AF_INET6 ? "::" : "0.0.0.0", rt->rtm_dst_len);
    if (tb[RTA_GATEWAY] && RTA_PAYLOAD(tb[RTA_GATEWAY]) >= al) {
        inet_ntop(g_fam, RTA_DATA(tb[RTA_GATEWAY]), a, sizeof(a));
        PUT(" via %s", a);
    }
    /* Запрет в IPv6 ядро держит на петле (dev lo) — `ip -6 route` печатает его так же, но для
     * разбора и снятия по ключу (table_prune в failover.c) устройство у запрета лишнее: снять
     * `blackhole default dev lo` по такому ключу ядро не всегда соглашается. */
    int v6_reject = g_fam == AF_INET6 && type &&
                    (rt->rtm_type == RTN_BLACKHOLE || rt->rtm_type == RTN_UNREACHABLE ||
                     rt->rtm_type == RTN_PROHIBIT);
    if (tb[RTA_OIF] && !v6_reject) {
        unsigned idx = rta_u32(tb[RTA_OIF]);
        if (if_indextoname(idx, dev)) PUT(" dev %s", dev);
        else PUT(" dev if%u", idx);
    }
    if (rt->rtm_protocol == RTPROT_KERNEL) PUT(" proto kernel");
    if (rt->rtm_scope == RT_SCOPE_LINK) PUT(" scope link");
    else if (rt->rtm_scope == RT_SCOPE_HOST) PUT(" scope host");
    if (tb[RTA_PREFSRC] && RTA_PAYLOAD(tb[RTA_PREFSRC]) >= al) {
        inet_ntop(g_fam, RTA_DATA(tb[RTA_PREFSRC]), a, sizeof(a));
        PUT(" src %s", a);
    }
    if (tb[RTA_PRIORITY]) PUT(" metric %u", rta_u32(tb[RTA_PRIORITY]));
    PUT("\n");
#undef PUT
    tb_line(&c->t, line);
}

static void route_reset(void *ctx) {
    struct route_ctx *c = ctx;
    tb_reset(&c->t);
    c->raw_n = 0;
    c->raw_full = 0;
}

static int routes_dump(struct route_ctx *c) {
    uint8_t buf[64];
    struct nlbuf b;
    struct rtmsg rt;
    memset(&rt, 0, sizeof(rt));
    rt.rtm_family = (uint8_t)g_fam;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETROUTE,
                                    NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof(rt));
    return rtnl_dump(buf, msg_end(&b, nh), route_cb, c, route_reset);
}

char *rtnl_routes_dup(int table, int v6) {
    struct route_ctx c;
    memset(&c, 0, sizeof(c));
    c.table = (uint32_t)table;
    int saved = g_fam;
    g_fam = v6 ? AF_INET6 : AF_INET;
    char *res = NULL;
    if (routes_dump(&c) != 0) free(c.t.p);
    else res = tb_result(&c.t);
    g_fam = saved;
    return res;
}

int rtnl_table_flush(int table) {
    struct route_ctx c;
    memset(&c, 0, sizeof(c));
    c.table = (uint32_t)table;
    c.raw_on = 1;
    int rc = routes_dump(&c);
    /* Недочитанный дамп — не «таблица снята»: уборка по неполным данным оставила бы маршруты. */
    if (!rc && c.raw_full) rc = ENOMEM;
    if (rc) { free(c.raw); return rc; }
    for (size_t off = 0; off + NLMSG_HDRLEN <= c.raw_n; ) {
        struct nlmsghdr *h = (struct nlmsghdr *)(c.raw + off);
        size_t len = h->nlmsg_len;
        if (len < NLMSG_HDRLEN || off + len > c.raw_n) break;
        h->nlmsg_type = RTM_DELROUTE;
        h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
        h->nlmsg_seq = ++g_rtnl_seq;
        h->nlmsg_pid = 0;
        /* За время обхода маршрут мог исчезнуть сам. При отказе ядра продолжаем
         * с остальными, но возвращаем первую ошибку. */
        int err = rtnl_talk(h, len, NULL, NULL);
        if (!rc && err != ESRCH && err != ENOENT) rc = err;
        off += NLMSG_ALIGN(len);
    }
    free(c.raw);
    return rc;
}

int rtnl_rule_from(int add, struct in_addr src, int table, int prio) {
    uint8_t buf[128];
    struct nlbuf b;
    struct fib_rule_hdr fr;
    memset(&fr, 0, sizeof(fr));
    fr.family = AF_INET;
    fr.src_len = 32;
    fr.action = FR_ACT_TO_TBL;
    fr.table = table < 256 ? (uint8_t)table : RT_TABLE_UNSPEC;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), add ? RTM_NEWRULE : RTM_DELRULE,
                                    NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE : 0),
                                    &fr, sizeof(fr));
    nlbuf_put_data(&b, FRA_SRC, &src, 4);
    nlbuf_put_u32(&b, FRA_TABLE, (uint32_t)table);
    nlbuf_put_u32(&b, FRA_PRIORITY, (uint32_t)prio);
    return rtnl_talk(buf, msg_end(&b, nh), NULL, NULL);
}

int rtnl_rule_mark(int add, int fam, uint32_t mark, uint32_t mask, int table, int prio) {
    uint8_t buf[128];
    struct nlbuf b;
    struct fib_rule_hdr fr;
    memset(&fr, 0, sizeof(fr));
    fr.family = fam == 6 ? AF_INET6 : AF_INET;
    fr.action = FR_ACT_TO_TBL;
    fr.table = table < 256 ? (uint8_t)table : RT_TABLE_UNSPEC;
    /* NLM_F_EXCL — как у `ip rule add`: ядро тогда отвечает EEXIST на точную копию, и вторая
     * одинаковая не появляется. Без приоритета ядро выбирает его само — тем же правилом, что и
     * для `ip rule add` без pref; снятие без приоритета снимает первую подходящую копию (ENOENT —
     * копий больше нет), как `ip rule del`. */
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), add ? RTM_NEWRULE : RTM_DELRULE,
                                    NLM_F_REQUEST | NLM_F_ACK |
                                        (add ? NLM_F_CREATE | NLM_F_EXCL : 0),
                                    &fr, sizeof(fr));
    nlbuf_put_u32(&b, FRA_FWMARK, mark);
    nlbuf_put_u32(&b, FRA_FWMASK, mask);
    nlbuf_put_u32(&b, FRA_TABLE, (uint32_t)table);
    if (prio > 0) nlbuf_put_u32(&b, FRA_PRIORITY, (uint32_t)prio);
    return rtnl_talk(buf, msg_end(&b, nh), NULL, NULL);
}

int rtnl_rule_fwmark(int fam, uint32_t mark, uint32_t mask, int table, int prio) {
    int rc = rtnl_rule_mark(1, fam, mark, mask, table, prio);
    return rc == EEXIST ? 0 : rc;
}

size_t rtnl_default_msg(uint8_t buf[128], int fam, int table, int type, int ifindex, int metric,
                          const void *via) {
    struct nlbuf b;
    struct rtmsg rt;
    memset(&rt, 0, sizeof(rt));
    rt.rtm_family = fam == 6 ? AF_INET6 : AF_INET;
    rt.rtm_table = table < 256 ? (uint8_t)table : RT_TABLE_UNSPEC;
    rt.rtm_protocol = RTPROT_BOOT;
    /* Как у iproute2: маршрут в устройство без шлюза — scope link, запрет — universe. */
    rt.rtm_scope = type == RTN_UNICAST && !via ? RT_SCOPE_LINK : RT_SCOPE_UNIVERSE;
    /* Шлюз уже проверен ядром в main; в отдельной таблице нет connected-префикса. */
    if (via) rt.rtm_flags = RTNH_F_ONLINK;
    rt.rtm_type = (unsigned char)type;
    struct nlmsghdr *nh = msg_begin(&b, buf, 128, RTM_NEWROUTE,
                                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                                    &rt, sizeof(rt));
    nlbuf_put_u32(&b, RTA_TABLE, (uint32_t)table);
    if (type == RTN_UNICAST) nlbuf_put_u32(&b, RTA_OIF, (uint32_t)ifindex);
    if (via) nlbuf_put_data(&b, RTA_GATEWAY, via, fam == 6 ? 16 : 4);
    if (metric > 0) nlbuf_put_u32(&b, RTA_PRIORITY, (uint32_t)metric);
    return msg_end(&b, nh);
}

static int put_default(int fam, int table, int type, int ifindex, int metric, const void *via) {
    _Alignas(8) uint8_t buf[128];
    size_t n = rtnl_default_msg(buf, fam, table, type, ifindex, metric, via);
    return rtnl_talk(buf, n, NULL, NULL);
}

int rtnl_route_default(int fam, int table, int type, int ifindex, int metric) {
    return put_default(fam, table, type, ifindex, metric, NULL);
}

int rtnl_route_default_dev(int table, int ifindex) {
    return rtnl_route_default(4, table, RTN_UNICAST, ifindex, 0);
}

int rtnl_put_path(int fam, int table, const struct rtnl_path *path) {
    return put_default(fam, table, RTN_UNICAST, path->ifindex, 0, path->len ? path->via : NULL);
}

/* prohibit, а не blackhole: тот же вид, что кладёт table_bind6 (table_bh_type в failover.c —
 * запрет IPv6 отвечает клиенту ICMPv6 сразу, шаг 8 выпуска 1.10). Замена, как у
 * `ip -6 route replace` в backstop_set_fam: стоящий запрет той же метрики она не дублирует и
 * blackhole прежней версии заменяет на месте. Устройства в сообщении нет — ядро само вешает
 * запрет на lo. */
int rtnl_route6_backstop(int table, int metric) {
    return rtnl_route_default(6, table, RTN_PROHIBIT, 0, metric);
}

/* Только unicast из main: собственные таблицы (в том числе 299) сторожа не будят
 * и источником шлюза не служат. Один разбор для подписки и дампа. */
static const struct rtmsg *main_path(const struct nlmsghdr *h, const struct rtattr **tb) {
    if ((h->nlmsg_type != RTM_NEWROUTE && h->nlmsg_type != RTM_DELROUTE) ||
        h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) return NULL;
    const struct rtmsg *rt = NLMSG_DATA(h);
    if ((rt->rtm_family != AF_INET && rt->rtm_family != AF_INET6) ||
        rt->rtm_type != RTN_UNICAST || (rt->rtm_flags & RTM_F_CLONED)) return NULL;
    attrs_parse(RTM_RTA(rt), RTM_PAYLOAD(h), tb, RTA_MAX);
    return (tb[RTA_TABLE] ? rta_u32(tb[RTA_TABLE]) : rt->rtm_table) == RT_TABLE_MAIN ? rt : NULL;
}

int rtnl_main_path_event(const struct nlmsghdr *h) {
    const struct rtattr *tb[RTA_MAX + 1];
    const struct rtmsg *rt = main_path(h, tb);
    return rt && (!rt->rtm_dst_len || tb[RTA_GATEWAY] || tb[RTA_MULTIPATH]);
}

static void consider_hop(struct rtnl_path_choice *c, int idx, const struct rtattr *gw,
                         int prefix, uint32_t metric) {
    int len = c->af == AF_INET ? 4 : 16;
    if (idx != c->path->ifindex || !gw || RTA_PAYLOAD(gw) != (size_t)len) return;
    /* Сначала default, иначе самый широкий маршрут via; среди равных — меньшая метрика. */
    if (c->path->len && (prefix > c->prefix || (prefix == c->prefix && metric >= c->metric))) return;
    memcpy(c->path->via, RTA_DATA(gw), len);
    c->path->len = len;
    c->prefix = prefix;
    c->metric = metric;
}

void rtnl_path_consider(const struct nlmsghdr *h, void *ctx) {
    struct rtnl_path_choice *c = ctx;
    const struct rtattr *tb[RTA_MAX + 1];
    const struct rtmsg *rt = main_path(h, tb);
    if (!rt || rt->rtm_family != c->af) return;
    uint32_t m = rta_u32(tb[RTA_PRIORITY]);
    consider_hop(c, (int)rta_u32(tb[RTA_OIF]), tb[RTA_GATEWAY], rt->rtm_dst_len, m);
    if (!tb[RTA_MULTIPATH]) return;
    int left = (int)RTA_PAYLOAD(tb[RTA_MULTIPATH]);
    const struct rtnexthop *nh = RTA_DATA(tb[RTA_MULTIPATH]);
    while (left >= (int)sizeof(*nh) && RTNH_OK(nh, left)) {
        const struct rtattr *hop[RTA_MAX + 1];
        attrs_parse(RTNH_DATA(nh), nh->rtnh_len - sizeof(*nh), hop, RTA_MAX);
        if (!(nh->rtnh_flags & RTNH_F_DEAD))
            consider_hop(c, nh->rtnh_ifindex, hop[RTA_GATEWAY], rt->rtm_dst_len, m);
        left -= RTNH_ALIGN(nh->rtnh_len);
        if (left <= 0) break;
        nh = RTNH_NEXT(nh);
    }
}

void rtnl_path_reset(void *ctx) { ((struct rtnl_path_choice *)ctx)->path->len = 0; }

int rtnl_device_path(int fam, const char *dev, struct rtnl_path *path) {
    memset(path, 0, sizeof(*path));
    path->ifindex = (int)if_nametoindex(dev);
    if (!path->ifindex) return errno ? errno : ENODEV;
    struct ifreq req = {0};
    snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", dev);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno;
    int rc = ioctl(fd, SIOCGIFFLAGS, &req) < 0 ? errno : 0;
    close(fd);
    if (rc || (req.ifr_flags & (IFF_POINTOPOINT | IFF_NOARP | IFF_LOOPBACK))) return rc;
    struct rtnl_path_choice c = { .path = path, .af = fam == 6 ? AF_INET6 : AF_INET };
    struct rtmsg rt = { .rtm_family = c.af };
    uint8_t buf[64];
    struct nlbuf b;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETROUTE,
                                    NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof(rt));
    rc = rtnl_dump(buf, msg_end(&b, nh), rtnl_path_consider, &c, rtnl_path_reset);
    return rc ? rc : path->len ? 0 : ENODATA;
}

/* ---- вопросы diag ------------------------------------------------------------------------ */

static void default6_cb(const struct nlmsghdr *h, void *ctx) {
    int *found = ctx;
    if (h->nlmsg_type != RTM_NEWROUTE) return;
    const struct rtmsg *rt = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*rt));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl || rt->rtm_family != AF_INET6) return;
    if ((rt->rtm_flags & RTM_F_CLONED) || rt->rtm_dst_len != 0) return;
    const struct rtattr *tb[RTA_MAX + 1];
    attrs_parse((const uint8_t *)rt + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, RTA_MAX);
    uint32_t table = tb[RTA_TABLE] ? rta_u32(tb[RTA_TABLE]) : rt->rtm_table;
    if (table == RT_TABLE_MAIN) *found = 1;
}

static void int_reset(void *ctx) { *(int *)ctx = 0; }

int rtnl_default6(void) {
    uint8_t buf[64];
    struct nlbuf b;
    struct rtmsg rt;
    memset(&rt, 0, sizeof(rt));
    rt.rtm_family = AF_INET6;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETROUTE,
                                    NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof(rt));
    int found = 0;
    if (rtnl_dump(buf, msg_end(&b, nh), default6_cb, &found, int_reset) != 0) return -1;
    return found;
}

/* Устройства маршрутов по умолчанию main — собираются целиком и отдаются вызывающему только после
 * полного дампа: при повторе (rtnl_dump) устройство из прерванного прохода, которого в новом нет,
 * не должно остаться в наборе @wan_dev. Повторы имён снимаются здесь же (v4 и v6 через одно
 * устройство, несколько маршрутов). */
struct defdev_ctx { char (*v)[IF_NAMESIZE]; size_t n, cap; int incomplete, af; };

static void defdev_put(struct defdev_ctx *c, unsigned ifindex) {
    char name[IF_NAMESIZE];
    if (!ifindex || !if_indextoname(ifindex, name)) { c->incomplete = 1; return; }
    for (size_t i = 0; i < c->n; i++)
        if (!strcmp(c->v[i], name)) return;
    if (c->n == c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 8;
        char (*g)[IF_NAMESIZE] = realloc(c->v, cap * sizeof(*g));
        if (!g) { c->incomplete = 1; return; }
        c->v = g;
        c->cap = cap;
    }
    memcpy(c->v[c->n++], name, IF_NAMESIZE);
}

static void defdev_cb(const struct nlmsghdr *h, void *ctx) {
    struct defdev_ctx *c = ctx;
    const struct rtattr *tb[RTA_MAX + 1];
    const struct rtmsg *rt = main_path(h, tb);
    if (!rt || rt->rtm_dst_len || (c->af != AF_UNSPEC && c->af != rt->rtm_family)) return;
    /* При непрозрачном nexthop (только nhid) нельзя утверждать, что устройство не WAN. */
    if (!tb[RTA_OIF] && !tb[RTA_MULTIPATH]) c->incomplete = 1;
    if (tb[RTA_OIF]) defdev_put(c, rta_u32(tb[RTA_OIF]));
    /* Маршрут по умолчанию через несколько шлюзов (`ip route add default nexthop via … dev wan
     * nexthop via … dev wwan`, mwan3, два провайдера) приходит без RTA_OIF: устройства лежат в
     * RTA_MULTIPATH, по одному rtnexthop на шлюз. Без их разбора @wan_dev оставался пустым, и всё,
     * что по нему отличает WAN (плагины, steer-api 1.2), WAN не видело вовсе. */
    if (tb[RTA_MULTIPATH]) {
        const struct rtnexthop *nh = RTA_DATA(tb[RTA_MULTIPATH]);
        size_t left = RTA_PAYLOAD(tb[RTA_MULTIPATH]);
        while (left >= sizeof(*nh) && nh->rtnh_len >= sizeof(*nh) && nh->rtnh_len <= left) {
            defdev_put(c, (unsigned)nh->rtnh_ifindex);
            size_t step = RTNH_ALIGN(nh->rtnh_len);
            if (step >= left) break;
            left -= step;
            nh = (const struct rtnexthop *)((const uint8_t *)nh + step);
        }
    }
}

static void defdev_reset(void *ctx) {
    struct defdev_ctx *c = ctx;
    c->n = 0;
    c->incomplete = 0;
}

int rtnl_default_names(int af, char (**names)[IF_NAMESIZE]) {
    *names = NULL;
    uint8_t buf[64];
    struct nlbuf b;
    struct rtmsg rt = { .rtm_family = af };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof(rt));
    struct defdev_ctx c = { .af = af };
    if (rtnl_dump(buf, msg_end(&b, nh), defdev_cb, &c, defdev_reset) || c.incomplete) {
        free(c.v);
        return -1;
    }
    *names = c.v;
    return (int)c.n;
}

int rtnl_default_devs(void (*cb)(const char *dev, void *ctx), void *ctx) {
    char (*names)[IF_NAMESIZE];
    int n = rtnl_default_names(AF_UNSPEC, &names);
    for (int i = 0; i < n; i++) cb(names[i], ctx);
    free(names);
    return n < 0 ? -1 : 0;
}

/* Есть ли в таблице маршрут по умолчанию IPv4 любого вида (устройство, blackhole, prohibit,
 * unreachable) — то, что печатает `ip -4 route show table N` строкой с «default». */
struct tdef_ctx { uint32_t table; int found; };

static void tdef_cb(const struct nlmsghdr *h, void *ctx) {
    struct tdef_ctx *c = ctx;
    if (h->nlmsg_type != RTM_NEWROUTE || c->found) return;
    const struct rtmsg *rt = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*rt));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl || rt->rtm_family != AF_INET) return;
    if ((rt->rtm_flags & RTM_F_CLONED) || rt->rtm_dst_len != 0) return;
    const struct rtattr *tb[RTA_MAX + 1];
    attrs_parse((const uint8_t *)rt + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, RTA_MAX);
    uint32_t table = tb[RTA_TABLE] ? rta_u32(tb[RTA_TABLE]) : rt->rtm_table;
    if (table == c->table) c->found = 1;
}

static void tdef_reset(void *ctx) { ((struct tdef_ctx *)ctx)->found = 0; }

int rtnl_table_has_default(int table) {
    uint8_t buf[64];
    struct nlbuf b;
    struct rtmsg rt;
    memset(&rt, 0, sizeof(rt));
    rt.rtm_family = AF_INET;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof(rt));
    struct tdef_ctx c = { (uint32_t)table, 0 };
    if (rtnl_dump(buf, msg_end(&b, nh), tdef_cb, &c, tdef_reset) != 0) return -1;
    return c.found;
}

struct route_dev_ctx { char *dev; size_t n; };

static void route_dev_cb(const struct nlmsghdr *h, void *ctx) {
    struct route_dev_ctx *c = ctx;
    if (h->nlmsg_type != RTM_NEWROUTE) return;
    const struct rtmsg *rt = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*rt));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl) return;
    const struct rtattr *tb[RTA_MAX + 1];
    attrs_parse((const uint8_t *)rt + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, RTA_MAX);
    char name[IF_NAMESIZE];
    if (tb[RTA_OIF] && if_indextoname(rta_u32(tb[RTA_OIF]), name))
        snprintf(c->dev, c->n, "%s", name);
}

int rtnl_route_dev(struct in_addr dst, char *dev, size_t n) {
    if (!n) return EINVAL;
    dev[0] = '\0';
    uint8_t buf[128];
    struct nlbuf b;
    struct rtmsg rt;
    memset(&rt, 0, sizeof(rt));
    rt.rtm_family = AF_INET;
    rt.rtm_dst_len = 32;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETROUTE,
                                    NLM_F_REQUEST | NLM_F_ACK, &rt, sizeof(rt));
    nlbuf_put_data(&b, RTA_DST, &dst, 4);
    struct route_dev_ctx c = { dev, n };
    int rc = rtnl_talk(buf, msg_end(&b, nh), route_dev_cb, &c);
    if (rc == 0 && !dev[0]) rc = ENOENT;
    return rc;
}

/* ---- маршруты main IPv6 для префикса донора (rtnl.h) ---------------------------------------- */

struct main6_ctx { struct rtnl_route6 *v; size_t n, cap; int oom; };

static void main6_cb(const struct nlmsghdr *h, void *ctx) {
    struct main6_ctx *c = ctx;
    if (h->nlmsg_type != RTM_NEWROUTE) return;
    const struct rtmsg *rt = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*rt));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl || rt->rtm_family != AF_INET6) return;
    if (rt->rtm_flags & RTM_F_CLONED) return;
    const struct rtattr *tb[RTA_MAX + 1];
    attrs_parse((const uint8_t *)rt + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, RTA_MAX);
    uint32_t table = tb[RTA_TABLE] ? rta_u32(tb[RTA_TABLE]) : rt->rtm_table;
    if (table != RT_TABLE_MAIN) return;
    int nullroute = rt->rtm_type == RTN_UNREACHABLE && rt->rtm_dst_len > 0;
    int srcdef = rt->rtm_dst_len == 0 && rt->rtm_src_len > 0;
    if ((!nullroute && !srcdef) || c->oom) return;
    if (c->n >= c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 64;
        struct rtnl_route6 *g = realloc(c->v, cap * sizeof(*g));
        if (!g) { c->oom = 1; return; }
        c->v = g;
        c->cap = cap;
    }
    struct rtnl_route6 *r = &c->v[c->n];
    memset(r, 0, sizeof(*r));
    r->type = rt->rtm_type;
    r->dst_len = rt->rtm_dst_len;
    r->src_len = rt->rtm_src_len;
    if (tb[RTA_DST] && RTA_PAYLOAD(tb[RTA_DST]) >= 16) memcpy(r->dst, RTA_DATA(tb[RTA_DST]), 16);
    if (tb[RTA_SRC] && RTA_PAYLOAD(tb[RTA_SRC]) >= 16) memcpy(r->src, RTA_DATA(tb[RTA_SRC]), 16);
    r->oif = tb[RTA_OIF] ? (int)rta_u32(tb[RTA_OIF]) : 0;
    c->n++;
}

static void main6_reset(void *ctx) {
    struct main6_ctx *c = ctx;
    c->n = 0;
    c->oom = 0;
}

int rtnl_main6_routes(struct rtnl_route6 **out) {
    *out = NULL;
    uint8_t buf[64];
    struct nlbuf b;
    struct rtmsg rt;
    memset(&rt, 0, sizeof(rt));
    rt.rtm_family = AF_INET6;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETROUTE,
                                    NLM_F_REQUEST | NLM_F_DUMP, &rt, sizeof(rt));
    struct main6_ctx c = { NULL, 0, 0, 0 };
    if (rtnl_dump(buf, msg_end(&b, nh), main6_cb, &c, main6_reset) != 0 || c.oom) { free(c.v); return -1; }
    *out = c.v;
    return (int)c.n;
}

/* ---- адреса IPv6 с признаками (rtnl.h) ------------------------------------------------------ */

struct addr6_ctx { struct rtnl_addr6 *v; size_t n, cap; int oom; };

static void addr6_cb(const struct nlmsghdr *h, void *ctx) {
    struct addr6_ctx *c = ctx;
    if (h->nlmsg_type != RTM_NEWADDR || c->oom) return;
    const struct ifaddrmsg *ia = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*ia));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl || ia->ifa_family != AF_INET6) return;
    const struct rtattr *tb[IFA_MAX + 1];
    attrs_parse((const uint8_t *)ia + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, IFA_MAX);
    /* У IPv6 IFA_ADDRESS — сам адрес (IFA_LOCAL у него бывает только у точка-точка). */
    const struct rtattr *a = tb[IFA_LOCAL] ? tb[IFA_LOCAL] : tb[IFA_ADDRESS];
    if (!a || RTA_PAYLOAD(a) < 16) return;
    if (c->n >= c->cap) {
        size_t cap = c->cap ? c->cap * 2 : 64;
        struct rtnl_addr6 *g = realloc(c->v, cap * sizeof(*g));
        if (!g) { c->oom = 1; return; }
        c->v = g;
        c->cap = cap;
    }
    struct rtnl_addr6 *r = &c->v[c->n];
    memset(r, 0, sizeof(*r));
    memcpy(r->a, RTA_DATA(a), 16);
    r->plen = ia->ifa_prefixlen;
    r->ifindex = (int)ia->ifa_index;
    /* Флаги — 32-битным IFA_FLAGS (с 3.14), иначе байтом заголовка: DEPRECATED в обоих. Срок
     * предпочтения 0 — тот же «устаревший»: ядро ставит флаг по нему, но на миг их расхождения
     * смотрим и на срок. */
    r->flags = tb[IFA_FLAGS] && RTA_PAYLOAD(tb[IFA_FLAGS]) >= 4 ? rta_u32(tb[IFA_FLAGS])
                                                                : ia->ifa_flags;
    if (tb[IFA_CACHEINFO] && RTA_PAYLOAD(tb[IFA_CACHEINFO]) >= sizeof(struct ifa_cacheinfo)) {
        struct ifa_cacheinfo ci;
        memcpy(&ci, RTA_DATA(tb[IFA_CACHEINFO]), sizeof(ci));
        if (ci.ifa_prefered == 0) r->flags |= IFA_F_DEPRECATED;
    }
    c->n++;
}

static void addr6_reset(void *ctx) {
    struct addr6_ctx *c = ctx;
    c->n = 0;
    c->oom = 0;
}

int rtnl_addrs6(struct rtnl_addr6 **out) {
    *out = NULL;
    uint8_t buf[64];
    struct nlbuf b;
    struct ifaddrmsg ia;
    memset(&ia, 0, sizeof(ia));
    ia.ifa_family = AF_INET6;
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof(buf), RTM_GETADDR,
                                    NLM_F_REQUEST | NLM_F_DUMP, &ia, sizeof(ia));
    struct addr6_ctx c = { NULL, 0, 0, 0 };
    if (rtnl_dump(buf, msg_end(&b, nh), addr6_cb, &c, addr6_reset) != 0 || c.oom) { free(c.v); return -1; }
    *out = c.v;
    return (int)c.n;
}
