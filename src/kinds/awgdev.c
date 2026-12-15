/* Устройство AmneziaWG/WireGuard по файлу awg-quick (awgdev.h): сообщения ядру
 * (genetlink amneziawg/wireguard, rtnetlink), подъём, адреса, разрешение Endpoint, состояние
 * устройства из ядра и устройства подбора в своём пространстве сети.
 *
 * Отдельно от вида awg (src/kinds/awg.c), потому что модель спеки этому слою не нужна: ему говорят
 * имя устройства, файл и метку сокета — и всё. Им пользуются вид awg ядра и программа плагина
 * warpbox (устройства подбора точек WARP), а плагину модель спеки ядра брать не положено
 * (plugin-sdk/docs/steer-api.md, 1.4). Шапка вида — про жизненный цикл, батарею и секреты — в awg.c. */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/genetlink.h>

#include "awg.h"
#include "awgdev.h"
#include "device_name.h"
#include "kind.h"
#include "platform.h"
#include "nlbuf.h"
#include "run.h"
#include "sockmark.h"

#define LOG_W "steer[warn] awg: "
#define LOG_I "steer[info] awg: "

/* ---- интерфейс модуля: числа из uapi ------------------------------------------------
 *
 * Повторены из src/uapi/wireguard.h модуля amneziawg-linux-kernel-module (он же — uapi
 * WireGuard, дополненный в конце): GPL-2.0 WITH Linux-syscall-note OR MIT. Заголовок модуля в
 * системе не ставится (ни в sysroot musl, ни в NDK), поэтому числа здесь, со своими именами,
 * чтобы не столкнуться с <linux/wireguard.h>, если он где-то есть. Порядок — порядок enum в
 * uapi, и менять его нельзя: номер атрибута и есть интерфейс. */
#define AWG_GENL_NAME "amneziawg"
#define WG_GENL_NAME_ "wireguard"

enum { AWG_CMD_GET_DEVICE = 0, AWG_CMD_SET_DEVICE = 1 };
#define AWG_DEV_F_REPLACE_PEERS 1u
enum {
    AD_UNSPEC, AD_IFINDEX, AD_IFNAME, AD_PRIVATE_KEY, AD_PUBLIC_KEY, AD_FLAGS, AD_LISTEN_PORT,
    AD_FWMARK, AD_PEERS, AD_JC, AD_JMIN, AD_JMAX, AD_S1, AD_S2, AD_H1, AD_H2, AD_H3, AD_H4,
    AD_PEER, AD_S3, AD_S4, AD_I1, AD_I2, AD_I3, AD_I4, AD_I5, AD_HEADER_PROTECTION_KEY,
    AD_CONTENT_PADDING_ADDITION, AD_REKEY_AFTER_TIME, AD_REKEY_TIMEOUT, AD_REJECT_AFTER_TIME,
    AD_KEEPALIVE_TIMEOUT, AD_MAX_HANDSHAKE_ATTEMPTS, AD_RANDOM_TRAILERS, AD_DISABLE_COOKIES,
};
#define AWG_PEER_F_REPLACE_ALLOWEDIPS 2u
#define AWG_PEER_F_HAS_ADVANCED_SECURITY 8u
enum {
    AP_UNSPEC, AP_PUBLIC_KEY, AP_PRESHARED_KEY, AP_FLAGS, AP_ENDPOINT,
    AP_PERSISTENT_KEEPALIVE_INTERVAL, AP_LAST_HANDSHAKE_TIME, AP_RX_BYTES, AP_TX_BYTES,
    AP_ALLOWEDIPS, AP_PROTOCOL_VERSION, AP_ADVANCED_SECURITY,
};
enum { AA_UNSPEC, AA_FAMILY, AA_IPADDR, AA_CIDR_MASK };

/* Атрибуты AmneziaWG в порядке перечислений awg.h — чтобы сборка шла циклом. */
static const uint16_t U16_ATTR[AWG_U16_N] = { AD_JC, AD_JMIN, AD_JMAX, AD_S1, AD_S2, AD_S3, AD_S4 };
static const uint16_t R16_ATTR[AWG_R16_N] = {
    AD_CONTENT_PADDING_ADDITION, AD_REKEY_AFTER_TIME, AD_REKEY_TIMEOUT, AD_REJECT_AFTER_TIME,
    AD_KEEPALIVE_TIMEOUT, AD_MAX_HANDSHAKE_ATTEMPTS,
};
static const uint16_t U8_ATTR[AWG_U8_N] = { AD_RANDOM_TRAILERS, AD_DISABLE_COOKIES };

#include "wipe.h"

/* Подпись параметров устройства, которые нельзя снять поверх (см. шапку): маска заданных и
 * значения. Ключа защиты заголовка здесь нет, есть только признак — сравнению нужен факт
 * «был/убран», а хэш ключа в файле состояния был бы ключом, покинувшим место хранения. */
struct awg_sig { unsigned u16_has, h_has, i_has, r16_has, u8_has, hpk; };

static struct awg_sig conf_sig(const struct awg_conf *c) {
    struct awg_sig g = { c->u16_has, c->h_has, 0, c->r16_has, c->u8_has, (unsigned)c->has_hpk };
    for (int k = 0; k < 5; k++) if (c->istr[k]) g.i_has |= 1u << k;
    return g;
}

/* ---- сообщения ------------------------------------------------------------------------ */

static struct nlmsghdr *msg_begin(struct nlbuf *b, void *mem, size_t cap, uint16_t type,
                                  uint16_t flags, uint32_t seq, const void *fam, size_t famlen) {
    nlbuf_init(b, mem, cap);
    size_t hl = NLMSG_ALIGN(sizeof(struct nlmsghdr)) + NLMSG_ALIGN(famlen);
    if (cap < hl) { b->overflow = 1; return NULL; }
    memset(mem, 0, hl);
    struct nlmsghdr *nh = mem;
    nh->nlmsg_type = type;
    nh->nlmsg_flags = flags;
    nh->nlmsg_seq = seq;
    memcpy((uint8_t *)mem + NLMSG_ALIGN(sizeof(struct nlmsghdr)), fam, famlen);
    b->p += hl;
    return nh;
}

static size_t msg_end(struct nlbuf *b, struct nlmsghdr *nh) {
    if (!nh || b->overflow) return 0;
    nh->nlmsg_len = (uint32_t)(b->p - b->base);
    return nh->nlmsg_len;
}

size_t awg_build_getfamily(uint8_t *buf, size_t cap, const char *name, uint32_t seq) {
    struct nlbuf b;
    struct genlmsghdr g = { .cmd = CTRL_CMD_GETFAMILY, .version = 1 };
    struct nlmsghdr *nh = msg_begin(&b, buf, cap, GENL_ID_CTRL, NLM_F_REQUEST, seq, &g, sizeof g);
    nlbuf_put_str(&b, CTRL_ATTR_FAMILY_NAME, name);
    return msg_end(&b, nh);
}

size_t awg_build_newlink(uint8_t *buf, size_t cap, const char *ifname, const char *kind,
                         int mtu, uint32_t seq) {
    struct nlbuf b;
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC };
    struct nlmsghdr *nh = msg_begin(&b, buf, cap, RTM_NEWLINK,
                                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                                    seq, &ifi, sizeof ifi);
    nlbuf_put_str(&b, IFLA_IFNAME, ifname);
    if (mtu > 0) nlbuf_put_u32(&b, IFLA_MTU, (uint32_t)mtu);
    struct nlattr *li = nlbuf_begin_nested(&b, IFLA_LINKINFO);
    nlbuf_put_str(&b, IFLA_INFO_KIND, kind);
    nlbuf_end_nested(&b, li);
    return msg_end(&b, nh);
}

/* H в той форме, которую ждёт версия семейства (так же поступает awg из amneziawg-tools):
 * 1 — u32 (диапазонов нет; сюда доходит только одно число, см. awg_conf_min_version),
 * 2 — строка «lo» или «lo-hi», 3 — u64 (lo | hi << 32). */
static void put_h(struct nlbuf *b, int famver, uint16_t attr, uint64_t h) {
    uint32_t lo = (uint32_t)h, hi = (uint32_t)(h >> 32);
    if (famver < 2) nlbuf_put_u32(b, attr, lo);
    else if (famver < 3) {
        char s[24];
        if (lo == hi) snprintf(s, sizeof s, "%u", lo);
        else snprintf(s, sizeof s, "%u-%u", lo, hi);
        nlbuf_put_str(b, attr, s);
    } else nlbuf_put_u64(b, attr, h);
}

size_t awg_build_set(uint8_t *buf, size_t cap, uint16_t famid, int famver, int is_awg,
                     const char *ifname, const struct awg_conf *c,
                     const struct awg_secrets *s, uint32_t fwmark, int replace_peers,
                     uint32_t seq) {
    struct nlbuf b;
    struct genlmsghdr g = { .cmd = AWG_CMD_SET_DEVICE, .version = (uint8_t)famver };
    struct nlmsghdr *nh = msg_begin(&b, buf, cap, famid, NLM_F_REQUEST | NLM_F_ACK, seq,
                                    &g, sizeof g);
    nlbuf_put_str(&b, AD_IFNAME, ifname);
    nlbuf_put_data(&b, AD_PRIVATE_KEY, s->priv, AWG_KEY_LEN);
    if (c->has_listen_port) nlbuf_put_u16(&b, AD_LISTEN_PORT, c->listen_port);
    /* Метка сокета — всегда, в том числе нулевая: иначе метка прежнего via осталась бы на
     * устройстве после того, как via убрали из спеки. */
    /* Внешние пакеты туннеля — мимо общего zapret роутера (sockmark.h): его «рассинхронизация»
     * по UDP ломала бы рукопожатие WireGuard. И у устройств подбора WARP: их сокет живёт в
     * пространстве роутера, где они созданы. */
    nlbuf_put_u32(&b, AD_FWMARK, steer_own_mark(fwmark));
    if (replace_peers) nlbuf_put_u32(&b, AD_FLAGS, AWG_DEV_F_REPLACE_PEERS);
    if (is_awg) {
        for (int k = 0; k < AWG_U16_N; k++)
            if ((c->u16_has >> k) & 1) nlbuf_put_u16(&b, U16_ATTR[k], c->u16[k]);
        static const uint16_t HA[4] = { AD_H1, AD_H2, AD_H3, AD_H4 };
        for (int k = 0; k < 4; k++)
            if ((c->h_has >> k) & 1) put_h(&b, famver, HA[k], c->h[k]);
        static const uint16_t IA[5] = { AD_I1, AD_I2, AD_I3, AD_I4, AD_I5 };
        for (int k = 0; k < 5; k++)
            if (c->istr[k]) nlbuf_put_str(&b, IA[k], c->istr[k]);
        if (c->has_hpk) nlbuf_put_data(&b, AD_HEADER_PROTECTION_KEY, s->hpk, AWG_KEY_LEN);
        for (int k = 0; k < AWG_R16_N; k++)
            if ((c->r16_has >> k) & 1) nlbuf_put_u32(&b, R16_ATTR[k], c->r16[k]);
        for (int k = 0; k < AWG_U8_N; k++)
            if ((c->u8_has >> k) & 1) nlbuf_put_u8(&b, U8_ATTR[k], c->u8v[k]);
    }
    struct nlattr *peers = nlbuf_begin_nested(&b, AD_PEERS);
    static const uint8_t zero[AWG_KEY_LEN];
    for (size_t i = 0; i < c->peer_n; i++) {
        const struct awg_peer *pe = &c->peer[i];
        struct nlattr *pn = nlbuf_begin_nested(&b, 0);
        nlbuf_put_data(&b, AP_PUBLIC_KEY, pe->pub, AWG_KEY_LEN);
        uint32_t fl = AWG_PEER_F_REPLACE_ALLOWEDIPS;
        if (is_awg && pe->has_adv_sec) fl |= AWG_PEER_F_HAS_ADVANCED_SECURITY;
        nlbuf_put_u32(&b, AP_FLAGS, fl);
        /* PSK — всегда: нулевой ключ значит «снять», и так PSK, убранный из файла, уходит и
         * с устройства. */
        nlbuf_put_data(&b, AP_PRESHARED_KEY, pe->has_psk ? s->psk[i] : zero, AWG_KEY_LEN);
        if (pe->ep_len) nlbuf_put_data(&b, AP_ENDPOINT, &pe->ep, pe->ep_len);
        /* keepalive — тоже всегда, нулём выключается. Ширина — по версии: у WireGuard и
         * AmneziaWG до третьей версии это u16 (одно число), у третьей — u32 с диапазоном. */
        if (is_awg && famver >= 3) nlbuf_put_u32(&b, AP_PERSISTENT_KEEPALIVE_INTERVAL, pe->keepalive);
        else nlbuf_put_u16(&b, AP_PERSISTENT_KEEPALIVE_INTERVAL, (uint16_t)(pe->keepalive & 0xffff));
        if (is_awg && pe->has_adv_sec && pe->adv_sec) nlbuf_put_flag(&b, AP_ADVANCED_SECURITY);
        struct nlattr *an = nlbuf_begin_nested(&b, AP_ALLOWEDIPS);
        for (size_t k = 0; k < pe->aip_n; k++) {
            const struct awg_prefix *p = &c->aips[pe->aip_first + k];
            struct nlattr *e = nlbuf_begin_nested(&b, 0);
            nlbuf_put_u16(&b, AA_FAMILY, p->family);
            nlbuf_put_data(&b, AA_IPADDR, p->addr, p->family == AF_INET ? 4 : 16);
            nlbuf_put_u8(&b, AA_CIDR_MASK, p->cidr);
            nlbuf_end_nested(&b, e);
        }
        nlbuf_end_nested(&b, an);
        nlbuf_end_nested(&b, pn);
    }
    nlbuf_end_nested(&b, peers);
    return msg_end(&b, nh);
}

/* ---- разговор с ядром -------------------------------------------------------------- */

static _Thread_local uint32_t g_seq;

static int nl_open(int proto) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, proto);
    if (fd < 0) return -1;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { close(fd); return -1; }
    /* Страховка от вечного recv при невозможном «ядро не ответило»; ядро отвечает внутри
     * того же системного вызова, и в работе таймаут не срабатывает. */
    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

/* Отправить одно сообщение и прочитать ответ до подтверждения (или до NLMSG_DONE у дампа).
 * Каждое сообщение ответа, кроме служебных, отдаётся cb. Возврат — 0 или errno ядра. Буфер
 * приёма затирается перед возвратом: в ответе GET_DEVICE лежит приватный ключ. */
typedef void (*nl_cb)(const struct nlmsghdr *h, void *ctx);

static int nl_talk(int fd, void *msg, size_t len, nl_cb cb, void *ctx) {
    struct nlmsghdr *req = msg;
    int dump = (req->nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP;
    struct sockaddr_nl to = { .nl_family = AF_NETLINK };
    /* Статус и подбор могут читать ответ одновременно. Буфер живёт
     * только до конца запроса и не занимает стек потока. */
    const size_t cap = 65536;
    uint8_t *rbuf = malloc(cap);
    if (!rbuf) return ENOMEM;
    if (sendto(fd, msg, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
        int e = errno;
        free(rbuf);
        return e;
    }
    size_t used = 0;
    int rc = EIO, done = 0;
    while (!done) {
        ssize_t n = recv(fd, rbuf, cap, MSG_TRUNC);
        if (n < 0) { if (errno == EINTR) continue; rc = errno; break; }
        if (!n) break;
        if ((size_t)n > cap) { used = cap; rc = EMSGSIZE; break; }
        if ((size_t)n > used) used = (size_t)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)rbuf; n > 0 && NLMSG_OK(h, (size_t)n);
             h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_seq != req->nlmsg_seq) continue;
            if (dump && (h->nlmsg_flags & NLM_F_DUMP_INTR)) { rc = EINTR; done = 1; break; }
            if (h->nlmsg_type == NLMSG_ERROR) {
                if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr))) { done = 1; break; }
                const struct nlmsgerr *e = NLMSG_DATA(h);
                rc = e->error ? -e->error : 0;
                done = 1;
                break;
            }
            if (h->nlmsg_type == NLMSG_DONE) { rc = nl_done_errno(h); done = 1; break; }
            if (cb) cb(h, ctx);
            if (!dump && !(req->nlmsg_flags & NLM_F_ACK)) { rc = 0; done = 1; break; }
        }
    }
    steer_wipe(rbuf, used);
    free(rbuf);
    return rc;
}

/* Разбор атрибутов в [p, p+len): table[type] = атрибут. Тип без флагов: NLA_F_NESTED ставят не
 * все отвечающие. */
static void attrs_parse(const void *p, size_t len, const struct nlattr **tb, int max) {
    for (int i = 0; i <= max; i++) tb[i] = NULL;
    const uint8_t *q = p, *end = q + len;
    while (q + NLA_HDRLEN <= end) {
        const struct nlattr *a = (const struct nlattr *)q;
        if (a->nla_len < NLA_HDRLEN || q + a->nla_len > end) break;
        int t = a->nla_type & NLA_TYPE_MASK;
        if (t <= max) tb[t] = a;
        q += NLA_ALIGN(a->nla_len);
    }
}
#define NLA_DATA(a) ((const void *)((const uint8_t *)(a) + NLA_HDRLEN))
#define NLA_PLEN(a) ((size_t)((a)->nla_len - NLA_HDRLEN))

struct fam_ctx { uint16_t id; uint32_t ver; };

static void fam_cb(const struct nlmsghdr *h, void *ctx) {
    struct fam_ctx *f = ctx;
    const struct nlattr *tb[CTRL_ATTR_MAX + 1];
    size_t hl = NLMSG_ALIGN(sizeof(struct genlmsghdr));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl) return;
    attrs_parse((const uint8_t *)NLMSG_DATA(h) + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, CTRL_ATTR_MAX);
    if (tb[CTRL_ATTR_FAMILY_ID] && NLA_PLEN(tb[CTRL_ATTR_FAMILY_ID]) >= 2)
        memcpy(&f->id, NLA_DATA(tb[CTRL_ATTR_FAMILY_ID]), 2);
    if (tb[CTRL_ATTR_VERSION] && NLA_PLEN(tb[CTRL_ATTR_VERSION]) >= 4)
        memcpy(&f->ver, NLA_DATA(tb[CTRL_ATTR_VERSION]), 4);
}

/* Номер и версия семейства generic netlink. 0 — нашлось. Спрашивание само подгружает модуль,
 * если ядро умеет (MODULE_ALIAS_GENL_FAMILY у wireguard и amneziawg). */
static int genl_family(const char *name, uint16_t *id, int *ver) {
    int fd = nl_open(NETLINK_GENERIC);
    if (fd < 0) return errno;
    uint8_t buf[128];
    size_t n = awg_build_getfamily(buf, sizeof buf, name, ++g_seq);
    struct fam_ctx f = { 0, 0 };
    int rc = nl_talk(fd, buf, n, fam_cb, &f);
    close(fd);
    if (rc == 0 && !f.id) rc = ENOENT;
    if (rc) return rc;
    *id = f.id;
    *ver = (int)f.ver;
    return 0;
}

struct link_ctx { char kind[32]; int index; };

static void link_cb(const struct nlmsghdr *h, void *ctx) {
    struct link_ctx *l = ctx;
    if (h->nlmsg_type != RTM_NEWLINK) return;
    const struct ifinfomsg *ifi = NLMSG_DATA(h);
    size_t hl = NLMSG_ALIGN(sizeof(*ifi));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl) return;
    l->index = ifi->ifi_index;
    const struct nlattr *tb[IFLA_MAX + 1];
    attrs_parse((const uint8_t *)ifi + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb, IFLA_MAX);
    if (!tb[IFLA_LINKINFO]) return;
    const struct nlattr *li[IFLA_INFO_MAX + 1];
    attrs_parse(NLA_DATA(tb[IFLA_LINKINFO]), NLA_PLEN(tb[IFLA_LINKINFO]), li, IFLA_INFO_MAX);
    if (li[IFLA_INFO_KIND]) {
        size_t k = NLA_PLEN(li[IFLA_INFO_KIND]);
        if (k >= sizeof l->kind) k = sizeof l->kind - 1;
        memcpy(l->kind, NLA_DATA(li[IFLA_INFO_KIND]), k);
        l->kind[k] = '\0';
    }
}

/* Есть ли устройство и какого вида. 0 — есть (kind может быть пустым у устройств без вида,
 * например eth0), ENODEV — нет. */
int awg_dev_link_query(const char *ifname, char *kind, size_t kn, int *index) {
    int fd = nl_open(NETLINK_ROUTE);
    if (fd < 0) return errno;
    uint8_t buf[256];
    struct nlbuf b;
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof buf, RTM_GETLINK, NLM_F_REQUEST | NLM_F_ACK,
                                    ++g_seq, &ifi, sizeof ifi);
    nlbuf_put_str(&b, IFLA_IFNAME, ifname);
    size_t n = msg_end(&b, nh);
    struct link_ctx l = { "", 0 };
    int rc = nl_talk(fd, buf, n, link_cb, &l);
    close(fd);
    if (rc == 0 && !l.index) rc = ENODEV;
    if (rc) return rc;
    if (kind) snprintf(kind, kn, "%s", l.kind);
    if (index) *index = l.index;
    return 0;
}

static int rtnl_simple(void *buf, size_t n) {
    int fd = nl_open(NETLINK_ROUTE);
    if (fd < 0) return errno;
    int rc = nl_talk(fd, buf, n, NULL, NULL);
    close(fd);
    return rc;
}

static int link_create(const char *ifname, const char *kind, int mtu) {
    uint8_t buf[256];
    size_t n = awg_build_newlink(buf, sizeof buf, ifname, kind, mtu, ++g_seq);
    return rtnl_simple(buf, n);
}

int awg_dev_link_delete(const char *ifname) {
    uint8_t buf[128];
    struct nlbuf b;
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof buf, RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK,
                                    ++g_seq, &ifi, sizeof ifi);
    nlbuf_put_str(&b, IFLA_IFNAME, ifname);
    return rtnl_simple(buf, msg_end(&b, nh));
}

/* MTU и подъём одним сообщением по номеру устройства. */
static int link_set_up(int index, int mtu) {
    uint8_t buf[128];
    struct nlbuf b;
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC, .ifi_index = index,
                             .ifi_flags = IFF_UP, .ifi_change = IFF_UP };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK,
                                    ++g_seq, &ifi, sizeof ifi);
    if (mtu > 0) nlbuf_put_u32(&b, IFLA_MTU, (uint32_t)mtu);
    return rtnl_simple(buf, msg_end(&b, nh));
}

/* ---- состояние устройства из ядра (WG_CMD_GET_DEVICE) ------------------------------- */


static void live_peer(struct awg_live *L, const struct nlattr *pa) {
    const struct nlattr *tb[AP_ADVANCED_SECURITY + 1];
    attrs_parse(NLA_DATA(pa), NLA_PLEN(pa), tb, AP_ADVANCED_SECURITY);
    if (!tb[AP_PUBLIC_KEY] || NLA_PLEN(tb[AP_PUBLIC_KEY]) != AWG_KEY_LEN) return;
    struct awg_live_peer *p = NULL;
    /* Пир с длинным AllowedIPs приходит частями в нескольких сообщениях дампа — сводим по
     * ключу, иначе один пир посчитался бы дважды. */
    for (size_t i = 0; i < L->peer_n; i++)
        if (!memcmp(L->peer[i].pub, NLA_DATA(tb[AP_PUBLIC_KEY]), AWG_KEY_LEN)) p = &L->peer[i];
    if (!p) {
        if (L->peer_n >= sizeof L->peer / sizeof L->peer[0]) return;
        p = &L->peer[L->peer_n++];
        memset(p, 0, sizeof(*p));
        memcpy(p->pub, NLA_DATA(tb[AP_PUBLIC_KEY]), AWG_KEY_LEN);
    }
    if (tb[AP_LAST_HANDSHAKE_TIME]) {
        /* struct __kernel_timespec (два s64) у современных ядер; у 32-битных старых — два
         * s32. Берём секунды по длине атрибута. */
        size_t l = NLA_PLEN(tb[AP_LAST_HANDSHAKE_TIME]);
        if (l >= 16) { int64_t s; memcpy(&s, NLA_DATA(tb[AP_LAST_HANDSHAKE_TIME]), 8); p->hs = s; }
        else if (l >= 8) { int32_t s; memcpy(&s, NLA_DATA(tb[AP_LAST_HANDSHAKE_TIME]), 4); p->hs = s; }
    }
    if (tb[AP_RX_BYTES] && NLA_PLEN(tb[AP_RX_BYTES]) >= 8) memcpy(&p->rx, NLA_DATA(tb[AP_RX_BYTES]), 8);
    if (tb[AP_TX_BYTES] && NLA_PLEN(tb[AP_TX_BYTES]) >= 8) memcpy(&p->tx, NLA_DATA(tb[AP_TX_BYTES]), 8);
    if (tb[AP_ENDPOINT]) {
        size_t l = NLA_PLEN(tb[AP_ENDPOINT]);
        if (l > sizeof p->ep) l = sizeof p->ep;
        memcpy(&p->ep, NLA_DATA(tb[AP_ENDPOINT]), l);
        p->ep_len = (socklen_t)l;
    }
}

static void live_cb(const struct nlmsghdr *h, void *ctx) {
    struct awg_live *L = ctx;
    size_t hl = NLMSG_ALIGN(sizeof(struct genlmsghdr));
    if (h->nlmsg_len < NLMSG_HDRLEN + hl) return;
    const struct nlattr *tb[AD_DISABLE_COOKIES + 1];
    attrs_parse((const uint8_t *)NLMSG_DATA(h) + hl, h->nlmsg_len - NLMSG_HDRLEN - hl, tb,
                AD_DISABLE_COOKIES);
    if (tb[AD_FWMARK] && NLA_PLEN(tb[AD_FWMARK]) >= 4) memcpy(&L->fwmark, NLA_DATA(tb[AD_FWMARK]), 4);
    if (!tb[AD_PEERS]) return;
    const uint8_t *q = NLA_DATA(tb[AD_PEERS]), *end = q + NLA_PLEN(tb[AD_PEERS]);
    while (q + NLA_HDRLEN <= end) {
        const struct nlattr *a = (const struct nlattr *)q;
        if (a->nla_len < NLA_HDRLEN || q + a->nla_len > end) break;
        live_peer(L, a);
        q += NLA_ALIGN(a->nla_len);
    }
}

/* Вид устройства → семейство. Вид "amneziawg" и "wireguard" совпадают с именами семейств. */
int awg_dev_live_read(const char *ifname, const char *kind, struct awg_live *L) {
    memset(L, 0, sizeof(*L));
    uint16_t id; int ver;
    int rc = genl_family(kind, &id, &ver);
    if (rc) return rc;
    int fd = nl_open(NETLINK_GENERIC);
    if (fd < 0) return errno;
    uint8_t buf[128];
    struct nlbuf b;
    struct genlmsghdr g = { .cmd = AWG_CMD_GET_DEVICE, .version = (uint8_t)ver };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof buf, id, NLM_F_REQUEST | NLM_F_DUMP,
                                    ++g_seq, &g, sizeof g);
    nlbuf_put_str(&b, AD_IFNAME, ifname);
    rc = nl_talk(fd, buf, msg_end(&b, nh), live_cb, L);
    close(fd);
    return rc;
}

/* ТУННЕЛЬ ЧЕРЕЗ via — ТОЛЬКО ПО IPv4, и это проверка, а не пожелание.
 *
 * Метка цели ведёт пакет в её таблицу через `ip rule fwmark …`. До 1.9 и правило, и маршрут по
 * умолчанию в таблице выхода движок ставил только для IPv4. У датаграммы WireGuard к серверу по
 * IPv6 с той же меткой в IPv6 не было ни правила, ни таблицы — она шла по обычным правилам
 * системы, то есть НАПРЯМУЮ, мимо цели: ровно то, ради
 * чего via заводили (UDP к серверу режут, или сервер виден только из сети цели), молча не
 * происходит, а на телефоне это ещё и адрес человека у сервера мимо туннеля.
 *
 * С 1.9 у цели с IPv6 (interface, awg — out_route6) правило и таблица IPv6 есть (docs/
 * architecture.md, «4б»), но у цели без IPv6 (vless, xsteer) их нет по-прежнему, а собственный
 * пакет туннеля — локальный, и цепочка forward_v6, которая отвергает IPv6 правил таких выходов,
 * его не видит. Отказ оставлен для любой цели: разрешить IPv6 только поверх целей с IPv6 значило
 * бы, что смена вида цели молча уводит туннель мимо неё. Остальные туннели через via держат то же
 * правило своим способом: клиенты vless и прокси (tr_dial, trdial.c) и hysteria2 (qc_open, quic.c)
 * при обязательной метке адрес IPv6 не пробуют вовсе — имя с записью A идёт по IPv4, адрес только
 * IPv6 — отказ с причиной в журнале; xsteer и обфускатор открывают сокеты только AF_INET (Endpoint
 * и сервер обфускации принимаются только как IPv4). Адрес пира awg ядро берёт из настройки как есть,
 * поэтому ему нужна проверка здесь. Поэтому здесь: литерал IPv6 при via — отказ с
 * понятной причиной (туннель не поднимается), имя при via разрешается только в IPv4
 * (resolve_peers), и тихой отправки мимо цели нет ни в одном случае. */
int awg_via_check(const struct awg_conf *c, const char *via, char *err, size_t n) {
    if (!via || !*via) return 0;
    for (size_t i = 0; i < c->peer_n; i++) {
        const struct awg_peer *pe = &c->peer[i];
        struct in6_addr a6;
        if (!pe->has_ep || inet_pton(AF_INET6, pe->ep_host, &a6) != 1) continue;
        snprintf(err, n, "Endpoint пира %zu — адрес IPv6 (%s), а туннель идёт через via %s: "
                         "через выход-цель туннель идёт только по IPv4 — напишите адрес IPv4 "
                         "или имя с адресом IPv4; туннель не поднят",
                 i + 1, pe->ep_host, via);
        return -1;
    }
    return 0;
}

/* ---- адреса ----------------------------------------------------------------------------- */

static int prefix_of_mask(const struct sockaddr *m) {
    const uint8_t *p; size_t n;
    if (m->sa_family == AF_INET) { p = (const uint8_t *)&((const struct sockaddr_in *)m)->sin_addr; n = 4; }
    else { p = (const uint8_t *)&((const struct sockaddr_in6 *)m)->sin6_addr; n = 16; }
    int bits = 0;
    for (size_t i = 0; i < n; i++) for (int k = 7; k >= 0; k--) if (p[i] >> k & 1) bits++;
    return bits;
}

static void prefix_str(const struct awg_prefix *p, char *dst, size_t n) {
    char a[INET6_ADDRSTRLEN];
    inet_ntop(p->family, p->addr, a, sizeof a);
    snprintf(dst, n, "%s/%u", a, p->cidr);
}

/* Адрес на устройство или с него: RTM_NEWADDR/RTM_DELADDR, то же, что `ip addr add|del A/len
 * dev X` (IFA_LOCAL и IFA_ADDRESS — один и тот же адрес, как у iproute2 без peer). 0 или errno.
 * IPv6 — с IFA_F_NODAD: адрес на точке-точке без соседей, и проверка дубликата только задержала
 * бы его на секунду в состоянии tentative. */
static int addr_msg(int add, const struct awg_prefix *p, int index) {
    uint8_t buf[128];
    struct nlbuf b;
    struct ifaddrmsg ifa = { .ifa_family = p->family, .ifa_prefixlen = p->cidr,
                             .ifa_flags = p->family == AF_INET6 ? IFA_F_NODAD : 0,
                             .ifa_scope = RT_SCOPE_UNIVERSE, .ifa_index = (unsigned)index };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof buf, add ? RTM_NEWADDR : RTM_DELADDR,
                                    NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0),
                                    ++g_seq, &ifa, sizeof ifa);
    size_t al = p->family == AF_INET ? 4 : 16;
    nlbuf_put_data(&b, IFA_LOCAL, p->addr, al);
    nlbuf_put_data(&b, IFA_ADDRESS, p->addr, al);
    size_t n = msg_end(&b, nh);
    return n ? rtnl_simple(buf, n) : EMSGSIZE;
}

/* Привести адреса устройства к файлу: недостающие добавить, лишние снять. Не «снять всё и
 * поставить заново»: повторный apply с тем же файлом не должен ни на миг оставлять устройство
 * без адреса. Сообщениями rtnetlink, а не запуском `ip`: настройку туннеля делает и починка
 * сторожа, а сторож в демоне работает без процессов на проход (docs/architecture.md, «4а») —
 * и сама настройка ядру уже идёт по netlink, так что адрес здесь ничем не особенный. */
static int addrs_sync(const char *dev, const struct awg_conf *c) {
    struct awg_prefix have[32];
    size_t have_n = 0;
    struct ifaddrs *ifa0 = NULL;
    int bad = 0;
    if (getifaddrs(&ifa0) == 0) {
        for (struct ifaddrs *i = ifa0; i && have_n < 32; i = i->ifa_next) {
            if (!i->ifa_addr || strcmp(i->ifa_name, dev)) continue;
            int fam = i->ifa_addr->sa_family;
            if (fam != AF_INET && fam != AF_INET6) continue;
            struct awg_prefix p = { .family = (uint8_t)fam };
            if (fam == AF_INET) memcpy(p.addr, &((struct sockaddr_in *)i->ifa_addr)->sin_addr, 4);
            else {
                const uint8_t *a6 = (const uint8_t *)&((struct sockaddr_in6 *)i->ifa_addr)->sin6_addr;
                if (a6[0] == 0xfe && (a6[1] & 0xc0) == 0x80) continue;   /* link-local — не наш */
                memcpy(p.addr, a6, 16);
            }
            p.cidr = (uint8_t)(i->ifa_netmask ? prefix_of_mask(i->ifa_netmask) : (fam == AF_INET ? 32 : 128));
            have[have_n++] = p;
        }
        freeifaddrs(ifa0);
    } else bad=1;
    int index = 0;
    if (awg_dev_link_query(dev, NULL, 0, &index) != 0) return -1;
    int kept[32] = {0};
    for (size_t k = 0; k < c->addr_n; k++) {
        const struct awg_prefix *w = &c->addr[k];
        int found = 0;
        for (size_t h = 0; h < have_n; h++)
            if (!kept[h] && have[h].family == w->family && have[h].cidr == w->cidr &&
                !memcmp(have[h].addr, w->addr, w->family == AF_INET ? 4 : 16)) { found = 1; kept[h] = 1; }
        if (found) continue;
        int e = addr_msg(1, w, index);
        if (e && e != EEXIST) {
            bad=1;
            char want[64];
            prefix_str(w, want, sizeof want);
            fprintf(stderr, LOG_W "%s: адрес %s не встал: %s\n", dev, want, strerror(e));
        }
    }
    for (size_t h = 0; h < have_n; h++)
        if (!kept[h] && addr_msg(0, &have[h], index)) bad=1;
    return bad?-1:0;
}

/* ---- разрешение Endpoint --------------------------------------------------------------- */

/* Имя — при apply, одной попыткой и без ожидания: apply не должен висеть на DNS, которого
 * при загрузке телефона ещё нет. Не разрешилось — пир ставится без эндпоинта, туннель
 * молчит, и сторож в revive разрешит заново (не чаще раза в пять минут на устройство).
 *
 * v4only — туннель идёт через via: имя разрешается только в IPv4. Иначе на сети с IPv6 (у
 * телефона это обычное дело) getaddrinfo по RFC 6724 отдал бы первым адрес IPv6, и туннель
 * ушёл бы мимо цели — см. awg_via_check. Имя без адреса IPv4 при via не разрешится вовсе, и
 * журнал говорит почему. */
/* Ответ сторожа на это имя (kind_name, разрешённые заранее рабочим потоком — см. revive_names
 * у вида ниже): NULL — сторож его не разрешал, спросить getaddrinfo самим. */
static const struct kind_name *name_answer(const struct kind_name *names, size_t n,
                                           const struct awg_peer *pe, int v4only) {
    for (size_t i = 0; names && i < n; i++)
        if (names[i].port == pe->ep_port && names[i].v4only == v4only &&
            !strcmp(names[i].host, pe->ep_host))
            return &names[i];
    return NULL;
}

static int resolve_peers_with(struct awg_conf *c, const char *dev, int loud, int v4only,
                              const struct kind_name *names, size_t nn) {
    int bad = 0;
    for (size_t i = 0; i < c->peer_n; i++) {
        struct awg_peer *pe = &c->peer[i];
        pe->ep_len = 0;
        if (!pe->has_ep) continue;
        const struct kind_name *ans = name_answer(names, nn, pe, v4only);
        if (ans) {
            if (ans->rc == 0 && ans->addr_len && ans->addr_len <= sizeof pe->ep) {
                memcpy(&pe->ep, &ans->addr, ans->addr_len);
                pe->ep_len = ans->addr_len;
                continue;
            }
            if (loud)
                fprintf(stderr, LOG_W "%s: Endpoint %s не разрешился%s (%s) — пир без адреса, "
                                "повторю при починке туннеля\n", dev, pe->ep_host,
                        v4only ? " в IPv4 (туннель через via идёт только по IPv4)" : "",
                        gai_strerror(ans->rc));
            bad++;
            continue;
        }
        struct addrinfo hints = { .ai_family = v4only ? AF_INET : AF_UNSPEC,
                                  .ai_socktype = SOCK_DGRAM, .ai_protocol = IPPROTO_UDP };
        struct addrinfo *res = NULL;
        char port[8];
        snprintf(port, sizeof port, "%u", pe->ep_port);
        int rc = getaddrinfo(pe->ep_host, port, &hints, &res);
        if (rc != 0 || !res) {
            if (loud)
                fprintf(stderr, LOG_W "%s: Endpoint %s не разрешился%s (%s) — пир без адреса, "
                                "повторю при починке туннеля\n", dev, pe->ep_host,
                        v4only ? " в IPv4 (туннель через via идёт только по IPv4)" : "",
                        gai_strerror(rc));
            bad++;
            continue;
        }
        if (res->ai_addrlen <= sizeof pe->ep) {
            memcpy(&pe->ep, res->ai_addr, res->ai_addrlen);
            pe->ep_len = res->ai_addrlen;
        }
        freeaddrinfo(res);
    }
    return bad;
}

/* Без ответов сторожа — сами, синхронно. Зовёт стенд awgmatch (движку хватает
 * resolve_peers_with), поэтому inline: неиспользованная в сборке движка, она не шумит. */
static inline int resolve_peers(struct awg_conf *c, const char *dev, int loud, int v4only) {
    return resolve_peers_with(c, dev, loud, v4only, NULL, 0);
}

static void sig_path(const char *dev, char *buf, size_t n) {
    snprintf(buf, n, "%s/awg-%s.sig", steer_state_dir(), dev);
}

static int sig_read(const char *dev, struct awg_sig *g) {
    char p[512];
    sig_path(dev, p, sizeof p);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    int ok = fscanf(f, "%x %x %x %x %x %x", &g->u16_has, &g->h_has, &g->i_has, &g->r16_has,
                    &g->u8_has, &g->hpk) == 6;
    fclose(f);
    return ok ? 0 : -1;
}

/* Только при изменении: подпись пишется при каждой настройке устройства, в том числе при
 * починке сторожем (раз в пять минут у молчащего туннеля), а содержимое у неё меняется лишь с
 * файлом туннеля. Переписывать то же самое во флеш телефона незачем. */
static void sig_write(const char *dev, const struct awg_sig *g) {
    struct awg_sig old;
    if (sig_read(dev, &old) == 0 && old.u16_has == g->u16_has && old.h_has == g->h_has &&
        old.i_has == g->i_has && old.r16_has == g->r16_has && old.u8_has == g->u8_has &&
        old.hpk == g->hpk)
        return;
    char p[512];
    sig_path(dev, p, sizeof p);
    FILE *f = fopen(p, "w");
    if (!f) return;
    fprintf(f, "%x %x %x %x %x %x\n", g->u16_has, g->h_has, g->i_has, g->r16_has, g->u8_has, g->hpk);
    fclose(f);
}

/* Снимается ли что-то, что поверх не снять: бит, который был и пропал. */
static int sig_lost(const struct awg_sig *old, const struct awg_sig *now) {
    return (old->u16_has & ~now->u16_has) || (old->h_has & ~now->h_has) ||
           (old->i_has & ~now->i_has) || (old->r16_has & ~now->r16_has) ||
           (old->u8_has & ~now->u8_has) || (old->hpk && !now->hpk);
}

int awg_dev_ours(const char *k) {
    return !strcmp(k, AWG_GENL_NAME) || !strcmp(k, WG_GENL_NAME_);
}

void awg_dev_state_drop(const char *dev) {
    char p[512];
    sig_path(dev, p, sizeof p);
    unlink(p);
    snprintf(p, sizeof p, "%s/awg-%s.hs", steer_state_dir(), dev);
    unlink(p);
}

/* ---- настройка устройства ------------------------------------------------------------ */

/* Поднять и настроить устройство dev по файлу conf_path (awg.h, awg_dev_configure). */
static int dev_configure(int *probe_created,const char *who, const char *dev, const char *conf_path, uint32_t fwmark,
                      const char *via, int loud, int fresh, const struct kind_name *names, size_t nn) {
    if (device_name_reserved(dev)) {
        if (loud) fprintf(stderr, LOG_W DEVICE_RESERVED_MSG "\n", who, dev);
        return -1;
    }
    static struct awg_conf c;         /* ~20 КБ — не на стек телефона */
    struct awg_secrets s;
    char err[256];
    if (awg_conf_load(conf_path, &c, &s, err, sizeof err) != 0) {
        fprintf(stderr, LOG_W "выход %s: %s\n", who, err);
        return -1;
    }
    int rc = -1;
    uint8_t *msg = NULL;
    size_t cap = 0;
    if (loud) {
        if (c.dns_n)
            fprintf(stderr, LOG_W "выход %s: DNS из файла не применяется — имена разрешает "
                            "резолвер ядра steer по каналам\n", who);
        if (c.ignored & AWG_IGN_FWMARK)
            fprintf(stderr, LOG_W "выход %s: FwMark из файла не применяется — метку сокета "
                            "туннеля выбирает ядро steer\n", who);
        if (c.ignored & AWG_IGN_TABLE)
            fprintf(stderr, LOG_W "выход %s: Table из файла не применяется — таблицу выхода "
                            "ведёт ядро steer\n", who);
        if (c.ignored & AWG_IGN_SCRIPTS)
            fprintf(stderr, LOG_W "выход %s: PreUp/PostUp/PreDown/PostDown не исполняются\n",
                    who);
    }

    /* До создания устройства: туннель через via с сервером по IPv6 ушёл бы мимо цели, и
     * поднимать его нельзя вовсе (см. awg_via_check). Отказ всегда громкий — и при apply, и в
     * починке сторожа: это не шум, а причина, по которой туннель не работает. */
    {
        char verr[512];     /* текст длиннее обычной ошибки разбора: адрес и имя цели */
        if (awg_via_check(&c, via, verr, sizeof verr) != 0) {
            fprintf(stderr, LOG_W "выход %s: %s\n", who, verr);
            goto out;
        }
    }

    /* КАКОЙ МОДУЛЬ. AmneziaWG — всегда, когда он есть: он понимает и обычный WireGuard (файл
     * без параметров обфускации). Модуль wireguard — только запасной путь для такого файла.
     * Уже стоящее устройство решает первым: устройство wireguard с файлом без обфускации так и
     * остаётся wireguard (пересоздавать его ради смены модуля значило бы рвать работающий
     * туннель без всякой пользы), а с файлом, которому нужен AmneziaWG, — пересоздаётся. */
    for (size_t i=0; i<c.peer_n; i++) if (c.peer[i].has_relay || c.peer[i].relay_len) {
        fprintf(stderr, LOG_W "выход %s: для RelayKey/RelayPath нужен userspace\n", who);
        goto out;
    }
    int needs = awg_conf_needs_awg(&c);
    uint16_t famid = 0;
    int famver = 0, is_awg = 0;
    int have_awg = genl_family(AWG_GENL_NAME, &famid, &famver) == 0;
    char live_kind[32] = "";
    int index = 0;
    int lq = awg_dev_link_query(dev, live_kind, sizeof live_kind, &index);
    if (probe_created && lq == 0) goto out; /* Never adopt an existing device for a probe. */
    if (lq == 0 && !awg_dev_ours(live_kind)) {
        fprintf(stderr, LOG_W "выход %s: устройство %s уже есть, и это не туннель ядра steer "
                        "(вид «%s») — не трогаю\n", who, dev, live_kind[0] ? live_kind : "?");
        goto out;
    }
    int recreate = 0;
    if (lq == 0 && !strcmp(live_kind, WG_GENL_NAME_) && !needs) is_awg = 0;
    else if (have_awg) {
        is_awg = 1;
        if (lq == 0 && strcmp(live_kind, AWG_GENL_NAME) != 0) recreate = 1;
    } else if (needs) {
        fprintf(stderr, LOG_W "выход %s: в ядре нет модуля AmneziaWG, а файл задаёт параметры "
                        "обфускации — обычный WireGuard их не понимает, туннель не поднят\n",
                who);
        goto out;
    } else {
        is_awg = 0;
        /* Устройство amneziawg при пропавшем модуле быть не может; если ядро всё же его
         * показывает — пересоздаём тем, что есть. */
        if (lq == 0 && strcmp(live_kind, WG_GENL_NAME_) != 0) recreate = 1;
    }
    if (is_awg) {
        const char *why = NULL;
        int need_ver = awg_conf_min_version(&c, &why);
        if (need_ver > famver) {
            fprintf(stderr, LOG_W "выход %s: модуль AmneziaWG в ядре старше файла: %s требует "
                            "версии интерфейса %d, у модуля %d — туннель не поднят\n",
                    who, why ? why : "параметр", need_ver, famver);
            goto out;
        }
    } else if (genl_family(WG_GENL_NAME_, &famid, &famver) != 0) {
        fprintf(stderr, LOG_W "выход %s: в ядре нет ни AmneziaWG, ни WireGuard — туннель "
                        "не поднят\n", who);
        goto out;
    }
    const char *kind = is_awg ? AWG_GENL_NAME : WG_GENL_NAME_;
    struct awg_sig now = conf_sig(&c), old;
    if (lq == 0 && !recreate && is_awg && sig_read(dev, &old) == 0 && sig_lost(&old, &now))
        recreate = 1;
    if (recreate) {
        if (loud)
            fprintf(stderr, LOG_I "выход %s: устройство %s поверх не перенастроить — "
                            "пересоздаю\n", who, dev);
        awg_dev_link_delete(dev);
        lq = ENODEV;
    }
    if (loud && !c.addr_n)
        fprintf(stderr, LOG_W "выход %s: в файле нет Address — у устройства не будет адреса, и "
                        "подменить им адрес источника будет нечем\n", who);
    int mtu = c.mtu ? c.mtu : 1420;
    int created = 0;
    if (lq != 0) {
        int e = link_create(dev, kind, mtu);
        if (e) {
            fprintf(stderr, LOG_W "выход %s: устройство %s не создано: %s\n", who, dev,
                    strerror(e));
            goto out;
        }
        created = 1;
        if(probe_created)*probe_created=1;
        if (awg_dev_link_query(dev, NULL, 0, &index) != 0) goto out;
    }

    resolve_peers_with(&c, dev, loud, via != NULL, names, nn);

    /* Пиры, которых в файле нет, снимаются флагом REPLACE_PEERS. Ставится он ТОЛЬКО когда
     * состав пиров действительно разошёлся: флаг снимает всех и ставит заново, то есть рвёт
     * живые сессии, а повторный apply с тем же файлом не должен рвать ничего. */
    int replace = fresh && !created;
    if (!created && !replace) {
        static struct awg_live L;
        if (awg_dev_live_read(dev, kind, &L) == 0) {
            if (L.peer_n != c.peer_n) replace = 1;
            for (size_t i = 0; i < L.peer_n && !replace; i++) {
                int f = 0;
                for (size_t k = 0; k < c.peer_n; k++)
                    if (!memcmp(L.peer[i].pub, c.peer[k].pub, AWG_KEY_LEN)) f = 1;
                if (!f) replace = 1;
            }
        } else replace = 1;
    }

    cap = 65536 + 5 * AWG_MAX_ISTR;
    msg = malloc(cap);
    if (!msg) goto out;
    size_t n = awg_build_set(msg, cap, famid, famver, is_awg, dev, &c, &s, fwmark, replace, ++g_seq);
    if (!n) {
        fprintf(stderr, LOG_W "выход %s: настройка не влезает в одно сообщение ядру\n", who);
        goto out;
    }
    int fd = nl_open(NETLINK_GENERIC);
    int e = fd < 0 ? errno : nl_talk(fd, msg, n, NULL, NULL);
    if (fd >= 0) close(fd);
    if (e) {
        fprintf(stderr, LOG_W "выход %s: ядро не приняло настройку %s: %s\n", who, dev,
                strerror(e));
        goto out;
    }
    e = link_set_up(index, mtu);
    if (e) fprintf(stderr, LOG_W "выход %s: %s не поднялось: %s\n", who, dev, strerror(e));
    int addr_error=addrs_sync(dev, &c);
    if (fresh && (e || addr_error)) goto out;
    sig_write(dev, &now);
    if (loud)
        fprintf(stderr, LOG_I "выход %s: %s %s (%s%s)\n", who, dev,
                created ? "создано" : "перенастроено", kind,
                is_awg && needs ? ", с обфускацией" : "");
    rc = 0;
out:
    if (msg) { steer_wipe(msg, cap); free(msg); }
    awg_secrets_wipe(&s);
    awg_conf_free(&c);
    return rc;
}

int awg_dev_configure(const char *who,const char *dev,const char *conf,uint32_t mark,const char *via,int loud,int fresh,const struct kind_name *names,size_t nn){
    return dev_configure(NULL,who,dev,conf,mark,via,loud,fresh,names,nn);
}

/* ---- устройства подбора (steer-warpbox) -----------------------------------------------------
 *
 * Модуль warpbox ищет живую точку WARP, пробуя кандидатов на ВРЕМЕННЫХ устройствах, а не на
 * устройствах выходов: перебор не должен рвать то, что сейчас несёт трафик. Устройство подбора
 * создаётся здесь же, той же настройкой, что выход (awg_configure: метка подложки, выбор
 * AmneziaWG/WireGuard), и затем уводится в отдельное пространство имён сети модуля: сокет туннеля
 * WireGuard остаётся там, где устройство родилось (в основном пространстве, с меткой подложки, —
 * датаграммы идут к Cloudflare обычным путём роутера), а адрес, маршрут по умолчанию и проверки
 * через туннель живут в пространстве подбора. Так проверка не видит ни правил steer, ни маршрутов
 * выходов, а правила steer не видят её: ни в фаервол, ни в таблицы ничего не добавляется.
 *
 * В реестр устройств (reg_write) они не попадают: снимает их сам подбор (awg_scan_down), а
 * пространство имён модуля, умирая вместе с ним, уносит и всё, что в нём осталось. */

/* Сменить пространство сети потока на ns; old — куда вернуться. 0 — сменили. */
static int ns_enter(int ns, int *old) {
    *old = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
    if (*old < 0) *old = open("/proc/self/ns/net", O_RDONLY | O_CLOEXEC);
    if (*old < 0) return errno;
    if (setns(ns, CLONE_NEWNET) != 0) { int e = errno; close(*old); *old = -1; return e; }
    return 0;
}

static void ns_leave(int old) {
    if (old < 0) return;
    if (setns(old, CLONE_NEWNET) != 0)
        fprintf(stderr, LOG_W "подбор: не вернуться в своё пространство сети: %s\n", strerror(errno));
    close(old);
}

static int link_to_ns(int index, int ns) {
    uint8_t buf[128];
    struct nlbuf b;
    struct ifinfomsg ifi = { .ifi_family = AF_UNSPEC, .ifi_index = index };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof buf, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK,
                                    ++g_seq, &ifi, sizeof ifi);
    nlbuf_put_u32(&b, IFLA_NET_NS_FD, (uint32_t)ns);
    return rtnl_simple(buf, msg_end(&b, nh));
}

/* Маршрут по умолчанию IPv4 через устройство index (в таблице main пространства подбора). */
static int route_default(int index) {
    uint8_t buf[128];
    struct nlbuf b;
    struct rtmsg rt = { .rtm_family = AF_INET, .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_STATIC,
                        .rtm_scope = RT_SCOPE_LINK, .rtm_type = RTN_UNICAST };
    struct nlmsghdr *nh = msg_begin(&b, buf, sizeof buf, RTM_NEWROUTE,
                                    NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, ++g_seq, &rt, sizeof rt);
    nlbuf_put_u32(&b, RTA_OIF, (uint32_t)index);
    return rtnl_simple(buf, msg_end(&b, nh));
}

int awg_scan_up(const char *dev, const char *conf, uint32_t fwmark, const char *over, int ns,
                char *err, size_t en) {
    int made=0;
    if (dev_configure(&made, dev, dev, conf, fwmark, over, 0, 0, NULL, 0) != 0) {
        snprintf(err, en, "устройство подбора %s не поднялось (журнал выше)", dev);
        if(made){awg_dev_link_delete(dev);awg_dev_state_drop(dev);}
        return -1;
    }
    if (ns < 0) return 0;
    int index = 0, e = awg_dev_link_query(dev, NULL, 0, &index);
    if (!e) e = link_to_ns(index, ns);
    if (e) {
        snprintf(err, en, "%s в пространство подбора не ушло: %s", dev, strerror(e));
        awg_dev_link_delete(dev);
        awg_dev_state_drop(dev);
        return -1;
    }
    awg_dev_state_drop(dev);
    static struct awg_conf c;
    struct awg_secrets s;
    char cerr[128];
    int rc = -1, old = -1;
    if (awg_conf_load(conf, &c, &s, cerr, sizeof cerr) != 0) { snprintf(err, en, "%s", cerr); goto gone; }
    if ((e = ns_enter(ns, &old)) != 0) { snprintf(err, en, "пространство подбора: %s", strerror(e)); goto gone; }
    e = awg_dev_link_query(dev, NULL, 0, &index);
    for (size_t k = 0; !e && k < c.addr_n; k++) {
        int ae = addr_msg(1, &c.addr[k], index);
        if (ae && ae != EEXIST) e = ae;
    }
    if (!e) e = link_set_up(index, c.mtu ? c.mtu : 1420);
    if (!e) e = route_default(index);
    if (e) snprintf(err, en, "%s в пространстве подбора не настроено: %s", dev, strerror(e));
    else rc = 0;
    if (rc) awg_dev_link_delete(dev);
    ns_leave(old);
    awg_secrets_wipe(&s);
    awg_conf_free(&c);
    return rc;
gone:
    awg_secrets_wipe(&s);
    awg_conf_free(&c);
    if (ns_enter(ns, &old) == 0) { awg_dev_link_delete(dev); ns_leave(old); }
    return -1;
}

int awg_scan_retarget(const char *dev, const char *conf, uint32_t mark, int ns, char *err, size_t en) {
    static struct awg_conf c;
    struct awg_secrets s;
    if (awg_conf_load(conf, &c, &s, err, en))
        return -1;
    int old = -1, fd = -1;
    int e = ns < 0 ? EINVAL : ns_enter(ns, &old);
    uint8_t *msg = NULL;
    const size_t cap = 65536 + 5 * AWG_MAX_ISTR;
    if (!e) {
        char kind[32];
        uint16_t fam;
        int ver;
        e = awg_dev_link_query(dev, kind, sizeof kind, NULL);
        if (!e && (!awg_dev_ours(kind) || genl_family(kind, &fam, &ver)))
            e = ENODEV;
        int is_awg = !e && !strcmp(kind, AWG_GENL_NAME);
        if (!e && ((is_awg && awg_conf_min_version(&c, NULL) > ver) || (!is_awg && awg_conf_needs_awg(&c)) ||
                   resolve_peers(&c, dev, 0, 1)))
            e = EINVAL;
        if (!e && !(msg = malloc(cap)))
            e = ENOMEM;
        if (!e) {
            /* REPLACE_PEERS removes the old peer/session before installing the new one;
             * the interface, its addresses/routes and the UDP socket's birth namespace stay. */
            size_t n = awg_build_set(msg, cap, fam, ver, is_awg, dev, &c, &s, mark, 1, ++g_seq);
            e = !n ? EMSGSIZE : (fd = nl_open(NETLINK_GENERIC)) < 0 ? errno : nl_talk(fd, msg, n, NULL, NULL);
        }
    }
    if (fd >= 0) close(fd);
    ns_leave(old);
    if (msg) { steer_wipe(msg, cap); free(msg); }
    awg_secrets_wipe(&s);
    awg_conf_free(&c);
    if (e) snprintf(err, en, "%s: не сменить пира подбора: %s", dev, strerror(e));
    return e ? -1 : 0;
}

void awg_scan_down(const char *dev, int ns) {
    int old = -1;
    if (ns >= 0 && ns_enter(ns, &old) != 0) return;
    char kind[32] = "";
    if (awg_dev_link_query(dev, kind, sizeof kind, NULL) == 0 && awg_dev_ours(kind)) awg_dev_link_delete(dev);
    if (ns >= 0) ns_leave(old);
    else awg_dev_state_drop(dev);
}

int awg_scan_stat(const char *dev, int ns, int64_t *hs, uint64_t *rx, uint64_t *tx) {
    int old = -1;
    if (ns >= 0 && ns_enter(ns, &old) != 0) return -1;
    char kind[32] = "";
    static _Thread_local struct awg_live L;
    int rc = awg_dev_link_query(dev, kind, sizeof kind, NULL) == 0 && awg_dev_ours(kind) && awg_dev_live_read(dev, kind, &L) == 0
             ? 0 : -1;
    if (ns >= 0) ns_leave(old);
    *hs = 0;
    *rx = *tx = 0;
    for (size_t i = 0; !rc && i < L.peer_n; i++) {
        if (L.peer[i].hs > *hs) *hs = L.peer[i].hs;
        *rx += L.peer[i].rx;
        *tx += L.peer[i].tx;
    }
    return rc;
}

int awg_kernel_has_awg(void) {
    uint16_t id;
    int ver;
    return genl_family(AWG_GENL_NAME, &id, &ver) == 0;
}

/* Выбор до apply и при построении плана помощников. Слишком старый
 * модуль не должен молча отбрасывать параметры нового файла. */
int awg_dev_supports(const struct awg_conf *c) {
    uint16_t id;
    int ver;
    for (size_t i=0; i<c->peer_n; i++)
        if (c->peer[i].has_relay || c->peer[i].relay_len) return 0;
    if (!genl_family(AWG_GENL_NAME,&id,&ver)) return ver>=awg_conf_min_version(c,NULL);
    return !awg_conf_needs_awg(c) && !genl_family(WG_GENL_NAME_,&id,&ver);
}

int awg_dev_tun_up(const char *dev, const struct awg_conf *c) {
    int index;
    return awg_dev_link_query(dev,NULL,0,&index) || link_set_up(index,c->mtu) || addrs_sync(dev,c);
}
