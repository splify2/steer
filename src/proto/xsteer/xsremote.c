/* Удалённый доступ: служебная сессия xlink к ноде, потоки браузеров, сквозной Noise и помощник
 * SteerUI. Шапка — xsremote.h, формат кадров — docs/xsteer-remote.md.
 *
 * Один поток и один poll: сессия xlink, вывод помощника и таймер. Нода пересылает только
 * шифр; что за устройство за каналом, знает этот процесс, а что ему можно — помощник (ACL rpcd). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "xsremote.h"
#include "xsrnoise.h"
#include "xschannel.h"
#include "xsmesh.h"
#include "xsconf.h"
#include "xscert.h"
#include "pkjson.h"
#include "jsonw.h"
#include "reality.h"
#include "wipe.h"

enum { OP_HELLO = 60, OP_OPEN = 61, OP_DATA = 62, OP_CLOSE = 63, OP_PING = 64, OP_PONG = 65 };
#define R_VERSION 1
#define R_CHAN 16
#define R_DEVICES 48
#define R_PAIRS 16
#define R_STREAMS 32
#define R_BODY (XS_MAX_PLAIN - XS_CHANNEL_HDR)
#define R_PLAIN (R_BODY - RN_TAG)
#define R_REQ_MAX (64 * 1024)
#define R_LINE_MAX (8u << 20)
#define R_QUEUE 128
#define R_ECACHE 2048
#define R_SKEW 600
#define R_PROLOGUE "steer-remote/1"

struct rdev { char id[33], name[97], role[16]; uint8_t pub[32], chan[R_CHAN]; long long expires; };
struct rpair {
    char id[33], name[97], role[16], device[33];
    uint8_t chan[R_CHAN], psk[32];
    long long expires;
    /* Заполняет этот процесс после проверенного первого сообщения; живёт до перезапуска. */
    uint8_t pub[32];
    char sas[7], dname[97];
    long long at;
    int pending;
};
enum { ST_FREE, ST_WAIT, ST_OPEN };
struct rstream {
    int state, pairing;
    uint32_t id;
    uint8_t chan[R_CHAN], pub[32];
    char dev[33], role[16];
    struct rn_session s;
    uint8_t *msg;
    size_t mn;
    long long since, last;
};
struct rqueue { unsigned long long seq; uint32_t stream; char dev[33]; long long id; int has_id; };

struct rm {
    const char *profile, *dir, *run, *helper;
    struct xs_conf *conf;
    struct xs_secrets sec;
    uint8_t key[32], pub[32];
    int enabled;
    char label[97];
    struct rdev dev[R_DEVICES];
    int ndev;
    struct rpair pair[R_PAIRS];
    int npair;
    struct timespec mtime;
    long long msize;
    struct xs_session *s;
    int up, unsupported;
    long long last_rx, last_ping, next_try, backoff, link_since;
    char link[16], err[96];
    uint8_t sent_chans[(R_DEVICES + R_PAIRS) * R_CHAN];
    int nsent;
    struct rstream st[R_STREAMS];
    pid_t hpid;
    int hin, hout;
    char *hbuf;
    size_t hn;
    unsigned long long seq;
    struct rqueue q[R_QUEUE];
    int qn;
    long long next_helper;
    uint8_t ecache[R_ECACHE][16];
    int ec;
    int dirty;
    long long state_at;
};

static volatile sig_atomic_t stop_flag;
static void on_stop(int sig) { (void)sig; stop_flag = 1; }
static long long now_s(void) { return (long long)time(NULL); }

/* ---- base64url ------------------------------------------------------------------------- */
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
size_t xr_b64url(const uint8_t *in, size_t n, char *out) {
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = B64[v >> 18 & 63];
        out[o++] = B64[v >> 12 & 63];
        if (i + 1 < n) out[o++] = B64[v >> 6 & 63];
        if (i + 2 < n) out[o++] = B64[v & 63];
    }
    out[o] = 0;
    return o;
}
int xr_unb64url(const char *in, uint8_t *out, size_t want) {
    size_t len = in ? strlen(in) : 0, o = 0;
    if (len != (want * 4 + 2) / 3) return -1;
    uint32_t v = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        const char *p = strchr(B64, in[i]);
        if (!in[i] || !p) return -1;
        v = v << 6 | (uint32_t)(p - B64);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= want) return -1;
            out[o++] = (uint8_t)(v >> bits);
        }
    }
    /* Лишние биты последнего знака должны быть нулевыми: одна запись — одно значение. */
    return o == want && !(v & ((1u << bits) - 1)) ? 0 : -1;
}

static int ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

static int safe_id(const char *s) {
    size_t n = s ? strlen(s) : 0;
    return n >= 1 && n <= 32 && strspn(s, "abcdefghijklmnopqrstuvwxyz0123456789") == n;
}
static int safe_role(const char *s) { return s && (!strcmp(s, "view") || !strcmp(s, "full")); }

/* ---- журнал и состояние ---------------------------------------------------------------- */
static void journal(struct rm *m, const char *ev, const char *dev, const char *note) {
    char path[4096], line[512];
    snprintf(path, sizeof path, "%s/journal.jsonl", m->run);
    struct stat st;
    if (!stat(path, &st) && st.st_size > 256 * 1024) {
        char old[4110];
        snprintf(old, sizeof old, "%s.1", path);
        rename(path, old);
    }
    int n = snprintf(line, sizeof line, "{\"t\":%lld,\"ev\":\"%s\"", now_s(), ev);
    if (dev && *dev && safe_id(dev)) n += snprintf(line + n, sizeof line - (size_t)n, ",\"dev\":\"%s\"", dev);
    if (note) {
        size_t k = (size_t)n;
        k += (size_t)snprintf(line + k, sizeof line - k, ",\"note\":\"");
        for (const char *c = note; *c && k < sizeof line - 8; c++) if ((unsigned char)*c >= 32 && *c != '"' && *c != '\\') line[k++] = *c;
        n = (int)k + snprintf(line + k, sizeof line - k, "\"");
    }
    n += snprintf(line + n, sizeof line - (size_t)n, "}\n");
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) { if (write(fd, line, (size_t)n) < 0) {} close(fd); }
}

static void write_state(struct rm *m) {
    char path[4096], tmp[4110];
    snprintf(path, sizeof path, "%s/state.json", m->run);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fprintf(f, "{\"pid\":%d,\"link\":\"%s\",\"since\":%lld,\"error\":", (int)getpid(), m->link, m->link_since);
    jsonw_str(f, m->err);
    fputs(",\"sessions\":[", f);
    int comma = 0;
    for (int i = 0; i < R_STREAMS; i++) {
        struct rstream *s = &m->st[i];
        if (s->state != ST_OPEN || s->pairing) continue;
        fprintf(f, "%s{\"dev\":\"%s\",\"since\":%lld,\"last\":%lld}", comma ? "," : "", s->dev, s->since, s->last);
        comma = 1;
    }
    fputs("],\"pairing\":[", f);
    comma = 0;
    for (int i = 0; i < m->npair; i++) {
        struct rpair *p = &m->pair[i];
        if (!p->pending) continue;
        char pub[48];
        xr_b64url(p->pub, 32, pub);
        fprintf(f, "%s{\"id\":\"%s\",\"pub\":\"%s\",\"sas\":\"%s\",\"at\":%lld,\"name\":", comma ? "," : "", p->id, pub, p->sas, p->at);
        jsonw_str(f, p->dname);
        fputc('}', f);
        comma = 1;
    }
    fputs("]}\n", f);
    if (fclose(f) == 0) rename(tmp, path);
    else unlink(tmp);
    m->dirty = 0;
    m->state_at = now_s();
}

static void set_link(struct rm *m, const char *state, const char *err) {
    if (strcmp(m->link, state)) {
        snprintf(m->link, sizeof m->link, "%s", state);
        m->link_since = now_s();
    }
    snprintf(m->err, sizeof m->err, "%s", err ? err : "");
    m->dirty = 1;
}

/* ---- устройства ------------------------------------------------------------------------ */
static int load_devices(struct rm *m) {
    char path[4096], err[128];
    snprintf(path, sizeof path, "%s/devices.json", m->dir);
    struct stat st;
    if (stat(path, &st)) { m->enabled = 0; m->ndev = m->npair = 0; return 0; }
    if (st.st_mtim.tv_sec == m->mtime.tv_sec && st.st_mtim.tv_nsec == m->mtime.tv_nsec && st.st_size == m->msize) return 0;
    struct pkj *j = pkj_load(path, err, sizeof err);
    if (!j) return -1;
    m->mtime = st.st_mtim;
    m->msize = st.st_size;
    int en = 0;
    m->enabled = !pkj_bool(pkj_get(j, "enabled"), &en) && en;
    const char *label = pkj_str(pkj_get(j, "label"));
    snprintf(m->label, sizeof m->label, "%s", label && strlen(label) < sizeof m->label ? label : "");
    m->ndev = 0;
    const struct pkj *a = pkj_get(j, "devices");
    for (size_t i = 0; i < pkj_len(a) && m->ndev < R_DEVICES; i++) {
        const struct pkj *d = pkj_at(a, i);
        struct rdev v = {0};
        const char *id = pkj_str(pkj_get(d, "id")), *name = pkj_str(pkj_get(d, "name")), *role = pkj_str(pkj_get(d, "role"));
        long exp = 0;
        if (!safe_id(id) || !safe_role(role) || !name || strlen(name) >= sizeof v.name ||
            xr_unb64url(pkj_str(pkj_get(d, "pub")), v.pub, 32) || xr_unb64url(pkj_str(pkj_get(d, "chan")), v.chan, R_CHAN) ||
            pkj_long(pkj_get(d, "expires"), &exp)) continue;
        strcpy(v.id, id); strcpy(v.name, name); strcpy(v.role, role);
        v.expires = exp;
        m->dev[m->ndev++] = v;
    }
    /* Ожидающие привязки сохраняют то, что этот процесс уже проверил: ключ и код сверки. */
    struct rpair old[R_PAIRS];
    int nold = m->npair;
    memcpy(old, m->pair, sizeof old);
    m->npair = 0;
    a = pkj_get(j, "pairings");
    for (size_t i = 0; i < pkj_len(a) && m->npair < R_PAIRS; i++) {
        const struct pkj *d = pkj_at(a, i);
        struct rpair v = {0};
        const char *id = pkj_str(pkj_get(d, "id")), *name = pkj_str(pkj_get(d, "name")), *role = pkj_str(pkj_get(d, "role"));
        const char *dev = pkj_str(pkj_get(d, "device"));
        long exp = 0;
        if (!safe_id(id) || !safe_role(role) || !name || strlen(name) >= sizeof v.name || (dev && *dev && !safe_id(dev)) ||
            xr_unb64url(pkj_str(pkj_get(d, "chan")), v.chan, R_CHAN) || xr_unb64url(pkj_str(pkj_get(d, "psk")), v.psk, 32) ||
            pkj_long(pkj_get(d, "expires"), &exp)) continue;
        strcpy(v.id, id); strcpy(v.name, name); strcpy(v.role, role);
        if (dev) snprintf(v.device, sizeof v.device, "%s", dev);
        v.expires = exp;
        for (int k = 0; k < nold; k++)
            if (!strcmp(old[k].id, v.id) && old[k].pending) { memcpy(v.pub, old[k].pub, 32); memcpy(v.sas, old[k].sas, 7); memcpy(v.dname, old[k].dname, sizeof v.dname); v.at = old[k].at; v.pending = 1; }
        m->pair[m->npair++] = v;
    }
    steer_wipe(old, sizeof old);
    pkj_free(j);
    m->dirty = 1;
    return 1;
}

static struct rdev *find_dev(struct rm *m, const char *id) {
    for (int i = 0; i < m->ndev; i++) if (!strcmp(m->dev[i].id, id) && m->dev[i].expires > now_s()) return &m->dev[i];
    return NULL;
}
static struct rpair *find_pair_chan(struct rm *m, const uint8_t *chan) {
    for (int i = 0; i < m->npair; i++) if (ct_eq(m->pair[i].chan, chan, R_CHAN) && m->pair[i].expires > now_s()) return &m->pair[i];
    return NULL;
}
static struct rdev *find_dev_chan(struct rm *m, const uint8_t *chan) {
    for (int i = 0; i < m->ndev; i++) if (ct_eq(m->dev[i].chan, chan, R_CHAN) && m->dev[i].expires > now_s()) return &m->dev[i];
    return NULL;
}

static int chan_set(struct rm *m, uint8_t *out) {
    int n = 0;
    for (int i = 0; i < m->ndev; i++) if (m->dev[i].expires > now_s()) memcpy(out + R_CHAN * n++, m->dev[i].chan, R_CHAN);
    for (int i = 0; i < m->npair; i++) if (m->pair[i].expires > now_s()) memcpy(out + R_CHAN * n++, m->pair[i].chan, R_CHAN);
    return n;
}

/* ---- сессия xlink ---------------------------------------------------------------------- */
static void link_down(struct rm *m, const char *why);

static int link_send(struct rm *m, uint8_t op, uint32_t id, const void *p, size_t n) {
    if (!m->s || !m->up) return -1;
    if (xs_session_send(m->s, op, id, p, n)) { link_down(m, "запись в сессию"); return -1; }
    while (xs_stream_busy(&m->s->stream)) {
        struct pollfd f = { .fd = m->s->stream.fd, .events = POLLOUT };
        if (poll(&f, 1, 10000) <= 0 || xs_stream_flush(&m->s->stream) < 0) { link_down(m, "нода не принимает данные"); return -1; }
    }
    return 0;
}

static void stream_free(struct rm *m, struct rstream *s, int notify, const char *why) {
    if (s->state == ST_FREE) return;
    if (notify && m->up) link_send(m, OP_CLOSE, s->id, NULL, 0);
    if (s->state == ST_OPEN && !s->pairing) journal(m, "disconnect", s->dev, why);
    rn_session_free(&s->s);
    free(s->msg);
    memset(s, 0, sizeof *s);
    m->dirty = 1;
}

static struct rstream *stream_find(struct rm *m, uint32_t id) {
    for (int i = 0; i < R_STREAMS; i++) if (m->st[i].state != ST_FREE && m->st[i].id == id) return &m->st[i];
    return NULL;
}

static int send_app(struct rm *m, struct rstream *s, const char *data, size_t n) {
    uint8_t pt[R_PLAIN], ct[R_BODY];
    size_t off = 0;
    do {
        size_t k = n - off < R_PLAIN - 1 ? n - off : R_PLAIN - 1;
        pt[0] = off + k < n ? 1 : 0;
        memcpy(pt + 1, data + off, k);
        if (rn_seal(&s->s, pt, k + 1, ct) || link_send(m, OP_DATA, s->id, ct, k + 1 + RN_TAG)) return -1;
        off += k;
    } while (off < n);
    return 0;
}

static void reply_error(struct rm *m, struct rstream *s, const struct rqueue *q, int code, const char *msg) {
    char b[256];
    int n;
    if (q && q->has_id) n = snprintf(b, sizeof b, "{\"id\":%lld,\"error\":{\"code\":%d,\"message\":\"%s\"}}", q->id, code, msg);
    else n = snprintf(b, sizeof b, "{\"id\":null,\"error\":{\"code\":%d,\"message\":\"%s\"}}", code, msg);
    send_app(m, s, b, (size_t)n);
}

static void link_down(struct rm *m, const char *why) {
    if (m->s) {
        struct xs_session *s = m->s;
        m->s = NULL;
        m->up = 0;
        for (int i = 0; i < R_STREAMS; i++) stream_free(m, &m->st[i], 0, "связь с нодой");
        close(s->stream.fd);
        xs_session_stop(s);
        free(s);
        journal(m, "link_down", NULL, why);
    }
    m->up = 0;
    m->nsent = 0;
    if (m->backoff < 2) m->backoff = 2;
    else m->backoff = m->backoff * 2 > 300 ? 300 : m->backoff * 2;
    m->next_try = now_s() + (m->unsupported ? 600 : m->backoff);
    set_link(m, m->unsupported ? "unsupported" : "down", why);
}

static int send_hello(struct rm *m) {
    uint8_t chans[(R_DEVICES + R_PAIRS) * R_CHAN], body[2 + sizeof chans];
    int n = chan_set(m, chans);
    body[0] = R_VERSION;
    body[1] = (uint8_t)n;
    memcpy(body + 2, chans, (size_t)n * R_CHAN);
    if (link_send(m, OP_HELLO, 0, body, 2 + (size_t)n * R_CHAN)) return -1;
    memcpy(m->sent_chans, chans, (size_t)n * R_CHAN);
    m->nsent = n;
    return 0;
}

static int wait_frame(struct xs_session *s, uint8_t *op, uint32_t *id, uint8_t **b, size_t *n, int ms) {
    long long end = now_s() * 1000 + ms;
    for (;;) {
        int rc = xs_session_recv(s, op, id, b, n);
        if (rc) return rc == 1 ? 0 : -1;
        long long left = end - now_s() * 1000;
        struct pollfd f = { .fd = s->stream.fd, .events = POLLIN };
        if (left <= 0) return -2;
        if (poll(&f, 1, (int)(left > 1000 ? 1000 : left)) < 0) return -1;
    }
}

static void link_connect(struct rm *m) {
    char err[256];
    struct xs_conf *c = calloc(1, sizeof *c);
    if (!c) return;
    xs_conf_wipe(&m->sec);
    if (xs_conf_load(m->profile, XS_ROLE_SPOKE, c, &m->sec, err, sizeof err)) {
        free(c);
        /* Текст ошибки разбора — номер строки и имя ключа, без значений. */
        char why[96];
        snprintf(why, sizeof why, "профиль xsteer не читается: %.48s", err);
        set_link(m, "down", why);
        m->next_try = now_s() + 60;
        return;
    }
    free(m->conf);
    m->conf = c;
    if (!c->trust.enabled || !xs_path_allowed(&c->trust)) {
        set_link(m, "down", "в сертификате нет права xlink");
        m->next_try = now_s() + 3600;
        return;
    }
    set_link(m, "connecting", NULL);
    write_state(m);
    struct xp_path p = { .port = (uint16_t)c->peer[0].endpoint_port };
    struct xp_dial d = { .conf = c, .sec = &m->sec };
    if (inet_pton(AF_INET, c->peer[0].endpoint, &p.addr) != 1) {
        set_link(m, "down", "в профиле нет адреса ноды");
        m->next_try = now_s() + 600;
        return;
    }
    memcpy(p.key, c->peer[0].pub, 32);
    snprintf(p.name, sizeof p.name, "%s", c->trust.expected);
    int unsupported = 0;
    for (int tr = 1; tr <= 2; tr++) {
        if ((c->node_modes && !(c->node_modes & tr)) || (tr == 1 && !strcmp(c->transport, "quic")) ||
            (tr == 2 && !strcmp(c->transport, "tcp"))) continue;
        p.transport = (uint8_t)tr;
        int fd = xp_dial(&d, &p);
        if (fd < 0) continue;
        struct xs_session *s = calloc(1, sizeof *s);
        if (!s || xs_session_start(s, fd, c, &m->sec, 0, XS_LINK, XS_TEST_PATH)) {
            free(s);
            close(fd);
            continue;
        }
        m->s = s;
        m->up = 1;
        uint8_t op, *b;
        uint32_t id;
        size_t n;
        int got = send_hello(m) || !m->s ? -2 : wait_frame(s, &op, &id, &b, &n, 8000);
        if (!got && op == OP_HELLO && id == 0 && n >= 6 && b[0] == R_VERSION) {
            m->unsupported = 0;
            m->backoff = 0;
            m->last_rx = m->last_ping = now_s();
            set_link(m, "up", NULL);
            journal(m, "link_up", NULL, tr == 1 ? "tcp" : "quic");
            return;
        }
        /* Сессия поднялась, но на приветствие нода её закрыла: прежняя нода без удалённого доступа. */
        if (m->s && got == -1) unsupported = 1;
        m->unsupported = unsupported;
        link_down(m, unsupported ? "нода не поддерживает удалённый доступ" : "нет ответа ноды");
        return;
    }
    m->unsupported = 0;
    link_down(m, "нода недоступна");
}

/* ---- помощник -------------------------------------------------------------------------- */
static void helper_stop(struct rm *m, const char *why) {
    if (m->hpid > 0) {
        kill(m->hpid, SIGTERM);
        waitpid(m->hpid, NULL, 0);
    }
    if (m->hin >= 0) close(m->hin);
    if (m->hout >= 0) close(m->hout);
    m->hpid = 0;
    m->hin = m->hout = -1;
    m->hn = 0;
    for (int i = 0; i < m->qn; i++) {
        struct rstream *s = stream_find(m, m->q[i].stream);
        if (s && s->state == ST_OPEN && !strcmp(s->dev, m->q[i].dev)) reply_error(m, s, &m->q[i], -32000, why);
    }
    m->qn = 0;
    m->next_helper = now_s() + 1;
}

static int helper_start(struct rm *m) {
    int in[2], out[2];
    if (pipe2(in, O_CLOEXEC)) return -1;
    if (pipe2(out, O_CLOEXEC)) { close(in[0]); close(in[1]); return -1; }
    pid_t pid = fork();
    if (pid < 0) { close(in[0]); close(in[1]); close(out[0]); close(out[1]); return -1; }
    if (!pid) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        signal(SIGPIPE, SIG_DFL);
        execl(m->helper, m->helper, (char *)NULL);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    fcntl(out[0], F_SETFL, fcntl(out[0], F_GETFL) | O_NONBLOCK);
    m->hpid = pid;
    m->hin = in[1];
    m->hout = out[0];
    return 0;
}

static int helper_write(struct rm *m, const char *b, size_t n) {
    if (m->hpid <= 0 && (m->next_helper > now_s() || helper_start(m))) return -1;
    while (n) {
        ssize_t k = write(m->hin, b, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) { helper_stop(m, "помощник SteerUI не отвечает"); return -1; }
        b += k;
        n -= (size_t)k;
    }
    return 0;
}

static void helper_drop(struct rm *m, const char *dev) {
    char b[96];
    int n = snprintf(b, sizeof b, "{\"op\":\"drop\",\"dev\":\"%s\"}\n", dev);
    if (m->hpid > 0) helper_write(m, b, (size_t)n);
}

/* Запрос устройства: строгий JSON-объект. Перевод строки вне строк заменяется пробелом:
 * внутри строк JSON управляющих байтов не бывает, так что это не меняет смысла. */
static void request(struct rm *m, struct rstream *s) {
    char err[96];
    struct rqueue q = { .stream = s->id };
    snprintf(q.dev, sizeof q.dev, "%s", s->dev);
    struct pkj *j = pkj_parse((const char *)s->msg, s->mn, err, sizeof err);
    long id = 0;
    if (j && !pkj_long(pkj_get(j, "id"), &id)) { q.id = id; q.has_id = 1; }
    int object = j && j->t == PKJ_OBJ;
    pkj_free(j);
    if (!object) { reply_error(m, s, &q, -32700, "Parse error"); return; }
    /* До подтверждения владельцем устройство не может ничего: канал привязки только ждёт. */
    if (s->pairing) { reply_error(m, s, &q, -32001, "Not paired"); return; }
    if (m->qn >= R_QUEUE) { reply_error(m, s, &q, -32000, "Busy"); return; }
    if (m->hpid <= 0 && (m->next_helper > now_s() || helper_start(m))) {
        m->next_helper = now_s() + 1;
        reply_error(m, s, &q, -32000, "Helper unavailable");
        return;
    }
    for (size_t i = 0; i < s->mn; i++) if (s->msg[i] == '\n' || s->msg[i] == '\r') s->msg[i] = ' ';
    char head[160];
    q.seq = ++m->seq;
    int hn = snprintf(head, sizeof head, "{\"seq\":%llu,\"dev\":\"%s\",\"role\":\"%s\",\"req\":", q.seq, s->dev, s->role);
    m->q[m->qn++] = q;
    /* При отказе helper_stop уже ответил ошибкой на всю очередь, включая этот запрос. */
    if (!helper_write(m, head, (size_t)hn) && !helper_write(m, (const char *)s->msg, s->mn)) helper_write(m, "}\n", 2);
}

static void helper_line(struct rm *m, char *line, size_t n) {
    char *sp = memchr(line, ' ', n);
    if (!sp || m->qn == 0) return;
    *sp = 0;
    unsigned long long seq = strtoull(line, NULL, 10);
    int k = 0;
    while (k < m->qn && m->q[k].seq != seq) k++;
    if (k == m->qn) return;
    struct rqueue q = m->q[k];
    memmove(&m->q[k], &m->q[k + 1], (size_t)(m->qn - k - 1) * sizeof q);
    m->qn--;
    struct rstream *s = stream_find(m, q.stream);
    if (!s || s->state != ST_OPEN || strcmp(s->dev, q.dev)) return;
    if (send_app(m, s, sp + 1, n - (size_t)(sp + 1 - line))) stream_free(m, s, 1, "запись ответа");
}

static void helper_read(struct rm *m) {
    for (;;) {
        if (!m->hbuf) m->hbuf = malloc(R_LINE_MAX);
        if (!m->hbuf) return;
        ssize_t k = read(m->hout, m->hbuf + m->hn, R_LINE_MAX - m->hn);
        if (k < 0 && (errno == EAGAIN || errno == EINTR)) return;
        if (k <= 0) { helper_stop(m, "помощник SteerUI завершился"); return; }
        m->hn += (size_t)k;
        char *nl;
        size_t start = 0;
        while ((nl = memchr(m->hbuf + start, '\n', m->hn - start))) {
            size_t len = (size_t)(nl - (m->hbuf + start));
            helper_line(m, m->hbuf + start, len);
            start += len + 1;
        }
        memmove(m->hbuf, m->hbuf + start, m->hn - start);
        m->hn -= start;
        if (m->hn == R_LINE_MAX) { helper_stop(m, "слишком длинный ответ"); return; }
    }
}

/* ---- потоки ---------------------------------------------------------------------------- */
static int ecache_seen(struct rm *m, const uint8_t e[32]) {
    for (int i = 0; i < R_ECACHE; i++) if (!memcmp(m->ecache[i], e, 16)) return 1;
    memcpy(m->ecache[m->ec], e, 16);
    m->ec = (m->ec + 1) % R_ECACHE;
    return 0;
}

static void on_open(struct rm *m, uint32_t id, const uint8_t *chan, size_t n) {
    struct rstream *s = NULL;
    if (n == R_CHAN && !stream_find(m, id) && (find_dev_chan(m, chan) || find_pair_chan(m, chan)))
        for (int i = 0; i < R_STREAMS && !s; i++) if (m->st[i].state == ST_FREE) s = &m->st[i];
    if (!s) { link_send(m, OP_CLOSE, id, NULL, 0); return; }
    memset(s, 0, sizeof *s);
    s->state = ST_WAIT;
    s->id = id;
    memcpy(s->chan, chan, R_CHAN);
    s->since = s->last = now_s();
}

static void denied(struct rm *m, struct rstream *s, const char *dev, const char *why) {
    journal(m, "denied", dev, why);
    stream_free(m, s, 1, NULL);
}

static void paired_json(struct rm *m, const struct rdev *d, const char *kind, char *out, size_t cap) {
    char chan[32];
    xr_b64url(d->chan, R_CHAN, chan);
    FILE *f = fmemopen(out, cap, "w");
    if (!f) { out[0] = 0; return; }
    fprintf(f, "{\"v\":1,\"%s\":\"done\",\"chan\":\"%s\",\"dev\":\"%s\",\"role\":\"%s\",\"exp\":%lld,\"name\":", kind, chan, d->id, d->role, d->expires);
    jsonw_str(f, d->name);
    fputs(",\"label\":", f);
    jsonw_str(f, m->label);
    fputc('}', f);
    fclose(f);
}

static void handshake(struct rm *m, struct rstream *s, const uint8_t *msg, size_t n) {
    struct rdev *dev = find_dev_chan(m, s->chan);
    struct rpair *pair = dev ? NULL : find_pair_chan(m, s->chan);
    if (!dev && !pair) { stream_free(m, s, 1, NULL); return; }
    uint8_t prologue[sizeof R_PROLOGUE - 1 + R_CHAN], payload[R_BODY];
    memcpy(prologue, R_PROLOGUE, sizeof R_PROLOGUE - 1);
    memcpy(prologue + sizeof R_PROLOGUE - 1, s->chan, R_CHAN);
    struct rn_hs hs;
    size_t pn;
    rn_init(&hs, pair ? RN_IKPSK1 : RN_IK, 0, m->key, NULL, pair ? pair->psk : NULL, prologue, sizeof prologue);
    if (n > R_BODY || rn_read1(&hs, msg, n, payload, sizeof payload, &pn)) {
        rn_hs_wipe(&hs);
        denied(m, s, dev ? dev->id : NULL, pair ? "неверный код привязки" : "неверный ключ устройства");
        return;
    }
    char err[64];
    long ts = 0, v = 0;
    struct pkj *j = pkj_parse((const char *)payload, pn, err, sizeof err);
    int ok = j && !pkj_long(pkj_get(j, "v"), &v) && v == 1 && !pkj_long(pkj_get(j, "ts"), &ts);
    /* Имя устройства из заявки — только для показа владельцу: до 64 байт, без управляющих. */
    char dname[97] = "";
    const char *nm = j ? pkj_str(pkj_get(j, "name")) : NULL;
    if (nm && strlen(nm) <= 64) {
        size_t k = 0;
        for (const unsigned char *c = (const unsigned char *)nm; *c && k < sizeof dname - 1; c++) dname[k++] = *c < 0x20 || *c == 0x7f ? ' ' : (char)*c;
        dname[k] = 0;
    }
    pkj_free(j);
    if (!ok || ts < now_s() - R_SKEW || ts > now_s() + R_SKEW) { rn_hs_wipe(&hs); denied(m, s, dev ? dev->id : NULL, "время рукопожатия"); return; }
    if (ecache_seen(m, hs.re)) { rn_hs_wipe(&hs); denied(m, s, dev ? dev->id : NULL, "повтор рукопожатия"); return; }
    char reply[512];
    if (dev) {
        if (!ct_eq(hs.rs, dev->pub, 32)) { rn_hs_wipe(&hs); denied(m, s, dev->id, "ключ не совпал с привязкой"); return; }
        FILE *f = fmemopen(reply, sizeof reply, "w");
        fprintf(f, "{\"v\":1,\"dev\":\"%s\",\"role\":\"%s\",\"exp\":%lld,\"name\":", dev->id, dev->role, dev->expires);
        jsonw_str(f, dev->name);
        fputs(",\"label\":", f);
        jsonw_str(f, m->label);
        fputc('}', f);
        fclose(f);
        snprintf(s->dev, sizeof s->dev, "%s", dev->id);
        snprintf(s->role, sizeof s->role, "%s", dev->role);
    } else {
        struct rdev *done = pair->device[0] ? find_dev(m, pair->device) : NULL;
        s->pairing = 1;
        snprintf(s->dev, sizeof s->dev, "%s", pair->id);
        if (done && ct_eq(done->pub, hs.rs, 32)) {
            paired_json(m, done, "pair", reply, sizeof reply);
        } else if (pair->pending && !ct_eq(pair->pub, hs.rs, 32)) {
            rn_hs_wipe(&hs);
            denied(m, s, NULL, "привязку уже начало другое устройство");
            return;
        } else {
            if (!pair->pending) {
                memcpy(pair->pub, hs.rs, 32);
                memcpy(pair->dname, dname, sizeof dname);
                rn_sas(hs.h, pair->sas);
                pair->at = now_s();
                pair->pending = 1;
                journal(m, "pair_wait", NULL, pair->dname[0] ? pair->dname : pair->name);
            }
            snprintf(reply, sizeof reply, "{\"v\":1,\"pair\":\"wait\",\"sas\":\"%s\"}", pair->sas);
        }
    }
    uint8_t out[R_BODY];
    size_t on;
    if (rn_write2(&hs, NULL, (const uint8_t *)reply, strlen(reply), out, sizeof out, &on, &s->s) ||
        link_send(m, OP_DATA, s->id, out, on)) {
        rn_hs_wipe(&hs);
        stream_free(m, s, 1, NULL);
        return;
    }
    memcpy(s->pub, hs.rs, 32);
    rn_hs_wipe(&hs);
    s->state = ST_OPEN;
    s->last = now_s();
    if (!s->pairing) journal(m, "connect", s->dev, s->role);
    m->dirty = 1;
}

static void on_data(struct rm *m, uint32_t id, const uint8_t *p, size_t n) {
    struct rstream *s = stream_find(m, id);
    if (!s) { link_send(m, OP_CLOSE, id, NULL, 0); return; }
    if (s->state == ST_WAIT) { handshake(m, s, p, n); return; }
    uint8_t pt[R_BODY];
    if (n < RN_TAG + 1 || n > R_BODY || rn_open(&s->s, p, n, pt)) {
        denied(m, s, s->pairing ? NULL : s->dev, "повтор или подмена кадра");
        return;
    }
    s->last = now_s();
    size_t k = n - RN_TAG - 1;
    if (s->mn + k > R_REQ_MAX) { denied(m, s, s->dev, "слишком большой запрос"); return; }
    uint8_t *b = realloc(s->msg, s->mn + k + 1);
    if (!b) { stream_free(m, s, 1, "память"); return; }
    s->msg = b;
    memcpy(s->msg + s->mn, pt + 1, k);
    s->mn += k;
    if (pt[0] & 1) return;
    request(m, s);
    free(s->msg);
    s->msg = NULL;
    s->mn = 0;
}

static void on_frame(struct rm *m, uint8_t op, uint32_t id, const uint8_t *p, size_t n) {
    m->last_rx = now_s();
    switch (op) {
    case OP_OPEN: if (id) on_open(m, id, p, n); break;
    case OP_DATA: if (id && n) on_data(m, id, p, n); break;
    case OP_CLOSE: {
        struct rstream *s = stream_find(m, id);
        if (s) stream_free(m, s, 0, "устройство закрыло");
        break;
    }
    case OP_PING: if (!id && n <= 8) link_send(m, OP_PONG, 0, p, n); break;
    case OP_PONG: case OP_HELLO: break;
    default: link_down(m, "неизвестная операция");
    }
}

/* Отзыв, истечение срока и завершённые привязки. */
static void sync_streams(struct rm *m) {
    for (int i = 0; i < R_STREAMS; i++) {
        struct rstream *s = &m->st[i];
        if (s->state == ST_FREE) continue;
        if (s->pairing) {
            struct rpair *p = find_pair_chan(m, s->chan);
            if (!p) { stream_free(m, s, 1, NULL); continue; }
            struct rdev *d = p->device[0] ? find_dev(m, p->device) : NULL;
            if (s->state == ST_OPEN && d && ct_eq(d->pub, s->pub, 32)) {
                char b[512];
                paired_json(m, d, "ev", b, sizeof b);
                journal(m, "paired", d->id, d->role);
                send_app(m, s, b, strlen(b));
                stream_free(m, s, 1, NULL);
            }
            continue;
        }
        struct rdev *d = find_dev_chan(m, s->chan);
        if (s->state == ST_OPEN && (!d || strcmp(d->id, s->dev) || strcmp(d->role, s->role) || !ct_eq(d->pub, s->pub, 32))) {
            char dev[33];
            snprintf(dev, sizeof dev, "%s", s->dev);
            send_app(m, s, "{\"ev\":\"revoked\"}", 16);
            journal(m, "revoked", dev, NULL);
            stream_free(m, s, 1, "доступ отозван");
            helper_drop(m, dev);
        } else if (s->state == ST_WAIT && !d && !find_pair_chan(m, s->chan)) stream_free(m, s, 1, NULL);
    }
    if (m->up) {
        uint8_t chans[(R_DEVICES + R_PAIRS) * R_CHAN];
        int n = chan_set(m, chans);
        if (n != m->nsent || memcmp(chans, m->sent_chans, (size_t)n * R_CHAN)) send_hello(m);
    }
}

static int load_key(struct rm *m) {
    char path[4096], b[64] = {0};
    snprintf(path, sizeof path, "%s/router.key", m->dir);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0) return -1;
    b[strcspn(b, "\r\n")] = 0;
    int rc = xr_unb64url(b, m->key, 32) || xc_x25519_public(m->key, m->pub) ? -1 : 0;
    steer_wipe(b, sizeof b);
    return rc;
}

int cmd_xsteer_remote_key(const char *dir) {
    char path[4096], tmp[4110], b[64];
    uint8_t key[32], pub[32];
    if (mkdir(dir, 0700) && errno != EEXIST) { fprintf(stderr, "нет каталога %s\n", dir); return 1; }
    snprintf(path, sizeof path, "%s/router.key", dir);
    struct rm m = { .dir = dir };
    if (load_key(&m)) {
        if (xc_random(key, 32) || xc_x25519_public(key, pub)) return 1;
        xr_b64url(key, 32, b);
        snprintf(tmp, sizeof tmp, "%s.tmp", path);
        int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        size_t len = strlen(b);
        b[len] = '\n';
        if (fd < 0 || write(fd, b, len + 1) != (ssize_t)(len + 1) || fsync(fd) || close(fd) || rename(tmp, path)) {
            steer_wipe(b, sizeof b);
            steer_wipe(key, sizeof key);
            fprintf(stderr, "не удалось записать ключ роутера\n");
            return 1;
        }
        steer_wipe(b, sizeof b);
        steer_wipe(key, sizeof key);
        if (load_key(&m)) return 1;
    }
    xr_b64url(m.pub, 32, b);
    puts(b);
    steer_wipe(&m.key, sizeof m.key);
    return 0;
}

int cmd_xsteer_remote(const char *profile, const char *dir, const char *run, const char *helper) {
    struct rm *m = calloc(1, sizeof *m);
    if (!m) return 1;
    m->profile = profile; m->dir = dir; m->run = run; m->helper = helper;
    m->hin = m->hout = -1;
    snprintf(m->link, sizeof m->link, "down");
    if (mkdir(run, 0700) && errno != EEXIST) { fprintf(stderr, "нет каталога %s\n", run); free(m); return 1; }
    if (load_key(m)) { fprintf(stderr, "нет ключа роутера: steer xsteer-remote-key %s\n", dir); free(m); return 1; }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_stop);
    signal(SIGINT, on_stop);
    signal(SIGHUP, SIG_IGN);
    int rc = 0;
    while (!stop_flag) {
        if (load_devices(m) < 0) set_link(m, m->link, "devices.json не читается");
        if (!m->enabled) { set_link(m, "disabled", NULL); break; }
        long long now = now_s();
        if (!m->up && now >= m->next_try) link_connect(m);
        if (m->up) {
            sync_streams(m);
            if (now - m->last_rx > 75) link_down(m, "нода молчит");
            else if (now - m->last_ping >= 25) {
                uint8_t ping[8];
                for (int i = 0; i < 8; i++) ping[i] = (uint8_t)(now >> (8 * i));
                link_send(m, OP_PING, 0, ping, 8);
                m->last_ping = now;
            }
        }
        if (m->dirty || now - m->state_at >= 10) write_state(m);
        struct pollfd f[2];
        int nf = 0, li = -1, hi = -1;
        if (m->up && m->s) { f[nf] = (struct pollfd){ .fd = m->s->stream.fd, .events = POLLIN }; li = nf++; }
        if (m->hout >= 0) { f[nf] = (struct pollfd){ .fd = m->hout, .events = POLLIN }; hi = nf++; }
        int k = poll(f, (nfds_t)nf, 1000);
        if (k < 0 && errno != EINTR) { rc = 1; break; }
        if (k <= 0) continue;
        if (hi >= 0 && f[hi].revents) helper_read(m);
        if (li >= 0 && f[li].revents && m->s) {
            for (int budget = 0; budget < 256 && m->s; budget++) {
                uint8_t op, *b;
                uint32_t id;
                size_t n;
                int r = xs_session_recv(m->s, &op, &id, &b, &n);
                if (r == 0) break;
                if (r < 0) { link_down(m, "сессия с нодой оборвалась"); break; }
                on_frame(m, op, id, b, n);
            }
        }
    }
    link_down(m, "остановка");
    if (m->hpid > 0) helper_stop(m, "остановка");
    set_link(m, m->enabled ? "down" : "disabled", NULL);
    write_state(m);
    xs_conf_wipe(&m->sec);
    free(m->conf);
    free(m->hbuf);
    steer_wipe(m, sizeof *m);
    free(m);
    return rc;
}
