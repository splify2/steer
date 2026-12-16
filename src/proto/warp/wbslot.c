#define _GNU_SOURCE
#include "wbslot.h"
#include "wbconf.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static const char *suffix[] = {".reg", ".conf", ".point", ".pin"};
static int trusted(int fd, int dir) {
    struct stat b;
    return !fstat(fd, &b) && b.st_uid == geteuid() && !(b.st_mode & 077) &&
           (dir ? S_ISDIR(b.st_mode) : S_ISREG(b.st_mode));
}
/* Для .point и .pin нужны только каталог и имя, без двух образов по 24 КиБ. */
static int location_ok(int dir, const char *stem) {
    size_t cap = sizeof ((struct wb_slot *)0)->stem;
    size_t n = strnlen(stem, cap);
    return trusted(dir, 1) && n && n < cap &&
           strspn(stem, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == n;
}
static int hex(const char v[33]) { return !v[32] && strnlen(v, 33) == 32 && strspn(v, "0123456789abcdef") == 32; }
static size_t used(const struct wb_image *im) {
    size_t sum = 0;
    for (int k = 0; k < WB_PARTS; k++) {
        if (im->size[k] > WB_IMAGE_MAX - sum)
            return WB_IMAGE_MAX + 1;
        sum += im->size[k];
    }
    return sum;
}
const void *wb_slot_get(const struct wb_image *im, int part, size_t *n) {
    if (part < 0 || part >= WB_PARTS || used(im) > WB_IMAGE_MAX)
        return NULL;
    size_t off = 0;
    for (int k = 0; k < part; k++)
        off += im->size[k];
    *n = im->size[part];
    return im->bytes + off;
}
int wb_slot_put(struct wb_image *im, int part, const void *data, size_t n) {
    size_t was, sum = used(im);
    const char *p = wb_slot_get(im, part, &was);
    if (!p || n > WB_IMAGE_MAX - (sum - was) || (!data && n))
        return -1;
    size_t off = p - im->bytes;
    memmove(im->bytes + off + n, p + was, sum - off - was);
    if (n)
        memcpy(im->bytes + off, data, n);
    im->size[part] = n;
    if (was > n)
        memset(im->bytes + sum - was + n, 0, was - n);
    return 0;
}
static int readfile(int dir, const char *stem, const char *ext, void *buf, size_t cap, size_t *n) {
    char name[80];
    snprintf(name, sizeof name, "%s%s", stem, ext);
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 1 : -1;
    struct stat b;
    int rc = -1;
    *n = 0;
    if (!trusted(fd, 0) || fstat(fd, &b) || b.st_size <= 0 || (size_t)b.st_size > cap)
        goto end;
    while (*n < (size_t)b.st_size) {
        ssize_t a = read(fd, (char *)buf + *n, b.st_size - *n);
        if (a < 0 && errno == EINTR)
            continue;
        if (a <= 0)
            goto end;
        *n += a;
    }
    rc = 0;
end:
    close(fd);
    return rc;
}
static int writefile(int dir, const char *stem, const char *ext, const void *data, size_t n) {
    char name[80], tmp[88];
    snprintf(name, sizeof name, "%s%s", stem, ext);
    snprintf(tmp, sizeof tmp, "%s.tmp", name);
    if (!n)
        return (unlinkat(dir, name, 0) && errno != ENOENT) || fsync(dir) ? -1 : 0;
    if (unlinkat(dir, tmp, 0) && errno != ENOENT)
        return -1;
    int fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < n) {
        ssize_t a = write(fd, (const char *)data + off, n - off);
        if (a < 0 && errno == EINTR)
            continue;
        if (a <= 0)
            break;
        off += a;
    }
    int bad = off != n || fsync(fd);
    bad |= close(fd) != 0;
    if (bad || renameat(dir, tmp, dir, name)) {
        unlinkat(dir, tmp, 0);
        return -1;
    }
    return fsync(dir);
}
int wb_slot_read(struct wb_slot *s, int dir, const char *stem) {
    if (!location_ok(dir, stem)) return -1;
    memset(s, 0, sizeof *s);
    s->dir = dir;
    strcpy(s->stem, stem);
    size_t n;
    int rc = readfile(s->dir, s->stem, ".intent", &s->r, sizeof s->r, &n);
    if (rc)
        return rc;
    return n == sizeof s->r && s->r.version == 1 && s->r.phase >= WB_STAGED && s->r.phase <= WB_COMMITTED &&
                   hex(s->r.id) && hex(s->r.rev) && used(&s->r.old) <= WB_IMAGE_MAX && used(&s->r.next) <= WB_IMAGE_MAX
               ? 0
               : -1;
}
int wb_slot_start(struct wb_slot *s, int dir, const char *stem, const char *id, const char *rev) {
    if (wb_slot_read(s, dir, stem) != 1 || strlen(id) != 32 || strlen(rev) != 32 || !hex(id) || !hex(rev))
        return -1;
    s->r.version = 1;
    strcpy(s->r.id, id);
    strcpy(s->r.rev, rev);
    size_t pos = 0;
    for (int k = 0; k < WB_PARTS; k++) {
        size_t n = 0;
        int rc = readfile(s->dir, s->stem, suffix[k], s->r.old.bytes + pos, WB_IMAGE_MAX - pos, &n);
        if (rc < 0)
            return -1;
        if (rc == 0) {
            s->r.old.size[k] = n;
            pos += n;
        }
    }
    s->r.next = s->r.old;
    return 0;
}
int wb_slot_rebase(struct wb_slot *s, int dir, const char *stem, const char *id, const char *rev) {
    if (wb_slot_read(s, dir, stem) != 0 || !hex(id) || !hex(rev))
        return -1;
    if (s->r.phase == WB_COMMITTED)
        s->r.old = s->r.next;
    s->r.next = s->r.old;
    s->r.phase = 0;
    strcpy(s->r.id, id);
    strcpy(s->r.rev, rev);
    return 0;
}
int wb_slot_stage(struct wb_slot *s) {
    if (s->r.phase || used(&s->r.next) > WB_IMAGE_MAX)
        return -1;
    s->r.phase = WB_STAGED;
    if (writefile(s->dir, s->stem, ".intent", &s->r, sizeof s->r))
        return -1;
    size_t n;
    const void *p = wb_slot_get(&s->r.next, WB_CONF, &n);
    return p ? writefile(s->dir, s->stem, ".conf.next", p, n) : -1;
}
int wb_slot_decide(struct wb_slot *s, enum wb_phase next) {
    if (next != s->r.phase + 1 || next < WB_SWITCHING || next > WB_COMMITTED)
        return -1;
    s->r.phase = next; /* On any uncertain I/O result re-read intent; never guess commit. */
    return writefile(s->dir, s->stem, ".intent", &s->r, sizeof s->r);
}
int wb_slot_publish(struct wb_slot *s) {
    const struct wb_image *im = s->r.phase == WB_COMMITTED ? &s->r.next : &s->r.old;
    if (!s->r.phase || used(im) > WB_IMAGE_MAX)
        return -1;
    for (int k = 0; k < WB_PARTS; k++) {
        size_t n;
        const void *p = wb_slot_get(im, k, &n);
        if (!p || writefile(s->dir, s->stem, suffix[k], p, n))
            return -1;
    }
    return 0;
}
int wb_slot_retire(struct wb_slot *s) {
    return writefile(s->dir, s->stem, ".conf.next", NULL, 0) || writefile(s->dir, s->stem, ".intent", NULL, 0) ? -1 : 0;
}

#include "wbreg.h"
#include <arpa/inet.h>
#include <stdlib.h>
static int point_format(const struct wb_endpoint *p, char buf[112]) {
    unsigned char bytes[16];
    int fam = strchr(p->ip, ':') ? AF_INET6 : AF_INET;
    if (!p->port || p->port > 65535 || p->since <= 0 || inet_pton(fam, p->ip, bytes) != 1)
        return -1;
    return snprintf(buf, 112, "%s %u %lld\n", p->ip, p->port, p->since);
}
int wb_point_get(int dir, const char *stem, int pin, struct wb_endpoint *p) {
    char b[112], extra;
    size_t n = 0;
    if (!location_ok(dir, stem))
        return -1;
    int rc = readfile(dir, stem, pin ? ".pin" : ".point", b, sizeof b - 1, &n);
    if (rc)
        return rc;
    b[n] = 0;
    if (sscanf(b, "%47s %u %lld %c", p->ip, &p->port, &p->since, &extra) != 3)
        return -1;
    char canonical[112];
    return point_format(p, canonical) == (int)n && !memcmp(b, canonical, n) ? 0 : -1;
}
int wb_point_set(int dir, const char *stem, int pin, const struct wb_endpoint *p) {
    char b[112];
    int n = p ? point_format(p, b) : 0;
    return n < 0 || !location_ok(dir, stem) ? -1 : writefile(dir, stem, pin ? ".pin" : ".point", b, n);
}
int wb_point_image(struct wb_image *i, int pin, const struct wb_endpoint *p) {
    char b[112];
    int n = p ? point_format(p, b) : 0;
    return n < 0 ? -1 : wb_slot_put(i, pin ? WB_PIN : WB_POINT, b, n);
}
/* Change only generated fields. With no tested shape, preserve I1 and J exactly. */
int wb_image_peer(struct wb_image *im, const struct wb_endpoint *p, const struct wb_reg *reg,
                  const struct wb_shape *shape) {
    size_t n;
    const char *old = wb_slot_get(im, WB_CONF, &n);
    if (!old || !n || memchr(old, 0, n))
        return -1;
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    if (!f)
        return -1;
    unsigned seen = 0;
    int bad = 0;
    const char *names[] = {"Endpoint", "PrivateKey", "PublicKey", "Address", "AllowedIPs", "Jc", "Jmin", "Jmax", "I1"};
    unsigned required = reg ? 31u : 1u;
    for (size_t pos = 0; pos < n;) {
        const char *line = old + pos, *nl = memchr(line, '\n', n - pos);
        size_t l = nl ? (size_t)(nl - line) + 1 : n - pos;
        int k;
        int count = shape ? (int)(sizeof names / sizeof *names) : reg ? 5 : 1;
        for (k = 0; k < count; k++) {
            if (!reg && k > 0 && k < 5) continue;
            size_t z = strlen(names[k]);
            if (l <= z || memcmp(line, names[k], z))
                continue;
            while (z < l && (line[z] == ' ' || line[z] == '\t'))
                z++;
            if (z < l && line[z] == '=')
                break;
        }
        if (shape && l >= sizeof(WB_PAIR_TAG) - 1 && !memcmp(line, WB_PAIR_TAG, sizeof(WB_PAIR_TAG) - 1)) {
            /* Drop the old marker; a single new block follows [Interface]. */
        } else if (shape && l >= sizeof("[Interface]\n") - 1 && !memcmp(line, "[Interface]\n", sizeof("[Interface]\n") - 1)) {
            bad |= !!(seen & (1u << 15));
            seen |= 1u << 15;
            fwrite(line, 1, l, f);
            wb_conf_junk(f, shape);
        } else if (k == count)
            fwrite(line, 1, l, f);
        else if (k < 5) {
            bad |= !!(seen & (1u << k));
            seen |= 1u << k;
            fprintf(f, "%s = ", names[k]);
            if (!k)
                fprintf(f, strchr(p->ip, ':') ? "[%s]:%u\n" : "%s:%u\n", p->ip, p->port);
            else if (k == 1 || k == 2)
                fprintf(f, "%s\n", k == 1 ? reg->priv : reg->peer_pub);
            else if (k == 3)
                fprintf(f, "%s/32%s%s%s\n", reg->v4, *reg->v6 ? ", " : "", reg->v6, *reg->v6 ? "/128" : "");
            else
                fprintf(f, "0.0.0.0/0%s\n", *reg->v6 ? ", ::/0" : "");
        }
        pos += l;
    }
    bad |= ferror(f);
    bad |= fclose(f) != 0;
    if (shape) required |= 1u << 15;
    int rc = !bad && seen == required ? wb_slot_put(im, WB_CONF, buf, len) : -1;
    if (buf) {
        explicit_bzero(buf, len);
        free(buf);
    }
    return rc;
}

int wb_slot_import_rotation(struct wb_slot *s) {
    char buf[8192];
    size_t n;
    int rc = readfile(s->dir, s->stem, ".rotate", buf, sizeof buf, &n);
    if (!rc)
        rc = wb_slot_put(&s->r.next, WB_REGFILE, buf, n);
    explicit_bzero(buf, sizeof buf);
    return rc ? -1 : 0;
}
