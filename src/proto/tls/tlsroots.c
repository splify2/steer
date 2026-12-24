/* Чтение файла корней — см. tlsroots.h. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tlsroots.h"
#include "certverify.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Потолок размера — то же рассуждение, что у certverify.c (roots_read): путь может оказаться /dev/zero, и «прочесть
 * всё» не должно значить «съесть память роутера». ca-bundle весит около 200 КБ. */
#define ROOTS_MAX (1024 * 1024)
/* Файл читается окном, а не целиком: разобранные корни занимают 42 КБ, а текст — 160–200 КБ, и держать его весь
 * ради одного прохода значило платить пиком в четверть мегабайта. Сертификат в PEM — до трёх килобайт; окно
 * растёт, только если запись в него не поместилась. */
#define ROOTS_WIN 8192

/* Конец последней целой записи в окне: позиция сразу за «-----END CERTIFICATE-----», 0 — целой записи нет. */
static size_t last_whole(const unsigned char *b, size_t n) {
    static const char end[] = "-----END CERTIFICATE-----";
    const size_t el = sizeof end - 1;
    for (size_t i = n; i >= el; i--)
        if (b[i - 1] == '-' && !memcmp(b + i - el, end, el)) return i;
    return 0;
}

static struct cr_roots *load(int fd) {
    size_t cap = ROOTS_WIN, have = 0, total = 0;
    unsigned char *buf = malloc(cap);
    struct cr_roots *all = NULL;
    int ok = buf != NULL, eof = 0;
    while (ok && !eof) {
        const ssize_t k = read(fd, buf + have, cap - have);
        if (k < 0 && errno == EINTR) continue;
        if (k < 0) { ok = 0; break; }
        eof = k == 0;
        have += (size_t)k;
        total += (size_t)k;
        if (total > ROOTS_MAX) { ok = 0; break; }
        /* В конце файла уходит всё, что осталось: обрубок без конца записи разбор отбросит сам, как и раньше. */
        const size_t cut = eof ? have : last_whole(buf, have);
        if (cut) {
            errno = 0;
            struct cr_roots *part = cr_roots_pem(buf, cut);
            /* NULL — это и «годных корней в куске нет», и «не хватило памяти»; второе — отказ, а не пропуск. */
            if (!part && errno == ENOMEM) { ok = 0; break; }
            const int had = all != NULL;
            all = cr_roots_join(all, part);
            if (!all && (had || part)) { ok = 0; break; }
            memmove(buf, buf + cut, have - cut);
            have -= cut;
        } else if (have == cap) {                           /* запись длиннее окна */
            unsigned char *q = cap < ROOTS_MAX ? realloc(buf, cap * 2) : NULL;
            if (!q) { ok = 0; break; }
            buf = q;
            cap *= 2;
        }
    }
    free(buf);
    if (!ok) { cr_roots_free(all); return NULL; }
    return all;
}

struct ent {
    char *path;
    dev_t dev;
    ino_t ino;
    off_t size;
    struct timespec mtime;
    struct cr_roots *r;
    unsigned refs;
    struct ent *next;
};
static struct ent *g_list;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static void drop(struct ent **at) {
    struct ent *e = *at;
    *at = e->next;
    cr_roots_free(e->r);
    free(e->path);
    free(e);
}

struct cr_roots *tls_roots_file(const char *path) {
    if (!path || !*path) path = CERTV_DEFAULT_ROOTS;
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0) return NULL;
    if (fstat(fd, &st)) { close(fd); return NULL; }
    struct cr_roots *r = NULL;
    pthread_mutex_lock(&g_mu);
    /* Запись пути одна — текущая; если файл сменился, она либо уходит сразу, либо доживает у держателей. */
    struct ent **at = &g_list, *e;
    while ((e = *at) && (!e->path || strcmp(e->path, path))) at = &e->next;
    if (e && (e->dev != st.st_dev || e->ino != st.st_ino || e->size != st.st_size ||
              e->mtime.tv_sec != st.st_mtim.tv_sec || e->mtime.tv_nsec != st.st_mtim.tv_nsec)) {
        if (e->refs) { free(e->path); e->path = NULL; }     /* без пути её больше не найдут, освободит последний держатель */
        else drop(at);
        e = NULL;
    }
    if (!e && (e = calloc(1, sizeof *e))) {
        e->path = strdup(path);
        e->r = e->path ? load(fd) : NULL;
        if (!e->r) { free(e->path); free(e); e = NULL; }    /* отказ не запоминается: файл может появиться позже */
        else {
            e->dev = st.st_dev; e->ino = st.st_ino; e->size = st.st_size; e->mtime = st.st_mtim;
            e->next = g_list;
            g_list = e;
        }
    }
    if (e) { e->refs++; r = e->r; }
    pthread_mutex_unlock(&g_mu);
    close(fd);
    return r;
}

void tls_roots_release(struct cr_roots *r) {
    if (!r) return;
    pthread_mutex_lock(&g_mu);
    struct ent **at = &g_list, *e;
    while ((e = *at) && e->r != r) at = &e->next;
    if (e) {
        if (!--e->refs && !e->path) drop(at);               /* устаревший набор и последний держатель */
        r = NULL;
    }
    pthread_mutex_unlock(&g_mu);
    cr_roots_free(r);                                       /* не из кэша: собран вызывающим из памяти */
}
