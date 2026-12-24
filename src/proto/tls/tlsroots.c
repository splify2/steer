/* Чтение файла корней — см. tlsroots.h. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "tlsroots.h"
#include "certverify.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

/* Потолок размера — то же рассуждение, что у certverify.c (roots_read): путь может оказаться /dev/zero, и «прочесть
 * всё» не должно значить «съесть память роутера». ca-bundle весит около 200 КБ. */
#define ROOTS_MAX (1024 * 1024)

static unsigned char *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    /* У обычного файла известен размер. Лишний байт обнаружит рост
     * между fstat и чтением. Для потока действует прежний потолок. */
    struct stat st;
    size_t size = ROOTS_MAX;
    int known = !fstat(fileno(f), &st) && S_ISREG(st.st_mode) && st.st_size > 0;
    if (known) {
        if (st.st_size > ROOTS_MAX) { fclose(f); return NULL; }
        size = (size_t)st.st_size;
    }
    unsigned char *buf = malloc(size + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, size + 1, f);
    int failed = ferror(f);
    if (fclose(f) || failed || !got || got > size || (known && got != size)) {
        free(buf);
        return NULL;
    }
    *n = got;
    return buf;
}

struct cr_roots *tls_roots_file(const char *path) {
    size_t n;
    unsigned char *pem = read_file(path && *path ? path : CERTV_DEFAULT_ROOTS, &n);
    if (!pem) return NULL;
    struct cr_roots *r = cr_roots_pem(pem, n);
    free(pem);
    return r;
}
