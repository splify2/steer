#ifndef STEER_UTF8TEXT_H
#define STEER_UTF8TEXT_H
#include <stddef.h>
#include <string.h>

/* Длина одного многобайтового знака UTF-8 или 0. Продолжения проверяем по
 * порядку: на оборванном знаке остановимся на NUL, не читая за ним. */
static inline size_t utf8_multibyte(const unsigned char *p) {
    unsigned c = p[0];
    if (c < 0xc2 || c > 0xf4) return 0;
    unsigned b = p[1];
    if ((c == 0xe0 && b < 0xa0) || (c == 0xf0 && b < 0x90) ||   /* overlong */
        (c == 0xed && b >= 0xa0) || (c == 0xf4 && b >= 0x90))    /* surrogate, > U+10FFFF */
        return 0;
    size_t n = c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
    for (size_t i = 1; i < n; i++)
        if ((p[i] & 0xc0) != 0x80) return 0;
    return n;
}

/* Для текста наружу, не для DNS/байтового протокола. Никогда не обрезать
 * посреди знака; некорректный входной байт отображается как U+FFFD. */
static inline void utf8_text_copy(char *out, size_t cap, const char *s) {
    if (!cap) return;
    const unsigned char *p = (const unsigned char *)s;
    size_t used = 0;
    while (*p && used < cap - 1) {
        size_t n = *p < 0x80 ? 1 : utf8_multibyte(p);
        size_t size = n ? n : 3;
        if (size > cap - 1 - used) break;
        memcpy(out + used, n ? (const char *)p : "\xef\xbf\xbd", size);
        used += size;
        p += n ? n : 1;
    }
    out[used] = 0;
}
#endif
