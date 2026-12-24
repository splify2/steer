#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "err.h"
#include "log.h"
#include "utf8text.h"

/* Прежний немедленный отказ — оставлен для точек входа. Печатает ровно то же, что печатал
 * всегда: "steer: " + fmt%a + "\n" в stderr, потом exit(2). */
void die(const char *fmt, const char *a) {
    fprintf(stderr, "steer: ");
    fprintf(stderr, fmt, a);
    fputc('\n', stderr);
    exit(2);
}

/* Тот же текст, что собрал бы die(fmt, a) между "steer: " и "\n", — но в буфер, а не в stderr,
 * и без exit. snprintf, а не sprintf: буфер фиксирован (1024), и сообщение с длинной
 * подстановкой (например, путь из спеки) не должно переписать чужую память.
 *
 * noinline — НАРОЧНО, и не ради скорости. fmt здесь — параметр, не литерал, и сам по себе
 * анализу -Wformat-truncation не подлежит; но стенды, включающие исходники модели одним
 * #include (specmatch, dnsmatch, obfsmatch, awgmatch), собирают эту функцию в одной единице
 * трансляции с её вызывающими, и при инлайне компилятор протягивает КОНКРЕТНЫЙ литерал из
 * места вызова прямо в snprintf — тогда «выход %s: …» с непредсказуемым по длине именем
 * выхода выглядит как потенциальное усечение и попадает в предупреждение, хотя усечение здесь
 * ровно то поведение, ради которого snprintf (а не sprintf) и выбран. noinline держит границу
 * анализа там же, где raньше её держал fprintf(stderr, fmt, a) в die() — внутри одной функции,
 * которая просто передаёт fmt дальше, не зная его содержимого на этапе компиляции. */
__attribute__((noinline))
int err_set(struct err *e, const char *fmt, const char *a) {
    snprintf(e->msg, sizeof(e->msg), fmt, a);
    e->code[0] = 0;
    e->args[0] = 0;
    return -1;
}

/* Буфер назначения — не менее 6 байт на каждый входной и ещё один на NUL.
 * В сообщении после snprintf может остаться часть символа, в имени файла —
 * произвольный байт. В обоих случаях JSON должен остаться текстом UTF-8. */
static void err_escape(char *dst, const char *src) {
    const unsigned char *p = (const unsigned char *)src;
    while (*p) {
        if (*p >= 0x80) {
            size_t n = utf8_multibyte(p);
            if (n) { memcpy(dst, p, n); dst += n; p += n; }
            else { memcpy(dst, "\xef\xbf\xbd", 3); dst += 3; p++; }
        } else {
            unsigned char c = *p++;
            if (c < 0x20) { snprintf(dst, 7, "\\u%04x", c); dst += 6; }
            else {
                if (c == '"' || c == '\\') *dst++ = '\\';
                *dst++ = (char)c;
            }
        }
    }
    *dst = 0;
}

static void args_add_n(char *args, size_t cap, const char *name, const char *val, int precision) {
    char v[241];
    size_t n = 0;
    while (n < 240 && (precision < 0 || n < (size_t)precision) && val[n]) n++;
    if (n == 240 && (precision < 0 || precision > 240))
        while (n && ((unsigned char)val[n] & 0xC0) == 0x80) n--;
    memcpy(v, val, n);
    v[n] = 0;
    char esc[6 * 240 + 1];
    err_escape(esc, v);
    size_t len = strlen(args);
    char item[6 * 256 + 64];
    int w = snprintf(item, sizeof(item), "\"%s\":\"%s\"}", name, esc);
    if (w < 0 || (size_t)w >= sizeof(item) || len + (size_t)w + 2 > cap) return;
    if (len == 0) { args[0] = '{'; memcpy(args + 1, item, (size_t)w + 1); }
    else { args[len - 1] = ','; memcpy(args + len, item, (size_t)w + 1); }
}

void err_args_add(char *args, size_t cap, const char *name, const char *val) {
    args_add_n(args, cap, name, val ? val : "", -1);
}

int err_setc(struct err *e, const char *code, const char *fmt, const char *a) {
    err_set(e, fmt, a);
    snprintf(e->code, sizeof(e->code), "%s", code ? code : "");
    if (a && strcmp(fmt, "%s") && strstr(fmt, "%s")) err_args_add(e->args, sizeof(e->args), "1", a);
    return -1;
}

int err_vsetc(struct err *e, const char *code, const char *fmt, va_list ap) {
    va_list cp;
    va_copy(cp, ap);
    vsnprintf(e->msg, sizeof(e->msg), fmt, cp);
    va_end(cp);
    snprintf(e->code, sizeof(e->code), "%s", code ? code : "");
    e->args[0] = 0;
    int idx = 0;
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') continue;
        p++;
        if (*p == '%') continue;
        while (*p && strchr("-+ #0", *p)) p++;
        if (*p == '*') { (void)va_arg(ap, int); p++; }
        else p += strspn(p, "0123456789");
        int precision = -1;
        if (*p == '.') {
            p++;
            if (*p == '*') { precision = va_arg(ap, int); p++; }
            else {
                precision = 0;
                while (*p >= '0' && *p <= '9') {
                    if (precision <= 240) precision = 10 * precision + *p - '0';
                    p++;
                }
            }
        }
        char mod = 0;
        if (*p == 'l' || *p == 'z' || *p == 'h') {
            mod = *p++;
            if (mod == 'l' && *p == 'l') { mod = 'L'; p++; }
            else if (mod == 'h' && *p == 'h') p++;
        }
        char name[16], val[64];
        const char *sv = val;
        switch (*p) {
        case 's':
            if (mod) return -1;
            sv = va_arg(ap, const char *);
            if (!sv) sv = "(null)";
            break;
        case 'd': case 'i':
            snprintf(val, sizeof(val), "%lld", mod == 'L' ? va_arg(ap, long long) :
                     mod == 'l' ? (long long)va_arg(ap, long) :
                     mod == 'z' ? (long long)va_arg(ap, ptrdiff_t) : (long long)va_arg(ap, int)); break;
        case 'u': case 'x': case 'o':
            snprintf(val, sizeof(val), "%llu", mod == 'L' ? va_arg(ap, unsigned long long) :
                     mod == 'l' ? (unsigned long long)va_arg(ap, unsigned long) :
                     mod == 'z' ? (unsigned long long)va_arg(ap, size_t) : (unsigned long long)va_arg(ap, unsigned)); break;
        case 'c': snprintf(val, sizeof(val), "%c", va_arg(ap, int)); break;
        default: return -1;   /* спецификатор, которого здесь нет, — код остаётся, подстановки пропущены */
        }
        snprintf(name, sizeof(name), "%d", ++idx);
        args_add_n(e->args, sizeof(e->args), name, sv, *p == 's' ? precision : -1);
        if (!*p) break;
    }
    return -1;
}

int err_setf(struct err *e, const char *code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    err_vsetc(e, code, fmt, ap);
    va_end(ap);
    return -1;
}

int err_json(const struct err *e, char *buf, size_t cap) {
    char m[6 * 1024 + 8];
    err_escape(m, e->msg);
    int w = snprintf(buf, cap, "{\"ok\":false,\"error\":\"%s\"", m);
    if (w < 0 || (size_t)w >= cap) return -1;
    if (e->code[0]) w += snprintf(buf + w, cap - (size_t)w, ",\"code\":\"%s\",\"args\":%s", e->code, e->args[0] ? e->args : "{}");
    if ((size_t)w + 2 > cap) return -1;
    buf[w++] = '}';
    buf[w] = 0;
    return w;
}

void err_print(const struct err *e) {
    fprintf(stderr, "steer: %s\n", e->msg);
    if (getenv("STEER_ERR_JSON")) {
        char b[8192];
        if (err_json(e, b, sizeof(b)) > 0) fprintf(stderr, "%s\n", b);
    }
}

void err_die(const struct err *e) {
    err_print(e);
    exit(2);
}

const char *err_reason3(const char *msg, const char *code, const char *args) {
    static char b[900];
    char a[700];
    if (!code || !*code) return log_ascii(msg, "no error code, run 'steer apply --dry-run' for the text");
    /* Значения-фразы бывают словами ответа: в журнал идёт код, а имя или путь остаётся. */
    size_t o = 0;
    for (const char *p = args ? args : ""; *p && o + 8 < sizeof(a); ) {
        if (*p != '"') { a[o++] = *p++; continue; }
        const char *q = p + 1;
        int hi = 0, sp = 0;
        for (; *q && *q != '"'; q++) {
            if (*q == '\\' && q[1]) q++;
            else { hi |= (unsigned char)*q >= 0x80; sp |= *q == ' '; }
        }
        size_t n = (size_t)(q - p) + (*q == '"');
        if ((hi && sp) || o + n + 1 > sizeof(a)) { memcpy(a + o, "\"...\"", 5); o += 5; }
        else { memcpy(a + o, p, n); o += n; }
        p += n;
    }
    a[o] = 0;
    snprintf(b, sizeof(b), "%s%s%s", code, o && strcmp(a, "{}") ? " " : "", strcmp(a, "{}") ? a : "");
    return b;
}

const char *err_reason(const struct err *e) { return err_reason3(e->msg, e->code, e->args); }

int err_fallback(struct err *e, const char *code) {
    if (e->msg[0] && !e->code[0]) {
        snprintf(e->code, sizeof(e->code), "%s", code);
        e->args[0] = 0;
        err_args_add(e->args, sizeof(e->args), "1", e->msg);
    }
    return -1;
}
