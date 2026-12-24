/* Состояние демона: спека в памяти и рассылка событий — см. state.h. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>

#include "state.h"
#include "utf8text.h"
#include "err.h"
#include "registry.h"
#include "plugin.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_SPEC

int steerd_init(struct steerd *d, struct loop *l, const char *spec_path, const char *state_dir) {
    memset(d, 0, sizeof(*d));
    d->loop = l;
    d->spec_path = spec_path;
    d->state_dir = state_dir;
    d->sp = calloc(1, sizeof(*d->sp));
    d->gr = calloc(1, sizeof(*d->gr));
    d->view = calloc(1, sizeof(*d->view));
    return d->sp && d->gr && d->view ? 0 : -1;
}

/* Отпечаток — FNV-1a 64 по байтам файла: подписчику нужно отличить «та же спека» от «другая»,
 * а не проверять подлинность. Криптографическая сумма дала бы то же различение за сотни строк
 * кода в ядре, которому TLS не положен (sha256 живёт в proto/tls). */
void steerd_spec_fp(const char *path, char out[17]) {
    uint64_t h = 1469598103934665603ULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        out[0] = 0;
        return;
    }
    {
        unsigned char buf[16384];
        ssize_t m;
        while ((m = read(fd, buf, sizeof(buf))) > 0)
            for (ssize_t i = 0; i < m; i++) { h ^= buf[i]; h *= 1099511628211ULL; }
        close(fd);
        if (m < 0) { out[0] = 0; return; }
    }
    snprintf(out, 17, "%016llx", (unsigned long long)h);
}

int steerd_load(struct steerd *d) {
    struct spec *ns = calloc(1, sizeof(*ns));
    char before[17];
    steerd_spec_fp(plat_spec_resolve(d->spec_path), before);
    struct groups *ng = calloc(1, sizeof(*ng));
    struct err e = {0};
    if (!ns || !ng) {
        free(ns);
        free(ng);
        snprintf(d->err, sizeof(d->err), "нет памяти под спеку");
        snprintf(d->err_code, sizeof(d->err_code), "spec.no_memory");
        d->err_args[0] = '\0';
        return -1;
    }
    /* Плагины могли смениться (менеджер, ручная раскладка): реестр перечитывается, если каталог
     * плагинов или state.json изменились. */
    if (plugin_refresh() < 0) {
        free(ns);
        free(ng);
        snprintf(d->err, sizeof(d->err), "не удалось перечитать реестр плагинов");
        snprintf(d->err_code, sizeof(d->err_code), "plugin.reload_failed");
        d->err_args[0] = '\0';
        err_args_add(d->err_args, sizeof(d->err_args), "why", d->err);
        return -1;
    }
    /* Подготовка спеки (хуки плагинов, kinds/plugprep.c) — при старте и reload; сбой не роняет
     * остальное: выходы, которым подготовка нужна, остаются недоступными и живут по on_fail. */
    if (spec_prepare(d->spec_path, &e) < 0) {
        log_warn("preparing the spec: %s", err_reason(&e));
        e.msg[0] = e.code[0] = e.args[0] = '\0';
    }
    /* Тот же порядок, что у cmd_status: разбор, метки из реестра, группы. */
    if (load_spec(d->spec_path, ns, &e) < 0 || registry_assign(ns, &e) < 0 ||
        build_groups(ns, ng, &e) < 0) {
        snprintf(d->err, sizeof(d->err), "%s", e.msg);
        snprintf(d->err_code, sizeof(d->err_code), "%s", e.code);
        snprintf(d->err_args, sizeof(d->err_args), "%s", e.args);
        groups_release(ng);
        free(ng);
        spec_release(ns);
        free(ns);
        return -1;
    }
    for (size_t i = 0; i < ns->out_n; i++) {
        struct output *o = &ns->out[i];
        if (!o->owner_kind || !o->owner_out || strcmp(o->name, o->owner_out)) continue;
        const struct plugin_kind *pk = plugin_kind_find(o->owner_kind);
        char *conf = pk ? plugin_conf_json(ns, o, pk) : NULL;
        if (!conf) continue;
        unsigned long long sig = KIND_SIG_INIT;
        kind_sig_mix(&sig, conf, strlen(conf));
        free(conf);
        kind_sig_mix(&sig, &pk->owner->build, sizeof(pk->owner->build));
        for (size_t k = 0; k < o->grp.members_n; k++) {
            const char *nm = out_member(ns, o, k)->name;
            kind_sig_mix(&sig, nm, strlen(nm) + 1);
        }
        const struct output *old = d->have ? out_by_name(d->sp, o->name) : NULL;
        o->owner_signature = sig;
        o->owner_revision =
            old && old->owner_revision && old->owner_signature == sig ? old->owner_revision : ++d->next_revision;
    }
    groups_release(d->gr);
    free(d->gr);
    spec_release(d->sp);        /* арена — по счётчику ссылок: копия сторожа, идущая сейчас, её держит */
    free(d->sp);
    d->sp = ns;
    d->gr = ng;
    tcp_redir_learn(ns);
    d->have = 1;
    d->err[0] = d->err_code[0] = d->err_args[0] = '\0';
    steerd_spec_fp(plat_spec_resolve(d->spec_path), d->fp);
    if (strcmp(before, d->fp)) d->fp[0] = 0; /* concurrent replacement: snapshot not certified */
    return 0;
}

void steerd_sub_add(struct steerd *d, struct steerd_sub *s) {
    s->next = d->subs;
    d->subs = s;
    d->subs_n++;
}

void steerd_sub_del(struct steerd *d, struct steerd_sub *s) {
    for (struct steerd_sub **pp = &d->subs; *pp; pp = &(*pp)->next)
        if (*pp == s) { *pp = s->next; d->subs_n--; s->next = NULL; return; }
}

void steerd_json_str(char *buf, size_t n, const char *s) {
    size_t k = 0;
    if (n < 3) { if (n) buf[0] = '\0'; return; }
    buf[k++] = '"';
    while (*s) {
        unsigned char c = (unsigned char)*s;
        char e[8];
        size_t el, consumed = 1;
        if (c >= 0x80) {
            size_t bytes = utf8_multibyte((const unsigned char *)s);
            if (bytes) { memcpy(e, s, bytes); el = consumed = bytes; }
            else { memcpy(e, "\xef\xbf\xbd", 3); el = 3; }
        } else if (c == '"' || c == '\\') { e[0] = '\\'; e[1] = (char)c; el = 2; }
        else if (c == '\n') { memcpy(e, "\\n", 2); el = 2; }
        else if (c == '\t') { memcpy(e, "\\t", 2); el = 2; }
        else if (c < 0x20 || c == 0x7f) { el = (size_t)snprintf(e, sizeof(e), "\\u%04x", c); }
        else { e[0] = (char)c; el = 1; }
        if (k + el + 2 > n) break;
        memcpy(buf + k, e, el);
        k += el;
        s += consumed;
    }
    buf[k++] = '"';
    buf[k] = '\0';
}

/* Рассылка. Подписчик может отписаться (и освободиться) прямо в push — например, когда
 * событие переполнило его очередь, — поэтому следующий берётся до вызова. */
void steerd_emit(struct steerd *d, const char *ev, const char *fields) {
    if (!d->subs) return;
    size_t fl = fields ? strlen(fields) : 0;
    size_t cap = fl + strlen(ev) + 32;
    char *line = malloc(cap);
    if (!line) return;
    int n = snprintf(line, cap, "{\"v\":1,\"ev\":\"%s\"%s}\n", ev, fields ? fields : "");
    if (n <= 0 || (size_t)n >= cap) { free(line); return; }
    for (struct steerd_sub *s = d->subs, *next; s; s = next) {
        next = s->next;
        s->push(s, line, (size_t)n);
    }
    free(line);
}
