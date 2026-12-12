/* Прямой запрос к общему апстриму спеки, без правил dnsd и системного DNS. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <strings.h>
#include <sys/epoll.h>
#include <unistd.h>

#include "dnsd_int.h"
#include "dup.h"
#include "err.h"
#include "jsonw.h"
#include "platform.h"
#include "registry.h"

#define RESOLVE_NAMES 128
#define RESOLVE_ADDRS 32
#define RESOLVE_WINDOW 24
#define RESOLVE_TIMEOUT_MS 30000

struct lookup {
    const char *name;
    uint16_t type;
    unsigned n;
    unsigned *active;
    uint8_t addr[RESOLVE_ADDRS][16];
};

static int fake4(const uint8_t a[4]) {
    uint32_t v;
    memcpy(&v, a, sizeof(v));
    return (ntohl(v) & FAKEIP_POOL_MASK) == FAKEIP_POOL_BASE;
}

static void save_addr(struct lookup *l, const uint8_t *a, size_t size) {
    static const uint8_t fake6[] = { FAKEIP6_PREFIX_BYTES };
    static const uint8_t mapped[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    static const uint8_t zero[16];
    if (!memcmp(a, zero, size)) return;
    if (size == 4) {
        if (fake4(a)) return;
    } else if (!memcmp(a, fake6, sizeof(fake6)) ||
               (!memcmp(a, mapped, sizeof(mapped)) &&
                (fake4(a + 12) || !memcmp(a + 12, zero, 4)))) return;
    for (unsigned i = 0; i < l->n; i++)
        if (!memcmp(l->addr[i], a, size)) return;
    memcpy(l->addr[l->n++], a, size);
}

static void on_answer(void *ctx, const uint8_t *ans, size_t n, const uint8_t *q, size_t qn) {
    (void)q; (void)qn;
    struct lookup *l = ctx;
    --*l->active;
    /* Только стандартный, полный ответ (QR=1, opcode=0, TC=0, RCODE=0). */
    if (!ans || n < 12 || (ans[2] & 0xfa) != 0x80 || (ans[3] & 15)) return;

    char name[MAX_HOSTNAME];
    uint16_t type;
    size_t end;
    struct answer_ip a[RESOLVE_ADDRS];
    struct answer_ip6 a6[RESOLVE_ADDRS];
    int n6;
    int n4 = parse_response(ans, n, name, sizeof(name), &type, &end, a, RESOLVE_ADDRS,
                            a6, RESOLVE_ADDRS, &n6);
    if (n4 < 0 || type != l->type || ans[end - 2] || ans[end - 1] != 1) return;
    size_t len = strlen(l->name);
    if (l->name[len - 1] == '.') len--;
    if (strlen(name) != len || strncasecmp(l->name, name, len)) return;
    if (type == DNS_TYPE_A)
        for (int i = 0; i < n4; i++) save_addr(l, (const uint8_t *)&a[i].addr, 4);
    else
        for (int i = 0; i < n6; i++) save_addr(l, a6[i].addr, 16);
}

void dns_resolve_usage_flags(FILE *f) {
    fprintf(f, "  --json         одна строка JSON (без флага — ИМЯ<TAB>IP по строке на адрес)\n"
               "  --timeout MS   общий срок сетевых запросов, 100–60000 мс (умолчание %d)\n"
               "  --spec ФАЙЛ    спека (по умолчанию — активный путь платформы)\n"
               "  --state-dir КАТАЛОГ  состояние steer для чтения меток выходов\n", RESOLVE_TIMEOUT_MS);
}

int dns_resolve_main(int argc, char **argv) {
    struct lookup jobs[RESOLVE_NAMES * 2];
    unsigned count = 0, active = 0, next = 0;
    long timeout = RESOLVE_TIMEOUT_MS;
    const char *spec_path = NULL;
    int json = 0;
    uint8_t q[12 + 255 + 4];
    for (int i = 0; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--json")) json = 1;
        else if (!strcmp(a, "--spec") && i + 1 < argc) spec_path = argv[++i];
        else if (!strcmp(a, "--state-dir") && i + 1 < argc) steer_set_state_dir(argv[++i]);
        else if (!strcmp(a, "--timeout") && i + 1 < argc) {
            char *end;
            timeout = strtol(argv[++i], &end, 10);
            if (*end || timeout < 100 || timeout > 60000) goto usage;
        } else {
            if (count == RESOLVE_NAMES * 2 || a[0] == '-') goto usage;
            if (a[strspn(a, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.")] ||
                !dns_build_query(a, DNS_TYPE_A, q, sizeof(q))) {
                fprintf(stderr, "steer resolve: «%s» — не имя DNS\n", a);
                return 2;
            }
            jobs[count++] = (struct lookup){ .name = a, .type = DNS_TYPE_A, .active = &active };
            jobs[count++] = (struct lookup){ .name = a, .type = DNS_TYPE_AAAA, .active = &active };
        }
    }
    if (!count) goto usage;

    static struct spec sp;
    struct err e = {0};
    if (load_spec(plat_spec_resolve(spec_path), &sp, &e) != 0 || registry_plan(&sp, &e) != 0) {
        fprintf(stderr, "steer resolve: %s\n", e.msg);
        return 2;
    }
    unsigned selected = sp.dns.general ? sp.dns.general : sp.dns.other;
    if (!selected) {
        fputs("steer resolve: задайте dns.upstream или dns.other\n", stderr);
        return 2;
    }
    unsigned up = dup_cfg_select(&sp, selected);
    if (!up) { fputs("steer resolve: не удалось настроить апстрим\n", stderr); return 1; }
    g_epfd = epoll_create1(EPOLL_CLOEXEC);
    if (g_epfd < 0) { perror("steer resolve: epoll_create1"); return 1; }
    dup_apply(g_dup_cfg, g_dup_cfg_n);
    int64_t deadline = dup_now_ms() + timeout;
    while ((active || next < count) && dup_now_ms() < deadline) {
        /* Не открывать по соединению DoH сразу для каждого имени на малом роутере. */
        while (next < count && active < RESOLVE_WINDOW && dup_now_ms() < deadline) {
            struct lookup *l = &jobs[next++];
            size_t qn = dns_build_query(l->name, l->type, q, sizeof(q));
            active++;
            if (dup_ask(up - 1, q, qn, on_answer, l) != 0) active--;
        }
        int64_t left = deadline - dup_now_ms();
        if (!active || left <= 0) break;
        int wait = dup_wait_ms();
        if (wait < 0 || wait > left) wait = (int)left;
        struct epoll_event ev[32];
        int n = epoll_wait(g_epfd, ev, 32, wait);
        if (n < 0 && errno != EINTR) { perror("steer resolve: epoll_wait"); break; }
        for (int j = 0; j < n; j++) dup_event(ev[j].data.ptr, ev[j].events);
        dup_tick();
    }
    dup_close_all();
    close(g_epfd);
    dup_cfg_list_reset();
    free(g_dup_cfg);

    unsigned unresolved = 0;
    if (json) fputs("{\"results\":[", stdout);
    for (unsigned i = 0; i < count; i += 2) {
        const char *name = jobs[i].name;
        unresolved += !jobs[i].n && !jobs[i + 1].n;
        if (json) {
            fputs(i ? ",{\"name\":" : "{\"name\":", stdout);
            jsonw_str(stdout, name);
            fputs(",\"addresses\":[", stdout);
        }
        unsigned written = 0;
        for (unsigned k = i; k < i + 2; k++) for (unsigned j = 0; j < jobs[k].n; j++) {
            char ip[INET6_ADDRSTRLEN];
            if (!inet_ntop(k == i ? AF_INET : AF_INET6, jobs[k].addr[j], ip, sizeof(ip))) continue;
            if (json) {
                if (written++) putchar(',');
                jsonw_str(stdout, ip);
            } else printf("%s\t%s\n", name, ip);
        }
        if (json) fputs("]}", stdout);
    }
    if (json) printf("],\"unresolved\":%u}\n", unresolved);
    return fflush(stdout) == EOF || unresolved ? 1 : 0;

usage:
    fprintf(stderr, "steer resolve [--json] [--timeout MS] [--spec ФАЙЛ] ИМЯ... (1–%d имён)\n", RESOLVE_NAMES);
    return 2;
}
