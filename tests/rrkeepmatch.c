/* Выбор записей conntrack для снятия по наборам (src/daemon/conns.c, rr_keep): запись остаётся,
 * если её назначение лежит в одном из интервалов наборов. Интервалы разных наборов перекрываются.
 * Стенд линкуется с conns.c (заголовок rrkeep.h) и проверяет: верность на перекрытиях и срок —
 * 200 тысяч интервалов, 5 тысяч назначений вне всех (раньше каждое просматривало все интервалы
 * назад, O(n) на запись conntrack, и при больших списках сторож стоял секунды). */
#include "rrkeep.h"
#include "daemon.h"
#include "groups.h"
#include "spec.h"
#include "kind.h"
#include "ctnl.h"
#include "nftdump.h"
#include <errno.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Остальное conns.c тянет за собой, а rr_keep этого не касается: заглушки вместо ядра, модели и видов. */
const struct kind_ops kind_direct;
struct output *out_by_name(const struct spec *sp, const char *n) {
    for (size_t i = 0; i < sp->out_n; i++) if (!strcmp(sp->out[i].name, n)) return &sp->out[i];
    return NULL;
}
const struct group_cfg *out_group(const struct output *o) { (void)o; return NULL; }
int group_carded(const struct output *o) { return o->grp.members_n != 0; }
static int evictions, filtered, filter_error, set_error, keep_ok;
void conntrack_evict(unsigned mark, unsigned mask) { (void)mark; (void)mask; evictions++; }

static const uint8_t addr[] = {10, 0, 0, 1};
int __wrap_nfd_set_elems(uint8_t family, const char *table, const char *set, nfd_elem_fn fn,
                         void (*reset)(void *), void *arg, int *stable) {
    (void)family; (void)table; (void)reset;
    if (strcmp(set, "a_ip")) return ENOENT;  /* у группы нет двойника IPv6 */
    if (set_error) return set_error;
    struct nfd_elem e = { .key = addr, .klen = sizeof(addr) };
    fn(arg, &e);
    *stable = 1;
    return 0;
}

int __wrap_ctnl_evict_mark_keep(uint32_t mark, uint32_t mask, ctnl_keep_fn keep, void *ctx) {
    (void)mark; (void)mask;
    filtered++;
    keep_ok = keep(AF_INET, addr, ctx) && !keep(AF_INET, (const uint8_t[]){10, 0, 0, 2}, ctx);
    return filter_error ? -1 : 1;
}
/* Снимок группы: под первую метку память есть, под следующую уже нет. */
static int fail_grow;
static void *marks;
void *__real_realloc(void *, size_t);
void __real_free(void *);
void *__wrap_realloc(void *old, size_t size) {
    if (!fail_grow) return __real_realloc(old, size);
    if (old) return NULL;
    return marks = __real_realloc(NULL, size);
}
void __wrap_free(void *p) {
    if (p == marks) marks = NULL;
    __real_free(p);
}
static unsigned last_mark, last_mask;
int __wrap_ctnl_evict_mark(uint32_t mark, uint32_t mask) {
    evictions++;
    last_mark = mark;
    last_mask = mask;
    return 0;
}

static int fails;
static void check(int ok, const char *what) {
    printf("%s %s\n", what, ok ? "ok" : "ПРОВАЛ");
    if (!ok) fails++;
}

static void put4(struct rr_iv *v, uint32_t lo, uint32_t hi) {
    memset(v, 0, sizeof *v);
    lo = htonl(lo); hi = htonl(hi);
    memcpy(v->lo, &lo, 4);
    memcpy(v->hi, &hi, 4);
}

static int keep4(struct rr_ivs *iv, uint32_t a) {
    uint32_t n = htonl(a);
    return rr_keep(AF_INET, (const uint8_t *)&n, iv);
}

/* Как rr_evict_filtered готовит интервалы: сортировка по началу, затем rr_iv_ready. */
static void ready(struct rr_ivs *iv) {
    qsort(iv->v4, iv->n4, sizeof(*iv->v4), rr_iv_cmp);
    rr_iv_ready(iv->v4, iv->n4);
}

int main(void) {
    /* После apply метку a уже мог получить c. Смена/удаление старого правила
     * не повод повторно снимать её записи. Контроль: у прежнего владельца снимаем. */
    static const struct kind_ops marked = { .caps = KC_MARK };
    struct output out[] = { { .name = "a", .mark = 0x01000000, .kind = &marked } };
    struct spec_rule rule = { .name = "r", .out = 0 };
    struct spec sp = { .out = out, .out_n = 1, .rule = &rule, .rule_n = 1 };
    sp.dns.mesh_clients = 1;
    struct groups gr = {0};
    struct rr_snap *old = reroute_snap(&sp);
    rule.disabled = 1;
    strcpy(out->name, "c");
    reroute_evict(old, &sp, &gr);
    check(!evictions, "повторная очистка правила не снимает записи нового владельца");
    strcpy(out->name, "a");
    reroute_evict(old, &sp, &gr);
    check(evictions == 1 && last_mark == out->mark && last_mask == spec_mark_write_mask(&sp),
          "снятие по правилу прежнего владельца учитывает mesh-маску");
    reroute_snap_free(old);

    /* Одно правило ведёт в ту же группу, поменялся только выбранный член. */
    unsigned members[] = {1, 2};
    struct output ports[] = {
        { .name = "all", .kind = &marked, .mark = 0x100000, .grp = { .members = members, .members_n = 2 } },
        { .name = "a", .kind = &marked, .mark = 0x200000 },
        { .name = "b", .kind = &marked, .mark = 0x300000 },
    };
    sp.out = ports; sp.out_n = 3; sp.dns.mesh_clients = 0; rule.disabled = 0;
    fail_grow = 1;
    check(!reroute_snap(&sp) && !marks, "при нехватке памяти освобождены и метки незавершённого правила");
    fail_grow = 0;
    evictions = 0;
    old = reroute_snap(&sp);
    ports[0].grp.cur = 1;
    reroute_evict(old, &sp, &gr);
    check(!evictions, "смена члена группы не снимает записи её листьев");
    ports[0].grp.members_n = 1;
    reroute_evict(old, &sp, &gr);
    check(!evictions, "изменился состав группы, но не выход правила — полной очистки нет");
    ports[0].grp.members_n = 2;
    evictions = 0;
    rule.disabled = 1;
    reroute_evict(old, &sp, &gr);
    check(evictions == 3, "удаление самого правила, напротив, затрагивает группу и оба листа");
    reroute_snap_free(old);

    /* В v2 имя правила не обязано быть уникальным. */
    struct spec_rule same[] = { { .name = "web", .out = 1 }, { .name = "web", .out = 2 } };
    sp.rule = same;
    sp.rule_n = 2;
    old = reroute_snap(&sp);
    evictions = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions, "одноимённые правила: повторный apply не трогает обе метки");
    same[0].out = 2;
    same[1].out = 1;
    evictions = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions, "перестановка одноимённых правил сохраняет оба выхода");
    same[1].disabled = 1;
    evictions = 0;
    reroute_evict(old, &sp, &gr);
    check(evictions == 1 && last_mark == ports[1].mark, "удаление одного из двух снимает только его метку");
    reroute_snap_free(old);

    /* p ушло на b, но q осталось на a. Ни один сбой фильтра не разрешает снять всю a. */
    struct spec_rule shared[] = { { .name = "p", .out = 1 }, { .name = "q", .out = 1 } };
    sp.rule = shared;
    old = reroute_snap(&sp);
    shared[0].out = 2;
    struct group g = { .name = "a_ip", .out = "a", .all = 1 };
    gr.g = &g; gr.n = 1;
    evictions = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions && !filtered, "весь трафик q — не трогаем общую метку");
    g.all = 0; g.files_n = 1;
    set_error = EIO;
    evictions = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions && !filtered, "ошибка чтения набора q — не трогаем общую метку");
    set_error = ENOENT;
    evictions = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions && !filtered, "исчез обязательный набор q — не трогаем общую метку");
    set_error = 0; filter_error = 1;
    evictions = filtered = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions && filtered == 1, "ошибка выборочного снятия — нет полной очистки");
    filter_error = 0;
    evictions = filtered = keep_ok = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions && filtered == 1 && keep_ok, "набор q прочитан — сохраняем только его адрес");
    shared[0].disabled = 1;
    evictions = filtered = 0;
    reroute_evict(old, &sp, &gr);
    check(!evictions && !filtered, "удалено только p, метку держит q — соединения оставлены");
    reroute_snap_free(old);

    /* Перекрытия: длинный [10,1000] накрывает короткие после себя; [2000,2010] отдельно. */
    struct rr_iv a[4];
    put4(&a[0], 2000, 2010);
    put4(&a[1], 10, 1000);
    put4(&a[2], 20, 30);
    put4(&a[3], 500, 600);
    struct rr_ivs iv = { .v4 = a, .n4 = 4, .c4 = 4 };
    ready(&iv);
    check(keep4(&iv, 5) == 0, "перед всеми интервалами — не оставлять");
    check(keep4(&iv, 10) == 1 && keep4(&iv, 1000) == 1, "границы длинного интервала — оставить");
    check(keep4(&iv, 700) == 1, "под длинным интервалом, вне вложенных — оставить (вложенные короче)");
    check(keep4(&iv, 1001) == 0 && keep4(&iv, 1999) == 0, "между интервалами — не оставлять");
    check(keep4(&iv, 2005) == 1 && keep4(&iv, 2011) == 0, "последний интервал");

    enum { N = 200000, M = 5000 };
    struct rr_iv *big = malloc((size_t)N * sizeof *big);
    for (uint32_t i = 0; i < N; i++) put4(&big[i], 1000 + i * 4, 1000 + i * 4 + 1);
    struct rr_ivs bg = { .v4 = big, .n4 = N, .c4 = N };
    ready(&bg);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int kept = 0;
    for (uint32_t i = 0; i < M; i++) kept += keep4(&bg, 5000000u + i);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (double)(t1.tv_nsec - t0.tv_nsec) / 1e6;
    printf("  %d назначений вне 200000 интервалов: %.1f мс\n", M, ms);
    check(kept == 0 && keep4(&bg, 1000) == 1 && keep4(&bg, 1002) == 0, "большой набор: верность");
    check(ms < 200.0, "большой набор: 5000 назначений вне интервалов быстрее 200 мс");
    free(big);
    printf("rrkeepmatch: %s\n", fails ? "есть провалы" : "всё ok");
    return fails != 0;
}
