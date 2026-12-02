/* Reuse the normal tunnel fixture, so the wrapper can compare the actual static
 * watcher entry point without a production seam, exported symbol or offset. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>
#include <errno.h>

static unsigned refused;
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*entry)(void *), void *arg) {
    if (entry == pl_thread) {
        ++refused;
        return EAGAIN;
    }
    return __real_pthread_create(t, a, entry, arg);
}

static const char *name(const void *node) { (void)node; return "fixture"; }
static void ready(void *arg, const char *dev) {
    assert(!strcmp(dev, "tun0"));
    ++*(int *)arg;
}
static void *republish(void *arg) { pl_publish(); return arg; }

int main(int argc, char **argv) {
    assert(argc == 3 && (!strcmp(argv[1], "checked") || !strcmp(argv[1], "unchecked")));
    static const struct dialer_ops ops;
    static const struct pool_proto proto = { .ops = &ops, .name = name, .tag = "fixture" };
    int id = 0, calls = 0;
    /* checked is the input from selection, not the result of a network probe in this test. */
    struct pool_cfg pc = { .proto = &proto, .nodes = &id, .stride = sizeof id, .sel = &id,
        .sel_n = 1, .first = 0, .active = 1, .checked = !strcmp(argv[1], "checked"), .out = "path" };
    struct pl_ready r = { .ready = ready, .arg = &calls };
    pool_set_status_path(argv[2]);
    evline_open();
    assert(evline_enabled() && pool_setup(&pc));
    pl_ready_cb(&r, "tun0");
    assert(refused == 1 && calls == 1 && g_pl.slot[0].up && g_pl.slot[0].node == id);

    /* A real non-watcher thread gets through the wrapper. A subsequent
     * publication must not turn admission into a health verdict or duplicate up. */
    pthread_t t;
    void *result = NULL;
    assert(!pthread_create(&t, NULL, republish, &calls));
    assert(!pthread_join(t, &result) && result == &calls);
    return 0;
}
