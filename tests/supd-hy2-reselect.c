/* Drive the separately linked supervisor's callbacks in either delivery order.
 * The packaged netns gate covers real children, authentication, readiness and GET. */
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "helpers.h"
#include "plugin.h"
#include "state.h"

#define HELLO "{\"ev\":\"hello\",\"api\":\"" STEER_API_VERSION "\",\"mod\":\"hysteria2\"}\n"
#define UP    "{\"ev\":\"up\",\"watch\":1}\n"
#define DOWN  "{\"ev\":\"down\"}\n"
#define HINT  "{\"ev\":\"" EVLINE_HY2_RESELECT "\"}"
#define ROUND HELLO UP DOWN
#define WIN   ROUND HINT "\n"

static struct steerd daemon_state;
static struct supd *s;
static struct supd_hy2_fixture f;
static int writer = -1, terms, reap_during_stop;
static int reselect;
static pid_t last_pid = 10000;
static int fail_add, killed, waited;
static int fail_plan, dns_forks;
void *__real_realloc(void *, size_t);
void *__wrap_realloc(void *ptr, size_t n) {
    if (fail_plan == 1 && n == sizeof(struct helper)) return NULL;
    return __real_realloc(ptr, n);
}
char *__real_strdup(const char *);
char *__wrap_strdup(const char *v) {
    if (fail_plan == 2 && !strcmp(v, "dnsd")) return NULL;
    return __real_strdup(v);
}
int __real_loop_child(struct loop *, pid_t, loop_child_cb, void *);
int __wrap_loop_child(struct loop *l, pid_t pid, loop_child_cb cb, void *arg) {
    if (fail_add == 1) return -1;
    return __real_loop_child(l, pid, cb, arg);
}
int __real_loop_fd_add(struct loop *, int, uint32_t, loop_fd_cb, void *);
int __wrap_loop_fd_add(struct loop *l, int fd, uint32_t ev, loop_fd_cb cb, void *arg) {
    if (fail_add == 2 && writer >= 0) return -1;
    return __real_loop_fd_add(l, fd, ev, cb, arg);
}
pid_t __wrap_waitpid(pid_t pid, int *st, int flags) {
    (void)st; (void)flags;
    if (!fail_add) { errno = ECHILD; return -1; }
    assert(pid == last_pid && killed == 1);
    waited++;
    return pid;
}

pid_t __wrap_fork(void) {
    if (f.set->n == 1 && f.set->h[0].table) { dns_forks++; return -1; }
    assert(writer >= 0);
    unsetenv("STEER_HY2_RESELECT");
    helper_putenv(f.set->h);
    const char *v = getenv("STEER_HY2_RESELECT");
    reselect = v && !strcmp(v,"1");
    return ++last_pid; /* parent path of the real start_one */
}
int __wrap_kill(pid_t pid, int sig) {
    if (fail_add) {
        assert(pid == last_pid && sig == SIGKILL);
        killed++;
        return 0;
    }
    assert(pid == last_pid && sig == SIGTERM);
    terms++;
    if (reap_during_stop) {
        f.exited(daemon_state.loop, pid, 0, s);
        assert(f.set->n == 1 && f.set->h[0].pid == pid && !loop_timer_armed(f.timer));
    }
    return 0;
}
int __real_pipe2(int p[2], int flags);
int __wrap_pipe2(int p[2], int flags) {
    assert(writer < 0);
    assert(__real_pipe2(p, flags) == 0);
    writer = dup(p[1]); /* the synthetic child owns this end */
    assert(writer >= 0);
    return 0;
}

static struct helper *slot(void) {
    assert(f.set->n == 1);
    return f.set->h;
}
static void tick(void) { f.tick(daemon_state.loop, f.timer, s); }
static void setup_mode(int seam) {
    struct helper spec = {.cmd = "hysteria2", .name = "hy", .plugin = "hysteria2",
                          .prog = "/proc/self/exe", .evfd = -1};
    terms = reap_during_stop = 0;
    assert((daemon_state.loop = loop_new()));
    s = supd_hy2_fixture_init(&daemon_state, seam, &f);
    assert(f.timer);
    helpers_merge(f.set, &spec, 1);
    tick();
    if (fail_add) {
        assert(!slot()->pid && !slot()->st.running && slot()->evfd == -1);
        assert(killed == 1 && waited == 1 && loop_timer_armed(f.timer));
        assert(!close(writer));
        writer = -1;
        slot()->next_ms = 0;
        fail_add = 0;
        tick();
    }
    assert(!reselect);
    assert(slot()->pid == last_pid && slot()->st.running && !slot()->st.restarts);
}
static void setup(void) { setup_mode(0); }
static void close_writer(void) {
    assert(close(writer) == 0);
    writer = -1;
}
static void teardown(void) {
    if (writer >= 0) close_writer();
    if (f.set->n && slot()->evfd >= 0) close(slot()->evfd);
    helpers_launch_free(f.set->h, f.set->n);
    free(f.set->h);
    loop_free(daemon_state.loop);
}
static void send_bytes(const void *p, size_t n) {
    assert(write(writer, p, n) == (ssize_t)n);
}
static void send_text(const char *p) { send_bytes(p, strlen(p)); }
static void read_pipe(void) { f.read_pipe(daemon_state.loop, slot()->evfd, EPOLLIN, s); }

/* Bound the deadline by the times bracketing the callback, not a sleep/tolerance. */
static void reap(int status, long expected_delay) {
    struct helper *h = slot();
    pid_t pid = h->pid;
    unsigned restarts = h->st.restarts;
    int64_t before = helpers_now_ms();
    if (writer >= 0) close_writer();
    f.exited(daemon_state.loop, pid, status, s);
    if (!expected_delay) {
        assert(h->pid > pid && h->st.running && h->st.restarts == restarts + 1);
        assert(!h->hello && !h->st.known && !h->st.watch && !h->st.said_down);
        assert(!loop_timer_armed(f.timer));
    } else {
        assert(!h->pid && !h->st.running && h->st.restarts == restarts);
        assert(h->next_ms >= before + expected_delay);
        assert(h->next_ms <= helpers_now_ms() + expected_delay && loop_timer_armed(f.timer));
    }
    assert(!h->st.up && !h->reselect_until_ms);
}
static void orders(void) {
    /* All buffered when SIGCHLD wins, vs. fragmented delivery with EOF first. */
    for (int first = 0; first < 2; first++) {
        setup();
        if (first) {
            for (const char *p = WIN; *p; p++) {
                assert(!slot()->reselect_until_ms);
                send_bytes(p, 1);
                read_pipe();
            }
            assert(slot()->reselect_until_ms > 0 && !slot()->st.up && !terms);
            close_writer();
            read_pipe();
            assert(slot()->evfd == -1);
        } else send_text(WIN);
        reap(0, 0);
        assert(reselect);
        assert(!strcmp(slot()->st.why_code, "supd.exited"));
        /* Previous hello/down/hint are not credentials of the replacement. */
        send_text(HELLO DOWN HINT "\n");
        reap(0, HELPERS_DELAY_MS);
        teardown();
    }
}
static void backoff(void) {
    static const char *const normal[] = {
        "", ROUND, HELLO DOWN HINT "\n", HELLO UP HINT "\n",
        HELLO "{\"ev\":\"up\"}\n" DOWN HINT "\n",
        ROUND HINT, ROUND HINT "junk\n", ROUND "{\"ev\":\"hy2-reselect\",\"up\":1}\n",
        WIN UP, WIN DOWN,
    };
    for (size_t i = 0; i < sizeof(normal)/sizeof(normal[0]); i++) {
        setup(); send_text(normal[i]); reap(0, HELPERS_DELAY_MS); teardown();
    }
    setup(); send_text(ROUND); send_bytes(HINT "\0trailer\n", sizeof(HINT "\0trailer\n")-1);
    reap(0, HELPERS_DELAY_MS); teardown();
    setup(); send_text(ROUND); read_pipe();
    char filler[sizeof(slot()->evbuf)-1];
    memset(filler, 'x', sizeof(filler));
    /* Do not assume the pipe can buffer a whole oversized line in one write. */
    for (size_t i = 0; i < sizeof(filler);) {
        size_t n = sizeof(filler)-i < 512 ? sizeof(filler)-i : 512;
        send_bytes(filler+i, n); read_pipe(); i += n;
    }
    send_text(HINT "\n"); reap(0, HELPERS_DELAY_MS); teardown();
    setup(); send_text(WIN); reap(1 << 8, HELPERS_DELAY_MS);
    slot()->next_ms = 0; tick(); assert(!reselect); teardown();
    setup(); send_text(WIN); reap(SIGTERM, HELPERS_DELAY_MS);
    assert(!strcmp(slot()->st.why_code, "supd.killed")); teardown();
    setup(); send_text(WIN); read_pipe();
    assert(slot()->reselect_until_ms > 0);
    slot()->reselect_until_ms = helpers_now_ms()-1;
    send_text(HINT "\n" HINT "\n"); /* cannot extend expired request */
    reap(0, HELPERS_DELAY_MS); teardown();
}
/* A maximal atomic event includes the newline. A damaged diagnostic is one
 * record, regardless of read boundaries; the next healthy record still counts. */
static void framing(void) {
    char line[EVLINE_LINE_MAX + 1];
    const char prefix[] = "{\"ev\":\"down\",\"why\":\"", end[] = "\"}\n";
    for (size_t n = EVLINE_LINE_MAX; n <= sizeof(line); n++) {
        memcpy(line, prefix, sizeof(prefix)-1);
        memset(line + sizeof(prefix)-1, 'a', n - (sizeof(prefix)-1) - (sizeof(end)-1));
        memcpy(line + n - (sizeof(end)-1), end, sizeof(end)-1);
        setup(); send_text(HELLO UP); read_pipe();
        for (size_t pos = 0; pos < n;) {
            size_t k = n-pos < 127 ? n-pos : 127;
            send_bytes(line + pos, k); read_pipe(); pos += k;
        }
        assert(slot()->st.up == (n > EVLINE_LINE_MAX));
        teardown();
    }
    setup(); send_text(ROUND); read_pipe();
    memset(line, 'x', sizeof(line));
    for (int i = 0; i < 3; i++) {
        for (size_t pos = 0; pos < sizeof(line);) {
            size_t n = sizeof(line)-pos < 127 ? sizeof(line)-pos : 127;
            send_bytes(line+pos, n); read_pipe(); pos += n;
        }
    }
    send_text("\n" HINT "\n"); read_pipe();
    assert(!slot()->st.up && slot()->reselect_until_ms > 0);
    reap(0, 0); teardown();
}
static void repeated(void) {
    setup(); send_text(WIN); reap(0, 0);
    for (long delay = HELPERS_DELAY_MS; delay <= HELPERS_DELAY_MS*4; delay *= 2) {
        send_text(WIN HINT "\n" HINT "\n");
        reap(0, delay);
        slot()->next_ms = 0; /* advance past just the asserted deadline */
        tick();
        assert(reselect);
    }
    slot()->started_ms -= HELPERS_STABLE_MS;
    send_text(WIN); reap(0, 0); /* this generation earned another fast restart */
    send_text(WIN); reap(0, HELPERS_DELAY_MS);
    teardown();
}
static void scopes(void) {
    setup(); send_text(HINT "\n" WIN); reap(0, HELPERS_DELAY_MS);
    assert(terms == 1 && slot()->rejected && !strcmp(slot()->st.why_code, "supd.no_hello"));
    teardown();

    for (int i = 0; i < 5; i++) {
        setup_mode(i == 4); send_text(ROUND); read_pipe();
        struct helper *h = slot();
        if (i == 0) h->service = 1;
        if (i == 1) h->table = 1;
        if (i == 2) strcpy(h->plugin, "other");
        if (i == 3) assert(helper_set_cmd(h, "other") == 0);
        if (i == 4) h->hello = 1; /* even an accepted hello cannot authorize the executable seam */
        send_text(HINT "\n"); read_pipe();
        assert(!h->reselect_until_ms);
        h->table = 0; /* never exercise a resolver's shutdown on this event pipe */
        reap(0, HELPERS_DELAY_MS); teardown();
    }
    setup(); send_text(WIN); read_pipe(); assert(slot()->reselect_until_ms > 0);
    close_writer(); reap_during_stop = 1; supd_stop(s);
    assert(terms == 1 && !slot()->pid && !slot()->st.restarts && !loop_timer_armed(f.timer));
    teardown();
}
static void reloads(void) {
    struct helper fresh = {.cmd = "hysteria2", .name = "hy", .plugin = "hysteria2",
                           .prog = "/proc/self/exe", .sig = 1};
    /* Во время паузы после повторного перевыбора пришла новая спека.
     * Прежний запрос относится только к старому набору узлов. */
    setup();
    send_text(WIN); reap(0, 0);
    send_text(WIN); reap(0, HELPERS_DELAY_MS);
    assert(slot()->hy2_reselect);
    helpers_merge(f.set, &fresh, 1);
    tick();
    assert(slot()->pid && !reselect);
    teardown();

    /* Admin restarts already have their own reasons and do not require exit 0. */
    for (int revive = 0; revive < 2; revive++) {
        setup(); send_text(WIN); read_pipe();
        if (revive) assert(!supd_restart(s, "hy", "hysteria2"));
        else helpers_merge(f.set, &fresh, 1);
        assert(terms == 1 && slot()->restart);
        reap(SIGTERM, 0);
        assert(!reselect);
        assert(!strcmp(slot()->st.why_code, revive ? "supd.restart_unresponsive" : "supd.restart_params"));
        teardown();
    }
    for (int readd = 0; readd < 2; readd++) {
        setup(); send_text(WIN); read_pipe();
        helpers_merge(f.set, NULL, 0);
        assert(slot()->gone && terms == 1);
        if (readd) {
            helpers_merge(f.set, &fresh, 1);
            assert(!slot()->gone && !slot()->restart);
            send_text(HINT "\n"); reap(0, HELPERS_DELAY_MS);
        } else {
            close_writer(); f.exited(daemon_state.loop, last_pid, 0, s);
            assert(!f.set->n && writer < 0 && !loop_timer_armed(f.timer));
        }
        teardown();
    }
}
/* Отказ при подготовке плана не означает, что все помощники удалены. */
static void no_plan(void) {
    static struct spec sp;
    int failed = 0;
    for (int i = 1; i <= 2; i++) {
        setup();
        daemon_state.sp = &sp;
        daemon_state.have = 1;
        struct supd_changes ch;
        fail_plan = i;
        supd_spec_changed(s, &ch, 0);
        fail_plan = 0;
        if (terms || slot()->gone || ch.helpers_n || ch.dnsd) {
            fprintf(stderr, "ПРОВАЛ: остановка при нехватке памяти под %s\n", i == 1 ? "план" : "dnsd");
            failed++;
        }
        supd_changes_free(&ch);
        teardown();
    }
    assert(!failed);
}

void supd_fixture_ad_timeout(struct supd *s, pid_t pid);
void supd_fixture_ad_reply(struct supd *s, pid_t pid, int conn, int table);
static void no_table_watch(void) {
    /* Резолвер ответил «ok», но цикл не принял сокет квитанций. Пока
     * он обслуживает старую таблицу, второй процесс занял бы тот же порт. */
    struct helper dns = {.cmd = "dnsd", .table = 1, .evfd = -1, .pid = last_pid,
                         .delay_ms = HELPERS_DELAY_MS};
    assert((daemon_state.loop = loop_new()));
    s = supd_hy2_fixture_init(&daemon_state, 0, &f);
    helpers_merge(f.set, &dns, 1);
    int conn[2], table[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, conn));
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, table));
    assert(write(conn[0], "ok\n", 3) == 3);
    writer = table[0];
    fail_add = 2;
    supd_fixture_ad_reply(s, last_pid, conn[1], table[1]);
    fail_add = 0;
    assert(!dns_forks);
    assert(!slot()->pid && loop_timer_armed(f.timer));
    char ch;
    assert(recv(conn[0], &ch, 1, MSG_DONTWAIT) == 0);
    assert(recv(table[0], &ch, 1, MSG_DONTWAIT) == 0);
    close(conn[0]);
    teardown();
}

static void disabled_during_adopt(void) {
    /* Резолвер прежнего демона уже гаснет. Выключение движка убирает
     * его из плана до того, как сработает таймер замены. */
    struct helper dns = {.cmd = "dnsd", .table = 1, .evfd = -1, .pid = last_pid};
    assert((daemon_state.loop = loop_new()));
    s = supd_hy2_fixture_init(&daemon_state, 0, &f);
    helpers_merge(f.set, &dns, 1);
    assert(slot()->pid == last_pid);
    helpers_merge(f.set, NULL, 0);
    assert(slot()->gone);
    supd_fixture_ad_timeout(s, last_pid);
    assert(!dns_forks);
    assert(!f.set->n && !loop_timer_armed(f.timer));
    teardown();
}

int main(void) {
    for (int i = 1; i <= 2; i++) {
        fail_add = i;
        killed = waited = 0;
        setup();
        teardown();
    }
    framing(); orders(); backoff(); repeated(); scopes(); reloads();
    disabled_during_adopt();
    no_table_watch();
    no_plan();
    puts("PASS supd-hy2-reselect: pipe/exit order, framing, backoff, scope, lifecycle");
    return 0;
}
