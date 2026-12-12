/* Проверка UTF-8 на границе событий supd и ограниченной диагностики. */
#include "watchd.h"
#include "daemon.h"
#include "fostate.h"
#include "loop.h"
#include "platform.h"
#include "helpers.h"
#include "state.h"
#include "plugin.h"
#include "unit.h"
#include "jsonr.h"
#include "recon.h"
#include "failover_int.h"
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

void supd_fixture_event(struct steerd *, struct helper *, const char *line);

static struct helper h = { .cmd = "fixture", .name = "a", .st.running = 1 };
struct watchd *watchd_fixture(int on, int hold, int running);
static long delay;
static int arms;
/* Компоновщик не проверяет типы при --wrap. В частности, на ARM32
 * long и int64_t передаются по-разному. */
extern __typeof__(loop_timer_set) __wrap_loop_timer_set;
void __wrap_loop_timer_set(struct loop_timer *t, long ms) {
    (void)t;
    delay = ms;
    arms++;
}
static struct kind_ops owned = { .caps = KC_ENGINE_OWNED };
static struct output out = { .name = "a", .kind = &owned };
static struct spec spec = { .out = &out, .out_n = 1 };
static struct steerd d;
static void reset(int on, int hold, int running) {
    d = (struct steerd){ .sp = &spec, .have = 1, .watch = watchd_fixture(on, hold, running) };
    h = (struct helper){ .cmd = "fixture", .name = "a", .st.running = 1 };
    delay = -1;
    arms = 0;
}
#define UP   "{\"ev\":\"up\",\"watch\":1}"
#define DOWN "{\"ev\":\"down\"}"

static void event(const char *line) { supd_fixture_event(&d, &h, line); }
int ctl_fixture_commit(struct loop *, struct watchd *, struct recon_plan *);
pid_t ctl_fixture_auto(struct loop *, const char *);
void ctl_fixture_auto_restart(struct loop *);
void ctl_fixture_status(struct spec *);
struct fo_run **watchd_fixture_pass(struct watchd *);
void fo_fixture_down(struct fo_run *);
void fo_fixture_down_done(struct fo_run *);
void __wrap_status_answer(const struct spec *sp, const struct groups *gr, FILE *f) {
    (void)gr; (void)f;
    check("status учитывает недоступность выхода", 1, sp->out[0].failed);
}
static int up_commands, ended;
static int up_command(const char *const *av) {
    if (!strcmp(av[0], "ifup") && !strcmp(av[1], "fixture0")) up_commands++;
    return 0;
}
static void ended_pass(void *arg, int result) { (void)arg; (void)result; ended++; }

static void concurrent_apply(void) {
    struct loop *l = loop_new();
    struct recon_plan p = {0};
    if (!l) abort();
    reset(1, 0, 0);
    struct fo_run **pass = watchd_fixture_pass(d.watch);
    *pass = fo_pass_start(l, &spec, &fo_store_files, 0, NULL, NULL, ended_pass, NULL);
    if (!*pass) abort();
    ctl_fixture_commit(l, d.watch, &p);
    check("apply-commit не оставляет писателя со старой спекой", 1, !*pass);
    if (*pass) watchd_preempt(d.watch);

    *pass = fo_pass_start(l, &spec, &fo_store_files, 0, NULL, NULL, ended_pass, NULL);
    if (!*pass) abort();
    fo_fixture_down(*pass);
    watchd_preempt(d.watch);
    g_cmd_hook = up_command;
    if (*pass) fo_fixture_down_done(*pass);
    g_cmd_hook = NULL;
    *pass = NULL;
    check("отмена между ifdown и ifup доводит подъём до конца", 1, up_commands && ended);
    loop_free(l);

    struct output o = { .kind = OUT_INTERFACE, .name = "test", .unavail = "нет плагина" };
    struct spec sp = { .out = &o, .out_n = 1 };
    ctl_fixture_status(&sp);
    check("status не меняет выход в рабочей спеке", 0, o.failed);
}
static int fail_alloc, fail_reg;
void *__real_realloc(void *, size_t);
void *__wrap_realloc(void *ptr, size_t n) {
    if (fail_alloc > 0 && !--fail_alloc) return NULL;
    return __real_realloc(ptr, n);
}
int __real_loop_child(struct loop *, pid_t, loop_child_cb, void *);
int __wrap_loop_child(struct loop *l, pid_t pid, loop_child_cb cb, void *arg) {
    return fail_reg == 1 ? -1 : __real_loop_child(l, pid, cb, arg);
}
int __real_loop_fd_add(struct loop *, int, uint32_t, loop_fd_cb, void *);
int __wrap_loop_fd_add(struct loop *l, int fd, uint32_t ev, loop_fd_cb cb, void *arg) {
    return fail_reg == 2 ? -1 : __real_loop_fd_add(l, fd, ev, cb, arg);
}

static void commit_faults(void) {
    struct recon_plan p = {0};
    const char *plan = "nftc 0\nruleset 1111\ncounts 0 1\nout a 100000 300 1 0 1 2\nstale 200000 301\n";
    check("план без числа выходов", -1, recon_plan_parse(plan, strstr(plan, "counts") - plan, &p));
    check("оборван до выхода", -1, recon_plan_parse(plan, strstr(plan, "out a") - plan, &p));
    check("оборван на снятии таблицы", -1, recon_plan_parse(plan, strlen(plan) - 4, &p));
    check("полный план", 0, recon_plan_parse(plan, strlen(plan), &p));
    for (int i = 1; i <= 5; i++) {
        struct loop *l = loop_new();
        if (!l) abort();
        fail_alloc = i <= 3 ? i : 0;
        fail_reg = i > 3 ? i - 3 : 0;
        check(i <= 3 ? "не применять неполный набор маршрутов при отказе памяти" :
                       "ошибка надзора завершает команду и освобождает очередь",
              -1, ctl_fixture_commit(l, NULL, &p));
        fail_alloc = fail_reg = 0;
        loop_free(l);
    }
    recon_plan_free(&p);
    struct loop *l = loop_new();
    if (!l) abort();
    delay = -1;
    fail_reg = 1;
    check("после отказа надзора фоновое обновление не занято навсегда", 0, ctl_fixture_auto(l, "/bin/true"));
    check("после отказа надзора назначен повтор обновления", 600000, delay);
    fail_reg = 0;
    loop_free(l);
}


static void retired(void) {
    for (int i = 0; i < 3; i++) {
        reset(1, 0, 0);
        h.gone = i == 0;
        h.restart = i == 1;
        if (i == 2) h.reselect_until_ms = -1;
        event(UP);
        check("запоздалый up уходящего процесса не поднимает выход", 1,
              !h.st.known && !h.st.up && !arms);
    }
}

static void hello_args(void) {
    for (int i = 0; i < 2; i++) {
        reset(1, 0, 0);
        strcpy(h.plugin, "vless");
        char line[256];
        snprintf(line, sizeof(line), "{\"ev\":\"hello\",%s\"%s\":\"%090d\"}",
                 i ? "\"api\":\"" STEER_API_VERSION "\"," : "", i ? "mod" : "api", 0);
        event(line);
        struct js j = { h.st.why_args };
        struct err e = {0};
        check("длинное поле hello: аргументы отказа остаются JSON", 1,
              h.rejected && strstr(h.st.why_args, "0\",\"2\":") && !js_skip(&j, &e) && !*j.p && strstr(h.st.why_args, "\"plugin\""));
    }
}

static void why_text(void) {
    /* A valid reason must stay valid at the fixed-size boundaries in ctl. */
    char text[241], line[300];
    for (size_t i = 0; i < sizeof text - 1; i += 2) memcpy(text + i, "с", 2);
    text[sizeof text - 1] = 0;
    snprintf(line, sizeof line, "{\"ev\":\"down\",\"why\":\"%s\"}", text);
    event(line);
    text[(sizeof h.st.why - 1) & ~(size_t)1] = 0;
    check_str("stored down reason ends on a complete scalar", text, h.st.why);
    event("{\"ev\":\"down\",\"why\":\"до\\u00ffпосле\"}");
    check_str("invalid legacy byte is visible in ctl without breaking UTF-8", "до�после", h.st.why);

    char buf[16];
    for (size_t cap = 3; cap <= 7; cap++) {
        steerd_json_str(buf, cap, "🚀");
        check_str("bounded JSON never writes part of a four-byte scalar", cap == 7 ? "\"🚀\"" : "\"\"", buf);
    }
    steerd_json_str(buf, sizeof buf, "x\xff\n");
    check_str("invalid text byte and escaped newline stay inside one JSON string", "\"x�\\n\"", buf);
}

/* A present device is neither a failed probe nor a health verdict. In particular,
 * DOWN retains the watch value of the last UP; it does not set watch itself. */
static void pool_device(void) {
    reset(1, 0, 0);
    strcpy(h.plugin, "vless");
    h.hello = 1;
    h.gone = 1;
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    h.gone = 0;
    h.restart = 1;
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    h.restart = 0;
    event("{\"ev\":\"pool-device\",\"dev\":\"\"}");
    strcpy(h.plugin, "other");
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    check("retired helpers, empty device and unrelated kinds cannot claim a pool device", 1,
          !h.picks && !h.st.known && !arms);
    strcpy(h.plugin, "vless");
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    check("pool device: no health, no wake", 1,
          h.picks && !h.st.known && !h.st.up && !h.st.watch && !arms);
    event(DOWN);
    check("initial confirmed failure is not loss of a watched UP", 1,
          h.st.known && !h.st.up && !h.st.watch && h.st.said_down && delay == 0);
    event(UP);
    check("first proven UP assumes watch", 1, h.st.up && h.st.watch && !h.st.said_down);
    event(DOWN);
    check("subsequent DOWN retains watch", 1, !h.st.up && h.st.watch && h.st.said_down);
    event(UP);
    check("recovery clears said_down", 1, h.st.up && h.st.watch && !h.st.said_down);
}

/* Вместо менеджера — тот же стенд после exec. Продолжить транзакцию можно
 * только после остановки демона и закрытия читающего конца журнала. */
static int auto_worker(void) {
    int fd = atoi(getenv("TEST_AUTO_FD"));
    char ch;
    if (read(fd, &ch, 1) != 0) return 1;
    close(fd);
    fprintf(stderr, "проверка здоровья плагина\n");
    if (chdir(getenv("STEER_PLUGIN_ETC"))) return 1;
    FILE *f = fopen("state.tmp", "w");
    if (!f) return 1;
    time_t next = time(NULL) + 3600;
    char date[32];
    strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%SZ", gmtime(&next));
    fprintf(f, "{\"auto\":{\"next\":\"%s\"}}\n", date);
    return fclose(f) || rename("state.tmp", "state.json");
}

static void auto_shutdown(void) {
    char dir[] = "/tmp/watchauto.XXXXXX", buf[128];
    int logfd[2], gate[2], saved = fcntl(2, F_DUPFD_CLOEXEC, 3);
    if (!mkdtemp(dir) || saved < 0 || pipe(logfd) || pipe(gate) ||
        fcntl(gate[1], F_SETFD, FD_CLOEXEC) || fcntl(logfd[0], F_SETFD, FD_CLOEXEC)) abort();
    snprintf(buf, sizeof(buf), "%d", gate[0]);
    setenv("TEST_AUTO_FD", buf, 1);
    setenv("STEER_PLUGIN_DIR", dir, 1);
    setenv("STEER_PLUGIN_ETC", dir, 1);
    setenv("STEER_PLUGIN_AUTO", "1", 1);
    steer_set_state_dir(dir);
    struct loop *l = loop_new();
    if (!l || dup2(logfd[1], 2) < 0) abort();
    close(logfd[1]);
    alarm(10);
    pid_t pid = ctl_fixture_auto(l, "/proc/self/exe");
    if (dup2(saved, 2) < 0 || pid <= 0) abort();
    close(saved);
    loop_free(l);
    close(logfd[0]);
    close(gate[0]);
    /* Служба успела перезапуститься, а прежний менеджер ещё не записал срок. */
    l = loop_new();
    if (!l) abort();
    ctl_fixture_auto_restart(l);
    check("до записи срока действует первый таймер", 300000, delay);
    snprintf(buf, sizeof(buf), "%s/.lock", dir);
    int lock = open(buf, O_CREAT | O_RDWR, 0600);
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB)) abort();
    delay = -1;
    pid_t extra = ctl_fixture_auto(l, "/bin/true");
    if (extra > 0) waitpid(extra, NULL, 0);
    check("менеджер ещё занят — таймер отложен без второго процесса", 1,
          !extra && delay > 1000 && delay <= 60000);
    close(gate[1]);
    int st;
    if (waitpid(pid, &st, 0) != pid) abort();
    close(lock);
    unlink(buf);
    alarm(0);
    check("обновление пережило остановку и закрытие журнала", 0,
          WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
    delay = -1;
    pid = ctl_fixture_auto(l, "/bin/true");
    if (pid > 0) waitpid(pid, NULL, 0);
    check("старый таймер учитывает новый срок без повторного запуска", 1,
          !pid && delay > 3500000 && delay <= 3600000);
    delay = -1;
    ctl_fixture_auto_restart(l);
    check("при следующем старте виден записанный менеджером срок", 1,
          delay > 3500000 && delay <= 3600000);
    /* После сброса часов старый срок может оказаться на годы впереди. */
    snprintf(buf, sizeof(buf), "%s/state.json", dir);
    FILE *state = fopen(buf, "w");
    if (!state) abort();
    fputs("{\"auto\":{\"next\":\"2099-01-01T00:00:00Z\"}}\n", state);
    if (fclose(state)) abort();
    ctl_fixture_auto_restart(l);
    check("после сброса часов действует первый таймер", 300000, delay);
    pid = ctl_fixture_auto(l, "/bin/true");
    if (pid > 0) waitpid(pid, NULL, 0);
    check("далёкий срок не откладывает уже сработавший таймер", 1, pid > 0);
    loop_free(l);
    steer_set_state_dir(NULL);
    unlink(buf);
    rmdir(dir);
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "plugin") && !strcmp(argv[2], "update") &&
        !strcmp(argv[3], "--auto") && getenv("TEST_AUTO_FD")) return auto_worker();
    plat_select("openwrt");
    why_text();
    pool_device();
    retired();
    hello_args();
    commit_faults();
    concurrent_apply();
    auto_shutdown();
    return unit_done("watchconfirmmatch");
}
