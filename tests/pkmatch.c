/* Сторона плагина в API ядра (src/plugkit) без сети и без ядра.
 *
 *   - JSON (pkjson.c): разбор, отказы с местом, \u и суррогатные пары, пути;
 *   - {conf} (plugkit.c): поля выхода и каталоги, метка сокетов без {conf}, файл состояния и его имя;
 *   - ключи туннеля (pktun.c): разбор, сочетания (то, чего схема вида не выражает), порядок перебора узлов
 *     и «назван ли узел» — прежде это жило в видах ядра (kinds/vless.c), теперь — у программы плагина;
 *   - точка входа (pk_main): подкоманды, флаги, --conf. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>

#include "pktun.h"
#include "plugkit.h"
#include "pkjson.h"
#include "platform.h"
#include "vlcmd.h"
#include "client.h"

static int fails, passes;

static void check(const char *what, long want, long got) {
    if (want == got) { passes++; return; }
    fails++;
    printf("FAIL %s\n  expected: %ld\n  actual:   %ld\n", what, want, got);
}

static void check_s(const char *what, const char *want, const char *got) {
    if (got && !strcmp(want, got)) { passes++; return; }
    fails++;
    printf("FAIL %s\n  expected: %s\n  actual:   %s\n", what, want, got ? got : "(null)");
}

static struct pkj *J(const char *s) {
    char err[200];
    return pkj_parse(s, strlen(s), err, sizeof err);
}

static void t_json(void) {
    struct pkj *j = J("{\"a\":[1,2,{\"b\":\"x\\u00e9\\ud83d\\ude00\"}],\"t\":true,\"n\":null,\"f\":-1.5}");
    check("json: разобран", 1, j != NULL);
    if (!j) return;
    check("json: длина массива", 3, (long)pkj_len(pkj_get(j, "a")));
    check_s("json: \\u и суррогатная пара — UTF-8", "x\xc3\xa9\xf0\x9f\x98\x80", pkj_str(pkj_get(pkj_at(pkj_get(j, "a"), 2), "b")));
    int b = 0;
    check("json: булево", 0, pkj_bool(pkj_get(j, "t"), &b));
    check("  true", 1, b);
    long v;
    check("json: дробное — не целое", -1, pkj_long(pkj_get(j, "f"), &v));
    check("json: целое", 0, pkj_long(pkj_at(pkj_get(j, "a"), 1), &v));
    check("  2", 2, v);
    check("json: путь", 1, pkj_path(j, "a") != NULL);
    pkj_free(j);
    char err[200];
    check("json: висящая запятая — отказ", 1, pkj_parse("[1,]", 4, err, sizeof err) == NULL);
    check("  с местом", 1, strstr(err, "байт") != NULL);
    check("json: мусор после документа — отказ", 1, pkj_parse("{} x", 4, err, sizeof err) == NULL);
    check("json: управляющий байт в строке — отказ", 1, pkj_parse("\"a\nb\"", 5, err, sizeof err) == NULL);
    check("json: строка не закрыта — отказ", 1, pkj_parse("\"abc", 4, err, sizeof err) == NULL);
    check("json: точка без цифры", 1, J("1.") == NULL);
    check("json: пустая дробная часть перед порядком", 1, J("[1.e2]") == NULL);
    j = J("[1.0,2.1e-2,3e+1,4,5,6,7,8,9]");
    check("json: дробь, порядок и рост массива", 9, pkj_len(j));
    pkj_free(j);
    /* После полного объекта чтение даёт EAGAIN вместо EOF. */
    int fd[2], saved = dup(0);
    if (saved < 0 || pipe2(fd, O_NONBLOCK) || write(fd[1], "{}", 2) != 2 || dup2(fd[0], 0) < 0)
        exit(2);
    j = pkj_load("-", err, sizeof err);
    check("json: сбой чтения после объекта", 1, !j && err[0]);
    pkj_free(j);
    if (dup2(saved, 0) < 0) exit(2);
    clearerr(stdin);
    close(saved);
    close(fd[0]);
    close(fd[1]);
    check("json: пустой документ — отказ", 1, pkj_parse("", 0, err, sizeof err) == NULL);
}

static const char *CONF =
    "{\"api\":\"1.1\",\"plugin\":{\"id\":\"vless\",\"version\":\"2.1.0\"},"
    "\"output\":{\"name\":\"nl\",\"kind\":\"tunnel:vless\",\"keys\":{\"subscription\":\"/etc/steer/sub/nl\","
    "\"nodes\":[3,1],\"transport\":\"ws\",\"exclude\":[\"RU\"],\"exclude_name\":\"lte\",\"active\":2,\"by\":\"site\","
    "\"silence\":0,\"pick\":\"latency\",\"tolerance\":0},\"device\":\"nl\",\"mark\":\"0x00300000\","
    "\"mark_mask\":\"0x0ff00000\",\"table\":302,\"ipv6\":false,\"on_fail\":\"drop\",\"over\":{\"name\":\"wg0\","
    "\"mark\":\"0x00100000\"},\"sock_mark\":\"0x00100000\",\"sock_mark_required\":true,\"tcp_port\":9482,"
    "\"ports\":[],\"queues\":[]},\"paths\":{\"etc\":\"/etc/steer\",\"state\":\"/var/lib/steer\","
    "\"plugin_state\":\"%s\",\"fakeip\":\"/var/lib/steer/fakeip.state\"},\"platform\":\"openwrt\"}";

static const char *test_name(size_t i) {
    const char *names[] = { "LTE", "2", "LTE", "Main" };
    return names[i];
}

static void t_names(void) {
    struct pk_out o = { 0 };
    struct pk_tun t;
    char err[160];
    o.doc = J("{\"subscription\":\"sub\",\"nodes\":[3,\"LTE\",0,\"2\",\"lte\",\"LT\",17]}");
    o.keys = o.doc;
    check("nodes: смешанный список", 0, pk_tun_load(&o, &t, err, sizeof err));
    pk_nodes_resolve(&t, 4, test_name);
    int got[4];
    check("имя берёт все совпадения, номер не дублирует узел", 4, pk_node_list(&t, 4, got, 4));
    check("порядок выбора и точное числовое имя", 1, got[0] == 3 && got[1] == 0 && got[2] == 2 && got[3] == 1);
    check("chosen сохраняет устаревшие номера", 1, t.chosen_n == 5 && t.chosen[4] == 17);
    check("регистр и подстрока — не точные имена", 1, t.missing_n == 2 && t.nodes[4].missing && t.nodes[5].missing);
    free(t.chosen); free(t.nodes); pkj_free(o.doc);
    o.keys = o.doc = J("{\"subscription\":\"sub\",\"nodes\":\"LTE\",\"active\":2}");
    check("nodes: одиночное имя", 0, pk_tun_load(&o, &t, err, sizeof err));
    check("active: 2 может набраться по одному имени", 0, pk_tun_check(&t, err, sizeof err));
    pk_nodes_resolve(&t, 4, test_name);
    check("одно имя у двух узлов — перебор, а не закрепление первого", 0, pk_node_named(&t));
    free(t.chosen); free(t.nodes); pkj_free(o.doc);
}

/* Сбой во время записи, само закрытие файла проходит успешно. */
static int fail_puts;
int __real_fputs(const char *, FILE *);
int __wrap_fputs(const char *s, FILE *f) {
    return fail_puts ? EOF : __real_fputs(s, f);
}

static void t_conf(const char *dir) {
    char path[512], txt[2048], err[300];
    snprintf(path, sizeof path, "%s/nl.json", dir);
    snprintf(txt, sizeof txt, CONF, dir);
    FILE *f = fopen(path, "w");
    if (!f) { check("conf: файл", 0, -1); return; }
    fputs(txt, f);
    fclose(f);
    struct pk_out o;
    check("conf: прочитан", 0, pk_conf_load(path, &o, err, sizeof err));
    check_s("conf: имя", "nl", o.tun.name);
    check_s("conf: вид", "tunnel:vless", o.kind);
    check_s("conf: устройство", "nl", o.tun.device);
    check("conf: метка", 0x00300000, (long)o.tun.mark);
    check("conf: таблица", 302, o.tun.table);
    check("conf: порт слушателя", 9482, o.tun.tcp_port);
    check("conf: метка сокетов", 0x00100000, (long)o.sock_mark);
    check("conf: метка обязательна", 1, o.sock_mark_required);
    check("conf: IPv6 снят", 0, o.ipv6);
    check_s("conf: подложка", "wg0", o.over);
    check_s("conf: fake-IP", "/var/lib/steer/fakeip.state", o.fakeip);
    char sp[600];
    snprintf(sp, sizeof sp, "%s/nl.status.json", dir);
    check_s("conf: файл состояния — <plugin_state>/<выход>.status.json", sp, o.status_path);
    check("conf: метка сокетов из {conf}", 0x00100000, (long)pk_sock_mark(&o));
    check("без {conf}: «мимо каналов» платформы", (long)plat()->self_mark, (long)pk_sock_mark(NULL));

    struct pk_tun t;
    check("tun: ключи прочитаны", 0, pk_tun_load(&o, &t, err, sizeof err));
    check_s("tun: подписка", "/etc/steer/sub/nl", t.sub_file);
    check("tun: узлов два", 2, (long)t.nodes_n);
    check("tun: транспорт ws одним словом", (long)TT_WS, (long)t.transports);
    check("tun: страна исключена", 1, (long)t.excl.cc_n);
    check("tun: кусок имени", 1, (long)t.excl.names_n);
    check("tun: active", 2, t.pool.active);
    check("tun: by site", 1, t.pool.by);
    check("tun: silence: 0 — порог выключен явно", -1, t.pool.silence_s);
    check("tun: pick latency", 1, t.pool.pick);
    check("tun: tolerance 0 — задан", 1, t.pool.tol_set);
    check("tun: сочетания годятся", 0, pk_tun_check(&t, err, sizeof err));
    /* Порядок перебора — выбор человека, в его порядке; номер вне подписки пропускается. */
    pk_nodes_resolve(&t, 4, NULL);
    int dst[8];
    check("перебор: выбранные в пределах подписки", 2, (long)pk_node_list(&t, 4, dst, 8));
    check("  порядок как написан", 1, dst[0] == 3 && dst[1] == 1);
    check("перебор: подписка укоротилась — устаревший номер пропущен", 1, (long)pk_node_list(&t, 2, dst, 8));
    check("перебор: целиком вне подписки — кандидатов нет", 0, (long)pk_node_list(&t, 1, dst, 8));
    check("узел назван: двое — нет", 0, pk_node_named(&t));
    struct pk_tun e = { 0 };
    check("перебор без выбора — вся подписка", 3, (long)pk_node_list(&e, 3, dst, 8));
    struct pk_node_choice one[] = { { .index = 4 } };
    e.nodes = one;
    e.nodes_n = 1;
    pk_nodes_resolve(&e, 5, NULL);
    check("узел назван: номер написан", 1, pk_node_named(&e));
    /* Сочетания, которых схема вида не выражает. */
    struct pk_tun c = t;
    c.pool.active = 1;
    check("by без active больше 1 — отказ", -1, pk_tun_check(&c, err, sizeof err));
    c = t;
    c.pool.active = 5;
    check("active больше выбранных — отказ", -1, pk_tun_check(&c, err, sizeof err));
    c = t;
    c.pool.pick = 0;
    check("tolerance без pick: latency — отказ", -1, pk_tun_check(&c, err, sizeof err));
    c = t;
    c.pool.silence_s = 3;
    check("silence 3 с — отказ", -1, pk_tun_check(&c, err, sizeof err));
    char only[1][3] = { "RU" };
    c = t;
    c.excl.only = only;
    c.excl.only_n = 1;
    check("страна и в only, и в exclude — отказ", -1, pk_tun_check(&c, err, sizeof err));
    check("  причина названа", 1, strstr(err, "RU") != NULL);

    /* Файл состояния: атомарно, в своё место. */
    char busy[640];
    snprintf(busy, sizeof busy, "%s.tmp", sp);
    FILE *other = fopen(busy, "w");
    if (!other) exit(2);
    fputs("другой снимок\n", other);
    fclose(other);
    check("состояние записано", 0, pk_status_write(&o, "{\"up\":true}"));
    check("временный файл другого писателя остался на месте", 0, unlink(busy));
    fail_puts = 1;
    check("сбой записи до fclose — отказ", -1, pk_status_write(&o, "{}"));
    fail_puts = 0;
    FILE *s = fopen(o.status_path, "r");
    char line[64] = "";
    if (s) { if (!fgets(line, sizeof line, s)) line[0] = '\0'; fclose(s); }
    check_s("  содержимое", "{\"up\":true}\n", line);
    free(e.chosen);
    free(t.chosen); free(t.nodes); free(t.excl.cc); free(t.excl.names);
    pkj_free(o.doc);
    free(o.conf_path); free(o.etc); free(o.state); free(o.plugin_state);
    free(o.plugin_conf); free(o.plugin_dir); free(o.fakeip); free(o.platform);
    unlink(o.status_path);
    free(o.status_path);
    unlink(path);
}

/* Точка входа: флаги команды, позиционные, --conf. */
static const char *g_seen;
static int r_probe(const struct pk_args *a) {
    static char b[256];
    snprintf(b, sizeof b, "%s|%s|%s|%s|%s", a->cmd, a->npos ? a->pos[0] : "-", pk_opt(a, "node") ? pk_opt(a, "node") : "-",
             pk_has(a, "insecure") ? "i" : "-", a->out ? a->out->tun.name : "-");
    g_seen = b;
    return 7;
}
static const struct pk_cmd CMDS[] = {
    { "x-probe", "<выход|/файл>", 1, 1, "node: insecure", "проба", 0, r_probe },
};

/* Считаем только calloc внутри проверяемого вызова, не затрагивая libc. */
static void *held[128];
static size_t held_n;
static int tracking;
void *__real_calloc(size_t n, size_t size);
void __real_free(void *p);
void *__wrap_calloc(size_t n, size_t size) {
    void *p = __real_calloc(n, size);
    if (p && tracking) {
        if (held_n >= sizeof held / sizeof *held) abort();
        held[held_n++] = p;
    }
    return p;
}
void __wrap_free(void *p) {
    if (tracking)
        for (size_t i = 0; i < held_n; i++)
            if (held[i] == p) { held[i] = held[--held_n]; break; }
    __real_free(p);
}

static void t_fm(void) {
    char err[200];
    struct pk_out o = { 0 };
    struct vless_node a = { .name = "Alpha", .security = "tls" };
    struct vless_node b = { .name = "Beta", .security = "reality", .fm_hello = 1 };
    struct vless_node sub[] = { a, b, { .name = "alpha", .security = "tls" } };
    signed char *report = NULL;

    o.keys = J("{\"fm_on\":\"Alpha\",\"fm_off\":[\"Beta\",\"Missing\"]}");
    check("fm: check без подписки", 0, vless_fm_apply(&o, NULL, 0, NULL, err, sizeof err));
    check("fm: применить", 0, vless_fm_apply(&o, sub, 3, &report, err, sizeof err));
    check("fm: TLS on, REALITY off, регистр важен", 1,
          sub[0].fm_hello && !sub[1].fm_hello && !sub[2].fm_hello);
    check("fm: пометки перечня", 1, report && report[0] == 1 && report[1] == -1 && report[2] == 0);
    free(report);

    struct vless_node updated[] = { b, { .name = "New", .security = "tls" }, a };
    check("fm: новая подписка, те же ключи", 0, vless_fm_apply(&o, updated, 3, NULL, err, sizeof err));
    check("fm: после перестановки имена важнее номеров", 1,
          !updated[0].fm_hello && !updated[1].fm_hello && updated[2].fm_hello);

    struct vless_node ambiguous[] = { a, a, { .name = "Beta", .security = "none", .fm_hello = 1 } };
    ambiguous[1].fm_hello = 1;
    check("fm: неоднозначное имя и plaintext", 0, vless_fm_apply(&o, ambiguous, 3, &report, err, sizeof err));
    check("fm: исходные значения и ни одной пометки", 1,
          !ambiguous[0].fm_hello && ambiguous[1].fm_hello && ambiguous[2].fm_hello &&
          report && !report[0] && !report[1] && !report[2]);
    free(report);
    pkj_free((struct pkj *)o.keys);

    struct vless_node original[] = { a, b };
    o.keys = J("{}");
    check("fm: авто", 0, vless_fm_apply(&o, original, 2, &report, err, sizeof err));
    check("fm: без правил берём подписку", 1, !report && !original[0].fm_hello && original[1].fm_hello);
    pkj_free((struct pkj *)o.keys);
    const char *bad[] = {
        "{\"fm_on\":\"Alpha\",\"fm_off\":\"Alpha\"}", "{\"fm_on\":[\"Alpha\",\"Alpha\"]}",
        "{\"fm_off\":0}", "{\"fm_on\":\"\"}"
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        o.keys = J(bad[i]);
        check("fm: неверные ключи отклонены до загрузки", -1, vless_fm_apply(&o, NULL, 0, NULL, err, sizeof err));
        pkj_free((struct pkj *)o.keys);
    }
}

static int probe_fm;

/* Проба файла без реального подключения. Память узлов принадлежит
 * модулю, в счётчик включаем только временные списки самой команды. */
struct vless_node *vless_load_sub(const char *path, size_t *cnt, struct vless_sub_stats *st) {
    (void)path;
    *cnt = 2;
    memset(st, 0, sizeof *st);
    struct vless_node *nodes = __real_calloc(*cnt, sizeof(*nodes));
    if (nodes) nodes[0] = (struct vless_node){ .name = "Alpha", .security = "tls" };
    return nodes;
}
void vless_set_insecure(int on) { (void)on; }
void transport_set_sock_mark(uint32_t mark, int required) { (void)mark; (void)required; }
int vless_probe_timed(const struct vless_node *node, int timeout, char *why, size_t size,
                      int *hs, int *ttfb) {
    probe_fm = node->fm_hello;
    (void)timeout; (void)why; (void)size;
    *hs = *ttfb = 1;
    return 0;
}

static void t_probe(void) {
    struct pk_out o = { .kind = "tunnel:vless" };
    o.keys = J("{\"subscription\":\"sub\",\"fm_on\":\"Alpha\"}");
    check("vless-probe: выход", 0, cmd_vless_probe(&o, "demo", 0, 1, 0));
    check("vless-probe: правило дошло до транспорта", 1, probe_fm);
    pkj_free((struct pkj *)o.keys);
    tracking = 1;
    int rc = cmd_vless_probe(NULL, "/tmp/test-sub", -1, 1, 0);
    tracking = 0;
    check("vless-probe: файл без выхода берёт подписку", 0, probe_fm);
    check("vless-probe: найден рабочий узел", 0, rc);
    check("vless-probe: после выхода из перебора список кандидатов освобождён", 0, held_n);
    held_n = 0;
}

static void t_cleanup(void) {
    int *numbers = NULL;
    size_t count = 0;
    struct pk_out o = { .keys = J("{\"list\":[1,4294967297]}") };
    check("номер не помещается в int", -1, pk_key_ints(&o, "list", &numbers, &count));
    free(numbers);
    pkj_free((struct pkj *)o.keys);
    struct pk_tun t;
    char err[160];
    o.keys = J("{\"subscription\":\"s\",\"nodes\":[1],\"exclude\":[\"RU\"],\"only\":42}");
    tracking = 1;
    check("ошибка после выделения списков", -1, pk_tun_load(&o, &t, err, sizeof err));
    tracking = 0;
    check("списки освобождены при отказе", 0, held_n);
    held_n = 0;
    pkj_free((struct pkj *)o.keys);

    int fds[2], saved = dup(0);
    if (saved < 0 || pipe(fds) || dup2(fds[0], 0) < 0) exit(2);
    close(fds[0]);
    dprintf(fds[1], "{\"output\":{\"keys\":{\"subscription\":\"s\",\"nodes\":[1],\"only\":[]}}}");
    close(fds[1]);
    clearerr(stdin);
    tracking = 1;
    check("хук check: пустой список стран", 0, pk_tun_check_hook(NULL));
    tracking = 0;
    check("хук освободил документ и списки", 0, held_n);
    held_n = 0;
    if (dup2(saved, 0) < 0) exit(2);
    clearerr(stdin);
    close(saved);
}

static void t_closed_hello(void) {
    pid_t pid = fork();
    if (pid < 0) exit(2);
    if (!pid) {
        int fds[2];
        if (pipe(fds)) _exit(2);
        close(fds[0]);
        char fd[32];
        snprintf(fd, sizeof(fd), "%d", fds[1]);
        unsetenv("STEER_SUPD");
        setenv("STEER_EVENT_FD", fd, 1);
        signal(SIGPIPE, SIG_DFL);
        char *av[] = { "x", "x-probe", "/tmp/sub", NULL };
        _exit(pk_main(3, av, "x", "1.0", CMDS, 1));
    }
    int st;
    if (waitpid(pid, &st, 0) != pid) exit(2);
    check("закрытая труба hello при ручном запуске", 7, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}

static void t_main(const char *dir) {
    char conf[512], txt[2048];
    snprintf(conf, sizeof conf, "%s/nl.json", dir);
    snprintf(txt, sizeof txt, CONF, dir);
    FILE *f = fopen(conf, "w");
    fputs(txt, f);
    fclose(f);
    char *a1[] = { "x", "x-probe", "/tmp/sub", "--node", "-1", "--insecure", NULL };
    tracking = 1;
    check("main: код подкоманды", 7, pk_main(6, a1, "x", "1.0", CMDS, 1));
    tracking = 0;
    check("main: массивы аргументов освобождены", 0, held_n);
    check_s("main: позиционное, флаг со значением -1, флаг без значения", "x-probe|/tmp/sub|-1|i|-", g_seen);
    char *a2[] = { "x", "x-probe", "nl", "--conf", conf, NULL };
    check("main: с --conf", 7, pk_main(5, a2, "x", "1.0", CMDS, 1));
    check_s("main: выход из {conf}", "x-probe|nl|-|-|nl", g_seen);
    check("main: {conf} процесса", 1, pk_out() != NULL);
    unlink(conf);
}

int main(void) {
    char dir[] = "/tmp/pkmatch-XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    t_closed_hello();
    t_json();
    t_cleanup();
    t_names();
    t_conf(dir);
    t_main(dir);
    t_fm();
    t_probe();
    rmdir(dir);
    printf("pkmatch: %d passed, %d failed\n", passes, fails);
    return fails ? 1 : 0;
}
