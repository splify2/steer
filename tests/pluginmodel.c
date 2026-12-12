/* Стенд плагинной модели ядра: реестр манифестов, совместимость steer-api, помощник вида, {conf}.
 *
 * Что проверяется (то, чего не видно через `steer`, tests/pluginkindmatch.sh):
 *   - диапазоны compat.steer-api (^, ~, >=, <, ||): плагин с несовместимым тегом выключен, причина
 *     называет числа;
 *   - запись вида: имя, свойства caps, помощник из манифеста; kind_ops.helper плагина отдаёт
 *     программу плагина (полный путь), argv с раскрытыми {out} и {conf}, id плагина и путь {conf};
 *   - подпись помощника — от версии плагина и содержимого {conf}: те же ключи — та же подпись, другие
 *     ключи — другая; при steer.settings: "restart" — и от settings.json плагина (steer-api 1.5);
 *   - {conf}: api, плагин, ключи по схеме, устройство, метка, таблица, подложка; пишется атомарно с
 *     правами 0600;
 *   - реестр видит свежий манифест после plugin_refresh (менеджер подменил каталог плагина).
 *
 * Модель линкуется отдельными объектами (MODEL_KINDS + awg.c), как у modelmatch. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "spec.h"
#include "ir.h"
#include "plugin.h"
#include "plugalloc.h"
#include "plugutil.h"
#include "unit.h"
#include "memcap.h"
#include "v2.h"
#include "ynode.h"

static char g_root[256], g_etc[256], g_st[256], g_dir[256];

/* Только модель: один обычный отказ роста массива пакетов с одного до двух.
 * Другие выделения работают; отказ не требует исчерпания памяти. */
static int fail_growth, hits, alloc_no, fail_names;
void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size) {
    if (alloc_no && !--alloc_no) { errno = ENOMEM; return NULL; }
    return __real_calloc(n, size);
}

/* Для каждого узла схемы по очереди проверяем отказ при его создании. */
static int schema_oom(void *arg) {
    (void)arg;
    FILE *f = fopen("/dev/null", "w");
    if (!f) return -1;
    for (int i = 1; ; i++) {
        struct err e = {0};
        alloc_no = i;
        int rc = v2_schema_print(f, 1, &e);
        if (alloc_no) { fclose(f); return rc; }
        if (rc != -1 || !e.msg[0]) return -1;
    }
}
void *__real_realloc(void *p, size_t n);
void *__wrap_realloc(void *p, size_t n) {
    if (fail_names && !p && n == 32 * 32) {
        fail_names = 0;
        errno = ENOMEM;
        return NULL;
    }
    if (fail_growth && p && n == 2 * sizeof(struct plugin)) {
        fail_growth = 0; hits++;
        errno = ENOMEM;
        return NULL;
    }
    return __real_realloc(p, n);
}

static void put(const char *rel, const char *text) {
    char p[600], d[600];
    snprintf(p, sizeof(p), "%s/%s", g_root, rel);
    snprintf(d, sizeof(d), "%s", p);
    for (char *s = d + strlen(g_root) + 1; *s; s++)
        if (*s == '/') { *s = '\0'; mkdir(d, 0755); *s = '/'; }
    FILE *f = fopen(p, "w");
    if (!f) { perror(p); exit(2); }
    fputs(text, f);
    fclose(f);
}

/* До запуска хука могут кончиться дескрипторы или процессы. Проверяем
 * именно те дескрипторы, которые созданы удачными pipe. */
static int fail_pipe, fail_fork, pipes_n, pipes_fd[6];
int __real_pipe(int fd[2]);
int __wrap_pipe(int fd[2]) {
    if (fail_pipe && !--fail_pipe) { errno = EMFILE; return -1; }
    int rc = __real_pipe(fd);
    if (!rc && (fail_pipe || fail_fork) && pipes_n <= 4) {
        pipes_fd[pipes_n++] = fd[0];
        pipes_fd[pipes_n++] = fd[1];
    }
    return rc;
}
pid_t __real_fork(void);
pid_t __wrap_fork(void) {
    if (fail_fork) { errno = EAGAIN; return -1; }
    return __real_fork();
}

static void t_hook(void) {
    put("hook/plugin.json",
        "{\"schema\":1,\"id\":\"hook\",\"version\":\"1.0.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"steer\":{\"kinds\":[{\"name\":\"testcheck\",\"caps\":[\"mark\"],"
        "\"check\":{\"prog\":\"bin/check\",\"timeout_s\":1}}]}}");
    put("hook/bin/check", "#!/bin/sh\nexec </dev/null >/dev/null 2>&1\nexec sleep 2\n");
    char path[512];
    snprintf(path, sizeof(path), "%s/hook/bin/check", g_root);
    if (chmod(path, 0700) || plugin_reload(NULL)) exit(2);
    put("../hook.yaml", "version: 2\noutputs: {a: {kind: testcheck}}\n");
    snprintf(path, sizeof(path), "%s/hook.yaml", g_dir);
    struct err e = {0};
    for (int i = 1; i <= 3; i++) {
        pipes_n = 0;
        fail_pipe = i < 3 ? i+1 : 0;
        fail_fork = i == 3;
        int rc = spec_prepare(path, &e);
        fail_pipe = fail_fork = 0;
        int leaked = 0;
        for (int j = 0; j < pipes_n; j++) {
            if (fcntl(pipes_fd[j], F_GETFD) < 0 && errno == EBADF) continue;
            close(pipes_fd[j]);
            leaked++;
        }
        check("отказ pipe или fork: закрыты все трубы хука", 1,
              rc == -1 && pipes_n == 2*i && !leaked);
    }
    int rc = spec_prepare(path, &e);
    check("закрытие труб до завершения хука не снимает таймаут", 1,
          rc == -1 && !strcmp(e.code, "plugprep.hook_timeout"));
    if (strcmp(e.code, "plugprep.hook_timeout")) printf("rc=%d %s %s\n", rc, e.code, e.msg);
}

/* Стираем имя вместе с документом ответа: диагностика должна быть готова
 * к моменту освобождения арены. */
void __real_ydoc_free(struct ydoc *);
void __wrap_ydoc_free(struct ydoc *d) {
    if (d && ydoc_name(d) && !strcmp(ydoc_name(d), "ответ expand")) {
        const struct ynode *outs = ynode_get(ydoc_root(d), "outputs");
        if (outs && ynode_len(outs)) {
            char *key = (char *)ynode_key_at(outs, 0)->str;
            memset(key, '?', strlen(key));
        }
    }
    __real_ydoc_free(d);
}

static void t_expand_name(void) {
    put("hook/plugin.json",
        "{\"schema\":1,\"id\":\"hook\",\"version\":\"1.1.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"steer\":{\"kinds\":[{\"name\":\"testcheck\",\"caps\":[\"mark\"],"
        "\"expand\":{\"prog\":\"bin/check\",\"argv\":[\"{out}\"]}}]}}");
    put("hook/bin/check", "#!/bin/sh\ncat >/dev/null\n"
        "case $1 in bad) n='bad name';; *) n=dup;; esac\n"
        "echo \"{\\\"self\\\":{\\\"kind\\\":\\\"direct\\\"},\\\"outputs\\\":{\\\"$n\\\":{\\\"kind\\\":\\\"direct\\\"}}}\"\n");
    if (plugin_reload(NULL)) exit(2);
    const char *names[] = {"bad", "one", "one"};
    const char *more[] = {"", ", dup: {kind: direct}", ", two: {kind: testcheck}"};
    const char *codes[] = {"plugprep.expand_bad_name", "plugprep.expand_name_taken", "plugprep.expand_name_made"};
    for (int i = 0; i < 3; i++) {
        char path[512], spec[256];
        snprintf(spec, sizeof(spec), "version: 2\noutputs: {%s: {kind: testcheck}%s}\n", names[i], more[i]);
        put("../hook.yaml", spec);
        snprintf(path, sizeof(path), "%s/hook.yaml", g_dir);
        struct err e = {0};
        int rc = spec_prepare(path, &e);
        check(codes[i], 1, rc == -1 && !strcmp(e.code, codes[i]) &&
              strstr(e.msg, i ? "outputs.dup:" : "outputs.bad name:"));
    }
}

/* Повторный поиск с начала для каждого номера при линейном поиске
 * владельца занимал кубическое время. */
static int many_queues(void *arg) {
    (void)arg;
    struct pal a = {0};
    struct err e = {0};
    int ch = 0;
    int ok = !pal_ensure(&a, "a", 0, 1, &ch, &e) &&
             !pal_ensure(&a, "b", 0, 16000, &ch, &e) &&
             !pal_ensure(&a, "a", 0, 2, &ch, &e) &&
             a.n == 2 && a.e[0].queues[0] == 4300 && a.e[0].queues[1] == 20301 &&
             a.e[1].qn == 16000 && a.e[1].queues[15999] == 20300 &&
             pal_ensure(&a, "b", 0, SIZE_MAX, &ch, &e) == -1 && strstr(e.msg, "NFQUEUE");
    pal_free(&a);
    return ok ? 0 : -1;
}

/* Манифест и фрагмент встроенного плагина берутся из одной сборки. */
static const struct plugin_embed_file built_files[] = {
    {"plugin.json", "{\"id\":\"emb\",\"version\":\"1.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
                    "\"steer\":{\"nft\":[\"rules.nft\"]}}"},
    {"rules.nft", "map ports { type inet_service : verdict; elements = { 53 : accept } }\n"
                  "chain input { udp dport vmap @ports }\n"},
    {NULL, NULL}
};
const struct plugin_embed steer_plugin_embed[] = {{"emb", built_files}, {NULL, NULL}};

static int fail_name, fail_data;
char *__real_strndup(const char *s, size_t n);
char *__wrap_strndup(const char *s, size_t n) {
    if (fail_name && n == 5 && !memcmp(s, "input", n)) { errno = ENOMEM; return NULL; }
    return __real_strndup(s, n);
}
char *__real_strdup(const char *s);
char *__wrap_strdup(const char *s) {
    if (fail_data && !strcmp(s, "verdict")) { errno = ENOMEM; return NULL; }
    return __real_strdup(s);
}

static int nft_oom(void *arg) {
    const char *id = arg;
    fail_name = !strcmp(id, "named");
    fail_data = !fail_name;
    int rc = plugin_reload(NULL);
    const struct plugin *pl = plugin_find(id);
    return rc || (pl && !pl->enabled) ? 0 : -1;
}

static void t_nft(void) {
    put("named/plugin.json",
        "{\"id\":\"named\",\"version\":\"1.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"steer\":{\"nft\":[\"rules.nft\"]}}");
    put("named/rules.nft", "chain input { iifname \"br#1@a\" accept }\n");
    if (plugin_reload(NULL)) exit(2);
    struct nft_rs rs;
    nft_rs_init(&rs);
    struct nft_table *t = ir_table_add(&rs, NFT_FAM_INET, "steer");
    struct spec sp = {0};
    struct err e = {0};
    int rc = plugin_emit_all(&rs, &sp, &e);
    struct nft_chain *c = ir_chain_find(t, "plugin_emb_input");
    check("встроенный плагин читает свой фрагмент nft", 1,
          !rc && c && c->rules && ir_rule_has(c->rules, "udp dport vmap @p_emb_ports"));
    c = ir_chain_find(t, "plugin_named_input");
    check("знак # внутри имени интерфейса — часть правила", 1,
          !rc && c && c->rules && ir_rule_has(c->rules, "iifname \"br#1@a\" accept"));
    nft_rs_free(&rs);
    put("named/rules.nft", "chain input { accept }\n");
    put("data/plugin.json",
        "{\"id\":\"data\",\"version\":\"1.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"steer\":{\"nft\":[\"rules.nft\"]}}");
    put("data/rules.nft", "map ports { type inet_service : verdict }\n");
    check("отказ выделения имени цепочки", 1, memcap_run(nft_oom, "named", 16, 5) >= 0);
    check("карта без типа значения не загружается", 1, memcap_run(nft_oom, "data", 16, 5) >= 0);
    put("data/rules.nft", "map ports { type inet_service : }\n");
    if (plugin_reload(NULL)) exit(2);
    check("пустой тип значения карты", 0, plugin_find("data")->enabled);
    char path[512];
    snprintf(path, sizeof(path), "%s/data/rules.nft", g_root);
    FILE *f = fopen(path, "w");
    if (!f) exit(2);
    static const char broken[] = "chain input { accept\0 drop }";
    fwrite(broken, 1, sizeof(broken) - 1, f);
    fclose(f);
    if (plugin_reload(NULL)) exit(2);
    check("нулевой байт внутри правила nft", 0, plugin_find("data")->enabled);
}

static void t_schema(void) {
    put("sch/plugin.json",
        "{\"id\":\"sch\",\"version\":\"1.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"steer\":{\"kinds\":[{\"name\":\"schkind\",\"keys\":\"schema.json\"}]}}");
    put("sch/schema.json",
        "{\"type\":\"object\",\"properties\":{"
        "\"n\":{\"type\":\"integer\"},\"ratio\":{\"type\":\"number\"},"
        "\"paths\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"x-path\":\"etc\"},\"default\":[\"a\",\"b\"]},"
        "\"options\":{\"type\":\"object\",\"default\":{\"mode\":\"fast\"}},"
        "\"file\":{\"type\":\"string\",\"x-path\":\"etc\"}}}");
    if (plugin_reload(NULL)) exit(2);
    const struct plugin_kind *pk = plugin_kind_find("schkind");
    struct err e = {0};
    const char *txt = "{n: +002, ratio: .75}";
    struct ydoc *d = ydoc_parse_buf(txt, strlen(txt), "keys", &e);
    char *json = NULL;
    if (!d || !pk) exit(2);
    check("числа YAML и составные умолчания", 0,
          plugin_keys_check(pk, ydoc_root(d), "/etc", "/conf", &json, NULL, &e));
    check("непустые список и объект по умолчанию", 1, json &&
          strstr(json, "\"paths\":[\"/etc/a\",\"/etc/b\"]") && strstr(json, "\"options\":{\"mode\":\"fast\"}"));
    check("числа записаны в синтаксисе JSON", 1, json && strstr(json, "\"n\":2,\"ratio\":0.75,"));
    free(json);
    ydoc_free(d);
    txt = "{ratio: NaN}";
    d = ydoc_parse_buf(txt, strlen(txt), "keys", &e);
    check("NaN не попадает в JSON помощника", -1,
          plugin_keys_check(pk, ydoc_root(d), "/etc", "/conf", &json, NULL, &e));
    free(json);
    ydoc_free(d);
    char base[4096];
    memset(base, 'a', sizeof(base)-1);
    base[sizeof(base)-1] = 0;
    txt = "{file: x}";
    d = ydoc_parse_buf(txt, strlen(txt), "keys", &e);
    check("путь ключа с каталогом не усекается", -1,
          plugin_keys_check(pk, ydoc_root(d), base, "/conf", &json, NULL, &e));
    free(json);
    ydoc_free(d);
    const char *bad[] = {
        "{\"properties\":{\"x\":{\"type\":[]}}}",
        "{\"properties\":{\"x\":{\"x-path\":null}}}",
        "{\"required\":[{}]}", "{\"properties\":[{}]}",
        "{\"properties\":{\"x\":{\"enum\":[{}]}}}"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        put("sch/schema.json", bad[i]);
        if (plugin_reload(NULL)) exit(2);
        check(bad[i], 1, !plugin_kind_find("schkind"));
    }
    /* Длинный повторный ключ попадает в причину отключения. Сдвиг начала
     * на байт даёт обе границы двухбайтовой буквы в конце буфера. */
    char key[401], schema[850], manifest[300];
    for (int i = 0; i < 200; i++) memcpy(key + i * 2, "я", 2);
    key[400] = 0;
    snprintf(schema, sizeof(schema), "{\"%s\":1,\"%s\":2}", key, key);
    put("sch/schema.json", schema);
    for (int n = 100; n <= 101; n++) {
        snprintf(manifest, sizeof(manifest),
                 "{\"id\":\"sch\",\"version\":\"1.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
                 "\"steer\":{\"kinds\":[{\"name\":\"k%0*d\",\"keys\":\"schema.json\"}]}}", n, 1);
        put("sch/plugin.json", manifest);
        if (plugin_reload(NULL)) exit(2);
        const struct plugin *pl = plugin_find("sch");
        const char *why = pl && pl->why ? pl->why : "";
        size_t len = strlen(why);
        check("причина отказа схемы заканчивается целой буквой", 1,
              len >= 510 && !strcmp(why + len - 2, "я"));
    }
}

static int fail_alloc_save;
int __real_rename(const char *from, const char *to);
int __wrap_rename(const char *from, const char *to) {
    if (fail_alloc_save && strstr(to, "/alloc.json")) { errno = EIO; return -1; }
    return __real_rename(from, to);
}

static void t_alloc(void) {
    char path[512], alloc[512];
    snprintf(path, sizeof(path), "%s/hook.yaml", g_dir);
    snprintf(alloc, sizeof(alloc), "%s/alloc.json", g_etc);
    put("hook/plugin.json",
        "{\"schema\":1,\"id\":\"hook\",\"version\":\"1.2.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"resources\":{\"queues\":1}}");
    put("../hook.yaml", "version: 2\noutputs: {a: {kind: direct}}\n");
    if (plugin_reload(NULL)) exit(2);
    struct pal a;
    struct err e = {0};
    const char *bad[] = {
        "{", "{\"outputs\":[]}", "{\"outputs\":{\"x\":{\"mark_bits\":[32]}}}",
        "{\"outputs\":{\"x\":{\"queues\":[4400,\"bad\",4500]}}}"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        put("../etc/alloc.json", bad[i]);
        check("повреждённую выдачу нельзя считать пустой или сдвигать индексы", -1, pal_load(&a));
        pal_free(&a);
    }
    if (unlink(alloc) || mkdir(alloc, 0700)) exit(2);
    check("ошибка чтения alloc.json — отказ", -1, pal_load(&a));
    pal_free(&a);
    if (rmdir(alloc)) exit(2);
    fail_alloc_save = 1;
    int rc = spec_prepare(path, &e);
    fail_alloc_save = 0;
    check("отказ записи выдачи прерывает подготовку", 1, rc == -1 && strstr(e.msg, "alloc.json"));
    check("повторная подготовка после ошибки записи", 0, spec_prepare(path, &e));
    check("кэш не скрывает пропажу первой выдачи", 1, !pal_load(&a) && a.n == 1 &&
          !strcmp(a.e[0].owner, "plugin:hook") && a.e[0].qn == 1 && a.e[0].queues[0] == 4300);
    const struct plugin *pl = plugin_find("hook");
    char why[256];
    const char *bad_index[] = {"{queue0x0}", "{queue4294967296}", "{queuebad0}"};
    for (size_t i = 0; i < sizeof(bad_index) / sizeof(*bad_index); i++) {
        char *val = plugin_subst(pl, NULL, bad_index[i], why, sizeof(why));
        check(bad_index[i], 1, val == NULL);
        free(val);
    }
    char *val = plugin_subst(pl, NULL, "{queue0}", why, sizeof(why));
    check("номер очереди из выдачи", 1, val && !strcmp(val, "4300"));
    free(val);
    struct stat st;
    if (stat(alloc, &st) || !a.n || !a.e[0].qn) exit(2);
    struct timespec ts[2] = {st.st_atim, st.st_mtim};
    a.e[0].queues[0]++;
    if (pal_save(&a) || utimensat(AT_FDCWD, alloc, ts, 0)) exit(2);
    val = plugin_subst(pl, NULL, "{queue0}", why, sizeof(why));
    check("замена alloc.json того же размера и времени", 1, val && !strcmp(val, "4301"));
    free(val);
    pal_free(&a);
}

static void t_prepare_dir(void) {
    put("hook/plugin.json",
        "{\"id\":\"hook\",\"version\":\"1.3.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"steer\":{\"kinds\":[{\"name\":\"testcheck\",\"keys\":\"schema.json\","
        "\"check\":{\"prog\":\"bin/check\"}}]}}");
    put("hook/schema.json",
        "{\"properties\":{\"file\":{\"type\":\"string\",\"x-path\":\"etc\"}}}");
    put("hook/bin/check", "#!/bin/sh\ncase $(cat) in */two/file*) echo 'другой файл' >&2; exit 2;; esac\nexit 0\n");
    if (plugin_reload(NULL)) exit(2);
    const char *txt = "version: 2\noutputs: {a: {kind: testcheck, file: file}}\n";
    put("../one/spec.yaml", txt);
    put("../two/spec.yaml", txt);
    struct err e = {0};
    char path[512];
    snprintf(path, sizeof(path), "%s/one/spec.yaml", g_dir);
    check("подготовка с относительным путём", 0, spec_prepare(path, &e));
    snprintf(path, sizeof(path), "%s/two/spec.yaml", g_dir);
    int rc = spec_prepare(path, &e);
    check("в другом каталоге проверяем заново", 1, rc == -1 && strstr(e.msg, "другой файл"));
    if (!strstr(e.msg, "другой файл")) printf("rc=%d %s %s\n", rc, e.code, e.msg);
}

/* При переполнении удвоение ёмкости зацикливалось, а сложение длины
 * и завершающего нуля могло оставить запись без выделенного буфера. */
static int buffer_limit(void *arg) {
    struct sbuf b = {0};
    sb_put(&b, "x", *(size_t *)arg);
    free(b.p);
    return b.oom ? 0 : -1;
}

static int n_rules, fail_rule;
void __real_plugin_node_json(struct sbuf *, const struct ynode *);
void __wrap_plugin_node_json(struct sbuf *b, const struct ynode *n) {
    __real_plugin_node_json(b, n);
    if (ynode_get(n, "to") && ++n_rules == fail_rule) b->oom = 1;
}

static void t_pre_apply(void) {
    put("hook/plugin.json",
        "{\"id\":\"hook\",\"version\":\"1.4.0\",\"compat\":{\"steer-api\":\"^1.0\"},"
        "\"steer\":{\"hooks\":{\"pre_apply\":{\"prog\":\"bin/check\"}}}}");
    put("hook/bin/check", "#!/bin/sh\ncat\n");
    if (plugin_reload(NULL)) exit(2);
    char path[512];
    snprintf(path, sizeof(path), "%s/pre.yaml", g_dir);
    FILE *f = fopen(path, "w");
    if (!f) exit(2);
    fputs("version: 2\noutputs: {a: {kind: direct}}\nrules:\n", f);
    for (int i = 0; i < 200; i++) fprintf(f, "  - {name: r%d, out: a, to: all}\n", i);
    fclose(f);
    struct err e = {0};
    n_rules = 0;
    fail_rule = 1;
    int rc = spec_prepare(path, &e);
    check("ошибка сравнения правил не меняет владельца", 1, rc == -1 && !strcmp(e.code, "spec.no_memory"));
    f = fopen(path, "a");
    if (!f) exit(2);
    fputs("# отдельный ключ кэша для замера\n", f);
    fclose(f);
    n_rules = fail_rule = 0;
    rc = spec_prepare(path, &e);
    if (rc) printf("rc=%d %s %s\n", rc, e.code, e.msg);
    check("сравнение правил pre_apply", 0, rc);
    check("по одной сериализации каждого старого и нового правила", 400, n_rules);
    char *report = NULL;
    check("неизменённые правила не принадлежат плагину", 1,
          !spec_prepare_report(path, &report) && report && strstr(report, "\"pre_apply\":[]"));
    free(report);
}

static void compat_plugin(const char *id, const char *range) {
    char rel[128], text[512];
    snprintf(rel, sizeof(rel), "%s/plugin.json", id);
    snprintf(text, sizeof(text),
             "{\"schema\":1,\"id\":\"%s\",\"version\":\"1.0.0\",\"compat\":{\"steer-api\":\"%s\"},"
             "\"steer\":{\"kinds\":[{\"name\":\"k-%s\",\"caps\":[\"mark\"]}]}}", id, range, id);
    put(rel, text);
}

static const char *why_of(const char *id) {
    const struct plugin *p = plugin_find(id);
    return p ? (p->why ? p->why : "") : "(нет плагина)";
}

static int load(const char *name, const char *text, struct spec *sp, char *msg, size_t n) {
    char path[600];
    snprintf(path, sizeof(path), "%s/%s", g_dir, name);        /* вне каталога плагинов: время его не меняется */
    FILE *f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
    struct err e = {0};
    int rc = load_spec(path, sp, &e);
    snprintf(msg, n, "%s", e.msg);
    return rc;
}

int main(void) {
    char tmpl[] = "/tmp/pluginmodel.XXXXXX";
    if (!mkdtemp(tmpl)) { perror("mkdtemp"); return 2; }
    snprintf(g_dir, sizeof(g_dir), "%s", tmpl);
    snprintf(g_root, sizeof(g_root), "%s/plugins", tmpl);
    snprintf(g_etc, sizeof(g_etc), "%s/etc", tmpl);
    snprintf(g_st, sizeof(g_st), "%s/st", tmpl);
    mkdir(g_root, 0755);
    mkdir(g_etc, 0755);
    mkdir(g_st, 0755);
    setenv("STEER_PLUGINS_ROOT", g_root, 1);
    setenv("STEER_PLUGINS_ETC", g_etc, 1);
    steer_set_state_dir(g_st);

    plugin_reload(NULL);
    check("не хватило памяти на узел схемы — отказ без падения", 1,
          memcap_run(schema_oom, NULL, 64, 15) >= 0);
    /* ---- совместимость ---- */
    compat_plugin("c-caret", "^1.0");
    compat_plugin("c-tilde", "~1.7");
    compat_plugin("c-ge", ">=1.0 <2");
    compat_plugin("c-or", "^2.0 || ^1.0");
    compat_plugin("c-exact", "1.7");
    compat_plugin("c-newer", "^1.8");
    compat_plugin("c-major", "^2.0");
    compat_plugin("c-lt", "<1.0");
    compat_plugin("c-zero", "^0.9");
    compat_plugin("c-junk", "abc");
    compat_plugin("c-big", "<9999999999999999999999999999");
    plugin_reload(NULL);
    check("переполнение компонента версии", 0, plugin_find("c-big")->enabled);
    check("^1.0 — совместим с steer-api 1.7", 1, plugin_find("c-caret")->enabled);
    check("~1.7 — совместим", 1, plugin_find("c-tilde")->enabled);
    check(">=1.0 <2 — совместим", 1, plugin_find("c-ge")->enabled);
    check("^2.0 || ^1.0 — совместим", 1, plugin_find("c-or")->enabled);
    check("1.7 — совместим", 1, plugin_find("c-exact")->enabled);
    check("^1.8 — не совместим (ядро 1.7)", 0, plugin_find("c-newer")->enabled);
    check_str("  причина называет числа", "c-newer 1.0.0 требует steer-api ^1.8, у ядра 1.7", why_of("c-newer"));
    check("^2.0 — не совместим", 0, plugin_find("c-major")->enabled);
    check("<1.0 — не совместим", 0, plugin_find("c-lt")->enabled);
    check("^0.9 — не совместим", 0, plugin_find("c-zero")->enabled);
    check("диапазон не разобран — плагин выключен", 0, plugin_find("c-junk")->enabled);
    check_str("  причина — «диапазон не разобран»", "compat.steer-api: «abc» — диапазон не разобран", why_of("c-junk"));
    check("вид выключенного плагина не регистрируется", 1, plugin_kind_find("k-c-newer") == NULL);
    check("вид включённого — регистрируется", 1, plugin_kind_find("k-c-caret") != NULL);
    char buf[256];
    const char *id = NULL;
    check("отказ про вид выключенного плагина называет его", 1,
          plugin_kind_why("k-c-newer", buf, sizeof(buf), &id) != NULL && id && !strcmp(id, "c-newer"));
    check("вид, которого нет ни у кого, — без причины (неизвестный kind)", 1,
          plugin_kind_why("nosuchkind", buf, sizeof(buf), &id) == NULL);
    /* Имя плагина для вида — из индекса семени (provides.kinds), а без семени — из таблицы видов официальных
     * плагинов, собранной вместе с ядром (src/kinds/offkinds.h): на роутере без семени или с плагином из другого
     * репозитория (tgws) отказ всё равно называет, что поставить, а не «неизвестный kind». */
    id = NULL;
    check("нет семени — плагин назван по таблице официальных видов", 1,
          plugin_kind_why("tunnel:vless", buf, sizeof(buf), &id) != NULL && id && !strcmp(id, "vless"));
    put("../seed/index.json", "{\"plugins\":{\"vless\":{\"versions\":[{\"version\":\"2.1.0\","
        "\"provides\":{\"kinds\":[\"tunnel:vless\"]}}]}}}");
    char seed[300];
    snprintf(seed, sizeof(seed), "%s/../seed", g_root);
    setenv("STEER_PLUGIN_SEED", seed, 1);
    const char *nw = plugin_kind_why("tunnel:vless", buf, sizeof(buf), &id);
    check_str("нужен плагин — по семени", "нужен плагин vless — поставить", nw ? nw : "(нет)");
    check_str("  и плагин назван", "vless", id ? id : "(нет)");
    unsetenv("STEER_PLUGIN_SEED");

    /* ---- вид с помощником ---- */
    put("hp/plugin.json",
        "{\"schema\":1,\"id\":\"hp\",\"version\":\"3.1.4\",\"compat\":{\"steer-api\":\"^1.5\"},"
        "\"steer\":{\"settings\":\"restart\",\"commands\":[{\"name\":\"hp-cmd\",\"prog\":\"bin/c\"}],"
        "\"services\":[{\"name\":\"hp-svc\",\"prog\":\"bin/s\"}],"
        "\"kinds\":[{\"name\":\"hpkind\",\"keys\":\"kinds/hp.schema.json\",\"paths\":true,"
        "\"caps\":[\"device\",\"mark\",\"ctmark\",\"over\"],"
        "\"helper\":{\"prog\":\"bin/h\",\"cmd\":\"hphelper\",\"argv\":[\"run\",\"{out}\",\"--conf\",\"{conf}\",\"--x\",\"{{lit}}\"],"
        "\"env\":{\"HP_MODE\":\"fast\"}}}]}}");
    put("hp/kinds/hp.schema.json",
        "{\"type\":\"object\",\"properties\":{\"token\":{\"type\":\"string\"}},\"required\":[\"token\"],"
        "\"additionalProperties\":false}");
    plugin_reload(NULL);
    const struct plugin_kind *pk = plugin_kind_find("hpkind");
    check("вид hpkind зарегистрирован", 1, pk != NULL);
    check("  caps из манифеста", KC_DEVICE | KC_MARK | KC_CTMARK | KC_OVER, pk ? (long)pk->caps : -1);
    check("  у записи вида плагин назван", 1, pk && pk->ops.plugin == pk);
    check_str("  запись kind_ops называется как вид", "hpkind", pk ? pk->ops.name : "");

    struct spec sp;
    memset(&sp, 0, sizeof(sp));
    char msg[1024];
    check("спека с видом плагина принята", 0,
          load("s1.yaml", "version: 2\noutputs:\n  base: { kind: interface, device: wg9 }\n  h1: { kind: hpkind, token: aaa, over: base }\n", &sp, msg, sizeof(msg)));
    if (unit_fail) printf("%s\n", msg);
    struct output *o = out_by_name(&sp, "h1");
    check("выход разобран и знает свой вид", 1, o && out_plugin_kind(o) == pk);
    check_str("  ключи вида — по схеме", "{\"token\":\"aaa\"}", o && out_plugin_keys(o) ? out_plugin_keys(o) : "");
    FILE *sink = fopen("/dev/null", "w");
    if (!sink) exit(2);
    struct err pe = {0};
    fail_names = 1;
    int prc = spec_print_v2(sink, &sp, &pe);
    check("не запомнили занятое имя — отказ печати", 1, !fail_names && prc == -1 && pe.msg[0]);
    /* За шестью таблицами печати идёт документ с ключами помощника. */
    memset(&pe, 0, sizeof(pe));
    alloc_no = 7;
    prc = spec_print_v2(sink, &sp, &pe);
    check("не прочитали ключи плагина — отказ печати", 1, !alloc_no && prc == -1 && pe.msg[0]);
    alloc_no = 0;
    fclose(sink);
    check("  владельца нет (выход человека)", 0, o && out_owned_by(o, NULL, NULL));
    check("  вид доступен", 1, o && out_unavail(o) == NULL);
    struct kind_helper h = { .sig = KIND_SIG_INIT };
    check("помощник выхода есть", 0, o ? kind_of(o)->helper(&sp, o, &h) : -1);
    char want[600];
    snprintf(want, sizeof(want), "%s/hp/bin/h", g_root);
    check_str("  программа — полный путь в каталоге плагина", want, h.prog ? h.prog : "");
    check_str("  имя помощника из манифеста", "hphelper", h.cmd ? h.cmd : "");
    check_str("  плагин назван", "hp", h.plugin ? h.plugin : "");
    check("  argv: шесть слов", 6, (long)h.arg_n);
    check_str("  argv[0]", "run", h.arg_n > 0 ? h.arg[0] : "");
    check_str("  {out} раскрыт", "h1", h.arg_n > 1 ? h.arg[1] : "");
    snprintf(want, sizeof(want), "%s/plugin/hp/h1.json", g_st);
    check_str("  {conf} — файл выхода в каталоге состояния", want, h.arg_n > 3 ? h.arg[3] : "");
    check_str("  conf_path совпадает", want, h.conf_path ? h.conf_path : "");
    check_str("  {{lit}} — буквальные скобки", "{lit}", h.arg_n > 5 ? h.arg[5] : "");
    check("  окружение из манифеста", 1, h.env_n == 1 && !strcmp(h.env[0], "HP_MODE=fast"));
    unsigned long long sig1 = h.sig;
    kind_helper_free(&h);
    h = (struct kind_helper){ .sig = KIND_SIG_INIT };
    kind_of(o)->helper(&sp, o, &h);
    check("подпись помощника: те же ключи — та же подпись", 1, h.sig == sig1);
    check("  paths из манифеста — у помощника", 1, h.paths == 1);
    kind_helper_free(&h);
    /* steer.settings: "restart" (steer-api 1.4) — settings.json плагина в подписи: появился, переписан,
     * убран — подпись другая; тот же текст — та же. */
    {
        char sd[400], sf[500];
        snprintf(sd, sizeof(sd), "%s/conf", g_etc);
        mkdir(sd, 0755);
        snprintf(sd, sizeof(sd), "%s/conf/hp", g_etc);
        mkdir(sd, 0755);
        snprintf(sf, sizeof(sf), "%s/settings.json", sd);
        unsigned long long s[3];
        const char *txt[2] = { "{\"a\":1}\n", "{\"a\":2}\n" };
        for (int i = 0; i < 2; i++) {
            FILE *f = fopen(sf, "w");
            fputs(txt[i], f);
            fclose(f);
            h = (struct kind_helper){ .sig = KIND_SIG_INIT };
            kind_of(o)->helper(&sp, o, &h);
            s[i] = h.sig;
            kind_helper_free(&h);
        }
        unlink(sf);
        h = (struct kind_helper){ .sig = KIND_SIG_INIT };
        kind_of(o)->helper(&sp, o, &h);
        s[2] = h.sig;
        kind_helper_free(&h);
        check("настройки плагина появились — подпись другая", 1, s[0] != sig1);
        check("  переписаны — другая", 1, s[1] != s[0]);
        check("  убраны — снова прежняя", 1, s[2] == sig1);
    }

    /* {conf} */
    char *cj = plugin_conf_json(&sp, o, pk);
    check("{conf} собран", 1, cj != NULL);
    if (cj) {
        check("  api ядра", 1, strstr(cj, "\"api\":\"" STEER_API_VERSION "\"") != NULL);
        check("  плагин и версия", 1, strstr(cj, "\"plugin\":{\"id\":\"hp\",\"version\":\"3.1.4\"}") != NULL);
        check("  вид и ключи", 1, strstr(cj, "\"kind\":\"hpkind\",\"keys\":{\"token\":\"aaa\"}") != NULL);
        check("  устройство выведено из имени", 1, strstr(cj, "\"device\":\"h1\"") != NULL);
        check("  подложка — выход base с его меткой", 1, strstr(cj, "\"over\":{\"name\":\"base\"") != NULL);
        check("  метка сокетов обязательна при over", 1, strstr(cj, "\"sock_mark_required\":true") != NULL);
        check("  каталоги", 1, strstr(cj, "\"paths\":{\"etc\":") != NULL);
        free(cj);
    }
    check("plugin_conf_write пишет файл", 0, plugin_conf_write(&sp, o));
    snprintf(want, sizeof(want), "%s/plugin/hp/h1.json", g_st);
    struct stat st;
    check("  файл на месте, права 0600", 1, stat(want, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* другие ключи — другая подпись */
    struct spec sp2;
    memset(&sp2, 0, sizeof(sp2));
    check("вторая спека принята", 0,
          load("s2.yaml", "version: 2\noutputs:\n  base: { kind: interface, device: wg9 }\n  h1: { kind: hpkind, token: bbb, over: base }\n", &sp2, msg, sizeof(msg)));
    struct output *o2 = out_by_name(&sp2, "h1");
    struct kind_helper h2 = { .sig = KIND_SIG_INIT };
    if (o2) kind_of(o2)->helper(&sp2, o2, &h2);
    check("подпись помощника: другой token — другая подпись", 1, h2.sig != sig1);
    kind_helper_free(&h2);

    /* ---- смена плагина на диске подхватывается plugin_refresh ---- */
    check("реестр не менялся — plugin_refresh ничего не делает", 0, plugin_refresh());
    sleep(1);                                       /* время каталога — в секундах файловой системы */
    compat_plugin("c-late", "^1.0");
    check("появился новый каталог — реестр перечитан", 1, plugin_refresh());
    check("  и новый плагин в нём", 1, plugin_find("c-late") != NULL);
    check("  а прежний вид по-прежнему на месте", 1, plugin_kind_find("hpkind") != NULL);

    /* Текущие запросы и более старая спека sp уже относятся к разным поколениям. */
    const struct plugin *hp = plugin_find("hp");
    const struct plugin_cmd *cmd0 = plugin_cmd_find("hp-cmd");
    const struct plugin_svc *svc0 = plugin_svc_at(0);
    size_t packages = plugin_n(), kinds = plugin_kinds_n();
    const struct plugin *old_pl[packages];
    const struct kind_ops *old_kind[kinds];
    for (size_t i = 0; i < packages; i++) old_pl[i] = plugin_at(i);
    for (size_t i = 0; i < kinds; i++) old_kind[i] = plugin_kind_ops_at(i);
    put("../etc/state.json", "{\"plugins\":{\"c-ge\":{\"enabled\":true},\"c-late\":{\"enabled\":true},"
                            "\"hp\":{\"enabled\":false,\"why\":\"paused\"}}}");
    fail_growth = 1;
    int rc = plugin_refresh();
    printf("refresh fault: rc=%d hits=%d packages=%zu/%zu kinds=%zu/%zu\n",
           rc, hits, plugin_n(), packages, plugin_kinds_n(), kinds);
    check("отказ перестроения не объявлен перечитыванием", -1, rc);
    check("инъекция сработала", 1, hits);
    check("карта пакетов не заменилась префиксом кандидата", packages, plugin_n());
    check("все виды на месте", kinds, plugin_kinds_n());
    int same = 1;
    for (size_t i = 0; i < packages; i++)
        if (plugin_at(i) != old_pl[i] || plugin_find(old_pl[i]->id) != old_pl[i]) same = 0;
    for (size_t i = 0; i < kinds; i++)
        if (plugin_kind_ops_at(i) != old_kind[i] || plugin_kind_find(old_kind[i]->name) != old_kind[i]->plugin) same = 0;
    check("перечисление и поиск сохранили каждый пакет и вид", 1, same);
    check("поиск по-прежнему возвращает старые адреса", 1,
          hp && plugin_find("hp") == hp && cmd0 && plugin_cmd_find("hp-cmd") == cmd0 &&
          svc0 && plugin_svc_at(0) == svc0 && plugin_kind_find("hpkind") == hp->kind[0]);
    rc = plugin_refresh();  /* ни одного изменения на диске после отказа */
    printf("refresh retry: rc=%d packages=%zu kinds=%zu\n", rc, plugin_n(), plugin_kinds_n());
    check("повтор на той же отметке публикует кандидата", 1, rc);
    check("опубликованы все записи пакетов", packages, plugin_n());
    check("индекс содержит ровно два разрешённых вида по порядку", 1, plugin_kinds_n() == 2 &&
          !strcmp(plugin_kind_ops_at(0)->name, "k-c-ge") && !strcmp(plugin_kind_ops_at(1)->name, "k-c-late"));
    check_str("отключение пакета — нормальный результат", "paused", why_of("hp"));
    check("выключенные команды и службы не видны", 1, !plugin_cmd_find("hp-cmd") && !plugin_svc_n());
    check("повтор после публикации ничего не меняет", 0, plugin_refresh());
    check("старые команда и служба сохраняют владельца", 1,
          cmd0 && svc0 && cmd0->owner == hp && svc0->owner == hp && hp->enabled &&
          !strcmp(cmd0->name, "hp-cmd") && !strcmp(svc0->name, "hp-svc"));
    check("ранее разобранная спека сохраняет kind_ops и данные своего поколения", 1,
          o && pk && out_plugin_kind(o) == pk && kind_of(o) == &pk->ops && pk->ops.plugin == pk &&
          pk->owner->enabled && !strcmp(pk->owner->version, "3.1.4") && pk->schema);
    /* Принудительный reload может быть нужен даже при прежней отметке. */
    fail_growth = 1;
    check("явный reload сообщает ошибку", -1, plugin_reload(NULL));
    check("повтор после явного отказа", 1, plugin_refresh());
    check("после исправного повтора отметка принята", 0, plugin_refresh());

    char state[400], saved[400];
    snprintf(state, sizeof(state), "%s/state.json", g_etc);
    snprintf(saved, sizeof(saved), "%s/state.saved", g_etc);
    if (rename(state, saved)) { perror(state); return 2; }
    const struct plugin *last_hp = plugin_find("hp");
    const struct plugin_kind *last_ge = plugin_kind_find("k-c-ge"), *last_late = plugin_kind_find("k-c-late");
    const char *bad_states[] = { "{\"plugins\":", "", "[]", "{\"schema\":1}", "{\"plugins\":[]}", "{\"schema\":2,\"plugins\":{}}",
                                 "{\"plugins\":{\"hp\":null}}", "{\"plugins\":{\"hp\":{\"enabled\":\"no\"}}}" };
    for (size_t i = 0; i < sizeof(bad_states) / sizeof(bad_states[0]); i++) {
        put("../etc/state.json", bad_states[i]);
        rc = plugin_refresh();
        if (!i) printf("truncated state: rc=%d kinds=%zu same=%d\n", rc, plugin_kinds_n(), plugin_find("hp") == last_hp);
        check("непригодная политика сохраняет прежние виды и адреса", 1,
              rc == -1 && plugin_n() == packages && plugin_kinds_n() == 2 && plugin_find("hp") == last_hp &&
              plugin_kind_find("k-c-ge") == last_ge && plugin_kind_find("k-c-late") == last_late);
    }
    /* На Linux чтение каталога даёт EISDIR даже под root; chmod 000 под root ненадёжен. */
    if (unlink(state) || mkdir(state, 0700)) { perror(state); return 2; }
    rc = plugin_refresh();
    printf("unreadable state: rc=%d kinds=%zu same=%d\n", rc, plugin_kinds_n(), plugin_find("hp") == last_hp);
    check("ошибка чтения не открывает ручную раскладку", 1,
          rc == -1 && plugin_find("hp") == last_hp && plugin_kinds_n() == 2 && !plugin_kind_find("hpkind"));
    check("пока чтение не исправилось, повтор тоже отказывает", -1, plugin_refresh());
    if (rmdir(state) || rename(saved, state)) { perror(state); return 2; }
    check("первое исправное чтение даже с прежней отметкой публикует политику", 1,
          plugin_refresh() == 1 && plugin_find("hp") != last_hp && plugin_kinds_n() == 2 &&
          plugin_kind_find("k-c-ge") && plugin_kind_find("k-c-late") && !plugin_cmd_find("hp-cmd"));
    check("повтор без изменений", 0, plugin_refresh());
    put("../etc/state.json", "{\"schema\":1,\"plugins\":{}}\n");
    check("пустой реестр менеджера оставляет все пакеты выключенными", 1,
          plugin_refresh() == 1 && plugin_n() == packages && !plugin_kinds_n() && !plugin_cmd_find("hp-cmd"));
    if (unlink(state)) { perror(state); return 2; }
    check("только отсутствие политики возвращает ручную раскладку", 1,
          plugin_refresh() == 1 && plugin_kinds_n() == kinds && plugin_kind_find("hpkind") && plugin_cmd_find("hp-cmd"));
    last_hp = plugin_find("hp");
    if (symlink("missing-target", state)) { perror(state); return 2; }
    check("висячая ссылка не совпадает с отметкой отсутствующего файла", 1,
          plugin_refresh() == -1 && plugin_find("hp") == last_hp);
    if (unlink(state)) { perror(state); return 2; }
    put("../etc/state.json", "{\"schema\":1,\"plugins\":{\"c-ge\":{\"enabled\":true},\"c-late\":{\"enabled\":true}},\"system_ours\":[]}");
    check("непустая политика после ручной раскладки", 1,
          plugin_refresh() == 1 && plugin_kinds_n() == 2 && plugin_kind_find("k-c-ge") && plugin_kind_find("k-c-late"));

    /* Удаление пакета (менеджер уносит каталог целиком) — исправное перечитывание. */
    char late[400], removed[400];
    snprintf(late, sizeof(late), "%s/c-late", g_root);
    snprintf(removed, sizeof(removed), "%s/removed", g_dir);
    check("каталог убран из реестра", 0, rename(late, removed));
    check("удалённый пакет не мешает перечитать реестр", 1, plugin_refresh());
    check("исчезли только удалённый пакет и его вид", 1,
          plugin_n() == packages - 1 && !plugin_find("c-late") && !plugin_kind_find("k-c-late") &&
          plugin_kinds_n() == 1 && plugin_kind_find("k-c-ge"));

    spec_release(&sp);
    spec_release(&sp2);
    if (unlink(state)) return 2;
    t_hook();
    t_expand_name();
    t_alloc();
    t_nft();
    t_schema();
    t_prepare_dir();
    t_pre_apply();
    size_t limit = SIZE_MAX / 2 + 1;
    check("удвоение ёмкости буфера", 1, memcap_run(buffer_limit, &limit, 8, 2) >= 0);
    limit = SIZE_MAX;
    check("байт для нуля сверх SIZE_MAX", 1, memcap_run(buffer_limit, &limit, 8, 2) >= 0);
    check("массовая выдача очередей без повторных обходов", 1, memcap_run(many_queues, NULL, 16, 3) >= 0);
    char cmd[400];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpl);
    if (system(cmd) != 0) {}
    return unit_done("pluginmodel");
}
