/* Стенд формата событий помощников (src/lib/evline.h): запись в трубу, разбор обратно,
 * выключенность без STEER_EVENT_FD, потеря на полной трубе без блокировки и экранирование
 * строки why. Каждый сценарий — В ДОЧЕРНЕМ ПРОЦЕССЕ: evline_open() запоминает решение один
 * раз на весь процесс (g_fd), и внутри одного бинарника проверить и «нет переменной», и
 * «переменная есть», и «труба полна» можно только так же, как это происходит по-настоящему —
 * заново запущенным процессом с новым окружением. Родитель ничего не проверяет ВНУТРИ
 * потомка (unit_pass/unit_fail — статика процесса, потомку и родителю разные копии); он только
 * смотрит, что осталось в трубе, и это единственное наблюдаемое поведение, которое контракт
 * обещает читателю на другом конце.
 *
 * Пишущий конец трубы наследуется через fork() как обычный дескриптор: сравнивается не то,
 * умеет ли ребёнок ПОЛУЧИТЬ дескриптор (это делает демон — не наша забота здесь), а то, что
 * evline_open() слушается ИМЕННО переменной окружения, а не самого факта, что дескриптор
 * открыт и наследуется. */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "evline.h"
#include "unit.h"

/* Забирает всё, что накопилось в трубе ПРЯМО СЕЙЧАС, не дожидаясь EOF (пишущий конец у нас
 * часто остаётся открытым и после потомка — закрывать его нельзя, иначе следующий сценарий
 * не смог бы писать в ту же трубу). poll с недолгим сроком: если событие пишется, оно уже
 * там к моменту, когда потомок завершился (обычный fork+exit, а не что-то асинхронное). */
static size_t drain(int fd, char *buf, size_t cap) {
    size_t n = 0;
    for (;;) {
        struct pollfd p = { fd, POLLIN, 0 };
        int pr = poll(&p, 1, 200);
        if (pr <= 0 || !(p.revents & POLLIN)) break;
        if (n + 1 >= cap) break;
        ssize_t r = read(fd, buf + n, cap - n - 1);
        if (r <= 0) break;
        n += (size_t)r;
    }
    buf[n] = 0;
    return n;
}

/* Запускает fn(arg) в отдельном процессе и ждёт его — С ПОТОЛКОМ. Потомок, который завис,
 * сам по себе провал: «неблокирующая труба» — это утверждение именно про то, что процесс
 * ВЕРНЁТСЯ, а не про то, что он вернётся и при этом ничего не запишет. */
static int run_child(void (*fn)(int), int arg) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        fn(arg);
        _exit(0);
    }
    time_t deadline = time(NULL) + 3;
    for (;;) {
        int status = 0;
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
        if (time(NULL) >= deadline) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            return -1;               /* потомок висел — evline_emit заблокировался на трубе */
        }
        usleep(10000);
    }
}

/* ---- сценарий 1: без STEER_EVENT_FD — молчание, даже если дескриптор открыт и унаследован */

static void child_no_env(int wfd) {
    (void)wfd;
    unsetenv("STEER_EVENT_FD");
    evline_emit("up", (const char *)NULL);
}

/* ---- сценарий 2: переменная есть, но негодная — тоже молчание */

static void child_bad_negative(int wfd) {
    (void)wfd;
    setenv("STEER_EVENT_FD", "-5", 1);
    evline_emit("up", (const char *)NULL);
}
static void child_bad_text(int wfd) {
    (void)wfd;
    setenv("STEER_EVENT_FD", "не число", 1);
    evline_emit("up", (const char *)NULL);
}
static void child_bad_closed(int wfd) {
    (void)wfd;
    setenv("STEER_EVENT_FD", "999", 1);   /* такого дескриптора в чистом процессе нет */
    evline_emit("up", (const char *)NULL);
}

/* ---- сценарий 3: труба открыта по-настоящему — запись и разбор дают то же событие */

static int interrupt_fd = -1;
ssize_t __real_write(int fd, const void *buf, size_t n);
ssize_t __wrap_write(int fd, const void *buf, size_t n) {
    if (fd == interrupt_fd) { interrupt_fd = -1; errno = EINTR; return -1; }
    return __real_write(fd, buf, n);
}

static const char why_text[] = "сервер \"замолчал\" — é🚀";
/* Невалидный старт, продолжение, overlong, UTF-8 суррогата, > U+10FFFF,
 * разрыв перед валидной буквой и оборванный в конце четырёхбайтовый знак. */
static const char mixed[] = "\n\\\x7f\xff\x80\xc0\xaf\xe0\x9f\x80\xed\xa0\x80"
                            "\xf4\x90\x80\x80\xe2" "я" "\xf0\x9f\x9a";
static void child_roundtrip(int wfd) {
    char envbuf[16];
    snprintf(envbuf, sizeof envbuf, "%d", wfd);
    setenv("STEER_EVENT_FD", envbuf, 1);
    evline_emit("down", "why", EVLINE_STR, why_text,
                "байты", EVLINE_STR, mixed, "n", EVLINE_INT, 3L, (const char *)NULL);
}

/* ---- сценарий 5: длинное событие (список узлов пула) — выше прежних 480 байт, до PIPE_BUF */

static char g_nodes[EVLINE_LINE_MAX + 1];
static void child_long(int wfd) {
    char envbuf[16];
    snprintf(envbuf, sizeof envbuf, "%d", wfd);
    setenv("STEER_EVENT_FD", envbuf, 1);
    evline_emit("active", "nodes", EVLINE_STR, g_nodes, (const char *)NULL);
}

/* ---- сценарий 4: труба полна — запись теряется, потомок не виснет */

static void child_full_pipe(int wfd) {
    char envbuf[16];
    snprintf(envbuf, sizeof envbuf, "%d", wfd);
    setenv("STEER_EVENT_FD", envbuf, 1);
    evline_emit("up", (const char *)NULL);
}

static void child_interrupted(int wfd) {
    interrupt_fd = wfd;
    child_full_pipe(wfd);
}

int main(void) {
    {
        int p[2];
        if (pipe(p)) return 1;
        run_child(child_interrupted, p[1]);
        close(p[1]);
        char line[64];
        drain(p[0], line, sizeof line);
        check_str("запись после сигнала ровно один раз", "{\"ev\":\"up\"}\n", line);
        close(p[0]);
    }
    /* Сценарий 1. */
    {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); return 1; }
        run_child(child_no_env, p[1]);
        char buf[512];
        size_t n = drain(p[0], buf, sizeof buf);
        check("без STEER_EVENT_FD событие не уходит (дескриптор всё равно открыт)", 0, (long)n);
        close(p[0]); close(p[1]);
    }

    /* Сценарий 2, три негодных значения переменной. */
    {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); return 1; }
        run_child(child_bad_negative, p[1]);
        char buf[512];
        size_t n = drain(p[0], buf, sizeof buf);
        check("STEER_EVENT_FD=-5 — выключено", 0, (long)n);
        close(p[0]); close(p[1]);
    }
    {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); return 1; }
        run_child(child_bad_text, p[1]);
        char buf[512];
        size_t n = drain(p[0], buf, sizeof buf);
        check("STEER_EVENT_FD=не число — выключено", 0, (long)n);
        close(p[0]); close(p[1]);
    }
    {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); return 1; }
        run_child(child_bad_closed, p[1]);
        char buf[512];
        size_t n = drain(p[0], buf, sizeof buf);
        check("STEER_EVENT_FD=999 (нет такого) — выключено", 0, (long)n);
        close(p[0]); close(p[1]);
    }

    /* Сценарий 3: запись и разбор. */
    {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); return 1; }
        check("потомок записал событие", 0, run_child(child_roundtrip, p[1]));
        char buf[512];
        size_t n = drain(p[0], buf, sizeof buf);
        check("событие с трубой ушло", 1, n > 0 ? 1 : 0);

        /* Одного roundtrip недостаточно: свой читатель обращал побайтовое \u00xx,
         * а в обычном JSON те же escape означают отдельные кодовые точки. */
        check_str("на проводе — текст UTF-8, негодные байты экранированы по одному",
                  "{\"ev\":\"down\",\"why\":\"сервер \\\"замолчал\\\" — é🚀\","
                  "\"байты\":\"\\u000a\\\\\\u007f\\u00ff\\u0080\\u00c0\\u00af\\u00e0\\u009f\\u0080"
                  "\\u00ed\\u00a0\\u0080\\u00f4\\u0090\\u0080\\u0080\\u00e2я\\u00f0\\u009f\\u009a\","
                  "\"n\":3}\n", buf);

        struct evline e;
        char *nl = strchr(buf, '\n');
        if (nl) *nl = 0;
        int rc = evline_parse(buf, &e);
        check("evline_parse разобрал строку", 0, rc);
        check_str("ev — \"down\"", "down", e.ev ? e.ev : "(нет)");
        const char *why = evline_str(&e, "why");
        check_str("why дошёл ПОБАЙТОВО, кавычка и не-ASCII восстановлены",
                  why_text, why ? why : "(нет поля)");
        const char *bytes = evline_str(&e, "байты");
        check_str("включая некорректные байты и оборванный хвост", mixed, bytes ? bytes : "(нет)");
        long nval = -1;
        int has_n = evline_int(&e, "n", &nval);
        check("поле n нашлось", 1, has_n);
        check("поле n — число 3", 3, nval);
        evline_free(&e);
        check("событие старого писателя разобрано", 0,
              evline_parse("{\"ev\":\"down\",\"why\":\"\\u00d1\\u0081\\u00ff\"}", &e));
        why = evline_str(&e, "why");
        check_str("старые \\u00xx по-прежнему байты", "с\xff", why ? why : "(нет)");
        evline_free(&e);
        close(p[0]); close(p[1]);
    }

    /* Сценарий 4: труба полна. Пишущий конец переводится в неблокирующий режим здесь же —
     * ровно так evline_open() поступил бы сам, только на этот раз до фактического открытия
     * трубы помощником, чтобы заполнение не повисло у СТЕНДА. */
    {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); return 1; }
        int fl = fcntl(p[1], F_GETFL, 0);
        fcntl(p[1], F_SETFL, fl | O_NONBLOCK);
        size_t prefilled = 0;
        char junk[4096];
        memset(junk, 'X', sizeof junk);
        for (;;) {
            ssize_t w = write(p[1], junk, sizeof junk);
            if (w <= 0) break;
            prefilled += (size_t)w;
        }
        check("труба и правда заполнена (запись без места отказала)", 1,
              prefilled > 0 ? 1 : 0);

        time_t t0 = time(NULL);
        int rc = run_child(child_full_pipe, p[1]);
        time_t took = time(NULL) - t0;
        check("потомок на полной трубе не завис", 0, rc);
        check("потомок вернулся быстро (не ждал места в трубе)", 1, took < 2 ? 1 : 0);

        /* Читаем ВСЁ, что накопилось (наш мусор + возможную дописку), и сравниваем со
         * своим же мусором: событие потерялось молча — то есть новых байт не появилось. */
        char *all = malloc(prefilled + 4096);
        size_t got = 0;
        for (;;) {
            struct pollfd pf = { p[0], POLLIN, 0 };
            if (poll(&pf, 1, 100) <= 0 || !(pf.revents & POLLIN)) break;
            ssize_t r = read(p[0], all + got, prefilled + 4096 - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        check("на полной трубе новых байт не прибавилось (событие потеряно, не встало в очередь)",
              (long)prefilled, (long)got);
        free(all);
        close(p[0]); close(p[1]);
    }

    /* Сценарий 5: 1000 узлов в списке (~3,5 КиБ) — раньше событие терялось (480 байт), а разбор
     * резал значение на 200 байтах; теперь доходит целиком. Сверх PIPE_BUF — потеря целиком. */
    {
        int p[2];
        if (pipe(p) != 0) { perror("pipe"); return 1; }
        size_t o = 0;
        for (int i = 1; i <= 1000 && o < 3500; i++) o += (size_t)snprintf(g_nodes + o, sizeof g_nodes - o, "%s%d", i > 1 ? "," : "", i);
        run_child(child_long, p[1]);
        static char buf[EVLINE_LINE_MAX + 2];
        size_t n = drain(p[0], buf, sizeof buf);
        check("событие в 3 КиБ ушло целиком (прежний предел 480)", 1, n > 3000 ? 1 : 0);
        if (n) buf[n - 1] = 0;
        static struct evline e;
        check("длинное событие разобрано", 0, evline_parse(buf, &e));
        const char *nodes = evline_str(&e, "nodes");
        check_str("список узлов дошёл без обрезки", g_nodes, nodes ? nodes : "(нет)");
        evline_free(&e);
        /* Граница по длине на проводе, включая экранирование байта и конечный \n. */
        size_t pad = EVLINE_LINE_MAX - (sizeof("{\"ev\":\"active\",\"nodes\":\"🚀\\u00ff\"}\n") - 1);
        memset(g_nodes, '7', pad);
        strcpy(g_nodes + pad, "🚀\xff");
        check("потомок вернулся на границе", 0, run_child(child_long, p[1]));
        n = drain(p[0], buf, sizeof buf);
        check("ровно PIPE_BUF — вся строка с переводом строки", EVLINE_LINE_MAX, (long)n);
        check("хвост цел", 1, n && strstr(buf, "🚀\\u00ff\"}\n") != NULL);
        strcat(g_nodes, "7");
        check("потомок вернулся при переполнении", 0, run_child(child_long, p[1]));
        n = drain(p[0], buf, sizeof buf);
        check("PIPE_BUF+1 — ни одного байта в трубе", 0, (long)n);
        close(p[0]); close(p[1]);
    }

    /* Поля разбора без предела: двадцать полей и ключ длиннее шестнадцати знаков (прежде — шесть
     * полей, остальные молча отбрасывались, и ключ в 15 знаков). */
    {
        char line[1024];
        size_t o = (size_t)snprintf(line, sizeof line, "{\"ev\":\"plugin-long-event-name\"");
        for (int i = 0; i < 20; i++)
            o += (size_t)snprintf(line + o, sizeof line - o, ",\"field_with_long_key_%d\":%s", i,
                                  i % 2 ? "\"s\"" : "7");
        snprintf(line + o, sizeof line - o, "}");
        struct evline e;
        check("двадцать полей: событие разобрано", 0, evline_parse(line, &e));
        check_str("  длинное имя события цело", "plugin-long-event-name", e.ev);
        long v = 0;
        check("  двадцатое поле (строка) доступно", 1, evline_str(&e, "field_with_long_key_19") != NULL);
        check("  девятнадцатое (число) доступно", 1, evline_int(&e, "field_with_long_key_18", &v) && v == 7);
        evline_free(&e);
    }

    const char *bad[] = {
        "{\"ev\":\"up\",\"n\":9999999999999999999999}",
        "{\"ev\":\"up\",\"n\":+1}", "{\"ev\":\"up\",\"n\":01}",
        "{\"ev\":\"up\",}", "{\"ev\":\"up\"}{}", "{\"ev\":\"u\tp\"}",
        "{\"ev\":\"up\\u0000x\"}"
    };
    struct evline parsed;
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
        check(bad[i], -1, evline_parse(bad[i], &parsed));
        evline_free(&parsed);
    }
    check("перевод строки после события", 0, evline_parse("{\"ev\":\"up\",\"n\":-10}\r\n", &parsed));
    evline_free(&parsed);
    return unit_done("evmatch");
}
