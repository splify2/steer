/* Установление сокета до узла (src/proto/transport/trdial.c) по IPv4 и IPv6: прямой литерал,
 * имя только с AAAA, смешанный набор, адрес-победитель в кэше, scope id у link-local, UDP.
 * Issue splify2/steer#7: дозвон был зашит на AF_INET — узел по адресу IPv6 и по имени только
 * с AAAA не открывался вовсе («имя не разрешилось» у proxy-probe).
 *
 * РЕЗОЛВЕР ПОДМЕНЁН В САМОМ СТЕНДЕ: getaddrinfo, freeaddrinfo и connect определены здесь и
 * перекрывают libc для trdial.o (динамическая компоновка — символ исполняемого файла
 * побеждает). Подмена getaddrinfo честно соблюдает hints.ai_family, как настоящий: старый код
 * просил AF_INET и от имени только с AAAA получал пустой ответ. Литералы и неизвестные имена
 * уходят настоящему getaddrinfo — «::1» и «fe80::1%lo» разбирает libc. Подмена connect только
 * записывает адрес, который передали ядру (scope id проверяется по нему), и зовёт настоящий.
 * Сети наружу нет: все узлы — петля. Без IPv6 на lo стенд громко пропускается. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dlfcn.h>
#include <pthread.h>
#include <dirent.h>
#include <sys/wait.h>
#include <assert.h>
#include <time.h>
#include <netdb.h>
#include <net/if.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "transport.h"
#include "unit.h"

/* ---- подмена резолвера и connect ------------------------------------------------------------ */

struct fake_name { const char *name; const char *ips[4]; };
/* Длина ровно по прежнему буферу ключа без нуля. */
#define PREFIX95 "01234567890123456789012345678901234567890123456.01234567890123456789012345678901234567890123456"
#define LONG_HOST "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa." \
                  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.test"
static const struct fake_name g_names[] = {
    { PREFIX95 ".test", { "127.0.0.1", NULL } },
    { PREFIX95,          { "::1", "127.0.0.1", NULL } },
    { "net.invalid.test", { NULL } },
    { "v6only.test",  { "::1", NULL } },
    { "v4only.test",  { "127.0.0.1", NULL } },
    { "mixed.test",   { "::1", "127.0.0.1", NULL } },      /* v6 первым, как отдаёт RFC 6724 */
    { "mixed4.test",  { "127.0.0.1", "::1", NULL } },
    { "cache4.test",  { "::1", "127.0.0.1", NULL } },
    { "cache6.test",  { "127.0.0.1", "::1", NULL } },
    { "udpmix.test",  { "::1", "127.0.0.1", NULL } },
    { LONG_HOST, { "127.0.0.1", NULL } },
    { NULL, { NULL } },
};
static char g_marker[] = "steer-test-fake";


int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                struct addrinfo **res) {
    static int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    if (!real) real = dlsym(RTLD_NEXT, "getaddrinfo");
    const struct fake_name *f = NULL;
    for (const struct fake_name *p = g_names; node && p->name; p++)
        if (!strcmp(p->name, node)) f = p;
    if (!f) return real(node, service, hints, res);
    int fam = hints ? hints->ai_family : AF_UNSPEC;
    unsigned port = service ? (unsigned)atoi(service) : 0;
    struct addrinfo *head = NULL, **tail = &head;
    for (int i = 0; f->ips[i]; i++) {
        struct sockaddr_in6 s6; struct sockaddr_in s4;
        memset(&s6, 0, sizeof s6); memset(&s4, 0, sizeof s4);
        int af = inet_pton(AF_INET6, f->ips[i], &s6.sin6_addr) == 1 ? AF_INET6 : AF_INET;
        if (af == AF_INET) inet_pton(AF_INET, f->ips[i], &s4.sin_addr);
        if (fam != AF_UNSPEC && fam != af) continue;
        struct addrinfo *a = calloc(1, sizeof *a);
        a->ai_family = af;
        a->ai_socktype = hints ? hints->ai_socktype : SOCK_STREAM;
        a->ai_canonname = g_marker;
        if (af == AF_INET6) {
            s6.sin6_family = AF_INET6; s6.sin6_port = htons((uint16_t)port);
            a->ai_addrlen = sizeof s6; a->ai_addr = malloc(sizeof s6); memcpy(a->ai_addr, &s6, sizeof s6);
        } else {
            s4.sin_family = AF_INET; s4.sin_port = htons((uint16_t)port);
            a->ai_addrlen = sizeof s4; a->ai_addr = malloc(sizeof s4); memcpy(a->ai_addr, &s4, sizeof s4);
        }
        *tail = a; tail = &a->ai_next;
    }
    if (!head) return EAI_NODATA;
    *res = head;
    return 0;
}

void freeaddrinfo(struct addrinfo *ai) {
    static void (*real)(struct addrinfo *);
    if (!real) real = dlsym(RTLD_NEXT, "freeaddrinfo");
    if (ai && ai->ai_canonname == g_marker) {
        while (ai) { struct addrinfo *n = ai->ai_next; free(ai->ai_addr); free(ai); ai = n; }
        return;
    }
    real(ai);
}

#define CONN_LOG 32
static struct { int fam; unsigned scope; char ip[INET6_ADDRSTRLEN]; } g_conn[CONN_LOG];
static int g_conn_n;
static int g_connect_errno4, g_connect_errno6, g_interrupt;

int connect(int fd, const struct sockaddr *sa, socklen_t len) {
    static int (*real)(int, const struct sockaddr *, socklen_t);
    if (!real) real = dlsym(RTLD_NEXT, "connect");
    if (g_conn_n < CONN_LOG && (sa->sa_family == AF_INET || sa->sa_family == AF_INET6)) {
        g_conn[g_conn_n].fam = sa->sa_family;
        g_conn[g_conn_n].scope = 0;
        if (sa->sa_family == AF_INET6) {
            const struct sockaddr_in6 *a = (const void *)sa;
            g_conn[g_conn_n].scope = a->sin6_scope_id;
            inet_ntop(AF_INET6, &a->sin6_addr, g_conn[g_conn_n].ip, sizeof g_conn[0].ip);
        } else {
            inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)sa)->sin_addr,
                      g_conn[g_conn_n].ip, sizeof g_conn[0].ip);
        }
        g_conn_n++;
    }
    int err = sa->sa_family == AF_INET ? g_connect_errno4 :
              sa->sa_family == AF_INET6 ? g_connect_errno6 : 0;
    if (err) { errno = err; return -1; }
    int rc = real(fd, sa, len);
    if (g_interrupt && (!rc || errno == EINPROGRESS)) { errno = EINTR; return -1; }
    return rc;
}

/* ---- помощники ------------------------------------------------------------------------------ */

static int open_fds(void) {
    int n = 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return -1;
    while (readdir(d)) n++;
    closedir(d);
    return n;
}

/* Слушатель TCP на петле нужного семейства. port == 0 — любой; возвращает порт через *port. */
static int listen_on(int fam, uint16_t *port) {
    int fd = socket(fam, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (fam == AF_INET6) {
        struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT,
                                  .sin6_port = htons(*port) };
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    } else {
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(*port) };
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    }
    if (listen(fd, 8) != 0) { close(fd); return -1; }
    struct sockaddr_storage ss; socklen_t sl = sizeof ss;
    getsockname(fd, (struct sockaddr *)&ss, &sl);
    *port = ntohs(ss.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&ss)->sin6_port
                                           : ((struct sockaddr_in *)&ss)->sin_port);
    return fd;
}

static int peer_family(int fd) {
    struct sockaddr_storage ss; socklen_t sl = sizeof ss;
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) return -1;
    return ss.ss_family;
}

static int g_prep_n, g_prep_refuse, g_prep_unconn;
static int prep_cb(void *ctx, int fd) {
    (*(int *)ctx)++;
    struct sockaddr_storage ss; socklen_t sl = sizeof ss;
    g_prep_unconn = getpeername(fd, (struct sockaddr *)&ss, &sl) != 0;   /* ещё не соединён */
    return g_prep_refuse ? -1 : 0;
}

static void conn_reset(void) { g_conn_n = 0; memset(g_conn, 0, sizeof g_conn); }

/* Вызвать оба однократных предупреждения из разных установщиков.
 * В сборке с ThreadSanitizer видна гонка, даже если в журнал попала одна строка. */
static _Thread_local int mark_fails;
int __real_setsockopt(int, int, int, const void *, socklen_t);
int __wrap_setsockopt(int fd, int level, int opt, const void *value, socklen_t len) {
    if (mark_fails && level == SOL_SOCKET && opt == SO_MARK) { errno = EPERM; return -1; }
    return __real_setsockopt(fd, level, opt, value, len);
}
static void *via_refusal(void *arg) {
    mark_fails = 1;
    int a = tr_dial_udp("v6only.test", 9);
    int b = tr_dial("v4only.test", 9, 1);
    mark_fails = 0;
    return a == TR_ECONNECT && b == TR_ECONNECT ? NULL : arg;
}
static void via_race(void) {
    pthread_t tid[4];
    int n = 0, ok = 1;
    for (; n < 4; n++)
        if (pthread_create(&tid[n], NULL, via_refusal, tid) != 0) break;
    for (int i = 0; i < n; i++) {
        void *result;
        if (pthread_join(tid[i], &result) || result) ok = 0;
    }
    check("via: одновременный запрет IPv6 и отказ SO_MARK у TCP", 1, n == 4 && ok);
}

/* Перезапуск помощника с тем же каталогом демона, включая первое удачное соединение. */
static void deadlog_restart(void) {
    char dir[] = "/tmp/trdial-restart-XXXXXX", tag[128];
    assert(mkdtemp(dir));
    snprintf(tag, sizeof tag, "123:456:%s", dir);
    FILE *f = tmpfile();
    assert(f);
    uint16_t port = 0;
    int listener = listen_on(AF_INET, &port);
    assert(listener >= 0);
    for (int i = 0; i < 5; i++) {
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            char num[16];
            snprintf(num, sizeof num, "%u", port);
            assert(dup2(fileno(f), 2) == 2 && !setenv("STEER_SUPD", tag, 1));
            execl("/proc/self/exe", "trdialmatch", num, i < 2 ? "fail" : i == 2 ? "repeat" : "ok", NULL);
            _exit(1);
        }
        int st;
        assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st));
    }
    close(listener);
    rewind(f);
    char line[1024];
    int failed = 0, back = 0, repeats = 0;
    while (fgets(line, sizeof line, f)) {
        failed += !!strstr(line, "ни один адрес не ответил");
        back += !!strstr(line, "снова отвечает");
        repeats += !!strstr(line, "с прошлой строки ещё 3 раз");
    }
    fclose(f);
    check("перезапуски: первая строка и повтор", 2, failed);
    check("счётчик сохраняется после exec", 1, repeats);
    check("после перезапуска узел ожил один раз", 1, back);
    snprintf(tag, sizeof tag, "%s/.trdial-deadlog", dir);
    unlink(tag);
    assert(!rmdir(dir));
}

int main(int argc, char **argv) {
    if (argc == 3) {
        extern int64_t g_trdial_deadlog_every_ms;
        if (!strcmp(argv[2], "repeat")) g_trdial_deadlog_every_ms = 0;
        if (strcmp(argv[2], "ok")) g_connect_errno4 = ECONNREFUSED;
        for (int i = 0; i < (!strcmp(argv[2], "fail") ? 2 : 1); i++) {
            int fd = tr_dial("v4only.test", atoi(argv[1]), 1);
            if (fd >= 0) close(fd);
            assert(g_connect_errno4 ? fd == TR_EREFUSED : fd >= 0);
        }
        return 0;
    }
    deadlog_restart();
    /* IPv6 на петле: без него ни одной проверки не выйдет. */
    uint16_t p6 = 0;
    int probe = listen_on(AF_INET6, &p6);
    if (probe < 0) { printf("trdialmatch: на lo нет IPv6 (%s) — стенд пропущен\n", strerror(errno)); return 0; }
    close(probe);

    /* Один порт на оба семейства: имя отдаёт один порт, а адреса — разных семейств. */
    uint16_t port = 0;
    int l4 = listen_on(AF_INET, &port);
    int l6 = listen_on(AF_INET6, &port);
    if (l4 < 0 || l6 < 0) { printf("trdialmatch: не нашёл общий порт петли — стенд пропущен\n"); return 0; }
    int fds0 = open_fds();
    int fd;

    /* ---- TCP: литералы ---- */
    fd = tr_dial(PREFIX95 ".test", port, 3);
    check("кэш: длинное имя доступно по IPv4", AF_INET, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    fd = tr_dial(PREFIX95, port, 3);
    check("кэш: совпадение начала имени не меняет порядок адресов", AF_INET6,
          fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    g_interrupt = 1;
    fd = tr_dial("::1", port, 3);
    g_interrupt = 0;
    check("TCP: начатое соединение после EINTR дождалось готовности", AF_INET6,
          fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);

    fd = tr_dial("::1", port, 3);
    check("TCP: литерал ::1 соединяется", 1, fd >= 0);
    check("TCP: ::1 — сокет IPv6", AF_INET6, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    fd = tr_dial("127.0.0.1", port, 3);
    check("TCP: литерал IPv4 по-прежнему соединяется", 1, fd >= 0);
    check("TCP: IPv4 — сокет IPv4", AF_INET, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);

    /* ---- TCP: имена ---- */
    fd = tr_dial("v6only.test", port, 3);
    check("TCP: имя только с AAAA соединяется", 1, fd >= 0);
    check("TCP: AAAA-имя — сокет IPv6", AF_INET6, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    fd = tr_dial("v4only.test", port, 3);
    check("TCP: имя только с A соединяется", AF_INET, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    fd = tr_dial("net.invalid.test", port, 3);
    check("TCP: имя не разрешилось — TR_EDNS", TR_EDNS, fd);

    /* ---- TCP: смешанный набор, у адреса v6 никто не слушает ---- */
    close(l6);
    conn_reset();
    fd = tr_dial("mixed.test", port, 3);
    check("TCP: v6 отказал — берётся следующий (v4)", AF_INET, fd >= 0 ? peer_family(fd) : -1);
    check("TCP: первым пробовался адрес IPv6 из ответа", AF_INET6, g_conn[0].fam);
    if (fd >= 0) close(fd);
    l6 = listen_on(AF_INET6, &port);
    if (l6 < 0) { printf("trdialmatch: порт v6 не вернулся\n"); return 1; }

    /* ---- TCP: кэш победителя запоминает и семейство ---- */
    /* Победил v4 (v6 в этот момент закрыт), дальше v6 снова жив, но в ответе он первый:
     * кэш обязан поставить прошлого победителя — IPv4 — впереди. */
    close(l6);
    fd = tr_dial("cache4.test", port, 3);
    if (fd >= 0) close(fd);
    l6 = listen_on(AF_INET6, &port);
    conn_reset();
    fd = tr_dial("cache4.test", port, 3);
    check("кэш: прошлый победитель v4 идёт первым, хотя v6 стоит выше", AF_INET, fd >= 0 ? peer_family(fd) : -1);
    check("кэш: и пробовался он ОДИН (v6 даже не начат)", 1, g_conn_n);
    if (fd >= 0) close(fd);
    /* И наоборот: победил v6 — он остаётся первым, даже когда в ответе стоит позже. */
    fd = tr_dial("cache6.test", port, 3);   /* v4 первым в ответе, оба живы: победит v4 */
    if (fd >= 0) close(fd);
    close(l4);
    fd = tr_dial("cache6.test", port, 3);   /* v4 умер → победил v6 */
    check("кэш: v4 мёртв — соединился v6", AF_INET6, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    l4 = listen_on(AF_INET, &port);
    conn_reset();
    fd = tr_dial("cache6.test", port, 3);
    check("кэш: прошлый победитель v6 идёт первым, хотя v4 стоит выше", AF_INET6, fd >= 0 ? peer_family(fd) : -1);
    check("кэш: пробовался один адрес", 1, g_conn_n);
    if (fd >= 0) close(fd);

    /* ---- TCP: все мертвы — отказ без висения и без утечки дескрипторов ---- */
    close(l4); close(l6);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    fd = tr_dial("mixed4.test", port, 3);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    check("TCP: все адреса явно отказали через SO_ERROR — TR_EREFUSED", TR_EREFUSED, fd);
    check("TCP: отказ быстрый (отказ петли, не таймаут)", 1,
          (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < 1500);
    check("TCP: дескрипторы не утекли", fds0 - 2, open_fds());   /* -2: закрыты оба слушателя */

    g_connect_errno4 = ECONNRESET;
    g_connect_errno6 = ECONNREFUSED;
    check("TCP: явные отказы в connect — TR_EREFUSED", TR_EREFUSED, tr_dial("mixed4.test", port, 3));
    g_connect_errno6 = ENETUNREACH;
    check("TCP: отказ одного и потеря пути к другому — TR_ECONNECT", TR_ECONNECT,
          tr_dial("mixed4.test", port, 3));
    g_connect_errno6 = ETIMEDOUT;
    check("TCP: отказ одного и таймаут другого — TR_ECONNECT", TR_ECONNECT,
          tr_dial("mixed4.test", port, 3));
    g_connect_errno4 = g_connect_errno6 = 0;

    /* ---- TCP: scope id у link-local ---- */
    conn_reset();
    unsigned lo = if_nametoindex("lo");
    fd = tr_dial("fe80::1%lo", port, 2);
    check("scope: link-local на lo без хозяина — отказ, не висение", 1, fd < 0);
    check("scope: адрес ушёл в connect семейством IPv6", AF_INET6, g_conn[0].fam);
    check("scope: sin6_scope_id = индекс lo", (long)lo, (long)g_conn[0].scope);

    /* ---- UDP ---- */
    fd = tr_dial_udp("::1", 9);
    check("UDP: литерал ::1 — сокет есть", 1, fd >= 0);
    check("UDP: ::1 — сокет IPv6", AF_INET6, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    fd = tr_dial_udp("v6only.test", 9);
    check("UDP: имя только с AAAA — сокет IPv6", AF_INET6, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    fd = tr_dial_udp("127.0.0.1", 9);
    check("UDP: IPv4 по-прежнему", AF_INET, fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    fd = tr_dial_udp("net.invalid.test", 9);
    check("UDP: имя не разрешилось — TR_EDNS", TR_EDNS, fd);
    /* UDP за адресом, которым TCP уже пользовался, идёт тем же семейством: у датаграмм
     * рукопожатия нет, и «первый из ответа» мог бы оказаться чёрной дырой. */
    l4 = listen_on(AF_INET, &port);
    fd = tr_dial("udpmix.test", port, 3);   /* v6 никто не слушает — победит v4 */
    if (fd >= 0) close(fd);
    fd = tr_dial_udp("udpmix.test", port);
    check("UDP: берёт семейство, победившее у TCP (v4, хотя v6 в ответе первый)", AF_INET,
          fd >= 0 ? peer_family(fd) : -1);
    if (fd >= 0) close(fd);
    close(l4);

    /* ---- via: метка обязательна — IPv6 к цели не ходит (иначе ушёл бы мимо цели) ---- */
    l4 = listen_on(AF_INET, &port);
    l6 = listen_on(AF_INET6, &port);
    transport_set_sock_mark(0x1234, 1);
    via_race();
    conn_reset();
    fd = tr_dial("::1", port, 2);
    check("via: литерал IPv6 — отказ", TR_ECONNECT, fd);
    check("via: к IPv6 не было ни одного connect", 0, g_conn_n);
    fd = tr_dial_udp("::1", 9);
    check("via: UDP на IPv6 — отказ", TR_ECONNECT, fd);
    int mk = socket(AF_INET, SOCK_STREAM, 0), mark_ok = 0;
    if (mk >= 0) { unsigned m = 0x1234; mark_ok = setsockopt(mk, SOL_SOCKET, SO_MARK, &m, sizeof m) == 0; close(mk); }
    if (mark_ok) {
        conn_reset();
        fd = tr_dial("mixed.test", port, 3);
        check("via: имя с A и AAAA — идёт по IPv4", AF_INET, fd >= 0 ? peer_family(fd) : -1);
        check("via: IPv6 из ответа не пробовался", AF_INET, g_conn[0].fam);
        if (fd >= 0) close(fd);
    } else {
        printf("via: SO_MARK недоступен (нет CAP_NET_ADMIN) — проверка IPv4 под меткой пропущена\n");
    }
    transport_set_sock_mark(0, 0);

    /* ---- подготовка сокета хостом (по PR #12): до connect, отказ — закрыт и не соединён ---- */
    g_prep_n = 0; g_prep_refuse = 0;
    transport_set_socket_prepare(prep_cb, &g_prep_n);
    fd = tr_dial("127.0.0.1", port, 3);
    check("подготовка: TCP — крючок позван на сокете до connect", 1, fd >= 0 && g_prep_n == 1 && g_prep_unconn);
    if (fd >= 0) close(fd);
    g_prep_n = 0;
    fd = tr_dial_udp("127.0.0.1", 9);
    check("подготовка: UDP — крючок позван", 1, fd >= 0 && g_prep_n == 1 && g_prep_unconn);
    if (fd >= 0) close(fd);
    g_prep_refuse = 1;
    fd = tr_dial("127.0.0.1", port, 3);
    check("подготовка: хост отказал — TCP не соединяется", 1, fd < 0);
    fd = tr_dial_udp("127.0.0.1", 9);
    check("подготовка: хост отказал — UDP TR_ESOCK", TR_ESOCK, fd);
    transport_set_socket_prepare(NULL, NULL);

    /* ---- мёртвый узел в журнале — не каждую попытку (2.4.10) ---- */
    for (int long_name = 0; long_name < 2; long_name++) {
        const char *name = long_name ? PREFIX95 ".test" : "127.0.0.1";
        uint16_t dp = 0;
        int tmp = listen_on(AF_INET, &dp);          /* свободный порт, у которого никто не слушает */
        close(tmp);
        char path[] = "/tmp/trdial-log-XXXXXX";
        int lf = mkstemp(path);
        int saved = dup(2);
        fflush(stderr);
        dup2(lf, 2);
        for (int i = 0; i < 3; i++) { fd = tr_dial(name, dp, 1); if (fd >= 0) close(fd); }
        if (!long_name) for (int i = 0; i < 2; i++) {
            fd = tr_dial(LONG_HOST, dp, 1);
            if (fd >= 0) close(fd);
        }
        extern int64_t g_trdial_deadlog_every_ms;
        int64_t every = g_trdial_deadlog_every_ms;
        g_trdial_deadlog_every_ms = 0;
        fd = tr_dial(name, dp, 1); if (fd >= 0) close(fd);
        g_trdial_deadlog_every_ms = every;
        int back = listen_on(AF_INET, &dp);
        fd = tr_dial(name, dp, 1); if (fd >= 0) close(fd);
        fd = tr_dial(name, dp, 1); if (fd >= 0) close(fd);
        if (back >= 0) close(back);
        fflush(stderr);
        dup2(saved, 2); close(saved);
        char log[4096] = {0};
        lseek(lf, 0, SEEK_SET);
        ssize_t got = read(lf, log, sizeof(log) - 1);
        close(lf); unlink(path);
        (void)got;
        int fails = 0, said = 0;
        for (const char *q = log; (q = strstr(q, "ни один адрес не ответил")); q++) fails++;
        for (const char *q = log; (q = strstr(q, "снова отвечает")); q++) said++;
        int long_lines = 0;
        for (const char *q = log; (q = strstr(q, LONG_HOST)); q++) long_lines++;
        if (!long_name) check("журнал: длинное имя не теряет счётчик", 1, long_lines);
        check("журнал: три неудачи подряд — одна строка", 2, fails - long_lines);   /* первая + после срока */
        check("журнал: строка после срока считает промолчанные", 1,
              strstr(log, "с прошлой строки ещё 2 раз") != NULL);
        check("журнал: узел ожил — одна строка «снова отвечает»", 1, said);
    }

    close(l4); close(l6);
    check("итог: дескрипторы не утекли", fds0 - 2, open_fds());

    return unit_done("trdialmatch");
}
