/* Журнал: уровень, компонент, назначение — одно на ядро, помощников и плагины (log.h).
 *
 * КУДА. STEER_LOG_TARGET=syslog (его ставит /etc/init.d/steer) — датаграммой в /dev/log с заголовком
 * syslog(3): ident steer, pid процесса, свой приоритет. Дети демона наследуют переменную и пишут сами, под
 * своим pid; stderr экземпляра остаётся за тем, чего никто не ждал (libc, санитайзер, чужая программа), — его
 * по-прежнему подбирает procd. Без переменной — строкой в stderr: терминал, стенд, `steer failover` руками.
 *
 * ПОЧЕМУ НЕ syslog(3). Сокет libc блокирующий: занятый logd остановил бы цикл событий. Путь сокета здесь —
 * шов стенда (STEER_SYSLOG_SOCK), а кроме того заголовок обязан быть таким, какой разбирает logd OpenWrt:
 * без `<PRI>` приоритет у него 0, то есть kern.emerg (проверено на QEMU-роутере), а метку времени он снимает
 * по разделителям — buf[3] ' ', [6] ' ', [9] ':', [12] ':', [15] ' ', — поэтому день с пробелом (%2d), а месяц
 * из своей таблицы, не из локали. journald (syslog_skip_timestamp) и syslogd busybox читают ту же раскладку.
 *
 * ЗАНЯТЫЙ logd. Очередь сокета короткая (net.unix.max_dgram_qlen, 10): всплеск строк упирается в EAGAIN и у
 * здорового logd. Ждём его не дольше 3 мс и не чаще раза в секунду, дальше строки лежат в своей очереди
 * (8 КБ) и уходят со следующей строкой, из цикла событий (log_flush) или при выходе; не влезло — счёт
 * потерянных строкой WARN. Нет сокета вовсе — stderr. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE     /* syscall() */
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "log.h"
#include "utf8text.h"

#define LINE_MAX_TEXT 900       /* текста в строке; logd держит 1024 вместе с заголовком */
#define DEBUG_BURST 400         /* DEBUG: столько подряд … */
#define DEBUG_RATE 100          /* … и столько в секунду дальше */
#define FACILITY (3 << 3)       /* daemon */

enum { T_STDERR, T_SYSLOG, T_LOGCAT };

static const char *const comp_name[LC_N] = {
    "steer", "daemon", "apply", "failover", "dnsd", "tunnel", "supervise", "plugin", "awg", "nft",
    "rules", "spec", "sub", "vless", "hysteria2", "proxy", "xsteer", "hub", "tls", "quic",
};

/* Страница уровней. Адрес постоянен (его держат log_lv_tu): общая страница демона ложится поверх. */
#define PG_MAGIC "SLV1"
static uint8_t g_static[LC_MAX + 4];
static uint8_t *g_pg;
static size_t g_pgsz;
static int g_shm = -1;
static int g_ro;

static int g_target;
static int g_reply;             /* fd 2 — ответ клиенту */
static int g_errfd = 2;
static int g_state;             /* 0 — не заведён, 1 — заводится, 2 — готов */
static pid_t g_pid;

static int g_sock = -1;
static ino_t g_sock_ino;
static int64_t g_nowait_until;
static char g_q[8192];
static size_t g_qn;
static unsigned long g_lost;
static int g_lock;

static long g_tok = DEBUG_BURST * 1000L;
static int64_t g_tok_at;
static unsigned long g_supp;

static int64_t mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Замок не ждёт вечно: очередь — удобство, а не повод остановить поток. 0 — взят. */
static int lock(void) {
    for (int i = 0; i < 2000; i++) {
        if (!__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) return 0;
        struct timespec t = { 0, i < 100 ? 0 : 1000 };
        nanosleep(&t, NULL);
    }
    return -1;
}
static void unlock(void) { __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE); }

static int high_fd(int fd, int cloexec) {
    if (fd < 0) return -1;
    int n = fcntl(fd, cloexec ? F_DUPFD_CLOEXEC : F_DUPFD, 10);
    close(fd);
    return n;
}

/* ---- уровни ------------------------------------------------------------------------------------ */

static int level_of(const char *w, size_t n) {
    static const struct { const char *w; int l; } T[] = {
        { "error", LL_ERROR }, { "err", LL_ERROR }, { "warn", LL_WARN }, { "warning", LL_WARN },
        { "info", LL_INFO }, { "debug", LL_DEBUG },
    };
    for (size_t i = 0; i < sizeof(T) / sizeof(T[0]); i++)
        if (strlen(T[i].w) == n && !memcmp(T[i].w, w, n)) return T[i].l;
    return -1;
}

static int levels_parse(const char *s, uint8_t *lv, char *err, size_t errn) {
    memset(lv, LL_INFO, LC_MAX);
    int any = 0;
    for (s += strspn(s, " ;\t\r\n"); *s; s += strspn(s, " ;\t\r\n")) {
        size_t n = strcspn(s, " ;\t\r\n"), w = 0;
        while (w < n && s[w] != ':') w++;
        int l = level_of(s, w);
        if (l < 0) { snprintf(err, errn, "%.*s", (int)(w > 40 ? 40 : w), s); return -1; }
        any = 1;
        if (w == n) { memset(lv, l, LC_MAX); s += n; continue; }
        for (size_t p = w + 1; p <= n; ) {
            size_t k = strcspn(s + p, ", ;\t\r\n");
            int c = 0;
            while (c < LC_N && (strlen(comp_name[c]) != k || memcmp(comp_name[c], s + p, k))) c++;
            if (c == LC_N) { snprintf(err, errn, "%.*s", (int)(k > 40 ? 40 : k), s + p); return -1; }
            lv[c] = (uint8_t)l;
            p += k + 1;
        }
        s += n;
    }
    if (!any) { snprintf(err, errn, "%s", "-"); return -1; }
    return 0;
}

static int shm_map(int fd, int prot) {
    struct stat sb;
    if (!g_pgsz || fstat(fd, &sb) != 0 || sb.st_size < (off_t)g_pgsz) return -1;
    /* Сперва взглянуть: чужой файл под тем же номером не должен лечь поверх действующей страницы. */
    void *t = mmap(NULL, g_pgsz, PROT_READ, MAP_SHARED, fd, 0);
    if (t == MAP_FAILED) return -1;
    int ok = !memcmp((char *)t + LC_MAX, PG_MAGIC, 4);
    munmap(t, g_pgsz);
    if (!ok) return -1;
    if (mmap(g_pg, g_pgsz, prot, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) return -1;
    g_ro = !(prot & PROT_WRITE);
    return 0;
}

/* STEER_LOG_SHM — «дескриптор:inode»: дескриптор мог закрыть и занять другим тот, кто нас запустил. */
static int shm_env(void) {
    const char *e = getenv("STEER_LOG_SHM");
    int fd;
    unsigned long long ino;
    struct stat sb;
    if (!e || sscanf(e, "%d:%llu", &fd, &ino) != 2 || fstat(fd, &sb) != 0 || (unsigned long long)sb.st_ino != ino)
        return -1;
    if (shm_map(fd, PROT_READ) != 0) return -1;
    g_shm = fd;
    return 0;
}

static void log_bye(void);

static void init(void) {
    int z = 0;
    if (__atomic_load_n(&g_state, __ATOMIC_ACQUIRE) == 2) return;
    if (!__atomic_compare_exchange_n(&g_state, &z, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        for (int i = 0; i < 1000 && __atomic_load_n(&g_state, __ATOMIC_ACQUIRE) != 2; i++) {
            struct timespec t = { 0, 100000 };
            nanosleep(&t, NULL);
        }
        return;
    }
    long pz = sysconf(_SC_PAGESIZE);
    void *m = pz > 0 ? mmap(NULL, (size_t)pz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) : MAP_FAILED;
    if (m != MAP_FAILED) { g_pg = m; g_pgsz = (size_t)pz; }
    else g_pg = g_static;
    memset(g_pg, LL_INFO, LC_MAX);
    char bad[64];
    uint8_t lv[LC_MAX];
    const char *e = getenv("STEER_LOG_LEVEL");
    if (shm_env() != 0 && e && *e && levels_parse(e, lv, bad, sizeof(bad)) == 0) memcpy(g_pg, lv, LC_MAX);
    const char *t = getenv("STEER_LOG_TARGET");
    if (t && !strcmp(t, "syslog")) g_target = T_SYSLOG;
    else if (t && !strcmp(t, "logcat")) g_target = T_LOGCAT;
#ifdef __ANDROID__
    /* init телефона отдаёт службе /dev/null вместо stderr: такой журнал — в logcat. */
    else if (!t) {
        struct stat a, b;
        if (fstat(2, &a) != 0 || (S_ISCHR(a.st_mode) && stat("/dev/null", &b) == 0 && a.st_rdev == b.st_rdev))
            g_target = T_LOGCAT;
    }
#endif
    const char *r = getenv("STEER_LOG_REPLY");
    if (r && *r) {
        int fd = atoi(r);
        if (g_target != T_STDERR || (fd > 2 && fcntl(fd, F_GETFD) >= 0)) {
            g_reply = 1;
            if (fd > 2) g_errfd = fd;
        }
    }
    g_pid = getpid();
    atexit(log_bye);
    __atomic_store_n(&g_state, 2, __ATOMIC_RELEASE);
}

const uint8_t *log_levels(void) {
    init();
    return g_pg ? g_pg : g_static;
}

/* ---- отправка ----------------------------------------------------------------------------------- */

static void err_line(const char *s, size_t n) {
    char m[LINE_MAX_TEXT + 64];
    if (n > sizeof(m) - 1) n = sizeof(m) - 1;
    memcpy(m, s, n);
    m[n++] = '\n';
    for (size_t o = 0; o < n; ) {
        ssize_t w = write(g_errfd, m + o, n - o);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return;
        o += (size_t)w;
    }
}

static int sock_open(void) {
    struct stat sb;
    /* Ребёнок закрывает чужие дескрипторы скопом, и под прежним номером может оказаться что угодно. */
    if (g_sock >= 0 && fstat(g_sock, &sb) == 0 && S_ISSOCK(sb.st_mode) && sb.st_ino == g_sock_ino) return 0;
    g_sock = -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    const char *p = getenv("STEER_SYSLOG_SOCK");        /* шов стенда */
    if (!p || !*p) p = g_target == T_LOGCAT ? "/dev/socket/logdw" : "/dev/log";
    if (strlen(p) >= sizeof(a.sun_path)) return -1;
    memcpy(a.sun_path, p, strlen(p) + 1);
    int s = high_fd(socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0), 1);
    if (s < 0) return -1;
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0 || fstat(s, &sb) != 0) { close(s); return -1; }
    g_sock_ino = sb.st_ino;
    g_sock = s;
    return 0;
}

static int busy_err(int e) { return e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS; }

/* 1 — ушла, 0 — журнал занят, -1 — сокета нет. */
static int dgram(const char *m, size_t n) {
    for (int k = 0; k < 2; k++) {
        if (sock_open() != 0) return -1;
        if (send(g_sock, m, n, MSG_DONTWAIT | MSG_NOSIGNAL) >= 0) return 1;
        if (busy_err(errno)) return 0;
        close(g_sock);          /* logd перезапущен (ECONNREFUSED и родня) — соединиться заново */
        g_sock = -1;
    }
    return -1;
}

/* Датаграмма получателя: syslog или logd Android (liblog, протокол /dev/socket/logdw: id, tid, время, уровень,
 * тег, текст). Своя сборка датаграммы вместо liblog: ею же пользуется и стенд. */
static size_t frame(char *m, size_t cap, unsigned lvl, const char *s, size_t n) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    if (g_target == T_LOGCAT) {
        uint32_t sec = (uint32_t)now.tv_sec, ns = (uint32_t)now.tv_nsec;
        uint16_t tid = (uint16_t)syscall(SYS_gettid);
        if (n + 20 > cap) n = cap - 20;
        m[0] = 0;                                       /* LOG_ID_MAIN */
        memcpy(m + 1, &tid, 2);
        memcpy(m + 3, &sec, 4);
        memcpy(m + 7, &ns, 4);
        m[11] = lvl <= LL_ERROR ? 6 : lvl == LL_WARN ? 5 : lvl < LL_DEBUG ? 4 : 3;
        memcpy(m + 12, "steer", 6);
        memcpy(m + 18, s, n);
        m[18 + n] = 0;
        return 19 + n;
    }
    static const char mon[12][4] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    struct tm tm;
    if (!localtime_r(&now.tv_sec, &tm)) memset(&tm, 0, sizeof(tm));
    int h = snprintf(m, cap, "<%d>%s %2d %02d:%02d:%02d steer[%ld]: ", FACILITY | (int)lvl,
                     mon[(unsigned)tm.tm_mon % 12], tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, (long)getpid());
    if (h < 0 || (size_t)h >= cap) return 0;
    if (n > cap - (size_t)h) n = cap - (size_t)h;
    memcpy(m + h, s, n);
    return (size_t)h + n;
}

/* Под замком. 0 — очередь пуста. */
static int drain(void) {
    size_t o = 0;
    while (o < g_qn) {
        uint16_t l;
        memcpy(&l, g_q + o, 2);
        if (dgram(g_q + o + 2, l) == 0) break;
        o += 2u + l;
    }
    if (o) memmove(g_q, g_q + o, g_qn -= o);
    if (g_qn) return -1;
    if (g_lost) {
        char t[96], m[192];
        int k = snprintf(t, sizeof(t), "WARN steer: %lu log lines lost, syslog was busy", g_lost);
        if (dgram(m, frame(m, sizeof(m), LL_WARN, t, (size_t)k)) == 0) return -1;
        g_lost = 0;
    }
    return 0;
}

static void sys_line(unsigned lvl, const char *s, size_t n) {
    char m[LINE_MAX_TEXT + 160];
    size_t l = frame(m, sizeof(m), lvl, s, n);
    if (lock() != 0) { dgram(m, l); return; }
    int r = 0;
    if ((!g_qn && !g_lost) || drain() == 0) r = dgram(m, l);
    if (r == 0) {
        int64_t now = mono_ms();
        if (now >= g_nowait_until) {
            struct pollfd p = { .fd = g_sock, .events = POLLOUT };
            poll(&p, 1, 3);
            if (drain() == 0) r = dgram(m, l);
            if (r == 0) g_nowait_until = now + 1000;
        }
    }
    if (r == 0) {
        uint16_t k = (uint16_t)l;
        if (g_qn + 2 + l <= sizeof(g_q)) {
            memcpy(g_q + g_qn, &k, 2);
            memcpy(g_q + g_qn + 2, m, l);
            g_qn += 2 + l;
        } else g_lost++;
    }
    unlock();
    if (r < 0) {                /* журнала нет — stderr, если он готов взять строку сразу */
        struct pollfd p = { .fd = g_errfd, .events = POLLOUT };
        if (poll(&p, 1, 0) == 1 && (p.revents & POLLOUT)) err_line(s, n);
    }
}

static void line_out(unsigned lvl, const char *s, size_t n) {
    if (g_target == T_STDERR) err_line(s, n);
    else sys_line(lvl, s, n);
    if (g_reply && lvl <= LL_INFO && (g_target != T_STDERR || g_errfd != 2)) {
        int was = g_errfd;
        g_errfd = 2;
        err_line(s, n);
        g_errfd = was;
    }
}

/* Одна строка: «УРОВЕНЬ компонент: » и текст до предела, без управляющих байт и обрывков UTF-8. */
static void one(unsigned lvl, unsigned comp, const char *s, size_t n, int cut) {
    char b[LINE_MAX_TEXT + 8];
    int h = snprintf(b, sizeof(b), "%s %s: ", lvl <= LL_ERROR ? "ERROR" : lvl == LL_WARN ? "WARN" :
                     lvl < LL_DEBUG ? "INFO" : "DEBUG", comp < LC_N ? comp_name[comp] : "steer");
    size_t o = (size_t)h, i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        size_t k = c < 0x80 ? 1 : utf8_multibyte((const unsigned char *)s + i);
        if (o + (k ? k : 1) > LINE_MAX_TEXT || (k > 1 && i + k > n)) { cut = 1; break; }
        if (k > 1) memcpy(b + o, s + i, k);
        else b[o] = k == 0 ? '?' : c < 0x20 || c == 0x7f ? ' ' : (char)c;
        o += k ? k : 1;
        i += k ? k : 1;
    }
    if (cut) { memcpy(b + o, "...", 3); o += 3; }
    line_out(lvl, b, o);
}

/* Предел DEBUG на процесс: 1 — строка проходит. */
static int debug_token(void) {
    unsigned long said = 0;
    if (lock() != 0) return 0;
    int64_t now = mono_ms();
    if (g_tok_at) {
        int64_t d = now - g_tok_at;
        if (d > DEBUG_BURST * 1000 / DEBUG_RATE) d = DEBUG_BURST * 1000 / DEBUG_RATE;
        g_tok += (long)d * DEBUG_RATE;
        if (g_tok > DEBUG_BURST * 1000L) g_tok = DEBUG_BURST * 1000L;
    }
    g_tok_at = now;
    /* После перебора — не по одной строке на каждый жетон, а когда накопится десяток: сводка иначе стояла бы
     * между каждыми двумя строками. */
    int ok = g_tok >= (g_supp ? 10000 : 1000);
    if (ok) { g_tok -= 1000; said = g_supp; g_supp = 0; }
    else g_supp++;
    unlock();
    if (said) {
        char t[96];
        int k = snprintf(t, sizeof(t), "%lu debug messages suppressed (limit %d per second)", said, DEBUG_RATE);
        one(LL_DEBUG, LC_STEER, t, (size_t)k, 0);
    }
    return ok;
}

static void pid_check(void) {
    pid_t p = getpid();
    if (p == g_pid) return;
    /* После fork очередь и замок — копия родительских: дошлёт родитель. */
    g_pid = p;
    g_qn = 0;
    g_lost = g_supp = 0;
    unlock();
}

void log_vwrite(unsigned where, const char *fmt, va_list ap) {
    unsigned lvl = where & LL_MASK, comp = where >> 4;
    int e = errno;
    if (comp >= LC_MAX) comp = LC_STEER;
    const uint8_t *lv = log_levels();
    if (!(where & LL_FORCE) && __atomic_load_n(&lv[comp], __ATOMIC_RELAXED) < lvl) { errno = e; return; }
    pid_check();
    if (lvl != LL_DEBUG || (where & LL_FORCE) || debug_token()) {
        char msg[1800];
        errno = e;                                      /* %m */
        int w = vsnprintf(msg, sizeof(msg), fmt, ap);
        size_t n = w < 0 ? 0 : (size_t)w;
        int cut = n >= sizeof(msg);
        if (cut) n = sizeof(msg) - 1;
        while (n && (msg[n - 1] == '\n' || msg[n - 1] == '\r')) n--;
        for (size_t o = 0; ; ) {
            const char *nl = memchr(msg + o, '\n', n - o);
            size_t k = nl ? (size_t)(nl - (msg + o)) : n - o;
            if (k || !o) one(lvl, comp, msg + o, k, cut && !nl);
            if (!nl) break;
            o += k + 1;
        }
    }
    errno = e;
}

void log_write(unsigned where, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    log_vwrite(where, fmt, ap);
    va_end(ap);
}

int log_flush(void) {
    if (!__atomic_load_n(&g_qn, __ATOMIC_RELAXED) && !__atomic_load_n(&g_lost, __ATOMIC_RELAXED) &&
        !__atomic_load_n(&g_supp, __ATOMIC_RELAXED)) return -1;
    int e = errno;
    pid_check();
    if ((g_qn || g_lost) && lock() == 0) { drain(); unlock(); }
    if (g_supp && log_on(LC_STEER, LL_DEBUG) && lock() == 0) {
        unsigned long n = mono_ms() - g_tok_at >= 1000 ? g_supp : 0;
        if (n) g_supp = 0;
        unlock();
        char t[96];
        int k = snprintf(t, sizeof(t), "%lu debug messages suppressed (limit %d per second)", n, DEBUG_RATE);
        if (n) one(LL_DEBUG, LC_STEER, t, (size_t)k, 0);
    }
    if (g_supp && !log_on(LC_STEER, LL_DEBUG)) g_supp = 0;
    errno = e;
    return g_qn || g_lost ? 100 : g_supp ? 1000 : -1;
}

/* Выход: очередь дослать, но не ждать мёртвый logd дольше 200 мс. */
static void log_bye(void) {
    pid_check();
    for (int i = 0; i < 20 && g_qn; i++) {
        struct pollfd p = { .fd = g_sock, .events = POLLOUT };
        poll(&p, 1, 10);
        if (lock() != 0) return;
        drain();
        unlock();
    }
}

void log_crash(const char *line, size_t n) {
    if (g_state != 2 || g_target == T_STDERR) {
        ssize_t w = write(g_errfd, line, n), v = write(g_errfd, "\n", 1);
        (void)w; (void)v;
        return;
    }
    /* Без времени: logd ставит своё, а localtime_r берёт замок, который мог держать упавший код. */
    char m[700], d[12];
    size_t o = 0, k = 0;
    memcpy(m, "<27>steer[", 10);
    o = 10;
    unsigned long p = (unsigned long)getpid();
    do d[k++] = (char)('0' + p % 10); while (p /= 10);
    while (k) m[o++] = d[--k];
    memcpy(m + o, "]: ", 3);
    o += 3;
    if (n > sizeof(m) - o) n = sizeof(m) - o;
    memcpy(m + o, line, n);
    if (g_target == T_LOGCAT) o = frame(m, sizeof(m), LL_ERROR, line, n), n = 0;
    if (dgram(m, o + n) != 1) {
        ssize_t w = write(g_errfd, line, n), v = write(g_errfd, "\n", 1);
        (void)w; (void)v;
    }
}

const char *log_ascii(const char *s, const char *alt) {
    if (!s || !*s) return alt;
    for (const char *p = s; *p; p++) if ((unsigned char)*p >= 0x80) return alt;
    return s;
}

#ifndef STEER_PLUGLOG
static int g_target_was = -1;

static const char *level_word(unsigned l) {
    return l <= LL_ERROR ? "error" : l == LL_WARN ? "warn" : l < LL_DEBUG ? "info" : "debug";
}

/* ---- демон --------------------------------------------------------------------------------------- */

int log_set(const char *spec, char *err, size_t errn) {
    uint8_t lv[LC_MAX];
    init();
    if (levels_parse(spec, lv, err, errn) != 0) return -1;
    /* Страница демона у ребёнка — только для чтения: свой уровень (`steer failover -v`) — на своей. */
    if (g_ro && mmap(g_pg, g_pgsz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
        snprintf(err, errn, "%s", strerror(errno));
        return -1;
    }
    g_ro = 0;
    for (int i = 0; i < LC_MAX; i++) __atomic_store_n(&g_pg[i], lv[i], __ATOMIC_RELAXED);
    return 0;
}

const char *log_get(char *buf, size_t n) {
    const uint8_t *lv = log_levels();
    unsigned def = lv[LC_MAX - 1];
    size_t o = (size_t)snprintf(buf, n, "%s", level_word(def));
    for (unsigned l = LL_ERROR; l <= LL_DEBUG; l++) {
        int any = 0;
        for (int c = 0; c < LC_N && l != def; c++)
            if (lv[c] == l && o < n) {
                o += (size_t)snprintf(buf + o, n - o, any ? ",%s" : " %s:%s", any ? comp_name[c] : level_word(l),
                                      comp_name[c]);
                any = 1;
            }
    }
    return buf;
}

const char *log_target_name(void) {
    init();
    return g_target == T_SYSLOG ? "syslog" : g_target == T_LOGCAT ? "logcat" : "stderr";
}

int log_shm_fd(void) { return g_shm; }

int log_shm_take(int fd) {
    init();
    return shm_map(fd, PROT_READ);
}

void log_share(void) {
    init();
    setenv("STEER_LOG_TARGET", log_target_name(), 1);
    unsetenv("STEER_LOG_REPLY");
    g_reply = 0;
    g_errfd = 2;
#ifdef SYS_memfd_create
    if (!g_pgsz) return;
    int fd = high_fd((int)syscall(SYS_memfd_create, "steer-log", 0), 0);
    struct stat sb;
    if (fd < 0) return;
    uint8_t was[LC_MAX];
    memcpy(was, g_pg, LC_MAX);
    if (ftruncate(fd, (off_t)g_pgsz) != 0 || pwrite(fd, was, LC_MAX, 0) != LC_MAX ||
        pwrite(fd, PG_MAGIC, 4, LC_MAX) != 4 || fstat(fd, &sb) != 0 || shm_map(fd, PROT_READ | PROT_WRITE) != 0) {
        close(fd);
        return;
    }
    g_shm = fd;
    char e[64];
    snprintf(e, sizeof(e), "%d:%llu", fd, (unsigned long long)sb.st_ino);
    setenv("STEER_LOG_SHM", e, 1);
#endif
}

void log_to_syslog(int on) {
    init();
    if (on && g_target_was < 0) { g_target_was = g_target; if (g_target == T_STDERR) g_target = T_SYSLOG; }
    else if (!on && g_target_was >= 0) { g_target = g_target_was; g_target_was = -1; }
}

void log_reply(int err_fd, int child) {
    init();
    g_reply = err_fd >= 0;
    g_errfd = err_fd >= 0 ? err_fd : 2;
    if (!child) return;
    char e[16];
    snprintf(e, sizeof(e), "%d", err_fd);
    setenv("STEER_LOG_REPLY", e, 1);
}

int log_answer(void) {
    init();
    return g_reply || g_target == T_STDERR;
}

int log_is_line(const char *s, size_t n) {
    static const char *const M[] = { "ERROR ", "WARN ", "INFO ", "DEBUG " };
    for (size_t i = 0; i < 4; i++)
        if (n > strlen(M[i]) && !memcmp(s, M[i], strlen(M[i])) && memchr(s, ':', n)) return 1;
    return 0;
}
#endif
