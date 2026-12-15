/* steer aggregate — fit a prefix list into a budgeted number of set elements.
 *
 * The problem this solves, measured on a Mi Router 4C (mipsel, one 580MHz core,
 * 13-15MB free): the RU blocklist aggregates to 28 559 prefixes, a set element
 * costs ~1.3KB to load, and the box cannot hold that. splify's shell version
 * bridged GAPS between ranges ("slack"), which has two measured problems:
 *
 *   slack 0      19 122 elements
 *   slack 256    13 155
 *   slack 1024   17 125    <- larger
 *   slack 4096   20 801    <- larger than no aggregation at all
 *
 * Gap bridging bottoms out around 12 000 elements no matter how wide the slack,
 * which still does not fit; and past a point it makes the list BIGGER, because a
 * widening blocked by an excluded address has to be cut into fragments around it.
 * So the shell version fell through to dropping the tail of the list — and the cut
 * is positional, which means everything above one address silently loses routing.
 * On the 4C that boundary landed at 198.38.96.0, so youtube.com worked or not
 * depending on which A record DNS happened to return (142.250.x below the cut was
 * routed, 216.58.x above it was not).
 *
 * This uses DENSITY instead: if a /24 holds two or more listed addresses, take the
 * whole /24. Measured on the same list: 10 716 elements with FULL coverage — fewer
 * than the truncated list the box holds today, so the hole disappears while using
 * about half the memory. The cost is ~580 000 extra addresses (0.013% of IPv4)
 * routed through the tunnel.
 *
 * The >=2 threshold is not arbitrary: 8 428 of the 10 716 /24s in that list hold
 * exactly ONE address, where collapsing buys nothing and costs 255 addresses.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <errno.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
#include "output_file.h"
#include <arpa/inet.h>

/* An inclusive address range. Everything downstream of parsing works in ranges
 * rather than prefixes: an nftables interval set stores one element per range, so
 * emitting ranges instead of decomposing them back into aligned prefixes is a
 * straight memory win on the router. */
struct range { uint32_t lo, hi; };

struct list {
    struct range *v;
    size_t n, cap;
};

static void die(const char *msg) {
    fprintf(stderr, "steer aggregate: %s\n", msg);
    exit(2);
}

static void list_push(struct list *l, uint32_t lo, uint32_t hi) {
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 1024;
        struct range *nv = realloc(l->v, nc * sizeof(*nv));
        if (!nv) die("не хватает памяти");
        l->v = nv;
        l->cap = nc;
    }
    l->v[l->n].lo = lo;
    l->v[l->n].hi = hi;
    l->n++;
}

static int parse_addr(const char *s, const char *end, uint32_t *out) {
    uint32_t v = 0;
    int octets = 0;
    while (s < end) {
        if (*s < '0' || *s > '9') return -1;
        unsigned o = 0;
        while (s < end && *s >= '0' && *s <= '9') {
            o = o * 10 + (unsigned)(*s++ - '0');
            if (o > 255) return -1;
        }
        v = (v << 8) | o;
        octets++;
        if (s == end) break;
        if (*s != '.' || s + 1 == end) return -1;
        s++;
    }
    if (octets != 4) return -1;
    *out = v;
    return 0;
}

/* Accepts "a.b.c.d", "a.b.c.d/len" and "a.b.c.d-e.f.g.h" — the last one because
 * this tool's own output uses ranges, so its output must be valid input (that is
 * what makes the ladder below composable and the golden tests round-trippable). */
static int parse_line(const char *line, uint32_t *lo, uint32_t *hi) {
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#' || *p == ';' || *p == '\0' || *p == '\n') return -1;

    const char *e = p;
    while (*e && *e != '\n' && *e != '\r' && *e != ' ' && *e != '\t'
           && *e != '/' && *e != '-') e++;
    uint32_t a;
    if (parse_addr(p, e, &a) != 0) return -1;

    if (*e == '/') {
        char *endp = NULL;
        long len = strtol(e + 1, &endp, 10);
        /* Косая без цифр — не /0, а обрезанная строка. strtol на пустом хвосте молча даёт
         * 0, и «10.0.2.0/» (типичный хвост недокачанного файла) становился 0.0.0.0/0 —
         * весь IPv4 одной строкой, к тому же законной по форме: проверка списка в
         * splify2-update-lists идёт ПОСЛЕ подгонки и такую строку пропускает. Хвост после
         * длины («/24x») — тот же брак. Длину, обрезанную до «/2», отсюда не отличить от
         * настоящей /2 — это забота того, кто скачивает. */
        if (endp == e + 1) return -1;
        if (*endp && *endp != '\n' && *endp != '\r' && *endp != ' ' && *endp != '\t') return -1;
        if (len < 0 || len > 32) return -1;
        uint32_t mask = len ? (uint32_t)(0xFFFFFFFFu << (32 - len)) : 0;
        *lo = a & mask;
        *hi = *lo | ~mask;
        return 0;
    }
    if (*e == '-') {
        const char *s2 = e + 1, *e2 = s2;
        while (*e2 && *e2 != '\n' && *e2 != '\r' && *e2 != ' ' && *e2 != '\t') e2++;
        uint32_t b;
        if (parse_addr(s2, e2, &b) != 0 || b < a) return -1;
        *lo = a;
        *hi = b;
        return 0;
    }
    *lo = *hi = a;
    return 0;
}

static int cmp_range(const void *x, const void *y) {
    const struct range *a = x, *b = y;
    if (a->lo != b->lo) return a->lo < b->lo ? -1 : 1;
    if (a->hi != b->hi) return a->hi < b->hi ? -1 : 1;
    return 0;
}

/* Поразрядная сортировка по lo — вместо qsort, и это не вкусовщина, а замер.
 *
 * qsort в musl это smoothsort, и на полумиллионе диапазонов он стоил 0,255 с против
 * 0,058 с у glibc — то есть роутерная сборка платит за сортировку вчетверо больше, чем
 * машина разработчика. Фазовый разбор `steer fit` на списке 518 394 строк (x86, musl,
 * -Os) показал, что сортировка и есть единственная величина, которая имеет значение:
 * чтение 0,038, СОРТИРОВКА 0,286, слияние 0,001, лестница 0,018, вывод 0,021.
 *
 * На MT7621 разрыв больше, а не меньше: массив 518k×8 это 4,1 МБ, на x86 он живёт в L2
 * и L3, а на 24Kc кэша второго уровня нет вовсе — каждое сравнение smoothsort это
 * косвенный вызов через указатель плюс два случайных обращения по ~150 нс. Поразрядная,
 * наоборот, читает подряд и пишет в 256 корзин: 256 строк кэша это 8 КБ, влезает в L1.
 *
 * Почему хватает порядка ТОЛЬКО по lo: merge_sorted при пересечении берёт максимум hi
 * (см. его тело), поэтому взаимный порядок равных lo на результат не влияет. Полное
 * сравнение из cmp_range нужно было qsort'у как отношение, а не по существу задачи.
 *
 * Черновик статический и растёт по надобности: merge_lossless зовётся перед каждой
 * попыткой подгонки и после каждой ступени, а выделять и отдавать четыре мегабайта на
 * каждый вызов — это ровно та работа, которую мы здесь убираем. `steer fit` — процесс
 * одноразовый, поэтому память возвращается его завершением. */
static struct range *g_rsort;
static size_t g_rsort_cap;

static void sort_by_lo(struct range *v, size_t n) {
    /* На коротких списках поразрядная не выигрывает: четыре прохода по массиву дороже
     * одной сортировки на десятке элементов. Порог с запасом. */
    if (n < 64) { qsort(v, n, sizeof(*v), cmp_range); return; }
    if (g_rsort_cap < n) {
        struct range *nb = realloc(g_rsort, n * sizeof(*nb));
        if (!nb) { qsort(v, n, sizeof(*v), cmp_range); return; }  /* нет памяти — не беда */
        g_rsort = nb;
        g_rsort_cap = n;
    }
    struct range *src = v, *dst = g_rsort;
    for (int shift = 0; shift < 32; shift += 8) {
        size_t cnt[256] = {0};
        for (size_t i = 0; i < n; i++) cnt[(src[i].lo >> shift) & 0xFF]++;
        /* Проход можно пропустить целиком, когда все ключи в одной корзине: у списков
         * префиксов старший байт часто однороден, и это снимает четверть работы. */
        size_t nonzero = 0;
        for (int b = 0; b < 256; b++) if (cnt[b]) nonzero++;
        if (nonzero <= 1) continue;
        size_t pos = 0;
        for (int b = 0; b < 256; b++) { size_t c = cnt[b]; cnt[b] = pos; pos += c; }
        for (size_t i = 0; i < n; i++) dst[cnt[(src[i].lo >> shift) & 0xFF]++] = src[i];
        struct range *t = src; src = dst; dst = t;
    }
    /* Нечётное число выполненных проходов оставляет результат в черновике. */
    if (src != v) memcpy(v, src, n * sizeof(*v));
}

/* Слияние соседей, когда список УЖЕ упорядочен по lo. Выход collapse_level
 * упорядочен по построению (обход идёт по возрастанию, и каждая ветка кладёт
 * lo не меньше предыдущего — пересечения возможны, порядок нет), а этому
 * проходу порядок и достаточен: сортировать его заново — значит гонять
 * qsort по десяткам тысяч диапазонов на каждую ступень лестницы уровней,
 * и на большом списке именно эти сортировки доминировали во времени fit. */
static void merge_sorted(struct list *l) {
    if (l->n == 0) return;
    size_t w = 0;
    for (size_t i = 1; i < l->n; i++) {
        /* +1 in 64-bit: hi can be 255.255.255.255 and hi+1 would wrap. */
        if ((uint64_t)l->v[i].lo <= (uint64_t)l->v[w].hi + 1) {
            if (l->v[i].hi > l->v[w].hi) l->v[w].hi = l->v[i].hi;
        } else {
            l->v[++w] = l->v[i];
        }
    }
    l->n = w + 1;
}

/* Lossless: join ranges that overlap or touch. Nothing here widens coverage, so it
 * runs before every fit attempt and after every collapse level. */
static void merge_lossless(struct list *l) {
    if (l->n == 0) return;
    sort_by_lo(l->v, l->n);
    merge_sorted(l);
}

/* После слияния диапазоны не пересекаются. Вся IPv4 /0 занимает 2^32 адресов. */
static uint64_t merged_addresses(const struct list *l) {
    uint64_t total = 0;
    for (size_t i = 0; i < l->n; i++)
        total += (uint64_t)l->v[i].hi - l->v[i].lo + 1;
    return total;
}

/* ---- exclusions ---------------------------------------------------------- */
/* Addresses that must NOT be swallowed by a widening — in splify's case the RU/CN
 * list, because an address dragged into a tunnel-bound range loses its direct
 * route. Checked PER CANDIDATE network, which is what keeps this cheap: the shell
 * version checked every gap bridge, and a refused bridge is exactly what made wide
 * slack fragment the list and grow it. */
static struct list g_excl;

static int excl_hits(uint32_t lo, uint32_t hi) {
    if (g_excl.n == 0) return 0;
    size_t a = 0, b = g_excl.n;
    while (a < b) {                       /* first range with hi >= lo */
        size_t m = a + (b - a) / 2;
        if (g_excl.v[m].hi < lo) a = m + 1; else b = m;
    }
    return a < g_excl.n && g_excl.v[a].lo <= hi;
}

/* ---- density collapse ---------------------------------------------------- */
/* One pass over the sorted list: for each /LEVEL network, count the entries that
 * fall entirely inside it; if there are at least MIN_COUNT of them and the network
 * holds nothing excluded, replace them all with the network itself. */
/* What to do with a candidate network that holds excluded addresses. Measured on
 * the RU blocklist against the 44 095-prefix RU/CN exclusion:
 *
 *   REFUSE  14 665 elements — 4 400 collapses lost to the exclusion, does not fit
 *   PUNCH   10 225 + 443    — collapse anyway and hand the 443 intersecting
 *                             excluded ranges back to the caller
 *
 * PUNCH wins by 10x because the exclusion is enormous (44k prefixes) while its
 * overlap with dense blocklist /24s is tiny (443 ranges in 361 networks). The
 * caller keeps those ranges direct in a higher-priority channel, so coverage of
 * the blocklist AND of the excluded addresses is complete — which REFUSE cannot
 * achieve at this budget at all. */
enum excl_mode { EXCL_REFUSE, EXCL_PUNCH };
static enum excl_mode g_excl_mode = EXCL_REFUSE;
static struct list g_punch;   /* excluded ranges swallowed by a collapse */

static void punch_record(uint32_t lo, uint32_t hi) {
    if (g_excl.n == 0) return;
    size_t a = 0, b = g_excl.n;
    while (a < b) {
        size_t m = a + (b - a) / 2;
        if (g_excl.v[m].hi < lo) a = m + 1; else b = m;
    }
    for (size_t i = a; i < g_excl.n && g_excl.v[i].lo <= hi; i++) {
        uint32_t s = g_excl.v[i].lo > lo ? g_excl.v[i].lo : lo;
        uint32_t e = g_excl.v[i].hi < hi ? g_excl.v[i].hi : hi;
        list_push(&g_punch, s, e);
    }
}

static void collapse_level(struct list *l, unsigned level, size_t min_count) {
    if (level == 0 || level > 32 || l->n == 0) return;
    uint32_t mask = (uint32_t)(0xFFFFFFFFu << (32 - level));

    /* Уплотнение НА МЕСТЕ: каждая ветка записывает не больше диапазонов, чем
     * прочла (широкий — 1 за 1, схлопывание — 1 за j-i, сохранение — j-i за
     * j-i), поэтому позиция записи w никогда не обгоняет позицию чтения i.
     * Прежний вариант собирал результат во второй список того же размера —
     * то есть удваивал пиковую память ровно той операции, ради которой fit
     * и существует: уместить большой список в память слабого роутера. */
    size_t i = 0, w = 0;
    while (i < l->n) {
        uint32_t net = l->v[i].lo & mask;
        uint32_t net_end = net | ~mask;

        /* A range wider than one network cannot be "inside" it — keep it as is and
         * move on, or the walk would not advance. */
        if (l->v[i].hi > net_end) {
            l->v[w++] = l->v[i];
            i++;
            continue;
        }
        size_t j = i;
        while (j < l->n && l->v[j].lo >= net && l->v[j].hi <= net_end) j++;
        int blocked = excl_hits(net, net_end);
        if (j - i >= min_count && (!blocked || g_excl_mode == EXCL_PUNCH)) {
            if (blocked) punch_record(net, net_end);
            l->v[w].lo = net;
            l->v[w].hi = net_end;
            w++;
        } else {
            for (size_t k = i; k < j; k++) l->v[w++] = l->v[k];
        }
        i = j;
    }
    l->n = w;
    /* Выход упорядочен по построению — сортировка не нужна, только слияние. */
    merge_sorted(l);
}

/* ---- output -------------------------------------------------------------- */
/* Вывод без разбора форматной строки и без блокировки FILE на элемент.
 *
 * Замер на 441 451 выписанной строке: snprintf+fprintf стоили 347 нс на строку в сборке
 * с musl (186 нс с glibc), свой форматтер в свой буфер — 10 нс. Тридцать пять раз, и
 * причина ровно та, которую src/compile/print.c уже назвал у emit_elements («fputs, а не
 * fprintf: на списке в сотни тысяч элементов разбор форматной строки на каждый — это
 * заметная доля времени apply»). Здесь этот вывод просто не был донесён.
 *
 * Второй источник — умолчание буфера musl в 1 КБ: 7,3 МБ текста уходили ~7100 вызовами
 * write вместо ~110. Поэтому буфер свой и крупный, а не setvbuf: он же снимает
 * блокировку FILE, которую stdio берёт на каждый из полумиллиона вызовов.
 *
 * Байты адреса — это три десятичных цифры, и записать их вручную дешевле, чем один раз
 * разобрать "%u.%u.%u.%u". */
/* Для отчёта — по-прежнему snprintf: он там вызывается один раз за прогон, и своя
 * реализация ради одного вызова была бы дороже в чтении, чем в такте. */
static void fmt_addr(uint32_t a, char *buf, size_t n) {
    snprintf(buf, n, "%u.%u.%u.%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255);
}

#define OUTBUF_SZ (64 * 1024)
static char g_outbuf[OUTBUF_SZ];
static size_t g_outbuf_n;

static void out_flush(FILE *f) {
    if (g_outbuf_n) { fwrite(g_outbuf, 1, g_outbuf_n, f); g_outbuf_n = 0; }
}

static FILE *fit_open(struct output_file *out) {
    if (output_open(out, OUTPUT_FIT) == 0) return out->file;
    fprintf(stderr, "steer aggregate: %s: %s\n", out->name, strerror(errno));
    output_dispose(out);
    return NULL;
}

static int finish_output(struct output_file *out) {
    const char *path = out->name ? out->name : (out->file == stdout ? "stdout" : "stderr");
    int rc = -1;
    if (output_close(out, 1) != 0)
        fprintf(stderr, "steer fit: %s не записался до конца: %s\n", path, strerror(errno));
    else if (output_publish(out) != 0)
        fprintf(stderr, "steer fit: не заменить %s: %s\n", path, strerror(errno));
    else if (out->published_dir && output_sync_dir(out->published_dir) != 0)
        fprintf(stderr, "steer fit: не сохранить изменения каталога %s: %s\n", out->published_dir, strerror(errno));
    else
        rc = 0;
    output_dispose(out);
    return rc;
}

/* Место под самую длинную строку: два адреса, дефис и перевод строки — 32 байта с
 * запасом. Сброс делается ДО записи, а не после, чтобы в буфере всегда было место. */
static void out_reserve(FILE *f) {
    if (g_outbuf_n + 32 > OUTBUF_SZ) out_flush(f);
}

static char *put_addr(char *p, uint32_t a) {
    for (int sh = 24; ; sh -= 8) {
        unsigned v = (a >> sh) & 255;
        if (v >= 100) { *p++ = (char)('0' + v / 100); v %= 100; *p++ = (char)('0' + v / 10); }
        else if (v >= 10) { *p++ = (char)('0' + v / 10); }
        *p++ = (char)('0' + v % 10);
        if (!sh) break;
        *p++ = '.';
    }
    return p;
}

static char *put_uint(char *p, unsigned v) {
    char t[3];
    int n = 0;
    do { t[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (n) *p++ = t[--n];
    return p;
}

/* A range as one CIDR when it happens to be aligned, else as "lo-hi". nft accepts
 * both in an interval set and stores either as ONE element, so this never trades
 * memory for looks. */
static void emit_range(FILE *f, uint32_t lo, uint32_t hi) {
    out_reserve(f);
    char *p = g_outbuf + g_outbuf_n;
    uint64_t size = (uint64_t)hi - lo + 1;
    if ((size & (size - 1)) == 0 && (lo & (uint32_t)(size - 1)) == 0) {
        unsigned len = 32;
        while (((uint64_t)1 << (32 - len)) < size) len--;
        p = put_addr(p, lo);
        if (len != 32) { *p++ = '/'; p = put_uint(p, len); }
    } else {
        p = put_addr(p, lo);
        *p++ = '-';
        p = put_addr(p, hi);
    }
    *p++ = '\n';
    g_outbuf_n = (size_t)(p - g_outbuf);
}

/* ---- строки IPv6: мимо подгонки, но не мимо вывода (docs/architecture.md, «4б») -------------
 *
 * До 1.9 строка IPv6 считалась испорченной («malformed») и из вывода пропадала: список, где
 * рядом подсети IPv4 и IPv6, выходил из подгонки без своей половины IPv6, а раз IPv6 ничем не
 * маршрутизировался, пропажу не замечал никто. С 1.9 строки IPv6 идут в парный набор ipv6_addr, и
 * терять их нельзя.
 *
 * РЕШЕНИЕ: строки IPv6 проходят сквозь подгонку как есть — не сливаются, не укрупняются и в бюджет
 * не входят. Бюджет считает элементы набора IPv4, ради памяти которого подгонка и заведена (список
 * РКН — десятки тысяч подсетей IPv4); у IPv6 свой набор, и подсетей IPv6 в тех же списках — единицы
 * и десятки: лестница укрупнения, подобранная по плотности IPv4 (/24 при двух адресах и выше),
 * к ним неприменима, а своя ради десятка строк не окупится. Одно правило соблюдается и для них:
 * строка IPv6, задевающая исключение IPv6 из --exclude, в вывод не идёт (исключение обязано не
 * попасть в результат) и считается отдельно. В отчёте — "v6" (прошло) и "v6_excluded". */
struct v6r { uint64_t lh, ll, hh, hl; };     /* [lo, hi] — старшее и младшее слово каждого */
struct v6list { char **s; struct v6r *r; size_t n, cap; };
static struct v6list g_v6, g_v6_excl;
static unsigned long g_v6_dropped;

/* Строка IPv6: «адрес», «адрес/длина», «a-b». 0 — разобрана, диапазон в *r. */
static int parse_v6(const char *p, struct v6r *r) {
    char buf[128];
    size_t n = strcspn(p, " \t\r\n");
    if (!n || n >= sizeof(buf) || !memchr(p, ':', n)) return -1;
    memcpy(buf, p, n);
    buf[n] = '\0';
    unsigned char a[16], b[16];
    char *dash = strchr(buf, '-'), *sl = strchr(buf, '/');
    int plen = 128;
    if (dash) {
        *dash = '\0';
        if (inet_pton(AF_INET6, buf, a) != 1 || inet_pton(AF_INET6, dash + 1, b) != 1) return -1;
    } else {
        if (sl) {
            *sl = '\0';
            char *e = NULL;
            long v = strtol(sl + 1, &e, 10);
            if (e == sl + 1 || *e || v < 0 || v > 128) return -1;
            plen = (int)v;
        }
        if (inet_pton(AF_INET6, buf, a) != 1) return -1;
        memcpy(b, a, 16);
        for (int i = 0; i < 16; i++) {
            int keep = plen - i * 8;
            unsigned char m = keep >= 8 ? 0xff : keep <= 0 ? 0 : (unsigned char)(0xff << (8 - keep));
            a[i] &= m;
            b[i] |= (unsigned char)~m;
        }
    }
    uint64_t w[4] = { 0, 0, 0, 0 };
    for (int i = 0; i < 8; i++) {
        w[0] = (w[0] << 8) | a[i];
        w[1] = (w[1] << 8) | a[8 + i];
        w[2] = (w[2] << 8) | b[i];
        w[3] = (w[3] << 8) | b[8 + i];
    }
    r->lh = w[0]; r->ll = w[1]; r->hh = w[2]; r->hl = w[3];
    if (r->lh > r->hh || (r->lh == r->hh && r->ll > r->hl)) return -1;
    return 0;
}

static void v6_push(struct v6list *l, const char *line, const struct v6r *r) {
    if (l->n == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 16;
        char **ns = realloc(l->s, nc * sizeof(*ns));
        struct v6r *nr = realloc(l->r, nc * sizeof(*nr));
        if (!ns || !nr) die("не хватает памяти");
        l->s = ns;
        l->r = nr;
        l->cap = nc;
    }
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    size_t n = strcspn(p, " \t\r\n");
    char *c = malloc(n + 1);
    if (!c) die("не хватает памяти");
    memcpy(c, p, n);
    c[n] = '\0';
    l->s[l->n] = c;
    l->r[l->n] = *r;
    l->n++;
}

/* Задевает ли диапазон хоть одно исключение IPv6. Исключений — единицы: перебор. */
static int v6_excluded(const struct v6r *r) {
    for (size_t i = 0; i < g_v6_excl.n; i++) {
        const struct v6r *x = &g_v6_excl.r[i];
        int r_lo_le_x_hi = r->lh < x->hh || (r->lh == x->hh && r->ll <= x->hl);
        int x_lo_le_r_hi = x->lh < r->hh || (x->lh == r->hh && x->ll <= r->hl);
        if (r_lo_le_x_hi && x_lo_le_r_hi) return 1;
    }
    return 0;
}

static void read_file(const char *path, struct list *l, unsigned long *bad, struct v6list *v6) {
    FILE *f = strcmp(path, "-") ? fopen(path, "r") : stdin;
    if (!f) { fprintf(stderr, "steer aggregate: %s: %s\n", path, strerror(errno)); exit(2); }
    /* Нужна только первая колонка. Хвост длинного комментария не должен
     * стать ещё одним адресом, а длина строки — определять расход памяти. */
    for (;;) {
        char line[256];
        size_t n = 0;
        int c;
        do c = getc_unlocked(f); while (c == ' ' || c == '\t');
        if (c == EOF) break;
        while (c != EOF && c != '\n' && c != '\r' && c != ' ' && c != '\t') {
            if (n < sizeof(line)) line[n++] = (char)c;
            c = getc_unlocked(f);
        }
        while (c != EOF && c != '\n') c = getc_unlocked(f);
        if (n == sizeof(line) || memchr(line, 0, n)) {
            if (bad) (*bad)++;
            continue;
        }
        line[n] = 0;
        uint32_t lo, hi;
        struct v6r r;
        if (parse_line(line, &lo, &hi) == 0) list_push(l, lo, hi);
        else if (v6 && parse_v6(line, &r) == 0) v6_push(v6, line, &r);
        else if (bad) (*bad)++;
    }
    int error = ferror(f) ? (errno ? errno : EIO) : 0;
    if (f != stdin && fclose(f) && !error) error = errno;
    if (error) {
        fprintf(stderr, "steer fit: %s не прочитан до конца: %s\n", path, strerror(error));
        exit(2);
    }
}

/* Флаги фиттера печатает он сам, а не таблица в src/cli/cli.c: у fit свой разбор
 * аргументов, и описание, лежащее отдельно от него, разошлось бы с ним при первой же
 * правке. Формат строк — тот же, что у общих флагов, чтобы `steer fit --help`
 * читался как продолжение `steer help`, а не как чужой текст. */
void aggregate_usage_flags(FILE *out) {
    fputs("  --budget N               сколько элементов набора можно занять\n"
          "  --exclude ФАЙЛ           префиксы, которые не должны попасть в результат\n"
          "  --punch-out ФАЙЛ         объединять поверх исключений, а сами исключения\n"
          "                           выписать сюда — их держат отдельным каналом выше\n"
          "  --min-count N            сколько соседей оправдывают объединение (по умолчанию 2)\n"
          "  --levels 'ДЛИНА:МИН ...' лестница объединения (по умолчанию 24:2 22:4 20:8 16:16)\n"
          "  --report ФАЙЛ            куда положить JSON-отчёт о цене (по умолчанию stderr)\n"
          "  --truncate               разрешить отрезать хвост, если иначе не влезает\n", out);
}

/* Число, а не «сколько получится». strtoul на «abc» молча даёт 0, а нуль здесь значит
 * «бюджета нет» — то есть `--budget abc` уводил список НЕУЖАТЫМ, с отчётом "fits":true и
 * кодом 0. Именно этот сценарий фиттер и должен был предотвращать: splify2 передаёт сюда
 * бюджет из настроек, и испорченное значение означало бы список, не влезающий в память
 * роутера, о чём никто не узнает. Контракт обещает отказ на не-числе — вот он. */
static unsigned long num_arg(const char *flag, const char *s) {
    char *end;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (end == s || *end || errno == ERANGE || s[strspn(s, " \t\r\n\v\f")] == '-') {
        fprintf(stderr, "steer: fit: %s: нужно целое число, а не «%s»\n", flag, s);
        exit(2);
    }
    return v;
}

static void usage(void) {
    fputs("steer: fit: непонятный флаг\n"
          "использование: steer fit [ФАЙЛ] [флаги]\n"
          "флаги:\n", stderr);
    aggregate_usage_flags(stderr);
    fputs("подробности: steer help fit\n", stderr);
    exit(2);
}

/* Подкомандой, а не отдельным бинарником: фиттер и компилятор обязаны ехать вместе.
 * Раздельная поставка означала бы роутер, где движок есть, а подогнать список нечем —
 * ровно тот случай, для которого фиттер и написан. */
int aggregate_main(int argc, char **argv) {
    const char *in = "-", *excl_path = NULL, *report_path = NULL, *punch_path = NULL;
    const char *levels = "24:2 22:4 20:8 16:16";
    size_t budget = 0, min_count = 2;
    int do_truncate = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--budget") && i + 1 < argc) budget = num_arg("--budget", argv[++i]);
        else if (!strcmp(argv[i], "--exclude") && i + 1 < argc) excl_path = argv[++i];
        else if (!strcmp(argv[i], "--min-count") && i + 1 < argc) min_count = num_arg("--min-count", argv[++i]);
        else if (!strcmp(argv[i], "--report") && i + 1 < argc) report_path = argv[++i];
        else if (!strcmp(argv[i], "--levels") && i + 1 < argc) levels = argv[++i];
        else if (!strcmp(argv[i], "--truncate")) do_truncate = 1;
        else if (!strcmp(argv[i], "--punch-out") && i + 1 < argc) {
            punch_path = argv[++i];
            g_excl_mode = EXCL_PUNCH;
        }
        /* --help сюда не доходит: его перехватывает main() и печатает справку из
         * таблицы вместе с этими же флагами. Ветка оставлена на случай прямого
         * вызова aggregate_main() — например, из стенда. */
        else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            fputs("использование: steer fit [ФАЙЛ] [флаги]\nфлаги:\n", stdout);
            aggregate_usage_flags(stdout);
            return 0;
        }
        else if (argv[i][0] == '-' && argv[i][1]) usage();
        else in = argv[i];
    }
    if (min_count < 1) min_count = 1;

    /* Merged and sorted, because excl_hits() binary-searches it. */
    if (excl_path) {
        read_file(excl_path, &g_excl, NULL, &g_v6_excl);
        merge_lossless(&g_excl);
    }

    struct list l = {0};
    unsigned long bad = 0;
    read_file(in, &l, &bad, &g_v6);
    size_t src_n = l.n;
    merge_lossless(&l);

    uint64_t waste = 0;
    unsigned used_level = 0;
    int truncated = 0;

    /* Ladder, cheapest first: stop at the first level that fits. A router with room
     * to spare must not route one extra address, which is why this never starts
     * from the widest level. */
    if (budget && l.n > budget) {
        const uint64_t initial = merged_addresses(&l);
        const char *p = levels;
        while (*p && l.n > budget) {
            char *endp = NULL;
            unsigned long lvl = strtoul(p, &endp, 10);
            if (endp == p) break;
            p = endp;
            /* Optional per-level threshold, "24:2". A wider network MUST demand more
             * entries: at a flat threshold of 2, a /16 holding two lonely addresses
             * would swallow 65 534 of them for one element saved. The default ladder
             * keeps the waste-per-element-saved roughly flat. */
            size_t mc = min_count;
            if (*p == ':') {
                p++;
                mc = strtoul(p, &endp, 10);
                p = endp;
                if (mc < 1) mc = 1;
            }
            while (*p == ' ' || *p == ',') p++;
            if (lvl == 0 || lvl > 32) continue;
            size_t before = l.n;
            collapse_level(&l, lvl, mc);
            /* Only a level that actually changed something gets reported — saying
             * "level 16" for a run where nothing collapsed reads as if the widest
             * rung had been used. */
            if (l.n != before) used_level = lvl;
        }
        /* Каждая ступень сохраняет или расширяет объединение. Соседний
         * диапазон может уже покрывать край кандидата, не входя в его j-i. */
        waste = merged_addresses(&l) - initial;
    }

    /* Dropping the tail is a hole in coverage, not a smaller list, so it is OPT-IN:
     * without --truncate the tool emits everything it has and reports fits:false,
     * leaving the caller to choose between a hole and no list at all. Defaulting to
     * truncation is how a router ends up silently unprotected above one address with
     * nothing in the logs to connect the symptom to memory.
     *
     * When it is requested, the report must name the boundary — "kept 19122 of
     * 30726" tells a user nothing they can act on, "protected through 198.38.96.0"
     * does. */
    uint32_t covered_through = 0;
    int fits = !(budget && l.n > budget);
    if (!fits && do_truncate) {
        l.n = budget;
        truncated = 1;
        if (l.n) covered_through = l.v[l.n - 1].hi;
    }

    struct sigaction ignore = { .sa_handler = SIG_IGN }, previous;
    sigemptyset(&ignore.sa_mask);
    if (sigaction(SIGPIPE, &ignore, &previous) != 0) {
        fprintf(stderr, "steer fit: не обработать SIGPIPE: %s\n", strerror(errno));
        return 2;
    }
    int rc = 2;                         /* Ошибка записи, а не недостаточный бюджет. */
    /* Сначала диапазоны, нужные вызывающему для исключений: без них основной
     * результат применять нельзя. Не выдаём основной список и JSON при отказе. */
    if (punch_path) {
        merge_lossless(&g_punch);
        struct output_file punch = { .name = punch_path };
        FILE *pf = fit_open(&punch);
        if (!pf) goto done;
        for (size_t i = 0; i < g_punch.n; i++) emit_range(pf, g_punch.v[i].lo, g_punch.v[i].hi);
        out_flush(pf);
        if (finish_output(&punch) != 0) goto done;
    }

    for (size_t i = 0; i < l.n; i++) emit_range(stdout, l.v[i].lo, l.v[i].hi);
    /* Свой буфер обязан быть сброшен явно: он не stdio, и его никто не допишет за нас
     * ни на exit, ни на fclose. Один забытый сброс здесь — это молча урезанный список. */
    out_flush(stdout);
    /* Строки IPv6 — после IPv4, как пришли (см. «строки IPv6» выше). */
    size_t v6_out = 0;
    for (size_t i = 0; i < g_v6.n; i++) {
        if (v6_excluded(&g_v6.r[i])) { g_v6_dropped++; continue; }
        fputs(g_v6.s[i], stdout);
        fputc('\n', stdout);
        v6_out++;
    }
    if (finish_output(&(struct output_file){ .file = stdout }) != 0) goto done;

    struct output_file report = { .name = report_path };
    if (report_path) {
        if (!fit_open(&report)) goto done;
    } else {
        report.file = stderr;
    }
    FILE *rf = report.file;
    fprintf(rf, "{\"source\":%zu,\"kept\":%zu,\"waste_addresses\":%" PRIu64
                ",\"level\":%u,\"min_count\":%zu,\"malformed\":%lu,\"truncated\":%s",
            src_n, l.n, waste, used_level, min_count, bad, truncated ? "true" : "false");
    fprintf(rf, ",\"fits\":%s,\"punched\":%zu", fits ? "true" : "false", g_punch.n);
    /* Поля IPv6 — только когда строки IPv6 были: отчёт списка из одних IPv4 прежний до байта. */
    if (g_v6.n) fprintf(rf, ",\"v6\":%zu,\"v6_excluded\":%lu", v6_out, g_v6_dropped);
    if (truncated) {
        char a[16];
        fmt_addr(covered_through, a, sizeof(a));
        fprintf(rf, ",\"covered_through\":\"%s\"", a);
    }
    fprintf(rf, "}\n");
    if (finish_output(&report) == 0) rc = fits ? 0 : 1;
done:
    (void)sigaction(SIGPIPE, &previous, NULL);
    return rc;
}
