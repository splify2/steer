#include "dnsd_int.h"
#include "srsplan.h"

struct dchan *g_dch;
size_t g_dch_n, g_dch_cap;

/* Место под ещё один доменный канал (обнулённый). Каналов не «не больше 64»: массив растёт. */
struct dchan *dch_new(void) {
    if (g_dch_n == g_dch_cap) {
        size_t nc = g_dch_cap ? g_dch_cap * 2 : 16;
        struct dchan *p = realloc(g_dch, nc * sizeof(*p));
        if (!p) return NULL;
        g_dch = p;
        g_dch_cap = nc;
    }
    struct dchan *d = &g_dch[g_dch_n];
    memset(d, 0, sizeof(*d));
    return d;
}

/* Апстримы и кэш из таблицы (dup.h). Здесь, а не в dup.c: демон линкует только table.c и
 * tabfmt.c (DNSD_TABLE_SRC), без транспортов резолвера. */
struct dup_cfg *g_dup_cfg;
size_t g_dup_cfg_n, g_dup_cfg_cap;
unsigned g_dup_other;
struct dcache_cfg g_dcache_cfg;
int g_dmap_disabled;

/* ---- наборы каналов имени (chm_t, dnsd_int.h) ------------------------------------------------
 *
 * Различные наборы — битовые строки любой длины, каждая под своим номером (с единицы). Строка без
 * старших нулевых слов, поэтому набор из первых 64 каналов — одно слово, а набор с каналом 300 —
 * пять. Поиск по содержимому — открытой адресацией по FNV: различных наборов единицы, а спросить
 * номер надо на каждый запрос имени. */
struct chm_blk { size_t nw; uint64_t *w; };
static struct chm_blk *g_chm;
static size_t g_chm_n, g_chm_cap;
static uint32_t *g_chm_ht;          /* номер набора; 0 — свободно */
static size_t g_chm_ht_cap;

static uint64_t chm_hash(const uint64_t *w, size_t nw) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < nw; i++) { h ^= w[i]; h *= 1099511628211ULL; h ^= h >> 29; }
    return h;
}

static int chm_ht_grow(void) {
    size_t nc = g_chm_ht_cap ? g_chm_ht_cap * 2 : 64;
    uint32_t *nt = calloc(nc, sizeof(*nt));
    if (!nt) return -1;
    for (size_t i = 0; i < g_chm_n; i++) {
        size_t k = chm_hash(g_chm[i].w, g_chm[i].nw) & (nc - 1);
        while (nt[k]) k = (k + 1) & (nc - 1);
        nt[k] = (uint32_t)(i + 1);
    }
    free(g_chm_ht);
    g_chm_ht = nt;
    g_chm_ht_cap = nc;
    return 0;
}

/* Номер набора с такими словами (старшие нулевые слова отбрасываются). 0 — набор пуст. При
 * нехватке памяти — 0: имя остаётся без набора, то есть идёт прежним путём наверх. */
static chm_t chm_intern(const uint64_t *w, size_t nw) {
    while (nw && !w[nw - 1]) nw--;
    if (!nw) return 0;
    if ((g_chm_n + 1) * 2 > g_chm_ht_cap && chm_ht_grow() != 0) return 0;
    size_t k = chm_hash(w, nw) & (g_chm_ht_cap - 1);
    while (g_chm_ht[k]) {
        const struct chm_blk *b = &g_chm[g_chm_ht[k] - 1];
        if (b->nw == nw && !memcmp(b->w, w, nw * sizeof(*w))) return g_chm_ht[k];
        k = (k + 1) & (g_chm_ht_cap - 1);
    }
    if (g_chm_n == g_chm_cap) {
        size_t nc = g_chm_cap ? g_chm_cap * 2 : 32;
        struct chm_blk *nb = realloc(g_chm, nc * sizeof(*nb));
        if (!nb) return 0;
        g_chm = nb;
        g_chm_cap = nc;
    }
    uint64_t *cp = malloc(nw * sizeof(*cp));
    if (!cp) return 0;
    memcpy(cp, w, nw * sizeof(*cp));
    g_chm[g_chm_n].w = cp;
    g_chm[g_chm_n].nw = nw;
    g_chm_n++;
    g_chm_ht[k] = (uint32_t)g_chm_n;
    return (chm_t)g_chm_n;
}

static size_t chm_words(chm_t m, const uint64_t **w) {
    if (!m || m > g_chm_n) { *w = NULL; return 0; }
    *w = g_chm[m - 1].w;
    return g_chm[m - 1].nw;
}

chm_t chm_one(size_t ch) {
    size_t nw = ch / 64 + 1;
    uint64_t *w = calloc(nw, sizeof(*w));
    if (!w) return 0;
    w[ch / 64] = 1ULL << (ch % 64);
    chm_t r = chm_intern(w, nw);
    free(w);
    return r;
}

int chm_has(chm_t m, size_t ch) {
    const uint64_t *w;
    size_t nw = chm_words(m, &w);
    return ch / 64 < nw && (w[ch / 64] >> (ch % 64)) & 1u;
}

chm_t chm_or(chm_t a, chm_t b) {
    if (!a) return b;
    if (!b || a == b) return a;
    const uint64_t *wa, *wb;
    size_t na = chm_words(a, &wa), nb = chm_words(b, &wb), n = na > nb ? na : nb;
    uint64_t *w = calloc(n, sizeof(*w));
    if (!w) return a;
    for (size_t i = 0; i < n; i++) w[i] = (i < na ? wa[i] : 0) | (i < nb ? wb[i] : 0);
    chm_t r = chm_intern(w, n);
    free(w);
    return r;
}

chm_t chm_andn(chm_t a, chm_t b) {
    if (!a || !b) return a;
    const uint64_t *wa, *wb;
    size_t na = chm_words(a, &wa), nb = chm_words(b, &wb);
    uint64_t *w = calloc(na, sizeof(*w));
    if (!w) return a;
    for (size_t i = 0; i < na; i++) w[i] = wa[i] & ~(i < nb ? wb[i] : 0);
    chm_t r = chm_intern(w, na);
    free(w);
    return r;
}

chm_t chm_upto(chm_t m, size_t n) {
    const uint64_t *wm;
    size_t nm = chm_words(m, &wm);
    if (!nm) return 0;
    if (nm * 64 <= n) return m;
    size_t nw = n / 64 + (n % 64 ? 1 : 0);
    uint64_t *w = calloc(nw ? nw : 1, sizeof(*w));
    if (!w) return m;
    for (size_t i = 0; i < nw && i < nm; i++) w[i] = wm[i];
    if (n % 64 && nw) w[nw - 1] &= (1ULL << (n % 64)) - 1ULL;
    chm_t r = chm_intern(w, nw);
    free(w);
    return r;
}

/* Все доменные каналы, которым принадлежит имя, — набор каналов.
 *
 * ВСЕ, а не первый: одно имя законно названо в нескольких правилах (правило на
 * телевизор и правило на всю сеть), и каждому из них нужен свой набор, иначе клиенты
 * второго остаются с поддельным адресом, которого нет ни в одном правиле. Кто из
 * правил заберёт пакет, решает порядок цепочки — тот же порядок, в котором правила
 * стоят у человека на экране. */
/* ПОДБОР КАНАЛОВ ПО ИМЕНИ — один индекс на все каналы, а не проход по каналам.
 *
 * Прежде имя проверялось против каждого канала по очереди (dch_matches): у каждого свой индекс по
 * суффиксам, и запрос стоил «число каналов × число меток». Каналов у человека с десятком
 * правил бывает десятки, и это на каждый вопрос клиента и на каждую запись fake-IP при засеве.
 * Теперь суффиксы всех каналов лежат в ОДНОЙ таблице: запись — шаблон и два набора каналов (у кого
 * он доменный, у кого точный). Имя «a.b.c» спрашивает таблицу про «a.b.c», «b.c» и «c» — столько
 * поисков, сколько меток, — и получает набор каналов сразу, независимо от их числа.
 *
 * Не в индекс идут каналы, правила которых по суффиксу не найти: шаблоны и регулярные выражения
 * (fancy) и части с исключениями. Их единицы; они проверяются прежним dch_matches. Так же — каналы
 * с большим списком (DIX_BIG): у списка уже есть свой индекс, и ещё одна запись на каждое из сотен
 * тысяч имён рекламы стоила бы вдвое больше памяти ради одного поиска на запрос. Результат
 * тот же, что у прохода по всем каналам: набор всех, кому имя принадлежит.
 *
 * Индекс строится лениво, при первом подборе после любой смены правил: ruleset_add и ruleset_free
 * ставят g_dch_stale (rules.c), число каналов сверяется само. Ключи — указатели на шаблоны в
 * правилах каналов, не копии: правила живут до следующей смены, которая и сбросит индекс. */
#define DIX_BIG 8192     /* правил в канале: с этого числа канал подбирается своим индексом */
struct dix_ent { const char *pat; chm_t ns, ex; };
static struct {
    struct sindex ix;
    struct dix_ent *e;
    size_t n, cap;
    size_t *slow, slow_n;       /* каналы без индекса: подбор прежним dch_matches */
    size_t built;               /* g_dch_n при сборке */
    int ok;
} g_dix;

static const char *dix_key(const void *owner, uint32_t idx) {
    return ((const struct dix_ent *)owner)[idx].pat;
}

static void dix_reset(void) {
    sindex_free(&g_dix.ix);
    free(g_dix.e);
    free(g_dix.slow);
    memset(&g_dix, 0, sizeof(g_dix));
}

static int dix_add(const struct ruleset *rs, size_t ch, chm_t one) {
    enum rule_type type;
    size_t pos = 0;
    for (const char *pat; (pat = ruleset_plain(rs, &pos, &type)); ) {
        uint32_t hit = sindex_get(&g_dix.ix, g_dix.e, dix_key, pat);
        struct dix_ent *en;
        if (hit) {
            en = &g_dix.e[(hit & SIDX_IDX_MASK) - 1];
        } else {
            if (g_dix.n == g_dix.cap) {
                size_t nc = g_dix.cap ? g_dix.cap * 2 : 1024;
                struct dix_ent *ne = realloc(g_dix.e, nc * sizeof(*ne));
                if (!ne) return -1;
                g_dix.e = ne;
                g_dix.cap = nc;
            }
            en = &g_dix.e[g_dix.n];
            en->pat = pat;
            en->ns = en->ex = 0;
            if (sindex_put(&g_dix.ix, g_dix.e, dix_key, pat, (uint32_t)g_dix.n, 1) != 0) return -1;
            g_dix.n++;
        }
        chm_t *m = type == RULE_EXACT ? &en->ex : &en->ns;
        if (!chm_has(*m, ch)) *m = chm_or(*m, one);
    }
    return 0;
}

static int dix_build(void) {
    dix_reset();
    for (size_t i = 0; i < g_dch_n; i++) {
        const struct dchan *d = &g_dch[i];
        size_t n = d->rules.n;
        int slow = d->rules.fancy_n > 0;
        for (size_t p = 0; p < d->parts_n && !slow; p++) {
            slow = d->parts[p].has_excl || d->parts[p].rules.fancy_n > 0;
            n += d->parts[p].rules.n;
        }
        if (n >= DIX_BIG) slow = 1;
        if (slow) {
            size_t *ns = realloc(g_dix.slow, (g_dix.slow_n + 1) * sizeof(*ns));
            if (!ns) goto fail;
            g_dix.slow = ns;
            g_dix.slow[g_dix.slow_n++] = i;
            continue;
        }
        chm_t one = chm_one(i);
        if (dix_add(&d->rules, i, one) != 0) goto fail;
        for (size_t p = 0; p < d->parts_n; p++)
            if (dix_add(&d->parts[p].rules, i, one) != 0) goto fail;
    }
    g_dix.built = g_dch_n;
    g_dix.ok = 1;
    g_dch_stale = 0;
    return 0;
fail:
    dix_reset();
    return -1;
}

chm_t dch_match_mask(const char *host) {
    chm_t m = 0;
    if (g_dch_stale || !g_dix.ok || g_dix.built != g_dch_n) {
        if (dix_build() != 0) {                 /* нет памяти: прежний проход по каналам */
            for (size_t i = 0; i < g_dch_n; i++)
                if (dch_matches(&g_dch[i], host)) m = chm_or(m, chm_one(i));
            return m;
        }
    }
    char lower[MAX_HOSTNAME];
    size_t n = strlen(host);
    if (n >= sizeof(lower)) n = sizeof(lower) - 1;
    memcpy(lower, host, n);
    lower[n] = '\0';
    str_lower(lower);
    for (const char *suf = lower;;) {
        uint32_t hit = sindex_get(&g_dix.ix, g_dix.e, dix_key, suf);
        if (hit) {
            const struct dix_ent *en = &g_dix.e[(hit & SIDX_IDX_MASK) - 1];
            m = chm_or(m, en->ns);
            if (suf == lower) m = chm_or(m, en->ex);
        }
        const char *dot = strchr(suf, '.');
        if (!dot) break;
        suf = dot + 1;
    }
    for (size_t k = 0; k < g_dix.slow_n; k++) {
        size_t i = g_dix.slow[k];
        if (dch_matches(&g_dch[i], host)) m = chm_or(m, chm_one(i));
    }
    return m;
}

/* Первый (то есть старший по порядку правил) канал из набора; -1 — набор пуст.
 * Он и решает, каким будет ОТВЕТ клиенту: ответ один, а режимов у каналов два. */
int dch_first(chm_t mask) {
    const uint64_t *w;
    size_t nw = chm_words(mask, &w);
    for (size_t i = 0; i < nw; i++)
        if (w[i]) return (int)(i * 64 + (size_t)__builtin_ctzll(w[i]));
    return -1;
}

/* Только каналы поддельного адреса из набора. Канал реального адреса поддельный к
 * себе не берёт: в его наборе лежат настоящие адреса из ответа, а поддельного клиент
 * в этом режиме и не получает. */
chm_t dch_fakeip_only(chm_t mask) {
    for (size_t i = 0; i < g_dch_n; i++)
        if (g_dch[i].realip && chm_has(mask, i)) mask = chm_andn(mask, chm_one(i));
    return mask;
}

/* У всех ли каналов маски нет половины IPv4 (правила family: 6): тогда A имени — пустой ответ. */
int dch_none_v4(chm_t mask) {
    if (!mask) return 0;
    for (size_t i = 0; i < g_dch_n; i++)
        if (chm_has(mask, i) && (g_dch[i].fam & DCH_V4)) return 0;
    return 1;
}

int dch_all_v6(chm_t mask) {
    if (!mask) return 0;
    for (size_t i = 0; i < g_dch_n; i++)
        if (chm_has(mask, i) && !(g_dch[i].fam & DCH_V6)) return 0;
    return 1;
}

/* Сборка таблицы объявлена заранее: подпись считается по ней, а сама сборка описана ниже —
 * рядом с доводами о слиянии каналов, где ей и место. */

/* ПОДПИСЬ ТАБЛИЦЫ КАНАЛОВ: то, что SIGHUP перечитать НЕ может.
 *
 * Зачем она нужна. `reload_dnsd` после каждого apply убивал резолвер сигналом TERM, а procd
 * поднимает его заново не сразу, а через свою паузу (`respawn 3600 5 0`). Пять секунд
 * резолвера нет, заворот `udp dport 53 -> :5300` при этом стоит — и ВСЯ локальная сеть
 * получает на каждый запрос имени «port unreachable». Замерено на стенде в QEMU: ровно 5
 * секунд, первый запрос клиента после «Применить» не разрешается.
 *
 * Между тем резолвер умеет SIGHUP и по нему перечитывает файлы списков, не теряя запросов в
 * полёте (см. reload_rules). Чего HUP не делает — так это не пересобирает саму таблицу
 * каналов: имена наборов, режим realip и перечень файлов у каждого канала берутся из спеки
 * один раз, при запуске. Значит различать надо два случая, и различать их обязан ТОТ, КТО
 * ЗНАЕТ, — движок, а не init-скрипт по виду спеки.
 *
 * Отсюда подпись: строка на канал, «набор|режим|файлы». Резолвер пишет её при запуске в
 * каталог состояния, а команда `dnsd-sig` печатает то же самое по текущей спеке. Совпали —
 * достаточно HUP и провала нет вовсе; разошлись — нужен перезапуск, и пауза procd в этом
 * случае оправдана: конфигурация стала другой.
 *
 * Формат нарочно текстовый и построчный: его сравнивает оболочка, а не мы.
 *
 * Семейства канала (1.9) — в подписи тоже, тем же полем, что в таблице для демона («4» или
 * «46»): HUP таблицу каналов не пересобирает, и правило, у которого появилась или пропала
 * половина IPv6 (выход сменили на несущий IPv6), требует перезапуска. */
static void dch_signature(FILE *out) {
    if (g_dmap_disabled) fputs("export_map=0\n", out);
    for (size_t i = 0; i < g_dch_n; i++) {
        fprintf(out, "%s|%d|%s", g_dch[i].set, g_dch[i].block ? 2 : g_dch[i].realip ? 1 : 0,
                (g_dch[i].fam & DCH_V6) ? "46" : "4");
        for (size_t k = 0; k < g_dch[i].rules_n; k++)
            fprintf(out, "|%s", g_dch[i].rules_path[k]);
        fprintf(out, "\n");
    }
}

/* Путь подписи. Рядом с остальным состоянием, тем же швом --state-dir: стенду нужно писать
 * её в песочницу, а не в /var/lib роутера, на котором он идёт. */
static void dch_sig_path(char *dst, size_t n) {
    snprintf(dst, n, "%s/dnsd.sig", steer_state_dir());
}

/* Записать подпись — атомарно, через файл рядом. Обрыв на середине оставил бы обрубок,
 * который не совпадёт ни с чем, и мы получили бы перезапуск там, где хватило бы HUP: это
 * ровно то поведение, от которого здесь уходим, только теперь молча и через раз. */
void dch_sig_write(void) {
    char path[PATH_MAX], tmp[PATH_MAX];
    dch_sig_path(path, sizeof(path));
    if ((size_t)snprintf(tmp, sizeof(tmp), "%s.new", path) >= sizeof(tmp)) return;
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    dch_signature(f);
    int ok = fflush(f) == 0;
    fclose(f);
    if (ok) { if (rename(tmp, path) != 0) unlink(tmp); }
    else unlink(tmp);
}

/* Команда `dnsd-sig`: подпись по спеке, без запуска резолвера. Её печать и есть весь ответ
 * на вопрос «хватит ли HUP». */
int dnsd_sig_print(const char *spec, FILE *out) {
    /* Правило 5, docs/architecture.md, раздел 2: err_die здесь довершает то, что раньше делал
     * die() изнутри load_spec.
     *
     * Спека — значение (правило 6): свой экземпляр у этой точки входа. */
    static struct spec cfg;
    struct err e = {0};
    if (load_spec(spec, &cfg, &e) < 0) err_die(&e);
    dch_build(&cfg);
    dch_signature(out);
    return 0;
}

/* Таблица доменных каналов резолвера из уже прочитанной спеки.
 *
 * Отдельной функцией, а не куском cmd_dnsd, ради стенда: пропуск выключенного правила
 * и слияние каналов в один набор — решения о смысле, и проверять их надо прямо, а не
 * через запуск резолвера с сетью и netlink. */
/* Имя доменного набора канала `c`, если бы у него был режим `realip`. */
/* Номера частей групп по правилу спеки (rule_segs, model/parse.c) — те же, что у компилятора:
 * правило не сливается с набором соседа через правило другого действия. Живут до следующей сборки. */
static int *g_segs;

static int rule_seg(const struct spec *sp, const struct spec_rule *c) {
    return g_segs ? g_segs[c - sp->rule] : 0;
}

static void dch_name(const struct spec *sp, char *dst, size_t n, const struct spec_rule *c, int realip) {
    const struct spec_client *w = rule_who(sp, c);
    group_set_name(sp, dst, n, rule_out(sp, c)->name, "dom", w->from, w->from_n, realip,
                   &rule_list(sp, c)->l4, rule_seg(sp, c));
    set_name_famtag(dst, n, rule_famtag(c));       /* политика семейства (R-154) — как у компилятора */
}

/* ---- каналы с наборами sing-box -----------------------------------------------------------
 *
 * Канал с `srs_files` раскладывается на части (src/model/srsplan.c) — той же функцией, что у
 * компилятора, поэтому имена наборов и то, какие клаузы в какой набор, совпадают без сговора.
 * Доменная «единица» — это обычный канал или часть такого канала; имя её набора считается так
 * же, как его считает build_groups для группы этой части. */
/* Сама раскладка (больше килобайта) нужна лишь правилу с .srs и только
 * на время сборки. NULL означает, что части для этого правила нет. */
static struct srs_plan **g_plans;
static size_t g_plan_cap;

static struct srs_plan *rule_plan(size_t i) {
    return i < g_plan_cap ? g_plans[i] : NULL;
}

static void unit_name(const struct spec *sp, const struct spec_rule *c, const struct srs_part *p,
                      int realip, char *dst, size_t n) {
    if (!p) { dch_name(sp, dst, n, c, realip); return; }   /* хвост политики — внутри */
    const struct spec_client *w = rule_who(sp, c);
    const struct spec_list *l = rule_list(sp, c);
    const char *out = rule_out(sp, c)->name;
    if (p->kind == SP_COMPOSITE) {
        group_set_name_mixed(sp, dst, n, out, "dom", w->from, w->from_n, realip, rule_seg(sp, c));
        set_name_torrent_tag(dst, l->l4.torrent);
    } else if (p->kind == SP_EXTRA)
        group_set_name_extra(sp, dst, n, out, "dom", w->from, w->from_n, realip, p->id,
                             rule_seg(sp, c));
    else
        group_set_name(sp, dst, n, out, "dom", w->from, w->from_n, realip,
                       l4match_same(&p->l4, &l->l4) ? &l->l4 : &p->l4, rule_seg(sp, c));
    set_name_famtag(dst, n, rule_famtag(c));
}

/* Строки источников, собранные здесь (выбор клауз), живут до следующей сборки таблицы. */
static char **g_strs;
static size_t g_strs_n, g_strs_cap;

static const char *keep_str(char *s) {
    if (!s) return NULL;
    if (g_strs_n == g_strs_cap) {
        size_t cap = g_strs_cap ? g_strs_cap * 2 : 16;
        char **p = realloc(g_strs, cap * sizeof(*p));
        if (!p) { free(s); return NULL; }
        g_strs = p;
        g_strs_cap = cap;
    }
    g_strs[g_strs_n++] = s;
    return s;
}

static void strs_free(void) {
    for (size_t i = 0; i < g_strs_n; i++) free(g_strs[i]);
    g_strs_n = 0;
}

/* «srs:<клаузы>:<путь>» для клауз имён части. Обычный набор — номера (соседние — диапазоном);
 * составной — номер и сужение каждой («0=udp/50000-65535»): у элементов набора оно своё. */
static const char *srs_source(const struct srs_psel *ps, int composite) {
    size_t cap = 64 + strlen(ps->path), n = 0;
    char *b = malloc(cap);
    if (!b) return NULL;
    n = (size_t)snprintf(b, cap, "srs:");
    int first = 1;
    for (size_t i = 0; i < ps->ncl; i++) {
        if (!(ps->sel[i >> 3] & (1u << (i & 7)))) continue;
        if (srs_clause(ps->set, i)->kind != SRS_C_DOM) continue;
        size_t j = i;
        if (!composite)
            while (j + 1 < ps->ncl && (ps->sel[(j + 1) >> 3] & (1u << ((j + 1) & 7))) &&
                   srs_clause(ps->set, j + 1)->kind == SRS_C_DOM)
                j++;
        char item[200], l4t[160];
        if (composite) {
            l4_to_text(&ps->eff[i], l4t, sizeof(l4t));
            snprintf(item, sizeof(item), "%s%zu=%s", first ? "" : ",", i, l4t);
        } else if (j > i) {
            snprintf(item, sizeof(item), "%s%zu-%zu", first ? "" : ",", i, j);
        } else {
            snprintf(item, sizeof(item), "%s%zu", first ? "" : ",", i);
        }
        size_t il = strlen(item);
        if (n + il + strlen(ps->path) + 4 > cap) {
            cap = (n + il + strlen(ps->path) + 4) * 2;
            char *nb = realloc(b, cap);
            if (!nb) { free(b); return NULL; }
            b = nb;
        }
        memcpy(b + n, item, il + 1);
        n += il;
        first = 0;
        i = j;
    }
    snprintf(b + n, cap - n, ":%s", ps->path);
    return keep_str(b);
}

static const char *cl_source(const struct l4match *l4, const char *path) {
    char t[160];
    l4_to_text(l4, t, sizeof(t));
    size_t n = strlen(t) + strlen(path) + 8;
    char *b = malloc(n);
    if (!b) return NULL;
    snprintf(b, n, "cl:%s:%s", t, path);
    return keep_str(b);
}

/* В какой доменный набор компилятор кладёт канал БЕЗ доменных списков. 1 — в набор `set`
 * с режимом `*realip`, 0 — ни в какой: его группа адресная, и доменной части у канала нет.
 *
 * ЗАЧЕМ. Прежде резолвер заводил доменную часть каждому каналу с адресными файлами — ради
 * гибридных списков (см. ниже), — и имя ей считал сам, словно канал доменный. Но набор
 * `_dom` у компилятора появляется, только если в группе есть хоть один канал с доменными
 * списками (build_groups в compile/groups.c: `domains = c->domains_n > 0`). Канал голоса Discord —
 * одни подсети Cloudflare плюс udp и порты — давал у резолвера канал `vpn_dom_c0_p1`, а в
 * ядре был только `vpn_ip_c0_p1`. Имя, совпавшее с правилом такого канала, получало
 * поддельный адрес для набора, которого нет: вставка отказывала, и резолвер держал SERVFAIL
 * окно пересборки (map_refusal_is_window), вместо того чтобы сразу ответить настоящим.
 *
 * Решение повторяет компилятор, а не угадывает. Адресный канал попадает в доменную группу,
 * когда совпадает с доменным каналом по выходу, клиентам и сужению — ровно то, что входит в
 * имя набора; режим группы — у первого такого доменного канала в порядке компилятора
 * (сначала правила на устройство, потом остальные). Поэтому имя адресного канала считается
 * с режимом каждого кандидата и сравнивается с именем кандидата: совпало — это его группа.
 *
 * Доменный кандидат — обычный канал с domains_files или часть канала с наборами, в которой
 * есть имена (unit_name). */
/* Апстрим правила в нумерации спеки (номер в sp->dns.up плюс один): свой (`dns:` правила), иначе
 * общий (`dns.upstream`), иначе 0 — прежний путь наверх. dch_build в конце переводит эти номера в
 * номера таблицы (только использованные апстримы). */
static int rule_up(const struct spec *sp, const struct spec_rule *r) {
    return r->dns ? r->dns : sp->dns.general;
}

static int dch_join_domain_group(const struct spec *sp, const struct spec_rule *c,
                                 const struct srs_part *cp, char *set, size_t n, int *realip,
                                 int *up) {
    for (int pass = 0; pass < 2; pass++)
        for (size_t j = 0; j < sp->rule_n; j++) {
            const struct spec_rule *d = &sp->rule[j];
            const struct spec_list *dl = rule_list(sp, d);
            if ((pass == 0) != (d->dev_scope != 0)) continue;
            if (d->disabled) continue;
            const struct srs_plan *plan = rule_plan(j);
            size_t np = dl->srs_n ? (plan ? plan->n : 0) : 1;
            for (size_t k = 0; k < np; k++) {
                const struct srs_part *dp = dl->srs_n ? &plan->p[k] : NULL;
                if (dp ? !dp->has_dom : !dl->domains_n) continue;
                char want[64], mine[64];
                unit_name(sp, d, dp, d->realip, want, sizeof(want));
                unit_name(sp, c, cp, d->realip, mine, sizeof(mine));
                if (strcmp(want, mine)) continue;
                snprintf(set, n, "%s", want);
                *realip = d->realip;
                /* Адресное правило вливается в группу доменного и спрашивает тем же сервером. */
                *up = rule_up(sp, d);
                return 1;
            }
        }
    return 0;
}

/* Семейства набора канала: IPv4 всегда, IPv6 — если компилятор даёт этой доменной группе парный
 * набор и v6-двойника (dom6_ok — одно решение на обоих; доп. группа набора .srs половины IPv6 не
 * имеет, как и у компилятора, group_has_set6). */
static int dch_fam(const struct spec *sp, const struct spec_rule *r, int extra, int *blocked) {
    *blocked = 0;
    if (extra) return DCH_V4;
    const struct spec_client *w = rule_who(sp, r);
    const struct output *o = rule_out(sp, r);
    /* Политика семейства правила (R-154): половины и «блок» считает та же rule_fam_eff, что у
     * компилятора (groups.c), по тому же ответу dom6_ok. Блок — канал отвечает пустым адресом
     * (kinds/block.c) на A и AAAA: имя правила не открывается, а не уходит напрямую. */
    if (r->family) {
        int e = rule_fam_eff(r, dom6_ok(sp, o, w->from, w->from_n), blocked);
        return (e & 1 ? DCH_V4 : 0) | (e & 2 ? DCH_V6 : 0);
    }
    if (!dom6_ok(sp, o, w->from, w->from_n)) return DCH_V4;
    return DCH_V4 | DCH_V6;
}

/* Найти или завести канал резолвера под набор set. */
/* Канал — это набор nft, режим И апстрим: правила с одним набором (тот же выход, клиенты и режим),
 * но разными серверами DNS остаются двумя каналами с одним именем набора. Резолверу это безразлично
 * (канал для него — списки имён и место, куда класть адрес), а имя, названное в обоих, достаётся
 * старшему по порядку. Слить их значило бы спрашивать имена второго сервером первого. */
static struct dchan *dch_slot(const char *set, int realip, int up, const char *out, int fam) {
    size_t k = 0;
    for (; k < g_dch_n; k++)
        if (!strcmp(g_dch[k].set, set) && g_dch[k].realip == realip && g_dch[k].up == up)
            return &g_dch[k];
    struct dchan *nd = dch_new();
    if (!nd) return NULL;
    snprintf(nd->set, sizeof(nd->set), "%s", set);
    snprintf(nd->out, sizeof(nd->out), "%.31s", out);
    nd->realip = realip;
    nd->up = up;
    nd->fam = fam;
    g_dch_n++;
    return nd;
}

static void dch_name_rule(struct dchan *d, const struct spec_rule *c, int dom) {
    if (!d->chan[0] || (!d->chan_dom && dom)) {
        snprintf(d->chan, sizeof(d->chan), "%.31s", c->name);
        d->chan_dom = dom;
    }
}

/* Путь в список канала: число путей не ограничено (массив растёт), строка — взаймы. */
static void dch_src(struct dchan *d, const char *src) {
    if (!src) return;
    if (d->rules_n == d->rules_cap) {
        size_t nc = d->rules_cap ? d->rules_cap * 2 : 8;
        const char **np = realloc(d->rules_path, nc * sizeof(*np));
        if (!np) return;
        d->rules_path = np;
        d->rules_cap = nc;
    }
    d->rules_path[d->rules_n++] = src;
}

/* Канал с наборами: его части с именами — каналы резолвера (или, без имён, но со своими
 * адресными списками, — часть доменной группы соседа, как у обычного канала). */
static void dch_add_srs_channel(const struct spec *sp, size_t ci) {
    const struct spec_rule *c = &sp->rule[ci];
    const struct spec_list *l = rule_list(sp, c);
    const struct srs_plan *plan = rule_plan(ci);
    if (!plan) return;
    for (size_t pi = 0; pi < plan->n; pi++) {
        const struct srs_part *p = &plan->p[pi];
        char set[64];
        int realip = c->realip;
        int up = rule_up(sp, c);
        if (p->has_dom) unit_name(sp, c, p, realip, set, sizeof(set));
        else if (!(p->own && l->prefixes_n && p->kind != SP_EXTRA) ||
                 !dch_join_domain_group(sp, c, p, set, sizeof(set), &realip, &up))
            continue;
        int blk;
        int fam = dch_fam(sp, c, p->kind == SP_EXTRA, &blk);
        struct dchan *d = dch_slot(set, realip, up, rule_out(sp, c)->name, fam);
        if (!d) return;
        if (out_is_block(rule_out(sp, c)) || blk) d->block = 1;
        dch_name_rule(d, c, p->has_dom);
        int composite = p->kind == SP_COMPOSITE;
        if (p->own) {
            for (size_t f = 0; f < l->domains_n; f++)
                dch_src(d, composite ? cl_source(&l->l4, l->domains_files[f]) : l->domains_files[f]);
            for (size_t f = 0; f < l->prefixes_n; f++)
                dch_src(d, composite ? cl_source(&l->l4, l->prefixes_files[f]) : l->prefixes_files[f]);
        }
        for (size_t k = 0; k < p->sel_n; k++)
            if (p->sel[k].has_dom) dch_src(d, srs_source(&p->sel[k], composite));
    }
}

/* Апстрим спеки номер u (с единицы) — в таблицу, если его там ещё нет; номер в таблице (с единицы)
 * или 0. Группа ведёт за собой членов: они встают в таблицу раньше неё, а группа хранит их номера
 * в таблице. Вложенных групп спека не допускает (v2.c), поэтому глубина — один шаг. */
static int up_take(const struct spec *sp, int *map, size_t u) {
    if (!u || u > sp->dns.up_n) return 0;
    if (map[u]) return map[u];
    const struct spec_dns_up *s = &sp->dns.up[u - 1];
    unsigned *gm = NULL;
    size_t gm_n = 0;
    if (s->grp) {
        gm = s->mem_n ? malloc(s->mem_n * sizeof(*gm)) : NULL;
        if (!gm) return 0;
        for (size_t k = 0; k < s->mem_n; k++) {
            if (s->mem[k] >= sp->dns.up_n || sp->dns.up[s->mem[k]].grp) continue;
            int t = up_take(sp, map, s->mem[k] + 1);
            if (t) gm[gm_n++] = (unsigned)(t - 1);
        }
        if (!gm_n) { free(gm); return 0; }
    }
    if (g_dup_cfg_n == g_dup_cfg_cap) {
        size_t nc = g_dup_cfg_cap ? g_dup_cfg_cap * 2 : 8;
        struct dup_cfg *np = realloc(g_dup_cfg, nc * sizeof(*np));
        if (!np) { free(gm); return 0; }
        g_dup_cfg = np;
        g_dup_cfg_cap = nc;
    }
    struct dup_cfg *c = &g_dup_cfg[g_dup_cfg_n];
    memset(c, 0, sizeof(*c));
    c->u = *s;                      /* ips и boot — указатели в спеку: она живёт дольше печати */
    c->u.mem = NULL;
    c->u.mem_n = 0;
    if (s->grp) {
        c->grp = s->grp;
        c->gm = gm;
        c->gm_n = gm_n;
        c->u.boot = NULL;
        c->u.boot_n = 0;
    } else {
        if (!c->u.boot_n) {
            c->u.boot = sp->dns.boot;
            c->u.boot_n = sp->dns.boot_n;
        }
        if (s->out >= 0 && (size_t)s->out < sp->out_n) {
            const struct output *o = &sp->out[s->out];
            snprintf(c->via, sizeof(c->via), "%s", o->name);
            c->need_mark = 1;
            c->mark = o->mark ? (o->mark | STEER_TUNNEL_BIT) : 0;
        } else {
            c->mark = STEER_SELF_MARK;
        }
    }
    map[u] = (int)++g_dup_cfg_n;
    return map[u];
}

unsigned dup_cfg_select(const struct spec *sp, unsigned up) {
    dup_cfg_list_reset();
    int *map = calloc(sp->dns.up_n + 1, sizeof(*map));
    if (!map) return 0;
    unsigned idx = (unsigned)up_take(sp, map, up);
    free(map);
    return idx;
}

/* Апстримы, которыми пользуются каналы и имена вне правил (`dns.other`), — в g_dup_cfg (то, что
 * пойдёт в таблицу), а номера в каналах — из нумерации спеки в нумерацию таблицы. Апстрим, на
 * который не ссылается ни один канал, ни dns.other, ни используемая группа, в таблицу не идёт:
 * резолверу незачем держать соединение, которым никто не спросит.
 *
 * ПУТЬ ЗАПРОСА. Метка сокета апстрима «через выход» — метка выхода-подложки (marks.h,
 * out_underlay_mark): ip rule ведёт её в таблицу устройства выхода, а postrouting_guard не
 * выпускает такой пакет в другое устройство. На телефоне к ней добавлен бит собственного трафика
 * туннеля (STEER_TUNNEL_BIT), по которому заворот DNS на output не возвращает запрос на 53-й порт
 * к нам самим. «Напрямую» — без метки на роутере и с меткой «сам движок» на телефоне. Метка выхода
 * появляется в реестре (registry_assign) у демона; резолвер без демона её не имеет, и тогда
 * mark == 0 при need_mark: dup_ask такой апстрим не использует (dup.c) — «через туннель» без
 * метки означало бы «напрямую». */
static void dch_up_finalize(const struct spec *sp) {
    /* Номера апстримов спеки → номера таблицы: по числу апстримов, а не по константе. */
    int *map = calloc(sp->dns.up_n + 1, sizeof(int));
    dup_cfg_list_reset();
    g_dup_other = 0;
    if (!map) return;
    for (size_t i = 0; i < g_dch_n; i++) {
        int u = g_dch[i].up;
        if (!u) continue;
        g_dch[i].up = (u > 0 && (size_t)u <= sp->dns.up_n) ? up_take(sp, map, (size_t)u) : 0;
    }
    g_dup_other = (unsigned)up_take(sp, map, sp->dns.other);
    free(map);
    g_dcache_cfg.entries = sp->dns.cache;
    g_dcache_cfg.ttl_min = sp->dns.ttl_min;
    g_dcache_cfg.ttl_max = sp->dns.ttl_max;
    g_dcache_cfg.ttl_neg = sp->dns.ttl_neg;
}

/* Список апстримов таблицы — пустым; массивы адресов освобождаются у тех, кто ими владеет
 * (разобранных из текста, tabfmt_parse), у взятых взаймы из спеки — нет. */
void dup_cfg_list_reset(void) {
    for (size_t i = 0; i < g_dup_cfg_n; i++) {
        if (g_dup_cfg[i].own) { free(g_dup_cfg[i].u.ips); free(g_dup_cfg[i].u.boot); }
        free(g_dup_cfg[i].gm);                      /* номера членов группы — всегда свои */
    }
    g_dup_cfg_n = 0;
    g_dup_other = 0;
}

void dch_build(const struct spec *sp) {
    g_dmap_disabled = sp->dns.map_disabled;
    for (size_t i = 0; i < g_dch_n; i++) free(g_dch[i].rules_path);     /* только массив: строки взаймы */
    g_dch_n = 0;
    strs_free();
    for (size_t i = 0; i < sp->rule_n; i++) {
        if (!rule_list(sp, &sp->rule[i])->srs_n || sp->rule[i].disabled) continue;
        if (sp->rule_n > g_plan_cap) {
            struct srs_plan **np = realloc(g_plans, sp->rule_n * sizeof(*np));
            if (!np) break;
            memset(np + g_plan_cap, 0, (sp->rule_n - g_plan_cap) * sizeof(*np));
            g_plans = np;
            g_plan_cap = sp->rule_n;
        }
        struct srs_plan *plan = malloc(sizeof(*plan));
        if (!plan) continue;
        struct err e = {0};
        if (srs_plan_rule(sp, &sp->rule[i], -1, plan, &e) == 0) g_plans[i] = plan;
        else free(plan);
    }
    /* Части групп — той же функцией, что у компилятора. Без памяти — все нули, то есть прежнее
     * слияние: имена тогда разойдутся с компилятором лишь у правил, которым часть нужна. */
    free(g_segs);
    g_segs = rule_segs(sp);
    /* Same coalescing the compiler does, and it must agree with it exactly: the set
     * names here ARE the sets it generated. Domain channels that share an output, the
     * same clients and the same mode are one set — which is why this groups by
     * (out, realip) rather than walking channels one by one. */
    /* ГИБРИДНЫЕ СПИСКИ: канал попадает сюда и по адресным файлам тоже — но только если у
     * его группы в ядре есть доменный набор (см. dch_join_domain_group выше).
     *
     * Прежде здесь стоял пропуск канала без `domains_files`, и это был не гейт по цене, а
     * решение о смысле: доменность канала определялась ИМЕНЕМ КЛЮЧА в спеке. Из этого
     * следовало, что человек выбирает не сервис, а вид списка — тот самый довод, по
     * которому в разборе спеки уже снят запрет на адреса и домены в одном правиле (у списка
     * спеки v2 `prefixes_file` и `domains_file` законны вместе).
     *
     * Теперь оба массива читаются одинаково, а кому какая СТРОКА принадлежит, решает
     * spec_line_is_addr на месте чтения: адресные строки берёт компилятор набора, доменные
     * — резолвер. Один файл может содержать и то и другое, и «движок сам разберётся»
     * означает буквально это.
     *
     * Разбирается он, впрочем, не в один механизм, а в два: `8.8.8.0/24` ляжет в набор
     * настоящим префиксом, а `youtube.com` — поддельным адресом плюс правилом DNAT. Набор
     * с `flags interval,timeout` держит и то и то (проверено опытом). */
    /* ПОРЯДОК КАНАЛОВ — порядок правил ядра: сначала правила на устройство, потом остальные (как
     * build_groups). Первый канал имени (dch_first) решает режим ответа и сервер DNS, и решать он
     * обязан так же, как первое правило цепочки решает выход. */
    for (int pass = 0; pass < 2; pass++)
    for (size_t i = 0; i < sp->rule_n; i++) {
        const struct spec_rule *r = &sp->rule[i];
        const struct spec_list *l = rule_list(sp, r);
        if ((pass == 0) != (r->dev_scope != 0)) continue;
        /* ВЫКЛЮЧЕННОЕ ПРАВИЛО РЕЗОЛВЕР НЕ БЕРЁТ. Компилятор набора его уже не берёт
         * (build_groups в compile/groups.c), а здесь брал — и это худший из возможных исходов, потому что «не
         * действует» превращалось в «ломает».
         *
         * Как ломало. Резолвер выдаёт клиенту поддельный адрес и кладёт его в набор своего
         * канала; набора выключенного канала в ядре нет вовсе. То есть имя разрешалось в
         * адрес, которого нет ни в одном правиле: ни маршрута, ни метки, ни возврата к
         * настоящему адресу. Домен переставал открываться СОВСЕМ — и у тех клиентов, кого
         * выключенное правило касалось, и у тех, кого касалось соседнее включённое: первым
         * совпадением здесь забирает имя себе первый канал, а он выключен.
         *
         * Снаружи это выглядело так, что выключатель не действует: «отключить правило —
         * ничего не меняется, надо именно удалить» (обратка, два роутера с одинаковым
         * набором правил). Ровно та же строка, что в compile/groups.c, и по той же причине. */
        if (r->disabled) continue;
        if (l->srs_n) { dch_add_srs_channel(sp, i); continue; }
        if (!l->domains_n && !l->prefixes_n) continue;
        char set[64];
        int realip = r->realip;
        /* Имя считает ОБЩАЯ функция, та же, что у компилятора: своя формула здесь была
         * `%.24s_dom` и не знала ни про список клиентов, ни про режим, поэтому доменные
         * каналы одного выхода с разными from сливались в один набор, а fakeip и realip
         * попадали туда же вместе. Разойтись двум формулам теперь негде — она одна.
         *
         * Сужение канала (протокол и порты) уходит в имя набора наравне с `from` и
         * режимом: компилятор по нему РАЗДЕЛЯЕТ наборы, и резолвер, не передавший его,
         * наполнял бы набор, которого нет. Ровно та беда, от которой эта функция общая.
         *
         * Канал без доменных списков доменной части не получает, если только компилятор не
         * положил его в доменную группу соседа, — см. dch_join_domain_group. */
        int up = rule_up(sp, r);
        if (l->domains_n) dch_name(sp, set, sizeof(set), r, realip);
        else if (!dch_join_domain_group(sp, r, NULL, set, sizeof(set), &realip, &up)) continue;
        size_t k = 0;
        for (; k < g_dch_n; k++)
            if (!strcmp(g_dch[k].set, set) && g_dch[k].realip == realip && g_dch[k].up == up) break;
        if (k == g_dch_n) {
            struct dchan *nd = dch_new();
            if (!nd) break;
            snprintf(nd->set, sizeof(nd->set), "%s", set);
            snprintf(nd->out, sizeof(nd->out), "%.31s", rule_out(sp, r)->name);
            nd->realip = realip;
            int blk;
            nd->fam = dch_fam(sp, r, 0, &blk);
            nd->block = out_is_block(rule_out(sp, r)) || blk;
            nd->up = up;
            k = g_dch_n++;
        }
        if (!g_dch[k].chan[0] || (!g_dch[k].chan_dom && l->domains_n)) {
            snprintf(g_dch[k].chan, sizeof(g_dch[k].chan), "%.31s", r->name);
            g_dch[k].chan_dom = l->domains_n > 0;
        }
        for (size_t f = 0; f < l->domains_n; f++) dch_src(&g_dch[k], l->domains_files[f]);
        /* Адресные файлы того же канала — сюда же: доменные строки в них есть у половины
         * категорий издателя (список «Хостинги и CDN» лежит в адресных и целиком состоит
         * из имён), и раньше они пропадали с предупреждением. */
        for (size_t f = 0; f < l->prefixes_n; f++) dch_src(&g_dch[k], l->prefixes_files[f]);
    }
    for (size_t i = 0; i < sp->rule_n && i < g_plan_cap; i++) {
        if (!g_plans[i]) continue;
        srs_plan_free(g_plans[i]);
        free(g_plans[i]);
        g_plans[i] = NULL;
    }
    dch_up_finalize(sp);
}
