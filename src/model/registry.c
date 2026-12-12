#define _GNU_SOURCE
#include <errno.h>
#include <unistd.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "spec.h"
#include "registry.h"

/* Marks and tables live well away from what splify (0x40000/0x80000, tables
 * 200/202) and mwan3 use, so both can run on one box while the migration is in
 * progress. One bit per output keeps `nft` output readable. */
/* База метки и число бит — в spec.h: их знает не только распорядитель, но и тот, кто
 * ставит правило и генерирует ruleset, а маска выводится из них же. */
#define MARK_BASE   STEER_MARK_BASE
/* Таблицы маршрутизации — с 300, по одной на место; сколько мест, решает поле метки (marks.h). */
#define TABLE_BASE  300

/* Номер таблицы маршрутизации места и место таблицы (-1 — таблица не из нашего ряда).
 *
 * Ряд — TABLE_BASE + место, подряд. До 2.1 он обходил номер 316 — таблицу мини-сборки моста tgws, которая
 * ставилась рядом; мини-сборки больше нет (мост — плагин tgws). Выход, которому прежняя раздача дала 317 и
 * дальше, держит свою таблицу из реестра (registry), а место таблицы считается занятым вместе с местом
 * метки (ниже, «ЗАНЯТЫЕ МЕСТА») — новые выходы с ним не пересекаются. Верхняя граница ряда — не константа:
 * место выдаёт только поле метки (steer_mark_slots, marks.h). */
static int steer_slot_table(unsigned slot) {
    return TABLE_BASE + (int)slot;
}
static int steer_table_slot(int table) {
    if (table < TABLE_BASE) return -1;
    int t = table - TABLE_BASE;
    return (unsigned)t < steer_mark_slots() ? t : -1;
}

/* ---- mark/table registry -------------------------------------------------- */
/* Persisted, because an output must keep its mark across restarts: a reboot that
 * reshuffles marks leaves stale `ip rule` entries pointing at the wrong table,
 * and the symptom is traffic silently taking someone else's path. */
static void rt_tables_write(const struct spec *s);

/* Реестр переживает обновления. Проверяем запись целиком, не заимствуя
 * недостающие поля у следующей и не меняя таблицу старой раскладки. */
static int registry_pair(char *line, unsigned *mark, int *table) {
    char *p = strpbrk(line, " \t");
    if (!p) return -1;
    *p++ = '\0';
    p += strspn(p, " \t");
    if (!*p || *p == '-' || *p == '+') return -1;
    char *end;
    errno = 0;
    unsigned long m = strtoul(p, &end, 16);
    if (errno || m > UINT_MAX || (*end != ' ' && *end != '\t')) return -1;
    p = end + strspn(end, " \t");
    if (*p < '0' || *p > '9') return -1;
    long t = strtol(p, &end, 10);
    if (errno || *end || t <= 0 || t > INT_MAX) return -1;
    *mark = (unsigned)m;
    *table = (int)t;
    return 0;
}

static int registry_plan_impl(struct spec *s, struct err *e, int *migration) {
    unsigned mask = spec_mark_write_mask(s);
    char path[512];
    int len = snprintf(path, sizeof(path), "%s/registry", steer_state_dir());
    if (len < 0 || (size_t)len >= sizeof(path)) return err_set(e, "%s", "слишком длинный путь реестра");
    FILE *f = fopen(path, "r");
    if (f) {
        char name[128];
        unsigned mark;
        int table, rc;
        while ((rc = spec_text_line(f, name, sizeof(name)))) {
            if (rc < 0 || registry_pair(name, &mark, &table)) continue;
            /* Метка вне НАШЕЙ маски — не наша: реестр остался от сборки с другим диапазоном
             * (мини-сборка до своего бита писала 08000000). Взять её значило бы ставить
             * `and ~маска or метка` с битом за пределами маски, который сравнение
             * `mark and маска == метка` не увидит никогда, — то есть правило стоит, а не
             * срабатывает. Такой выход получает метку заново, как новый. */
            if (!mark || (mark & ~STEER_MARK_MASK)) continue;
            struct output *o = out_by_name(s, name);
            if (!o || !out_needs_mark(o)) continue;
            /* При повторном расчёте в памяти уже может быть новая метка.
             * Для уборки важна именно старая, которая ещё на диске. */
            if (migration && mask != STEER_MARK_MASK && ((mark & ~mask) || mark == mask))
                *migration = 1;
            if (o->mark) continue;
            /* При дубле сохраняем первую пару. Второй выход получит свободное место. */
            size_t i = 0;
            while (i < s->out_n && s->out[i].mark != mark && s->out[i].table != table) i++;
            if (i != s->out_n) continue;
            o->mark = mark;
            o->table = table;
        }
        fclose(f);
    }

    /* ЗАНЯТЫЕ МЕСТА. Место — это пара «метка, таблица»: метка `база * (место + 1)` и
     * таблица `TABLE_BASE + место`. Занятость считается по ОБОИМ полям, и вот почему.
     *
     * До перехода на значения выход получал бит, то есть метку `база << номер`. У
     * старших битов это база, умноженная на 16, 32, 64 и 128, — такого значения новая
     * раздача не выдаст никому (места идут подряд от нуля, в пределах числа слотов метки), поэтому по метке эти
     * выходы не опознать (steer_value_slot ответит -1). Зато их ТАБЛИЦА всегда лежала в
     * 300..307, то есть в пределах ряда, — по ней место и занимается. Так реестр, доживший с прежней сборки,
     * переживает обновление без единой перетасовки: метка остаётся та, что уже стоит в
     * пакетах и правилах, а новые выходы просто садятся на свободные места. */
    unsigned nslots = STEER_MARK_SLOTS;   /* мест — сколько даёт поле метки (marks.h) */
    unsigned char *taken = calloc(nslots ? nslots : 1, 1);
    if (!taken) return err_set(e, "%s", "out of memory: mark slot table");
    for (size_t i = 0; i < s->out_n; i++) {
        if (!s->out[i].mark) continue;
        if (s->out[i].mark % MARK_BASE == 0) {
            int sl = steer_value_slot(s->out[i].mark / MARK_BASE);
            if (sl >= 0) taken[sl] = 1;
        }
        int sl = steer_table_slot(s->out[i].table);
        if (sl >= 0) taken[sl] = 1;
    }

    /* При выключении mesh сохранённая старшая метка не должна стать результатом
     * ts-forward, очистившего младшие биты ДРУГОЙ, вновь выданной метки. */
    if (mask == STEER_MARK_MASK && steer_mark_clobber()) {
        int noncanonical = 0;
        for (size_t i = 0; i < s->out_n; i++) {
            unsigned m = s->out[i].mark;
            if (!m || (m & STEER_MARK_NEIGHBOURS) || steer_value_slot(m / MARK_BASE) >= 0) continue;
            noncanonical = 1;
            for (unsigned k = 0; k < nslots; k++)
                if (((MARK_BASE * steer_slot_value(k)) & ~STEER_MARK_NEIGHBOURS) == m) taken[k] = 1;
        }
        /* Все 14 старших значений занимают целые группы обычных слотов. Если
         * после выключения mesh новые выходы уже не помещаются, возвращаем
         * обычную раскладку по номерам таблиц, не меняя маршрутов в таблицах. */
        if (noncanonical) {
            size_t need = 0, avail = 0;
            int standard_tables = 1;
            for (size_t i = 0; i < s->out_n; i++) {
                if (!out_needs_mark(&s->out[i])) continue;
                if (!s->out[i].mark) need++;
                else if (steer_table_slot(s->out[i].table) < 0) standard_tables = 0;
            }
            for (unsigned k = 0; k < nslots; k++) avail += !taken[k];
            if (need > avail && standard_tables) {
                memset(taken, 0, nslots);
                for (size_t i = 0; i < s->out_n; i++) {
                    if (!s->out[i].mark) continue;
                    int slot = steer_table_slot(s->out[i].table);
                    unsigned m = MARK_BASE * steer_slot_value(slot);
                    if (migration && m != s->out[i].mark) *migration = 1;
                    taken[slot] = 1;
                    s->out[i].mark = m;
                }
            }
        }
    }
    for (size_t i = 0; i < s->out_n; i++) {
        /* Место в реестре (метку и таблицу) получает выход со своей меткой — все виды, кроме
         * direct (out_needs_mark). */
        if (!out_needs_mark(&s->out[i]) || s->out[i].mark) continue;
        /* Места раздаются снизу: первый выход получает нулевое, второй первое и так далее. (Раздача сверху,
         * STEER_MARK_ORDER=top, была у второго экземпляра — мини-сборки моста tgws; её больше нет. Второй
         * экземпляр рядом — коннектор — разводится полем метки, STEER_MARK_FIELD, platform.c.) */
        unsigned slot = 0;
        int found = 0;
        for (unsigned k = 0; k < nslots; k++)
            if (!taken[k]) { slot = k; found = 1; break; }
        if (!found) {
            /* Настоящий предел раскладки, и называется он цифрами раскладки, а не константой
             * кода: сколько мест даёт поле метки, какие это биты и сколько уже занято. */
            char msg[400];
            snprintf(msg, sizeof(msg), "out of mark slots for output %.31s: outputs with a mark are at most "
                     "%u (mark field is %d bits, %d-%d; values that a neighbour's rewrite of bits "
                     "16-23 could turn into another output's mark are not handed out), and all %u "
                     "are taken", s->out[i].name, nslots, (int)STEER_MARK_BITS, STEER_MARK_LOBIT,
                     STEER_MARK_HIBIT, nslots);
            free(taken);
            return err_set(e, "%s", msg);
        }
        taken[slot] = 1;
        s->out[i].mark = MARK_BASE * steer_slot_value(slot);
        s->out[i].table = steer_slot_table(slot);
    }
    /* Таблицы уже распределены обычным способом (в том числе из прежнего реестра).
     * Сохраняем совместимые метки; переназначаем только значения, занятые Tailscale.
     * Перебор подмасок работает и для нестандартного STEER_MARK_FIELD. */
    if (mask != STEER_MARK_MASK) {
        unsigned next = 0;
        for (size_t i = 0; i < s->out_n; i++) {
            unsigned old = s->out[i].mark;
            if (!old || (!(old & ~mask) && old != mask)) continue;
            for (;;) {
                next = (next - mask) & mask;
                if (!next || next == mask) {
                    free(taken);
                    return err_setf(e, "spec.mark_slots", "нет свободной метки вне поля Tailscale для %s", s->out[i].name);
                }
                size_t j = 0;
                while (j < s->out_n && s->out[j].mark != next) j++;
                if (j == s->out_n) break;
            }
            s->out[i].mark = next;
        }
    }
    for (size_t i = 0; i < s->out_n; i++) s->out[i].ct_mask = mask;
    free(taken);
    return 0;
}

int registry_plan(struct spec *s, struct err *e) {
    return registry_plan_impl(s, e, NULL);
}

char *registry_render(const struct spec *s, struct err *e) {
    /* Строка — не больше 96 байт (имя ≤ 31, метка ≤ 8, таблица ≤ 11, пробелы и конец строки), и
     * буфер берётся по числу выходов, а не по числу выходов, которое кто-то когда-то назвал
     * пределом. */
    size_t wcap = s->out_n * 96 + 1, wn = 0;
    char *want = malloc(wcap);
    if (!want) { err_set(e, "%s", "out of memory: registry text"); return NULL; }
    for (size_t i = 0; i < s->out_n; i++)
        if (out_needs_mark(&s->out[i])) {
            int w = snprintf(want + wn, wcap - wn, "%s %x %d\n",
                             s->out[i].name, s->out[i].mark, s->out[i].table);
            if (w < 0 || (size_t)w >= wcap - wn) break; /* не бывает, но не рвём буфер */
            wn += (size_t)w;
        }
    want[wn] = '\0';
    return want;
}

/* status и apply могут пересечься. Открытый читателем файл остаётся целым,
 * даже если параллельная запись оборвалась или закончилась заменой реестра. */
static int publish_file(const char *dir, const char *path, const char *data, size_t n) {
    char tmp[560];
    int k = snprintf(tmp, sizeof(tmp), "%s/.steer.XXXXXX", dir);
    if (k < 0 || (size_t)k >= sizeof(tmp)) return -1;
    struct stat st;
    mode_t mode = 0644;
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode)) return -1;
        mode = st.st_mode & 0777;
    } else if (errno != ENOENT) return -1;
    int fd = mkstemp(tmp);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, data + off, n - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) break;
        off += (size_t)w;
    }
    int ok = off == n && fchmod(fd, mode) == 0;
    if (close(fd) == 0 && ok && rename(tmp, path) == 0) return 0;
    unlink(tmp);
    return -1;
}

void registry_publish(const struct spec *s, const char *want) {
    /* status тоже сохраняет назначения; сравниваем весь текст, чтобы не писать прежнее
     * при каждом опросе, но удалять строки исчезнувших выходов. */
    char path[512];
    int len = snprintf(path, sizeof(path), "%s/registry", steer_state_dir());
    if (len < 0 || (size_t)len >= sizeof(path)) return;
    size_t wn = strlen(want);
    FILE *f = fopen(path, "r");
    if (f) {
        char *have = malloc(wn + 1);
        size_t hn = have ? fread(have, 1, wn + 1, f) : (size_t)-1;
        fclose(f);
        int same = have && hn == wn && memcmp(have, want, wn) == 0;
        free(have);
        if (same) return;
    }
    mkdir(steer_state_dir(), 0755);
    if (publish_file(steer_state_dir(), path, want, wn) == 0) rt_tables_write(s);
}

int registry_assign(struct spec *s, struct err *e) {
    int migration = 0;
    if (registry_plan_impl(s, e, &migration) < 0) return -1;
    /* Чтение status/diag не должно лишить apply снимка старых ip rule. */
    if (migration) return 0;
    char *want = registry_render(s, e);
    if (!want) return -1;
    registry_publish(s, want);
    free(want);
    return 0;
}

/* Объявить имена таблиц маршрутизации системе.
 *
 * ЗАЧЕМ. Номера таблиц (300, 301, ...) не говорят ничего: `ip route show table 300` требует
 * помнить, какой выход это был, а `ip rule show` печатает номер. iproute2 умеет имена —
 * для этого и существует /etc/iproute2/rt_tables.d, — и тогда диагностика становится
 * обычной: `ip route show table steer_vpn`. Проверено на живом роутере (10.8.1.87,
 * OpenWrt 25.12 с ip-full): имя из rt_tables.d принимается и в add, и в show.
 *
 * ПОЧЕМУ КАТАЛОГ, А НЕ САМ rt_tables. Файл rt_tables принадлежит пакету iproute2;
 * дописывать в чужой файл значило бы драться с его обновлением. Каталог .d для этого и
 * заведён.
 *
 * ПОЧЕМУ СРАВНЕНИЕ ПЕРЕД ЗАПИСЬЮ. registry_assign зовут все подкоманды, включая status,
 * который интерфейс опрашивает каждые пять секунд, — это та же причина, по которой не
 * перезаписывается сам реестр (см. выше): безусловная запись означала бы ~17 тысяч записей
 * файла в сутки с неизменным содержимым.
 *
 * Отказ здесь ничего не ломает: имена — удобство диагностики, номера работают и без них.
 * Поэтому молча, без предупреждений: на busybox-ip имён нет вовсе, и жаловаться было бы не
 * на что. */
static void rt_tables_write(const struct spec *s) {
    /* Платформа без каталога имён (телефон: /etc там — ссылка в системный раздел только для
     * чтения, src/platform/android.c) — и mkdir в чужой системный каталог при каждом status
     * пробовать незачем. */
    const char *dir = steer_rt_tables_dir();
    if (!dir) return;
    char path[512];
    int len = snprintf(path, sizeof(path), "%s/steer.conf", dir);
    if (len < 0 || (size_t)len >= sizeof(path)) return;

    size_t wcap = s->out_n * 64 + 1, wn = 0;   /* «таблица steer_имя\n» — не больше 64 байт */
    char *want = malloc(wcap);
    if (!want) return;
    for (size_t i = 0; i < s->out_n; i++) {
        if (!out_needs_mark(&s->out[i]) || !s->out[i].table) continue;
        /* Имя с приставкой: таблица принадлежит выходу, но пространство имён общее для всей
         * коробки, и «vpn» там заняли бы и mwan3, и человек руками. */
        int w = snprintf(want + wn, wcap - wn, "%d steer_%s\n",
                         s->out[i].table, s->out[i].name);
        if (w < 0 || (size_t)w >= wcap - wn) break;
        wn += (size_t)w;
    }

    FILE *f = fopen(path, "r");
    if (f) {
        char *have = malloc(wn + 1);
        size_t hn = have ? fread(have, 1, wn + 1, f) : (size_t)-1;
        fclose(f);
        int same = have && hn == wn && memcmp(have, want, wn) == 0;
        free(have);
        if (same) { free(want); return; }
    }
    /* Каталога может не быть: iproute2 создаёт его не всегда, а на busybox-сборке его нет
     * вовсе. mkdir по одному уровню — родителя (/etc/iproute2) тоже может не быть. */
    char parent[512];
    snprintf(parent, sizeof(parent), "%s", dir);
    char *slash = strrchr(parent, '/');
    if (slash && slash != parent) { *slash = '\0'; mkdir(parent, 0755); }
    mkdir(dir, 0755);
    publish_file(dir, path, want, wn);
    free(want);
}
