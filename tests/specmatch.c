/* Модель спеки: то, что выходы спеки получают от разбора и реестра (src/model, src/kinds).
 *
 * Разбор спеки v2 и её отказы проверяют tests/v2match.sh и tests/modelmatch.c; здесь — то, что
 * общее у всех выходов после разбора:
 *
 *   - имена таблиц маршрутизации объявляются системе (rt_tables.d) и не перезаписываются зря;
 *   - мест под метку столько же, сколько выходов, и ни метка, ни таблица не повторяются;
 *   - ход подъёма выхода пишется и читается тремя различимыми состояниями;
 *   - общий обход DPI не трогает никого, кроме прямого выхода (по всей таблице видов);
 *   - вложенные выходы (over): цель, глубина, метка сокета наверх и отказы — круг, цель без
 *     устройства, выход без своего сокета, слишком длинная цепочка.
 *
 * load_spec() ошибку ВОЗВРАЩАЕТ, а не завершает процесс сама (правило 5, docs/architecture.md,
 * раздел 2) — код 2 ниже не результат перехваченного exit(), а то же число, каким точка входа
 * (err_die) отвечает на -1 от load_spec. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "spec.h"

/* awg.c (вид awg) зовёт run_quiet из lib/run.c; стенду разбора он не нужен — ядро здесь не
 * трогают. */
int run_quiet(const char *const argv[]);
int run_quiet(const char *const argv[]) { (void)argv; return 0; }

static int fails;

/* Спека — значение, а не глобалы (правило 6, docs/architecture.md, раздел 2): один экземпляр
 * на весь стенд, заполняется load_spec/load_from_str заново перед каждым случаем. */
static struct spec g_spec;

static void check(const char *what, int want, int got) {
    printf("%-62s %s\n", what, want == got ? "ok" : "ПРОВАЛ");
    if (want != got) fails++;
}

static void check_str(const char *what, const char *want, const char *got) {
    printf("%-62s %s\n", what, strcmp(want, got) == 0 ? "ok" : "ПРОВАЛ");
    if (strcmp(want, got) != 0) {
        printf("     хочу: \"%s\"\n     есть:  \"%s\"\n", want, got);
        fails++;
    }
}

/* Полный сброс глобалов парсера. g_spec.out_n/CH_N нарастают между вызовами load_spec
 * (g_spec.out[g_spec.out_n++] = o), и без сброса второй тест увидит выходы первого. Список локальных
 * устройств возвращается к умолчанию «один br-lan», g_spec.traceroute_hops — к 0. g_state_dir
 * оставляем как есть: registry_assign в этих тестах не вызывается. */
static void reset_globals(void) {
    spec_release(&g_spec);
    g_spec.lan_dev = (char (*)[64])spec_alloc(&g_spec, sizeof(*g_spec.lan_dev));
    strcpy(g_spec.lan_dev[0], "br-lan");
    g_spec.lan_dev_n = 1;
}

/* Записать спеку во временный файл и скормить load_spec. Возвращает 0, если load_spec
 * завершилась нормально, или 2, если отказала. lan.addr задаём явно во всех спеках: иначе
 * load_spec спрашивает адреса LAN у системы, а в окружении стенда их нет.
 *
 * Текст отказа load_spec кладёт в struct err, а не в stderr сам — этот стенд его не печатает
 * и не проверяет (проверяется код), ровно как раньше не перехватывалось и не проверялось
 * сообщение die(). При провале конкретный текст, если он нужен для разбора, видно на
 * снимке apply --dry-run (tests/snapshot.sh). Код 2 — то же число, каким точка входа отвечает
 * на -1 от load_spec (err_die), а 0 — успешный разбор. */
static int load_bytes(const char *spec, size_t n) {
    reset_globals();
    /* Относительное имя во временной директории ОС: работает и на Linux (/tmp), и в
     * любой другой среде сборки. PID гарантирует уникальность, unlink — очистку.
     * Файл обязателен: load_spec читает путь, а не буфер. */
    char tmp[256];
    const char *td = getenv("TMPDIR");
    if (!td) td = "/tmp";
    snprintf(tmp, sizeof(tmp), "%s/specmatch.%d.json", td, (int)getpid());
    FILE *f = fopen(tmp, "w");
    if (f) { if (fwrite(spec, 1, n, f) != n) exit(2); fclose(f); }

    struct err e = {0};
    int rc = load_spec(tmp, &g_spec, &e) < 0 ? 2 : 0;
    unlink(tmp);
    return rc;
}

static int load_from_str(const char *spec) { return load_bytes(spec, strlen(spec)); }

/* Спека v2 с адресами LAN; body — остальные ключи верхнего уровня. SPEC_OPEN — начало для
 * спек, собираемых в цикле: закрывает их сам случай. */
#define SPEC(body) \
    "{\"version\":2,\"lan\":{\"addr\":[\"192.168.1.0/24\"]}," body "}"
#define SPEC_OPEN \
    "{\"version\":2,\"lan\":{\"addr\":[\"192.168.1.0/24\"]},"

int main(void) {
#ifdef SPECMATCH_EXT
    /* Виды протоколов — из манифестов плагинов дерева (plugins/: стенд идёт из корня репозитория). */
    setenv("STEER_PLUGINS_ROOT", "plugins", 1);
    setenv("STEER_PLUGINS_ETC", "/nonexistent-steer-plugins-etc", 1);
#endif
    /* Общий на все проверки ниже: registry_assign не проверяется здесь на отказ, ему нужен
     * просто struct err. */
    struct err e = {0};

    /* ---- имена таблиц маршрутизации объявляются системе ------------------------
     *
     * Номер таблицы (300) в `ip rule show` и в `ip route show table` не говорит ничего:
     * какой это выход, надо помнить. iproute2 умеет имена через /etc/iproute2/rt_tables.d, и
     * с ними диагностика становится обычной. Проверяется здесь и содержимое, и то, что файл
     * НЕ перезаписывается без нужды: registry_assign зовут все подкоманды, включая status,
     * который интерфейс опрашивает каждые пять секунд. */
    {
        char sdir[] = "/tmp/specmatch-state-XXXXXX";
        char rdir[] = "/tmp/specmatch-rt-XXXXXX";
        if (!mkdtemp(sdir) || !mkdtemp(rdir)) { perror("mkdtemp"); return 1; }
        const char *saved_state = steer_state_dir(), *saved_rt = steer_rt_tables_dir();
        steer_set_state_dir(sdir);
        steer_set_rt_tables_dir(rdir);

        reset_globals();
        const char *s2 = SPEC(
            "\"outputs\":{\"direct\":{\"kind\":\"direct\"},"
            "\"vpn\":{\"kind\":\"interface\",\"device\":\"wg0\"},"
            "\"alt\":{\"kind\":\"interface\",\"device\":\"wg1\"}}");
        check("спека с двумя туннелями загрузилась", 0, load_from_str(s2));
        registry_assign(&g_spec, &e);

        char path[512];
        snprintf(path, sizeof(path), "%s/steer.conf", rdir);
        char have[512] = {0};
        FILE *f = fopen(path, "r");
        size_t hn = f ? fread(have, 1, sizeof(have) - 1, f) : 0;
        if (f) fclose(f);
        have[hn] = 0;
        check("имена таблиц записаны", 1, hn > 0);
        /* Прямой выход в файл не попадает: таблицы у него нет. Приставка обязательна —
         * пространство имён таблиц общее на всю коробку. */
        check("имя первого выхода на месте", 1, strstr(have, "steer_vpn") != NULL);
        check("имя второго выхода на месте", 1, strstr(have, "steer_alt") != NULL);
        check("прямой выход не назван", 0, strstr(have, "steer_direct") != NULL);
        check("номер таблицы рядом с именем", 1, strstr(have, "300 steer_") != NULL);

        /* Повторный вызов при том же составе выходов файл трогать не должен. */
        struct stat st1, st2;
        stat(path, &st1);
        registry_assign(&g_spec, &e);
        stat(path, &st2);
        check("повторный вызов файл не перезаписывает",
              1, st1.st_mtime == st2.st_mtime && st1.st_size == st2.st_size);

        /* Выход исчез из спеки — исчезает и его имя: файл собирается целиком, а не
         * дописывается, иначе имена мёртвых выходов копились бы вечно. */
        reset_globals();
        const char *s3 = SPEC(
            "\"outputs\":{\"vpn\":{\"kind\":\"interface\",\"device\":\"wg0\"}}");
        check("спека с одним туннелем загрузилась", 0, load_from_str(s3));
        registry_assign(&g_spec, &e);
        memset(have, 0, sizeof(have));
        f = fopen(path, "r");
        hn = f ? fread(have, 1, sizeof(have) - 1, f) : 0;
        if (f) fclose(f);
        have[hn] = 0;
        check("имя исчезнувшего выхода убрано", 0, strstr(have, "steer_alt") != NULL);
        check("имя оставшегося выхода на месте", 1, strstr(have, "steer_vpn") != NULL);

        unlink(path);
        rmdir(rdir);
        snprintf(path, sizeof(path), "%s/registry", sdir);
        unlink(path);
        rmdir(sdir);
        steer_set_state_dir(saved_state);
        steer_set_rt_tables_dir(saved_rt);
    }

    /* ---- мест под метку столько же, сколько выходов ----------------------------
     *
     * Выход получал БИТ (метка `база << номер`), и восемь бит поля значили восемь
     * помеченных выходов — при том что объявить их разрешено шестнадцать. Девятый падал с
     * «out of mark bits», и обойти это расширением поля нельзя: слева от нашего диапазона
     * бит 28 у мини-сборки, 29 и 30 у zapret, 16-23 у Tailscale и pbr. Поэтому выходу
     * выдаётся ЗНАЧЕНИЕ в том же поле, и проверяется здесь именно это: все шестнадцать
     * получают метку, и ни метка, ни таблица, ни очередь ни у кого не повторяются. */
    {
        char sdir[] = "/tmp/specmatch-slots-XXXXXX";
        char rdir[] = "/tmp/specmatch-slotsrt-XXXXXX";
        if (!mkdtemp(sdir) || !mkdtemp(rdir)) { perror("mkdtemp"); return 1; }
        const char *saved_state = steer_state_dir(), *saved_rt = steer_rt_tables_dir();
        steer_set_state_dir(sdir);
        steer_set_rt_tables_dir(rdir);

        reset_globals();
        /* Все места поля метки заняты выходами: столько, сколько даёт раскладка (steer_mark_slots),
         * а не число, вписанное в стенд. */
        unsigned nslots = steer_mark_slots();
        size_t manysz = 96 * (size_t)nslots + 256;
        char *many = malloc(manysz);
        int mn = snprintf(many, manysz, "%s\"outputs\":{", SPEC_OPEN);
        for (unsigned i = 0; i < nslots; i++)
            mn += snprintf(many + mn, manysz - (size_t)mn,
                           "%s\"o%u\":{\"kind\":\"interface\",\"device\":\"wg%u\"}",
                           i ? "," : "", i, i);
        snprintf(many + mn, manysz - (size_t)mn, "}}");
        check("спека на все места метки загрузилась", 0, load_from_str(many));
        free(many);
        registry_assign(&g_spec, &e);

        int no_mark = 0, off_mask = 0, dup_mark = 0, dup_table = 0;
        int bad_table = 0;
        for (size_t i = 0; i < g_spec.out_n; i++) {
            if (!g_spec.out[i].mark) { no_mark++; continue; }
            if (g_spec.out[i].mark & ~STEER_MARK_MASK) off_mask++;
            /* Ряд: 300.. подряд, места — nslots штук. */
            if (g_spec.out[i].table < 300 || g_spec.out[i].table >= 300 + (int)nslots)
                bad_table++;
            for (size_t j = 0; j < i; j++) {
                if (g_spec.out[j].mark == g_spec.out[i].mark) dup_mark++;
                if (g_spec.out[j].table == g_spec.out[i].table) dup_table++;
            }
        }
        check("метку получили все выходы (места метки заняты целиком)", 0, no_mark);
        check("метка каждого внутри маски контракта", 0, off_mask);
        check("метки не повторяются", 0, dup_mark);
        check("номера таблиц не повторяются", 0, dup_table);
        check("номера таблиц в своём ряду (300.. подряд)", 0, bad_table);

        /* РЕЕСТР С ПРЕЖНЕЙ СБОРКИ. Там метки одинокими битами, и старший из них — база,
         * умноженная на 128, — новой раздачей не выдаётся никому. Выход обязан сохранить
         * и метку, и таблицу: метка уже стоит в пакетах и в правиле маршрутизации, а
         * перетасовка на обновлении означала бы трафик, ушедший по чужому пути. */
        char rpath[512];
        snprintf(rpath, sizeof(rpath), "%s/registry", sdir);
        FILE *rf = fopen(rpath, "w");
        if (rf) {
            fprintf(rf, "old %08x %d\n", STEER_MARK_BASE << 7, 300 + 7);
            fclose(rf);
        }
        reset_globals();
        const char *s4 = SPEC(
            "\"outputs\":{\"old\":{\"kind\":\"interface\",\"device\":\"wg0\"},"
            "\"fresh\":{\"kind\":\"interface\",\"device\":\"wg1\"}}");
        check("спека со старым и новым выходом загрузилась", 0, load_from_str(s4));
        registry_assign(&g_spec, &e);
        unsigned old_mark = 0, fresh_mark = 0;
        int old_table = 0, fresh_table = 0;
        for (size_t i = 0; i < g_spec.out_n; i++) {
            if (!strcmp(g_spec.out[i].name, "old")) {
                old_mark = g_spec.out[i].mark; old_table = g_spec.out[i].table;
            } else if (!strcmp(g_spec.out[i].name, "fresh")) {
                fresh_mark = g_spec.out[i].mark; fresh_table = g_spec.out[i].table;
            }
        }
        check("старая метка из реестра сохранена как есть", STEER_MARK_BASE << 7, old_mark);
        check("старая таблица из реестра сохранена", 307, old_table);
        check("новый выход метку получил", 1, fresh_mark != 0);
        check("новый выход не занял чужую метку", 1, fresh_mark != old_mark);
        check("новый выход не занял чужую таблицу", 1, fresh_table != old_table);

        /* Одно старое значение уже безопасно; второе пересекает поле TS. status
         * рассчитывает ту же пару, но не публикует её раньше успешного apply. */
        g_spec.dns.mesh_clients = 1;
        check("mesh: переход с существующим реестром", 0, registry_assign(&g_spec, &e));
        const struct output *a = out_by_name(&g_spec, "old"), *b = out_by_name(&g_spec, "fresh");
        check("mesh: прежняя безопасная метка сохранена", old_mark, a->mark);
        check("mesh: прежняя таблица сохранена", fresh_table, b->table);
        unsigned moved = b->mark;
        check("mesh: новая метка переживает ts-forward", moved,
              ((moved & ~STEER_MARK_NEIGHBOURS) | 0x40000u) & STEER_MARK_MASK);
        check("mesh: безопасные метки ненулевые и разные", 1, moved && moved != a->mark && !(moved & STEER_MARK_NEIGHBOURS));
        rf = fopen(rpath, "r");
        char on_disk[256] = {0}, before[96];
        if (rf) { size_t nr = fread(on_disk, 1, sizeof(on_disk)-1, rf); on_disk[nr] = 0; fclose(rf); }
        snprintf(before, sizeof(before), "fresh %x %d\n", fresh_mark, fresh_table);
        check("mesh: status оставил старую пару для уборки", 1, strstr(on_disk, before) != NULL);
        char *new_reg = registry_render(&g_spec, &e);
        if (new_reg) { registry_publish(&g_spec, new_reg); free(new_reg); }
        check("mesh: после apply план стабилен", 0, registry_plan(&g_spec, &e));
        check("mesh: повтор не переназначил метку", moved, b->mark);
        g_spec.dns.mesh_clients = 0;
        check("mesh: выключение сохраняет действующий выход", 0, registry_plan(&g_spec, &e));
        check("mesh: таблица после выключения", fresh_table, b->table);

        unlink(rpath);
        snprintf(rpath, sizeof(rpath), "%s/steer.conf", rdir);
        unlink(rpath);
        rmdir(rdir);
        rmdir(sdir);
        steer_set_state_dir(saved_state);
        steer_set_rt_tables_dir(saved_rt);
    }

    /* ---- ход подъёма выхода: запись и чтение ------------------------------------------
     *
     * Три состояния, и различать их обязательно: у них РАЗНОЕ лечение. «Перебор идёт» —
     * ждать; «ни один не ответил» — менять узел или подписку; «номер вне подписки» —
     * поправить одно число. Последнее до этой правки писалось той же записью, что «узлов в
     * подписке нет вовсе», и диагностика говорила «в подписке нет пригодных узлов» на
     * подписке из двадцати девяти живых узлов. Снято с живого роутера.
     *
     * Проверяется круг целиком — запись, чтение, устаревание, — потому что состояние живёт
     * в файле и читает его ДРУГОЙ процесс: клиент пишет, а status, diag и сторож читают. */
    {
        char sdir[] = "/tmp/specmatch-probe.XXXXXX";
        char *d = mkdtemp(sdir);
        const char *saved = steer_state_dir();
        if (d) steer_set_state_dir(d);

        /* Ничего не писали — «не знаем», а не отказ. Пустое место не должно красить
         * исправный выход в жёлтое. */
        struct probe_status pr = probe_read("nowhere");
        check("файла нет — не знаем", PROBE_NONE, pr.state);

        /* Номер вне подписки: оба числа обязаны дойти до читателя. Порознь они не значат
         * ничего — «31» без «29» не объясняет, почему это ошибка. */
        probe_report("vl", PROBE_NO_SUCH_NODE, 31, 29);
        pr = probe_read("vl");
        check("номер вне подписки: состояние своё", PROBE_NO_SUCH_NODE, pr.state);
        check("номер вне подписки: номер человека сохранён", 31, pr.node);
        check("номер вне подписки: число пригодных сохранено", 29, pr.total);

        /* «Ни один не ответил» — другое состояние, и номер там не значит ничего. */
        probe_report("vl", PROBE_FAILED, 0, 26);
        pr = probe_read("vl");
        check("перебор кончился ничем: состояние failed", PROBE_FAILED, pr.state);
        check("перебор кончился ничем: номера нет", 0, pr.node);
        check("перебор кончился ничем: пригодных 26", 26, pr.total);

        /* Пустая подписка — тот же failed, но с нулём: различие в total, и оно значимо. */
        probe_report("vl", PROBE_FAILED, 0, 0);
        pr = probe_read("vl");
        check("пустая подписка: failed с нулём", PROBE_FAILED, pr.state);
        check("пустая подписка: пригодных ноль", 0, pr.total);

        /* Все кандидаты исключены exclude: своё состояние, не failed с нулём («в подписке нет
         * пригодных узлов» — неправда, узлы есть, их не велел брать человек). total — кандидатов
         * до исключения. */
        probe_report("vl", PROBE_ALL_EXCLUDED, 0, 5);
        pr = probe_read("vl");
        check("все исключены: состояние своё", PROBE_ALL_EXCLUDED, pr.state);
        check("все исключены: не failed", 0, pr.state == PROBE_FAILED);
        check("все исключены: кандидатов до исключения 5", 5, pr.total);

        /* Перебор идёт — верно, только пока жив написавший. Своё же pid жив, значит верно. */
        probe_report("vl", PROBE_RUNNING, 3, 26);
        pr = probe_read("vl");
        check("перебор идёт: состояние probing", PROBE_RUNNING, pr.state);
        check("перебор идёт: номер узла", 3, pr.node);

        /* Запись снимается — снова «не знаем». Устройство поднялось, объяснять нечего. */
        probe_clear("vl");
        check("запись снята — не знаем", PROBE_NONE, probe_read("vl").state);

        /* Незнакомое слово читается как «не знаем», а не как отказ: запись мог оставить
         * движок другой версии, и жёлтая метка на исправном выходе тут хуже молчания. */
        {
            char path[512];
            snprintf(path, sizeof(path), "%s/probe-vl", steer_state_dir());
            FILE *f = fopen(path, "w");
            if (f) { fprintf(f, "чтотонеизвестное 1 2 %ld %ld\n",
                             (long)getpid(), (long)time(NULL)); fclose(f); }
            check("незнакомое состояние — не знаем", PROBE_NONE, probe_read("vl").state);
            unlink(path);
        }
        /* Устаревшая запись тоже «не знаем»: procd давно перестал пробовать. */
        {
            char path[512];
            snprintf(path, sizeof(path), "%s/probe-vl", steer_state_dir());
            FILE *f = fopen(path, "w");
            if (f) { fprintf(f, "nonode 31 29 %ld %ld\n",
                             (long)getpid(), (long)time(NULL) - 3600); fclose(f); }
            check("устаревшая запись — не знаем", PROBE_NONE, probe_read("vl").state);
            unlink(path);
        }

        if (d) {
            /* Различается только хвост имени за прежними 255 байтами пути. */
            char longdir[249];
            snprintf(longdir, sizeof(longdir), "%s/", d);
            size_t off = strlen(longdir);
            memset(longdir + off, 'x', sizeof(longdir) - off - 1);
            longdir[sizeof(longdir) - 1] = 0;
            steer_set_state_dir(longdir);
            probe_report("vl1", PROBE_RUNNING, 1, 5);
            probe_report("vl2", PROBE_RUNNING, 2, 5);
            check("длинный путь: свои данные у первого выхода", 1, probe_read("vl1").node);
            probe_clear("vl1");
            check("длинный путь: не стёрт соседний выход", 2, probe_read("vl2").node);
            probe_clear("vl2");
            steer_set_state_dir(d);
            rmdir(longdir);
        }

        /* Узел потерян живым клиентом (слежка под демоном) — только из окружения детей демона:
         * время и причина доезжают, причина — с пробелами, «:» и «%» (кодируются) и кириллицей
         * (идёт как есть). Соседняя запись без причины читается по-прежнему. */
        {
            const char *why = "ответа нет: 100% потерь, TCP не соединился";
            char ew[256], env[512];
            probe_mem_escape(why, ew, sizeof(ew));
            check("причина lost — без пробелов и двоеточий в записи", 1,
                  !strchr(ew, ' ') && !strchr(ew, ':'));
            snprintf(env, sizeof(env), "va:probing:2:5 vl:lost:0:0:1790000000:%s", ew);
            setenv("STEER_PROBE_MEM", env, 1);
            pr = probe_read("vl");
            check("lost из окружения: состояние своё", PROBE_LOST, pr.state);
            check("lost из окружения: время", 1, pr.since == 1790000000L);
            check("lost из окружения: причина байт в байт", 1, !strcmp(pr.why, why));
            pr = probe_read("va");
            check("соседняя запись без причины — прежняя", PROBE_RUNNING, pr.state);
            check("соседняя запись: номер узла", 2, pr.node);
            /* Не влезло — обрезано по границе знака, а не посреди кириллицы. */
            char small[8];
            probe_mem_escape("узел", small, sizeof(small));
            check("кодирование не рвёт знак UTF-8", 1, !strcmp(small, "узе"));
            unsetenv("STEER_PROBE_MEM");
        }

        if (d) { rmdir(d); }
        steer_set_state_dir(saved);
    }

    {
        /* ---- кого общий обход DPI трогать не должен --------------------------------
         *
         * Проверяется САМА ФУНКЦИЯ, и по ВСЕЙ таблице видов, а не пара примеров. Причина в
         * том, из-за чего правка и понадобилась: знание «кому ставить чужой бит» было
         * `case`-ом по kind на месте, и вид выхода, добавленный позже (tgws), в него не
         * попал — молча, потому что правила при этом выглядят исправно. Стенд, знающий про
         * два вида, повторил бы ту же ошибку; стенд, идущий по реестру видов, покраснеет на
         * следующем добавленном виде, если его забудут рассудить.
         *
         * Ожидание сформулировано ОТРИЦАНИЕМ («все, кроме direct»), а не перечнем: перечень
         * здесь был бы второй копией самой функции, и сверять копию с копией бессмысленно.
         * Утверждение проверки — про СМЫСЛ: единственный вид, чей трафик отдаётся общему
         * обходу, это прямой канал, потому что для этого его и заводят. */
        for (size_t i = 0; i < kind_count(); i++) {
            /* Вид вне сборки (запись отказа) свойств не имеет — рассуждать о нём нечего. */
            if (kind_at(i)->absent) continue;
            struct output o = {0};
            o.kind = kind_at(i);
            char what[96];
            int want = kind_at(i) != OUT_DIRECT;
            snprintf(what, sizeof(what), "обход DPI не трогает выход kind=%s: %s",
                     kind_at(i)->name, want ? "да" : "нет (прямой канал)");
            check(what, want, out_skips_zapret(&o));
        }
        /* И отдельной строкой то, ради чего перечень выше: direct — единственное
         * исключение. Считаем исключения, а не перечисляем виды: появись второе, оно обязано
         * появиться вместе с решением, а не тихо. */
        {
            int exceptions = 0;
            for (size_t i = 0; i < kind_count(); i++) {
                if (kind_at(i)->absent) continue;
                struct output o = {0};
                o.kind = kind_at(i);
                if (!out_skips_zapret(&o)) exceptions++;
            }
            check("исключение ровно одно", 1, exceptions);
        }
    }

    /* ---- вложенные выходы: over --------------------------------------------------------
     *
     * Каждый отказ здесь — конфигурация, которая иначе применилась бы и молча повела туннель не
     * туда: мимо выхода-цели напрямую (цели нет, у цели нет устройства, у выхода нет своего
     * сокета, чтобы его пометить) или в круг, где не встаёт ни один туннель. Выход со своим
     * сокетом наверх в базовой сборке — awg (его UDP метит движок); туннели плагинов — в
     * расширенной. AWG(dev) — выход awg с устройством dev, объект не закрыт. */
#define AWG(dev) "{\"kind\":\"awg\",\"device\":\"" dev "\""
    {
        check("over: awg через interface — принята", 0, load_from_str(SPEC(
            "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"b\"},"
            "\"b\":{\"kind\":\"interface\",\"device\":\"wg1\"}}")));
        check_str("over: поле заполнено", "b", g_spec.out_n ? g_spec.out[0].over : "");
        check("over: out_over находит цель", 1, g_spec.out_n == 2 && out_over(&g_spec, &g_spec.out[0]) == &g_spec.out[1]);
        check("over: у цели over нет", 1, g_spec.out_n == 2 && out_over(&g_spec, &g_spec.out[1]) == NULL);
        /* Метка туннеля — метка цели с битом «собственный трафик туннеля»; без over — «мимо
         * каналов» (на роутере ноль). Метки здесь ставятся руками: registry_assign не зовётся. */
        g_spec.out[0].mark = 0x00100000;
        g_spec.out[1].mark = 0x00200000;
        check("over: метка туннеля — метка цели", 0x00200000 | STEER_TUNNEL_BIT,
              (int)out_underlay_mark(&g_spec, &g_spec.out[0]));
        check("over: без over — метки нет", 0, (int)out_underlay_mark(&g_spec, &g_spec.out[1]));
        check("over: глубина 1 и 0", 1, out_over_depth(&g_spec, &g_spec.out[0]) == 1 && out_over_depth(&g_spec, &g_spec.out[1]) == 0);
        check("over: awg умеет over", 1, out_over_capable(&g_spec.out[0]));
    }
    check("over: цель ниже в спеке — принята", 0, load_from_str(SPEC(
        "\"outputs\":{\"b\":{\"kind\":\"interface\",\"device\":\"wg1\"},"
        "\"a\":" AWG("x0") ",\"over\":\"b\"}}")));
    check("over: негодное имя — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"b c\"}}")));
    check("over: несуществующий выход — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"nope\"}}")));
    check("over: на самого себя — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"a\"}}")));
    check("over: у обычного interface (сокет не наш) — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":{\"kind\":\"interface\",\"device\":\"wg0\",\"over\":\"b\"},"
        "\"b\":{\"kind\":\"interface\",\"device\":\"wg1\"}}")));
    check("over: у direct — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":{\"kind\":\"direct\",\"over\":\"b\"},"
        "\"b\":{\"kind\":\"interface\",\"device\":\"wg1\"}}")));
    check("over: на direct — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"d\"},"
        "\"d\":{\"kind\":\"direct\"}}")));
    check("over: на выход без устройства — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"t\"},"
        "\"t\":{\"kind\":\"block\"}}")));
    check("over: круг a → b → a — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"b\"},"
        "\"b\":" AWG("x1") ",\"over\":\"a\"}}")));
    check("over: круг a → b → c → b — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"b\"},"
        "\"b\":" AWG("x1") ",\"over\":\"c\"},"
        "\"c\":" AWG("x2") ",\"over\":\"b\"}}")));
    {
        check("over: цепочка из трёх выходов — принята", 0, load_from_str(SPEC(
            "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"b\"},"
            "\"b\":" AWG("x1") ",\"over\":\"c\"},"
            "\"c\":{\"kind\":\"interface\",\"device\":\"wg2\"}}")));
        check("over: глубина цепочки из трёх — 2", 2, g_spec.out_n == 3 ? out_over_depth(&g_spec, &g_spec.out[0]) : -1);
        g_spec.out[0].mark = 0x00100000; g_spec.out[1].mark = 0x00200000; g_spec.out[2].mark = 0x00300000;
        /* Каждый слой метит СВОЙ сокет меткой СВОЕЙ цели — не конца цепочки: пакет a едет в
         * устройство b, а уже соединение b — в устройство c. */
        check("over: слой a метится меткой b", 0x00200000 | STEER_TUNNEL_BIT, (int)out_underlay_mark(&g_spec, &g_spec.out[0]));
        check("over: слой b метится меткой c", 0x00300000 | STEER_TUNNEL_BIT, (int)out_underlay_mark(&g_spec, &g_spec.out[1]));
    }
    check("over: три перехода — принята", 0, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"b\"},"
        "\"b\":" AWG("x1") ",\"over\":\"c\"},"
        "\"c\":" AWG("x2") ",\"over\":\"d\"},"
        "\"d\":{\"kind\":\"interface\",\"device\":\"wg3\"}}")));
    check("over: четыре перехода — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"b\"},"
        "\"b\":" AWG("x1") ",\"over\":\"c\"},"
        "\"c\":" AWG("x2") ",\"over\":\"d\"},"
        "\"d\":" AWG("x3") ",\"over\":\"e\"},"
        "\"e\":{\"kind\":\"interface\",\"device\":\"wg4\"}}")));
    /* Круг через группу: цель — группа, среди членов которой устройство самого выхода. Пока
     * сторож держит группу на первом члене, всё работает; стоит ему переключиться — и туннель
     * пошёл бы внутрь себя. Отказ — сразу, а не в тот момент. */
    check("over: группа-цель с устройством самого выхода — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"p\"},"
        "\"p\":{\"kind\":\"group\",\"pick\":\"order\",\"members\":[\"p1\",\"p0\"]},"
        "\"p1\":{\"kind\":\"interface\",\"device\":\"wg1\"},"
        "\"p0\":{\"kind\":\"interface\",\"device\":\"x0\"}}")));
    check("over: группа-цель без него — принята", 0, load_from_str(SPEC(
        "\"outputs\":{\"a\":" AWG("x0") ",\"over\":\"p\"},"
        "\"p\":{\"kind\":\"group\",\"pick\":\"order\",\"members\":[\"p1\",\"p2\"]},"
        "\"p1\":{\"kind\":\"interface\",\"device\":\"wg1\"},"
        "\"p2\":{\"kind\":\"interface\",\"device\":\"wg2\"}}")));
    check("over: awg ↔ awg по кругу — отказ", 2, load_from_str(SPEC(
        "\"outputs\":{\"a\":{\"kind\":\"awg\",\"over\":\"b\"},"
        "\"b\":{\"kind\":\"awg\",\"over\":\"a\"}}")));
#ifdef SPECMATCH_EXT
#define VLESS "{\"kind\":\"tunnel\",\"protocol\":\"vless\",\"subscription\":\"/tmp/s\""
    {
        check("over: awg через vless (пример владельца) — принята", 0, load_from_str(SPEC(
            "\"outputs\":{\"a\":{\"kind\":\"awg\",\"over\":\"v\"},"
            "\"v\":" VLESS "}}")));
        /* Пример владельца наоборот и прямо: VLESS через интерфейс; xsteer через VLESS. */
        check("over: vless через interface — принята", 0, load_from_str(SPEC(
            "\"outputs\":{\"v\":" VLESS ",\"over\":\"w\"},"
            "\"w\":{\"kind\":\"interface\",\"device\":\"wg0\"}}")));
        check("over: vless через interface — цель найдена", 1,
              g_spec.out_n == 2 && out_over(&g_spec, &g_spec.out[0]) == &g_spec.out[1]);
        check("over: xsteer через vless — принята", 0, load_from_str(SPEC(
            "\"outputs\":{\"x\":{\"kind\":\"xsteer\",\"over\":\"v\"},"
            "\"v\":" VLESS "}}")));
        check("over: vless ↔ xsteer по кругу — отказ", 2, load_from_str(SPEC(
            "\"outputs\":{\"x\":{\"kind\":\"xsteer\",\"over\":\"v\"},"
            "\"v\":" VLESS ",\"over\":\"x\"}}")));
        /* Круг, которого в полях over не видно: v идёт через группу p, в группе — x, а x сам
         * идёт через v. Сторож переключит группу на x — и туннели завернутся друг в друга. */
        check("over: круг через члена группы — отказ", 2, load_from_str(SPEC(
            "\"outputs\":{\"v\":" VLESS ",\"over\":\"p\"},"
            "\"p\":{\"kind\":\"group\",\"pick\":\"order\",\"members\":[\"w\",\"x\"]},"
            "\"w\":{\"kind\":\"interface\",\"device\":\"wg0\"},"
            "\"x\":{\"kind\":\"xsteer\",\"over\":\"v\"}}")));
        check("over: группа с чужим туннелем без круга — принята", 0, load_from_str(SPEC(
            "\"outputs\":{\"v\":" VLESS ",\"over\":\"p\"},"
            "\"p\":{\"kind\":\"group\",\"pick\":\"order\",\"members\":[\"w\",\"x\"]},"
            "\"w\":{\"kind\":\"interface\",\"device\":\"wg0\"},"
            "\"x\":{\"kind\":\"xsteer\"}}")));
    }
#undef VLESS
#endif
#undef AWG

    printf("\n%s\n", fails ? "ЕСТЬ ПРОВАЛЫ" : "все проверки прошли");
    return fails ? 1 : 0;
}
