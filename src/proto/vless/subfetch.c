/* Скачивание подписки и обработка того, что ответила панель.
 *
 * ЗАЧЕМ ЭТО В ДВИЖКЕ, А НЕ В ИНТЕРФЕЙСЕ.
 *
 * Раньше всё это жило в объекте ubus splify2 на shell: заголовки запроса с идентификатором
 * устройства, разбор ответных заголовков, base64 названия подписки, арифметика остатка
 * трафика, повтор за другим форматом. И каждый шаг там упирался в то, чего у оболочки нет.
 *
 * Считать идентификатор устройства приходилось внешними `sha256sum`/`md5sum` — на роутере
 * из отчётов теста нет ни `base64`, ни `openssl`, а busybox собран без них, поэтому
 * название подписки декодировалось СВОЕЙ реализацией base64 на awk. Движок при этом
 * разбирает base64 в C уже давно (sub.c) и SHA-256 у него в руках (src/tools/hwid.c) — то есть
 * оболочка держала вторые реализации того, что рядом было готово, и держала их там, где
 * проверить их нечем.
 *
 * Сколько в подписке ПРИГОДНЫХ узлов оболочка тоже не могла узнать сама: она спрашивала
 * движок отдельным запуском (`steer vless-nodes`) и вытаскивала число регулярным
 * выражением из его JSON. А это число нужно ровно затем, чтобы решить, не отдала ли панель
 * заглушку и не попросить ли у неё другой формат, — то есть решение принималось по
 * пересказу ответа, полученного из третьего процесса.
 *
 * Здесь всё это в одном месте и на своём уровне: подписка скачивается, её заголовки
 * разбираются, узлы считаются той же функцией, которой их читает подъём туннеля
 * (vless_parse_sub), и повтор за другим форматом решается по настоящему числу.
 *
 * ЧТО ОСТАЛОСЬ ИНТЕРФЕЙСУ и осталось нарочно: какая подписка сейчас выбрана, где лежат её
 * файлы, что записано в uci (ссылка, вид источника, название), сколько выходов на неё
 * ссылается. Это учёт настройки управляющего слоя, а не работа с подпиской: движку про uci
 * знать нечего, и он про него ничего и не знает.
 *
 * БАЙТЫ ТАСКАЕТ HTTP-КЛИЕНТ libsteer (src/proto/tls/httpc.c), а не curl или uclient-fetch. Раньше
 * подписку качал системный качальщик, который запускал движок (execvp), потому что своего клиента
 * https общего назначения не было. Теперь он есть: тот же TLS 1.3 с проверкой цепочки до корней
 * (ca-bundle на роутере, склейка каталога на телефоне), что у узлов и замеров. Цена внешнего
 * качальщика была платой за три разных поведения: curl умел заголовки запроса и ответа, busybox wget —
 * только запроса, uclient-fetch — ни того ни другого; поэтому были два прохода (с заголовками
 * устройства и без) и «качать нечем». Теперь заголовки умеют оба направления всегда, cookie-проверка
 * панели проходится в любой сборке, а «нет качальщика» перестало быть отказом.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>

#include "vless.h"
#include "subfetch.h"
#include "hwid.h"
#include "jsonw.h"
#include "httpc.h"
#include "gz.h"

/* Уровень в журнале — как в остальных файлах движка. Метка подсистемы «sub»: всё здесь
 * пишется при работе с подпиской. */
#define LOG_W "steer[warn] sub: "

/* ---- разбор ответных заголовков ---------------------------------------------------- */

/* Последнее значение заголовка с этим именем; регистр имени не важен.
 *
 * ПОСЛЕДНЕЕ, а не первое: за перенаправлением приезжает второй блок заголовков, и заголовки
 * подписки лежат именно в нём — в первом стоит только 30x и Location.
 *
 * 0 — заголовка не было; `out` тогда не тронут. */
static int hdr_get(const char *hdrs, const char *name, char *out, size_t n) {
    if (!hdrs) return 0;
    size_t nl = strlen(name);
    int found = 0;
    for (const char *p = hdrs; *p; ) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len > nl && p[nl] == ':' && !strncasecmp(p, name, nl)) {
            const char *v = p + nl + 1;
            size_t vl = len - nl - 1;
            while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
            while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t' || v[vl - 1] == '\r')) vl--;
            if (vl >= n) vl = n - 1;
            memcpy(out, v, vl);
            out[vl] = 0;
            found = 1;
        }
        if (!eol) break;
        p = eol + 1;
    }
    return found;
}

/* Одно поле заголовка `subscription-userinfo`. Только цифры: панель отдаёт байты и
 * unix-время, и всё остальное здесь — либо мусор, либо чужое соглашение, которое мы не
 * читаем. 0 — поля нет или в нём не число. */
static int ui_field(const char *val, const char *field, unsigned long long *out) {
    size_t fl = strlen(field);
    for (const char *p = val; *p; ) {
        while (*p == ' ' || *p == '\t' || *p == ';' || *p == ',') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != ';' && *p != ',') p++;
        const char *eq = memchr(s, '=', (size_t)(p - s));
        if (!eq || (size_t)(eq - s) != fl || strncasecmp(s, field, fl)) continue;
        const char *d = eq + 1;
        while (d < p && (*d == ' ' || *d == '\t')) d++;
        if (d >= p || *d < '0' || *d > '9') return 0;
        unsigned long long acc = 0;
        while (d < p && *d >= '0' && *d <= '9') {
            unsigned digit = (unsigned)(*d++ - '0');
            /* Переполнение — это «числу верить нельзя», а не «число большое»: панель с
             * битым заголовком иначе показала бы человеку остаток, которого нет. */
            if (acc > (ULLONG_MAX - digit) / 10) return 0;
            acc = acc * 10 + digit;
        }
        while (d < p && (*d == ' ' || *d == '\t')) d++;
        if (d != p) return 0;
        *out = acc;
        return 1;
    }
    return 0;
}

/* Название подписки, как его назвала САМА панель.
 *
 * Панели отдают его заголовком `profile-title` — обычно в base64 с приставкой `base64:`
 * (так делают Marzban, Remnawave, 3x-ui), реже открытым текстом. Есть и запасной путь:
 * `content-disposition: attachment; filename="Riot VPN"`. Это то же имя, что человек видит
 * в своём клиенте, и брать его оттуда честнее, чем просить придумать своё: две подписки от
 * одного продавца иначе называются «sub2» и «sub3».
 *
 * base64 раскодируется ТОЙ ЖЕ функцией, которой движок читает саму подписку (sub.c): в
 * оболочке ради этой одной строки жила своя реализация base64 на awk — на роутере нет ни
 * `base64`, ни `openssl`. */
static void sub_title(const char *hdrs, char *out, size_t n) {
    out[0] = 0;
    char raw[512] = "";
    if (!hdr_get(hdrs, "profile-title", raw, sizeof raw) || !raw[0]) {
        char cd[512] = "";
        raw[0] = 0;
        if (hdr_get(hdrs, "content-disposition", cd, sizeof cd)) {
            const char *f = strcasestr(cd, "filename=");
            if (f) {
                f += 9;
                if (*f == '"') f++;
                size_t i = 0;
                while (f[i] && f[i] != '"' && f[i] != ';' && i + 1 < sizeof raw) i++;
                memcpy(raw, f, i);
                raw[i] = 0;
            }
        }
    }
    if (!raw[0]) return;
    if (!strncasecmp(raw, "base64:", 7)) {
        char dec[512];
        size_t got = b64_decode(raw + 7, strlen(raw + 7), dec, sizeof dec - 1);
        if (got) { dec[got] = 0; snprintf(raw, sizeof raw, "%s", dec); }
    }
    /* Управляющие символы и кавычки вон: строка уедет в uci и в JSON. Кириллицу здесь, в
     * отличие от заголовков ЗАПРОСА, оставляем — это название для человека, и панели зовут
     * подписки по-русски сплошь. */
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)raw; *p; p++) {
        if (*p < ' ' || *p == '"' || *p == '\\') continue;
        if (o + 1 >= n || o >= 48) break;
        out[o++] = (char)*p;
    }
    /* Обрезка по границе кодовой точки: половина буквы в названии выглядит как поломка
     * панели, а не как длинное имя.
     *
     * Убирается только НЕПОЛНАЯ последовательность, а не всякая последняя: панели зовут
     * подписки по-русски сплошь, и «Россия», обрезанная до «Росси» на ровном месте, была бы
     * той же поломкой, от которой это и защищает. Поэтому сначала находим начало последней
     * последовательности, потом смотрим по ведущему байту, сколько ей нужно байт, и убираем
     * её целиком только если нужного числа не набралось. */
    size_t k = o;
    while (k && ((unsigned char)out[k - 1] & 0xC0) == 0x80) k--;
    if (k) {
        unsigned char lead = (unsigned char)out[k - 1];
        size_t need = 1;
        if ((lead & 0xE0) == 0xC0) need = 2;
        else if ((lead & 0xF0) == 0xE0) need = 3;
        else if ((lead & 0xF8) == 0xF0) need = 4;
        if (k - 1 + need > o) o = k - 1;
    }
    out[o] = 0;
}

/* Что панель сказала про устройство. NULL — сказать нечего. */
static const char *device_warn(const char *hdrs, int hwid_sent) {
    char v[256];
    if (hdr_get(hdrs, "x-hwid-not-supported", v, sizeof v))
        return "панель не увидела идентификатора устройства и отдала заглушку вместо узлов";
    if (hdr_get(hdrs, "x-hwid-limit", v, sizeof v))
        return "панель считает, что устройств уже больше, чем позволено подпиской: "
               "освободите слот у поставщика";
    if (!hwid_sent)
        return "идентификатор устройства не ушёл (нечем послать заголовок): "
               "если панель требует HWID, вместо узлов приедет заглушка";
    return NULL;
}

/* ---- остаток трафика --------------------------------------------------------------
 *
 * `subscription-userinfo: upload=…; download=…; total=…; expire=…` — соглашение панелей
 * (Marzban, 3x-ui, Remnawave и родня), то же, что читают мобильные клиенты. В теле подписки
 * этих чисел нет вовсе, а вставленные руками ссылки vless:// не несут их тем более: узнать
 * остаток можно только в момент запроса, поэтому он и запоминается рядом с подпиской.
 *
 * ФОРМАТ ФАЙЛА НЕ МЕНЯЕТСЯ, и это не мелочь: тот же файл читает splify2, собирая ответ
 * методов sub_info и sub_list, и он же перечислен в keep.d движка — то есть лежит на уже
 * установленных роутерах. Имена ключей здесь — контракт между движком и интерфейсом.
 */
struct ui_nums {
    int has_up, has_down, has_total, has_exp;
    unsigned long long up, down, total, expire;
};

struct quota {
    int have;                    /* файл прочитан и в нём есть числа */
    struct ui_nums n;
    long long at;                /* когда спросили */
    long long at0;               /* первое наблюдение периода */
    int has_at0;
    unsigned long long used0;
};

static int quota_read(const char *path, struct quota *q) {
    memset(q, 0, sizeof *q);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *v = eq + 1;
        size_t l = strlen(v);
        while (l && (v[l - 1] == '\n' || v[l - 1] == '\r')) v[--l] = 0;
        /* Пустое значение — «панель этого не сообщила», и это не то же, что нуль: «осталось
         * 0 из 0» на экране человек читает как исчерпанную подписку. */
        if (!*v) continue;
        if (!strcmp(line, "upload"))        { q->n.has_up = 1;    q->n.up = strtoull(v, NULL, 10); }
        else if (!strcmp(line, "download")) { q->n.has_down = 1;  q->n.down = strtoull(v, NULL, 10); }
        else if (!strcmp(line, "total"))    { q->n.has_total = 1; q->n.total = strtoull(v, NULL, 10); }
        else if (!strcmp(line, "expire"))   { q->n.has_exp = 1;   q->n.expire = strtoull(v, NULL, 10); }
        else if (!strcmp(line, "at"))       { q->at = strtoll(v, NULL, 10); }
        else if (!strcmp(line, "at0"))      { q->has_at0 = 1; q->at0 = strtoll(v, NULL, 10); }
        else if (!strcmp(line, "used0"))    { q->used0 = strtoull(v, NULL, 10); }
    }
    fclose(f);
    q->have = q->n.has_total || q->n.has_exp;
    return q->have;
}

/* Имя не зависит от длины последнего компонента. Файл остаётся на
 * той же файловой системе, создаётся с правами 0600 и принадлежит одному вызову. */
static FILE *sub_temp(const char *path, char tmp[PATH_MAX]) {
    const char *slash = strrchr(path, '/');
    size_t dir = slash ? (size_t)(slash + 1 - path) : 0;
    static const char name[] = ".steer.XXXXXX";
    if (dir > PATH_MAX - sizeof name) return NULL;
    memcpy(tmp, path, dir);
    memcpy(tmp + dir, name, sizeof name);
    int fd = mkstemp(tmp);
    if (fd < 0) return NULL;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); unlink(tmp); }
    return f;
}

static int sub_temp_path(const char *path, char tmp[PATH_MAX]) {
    FILE *f = sub_temp(path, tmp);
    if (!f) return -1;
    if (fclose(f)) { unlink(tmp); return -1; }
    return 0;
}

/* Число, которого может не быть: пустая строка вместо нуля — см. quota_read. */
static void put_num(FILE *f, const char *key, int has, unsigned long long v) {
    if (has) fprintf(f, "%s=%llu\n", key, v);
    else fprintf(f, "%s=\n", key);
}

/* Запомнить остаток из ответа панели. Возвращает 1, только если заголовок был И в нём было
 * что читать.
 *
 * Заголовка не было — прежний файл СНИМАЕТСЯ, и это не уборка. Числа от прежней подписки
 * выглядят свежими и ничем не отличимы от правды: «осталось 68 ГБ» на подписке, о которой
 * панель молчит, — худший из трёх исходов, хуже честного «панель не сообщает остаток».
 *
 * `keep` — «спросили не до конца»: так зовёт ПРОБА заголовков (HEAD), после которой при
 * неудаче будет обычная загрузка. Снимать прежние числа она права не имеет, и это не
 * осторожность: вместе с ними снимается точка отсчёта периода, а с ней — измеренный темп
 * расхода, который набирается сутками. Замерено на живом роутере: панель отвечала на HEAD
 * отказом, проба снимала файл, загрузка вслед записывала его заново — и «в среднем в сутки»
 * начинало считаться с нуля при каждом открытии обзора. */
static int quota_save(const char *path, const char *hdrs, int keep, struct quota *out) {
    memset(out, 0, sizeof *out);
    char v[512];
    if (!hdr_get(hdrs, "subscription-userinfo", v, sizeof v)) {
        /* Заголовков не получено ВОВСЕ (uclient-fetch их не отдаёт) — это `keep`: мы не
         * спрашивали, а не получили отказ. Разница между «панель молчит» и «нам нечем
         * спросить» здесь и хранится. */
        if (!keep) unlink(path);
        quota_read(path, out);
        return 0;
    }
    struct ui_nums n;
    memset(&n, 0, sizeof n);
    n.has_up    = ui_field(v, "upload", &n.up);
    n.has_down  = ui_field(v, "download", &n.down);
    n.has_total = ui_field(v, "total", &n.total);
    n.has_exp   = ui_field(v, "expire", &n.expire);
    /* Ни объёма, ни срока — читать нечего: заголовок есть, а смысла в нём нет. Считаем это
     * молчанием панели, иначе обзор нарисовал бы полосу «осталось 0 из 0». */
    if (!n.has_total && !n.has_exp) {
        if (!keep) unlink(path);
        quota_read(path, out);
        return 0;
    }

    /* Начало периода. Панель его НЕ сообщает — она называет только конец («expire») и
     * накопленный расход, — а без начала нельзя посчитать средний расход в сутки: делить
     * накопленное не на что. Гадать длину периода (тридцать дней и подобное) нельзя: на
     * подписке на девяносто дней «в среднем в сутки» вышло бы втрое завышенным, и обзор
     * обещал бы, что трафик кончится, когда он не кончится.
     *
     * Поэтому запоминается ПЕРВОЕ наблюдение периода: время и расход на тот момент. Дальше
     * темп считается по двум наблюдениям — это измерение, а не догадка.
     *
     * Период считается новым, когда сменился срок, или когда расход УМЕНЬШИЛСЯ (панель
     * обнулила счётчик), или когда сменился объём — то есть тариф. */
    long long now = (long long)time(NULL);
    if (n.up > ULLONG_MAX - n.down) {
        quota_read(path, out);
        return 0;
    }
    unsigned long long used = n.up + n.down;
    struct quota prev;
    long long at0 = now;
    unsigned long long used0 = used;
    if (quota_read(path, &prev) && prev.has_at0 &&
        prev.n.has_exp == n.has_exp && prev.n.expire == n.expire &&
        prev.n.has_total == n.has_total && prev.n.total == n.total &&
        prev.n.up <= ULLONG_MAX - prev.n.down && used >= prev.n.up + prev.n.down) {
        at0 = prev.at0;
        used0 = prev.used0;
    }

    char tmp[PATH_MAX];
    FILE *f = sub_temp(path, tmp);
    if (!f) {
        fprintf(stderr, LOG_W "остаток трафика не записался: %s\n", path);
        return 0;
    }
    put_num(f, "upload", n.has_up, n.up);
    put_num(f, "download", n.has_down, n.down);
    put_num(f, "total", n.has_total, n.total);
    put_num(f, "expire", n.has_exp, n.expire);
    /* Когда спросили. Без этого обзор не может сказать «обновлено 12 минут назад», а mtime
     * файла для этого не годится: файл переписывается и когда числа не изменились. */
    fprintf(f, "at=%lld\n", now);
    fprintf(f, "at0=%lld\n", at0);
    fprintf(f, "used0=%llu\n", used0);
    int bad = ferror(f);
    if (fclose(f) != 0 || bad || rename(tmp, path) != 0) {
        unlink(tmp);
        fprintf(stderr, LOG_W "остаток трафика не записался: %s\n", path);
        return 0;
    }
    out->have = 1;
    out->n = n;
    out->at = now;
    out->at0 = at0;
    out->has_at0 = 1;
    out->used0 = used0;
    return 1;
}

/* ---- печать ответа ---------------------------------------------------------------- */

/* Остаток трафика в ответ. Поля — те же, что отдавал splify2 из этого же файла, чтобы
 * интерфейс видел один вид ответа независимо от того, кто его собрал.
 *
 * Байты — СТРОКАМИ. 200 ГБ это 2·10^11, а тот же ответ проходит через jshn в splify2, где
 * целое 32-битное: подписка на 200 ГБ приехала бы обрезанным числом, и обзор показал бы
 * остаток, которого нет.
 *
 * Темп расхода здесь не считается нарочно: делить и предсказывать — работа интерфейса, а
 * второе место, где то же число считается иначе, разойдётся с первым. Отдаётся точка
 * отсчёта, по которой он считается. */
static void quota_json(const struct quota *q) {
    if (!q->have) return;
    printf(",\"quota\":{\"up\":");
    if (q->n.has_up) printf("\"%llu\"", q->n.up); else printf("\"\"");
    printf(",\"down\":");
    if (q->n.has_down) printf("\"%llu\"", q->n.down); else printf("\"\"");
    printf(",\"total\":");
    if (q->n.has_total) printf("\"%llu\"", q->n.total); else printf("\"\"");
    printf(",\"expire\":%llu,\"at\":%lld,\"since\":%lld,\"since_used\":\"%llu\"}",
           q->n.has_exp ? q->n.expire : 0ULL, q->at, q->at0, q->used0);
}

/* ---- скачивание ------------------------------------------------------------------- */

/* Сроки прежние: подписка — минута на всё (curl --max-time 60), проба заголовков — двадцать секунд. */
#define FETCH_TIMEOUT_MS 60000
#define HEAD_TIMEOUT_MS  20000

/* СВОЁ ИМЯ В User-Agent — то, которое ставит клиент (httpc.c: «steer/<версия>»), и это не вежливость.
 *
 * Панели и защита перед ними разбирают клиента по этой строке, и клиент по имени `curl` для них — не
 * клиент. Снято на двух живых подписках: DDoS-Guard перед панелью отвечает `curl/…` и `Wget/…` кодом
 * 200 с ПУСТЫМ телом (то есть отказ, который не выглядит отказом), а любому другому имени — той же
 * ссылкой vless://, что и браузеру. Своё имя проходит: проверено `steer/1.5.0` — 282 байта и ссылка,
 * `curl/8.5.0` — ноль байт.
 *
 * ЧУЖИМ КЛИЕНТОМ ПРИ ЭТОМ НЕ ПРЕДСТАВЛЯЕМСЯ (см. «повтор за другим форматом» ниже): назвать себя
 * v2rayNG значило бы получать конфиг Xray в JSON вместо списка ссылок и вдобавок врать панели,
 * которая считает устройства. Мы называем себя тем, что мы есть. Заголовок User-Agent отсюда в
 * запрос не кладётся — иначе имя разошлось бы с клиентом. */

/* GZIP, О КОТОРОМ НЕ ПРОСИЛИ.
 *
 * Мы не посылаем Accept-Encoding, и по HTTP это значит «тело как есть». Но панель бывает за
 * nginx с `gzip_static always` или с прокси, которые сжимают всем подряд: снято на живой
 * подписке (панель за nginx 1.24) — тело приходит gzip с `Content-Encoding: gzip`
 * при любом запросе, и curl без --compressed кладёт в файл сжатые байты. Разбор видел в них
 * ноль узлов, человек — «подписка пустая», хотя Happ и v2rayNG с той же ссылкой работают.
 *
 * Распаковываем по сигнатуре в самом файле, а не просим curl (--compressed): uclient-fetch и
 * busybox wget распаковывать не умеют вовсе, а заголовка ответа у них нет, так что смотреть
 * больше не на что. Подписка в gzip законной быть не может — base64, ссылки, JSON и YAML
 * начинаются не с 1f 8b, — поэтому ложного срабатывания на настоящем теле нет.
 *
 * Сверяется всё, что даёт обёртка (RFC 1952): метод, длина и CRC-32 распакованного. Битый
 * gzip — отказ, а не «что распаковалось»: половина подписки означала бы половину узлов. */
/* Потолок распакованного — тот же VLESS_SUB_FILE_MAX: больше не прочтёт ни один разбор, а gzip-бомба
 * в мегабайт прежде разворачивалась в гигабайт на флеше роутера, пока не кончится место. Распакованное
 * сверх потолка — отказ, временный файл удаляется.
 *
 * 0 — файл не gzip или распакован на месте; -1 — gzip испорчен или не записался; -2 — распакованное
 * больше потолка. */
static int gunzip_inplace(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    unsigned char sig[3];
    size_t got = fread(sig, 1, sizeof sig, f);
    if (got < 3 || sig[0] != 0x1f || sig[1] != 0x8b) { fclose(f); return 0; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 18 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
    unsigned char *z = malloc((size_t)sz);
    if (!z) { fclose(f); return -1; }
    size_t n = fread(z, 1, (size_t)sz, f);
    fclose(f);
    struct gz *g = n == (size_t)sz ? gz_open(z, n) : NULL;
    unsigned char *buf = g ? malloc(16384) : NULL;
    char out[PATH_MAX];
    FILE *o = buf ? sub_temp(path, out) : NULL;
    int ok = 0, big = 0;
    if (o) {
        long k;
        size_t total = 0;
        ok = 1;
        /* gz_read сверяет метод, длину и CRC-32 и на конце отвечает 0, а на любом изъяне — -1. */
        while ((k = gz_read(g, buf, 16384)) > 0) {
            total += (size_t)k;
            if (total > VLESS_SUB_FILE_MAX) { ok = 0; big = 1; break; }
            if (fwrite(buf, 1, (size_t)k, o) != (size_t)k) { ok = 0; break; }
        }
        if (k < 0) ok = 0;
        if (fclose(o) != 0) ok = 0;
        if (ok && rename(out, path) != 0) ok = 0;
        if (!ok) unlink(out);
    }
    free(buf);
    if (g) gz_close(g);
    free(z);
    if (big) {
        fprintf(stderr, LOG_W "подписка после распаковки больше %zu МиБ: %s\n", VLESS_SUB_FILE_MAX >> 20, path);
        return -2;
    }
    if (!ok) {
        fprintf(stderr, LOG_W "панель прислала испорченный gzip: %s\n", path);
        return -1;
    }
    return 0;
}

/* Один заход к панели.
 *
 * body — куда тело (NULL при HEAD); headers — заголовки успешного ответа, освобождает вызывающий. *hwid_sent —
 * ушёл ли идентификатор устройства.
 *
 * Сначала с заголовками устройства, а при отказе — без них, и об этом ГОВОРИТСЯ: подписка, скачанная
 * без HWID, может оказаться заглушкой. Отказ — сбой клиента или статус >= 400 (как `curl -f`).
 * Повтор без заголовков остался от времён, когда их умели не все качальщики, но и теперь он нужен: панель
 * может ответить отказом именно на них (лишний заголовок режет защита), а подписка без них лучше никакой.
 *
 * Заголовки уже разобраны HTTP-клиентом. Передаём его буфер без копии и записи на флеш.
 *
 * Заголовки устройства уходят только самой панели (origin_headers): переадресация на другой хост
 * (CDN, чужой сервер по Location) идентификатор устройства и модель не получает.
 *
 * Тело — не больше VLESS_SUB_FILE_MAX и до, и после распаковки (см. gunzip_inplace): больше не
 * прочтёт ни один разбор подписки. Такой отказ повтором без заголовков не лечится — сразу -2, а в
 * big (если не NULL) — причина для ответа. 1 — скачано, 0 — нет. */
static int sub_get(const char *url, const char *body, char **headers,
                   const char *id, int head, int *hwid_sent, char *big, size_t big_n) {
    char os[80], model[80];
    steer_dev_os(os, sizeof os);
    steer_dev_model(model, sizeof model);
    char hdrs[512];
    snprintf(hdrs, sizeof hdrs, "x-hwid: %s\r\nx-device-os: %s\r\nx-ver-os: %s\r\nx-device-model: %s\r\n",
             id ? id : "", os, os, model);

    *hwid_sent = 0;
    /* Два прохода: первый с заголовками устройства, второй без. При пустом id первый
     * пропускается — посылать «x-hwid: » значило бы назвать себя пустым именем. */
    for (int with_id = (id && *id) ? 1 : 0; ; with_id--) {
        struct http_req q = {
            .url = url,
            .method = head ? "HEAD" : "GET",
            .origin_headers = with_id ? hdrs : NULL,
            .dest_path = head ? NULL : body,
            .total_ms = head ? HEAD_TIMEOUT_MS : FETCH_TIMEOUT_MS,
            .max_body = VLESS_SUB_FILE_MAX,
        };
        struct http_resp r;
        char why[200];
        int rc = http_get(&q, &r, why, sizeof why);
        int ok = rc == 0 && r.status >= 200 && r.status < 300;
        if (ok) {
            int gz = body ? gunzip_inplace(body) : 0;
            if (!gz) {
                *headers = r.headers;
                r.headers = NULL;
            }
            http_resp_free(&r);
            if (gz == -2) {
                if (big && big_n) snprintf(big, big_n, "подписка после распаковки больше %zu МиБ", VLESS_SUB_FILE_MAX >> 20);
                unlink(body);
                return -2;
            }
            if (gz != 0) return 0;
            *hwid_sent = with_id;
            return 1;
        }
        if (body) unlink(body);
        http_resp_free(&r);
        if (rc == HTTPC_EBIG) {
            if (big && big_n) snprintf(big, big_n, "подписка больше %zu МиБ", VLESS_SUB_FILE_MAX >> 20);
            return -2;
        }
        if (!with_id) return 0;
    }
}

/* ---- сколько в файле ПРИГОДНЫХ узлов ----------------------------------------------
 *
 * Той же функцией, которой узлы читает подъём туннеля. Это и есть смысл переноса: в
 * оболочке число добывалось запуском `steer vless-nodes` и регулярным выражением по его
 * JSON — то есть решение «не заглушка ли это» принималось по пересказу нашего же ответа,
 * полученного из третьего процесса.
 *
 * Буфера — в куче, а не статикой: команда живёт один вызов, а статика легла бы в BSS того
 * же бинарника, который работает демоном туннеля. Полмегабайта постоянно занятой памяти на
 * коробке с 64 МБ ради разового вызова — плохой обмен. */

static size_t usable_nodes(const char *path, struct vless_sub_stats *st) {
    memset(st, 0, sizeof *st);
    size_t cnt = 0;
    /* Буферы и узлы — по размеру файла и числу узлов в нём (vless_load_sub, sub.c): раньше 256 КиБ
     * и 128 узлов, а хвост подписки не считался пригодным. */
    struct vless_node *nodes = vless_load_sub(path, &cnt, st);
    free(nodes);
    return cnt;
}

static long file_bytes(const char *path) {
    struct stat s;
    return stat(path, &s) == 0 ? (long)s.st_size : 0;
}

static int url_ok(const char *url) {
    return url && (!strncmp(url, "http://", 7) || !strncmp(url, "https://", 8));
}

/* Путь остатка трафика по пути подписки. Правило то же, каким его выводит splify2, — и
 * оно ЗДЕСЬ ради того, чтобы вызывающий мог его не повторять; свой путь он всё равно может
 * назвать явно. */
static void info_for(const char *out_path, char *buf, size_t n) {
    size_t l = strlen(out_path);
    if (l > 4 && !strcmp(out_path + l - 4, ".txt"))
        snprintf(buf, n, "%.*s.userinfo", (int)(l - 4), out_path);
    else
        snprintf(buf, n, "%s.userinfo", out_path);
}

/* ---- sub-fetch -------------------------------------------------------------------- */

/* rename и unlink действуют на имя в каталоге. Сравнение самих файлов
 * не годится при первой загрузке, когда обоих ещё нет. */
static int same_entry(const char *a, const char *b) {
    const char *x = strrchr(a, '/'), *y = strrchr(b, '/');
    if (strcmp(x ? x + 1 : a, y ? y + 1 : b)) return 0;
    char dir[PATH_MAX];
    struct stat one, two;
    if (x) { size_t n = (size_t)(x + 1 - a); memcpy(dir, a, n); dir[n] = 0; }
    if (stat(x ? dir : ".", &one)) return 0;
    if (y) { size_t n = (size_t)(y + 1 - b); memcpy(dir, b, n); dir[n] = 0; }
    return !stat(y ? dir : ".", &two) && one.st_dev == two.st_dev && one.st_ino == two.st_ino;
}

int cmd_sub_fetch(const char *url, const char *out_path, const char *info_path) {
    if (!url_ok(url)) {
        fprintf(stderr, "steer: нужна ссылка на подписку (http:// или https://)\n");
        return 2;
    }
    if (!out_path || !*out_path) {
        fprintf(stderr, "steer: не сказано, куда положить подписку (--out)\n");
        return 2;
    }
    char info[PATH_MAX];
    if (strlen(out_path) > sizeof info - sizeof ".userinfo" ||
        (info_path && (strlen(info_path) >= sizeof info || same_entry(info_path, out_path)))) {
        printf("{\"ok\":false,\"error\":\"неверный путь подписки или остатка трафика\"}\n");
        return 1;
    }
    if (info_path && *info_path) snprintf(info, sizeof info, "%s", info_path);
    else info_for(out_path, info, sizeof info);

    char id[64] = "";
    int have_id = steer_hwid(id, sizeof id);
    char tmp[PATH_MAX];
    char *hdrs = NULL, *jurl = NULL;
    int sent = 0;
    char big[120] = "";
    if (sub_temp_path(out_path, tmp)) {
        printf("{\"ok\":false,\"error\":\"подписка не записалась — кончилось место?\"}\n");
        return 1;
    }
    if (sub_get(url, tmp, &hdrs, have_id ? id : NULL, 0, &sent, big, sizeof big) != 1) {
        unlink(tmp);
        printf("{\"ok\":false,\"error\":");
        jsonw_str(stdout, big[0] ? big : "подписка не скачалась");
        printf(",\"url\":");
        jsonw_str(stdout, url);
        printf(",\"hwid\":");
        jsonw_str(stdout, have_id ? id : "");
        printf("}\n");
        return 1;
    }
    if (file_bytes(tmp) <= 0) {
        unlink(tmp); free(hdrs); free(jurl);
        printf("{\"ok\":false,\"error\":\"панель отдала пустой ответ\",\"url\":");
        jsonw_str(stdout, url);
        printf("}\n");
        return 1;
    }

    struct vless_sub_stats st;
    size_t usable = usable_nodes(tmp, &st);

    /* ПОВТОР ЗА ДРУГИМ ФОРМАТОМ.
     *
     * Панели с привязкой к устройствам выбирают формат ответа по клиенту, и списка ссылок
     * vless:// среди вариантов может не быть ни одного. Замерено на живой подписке:
     * незнакомому клиенту (curl, а значит и нам) отдаётся заглушка из ссылок ss:// на
     * localhost:1234 с именами «Неправильный клиент» и «Подключись через Happ»; Happ,
     * v2rayNG и Streisand получают конфиг Xray в JSON; Clash — свой YAML. Узлы при этом
     * совершенно исправны: восемь из девяти отвечают на пробу. То есть подписка выглядела
     * как «ни одного рабочего узла» не потому, что узлов нет, а потому, что нам их не дали.
     *
     * Притворяться чужим клиентом мы не станем, и не из принципа: JSON приезжает и Happ-у,
     * значит читать его пришлось бы всё равно, и движок его читает (sub.c, parse_xray).
     * Осталось попросить: у панелей этого семейства JSON лежит по тому же адресу с
     * суффиксом /json, и никакого User-Agent для него не нужно.
     *
     * Условие повтора — «НИ ОДНОГО пригодного узла». Не «мало узлов» и не «есть чужие
     * протоколы»: подписка, в которой рядом с vless лежат hy2 и ss, законна и трогать её
     * незачем. */
    const char *eff = url;
    if (!usable && !st.hy2) {
        size_t l = strcspn(url, "?#");
        size_t end = l && url[l - 1] == '/' ? l - 1 : l;
        char *candidate;
        if (!(end >= 5 && !memcmp(url + end - 5, "/json", 5)) && end <= INT_MAX &&
            asprintf(&candidate, "%.*s/json%s", (int)end, url, url + l) >= 0) {
            jurl = candidate;
            char tmp2[PATH_MAX], *hdr2 = NULL;
            int sent2 = 0;
            if (!sub_temp_path(out_path, tmp2)) {
                if (sub_get(jurl, tmp2, &hdr2, have_id ? id : NULL, 0, &sent2, NULL, 0) == 1) {
                    struct vless_sub_stats st2;
                    size_t u2 = usable_nodes(tmp2, &st2);
                    if (u2 || st2.hy2) {
                        /* Публикуем ровно проверенный файл, с его заголовками. */
                        unlink(tmp);
                        strcpy(tmp, tmp2);
                        free(hdrs);
                        hdrs = hdr2;
                        usable = u2;
                        st = st2;
                        sent = sent2;
                        eff = jurl;
                    }
                }
                if (eff != jurl) { unlink(tmp2); free(hdr2); }
            }
        }
    }

    /* ОТВЕТ БЕЗ УЗЛОВ НЕ ЗАМЕНЯЕТ ПОДПИСКУ. Ответ 200 с заглушкой, страницей HTML, обрезанным телом
     * или пустым JSON — и после повтора за /json ни одного пригодного узла VLESS и ни одной ссылки
     * других протоколов (их считает foreign: hysteria2, trojan, ss… читают свои модули, и годность
     * их здесь не решается). Прежде такой ответ ложился поверх рабочего файла, и туннель при
     * следующем подъёме оставался без узлов. Теперь прежний файл не трогается, ответ — отказ с
     * причиной. */
    if (!usable && !st.foreign) {
        unlink(tmp); free(hdrs); free(jurl);
        char why[512];
        if (st.skipped) {
            /* Файл не попадёт в vless-nodes. Приведём один пример прямо в ответе,
             * кроме оборванных ссылок, где пример может содержать часть ключа. */
            const struct vless_skip *s = &st.reasons[0];
            const char *name = strstr(s->example, "://") ? "" : s->example;
            snprintf(why, sizeof why, "в ответе панели нет пригодных узлов (непригодных: %zu) — "
                     "прежняя подписка оставлена. %s%s%s", st.skipped, name, *name ? " — " : "", s->reason);
        } else
            snprintf(why, sizeof why, "в ответе панели нет ни одного узла — прежняя подписка оставлена");
        printf("{\"ok\":false,\"error\":");
        jsonw_str(stdout, why);
        printf(",\"url\":");
        jsonw_str(stdout, url);
        printf(",\"skipped\":%zu}\n", st.skipped);
        return 1;
    }

    /* Перенос через rename, а не запись поверх: оборванная запись поверх рабочей подписки
     * оставила бы туннель с половиной узлов. Временный файл лежит РЯДОМ с целью, а не в
     * /tmp: между файловыми системами busybox копирует, и обрыв оставил бы ровно тот
     * обрубок, от которого rename и должен спасти. */
    if (rename(tmp, out_path) != 0) {
        unlink(tmp); free(hdrs); free(jurl);
        printf("{\"ok\":false,\"error\":\"подписка не записалась — кончилось место?\"}\n");
        return 1;
    }

    struct quota q;
    quota_save(info, hdrs, 0, &q);

    char title[64];
    sub_title(hdrs, title, sizeof title);
    const char *warn = device_warn(hdrs, sent);

    printf("{\"ok\":true,\"url\":");
    jsonw_str(stdout, eff);
    printf(",\"path\":");
    jsonw_str(stdout, out_path);
    printf(",\"bytes\":%ld,\"usable\":%zu,\"skipped\":%zu,\"foreign\":%zu",
           file_bytes(out_path), usable, st.skipped, st.foreign);
    printf(",\"title\":");
    jsonw_str(stdout, title);
    printf(",\"hwid\":");
    jsonw_str(stdout, have_id ? id : "");
    printf(",\"hwid_sent\":%s", sent ? "true" : "false");
    /* Сказанное панелью про устройство — в ответе, а не в журнале: человек нажал кнопку и
     * должен узнать там же, что скачалась заглушка, а не гадать позже по туннелю, который
     * «настроен и не работает». */
    if (warn) { printf(",\"warn\":"); jsonw_str(stdout, warn); }
    quota_json(&q);
    printf("}\n");
    free(hdrs);
    free(jurl);
    return 0;
}

/* ---- sub-quota -------------------------------------------------------------------- */

int cmd_sub_quota(const char *url, const char *info_path) {
    if (!url_ok(url)) {
        fprintf(stderr, "steer: нужна ссылка на подписку (http:// или https://)\n");
        return 2;
    }
    if (!info_path || !*info_path) {
        fprintf(stderr, "steer: не сказано, где лежит остаток трафика (--info)\n");
        return 2;
    }
    if (strlen(info_path) >= PATH_MAX) {
        printf("{\"ok\":false,\"error\":\"слишком длинный путь остатка трафика\"}\n");
        return 1;
    }
    char id[64] = "";
    int have_id = steer_hwid(id, sizeof id);

    char *hdrs = NULL;
    struct quota q;
    memset(&q, 0, sizeof q);
    int asked = 0;

    /* Сначала HEAD: тело нам не нужно, а подписка на десятки узлов — это десятки килобайт на
     * каждое открытие обзора, и качать их ради двух чисел незачем. Часть панелей на HEAD
     * отвечает отказом (405) — тогда обычная загрузка, но в ВЫБРОСНЫЙ файл: сама подписка не
     * меняется, поэтому и перечитывать клиента незачем. */
    int sent = 0;
    if (sub_get(url, NULL, &hdrs, have_id ? id : NULL, 1, &sent, NULL, 0) == 1) {
        asked = 1;
        int saved = quota_save(info_path, hdrs, 1, &q);
        free(hdrs);
        hdrs = NULL;
        if (saved) {
            printf("{\"ok\":true,\"asked\":true");
            quota_json(&q);
            printf("}\n");
            return 0;
        }
    }

    char probe[PATH_MAX];
    if (!sub_temp_path(info_path, probe)) {
        if (sub_get(url, probe, &hdrs, have_id ? id : NULL, 0, &sent, NULL, 0) == 1) {
            asked = 1;
            quota_save(info_path, hdrs, 0, &q);
        }
        free(hdrs);
        unlink(probe);
    }

    printf("{\"ok\":true,\"asked\":%s", asked ? "true" : "false");
    if (!asked) {
        printf(",\"why\":");
        jsonw_str(stdout, "панель не ответила");
    } else if (!q.have) {
        /* Две разные причины одним полем намеренно: интерфейс в обоих случаях говорит одно
         * и то же («панель не сообщает остаток»), а различить их можно в журнале. */
        printf(",\"why\":");
        jsonw_str(stdout, "панель не сообщила остаток трафика");
    }
    quota_json(&q);
    printf("}\n");
    return 0;
}
