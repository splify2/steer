/* Помощники выходов: состав по спеке, порядок подъёма, пауза перезапуска, подпись параметров —
 * и супервизор демона (`steer daemon --supervise`), который держит их детьми вместе с резолвером.
 *
 * ОДНА ЛОГИКА НА ДВА ПУТИ. До шага 6 устройства 1.8 (docs/architecture.md, «4а») помощников
 * поднимают по-разному: на телефоне — `steer supervise` (supervise.c), в демоне — супервизор с
 * --supervise (supd.c). Что поднимать, в каком порядке, когда перезапускать упавшего и когда
 * перезапускать живого из-за новых параметров — решает этот модуль (helpers.c), а пути
 * различаются только тем, как они ждут: `supervise` — в sigtimedwait, демон — в своём цикле
 * событий (loop_child, таймер). Так поведение, которое сторожит tests/supervisematch.sh, у
 * демона то же самое, а не пересказанное.
 *
 * ЗДОРОВЬЕ. Помощнику демона дан дескриптор трубы (STEER_EVENT_FD, формат — src/lib/evline.h);
 * его события демон держит по выходу в struct helper_state и рассылает подписчикам (helper-up,
 * helper-down, node — docs/ctl.md). Сторож демона (--watch вместе с --supervise) берёт здоровье
 * выходов vless и xsteer отсюда, а не из файлов probe-* и xsteer-*.json (helper_state_of, источник
 * здоровья помощника в fostate.h), и оживляет обфускатор перезапуском отсюда же (supd_restart). */
#ifndef STEER_HELPERS_H
#define STEER_HELPERS_H

#include <stdio.h>
#include <stdint.h>
#include <sys/types.h>

#include "spec.h"
#include "evline.h"

/* Помощников не «не больше 32»: по одному на выход с собственным процессом плюс резолвер, то есть
 * не больше выходов спеки + 1. Наборы (helper_set, планы) растут по этому числу. */
/* Первый перезапуск упавшего — через пять секунд, как у procd; дальше пауза удваивается, пока
 * помощник живёт меньше минуты, до пяти минут (см. helpers_exited). */
#define HELPERS_DELAY_MS 5000L
#define HELPERS_DELAY_MAX_MS 300000L
/* Предел паузы для вышедшего, который перед выходом сам сказал down с причиной (ни один узел не
 * отвечает, номер вне подписки, всё исключено): это не падение, а ожидание узла, и узнать, что узел
 * вернулся, можно только запуском — проверка узла живёт в самом помощнике. Пять минут здесь значили
 * «группа вернулась на ожившего члена через 313 с». Запуск без узла — одна проверка кандидатов и
 * выход, раз в 30 с это не нагрузка. */
#define HELPERS_DELAY_DOWN_MAX_MS 30000L
#define HELPERS_STABLE_MS 60000L

/* Путь моста tgws, отставленный им самим (событие health, evline.h): через domain для ДЦ dc
 * (media — медийный) данные не шли, и мост не ходит этим путём до until. Мест — по числу
 * путей, которые мост отставляет порознь: пять ДЦ, обычный и медийный, свой домен или общий;
 * лишнее вытесняет самое старое. */
#define HELPER_HEALTH_MAX 8
struct helper_health {
    int dc, media;
    char domain[64];
    long at, until;       /* когда сообщено и до когда отставлен (time()) */
};

/* Что демон знает о помощнике выхода по его событиям. Время — секунды Unix (time()). */
struct helper_state {
    int running;          /* процесс есть */
    int up;               /* последнее событие — up (и процесс с тех пор не выходил) */
    int known;            /* с запуска процесса было хоть одно up или down */
    char why[200];        /* причина последнего down (или выхода процесса); пусто — не было */
    char why_code[40];    /* слово причины, если она демона (docs/errors.md, supd.*); пусто — слов помощника, кода нет */
    char why_args[256];    /* подстановки причины — объект JSON ({"1":"…"}); пусто — их нет */
    long node, total;     /* последнее node: проверяется узел node из total; 0 — не было */
    long nonode;          /* последнее nonode: выбранного узла нет в подписке; 0 — не было */
    int excluded;         /* последнее excluded: все кандидаты исключены exclude; 0 — не было */
    int said_down;        /* последнее событие самого помощника — down (а не выход процесса) */
    /* Последний up пришёл с watch (evline.h): клиент vless этого процесса сам следит за узлом —
     * его up и есть приговор здоровью (сторожу проба не нужна), а после down он сам скажет up,
     * найдя узел. Сбрасывается с новым процессом. */
    int watch;
    /* Устройство, к которому демон привязал маршрут выхода по up этого процесса (поле dev,
     * evline.h; supd.c, route_up); пусто — ещё не привязывал. Сбрасывается с новым процессом:
     * привязка — одна на подъём устройства, а маршрут после отказа возвращает сторож. */
    char bound[16];
    long since;           /* когда up сменилось (0 — ни разу) */
    long started;         /* когда запущен процесс */
    unsigned restarts;    /* сколько раз перезапущен с подъёма демона */
    /* Мост tgws: отставленные им пути (health). Сбрасываются с новым процессом — отставку
     * помнит сам мост, и новый экземпляр начинает с чистого листа. */
    struct helper_health health[HELPER_HEALTH_MAX];
    size_t health_n;
    /* Клиент туннеля по подписке: номера активных живых узлов пула через запятую (событие active,
     * evline.h; src/tunnel/pool.c). active_known — список полный (в том числе пустой).
     * Вместо него incomplete сообщает только положительное количество. Оба признака 0 — сведений
     * нет (в том числе при запуске нового процесса). */
    char active[EVLINE_LINE_MAX]; /* событие не длиннее трубы, строка узлов — тем более */
    int active_known;
    int active_incomplete_count;
};

struct helper {
    /* Состав — из вида выхода (kind_ops.helper). */
    /* Как запустить — строки в куче, без пределов по длине и числу (плагины ставят свои
     * программы, аргументы и переменные): helper_launch_set, helper_clone, helper_launch_free.
     * prog — NULL или пусто, если помощник — подкоманда движка; arg — аргументы программы;
     * env — «ИМЯ=значение», по одной на переменную. */
    char *cmd;
    char name[32];               /* имя выхода: спека v2 держит его в 32 байтах */
    char *prog;
    char **arg;
    size_t arg_n;
    char **env;
    size_t env_n;
    /* id плагина, чья это программа (kind_helper.plugin); пусто — помощник ядра. У программы плагина
     * первое событие — hello с версией steer-api (steer-api.md, 2.1): supd.c, plug_hello. */
    char plugin[64];
    /* Помощник перебирает узлы или следит за узлом (прислал node, nonode, excluded или up с watch хоть
     * раз): память демона отвечает про его перебор и потерю узла (supd.c, probe_mem). Не сбрасывается с
     * новым процессом. */
    int picks;
    /* Вид помощника объявил paths (kind_helper.paths): paths_down в status — всегда, и пустым. */
    int paths;
    /* Только у программы плагина (supd.c, ev_line): пришло ли hello и принято ли, не отвергнут ли
     * процесс (чужой API), версия из hello (для status) и записано ли в журнал, что программы нет. */
    int hello, rejected, nomod_logged;
    char mver[32];
    unsigned long long sig;   /* подпись параметров, которые помощник читает при старте */
    /* Не помощник выхода, а резолвер на таблице (демон; name пуст): его запуск и труба — свои
     * (supd.c), а пауза, сверка и остановка — общие. */
    int table;
    /* Служба плагина (steer.services[]): одна на роутер, а не на выход. name — её имя; у службы нет
     * маршрута, устройства и приговоров выходам — супервизор принимает от неё hello, up/down, ready и
     * state, остальное пропускает. */
    int service;

    /* Перезапуск. */
    pid_t pid;
    int64_t next_ms;         /* когда можно запускать (монотонные мс; 0 — сразу) */
    int64_t started_ms;
    long delay_ms;        /* пауза следующего перезапуска */
    int gone;             /* выход убран из спеки: не перезапускать */
    int restart;          /* погашен ради новых параметров: поднять сразу, без паузы */
    int revive;           /* ...и не ради параметров, а по просьбе сторожа (supd_restart) */
    /* This PID only: expiry of the optional HY2 reselect hint. 0 = absent;
     * -1 = retired generation; never authorize its exit. */
    int64_t reselect_until_ms;
    int hy2_reselect;             /* следующему процессу нужна полная гонка, включая lazy */

    /* Демон: труба событий (конец чтения; -1 — нет) и недочитанная строка. */
    char owner_run[80];
    int xs_path_ready;            /* этот процесс объявил приём XSP1 */
    int evfd;
    int ev_discard;              /* слишком длинная строка: пропускать до её LF */
    size_t evlen;
    char evbuf[EVLINE_LINE_MAX + 2];   /* строка события и \n: длиннее трубы не бывает */
    struct helper_state st;
};

struct helper_set {
    struct helper *h;             /* куча: helpers_reserve растит; адреса элементов не хранятся вне вызова */
    size_t n, cap;
};

/* Место в наборе на n помощников. 0 — есть; -1 — нет памяти. */
int helpers_reserve(struct helper_set *s, size_t n);

/* Поля запуска (cmd, prog, arg, env) — из описания вида; прежние освобождаются. 0 или -1 (нет
 * памяти: поля остаются пустыми). */
struct kind_helper;
int helper_launch_set(struct helper *h, const struct kind_helper *hp);
/* cmd — одной строкой (резолвер dnsd: описания вида у него нет). */
int helper_set_cmd(struct helper *h, const char *cmd);
/* Копия помощника целиком: dst получает свои строки. 0 или -1 (dst обнулён). */
int helper_clone(struct helper *dst, const struct helper *src);
/* Освободить поля запуска помощника (сам он остаётся: набор владеет массивом). */
void helper_launch_free(struct helper *h);
/* ...у n помощников подряд. */
void helpers_launch_free(struct helper *v, size_t n);
/* Запись и чтение помощника по трубе (supervise.c: состав считает дочерний процесс). Чтение
 * ждёт записи того же процесса: раскладка структуры одна, а строки идут следом с длинами. */
int helper_write(FILE *w, const struct helper *h);
int helper_read(FILE *r, struct helper *h);

/* Сколько помощников нужно самое большее по спеке: выходы, службы плагинов и резолвер. */
int helper_matches(const struct spec *sp, const struct output *o, const struct helper *h);
size_t helpers_max(const struct spec *sp);

/* Состав помощников по разобранной спеке — в порядке зависимостей via: цель раньше того, чей
 * туннель через неё идёт. Метки выходов с via (и модуль DPI) уже должны быть назначены реестром;
 * *need_marks (может быть NULL) — 1, если кому-то из помощников нужны метки.
 * При отказе копирования параметров освобождает собранные строки и возвращает SIZE_MAX. */
size_t helpers_plan(const struct spec *sp, struct helper *out, size_t max, int *need_marks);

/* Сверить набор с новым составом (SIGHUP у supervise, смена спеки у демона): ушедшим — SIGTERM
 * и «не перезапускать», новым — место в наборе, оставленным с новой подписью — SIGTERM и подъём
 * сразу, как выйдут. Упавшим, ждущим паузы, пауза сбрасывается. */
void helpers_merge(struct helper_set *s, const struct helper *fresh, size_t fn);

/* Помощник pid вышел (status — как из waitpid; -1 — потеря связи с забранным процессом).
 * Возвращает его слот (NULL — не наш): pid снят,
 * назначен срок следующего запуска, в журнал сказано, почему. */
struct helper *helpers_exited(struct helper_set *s, pid_t pid, int status);

/* Убрать из набора убранные из спеки и уже погасшие. */
void helpers_compact(struct helper_set *s);

/* Запустить тех, кому пора (start — способ пути; -1 — не вышло, повтор через паузу). Возврат —
 * мс до ближайшего срока или -1, если ждать нечего. */
typedef int (*helper_start_fn)(struct helper *h, void *arg);
long helpers_due(struct helper_set *s, helper_start_fn start, void *arg);

/* Отметить запуск: pid, время, строка в журнал. */
void helper_started(struct helper *h, pid_t pid);

/* argv помощника: exe — движок (или шов STEER_SUPERVISE_EXE), self — настоящий файл движка (у
 * помощника-программы она лежит рядом с ним), seam — exe подменён швом. Возвращает массив из
 * кучи, закрытый NULL (число слов не ограничено; освобождает free вызвавший), NULL — нет
 * памяти. Строки массива — в h, в spec и в progbuf: пока массив нужен, они должны жить.
 * Помощник-подкоманда получает --state-dir, если каталог состояния не путь платформы. */
const char **helper_argv(const struct helper *h, const char *exe, const char *self, int seam,
                         const char *spec, char *progbuf, size_t pbn);
/* Поставить переменные окружения помощника (в дочернем процессе перед exec). */
void helper_putenv(const struct helper *h);

/* argv[0] ребёнка, которого запускают файлом exe: «<каталог>/steer», если exe — steerd или
 * бинарник модуля (steer-vless и остальные), иначе сам exe. Процесс помощника в списке процессов
 * выглядит так же, как до раздельных бинарников («/usr/sbin/steer vless out»): по этой строке
 * его ищут pgrep -f 'steer dnsd' в diag, 'steer obfs <выход>' у вида interface и скрипты
 * splify2. Запускается при этом steerd или модуль — /proc/<pid>/exe указывает на файл, который
 * исполняется, и ctl_find демона сверяет именно exe (ищет только dnsd и supervise, то есть
 * steerd; модули он не ищет). */
const char *helper_argv0(const char *exe, char *buf, size_t n);

/* Дескриптор процесса (pidfd_open, ядро ≥ 5.3): POLLIN — процесс вышел, и не только у своих детей.
 * -1 — ядро не умеет или процесса уже нет. */
int pidfd_of(pid_t pid);

/* Погасить всех: ordered=0 — SIGTERM всем сразу (supervise); 1 — по одному в обратном порядке
 * подъёма, дожидаясь выхода каждого (демон). Кто не вышел за свой срок — SIGKILL. Ждёт сам
 * (waitpid), цикл событий к этому моменту уже не крутится. */
void helpers_stop(struct helper_set *s, int ordered);

int64_t helpers_now_ms(void);

/* ---- супервизор демона (supd.c) --------------------------------------------------------- */

struct steerd;
struct supd;

#ifdef STEER_HY2_RESELECT_FIXTURE
#include "loop.h"
struct supd_hy2_fixture {
    struct helper_set *set;
    struct loop_timer *timer;
    loop_timer_cb tick;
    loop_fd_cb read_pipe;
    loop_child_cb exited;
};
struct supd *supd_hy2_fixture_init(struct steerd *d, int seam, struct supd_hy2_fixture *f);
#endif

struct supd_conf {
    /* Включён ли движок (выключатель телефона). NULL — всегда. Выключен — помощников и резолвера
     * нет: состав считается пустым. */
    int (*enabled)(void);
    /* Лишние флаги резолверу (--dnsd-flag), до 8; NULL в конце. */
    const char *const *dnsd_flags;
};

/* Поднять детей по спеке в памяти демона: помощников и резолвер на таблице. NULL — нет памяти. */
struct supd *supd_start(struct steerd *d, const struct supd_conf *c);
/* Приговор члену группы от .so-плагина (host->member_verdict): ok -1, 0, 1; grp — id плагина. */
void supd_member_set(struct supd *s, const char *grp, const char *out, int ok);
/* Что тронула сверка (apply-сверка, docs/ctl.md, поле changed): выходы, чей помощник поднят,
 * перезапущен ради новых параметров или погашен; написана ли резолверу новая таблица. */
struct supd_changes {
    char (*helpers)[32];          /* куча, по числу тронутых; отдаёт supd_changes_free */
    size_t helpers_n, helpers_cap;
    int dnsd;
};
void supd_changes_free(struct supd_changes *ch);
/* Спека в памяти сменилась (apply, reload, SIGHUP): сверить помощников по подписям, послать
 * резолверу таблицу — только если изменился её текст или файлы списков, на которые она
 * ссылается. ch (может быть NULL) — что тронуто. replaced — набор правил только что заменён
 * (apply пересоздаёт таблицу, и наборы каналов в ядре пусты): таблица уходит резолверу и
 * неизменной — по ней он возвращает постоянные элементы fake-IP (proxy.c, reassert_routes);
 * ch->dnsd при этом говорит по-прежнему только о новой таблице. */
void supd_spec_changed(struct supd *s, struct supd_changes *ch, int replaced);
/* Демон уходит: резолверу — SIGTERM и закрыть трубу (закрытую трубу без сигнала он пережил бы,
 * ожидая нового демона), помощникам — SIGTERM в обратном порядке подъёма, по сроку SIGKILL.
 * Ждёт их выхода. */
void supd_stop(struct supd *s);
/* То же, но резолвер остаётся жить без хозяина: демон уходит ради перезапуска службы, и новый
 * заберёт его (adopt_dnsd) — DNS клиентов на время перезапуска не пропадает. */
void supd_stop_keep_dnsd(struct supd *s);
/* `steerd down`: резолвер этого каталога состояния, переживший демона (src/dnsd/adopt.c), —
 * погасить, если хозяина у него нет (демон упал, а службу остановили раньше, чем procd поднял
 * его снова). Живого демона резолвер не отдаёт: просьбу решает сам резолвер. 1 — погашен. */
int supd_orphan_down(void);
/* Загрузчик набора правил (apply.c, ruleset_load): резолверу этого каталога состояния — вернуть
 * элементы real-ip сразу после nft -f, не дожидаясь таблицы от демона (просьба «reassert»,
 * src/dnsd/adopt.c). 1 — резолвер ответил; 0 — резолвера нет или ответ не пришёл за 500 мс. */
int supd_dnsd_reassert(void);
/* Он же, прямо перед засевом fake-IP из файла состояния: резолверу — записать файл сейчас (просьба
 * «flush»). Возврат — как у supd_dnsd_reassert, срок ответа — 1 с. */
int supd_dnsd_flush(void);

/* Состояние помощника выхода out из памяти демона. NULL — демон не супервизор (--supervise нет)
 * или у выхода нет помощника. */
const struct helper *supd_owner(const struct steerd *d,const char *id,const char *out);
const struct helper_state *helper_state_of(const struct steerd *d, const char *out);
/* Приговор члену группы от помощника группы (событие member, supd.c): 0 — мёртв, 1 — жив, -1 — не
 * сказано (или помощник с тех пор вышел). */
int supd_member_verdict(const struct steerd *d, const char *out);

/* Сторож оживляет выход: перезапустить помощника cmd выхода out сразу, без паузы (живого — SIGTERM
 * и подъём, как выйдет; ждущего паузы — подъём сейчас). 0 — заказано; -1 — такого помощника у
 * демона нет. */
int supd_restart(struct supd *s, const char *out, const char *cmd);

/* Живое состояние помощников выхода name одной строкой JSON на помощника (команда сокета helper,
 * docs/ctl.md): процесс, up, причина последнего отказа, перезапуски; у vless — узел, у tgws —
 * отставленные пути. -1 — такого помощника у демона нет (ничего не напечатано). */
int supd_helper_json(const struct supd *s, const char *name, FILE *out);

/* Ход перебора узлов клиентов vless из памяти демона — в запись окружения для детей демона
 * (`STEER_PROBE_MEM=…`, её читает probe_read вместо файлов probe-*; см. src/model/probe.h). Строка
 * в куче, без предела по числу выходов; освобождает вызывающий. NULL — демон не супервизор. */
char *supd_probe_env(const struct supd *s);

#endif
