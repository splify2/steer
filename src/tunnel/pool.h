/* Пул узлов выхода: N активных узлов подписки сразу, раздача новых соединений между ними и слежка
 * за каждым. Подробности — в pool.c. */
#ifndef STEER_POOL_H
#define STEER_POOL_H
#include <stddef.h>
#include "dialer.h"
#include "stack.h"

/* Как раздаются новые соединения — ключ `by` выхода, enum group_by (spec.h), те же значения и имена,
 * что у `by` группы balance (group_by_name):
 *   BY_CONNECTION  — каждое новое соединение на случайный живой узел (поровну);
 *   BY_SITE        — по адресу назначения: сайт на одном узле;
 *   BY_SITE_CLIENT — по паре «клиент, адрес назначения»: сайт одного клиента на одном узле. */

/* Что пул спрашивает у протокола. ops — дайлер протокола, у которого ctx — узел подписки. */
struct pool_proto {
    const struct dialer_ops *ops;
    /* Проверка узла — та же мера, по которой он выбран при подъёме (у VLESS — vless_probe):
     * 0 — жив, иначе why — причина для человека. */
    int (*probe)(const void *node, int timeout_s, char *why, size_t why_n);
    const char *(*name)(const void *node);
    /* Приставка файла состояния: <каталог состояния>/<tag>-<выход> (status, diag). */
    const char *tag;
    /* Поля протокола в файл состояния — готовым куском JSON (`"protocol":"trojan"`); NULL — нет. */
    const char *extra;
};

/* Умолчания ключей выхода (docs/spec-v2.md): период проверки узла и порог молчания, секунды. */
#define POOL_INTERVAL_S 60
#define POOL_SILENCE_S  20
/* pick: latency — период замера всех кандидатов (умолчание `interval` при этом выборе), как у url-test
 * sing-box, и допуск по умолчанию, мс — как у группы latency. */
#define POOL_LAT_INTERVAL_S 180
#define POOL_LAT_TOLERANCE_MS 50
enum pool_pick { POOL_PICK_ORDER = 0, POOL_PICK_LATENCY = 1 };
/* Раздача новых соединений между активными узлами (ключ `by`): те же значения, что у by группы. */
enum pool_by { POOL_BY_CONNECTION = 0, POOL_BY_SITE = 1, POOL_BY_SITE_CLIENT = 2 };

struct pool_cfg {
    const struct pool_proto *proto;
    /* Узлы подписки: узел i — nodes + i * stride; живут до конца процесса. */
    const void *nodes;
    size_t stride;
    /* Кандидаты в порядке предпочтения (индексы узлов, out_node_list и фильтры модуля) — живут до
     * конца процесса. */
    const int *sel;
    size_t sel_n;
    int first;          /* узел, выбранный при подъёме (индекс) */
    int checked;        /* first проверен при подъёме (перебор), а не назван человеком */
    int active;         /* сколько узлов держать активными (ключ `active`, 1 — прежнее поведение) */
    int by;             /* enum group_by */
    int interval_s;     /* период проверки каждого узла */
    int silence_s;      /* порог молчания узла на живом соединении (struct dialer), 0 — нет */
    int pick;           /* enum pool_pick: по порядку предпочтения или самые быстрые */
    int tolerance_ms;   /* pick: latency — допуск смены узла, мс; < 0 — умолчание */
    const char *out;    /* имя выхода: файл состояния */
    /* Строки diag протокола для файла состояния (steer-api.md, 2.3): объекты {"id","verdict","what",
     * "why"} через запятую, без скобок; NULL — своих нет. К ним пул добавляет свою — «активных узлов
     * k из n», когда узлов держать нужно больше одного. */
    const char *diag;
};

/* Отдельный ABI сторожа. Legacy pool_cfg/pool_proto и точки входа не меняются.
 * В версии 1 отсутствующие целые поля хвоста означают ноль, незнакомый хвост
 * игнорируется. size — доступное число байтов, включая заголовок; минимум —
 * до конца version. NULL — прежний сторож. Описание копируется при запуске. */
#define POOL_WATCH_EXT_VERSION 1u
#define POOL_HEALTH_REFUSED (-1000)
struct pool_watch_extensions {
    size_t size;
    unsigned version;
    /* 0 — данные цели, 1 — транспорт отвечает, цель не подтверждена,
     * POOL_HEALTH_REFUSED — явный отказ; прочие отрицательные коды требуют
     * подтверждения. probe в pool_proto остаётся сквозной. */
    int (*health)(const void *node, int timeout_s, char *why, size_t why_n,
                  int (*cancel)(void *), void *cancel_arg);
    unsigned (*peer_port)(const void *node);
    unsigned peer_mark;
    int watch_peer_path;
};

/* Поднять туннель выхода o на пуле узлов: стек с дайлером пула (stack_run), слежка за узлами, когда
 * устройство поднято, и ready модуля после неё (может быть NULL). Код выхода процесса — как у
 * stack_run. */
int pool_run(const struct tun_out *o, const struct pool_cfg *pc, stack_ready_fn ready, void *arg);
int pool_run_ex(const struct tun_out *, const struct pool_cfg *,
                const struct stack_flow_extensions *, stack_ready_fn, void *);
/* Новая точка входа; потоковые возможности независимы от слежки. */
int pool_run_with_extensions(const struct tun_out *, const struct pool_cfg *,
                             const struct stack_flow_extensions *, const struct pool_watch_extensions *,
                             stack_ready_fn, void *);
/* Файл состояния пула для status. Помощник плагина пишет <state>/plugin/<id>/<выход>.status.json и
 * говорит ядру событием state (steer-api.md, 2.2); не задан — <каталог состояния>/<tag>-<выход>, как в 2.0. */
void pool_set_status_path(const char *path);

/* ---- проба кандидатов наперегонки (I-535) ----------------------------------------------------------
 *
 * Подъём и замена узла перебирали кандидатов по одному со сроком проверки 8 с: при мёртвых первых узлах
 * выход поднимался минутами. Теперь проверки идут параллельно, как happy eyeballs (RFC 8305): первый
 * кандидат стартует сразу, каждый следующий — через stagger_ms, если никто ещё не ответил, и сразу, если
 * все прежние уже отказали. Первый ответивший побеждает; остальные доходят до своего срока в фоне и
 * на результат не влияют. Порядок предпочтения сохраняется как порядок запуска: живой первый узел
 * ответит раньше, чем стартует третий.
 *
 * Параллельных проверок не больше POOL_RACE_PAR: у каждой поток, сокеты и рукопожатие, а сервер с
 * ограничением соединений с адреса принимает десяток параллельных клиентов, и сотня разом выглядела бы
 * как перебор. */
#define POOL_RACE_STAGGER_MS 250
#define POOL_RACE_PAR 8

struct pool_race {
    size_t n;
    const int *ids;             /* кандидаты в порядке предпочтения; гонка копирует их себе */
    /* Проверка кандидата id (при нехватке работников — в вызывающем потоке): 0 — жив, иначе why — причина.
     * arg и всё, на что он указывает, живут до конца процесса: проигравшие проверки заканчиваются после возврата pool_race_first. */
    int (*probe)(void *arg, int id, char *why, size_t why_n);
    void *arg;
    int stagger_ms;             /* 0 — POOL_RACE_STAGGER_MS */
    int max_par;                /* 0 — POOL_RACE_PAR */
    /* Необязательно. Попытка запуска k-я из n (не результат пробы): подъём пишет «проверяется узел k из n». */
    void (*on_start)(void *arg, int id, size_t k, size_t n);
    /* Необязательно: проба кандидата отказала (в потоке пробы, строка — его). */
    void (*on_fail)(void *arg, int id, const char *why);
};

/* Номер первого ответившего кандидата (значение из ids) и его why; -1 — не выбран (why — отказ пробы или
 * причина неполной проверки при нехватке ресурсов). */
int pool_race_first(const struct pool_race *r, char *why, size_t why_n);

#endif
