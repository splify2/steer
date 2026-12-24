#ifndef STEER_LOG_H
#define STEER_LOG_H

#include <stddef.h>
#include <stdint.h>

/* Журнал ядра, помощников и плагинов — единственный (docs/guide.md, «Журнал»).
 *
 * Строка: «УРОВЕНЬ компонент: текст», текст английский:
 *     WARN failover: output wg: wg0 not responding (1/3)
 *
 * Уровни: ERROR — сломано, нужен человек; WARN — хуже нормы или починено само; INFO — смена состояния,
 * видна по умолчанию; DEBUG — что и почему решено, по умолчанию выключен.
 *
 * Ответы человеку в терминале и по сокету (usage, `steer: …`, отказы с кодом, JSON) — не журнал и сюда не
 * идут. Причину, которая есть только русским текстом отказа, журналу даёт err_reason (err.h) — кодом.
 *
 * Компонент файла: #define LOG_COMP LC_… до #include "log.h". Имена DNS и адреса клиентов — только DEBUG;
 * ключи, пароли, UUID и ссылки подписок — никогда. */

enum log_level { LL_ERROR = 3, LL_WARN = 4, LL_INFO = 6, LL_DEBUG = 7 };     /* числа syslog */
#define LL_MASK 7
#define LL_FORCE 8      /* трасса, включённая своей переменной (STEER_TUN_TRACE…): мимо уровня и предела */

/* Номера — часть страницы уровней, общей для процессов разных сборок (плагин бывает новее ядра и наоборот):
 * новые только в конец, прежние не переставлять. Имена — таблица comp_name в log.c. */
enum log_comp {
    LC_STEER, LC_DAEMON, LC_APPLY, LC_FAILOVER, LC_DNSD, LC_TUNNEL, LC_SUPERVISE, LC_PLUGIN, LC_AWG, LC_NFT,
    LC_RULES, LC_SPEC, LC_SUB, LC_VLESS, LC_HYSTERIA2, LC_PROXY, LC_XSTEER, LC_HUB, LC_TLS, LC_QUIC,
    LC_N,
    LC_MAX = 64
};

/* Плагин на net1 несёт свою копию журнала: в net1 она для плагинов скрыта (узел LIBS2P_NET_CORE — только
 * ядру). Имена у копии другие, иначе программа плагина подменила бы собой функции загруженной net1. */
#ifdef STEER_PLUGLOG
#undef log_write
#undef log_levels
#undef log_flush
#undef log_ascii
#undef log_share
#undef log_set
#undef log_get
#undef log_shm_fd
#undef log_shm_take
#undef log_to_syslog
#undef log_reply
#undef log_crash
#undef log_vwrite
#undef log_is_line
#undef log_target_name
#define log_write  pkl_log_write
#define log_levels pkl_log_levels
#define log_flush  pkl_log_flush
#define log_ascii  pkl_log_ascii
#define log_share      pkl_log_share
#define log_set        pkl_log_set
#define log_get        pkl_log_get
#define log_shm_fd     pkl_log_shm_fd
#define log_shm_take   pkl_log_shm_take
#define log_to_syslog  pkl_log_to_syslog
#define log_reply      pkl_log_reply
#define log_crash      pkl_log_crash
#define log_vwrite     pkl_log_vwrite
#define log_is_line    pkl_log_is_line
#define log_target_name pkl_log_target_name
#endif

/* where — компонент << 4 | уровень (| LL_FORCE). Хвостовой '\n' не нужен; внутренние делят сообщение на
 * строки, каждая со своей меткой. errno не меняет. Процесс не ждёт занятый logd дольше нескольких мс. */
__attribute__((format(printf, 2, 3), cold)) void log_write(unsigned where, const char *fmt, ...);
__attribute__((format(printf, 2, 0))) void log_vwrite(unsigned where, const char *fmt, __builtin_va_list ap);

/* Уровни по компонентам (LC_MAX байт). Указатель живёт до конца процесса, байты меняет демон. */
const uint8_t *log_levels(void);

/* Проверка уровня одним чтением байта: аргументы log_debug при выключенном DEBUG не вычисляются. */
static const uint8_t *log_lv_tu __attribute__((unused));
__attribute__((unused)) static inline int log_on(unsigned comp, unsigned lvl) {
    const uint8_t *p = __atomic_load_n(&log_lv_tu, __ATOMIC_RELAXED);
    if (__builtin_expect(!p, 0)) {
        p = log_levels();
        __atomic_store_n(&log_lv_tu, p, __ATOMIC_RELAXED);
    }
    return __atomic_load_n(&p[comp], __ATOMIC_RELAXED) >= lvl;
}

#ifndef LOG_COMP
#define LOG_COMP LC_STEER
#endif
#define LOG_AT(comp, lvl) ((unsigned)(comp) << 4 | (unsigned)(lvl))
#define log_error(...) log_write(LOG_AT(LOG_COMP, LL_ERROR), __VA_ARGS__)
#define log_warn(...)  log_write(LOG_AT(LOG_COMP, LL_WARN), __VA_ARGS__)
#define log_info(...)  log_write(LOG_AT(LOG_COMP, LL_INFO), __VA_ARGS__)
#define log_debug(...) \
    do { if (__builtin_expect(log_on(LOG_COMP, LL_DEBUG), 0)) log_write(LOG_AT(LOG_COMP, LL_DEBUG), __VA_ARGS__); } while (0)
#define log_trace(...) log_write(LOG_AT(LOG_COMP, LL_DEBUG | LL_FORCE), __VA_ARGS__)
#define log_debug_on() __builtin_expect(log_on(LOG_COMP, LL_DEBUG), 0)

/* Дослать отложенное (logd был занят) и сводку о подавленных DEBUG. Дёшево; зовут циклы событий. Возврат — срок
 * следующего вызова в мс, -1 — досылать нечего: он же срок epoll_wait. */
int log_flush(void);

/* Чужой текст в журнал: s, если он весь ASCII, иначе alt. Для причин, которые бывают русскими ответами. */
const char *log_ascii(const char *s, const char *alt);

/* ---- демон --------------------------------------------------------------------------------------------- */

/* Завести общую страницу уровней (memfd) и передать её и назначение журнала детям через окружение. */
void log_share(void);

/* Уровни строкой: «info», «debug:dnsd,failover», «warn debug:dnsd» — части через пробел или ';', по порядку.
 * Часть без компонентов — уровень всем; не названные нигде — info. -1 — не разобралась (err — слово). */
int log_set(const char *spec, char *err, size_t errn);
/* Действующие уровни той же строкой. */
const char *log_get(char *buf, size_t n);

/* Страница уровней: отдать дескриптор (SCM_RIGHTS резолверу прежнего демона) и принять чужую. */
int log_shm_fd(void);
int log_shm_take(int fd);

/* Переключить журнал процесса: 1 — в syslog (читателя stderr больше нет), 0 — как был. */
void log_to_syslog(int on);

/* fd 2 на время команды — ОТВЕТ клиенту (ctl.c): журнал идёт, куда и шёл (прежний stderr — err_fd, при
 * syslog он не нужен), а строки INFO и выше — копией и в ответ. err_fd < 0 — ответ кончился. child — то же
 * через окружение, для программы после exec (err_fd обязан его пережить). */
void log_reply(int err_fd, int child);
/* Есть ли человек, которому нужен ответ: команда клиента или запуск руками, а не демон под procd. */
int log_answer(void);

/* Из обработчика сигнала: готовая строка («ERROR plugin: …») без printf и времени. */
void log_crash(const char *line, size_t n);

/* Строка вывода ребёнка — уже записанная им строка журнала (метка в начале)? */
int log_is_line(const char *s, size_t n);

const char *log_target_name(void);

#endif
