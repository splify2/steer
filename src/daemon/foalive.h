/* Проба «есть ли за устройством интернет» — эхо ICMP и HTTP (foalive.c). */
#ifndef STEER_FOALIVE_H
#define STEER_FOALIVE_H

struct loop;
struct foalive;

/* Срок всей пробы: по нему же считались проходы, когда проба была только эхом (2 цели по 3 с). */
#define FOALIVE_TIMEOUT_MS   6000
/* Сколько эхо молчит, прежде чем рядом с ним пойдёт запрос HTTP. */
#define FOALIVE_HTTP_AFTER_MS 1000

typedef void (*foalive_cb)(void *arg, int ok);

/* Спросить интернет через устройство dev с его адреса src. NULL — итог сразу в *ok, обратного вызова
 * не будет; иначе cb позовётся ровно один раз, если проба не отменена. Маршрут и правило пробы
 * (failover.c, probe_rule_set) ставит вызывающий: они нужны до начала и до конца пробы. */
struct foalive *foalive_start(struct loop *l, const char *dev, const char *src, foalive_cb cb,
                              void *arg, int *ok);
void foalive_cancel(struct foalive *a);

#endif
