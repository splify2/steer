/* ЗАМЕР ЗАДЕРЖКИ ЧЛЕНА ГРУППЫ — urltest (docs/architecture.md, «4в», решение владельца).
 *
 * Задержка члена `pick: latency` — время до первого байта ответа на HTTP(S)-запрос к адресу
 * проверки (`url` группы, умолчание — GROUP_URL_DEFAULT в grpurl.h), отправленный ЧЕРЕЗ этого
 * члена. Годен ответ со статусом 204 или 200; всё остальное — «не измерилось» (-1). Устройство и
 * доводы — в шапке urltest.c. */
#ifndef STEER_URLTEST_H
#define STEER_URLTEST_H

#include <stdint.h>
#include <stddef.h>

#include "grpurl.h"

struct loop;
struct urltest;

/* Итог замера: ms >= 0 — пришёл ответ 204 или 200, время до ПЕРВОГО байта ответа от начала
 * соединения; -1 — ответа нет, он не тот или срок вышел. */
typedef void (*urltest_cb)(void *arg, int ms);

/* Замер url через члена. fam — AF_INET (сокет IPv4, имя — только A) или AF_INET6 (сокет IPv6, имя
 * — только AAAA; у литерала IPv4 замера по IPv6 нет: сразу -1). mark != 0 — сокет с SO_MARK (метка
 * члена: запрос идёт по его правилу fwmark и таблице, у IPv6 — по правилу и таблице IPv6 члена);
 * иначе dev != NULL — SO_BINDTODEVICE (член без метки); ни
 * того ни другого — обычный путь (стенды). timeout_ms — на весь замер, с DNS.
 *
 * NULL — замер кончился сразу (адрес негоден, HTTPS нет в сборке, сокет не открылся): итог в *ms,
 * обратного вызова не будет. Иначе cb позовётся ровно один раз, если замер не отменён. Цикл не
 * блокируется ни на миг. */
struct urltest *urltest_start(struct loop *l, const char *url, int fam, uint32_t mark,
                              const char *dev, int timeout_ms, urltest_cb cb, void *arg, int *ms);
/* Тот же запрос — вопросом «есть ли за устройством интернет» (foalive.c): к адресу IPv4 ip без
 * разрешения имени (в url оно — только для Host), с адреса src через устройство dev. Годен ровно
 * ответ 204: 200 отдаёт и страница портала. Только http://. Возврат и cb — как у urltest_start. */
struct urltest *urltest_start_pinned(struct loop *l, const char *url, const char *ip, const char *src,
                                     const char *dev, int timeout_ms, urltest_cb cb, void *arg, int *ms);
/* Отменить идущий замер: сокет, таймер, разрешение имени и поток HTTPS снимаются, cb не
 * зовётся. NULL — ничего. */
void urltest_cancel(struct urltest *u);

/* ПОЧЕМУ ЗАМЕР НЕ УДАЛСЯ — строкой («имя probe.test не разрешилось (A)», «ответ 503 вместо
 * 204/200», «сертификат не принят: …», «срок вышел: ответа нет»). Спрашивать — из обратного вызова
 * cb и сразу после urltest_start, вернувшего NULL с *ms < 0: дальше строку затрёт следующий замер.
 * Пустая — замер удался, либо сказать нечего (замера по IPv6 у литерала IPv4 нет по построению). */
const char *urltest_why(void);

#endif
