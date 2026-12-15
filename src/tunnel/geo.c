/* Фактическая страна выхода туннеля (D-S2.5, R-124).
 *
 * ЗАЧЕМ. Страна узла в подписке — обещание имени: флаг-эмодзи ставит продавец. Выход сам знает лучше:
 * после подъёма туннеля и после каждой смены узла клиент спрашивает https://1.1.1.1/cdn-cgi/trace
 * путём трафика выхода (по метке выхода; у выхода без перенаправления TCP — через устройство туннеля) — ответ Cloudflare называет страну, которую видят сайты (`loc=`). Её
 * кладут в файл состояния рядом с заявленной (pool.c, hy2main.c), и расхождение видно человеку.
 *
 * ТОЛЬКО ПО СОБЫТИЮ. Проверка — один запрос на подъём и на смену узла, не опрос: каждый запрос — это
 * ещё и трафик через узел, а страна узла между сменами не меняется.
 *
 * Цель фиксирована: порт запроса и назначение 1.1.1.1:443 опознаёт пул; имя только для SNI.
 * Адрес из тела — выход прокси, не адрес этого сокета. */
#include <stdio.h>
#include <string.h>

#include "geo.h"
#include "stack.h"
int geo_trace_exit(const char *dev, struct exit_sample *s, char *why, size_t wn,
                   int (*prepare)(int,void *), void *arg) {
    uint32_t mark = stack_redir_mark();
    if (!mark && (!dev || !*dev)) return -1;
    return http_exit_trace(mark ? NULL : dev, mark, 0, s, why, wn, prepare, arg);
}
/* Старый ABI net1. */
int geo_trace(const char *dev, char cc[3], char *why, size_t wn) {
    struct exit_sample s;
    int rc = geo_trace_exit(dev,&s,why,wn,NULL,NULL);
    if (!rc) memcpy(cc,s.cc,3);
    return rc;
}
