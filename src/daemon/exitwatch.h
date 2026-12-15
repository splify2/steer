#ifndef STEER_EXITWATCH_H
#define STEER_EXITWATCH_H
#include "spec.h"
#include "exittrace.h"
/* Только сторож запускает HTTPS. Status читает снимок без сети. NULL останавливает очередь. */
void exitwatch_sync(const struct spec *sp, long probe_period);
int exitwatch_sample(const struct output *o, struct exit_sample *s);
#endif
