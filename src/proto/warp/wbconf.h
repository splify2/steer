/* Файл туннеля WARP и маски первого пакета (подробности — в wbconf.c). */
#ifndef STEER_WBCONF_H
#define STEER_WBCONF_H

#include <stddef.h>
#include <stdio.h>
#include "wbreg.h"

/* Маски I1 по порядку перебора; 0 — основная. */
#define WB_MASKS 6
#define WB_JUNKS 3
#define WB_I1_MAX 4096
struct wb_pair { int mask, junk; };
struct wb_shape {
    struct wb_pair pair;
    char i1[WB_I1_MAX];
};
#define WB_PAIR_TAG "# steer-warpbox profile "

/* Маска номер k: текст в buf (собранные заново — DNS, STUN, SIP — каждый раз свои), имя — в *name. */
const char *wb_mask(int k, char *buf, size_t n, const char **name);
const char *wb_mask_name(int k);
const char *wb_junk_name(int k);
int wb_pair_valid(struct wb_pair p);
int wb_conf_pair(const char *path, struct wb_pair *p);
/* Только меняемые поля: в транзакции заголовки остаются как в старом файле. */
void wb_conf_junk(FILE *f, const struct wb_shape *shape);

struct wb_conf {
    const struct wb_reg *reg;
    const char *endpoint;       /* «адрес:порт» */
    const struct wb_shape *shape; /* NULL — обычный WireGuard */
    int addr;                   /* Address из регистрации (у устройства подбора он свой) */
    int keepalive;
};

/* Записать файл (0600, заменой). 0 — записан. */
int wb_conf_write(const char *path, const struct wb_conf *c);
/* Endpoint из файла туннеля в ep (пусто — нет). 0 — прочитан. */
int wb_conf_endpoint(const char *path, char *ep, size_t n);

#endif
