/* Регистрация устройства WARP (подробности — в wbreg.c). */
#ifndef STEER_WBREG_H
#define STEER_WBREG_H

#include <stddef.h>
#include <stdint.h>

struct wb_reg {
    char id[64];
    char token[128];
    char priv[48]; /* закрытый ключ X25519, base64 */
    char pub[48];
    char peer_pub[48]; /* ключ пира Cloudflare */
    char v4[48];       /* адрес туннеля */
    char v6[64];
    char client_id[16];
    char api[96]; /* кто зарегистрировал: «хост/путь» или santa-atmo.ru */
    /* MASQUE (этап 2): ключ P-256 клиента (скаляр, base64), ключ сервера (SubjectPublicKeyInfo DER,
     * base64) и точка по API — адреса без порта. Пусто — MASQUE не включался. */
    char step[16]; /* partial enrollment in protected staging only */
    char mq_priv[48];
    char mq_peer[160];
    char mq_ep4[48];
    char mq_ep6[64];
};

/* Новая регистрация с включением устройства. 0 — r заполнен; -1 — нет, почему — в why. */
struct wb_route;
typedef int (*wb_reg_guard)(const void *owner, const char *path, const struct wb_reg *candidate);
int wb_provision_until(int64_t deadline, const char *etc, const char *path, const char *rotate, int masque,
                       const struct wb_route *route, struct wb_reg *r, char *why, size_t wn, wb_reg_guard guard,
                       const void *owner);
int wb_provision(const char *etc, const char *path, const char *rotate, int masque, const struct wb_route *route,
                 struct wb_reg *r, char *why, size_t wn);
/* Кэш регистрации (0600, запись заменой). 0 — прочитан/записан. */
int wb_reg_save(const char *path, const struct wb_reg *r);
int wb_reg_load(const char *path, struct wb_reg *r);
void wb_reg_wipe(struct wb_reg *r);
int wb_reg_matches_disk(const char *path, const struct wb_reg *r);
/* Есть ли у регистрации всё для MASQUE. */
int wb_reg_has_masque(const struct wb_reg *r);
/* base64 (обычный и url) в байты: длина или -1. */
int wb_b64_decode(const char *in, unsigned char *out, size_t cap);

#endif
