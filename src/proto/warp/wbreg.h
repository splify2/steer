/* Регистрация устройства WARP (подробности — в wbreg.c). */
#ifndef STEER_WBREG_H
#define STEER_WBREG_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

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
    char via[32]; /* пусто у старых записей, "direct" у прямых */
    char uncertain[2]; /* unresolved earlier POST, only in protected staging */
    char verified[2]; /* "1" только после транспортной пробы */
    char step[16]; /* partial enrollment in protected staging only */
    char mq_priv[48];
    char mq_peer[160];
    char mq_ep4[48];
    char mq_ep6[64];
};

/* Новая регистрация с включением устройства. 0 — r заполнен; -1 — нет, почему — в why. */
struct wb_route;
struct wb_reg_path {
    char name[32];
    uint32_t mark;
    int table, queue; /* queue = NFQUEUE number + 1; zero if not ReCheck */
};
struct wb_req;
struct wb_resp;
struct wb_delivery;
int wb_reg_https(const struct wb_req *q, const struct wb_reg_path *p, struct wb_resp *out,
                 char *why, size_t wn, struct wb_delivery *d);
/* В .pending метка не должна совпадать с именем выхода пользователя. */
#define WB_BOOT_VIA "@bootstrap"
struct wb_reg_plan {
    const struct wb_reg_path *paths;
    size_t n;
    int reregister;   /* dead-key recovery has a separate durable per-member limit */
    int verify_cached; /* legacy cached profile not serving an active slot */
    const char *boot_path;
    /* При успехе поток до boot_close находится в отдельном сетевом пространстве.
     * Профиль нужен только на время вызова boot_next. */
    int (*boot_next)(void *, const struct wb_reg *, int64_t deadline_ms, struct wb_route *);
    void (*boot_close)(void *);
    int (*on_admit)(void *); /* под блокировкой бюджета до первого запроса */
    /* 0 = usable, 1 = no handshake, -1 = cannot test locally. */
    int (*verify)(void *, const struct wb_reg *, int64_t deadline_ms);
    void *arg;
    const _Atomic int *owner_stop;
};
static inline int wb_reg_via_valid(const char *name) {
    return name && *name && strlen(name) < 32 &&
           strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.") == strlen(name);
}

static inline const char *wb_reg_api_host(const char *api) {
    static const char *const hosts[] = {"api.cloudflareclient.com", "edge-client-api.vercel.app", "santa-atmo.ru"};
    for (size_t i = 0; api && i < sizeof hosts / sizeof *hosts; i++) {
        size_t n = strlen(hosts[i]);
        if (!strncmp(api, hosts[i], n) && (!api[n] || api[n] == '/')) return hosts[i];
    }
    return NULL;
}

typedef int (*wb_reg_guard)(const void *owner, const char *path, const struct wb_reg *candidate);
int wb_provision_until(int64_t deadline, const char *etc, const char *path, const char *rotate, int masque,
                       const struct wb_route *route, struct wb_reg *r, char *why, size_t wn, wb_reg_guard guard,
                       const void *owner, const struct wb_reg_plan *plan);
int wb_provision(const char *etc, const char *path, const char *rotate, int masque, const struct wb_route *route,
                 struct wb_reg *r, char *why, size_t wn);
/* Кэш регистрации (0600, запись заменой). 0 — прочитан/записан. */
int wb_reg_save(const char *path, const struct wb_reg *r);
int wb_reg_load(const char *path, struct wb_reg *r);
/* 1 — .pending без ответа провайдера (потерянный POST): продолжать нечего, регистрировать заново. */
int wb_reg_pending_abandoned(const char *path);
#define WB_PENDING_STUCK_S 3600
int wb_reg_pending_stuck(const char *path);
/* 0 — файл, 1 — встроенный профиль, -1 — загрузочный путь недоступен. */
int wb_reg_boot_load(const char *path, struct wb_reg *r, int builtin);
void wb_reg_wipe(struct wb_reg *r);
int wb_reg_matches_image(const char *data, size_t n, const struct wb_reg *r);
int wb_reg_matches_disk(const char *path, const struct wb_reg *r);
/* Есть ли у регистрации всё для MASQUE. */
int wb_reg_has_masque(const struct wb_reg *r);
/* base64 (обычный и url) в байты: длина или -1. */
int wb_b64_decode(const char *in, unsigned char *out, size_t cap);

#endif
