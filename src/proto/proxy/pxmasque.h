/* Туннель MASQUE (connect-ip поверх HTTP/3, как у Cloudflare WARP; подробности — в pxmasque.c). */
#ifndef STEER_PXMASQUE_H
#define STEER_PXMASQUE_H

#include <stddef.h>
#include <stdint.h>

#include "pxmqx509.h"

#define PX_MQ_MTU 1280

struct px_mq_cfg {
    void (*session)(void *,int); /* only for a live TUN, never a scanner */
    void *session_arg;
    char dev[32];                       /* устройство TUN — имя члена; пусто у пробы */
    char ep[64];                        /* адрес точки (IPv4 или IPv6 литералом) */
    unsigned port;
    uint32_t mark;                      /* метка сокета: подложка, мимо самого туннеля */
    unsigned char priv[32];             /* ключ клиента P-256 */
    unsigned char spki[PX_SPKI_P256];   /* ключ сервера, выданный при включении MASQUE */
    char v4[48], v6[64];                /* адреса туннеля (выданы сервером заранее: регистрация WARP) */
    char sni[128];                      /* SNI; пусто — consumer-masque.cloudflareclient.com */
};

struct px_mq;

/* Поток туннеля члена: TUN cfg.dev и соединение к точке cfg.ep:port, с переподключением. 0 — запущен. */
int  px_mq_start(const struct px_mq_cfg *c, struct px_mq **out, char *why, size_t wn);
/* Новая точка: поток переподключается к ней сразу. */
void px_mq_retarget(struct px_mq *m, const char *ep, unsigned port);
/* 1 — запрос CONNECT принят и датаграммы ходят; 0 — нет (why — последняя причина). */
/* Replace the connection (including key, server pin and assigned addresses) without
 * replacing the owned TUN or its routing mark. Returned ticket is not a CONNECT ACK. */
uint64_t px_mq_reconfigure(struct px_mq *m, const struct px_mq_cfg *cfg);
int  px_mq_up(struct px_mq *m, char *why, size_t wn);
struct px_mq_stats {
    uint64_t generation, rx, tx, connected_ticket;
    int64_t connected_ms;
};
void px_mq_stats(struct px_mq *m, struct px_mq_stats *out);
void px_mq_stop(struct px_mq *m);

/* Проба точки без TUN: рукопожатие, CONNECT и эхо-запрос к 1.1.1.1 прямо в датаграмме.
 * 0 — ответ пришёл, rtt в *rtt_ms; 1 — CONNECT принят, но эхо не вернулось; -1 — отказ (why). */
int  px_mq_probe(const struct px_mq_cfg *c, int timeout_ms, int *rtt_ms, char *why, size_t wn);

#endif
