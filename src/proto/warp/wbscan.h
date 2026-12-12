/* Подбор точек WARP (подробности — в wbscan.c). */
#ifndef STEER_WBSCAN_H
#define STEER_WBSCAN_H

#include <stddef.h>
#include <signal.h>
#include "wbconf.h"


/* Класс точки: чем меньше, тем лучше. Негодные (нет рукопожатия, туннель молчит или рвётся) в
 * итог не попадают вовсе. */
enum wb_cls {
    WB_GOOD = 0,        /* всё проходит, страна подходит, колония не занята соседом */
    WB_SAME = 1,        /* то же, но колония уже у другого туннеля группы */
    WB_RU_FALLBACK = 2, /* рабочая российская колония, только последний запас */
    WB_NOTLS = 3,       /* пинг идёт, HTTPS через туннель — нет */
};

struct wb_pt {
    char ip[16];
    unsigned port;
    int cls;
    int loss, rtt;
    int seen_rank;
    int warp_known;
    int warp;           /* trace сказал warp=on/plus */
    char colo[4];       /* IATA колонии Cloudflare */
    char cc[3];         /* страна колонии */
    char exit_ip[46];
    char seen[3];       /* страна, которую видят сайты */
    char city[40];
};

struct wb_scan {
    uint32_t fwmark;                /* метка сокета туннелей подбора: подложка группы или «мимо каналов» */
    int ns;                         /* пространство подбора (wb_ns_new) */
    const char *over;               /* туннель через этот выход (over группы) или NULL */
    const struct wb_reg *reg;       /* ключ, которым пробуются точки */
    const struct wb_shape *shape;   /* текущая проба (NULL — без обфускации) */
    int obfs;                       /* параметры AmneziaWG */
    int ignore_ports;               /* не читать кэш, даже если его не удалось удалить */
    int64_t deadline_ms;            /* общий предел CLOCK_BOOTTIME, 0 — не задан */
    int64_t attempt_ms;             /* предел поиска рукопожатия в текущей пробе */
    const volatile sig_atomic_t *stop;
    const _Atomic int *owner_stop;
    const char *dir;                /* каталог временных файлов (состояние, не флеш) */
    const char (*cc)[3];            /* разрешённые страны; cc_n == 0 — любые */
    size_t cc_n;
    const char (*xcc)[3];           /* исключённые страны */
    size_t xcc_n;
    const char (*busy_colo)[4];     /* колонии других туннелей группы */
    size_t busy_colo_n;
    const char (*busy_ip)[16];      /* их адреса */
    size_t busy_ip_n;
    unsigned rot;                   /* сдвиг портов: у каждого туннеля свой первый порт */
    int allow_ru_fallback;          /* только candidate_only, без списка разрешённых */
    int match_country;              /* живой резерв меняем только на подтверждённую подходящую страну */
    int quick;                      /* короткий проход (смена маски) */
    size_t want;                    /* сколько хороших точек искать, прежде чем остановиться */
    const char *also_ip;            /* точка, стоящая в туннеле: мерить и её (NULL — нет) */
    unsigned also_port;
    /* итог */
    struct wb_pt *out;              /* найденные, по порядку пригодности */
    size_t out_n, out_cap;
    void (*diagnostic)(void *,const struct wb_pt *,int);
    void *arg;
    int torn;                       /* сколько точек оборвали трафик (DPI) */
    int rufilt;                     /* сколько отсеяно фильтром стран */
    int no_device;                  /* ошибка настройки, смена маски не поможет */
    struct wb_pt also;              /* also_ip той же мерой (also_ok — HTTPS идёт) */
    int also_ok;
    char why[256];
};

/* После успеха устройство остаётся в s->ns до явного awg_scan_down. */
int wb_scan_boot(struct wb_scan *s, char dev[16], unsigned *next);

/* Подбор. 0 — найдена хотя бы одна точка (s->out[0] — лучшая); -1 — нет, причина в s->why.
 * Ход — строками в stderr (журнал демона). */
int wb_scan_reg_proof(struct wb_scan *s, const char *endpoint, unsigned port);
int wb_scan_run(struct wb_scan *s);
/* Полный первый проход, затем короткие пробы других сочетаний. shape->pair задаёт начало
 * перебора; при успехе shape содержит проверенную пару и её I1. */
int wb_scan_profiles(struct wb_scan *s, struct wb_shape *shape);
int wb_ports_reset(const char *dir);
void wb_scan_free(struct wb_scan *s);

/* Проверка точки, уже стоящей в туннеле: trace через устройство dev основного пространства. 0 —
 * HTTPS идёт; colo/seen/warp — что сказал trace. */
int wb_trace_dev(const char *dev, struct wb_pt *p, const _Atomic int *owner_stop);
/* One GET on the live path; resolve an unmapped colo via /meta only when a filter needs it. */
int wb_trace_live(const char *dev, struct wb_pt *p, const struct wb_pt *prev, int filter,
                  const _Atomic int *owner_stop);

#endif
