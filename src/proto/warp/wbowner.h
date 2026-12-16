/* Внутреннее состояние помощника warpbox; в API плагина не входит. */
#ifndef STEER_WBOWNER_H
#define STEER_WBOWNER_H
#include <pthread.h>
#include <stdio.h>
#include "wbcandidate.h"
#include "wbfix.h"
#include "wbscan.h"

struct member {
    char name[32], device[32], over[32];
    uint32_t sock_mark;         /* метка сокетов туннеля члена (подложка или «мимо каналов») */
    pthread_mutex_t live;
    /* Только основной поток: последний цельный снимок полей под live. */
    char *live_json;
    int live_ok;
    int probe_safe;
    _Atomic int recovery;
    int recovery_ready;         /* целый образ выбран и восстановлен на диске (не обязательно жив) */
    unsigned recovery_refreshes;
    int owner_rollback;         /* finish replaying an interrupted automatic switch before a manual mutation */
    _Atomic int owner_active;   /* a manual change needs live; stop a concurrent health probe of this slot */
    int64_t key_probe_at;       /* BOOTTIME, повторная проверка прежнего ключа при откате */
    int64_t recovery_retry;     /* BOOTTIME: окно для ручных действий после неудачной разведки */
    int64_t owner_retry;        /* BOOTTIME: one watchdog cycle after a manual action, under mutation */
    long long pin_since;
    int64_t retry_at;           /* BOOTTIME, ближайший допуск регистрации */
    int streak;
    char paused[32];
    char stem[48];
    int sock_req;               /* при подложке метка обязательна */
    char reg_path[600], conf_path[600];
    struct wb_reg reg;
    uint64_t generation;
    int have_reg;
    struct wb_pair pair;       /* настройки файла текущего слота, под live */
    int had_traffic;            /* видели входящие пакеты / рукопожатие до отказа */
    int64_t last_hs;
    uint64_t last_rx;
    char ip[48];
    unsigned port;
    char colo[4], seen[3];
    _Atomic int ok;             /* последний проход: жив */
    int fails;                  /* проходов подряд без жизни */
    /* Здоровый член точку не перебирает (wbmain.c, opt_needed): полный замер — по ухудшению
     * относительно лучшей замеченной задержки opt_base_rtt или раз в WB_OPT_FULL_S (opt_full_at). */
    int64_t opt_at, opt_full_at; /* BOOTTIME, сроки дешёвой и полной проверки */
    int opt_base_rtt;
    struct wb_candidate key_point; /* reuse a proved endpoint during this owner run, without another scan */
    struct wb_shape key_shape;
    int replaced;               /* замен подряд без успеха */
    int pt_saved;               /* колония и страна точки записаны в .pt */
    int awg;                    /* член awg (transport: awg); иначе MASQUE */
    const struct wb *owner;
    unsigned long long mq_generation;
    int strict, had_device;
    int transport_down, country_withdrawn;
    const char *country_reason; /* under live: last country miss or active Russian reserve */
    struct {
        pthread_mutex_t mu;
        pthread_t thread;
        unsigned epoch;
        int started, enabled, verdict;
        unsigned ifindex;
        time_t sampled;
        struct wb_pt point;
    } geo;
    struct wb_pt observed;
    time_t observed_at, last_probe;
    int64_t geo_probe_at, geo_repick_at; /* BOOTTIME: next live trace / country-driven scan */
    int verdict;                /* -1 неизвестно, 0 запрещено, 1 допущено */
    int said;                   /* последний приговор демону (member): 1, 0, -1; 2 — ещё не говорили */
    char bad_ip[48];            /* точка, которую только что сняли: в подбор не берётся WB_BAD_S */
    unsigned bad_port;          /* у MASQUE снимается пара адрес:порт */
    struct wb_mq *mq;           /* туннель MASQUE (transport: masque) */
    long mq_set_ms;             /* когда туннелю дана точка: до WB_MQ_GRACE_S он «ещё поднимается» */
    int64_t bad_until;          /* BOOTTIME, без скачков настенных часов */
    const char *reg_error;
    char reg_reason[256];
    int64_t reg_retry;          /* BOOTTIME */
};

struct wb {
    const struct pk_out *po;    /* {conf} развёрнутой группы */
    char (*cc)[3], (*xcc)[3];   /* countries, exclude_countries */
    size_t cc_n, xcc_n;
    int tol_ms, interval_s;     /* tolerance, interval (-1 / 0 — не заданы) */
    struct member *m;
    size_t n;
    struct member scan;         /* своя регистрация замера awg: точки мерятся не ключом живого туннеля */
    int ns;
    int obfs;
    FILE *snapshot;
    char *state_last;
    pthread_mutex_t mutation;
    _Atomic int owner_pending;  /* waiting for background work; also bars new background work until completion */
    _Atomic int background_cancel; /* latched until the next background operation takes mutation */
    _Atomic int background_slot; /* 0 = idle/monitoring, -1 = group scan, positive = member */
    _Atomic int wake_check;
    struct wb_candidates candidates;
    pthread_mutex_t counters;
    int optimization, repair_off, scheduled, fix_bad;
    struct wf_policy policy;
    struct wf_disk fix;
    int mq;                     /* transport: masque */
    _Atomic int shape_hint;     /* 1 + mask * WB_JUNKS + junk; 0 — пока неизвестно */
    _Atomic int ports_stale;   /* сброс кэша перед ближайшей разведкой */
    struct wb_shape candidate_shape; /* пара и I1 из той же разведки, что candidates */
    char etc[512], st[512];
    char (*xcc_def)[3];
};

/* Сигнал не теряется, даже если основной поток ещё пишет state и не начал ждать. */
static inline void wb_member_done(struct wb *w, struct member *m, int refresh) {
    pthread_mutex_unlock(&m->live);
    if (refresh) w->wake_check = 1;
}

void wb_state_write(struct wb *w, const char *why);
void wb_wait_check(struct wb *w);
#endif
