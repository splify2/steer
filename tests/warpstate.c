/* Настоящий wb_state_write без сетевых устройств: снимки вместо файла читает warpcontrol.py. */
#define _GNU_SOURCE
#include "wbowner.h"
#include "wbpolicy.h"
#include "wbmq.h"
#include "plugkit.h"
#include "awg.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

int pk_status_write(const struct pk_out *po, const char *json) {
    (void)po;
    return puts(json) < 0 ? -1 : 0;
}
void wb_mq_stats(struct wb_mq *mq, struct wb_mq_stats *out) {
    assert(!mq);
    *out = (struct wb_mq_stats){0};
}
int awg_scan_stat(const char *dev, int ns, int64_t *hs, uint64_t *rx, uint64_t *tx) {
    assert(!strcmp(dev, "w1") && ns == -1);
    *hs = time(NULL) - 17;
    *rx = 100;
    *tx = 200;
    return 0;
}

static pthread_barrier_t sync_point;
static void *hold(void *arg) {
    struct wb *w = arg;
    struct member *m = w->m;
    for (int pass = 0; pass < 2; pass++) {
        pthread_mutex_lock(&m->live);
        m->ok = 0;
        strcpy(m->ip, "192.0.2.2");
        strcpy(m->observed.colo, "FRA");
        pthread_barrier_wait(&sync_point); /* запись видит заведомо занятый live */
        pthread_barrier_wait(&sync_point);
        if (pass) {
            m->have_reg = 0;
            strcpy(m->reg_reason, "registration_failed: api.cloudflareclient.com: 403; edge-client-api.vercel.app: 503");
        } else {
            m->have_reg = 1;
            m->reg = (struct wb_reg){.via = "finka", .api = "api.cloudflareclient.com/v0a4005/reg",
                                      .verified = "1", .token = "secret-fixture"};
            m->ok = 1;
            m->pair = (struct wb_pair){2, 1};
            strcpy(m->ip, "192.0.2.1");
            strcpy(m->colo, "HEL");
            strcpy(m->observed.colo, "HEL");
        }
        wb_member_done(w, m, 1);
        pthread_barrier_wait(&sync_point); /* запись после освобождения */
        pthread_barrier_wait(&sync_point);
    }
    return NULL;
}

int main(void) {
    struct member m = {.name = "cf.1", .device = "w1", .live = PTHREAD_MUTEX_INITIALIZER,
                       .port = 500, .seen = "FI", .observed = {.seen = "FI"}, .last_probe = time(NULL),
                       .observed_at = time(NULL)};
    struct wb w = {.m = &m, .n = 1, .obfs = 1, .counters = PTHREAD_MUTEX_INITIALIZER};
    pthread_t thread;
    assert(!pthread_barrier_init(&sync_point, NULL, 2));
    assert(!pthread_create(&thread, NULL, hold, &w));
    for (int pass = 0; pass < 2; pass++) {
        pthread_barrier_wait(&sync_point);
        w.fix.slot[0].running = pass; /* fix обновляется независимо от live */
        wb_state_write(&w, NULL);
        pthread_barrier_wait(&sync_point);
        wb_wait_check(&w);
        pthread_barrier_wait(&sync_point);
        wb_state_write(&w, NULL);
        pthread_barrier_wait(&sync_point);
    }
    pthread_join(thread, NULL);
    pthread_barrier_destroy(&sync_point);
    m.have_reg = 1;
    m.country_reason = WB_COUNTRY_MISS;
    m.country_withdrawn = 1;
    wb_state_write(&w, NULL);
    m.ok = 1;
    m.country_withdrawn = 0;
    m.country_reason = WB_COUNTRY_RESERVE;
    wb_state_write(&w, NULL);
    m.ok = 0;
    m.country_reason = NULL;
    w.fix.slot[0].running = 0;
    w.fix.key[0].rejected = 1;
    w.fix.key[0].attempts = WF_KEY_MAX;
    assert(!wb_clock_read(&w.fix.key[0].anchor));
    m.reg = (struct wb_reg){.api = "edge-client-api.vercel.app/v0a4005/reg"};
    strcpy(w.fix.slot[0].result, WB_KEY_REJECTED);
    wb_state_write(&w, NULL);
    m.ok = 1;
    wf_key_clear(&w.fix.key[0]);
    strcpy(w.fix.slot[0].result, "reregistered");
    wb_state_write(&w, NULL);
    free(m.live_json);
    free(w.state_last);
    return 0;
}
