/* Exercise the actual owner state machine and files. Only kernel/provider/clock
 * boundaries are replaced. This binary must never dial a network peer. */
#include "../src/proto/warp/wbmain.c"
#include <assert.h>
static int deny, fault, calls, probes, step, holds, info_calls, postlimit, offline;
static int refreshes, staged_refreshes, withdrawn, fallback_trace;
static pthread_mutex_t *probe_lock;
static int locked_ping, owner_errors;
static void check_owner(int ok, const char *name) {
    if (!ok) {
        fprintf(stderr, "FAIL owner: %s\n", name);
        owner_errors++;
    }
}
static int live_traces, live_trace_fail, repair_traces;
static int echo_mode, second_echo;
static const char *live_colo;
static int64_t last_handshake;
static int key_fixture, key_attempts, key_reject, unexpected_posts, forbid_post;
static int64_t verify_offset;
static int bootstrap_calls, rotation_race;
static const struct wb_reg foreign = {.priv = "foreign", .peer_pub = "peer", .v4 = "10.0.0.9"};
#ifdef WB_TEST_OFFLINE
static int priority_fixture;
static int64_t rotate_provisioned_at;
const char *steer_state_dir(void) { abort(); }
int __wrap_pk_status_write(const struct pk_out *po, const char *json) {
    (void)po;
    FILE *f = fopen("owner-state.json", "w");
    assert(f && fputs(json, f) >= 0 && !fclose(f));
    return 0;
}
#endif
int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
    int rc = __real_clock_gettime(id, ts);
    if (!rc && id == CLOCK_BOOTTIME) ts->tv_sec += verify_offset;
    return rc;
}
static int used = 1, wan_checks;
static struct wb_clock fake = {.up = 20000, .boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"};
const struct platform_ops *__wrap_s2p_plat(void) {
    static struct platform_ops platform = {.etc_dir = "."};
    return &platform;
}
int __wrap_wb_clock_read(struct wb_clock *c) {
    *c = fake;
    return 0;
}
static void block_budget(void) {
    struct wb_budget b;
    assert(!wb_budget_lock(&b, ".", &fake) && !wb_budget_429(&b, &fake, "4500", time(NULL)));
    wb_budget_end(&b);
}
static struct wb_mq_stats ms;
static struct wb_mq_cfg last_cfg;
uint64_t __wrap_wb_mq_reconfigure(struct wb_mq *m, const struct wb_mq_cfg *cfg) {
    assert(m);
    last_cfg = *cfg;
    if (cfg->session) cfg->session(cfg->session_arg, 1);
    ms.generation++;
    ms.connected_ms = 123;
    return ++ms.connected_ticket;
}
void __wrap_wb_mq_stats(struct wb_mq *m, struct wb_mq_stats *out) { *out = m ? ms : (struct wb_mq_stats){0}; }
static void synthetic_mq(struct wb_reg *r, int new) {
    memset(r->mq_peer, 'A', 122);
    strcpy(r->mq_peer + 122, "==");
    memset(r->mq_priv, new ? 'B' : 'A', 43);
    strcpy(r->mq_priv + 43, "=");
    strcpy(r->mq_ep4, "192.0.2.1");
}
static const char rev[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
int __wrap_wb_gate(int fd, const struct og_request *q, int *lease) {
    (void)fd;
    assert(og_valid(q));
    *lease = -1;
    if (strcmp(q->rev, rev))
        return OG_STALE;
    if (q->op == OG_HOLD) {
        assert(!holds);
        holds = 1;
    }
    if (q->op == OG_RELEASE) {
        if (!holds && fault == 6) return OG_DENIED;
        assert(holds);
        holds = 0;
        if (fault == 6) return OG_LOST;
    }
    if (q->op == OG_REFRESH || q->op == OG_REFRESH_NEXT) {
        assert(holds);
        withdrawn = 0;
        if (q->op == OG_REFRESH) refreshes++;
        else staged_refreshes++;
        last_handshake = time(NULL);
        if (key_fixture) {
            char path[80], line[100];
            snprintf(path, sizeof path, "./cf-3.conf%s", q->op == OG_REFRESH_NEXT ? ".next" : "");
            FILE *f = fopen(path, "r");
            assert(f);
            int accepted = 0;
            while (fgets(line, sizeof line, f))
                if (!strcmp(line, "PrivateKey = repaired\n")) accepted = 1;
            fclose(f);
            if (!accepted) last_handshake = 0;
        }
        step = q->op == OG_REFRESH_NEXT ? 1 : 2;
        if (fault == 5 && step == 1) last_handshake = 0;
        if (fault == 7 && step == 2) return OG_IO;
        if (fault == 1 && step == 1)
            return OG_IO;
        if (fault == 4 && step == 1)
            _exit(77);
    }
    *lease = open("/dev/null", O_RDONLY);
    assert(*lease >= 0);
    return OG_OK;
}
int __wrap_wb_gate_info(int fd, const struct og_request *q, int *l, struct og_ack *a) {
    (void)fd;
    assert(q->op == OG_INFO);
    strcpy(a->rev, rev);
    a->in_use = used;
    *l = open("/dev/null", O_RDONLY);
    info_calls++;
    return OG_OK;
}
unsigned __wrap_if_nametoindex(const char *n) {
    assert(!strcmp(n, "slotdev"));
    return withdrawn ? 0 : 43;
}
void __wrap_awg_scan_down(const char *dev, int ns) {
    assert(!strcmp(dev, "slotdev") && ns == -1 && holds && !withdrawn);
    withdrawn = 1;
}
int __wrap_wb_ping_dev(const char *dev, const char *dst, int count, int pace, int wait, struct wb_ping *pg) {
    (void)dst;
    (void)count;
    (void)pace;
    (void)wait;
    assert(!strcmp(dev, "slotdev"));
    if (probe_lock) {
        if (pthread_mutex_trylock(probe_lock)) locked_ping++;
        else pthread_mutex_unlock(probe_lock);
    }
    probes++;
    if (fault == 13 && step == 1) verify_offset += 45;
    if (echo_mode) {
        int second = !strcmp(dst, "8.8.8.8");
        second_echo += second;
        *pg = (struct wb_ping){.sent = count, .got = echo_mode == 1 && second};
        return 0;
    }
    ms.rx++;
    ms.tx++;
    if (key_fixture && !last_handshake) {
        verify_offset += 31;
        *pg = (struct wb_ping){.sent = 2, .got = fault == 9};
        if (fault == 10) return -1;
    } else {
        if (fault == 5 && step == 1) verify_offset += 31; /* echo cannot replace the handshake proof */
        *pg = (struct wb_ping){.got = 1, .rtt = 12};
    }
    return 0;
}
int __wrap_awg_scan_stat(const char *dev, int ns, int64_t *hs, uint64_t *rx, uint64_t *tx) {
    (void)ns;
    assert(!strcmp(dev, "slotdev"));
    if (fault == 8 && step == 2) return -1;
    *hs = last_handshake;
    *rx = key_fixture && !last_handshake ? 0 : 4;
    *tx = 4;
    return 0;
}
int __wrap_wb_trace_dev(const char *dev, struct wb_pt *p, const _Atomic int *owner_stop) {
    (void)dev;
#ifdef WB_TEST_OFFLINE
    if (priority_fixture == 2 && owner_stop) {
        assert(holds && !close(open("switch-started", O_CREAT | O_WRONLY, 0600)));
        while (!*owner_stop) usleep(10000);
        return -1;
    }
#else
    (void)owner_stop;
#endif
    if ((fault == 13 || fault == 14) && step == 1) {
        repair_traces++;
        return -1;
    }
    memset(p, 0, sizeof *p);
    p->warp = p->warp_known = 1;
    strcpy(p->seen, "DE");
    strcpy(p->cc, (fault == 2 && step == 1) || fault == 3 || fallback_trace ? "RU" : "DE");
    return 0;
}
int __wrap_wb_trace_live(const char *dev, struct wb_pt *p, const struct wb_pt *prev, int filter,
                         const _Atomic int *cancel) {
    (void)prev;
    (void)filter;
    (void)cancel;
    assert(!strcmp(dev, "slotdev") && live_colo);
    live_traces++;
    if (live_trace_fail) return -1;
    *p = (struct wb_pt){.warp = 1, .warp_known = 1, .seen = "RU"};
    strcpy(p->colo, live_colo);
    strcpy(p->cc, wb_colo_country(p));
    return 0;
}
int __wrap_s2p_wb_https(const struct wb_req *q, const struct wb_route *r, struct wb_resp *resp, char *e, size_t n) {
    (void)e;
    (void)n;
    assert(q->addr && r->mark == 123);
    wan_checks++;
    *resp = (struct wb_resp){.status = offline ? 503 : 200, .body = strdup("colo=FRA\nwarp=off\n")};
    return 0;
}
#ifdef WB_TEST_OFFLINE
const struct platform_ops *__wrap_plat(void) { return __wrap_s2p_plat(); }
int __wrap_wb_https(const struct wb_req *q, const struct wb_route *r, struct wb_resp *resp, char *e, size_t n) {
    return __wrap_s2p_wb_https(q, r, resp, e, n);
}
void wb_resp_free(struct wb_resp *r) { free(r->body); }
int sc_hash(enum sc_hash h, const void *buf, size_t n, unsigned char *out) {
    assert(h == SC_SHA256);
    memset(out, 0, 32);
    for (size_t i = 0; i < n; i++) out[i % 32] ^= ((const unsigned char *)buf)[i];
    return 0;
}
int wb_mq_start(const struct wb_mq_cfg *cfg, struct wb_mq **out, char *why, size_t n) {
    (void)cfg; (void)out; (void)why; (void)n;
    abort(); /* the test only reconfigures an already mocked session */
}
/* The registration transaction is wrapped below; none of these may run. */
int wb_ns_new(void) { abort(); }
int wb_ns_enter(int ns, int *old) { (void)ns; (void)old; abort(); }
void wb_ns_leave(int old) { (void)old; abort(); }
int wb_mq_probe(const struct wb_mq_cfg *cfg, int timeout, int *rtt, char *why, size_t n) {
    (void)cfg; (void)timeout; (void)rtt; (void)why; (void)n;
    abort();
}
int awg_scan_up(const char *dev, const char *conf, uint32_t mark, const char *over, int ns, char *why, size_t n) {
    (void)dev; (void)conf; (void)mark; (void)over; (void)ns; (void)why; (void)n;
    abort();
}
int awg_scan_retarget(const char *dev, const char *conf, uint32_t mark, int ns, char *why, size_t n) {
    (void)dev; (void)conf; (void)mark; (void)ns; (void)why; (void)n;
    abort();
}
void wb_mq_stop(struct wb_mq *m) {
    (void)m;
    abort();
}
#endif
int __wrap_wb_provision_until(int64_t deadline, const char *etc, const char *path, const char *rotate, int mq,
                              const struct wb_route *rt, struct wb_reg *r, char *why, size_t n, wb_reg_guard guard,
                              const void *owner, const struct wb_reg_plan *plan) {
    assert(plan && plan->n && plan->verify);
    if (!rotate) {
        assert(!strcmp(path, "./bootstrap.reg") && !deadline);
        bootstrap_calls++;
        snprintf(why, n, "registration_failed");
        return -1;
    }
    assert(deadline > mono_s() && deadline <= mono_s() + 300);
    (void)etc;
    assert(rt->mark == 123 && strstr(path, ".rotate") && rotate);
    assert(!deny && guard && owner);
    if (forbid_post) {
        unexpected_posts++;
        snprintf(why, n, "registration_failed");
        return -1;
    }
    if (plan->reregister) {
        assert(key_fixture && !strcmp(rotate, "cf.3") && !mq && !holds);
        const struct reg_probe *probe = plan->arg;
        assert(!strcmp(probe->ip, "192.0.2.79") && probe->port == 987 && probe->obfs &&
               probe->pair.mask == 2 && probe->pair.junk == 1);
        if (key_reject == 3) {
            snprintf(why, n, "busy");
            return -1;
        }
        assert(plan->on_admit && !plan->on_admit(plan->arg));
        key_attempts++;
        if (key_reject == 1) {
            block_budget();
            snprintf(why, n, "rate_limited: relay: 429");
            return -1;
        }
        if (key_reject == 2) {
            snprintf(why, n, "key_not_accepted");
            return -1;
        }
        *r = (struct wb_reg){.priv = "repaired", .peer_pub = "new-peer", .v4 = "10.0.0.8", .verified = "1"};
        return wb_reg_save(path, r);
    }
    if (rotation_race) {
        if (rotation_race == 1) {
            assert(!wb_reg_save(path, &foreign));
            snprintf(why, n, "busy");
            return -1;
        }
        *r = (struct wb_reg){.priv = "own", .peer_pub = "peer", .v4 = "10.0.0.4"};
        if (rotation_race == 3) assert(!wb_reg_save("cf-1.reg", &foreign));
        return wb_reg_save(path, rotation_race == 2 ? &foreign : r);
    }
    if (++calls > postlimit) {
        block_budget();
        snprintf(why, n, "rate_limited: api.cloudflareclient.com: 403; edge-client-api.vercel.app: 429");
        return -1;
    }
#ifdef WB_TEST_OFFLINE
    if (priority_fixture) {
        assert(!plan->owner_stop);
        assert(!close(open("rotate-started", O_CREAT | O_WRONLY, 0600)));
        while (access("rotate-finish", F_OK)) usleep(10000);
        rotate_provisioned_at = mono_s();
    }
#endif
    *r = (struct wb_reg){.priv = "rotated", .peer_pub = "new-peer", .v4 = "10.0.0.8"};
    if (mq)
        synthetic_mq(r, 1);
    return wb_reg_save(path, r);
}
static struct member members[3];
static struct wb w;
static struct wb_work job;
static int dir;
static void init(void) {
    static char excluded[][3] = {"RU"};
    umask(077);
    w.m = members;
    w.n = 3;
    pthread_mutex_init(&w.mutation, NULL);
    pthread_mutex_init(&w.counters, NULL);
    w.xcc = excluded;
    w.xcc_n = 1;
    strcpy(w.etc, ".");
    strcpy(w.st, ".");
    dir = cache_dir(&w);
    assert(dir >= 0);
    for (int k = 0; k < 3; k++) {
        struct member *m = members + k;
        m->awg = m->strict = m->ok = m->have_reg = 1;
        m->owner = &w;
        m->sock_mark = 123;
        pthread_mutex_init(&m->geo.mu, NULL);
        pthread_mutex_init(&m->live, NULL);
        snprintf(m->name, sizeof m->name, "cf.%d", k + 1);
        snprintf(m->stem, sizeof m->stem, "cf-%d", k + 1);
        snprintf(m->conf_path, sizeof m->conf_path, "./%s.conf", m->stem);
        snprintf(m->reg_path, sizeof m->reg_path, "./%s.reg", m->stem);
        strcpy(m->device, "slotdev");
        strcpy(m->ip, "192.0.2.1");
        m->port = 2408;
        m->reg = (struct wb_reg){.priv = "old", .peer_pub = "old-peer", .v4 = "10.0.0.2"};
        assert(!wb_reg_save(m->reg_path, &m->reg));
        const struct wb_shape shape = {.pair = {0, 0}, .i1 = "<b 0xaabb>"};
        struct wb_conf cfg = {
            .reg = &m->reg, .endpoint = "192.0.2.1:2408", .shape = &shape, .addr = 1, .keepalive = 25};
        assert(!wb_conf_write(m->conf_path, &cfg));
    }
    strcpy(w.scan.reg_path, "./cf-scan.reg");
    struct wb_reg scan = {.priv = "different", .peer_pub = "shared", .v4 = "10.0.0.3"};
    strcpy(scan.verified, "1");
    assert(!wb_reg_save(w.scan.reg_path, &scan));
    strcpy(job.t.rev, rev);
    strcpy(job.t.out, "cf");
    job.t.slot = 1;
    job.dir = dir;
    assert(!wb_random_id(job.t.id));
}
static void token(void) {
    struct member *m = members;
    struct wb_binding b = {.slot = 1, .mark = 123, .generation = m->generation};
    strcpy(b.rev, rev);
    strcpy(b.out, "cf");
    struct wb_reg s;
    assert(!wb_reg_load(w.scan.reg_path, &s));
    assert(!sc_hash(SC_SHA256, &s, sizeof s, b.profile));
    memset(&w.candidates, 0, sizeof w.candidates);
    struct wb_candidate cand = {.port = 777, .ip = "192.0.2.7", .verdict = WB_ELIGIBLE};
    assert(!wb_candidates_add(&w.candidates, &cand) && !wb_candidates_finish(&w.candidates, &b, mono_s(), time(NULL)));
    strcpy(job.t.candidate, w.candidates.pt[0].token);
}
static struct wb_row result;
static void act(int a) {
    result = (struct wb_row){.slot = 1};
    job.t.act = a;
    change_one(&w, members, &job, &result, mono_s() + 100, NULL);
    assert(!holds);
}
static void competing_registration(void) {
    for (rotation_race = 1; rotation_race <= 3; rotation_race++) {
        int before = probes;
        act(WB_ROTATE);
        check_owner(result.error && probes == before &&
                    wb_reg_matches_disk(rotation_race == 3 ? "cf-1.reg" : "cf-1.rotate", &foreign),
                    rotation_race == 1 ? "busy сохраняет чужую ротацию" :
                    rotation_race == 2 ? "не импортируем подменённый ключ" : "изменилась исходная регистрация");
        unlink("cf-1.rotate");
        assert(!wb_reg_save(members->reg_path, &members->reg));
    }
    rotation_race = 0;
    assert(!owner_errors);
}
static void scheduler(void) {
    static struct pk_out po;
    strcpy(po.tun.name, "cf");
    w.po = &po;
    w.policy = (struct wf_policy){1800, 4, 3};
    w.scheduled = 1;
    w.fix.version = WF_VERSION;
    struct member *m = members;
    m->ok = 0;
    struct wf_state *s = w.fix.slot;
    int st = 0;
    wf_observe(s, &w.policy, &fake, time(NULL), 0, &st);
    int before = calls;
    auto_one(&w, 0, 0);
    assert(!s->attempts);
    fake.up += 1800;
    used = 0;
    int was = wan_checks;
    auto_one(&w, 0, 0);
    assert(!s->attempts && !strcmp(m->paused, "not_in_use") && was == wan_checks);
    used = 1;
    m->pin_since = 99;
    auto_one(&w, 0, 0);
    assert(!s->attempts && !strcmp(m->paused, "pinned"));
    m->pin_since = 0;
    offline = 1;
    auto_one(&w, 0, 0);
    assert(!s->attempts && !strcmp(m->paused, "wan_unavailable"));
    offline = 0;
    strcpy(m->over, "no-route");
    was = wan_checks;
    auto_one(&w, 0, 0);
    assert(was == wan_checks && !s->attempts && !strcmp(m->paused, "underlay_unavailable"));
    m->over[0] = 0;
    auto_one(&w, 0, 0);
    assert(s->attempts == 1 && calls == before);
    auto_one(&w, 0, 0);
    assert(s->attempts == 1);
    fake.up += 1800;
    auto_one(&w, 0, 0);
    assert(s->attempts == 2 && calls == before);
    fake.up += 1800;
    block_budget();
    auto_one(&w, 0, 0);
    assert(s->attempts == 2 && calls == before && !strcmp(m->paused, "rate_limited"));
    was = wan_checks;
    int requests = info_calls;
    fake.up += 4499;
    auto_one(&w, 0, 0);
    assert(requests == info_calls && was == wan_checks && s->attempts == 2);
    fake.up += 2;
    /* POST уже прошёл, от провайдера остался повтор PATCH после 429.
     * Суточный запрет относится к следующему POST этого слота. */
    struct wb_budget ledger;
    int64_t wait;
    assert(!wb_budget_lock(&ledger, ".", &fake));
    assert(!wb_budget_admit(&ledger, 1, m->name, WB_INTERVAL, WB_DAILY, &wait));
    wb_budget_end(&ledger);
    struct wb_reg pending = {.priv = "candidate", .peer_pub = "peer", .v4 = "10.0.0.4", .step = "enable"};
    assert(!wb_reg_save("cf-1.rotate.pending", &pending));
    postlimit = calls;
    auto_one(&w, 0, 0);
    assert(s->attempts == 3 && calls == before + 1 && !strcmp(s->result, "rate_limited"));
    auto_one(&w, 0, 0);
    assert(calls == before + 1);
    fake.up += 4501;
    auto_one(&w, 0, 0);
    assert(s->attempts == 4 && calls == before + 2);
    assert(!unlink("cf-1.rotate.pending"));
    fake.up += 4501;
    auto_one(&w, 0, 0);
    assert(calls == before + 2);
    struct wf_disk disk;
    assert(!wf_load(dir, "cf", &disk) && disk.slot[0].attempts == 4 && !strcmp(disk.slot[0].result, "rate_limited"));
    assert(wf_reset(s, &w.policy, &fake, time(NULL), 1) && !strcmp(s->result, "rate_limited"));
    w.scheduled = 0;
    m->ok = 1;
    puts("PASS scheduled owner: not in use/pin/WAN/over, two repicks, pre-existing cooldown vs charged 429, 4th "
         "exhausted");
}
static void optimization(void) {
    struct member *m = members;
    int before = probes;
    m->opt_full_at = mono_s() + WB_OPT_FULL_S;
    m->opt_base_rtt = 12;
    probe_lock = &w.counters;
    check_owner(!auto_one(&w, 0, 1), "до срока нет перебора");
    probe_lock = NULL;
    check_owner(probes == before + 1 && !locked_ping, "дешёвая проба без блокировки счётчиков");
    verify_offset += WB_OPT_FULL_S;
    check_owner(opt_needed(&w, m), "шесть часов по BOOTTIME");
    m->opt_full_at = 1;
    offline = 1;
    assert(!auto_one(&w, 0, 1));
    check_owner(m->opt_full_at == 1, "отказ WAN до разведки не переносит срок");
    offline = 0;
    verify_offset -= WB_OPT_FULL_S;
}
static void masque_rotate(void) {
    struct member *m = members;
    m->awg = 0;
    m->mq = (struct wb_mq *)1;
    w.mq = 1;
    m->ok = 1;
    synthetic_mq(&m->reg, 0);
    assert(!wb_reg_save(m->reg_path, &m->reg));
    postlimit = calls + 2;
    job.t.slot = 1;
    job.t.flags = 0;
    fault = 0;
    assert(!rename("cf-1.point", "old.point"));
    act(WB_RESTART);
    assert(!strcmp(result.error, "no_active_config"));
    assert(!rename("old.point", "cf-1.point"));
    act(WB_ROTATE);
    assert(!result.error && ms.connected_ticket && last_cfg.priv[0] != 0 && last_cfg.mark == 123 &&
           !strcmp(last_cfg.v4, "10.0.0.8") && !strcmp(last_cfg.ep, m->ip));
    struct wb_slot intent;
    assert(!wb_slot_start(&intent, dir, m->stem, job.t.id, rev) && !wb_slot_stage(&intent) &&
           !wb_slot_decide(&intent, WB_SWITCHING));
    m->strict = m->recovery = 1;
    recovery_run(&w, m, 1);
    assert(!m->recovery && !holds);
    check_owner(m->geo.enabled && m->geo.verdict == -1, "после replay CONNECT допускает новую строгую проверку");
    puts("PASS MASQUE owner rotates registration, assigned address and P-256 together; verified ticket/traffic");
}
static void choose(void) {
    struct member *m = members;
    struct wb_candidate a = {.ip = "192.0.2.1", .port = 2408, .loss = 0, .rtt = 20, .verdict = WB_ELIGIBLE}, b = a;
    b.port = 500;
    b.rtt = 18;
    w.candidates.n = 2;
    w.candidates.pt[0] = a;
    w.candidates.pt[1] = b;
    w.tol_ms = 10;
    assert(!replacement(&w, m, 1, 0) && replacement(&w, m, 0, 0));
    strcpy(m->bad_ip, b.ip);
    m->bad_port = b.port;
    m->bad_until = mono_s() + 100;
    check_owner(!replacement(&w, m, 0, 0) && mq_point_busy(&w, m, b.ip, b.port), "пауза снятой точки по BOOTTIME");
    verify_offset += 101;
    check_owner(replacement(&w, m, 0, 0) && !mq_point_busy(&w, m, b.ip, b.port), "повтор после паузы точки");
    verify_offset -= 101;
    m->bad_until = 0;
    w.candidates.pt[1].rtt = 2;
    assert(replacement(&w, m, 1, 0));
    w.candidates.n = 3;
    struct wb_candidate *shared = w.candidates.pt + 1, *other = w.candidates.pt + 2;
    strcpy(shared->colo, "FRA");
    strcpy(members[1].colo, "FRA");
    *other = *shared;
    strcpy(other->colo, "AMS");
    other->port = 501;
    assert(replacement(&w, m, 0, 0) == other);
    w.candidates.n = 2;
    assert(replacement(&w, m, 0, 0) == shared);
}
static void repair_rollback(void) {
    struct member *m = members;
    m->strict = 0;
    w.snapshot = tmpfile();
    assert(w.snapshot && fputs("scan snapshot", w.snapshot) >= 0 && !fflush(w.snapshot));
    postlimit = calls + 1;
    for (int i = 0; i < 2; i++) {
        struct wb_work work = job;
        work.t.slot = 1;
        work.t.act = i ? WB_ROTATE : WB_REPICK;
        struct wb_row row = {.slot = 1};
        struct key_switch key = {0};
        fault = 13 + i;
        m->ok = 0;
        repair_traces = 0;
        change_one(&w, m, &work, &row, mono_s() + 420, &key);
        struct wb_slot intent;
        char ep[80];
        check_owner(repair_traces == 1 && row.error && !strcmp(row.error, "geo_unknown") &&
                    !strcmp(row.state, "rolled_back") && row.preserved && !m->recovery && m->ok && !holds &&
                    !strcmp(m->reg.priv, "old") && wb_reg_matches_disk(m->reg_path, &m->reg) &&
                    !wb_conf_endpoint(m->conf_path, ep, sizeof ep) && !strcmp(ep, "192.0.2.7:777") &&
                    wb_slot_read(&intent, dir, m->stem) == 1,
                    i ? "откат ключа и точки при сбое геопроверки" : "геопроверка после эха на 45-й секунде и откат");
    }
    fault = 0;
    m->strict = 1;
    fclose(w.snapshot);
    w.snapshot = NULL;
    assert(!owner_errors && calls == postlimit);
}
static void recovery_repick(void) {
    struct member *m = members + 2;
    struct wb_slot s;
    assert(!wb_slot_start(&s, dir, m->stem, job.t.id, rev) && !wb_slot_stage(&s) &&
           !wb_slot_decide(&s, WB_SWITCHING));
    m->recovery = 1;
    m->ok = 0;
    fault = 3;
    int before = refreshes, staged = staged_refreshes;
    for (unsigned i = 0; i < WB_RECOVERY_REFRESHES; i++)
        assert(auto_one(&w, 2, 0) && m->recovery && m->recovery_ready && !m->ok);
    assert(refreshes - before == WB_RECOVERY_REFRESHES);
    fault = 0;
    assert(!auto_one(&w, 2, 0)); /* после восстановления действует та же пауза */
    fake.up += w.policy.delay;
    /* A failed discovery leaves the intent and opens a manual-action window. */
    assert(auto_one(&w, 2, 0) && m->recovery && wf_wait(&w.fix.slot[2], &fake) == w.policy.delay);
    assert(!auto_one(&w, 2, 0) && refreshes - before == WB_RECOVERY_REFRESHES);
    assert(!wb_slot_read(&s, dir, m->stem) && !strcmp(s.r.id, job.t.id));

    /* Exercise the real fork/exec, with the snapshot on CLOEXEC fd 0. */
    assert(!reset_stale_ports(&w)); /* earlier fault-injection cases can leave the shared cache stale */
    FILE *cache = fopen("warp-ports", "w");
    assert(cache && fputs("853\n", cache) >= 0 && !fclose(cache));
    port_health(&w, m, 0);
    assert(!w.ports_stale && !reset_stale_ports(&w) && !access("warp-ports", F_OK));
    port_health(&w, m, 1);
    port_health(&w, m, 0);
    assert(w.ports_stale);
    close(0);
    w.snapshot = tmpfile();
    assert(w.snapshot && fileno(w.snapshot) == 0 && !fcntl(0, F_SETFD, FD_CLOEXEC));
    assert(fputs("scan snapshot", w.snapshot) >= 0 && !fflush(w.snapshot));
    m->recovery_retry = 0;
    fake.up += w.policy.delay;
    assert(auto_one(&w, 2, 0) && !m->recovery && m->ok && !strcmp(m->ip, "192.0.2.75") && m->port == 987);
    assert(refreshes - before == WB_RECOVERY_REFRESHES && staged_refreshes == staged + 1);
    assert(wb_slot_read(&s, dir, m->stem) == 1);
    struct wb_pair disk, saved = mask_load(&w);
    assert(!wb_conf_pair(m->conf_path, &disk) && disk.mask == 2 && disk.junk == 1);
    assert(m->pair.mask == disk.mask && m->pair.junk == disk.junk && saved.mask == disk.mask && saved.junk == disk.junk);
    assert(!w.ports_stale && access("warp-ports", F_OK) < 0);
    /* После обрыва разведка нашла только текущую пару с прежней маской.
     * Ручной repick не меняется. Автомат должен проверить её ключом члена. */
    m->ok = 0;
    m->transport_down = forbid_post = w.obfs = 1;
    assert(wf_reset(&w.fix.slot[2], &w.policy, &fake, time(NULL), 1));
    fake.up += w.policy.delay;
    assert(!replacement(&w, m, 0, 0));
    assert(auto_one(&w, 2, 0) && m->ok && !unexpected_posts && staged_refreshes == staged + 2);
    forbid_post = w.obfs = 0;
    fclose(w.snapshot);
    w.snapshot = NULL;
    puts("PASS AWG recovery: two failed refreshes, retry gap, closed stdin, stale port cache removed, verified pair persisted");
}
static int probe_fixture(void) {
    struct probe_output out = {.shape = {.pair = {2, 1}, .i1 = "<b 0x112233>"}};
    struct wb_candidate point = {.ip = "192.0.2.75", .port = 987, .verdict = WB_ELIGIBLE, .loss = 0, .rtt = 12};
    char snapshot[20] = "";
    assert(read(0, snapshot, sizeof snapshot) > 0);
    if (!strcmp(snapshot, "priority scan")) {
        int f = open("scan-pid", O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (f >= 0) {
            assert(dprintf(f, "%ld\n", (long)getpid()) > 0 && !close(f));
            for (;;) pause();
        }
        assert(errno == EEXIST); /* the manual rotate can run its own diagnostics */
    }
    assert(access("warp-ports", F_OK) < 0 && errno == ENOENT);
    if (!strcmp(snapshot, "country miss")) {
        out.points.filtered = 4;
        out.points.country_miss = 1;
        point.verdict = WB_REJECTED;
    } else if (!strcmp(snapshot, "country reserve")) {
        strcpy(point.ip, "192.0.2.77");
        strcpy(point.colo, "DME");
        point.ru_fallback = 1;
    } else if (!strcmp(snapshot, "dead key")) {
        strcpy(point.ip, "192.0.2.79");
    } else if (!strcmp(snapshot, "live geo")) {
        strcpy(point.colo, "HEL");
        strcpy(point.cc, "FI");
        strcpy(point.seen, "RU");
        point.warp = 1;
        point.rtt = 1000; /* filtering, not the latency optimizer */
    } else assert(!strcmp(snapshot, "scan snapshot") || !strcmp(snapshot, "priority scan"));
    assert(!wb_candidates_add(&out.points, &point));
    if (write(1, &out, sizeof out) == sizeof out)
        return 0;
    perror("fixture diagnostic send");
    return 1;
}
static void uncertain_switch(void) {
    struct member *m = members + 2;
    const char *why[] = {"откат не запустился", "при откате недоступны счётчики", "эхо прошло без метки времени",
                         "эхо не отправлено", "запрет ротации по расписанию", "первая попытка по расписанию"};
    w.snapshot = tmpfile();
    assert(w.snapshot && fputs("dead key", w.snapshot) >= 0 && !fflush(w.snapshot));
    forbid_post = w.obfs = 1;
    for (int i = 0; i < 6; i++) {
        w.scheduled = i >= 4;
        w.policy.rotate = i == 4 ? 0 : 3;
        w.fix.key[2] = (struct wf_key){0};
        w.fix.slot[2] = (struct wf_state){.dead = 1};
        m->ok = 0;
        m->transport_down = 1;
        m->fails = WB_FAILS;
        last_handshake = unexpected_posts = 0;
        key_fixture = 1;
        fault = i + 7;
        assert(auto_one(&w, 2, 0) && !holds);
        check_owner(!unexpected_posts && !w.fix.key[2].rejected && !w.fix.slot[2].running, why[i]);
        fault = key_fixture = 0;
        if (m->recovery) recovery_one(&w, m);
        assert(!m->recovery);
    }
    fclose(w.snapshot);
    w.snapshot = NULL;
    w.scheduled = forbid_post = w.obfs = 0;
    w.fix.slot[2] = (struct wf_state){0};
    assert(!owner_errors);
}
static void failed_discovery(void) {
    struct member *m = members + 2;
    m->ok = 0;
    m->transport_down = 1;
    forbid_post = 1;
    /* Не удалось запустить процесс разведки. До смены точки и проверки
     * ключа дело не дошло, независимо от формата сохранённого профиля. */
    for (int verified = 1; verified >= 0; verified--) {
        if (verified) strcpy(m->reg.verified, "1");
        else m->reg.verified[0] = 0;
        assert(!wb_reg_save(m->reg_path, &m->reg));
        unexpected_posts = 0;
        w.fix.slot[2] = (struct wf_state){.dead = 1};
        for (int i = 0; i < 3; i++) {
            m->fails = WB_FAILS;
            fake.up += w.policy.delay;
            auto_one(&w, 2, 0);
        }
        check_owner(!unexpected_posts && !w.fix.key[2].rejected,
                    verified ? "сбой разведки не запускает третью ротацию" : "сбой разведки не бракует старый профиль");
    }
    forbid_post = 0;
    m->ok = 1;
    m->transport_down = m->fails = 0;
    assert(!owner_errors);
}
static void resumed_key(void) {
    struct member *m = members + 2;
    struct wb_slot s;
    assert(!wb_slot_start(&s, dir, m->stem, job.t.id, rev) && !wb_slot_stage(&s) &&
           !wb_slot_decide(&s, WB_SWITCHING));
    m->ok = 0;
    m->recovery = m->recovery_ready = m->transport_down = 1;
    struct wf_key *k = &w.fix.key[2];
    *k = (struct wf_key){.rejected = 1, .attempts = WF_KEY_MAX, .anchor = fake};
    strcpy(m->paused, "rate_limited");
    m->retry_at = fake.up + 3600;
    forbid_post = 1;
    unexpected_posts = 0;
    fake.up += WF_KEY_INTERVAL;
    assert(!wf_save(dir, "cf", &w.fix));
    last_handshake = 0;
    auto_one(&w, 2, 0);
    check_owner(m->ok && !m->recovery && !m->paused[0] && !m->retry_at && !unexpected_posts &&
                !wf_load(dir, "cf", &w.fix) && !k->rejected && !k->attempts &&
                wb_slot_read(&s, dir, m->stem) == 1, "старый ключ снова работает во время паузы");
    assert(!owner_errors);
    forbid_post = 0;
}
static void rejected_key_repair(void) {
    struct member *m = members + 2;
    struct wb_slot s;
    m->ok = 0;
    strcpy(m->reg.verified, "1"); /* diagnosis is based on the fresh scout, not this flag */
    assert(!wb_reg_save(m->reg_path, &m->reg));
    assert(!wb_slot_start(&s, dir, m->stem, job.t.id, rev) && !wb_slot_stage(&s) && !wb_slot_decide(&s, WB_SWITCHING));
    m->recovery = 1;
    w.policy.delay = 300;
    w.fix.slot[2] = (struct wf_state){0};
    m->recovery_retry = 0;
    key_fixture = w.obfs = key_reject = 1;
    for (unsigned i = 0; i < WB_RECOVERY_REFRESHES; i++)
        assert(auto_one(&w, 2, 0) && m->recovery && !m->ok);

    w.snapshot = tmpfile();
    assert(w.snapshot && fputs("dead key", w.snapshot) >= 0 && !fflush(w.snapshot));
    int staged = staged_refreshes, old = refreshes;
    for (int attempt = 1; attempt <= 2; attempt++) {
        fake.up += w.policy.delay - 1;
        auto_one(&w, 2, 0);
        assert(staged_refreshes == staged + attempt - 1 && !key_attempts);
        fake.up++;
        assert(auto_one(&w, 2, 0) && m->recovery && !m->ok && !key_attempts);
        assert(staged_refreshes == staged + attempt && refreshes >= old + attempt);
        assert(!wf_load(dir, "cf", &w.fix) && w.fix.slot[2].attempts == attempt && w.fix.key[2].rejected);
    }
    fake.up += w.policy.delay;
    assert(auto_one(&w, 2, 0) && key_attempts == 1 && m->recovery && !m->ok);
    assert(w.fix.slot[2].attempts == 3);
    assert(!strcmp(w.fix.slot[2].result, "rate_limited") && !strcmp(m->paused, "rate_limited"));
    assert(!strcmp(m->reg.priv, "old") && !holds);
    fclose(w.snapshot);
    w.snapshot = NULL; /* retries must not require another scan */
    assert(!wf_load(dir, "cf", &w.fix) && w.fix.key[2].rejected && w.fix.key[2].attempts == 1);
    fake.up += w.policy.delay - 1;
    auto_one(&w, 2, 0);
    assert(key_attempts == 1);
    fake.up++;
    auto_one(&w, 2, 0);
    assert(key_attempts == 1 && !strcmp(m->paused, "rate_limited"));
    fake.up += 4500;
    key_reject = 2;
    offline = 1;
    auto_one(&w, 2, 0);
    check_owner(key_attempts == 1 && w.fix.key[2].attempts == 1 && !strcmp(m->paused, "wan_unavailable"),
                "отказ WAN не тратит попытку ключа");
    offline = 0;
    assert(!owner_errors);
    key_reject = 3;
    auto_one(&w, 2, 0);
    check_owner(key_attempts == 1 && !wf_load(dir, "cf", &w.fix) && w.fix.key[2].attempts == 1 &&
                !w.fix.slot[2].running && !strcmp(m->paused, "busy"), "гонка за бюджет не тратит попытку ключа");
    assert(!owner_errors);
    key_reject = 2;
    assert(auto_one(&w, 2, 0) && key_attempts == 2 && m->recovery);
    assert(!wf_load(dir, "cf", &w.fix) && w.fix.key[2].attempts == 2);
    assert(w.fix.slot[2].attempts == 4);
    fake.up += WB_DAY - 1;
    auto_one(&w, 2, 0);
    assert(key_attempts == 2);
    fake.up++;
    assert(auto_one(&w, 2, 0) && key_attempts == 3 && m->recovery);
    assert(!wf_load(dir, "cf", &w.fix) && w.fix.key[2].attempts == WF_KEY_MAX);
    fake.up += WB_DAY - 1;
    auto_one(&w, 2, 0);
    assert(key_attempts == 3);
    fake.up++;
    key_reject = 0;
    assert(auto_one(&w, 2, 0) && key_attempts == 4 && !m->recovery && m->ok && !holds);
    assert(staged_refreshes == staged + 3 && refreshes > old + 1 && wb_slot_read(&s, dir, m->stem) == 1);
    assert(!strcmp(m->ip, "192.0.2.79") && !strcmp(m->reg.priv, "repaired") && !strcmp(m->reg.verified, "1"));
    assert(!wf_load(dir, "cf", &w.fix) && !w.fix.key[2].rejected && !w.fix.key[2].attempts &&
           !strcmp(w.fix.slot[2].result, "reregistered"));

    key_fixture = w.obfs = 0;
    puts("PASS dead key: fresh scout, failed rollback, same endpoint/pair, durable cooldown/429");
}
static void country_repair(void) {
    struct member *m = members;
    struct og_request q = {.magic = OG_MAGIC, .generation = m->generation};
    strcpy(q.rev, rev);
    strcpy(q.job, job.t.id);
    strcpy(q.member, m->name);
    m->ok = 0;
    m->transport_down = 0;
    withdraw_country_dead(m, &q);
    assert(!withdrawn && !holds); /* ineligible is not evidence that the transport died */
    m->transport_down = 1;
    m->pin_since = time(NULL);
    withdraw_country_dead(m, &q);
    assert(!withdrawn && !holds); /* preserve an explicit pin */
    m->pin_since = 0;
    m->strict = 1;
    job.t.slot = 1;
    w.snapshot = tmpfile();
    assert(w.snapshot && fputs("country miss", w.snapshot) >= 0 && !fflush(w.snapshot));
    act(WB_REPICK);
    assert(result.error && !strcmp(result.error, WB_COUNTRY_MISS));
    assert(withdrawn && m->country_withdrawn && !holds && !strcmp(m->country_reason, WB_COUNTRY_MISS));
    char ep[80];
    assert(!wb_conf_endpoint(m->conf_path, ep, sizeof ep)); /* keep the offline recovery image */
    fclose(w.snapshot);
    m->strict = 0;
    w.snapshot = tmpfile();
    assert(w.snapshot && fputs("country reserve", w.snapshot) >= 0 && !fflush(w.snapshot));
    fallback_trace = 1;
    act(WB_REPICK);
    fallback_trace = 0;
    assert(!result.error && !withdrawn && !m->country_withdrawn && m->ok &&
           !strcmp(m->ip, "192.0.2.77") && !strcmp(m->country_reason, WB_COUNTRY_RESERVE));
    assert(!replacement(&w, m, 0, 0));
    fclose(w.snapshot);
    w.snapshot = NULL;
    puts("PASS WARP country repair: withdraw only a dead unpinned endpoint; fallback can replace it");
}
static void awg_liveness(void) {
    struct member *m = members;
    live_colo = "HEL";
    last_handshake = time(NULL) - 301;
    check_owner(!member_alive(m), "старое рукопожатие, но есть эхо");
    last_handshake = time(NULL);
    echo_mode = 1;
    live_trace_fail = 1;
    check_owner(member_alive(m) == 1 && second_echo == 1, "отвечает только второй адрес");
    echo_mode = 2;
    live_trace_fail = 0;
    check_owner(!member_alive(m), "HTTPS без эха");
    m->strict = 1;
    m->geo.enabled = m->geo.verdict = 1;
    m->geo.sampled = time(NULL);
    check_owner(!member_alive(m) && !m->geo.enabled, "старый допуск при отказе эха");
    m->strict = echo_mode = live_traces = 0;
    last_handshake = 0;
    check_owner(!member_alive(m), "нет первого рукопожатия");
    last_handshake = time(NULL);
    live_traces = 0;
    assert(!owner_errors);
}
static void live_country(void) {
    struct member *m = members;
    assert(m->ok && !m->strict && !m->pin_since && !w.snapshot);
    setenv("STEER_NO_EXIT_TRACE", "1", 1);
    w.xcc_n = 0;
    live_colo = "DME";
    reset_live_geo(m);
    assert(member_alive(m) == 1 && live_traces == 1 && m->verdict == 1 && m->observed_at);

    check_owner(m->country_reason && !strcmp(m->country_reason, WB_COUNTRY_RESERVE),
                "повторное обнаружение резерва без фильтра");
    check_owner(!auto_one(&w, 0, 0), "после выбора резерва выдерживается пауза");
    verify_offset += w.policy.delay;
    w.snapshot = tmpfile();
    assert(w.snapshot && fputs("country miss", w.snapshot) >= 0 && !fflush(w.snapshot));
    check_owner(auto_one(&w, 0, 0) && m->ok && !strcmp(m->ip, "192.0.2.77"),
                "ищем зарубежную точку и сохраняем резерв");
    fclose(w.snapshot);
    w.snapshot = NULL;
    assert(!owner_errors);

    /* A new helper after apply has no live sample/deadline even with the same endpoint. */
    w.xcc_n = 1;
    reset_live_geo(m);
    live_colo = "HEL";
    assert(member_alive(m) == 1 && live_traces == 2 && m->verdict == 1);
    assert(!strcmp(m->observed.cc, "FI") && !strcmp(m->observed.seen, "RU") && !m->country_reason);
    assert(member_alive(m) == 1 && live_traces == 2);
    verify_offset += WB_LIVE_GEO_S;
    live_colo = "DME";
    assert(member_alive(m) == 1 && live_traces == 3 && m->verdict == 0);
    assert(!strcmp(m->country_reason, WB_COUNTRY_RESERVE));
    char *json = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&json, &len);
    assert(f && write_live_json(f, &w, 0) && !fclose(f));
    assert(strstr(json, "\"health\":\"healthy\"") && strstr(json, "\"reason\":\"ru_colo_fallback\"") &&
           strstr(json, "\"colo_country\":\"RU\"") && strstr(json, "\"seen_country\":\"RU\"") &&
           strstr(json, "\"verdict\":\"rejected\"") && !strstr(json, "\"observed_at\":null"));
    free(json);

    int staged = staged_refreshes, before = refreshes;
    m->opt_base_rtt = 37;
    FILE *log = tmpfile();
    int saved = dup(2);
    assert(log && saved >= 0 && dup2(fileno(log), 2) == 2);
    const char *snapshots[] = {"country miss", "country reserve", "live geo", "live geo", "live geo"};
    for (int i = 0; i < 5; i++) {
        w.snapshot = tmpfile();
        assert(w.snapshot && fputs(snapshots[i], w.snapshot) >= 0 && !fflush(w.snapshot));
        m->geo_repick_at = 0;
        fault = i == 2 ? 2 : i == 3 ? 5 : 0; /* rejected colo and missing handshake both roll back */
        assert(auto_one(&w, 0, 0) && m->ok && !holds && !withdrawn);
        assert(staged_refreshes == staged + (i >= 2 ? i - 1 : 0));
        assert(refreshes == before + (i >= 3 ? 2 : i == 2));
        if (i < 4) {
            assert(!strcmp(m->ip, "192.0.2.77") && !strcmp(m->country_reason, WB_COUNTRY_RESERVE));
            assert(!auto_one(&w, 0, 0)); /* no rescan until the next country retry */
        }
        if (i == 2 || i == 3)
            assert(!m->observed_at && member_alive(m) == 1 && m->verdict == 0);
        fclose(w.snapshot);
        w.snapshot = NULL;
    }
    assert(!strcmp(m->ip, "192.0.2.75") && !m->observed_at && !m->country_reason);
    assert(!fflush(stderr) && dup2(saved, 2) == 2);
    close(saved);
    rewind(log);
    char line[1024];
    int reasons = 0;
    while (fgets(line, sizeof line, log))
        reasons += strstr(line, "не проходит фильтр стран") != NULL;
    fclose(log);
    check_owner(reasons == 5, "причина каждого геоподбора в журнале");
    check_owner(m->opt_base_rtt <= 0, "новая точка не наследует задержку старой");
    live_colo = "HEL";
    live_trace_fail = 1;
    assert(member_alive(m) == 1 && !m->observed_at && m->verdict == -1);
    live_trace_fail = 0;
    static char only[][3] = {"DE"};
    w.cc = only;
    w.cc_n = 1;
    assert(member_alive(m) == 1 && m->observed_at && m->verdict == 0 && !m->country_reason);
    reset_live_geo(m);
    live_colo = "DME";
    assert(member_alive(m) == 1 && m->verdict == 0 && !strcmp(m->country_reason, WB_COUNTRY_RESERVE));
    w.cc_n = 0;
    unsetenv("STEER_NO_EXIT_TRACE");
    puts("PASS live WARP geo: ICMP/trace, apply/reset, country vs loc, no-candidate reserve, rollback and verified switch");
}
#ifdef WB_TEST_OFFLINE
static void owner_paths(void) {
    char dir[530] = ".", err[128];
    while (strlen(dir) < 497) strcat(dir, "/.");
    const char doc[] = "{\"members\":[{\"name\":\"cf.1\"}]}";
    struct pkj *out = pkj_parse(doc, strlen(doc), err, sizeof err);
    assert(out);
    struct pk_out po = {.kind = "warp", .output = out, .plugin_state = ".", .etc = dir};
    strcpy(po.tun.name, "cf");
    struct stat st;
    assert(!mkdir("restored", 0700));
    int restored = open("restored", O_RDONLY | O_DIRECTORY);
    struct wf_disk state = {.version = WF_VERSION};
    state.slot[0].attempts = 2;
    assert(restored >= 0 && !wf_save(restored, "cf", &state) && !fchmod(restored, 0755));
    close(restored);
    assert(!symlink("restored", "warp"));
    struct wb bad = {0};
    assert(load(&bad, &po) == 2 && !stat("restored", &st) && (st.st_mode & 0777) == 0755);
    free(bad.m);
    assert(!unlink("warp") && !rename("restored", "warp"));
    for (int pass = 0; pass < 3; pass++) {
        struct wb cfg = {0};
        int rc = load(&cfg, &po);
        if (!pass) {
            assert(!rc);
            int fd = cache_dir(&cfg);
            struct wb_slot slot;
            assert(fd >= 0 && !fstat(fd, &st) && (st.st_mode & 0777) == 0700);
            assert(wb_slot_read(&slot, fd, "cf-1") == 1 && !wf_load(fd, "cf", &cfg.fix));
            assert(cfg.fix.slot[0].attempts == 2);
            close(fd);
            puts("PASS sysupgrade: права каталога WARP, чтение слота и состояния ремонта, отказ по ссылке");
            check_owner(cfg.policy.delay == 300, "пауза ремонта по умолчанию 5 минут");
            check_owner(strstr(cfg.m->conf_path, "/warp/cf-1.conf") && strstr(cfg.m->reg_path, "/warp/cf-1.reg") &&
                        strstr(cfg.scan.reg_path, "/warp/cf-scan.reg"), "полные пути слота и разведки");
        } else check_owner(rc == 2, "отказ при переполнении пути каталога");
        if (cfg.n) pthread_mutex_destroy(&cfg.m->live);
        free(cfg.m);
        if (!pass) strcat(dir, "/././././././././././.");
        else { po.etc = "."; po.plugin_state = dir; }
    }
    pkj_free(out);
}
static void *priority_repair(void *arg) {
    struct wb *w = arg;
    assert(background_enter(w));
    w->background_slot = 1;
    pthread_mutex_lock(&members->live);
    auto_one(w, 0, 0);
    wb_member_done(w, members, 1);
    assert(!strcmp(w->fix.slot[0].result, WB_CANCEL_OWNER) && !w->fix.key[0].rejected);
    background_leave(w);
    return NULL;
}
static int owner_priority(int fd, int switching) {
    assert(dup2(fd, 3) == 3 && !fcntl(3, F_SETFD, FD_CLOEXEC));
    if (fd != 3) close(fd);
    init();
    struct pk_out po = {0};
    strcpy(po.tun.name, "cf");
    w.po = &po;
    w.fix.version = WF_VERSION;
    members->ok = 0;
    if (switching == 2) {
        w.fix.key[0] = (struct wf_key){.rejected = 1, .attempts = WF_KEY_MAX, .anchor = fake};
        strcpy(w.fix.slot[0].result, WB_KEY_REJECTED);
        strcpy(members->paused, WB_KEY_REJECTED);
        assert(!fix_save(&w));
        reset_worker(&w);
        assert(!wf_load(dir, "cf", &w.fix) && !w.fix.key[0].rejected && !w.fix.key[0].attempts);
        assert(wf_key_wait(w.fix.key, &fake) == WF_KEY_INTERVAL && !members->paused[0]);
        assert(!strcmp(w.fix.slot[0].result, WB_KEY_REJECTED) && !calls && !probes);
        return 0;
    }
    members->fails = WB_FAILS;
    w.policy = (struct wf_policy){300, 4, 3};
    w.fix.slot[0].dead = 1;
    w.snapshot = tmpfile();
    assert(w.snapshot && !fcntl(fileno(w.snapshot), F_SETFD, FD_CLOEXEC) &&
           fputs(switching ? "scan snapshot" : "priority scan", w.snapshot) >= 0 && !fflush(w.snapshot));
    priority_fixture = switching ? 2 : 1;
    postlimit = 1;
    pthread_t bg, worker;
    assert(!pthread_create(&bg, NULL, priority_repair, &w));
    assert(!pthread_create(&worker, NULL, reset_worker, &w));
    assert(!pthread_join(bg, NULL) && !pthread_join(worker, NULL));
    assert(calls == 1 && !holds && !strcmp(members->reg.priv, "rotated"));
    assert(!members->recovery && !members->owner_rollback && refreshes == switching);
    struct wb_slot slot;
    assert(wb_slot_read(&slot, dir, members->stem) == 1);
    assert(members->owner_retry >= rotate_provisioned_at + WB_CHECK_S && !members[1].owner_retry);
    members->ok = 0;
    members->fails = WB_FAILS;
    int was = info_calls;
    assert(!auto_one(&w, 0, 0) && info_calls == was);
    wb_state_write(&w, NULL);
    return 0;
}
#endif
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "warp-diagnostic"))
        return probe_fixture();
#ifdef WB_TEST_OFFLINE
    if (argc == 4 && !strcmp(argv[1], "--owner-priority"))
        return owner_priority(atoi(argv[2]), !strcmp(argv[3], "reset") ? 2 : !strcmp(argv[3], "switch"));
#endif
#ifdef WB_TEST_OFFLINE
    owner_paths();
    assert(!owner_errors);
#endif
    init();
    competing_registration();
    struct wb_reg boot = {.priv = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                         .peer_pub = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", .v4 = "192.0.2.9"};
    assert(!wb_reg_save("./bootstrap.reg", &boot) && !wb_reg_boot_load("./bootstrap.reg", &boot, 1));
    assert(!chmod("./bootstrap.reg", 0644) && wb_reg_boot_load("./bootstrap.reg", &boot, 1) < 0);
    assert(!chmod("./bootstrap.reg", 0600) && !wb_reg_boot_load("./bootstrap.reg", &boot, 1));
    assert(!wb_reg_save("./duplicate.reg", &boot));
    assert(!identity_free(&w, "./bootstrap.reg", &boot));
    assert(!unlink("./duplicate.reg") && !unlink("./bootstrap.reg"));
    assert(wb_reg_boot_load("./bootstrap.reg", &boot, 1) == 1 && !strcmp(boot.v4, "172.16.0.3"));
    assert(wb_reg_boot_load("./bootstrap.reg", &boot, 0) < 0 && !*boot.priv);
    struct wb_reg partial = {.priv = "same"};
    assert(!wb_reg_save("other.pending", &partial));
    assert(!identity_free(&w, w.scan.reg_path, &partial));
    assert(!unlink("other.pending") && identity_free(&w, w.scan.reg_path, &partial));
    /* Слот всё ещё работает из .conf, но его .reg потерян. */
    struct wb_conf orphan = {.reg = &foreign, .endpoint = "192.0.2.9:500", .addr = 1};
    assert(!wb_conf_write("other-1.conf", &orphan));
    assert(!identity_free(&w, w.scan.reg_path, &foreign));
    /* После смены маски строка ключа идёт за длинной I1. */
    struct wb_slot reshaped;
    struct wb_shape shape = {0};
    const char *mask;
    assert(wb_mask(0, shape.i1, sizeof shape.i1, &mask));
    struct wb_endpoint ep = {.ip = "192.0.2.9", .port = 500};
    assert(!wb_slot_start(&reshaped, dir, "other-1", job.t.id, rev));
    assert(!wb_image_peer(&reshaped.r.next, &ep, NULL, &shape));
    assert(!wb_slot_stage(&reshaped) && !wb_slot_decide(&reshaped, WB_SWITCHING));
    assert(!wb_slot_decide(&reshaped, WB_COMMITTED) && !wb_slot_publish(&reshaped) && !wb_slot_retire(&reshaped));
    assert(!identity_free(&w, w.scan.reg_path, &foreign));
    assert(!unlink("other-1.conf") && identity_free(&w, w.scan.reg_path, &foreign));
    FILE *old_mask = fopen("mask", "w");
    assert(old_mask && fputs("5\n", old_mask) >= 0 && !fclose(old_mask));
    struct wb_pair old_pair = mask_load(&w);
    assert(old_pair.mask == 5 && old_pair.junk == 0);
    assert(!unlink("mask"));
    choose();
    struct member bootstrap = {.owner = &w, .reg_path = "./bootstrap.reg"};
    assert(member_reg(&bootstrap) && bootstrap_calls == 1);
    verify_offset += WB_REG_RETRY_S - 1;
    assert(member_reg(&bootstrap) && bootstrap_calls == 1);
    verify_offset += 2;
    check_owner(member_reg(&bootstrap) && bootstrap_calls == 2, "повтор регистрации по BOOTTIME");
    verify_offset -= WB_REG_RETRY_S + 1;
    assert(!owner_errors);
    deny = 1;
    job.t.flags = WB_PIN_REQUEST;
    act(WB_APPLY);
    assert(!strcmp(result.error, "stale_candidate"));
    int original_probes = probes;
    assert(!rename("cf-1.reg", "backup.reg"));
    act(WB_RESTART);
    assert(!strcmp(result.error, "no_active_config") && probes == original_probes && !calls);
    assert(!rename("backup.reg", "cf-1.reg"));
    /* Compare a plausible-but-old same-second handshake, independently of ACK. */
    last_handshake = time(NULL);
    struct proof old = {.idx = 43, .previous_hs = last_handshake, .start = last_handshake};
    assert(!current_proof(members, &old));
    for (int staged = 0; staged < 2; staged++) {
        char *tmp = staged ? "cf-1.conf.next.tmp" : "cf-1.intent.tmp";
        assert(!mkdir(tmp, 0700));
        token();
        act(WB_APPLY);
        assert(!strcmp(result.error, "io_error") && members->recovery == staged && members->ok == !staged &&
               probes == original_probes && !strcmp(members->ip, "192.0.2.1"));
        assert((access("cf-1.intent", F_OK) == 0) == staged && !rmdir(tmp));
    }
    recovery_one(&w, members);
    assert(!members->recovery && info_calls == 1 && members->ok);
    w.candidate_shape = (struct wb_shape){.pair = {1, 2}, .i1 = "<b 0xdead>"};
    for (fault = 1; fault <= 3; fault++) {
        token();
        act(WB_APPLY);
        assert(result.error);
        if (fault < 3) {
            assert(!strcmp(result.state, "rolled_back") && result.preserved == 1 && !members->pin_since);
            struct wb_pair disk;
            assert(!wb_conf_pair(members->conf_path, &disk) && disk.mask == 0 && disk.junk == 0 &&
                   access("mask", F_OK) < 0);
        } else {
            assert(!strcmp(result.error, "rollback_failed") && members->recovery);
        }
    }
    memset(&w.candidate_shape, 0, sizeof w.candidate_shape);
    fault = 0;
    recovery_one(&w, members);
    assert(!members->recovery && info_calls == 2);
    token();
    fault = 4;
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        act(WB_APPLY);
        _exit(9);
    }
    int st;
    assert(waitpid(pid, &st, 0) == pid && WEXITSTATUS(st) == 77);
    members->recovery = 1;
    fault = 0;
    recovery_one(&w, members);
    assert(!members->recovery && !strcmp(members->ip, "192.0.2.1"));
    token();
    act(WB_APPLY);
    assert(!result.error && members->pin_since && !strcmp(members->ip, "192.0.2.7"));
    act(WB_APPLY);
    assert(!strcmp(result.error, "stale_candidate"));
    members->pin_since = 0;
    assert(!saved_point(&w, members, dir) && members->pin_since);
    act(WB_REPICK);
    assert(!strcmp(result.error, "pinned"));
    int p = probes;
    act(WB_UNPIN);
    assert(!result.error && !members->pin_since && p == probes);
    act(WB_UNPIN);
    assert(!strcmp(result.state, "unchanged"));
    act(WB_RESTART);
    assert(!result.error && probes > p && !calls);
    offline = 1;
    act(WB_ROTATE);
    assert(!strcmp(result.error, "wan_unavailable") && !calls);
    offline = 0;
    deny = 0;
    postlimit = 1;
    job.t.selected = 1;
    job.t.slot = 0;
    job.t.act = WB_ROTATE;
    run_mutation(&w, &job);
    assert(calls == 2 && !strcmp(members[1].reg.priv, "rotated") && !strcmp(members[0].reg.priv, "old") &&
           !strcmp(members[2].reg.priv, "old"));
    char name[100];
    snprintf(name, sizeof name, ":result-cf@%s", job.t.id);
    FILE *f = fopen(name, "r");
    char buf[4096];
    assert(f && fgets(buf, sizeof buf, f));
    fclose(f);
    assert(strstr(buf, "\"state\":\"partial\"") && strstr(buf, "\"member\":1,\"state\":\"skipped\""));
    assert(strstr(buf, "\"retry_after_s\":4500") && strstr(buf, "\"code\":\"rate_limited\"") &&
           strstr(buf, "\"message\":\"rate_limited: api.cloudflareclient.com: 403; edge-client-api.vercel.app: 429\""));
    scheduler();
    optimization();
    repair_rollback();
    recovery_repick();
    failed_discovery();
    uncertain_switch();
    resumed_key();
    rejected_key_repair();
    country_repair();
    awg_liveness();
    live_country();
    masque_rotate();
    struct wb_slot pending;
    assert(!wb_slot_start(&pending, dir, members->stem, job.t.id, rev) && !wb_slot_stage(&pending) &&
           !wb_slot_decide(&pending, WB_SWITCHING));
    members->recovery = 1;
    fault = 6;
    recovery_one(&w, members);
    assert(!holds && wb_slot_read(&pending, dir, members->stem) == 1);
    check_owner(!members->recovery && !members->ok, "утрата ответа RELEASE после удаления intent");
    assert(!owner_errors);
    puts("PASS owner transaction: slot bind, netlink/geo rollback, interrupted switch/replay, pin/unpin/restart, WAN "
         "gate and partial rotate all");
}
