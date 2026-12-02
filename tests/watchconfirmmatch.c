/* Срок следующего прохода по настоящим событиям supd; без часов, netlink и процессов. */
#include "watchd.h"
#include "daemon.h"
#include "fostate.h"
#include "loop.h"
#include "platform.h"
#include "helpers.h"
#include "state.h"
#include "plugin.h"
#include "unit.h"

struct watchd *watchd_fixture(struct steerd *, int on, int hold, int running);
void watchd_fixture_done(struct watchd *, int res);
void supd_fixture_event(struct steerd *, struct helper *, const char *line);

static long delay;
static int arms;
void __wrap_loop_timer_set(struct loop_timer *t, long ms) {
    (void)t;
    delay = ms;
    arms++;
}

static struct helper h;
static struct kind_ops owned = { .caps = KC_ENGINE_OWNED };
static struct plugin_kind events = { .health_events = 1 };
static struct output out = { .name = "a", .kind = &owned };
static struct spec sp = { .out = &out, .out_n = 1 };
static struct steerd d = { .sp = &sp, .have = 1 };

static void reset(int on, int hold, int running) {
    d.watch = watchd_fixture(&d, on, hold, running);
    h = (struct helper){ .cmd = "fixture", .name = "a", .st.running = 1 };
    delay = -1;
    arms = 0;
}

#define UP    "{\"ev\":\"up\",\"watch\":1}"
#define DOWN  "{\"ev\":\"down\"}"
#define TUN   "{\"ev\":\"up\",\"watch\":0,\"dev\":\"tun0\"}"
static void event(const char *line) { supd_fixture_event(&d, &h, line); }

static void why_text(void) {
    /* A valid reason must stay valid at the fixed-size boundaries in ctl. */
    char text[241], line[300];
    for (size_t i = 0; i < sizeof text - 1; i += 2) memcpy(text + i, "с", 2);
    text[sizeof text - 1] = 0;
    reset(1, 0, 0);
    snprintf(line, sizeof line, "{\"ev\":\"down\",\"why\":\"%s\"}", text);
    event(line);
    text[(sizeof h.st.why - 1) & ~(size_t)1] = 0;
    check_str("stored down reason ends on a complete scalar", text, h.st.why);
    event("{\"ev\":\"down\",\"why\":\"до\\u00ffпосле\"}");
    check_str("invalid legacy byte is visible in ctl without breaking UTF-8", "до�после", h.st.why);

    char buf[16];
    for (size_t cap = 3; cap <= 7; cap++) {
        steerd_json_str(buf, cap, "🚀");
        check_str("bounded JSON never writes part of a four-byte scalar", cap == 7 ? "\"🚀\"" : "\"\"", buf);
    }
    steerd_json_str(buf, sizeof buf, "x\xff\n");
    check_str("invalid text byte and escaped newline stay inside one JSON string", "\"x�\\n\"", buf);
}

/* A present device is neither a failed probe nor a health verdict. In particular,
 * DOWN retains the watch value of the last UP; it does not set watch itself. */
static void pool_device(void) {
    reset(1, 0, 0);
    strcpy(h.plugin, "vless");
    h.hello = 1;
    h.gone = 1;
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    h.gone = 0;
    h.restart = 1;
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    h.restart = 0;
    event("{\"ev\":\"pool-device\",\"dev\":\"\"}");
    strcpy(h.plugin, "other");
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    check("retired helpers, empty device and unrelated kinds cannot claim a pool device", 1,
          !h.picks && !h.st.known && !arms);
    strcpy(h.plugin, "vless");
    event("{\"ev\":\"pool-device\",\"dev\":\"tun0\"}");
    check("pool device: no health, no wake", 1,
          h.picks && !h.st.known && !h.st.up && !h.st.watch && !arms);
    event(DOWN);
    check("initial confirmed failure is not loss of a watched UP", 1,
          h.st.known && !h.st.up && !h.st.watch && h.st.said_down && delay == 0);
    event(UP);
    check("first proven UP assumes watch", 1, h.st.up && h.st.watch && !h.st.said_down);
    event(DOWN);
    check("subsequent DOWN retains watch", 1, !h.st.up && h.st.watch && h.st.said_down);
    event(UP);
    check("recovery clears said_down", 1, h.st.up && h.st.watch && !h.st.said_down);
    watchd_fixture_done(d.watch, 0);
}

int main(void) {
    plat_select("openwrt");
    pool_device();
    why_text();
    reset(1, 0, 0);
    event(TUN);
    check("watch=0: device alone needs settle and a probe", WATCH_SETTLE_S * 1000, delay);
    event(UP);
    check("same device, now confirmed: expedite settle", 0, delay);
    event(DOWN);
    event(UP);
    watchd_spec_changed(d.watch);
    check("health burst and topology do not rearm the immediate timer", 2, arms);
    check("topology cannot postpone health", 0, delay);

    reset(1, 0, 0);
    event(DOWN);
    check("explicit failure before the first up is definitive", 0, delay);
    reset(1, 0, 0);
    h.st.known = h.st.watch = h.st.up = 1;
    event(UP);
    check("no new pass for unchanged confirmed up", 0, arms);
    event(DOWN);
    check("loss after a watched up", 0, delay);
    reset(1, 0, 0);
    h.st.known = h.st.said_down = 1;
    event(DOWN);
    check("no new pass for unchanged down", 0, arms);

    reset(1, 0, 0);
    owned.plugin = out.plg.pk = &events;
    event("{\"ev\":\"up\"}");
    check("health: events handshake is confirmed even without watch", 0, delay);
    owned.plugin = out.plg.pk = NULL;
    reset(1, 0, 0);
    h.service = 1;
    event("{\"ev\":\"ready\"}"); event(UP); event(DOWN);
    check("service with same name cannot wake watcher", 0, arms);
    h.service = 0;
    owned.caps = 0;
    event(UP); event(DOWN);
    check("non-owner helper cannot wake watcher", 0, arms);
    owned.caps = KC_ENGINE_OWNED;
    reset(1, 0, 0);
    event("{\"ev\":\"node\",\"n\":1,\"total\":3}");
    event("{\"ev\":\"health\",\"dc\":2}");
    check("node selection and per-path health are not output health", 0, arms);
    h.gone = 1;
    event(UP); event(DOWN);
    check("verdict of removed helper is ignored", 0, arms);
    reset(1, 0, 0);
    strcpy(h.plugin, "fixture");
    event(UP);  /* вместо обязательного hello */
    check("rejected owner is known down", 0, delay);
    reset(1, 0, 0);
    h.restart = 1;
    event(DOWN);
    check("planned restart still settles", WATCH_SETTLE_S * 1000, delay);

    reset(1, 0, 1);
    watchd_spec_changed(d.watch);
    event(UP); event(DOWN); event(UP);
    watchd_spec_changed(d.watch);
    check("leave running pass and probes alone", 0, arms);
    watchd_fixture_done(d.watch, FO_PASS_REVIVE | FO_PASS_RETRY);
    check("confirmed follow-up wins over topology and deferred revive", 0, delay);
    check("exactly one follow-up scheduled", 1, arms);
    reset(1, 0, 1);
    watchd_spec_changed(d.watch);
    watchd_fixture_done(d.watch, 0);
    check("topology alone during a pass still settles", WATCH_SETTLE_S * 1000, delay);
    reset(1, 0, 1);
    watchd_fixture_done(d.watch, FO_PASS_RETRY);
    check("doubt alone keeps its retry interval", WATCH_RETRY_S * 1000, delay);
    reset(0, 0, 0);
    event(UP); event(DOWN);
    check("disabled watcher stays asleep", 0, arms);
    reset(1, 0, 0);
    watchd_stop(d.watch);
    event(UP); event(DOWN);
    check("no late wake after shutdown", 0, arms);
    reset(1, 1, 0);
    event(DOWN); event(UP); watchd_spec_changed(d.watch);
    check("no timer during startup hold", 0, arms);
    watchd_release(d.watch);
    check("startup release still schedules first pass", 0, delay);
    return unit_done("watchconfirmmatch");
}
