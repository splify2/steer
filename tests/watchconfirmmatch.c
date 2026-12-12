/* Проверка UTF-8 на границе событий supd и ограниченной диагностики. */
#include "watchd.h"
#include "daemon.h"
#include "fostate.h"
#include "loop.h"
#include "platform.h"
#include "helpers.h"
#include "state.h"
#include "plugin.h"
#include "unit.h"
#include "jsonr.h"
#include <string.h>

void supd_fixture_event(struct steerd *, struct helper *, const char *line);

static struct helper h = { .cmd = "fixture", .name = "a", .st.running = 1 };
struct watchd *watchd_fixture(int on, int hold, int running);
static long delay;
static int arms;
void __wrap_loop_timer_set(struct loop_timer *t, int64_t ms) {
    (void)t;
    delay = ms;
    arms++;
}
static struct kind_ops owned = { .caps = KC_ENGINE_OWNED };
static struct output out = { .name = "a", .kind = &owned };
static struct spec spec = { .out = &out, .out_n = 1 };
static struct steerd d;
static void reset(int on, int hold, int running) {
    d = (struct steerd){ .sp = &spec, .have = 1, .watch = watchd_fixture(on, hold, running) };
    h = (struct helper){ .cmd = "fixture", .name = "a", .st.running = 1 };
    delay = -1;
    arms = 0;
}
#define UP   "{\"ev\":\"up\",\"watch\":1}"
#define DOWN "{\"ev\":\"down\"}"

static void event(const char *line) { supd_fixture_event(&d, &h, line); }

static void retired(void) {
    for (int i = 0; i < 3; i++) {
        reset(1, 0, 0);
        h.gone = i == 0;
        h.restart = i == 1;
        if (i == 2) h.reselect_until_ms = -1;
        event(UP);
        check("запоздалый up уходящего процесса не поднимает выход", 1,
              !h.st.known && !h.st.up && !arms);
    }
}

static void hello_args(void) {
    for (int i = 0; i < 2; i++) {
        reset(1, 0, 0);
        strcpy(h.plugin, "vless");
        char line[256];
        snprintf(line, sizeof(line), "{\"ev\":\"hello\",%s\"%s\":\"%090d\"}",
                 i ? "\"api\":\"" STEER_API_VERSION "\"," : "", i ? "mod" : "api", 0);
        event(line);
        struct js j = { h.st.why_args };
        struct err e = {0};
        check("длинное поле hello: аргументы отказа остаются JSON", 1,
              h.rejected && strstr(h.st.why_args, "0\",\"2\":") && !js_skip(&j, &e) && !*j.p && strstr(h.st.why_args, "\"plugin\""));
    }
}

static void why_text(void) {
    /* A valid reason must stay valid at the fixed-size boundaries in ctl. */
    char text[241], line[300];
    for (size_t i = 0; i < sizeof text - 1; i += 2) memcpy(text + i, "с", 2);
    text[sizeof text - 1] = 0;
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
}

int main(void) {
    plat_select("openwrt");
    why_text();
    pool_device();
    retired();
    hello_args();
    return unit_done("watchconfirmmatch");
}
