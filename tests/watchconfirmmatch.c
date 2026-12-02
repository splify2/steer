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
#include <string.h>

void supd_fixture_event(struct steerd *, struct helper *, const char *line);

static struct helper h = { .cmd = "fixture", .name = "a", .st.running = 1 };
static struct steerd d;
static void event(const char *line) { supd_fixture_event(&d, &h, line); }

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

int main(void) {
    plat_select("openwrt");
    why_text();
    return unit_done("watchconfirmmatch");
}
