#define _GNU_SOURCE
#include "wbfix.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    for (int k = 0; k < 3; k++) {
        struct wf_disk disk = {.version = 1}, load;
        struct wf_state *s = disk.slot;
        struct wf_policy p = {.delay = (int[]){1800, 3600, 10800}[k], .max = 4, .rotate = 3};
        struct wb_clock c = {.boot = "old", .up = 800};
        int streak = 0;
        assert(wf_observe(s, &p, &c, 100000, 0, &streak));
        assert(!wf_start(s, &p, &c));
        for (int a = 1; a <= 4; a++) {
            c.up += p.delay - 1;
            assert(wf_wait(s, &c) == 1 && !wf_start(s, &p, &c));
            c.up++;
            assert(wf_start(s, &p, &c) == a);
            assert(!wf_start(s, &p, &c));
            s->running = 0;
            wf_event(&disk, 1, 100000 - a, "verify_timeout");
        }
        c.up += 2 * p.delay;
        assert(!wf_start(s, &p, &c));
        assert(!wf_observe(s, &p, &c, 500, 1, &streak));
        assert(wf_observe(s, &p, &c, 500, 1, &streak) && !s->dead && !s->attempts);
        strcpy(s->result, "rate_limited");
        assert(wf_reset(s, &p, &c, 501, 1) && !strcmp(s->result, "rate_limited"));
        strcpy(c.boot, "new");
        c.up = 20;
        assert(wf_wait(s, &c) == p.delay - 20);
        for (int i = 0; i < 23; i++)
            wf_event(&disk, 1, 60 + i, "test");
        assert(disk.events == 20 && disk.log[19].at == 63);
        char path[] = "/tmp/wfix-XXXXXX";
        assert(mkdtemp(path));
        int dir = open(path, O_DIRECTORY);
        assert(!wf_save(dir, "cf", &disk) && !wf_load(dir, "cf", &load) && !memcmp(&load, &disk, sizeof disk));
        assert(wf_save(dir, "../cf", &disk) < 0);
        unlinkat(dir, "cf.wfix", 0);
        close(dir);
        rmdir(path);
    }
    puts("PASS wfix: 30/60/180, start spacing, exhaustion, two healthy, reboot/clock, reset and durable ring");
}
