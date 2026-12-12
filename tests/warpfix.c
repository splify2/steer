#define _GNU_SOURCE
#include "wbfix.h"
#include <assert.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    for (int k = 0; k < 3; k++) {
        struct wf_disk disk = {.version = WF_VERSION}, load;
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
        for (int repeat = 0; repeat < 2; repeat++) {
            c.up += WB_DAY - 1;
            assert(!wf_start(s, &p, &c) && wf_wait(s, &c) == 1);
            c.up++;
            assert(wf_start(s, &p, &c) == 4 && s->attempts == 4);
            s->running = 0;
        }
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
        struct wf_state saved = *s;
        s->attempts = 4;
        s->wait = WB_DAY;
        assert(!wf_save(dir, "cf", &disk) && !wf_load(dir, "cf", &load));
        *s = saved;
        assert(!wf_save(dir, "cf", &disk) && !wf_load(dir, "cf", &load) && !memcmp(&load, &disk, sizeof disk));
        assert(wf_save(dir, "../cf", &disk) < 0);
        if (!k) {
            int fd = openat(dir, "v1.wfix", O_CREAT | O_WRONLY, 0600);
            disk.version = 1;
            size_t n = offsetof(struct wf_disk, key);
            assert(fd >= 0 && write(fd, &disk, n) == (ssize_t)n && !close(fd));
            assert(!wf_load(dir, "v1", &load) && load.version == WF_VERSION);
            assert(!memcmp(disk.slot, load.slot, sizeof disk.slot) && !load.key[0].rejected);
            assert(!unlinkat(dir, "v1.wfix", 0));

            struct wf_key *key = load.key;
            key->rejected = 1;
            c.up = 1000;
            assert(wf_key_start(key, &c) == 1);
            assert(!wf_save(dir, "cf", &load) && !wf_load(dir, "cf", &load));
            strcpy(c.boot, "rebooted");
            c.up = WF_KEY_INTERVAL - 1;
            assert(wf_key_wait(key, &c) == 1 && !wf_key_start(key, &c));
            c.up++;
            assert(wf_key_start(key, &c) == 2);
            c.up += WF_KEY_INTERVAL;
            assert(wf_key_start(key, &c) == WF_KEY_MAX);
            assert(!wf_save(dir, "cf", &load) && !wf_load(dir, "cf", &load));
            c.up += WF_KEY_INTERVAL;
            assert(!wf_key_start(key, &c));
            c.up += WB_DAY - WF_KEY_INTERVAL - 1;
            assert(wf_key_wait(key, &c) == 1 && !wf_key_start(key, &c));
            c.up++;
            assert(wf_key_start(key, &c) && key->attempts == WF_KEY_MAX);
            assert(!wf_save(dir, "cf", &load) && !wf_load(dir, "cf", &load));
            strcpy(c.boot, "again");
            c.up = WB_DAY - 1;
            assert(wf_key_wait(key, &c) == 1 && !wf_key_start(key, &c));
            c.up++;
            assert(wf_key_start(key, &c) && wf_key_clear(key));
            c.up += WF_KEY_INTERVAL;
            key->rejected = 1;
            assert(wf_key_start(key, &c) == 1 && wf_key_clear(key));
            key->rejected = 1;
            assert(wf_key_wait(key, &c) == WF_KEY_INTERVAL && !wf_key_start(key, &c));
        }
        unlinkat(dir, "cf.wfix", 0);
        close(dir);
        rmdir(path);
    }
    puts("PASS wfix: 30/60/180, start spacing, exhaustion, two healthy, reboot/clock, reset and durable ring, v1 migration and key retry cap");
}
