#define _GNU_SOURCE
#include "wbreg.h"
#include "wbslot.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static struct wb_slot s;
static const char id[] = "0123456789abcdef0123456789abcdef";
static void putfile(int d, const char *name, const char *v) {
    int f = openat(d, name, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    assert(f >= 0 && write(f, v, strlen(v)) == (ssize_t)strlen(v));
    close(f);
}
static void expect(int d, const char *name, const char *v) {
    int f = openat(d, name, O_RDONLY);
    if (!v) {
        assert(f < 0);
        return;
    }
    char b[64] = {0};
    assert(f >= 0 && read(f, b, sizeof(b) - 1) == (ssize_t)strlen(v) && !strcmp(b, v));
    close(f);
}
int main(void) {
    char tmp[] = "/tmp/warp-slot-XXXXXX";
    assert(mkdtemp(tmp));
    int d = open(tmp, O_RDONLY | O_DIRECTORY);
    assert(d >= 0);
    putfile(d, "cf-2.reg", "untouched");
    for (int crash = 0; crash <= 5; crash++) {
        putfile(d, "cf-1.reg", "old key");
        putfile(d, "cf-1.conf", "old mask");
        unlinkat(d, "cf-1.pin", 0);
        pid_t p = fork();
        assert(p >= 0);
        if (!p) {
            assert(!wb_slot_start(&s, d, "cf-1", id, id));
            assert(!wb_slot_put(&s.r.next, WB_REGFILE, "new key", 7) &&
                   !wb_slot_put(&s.r.next, WB_CONF, "new mask", 8) && !wb_slot_put(&s.r.next, WB_PIN, "pin", 3));
            if (!crash)
                _exit(0);
            assert(!wb_slot_stage(&s));
            if (crash == 1)
                _exit(0);
            assert(!wb_slot_decide(&s, WB_SWITCHING));
            if (crash == 2)
                _exit(0);
            assert(!wb_slot_decide(&s, WB_COMMITTED));
            if (crash == 3)
                _exit(0);
            putfile(d, "cf-1.reg", "new key");
            if (crash == 4)
                _exit(0);
            assert(!wb_slot_publish(&s));
            _exit(0);
        }
        int status;
        assert(waitpid(p, &status, 0) == p && WIFEXITED(status) && !WEXITSTATUS(status));
        int rc = wb_slot_read(&s, d, "cf-1");
        if (crash) {
            assert(!rc && !wb_slot_publish(&s) && !wb_slot_publish(&s) && !wb_slot_retire(&s));
        } else
            assert(rc == 1);
        expect(d, "cf-1.reg", crash >= 3 ? "new key" : "old key");
        expect(d, "cf-1.conf", crash >= 3 ? "new mask" : "old mask");
        expect(d, "cf-1.pin", crash >= 3 ? "pin" : NULL);
        expect(d, "cf-2.reg", "untouched");
    }
    /* A replacement after recovery must not roll a COMMITTED decision back
     * to the earlier key, even if the second switch also loses power. */
    const char repick[] = "fedcba9876543210fedcba9876543210";
    assert(!wb_slot_start(&s, d, "cf-1", id, id) && !wb_slot_put(&s.r.next, WB_CONF, "silent", 6) &&
           !wb_slot_stage(&s) && !wb_slot_decide(&s, WB_SWITCHING) && !wb_slot_decide(&s, WB_COMMITTED));
    assert(!wb_slot_publish(&s));
    assert(!wb_slot_rebase(&s, d, "cf-1", repick, id) && s.r.phase == 0);
    static struct wb_slot previous;
    assert(!wb_slot_read(&previous, d, "cf-1") && previous.r.phase == WB_COMMITTED && !strcmp(previous.r.id, id));
    assert(!wb_slot_put(&s.r.next, WB_CONF, "next", 4) && !wb_slot_stage(&s) && !wb_slot_decide(&s, WB_SWITCHING));
    assert(!wb_slot_read(&s, d, "cf-1") && !strcmp(s.r.id, repick) && !wb_slot_publish(&s) && !wb_slot_retire(&s));
    expect(d, "cf-1.conf", "silent");
    struct wb_endpoint ep = {.ip = "2001:db8::2", .port = 777, .since = 88}, back = {0};
    assert(!wb_point_set(d, "cf-1", 1, &ep) && !wb_point_get(d, "cf-1", 1, &back));
    assert(!strcmp(back.ip, ep.ip) && back.port == 777 && back.since == 88);
    assert(!wb_point_set(d, "cf-1", 1, NULL) && wb_point_get(d, "cf-1", 1, &back) == 1);
    const char conf[] =
        "PrivateKey = old\nAddress = old\nI1 = preserve\nPublicKey = peer\nEndpoint = ip:77\nAllowedIPs = 0.0.0.0/0\n";
    struct wb_reg new = {.priv = "new", .peer_pub = "public", .v4 = "10.8.0.2"};
    assert(!wb_slot_put(&s.r.next, WB_CONF, conf, strlen(conf)) && !wb_image_peer(&s.r.next, &ep, &new, NULL));
    size_t size;
    const char *raw = wb_slot_get(&s.r.next, WB_CONF, &size);
    assert(memmem(raw, size, "I1 = preserve", 13) && memmem(raw, size, "[2001:db8::2]:777", 17) &&
           memmem(raw, size, "PrivateKey = new", 16));
    assert(!symlinkat("cf-2.reg", d, "cf-1.intent"));
    assert(wb_slot_read(&s, d, "cf-1") == -1);
    assert(wb_slot_start(&s, d, "../x", id, id) < 0);
    for (int i = 0; i < 5; i++) {
        const char *f[] = {"cf-1.intent", "cf-1.conf", "cf-1.pin", "cf-1.reg", "cf-2.reg"};
        unlinkat(d, f[i], 0);
    }
    close(d);
    rmdir(tmp);
    puts("slot: crash at stage/switch/decision/mixed publication; complete old or new set, no neighbour change OK");
}
