/* SPDX-License-Identifier: GPL-3.0-only
 * Linux pair. Management and LAN run in separate processes of one signed
 * executable. The LAN process owns the Linux compiler, watcher and resolver.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "../provider/loopback_host.h"
#include "../spec/legacy.h"
#include "ctl.h"
#include "daemon.h"
#include "err.h"
#include "platform.h"
#include "registry.h"
#include "spec.h"

int dnsd_main(int, char **, int (*)(pid_t));
int dnsd_retire_orphan(pid_t);

static int separate(const char *self, const char *init) {
    struct stat a, b;
    return !stat(self, &a) && !stat(init, &b) &&
           (a.st_dev != b.st_dev || a.st_ino != b.st_ino);
}

/* A4 supplies the private canonical document for comparison, never a stream
 * policy. Only the linked Linux compiler below may install the packet rules. */
static int inspect(const char *path, int emit) {
    struct err error = {0};
    struct steer_spec_plan *plan = steer_spec_load_legacy(path, &error);
    if (!plan) return 65;
    struct steer_spec_summary s = steer_spec_summary(plan);
    struct steer_spec_requirement_view req;
    int ok = s.syntax_valid && s.topology_valid && s.nodes && s.requirements == 1 &&
             steer_spec_requirement(plan, 0, &req) && !strcmp(req.name, "core.adapter.legacy_v2");
    for (uint32_t i = 0; ok && i < s.nodes; ++i) {
        struct steer_spec_node_view n;
        ok = steer_spec_node(plan, i, &n) && n.kind == STEER_SPEC_OUTBOUND &&
             n.flows == STEER_SPEC_FLOW_DEVICE &&
             (!strcmp(n.type, "direct") || !strcmp(n.type, "block") ||
              !strcmp(n.type, "interface") || !strcmp(n.type, "group") ||
              !strcmp(n.type, "tunnel"));
    }
    if (ok && emit) {
        size_t length;
        const char *doc = steer_spec_document(plan, &length);
        ok = doc && fwrite(doc, 1, length, stdout) == length && !fflush(stdout);
    }
    steer_spec_destroy(plan);
    return ok ? 0 : 65;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *cmd = argv[1];
    if (!strcmp(cmd, "--lan-plan") && argc == 3) return inspect(argv[2], 1);
    if (!strcmp(cmd, "--lan-registry") && argc == 4) {
        /* Reserve the same marks before apply can change kernel state. A
         * simultaneous crash may precede the daemon's registry_publish. */
        static struct spec model;
        struct err error = {0};
        steer_set_state_dir(argv[3]);
        steer_set_keep_dir_of(argv[2]);
        if (load_spec(argv[2], &model, &error) || registry_plan(&model, &error)) return 65;
        char *registry = registry_render(&model, &error);
        int ok = registry && fputs(registry, stdout) >= 0 && !fflush(stdout);
        free(registry);
        spec_release(&model);
        return ok ? 0 : 65;
    }
    if (!strcmp(cmd, "--lan-check") && argc == 4) {
        steer_set_state_dir(argv[3]);
        steer_set_keep_dir_of(argv[2]);
        return cmd_apply(argv[2], 1);
    }
    if (strncmp(cmd, "--lan-", 6) && strcmp(cmd, "apply-plan") && strcmp(cmd, "apply-commit") &&
        strcmp(cmd, "dnsd")) return steer_prototype_main(argc, argv);
    if (!separate("/proc/self/ns/net", "/proc/1/ns/net") ||
        !separate("/proc/self/ns/mnt", "/proc/1/ns/mnt") ||
        !separate("/etc/iproute2", "/proc/1/root/etc/iproute2")) return 77;

    if (!strcmp(cmd, "--lan-serve") && argc == 7) {
        /* Keep the supervisor's generation locked through teardown even on
         * parent death. Never pass its lock to the resolver or apply jobs. */
        char *end;
        long lock = strtol(argv[6], &end, 10);
        if (*end || lock < 3 || lock > INT_MAX || fcntl((int)lock, F_SETFD, FD_CLOEXEC)) return 77;
        if (inspect(argv[2], 0)) return 65;
        char *args[] = {"--spec", argv[2], "--state-dir", argv[3], "--socket", argv[4],
                        "--lists-dir", argv[5], "--apply", "--watch", "--supervise", NULL};
        int rc = ctl_serve_main((int)(sizeof(args) / sizeof(*args)) - 1, args);
        return rc ? rc : cmd_down();
    }
    if (!strcmp(cmd, "--lan-down") && argc == 3) {
        steer_set_state_dir(argv[2]);
        return cmd_down();
    }
    /* The Linux supervisor re-execs these children through /proc/self/exe. */
    if (!strcmp(cmd, "apply-plan")) return cmd_apply_plan(argc - 2, argv + 2);
    if (!strcmp(cmd, "apply-commit")) return cmd_apply_commit(argc - 2, argv + 2);
    if (!strcmp(cmd, "dnsd")) return dnsd_main(argc - 2, argv + 2, dnsd_retire_orphan);
    return 2;
}
