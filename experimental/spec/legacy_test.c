/* SPDX-License-Identifier: GPL-3.0-only */
#include "legacy.h"
#include "err.h"
#include "ynode.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

/* A planning-only build must never reach the AWG command boundary. */
int run_quiet(const char *const argv[]) { (void)argv; abort(); }

static void malformed(void) {
    const char input[] = "{\"version\":2,\"outputs\":{\"first\":{\"kind\":\"interface\",\"over\":\"second\"},"
                         "\"second\":{\"kind\":\"interface\",\"over\":\"first\"}},"
                         "\"rules\":[{\"name\":\"a\",\"out\":\"absent\"},{\"name\":\"b\",\"out\":\"absent2\"}]}";
    struct steer_spec_plan *p = steer_spec_import_v2(input, sizeof(input)-1, NULL);
    struct steer_spec_summary s = steer_spec_summary(p);
    assert(p && !s.runtime_ready && !s.topology_valid && s.diagnostics >= 4);
    steer_spec_write_json(p, stdout);
    steer_spec_destroy(p);
    p = steer_spec_import_v2("x", STEER_SPEC_MAX_BYTES+1, NULL);
    assert(p && !steer_spec_summary(p).syntax_valid);
    steer_spec_destroy(p);
}

int main(int argc, char **argv) {
    if (argc == 1) { malformed(); return 0; }
    assert(argc == 2);
    struct err e;
    struct steer_spec_plan *p = steer_spec_load_legacy(argv[1], &e);
    if (!p) { fprintf(stderr, "%s\n", e.code); return 65; }
    struct steer_spec_summary s = steer_spec_summary(p);
    assert(!s.runtime_ready);
    steer_spec_write_json(p, stderr);
    if (!s.topology_valid || !s.syntax_valid) { steer_spec_destroy(p); return 66; }
    assert(s.requirements == 1);
    struct steer_spec_requirement_view req;
    assert(steer_spec_requirement(p, 0, &req) && req.state == 0);
    assert(!strcmp(req.name, "core.adapter.legacy_v2"));
    /* Private fixture output for comparison with the released canonical form. */
    size_t n;
    const char *doc = steer_spec_document(p, &n);
    assert(doc && fwrite(doc, 1, n, stdout) == n);
    for (uint32_t i = 0; i < s.nodes; ++i) {
        struct steer_spec_node_view node;
        assert(steer_spec_node(p, i, &node) && node.kind == STEER_SPEC_OUTBOUND);
        assert(node.flows == STEER_SPEC_FLOW_DEVICE && node.intent);
        printf("node %s %s\n", node.id, node.type);
    }
    for (uint32_t i = 0; i < s.edges; ++i) {
        struct steer_spec_edge_view edge;
        assert(steer_spec_edge(p, i, &edge) && edge.target < s.nodes);
        assert(edge.required_flows == STEER_SPEC_FLOW_DEVICE);
        if (edge.kind == STEER_SPEC_ROUTE_TARGET) continue;
        assert(edge.construction_dependency && edge.source < s.nodes);
        assert(edge.kind == STEER_SPEC_DETOUR || edge.kind == STEER_SPEC_MEMBER);
        printf("%s %u %u\n", edge.kind == STEER_SPEC_DETOUR ? "over" : "member",
               edge.source, edge.target);
    }
    struct steer_spec_rule_view rule;
    for (uint32_t i = 0; steer_spec_rule(p, i, &rule); ++i) {
        assert(rule.flows == STEER_SPEC_FLOW_DEVICE && !strcmp(rule.action, "route"));
        assert(rule.match && ynode_get(rule.match, "to"));
        printf("rule %u %s %d %s\n", i, rule.target, rule.enabled, rule.id);
    }
    steer_spec_destroy(p);
    return 0;
}
