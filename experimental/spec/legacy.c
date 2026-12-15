/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "legacy.h"
#include "../../src/model/spec.h"
#include "../../src/model/v2.h"

struct steer_spec_plan *steer_spec_load_legacy(const char *path, struct err *error) {
    struct steer_spec_plan *plan = NULL;
    struct spec *model;
    char *buf = NULL;
    size_t size = 0;
    FILE *stream;
    if (!path || !error) return NULL;
    *error = (struct err){0};
    model = calloc(1, sizeof(*model));
    if (!model) goto oom;
    /* Same source and path provenance as steer spec convert --json. */
    if (load_spec_mode(path, model, error, LOAD_HUMAN) < 0) goto done;
    stream = open_memstream(&buf, &size);
    if (!stream) goto oom;
    int rc = spec_print_v2_json(stream, model, error);
    if (fclose(stream) != 0 && !rc) goto oom;
    if (rc) goto done;
    plan = steer_spec_import_v2(buf, size, model);
    if (!plan) goto oom;
    goto done;
oom:
    err_setc(error, "legacy.allocation", "%s", "нет памяти для плана совместимости");
done:
    if (model) spec_release(model);
    free(model);
    free(buf);
    return plan;
}

/* Canonical JSON records the tag selector and explicit members only. Use
 * the parser's resolved suffix, including its order and de-duplication. */
const char *steer_legacy_tag_member(const struct spec *model, const char *group, size_t index) {
    if (!model) return NULL;
    for (size_t i = 0; i < model->out_n; ++i) {
        const struct output *out = &model->out[i];
        if (strcmp(group, out->name)) continue;
        const struct group_cfg *g = out_group(out);
        if (!g || !g->members_tags.n || index < g->explicit_n || index >= g->members_n)
            return NULL;
        const struct output *member = spec_out(model, g->members[index]);
        return member ? member->name : NULL;
    }
    return NULL;
}
