/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_SPEC_LEGACY_H
#define STEER_SPEC_LEGACY_H
#include "spec.h"

struct err;
struct spec;
/* Optional host bridge. Reads human v1/v2 intent through the released parser.
 * Parsing failures retain its private diagnostic. Returned plans own the
 * canonical document and are always ineligible for native activation. */
struct steer_spec_plan *steer_spec_load_legacy(const char *path, struct err *error);

/* Internal input is the output of spec_print_v2_json, never raw user input. */
struct steer_spec_plan *steer_spec_import_v2(const char *canonical, size_t length,
                                             const struct spec *model);
const char *steer_legacy_tag_member(const struct spec *, const char *group, size_t index);
#endif
