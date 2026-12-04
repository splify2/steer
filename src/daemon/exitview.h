#ifndef STEER_EXITVIEW_H
#define STEER_EXITVIEW_H
#include "exitwatch.h"
struct exit_row { const char *node; struct exit_sample value; };
struct exit_view { struct exit_row *rows; size_t n; struct ydoc *doc; };
struct exit_view *exit_views(const struct spec *sp);
struct exit_view *exit_country_views(const struct spec *sp);
void exit_views_free(struct exit_view *v, size_t n);
/* Выбранный лист: cur из текущего прохода, NULL — выбор подхвата (status/apply). */
const struct exit_view *exit_leaf(const struct spec *sp, const struct exit_view *v,
                                  const struct output *m, const int *cur);
const char *exit_country(const struct exit_view *v, const char **source);
const char *exit_node(const struct exit_view *v);
#endif
