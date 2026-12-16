/* Зарезервированные имена не мешают разбору: о них сообщают apply и diag. */
#ifndef STEER_DEVICE_CHECK_H
#define STEER_DEVICE_CHECK_H

#include "spec.h"
#include "device_name.h"
#include "plugin.h"

static inline int out_report_reserved_devices(const struct spec *sp, const struct output *o,
                                               void (*report)(const char *out, const char *dev)) {
    if (!out_has_device(o) || out_unavail(o)) return 0;
    const struct group_cfg *g = out_group(o);
    const struct plugin_kind *pk = out_plugin_kind(o);
    /* До expand имя ещё не окончательное. У группы v2 устройство принадлежит именованному
     * члену; только у пула v1 (shown) могут быть свой device и безымянные кандидаты. */
    if ((g && !g->shown) || (pk && pk->expand.prog && !sp->prepared)) return 0;
    int n = 0;
    if (device_name_reserved(o->device)) {
        report(o->name, o->device);
        n++;
    }
    for (size_t j = 0; g && j < g->members_n; j++) {
        const char *dev = out_member(sp, o, j)->device;
        if (strcmp(dev, o->device) && device_name_reserved(dev)) {
            report(o->name, dev);
            n++;
        }
    }
    return n;
}

#endif
