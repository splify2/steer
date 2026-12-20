/* kind=interface — устройство, которое уже есть в системе (wireguard, openvpn, pppoe…): его
 * заводит и поднимает netifd, а движок только ведёт в него трафик меткой и таблицей.
 *
 * Кандидатов несколько — это не свойство вида, а группа (kind: group, src/kinds/group.c). Своих
 * ключей у вида нет. Подложки (`over`) тоже нет: сокет туннеля открывает ядро по настройке netifd, и
 * метку ему ставить не нам. */
#include <errno.h>

#include "spec.h"
#include "rtnl.h"

int iface_missing_gateway(const struct output *o, int fam) {
    struct rtnl_path path;
    return kind_of(o) == &kind_interface && rtnl_device_path(fam, o->device, &path) == ENODATA;
}

/* Выход interface на устройстве с ARP: трафик идёт через шлюз из main (есть он сейчас или нет). */
int iface_via_gateway(const struct output *o) {
    if (kind_of(o) != &kind_interface) return 0;
    struct rtnl_path path;
    int rc = rtnl_device_path(4, o->device, &path);
    return rc == ENODATA || (!rc && path.len);
}

static int iface_parse(struct output *o, const struct out_keys *k, struct err *e) {
    (void)k;
    if (!o->device[0]) return err_setc(e, "spec.interface_needs_device", "outputs.%s: kind interface needs a device", o->name);
    return 0;
}

const struct kind_ops kind_interface = {
    .name = "interface",
    .caps = KC_DEVICE | KC_MARK | KC_CTMARK | KC_SKIP_ZAPRET | KC_IPV6,
    .novia = "interface",
    .parse = iface_parse,
};
