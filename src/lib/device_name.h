#ifndef STEER_DEVICE_NAME_H
#define STEER_DEVICE_NAME_H

#include <string.h>

/* Эти имена уже заняты в /proc/sys/net/{ipv4,ipv6}/conf; регистр важен. */
static inline int device_name_reserved(const char *dev) {
    return !strcmp(dev, "all") || !strcmp(dev, "default");
}

#define DEVICE_RESERVED_REASON "Linux не даёт создать устройство с именем «%s»"
#define DEVICE_RESERVED_WHAT "выход «%s»: " DEVICE_RESERVED_REASON
#define DEVICE_RESERVED_WHY "переименуйте выход или задайте device"
#define DEVICE_RESERVED_MSG DEVICE_RESERVED_WHAT " — " DEVICE_RESERVED_WHY

#endif
