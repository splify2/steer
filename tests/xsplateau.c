/* Стенд получает от родителя датаграммный сокет на fd 3. Через него
 * поступают IP-пакеты с тем же кадрированием, что и при чтении TUN.
 * Измеритель, очереди, часы, транспорт и шифрование остаются штатными. */
#include "tun.h"
#include <string.h>
#include <sys/socket.h>

int __wrap_s2p_tun_open(struct tun_dev *q, int want, const char *name) {
    int type = 0;
    socklen_t len = sizeof(type);
    if (want != 1 || strcmp(name, "xsmem0") ||
        getsockopt(3, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_DGRAM)
        return -1;
    *q = (struct tun_dev){ .fd = 3 };
    return 1;
}

const char *__wrap_s2p_steer_state_dir(void) {
    return ".";
}

/* Синтетический интерфейс не требует настройки ОС. */
int __wrap_s2p_run_quiet(const char *const *argv) {
    (void)argv;
    return 0;
}
