/* Изоляция tests/registrymatch.py. Единственный разрешённый сетевой API — Unix-сокет ctl. */
#include <errno.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include "platform.h"
#include "tmpfile.h"

int __real_socket(int domain, int type, int protocol);

int __wrap_socket(int domain, int type, int protocol) {
    if (domain == AF_UNIX) return __real_socket(domain, type, protocol);
    errno = EAFNOSUPPORT;
    return -1;
}

const char *__wrap_steer_rt_tables_dir(void) {
    return getenv("REGISTRY_TEST_RT_TABLES");
}

void __wrap_steer_tmp_template(char *dst, size_t n, const char *stem) {
    const char *dir = getenv("REGISTRY_TEST_TMP");
    if (!dir || snprintf(dst, n, "%s/%s.XXXXXX", dir, stem) >= (int)n) abort();
}

/* В этом backend нет сетевых сокетов. Синтетические имена для проверки diag без
 * netns/привилегий; ни адресов, ни маршрутов машины тесту не передаём. */
int getifaddrs(struct ifaddrs **head) {
    static struct sockaddr link = { .sa_family = AF_PACKET };
    static struct ifaddrs zt = { .ifa_name = "ztpeer", .ifa_addr = &link };
    static struct ifaddrs ts = { .ifa_next = &zt, .ifa_name = "tailscale0", .ifa_addr = &link };
    *head = getenv("REGISTRY_TEST_MESH") ? &ts : NULL;
    return 0;
}
void freeifaddrs(struct ifaddrs *head) { (void)head; }
