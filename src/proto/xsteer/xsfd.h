#ifndef STEER_XSFD_H
#define STEER_XSFD_H
#include <stddef.h>

/* Вход для приложения. Запускать в рабочем потоке. tun — неблокирующий
 * IFF_NO_PI от VpnService либо пакетный конец выхода маршрутизатора.
 * Дескрипторы принадлежат вызывающему. Любое событие на stop завершает
 * цикл после текущего рукопожатия. Для остановки удобно взять pipe.
 * protect вызывается до connect, ноль означает успех VpnService.protect.
 * При исключении всего процесса из VPN можно передать NULL.
 * Один поток xtun, без управления интерфейсом, автопродления и смены ноды.
 * Текст профиля и аргумент обратного вызова живут до возврата функции.
 * 0 — остановлен, 1 — ошибка канала, 2 — неверная настройка. */
struct xs_fd_options {
    int tun, stop;
    int (*protect)(void *arg, int socket_fd);
    void *arg;
    void (*state)(void *arg, int mtu); /* 0 при потере соединения */
};
int xs_run_fd(const struct xs_fd_options *opt, const char *profile, size_t len);
#endif
