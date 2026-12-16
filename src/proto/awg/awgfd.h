#ifndef STEER_AWGFD_H
#define STEER_AWGFD_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Вход VpnService и пакетного выхода маршрутизатора. По одному IP-пакету
 * за чтение/запись, без PI. tun неблокирующий, событие на stop завершает цикл.
 * Оба остаются у вызывающего. Сигнал network — байт в неблокирующей
 * трубе либо запись в eventfd, 0 или -1 отключает этот вход. */
struct awg_fd_options {
    int tun, stop;
    int (*protect)(void *arg, int socket_fd); /* до bind/sendto, 0 — разрешён */
    void *arg;
    void (*state)(void *arg, int mtu); /* готов принимать пакеты, 0 — потеря связи */
    int network;
    int v4only; /* только внешняя сеть, например, при over */
};
/* Блокирует поток до stop. 0 — остановка, 1 — ошибка канала,
 * 2 — неверный профиль. Текст остаётся у вызывающего. */
int awg_run_fd(const struct awg_fd_options *, const char *profile, size_t len);
#ifdef __cplusplus
}
#endif
#endif
