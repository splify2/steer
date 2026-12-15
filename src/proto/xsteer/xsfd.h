#ifndef STEER_XSFD_H
#define STEER_XSFD_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Вход для приложения. tun — неблокирующий IFF_NO_PI от VpnService
 * либо пакетный конец выхода маршрутизатора. Любое событие на stop
 * завершает цикл. Оба fd и arg принадлежат вызывающему до возврата.
 * protect вызывается из рабочих потоков до connect, ноль означает успех.
 * NULL допустим при исключении всего процесса из VPN. */
struct xs_fd_options {
    int tun, stop;
    int (*protect)(void *arg, int socket_fd);
    void *arg;
    void (*state)(void *arg, int mtu); /* 0 при потере основного соединения */
};
struct xs_fd_stats {
    uint64_t tx_bytes, rx_bytes, tx_packets, rx_packets, dropped, resets;
    uint64_t queue_us, recovered, catalog_serial, certificate_until;
    uint32_t normal, fast, bulk, requested, target, delivered, loss, rtt_us;
    int up, mtu, quic, datagram, classes, mode; /* mode 0 system, 1 BBR, 2 Brutal */
    char node[254], entry[254];
};
struct xs_fd_events {
    /* Текст с приватным ключом действителен только внутри вызова.
     * После ошибки записи (не 0) будет повтор с последней версией. */
    int (*profile)(void *arg, const char *text, size_t len);
    void (*stats)(void *arg, const struct xs_fd_stats *);
    const char *cache_dir; /* существующий закрытый каталог приложения */
};
/* Перечисление без подключения. Строки действуют только в обработчике.
 * modes — бит 1 для TCP и бит 2 для QUIC. Возврат — число нод или -1. */
struct xs_fd_node {
    const char *name, *display, *country;
    uint32_t kbps, rtt_us;
    int modes, load, selected;
};
int xs_fd_nodes(const char *profile, size_t len,
                void (*visit)(void *arg, const struct xs_fd_node *), void *arg);
struct xs_fd_control;
struct xs_fd_control *xs_fd_new(void);
void xs_fd_free(struct xs_fd_control *); /* после завершения всех вызовов */
/* Из любого потока. Имя ноды или код страны проверяется по каталогу.
 * 0 — принято, -1 — нет запущенного клиента или неверный выбор. */
int xs_fd_select(struct xs_fd_control *, const char *choice);
int xs_fd_network_changed(struct xs_fd_control *);
int xs_fd_refresh(struct xs_fd_control *);
/* Обе функции блокируют рабочий поток. 0 — остановка, 1 — ошибка
 * канала, 2 — неверная настройка, 3 — подписанный отзыв. */
int xs_run_fd(const struct xs_fd_options *, const char *profile, size_t len);
int xs_run_fd_ex(const struct xs_fd_options *, const char *profile, size_t len,
                 struct xs_fd_control *, const struct xs_fd_events *);
/* Для следующих вызовов нужны только arg и protect. Выходной файл
 * создаётся с правами 0600. 2 — заявка ожидает одобрения. */
int xs_fd_bootstrap(const struct xs_fd_options *, const char *link, const char *pin, const char *out);
int xs_fd_enroll(const struct xs_fd_options *, const char *pending, const char *out);
int xs_fd_probe(const struct xs_fd_options *, const char *profile, size_t len,
                const char *choice, uint32_t *kbps, uint32_t *rtt_us);
#ifdef __cplusplus
}
#endif
#endif
