/* Состояние пути после паузы. Только для сокетов TCP, без фоновых проб. */
#ifndef STEER_TCPIDLE_H
#define STEER_TCPIDLE_H
#include <stdint.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>

#define PATH_IDLE_MS 25000
#define RESUME_ACK_MS 3000

/* Долгий ответ приложения, нулевое окно и обычный полёт данных не
 * доказывают обрыв. Требуем повтор по RTO и отсутствие отклика за
 * весь интервал с первой записи после паузы. Если информации нет,
 * остаются обычные сроки ядра. */
static inline int tcp_resume_lost(int fd, uint32_t elapsed_ms) {
    struct tcp_info info = {0};
    socklen_t len = sizeof info;
    return !getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) &&
           info.tcpi_unacked && info.tcpi_retransmits &&
           info.tcpi_last_ack_recv >= elapsed_ms && info.tcpi_last_data_recv >= elapsed_ms;
}
#endif
