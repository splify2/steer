/* Частный канал супервизора и клиента xsteer 2. Один пакет в STEER_EVENT_FD
 * и один переданный в SCM_RIGHTS сокет для ответа именно этому запросу. */
#ifndef STEER_XSIPC_H
#define STEER_XSIPC_H
#include <stdint.h>

#define XSIPC_MAGIC 0x58535031u /* XSP1 */
#define XSIPC_READY "xsteer-path-ready"
struct xsipc_request {
    uint32_t magic;
    char choice[254]; /* пусто — перестроить текущий путь */
};
enum xsipc_result { XSIPC_OK, XSIPC_CHOICE, XSIPC_CONNECT, XSIPC_STOP };
struct xsipc_reply {
    uint32_t magic, result, rtt_us;
    char node[254], country[3];
    uint8_t quic;
};
#endif
