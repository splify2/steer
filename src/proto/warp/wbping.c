/* Очередь эхо-запросов через туннель подбора — потери, задержка и «обрыв».
 *
 * Как у апстрима Zapret Manager (_st_warp_probe): 10 запросов с шагом 200 мс к 1.1.1.1. Обрыв —
 * ответы были, но последние WB_TORN и больше запросов остались без ответа: DPI пропускает начало
 * сессии и режет её, когда распознаёт, — туннель с таким поведением сначала «работает», а потом
 * встаёт, и брать его нельзя, даже если потери в сумме невелики.
 *
 * Сокет ICMP сырой (модуль — root), а не «ping»-датаграммный: тот зависит от ping_group_range и в
 * новом пространстве сети по умолчанию закрыт. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/socket.h>

#include "wbping.h"

#define WB_TORN 3

/* На 32-битном роутере микросекунды от загрузки переполняют long за 36 минут.
 * Считаем от начала серии, включая переход через границу секунды. */
static int64_t now_us(time_t origin) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return ((int64_t)t.tv_sec - origin) * 1000000 + t.tv_nsec / 1000;
}

static uint16_t csum(const void *p, size_t n) {
    const uint8_t *b = p;
    uint32_t s = 0;
    for (size_t i = 0; i + 1 < n; i += 2) s += (uint32_t)(b[i] << 8 | b[i + 1]);
    if (n & 1) s += (uint32_t)b[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return htons((uint16_t)~s);
}

static int burst(const char *dev, const char *dst, int count, int step_ms, int wait_ms, struct wb_ping *r) {
    memset(r, 0, sizeof(*r));
    r->rtt = -1;
    struct sockaddr_in to = { .sin_family = AF_INET };
    if (count <= 0 || count > 64 || inet_pton(AF_INET, dst, &to.sin_addr) != 1) return -1;
    int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMP);
    if (fd < 0) return -1;
    if (dev && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev, (socklen_t)strlen(dev) + 1) != 0) {
        close(fd);
        return -1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint16_t id = (uint16_t)(getpid() ^ start.tv_nsec ^ start.tv_sec);
    int64_t sent_at[64], rtt_sum = 0, next_at = 0, end = 0;
    /* Порядок успешно отправленных пакетов, ноль — не отправлен или уже учтён. */
    unsigned char order[64] = {0};
    int hi = 0, next = 0;
    for (;;) {
        int64_t now = now_us(start.tv_sec);
        if (next < count && now >= next_at) {
            _Alignas(struct icmphdr) uint8_t pkt[64] = { 0 };
            struct icmphdr *ic = (struct icmphdr *)pkt;
            ic->type = ICMP_ECHO;
            ic->un.echo.id = htons(id);
            ic->un.echo.sequence = htons((uint16_t)next);
            ic->checksum = csum(pkt, sizeof(pkt));
            if (sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&to, sizeof(to)) == sizeof pkt) {
                sent_at[next] = now;
                order[next] = ++r->sent;
            }
            next++;
            next_at = now + step_ms * INT64_C(1000);
            if (next == count) end = now + wait_ms * INT64_C(1000);
        }
        if (next == count && (now >= end || r->got == r->sent)) break;
        int64_t until = next < count ? next_at : end;
        int ms = (int)((until - now + 999) / 1000);
        struct pollfd p = { fd, POLLIN, 0 };
        if (poll(&p, 1, ms > 0 ? ms : 0) <= 0) continue;
        _Alignas(struct iphdr) uint8_t buf[1500];
        ssize_t n;
        /* Даже при непрерывном чужом ICMP возвращаемся к проверке срока. */
        for (int k = 0; k < 64 && (n = recv(fd, buf, sizeof(buf), 0)) > 0; k++) {
            if ((size_t)n < sizeof(struct iphdr)) continue;
            const struct iphdr *ip = (const struct iphdr *)buf;
            size_t hl = (size_t)ip->ihl * 4;
            if (hl < sizeof *ip || (size_t)n < hl + sizeof(struct icmphdr)) continue;
            const struct icmphdr *ic = (const struct icmphdr *)(buf + hl);
            if (ic->type != ICMP_ECHOREPLY || ntohs(ic->un.echo.id) != id) continue;
            if (ip->saddr != to.sin_addr.s_addr) continue;
            int seq = ntohs(ic->un.echo.sequence);
            if (seq >= next || !order[seq]) continue;
            if (order[seq] > hi) hi = order[seq];
            order[seq] = 0;
            r->got++;
            rtt_sum += now_us(start.tv_sec) - sent_at[seq];
        }
    }
    close(fd);
    if (!r->sent) return -1;
    r->loss = (r->sent - r->got) * 100 / r->sent;
    if (r->got) r->rtt = (int)(rtt_sum / r->got / 1000);
    r->torn = r->got > 0 && r->sent - hi >= WB_TORN;
    return 0;
}

int wb_ping_burst(const char *dst, int count, int step_ms, int wait_ms, struct wb_ping *r) {
    return burst(NULL, dst, count, step_ms, wait_ms, r);
}

int wb_ping_dev(const char *dev, const char *dst, int count, int step_ms, int wait_ms, struct wb_ping *r) {
    return burst(dev, dst, count, step_ms, wait_ms, r);
}
