/* Сколько стоит подготовить sendmmsg без шифрования и системного вызова.
 * Проверяем контрольную сумму каждого сегмента по непрерывной копии. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "xsconn.h"

int xc_random(unsigned char *out, size_t n) { memset(out, 0x5a, n); return 0; }

static long long nanos(void) {
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return (long long)t.tv_sec * 1000000000 + t.tv_nsec;
}
int main(void) {
    struct xs_conn c = { .sport = 1778, .dport = 8888, .saddr = 7, .daddr = 0xff778899 };
    uint8_t input[8192], headers[16][20], segment[1600];
    struct iovec v[32];
    struct mmsghdr mm[16];
    for (size_t j = 0; j < sizeof(input); j++) input[j] = (uint8_t)(j*31);
    for (size_t len = 1; len < sizeof(input); len++) {
        int n = xs_conn_split_mm(&c, input + 1, len, 1379, headers, v, mm, 16, 0);
        if (n <= 0) return 1;
        for (int j = 0; j < n; j++) {
            size_t k = v[j*2+1].iov_len;
            memcpy(segment, headers[j], 20);
            memcpy(segment + 20, v[j*2+1].iov_base, k);
            if (obfs_tcp_csum(c.saddr, c.daddr, segment, 20+k)) return 1;
        }
    }
    for (size_t len = 1400; len <= 7000; len += 5600) {
        long long start = nanos();
        int reps = 1000000 / (int)(len/1400);
        for (int i = 0; i < reps; i++) {
            if (xs_conn_split_mm(&c, input, len, 1400, headers, v, mm, 16, i) <= 0) return 1;
        }
        printf("%zu байт %.2f нс/запись\n", len, (double)(nanos()-start)/reps);
    }
    return 0;
}
