/* Что умеет процессор и откуда берётся случайность. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cr.h"
#include <errno.h>
#include <sys/random.h>
#if defined(__x86_64__)
#include <cpuid.h>
#elif defined(__aarch64__)
#include <sys/auxv.h>
#endif

static unsigned g_cpu, g_off;

static unsigned detect(void) {
    unsigned f = CR_CPU_KNOWN;
#if defined(__x86_64__)
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d)) return f;
    const unsigned c1 = c;
    unsigned b7 = 0, c7 = 0;
    if (__get_cpuid_count(7, 0, &a, &b, &c, &d)) { b7 = b; c7 = c; }
    /* Регистры YMM сохраняет ОС, а не процессор: без OSXSAVE и битов XCR0 команды AVX роняют процесс. */
    int ymm = 0;
    if (c1 & (1u << 27)) {
        unsigned lo, hi;
        __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
        (void)hi;
        ymm = (lo & 6) == 6;
    }
    const int avx = ymm && (c1 & (1u << 28));
    /* AES-NI, PCLMULQDQ, SSSE3 — регистры XMM, их ОС сохраняет всегда; AVX аппаратному пути не нужен. */
    if ((c1 & (1u << 25)) && (c1 & (1u << 1)) && (c1 & (1u << 9))) f |= CR_CPU_AES;
    if ((b7 & (1u << 29)) && (c1 & (1u << 19)) && (c1 & (1u << 9))) f |= CR_CPU_SHA256;
    if (avx && (b7 & (1u << 5))) f |= CR_CPU_AVX2;
    if ((f & CR_CPU_AVX2) && (f & CR_CPU_AES) && (c7 & (1u << 9)) && (c7 & (1u << 10))) f |= CR_CPU_VAES;
#elif defined(__aarch64__)
    unsigned long h = getauxval(AT_HWCAP);
    if ((h & (1ul << 3)) && (h & (1ul << 4))) f |= CR_CPU_AES;      /* HWCAP_AES, HWCAP_PMULL */
    if (h & (1ul << 6)) f |= CR_CPU_SHA256;                         /* HWCAP_SHA2 */
#endif
    return f;
}

/* Гонка первых вызовов безвредна: все потоки запишут одно и то же слово. */
unsigned cr_cpu(void) {
    unsigned f = __atomic_load_n(&g_cpu, __ATOMIC_RELAXED);
    if (!f) {
        f = detect();
        __atomic_store_n(&g_cpu, f, __ATOMIC_RELAXED);
    }
    return f & ~__atomic_load_n(&g_off, __ATOMIC_RELAXED);
}

void cr_cpu_disable(unsigned mask) { __atomic_store_n(&g_off, mask, __ATOMIC_RELAXED); }

int cr_random(void *p, size_t n) {
    unsigned char *b = p;
    while (n) {
        ssize_t r = getrandom(b, n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { cr_wipe(p, (size_t)(b - (unsigned char *)p)); return -1; }
        b += r;
        n -= (size_t)r;
    }
    return 0;
}
