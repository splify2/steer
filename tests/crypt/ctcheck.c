/* Постоянное время: секреты помечены неинициализированной памятью, и valgrind (memcheck) ругается на каждый
 * переход и каждый адрес, который от них зависит (приём ctgrind Адама Лэнгли).
 *
 *     cc -O2 -static -DCR_CTCHECK -o ctcheck tests/crypt/ctcheck.c src/crypt/<все>.c
 *     valgrind --error-exitcode=1 ./ctcheck            и второй раз — с аргументом soft (всё это делает ctcheck.sh)
 *
 * Собирается отдельно от поставки: CR_CTCHECK снимает пометку в местах, где код раскрывает итог намеренно
 * (CR_PUBLIC в src/crypt/cr.h). Без valgrind программа ничего не проверяет и говорит об этом.
 * Чего приём не видит: времени самих команд. Умножение у поддержанных ядер длится одинаково при любых
 * операндах; исключения (Cortex-M3) в целях сборки нет. */
#include <stdio.h>
#include <string.h>
#include "../../src/crypt/cr.h"

/* Запросы к valgrind без его заголовка: особая последовательность команд, которую процессор исполняет вхолостую. */
static unsigned long vg(unsigned long req, const void *p, size_t n) {
    volatile unsigned long a[6] = { req, (unsigned long)p, n, 0, 0, 0 };
    unsigned long r = 0;
#if defined(__x86_64__)
    __asm__ volatile("rolq $3,%%rdi; rolq $13,%%rdi; rolq $61,%%rdi; rolq $51,%%rdi; xchgq %%rbx,%%rbx"
                     : "=d"(r) : "a"(a), "0"(r) : "cc", "memory");
#elif defined(__i386__)
    __asm__ volatile("roll $3,%%edi; roll $13,%%edi; roll $29,%%edi; roll $19,%%edi; xchgl %%ebx,%%ebx"
                     : "=d"(r) : "a"(a), "0"(r) : "cc", "memory");
#endif
    return r;
}
static void secret(const void *p, size_t n) { vg(0x4d430001, p, n); }
void cr_ct_public(const void *p, size_t n) { vg(0x4d430002, p, n); }

int main(int argc, char **argv) {
    static unsigned char m[700], o[700], ek[1184], dk[2400], ct[1088];
    unsigned char k[64], iv[24] = { 1 }, tag[16], pub[97], peer[97], r[32], s[32], h[32] = { 7 }, seed[64], ss[32];
    const int soft = argc > 1 && !strcmp(argv[1], "soft");
    if (!vg(0x1001, 0, 0)) puts("ctcheck: не под valgrind — ничего не проверено");
    if (soft) cr_cpu_disable(0x7fffffffu);
    for (int i = 0; i < 64; i++) k[i] = (unsigned char)(i * 37 + 11);
    memcpy(seed, k, 64);
    secret(k, sizeof k);
    /* Самопроверка стенда: намеренный переход по секрету обязан быть замечен. */
    if (argc > 1 && !strcmp(argv[1], "leak")) { volatile int x = 0; if (k[3] > 100) x = 1; return x * 0; }
    for (int alg = 1; alg <= 6; alg++) { cr_hmac(alg, k, 48, m, 300, o); secret(m, sizeof m); cr_hash(alg, m, 500, o); cr_ct_public(m, sizeof m); }
    for (int l = 16; l <= 32; l += 16) for (size_t n = 0; n <= 600; n += 75) {
        struct cr_gcm g;
        cr_gcm_init(&g, k, (size_t)l);
        secret(m, n);
        cr_gcm_seal(&g, iv, iv, 13, m, o, n, tag);
        cr_ct_public(o, n); cr_ct_public(tag, 16);
        if (cr_gcm_open(&g, iv, iv, 13, o, o, n, tag)) return 2;
        tag[1] ^= 1;
        if (!cr_gcm_open(&g, iv, iv, 13, o, o, n, tag)) return 2;
        cr_chapoly_seal(k, iv, iv, 13, m, o, n, tag);
        cr_ct_public(o, n); cr_ct_public(tag, 16);
        if (cr_chapoly_open(k, iv, iv, 13, o, o, n, tag)) return 2;
        cr_hchacha20(o, k, iv);
        unsigned char c[16] = { 0 };
        cr_aes_ctr32(&g.aes, c, m, o, n / 16);
        cr_aes_enc(&g.aes, m, o); cr_aes_dec(k, (size_t)l, m, o);
        cr_ct_public(m, n);
    }
    cr_x25519_base(o, k);
    cr_x25519(o, k, h);
    unsigned char e[48];
    memcpy(e, seed, 48); e[0] = 2;
    for (int c = 1; c <= 2; c++) {
        cr_ec_public(c, e, peer);
        secret(k, sizeof k);
        unsigned char d[48];
        memcpy(d, k, 48);
        d[0] &= 0x7f;
        if (cr_ec_public(c, d, pub)) return 3;
        if (cr_ecdh(c, d, peer, 1 + 2 * cr_ec_size(c), o)) return 3;
        if (c == 1 && cr_p256_sign(d, h, r, s)) return 3;
    }
    cr_mlkem768_keygen(ek, dk, k);
    cr_ct_public(ek, sizeof ek);
    cr_mlkem768_encaps(ct, ss, ek, k + 32);
    cr_ct_public(ct, sizeof ct);
    for (int i = 0; i < 2; i++) { if (cr_mlkem768_decaps(ss, dk, ct)) return 4; ct[5] ^= 1; }
    puts(soft ? "ctcheck: программный путь пройден" : "ctcheck: путь с расширениями пройден");
    return 0;
}
