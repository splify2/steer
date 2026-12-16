/* SPDX-License-Identifier: GPL-3.0-only
 * Local record tests, no listener. Use private traffic state only in this TU. */
#include "lab_reality.c"
#include <assert.h>
#include <stdio.h>
#include <unistd.h>

static void check_record(size_t inner,size_t split,int truncate,int repeated)
{
    int fd[2];
    assert(!socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK,0,fd));
    struct lab_reality r={.fd=fd[0],.phase=READY};
    const uint8_t fixture[32]={1,2,3};
    assert(!traffic_key(&r.rx,fixture) && !traffic_key(&r.tx,fixture));
    uint8_t wire[5+16386+16]={0},byte=0;
    wire[5]=42;
    wire[6]=23;
    assert(!crypt_record(&r.tx,wire,inner,1));
    size_t size=inner+21;
    uint32_t interest=0;
    if (split) {
        assert(split<size && send(fd[1],wire,split,0)==(ssize_t)split);
        assert(lab_reality_io(&r,0,&byte,1,&interest)<0 && (interest&EPOLLIN) && !byte);
    }
    if (truncate) assert(!shutdown(fd[1],SHUT_WR));
    else assert(send(fd[1],wire+split,size-split,0)==(ssize_t)(size-split));
    int n=lab_reality_io(&r,0,&byte,1,&interest);
    if (truncate || inner>16385) {
        assert(n<0 && !interest && !byte);
    } else {
        assert(n==1 && byte==42);
        if (repeated) {
            byte=0;
            assert(send(fd[1],wire,size,0)==(ssize_t)size);
            assert(lab_reality_io(&r,0,&byte,1,&interest)<0 && !interest && !byte);
            assert(lab_reality_io(&r,0,&byte,1,&interest)<0 && !interest && !byte);
        }
    }
    sc_aead_free(&r.rx.key);
    sc_aead_free(&r.tx.key);
    close(fd[0]);
    close(fd[1]);
}
int main(void)
{
    check_record(16385,5,0,0);
    check_record(16386,4,0,0);
    for (size_t cut=1;cut<23;cut++) {
        check_record(2,cut,1,0);
        check_record(2,cut,0,1);
    }
    puts("PASS REALITY: inner including padding, 22 splits, incomplete EOF, duplicate and terminal error");
    return 0;
}
