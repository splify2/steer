/* SPDX-License-Identifier: GPL-3.0-only
 * One synthetic record on an in-memory stream. No handshake or network IO. */
#include "lab_venc.c"
#include <assert.h>
#include <stdio.h>
#include <sys/epoll.h>

struct steer_lab_tls {
    uint8_t bytes[64];
    size_t off,end;
    int eof;
};
static int read_bytes(struct steer_lab_tls *src,int writing,uint8_t *out,uint32_t cap,uint32_t *interest)
{
    assert(!writing && cap);
    if (src->off==src->end) {
        if (src->eof) return 0;
        *interest=EPOLLIN;
        return -1;
    }
    out[0]=src->bytes[src->off++];
    return 1;
}
static void check(size_t cut)
{
    struct lab_venc_config cfg={0};
    struct steer_lab_tls src={0};
    struct lab_venc *v=lab_venc_open(&cfg,&src,read_bytes);
    const uint8_t key[16]={1};
    assert(v && !sc_aead_setkey(&v->tx.key,SC_AES128_GCM,key));
    assert(!sc_aead_setkey(&v->rx.key,SC_AES128_GCM,key));
    ready(v);
    assert(vl_cipher_header(src.bytes,3));
    memcpy(src.bytes+5,"abc",3);
    assert(!record(&v->tx,1,src.bytes+5,3,src.bytes));
    memcpy(src.bytes+24,src.bytes,24);
    uint8_t out[4]={0};
    uint32_t interest=0;
    src.end=cut;
    if (cut<24) {
        assert(lab_venc_io(v,0,out,sizeof out,&interest)<0 && interest==EPOLLIN);
        src.eof=1;
        assert(lab_venc_io(v,0,out,sizeof out,&interest)<0 && !interest && !out[0]);
    } else {
        assert(lab_venc_io(v,0,out,sizeof out,&interest)==3 && !memcmp(out,"abc",3));
        src.end=48;
        memset(out,0,sizeof out);
        assert(lab_venc_io(v,0,out,sizeof out,&interest)<0 && !interest && !out[0]);
    }
    assert(lab_venc_io(v,0,out,sizeof out,&interest)<0 && !interest && !out[0]);
    lab_venc_close(v);
}
int main(void)
{
    for (size_t cut=1;cut<=24;cut++) check(cut);
    puts("PASS VLESS encryption: one-byte reads, 23 incomplete records, duplicate, terminal error");
    return 0;
}
