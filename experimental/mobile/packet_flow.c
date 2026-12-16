/* SPDX-License-Identifier: GPL-3.0-only */
#include "packet_flow.h"
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

struct slot {
    uint8_t bytes[STEER_MOBILE_MTU];
    size_t length;
    int family;
};
struct steer_packet_flow {
    struct slot incoming[STEER_MOBILE_BATCH], outgoing[STEER_MOBILE_BATCH];
    size_t mtu, first, received, pending;
    uint64_t serial, read, write;
    enum { STOPPED, RUNNING, SUSPENDED } state;
};
static void wipe(void *ptr,size_t len) {
    volatile uint8_t *p=ptr;
    while (len--) *p++=0;
}
static int packet_ok(struct steer_mobile_packet p,size_t limit) {
    if (!p.bytes || !p.length || p.length>limit) return 0;
    const uint8_t *ip=p.bytes;
    if (p.family==AF_INET) {
        size_t header=(ip[0]&15u)*4u;
        return ip[0]>>4==4 && header>=20 && p.length>=header &&
               p.length==((size_t)ip[2]<<8 | ip[3]);
    }
    return p.family==AF_INET6 && ip[0]>>4==6 && p.length>=40 &&
           p.length-40==((size_t)ip[4]<<8 | ip[5]);
}
static void store(struct slot *to,struct steer_mobile_packet p) {
    memcpy(to->bytes,p.bytes,p.length);
    to->length=p.length;
    to->family=p.family;
}
static int valid_mtu(size_t mtu) { return mtu>=1280 && mtu<=STEER_MOBILE_MTU; }
size_t steer_packet_flow_bytes(void) { return sizeof(struct steer_packet_flow); }
struct steer_packet_flow *steer_packet_flow_create(size_t mtu) {
    if (!valid_mtu(mtu)) return NULL;
    struct steer_packet_flow *f=calloc(1,sizeof *f);
    if (f) f->mtu=mtu;
    return f;
}
int steer_packet_flow_start(struct steer_packet_flow *f) {
    if (!f || f->serial==UINT64_MAX) return STEER_PACKET_INVALID;
    if (f->state!=STOPPED) return STEER_PACKET_BUSY;
    f->state=RUNNING;
    return STEER_PACKET_OK;
}
void steer_packet_flow_stop(struct steer_packet_flow *f) {
    if (!f) return;
    f->state=STOPPED;
    wipe(f->incoming,sizeof f->incoming);
    wipe(f->outgoing,sizeof f->outgoing);
    f->read=f->write=0;
    f->first=f->received=f->pending=0;
}
uint64_t steer_packet_flow_suspend(struct steer_packet_flow *f) {
    if (!f || f->state!=RUNNING || f->serial>=UINT64_MAX-1) return 0;
    steer_packet_flow_stop(f);
    f->state=SUSPENDED;
    return ++f->serial;
}
int steer_packet_flow_resume(struct steer_packet_flow *f,uint64_t token,size_t mtu) {
    if (!f || f->state!=SUSPENDED || !token || token!=f->serial) return STEER_PACKET_STALE;
    if (!valid_mtu(mtu)) return STEER_PACKET_INVALID;
    f->mtu=mtu;
    f->state=RUNNING;
    return STEER_PACKET_OK;
}
void steer_packet_flow_destroy(struct steer_packet_flow *f) {
    steer_packet_flow_stop(f);
    free(f);
}
uint64_t steer_packet_read_begin(struct steer_packet_flow *f) {
    if (!f || f->state!=RUNNING || f->read || f->received || f->serial==UINT64_MAX) return 0;
    return f->read=++f->serial;
}
int steer_packet_read_complete(struct steer_packet_flow *f,uint64_t token,
                               const struct steer_mobile_packet *p,size_t n) {
    if (!f || !token || f->read!=token) return STEER_PACKET_STALE;
    f->read=0;
    if ((!p && n) || n>STEER_MOBILE_BATCH) return STEER_PACKET_INVALID;
    for (size_t i=0;i<n;++i) if (!packet_ok(p[i],f->mtu)) return STEER_PACKET_INVALID;
    for (size_t i=0;i<n;++i) store(&f->incoming[i],p[i]);
    f->received=n;
    f->first=0;
    return STEER_PACKET_OK;
}
int steer_packet_read_vectors(struct steer_packet_flow *f,uint64_t token,
    const struct steer_packet_bytes *data,size_t count,const int *families,size_t family_count) {
    if (!f || !token || f->read!=token) return STEER_PACKET_STALE;
    if (count!=family_count || count>STEER_MOBILE_BATCH || (count && (!data || !families))) {
        f->read=0;
        return STEER_PACKET_INVALID;
    }
    struct steer_mobile_packet batch[STEER_MOBILE_BATCH];
    for (size_t i=0;i<count;++i)
        batch[i]=(struct steer_mobile_packet){data[i].data,data[i].length,families[i]};
    return steer_packet_read_complete(f,token,count ? batch : NULL,count);
}
int steer_packet_pop(struct steer_packet_flow *f,uint8_t *out,size_t cap,size_t *len,int *family) {
    if (!f || f->state!=RUNNING) return STEER_PACKET_STALE;
    if (!f->received) return STEER_PACKET_BUSY;
    struct slot *s=&f->incoming[f->first];
    if (!out || !len || !family || cap<s->length) return STEER_PACKET_INVALID;
    memcpy(out,s->bytes,s->length);
    *len=s->length;
    *family=s->family;
    wipe(s,sizeof *s);
    ++f->first;
    --f->received;
    return STEER_PACKET_OK;
}
int steer_packet_push(struct steer_packet_flow *f,struct steer_mobile_packet p) {
    if (!f || f->state!=RUNNING) return STEER_PACKET_STALE;
    if (f->write || f->pending==STEER_MOBILE_BATCH) return STEER_PACKET_BUSY;
    if (!packet_ok(p,f->mtu)) return STEER_PACKET_INVALID;
    store(&f->outgoing[f->pending++],p);
    return STEER_PACKET_OK;
}
uint64_t steer_packet_write_begin(struct steer_packet_flow *f,
                                  struct steer_mobile_packet batch[STEER_MOBILE_BATCH],size_t *n) {
    if (n) *n=0;
    if (!f || f->state!=RUNNING || !batch || !n || !f->pending || f->write || f->serial==UINT64_MAX) return 0;
    for (size_t i=0;i<f->pending;++i) {
        struct slot *s=&f->outgoing[i];
        batch[i]=(struct steer_mobile_packet){s->bytes,s->length,s->family};
    }
    *n=f->pending;
    return f->write=++f->serial;
}
int steer_packet_write_complete(struct steer_packet_flow *f,uint64_t token,int written) {
    if (!f || !token || f->write!=token) return STEER_PACKET_STALE;
    if (written!=1) {
        steer_packet_flow_stop(f);
        return STEER_PACKET_FAILED;
    }
    wipe(f->outgoing,f->pending*sizeof f->outgoing[0]);
    f->pending=0;
    f->write=0;
    return STEER_PACKET_OK;
}
