/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_PROXY_LAB_H
#define STEER_PROXY_LAB_H
#include "proxy/inbound.h"
#include "pxwire.h"
#include "scrypto.h"
#include <stdint.h>

enum lab_family { HTTP, SOCKS4, TROJAN, SHADOW, VMESS };
struct lab_adapter {
    enum lab_family family;
    enum sc_aead_alg alg;
    int modern, multi;
    uint8_t credential[512], relay[32];
    uint16_t port;
    struct {uint8_t salt[32];uint64_t expires;} seen[256];
};
struct lab_cipher {
    struct sc_aead aead;
    struct sc_shake shake;
    uint32_t count;
    uint8_t iv[16];
    int keyed, masked;
};
struct lab_session {
    struct lab_adapter *adapter;
    int fd;
    void *tls;
    struct lab_cipher rx,tx;
    uint8_t salt[32];
    int padding, replied;
};
static inline unsigned get16(const uint8_t *p){return 256u*p[0]+p[1];}
static inline void set16(uint8_t *p,unsigned n){p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n;}
int lab_read(struct lab_session *,uint8_t *,size_t);
int lab_write(struct lab_session *,const uint8_t *,size_t);
void lab_cipher_free(struct lab_cipher *);
int lab_vm_begin(struct lab_session *,struct proxy_request *,uint8_t response[38]);
int lab_vm_read(struct lab_session *,uint8_t *,size_t);
int lab_vm_write(struct lab_session *,uint8_t *,size_t);
int lab_ss_begin(struct lab_session *,struct proxy_request *,uint8_t *,size_t);
int lab_ss_read(struct lab_session *,uint8_t *,size_t);
int lab_ss_write(struct lab_session *,uint8_t *,size_t);
int lab_ss_packet(struct lab_adapter *,uint8_t *,size_t,int);
#endif
