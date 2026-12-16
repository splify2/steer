/* SPDX-License-Identifier: GPL-3.0-only
 * The single-worker lab owns the replay table and both directions. */
#include "proxy_lab.h"
#include "wipe.h"
#include <string.h>
#include <sys/random.h>
#include <time.h>

static int random_bytes(uint8_t *p,size_t n){return getrandom(p,n,0)==(ssize_t)n;}
static uint32_t get32(const uint8_t *p){return ((uint32_t)get16(p)<<16)|get16(p+2);}
static int fresh(const uint8_t *p,unsigned seconds){
    uint64_t stamp=((uint64_t)get32(p)<<32)|get32(p+4);
    time_t now=time(NULL);
    return now>0&&stamp<=(uint64_t)now+seconds&&stamp+seconds>=(uint64_t)now;
}
static int remember(struct lab_adapter *a,const uint8_t *key,size_t len){
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts))return 0;
    uint64_t now=(uint64_t)ts.tv_sec;
    size_t i=256;
    for(size_t j=0;j<256;j++){
        if(a->seen[j].expires<=now)i=j;
        else if(!memcmp(a->seen[j].salt,key,len))return 0;
    }
    if(i==256)return 0;
    memcpy(a->seen[i].salt,key,len);
    a->seen[i].expires=now+256;
    return 1;
}
void lab_cipher_free(struct lab_cipher *c){
    if(c->keyed)sc_aead_free(&c->aead);
    if(c->masked)sc_shake128_free(&c->shake);
    steer_wipe(c,sizeof *c);
}
static int ss_key(struct lab_adapter *a,struct lab_cipher *c,const uint8_t *salt){
    uint8_t sub[32];
    size_t n=sc_aead_key_len(a->alg);
    if(a->modern)px_ss2022_subkey(a->credential,n,salt,sub);
    else if(px_ss_subkey(a->credential,n,salt,sub))return 0;
    c->keyed=!sc_aead_setkey(&c->aead,a->alg,sub);
    steer_wipe(sub,sizeof sub);
    return c->keyed;
}
static int ss_crypt(struct lab_cipher *c,uint8_t *p,size_t n,int writing){
    int rc=writing?sc_aead_seal(&c->aead,c->iv,NULL,0,p,n,p+n):
                   sc_aead_open(&c->aead,c->iv,NULL,0,p,n,p+n);
    if(rc)return 0;
    for(size_t i=0;i<12;i++)if(++c->iv[i])return 1;
    return 0;
}
/* Input and output have room for a trailing GCM/Poly1305 tag. */
static int ss_payload(struct lab_session *s,uint8_t *buf,size_t cap,size_t n){
    if(!n||n+16>cap||(!s->adapter->modern&&n>0x3fff)||
       !lab_read(s,buf,n+16)||!ss_crypt(&s->rx,buf,n,0))return -1;
    return (int)n;
}
int lab_ss_read(struct lab_session *s,uint8_t *buf,size_t cap){
    uint8_t size[18];
    if(!lab_read(s,size,sizeof size)||!ss_crypt(&s->rx,size,2,0))return -1;
    return ss_payload(s,buf,cap,get16(size));
}
int lab_ss_begin(struct lab_session *s,struct proxy_request *r,uint8_t *buf,size_t cap){
    struct lab_adapter *a=s->adapter;
    size_t n=sc_aead_key_len(a->alg);
    if(!lab_read(s,s->salt,n)||!ss_key(a,&s->rx,s->salt))return -1;
    int len;
    if(a->modern){
        if(a->multi){
            uint8_t eih[16],expected[16];
            if(!lab_read(s,eih,16)||px_ss2022_eih(a->relay,n,a->credential,s->salt,expected)||
               memcmp(eih,expected,16))return -1;
        }
        uint8_t fixed[27];
        if(!lab_read(s,fixed,sizeof fixed)||!ss_crypt(&s->rx,fixed,11,0)||fixed[0]||
           !fresh(fixed+1,30))return -1;
        len=ss_payload(s,buf,cap,get16(fixed+9));
    }else len=lab_ss_read(s,buf,cap);
    if(len<0||proxy_ss_first(buf,(size_t)len,a->modern,r)!=PROXY_OK||
       !remember(a,s->salt,n))return -1;
    return len;
}
int lab_ss_write(struct lab_session *s,uint8_t *buf,size_t len){
    uint8_t header[96];
    struct lab_adapter *a=s->adapter;
    size_t n=sc_aead_key_len(a->alg),pos=0;
    if(!len||len>0x3fff)return 0;
    if(!s->replied){
        if(!random_bytes(header,n)||!remember(a,header,n)||!ss_key(a,&s->tx,header))return 0;
        pos=n;
        if(a->modern){
            header[pos++]=1;
            time_t now=time(NULL);
            if(now<=0)return 0;
            for(int i=7;i>=0;i--)header[pos++]=(uint8_t)((uint64_t)now>>(8*i));
            memcpy(header+pos,s->salt,n);pos+=n;
        }
        s->replied=1;
    }else n=0;
    set16(header+pos,(unsigned)len);pos+=2;
    return ss_crypt(&s->tx,header+n,pos-n,1)&&ss_crypt(&s->tx,buf,len,1)&&
           lab_write(s,header,pos+16)&&lab_write(s,buf,len+16);
}
/* UDP packet = salt, encrypted SOCKS address and payload, tag.
 * Caller reserves salt and tag space even for a response. */
int lab_ss_packet(struct lab_adapter *a,uint8_t *buf,size_t len,int seal){
    if(!a->alg)return (int)len;
    size_t n=sc_aead_key_len(a->alg);
    if(a->modern||len<=n+16||(seal&&!random_bytes(buf,n)))return -1;
    struct lab_cipher c={0};
    int ok=ss_key(a,&c,buf)&&ss_crypt(&c,buf+n,len-n-16,seal)&&remember(a,buf,n);
    lab_cipher_free(&c);
    return ok?(int)(len-n-16):-1;
}

static int derive(const uint8_t *master,const char *label,const uint8_t *id,uint8_t *out,size_t len){
    struct px_kdf_path p[3]={{(const uint8_t *)label,strlen(label)},{id,16},{id?id+34:NULL,8}};
    return !px_vmess_kdf(master,p,id?3:1,out,len);
}
static int vm_header(const uint8_t *key,const uint8_t *iv,const char *kl,const char *il,
                     const uint8_t *id,uint8_t *buf,size_t len){
    uint8_t k[16],nonce[12];
    struct sc_aead a;
    if(!derive(key,kl,id,k,sizeof k)||!derive(iv,il,id,nonce,sizeof nonce)||
       sc_aead_setkey(&a,SC_AES128_GCM,k))return 0;
    int rc=id?sc_aead_open(&a,nonce,id,16,buf,len,buf+len):
              sc_aead_seal(&a,nonce,NULL,0,buf,len,buf+len);
    sc_aead_free(&a);steer_wipe(k,sizeof k);
    return !rc;
}
static int vm_key(struct lab_cipher *c,int sec,const uint8_t *key,const uint8_t *iv){
    uint8_t chacha[32];
    if(sec==4){
        if(sc_hash(SC_MD5,key,16,chacha)||sc_hash(SC_MD5,chacha,16,chacha+16))return 0;
        key=chacha;
    }
    c->keyed=!sc_aead_setkey(&c->aead,sec==4?SC_CHACHA20_POLY1305:SC_AES128_GCM,key);
    steer_wipe(chacha,sizeof chacha);
    if(!c->keyed)return 0;
    memcpy(c->iv,iv,16);
    c->masked=!sc_shake128_init(&c->shake,iv,16);
    return c->masked;
}
static int vm_start(struct lab_session *s,struct proxy_request *r,uint8_t *reply,uint8_t *h){
    uint8_t pre[42],key[16],plain[16],rk[32],ri[32];
    const uint8_t *cmd=s->adapter->credential;
    if(!lab_read(s,pre,sizeof pre)||!derive(cmd,"AES Auth ID Encryption",NULL,key,16)||
       sc_aes_block(key,16,1,pre,plain)||!fresh(plain,120)||px_crc32(plain,12)!=get32(plain+12)||
       !vm_header(cmd,cmd,"VMess Header AEAD Key_Length","VMess Header AEAD Nonce_Length",pre,pre+16,2))return 0;
    size_t n=get16(pre+16);
    if(n<45||n>320||!lab_read(s,h,n+16)||
       !vm_header(cmd,cmd,"VMess Header AEAD Key","VMess Header AEAD Nonce",pre,h,n)||
       px_fnv1a(h,n-4)!=get32(h+n-4)||proxy_vmess(h,n,r)!=PROXY_OK||
       !remember(s->adapter,pre,16))return 0;
    s->padding=(h[34]&8)!=0;
    if(sc_hash(SC_SHA256,h+17,16,rk)||sc_hash(SC_SHA256,h+1,16,ri)||
       !vm_key(&s->rx,h[35]&15,h+17,h+1)||!vm_key(&s->tx,h[35]&15,rk,ri))return 0;
    memset(reply,0,38);reply[1]=4;reply[18]=h[33];
    int ok=vm_header(rk,ri,"AEAD Resp Header Len Key","AEAD Resp Header Len IV",NULL,reply,2)&&
           vm_header(rk,ri,"AEAD Resp Header Key","AEAD Resp Header IV",NULL,reply+18,4);
    steer_wipe(rk,sizeof rk);steer_wipe(ri,sizeof ri);
    return ok;
}
int lab_vm_begin(struct lab_session *s,struct proxy_request *r,uint8_t response[38]){
    uint8_t h[336];
    int ok=vm_start(s,r,response,h);
    steer_wipe(h,sizeof h);
    return ok;
}
static int vm_next(struct lab_cipher *c,int padding,unsigned *pad,unsigned *mask){
    uint8_t tmp[4];
    if(c->count>UINT16_MAX||sc_shake128_read(&c->shake,tmp,padding?4:2))return 0;
    *pad=padding?get16(tmp)%64:0;
    *mask=get16(tmp+(padding?2:0));
    set16(c->iv,c->count++);
    return 1;
}
int lab_vm_read(struct lab_session *s,uint8_t *buf,size_t cap){
    struct lab_cipher *c=&s->rx;
    unsigned pad,mask;
    uint8_t size[2];
    if(!lab_read(s,size,2)||!vm_next(c,s->padding,&pad,&mask))return -1;
    unsigned n=get16(size)^mask;
    if(n>cap||n<16+pad||!lab_read(s,buf,n))return -1;
    n-=16+pad;
    return sc_aead_open(&c->aead,c->iv,NULL,0,buf,n,buf+n)?-1:(int)n;
}
int lab_vm_write(struct lab_session *s,uint8_t *buf,size_t n){
    struct lab_cipher *c=&s->tx;
    unsigned pad,mask;
    uint8_t size[2];
    if(n>16384||!vm_next(c,s->padding,&pad,&mask)||
       sc_aead_seal(&c->aead,c->iv,NULL,0,buf,n,buf+n)||!random_bytes(buf+n+16,pad))return 0;
    set16(size,(unsigned)(n+16+pad)^mask);
    return lab_write(s,size,2)&&lab_write(s,buf,n+16+pad);
}
