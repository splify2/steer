/* Independent server interop driver. Fixed public lab UUID, numeric echo target. */
#define _POSIX_C_SOURCE 200809L
#include "transport.h"
#include "sublink.h"
#include <stdatomic.h>
#include <stdio.h>

static atomic_int sockets;
static int count_socket(void *ctx, int fd) {
    (void)ctx;
    (void)fd;
    atomic_fetch_add(&sockets, 1);
    return 0;
}
#include <stdlib.h>
#include <string.h>
#include <time.h>
int main(int argc,char **argv) {
    if(argc!=5 && argc!=6)return 2;
    size_t length=strlen(argv[4]);if(length>32)return 2;
    int half=argc==6;
    struct tr_node node={.host="127.0.0.1",.port=(uint16_t)atoi(argv[1]),.type="xhttp",
        .security="tls",.sni="localhost",.fp="chrome",.insecure=1,.path="/lab",.mode=argv[2]};
    if(!strcmp(argv[2],"tcp"))node.type="tcp";
    if(!strcmp(argv[2],"grpc")){node.type="grpc";node.mode="gun";node.service="lab";}
    const char *fp = getenv("STEER_TEST_FP");
    if (fp) node.fp = fp;
    const char *reality_key = getenv("STEER_TEST_REALITY_KEY");
    if (reality_key) { node.security="reality"; node.pbk=reality_key; node.sid="abcd"; }
    struct vless_node parsed;
    const char *profile = getenv("STEER_TEST_SUB");
    if (profile) {
        char decoded[8192];
        const char *text = vless_sub_text(profile, strlen(profile), decoded, sizeof decoded);
        if (vless_parse_sub(text, &parsed, 1, NULL) != 1) return 2;
        sl_tr_node(&parsed, &node);
        /* Стенд всегда локален. Подписка содержит условное имя, так как
         * адрес петли в обычной подписке считается заглушкой панели. */
        node.host = "127.0.0.1";
        node.port = (uint16_t)atoi(argv[1]);
        node.insecure = 1;
    }
    struct xh_config cfg;
    struct tr_node down;
    int mux = getenv("STEER_TEST_XMUX") != NULL;
    int defaults = !mux && !half && !strcmp(node.type, "xhttp");
    int others = defaults ? 3 : mux ? 1 : 0;
    if (node.xh && node.xh->download) {
        cfg = *node.xh;
        down = *cfg.download;
        down.host = "127.0.0.1";
        down.insecure = 1;
        cfg.download = &down;
        node.xh = &cfg;
    }
    if (mux && !strcmp(node.mode, "stream-one")) {
        /* Самоподписанный сертификат стенда. Причина отказа должна перейти
         * от установщика TLS в поток, который печатает результат пробы. */
        struct transport rejected;
        node.insecure = 0;
        int err = transport_open(&rejected, &node, 5);
        if (!err) transport_close(&rejected);
        if (err != TLS13_ECERT || !tls13_verify_reason()[0]) {
            fprintf(stderr, "потеряна причина отказа TLS, код %d\n", err);
            return 1;
        }
        node.insecure = 1;
    }
    if (others) transport_set_socket_prepare(count_socket, NULL);
    struct transport initial;int rc=transport_open(&initial,&node,5);
    if(rc){fprintf(stderr,"open error %d\n",rc);return 1;}
    if (profile && !strcmp(node.security, "tls") &&
        (!strcmp(node.type, "tcp") || !strcmp(node.type, "ws") || !strcmp(node.type, "httpupgrade")) &&
        strcmp(initial.link.tls.alpn, "http/1.1")) {
        fprintf(stderr, "сервер выбрал другой ALPN: %s\n", initial.link.tls.alpn);
        transport_close(&initial);
        return 1;
    }
    /* Same ownership transfer as vl_take: one owner survives, io.ctx rebased. */
    struct transport *t=malloc(sizeof(*t));if(!t){transport_close(&initial);return 2;}
    memcpy(t,&initial,sizeof(*t));memset(&initial,0,sizeof(initial));initial.link.fd=-1;
    transport_moved(t);
    transport_live(t);
    static struct transport extra[3];
    for (int i = 0; i < others; i++) {
        rc = transport_open(&extra[i], &node, 5);
        if (rc) { fprintf(stderr, "сеанс %d: %d\n", i + 2, rc); return 1; }
        transport_live(&extra[i]);
        int expected = defaults ? (i == 0 ? 2 : 3) : node.xh && node.xh->download ? 2 : 1;
        if (atomic_load(&sockets) != expected) {
            fprintf(stderr, "соединений %d, ожидалось %d\n", atomic_load(&sockets), expected);
            return 1;
        }
    }
    struct timespec begin;
    clock_gettime(CLOCK_MONOTONIC, &begin);
    unsigned char request[64]={0},received[64];size_t count=0;
    request[16]=1; /* UUID 00000000-0000-0000-0000-000000000001 */
    request[18]=1;unsigned port=(unsigned)atoi(argv[3]);request[19]=(unsigned char)(port>>8);request[20]=(unsigned char)port;
    request[21]=1;request[22]=127;request[25]=1;
    memcpy(request+26,argv[4],length);
    rc=transport_write(t,request,26+length);
    if(rc){fprintf(stderr,"write error %d\n",rc);transport_close(t);free(t);return 1;}
    for (int i = 0; i < others; i++) {
        request[26] = argv[4][0] ^ (i + 1);
        if (transport_write(&extra[i], request, 26 + length)) return 1;
    }
    if(half) {
        for(int tries=0;tries<5000;tries++) {
            rc=transport_shutdown_write(t);
            if(rc!=1)break;
            struct timespec ts={0,1000000};nanosleep(&ts,NULL);
        }
        if(rc){fprintf(stderr,"shutdown error %d\n",rc);transport_close(t);free(t);return 1;}
    }
    for(int tries=0;tries<5000 && count<length+2;tries++) {
        unsigned char buf[32768];size_t n=0;
        rc=transport_read(t,buf,sizeof(buf),&n);
        if(rc){fprintf(stderr,"read error %d\n",rc);break;}
        if(n>sizeof(received)-count){rc=-1;break;}
        memcpy(received+count,buf,n);count+=n;
        struct timespec ts={0,1000000};nanosleep(&ts,NULL);
    }
    for (int k = 0; k < others; k++) {
        unsigned char other[64];
        size_t used = 0;
        for (int i = 0; i < 5000 && used < length + 2; i++) {
            size_t n;
            if (transport_read(&extra[k], other + used, sizeof other - used, &n)) return 1;
            used += n;
            struct timespec ts = {0, 1000000};
            nanosleep(&ts, NULL);
        }
        transport_close(&extra[k]);
        request[26] = argv[4][0] ^ (k + 1);
        if (used != length + 2 || other[0] || other[1] || memcmp(other + 2, request + 26, length)) return 1;
    }
    if (mux) {
        struct timespec end;
        clock_gettime(CLOCK_MONOTONIC, &end);
        long ms = (end.tv_sec - begin.tv_sec) * 1000 + (end.tv_nsec - begin.tv_nsec) / 1000000;
        if (!strcmp(node.mode, "packet-up") && ms < 135) {
            fprintf(stderr, "три POST за %ld мс при интервале 75 мс\n", ms);
            return 1;
        }
    }
    int terminal=0;
    if(half && !rc && count==length+2) {
        for(int tries=0;tries<5000;tries++) {
            unsigned char buf[32768];size_t n=0;
            int end=transport_read(t,buf,sizeof(buf),&n);
            if(end){terminal=transport_read_end(t,end);break;}
            if(n){terminal=2;break;}
            struct timespec ts={0,1000000};nanosleep(&ts,NULL);
        }
    }
    int status=t->h2.status;transport_close(t);free(t);
    if(rc||count!=length+2||received[0]||received[1]||memcmp(received+2,argv[4],length)) {
        fprintf(stderr,"echo mismatch rc=%d bytes=%zu expected=%zu status=%d\n",rc,count,length+2,status);return 1;
    }
    if(half && terminal!=1){fprintf(stderr,"terminal classification=%d\n",terminal);return 1;}
    puts("transportprobe real upstream echo PASS");return 0;
}
