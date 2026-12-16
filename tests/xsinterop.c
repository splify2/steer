/* Второй конец стенда hub/interop_test.go. Все сокеты только на loopback. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "xschannel.h"
#include "xsmesh.h"
#include "xsfd.h"
#include "xsinvite.h"
#include "xsquic.h"
#include "xsservice.h"
#include "xswire.h"
#include "qccert.h"

int xs_interop_route(struct xs_session *, const struct xs_conf *, const uint8_t *, size_t,
                     const uint8_t *, size_t);

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "отказ, строка %d\n", __LINE__); return 1; } } while (0)
#ifdef XS_MEMORY
#include <stdatomic.h>
#include "xscmd.h"
#include "xslink.h"
extern int test_protect(void *,int);
static struct xs_fd_control *ctl;
static const char *destination;
static int progress;
static struct xs_fd_stats measured;
static atomic_int path_seen;
/* Проверяем согласованный режим, а не только успешную доставку пакета. */
int __real_xs_upgrade(struct xs_stream *,struct xs_hs *,const struct xs_trust *,
                      struct xs_channel *,struct tls13_keys *,struct tls13_keys *);
int __wrap_xs_upgrade(struct xs_stream *st,struct xs_hs *hs,const struct xs_trust *t,
                      struct xs_channel *ch,struct tls13_keys *tx,struct tls13_keys *rx) {
    unsigned flags=hs->peer.flags;
    int rc=__real_xs_upgrade(st,hs,t,ch,tx,rx);
    const char *path=getenv("XS_TEST_PATH_BITS");
    if (!rc && path && ch->mask==XS_TUN) {
        if (ch->mode!=XS_PATH || (flags & (XS_FLAG_PATH|XS_FLAG_SWITCH|0x02))!=strtoul(path,NULL,0)
            || ch->switches!=!!(flags & XS_FLAG_SWITCH)) {
            fprintf(stderr,"IK: flags=%02x, mode=%d, XSW1=%d\n",flags,ch->mode,ch->switches);
            abort();
        }
        path_seen=1;
    }
    return rc;
}
static int agreed(const char *feature) {
    const char *off=getenv("XS_TEST_WITHOUT");
    return !off || strcmp(off,feature)!=0;
}
int __real_xs_datagram_seal(struct xs_datagrams *,uint8_t *,size_t);
int __wrap_xs_datagram_seal(struct xs_datagrams *d,uint8_t *p,size_t n) {
    const char *mtu=getenv("XS_TEST_MTU");
    if (mtu && d->service==1 && atoi(mtu)>1200) {
        if (!agreed("DATAGRAM") || d->wide || !n || n>1100 ||
            (p[16]>>4!=4 && (!agreed("classes") || p[16]!=8))) {
            fprintf(stderr,"несогласованный DATAGRAM, длина %zu, тип %02x\n",n,n?p[16]:0);
            abort();
        }
    }
    return __real_xs_datagram_seal(d,p,n);
}
static void capture_stats(void *arg,const struct xs_fd_stats *s) {
    (void)arg;
    const char *mtu=getenv("XS_TEST_MTU");
    if (mtu && s->up && s->quic && (s->datagram!=agreed("DATAGRAM") ||
        s->classes!=agreed("classes") || s->mtu!=atoi(mtu))) {
        fprintf(stderr,"QUIC, MTU %d (ожидался %s), DATAGRAM %d, классы %d\n",
                s->mtu,mtu,s->datagram,s->classes);
        abort();
    }
    measured=*s;
}
static _Atomic int saved;
static uint64_t renewed;
static int short_lived,extended,revoked,logged;
static void journal(void *arg,const char *line) {
    (void)arg;
    if (strstr(line,"обновлён без отключения")) extended++;
    if (strstr(line,"подписанный отзыв")) logged++;
}
static int persist(void *arg,const char *p,size_t n) {
    (void)arg;
    struct xs_conf c;
    struct xs_secrets k;
    char err[256];
    if (xs_conf_parse(p,n,XS_ROLE_SPOKE,&c,&k,err,sizeof err)) abort();
    xs_conf_wipe(&k);
    if (!strcmp(c.trust.expected,"paris.test.xst")) {
        int fd=open(destination,O_CREAT|O_TRUNC|O_WRONLY,0600);
        if (fd<0 || write(fd,p,n)!=(ssize_t)n || close(fd)) abort();
        saved++;
    }
    return 0;
}
static void observe(void *arg,const struct xs_fd_stats *s) {
    (void)arg;
    if (s->resets) {
        if (s->resets!=1 || s->last_down_code!=XS_DOWN_REVOKED || !strstr(s->last_down,"отзыв")) abort();
        revoked=1;
    }
    if (!s->up || !s->mtu) return;
    if (progress==1 && !strcmp(s->node,"paris.test.xst")) {
        if (s->requested || strcmp(s->last_switch_reason,"manual") ||
            !s->last_switch_ms || s->last_switch_conn || s->pinned) abort();
        if (s->channel_until<renewed-900) short_lived=1;
    }
    if (!s->classes || !s->certificate_until || s->quic) abort();
    if (!progress && s->requested==30000 && s->mode==2 && s->target==20000 && s->bulk) {
        if (!s->pinned || s->last_switch_ms || *s->last_switch_reason) abort();
        renewed=s->certificate_until+900;
        if (!xs_fd_select(ctl,"ZZ") || xs_fd_select(ctl,"FR")) abort();
        progress=1;
    } else if (progress==1 && saved && extended && s->channel_until==renewed-900 && !strcmp(s->node,"paris.test.xst") && s->certificate_until==renewed) {
        progress=2;
        if (xs_fd_refresh(ctl)) abort();
    }
}
static void visit_node(void *arg,const struct xs_fd_node *node) {
    unsigned *seen=arg;
    if (node->modes!=1) abort();
    if (node->selected && !strcmp(node->name,"home.test.xst")) *seen|=1;
    if (!node->selected && !strcmp(node->country,"FR")) *seen|=2;
}
static int chain(const char *file,const char *out) {
    alarm(18);
    destination=out;
    char raw[XS_CONF_MAX+1];
    FILE *f=fopen(file,"r");
    REQUIRE(f);
    size_t n=fread(raw,1,sizeof raw,f);
    REQUIRE(feof(f) && !fclose(f));
    int tun[2],stop[2];
    REQUIRE(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,tun) && !pipe(stop));
    uint8_t ip[]={0x45,0,0,28,0,0,0,0,64,17,0x66,0x35,10,77,0,1,10,77,0,2,4,0,4,1,0,8,0,0};
    REQUIRE(write(tun[1],ip,sizeof ip)==sizeof ip);
    struct xs_fd_options o={.tun=tun[0],.stop=stop[0],.protect=test_protect};
    unsigned seen=0;
    REQUIRE(xs_fd_nodes(raw,n,visit_node,&seen)==2 && seen==3);
    struct xs_fd_events e={.stats=observe,.profile=persist,.log=journal,.cache_dir=getenv("XS_CACHE")};
    ctl=xs_fd_new();
    REQUIRE(ctl && !xs_fd_initial(ctl,"home.test.xst"));
    REQUIRE(xs_run_fd_ex(&o,raw,n,ctl,&e)==3 && progress==2 && saved);
    REQUIRE(short_lived && extended==1 && logged==1 && revoked);
    xs_fd_free(ctl);
    return 0;
}
#endif
int main(int argc, char **argv) {
#ifdef XS_MEMORY
    if (argc==4 && !strcmp(argv[1],"revocations"))
        return cmd_xsteer_service(argv[2],NULL,argv[3],1);
    if (argc==4 && !strcmp(argv[1],"chain")) return chain(argv[2],argv[3]);
    if (argc==3 && !strcmp(argv[1],"guest")) {
        char link[XS_INVITE_MAX+2];
        REQUIRE(fgets(link,sizeof link,stdin));
        link[strcspn(link,"\r\n")]=0;
        struct xs_fd_options o={.protect=test_protect};
        return xs_fd_bootstrap(&o,link,NULL,argv[2]);
    }
#endif
    REQUIRE(argc == 5 || argc == 7);
    int dg = -1, loss = argc > 5 && !strcmp(argv[5],"loss");
    int hub = !strcmp(argv[1], "hub"), port = atoi(argv[3]), fd;
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    /* Стенд Go передаёт уже открытый носитель без TLSMode в файле. */
    char raw[XS_CONF_MAX+1] = "[Interface]\nTLSMode = legacy\n";
    FILE *fixture=fopen(argv[4],"r");
    REQUIRE(fixture && fgets(raw+128,128,fixture) && !strncmp(raw+128,"[Interface]",11));
#ifdef XS_MEMORY
    const int app=getenv("XS_TEST_FD")!=NULL;
    if (app) {
        const char *ca=getenv("XS_INTEROP_CA");
        if (ca) snprintf(raw,sizeof raw,"[Interface]\nTLSName = test.example\nTLSCAFile = %s\nTransport = %s\n",ca,getenv("XS_TEST_AUTO") ? "auto" : "tcp");
        else strcat(raw,"Transport = quic\n");
    }
#endif
    size_t off=strlen(raw);
    size_t got=fread(raw+off,1,sizeof(raw)-off,fixture);
    REQUIRE(feof(fixture) && !fclose(fixture));
#ifdef XS_MEMORY
    if (app) {
        int tun[2];
        REQUIRE(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,tun));
        struct xs_fd_options options={.tun=tun[0],.stop=4,.protect=test_protect};
        uint8_t ip[]={0x45,0,0,28,0,0,0,0,64,17,0x66,0x35,10,77,0,1,10,77,0,2,4,0,4,1,0,8,0,0};
        REQUIRE(write(tun[1],ip,sizeof ip)==sizeof ip);
        ip[11]=0x33; ip[15]=3;
        REQUIRE(write(tun[1],ip,sizeof ip)==sizeof ip);
        if (!strcmp(argv[2],"quic")) {
            struct xs_fd_events e={.stats=capture_stats};
            REQUIRE(!xs_run_fd_ex(&options,raw,off+got,NULL,&e));
#ifdef SO_RXQ_OVFL
            REQUIRE(measured.drops.kernel==7 && measured.dropped==7);
#endif
            REQUIRE(measured.resets==0);
            REQUIRE(!getenv("XS_TEST_PATH_BITS") || path_seen);
        } else REQUIRE(!xs_run_fd(&options,raw,off+got));
        close(tun[0]);
        close(tun[1]);
        if (!strcmp(argv[2],"quic")) pthread_exit(NULL);
        return 0;
    }
#endif
    if (xs_conf_parse(raw,off+got, hub ? XS_ROLE_HUB : XS_ROLE_SPOKE, &c, &sec, err, sizeof(err))) {
        fprintf(stderr, "%s\n", err); return 2;
    }
    int probe=argc>5 && !strcmp(argv[5],"probe");
    int relay=argc>5 && !strcmp(argv[5],"relay");
    int switching=argc>5 && !strcmp(argv[5],"switch");
    int mesh=argc>5 && !strcmp(argv[5],"mesh");
    int meter=switching || (argc>5 && !strcmp(argv[5],"meter"));
    if (probe && !hub) {
        struct xp_dial dial={.conf=&c,.sec=&sec};
        struct xp_path path={.addr.s_addr=htonl(INADDR_LOOPBACK),.port=(uint16_t)port,
                              .transport=!strcmp(argv[2],"quic") ? 2 : 1};
        memcpy(path.key,c.peer[0].pub,32);
        struct xp_quality quality={0};
        struct xp_report report={.rate=8000};
        REQUIRE(!xp_probe(&dial,&path,0,&report,&quality));
        REQUIRE(quality.rate && quality.rtt);
        xs_conf_wipe(&sec);
        if (path.transport==2) pthread_exit(NULL);
        return 0;
    }
    if (!strcmp(argv[2],"memory")) {
        fd=3;
        const char *ca=getenv("XS_INTEROP_CA");
        if (!hub && ca) {
            REQUIRE(strlen(ca)<sizeof c.tls_ca_file && !fcntl(fd,F_SETFL,O_NONBLOCK));
            strcpy(c.tls_name,"test.example");
            strcpy(c.tls_ca_file,ca);
            fd=xs_tcp_profile(&c,fd);
        }
        if (hub) { puts("1"); fflush(stdout); }
    } else if (!strcmp(argv[2], "quic")) {
        uint16_t p;
        if (hub) {
            struct qc_srv_cfg cfg = { .bind_host = "127.0.0.1",
                .cert_der = qc_cert_der, .cert_n = sizeof qc_cert_der,
                .key_der = qc_key_der, .key_n = sizeof qc_key_der };
            fd = xs_quic_serve(&cfg, &p, loss ? &dg : NULL);
            REQUIRE(fd >= 0);
            printf("%u\n", p); fflush(stdout);
        } else {
            struct qc_cfg cfg = { .host = "127.0.0.1", .port = (uint16_t)port, .insecure = 1, .sni = "localhost" };
            fd = xs_quic_connect(&cfg, loss ? &dg : NULL);
        }
    } else {
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                                 .sin_port = htons((uint16_t)port) };
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (!hub) REQUIRE(!connect(fd, (void *)&a, sizeof(a)));
        else {
            socklen_t len = sizeof(a);
            REQUIRE(!bind(fd, (void *)&a, len) && !listen(fd, 1) && !getsockname(fd, (void *)&a, &len));
            printf("%d\n", ntohs(a.sin_port)); fflush(stdout);
            int l = fd;
            fd = accept(l, NULL, NULL); close(l);
        }
    }
    REQUIRE(fd >= 0);
    struct xs_session s;
    int sync_list = argc > 5 && !strcmp(argv[5], "list");
    int link = sync_list || (argc > 5 && (!strcmp(argv[5], "link") || !strcmp(argv[5], "pending")));
    int dns = argc > 5 && !strcmp(argv[5], "dns");
    int live = hub && argc > 5 && !strcmp(argv[5],"live");
    uint16_t mask = (probe || relay || mesh) ? XS_LINK : argc == 5 || live || meter ? XS_TUN : loss ? XS_LOSSLESS : dns ? XS_DNS : link ? XS_LINK : XS_DOWN;
    int mode=meter ? XS_PATH : hub || argc==5 || dns || loss || sync_list ? 0 : link ? 1 : 2;
    if (xs_session_start(&s,fd,&c,&sec,hub,mask,(uint8_t)mode)) {
        close(fd);
        /* Даём насосу QUIC закрыть соединение при отказе в проверке. */
        if (!strcmp(argv[2],"quic")) usleep(100000);
        return 1;
    }
    if (relay || mesh) {
        struct xp_report remote={0};
        int rc=xp_serve_report(&s,&c,&sec,0,&remote);
        REQUIRE(rc>=0);
        if (mesh) {
            char key[XS_KEY_B64+1];
            xs_key_encode(s.key,key);
            printf("{\"хаб/%s/1\":{\"rate_kbps\":%u,\"rtt_us\":%u}}\n",key,remote.rate,remote.rtt);
            goto done;
        }
        if (!rc) goto done;
        xs_session_stop(&s);
        REQUIRE(!xs_session_start(&s,fd,&c,&sec,1,XS_TUN,0));
    }
    if (probe) {
        REQUIRE(!xp_serve(&s,&c,&sec,0));
        goto done;
    }
    if (meter) {
        uint8_t bytes[XP_SIZE], what, *body;
        uint32_t channel;
        size_t len;
        struct xp_report report={.cap.cpu=90000,.rate=8000,.kind=XP_SHELF,.confidence=95};
        if (!hub) {
            xp_encode(bytes,&report);
            uint8_t message[XP_SIZE+8+4]={[XP_SIZE+7]=7};
            memcpy(message,bytes,XP_SIZE);
            REQUIRE(!xs_session_send(&s,XP_REPORT,1,message,XP_SIZE+8+(s.channel.receive?4:0)));
        }
        for (;;) {
            int rc=xs_session_recv(&s,&what,&channel,&body,&len);
            REQUIRE(rc>=0);
            if (rc) break;
            struct pollfd f={.fd=fd,.events=POLLIN};
            REQUIRE(poll(&f,1,5000)>0);
        }
        REQUIRE(channel==1 && what==(hub ? XP_REPORT : XP_REPLY) && len>=XP_SIZE);
        REQUIRE(hub ? !xp_decode_report(&report,body,len) : !xp_decode(&report,body,XP_SIZE));
        if (hub) {
            struct xp_meter m={0};
            xp_reply(&s,&c,&m,&report,1);
            struct pollfd ack={.fd=fd,.events=POLLIN};
            REQUIRE(poll(&ack,1,4000)>0);
        } else REQUIRE(report.cap.cpu && report.received);
        if (s.channel.receive) {
            REQUIRE(len>=XP_SIZE+17);
            body+=17;
            len-=17;
        }
        if (switching) {
            REQUIRE(len>XP_SIZE+6 && !memcmp(body+XP_SIZE,"XSQ2",4));
            const uint8_t *raw=body+XP_SIZE+6;
            size_t size=((size_t)raw[-2]<<8)|raw[-1];
            struct xp_list list;
            REQUIRE(size<=len-XP_SIZE-6 && !xp_verify(&list,raw,size,&c.trust,(uint64_t)time(NULL)));
            REQUIRE(list.count==2 && len==XP_SIZE+6+size+list.count*8);
            struct xp_node *entry=&list.node[1];
            uint32_t rate,rtt;
            memcpy(&rate,raw+size+8,4);
            memcpy(&rtt,raw+size+12,4);
            REQUIRE(ntohl(rate)>0 && ntohl(rtt)>0 && entry->modes&1);
            struct xp_path path={.addr=entry->addr,.port=entry->port,.transport=1};
            memcpy(path.key,entry->key,32);
            strcpy(path.name,entry->name);
            struct xp_dial dial={.conf=&c,.sec=&sec};
            struct xp_quality quality={0};
            REQUIRE(!xp_probe(&dial,&path,0,&report,&quality) && quality.rate);
            int next=xp_dial(&dial,&path);
            REQUIRE(next>=0);
            struct xs_session alt;
            REQUIRE(!xs_session_start(&alt,next,&c,&sec,0,XS_TUN,XS_PATH));
            REQUIRE(!memcmp(alt.key,c.peer[0].pub,32));
            xs_session_stop(&alt);
            close(next);
        }

        goto done;
    }
    if (loss) {
        struct xs_datagrams d;
        REQUIRE(dg >= 0 && !xs_datagrams_start(&d, &s));
        uint8_t packet[1132], saved[1132];
        if (!hub) {
            memcpy(packet+16, "test", 4);
            REQUIRE(!xs_datagram_seal(&d, packet, 4));
            REQUIRE(send(dg, packet, 36, 0) == 36);
        }
        struct pollfd ready = { .fd = dg, .events = POLLIN };
        REQUIRE(poll(&ready, 1, 3000) > 0 && recv(dg, packet, sizeof(packet), 0) == 36);
        memcpy(saved, packet, 36);
        packet[0] ^= 1;
        REQUIRE(xs_datagram_open(&d, packet, 36));
        memcpy(packet, saved, 36);
        REQUIRE(!xs_datagram_open(&d, packet, 36) && !memcmp(packet+16, "test", 4));
        REQUIRE(xs_datagram_open(&d, saved, 36));
        if (hub) {
            REQUIRE(!xs_datagram_seal(&d, packet, 4) && send(dg, packet, 36, 0) == 36);
            struct pollfd f = { .fd = fd, .events = POLLIN };
            REQUIRE(poll(&f, 1, 5000) > 0);
        }
        close(dg);
        xs_datagrams_stop(&d);
        goto done;
    }
    if (dns) {
        if (hub) REQUIRE(!xs_dns_serve(&s, &c));
        else {
            uint8_t q[] = { 12, 34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 }, *r;
            size_t rn;
            REQUIRE(!xs_dns_query(&s, q, sizeof(q), &r, &rn));
            REQUIRE(rn == sizeof(q) + 16 && r[rn-1] == 7);
            uint8_t z[] = {12,34,1,0,0,1,0,0,0,0,0,0,2,'a','a',4,'t','e','s','t',3,'x','s','t',0,0,1,0,1};
            REQUIRE(!xs_dns_query(&s,z,sizeof z,&r,&rn));
            REQUIRE(rn==sizeof z+32 && r[7]==2 && !memcmp(r+rn-4,(uint8_t[]){10,77,0,1},4));
            z[sizeof z-3]=28;
            REQUIRE(!xs_dns_query(&s,z,sizeof z,&r,&rn));
            REQUIRE(rn==sizeof z+28 && r[7]==1 && r[rn-16]==0xfd);
            z[13]='z';
            REQUIRE(!xs_dns_query(&s,z,sizeof z,&r,&rn));
            REQUIRE(r[3]==3 && !r[7]);
        }
        goto done;
    }
    if (argc > 5 && !live && !relay) {
        if (hub) REQUIRE(!xs_service_serve(&s, &c));
        else REQUIRE(xs_service_client(&s, &c, &sec, link ? NULL : argv[5], argv[6]) ==
                     (!strcmp(argv[5], "pending") ? 2 : 0));
        goto done;
    }
    uint8_t b[128], op, *p;
    uint32_t id;
    size_t n;
    /* Два IPv4/UDP-пакета, второй с адресом за пределами AllowedIPs. */
    uint8_t ip[] = { 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x66, 0x35, 10, 77, 0, 1,
                     10, 77, 0, 2, 4, 0, 4, 1, 0, 8, 0, 0 };
    uint8_t other[sizeof(ip)];
    memcpy(other, ip, sizeof(ip));
    other[11] = 0x33;
    other[15] = 3;
    struct xs_frame batch[] = { { ip, sizeof(ip) }, { other, sizeof(other) } };
    size_t size = xs_batch_build(b, sizeof(b), batch, 2);
    REQUIRE(size > 0);
    if (!hub) {
        REQUIRE(!xs_session_send(&s, 1, 0, b, size));
        REQUIRE(xs_probe_build(b, sizeof(b), 128) == 128);
        REQUIRE(!xs_session_send(&s, 1, 0, b, 128));
    }
    for (int j = hub ? 0 : 1; j < 2; j++) {
        for (;;) {
            int rc = xs_session_recv(&s, &op, &id, &p, &n);
            REQUIRE(rc >= 0);
            if (rc) {
                if (live && n && (p[0] == XS_CTL_PROBE || p[0] == XS_CTL_MTU)) continue;
                break;
            }
            struct pollfd f = { .fd = fd, .events = POLLIN };
            REQUIRE(poll(&f, 1, 5000) > 0);
        }
        REQUIRE(op == 1 && !id);
        if (!j) {
            REQUIRE(n == size && !memcmp(b, p, n));
            REQUIRE(!xs_interop_route(&s, &c, p, n, ip, sizeof(ip)));
            if (live) {
                REQUIRE(!xs_session_send(&s, 1, 0, ip, sizeof(ip)));
                struct pollfd f = { .fd = fd, .events = POLLIN };
                REQUIRE(poll(&f, 1, 5000) > 0);
                goto done;
            }
        }
    }
    if (hub) {
        REQUIRE(xs_probe_size(p, n) == 128);
        n = xs_pack_build(b, sizeof(b), 128);
        REQUIRE(n && !xs_session_send(&s, 1, 0, b, n));
        struct pollfd f = { .fd = fd, .events = POLLIN };
        REQUIRE(poll(&f, 1, 5000) > 0);
    } else REQUIRE(xs_pack_size(p, n) == 128);
done:
#ifndef XS_MEMORY
    if (!hub && !strcmp(argv[2], "quic")) {
        shutdown(fd, SHUT_WR);
        struct pollfd f = { .fd = fd, .events = POLLIN };
        REQUIRE(poll(&f, 1, 2000) > 0);
    }
#endif
    xs_session_stop(&s);
    xs_conf_wipe(&sec);
    close(fd);
    /* Насос должен успеть отправить CONNECTION_CLOSE до выхода процесса. */
    if (!strcmp(argv[2], "quic")) pthread_exit(NULL);
    return 0;
}
