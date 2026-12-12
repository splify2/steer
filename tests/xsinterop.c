/* Второй конец стенда hub/interop_test.go. Все сокеты только на loopback. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include "xschannel.h"
#include "xsquic.h"
#include "xsmesh.h"
#include "xsservice.h"
#include "xswire.h"
#include "qccert.h"

int xs_interop_route(struct xs_session *, const struct xs_conf *, const uint8_t *, size_t,
                     const uint8_t *, size_t);

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "отказ, строка %d\n", __LINE__); return 1; } } while (0)
int main(int argc, char **argv) {
    REQUIRE(argc == 5 || argc == 7);
    int dg = -1, loss = argc > 5 && !strcmp(argv[5],"loss");
    int hub = !strcmp(argv[1], "hub"), port = atoi(argv[3]), fd;
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    if (xs_conf_load(argv[4], hub ? XS_ROLE_HUB : XS_ROLE_SPOKE, &c, &sec, err, sizeof(err))) {
        fprintf(stderr, "%s\n", err); return 2;
    }
    if (!strcmp(argv[2], "quic")) {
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
    int relay=argc>5 && !strcmp(argv[5],"relay");
    int mesh=argc>5 && !strcmp(argv[5],"mesh");
    int change=argc>5 && !strcmp(argv[5],"switch");
    int meter=change || (argc>5 && !strcmp(argv[5],"meter"));
    int probe=argc>5 && !strcmp(argv[5],"probe");
    uint16_t mask = mesh || relay || probe?XS_LINK:meter?XS_TUN: argc == 5 || live ? XS_TUN : loss ? XS_LOSSLESS : dns ? XS_DNS : link ? XS_LINK : XS_DOWN;
    REQUIRE(!xs_session_start(&s, fd, &c, &sec, hub, mask, probe?XS_TEST_PATH:meter?XS_PATH:hub || argc == 5 || dns || loss || sync_list ? 0 : link ? 1 : 2));
    if (relay || mesh) {
        struct xp_report remote={0};
        int inner=xp_serve_report(&s,&c,&sec,0,&remote);
        REQUIRE(inner>=0);
        if (mesh) {
            char pub[XS_KEY_B64+1];
            xs_key_encode(s.key,pub);
            printf("{\"хаб/%s/1\":{",pub);
            printf("\"rate_kbps\":%u,\"rtt_us\":%u",remote.rate,remote.rtt);
            puts("}}");
        }
        if (!inner) goto done;
        xs_session_stop(&s);
        REQUIRE(!xs_session_start(&s,fd,&c,&sec,1,XS_TUN,0));
    }
    if (probe) {
        struct xp_report report={.rate=8000};
        struct xp_quality quality={0};
        if (hub) REQUIRE(!xp_serve(&s,&c,&sec,0));
        else REQUIRE(!xp_measure_session(&s,&report,&quality) && quality.rate && quality.rtt);
        goto done;
    }
    if (meter) {
        struct xp_report report={.rate=8000,.kind=XP_SHELF,.confidence=95,.cap={.cpu=90000}};
        struct xp_meter m={0};
        uint8_t buf[XP_SIZE],op,*body;
        uint32_t id;
        size_t n;
        if (!hub) {
            xp_encode(buf,&report);
            REQUIRE(!xs_session_send(&s,XP_REPORT,1,buf,sizeof buf));
        }
        for (;;) {
            int rc=xs_session_recv(&s,&op,&id,&body,&n);
            REQUIRE(rc>=0);
            if (rc>0) break;
            struct pollfd f={.fd=fd,.events=POLLIN};
            REQUIRE(poll(&f,1,3000)>0);
        }
        REQUIRE(id==1 && op==(hub?XP_REPORT:XP_REPLY) && n>=XP_SIZE && !xp_decode(&report,body,XP_SIZE));
        if (change) {
            struct xp_list l;
            REQUIRE(!xp_directory(&l,body+XP_SIZE,n-XP_SIZE,&c.trust,(uint64_t)time(NULL)) && l.count==2);
            const struct xp_node *v=l.node+1;
            REQUIRE(v->rate==51000 && v->rtt==23000 && (v->modes&1));
            struct xp_path path={.transport=1,.addr=v->addr,.port=v->port};
            memcpy(path.key,v->key,32);
            struct xp_dial d={.conf=&c,.sec=&sec};
            struct xp_quality q={0};
            REQUIRE(!xp_probe(&d,&path,0,&report,&q) && q.rate && q.rtt);
            int next=xp_dial(&d,&path);
            struct xs_session replacement;
            REQUIRE(next>=0 && !xs_session_start(&replacement,next,&c,&sec,0,XS_TUN,XS_PATH));
            xs_session_stop(&replacement);
            close(next);
        }
        if (hub) {
            REQUIRE(report.kind==XP_SHELF && report.rate==8000 && report.cap.cpu==90000);
            xp_reply(&s,&c,&m,&report,id);
            struct pollfd f={.fd=fd,.events=POLLIN};
            REQUIRE(poll(&f,1,5000)>0);
        } else REQUIRE(report.cap.cpu && report.received);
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
        if (hub) REQUIRE(!xs_dns_serve(&s, c.resolver_port));
        else {
            uint8_t q[] = { 12, 34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 1, 0, 1 }, *r;
            size_t rn;
            REQUIRE(!xs_dns_query(&s, q, sizeof(q), &r, &rn));
            REQUIRE(rn == sizeof(q) + 16 && r[rn-1] == 7);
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
    if (!hub && !strcmp(argv[2], "quic")) {
        shutdown(fd, SHUT_WR);
        struct pollfd f = { .fd = fd, .events = POLLIN };
        REQUIRE(poll(&f, 1, 2000) > 0);
    }
    xs_session_stop(&s);
    xs_conf_wipe(&sec);
    close(fd);
    /* Насос должен успеть отправить CONNECTION_CLOSE до выхода процесса. */
    if (!strcmp(argv[2], "quic")) pthread_exit(NULL);
    return 0;
}
