/* Измеряем на выходе пакетного fd, включая очередь и запись в TUN.
 * Стандартный ввод — дескриптор остановки от стенда Go. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
#include "xsfd.h"
#include "xschannel.h"

static int tun[2],size;
static unsigned total,received;
static atomic_int done;
static struct xs_fd_stats last;
static int connected;
static struct timespec first,end;

static void stats(void *arg,const struct xs_fd_stats *s) {
    (void)arg;
    last=*s;
    if (s->up && s->mtu) connected=s->datagram ? 2 : 1;
}
static void *sink(void *arg) {
    uint8_t pkt[2048],*seen=arg;
    for (;;) {
        ssize_t n=read(tun[1],pkt,sizeof pkt);
        if (n<0) {
            if (done) return NULL;
            struct pollfd f={tun[1],POLLIN,0};
            poll(&f,1,20);
            continue;
        }
        if (n!=size || pkt[9]!=17) abort();
        uint32_t seq;
        memcpy(&seq,pkt+28,4);
        seq=ntohl(seq);
        if (seq>=total || seen[seq]) abort();
        seen[seq]=1;
        clock_gettime(CLOCK_MONOTONIC,&end);
        if (!received++) first=end;
    }
}
int main(int argc,char **argv) {
    if (argc!=5) return 2;
    alarm(20);
    size=atoi(argv[2]);
    total=(unsigned)atoi(argv[3]);
    static char profile[XS_CONF_MAX+1];
    FILE *f=fopen(argv[1],"r");
    if (!f) return 2;
    size_t n=fread(profile,1,sizeof profile,f);
    if (!feof(f) || fclose(f) || socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,tun)) return 2;
    struct xs_fd_options o={.tun=tun[0],.stop=STDIN_FILENO};
    struct xs_fd_events e={.stats=stats};
    pthread_t th;
    uint8_t *seen=calloc(total,1);
    if (!seen || xs_thread(&th,sink,seen)) return 2;
    int rc=xs_run_fd_ex(&o,profile,n,NULL,&e);
    done=1;
    pthread_join(th,NULL);
    free(seen);
    close(tun[0]);
    close(tun[1]);
    double elapsed=end.tv_sec-first.tv_sec+(end.tv_nsec-first.tv_nsec)*1e-9;
    if (elapsed<3) elapsed=3;
    printf("TUN %u/%u, missing=%u, %.2f Mbit/s, dropped=%llu resets=%llu",
           received,total,total-received,received*8.0*size/(elapsed*1e6),
           (unsigned long long)last.dropped,(unsigned long long)last.resets);
#ifdef XS_PERF_STATS
    if (last.resets) rc=1;
    printf(" queue=%llu kernel=%llu tun=%llu late=%llu duplicate=%llu auth=%llu expired=%llu other=%llu",
           (unsigned long long)last.drops.queue,(unsigned long long)last.drops.kernel,
           (unsigned long long)last.drops.tun,(unsigned long long)last.drops.late,
           (unsigned long long)last.drops.duplicate,(unsigned long long)last.drops.decrypt,
           (unsigned long long)last.drops.expired,(unsigned long long)last.drops.other);
#endif
    puts("");
    return rc || !received || connected!=atoi(argv[4]);
}
