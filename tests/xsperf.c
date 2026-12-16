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

#ifdef XS_MEMORY
#include <ngtcp2/ngtcp2.h>
/* Параметры, полученные от конкретного хаба в рукопожатии.
 * Используем штатный сбор статистики из потока-владельца ngtcp2. */
void __real_ngtcp2_conn_get_conn_info2_versioned(const ngtcp2_conn *,int,ngtcp2_conn_info *);
void __wrap_ngtcp2_conn_get_conn_info2_versioned(const ngtcp2_conn *c,int version,ngtcp2_conn_info *info) {
    static _Thread_local int shown;
    __real_ngtcp2_conn_get_conn_info2_versioned(c,version,info);
    if (!shown && getenv("XS_PERF_TRACE")) {
        const ngtcp2_transport_params *p=ngtcp2_conn_get_remote_transport_params2(c);
        if (!p) return;
        shown=1;
        fprintf(stderr,"peer initial_max_stream_data_bidi_remote=%llu initial_max_data=%llu\n",
                (unsigned long long)p->initial_max_stream_data_bidi_remote,(unsigned long long)p->initial_max_data);
    }
}
#define STATS_REAL __real_qc_stats_get
#define STATS_WRAP __wrap_qc_stats_get
#else
#define STATS_REAL __real_s2p_qc_stats_get
#define STATS_WRAP __wrap_s2p_qc_stats_get
#endif
#include "quic.h"
void STATS_REAL(struct qc *,struct qc_stats *);
void STATS_WRAP(struct qc *q,struct qc_stats *s) {
    static _Thread_local uint64_t prev;
    STATS_REAL(q,s);
    if (!s->handshake_done || s->pkt_sent<prev+1000 || !getenv("XS_PERF_TRACE")) return;
    prev=s->pkt_sent;
    fprintf(stderr,"QUIC %s rtt_us=%llu cwnd=%llu in_flight=%llu sent=%llu lost=%llu tx_calls=%llu\n",
            s->brutal ? "Brutal" : "BBR",(unsigned long long)s->rtt_us,(unsigned long long)s->cwnd,
            (unsigned long long)s->in_flight,(unsigned long long)s->pkt_sent,
            (unsigned long long)s->pkt_lost,(unsigned long long)s->tx_calls);
}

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
    int tcp=size==1200 && getenv("XS_PERF_XLOSS");
    for (;;) {
        ssize_t n=read(tun[1],pkt,sizeof pkt);
        if (n<0) {
            if (done) return NULL;
            struct pollfd f={tun[1],POLLIN,0};
            poll(&f,1,20);
            continue;
        }
        if (n!=size || pkt[9]!=(tcp ? 6 : 17)) abort();
        uint32_t seq;
        memcpy(&seq,pkt+(tcp ? 40 : 28),4);
        seq=ntohl(seq);
        if (seq>=total || seen[seq]) abort();
        seen[seq]=1;
        clock_gettime(CLOCK_MONOTONIC,&end);
        if (!received++) first=end;
    }
}
int main(int argc,char **argv) {
    if (argc!=5 && argc!=6) return 2;
    int upload=argc==6;
    alarm(30);
    size=atoi(argv[2]);
    total=(unsigned)atoi(argv[3]);
    static char profile[XS_CONF_MAX+1];
    FILE *f=fopen(argv[1],"r");
    if (!f) return 2;
    size_t n=fread(profile,1,sizeof profile,f);
    if (!feof(f) || fclose(f)) return 2;
    /* Для отдачи генератор один у обоих клиентов, в процессе стенда. */
    if (upload) tun[0]=atoi(argv[5]);
    else if (socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,tun)) return 2;
    struct xs_fd_options o={.tun=tun[0],.stop=STDIN_FILENO};
    struct xs_fd_events e={.stats=stats};
    pthread_t th;
    uint8_t *seen=NULL;
    if (!upload) {
        seen=calloc(total,1);
        if (!seen || xs_thread(&th,sink,seen)) return 2;
    }
    int rc=xs_run_fd_ex(&o,profile,n,NULL,&e);
    if (upload) {
        printf("TUN tx=%llu",(unsigned long long)last.tx_packets);
    } else {
        done=1;
        pthread_join(th,NULL);
        free(seen);
        close(tun[1]);
        double elapsed=end.tv_sec-first.tv_sec+(end.tv_nsec-first.tv_nsec)*1e-9;
        if (elapsed<3) elapsed=3;
        printf("TUN %u/%u, missing=%u, %.2f Mbit/s",
               received,total,total-received,received*8.0*size/(elapsed*1e6));
        if (!received) rc=1;
    }
    close(tun[0]);
    printf(", dropped=%llu resets=%llu",(unsigned long long)last.dropped,(unsigned long long)last.resets);
#ifdef XS_PERF_STATS
    if (last.resets) rc=1;
    printf(" recovered=%llu",(unsigned long long)last.recovered);
    printf(" queue=%llu kernel=%llu tun=%llu late=%llu duplicate=%llu auth=%llu expired=%llu other=%llu",
           (unsigned long long)last.drops.queue,(unsigned long long)last.drops.kernel,
           (unsigned long long)last.drops.tun,(unsigned long long)last.drops.late,
           (unsigned long long)last.drops.duplicate,(unsigned long long)last.drops.decrypt,
           (unsigned long long)last.drops.expired,(unsigned long long)last.drops.other);
#endif
    puts("");
    return rc || connected!=atoi(argv[4]);
}
