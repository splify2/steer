/* Неизменённые векторы internal/qos из xsteer-perf3 6010a59.
 * Поле seq относится только к хабу, клиент не назначает номера 07. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ynode.h"
#include "xsqos.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"xlossless, строка %d: %s\n",__LINE__,#x); exit(1); } } while (0)
static const char *field(const struct ynode *n,const char *key) {
    const struct ynode *v=ynode_get(n,key);
    CHECK(v && v->str);
    return v->str;
}
static long number(const struct ynode *n,const char *key,long fallback) {
    const struct ynode *v=ynode_get(n,key);
    long num;
    if (!v) return fallback;
    CHECK(!ynode_long(v,&num) && num>=0);
    return num;
}
static int kind(const char *s) {
    if (!strcmp(s,"normal")) return 0;
    if (!strcmp(s,"xlossless")) return 1;
    CHECK(!strcmp(s,"bulk"));
    return 2;
}

static unsigned scenario(const struct ynode *v) {
    struct xq_table *t=xq_create();
    struct xs_conf c={0};
    const struct ynode *rules=ynode_get(v,"rules"), *steps=ynode_get(v,"steps");
    CHECK(t && ynode_len(steps) && ynode_len(rules)<=sizeof c.traffic/sizeof *c.traffic);
    for (size_t i=0;i<ynode_len(rules);i++) {
        char proto[4], mode[16];
        unsigned port;
        CHECK(sscanf(ynode_at(rules,i)->str,"%3s/%u/%15s",proto,&port,mode)==3);
        CHECK((!strcmp(proto,"udp") || !strcmp(proto,"tcp")) && port<=65535);
        c.traffic[c.traffic_n++]=(struct xs_traffic){*proto=='u' ? 17 : 6,kind(mode),port};
    }
    unsigned total=0;
    for (size_t i=0;i<ynode_len(steps);i++) {
        const struct ynode *step=ynode_at(steps,i);
        const char *hex=field(step,"ipv4");
        uint8_t ip[65535]={0}, report[44], expected[12]={0};
        size_t len=strlen(hex);
        CHECK(len>=8 && !(len%2) && len/2<=sizeof ip && strspn(hex,"0123456789abcdefABCDEF")==len);
        for (size_t j=0;j<len/2;j++) CHECK(sscanf(hex+2*j,"%2hhx",ip+j)==1);
        size_t n=256u*ip[2]+ip[3];
        CHECK(n>=len/2);
        int packet=kind(field(step,"packet"));
        expected[4*kind(field(step,"flow"))+3]=1;
        long ms=number(step,"ms",-1), count=number(step,"count",1), interval=number(step,"interval",0);
        CHECK(ms>=0 && count>0);
        for (long j=0;j<count;j++,ms+=interval) {
            int got=xq_observe(t,&c,ip,n,ms);
            xq_report(t,report,ms);
            if (got!=packet || memcmp(report,expected,sizeof expected)) {
                fprintf(stderr,"%s, шаг %zu, повтор %ld, %ld мс: пакет %d вместо %d, "
                        "счётчики %u/%u/%u, ожидался поток %s\n",field(v,"name"),i+1,j+1,
                        ms,got,packet,report[3],report[7],report[11],field(step,"flow"));
                exit(1);
            }
            total++;
        }
    }
    xq_destroy(t);
    return total;
}

int main(int argc,char **argv) {
    CHECK(argc==2);
    FILE *f=fopen(argv[1],"rb");
    CHECK(f);
    char buf[65536];
    size_t len=fread(buf,1,sizeof buf,f);
    CHECK(feof(f) && !ferror(f));
    fclose(f);
    struct err e={0};
    struct ydoc *d=ydoc_parse_buf(buf,len,argv[1],&e);
    if (!d) { fprintf(stderr,"%s\n",e.msg); return 1; }
    const struct ynode *root=ydoc_root(d);
    CHECK(ynode_len(root)==21);
    unsigned total=0;
    for (size_t i=0;i<ynode_len(root);i++) total+=scenario(ynode_at(root,i));
    printf("xlossless, %zu сценарий, %u проверок пакета и потока прошли\n",ynode_len(root),total);
    ydoc_free(d);
    return 0;
}
