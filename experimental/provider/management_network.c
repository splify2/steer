/* SPDX-License-Identifier: GPL-3.0-only
 * Local Linux snapshots on the management worker. No subprocess, net changes
 * or remote lookups. A missing lease source is distinct from an empty file. */
#define _GNU_SOURCE
#include "management_job.h"
#include "jsonw.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int leases(FILE *out)
{
    const char *path=getenv("STEER_UI_LEASES");
    fputs("\"leases\":",out);
    if(!path || !*path) { fputs("null",out); return 0; }
    if(*path!='/')return 503;
    int fd=open(path,O_NOFOLLOW|O_NONBLOCK|O_RDONLY|O_CLOEXEC);
    if(fd<0)return 503;
    struct stat st;
    char data[16385];
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&
           !(st.st_mode&077)&&st.st_size>=0&&st.st_size<=16384;
    ssize_t n=ok?read(fd,data,sizeof data):-1;
    close(fd);
    if(n<0||n!=st.st_size||memchr(data,0,(size_t)n))return 422;
    data[n]=0;
    fputc('[',out);
    char *rest=data;
    unsigned count=0;
    while(rest&&*rest){
        char *line=strsep(&rest,"\n"),*fields[5],*p;
        for(unsigned i=0;i<5;i++){
            if(!line)return 422;
            line+=strspn(line," \t");
            fields[i]=strsep(&line," \t");
            if(!*fields[i])return 422;
        }
        char *mac=fields[1],*ip=fields[2],*name=fields[3];
        unsigned char addr[4];
        if((line&&line[strspn(line," \t")])||count>=32||
           fields[0][strspn(fields[0],"0123456789")]||strlen(mac)!=17||
           inet_pton(AF_INET,ip,addr)!=1||strlen(name)>63)return 422;
        for(int i=0;i<17;i++)if(i%3==2 ? mac[i]!=':' : !strchr("0123456789abcdefABCDEF",mac[i]))return 422;
        for(p=name;*p;p++)if(*p<33||*p>126)return 422;
        fprintf(out,"%s{\"ip\":\"%s\",\"mac\":\"%s\",\"name\":",count++?",":"",ip,mac);
        jsonw_str(out,strcmp(name,"*")?name:"");
        fputc('}',out);
    }
    fputc(']',out);
    return 0;
}

static int counters(FILE *in,FILE *out,const char *name)
{
    char row[1024],id[IFNAMSIZ];
    unsigned long long rx,tx;
    rewind(in);
    while(fgets(row,sizeof row,in)){
        if(sscanf(row," %15[^:]: %llu %*s %*s %*s %*s %*s %*s %*s %llu",id,&rx,&tx)==3&&!strcmp(name,id)){
            fprintf(out,",\"rx\":\"%llu\",\"tx\":\"%llu\"",rx,tx);
            return 1;
        }
    }
    return 0;
}

/* Only classify Linux interfaces. A result never authorizes capture.
 * If routes or bridge membership cannot be read, omit the candidate. */
static int default_route(FILE *routes,const char *name)
{
    char line[1024],dev[IFNAMSIZ];
    unsigned long dest,mask,flags;
    if(!routes)return -1;
    rewind(routes);
    if(!fgets(line,sizeof line,routes))return -1;
    while(fgets(line,sizeof line,routes)){
        if(sscanf(line,"%15s %lx %*s %lx %*s %*s %*s %lx",dev,&dest,&flags,&mask)!=4)return -1;
        if(!dest&&!mask&&(flags&1)&&!strcmp(dev,name))return 1;
    }
    return ferror(routes)?-1:0;
}

static int client_candidate(const struct ifaddrs *a,int route)
{
    char master[80];
    struct stat status;
    if(route||!(a->ifa_flags&IFF_UP)||(a->ifa_flags&IFF_LOOPBACK)||
       !strcmp(a->ifa_name,".")||!strcmp(a->ifa_name,"..")||strchr(a->ifa_name,'/'))return 0;
    snprintf(master,sizeof master,"/sys/class/net/%s/master",a->ifa_name);
    return lstat(master,&status)<0&&errno==ENOENT;
}

static int addresses(FILE *out,const struct ifaddrs *list,const char *name,int nets)
{
    int count=0;
    for(const struct ifaddrs *a=list;a;a=a->ifa_next){
        if(!a->ifa_addr||!a->ifa_netmask||strcmp(a->ifa_name,name))continue;
        int af=a->ifa_addr->sa_family;
        if(af!=AF_INET&&af!=AF_INET6)continue;
        const void *address,*mask;
        struct in_addr net;
        if(nets&&af!=AF_INET)continue;
        if(af==AF_INET){
            address=&((struct sockaddr_in *)a->ifa_addr)->sin_addr;
            mask=&((struct sockaddr_in *)a->ifa_netmask)->sin_addr;
            if(nets){
                net.s_addr=((const struct in_addr *)address)->s_addr&
                           ((const struct in_addr *)mask)->s_addr;
                address=&net;
            }
        }else{
            address=&((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr;
            mask=&((struct sockaddr_in6 *)a->ifa_netmask)->sin6_addr;
        }
        unsigned bits=0;
        for(unsigned i=0;i<(af==AF_INET?4u:16u);i++)
            bits+=(unsigned)__builtin_popcount(((const unsigned char *)mask)[i]);
        char ip[INET6_ADDRSTRLEN];
        if(!inet_ntop(af,address,ip,sizeof ip)||count>=16)return 503;
        fprintf(out,"%s\"%s/%u\"",count++?",":"",ip,bits);
    }
    return 0;
}

int steer_management_network(FILE *out)
{
    struct ifaddrs *list;
    if(getifaddrs(&list))return 503;
    FILE *in=fopen("/proc/net/dev","re");
    FILE *routes=fopen("/proc/net/route","re");
    int rc=503;
    if(!in)goto done;
    fputs("\"devices\":[",out);
    unsigned count=0;
    for(struct ifaddrs *a=list;a;a=a->ifa_next){
        if(!a->ifa_addr||a->ifa_addr->sa_family!=AF_PACKET)continue;
        if(count>=32)goto done;
        for(const char *p=a->ifa_name;*p;p++)if(*p<33||*p>126)goto done;
        fprintf(out,"%s{\"name\":",count++?",":"");
        jsonw_str(out,a->ifa_name);
        fprintf(out,",\"up\":%s,\"loopback\":%s",a->ifa_flags&IFF_UP?"true":"false",
                a->ifa_flags&IFF_LOOPBACK?"true":"false");
        if(!counters(in,out,a->ifa_name))goto done;
        fputs(",\"addresses\":[",out);
        if(addresses(out,list,a->ifa_name,0))goto done;
        unsigned type=((const struct sockaddr_ll *)a->ifa_addr)->sll_hatype;
        int route=default_route(routes,a->ifa_name);
        fprintf(out,"],\"tunnel\":%s,\"default_v4\":%s,\"client_nets\":[",
                type==65534||type==768?"true":"false",route<0?"null":route?"true":"false");
        if(client_candidate(a,route)&&addresses(out,list,a->ifa_name,1))goto done;
        fputs("]}",out);
    }
    fputs("],",out);
    rc=leases(out);
done:
    if(routes)fclose(routes);
    if(in)fclose(in);
    freeifaddrs(list);
    return rc;
}
