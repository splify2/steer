/* SPDX-License-Identifier: GPL-3.0-only */
#include "management_network.c"
#include <assert.h>

int main(void)
{
    FILE *routes=tmpfile();
    assert(routes);
    fputs("Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
          "gw0 00000000 0100000A 0003 0 0 0 00000000\n"
          "lab0 000200C0 00000000 0001 0 0 0 00FFFFFF\n",routes);
    assert(default_route(routes,"gw0")==1);
    assert(default_route(routes,"lab0")==0);
    assert(default_route(NULL,"lab0")==-1);
    fclose(routes);
    struct sockaddr_in addr={.sin_family=AF_INET},mask={.sin_family=AF_INET};
    assert(inet_pton(AF_INET,"192.0.2.145",&addr.sin_addr)==1);
    assert(inet_pton(AF_INET,"255.255.255.192",&mask.sin_addr)==1);
    struct ifaddrs lan={.ifa_name="lab0",.ifa_flags=IFF_UP,.ifa_addr=(struct sockaddr *)&addr,
                         .ifa_netmask=(struct sockaddr *)&mask};
    assert(!client_candidate(&lan,1)&&!client_candidate(&lan,-1));
    lan.ifa_flags|=IFF_LOOPBACK;
    assert(!client_candidate(&lan,0));
    char *result=NULL;
    size_t size=0;
    FILE *out=open_memstream(&result,&size);
    assert(out&&!addresses(out,&lan,"lab0",1));
    assert(!fclose(out)&&!strcmp(result,"\"192.0.2.128/26\""));
    free(result);
    puts("PASS IPv4 client subnets, default gateway, loopback and missing route table");
}
