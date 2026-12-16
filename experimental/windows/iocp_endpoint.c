/* SPDX-License-Identifier: GPL-3.0-only
 * Local Windows host, IPv4/IPv6 loopback only. The owner polls socket readiness
 * without blocking IOCP dispatch. No overlapped operation is pending at adopt. */
#include "iocp_stream.h"
#include <ws2tcpip.h>

static SOCKET endpoint(int family) {
    if (family!=AF_INET && family!=AF_INET6) return INVALID_SOCKET;
    SOCKET s=WSASocketW(family,SOCK_STREAM,IPPROTO_TCP,NULL,0,WSA_FLAG_OVERLAPPED);
    u_long nonblocking=1;
    if (s!=INVALID_SOCKET && ioctlsocket(s,FIONBIO,&nonblocking)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}
union local_address {
    SOCKADDR addr;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};

static int loopback(union local_address *address,int family,uint16_t port) {
    if (family==AF_INET6) {
        address->v6.sin6_family=AF_INET6;
        address->v6.sin6_addr.s6_addr[15]=1;
        address->v6.sin6_port=htons(port);
        return sizeof address->v6;
    }
    address->v4.sin_family=AF_INET;
    address->v4.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    address->v4.sin_port=htons(port);
    return sizeof address->v4;
}

SOCKET steer_win_listen(int family,uint16_t *port) {
    if (!port) return INVALID_SOCKET;
    SOCKET s=endpoint(family);
    if (s==INVALID_SOCKET) return s;
    union local_address address={0};
    int size=loopback(&address,family,*port);
    BOOL exclusive=TRUE;
    if (setsockopt(s,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(const char *)&exclusive,sizeof exclusive) ||
        bind(s,&address.addr,size) || listen(s,16) || getsockname(s,&address.addr,&size)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *port=ntohs(family==AF_INET6 ? address.v6.sin6_port : address.v4.sin_port);
    return s;
}

SOCKET steer_win_dial(int family,uint16_t port) {
    if (!port) return INVALID_SOCKET;
    SOCKET s=endpoint(family);
    if (s==INVALID_SOCKET) return s;
    union local_address address={0};
    int size=loopback(&address,family,port);
    if (connect(s,&address.addr,size) && WSAGetLastError()!=WSAEWOULDBLOCK) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

int steer_win_ready(struct steer_iocp *runtime,SOCKET *endpoint_fd,int listener,
                    struct steer_pv1_stream_ref *out) {
    if (!runtime || !out || !endpoint_fd || *endpoint_fd==INVALID_SOCKET) return -1;
    SOCKET s=*endpoint_fd;
    if (listener) {
        s=accept(s,NULL,NULL);
        if (s==INVALID_SOCKET) return WSAGetLastError()==WSAEWOULDBLOCK ? 0 : -1;
    } else {
        fd_set write_set,error_set;
        FD_ZERO(&write_set); FD_SET(s,&write_set);
        FD_ZERO(&error_set); FD_SET(s,&error_set);
        struct timeval now={0,0};
        int ready=select(0,NULL,&write_set,&error_set,&now);
        if (ready==0) return 0;
        *endpoint_fd=INVALID_SOCKET;
        int code=0,size=sizeof code;
        if (ready==SOCKET_ERROR || FD_ISSET(s,&error_set) ||
            getsockopt(s,SOL_SOCKET,SO_ERROR,(char *)&code,&size) || code) {
            closesocket(s);
            return -1;
        }
    }
    if (steer_iocp_adopt(runtime,s,out).code) {
        closesocket(s);
        return -1;
    }
    return 1;
}
