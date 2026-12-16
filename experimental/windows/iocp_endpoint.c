/* SPDX-License-Identifier: GPL-3.0-only
 * Local Windows host, IPv4 loopback only. The owner polls socket readiness
 * without blocking IOCP dispatch. No overlapped operation is pending at adopt. */
#include "iocp_stream.h"

static SOCKET endpoint(void) {
    SOCKET s=WSASocketW(AF_INET,SOCK_STREAM,IPPROTO_TCP,NULL,0,WSA_FLAG_OVERLAPPED);
    u_long nonblocking=1;
    if (s!=INVALID_SOCKET && ioctlsocket(s,FIONBIO,&nonblocking)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}
static struct sockaddr_in local_address(uint16_t port) {
    struct sockaddr_in addr={0};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    addr.sin_port=htons(port);
    return addr;
}
SOCKET steer_win_listen(uint16_t *port) {
    if (!port) return INVALID_SOCKET;
    struct sockaddr_in addr=local_address(*port);
    int size=sizeof addr;
    SOCKET s=endpoint();
    if (s==INVALID_SOCKET) return s;
    BOOL exclusive=TRUE;
    if (setsockopt(s,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(const char *)&exclusive,sizeof exclusive) ||
        bind(s,(const SOCKADDR *)&addr,size) || listen(s,16) ||
        getsockname(s,(SOCKADDR *)&addr,&size)) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *port=ntohs(addr.sin_port);
    return s;
}
SOCKET steer_win_dial(uint16_t port) {
    if (!port) return INVALID_SOCKET;
    struct sockaddr_in addr=local_address(port);
    SOCKET s=endpoint();
    if (s!=INVALID_SOCKET && connect(s,(SOCKADDR *)&addr,sizeof addr) &&
        WSAGetLastError()!=WSAEWOULDBLOCK) {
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
