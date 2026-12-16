/* SPDX-License-Identifier: GPL-3.0-only */
#include "iocp_stream.h"
#include <windows.h>
#include <stdlib.h>

struct steer_iocp {
    HANDLE port;
    struct steer_pv1_host *host;
    DWORD owner;
    uint32_t streams, operations, max_streams, max_operations;
    uint64_t bytes, max_bytes;
    int dispatching;
};
struct steer_pv1_backend_stream {
    struct steer_iocp *runtime;
    SOCKET socket;
    struct job *pending[2];
    uint32_t live;
    int barrier;
};
enum direction { INPUT_JOB, OUTPUT_JOB, FINISH_JOB };
struct job {
    OVERLAPPED completion;
    struct steer_pv1_backend_stream *stream;
    enum direction kind;
    struct steer_pv1_buffer *buffer;
    WSABUF payload;
    DWORD flags;
    void *user;
    steer_pv1_backend_io_done io;
    steer_pv1_backend_finish_done finish;
    int cancelled, delivered;
};
static struct steer_pv1_error result(uint32_t code) {
    return (struct steer_pv1_error){code,0};
}
static int owner(struct steer_iocp *r) {
    return r && r->owner == GetCurrentThreadId();
}
static void STEER_PV1_CALL abort_stream(struct steer_pv1_backend_stream *s) {
    if (!s || s->socket == INVALID_SOCKET) return;
    SOCKET fd = s->socket;
    s->socket = INVALID_SOCKET;
    for (unsigned i=0; i<2; ++i) {
        struct job *j = s->pending[i];
        if (j) {
            j->cancelled = 1;
            if (j->kind != FINISH_JOB) CancelIoEx((HANDLE)fd,&j->completion);
        }
    }
    closesocket(fd);
    /* Winsock may still own the OVERLAPPED and buffer until the packet arrives. */
}
static void STEER_PV1_CALL cancel(struct steer_pv1_operation *op) {
    struct job *j = (struct job *)op;
    if (j->delivered || j->cancelled) return;
    if (j->kind == FINISH_JOB) {
        abort_stream(j->stream);
    } else if (CancelIoEx((HANDLE)j->stream->socket,&j->completion)) {
        j->cancelled = 1;
    } else if (GetLastError() != ERROR_NOT_FOUND) {
        abort_stream(j->stream);
    }
}
static void STEER_PV1_CALL release(struct steer_pv1_operation *op) {
    struct job *j=(struct job *)op;
    if (j->delivered != 2) return;
    --j->stream->live;
    --j->stream->runtime->operations;
    free(j);
}
static const struct steer_pv1_operation_api ops = {
    sizeof(ops), STEER_PV1_DRAFT_LAYOUT, cancel, release
};
static struct steer_pv1_async_start rejected(uint32_t code) {
    return (struct steer_pv1_async_start){STEER_PV1_REJECTED,{code,0},{NULL,NULL}};
}
static struct steer_pv1_async_start submit(struct steer_pv1_backend_stream *s,
    enum direction kind, struct steer_pv1_buffer *buffer, uint32_t offset, uint32_t length,
    steer_pv1_backend_io_done io, steer_pv1_backend_finish_done finish, void *user) {
    int write_side = kind != INPUT_JOB;
    if (!s || !owner(s->runtime) || (kind == FINISH_JOB ? !finish : (!io || !buffer || !length)))
        return rejected(STEER_PV1_INVALID);
    struct steer_iocp *r = s->runtime;
    if (s->socket == INVALID_SOCKET || s->pending[write_side] || (write_side && s->barrier))
        return rejected(STEER_PV1_POLICY_DENIED);
    if (r->operations >= r->max_operations || length > r->max_bytes-r->bytes)
        return rejected(STEER_PV1_RESOURCE_EXHAUSTED);
    struct steer_pv1_mut_span view = {0};
    if (buffer) {
        struct steer_pv1_error e = steer_draft_buffers_api()->writable(r->host,buffer,&view);
        if (e.code) return rejected(e.code);
        if (offset > view.len || length > view.len-offset) return rejected(STEER_PV1_INVALID);
    }
    struct job *j = calloc(1,sizeof *j);
    if (!j) return rejected(STEER_PV1_RESOURCE_EXHAUSTED);
    j->stream=s; j->io=io; j->finish=finish; j->user=user; j->kind=kind; j->buffer=buffer;
    if (kind == FINISH_JOB) {
        if (!PostQueuedCompletionStatus(r->port,0,(ULONG_PTR)s,&j->completion)) {
            free(j);
            return rejected(STEER_PV1_IO);
        }
        s->barrier = 1;
    } else {
        j->payload.buf = (char *)view.data+offset;
        j->payload.len = length;
        int status = write_side ? WSASend(s->socket,&j->payload,1,NULL,0,&j->completion,NULL)
                                : WSARecv(s->socket,&j->payload,1,NULL,&j->flags,&j->completion,NULL);
        if (status == SOCKET_ERROR && WSAGetLastError() != WSA_IO_PENDING) {
            free(j);
            return rejected(STEER_PV1_IO);
        }
    }
    /* Even an immediately successful Winsock operation queues a completion. */
    s->pending[write_side]=j;
    ++s->live; ++r->operations; r->bytes+=length;
    return (struct steer_pv1_async_start){STEER_PV1_PENDING,{0,0},
        {(struct steer_pv1_operation *)j,&ops}};
}
static struct steer_pv1_async_start STEER_PV1_CALL receive(struct steer_pv1_backend_stream *s,
    struct steer_pv1_buffer *b,uint32_t off,uint32_t n,steer_pv1_backend_io_done done,void *user) {
    return submit(s,INPUT_JOB,b,off,n,done,NULL,user);
}
static struct steer_pv1_async_start STEER_PV1_CALL transmit(struct steer_pv1_backend_stream *s,
    struct steer_pv1_buffer *b,uint32_t off,uint32_t n,steer_pv1_backend_io_done done,void *user) {
    return submit(s,OUTPUT_JOB,b,off,n,done,NULL,user);
}
static struct steer_pv1_async_start STEER_PV1_CALL half_close(struct steer_pv1_backend_stream *s,
    steer_pv1_backend_finish_done done,void *user) {
    return submit(s,FINISH_JOB,NULL,0,0,NULL,done,user);
}
static uint64_t STEER_PV1_CALL capabilities(const struct steer_pv1_backend_stream *s) {
    return s ? STEER_PV1_STREAM_CAP_HALF_CLOSE : 0;
}
static struct steer_pv1_error STEER_PV1_CALL drop(struct steer_pv1_backend_stream *s) {
    if (!s || !owner(s->runtime)) return result(STEER_PV1_INVALID);
    if (s->live || s->socket != INVALID_SOCKET) return result(STEER_PV1_POLICY_DENIED);
    --s->runtime->streams;
    free(s);
    return result(0);
}
static const struct steer_pv1_backend_stream_api streams = {
    sizeof(streams),STEER_PV1_STREAM_BACKEND_LAYOUT,capabilities,receive,transmit,half_close,abort_stream,drop
};

struct steer_iocp *steer_iocp_create(struct steer_pv1_host *h, uint32_t limit,
                                    uint32_t operations, uint64_t bytes) {
    if (!h || !limit || !operations || !bytes) return NULL;
    struct steer_iocp *r = calloc(1,sizeof *r);
    if (!r) return NULL;
    r->port = CreateIoCompletionPort(INVALID_HANDLE_VALUE,NULL,0,1);
    if (!r->port) { free(r); return NULL; }
    r->host=h; r->owner=GetCurrentThreadId();
    r->max_streams=limit; r->max_operations=operations; r->max_bytes=bytes;
    return r;
}
struct steer_pv1_error steer_iocp_destroy(struct steer_iocp *r) {
    if (!owner(r)) return result(STEER_PV1_INVALID);
    if (r->streams || r->operations || r->dispatching) return result(STEER_PV1_POLICY_DENIED);
    if (!CloseHandle(r->port)) return result(STEER_PV1_IO);
    free(r);
    return result(0);
}
struct steer_pv1_error steer_iocp_adopt(struct steer_iocp *r, SOCKET fd,
                                       struct steer_pv1_stream_ref *out) {
    if (out) *out=(struct steer_pv1_stream_ref){0};
    if (!owner(r) || fd == INVALID_SOCKET || !out) return result(STEER_PV1_INVALID);
    if (r->streams >= r->max_streams) return result(STEER_PV1_RESOURCE_EXHAUSTED);
    struct sockaddr_storage peer;
    struct linger linger;
    int opt_size=sizeof linger;
    int size=sizeof peer, type=0, len=sizeof type;
    if (getsockopt(fd,SOL_SOCKET,SO_TYPE,(char *)&type,&len) || type!=SOCK_STREAM ||
        getsockopt(fd,SOL_SOCKET,SO_LINGER,(char *)&linger,&opt_size) || linger.l_onoff ||
        getpeername(fd,(struct sockaddr *)&peer,&size) ||
        (peer.ss_family!=AF_INET && peer.ss_family!=AF_INET6)) return result(STEER_PV1_INVALID);
    struct steer_pv1_backend_stream *s=calloc(1,sizeof *s);
    if (!s) return result(STEER_PV1_RESOURCE_EXHAUSTED);
    if (!CreateIoCompletionPort((HANDLE)fd,r->port,(ULONG_PTR)s,0)) {
        free(s);
        return result(STEER_PV1_IO);
    }
    s->socket=fd; s->runtime=r; ++r->streams;
    *out=(struct steer_pv1_stream_ref){s,&streams};
    return result(0);
}
int steer_iocp_dispatch(struct steer_iocp *r,DWORD timeout_ms) {
    if (!owner(r) || r->dispatching) return -1;
    DWORD bytes=0;
    ULONG_PTR key=0;
    OVERLAPPED *ov=NULL;
    BOOL ok=GetQueuedCompletionStatus(r->port,&bytes,&key,&ov,timeout_ms);
    DWORD code=ok ? ERROR_SUCCESS : GetLastError();
    if (!ov) return code==WAIT_TIMEOUT ? 0 : -1;
    struct job *j=(struct job *)ov;
    struct steer_pv1_backend_stream *s=j->stream;
    int side=j->kind!=INPUT_JOB;
    if (key!=(ULONG_PTR)s || s->pending[side]!=j) return -1;
    s->pending[side]=NULL;
    r->bytes-=j->payload.len;
    uint32_t error=code==ERROR_OPERATION_ABORTED ? STEER_PV1_CANCELLED : ok ? 0 : STEER_PV1_IO;
    if (j->cancelled && (!ok || j->kind==FINISH_JOB)) error=STEER_PV1_CANCELLED;
    if (!error && j->kind==FINISH_JOB && shutdown(s->socket,SD_SEND)) error=STEER_PV1_IO;
    j->delivered=1; r->dispatching=1;
    if (j->finish) j->finish(j->user,result(error));
    else j->io(j->user,result(error),j->buffer,error ? 0 : bytes);
    r->dispatching=0; j->delivered=2;
    return 1;
}
