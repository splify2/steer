/* SPDX-License-Identifier: GPL-3.0-only */
#include "iocp_stream.h"
#include "service.h"
#include <assert.h>
#include <stdio.h>

struct fixture {
    HANDLE stop;
    struct steer_pv1_host *buffers;
    struct steer_iocp *port;
    SOCKET listener;
    uint16_t number;
    unsigned mode,steps,drains,count;
    DWORD states[4],error;
};

static DWORD start(void *ctx) {
    struct fixture *f=ctx;
    f->port=steer_iocp_create(f->buffers,1,2,8);
    assert(f->port);
    f->listener=steer_win_listen(AF_INET,&f->number);
    if (f->listener==INVALID_SOCKET) return ERROR_ADDRESS_ALREADY_ASSOCIATED;
    if (f->mode==2) assert(SetEvent(f->stop));
    return NO_ERROR;
}
static DWORD step(void *ctx,DWORD bound) {
    struct fixture *f=ctx;
    assert(f->port && bound && bound<=50);
    assert(!steer_iocp_dispatch(f->port,1));
    ++f->steps;
    if (f->mode==3) return ERROR_READ_FAULT;
    if (f->steps==2) assert(SetEvent(f->stop));
    assert(f->steps<=2);
    return NO_ERROR;
}
static DWORD drain(void *ctx) {
    struct fixture *f=ctx;
    assert(f->drains++==0);
    if (f->listener!=INVALID_SOCKET) assert(!closesocket(f->listener));
    assert(!steer_iocp_destroy(f->port).code);
    f->port=NULL;
    return f->mode==5?ERROR_WRITE_FAULT:NO_ERROR;
}
static DWORD report(void *ctx,const SERVICE_STATUS *status) {
    struct fixture *f=ctx;
    DWORD state=status->dwCurrentState;
    assert(f->count<4 && status->dwServiceType==SERVICE_WIN32_OWN_PROCESS);
    f->states[f->count++]=state;
    if (state==SERVICE_START_PENDING && f->mode==8) return ERROR_INVALID_HANDLE;
    if (state==SERVICE_START_PENDING && f->mode==9) assert(SetEvent(f->stop));
    assert(status->dwControlsAccepted==(state==SERVICE_RUNNING?
           (SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN):0));
    if (state==SERVICE_STOPPED) {
        assert(!f->port && f->drains==(f->mode>=8?0u:1u));
        f->error=status->dwWin32ExitCode;
    } else assert(!status->dwWin32ExitCode);
    if (state==SERVICE_RUNNING && f->mode==4) return ERROR_INVALID_HANDLE;
    if (state==SERVICE_STOP_PENDING && f->mode==6) return ERROR_BROKEN_PIPE;
    if (state==SERVICE_STOPPED && f->mode==7) return ERROR_NOT_READY;
    return NO_ERROR;
}
void service_test(struct steer_pv1_host *buffers) {
    const DWORD errors[]={0,ERROR_ADDRESS_ALREADY_ASSOCIATED,0,ERROR_READ_FAULT,
                          ERROR_INVALID_HANDLE,ERROR_WRITE_FAULT,ERROR_BROKEN_PIPE,ERROR_NOT_READY};
    for (unsigned i=0;i<sizeof errors/sizeof *errors;i++) {
        struct fixture f={.buffers=buffers,.listener=INVALID_SOCKET,.mode=i};
        struct steer_windows_worker worker={&f,start,step,drain};
        SOCKET busy=INVALID_SOCKET;
        f.stop=CreateEventW(NULL,TRUE,FALSE,NULL);
        assert(f.stop);
        if (i==1) {
            busy=steer_win_listen(AF_INET,&f.number);
            assert(busy!=INVALID_SOCKET);
        }
        assert(steer_windows_service_run(&worker,f.stop,report,&f)==errors[i]);
        assert(f.error==(i==7?0:errors[i]) && f.drains==1 && f.states[0]==SERVICE_START_PENDING);
        assert(f.count==((i==1||i==2)?3u:4u));
        if (f.count==4) assert(f.states[1]==SERVICE_RUNNING);
        assert(f.states[f.count-2]==SERVICE_STOP_PENDING && f.states[f.count-1]==SERVICE_STOPPED);
        if (busy!=INVALID_SOCKET) assert(!closesocket(busy));
        /* Restart the actual worker on the identical endpoint with a fresh
         * IOCP. A successful bind alone would miss stale stop/completion state. */
        assert(ResetEvent(f.stop));
        uint16_t same_port=f.number;
        f=(struct fixture){.buffers=buffers,.listener=INVALID_SOCKET,.number=same_port,.stop=f.stop};
        assert(!steer_windows_service_run(&worker,f.stop,report,&f));
        assert(f.number==same_port && f.count==4 && !f.error && f.steps==2 && f.drains==1);
        assert(f.states[0]==SERVICE_START_PENDING && f.states[1]==SERVICE_RUNNING);
        assert(f.states[2]==SERVICE_STOP_PENDING && f.states[3]==SERVICE_STOPPED);
        assert(CloseHandle(f.stop));
    }
    for (unsigned mode=8;mode<=10;++mode) {
        struct fixture f={.buffers=buffers,.listener=INVALID_SOCKET,.mode=mode};
        struct steer_windows_worker worker={&f,start,step,drain};
        f.stop=CreateEventW(NULL,TRUE,mode==10,NULL);
        assert(f.stop);
        DWORD rc=steer_windows_service_run(&worker,f.stop,report,&f);
        assert(rc==(mode==8?ERROR_INVALID_HANDLE:NO_ERROR));
        assert(!f.port && !f.steps && !f.drains && !f.number && f.listener==INVALID_SOCKET);
        assert(f.states[0]==SERVICE_START_PENDING);
        if (mode==8) assert(f.count==1);
        else assert(f.count==3 && f.states[1]==SERVICE_STOP_PENDING && f.states[2]==SERVICE_STOPPED);
        assert(CloseHandle(f.stop));
    }
    puts("PASS service: 3 pre-start exits without binding, 8 shutdown paths and 8 worker restarts on the same port");
}
