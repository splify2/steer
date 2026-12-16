/* SPDX-License-Identifier: GPL-3.0-only */
#include "service.h"

static DWORD publish(steer_windows_report report,void *user,DWORD state,DWORD error) {
    SERVICE_STATUS status={0};
    status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState=state;
    status.dwWin32ExitCode=error;
    if (state==SERVICE_RUNNING)
        status.dwControlsAccepted=SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN;
    if (state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING) {
        status.dwCheckPoint=1;
        status.dwWaitHint=10000;
    }
    return report(user,&status);
}

DWORD steer_windows_service_run(const struct steer_windows_worker *worker,HANDLE stop,
                                steer_windows_report report,void *user) {
    if (!worker || !worker->start || !worker->step || !worker->stop || !stop || !report)
        return ERROR_INVALID_PARAMETER;
    DWORD rc=publish(report,user,SERVICE_START_PENDING,0);
    if (rc) return rc;
    /* A stop may already have arrived while START_PENDING was being
     * reported. Do not bind a listener or drain a worker that never ran. */
    DWORD initial=WaitForSingleObject(stop,0);
    if (initial!=WAIT_TIMEOUT) {
        rc=initial==WAIT_OBJECT_0?NO_ERROR:GetLastError();
        DWORD pending=publish(report,user,SERVICE_STOP_PENDING,0);
        if (!rc) rc=pending;
        DWORD stopped=publish(report,user,SERVICE_STOPPED,rc);
        return rc?rc:stopped;
    }
    rc=worker->start(worker->user);
    if (!rc) {
        DWORD wait=WaitForSingleObject(stop,0);
        if (wait==WAIT_FAILED) rc=GetLastError();
        else if (wait==WAIT_TIMEOUT) rc=publish(report,user,SERVICE_RUNNING,0);
    }
    while (!rc) {
        DWORD wait=WaitForSingleObject(stop,0);
        if (wait==WAIT_OBJECT_0) break;
        if (wait==WAIT_FAILED) {
            rc=GetLastError();
            break;
        }
        rc=worker->step(worker->user,50);
    }
    DWORD pending=publish(report,user,SERVICE_STOP_PENDING,0);
    DWORD drain=worker->stop(worker->user);
    if (!rc) rc=pending?pending:drain;
    DWORD stopped=publish(report,user,SERVICE_STOPPED,rc);
    return rc?rc:stopped;
}

/* A single own-process service. The handler never touches Winsock or the
 * completion port. Serialize the signal with retirement of the event. */
static SRWLOCK stop_lock=SRWLOCK_INIT;
static HANDLE stop_event;
static const struct steer_windows_worker *active;
static DWORD service_result;
static WCHAR service_name[]=L"Steer";

static DWORD WINAPI control(DWORD code,DWORD type,void *data,void *user) {
    (void)type; (void)data; (void)user;
    if (code==SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    if (code!=SERVICE_CONTROL_STOP && code!=SERVICE_CONTROL_SHUTDOWN) return ERROR_CALL_NOT_IMPLEMENTED;
    DWORD result=NO_ERROR;
    AcquireSRWLockShared(&stop_lock);
    if (stop_event && !SetEvent(stop_event)) result=GetLastError();
    ReleaseSRWLockShared(&stop_lock);
    return result;
}

static DWORD scm_report(void *user,const SERVICE_STATUS *status) {
    SERVICE_STATUS value=*status;
    return SetServiceStatus(*(SERVICE_STATUS_HANDLE *)user,&value)?NO_ERROR:GetLastError();
}

static void WINAPI service_main(DWORD argc,LPWSTR *argv) {
    (void)argc; (void)argv;
    SERVICE_STATUS_HANDLE status=RegisterServiceCtrlHandlerExW(service_name,control,NULL);
    if (!status) {
        service_result=GetLastError();
        return;
    }
    HANDLE event=CreateEventW(NULL,TRUE,FALSE,NULL);
    if (!event) {
        service_result=GetLastError();
        publish(scm_report,&status,SERVICE_STOPPED,service_result);
        return;
    }
    AcquireSRWLockExclusive(&stop_lock);
    stop_event=event;
    ReleaseSRWLockExclusive(&stop_lock);
    service_result=steer_windows_service_run(active,event,scm_report,&status);
    AcquireSRWLockExclusive(&stop_lock);
    stop_event=NULL;
    ReleaseSRWLockExclusive(&stop_lock);
    CloseHandle(event);
}

DWORD steer_windows_service_dispatch(const struct steer_windows_worker *worker) {
    SERVICE_TABLE_ENTRYW table[]={{service_name,service_main},{NULL,NULL}};
    if (!worker || !worker->start || !worker->step || !worker->stop) return ERROR_INVALID_PARAMETER;
    active=worker;
    service_result=ERROR_SERVICE_NOT_ACTIVE;
    if (!StartServiceCtrlDispatcherW(table)) service_result=GetLastError();
    active=NULL;
    return service_result;
}
