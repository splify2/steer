/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_WIN_SERVICE_H
#define STEER_WIN_SERVICE_H
#include <windows.h>

/* The service thread owns the runtime and all IOCP operations. After any
 * start attempt, stop must tolerate partial initialization and drain pending
 * completions before it returns. step must respect its bounded wait. */
struct steer_windows_worker {
    void *user;
    DWORD (*start)(void *);
    DWORD (*step)(void *,DWORD);
    DWORD (*stop)(void *);
};

typedef DWORD (*steer_windows_report)(void *,const SERVICE_STATUS *);
/* stop is a borrowed manual-reset event. */
DWORD steer_windows_service_run(const struct steer_windows_worker *,HANDLE stop,
                                steer_windows_report,void *);
/* Invoke once, on the process main thread. Requires an existing SCM entry. */
DWORD steer_windows_service_dispatch(const struct steer_windows_worker *);
#endif
