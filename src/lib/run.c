#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <spawn.h>
#include <sys/stat.h>
#include <limits.h>
#include "monotime.h"
#include "run.h"

/* СРОК КОМАНДЫ. Сюда ходят nft, ip и tc из демона — из его единственного цикла событий: применение
 * спеки, сторож выходов, починка правил. Прежде run ждал ребёнка без срока, и nft, повисший на
 * netlink (ядро под нагрузкой, взаимная блокировка с чужим nft, отладчик), останавливал демон
 * целиком: сторож не ходил, помощники не поднимались, сокет управления не отвечал — до перезапуска
 * службы руками. Теперь у команды срок RUN_DEADLINE_MS: команды здесь короткие (самая долгая —
 * `nft -f` набора в десятки тысяч префиксов, секунды на медленном роутере), и вышедшая за минуту
 * уже не ответит. Просрочившая снимается SIGKILL вместе со своей группой процессов (`sh -c` с
 * детьми) и считается неудачей (-1): вызывающие и так разбирают отказ команды. STEER_RUN_DEADLINE_MS
 * — шов стенда (tests/runmatch.c).
 *
 * Ждать — по pidfd (ядро ≥ 5.3): проснуться ровно в миг выхода. Ядро без него — waitid с шагом
 * 20 мс; это только старые ядра Android, на роутере его нет. */
#define RUN_DEADLINE_MS 60000L

/* 1 — ребёнок вышел (не пожат), 0 — срок вышел, -1 — ребёнка уже нет. */
static int run_wait_exit(pid_t p, int64_t deadline) {
#ifdef SYS_pidfd_open
    int pfd = (int)syscall(SYS_pidfd_open, p, 0);
    if (pfd >= 0) {
        int r;
        for (;;) {
            int64_t left = deadline - steer_mono_ms();
            if (left <= 0) { r = 0; break; }
            struct pollfd q = { .fd = pfd, .events = POLLIN };
            int n = poll(&q, 1, left > 1000000L ? 1000000 : (int)left);
            if (n > 0) { r = (q.revents & POLLIN) ? 1 : -1; break; }
            if (n < 0 && errno != EINTR) { r = -1; break; }
        }
        close(pfd);
        if (r >= 0) return r;   /* При отказе poll тот же срок проверит waitid. */
    }
#endif
    for (;;) {
        siginfo_t si;
        memset(&si, 0, sizeof(si));
        if (waitid(P_PID, (id_t)p, &si, WEXITED | WNOHANG | WNOWAIT) == 0) {
            if (si.si_pid == p) return 1;
        } else if (errno == ECHILD) return -1;
        if (steer_mono_ms() >= deadline) return 0;
        struct timespec ts = { 0, 20 * 1000000L };
        nanosleep(&ts, NULL);
    }
}

int run(const char *const argv[]) {
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        /* Своя группа процессов: по сроку снимается команда вместе с её детьми. */
        setpgid(0, 0);
        /* Both streams: `nft get element` prints the whole set on success, which
         * would otherwise land in the middle of explain's answer. */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull != 1 && devnull != 2) close(devnull);
        }
        /* SIG_IGN переживает execve: модульные команды выключают SIGPIPE (cli/modcmd.c), и без
         * сброса его унаследовали бы nft, ip и загрузчик подписок. */
        signal(SIGPIPE, SIG_DFL);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    setpgid(p, p);                        /* и здесь: kill(-p) не должен опередить setpgid ребёнка */
    long limit = RUN_DEADLINE_MS;
    const char *e = getenv("STEER_RUN_DEADLINE_MS");
    if (e) {
        long ms = strtol(e, NULL, 10);
        if (ms > 0) limit = ms;
    }
    int ready = run_wait_exit(p, steer_mono_after(steer_mono_ms(), limit));
    if (ready < 0) return -1;
    int late = !ready;
    if (late) {
        kill(-p, SIGKILL);
        kill(p, SIGKILL);
        fprintf(stderr, "steer[warn] команда «%s» не ответила за %ld с — снята\n", argv[0],
                limit / 1000 + (limit % 1000 != 0));
    }
    int st;
    while (waitpid(p, &st, 0) < 0)
        if (errno != EINTR) return -1;
    if (late) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int run_quiet(const char *const argv[]) { return run(argv); }

/* Захват вывода для владельца устройств v3 с отдельным сроком. */
extern char **environ;
static uint64_t run_now_ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t)||t.tv_sec<0)return 0;return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;}
static int run_expired(uint64_t deadline){uint64_t now=run_now_ns();if(!now){errno=EIO;return 1;}if(now>=deadline){errno=ETIMEDOUT;return 1;}return 0;}
static int run_spawn_at(const char *file,const char *const argv[],int output_fd,pid_t *child,int search){
    posix_spawnattr_t attr;posix_spawn_file_actions_t actions;int rc,have_attr=0,have_actions=0;sigset_t defaults;
    if(!argv||!argv[0]||!file){errno=EINVAL;return -1;}
    rc=posix_spawnattr_init(&attr);if(rc)goto out;have_attr=1;
    rc=posix_spawn_file_actions_init(&actions);if(rc)goto out;have_actions=1;
    sigemptyset(&defaults);sigaddset(&defaults,SIGPIPE);
    rc=posix_spawnattr_setsigdefault(&attr,&defaults);if(rc)goto out;
    rc=posix_spawnattr_setpgroup(&attr,0);if(rc)goto out;
    rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETPGROUP|POSIX_SPAWN_SETSIGDEF);if(rc)goto out;
    rc=output_fd>=0?posix_spawn_file_actions_adddup2(&actions,output_fd,STDOUT_FILENO):posix_spawn_file_actions_addopen(&actions,STDOUT_FILENO,"/dev/null",O_WRONLY,0);if(rc)goto out;
    if(output_fd>STDERR_FILENO){rc=posix_spawn_file_actions_addclose(&actions,output_fd);if(rc)goto out;}
    rc=posix_spawn_file_actions_addopen(&actions,STDERR_FILENO,"/dev/null",O_WRONLY,0);if(rc)goto out;
    rc=search?posix_spawnp(child,file,&actions,&attr,(char *const *)argv,environ):posix_spawn(child,file,&actions,&attr,(char *const *)argv,environ);
 out:
    if(have_actions)posix_spawn_file_actions_destroy(&actions);
    if(have_attr)posix_spawnattr_destroy(&attr);
    if(rc){errno=rc;return -1;}return 0;
}
static int run_spawn(const char *const argv[],int fd,pid_t *child){if(!argv||!argv[0]){errno=EINVAL;return -1;}return run_spawn_at(argv[0],argv,fd,child,1);}
/* Caller owns child reaping. No global SIGCHLD disposition is changed. */
static int run_child_state(pid_t child,int *exited){
    siginfo_t status;memset(&status,0,sizeof status);
    if(waitid(P_PID,(id_t)child,&status,WEXITED|WNOHANG|WNOWAIT)<0)return errno==EINTR?0:-1;
    if(status.si_pid==child)*exited=1;
    return 0;
}
static int run_poll_ms(uint64_t deadline,int fallback){
    uint64_t now=run_now_ns();if(!now||now>=deadline)return 0;
    uint64_t ms=(deadline-now)/1000000ULL+((deadline-now)%1000000ULL!=0);
    if(fallback&&ms>20)ms=20;
    return ms>INT_MAX?INT_MAX:(int)ms;
}
static int run_forward(int fd,const unsigned char *p,size_t n,uint64_t deadline){
    while(n){if(run_expired(deadline))return -1;ssize_t wrote=write(fd,p,n);if(wrote<0){if(errno==EINTR)continue;return -1;}if(!wrote){errno=EIO;return -1;}p+=(size_t)wrote;n-=(size_t)wrote;}return 0;
}
static int run_wait(pid_t child,int capture_fd,int output_fd,uint64_t max_bytes,uint64_t deadline){
    int pfd=-1,exited=0,eof=capture_fd<0,result=-1;uint64_t total=0;unsigned char data[4096];
#ifdef SYS_pidfd_open
    pfd=(int)syscall(SYS_pidfd_open,child,0);
#endif
    for(;;){
        if(run_expired(deadline))break;
        if(!exited&&run_child_state(child,&exited)<0)break;
        if(exited&&eof){result=0;break;}
        if(!eof){ssize_t got=read(capture_fd,data,sizeof data);
            if(got>0){if((uint64_t)got>max_bytes-total){errno=EFBIG;break;}total+=(uint64_t)got;if(run_forward(output_fd,data,(size_t)got,deadline))break;continue;}
            if(!got){eof=1;continue;}
            if(errno==EINTR)continue;
            if(errno!=EAGAIN&&errno!=EWOULDBLOCK)break;
        }
        struct pollfd fds[2]={{eof?-1:capture_fd,POLLIN,0},{exited?-1:pfd,POLLIN,0}};
        int ready=poll(fds,2,run_poll_ms(deadline,pfd<0&&!exited));
        if(ready<0&&errno!=EINTR)break;
    }
    int saved=errno;if(pfd>=0)close(pfd);errno=saved;return result;
}
/* Do not reap other jobs. If host is a subreaper, also collect adopted children
 * in this job's process group. Kernel-uninterruptible exits remain unbounded. */
static int run_reap(pid_t child,int group,int terminate,int *status){
    if(terminate){(void)kill(-child,SIGKILL);(void)kill(child,SIGKILL);}
    int have=0;
    if(group){for(;;){int st;pid_t got=waitpid(-child,&st,0);if(got>0){if(got==child){*status=st;have=1;}continue;}if(got<0&&errno==EINTR)continue;break;}}
    if(!have){pid_t got;do{got=waitpid(child,status,0);}while(got<0&&errno==EINTR);if(got!=child)return -1;}
    return 0;
}
int run_output_until(const char *const argv[],int output_fd,uint64_t deadline,uint64_t max_bytes){
    if(!deadline){errno=EINVAL;return -1;}if(run_expired(deadline))return -1;
    struct stat st;int flags=fcntl(output_fd,F_GETFL);if(flags<0||fstat(output_fd,&st))return -1;
    if(!S_ISREG(st.st_mode)||(flags&O_ACCMODE)==O_RDONLY){errno=EINVAL;return -1;}
    if(lseek(output_fd,0,SEEK_CUR)<0)return -1;
    struct sigaction action;if(sigaction(SIGCHLD,NULL,&action))return -1;
    if(action.sa_handler!=SIG_DFL||(action.sa_flags&SA_NOCLDWAIT)){errno=EINVAL;return -1;}
    int pipefd[2];if(pipe2(pipefd,O_CLOEXEC))return -1;
    flags=fcntl(pipefd[0],F_GETFL);if(flags<0||fcntl(pipefd[0],F_SETFL,flags|O_NONBLOCK)<0){int saved=errno;close(pipefd[0]);close(pipefd[1]);errno=saved;return -1;}
    if(run_expired(deadline)){int saved=errno;close(pipefd[0]);close(pipefd[1]);errno=saved;return -1;}
    pid_t child;if(run_spawn(argv,pipefd[1],&child)){int saved=errno;close(pipefd[0]);close(pipefd[1]);errno=saved;return -1;}
    close(pipefd[1]);int result=run_wait(child,pipefd[0],output_fd,max_bytes,deadline),saved=errno,status=0;close(pipefd[0]);
    if(result&&saved==ECHILD){errno=saved;return -1;}
    /* The until path is for finite host tools, never background services. */
    if(run_reap(child,1,1,&status)){if(!result)saved=errno;result=-1;}
    if(!result&&run_expired(deadline)){saved=errno;result=-1;}
    if(result){errno=saved;return -1;}if(!WIFEXITED(status)){errno=EIO;return -1;}return WEXITSTATUS(status);
}

int run_output(const char *const argv[], int output_fd) {
    if (output_fd < 0) { errno = EINVAL; return -1; }
    uint64_t now = run_now_ns();
    if (!now) { errno = EIO; return -1; }
    pid_t child;
    if (run_spawn(argv,output_fd,&child)) return -1;
    int status;
    int result = run_wait(child,-1,-1,0,now+RUN_DEADLINE_MS*1000000ULL);
    if (result && errno == ECHILD) return -1;
    if (run_reap(child,result!=0,result!=0,&status) || result) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
