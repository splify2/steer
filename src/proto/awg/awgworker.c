/* Сторона супервизора. Помощник владеет только своим TUN, маршруты и
 * on_fail меняет демон. Для VpnService этот файл не нужен. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "awgwire.h"
#include "awgdev.h"
#include "sockmark.h"
#include "evline.h"

struct worker { const char *dev; uint32_t mark; };
static int prepare(void *arg, int fd) {
    return steer_sock_mark(fd,((struct worker *)arg)->mark);
}
static void event(void *arg, int mtu) {
    if (mtu) evline_emit("up","dev",EVLINE_STR,((struct worker *)arg)->dev,
                         "watch",EVLINE_INT,1L,(const char *)NULL);
    else evline_emit("down","why",EVLINE_STR,"нет ответа на рукопожатие",(const char *)NULL);
}
int awg_worker(const char *dev, uint32_t mark, int v4only, struct awg_conf *c, const struct awg_secrets *s) {
    int fd=open(plat()->tun_dev,O_RDWR|O_CLOEXEC|O_NONBLOCK);
    if (fd<0) return 1;
    struct ifreq req={0};
    req.ifr_flags=(short)(IFF_TUN|IFF_NO_PI|IFF_TUN_EXCL);
    snprintf(req.ifr_name,sizeof req.ifr_name,"%s",dev);
    int rc=1;
    if (!ioctl(fd,TUNSETIFF,&req) && !strcmp(req.ifr_name,dev) && !awg_dev_tun_up(dev,c)) {
        struct worker w={dev,mark};
        struct awg_fd_options o={fd,-1,prepare,&w,event,-1,v4only};
        rc=aw_loop(&o,c,s);
    }
    close(fd);
    return rc;
}
