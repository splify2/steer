/* net1: версия ABI и отпечаток раскладки (s2pnet.h). */
#include "s2pnet.h"
#include <pthread.h>

static struct s2p_net_abi abi = {
    .major = S2P_NET_ABI_MAJOR,
    .minor = S2P_NET_ABI_MINOR,
    .version = S2P_NET_VERSION,
    .size = sizeof abi,
};

static void init_abi(void) {
    abi.fingerprint = s2p_net_fingerprint_calc();
}

const struct s2p_net_abi *s2p_net_abi(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, init_abi);
    return &abi;
}
