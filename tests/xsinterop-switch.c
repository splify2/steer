/* Сначала настоящий xlink к A, затем код поиска клиента с моделью полки.
 * Пока он подбирает вход и делает новое рукопожатие, старый сокет остаётся жив. */
#define _GNU_SOURCE
#include "xsclient.c"

int xs_interop_switch(struct xs_session *old, const struct xs_conf *c,
                      const struct xs_secrets *sec, const uint8_t *b, size_t n) {
    struct path_job j={.dial={.conf=c,.sec=sec},.home={.transport=2},
        .report={.kind=XP_SHELF,.rate=8000,.rtt=20000,.shelf=8000}};
    j.home.port=(uint16_t)c->peer[0].endpoint_port;
    memcpy(j.home.key,c->peer[0].pub,32);
    if (inet_pton(AF_INET,c->peer[0].endpoint,&j.home.addr)!=1 ||
        xp_update(&j.list,b,n,&c->trust,(uint64_t)time(NULL))) return -1;
    struct xp_list bad;
    uint8_t changed[XP_UPDATE_MAX];
    memcpy(changed,b,n);
    changed[52]^=1;
    if (!xp_update(&bad,changed,n,&c->trust,j.list.start) ||
        !xp_update(&bad,b,n,&c->trust,j.list.end)) return -1;
    if (j.list.count!=2 || j.list.node[1].rate!=51000 || j.list.node[1].rtt!=23000 ||
        !xp_update(&bad,b,n-1,&c->trust,j.list.start)) return -1;
    j.current=j.home;
    path_search(&j);
    if (!j.next) return -1;
    int ok=0;
    uint8_t probe[128];
    /* Маршрут обязан смениться на промежуточную ноду, ключ выхода остаётся A. */
    if (!memcmp(j.best.key,j.home.key,32) || memcmp(j.next->key,j.home.key,32) ||
        j.best.transport!=1 || !j.done || j.quality.rate<=8000 ||
        xs_probe_build(probe,sizeof(probe),128)!=128) goto done;
    for (int i=0;i<2;i++) {
        /* Первый кадр нового пути закрывает прежний слот на хабе.
         * Проверяем доставку старым путём до этого момента. */
        struct xs_session *s=i?j.next:old;
        if (xs_session_send(s,1,0,probe,128)) goto done;
        uint8_t op,*p;
        uint32_t id;
        size_t size;
        for (;;) {
            int rc=xs_session_recv(s,&op,&id,&p,&size);
            if (rc<0) goto done;
            if (rc) break;
            struct pollfd f={.fd=s->stream.fd,.events=POLLIN};
            if (poll(&f,1,3000)<=0) goto done;
        }
        if (op!=1 || id || xs_pack_size(p,size)!=128) goto done;
    }
    ok=1;
done:
    path_free(j.next);
    return ok?0:-1;
}
