/* Синтетическая линия. Окно ровно две секунды, подтверждения в байтах. */
#include <assert.h>
#include <stdio.h>
#include "xspath.h"

int main(void) {
    for (unsigned scenario=0; scenario<6; scenario++) {
        struct xp_meter m={0};
        struct xp_report r={.cap={.cpu=92000,.limit=90000}};
        struct xp_cap peer=r.cap;
        if (scenario==2) r.cap.cpu=8200;
        if (scenario==3) peer.busy=82000;
        if (scenario==5) peer.limit=0;
        struct xp_stats s={.rtt=20000};
        uint64_t ack=0;
        for (unsigned i=0;i<10;i++) {
            s.sent+=1400;
            if (scenario!=4 && i%2) s.lost++;
            s.rtt=scenario==1 ? 20000+i*4000 : 20000+i*30;
            ack+=scenario==1 && i%2 ? 1100000 : 2000000;
            xp_measure(&m,&r,1000+i*2000,ack,0,s);
            xp_classify(&m.detector,&r,peer);
            if (i<7) assert(r.kind!=XP_SHELF);
        }
        unsigned want[]={XP_SHELF,XP_CONGESTION,XP_ENDPOINT,XP_ENDPOINT,XP_UNKNOWN,XP_UNKNOWN};
        assert(r.kind==want[scenario]);
        if (!scenario) {
            assert(r.shelf==8000 && r.confidence==80);
            struct xp_quality tcp={8000,20000}, quic={60000,30000};
            assert(xp_better(quic,tcp,0,r.shelf) && !xp_better(tcp,quic,1,r.shelf));
            tcp.rate=59000;
            assert(xp_better(tcp,quic,1,r.shelf));
            r.rate=0;
            xp_classify(&m.detector,&r,peer);
            assert(r.kind==XP_SHELF);
            xp_classify(&m.detector,&r,peer);
            xp_classify(&m.detector,&r,peer);
            assert(!r.kind);
        }
    }
    puts("xlink: полка, перегрузка, пределы CPU и аплинка, ровное приложение, неизвестная ёмкость, переход и возврат — пройдено");
    return 0;
}
