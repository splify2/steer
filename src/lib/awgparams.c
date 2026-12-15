/* Общие для импорта и пакетного туннеля проверки ограничений UDP
 * и интерпретатор специальных пакетов amneziawg-go. */
#include <errno.h>
#include <sys/random.h>
#include <time.h>
#include "awgparams.h"

int aw_random(void *dst, size_t n) {
    uint8_t *p=dst;
    while (n) {
        ssize_t r=getrandom(p,n,0);
        if (r<0 && errno==EINTR) continue;
        if (r<=0) return -1;
        p+=r; n-=r;
    }
    return 0;
}
int aw_validate(struct awg_conf *c, const struct awg_secrets *s, char *err, size_t en) {
    static const uint8_t zero[32];
    static const unsigned sizes[]={148,92,64,32};
#define BAD(...) do { snprintf(err,en,__VA_ARGS__); return -1; } while (0)
    if (!memcmp(s->priv,zero,32)) BAD("нулевой PrivateKey");
    if (c->u16[AWG_JMIN]>c->u16[AWG_JMAX] || c->u16[AWG_JMAX]>AW_UDP)
        BAD("неверные границы Jmin/Jmax");
    /* Файл может прийти из ссылки. Ограничиваем и число отправок, и объём залпа. */
    if (c->u16[AWG_JC]>1024 || (uint32_t)c->u16[AWG_JC]*c->u16[AWG_JMAX]>1024*1024)
        BAD("слишком большой залп Jc/Jmax");
    if (!c->mtu) c->mtu=1420;
    for (int i=0;i<4;i++) {
        unsigned pad=c->u16[AWG_S1+i];
        if (memcmp(s->hpk,zero,32) && pad<12) BAD("для HeaderProtectionKey нужен S%d от 12",i+1);
        if (pad+sizes[i]+(i==3?c->mtu:0)>AW_UDP) BAD("S%d: не помещается в UDP",i+1);
        if (!(c->h_has&(1u<<i))) c->h[i]=(i+1)*UINT64_C(0x100000001);
        for (int j=0;j<i;j++)
            if ((uint32_t)c->h[j]<=c->h[i]>>32 && (uint32_t)c->h[i]<=c->h[j]>>32)
                BAD("H%d и H%d пересекаются",j+1,i+1);
    }
    for (int i=0;i<5;i++) {
        size_t len;
        if (c->istr[i] && aw_cps(c->istr[i],NULL,&len)<0) BAD("I%d: неверный CPS",i+1);
    }
    for (size_t i=0;i<c->peer_n;i++) {
        if (c->u16[AWG_S1]+148+c->peer[i].relay_len>AW_UDP) BAD("слишком длинный RelayPath с S1");
        if (c->peer[i].has_adv_sec && !c->peer[i].adv_sec && awg_conf_needs_awg(c))
            BAD("AdvancedSecurity=off при общих параметрах AWG требует модуль ядра");
    }
#undef BAD
    return 0;
}

/* src у I1..I5 всегда пуст. <d> и <ds> не дают байтов, <dz N> — N нулей.
 * buf == NULL проверяет длину до выделения. 1 — не было ни одного тега. */
int aw_cps(const char *spec, uint8_t *buf, size_t *len) {
    const char *p=spec;
    const char *ws=" \t\r\n\v\f";
    int empty=1;
    *len=0;
    while ((p=strchr(p,'<'))) {
        const char *end=strchr(++p,'>');
        if (!end) return -1;
        p+=strspn(p,ws);
        const char *key=p;
        while (p<end && !strchr(ws,*p)) p++;
        size_t k=p-key;
        p+=strspn(p,ws);
        const char *v=p;
        while (p<end && !strchr(ws,*p)) p++;
        size_t n=p-v, add=0;
        uint8_t *b=buf?buf+*len:NULL;
        empty=0;
#define TAG(s) (k==sizeof(s)-1 && !memcmp(key,s,k))
        if (TAG("b")) {
            if (n>=2 && !memcmp(v,"0x",2)) { v+=2; n-=2; }
            if (!n || (n&1) || n/2>AW_UDP-*len) return -1;
            add=n/2;
            for (size_t j=0;j<n;j++) {
                int x=v[j], low=x|32;
                if (x>='0' && x<='9') x-='0';
                else if (low>='a' && low<='f') x=low-'a'+10;
                else return -1;
                if (b) b[j/2]=(j&1)?b[j/2]|x:x<<4;
            }
        } else if (TAG("t")) {
            add=4;
            if (add>AW_UDP-*len) return -1;
            uint32_t now=(uint32_t)time(NULL);
            if (b) for (int j=0;j<4;j++) b[j]=now>>(24-j*8);
        } else if (TAG("r") || TAG("rc") || TAG("rd") || TAG("dz")) {
            if (n && *v=='+') { v++; n--; }
            if (!n) return -1;
            for (size_t j=0;j<n;j++) {
                if (v[j]<'0' || v[j]>'9') return -1;
                add=10*add+v[j]-'0';
                if (add>AW_UDP-*len) return -1;
            }
            if (b && TAG("dz")) memset(b,0,add);
            else if (b) {
                if (aw_random(b,add)) return -1;
                if (k==2) {
                    const char *a=TAG("rc")?"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ":"0123456789";
                    size_t m=strlen(a);
                    for (size_t j=0;j<add;j++) b[j]=a[b[j]%m];
                }
            }
        } else if (!TAG("d") && !TAG("ds")) return -1;
#undef TAG
        *len+=add;
        p=end+1;
    }
    return empty;
}
