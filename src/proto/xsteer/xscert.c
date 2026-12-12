/* XSC2 и XSC3. Проверяем от закреплённого корня к статическому ключу Noise.
 * Только последний элемент может удостоверять участника. */
#include <string.h>
#include "xscert.h"
#include "scrypto.h"

static uint64_t get_time64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static int revoked(const struct xs_trust *t, const uint8_t *k) {
    static const uint8_t zero[32];
    if (!memcmp(k, zero, 32)) return 1;
    for (size_t i = 0; i < t->revoked_n; i++)
        if (!memcmp(k, t->revoked[i], 32)) return 1;
    return 0;
}

int xs_valid_name(const char *name,int hub) {
    size_t n=strlen(name), len=0, dots=0;
    if (n<5 || n>(hub?253:251) || strcmp(name+n-4,".xst")) return 0;
    for (size_t i=0;i<n;i++) {
        unsigned char c=(unsigned char)name[i];
        if (c=='.') {
            if (!len || name[i-1]=='-') return 0;
            dots++;
            len=0;
        } else if (!((c>='a' && c<='z') || (c>='0' && c<='9') || (c=='-' && len)) || ++len>63)
            return 0;
    }
    return dots>=(hub?2u:1u);
}

static int permits(const char *zone,const char *name,uint8_t role) {
    size_t a=strlen(zone), b=strlen(name);
    if (!a || role==1 || role==3) return 1;
    return (role!=2 && !strcmp(zone,name)) ||
           (b>a && name[b-a-1]=='.' && !strcmp(zone,name+b-a));
}

int xs_cert_verify(const struct xs_trust *t, const uint8_t *chain, size_t n,
                   const uint8_t key[32], int hub, uint16_t need, uint64_t now,
                   struct xs_cert *out) {
    if (!n || n>sizeof(t->chain) || revoked(t,t->root)) return -1;
    uint64_t lo=0, hi=UINT64_MAX;
    uint16_t mask=UINT16_MAX;
    const uint8_t *issuer=t->root;
    char zone[254]={0};
    uint8_t parent=0;
    for (size_t count=1; count<=3 && n>=XS_CERT_SIZE; count++) {
        const uint8_t *b=chain;
        size_t len=b[5], size=XS_CERT_SIZE+len;
        if (size>n || len>253 || memcmp(b,len?"XSC3":"XSC2",4) ||
            b[4]<1 || b[4]>5 || (parent==5 && b[4]==5) || (parent==4 && b[4]>3)) return -1;
        char name[254]={0};
        memcpy(name,b+64,len);
        if ((len && (strlen(name)!=len || (b[4]!=2 && b[4]<4) || !xs_valid_name(name,b[4]==2))) ||
            !permits(zone,name,b[4])) return -1;
        uint64_t start=get_time64(b+8), end=get_time64(b+16);
        uint16_t rights=(uint16_t)((b[6]<<8)|b[7]);
        if (revoked(t,b+32) || start<lo || end>hi || now<start || now>=end ||
            !rights || (rights & ~mask) || (rights & need)!=need ||
            sc_ed25519_verify(issuer,b,64+len,b+64+len)) return -1;
        if (n==size) {
            if (memcmp(key,b+32,32) || (hub ? b[4]!=2 : b[4]!=1 && b[4]!=3)) return -1;
            *out=(struct xs_cert){.role=b[4],.rights=rights,.end=end,.count=count};
            strcpy(out->name,name);
            return 0;
        }
        if (b[4]<4) return -1;
        strcpy(zone,name);
        parent=b[4];
        issuer=b+32;
        lo=start;
        hi=end;
        mask=rights;
        chain+=size;
        n-=size;
    }
    return -1;
}
