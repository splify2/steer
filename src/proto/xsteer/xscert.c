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

int xs_name_valid(const uint8_t *s, size_t n, int hub) {
    if (n>(hub ? 253u : 251u) || n<5 || memcmp(s+n-4,".xst",4)) return 0;
    unsigned labels=0;
    size_t len=0;
    for (size_t j=0;j<n;j++) {
        unsigned ch=s[j];
        if (ch=='.') {
            if (!len || s[j-1]=='-') return 0;
            labels++;
            len=0;
        } else if (!((ch>='a' && ch<='z') || (ch>='0' && ch<='9') || (len && ch=='-')) || ++len>63) return 0;
    }
    return labels>=(hub?2u:1u);
}

int xs_cert_verify(const struct xs_trust *t, const uint8_t *chain, size_t n,
                   const uint8_t key[32], int hub, uint16_t need, uint64_t now,
                   struct xs_cert *out) {
    if (!n || n > sizeof(t->chain) || revoked(t, t->root)) return -1;
    uint64_t lo = 0, hi = UINT64_MAX;
    uint16_t mask = UINT16_MAX;
    const uint8_t *issuer = t->root, *scope = NULL;
    size_t scope_n=0;
    int parent=0;
    for (const uint8_t *b=chain; n>=XS_CERT_SIZE; ) {
        size_t len=b[5], size=XS_CERT_SIZE+len;
        unsigned role=b[4];
        if (n<size || memcmp(b,len?"XSC3":"XSC2",4) ||
            (len && ((role!=2 && role!=4 && role!=5) || !xs_name_valid(b+64,len,role==2)))) return -1;
        if (scope && (role==2 || role==4)) {
            if (len<scope_n || (role==2 && len==scope_n) ||
                (len>scope_n && b[63+len-scope_n]!='.') ||
                memcmp(b+64+len-scope_n,scope,scope_n)) return -1;
        }
        uint64_t start=get_time64(b+8), end=get_time64(b+16);
        uint16_t rights=(uint16_t)((b[6]<<8)|b[7]);
        if (revoked(t,b+32) || start<lo || end>hi || now<start || now>=end ||
            !rights || (rights & ~mask) || (rights & need)!=need ||
            sc_ed25519_verify(issuer,b,64+len,b+64+len)) return -1;
        if (n==size) {
            if (memcmp(key,b+32,32) || (hub ? role!=2 : role!=1 && role!=3)) return -1;
            *out=(struct xs_cert){.role=b[4],.rights=rights,.end=end};
            memcpy(out->name,b+64,len);
            return 0;
        }
        if (!(role==5 && !parent) && !(role==4 && parent!=4)) return -1;
        parent=(int)role;
        if (len) {scope=b+64;scope_n=len;}
        issuer=b+32;
        lo=start;
        hi=end;
        mask=rights;
        n-=size;
        b+=size;
    }
    return -1;
}
