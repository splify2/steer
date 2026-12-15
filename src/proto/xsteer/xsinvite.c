/* Ссылка xsteer 2. Внешняя строка содержит один блок base64url без '='.
 * Параметры Argon2id и размеры фиксированы и не зависят от входной строки. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include "xsinvite.h"
#include "xslink.h"
#include "scrypto.h"
#include "reality.h"
#include "wipe.h"

#define PREFIX "xs2://2/"
static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int derive(struct sc_aead *ctx, const uint8_t *raw, const char *pin) {
    uint8_t ikm[64], key[32];
    int rc = -1;
    size_t n = 32;
    memcpy(ikm, raw, 32);
    if (pin && *pin) {
        if (strlen(pin) > 128) goto end;
        /* На роутерах без libargon2 по-прежнему работают приглашения без PIN. */
        void *lib = dlopen("libargon2.so.1", RTLD_NOW | RTLD_LOCAL);
        if (!lib) lib = dlopen("libargon2.so", RTLD_NOW | RTLD_LOCAL);
        if (!lib) goto end;
        int (*hash)(uint32_t,uint32_t,uint32_t,const void *,size_t,const void *,size_t,void *,size_t)
            = dlsym(lib, "argon2id_hash_raw");
        int failed = !hash || hash(3,65536,1,pin,strlen(pin),raw+32,16,ikm+32,32);
        dlclose(lib);
        if (failed) goto end;
        n += 32;
    }
    if (!sc_hkdf(SC_SHA256, raw+32, 16, ikm, n, PREFIX, sizeof(PREFIX)-1, key, sizeof key))
        rc = sc_aead_setkey(ctx, SC_AES256_GCM, key);
end:
    steer_wipe(ikm,sizeof ikm);
    steer_wipe(key,sizeof key);
    return rc;
}

int xs_invite_open(const char *link, const char *pin, uint8_t *body, size_t *size) {
    if (strncmp(link, PREFIX, sizeof(PREFIX)-1)) return -1;
    const char *p = link + sizeof(PREFIX)-1;
    size_t n = strlen(p), used = 0;
    uint8_t raw[XS_PROFILE_PAD + 64];
    if (n != 299 && n != 598 && n != 2816 && n != 87467 && n != XS_INVITE_MAX - (sizeof(PREFIX)-1)) return -1;
    unsigned bits = 0, acc = 0;
    for (; *p; p++) {
        const char *v = strchr(alphabet, *p);
        if (!v) return -1;
        acc = (acc << 6) | (unsigned)(v - alphabet);
        bits += 6;
        if (bits >= 8) raw[used++] = (uint8_t)(acc >> (bits -= 8));
    }
    if (acc & ((1u << bits) - 1)) return -1;
    struct sc_aead a = {0};
    n = used - 64;
    int rc = -1;
    uint8_t *msg = raw + 48;
    if (derive(&a,raw,pin)) goto done;
    int bad = sc_aead_open(&a,raw+32,PREFIX,sizeof(PREFIX)-1,msg,n,msg+n);
    sc_aead_free(&a);
    if (bad) goto done;
    size_t len = ((size_t)msg[1] << 8) | msg[2];
    size_t off = 3;
    if (n == XS_PROFILE_PAD) {
        len = (len << 16) | ((size_t)msg[3] << 8) | msg[4];
        if (len <= 65533) goto done;
        off = 5;
    }
    if (!len || len > n-off || (n == 160 ? (msg[0] != 1 || len != 102) :
        n == 384 ? (msg[0]!=1 || len<=102 || !xs_node_name(msg+105,len-102)) :
        (msg[0]!=2 || (n==65536 && len<=2045)))) goto done;
    for (size_t j = len+off; j < n; j++) if (msg[j]) goto done;
    memcpy(body,msg+off,len);
    *size = len;
    rc = msg[0];
done:
    steer_wipe(raw,sizeof raw);
    return rc;
}

int xs_invite_export(const struct xs_conf *c, const struct xs_secrets *sec, char *out) {
    uint8_t raw[XS_PROFILE_PAD+64] = {0};
    struct sc_aead a = {0};
    char err[128];
    int rc = -1;
    if (!c->trust.chain_n || xc_random(raw,48) ||
        xs_conf_render(c,sec,(char *)raw+53,XS_PROFILE_PAD-4,err,sizeof err)) goto done;
    size_t n = strlen((char *)raw+53);
    size_t pad = n<=2045 ? 2048 : n<=65533 ? 65536 : XS_PROFILE_PAD;
    if (pad!=XS_PROFILE_PAD) {
        memmove(raw+51,raw+53,n);
        memset(raw+51+n,0,2);
    }
    raw[48] = 2;
    size_t off = pad==XS_PROFILE_PAD ? 53 : 51;
    for (size_t j=off; j>49; j--) {
        raw[j-1]=(uint8_t)n;
        n>>=8;
    }
    if (derive(&a,raw,getenv("XSTEER_PIN"))) goto done;
    rc = sc_aead_seal(&a,raw+32,PREFIX,sizeof(PREFIX)-1,raw+48,pad,raw+48+pad);
    sc_aead_free(&a);
    if (rc) goto done;
    memcpy(out,PREFIX,sizeof(PREFIX)-1);
    out += sizeof(PREFIX)-1;
    unsigned acc = 0, bits = 0;
    for (size_t i = 0; i < pad+64; i++) {
        acc = (acc << 8) | raw[i];
        bits += 8;
        while (bits >= 6) *out++ = alphabet[(acc >> (bits -= 6)) & 63];
    }
    if (bits) *out++ = alphabet[(acc << (6-bits)) & 63];
    *out = 0;
done:
    steer_wipe(raw,sizeof raw);
    return rc;
}
