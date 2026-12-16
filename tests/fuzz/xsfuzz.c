/* libFuzzer: разборы xsteer, до которых дотягивается сеть.
 *   FUZZ_XS_HELLO    — хаб: ClientHello с msg1 от кого угодно, до аутентификации.
 *   FUZZ_XS_RESPONSE — пир: ответ узла (ServerHello + записи) на наш ClientHello.
 *   FUZZ_XS_WIRE     — кадры после расшифровки и сырые IP-пакеты, которые хаб пересылает.
 * Сборка и запуск: tests/fuzz/xsfuzz.sh. С -DXS_SEEDS вместо цели собирается генератор
 * начальных корпусов (настоящие ClientHello и ответ хаба на фиксированных ключах). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "proto/xsteer/xshake.h"
#include "proto/xsteer/xswire.h"
#include "proto/xsteer/xspath.h"
#include "proto/xsteer/xsqos.h"
#include "proto/xsteer/xsprovider.h"
#include "proto/xsteer/xsroute.h"
#include "proto/xsteer/xscert.h"
#include "lib/scrypto.h"

#define CHECK(x) do { if (!(x)) __builtin_trap(); } while (0)

/* Фиксированные ключи стенда: приватные X25519 из констант, публичные выводятся. */
static struct xs_secrets hub, spoke;
static uint8_t hub_pub[32], spoke_pub[32];
static void keys(void) {
    static int done;
    if (done) return;
    done = 1;
    memset(&hub, 0, sizeof hub);
    memset(&spoke, 0, sizeof spoke);
    for (int i = 0; i < 32; i++) { hub.priv[i] = (uint8_t)(0x40 + i); spoke.priv[i] = (uint8_t)(0x90 + i); }
    hub.priv[0] &= 248; hub.priv[31] = (hub.priv[31] & 127) | 64;
    spoke.priv[0] &= 248; spoke.priv[31] = (spoke.priv[31] & 127) | 64;
    hub.has_priv = spoke.has_priv = 1;
    CHECK(sc_x25519_base(hub_pub, hub.priv) == 0);
    CHECK(sc_x25519_base(spoke_pub, spoke.priv) == 0);
}

#if defined(XS_SEEDS)
static void put(const char *dir, const char *name, const uint8_t *p, size_t n) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    CHECK(f && fwrite(p, 1, n, f) == n && !fclose(f));
}
int main(int argc, char **argv) {
    CHECK(argc == 3); /* каталог hello, каталог response */
    keys();
    static uint8_t hello[4096], resp[4096];
    size_t hn = 0, rn = 0;
    for (int mtu = 0; mtu < 3; mtu++) {
        struct xs_hs cs, ss;
        struct tls13_keys tx, rx;
        uint8_t peer[32];
        memset(&cs, 0, sizeof cs); memset(&ss, 0, sizeof ss);
        int m = mtu == 0 ? 1280 : mtu == 1 ? 1420 : 9000;
        CHECK(xs_hs_client_hello(&cs, &spoke, hub_pub, "www.example.com", m, mtu, hello, sizeof hello, &hn) == 0);
        CHECK(xs_hs_server_read(&ss, &hub, hello, hn, peer) == 0);
        CHECK(xs_hs_server_write(&ss, m, resp, sizeof resp, &rn, &tx, &rx) == 0);
        char name[32];
        snprintf(name, sizeof name, "hello-%d", m);
        put(argv[1], name, hello, hn);
        snprintf(name, sizeof name, "response-%d", m);
        put(argv[2], name, resp, rn);
        xs_hs_wipe(&cs); xs_hs_wipe(&ss);
    }
    return 0;
}

#elif defined(FUZZ_XS_HELLO)
int LLVMFuzzerTestOneInput(const uint8_t *p, size_t n) {
    keys();
    struct xs_hs ss;
    uint8_t peer[32];
    memset(&ss, 0, sizeof ss);
    if (xs_hs_server_read(&ss, &hub, p, n, peer) == 0) {
        /* Принятый Hello должен довести до ответа без выхода за буфер. */
        static uint8_t out[8192];
        size_t on = 0;
        struct tls13_keys tx, rx;
        if (xs_hs_server_write(&ss, 1420, out, sizeof out, &on, &tx, &rx) == 0) CHECK(on <= sizeof out);
    }
    xs_hs_wipe(&ss);
    return 0;
}

#elif defined(FUZZ_XS_RESPONSE)
int LLVMFuzzerTestOneInput(const uint8_t *p, size_t n) {
    keys();
    struct xs_hs cs;
    static uint8_t hello[4096];
    size_t hn = 0, used = 0;
    memset(&cs, 0, sizeof cs);
    CHECK(xs_hs_client_hello(&cs, &spoke, hub_pub, "www.example.com", 1420, 0, hello, sizeof hello, &hn) == 0);
    int complete = xs_hs_response_complete(p, n);
    if (complete > 0) {
        struct tls13_keys tx, rx;
        if (xs_hs_client_finish(&cs, p, n, &tx, &rx, &used) == 0) CHECK(used <= n);
    }
    xs_hs_wipe(&cs);
    return 0;
}

#elif defined(FUZZ_XS_WIRE)
static void each(void *ctx, const uint8_t *f, size_t fn) {
    const uint8_t **bounds = ctx;
    CHECK(f >= bounds[0] && f + fn <= bounds[1]);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t sel = data[0];
    const uint8_t *p = data + 1;
    size_t n = size - 1;
    static uint8_t copy[70000];
    if (n > sizeof copy) return 0;
    switch (sel % 12) {
    case 0: {
        const uint8_t *body = NULL; size_t bn = 0;
        if (xs_rec_parse(p, n, &body, &bn) == 0) CHECK(body >= p && body + bn <= p + n);
        break;
    }
    case 1: {
        const uint8_t *bounds[2] = {p, p + n};
        (void)xs_batch_iter(p, n, each, bounds);
        break;
    }
    case 2:
        (void)xs_frame_kind(p, n);
        (void)xs_probe_size(p, n); (void)xs_pack_size(p, n);
        (void)xs_mtu_value(p, n); (void)xs_loss_value(p, n);
        break;
    case 3: (void)xq_ack_batch(p, n); (void)xq_pure_ack(p, n); break;
    case 4:
        if (n >= 6) (void)xs_frame_read(p + 6, n - 6, p[0], p[1], (uint32_t)p[2] << 24 | p[3] << 16 | p[4] << 8 | p[5]);
        break;
    case 5: { struct xp_report r; memset(&r, 0, sizeof r); (void)xp_decode(&r, p, n); (void)xp_decode_report(&r, p, n); break; }
    case 6: memcpy(copy, p, n); (void)xs_ttl_dec(copy, n); break;
    case 7: memcpy(copy, p, n); (void)xs_mss_clamp(copy, n, 1280 + (sel >> 4) * 64); break;
    case 8: (void)xs_flow_hash(p, n); break;
    case 9: (void)xs_labels(p, n); (void)xs_node_name(p, n); break;
    default: break;
    }
    return 0;
}
#else
#error "define FUZZ_XS_HELLO, FUZZ_XS_RESPONSE, FUZZ_XS_WIRE or XS_SEEDS"
#endif
