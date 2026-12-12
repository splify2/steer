/* Стенд провода hysteria2 и узлов (src/proto/hysteria2/hy2wire.c, hy2sub.c): ни сети, ни QUIC.
 *
 * ВЕКТОРЫ — не из головы: их считала программа на Go из исходников apernet/hysteria
 * (core/internal/protocol: UDPMessage.Serialize, quicvarint; x/crypto/blake2b; quic-go/qpack — той
 * же библиотеки, которой сервер эталона пишет ответ авторизации, вместе с Huffman) и лежит она в
 * отчёте шага, а не в дереве: обновить их нечем, кроме как пересчитать заново тем же способом.
 * Сквозная сверка — с настоящим сервером — tests/run-hy2.sh.
 *
 * Что проверяется:
 *   - целые QUIC: границы 1/2/4/8 байт в обе стороны;
 *   - BLAKE2b-256: пустая строка, «abc» (вектор RFC 7693), строка, длиннее одного блока (300 байт
 *     — переход через блок с флагом «последний» на неполном блоке);
 *   - UDPMessage: заголовок байт в байт и разбор его же; отказы (короткое, фрагмент за счётом);
 *   - Salamander: пакет, собранный по формуле эталона с известной солью, разворачивается в исходные
 *     байты; наш tx с той же солью даёт тот же пакет; разворот на месте;
 *   - ответ авторизации: три ответа quic-go/qpack (233 с Huffman-строками, 233 с UDP false и числом,
 *     404 без Huffman), разрезанные на все возможные длины — «мало данных» вместо ошибки;
 *   - запрос авторизации: разбирается обратно нашим же разборщиком полей (проверка формы) и имеет
 *     ожидаемые байты статической части;
 *   - TCPRequest/TCPResponse: круг и разбор чужого ответа с набивкой;
 *   - ссылки и подписки: разбор всех ключей, отказы, Xray-конфиг. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "hy2.h"
#include "memcap.h"

/* Размер файла изменился между измерением и чтением. У fread с защитой
 * границ другое имя в libc, поэтому подменяем только измерение. */
static int size_delta;
long __real_ftell(FILE *);
long __wrap_ftell(FILE *file) {
    long len = __real_ftell(file);
    return size_delta && len > 0 ? len + size_delta : len;
}

static int g_fail;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "hy2match: %s:%d: не выполнено: %s\n", __FILE__, __LINE__, #c); g_fail++; } } while (0)

static size_t unhex(const char *h, uint8_t *out) {
    size_t n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

static void hex_eq(const uint8_t *got, size_t n, const char *want, int line) {
    uint8_t w[4096];
    size_t wn = unhex(want, w);
    if (wn != n || memcmp(w, got, n) != 0) {
        fprintf(stderr, "hy2match: строка %d: байты не совпали\n", line);
        g_fail++;
    }
}

static void test_varint(void) {
    static const struct { uint64_t v; const char *h; } T[] = {
        { 0, "00" }, { 63, "3f" }, { 64, "4040" }, { 16383, "7fff" }, { 16384, "80004000" },
        { 1073741823, "bfffffff" }, { 1073741824, "c000000040000000" },
        { 4611686018427387903ull, "ffffffffffffffff" },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        uint8_t b[8];
        size_t l = hy2_varint_put(b, sizeof b, T[i].v);
        hex_eq(b, l, T[i].h, __LINE__);
        uint64_t back = 0;
        CHECK(hy2_varint_get(b, l, &back) == l && back == T[i].v);
        CHECK(l > 1 ? hy2_varint_get(b, l - 1, &back) == 0 : 1);      /* обрезанное — «мало» */
    }
    uint8_t b[8];
    CHECK(hy2_varint_put(b, sizeof b, 1ull << 62) == 0);              /* не влезает в 62 бита */
    CHECK(hy2_varint_put(b, 1, 64) == 0);                             /* мал буфер */
}

static void test_blake2b(void) {
    uint8_t h[32];
    hy2_blake2b256(h, (const uint8_t *)"", 0);
    hex_eq(h, 32, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8", __LINE__);
    hy2_blake2b256(h, (const uint8_t *)"abc", 3);
    hex_eq(h, 32, "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319", __LINE__);
    hy2_blake2b256(h, (const uint8_t *)"hysteria", 8);
    hex_eq(h, 32, "c80e221a4def76cb0af764aecf4574adce7098174c3301495ae8d4484ab10f7b", __LINE__);
    uint8_t big[300];
    for (int i = 0; i < 300; i++) big[i] = (uint8_t)('0' + i % 10);
    hy2_blake2b256(h, big, sizeof big);
    hex_eq(h, 32, "142340594b7962cbcfbdac060663c2252eee0d543e01f7236eac6717fe0897fb", __LINE__);
}

static void test_udp(void) {
    uint8_t b[64];
    size_t l = hy2_udp_header(b, sizeof b, 0x01020304, 0x0506, 1, 3, "1.2.3.4:53");
    memcpy(b + l, "hello", 5);
    hex_eq(b, l + 5, "01020304050601030a312e322e332e343a353368656c6c6f", __LINE__);
    struct hy2_udp_msg m;
    CHECK(hy2_udp_parse(b, l + 5, &m) == 0);
    CHECK(m.sid == 0x01020304 && m.pkt == 0x0506 && m.frag == 1 && m.nfrag == 3);
    CHECK(!strcmp(m.addr, "1.2.3.4:53") && m.n == 5 && !memcmp(m.data, "hello", 5));
    CHECK(hy2_udp_parse(b, 8, &m) != 0);                              /* короче заголовка */
    b[7] = 0;
    CHECK(hy2_udp_parse(b, l + 5, &m) != 0);                          /* нулевое число фрагментов */
    b[7] = 3; b[6] = 3;
    CHECK(hy2_udp_parse(b, l + 5, &m) != 0);                          /* номер за счётом */
    CHECK(hy2_udp_header(b, 9, 1, 1, 0, 1, "1.2.3.4:53") == 0);       /* не влезло */
}

static void test_salamander(void) {
    struct hy2_salamander s;
    hy2_salamander_init(&s, "salamander-pass");
    uint8_t wire[256], want[256];
    size_t wn = unhex("0102030405060708879b1db43a423ee7bc5d57f05628877b382d2f0574280b4bdfe6fb36396c1cabbb9658f82a4d2ea4b31252ae196fd8696d76621329655f1b9cf7a673682b0ae8ebca", wire);
    const char *plain = "The quick brown fox jumps over the lazy dog, 0123456789 0123456789";
    size_t pn = strlen(plain);
    CHECK(wn == pn + 8);
    /* Разворот на месте. */
    uint8_t buf[256];
    memcpy(buf, wire, wn);
    size_t r = hy2_salamander_rx(&s, buf, buf, wn);
    CHECK(r == pn && !memcmp(buf, plain, pn));
    /* Наш tx с той же солью даёт пакет эталона. */
    static const uint8_t salt[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    size_t t = hy2_salamander_tx_salt(&s, salt, want, (const uint8_t *)plain, pn);
    CHECK(t == wn && !memcmp(want, wire, wn));
    /* Круг с настоящей солью. */
    t = hy2_salamander_tx(&s, want, (const uint8_t *)plain, pn);
    CHECK(t == pn + 8);
    CHECK(hy2_salamander_rx(&s, buf, want, t) == pn && !memcmp(buf, plain, pn));
    CHECK(hy2_salamander_rx(&s, buf, want, 8) == 0);                  /* короче соли + байт */
    /* Чужой пароль даёт мусор, а не отказ (как у эталона). */
    struct hy2_salamander o;
    hy2_salamander_init(&o, "other-pass");
    CHECK(hy2_salamander_rx(&o, buf, want, t) == pn && memcmp(buf, plain, pn) != 0);
}

/* Gecko: круг через наши tx и rx, кадр, собранный по описанию проводa эталона руками, отказы. */
struct gk_out { uint8_t d[8][2700]; size_t n[8]; int cnt; };
static void gk_collect(void *ctx, const uint8_t *d, size_t n) {
    struct gk_out *o = ctx;
    if (o->cnt < 8) { memcpy(o->d[o->cnt], d, n); o->n[o->cnt++] = n; }
}

static void test_gecko(void) {
    struct hy2_gecko g;
    CHECK(hy2_gecko_init(&g, "geckopass", 0, 0) == 0 && g.minp == 512 && g.maxp == 1200);
    struct hy2_gecko bad;
    CHECK(hy2_gecko_init(&bad, "x", 900, 800) == -1 && hy2_gecko_init(&bad, "x", 100, 3000) == -1);
    uint8_t pkt[1200], back[2200];
    for (size_t i = 0; i < sizeof pkt; i++) pkt[i] = (uint8_t)(i * 7 + 3);
    pkt[0] = 0xc3;                                       /* длинный заголовок: режется */
    for (int round = 0; round < 40; round++) {           /* число кусков и набивка случайны */
        struct gk_out o;
        memset(&o, 0, sizeof o);
        CHECK(hy2_gecko_tx(&g, pkt, sizeof pkt, gk_collect, &o) == 0);
        CHECK(o.cnt >= 2 && o.cnt <= 8);
        for (int i = 0; i < o.cnt; i++) CHECK(o.n[i] >= 512 && o.n[i] <= 1200);   /* в [min, max] */
        /* Куски приходят в обратном порядке; собранный пакет выходит ровно на последнем. */
        size_t got = 0;
        for (int i = o.cnt - 1; i >= 0; i--) {
            size_t r = hy2_gecko_rx(&g, back, o.d[i], o.n[i]);
            if (i > 0) CHECK(r == 0); else got = r;
        }
        CHECK(got == sizeof pkt && !memcmp(back, pkt, sizeof pkt));
    }
    /* Короткий заголовок идёт как есть (только Salamander). */
    uint8_t sh[100];
    memset(sh, 0x41, sizeof sh);
    struct gk_out o;
    memset(&o, 0, sizeof o);
    CHECK(hy2_gecko_tx(&g, sh, sizeof sh, gk_collect, &o) == 0 && o.cnt == 1 && o.n[0] == 108);
    CHECK(hy2_gecko_rx(&g, back, o.d[0], o.n[0]) == sizeof sh && !memcmp(back, sh, sizeof sh));
    /* Кадр по описанию эталона: 0x80, msgID, номер<<4|число, длина набивки, набивка, кусок. Два
     * куска "AAAA" и "BBBB", у первого набивка из трёх байт. */
    struct hy2_salamander sm;
    hy2_salamander_init(&sm, "geckopass");
    static const uint8_t salt[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
    uint8_t f0[] = { 0x80, 0x11, 0x02, 0x00, 0x03, 0xee, 0xee, 0xee, 'A', 'A', 'A', 'A' };
    uint8_t f1[] = { 0x80, 0x11, 0x12, 0x00, 0x00, 'B', 'B', 'B', 'B' };
    uint8_t w0[64], w1[64];
    size_t n0 = hy2_salamander_tx_salt(&sm, salt, w0, f0, sizeof f0);
    size_t n1 = hy2_salamander_tx_salt(&sm, salt, w1, f1, sizeof f1);
    CHECK(hy2_gecko_rx(&g, back, w1, n1) == 0);
    CHECK(hy2_gecko_rx(&g, back, w0, n0) == 8 && !memcmp(back, "AAAABBBB", 8));
    /* Повтор куска, несогласованное число кусков, номер за счётом — молча отбрасываются. */
    CHECK(hy2_gecko_rx(&g, back, w0, n0) == 0);
    uint8_t bad1[] = { 0x80, 0x22, 0x50, 0x00, 0x00, 'x' };        /* номер 5 при счёте 0 */
    size_t nb = hy2_salamander_tx_salt(&sm, salt, w0, bad1, sizeof bad1);
    CHECK(hy2_gecko_rx(&g, back, w0, nb) == 0);
    uint8_t bad2[] = { 0x80, 0x23, 0x01, 0x00, 0x00, 'x' };        /* один кусок — не бывает */
    nb = hy2_salamander_tx_salt(&sm, salt, w0, bad2, sizeof bad2);
    CHECK(hy2_gecko_rx(&g, back, w0, nb) == 0);
    hy2_gecko_free(&g);
    CHECK(!hy2_gecko_init(&g, "geckopass", 0, 0));
    /* Два вытеснения за миллисекунду. Должны остаться последние четыре пакета. */
    for (unsigned id = 1; id <= HY2_GECKO_SLOTS + 2; id++) {
        f0[1] = (uint8_t)id;
        n0 = hy2_salamander_tx_salt(&sm, salt, w0, f0, sizeof f0);
        CHECK(!hy2_gecko_rx(&g, back, w0, n0));
        uint64_t stamp = 0;
        for (int k = 0; k < HY2_GECKO_SLOTS; k++)
            if (g.slot[k].msgid == id) stamp = g.slot[k].at_ms;
        for (int k = 0; k < HY2_GECKO_SLOTS; k++) g.slot[k].at_ms = stamp;
    }
    f1[1] = HY2_GECKO_SLOTS + 1;
    n1 = hy2_salamander_tx_salt(&sm, salt, w1, f1, sizeof f1);
    CHECK(hy2_gecko_rx(&g, back, w1, n1) == 8 && !memcmp(back, "AAAABBBB", 8));
    hy2_gecko_free(&g);
}

static void test_auth_response(void) {
    /* Как у AuthResponseFromHeader, «1» включает UDP, мусор после числа не задаёт потолок. */
    const uint8_t fields[] = "\1\54\0\0\x5f\11\3" "233" "\47\5hysteria-udp\1" "1"
                             "\47\7hysteria-cc-rx\3" "25x";
    struct hy2_auth_resp parsed;
    CHECK(hy2_auth_response_strict(fields, sizeof fields - 1, &parsed, NULL) == 1);
    CHECK(parsed.udp);
    CHECK(!parsed.rx);
    /* 103 не завершает авторизацию. Поля промежуточного ответа не наследуются. */
    const uint8_t interim[] = {1,22,0,0,0xd8,0x27,5,'h','y','s','t','e','r','i','a','-','u','d','p',
                                4,'t','r','u','e', 1,8,0,0,0x5f,9,3,'2','3','3'};
    struct hy2_auth_resp reply;
    CHECK(hy2_auth_response_strict(interim, 24, &reply, NULL) == 0);
    CHECK(hy2_auth_response_strict(interim, sizeof interim, &reply, NULL) == 1 &&
          reply.status == 233 && !reply.udp);
    static const char *R233 = "01406800005f0983132cff2f029fd2125b0c35ad92bf834d96972f039fd2125b0c358845acf3831da93f2f059fd2125b0c35ab1c921aa9bfb21c6490b2cd39ba75a29a8f5f6b109b7bf8f3ebdc376f5fc187163c997367d1a756bd9b776fe1c797e73fd0044cb4db8ebcff";
    static const char *R404 = "01040000dbf5";
    static const char *R233B = "012b00005f0983132cff2f029fd2125b0c35ad92bf84947420bf2f039fd2125b0c358845acf386089b0000007f";
    uint8_t b[512];
    struct hy2_auth_resp r;
    size_t n = unhex(R233, b);
    CHECK(hy2_auth_response(b, n, &r, NULL) == 1);
    CHECK(r.status == HY2_AUTH_OK && r.udp == 1 && r.rx_auto == 1 && r.rx == 0);
    for (size_t k = 0; k < n; k++) CHECK(hy2_auth_response(b, k, &r, NULL) == 0);   /* любой обрез — «мало» */
    n = unhex(R233B, b);
    CHECK(hy2_auth_response(b, n, &r, NULL) == 1);
    CHECK(r.status == 233 && r.udp == 0 && r.rx_auto == 0 && r.rx == 12500000);
    n = unhex(R404, b);
    CHECK(hy2_auth_response(b, n, &r, NULL) == 1);
    CHECK(r.status == 404);
    /* Набивка ответа настоящего сервера — сотни знаков (эталон: 256..2048), в Huffman: длиннее
     * места под значение, но ответ обязан разобраться, а нужные поля — прочитаться. Первый прогон
     * против сервера эталона упал именно здесь. */
    static const char *R233PAD = "01417b00005f0983132cff2f029fd2125b0c35ad92bf834d96972f039fd2125b0c358845acf386089b0000007f2f059fd2125b0c35ab1c921aa9bfffc1011dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f836781dd67cf3f6f83678";
    uint8_t bp[1024];
    n = unhex(R233PAD, bp);
    CHECK(n == 3 + 379);
    CHECK(hy2_auth_response(bp, n, &r, NULL) == 1);
    CHECK(r.status == 233 && r.udp == 1 && r.rx == 12500000 && !r.rx_auto);
    CHECK(hy2_auth_response_strict(bp, n, &r, NULL) == 1 && r.status == 233);
    /* Незнакомый кадр перед HEADERS пропускается (GREASE: тип 0x21, длина 2). */
    uint8_t g[600];
    size_t gl = 0;
    g[gl++] = 0x21; g[gl++] = 2; g[gl++] = 0xaa; g[gl++] = 0xbb;
    n = unhex(R404, b);
    memcpy(g + gl, b, n);
    CHECK(hy2_auth_response(g, gl + n, &r, NULL) == 1 && r.status == 404);
    /* DATA раньше заголовков — негодный ответ. */
    uint8_t d[] = { 0x00, 0x01, 0x41 };
    const char *why = NULL;
    CHECK(hy2_auth_response(d, sizeof d, &r, &why) == -1 && why);
    /* Ссылка на динамическую таблицу (Required Insert Count != 0) — отказ. */
    uint8_t dyn[] = { 0x01, 0x03, 0x01, 0x00, 0x80 };
    CHECK(hy2_auth_response(dyn, sizeof dyn, &r, NULL) == -1);
    /* Hysteria authentication must require one exact, unambiguous status. */
    static const char *invalid[] = {
        "010900005f090432333378",    /* 233x */
        "010900005f090432333300",    /* 233 NUL */
        "010a00005f090432333300d8",  /* malformed status followed by indexed status */
        "01090000d85f0903323333",    /* duplicate status (indexed 103, then 233) */
    };
    for(size_t i=0;i<sizeof invalid/sizeof invalid[0];i++) {
        n=unhex(invalid[i],b);
        CHECK(hy2_auth_response_strict(b,n,&r,NULL)==-1);
    }
}

/* Разбор запроса нашими же руками: проверяется форма (что кадр самосогласован и статическая часть
 * — байты из RFC 9204), не смысл — смысл проверяет настоящий сервер. */
static void test_auth_request(void) {
    uint8_t b[2048];
    size_t l = hy2_auth_request(b, sizeof b, "s3cret", 12500000, 40);
    CHECK(l > 0);
    uint64_t type, len;
    size_t a = hy2_varint_get(b, l, &type);
    size_t c = hy2_varint_get(b + a, l - a, &len);
    CHECK(type == 1 && a + c + len == l);
    const uint8_t *s = b + a + c;
    CHECK(s[0] == 0 && s[1] == 0);                                    /* Required Insert Count, Base */
    CHECK(s[2] == 0xd4 && s[3] == 0xd7);                              /* :method POST, :scheme https */
    CHECK(s[4] == 0x50 && s[5] == 8 && !memcmp(s + 6, "hysteria", 8));/* :authority */
    CHECK(s[14] == 0x51 && s[15] == 5 && !memcmp(s + 16, "/auth", 5));/* :path */
    CHECK(memmem(s, len, "hysteria-auth", 13) != NULL && memmem(s, len, "s3cret", 6) != NULL);
    CHECK(memmem(s, len, "12500000", 8) != NULL);
    CHECK(hy2_auth_request(b, 30, "s3cret", 1, 40) == 0);             /* не влезло */
    uint8_t full[2560];
    CHECK(hy2_auth_request(full,sizeof full,"pw",1,2047) > 2047);
    CHECK(!hy2_auth_request(full,1024,"pw",1,2047));
    CHECK(!hy2_auth_request(full,sizeof full,"pw",1,SIZE_MAX));
    uint8_t ctl[16];
    size_t cl = hy2_h3_control(ctl, sizeof ctl);
    hex_eq(ctl, cl, "000400", __LINE__);       /* тип 0 · SETTINGS · длина 0: ни одной настройки */
}

static void test_tcp(void) {
    uint8_t b[1024];
    size_t l = hy2_tcp_request(b, sizeof b, "example.com", 443, 10);
    uint64_t v;
    size_t k = hy2_varint_get(b, l, &v);
    CHECK(v == 0x401 && k == 2);
    uint64_t al;
    size_t k2 = hy2_varint_get(b + k, l - k, &al);
    CHECK(al == 15 && !memcmp(b + k + k2, "example.com:443", 15));
    uint64_t pl;
    size_t k3 = hy2_varint_get(b + k + k2 + al, l - k - k2 - al, &pl);
    CHECK(pl == 10 && k + k2 + al + k3 + pl == l);
    l = hy2_tcp_request(b, sizeof b, "2001:db8::1", 80, 0);
    CHECK(memmem(b, l, "[2001:db8::1]:80", 16) != NULL);            /* IPv6 в скобках */

    /* Ответ сервера: статус 0, сообщение «ok», набивка 5 байт, следом данные потока. */
    CHECK(!hy2_tcp_request(b,sizeof b,"one",80,SIZE_MAX));
    uint8_t r[64] = { 0x00, 0x02, 'o', 'k', 0x05, 'x', 'x', 'x', 'x', 'x', 'D', 'A', 'T', 'A' };
    struct hy2_tcp_resp tr;
    CHECK(hy2_tcp_response(r, sizeof r, &tr) == 10 && tr.ok && !strcmp(tr.msg, "ok"));
    for (size_t i = 0; i < 10; i++) CHECK(hy2_tcp_response(r, i, &tr) == 0);   /* мало */
    uint8_t bad[] = { 0x01, 0x0b, 'c','o','n','n','r','e','f','u','s','e','d', 0x00 };
    CHECK(hy2_tcp_response(bad, sizeof bad, &tr) == (int)sizeof bad && !tr.ok && !strcmp(tr.msg, "connrefused"));
    uint8_t bad2[] = { 0x01, 0x03, 'n', 'o', 'p', 0x00 };
    CHECK(hy2_tcp_response(bad2, sizeof bad2, &tr) == 6 && !tr.ok && !strcmp(tr.msg, "nop"));
    uint8_t huge[] = { 0x00, 0x7f, 0xff };                            /* длина сообщения 16383 > предела */
    CHECK(hy2_tcp_response(huge, sizeof huge, &tr) == -1);
}

static void test_mihomo(void) {
    struct hy2_node n = {0};
    struct hy2_sub_stats st;
    const char *yaml = "mixed-port: 7890\nproxies:\n"
        "  - {type: ss, name: other}\n"
        "  - name: 'узел #1'\n    server: one\n    type: hysteria2\n    password: 'a: b #x'\n"
        "    ports: 5001-5003,8443\n    port: 443\n    hop-interval: 15\n    sni: example.org\n"
        "    alpn: [h3]\n    obfs: gecko\n    obfs-password: test\n    obfs-min-packet-size: 600\n"
        "    obfs-max-packet-size: 900\n    skip-cert-verify: true\n    client-fingerprint: chrome\n"
        "    fingerprint: 0101010101010101010101010101010101010101010101010101010101010101\n"
        "    up: 20 Mbps\n    down: 100\n    vendor: {server: two, port: 555}\n"
        "proxy-groups: [{type: hysteria2, server: group, port: 80}]\n";
    CHECK(hy2_parse_sub(yaml,&n,1,&st)==1 && st.foreign==1 && !st.skipped);
    CHECK(!strcmp(n.name,"узел #1") && !strcmp(n.host,"one") && !strcmp(n.auth,"a: b #x") &&
          !strcmp(n.sni,"example.org") && n.insecure && n.has_pin && n.pin[31]==1);
    CHECK(n.hop_n==2 && n.hop[1]==5003 && n.hop_s==15 && n.obfs==2 && n.gecko_min==600 &&
          n.gecko_max==900 && n.up_bps==2500000 && n.down_bps==12500000);
    #define MI "proxies:\n- {type: hysteria2, server: one, port: 443, password: p, "
    CHECK(hy2_parse_sub(MI "obfs: salamander, obfs-password: abcd}",&n,1,&st)==1 && n.obfs==1);
    CHECK(!hy2_parse_sub(MI "fingerprint: broken}",&n,1,&st) && st.skipped==1);
    CHECK(!hy2_parse_sub(MI "skip-cert-verify: false, skip-cert-verify: true}",&n,1,&st) && st.skipped==1);
    CHECK(!hy2_parse_sub(MI "dialer-proxy: other}",&n,1,&st) && st.skipped==1);
    CHECK(!hy2_parse_sub(MI "name: ok}\n- [",&n,1,&st) && st.skipped==1);
    const char encoded[] = "cHJveGllczoKLSB7dHlwZTogaHlzdGVyaWEyLCBzZXJ2ZXI6IHMsIHBvcnQ6IDEyMzQsIHBhc3N3b3JkOiBoaX0K";
    char dec[200];
    CHECK(hy2_parse_sub(hy2_sub_text(encoded,strlen(encoded),dec,sizeof dec),&n,1,&st)==1 &&
          !strcmp(n.auth,"hi") && n.port==1234);
    CHECK(hy2_parse_sub(MI "udp: false}",&n,1,&st)==1 && n.no_udp);
    #undef MI
}

static void test_panels(void) {
    struct hy2_node n;
    struct hy2_sub_stats st;
    CHECK(!hy2_parse_url("hy2://p@h?insecure=t",&n) && n.insecure);
    const char *fm = "hysteria2://p@h:443/?obfs=salamander&obfs-password=test&fm="
        "%7B%22udp%22:%5B%7B%22type%22:%22salamander%22,%22settings%22:%7B%22password%22:%22test%22,"
        "%22packetSize%22:%22600-900%22%7D%7D%5D,%22quicParams%22:%7B%22brutalDown%22:%228+Mbps%22,"
        "%22udpHop%22:%7B%22ports%22:%228443-8445%22,%22interval%22:%221m%22%7D%7D%7D";
    CHECK(!hy2_parse_url(fm,&n) && n.obfs == 2 && n.gecko_min == 600 && n.gecko_max == 900);
    CHECK(n.down_bps == 1000000 && n.hop_n == 1 && n.hop[0] == 8443 && n.hop_s == 60);
    #define SB "{\"type\":\"hysteria2\",\"server\":\"s\",\"password\":\"p\",\"tls\":{\"enabled\":true"
    CHECK(hy2_parse_sub(SB ",\"alpn\":[\"h3\"],\"vendor\":true},\"x_extra\":{},\"server_port\":443}",&n,1,&st)==1);
    CHECK(hy2_parse_sub(SB "},\"server_ports\":[\"2000:2010\",\"444:444\"],\"hop_interval\":\"1m\","
                        "\"hop_interval_max\":\"80s\",\"up_mbps\":12,\"down_mbps\":50,"
                        "\"obfs\":{\"type\":\"gecko\",\"password\":\"gecko\",\"min_packet_size\":650,"
                        "\"max_packet_size\":999}}",&n,1,&st)==1 && n.hop_n==2 && n.port==2000 &&
          n.hop[1]==2010 && n.hop[3]==444 && n.hop_s==60 && n.obfs==2 && n.gecko_min==650 &&
          n.gecko_max==999 && n.up_bps==1500000 && n.down_bps==6250000);
    CHECK(hy2_parse_sub(SB "},\"server_ports\":\"8443:8443\",\"server_port\":443}",&n,1,&st)==1 && n.port==8443);
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"network\":[\"tcp\",\"udp\"]}",&n,1,&st)==1);
    CHECK(!hy2_parse_sub(SB "},\"server_ports\":[\"2:1\"]}",&n,1,&st) && st.skipped==1);
    CHECK(!hy2_parse_sub(SB "},\"server_port\":443,\"detour\":\"d\"}",&n,1,&st) && st.skipped==1);
    CHECK(!hy2_parse_sub(SB ",\"certificate_public_key_sha256\":[\"a\"]},\"server_port\":443}",&n,1,&st));
    CHECK(!hy2_parse_sub(SB ",\"insecure\":false,\"insecure\":true},\"server_port\":443}",&n,1,&st));
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"tag\":\"node\\r\\b\\f\"}",&n,1,&st) && !strcmp(n.name,"node\r\b\f"));
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"idle_timeout\":\"20s\",\"keep_alive_period\":\"2500ms\","
                        "\"connection_receive_window\":\"5 MiB\",\"stream_receive_window\":\"2 MB\"}",&n,1,&st)
          && n.idle_ms==20000 && n.keepalive_ms==2500 && n.max_conn==(5u<<20) && n.max_stream==2000000);
    CHECK(!hy2_parse_sub(SB "},\"server_port\":443,\"stream_receive_window\":\"16383\"}",&n,1,&st));
    CHECK(hy2_parse_sub(SB "},\"server\\u005fport\":443,\"vend\\u006fr\":42}",&n,1,&st)==1);
    CHECK(!hy2_parse_sub(SB "},\"server_port\":443,\"tag\":\"\\u12x4\"}",&n,1,&st) && st.skipped==1);
    CHECK(!hy2_parse_sub(SB "},\"server_port\":443,\"tag\":\"\\q\"}",&n,1,&st) && st.skipped==1);
    CHECK(!hy2_parse_sub("{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"s\",\"port\":443},"
          "\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha25\\u0036\":\"wrong\"}}}",&n,1,&st) &&
          st.skipped==1);
    const char *binary = "aHkyOi8vcEBoAGp1bms=";
    char decoded[64];
    CHECK(!hy2_parse_sub(hy2_sub_text(binary,strlen(binary),decoded,sizeof decoded),&n,1,&st));
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"network\":\"tcp\"}",&n,1,&st)==1 && n.no_udp && !n.no_tcp);
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"network\":[\"udp\"]}",&n,1,&st)==1 && n.no_tcp && !n.no_udp);
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"network\":[]}",&n,1,&st)==1 && !n.no_udp && !n.no_tcp);
    CHECK(!hy2_parse_sub(SB "},\"server_port\":443,\"network\":[\"tcp\",\"udp\",\"sctp\"]}",&n,1,&st));
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"disable_path_mtu_discovery\":true}",&n,1,&st)
          && n.no_pmtud && !n.no_gso && !n.reno);
    CHECK(!hy2_parse_sub(SB "},\"server_port\":443,\"disable_path_mtu_discovery\":\"yes!\"}",&n,1,&st));
    CHECK(!hy2_parse_sub(SB "},\"server_port\":443,\"disable_path_mtu_discovery\":[]}",&n,1,&st));
    CHECK(!hy2_parse_url("hy2://p@h?disablePathMTUDiscovery=1&disableGSO=true&congestion=reno",&n)
          && n.no_pmtud && n.no_gso && n.reno);
    CHECK(!hy2_parse_url("hy2://p@h?disablePathMTUDiscovery=false&congestion=bbr",&n)
          && !n.no_pmtud && !n.no_gso && !n.reno);
    CHECK(hy2_parse_url("hy2://p@h?disableGSO=typo",&n)==1);
    CHECK(hy2_parse_sub("proxies: [{type: hy2, server: h, port: 443, disable-mtu-discovery: true}]",&n,1,&st)
          && n.no_pmtud);
    CHECK(!hy2_parse_url("hy2://p@h?lazy=1",&n) && n.lazy);
    CHECK(!hy2_parse_url("hy2://p@h?lazy=false",&n) && !n.lazy);
    CHECK(!hy2_parse_url("hy2://p@h",&n) && !n.lazy);
    CHECK(hy2_parse_url("hy2://p@h?lazy=typo",&n)==1);
    CHECK(hy2_parse_sub(SB "},\"server_port\":443,\"lazy\":true}",&n,1,&st) && n.lazy);
    CHECK(hy2_parse_sub("proxies: [{type: hy2, server: h, port: 443, lazy: true}]",&n,1,&st) && n.lazy);
    char invalid_tag[512];
    snprintf(invalid_tag, sizeof invalid_tag, SB "},\"tag\":\"%0126dя\"}", 1);
    CHECK(!hy2_parse_sub(invalid_tag,&n,1,&st) && st.skipped==1 &&
          strlen(st.reasons[0].example)==126);
    #undef SB
    #define XR "{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"s\",\"port\":443},\"streamSettings\":{" \
               "\"finalmask\":{\"quicParams\":"
    CHECK(hy2_parse_sub(XR "{\"brutalUp\":\"8000000\",\"brutalDown\":\"2 mbps\"}}}}",&n,1,&st) &&
          n.up_bps==1000000 && n.down_bps==250000);
    CHECK(hy2_parse_sub(XR "{\"brutalUp\":\"10 Mbps\",\"congestion\":\"bbr\"}}}}",&n,1,&st) && !n.up_bps);
    CHECK(!hy2_parse_sub(XR "{}}}} trailing",&n,1,&st) && st.skipped == 1);
    CHECK(hy2_parse_sub(XR "{\"initConnectionReceiveWindow\":32768,\"maxConnectionReceiveWindow\":131072,"
                        "\"initStreamReceiveWindow\":65536,\"maxIdleTimeout\":60,\"keepAlivePeriod\":10}}}}",&n,1,&st)
          && n.init_conn==32768 && n.max_conn==131072 && n.init_stream==65536 && n.idle_ms==60000 && n.keepalive_ms==10000);
    CHECK(hy2_parse_url("hy2://p@h?initConnReceiveWindow=16384&maxIdleTimeout=4s&keepAlivePeriod=2s", &n)==0 &&
          n.init_conn==16384 && n.idle_ms==4000 && n.keepalive_ms==2000);
    CHECK(hy2_parse_url("hy2://p@h?keepAlivePeriod=0.1s",&n)==1);
    CHECK(hy2_parse_url("hy2://p@h?maxIdleTimeout=121s",&n)==1);
    CHECK(hy2_parse_url("hy2://p@h?maxStreamReceiveWindow=4294967296",&n)==1);
    CHECK(hy2_parse_url("hy2://p@h?minHopInterval=12s&maxHopInterval=7s",&n)==1);
    CHECK(hy2_parse_sub(XR "{\"brutalUp\":\"10 Mbps\",\"congestion\":\"reno\","
                        "\"disablePathMTUDiscovery\":true,\"disableGSO\":true}}}}",&n,1,&st)
          && n.reno && n.no_pmtud && n.no_gso && !n.up_bps);
    CHECK(!hy2_parse_sub("{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"s\",\"port\":443,"
                         "\"version\":\"123я\"}}",&n,1,&st) &&
          !strcmp(st.reasons[0].reason,"hysteria версии 123 не поддержан"));
    CHECK(!hy2_parse_sub("{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"s\",\"port\":443},"
                         "\"streamSettings\":{\"finalmask\":{\"udp\":[{\"type\":\"1234567890123456789я\"}]}}}",
                         &n,1,&st) && !strcmp(st.reasons[0].reason,"маска 1234567890123456789 не поддержана"));
    CHECK(!hy2_parse_sub("hy2://p@h?obfs=1234567890123456789я",&n,1,&st) &&
          !strcmp(st.reasons[0].reason,"obfs 1234567890123456789 не поддержан"));
    #undef XR
}

static void test_urls(void) {
    struct hy2_node n;
    int rc = hy2_parse_url("hysteria2://s3cr%40t@example.com:8443/?sni=front.example&insecure=1&obfs=salamander"
                           "&obfs-password=hunter22&up=100&down=200%20mbps&mport=20000-30000&hop-interval=15"
                           "#%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0", &n);
    CHECK(rc == 0);
    CHECK(!strcmp(n.host, "example.com") && n.port == 8443 && !strcmp(n.auth, "s3cr@t"));
    CHECK(!strcmp(n.sni, "front.example") && n.insecure && n.obfs && !strcmp(n.obfs_pass, "hunter22"));
    CHECK(n.up_bps == 12500000 && n.down_bps == 25000000);
    CHECK(n.hop_n == 1 && n.hop[0] == 20000 && n.hop[1] == 30000 && n.hop_s == 15);
    CHECK(!strcmp(n.name, "Москва"));

    rc = hy2_parse_url("hy2://user:pass@[2001:db8::1]:443,5000-6000/?pinSHA256=AA:bb:CC:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:"
                       "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99", &n);
    CHECK(rc == 0 && !strcmp(n.host, "2001:db8::1") && n.port == 443 && !strcmp(n.auth, "user:pass"));
    CHECK(n.hop_n == 2 && n.hop[2] == 5000 && n.hop[3] == 6000);
    CHECK(n.has_pin && n.pin[0] == 0xaa && n.pin[1] == 0xbb && n.pin[31] == 0x99);
    CHECK(!n.sni[0]);                                                  /* у адреса SNI нет */
    CHECK(!strcmp(n.name, "2001:db8::1:443"));

    rc = hy2_parse_url("hysteria2://pw@host.example/", &n);            /* порт по умолчанию */
    CHECK(rc == 0 && n.port == 443 && !strcmp(n.sni, "host.example") && !n.up_bps && !n.hop_n);
    CHECK(hy2_parse_url("hysteria2://pw@h:1/?obfs=xyz", &n) == 1);     /* чужой obfs — пропуск с причиной */
    CHECK(n.skip_reason[0]);
    CHECK(hy2_parse_url("hysteria2://pw@h:1/?obfs=salamander&obfs-password=abc", &n) == 1);  /* короткий пароль */
    CHECK(hy2_parse_url("hysteria2://pw@h:1/?pinSHA256=zz", &n) == 1);
    CHECK(hy2_parse_url("hysteria2://pw@h:0/", &n) == 1);
    CHECK(hy2_parse_url("vless://x@h:1", &n) == -1);
    CHECK(hy2_parse_url("hysteria2://pw@h:1/?obfs=gecko&obfs-password=abcd", &n) == 0 && n.obfs == 2 &&
          !strcmp(n.obfs_pass, "abcd") && !n.gecko_min);
    CHECK(hy2_parse_url("hy2://p%00w@h:443", &n) == 1);
    CHECK(hy2_parse_url("hy2://p@h:443?sni=front%00.example", &n) == 1);
    CHECK(hy2_parse_url("hy2://p@[::1]wrong:8443", &n) == 1);
    CHECK(hy2_parse_bandwidth("100") == 12500000 && hy2_parse_bandwidth("1 gbps") == 125000000);
    CHECK(hy2_parse_bandwidth("8mbps") == 1000000 && hy2_parse_bandwidth("abc") == 0);
    CHECK(!hy2_parse_url("hy2://a+b:p%2Bq@h?obfs=salamander&obfs-password=a+b%2Bc&up=8+Mbps"
                         "&%73ni=s.example&x=1#A+B", &n));
    CHECK(!strcmp(n.auth,"a+b:p+q") && !strcmp(n.name,"A+B"));
    CHECK(!strcmp(n.obfs_pass,"a b+c") && n.up_bps == 1000000 && !strcmp(n.sni,"s.example"));
    CHECK(!hy2_parse_url("hy2://a@h?obfs=plain&extra=%00&mport=444", &n) && n.port == 444 && !n.hop_n);
    CHECK(!hy2_parse_url("hy2://a@h?mport=444", &n) && n.port == 444);
    CHECK(!hy2_parse_url("hy2://a@h?obfs=gecko&minPacketSize=620&maxPacketSize=870&obfs-password=test", &n)
          && n.gecko_min == 620 && n.gecko_max == 870);
    CHECK(hy2_parse_url("hy2://a@h?obfs=gecko&minPacketSize=1201&obfs-password=test", &n) == 1);
    CHECK(hy2_parse_url("hy2://a@h?obfs=gecko&maxPacketSize=2049&obfs-password=test", &n) == 1);
    CHECK(hy2_parse_url("hy2://a@h:443,", &n) == 1);
    CHECK(!hy2_parse_bandwidth("10Mbpsjunk") && hy2_parse_bandwidth("0.001 tbps") == 125000000);
    /* I-543: «nan» и «inf» разбираются strtod; NaN не меньше нуля, и приведение его к целому не определено. */
    CHECK(hy2_parse_bandwidth("nan") == 0 && hy2_parse_bandwidth("-nan mbps") == 0);
    CHECK(hy2_parse_bandwidth("inf") == 0 && hy2_parse_bandwidth("infinity gbps") == 0);
}

static void test_sub(void) {
    struct hy2_node nodes[8];
    struct hy2_sub_stats st;
    const char *ports[] = {"65537", "-2", "443.5", "\"443oops\"", "18446744073709551618"};
    for (size_t i = 0; i < sizeof ports / sizeof *ports; i++) {
        char json[256];
        snprintf(json, sizeof json, "{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"h\",\"port\":%s}}", ports[i]);
        CHECK(!hy2_parse_sub(json, nodes, 8, &st) && st.skipped == 1);
    }
    const char *nul = "{\"type\":\"hysteria2\",\"server\":\"h\",\"server_port\":443,"
                      "\"password\":\"pass\\u0000word\",\"tls\":{\"enabled\":true}}";
    CHECK(!hy2_parse_sub(nul, nodes, 8, &st) && st.skipped == 1);
    const char *version = "{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"h\",\"port\":443,\"version\":\"2x\"}}";
    CHECK(!hy2_parse_sub(version, nodes, 8, &st) && st.skipped == 1);
    const char *strport = "{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"h\",\"port\":\"65535\"}}";
    CHECK(hy2_parse_sub(strport, nodes, 8, &st) == 1 && nodes[0].port == 65535);
    const char *txt =
        "vless://11111111-1111-1111-1111-111111111111@a.example:443?security=tls#v\n"
        "hysteria2://p1@a.example:443/?sni=a.example#one\n"
        "hysteria2://p2@b.example:443/?obfs=xyz#bad\n"
        "hy2://p3@c.example:8443#three\n";
    size_t n = hy2_parse_sub(txt, nodes, 8, &st);
    CHECK(n == 2 && st.skipped == 1 && st.foreign == 1 && st.reasons_n == 1);
    CHECK(!strcmp(nodes[0].name, "one") && !strcmp(nodes[1].host, "c.example"));

    /* Конфиг Xray-core: outbound hysteria, finalmask salamander + udphop + quicParams. */
    const char *js =
        "{\"remarks\":\"x\",\"outbounds\":[{\"protocol\":\"freedom\",\"tag\":\"direct\"},"
        "{\"protocol\":\"hysteria\",\"tag\":\"hy\",\"settings\":{\"version\":2,\"address\":\"h.example\",\"port\":443},"
        "\"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\","
        "\"tlsSettings\":{\"serverName\":\"front.example\","
        "\"pinnedPeerCertSha256\":\"00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff\"},"
        "\"hysteriaSettings\":{\"version\":2,\"auth\":\"pa\\\"ss\"},"
        "\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"obfspass\"}},"
        "{\"type\":\"udphop\",\"settings\":{\"remotePorts\":\"20000-20100\",\"interval\":\"10-20\"}}],"
        "\"quicParams\":{\"congestion\":\"brutal\",\"brutalUp\":\"50 mbps\",\"brutalDown\":\"100 mbps\"}}}},"
        "{\"protocol\":\"hysteria\",\"settings\":{\"version\":1,\"address\":\"old\",\"port\":1}}]}";
    n = hy2_parse_sub(js, nodes, 8, &st);
    CHECK(n == 1 && st.skipped == 1);
    /* Имя — remarks конфига («x»), а не tag исходящего (у панелей это «proxy» у всех узлов). */
    CHECK(!strcmp(nodes[0].name, "x") && !strcmp(nodes[0].host, "h.example") && nodes[0].port == 443);
    CHECK(!strcmp(nodes[0].auth, "pa\"ss") && !strcmp(nodes[0].sni, "front.example") && nodes[0].has_pin);
    CHECK(nodes[0].obfs && !strcmp(nodes[0].obfs_pass, "obfspass"));
    CHECK(nodes[0].hop_n == 1 && nodes[0].hop[0] == 20000 && nodes[0].hop[1] == 20100 && nodes[0].hop_s == 10);
    CHECK(nodes[0].up_bps == 6250000 && nodes[0].down_bps == 12500000);

    /* Ответ панели клиенту Happ: массив конфигов, tag у всех исходящих — «proxy», различает их только
     * remarks. Узел называется по remarks, второй hysteria того же конфига — с номером; конфиг без
     * remarks — по tag, как прежде. Пропущенный узел называется в причине тем же именем. */
    const char *happ =
        "[{\"remarks\":\"\\ud83c\\uddf3\\ud83c\\uddf1 Амстердам 3\",\"outbounds\":["
        "{\"tag\":\"proxy\",\"protocol\":\"hysteria\",\"settings\":{\"version\":2,\"address\":\"a.example\",\"port\":443},"
        "\"streamSettings\":{\"hysteriaSettings\":{\"version\":2,\"auth\":\"a\"}}},"
        "{\"tag\":\"proxy-2\",\"protocol\":\"hysteria\",\"settings\":{\"version\":2,\"address\":\"b.example\",\"port\":443},"
        "\"streamSettings\":{\"hysteriaSettings\":{\"version\":2,\"auth\":\"a\"}}},"
        "{\"tag\":\"direct\",\"protocol\":\"freedom\"}]},"
        "{\"outbounds\":[{\"tag\":\"bare\",\"protocol\":\"hysteria\",\"settings\":{\"version\":2,\"address\":\"c.example\",\"port\":443},"
        "\"streamSettings\":{\"hysteriaSettings\":{\"version\":2,\"auth\":\"a\"}}}]},"
        "{\"remarks\":\"Стокгольм 1\",\"outbounds\":[{\"tag\":\"proxy\",\"protocol\":\"hysteria\","
        "\"settings\":{\"version\":1,\"address\":\"d.example\",\"port\":443}}]}]";
    n = hy2_parse_sub(happ, nodes, 8, &st);
    CHECK(n == 3 && st.skipped == 1);
    CHECK(!strcmp(nodes[0].name, "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Амстердам 3") && !strcmp(nodes[0].host, "a.example"));
    CHECK(!strcmp(nodes[1].name, "\xF0\x9F\x87\xB3\xF0\x9F\x87\xB1 Амстердам 3 (2)") && !strcmp(nodes[1].host, "b.example"));
    CHECK(!strcmp(nodes[2].name, "bare"));
    CHECK(st.reasons_n == 1 && !strcmp(st.reasons[0].example, "Стокгольм 1"));

    /* Имя в записи \u с суррогатной парой (панели на Python/PHP): ⚡ 📱 Германия — один знак вне BMP, не два CESU. */
    const char *jsn =
        "{\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"\\u26a1 \\ud83d\\udcf1 \\u0413\\u0435\\u0440\","
        "\"settings\":{\"version\":2,\"address\":\"h.example\",\"port\":443},"
        "\"streamSettings\":{\"hysteriaSettings\":{\"version\":2,\"auth\":\"a\"}}}]}";
    n = hy2_parse_sub(jsn, nodes, 8, &st);
    CHECK(n == 1 && !strcmp(nodes[0].name, "\xE2\x9A\xA1 \xF0\x9F\x93\xB1 \xD0\x93\xD0\xB5\xD1\x80"));

    const char *one_port = "{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"h\",\"port\":443},"
        "\"streamSettings\":{\"finalmask\":{\"udp\":[{\"type\":\"udphop\",\"settings\":{\"remotePorts\":8443}}]}}}";
    CHECK(hy2_parse_sub(one_port, nodes, 8, &st) == 1 && nodes[0].port == 8443 && !nodes[0].hop_n);
    CHECK(!hy2_parse_url("hy2://x@h?obfs=plain", nodes) && !nodes[0].obfs);
    CHECK(!hy2_parse_url("hy2://x@h?extra=%00", nodes));
    #define PIN1 "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    #define PIN2 "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
    CHECK(!hy2_parse_url("hy2://p@h?pinSHA256=" PIN1 "%2C" PIN2, nodes) && nodes[0].has_pin);
    CHECK(!hy2_parse_url("hy2://p@h?pinSHA256=00-112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", nodes));
    #define XRAY_PIN "{\"protocol\":\"hysteria\",\"settings\":{\"address\":\"h\",\"port\":443}," \
        "\"streamSettings\":{\"tlsSettings\":{\"pinnedPeerCertSha256\":"
    CHECK(!hy2_parse_sub(XRAY_PIN "\"" PIN1 ",broken\"}}}", nodes, 8, &st) && st.skipped == 1);
    CHECK(hy2_parse_sub(XRAY_PIN "[\"" PIN1 "\",\"" PIN2 "\"]}}}", nodes, 8, &st) && nodes[0].has_pin);
    CHECK(!hy2_parse_sub(XRAY_PIN "{} }}}", nodes, 8, &st) && st.skipped == 1);
    #undef XRAY_PIN
    #undef PIN1
    #undef PIN2
    /* salamander с packetSize в Xray-core — Gecko. */
    const char *js2 =
        "[{\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"g\",\"settings\":{\"version\":2,\"address\":\"g.example\",\"port\":443},"
        "\"streamSettings\":{\"hysteriaSettings\":{\"version\":2,\"auth\":\"a\"},"
        "\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":\"gpass1\",\"packetSize\":\"600-1100\"}}]}}}]}]";
    n = hy2_parse_sub(js2, nodes, 8, &st);
    CHECK(n == 1 && nodes[0].obfs == 2 && nodes[0].gecko_min == 600 && nodes[0].gecko_max == 1100);

    const char *sb = "{\"inbounds\":[{\"type\":\"hysteria2\",\"password\":\"ignored\"}],\"outbounds\":["
        "{\"type\":\"hysteria2\",\"server\":\"a.example\",\"server_port\":443,\"password\":\"p\","
        "\"tls\":{\"enabled\":true,\"server_name\":\"s.example\"},\"up_mbps\":12,\"down_mbps\":50,"
        "\"obfs\":{\"type\":\"salamander\",\"password\":\"salt\"}},"
        "{\"type\":\"hysteria2\",\"tls\":{\"enabled\":true,\"insecure\":true,\"certificate_path\":\"custom.pem\"}},"
        "{\"type\":\"hysteria2\",\"detour\":\"underlay\"},"
        "{\"type\":\"hysteria2\",\"server\":\"b.example\",\"server_port\":8443,\"password\":\"p2\",\"tls\":{\"enabled\":true,\"insecure\":true}}]}";
    n = hy2_parse_sub(sb, nodes, 8, &st);
    CHECK(n == 2 && st.skipped == 2 && !strcmp(nodes[0].sni,"s.example") && !nodes[0].insecure);
    CHECK(nodes[0].up_bps == 1500000 && nodes[0].down_bps == 6250000 && nodes[0].obfs == 1);
    CHECK(nodes[1].insecure && nodes[1].port == 8443 && !strcmp(nodes[1].auth,"p2"));
    char bomdec[128];
    const char bomurl[] = "\xef\xbb\xbfhy2://p@h:443/";
    CHECK(hy2_parse_sub(hy2_sub_text(bomurl, sizeof(bomurl)-1, bomdec, sizeof bomdec), nodes, 8, &st) == 1);
    const char b64json[] = "77u/ICB7fQ==";  /* BOM + two spaces + {} */
    CHECK(!strcmp(hy2_sub_text(b64json, sizeof(b64json)-1, bomdec, sizeof bomdec), "  {}"));
    /* Тело подписки в base64 разворачивается. */
    char dec[1024];
    const char *b64 = "aHlzdGVyaWEyOi8vcHdAaC5leGFtcGxlOjQ0My8/c25pPWguZXhhbXBsZSNuYW1l";
    const char *t = hy2_sub_text(b64, strlen(b64), dec, sizeof dec);
    CHECK(t == dec && strstr(dec, "hysteria2://pw@h.example:443/") != NULL);
    n = hy2_parse_sub(t, nodes, 8, &st);
    CHECK(n == 1 && !strcmp(nodes[0].name, "name"));
    CHECK(hy2_sub_text(txt, strlen(txt), dec, sizeof dec) == txt);

    /* I-526: поле, не влезшее в узел, — отказ с названием и шириной, а не обрезанное значение. hy2wire.h
     * обещает это для obfs-password; Auth (191) и SNI раньше резались молча. */
    {
        static char url[2048];
        char lg[400];
        memset(lg, 'q', sizeof lg - 1);
        lg[sizeof lg - 1] = '\0';
        snprintf(url, sizeof url, "hysteria2://%s@h.example:443/?sni=h.example", lg);
        n = hy2_parse_sub(url, nodes, 8, &st);
        CHECK(n == 0 && st.skipped == 1 && !strcmp(st.reasons[0].reason, "auth длиннее 191 байт"));
        snprintf(url, sizeof url, "hysteria2://pw@h.example:443/?obfs=salamander&obfs-password=%s", lg);
        n = hy2_parse_sub(url, nodes, 8, &st);
        CHECK(n == 0 && st.skipped == 1 && !strcmp(st.reasons[0].reason, "obfs-password длиннее 128 байт"));
        snprintf(url, sizeof url, "hysteria2://pw@h.example:443/?sni=%s", lg);
        n = hy2_parse_sub(url, nodes, 8, &st);
        CHECK(n == 0 && st.skipped == 1 && !strcmp(st.reasons[0].reason, "sni длиннее 127 байт"));
        /* Пароль obfs в 300 знаков: прежняя копия значения в 512 байт его всё же вмещала, но поле — 128. */
        snprintf(url, sizeof url, "hysteria2://pw@h.example:443/?obfs=salamander&obfs-password=okpass1");
        n = hy2_parse_sub(url, nodes, 8, &st);
        CHECK(n == 1 && !strcmp(nodes[0].obfs_pass, "okpass1"));
        /* Конфиг Xray: то же самое. */
        static char js[2048];
        snprintf(js, sizeof js,
                 "{\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"x\",\"settings\":{\"version\":2,\"address\":\"h.example\",\"port\":443},"
                 "\"streamSettings\":{\"hysteriaSettings\":{\"version\":2,\"auth\":\"%s\"}}}]}", lg);
        n = hy2_parse_sub(js, nodes, 8, &st);
        CHECK(n == 0 && st.skipped == 1 && !strcmp(st.reasons[0].reason, "auth длиннее 191 байт"));
        /* Параметр без «=» (obfs) не роняет разбор: значение — пустая строка, писать в неё нельзя. */
        n = hy2_parse_sub("hysteria2://pw@h.example:443/?insecure&obfs", nodes, 8, &st);
        CHECK(n == 1);
    }

    /* Конфиг Xray крупнее 131072 токенов: узел после большого массива находится (прежде — ноль узлов и тишина). */
    {
        size_t cap = 8 * 1024 * 1024;
        char *big = malloc(cap);
        size_t o = (size_t)snprintf(big, cap, "{\"junk\":[");
        for (int i = 0; i < 150000; i++) o += (size_t)snprintf(big + o, cap - o, "%s1", i ? "," : "");
        o += (size_t)snprintf(big + o, cap - o,
             "],\"outbounds\":[{\"protocol\":\"hysteria\",\"tag\":\"late\",\"settings\":{\"version\":2,\"address\":\"h.example\",\"port\":443},"
             "\"streamSettings\":{\"hysteriaSettings\":{\"version\":2,\"auth\":\"a\"}}}]}");
        n = hy2_parse_sub(big, nodes, 8, &st);
        CHECK(n == 1 && !strcmp(nodes[0].name, "late"));
        free(big);
        /* Оборванный конфиг — не тишина, а запись о пропуске. */
        n = hy2_parse_sub("{\"outbounds\":[{\"protocol\":\"hyst", nodes, 8, &st);
        CHECK(n == 0 && st.skipped == 1 && !strcmp(st.reasons[0].reason, "конфиг подписки не разобран"));
    }
}

/* Пределы: подписка на 500 узлов из файла, ссылка длиннее стекового буфера, диапазонов портов
 * больше предела с числом в причине. */
static void test_limits(void) {
    char path[64];
    snprintf(path, sizeof(path), "/tmp/hy2match-500.%d", (int)getpid());
    FILE *f = fopen(path, "w");
    for (int i = 0; f && i < 500; i++) fprintf(f, "hysteria2://p@h%d.example:443/#node%d\n", i, i);
    if (f) fclose(f);
    struct hy2_sub_stats st;
    size_t n = 0;
    size_delta = 1;
    struct hy2_node *partial = hy2_load_sub(path, &n, &st);
    CHECK(!partial && !n);
    free(partial);
    size_delta = -1;
    partial = hy2_load_sub(path, &n, &st);
    CHECK(!partial && !n);
    free(partial);
    size_delta = 0;
    struct hy2_node *nodes = hy2_load_sub(path, &n, &st);
    unlink(path);
    CHECK(nodes && n == 500 && st.skipped == 0);
    if (nodes && n == 500) CHECK(!strcmp(nodes[499].name, "node499") && !strcmp(nodes[0].host, "h0.example"));
    free(nodes);
    f = fopen(path, "w");
    if (f) { fprintf(f, "hy2://p@one%cignored", 0); fclose(f); }
    nodes = hy2_load_sub(path, &n, &st);
    CHECK(!nodes && !n);
    free(nodes);
    unlink(path);
    CHECK(hy2_load_sub("/tmp/hy2match-нет-такого-файла", &n, &st) == NULL && n == 0);

    static char big[6000];
    int k = snprintf(big, sizeof big, "hysteria2://p@long.example:443/?sni=long.example&pad=");
    memset(big + k, 'x', 3000);
    snprintf(big + k + 3000, sizeof big - (size_t)k - 3000, "#long\n");
    struct hy2_node one[2];
    CHECK(hy2_parse_sub(big, one, 2, &st) == 1 && !strcmp(one[0].name, "long"));

    struct hy2_node nd;
    CHECK(hy2_parse_url("hysteria2://p@h:1000,2000-3000,4000,5000,6000,7000,8000,9000/", &nd) == 0 && nd.hop_n == 8);
    CHECK(hy2_parse_url("hysteria2://p@h:1000,2000,3000,4000,5000,6000,7000,8000,9000/", &nd) == 1);
    CHECK(strstr(nd.skip_reason, "диапазонов больше 8") != NULL);
}

/* Brutal при нескольких рабочих: сумма долей не больше заданной скорости. */
static void test_brutal_share(void) {
    CHECK(hy2_brutal_share(100000000, 1) == 100000000);
    CHECK(hy2_brutal_share(100000000, 0) == 100000000);
    CHECK(hy2_brutal_share(100000000, 4) == 25000000);
    CHECK(hy2_brutal_share(0, 4) == 0);                 /* BBR остаётся BBR */
    CHECK(hy2_brutal_share(3, 8) == 1);                 /* ноль был бы BBR */
    for (unsigned n = 1; n <= 64; n++)
        CHECK(hy2_brutal_share(123456789, n) * n <= 123456789);
    /* занятость: доля 8 Мбит/с = 1 МБ/с, порог — восьмая часть = 125000 Б за секунду */
    CHECK(!hy2_worker_busy(0, 1000, 8000000));
    CHECK(!hy2_worker_busy(2000, 1000, 8000000));       /* запросы и подтверждения */
    CHECK(hy2_worker_busy(125000, 1000, 8000000));
    CHECK(hy2_worker_busy(500000, 1000, 8000000));
    CHECK(!hy2_worker_busy(124999, 1000, 8000000));
    /* границы 64 бит */
    const uint64_t M = UINT64_MAX;
    CHECK(!hy2_worker_busy(0, 0, 0));
    CHECK(!hy2_worker_busy(0, M, M));
    CHECK(hy2_worker_busy(1, 0, M));
    CHECK(hy2_worker_busy(M, 0, 0));
    CHECK(hy2_worker_busy(1, 1, 0));
    CHECK(hy2_worker_busy(1, 1, 64000));                /* равенство */
    CHECK(!hy2_worker_busy(1, 1, 64001));
    CHECK(hy2_worker_busy(M, 1, M));
    CHECK(hy2_worker_busy(M, M, 64000));                /* M*64000 >= 64000*M */
    CHECK(!hy2_worker_busy(M, M, M));
    CHECK(!hy2_worker_busy(1, M, 1));
    CHECK(hy2_worker_busy(1, 1, M) == 0);
    CHECK(hy2_worker_busy(M, 1000, M));
    CHECK(!hy2_worker_busy(1, M, M));
    CHECK(hy2_worker_busy(125000, 1, 8000000));
    CHECK(hy2_worker_busy(125, 1, 8000));
#ifdef __SIZEOF_INT128__
    {
        uint64_t x = 0x9e3779b97f4a7c15ull;
        static const uint64_t edge[] = { 0, 1, 2, 63999, 64000, 64001, 0xffffffffull,
                                         0x100000000ull, M - 1, M };
        for (unsigned i = 0; i < 200000; i++) {
            uint64_t v[3];
            for (int k = 0; k < 3; k++) {
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                unsigned sh = (unsigned)(x >> 58);          /* разный порядок величин */
                v[k] = (i % 5 == 0) ? edge[(x >> 20) % 10] : (x >> sh);
            }
            int want = v[0] ? (!v[1] ? 1 :
                       ((unsigned __int128)v[0] * 64000u >= (unsigned __int128)v[2] * v[1])) : 0;
            CHECK(hy2_worker_busy(v[0], v[1], v[2]) == want);
        }
        /* равенство и соседи вокруг него в широком диапазоне */
        for (unsigned i = 0; i < 20000; i++) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            uint64_t ms = (x >> 40) + 1, sh = (x >> 8) & 0xffffffffffull;
            unsigned __int128 need = (unsigned __int128)sh * ms;
            if (need % 64000u) continue;
            unsigned __int128 b = need / 64000u;
            if (b >> 64) continue;
            CHECK(hy2_worker_busy((uint64_t)b, ms, sh));
            if (b > 1) CHECK(!hy2_worker_busy((uint64_t)b - 1, ms, sh));
        }
    }
#endif
}

/* Сборка фрагментов: несколько датаграмм одного потока вперемешку, крупнейшая датаграмма, разные
 * размеры кусков, повтор фрагмента, срок недособранной (I-528). */
static void rasm_msg(struct hy2_udp_msg *m, uint16_t pkt, unsigned fi, unsigned nf, const uint8_t *d, size_t n) {
    memset(m, 0, sizeof *m);
    m->sid = 1; m->pkt = pkt; m->frag = (uint8_t)fi; m->nfrag = (uint8_t)nf; m->data = d; m->n = n;
}

static void test_rasm(void) {
    static uint8_t A[65507], B[40000];
    for (size_t i = 0; i < sizeof A; i++) A[i] = (uint8_t)(i * 31 + 7);
    for (size_t i = 0; i < sizeof B; i++) B[i] = (uint8_t)(i * 17 + 3);
    struct hy2_rasm *ras = NULL;
    struct hy2_udp_msg m;
    size_t tot = 0, pre = 16;
    uint8_t *got;
    /* А — 65507 байт кусками по 1200 (55 штук), Б — 40000 кусками по 1100; куски идут вперемешку,
     * Б — в обратном порядке. */
    unsigned na = (sizeof A + 1199) / 1200, nb = (sizeof B + 1099) / 1100;
    unsigned ia = 0, ib = nb;
    int done_a = 0, done_b = 0, bad = 0;
    while (ia < na || ib > 0) {
        if (ia < na) {
            size_t off = (size_t)ia * 1200, n = sizeof A - off < 1200 ? sizeof A - off : 1200;
            rasm_msg(&m, 100, ia, na, A + off, n);
            got = hy2_rasm_feed(&ras, &m, 1000, pre, &tot);
            ia++;
            if (got) { done_a = tot == sizeof A && !memcmp(got + pre, A, tot); free(got); }
        }
        if (ib > 0) {
            ib--;
            size_t off = (size_t)ib * 1100, n = sizeof B - off < 1100 ? sizeof B - off : 1100;
            rasm_msg(&m, 200, ib, nb, B + off, n);
            got = hy2_rasm_feed(&ras, &m, 1000, pre, &tot);
            if (got) { done_b = tot == sizeof B && !memcmp(got + pre, B, tot); free(got); }
        }
    }
    (void)bad;
    CHECK(done_a);                                                    /* 65507 байт собраны */
    CHECK(done_b);                                                    /* вторая сборка параллельно, куски наоборот */
    CHECK(ras == NULL);                                               /* обе сняты по готовности */
    /* Повтор фрагмента не портит сборку и не завершает её раньше срока. */
    static const uint8_t p1[] = "aaaa", p2[] = "bbbbbb", p3[] = "cc";
    rasm_msg(&m, 7, 0, 3, p1, 4); CHECK(!hy2_rasm_feed(&ras, &m, 1000, 0, &tot));
    CHECK(!hy2_rasm_feed(&ras, &m, 1000, 0, &tot));                   /* тот же фрагмент ещё раз */
    rasm_msg(&m, 7, 2, 3, p3, 2); CHECK(!hy2_rasm_feed(&ras, &m, 1000, 0, &tot));
    rasm_msg(&m, 7, 1, 3, p2, 6);
    got = hy2_rasm_feed(&ras, &m, 1000, 0, &tot);
    CHECK(got && tot == 12 && !memcmp(got, "aaaabbbbbbcc", 12));
    free(got);
    /* Недособранная живёт срок: к следующему фрагменту после него — снята, и новая с тем же id начинается заново. */
    rasm_msg(&m, 9, 0, 2, p1, 4); CHECK(!hy2_rasm_feed(&ras, &m, 1000, 0, &tot));
    rasm_msg(&m, 10, 0, 2, p1, 4); CHECK(!hy2_rasm_feed(&ras, &m, 1000 + HY2_RASM_TTL_MS + 1, 0, &tot));
    rasm_msg(&m, 9, 1, 2, p3, 2);
    CHECK(!hy2_rasm_feed(&ras, &m, 1000 + HY2_RASM_TTL_MS + 2, 0, &tot));   /* первой половины уже нет */
    /* Больше 65507 байт — брак, молча. */
    static uint8_t big[1500];
    rasm_msg(&m, 11, 0, 2, big, sizeof big); CHECK(!hy2_rasm_feed(&ras, &m, 2000000, 0, &tot));
    hy2_rasm_free(&ras);
    CHECK(ras == NULL);
    struct hy2_rasm *r2 = NULL;
    static uint8_t huge[1400];
    int toobig = 0;
    for (unsigned i = 0; i < 48; i++) {
        rasm_msg(&m, 12, i, 48, huge, sizeof huge);
        if (hy2_rasm_feed(&r2, &m, 5, 0, &tot)) toobig = 1;
    }
    CHECK(!toobig);                                                   /* 48 × 1400 = 67200 > 65507 */
    hy2_rasm_free(&r2);
    /* Same packet ID must not revive a matching expired assembly. */
    rasm_msg(&m, 30, 0, 2, p1, 4); CHECK(!hy2_rasm_feed(&ras,&m,10,0,&tot));
    rasm_msg(&m, 30, 1, 2, p3, 2);
    got=hy2_rasm_feed(&ras,&m,10+HY2_RASM_TTL_MS+1,0,&tot);
    CHECK(got==NULL);free(got);hy2_rasm_free(&ras);
    /* The oldest of more than sixteen incomplete packets must be evicted,
     * while the newest packet remains usable. */
    for(unsigned i=0;i<20;i++) { rasm_msg(&m,(uint16_t)(100+i),0,2,p1,4);CHECK(!hy2_rasm_feed(&ras,&m,100+i,0,&tot)); }
    rasm_msg(&m,100,1,2,p3,2);got=hy2_rasm_feed(&ras,&m,130,0,&tot);CHECK(!got);free(got);
    rasm_msg(&m,119,1,2,p3,2);got=hy2_rasm_feed(&ras,&m,131,0,&tot);CHECK(got&&tot==6);free(got);
    hy2_rasm_free(&ras);
    /* За один виток стека все датаграммы получают одно время. */
    for (unsigned i=1; i<=HY2_RASM_MAX+1; i++) {
        rasm_msg(&m,i,0,2,p1,4);
        CHECK(!hy2_rasm_feed(&ras,&m,140,0,&tot));
    }
    rasm_msg(&m,HY2_RASM_MAX,1,2,p3,2);
    got=hy2_rasm_feed(&ras,&m,141,0,&tot);
    CHECK(got && tot==6); free(got);
    rasm_msg(&m,1,1,2,p3,2);
    got=hy2_rasm_feed(&ras,&m,141,0,&tot);
    CHECK(!got); free(got);
    hy2_rasm_free(&ras);
    /* Reject before allocating an oversized fragment or accumulating >65507. */
    static uint8_t oversized[65508];
    rasm_msg(&m,200,0,2,oversized,sizeof oversized);CHECK(!hy2_rasm_feed(&ras,&m,200,0,&tot));CHECK(ras==NULL);
    hy2_rasm_free(&ras);
    rasm_msg(&m,201,0,3,oversized,40000);CHECK(!hy2_rasm_feed(&ras,&m,200,0,&tot));
    rasm_msg(&m,201,1,3,oversized,40000);CHECK(!hy2_rasm_feed(&ras,&m,200,0,&tot));CHECK(ras==NULL);
    hy2_rasm_free(&ras);
}

/* Чужая скобка или запятая на месте значения в конфиге Xray: отказ «не разобран» сразу и без
 * раздувания. Прежде «[}» (два байта) наращивал массив токенов до 4 ГБ — примитив нулевой длины
 * не сдвигал разбор. Потолок ребёнку — 512 МиБ, допуск по пику RSS — 16 МиБ. */
static int broken_one(void *arg) {
    struct hy2_node nodes[2];
    struct hy2_sub_stats st;
    size_t n = hy2_parse_sub((const char *)arg, nodes, 2, &st);
    return n == 0 && st.skipped == 1 && !strcmp(st.reasons[0].reason, "конфиг подписки не разобран") ? 0 : 1;
}

static void test_broken_json(void) {
    static const char *const bad[] = { "[}", "{]", "[,}", "[1}", "{\"a\":}", "[[[[}", "{\"outbounds\":[}" };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        long kb = memcap_run(broken_one, (void *)bad[i], 512, 10);
        if (kb < 0 || kb > 16 * 1024) {
            fprintf(stderr, "hy2match: «%s»: пик +%ld КиБ (−1 — не отказ или упал)\n", bad[i], kb);
            g_fail++;
        }
    }
}

int main(void) {
    test_broken_json();
    test_brutal_share();
    test_limits();
    test_varint();
    test_blake2b();
    test_udp();
    test_rasm();
    test_salamander();
    test_gecko();
    test_auth_response();
    test_auth_request();
    test_tcp();
    test_urls();
    test_mihomo();
    test_panels();
    test_sub();
    if (g_fail) { fprintf(stderr, "hy2match: провалено %d\n", g_fail); return 1; }
    printf("hy2match: ok\n");
    return 0;
}
