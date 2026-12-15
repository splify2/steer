/* Разбор ссылок и подписки steer-proxy (src/proto/proxy/pxsub.c) — без сети и криптографии, как
 * submatch для vless: чужой текст из интернета проверяется текстом. Вывод ключей и провод (нужна
 * криптобиблиотека) — в tests/pxmatch.c (`make ext-test`). */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include "proxy.h"
#include "unit.h"
#include "memcap.h"

/* Файл стал короче между измерением и чтением. У fread с защитой
 * границ другое имя в libc, поэтому подменяем только измерение. */
static int short_read;
long __real_ftell(FILE *);
long __wrap_ftell(FILE *file) {
    long len = __real_ftell(file);
    return short_read && len > 0 ? len + 1 : len;
}


static void test_parse(void) {
    struct px_node n;
    check("trojan ссылка", 0, px_parse_url("trojan://pass@h.example:443?security=tls&sni=s.example", &n, 0));
    check_str("trojan protocol", "trojan", px_proto_name(n.proto));
    check_str("trojan password", "pass", n.pass);
    check_str("trojan security", "tls", n.vn.security);
    check("trojan без TLS — негоден", 1, px_parse_url("trojan://pass@h.example:443?security=none", &n, 0));
    check("trojan без пароля — негоден", 1, px_parse_url("trojan://@h.example:443?security=tls&sni=s", &n, 0));

    check("ss SIP002 method:pass", 0, px_parse_url("ss://aes-256-gcm:secret@h.example:8388", &n, 0));
    check("ss method aes-256-gcm", (long)SS_AES256_GCM, (long)n.ss_method);
    check_str("ss pass", "secret", n.pass);
    check_str("ss тип tcp", "tcp", n.vn.type);
    check("ss неизвестный метод — негоден", 1, px_parse_url("ss://rc4-md5:p@h.example:1", &n, 0));
    check_str("ss неизвестный метод — причина названа", "метод rc4-md5 не поддержан", n.skip_reason);
    check("ss plugin= отвергается", 1, px_parse_url("ss://aes-128-gcm:p@h.example:1?plugin=obfs", &n, 0));
    check_str("ss plugin= — причина названа", "plugin= не поддержан", n.skip_reason);
    check("ss base64 userinfo", 0, px_parse_url("ss://YWVzLTEyOC1nY206cGFzcw==@h.example:1234", &n, 0));
    check("ss base64 method", (long)SS_AES128_GCM, (long)n.ss_method);
    /* Старая форма ss://base64(метод:пароль@хост:порт): «@» в пароле законен, хост — после
     * ПОСЛЕДНЕГО «@». */
    check("ss старая форма, @ в пароле", 0, px_parse_url("ss://YWVzLTEyOC1nY206cEBzc0BoLmV4YW1wbGU6ODM4OA==#n", &n, 0));
    check_str("ss старая форма: пароль с @", "p@ss", n.pass);
    check_str("ss старая форма: хост", "h.example", n.vn.host);
    check("ss 2022 PSK не той длины — негоден", 1,
          px_parse_url("ss://2022-blake3-aes-128-gcm:c2hvcnQ=@h.example:1", &n, 0));

    check("socks5 user:pass", 0, px_parse_url("socks5://u:p@h.example:1080", &n, 0));
    check("socks5 ver", 5, n.socks_ver);
    check_str("socks user", "u", n.user);
    check("socks без схемы socks:// = socks5", 0, px_parse_url("socks://h.example:1080", &n, 0));
    check("socks:// ver", 5, n.socks_ver);
    check("socks4", 0, px_parse_url("socks4://h.example:1080", &n, 0));
    check("socks4 ver", 4, n.socks_ver);
    check("socks4a", 0, px_parse_url("socks4a://h.example:1080", &n, 0));
    check("socks4 с паролем — негоден", 1, px_parse_url("socks4://u:p@h.example:1080", &n, 0));

    check("https: параметры после /", 0, px_parse_url("https://h.example:443/?sni=alias.example", &n, 0));
    check_str("https: SNI сохранён", "alias.example", n.vn.sni);
    px_parse_url("https://h.example:443?type=ws&path=/a", &n, 0);
    check_str("https: транспорт сохранён", "ws", n.vn.type);
    check("ss: разделитель пути SIP002", 0, px_parse_url("ss://aes-128-gcm:p@h.example:1/?x=1", &n, 0));
    check("ss: noplugin не означает plugin", 0, px_parse_url("ss://aes-128-gcm:p@h.example:1?noplugin=x", &n, 0));
    check("ss: plugin после /", 1, px_parse_url("ss://aes-128-gcm:p@h.example:1/?plugin=obfs", &n, 0));
    check("socks: ноль внутри пароля", 1, px_parse_url("socks5://u:p%00tail@h.example:1", &n, 0) != 0);
    check("ss: ноль в пароле base64", 1, px_parse_url("ss://YWVzLTEyOC1nY206cAB0YWls@h.example:1", &n, 0) != 0);
    char longhost[256];
    snprintf(longhost, sizeof longhost, "http://%0130d:80", 1);
    check("http: хост длиннее поля", 1, px_parse_url(longhost, &n, 0) != 0);
    check("vmess: перенос перед портом", 0, px_parse_url("vmess://eyJpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSIsImFkZCI6ImV4YW1wbGUub3JnIiwicG9ydCI6CjQ0M30=", &n, 0));
    check_str("vmess: по умолчанию tcp", "tcp", n.vn.type);
    check("http basic", 0, px_parse_url("http://u:p@h.example:3128", &n, 0));
    check_str("http proto", "http", px_proto_name(n.proto));
    check_str("http security none", "none", n.vn.security);
    check("https → tls", 0, px_parse_url("https://u:p@h.example:443?sni=s", &n, 0));

    const char *vm = "vmess://eyJ2IjoiMiIsInBzIjoibiIsImFkZCI6ImguZXhhbXBsZSIsInBvcnQiOiI0NDMiLCJpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0IjoidGNwIiwidGxzIjoidGxzIiwic25pIjoicy5leGFtcGxlIn0=";
    check("vmess v2rayN", 0, px_parse_url(vm, &n, 0));
    check_str("vmess proto", "vmess", px_proto_name(n.proto));
    check("vmess sec auto", (long)VMESS_AUTO, (long)n.vmess_sec);
    check_str("vmess tls", "tls", n.vn.security);

    /* tcp с HTTP-маскировкой (type=http у v2rayN) — заголовка мы не шлём: узел непригоден с
     * причиной, а не идёт голым tcp на сервер, который ждёт HTTP-запрос. */
    /* Имя vmess в записи \u с суррогатной парой (v2rayN, панели на Python): ⚡ 📱 Германия целиком. */
    check("vmess ps с \\u: узел", 0, px_parse_url("vmess://eyJ2IjoiMiIsInBzIjoiXHUyNmExIFx1ZDgzZFx1ZGNmMSBcdTA0MTNcdTA0MzVcdTA0NDBcdTA0M2NcdTA0MzBcdTA0M2RcdTA0MzhcdTA0NGYiLCJhZGQiOiJoLmV4YW1wbGUiLCJwb3J0IjoiNDQzIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTAwMDAtMDAwMC0wMDAwMDAwMDAwMDEiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6InRjcCIsInRscyI6InRscyIsInNuaSI6InMuZXhhbXBsZSJ9", &n, 0));
    check_str("vmess ps с \\u: имя цело", "\xE2\x9A\xA1 \xF0\x9F\x93\xB1 \xD0\x93\xD0\xB5\xD1\x80\xD0\xBC\xD0\xB0\xD0\xBD\xD0\xB8\xD1\x8F", n.name);
    check("trojan: эмодзи в имени", 0, px_parse_url("trojan://pass@h.example:443?security=tls&sni=s.example#%E2%9A%A1%20%F0%9F%93%B1%20%D0%93", &n, 0));
    check_str("trojan: имя цело", "\xE2\x9A\xA1 \xF0\x9F\x93\xB1 \xD0\x93", n.name);
    check("vmess tcp type=http — негоден", 1, px_parse_url("vmess://eyJ2IjoiMiIsInBzIjoibiIsImFkZCI6ImguZXhhbXBsZSIsInBvcnQiOiI0NDMiLCJpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0IjoidGNwIiwidHlwZSI6Imh0dHAiLCJob3N0IjoieC5leGFtcGxlIiwicGF0aCI6Ii8iLCJ0bHMiOiIifQ==", &n, 0));
    check_str("vmess tcp type=http — причина", "tcp headerType=http не поддержан", n.skip_reason);

    /* I-415: tls=reality у vmess не превращается в security=none. */
    check("vmess tls=reality — негоден", 1, px_parse_url("vmess://eyJ2IjoiMiIsInBzIjoibiIsImFkZCI6ImguZXhhbXBsZSIsInBvcnQiOiI0NDMiLCJpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0IjoidGNwIiwidGxzIjoicmVhbGl0eSIsInNuaSI6InMuZXhhbXBsZSJ9", &n, 0));
    check_str("vmess tls=reality — причина", "vmess tls=reality не поддержан (нет pbk в JSON v2rayN)", n.skip_reason);

    /* JSON vmess длиннее прежних 4096 байт разбирается (буфер — по длине ссылки): длинное имя узла безвредно
     * обрезается, а ключи и id остаются целы. */
    {
        static char big[8192];
        strcpy(big, "vmess://eyJ2IjoiMiIsICAiYWRkIjoiaC5leGFtcGxlIiwicG9ydCI6IjQ0MyIsImlkIjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAxIiwiYWlkIjoiMCIsIm5ldCI6InRjcCIsInBzIjoi");
        for (int i = 0; i < 1500; i++) strcat(big, "eHh4");
        strcat(big, "In0g");
        check("vmess JSON > 4096 — разобран", 0, px_parse_url(big, &n, 0));
        check_str("vmess JSON > 4096 — хост цел", "h.example", n.vn.host);
    }
    /* I-526: поле vmess, не влезшее в узел, — отказ с шириной, а не обрезанный путь. */
    check("vmess path в 201 знак — негоден", 1, px_parse_url("vmess://eyJ2IjoiMiIsInBzIjoibiIsImFkZCI6ImguZXhhbXBsZSIsInBvcnQiOiI0NDMiLCJpZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoiIiwiaG9zdCI6InguZXhhbXBsZSIsInBhdGgiOiIvcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHAiLCJ0bHMiOiJ0bHMiLCJzbmkiOiJoLmV4YW1wbGUifQ==", &n, 0));
    check_str("vmess path в 201 знак — причина", "path длиннее 127 байт", n.skip_reason);

    /* I-414: пароль длиннее поля — отказ с причиной. */
    {
        static char u[1024];
        char pw[300];
        memset(pw, 'a', sizeof(pw) - 1);
        pw[sizeof(pw) - 1] = '\0';
        snprintf(u, sizeof(u), "trojan://%s@h.example:443?security=tls&sni=s", pw);
        check("trojan пароль 299 — негоден", 1, px_parse_url(u, &n, 0));
        check_str("trojan пароль — причина", "пароль trojan длиннее 255 байт", n.skip_reason);
        snprintf(u, sizeof(u), "socks5://u:%s@h.example:1080", pw);
        check("socks пароль 299 — негоден", 1, px_parse_url(u, &n, 0));
        snprintf(u, sizeof(u), "http://u:%s@h.example:3128", pw);
        check("http пароль 299 — негоден", 1, px_parse_url(u, &n, 0));
        snprintf(u, sizeof(u), "trojan://%.254s@h.example:443?security=tls&sni=s", pw);
        check("trojan пароль 254 — годен", 0, px_parse_url(u, &n, 0));
    }

    /* I-415: socks из v2rayN — base64(user:pass) в userinfo. */
    check("socks base64 userinfo", 0, px_parse_url("socks://dXNlcjpwYTU1@h.example:1080", &n, 0));
    check_str("socks base64: user", "user", n.user);
    check_str("socks base64: pass", "pa55", n.pass);
    check("socks имя без пароля остаётся", 0, px_parse_url("socks5://alice@h.example:1080", &n, 0));
    check_str("socks имя без пароля: user", "alice", n.user);
    check_str("socks имя без пароля: pass пуст", "", n.pass);

    check("want фильтр: ss при want=vmess — не наша", -1, px_parse_url("ss://aes-128-gcm:p@h.example:1", &n, PX_VMESS));
    check("не наша схема", -1, px_parse_url("wireguard://x@h:1", &n, 0));
    check("адрес «отвечать некому»", 1, px_parse_url("ss://aes-128-gcm:p@127.0.0.1:1", &n, 0));

    /* ---- узел по адресу IPv6 (issue splify2/steer#7): во всех формах ссылок ---- */
    check("trojan [IPv6]", 0, px_parse_url("trojan://pass@[2001:db8::1]:443?security=tls&sni=s.example", &n, 0));
    check_str("trojan: хост без скобок", "2001:db8::1", n.vn.host);
    check("trojan: порт", 443, n.vn.port);
    check("trojan [IPv6] без порта — не разбирается", -1, px_parse_url("trojan://pass@[2001:db8::1]?security=tls&sni=s", &n, 0));
    check("ss SIP002 [IPv6]", 0, px_parse_url("ss://aes-256-gcm:secret@[2001:db8::2]:8388#n", &n, 0));
    check_str("ss: хост", "2001:db8::2", n.vn.host);
    check("ss: порт", 8388, n.vn.port);
    check("ss base64 userinfo + [IPv6]", 0, px_parse_url("ss://YWVzLTEyOC1nY206cGFzcw==@[2001:db8::3]:1234", &n, 0));
    check_str("ss base64: хост", "2001:db8::3", n.vn.host);
    check("socks5 [IPv6]", 0, px_parse_url("socks5://u:p@[2001:db8::4]:1080", &n, 0));
    check_str("socks5: хост", "2001:db8::4", n.vn.host);
    check("socks5: порт", 1080, n.vn.port);
    check("socks без userinfo [IPv6]", 0, px_parse_url("socks://[2001:db8::5]:1080", &n, 0));
    check_str("socks: хост", "2001:db8::5", n.vn.host);
    check("http [IPv6]", 0, px_parse_url("http://u:p@[2001:db8::6]:3128", &n, 0));
    check_str("http: хост", "2001:db8::6", n.vn.host);
    check("socks [fe80::1%25br-lan] — зона", 0, px_parse_url("socks5://[fe80::1%25br-lan]:1080", &n, 0));
    check_str("зона: «%25» свёрнут в «%»", "fe80::1%br-lan", n.vn.host);
}

static void test_sub(void) {
    struct px_sub_stats st;
    struct px_node out[16];
    const char *sub =
        "trojan://p@h1.example:443?security=tls&sni=a\n"
        "vless://x@h2:443\n"
        "ss://aes-128-gcm:q@h3.example:1234\n"
        "socks5://u:pw@h4.example:1080\n"
        "hysteria2://pw@h5:443\n";
    size_t got = px_parse_sub(sub, out, 16, 0, &st);
    check("подписка: пригодных 3 (trojan, ss, socks)", 3, (long)got);
    check("подписка: чужих 2 (vless, hysteria2)", 2, (long)st.foreign);

    /* want=shadowsocks — только ss. */
    got = px_parse_sub(sub, out, 16, PX_SS, &st);
    check("подписка want=ss: один узел", 1, (long)got);

    /* base64 списка ссылок. */
    char b64[512];
    const char *one = "trojan://p@h.example:443?security=tls&sni=a";
    /* простое ручное base64 здесь не нужно — px_sub_text разворачивает; проверим список как есть */
    (void)b64; (void)one;

    /* Строка длиннее прежнего буфера разбора (8192): узел обязан разобраться, а не уйти в «чужие»
     * по неинициализированному буферу. Длину даёт имя узла — у живых подписок оно бывает длинным. */
    static char longsub[20000];
    size_t o = (size_t)snprintf(longsub, sizeof longsub, "trojan://p@h.example:443?security=tls&sni=a#");
    while (o < 12000) longsub[o++] = 'n';
    snprintf(longsub + o, sizeof longsub - o, "\nss://aes-128-gcm:q@h3.example:1234\n");
    got = px_parse_sub(longsub, out, 16, 0, &st);
    check("подписка: строка длиннее 8192 — узел разобран", 2, (long)got);
    check("подписка: длинная строка не чужая", 0, (long)st.foreign);

    /* Причины пропуска доходят до skipped_reasons подписки непустыми: в собранных ранее пакетах
     * у socks4 с паролем и ss с plugin= было "reason":"" (копирование skip_reason в самого себя). */
    const char *bad =
        "socks4://u:p@h1.example:1080#s4\n"
        "ss://aes-128-gcm:p@h2.example:1?plugin=obfs#pl\n";
    got = px_parse_sub(bad, out, 16, 0, &st);
    check("подписка с негодными: пригодных 0", 0, (long)got);
    check("  пропущено 2 двумя причинами", 22, (long)(st.skipped * 10 + st.reasons_n));
    check_str("  причина socks4 названа", "socks4 не знает пароля", st.reasons[0].reason);
    check_str("  и пример — имя узла", "s4", st.reasons[0].example);
    check_str("  причина ss plugin= названа", "plugin= не поддержан", st.reasons[1].reason);
}

/* allowInsecure у узлов с TLS: подписка сама проверку сертификата не выключает (как у vless, sublink.c)
 * — узел пригоден только при insecure (ключ выхода либо `--insecure` у перечня и проверки по файлу), и
 * номера узлов с ним и без него различаются ровно на такие узлы. */
static void test_insecure(void) {
    struct px_node n;
    vless_set_insecure(0);
    check("https с allowInsecure без insecure — негоден", 1,
          px_parse_url("https://u:p@h.example:443?sni=s.example&allowInsecure=1", &n, 0));
    check_str("  причина названа", "allowInsecure: включите insecure у выхода явно", n.skip_reason);
    check("trojan с allowInsecure без insecure — негоден", 1,
          px_parse_url("trojan://p@h.example:443?security=tls&sni=s&allowInsecure=1", &n, 0));
    vless_set_insecure(1);
    check("https с allowInsecure при insecure — пригоден", 0,
          px_parse_url("https://u:p@h.example:443?sni=s.example&allowInsecure=1", &n, 0));
    check("  и помечен: подписка просит, сертификат не проверяется", 11,
          (long)(n.vn.allow_insecure * 10 + n.vn.insecure));
    check("trojan с allowInsecure при insecure — пригоден", 0,
          px_parse_url("trojan://p@h.example:443?security=tls&sni=s&allowInsecure=1", &n, 0));

    struct px_sub_stats st;
    struct px_node out[8];
    const char *sub =
        "trojan://p@h1.example:443?security=tls&sni=a#t1\n"
        "trojan://p@h2.example:443?security=tls&sni=a&allowInsecure=1#t2\n"
        "ss://aes-128-gcm:q@h3.example:1234#s3\n";
    vless_set_insecure(0);
    size_t got = px_parse_sub(sub, out, 8, 0, &st);
    check("без insecure: узел с allowInsecure пропущен, s3 — номер 1", 21,
          (long)(got * 10 + (got == 2 && !strcmp(out[1].name, "s3"))));
    /* Причина у подписки — целиком (поле причины было 64 байта при 96 у узла: «…у в» и обрубок буквы). */
    check_str("  причина в skipped_reasons — целиком", "allowInsecure: включите insecure у выхода явно",
              st.reasons[0].reason);
    vless_set_insecure(1);
    got = px_parse_sub(sub, out, 8, 0, &st);
    check("с insecure: все три, t2 — номер 1, s3 — номер 2", 3, (long)got);
    check_str("  номер 1 — t2", "t2", out[1].name);
    check_str("  номер 2 — s3", "s3", out[2].name);
    vless_set_insecure(0);
}

static int load_mixed(void *path) {
    size_t n = 0;
    struct px_sub_stats st;
    struct px_node *nodes = px_load_sub(path, PX_SS, &n, &st);
    int ok = nodes && n == 9 && st.foreign == 20000 && !strcmp(nodes[8].name, "ss8");
    free(nodes);
    return !ok;
}

static void test_file(void) {
    char path[] = "/tmp/pxsubmatch.XXXXXX";
    int fd = mkstemp(path);
    FILE *f = fd < 0 ? NULL : fdopen(fd, "w");
    if (!f) exit(2);
    for (int i = 0; i < 9; i++) fprintf(f, "ss://aes-128-gcm:q@h.example:1234#ss%d\n", i);
    for (int i = 0; i < 20000; i++) fputs("other://h.example:1234\n", f);
    if (fclose(f)) exit(2);
    check("подписка: память только под пригодные узлы", 1,
          memcap_run(load_mixed, path, 12, 10) >= 0);
    short_read = 1;
    size_t n;
    struct px_node *nodes = px_load_sub(path, PX_SS, &n, NULL);
    check("подписка: ошибка чтения не даёт частичный список", 1, !nodes && !n);
    free(nodes);
    short_read = 0;
    f = fopen(path, "w");
    if (!f) exit(2);
    fputs("c3M6Ly9hZXMtMTI4LWdjbTpxQGguZXhhbXBsZToxMjM0I2Jhc2U2NA==", f);
    if (fclose(f)) exit(2);
    nodes = px_load_sub(path, 0, &n, NULL);
    check("подписка: base64 развёрнута на месте", 1,
          nodes && n == 1 && !strcmp(nodes[0].name, "base64"));
    free(nodes);
    nodes = px_load_sub(path, PX_TROJAN, &n, NULL);
    check("подписка: пустой результат отличим от ошибки", 1, nodes && n == 0);
    free(nodes);
    unlink(path);
}

int main(void) {
    test_file();
    test_parse();
    test_sub();
    test_insecure();
    return unit_done("pxsubmatch");
}
