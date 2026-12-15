/* xsteer: разбор конфигурации в стиле WireGuard. Почему строго и почему без криптографии —
 * в xsconf.h. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "wipe.h"
#include "xsconf.h"
#include "xswire.h"

/* ---- base64 для ключей, СТРОГО ---------------------------------------------
 *
 * Своя реализация, а не b64_decode из sub.c, и это не дублирование ради дублирования.
 * Тот декодер намеренно терпимый: он пропускает переводы строк, знаки '=' и любой мусор,
 * потому что читает подписку из интернета, где панели отдают что угодно. Для КЛЮЧА эта
 * терпимость означает ровно одно: строка «QUJD…» с выпавшим символом молча превращается в
 * ключ на 31 байт, и криптография оказывается слабее заявленной, причём заметить это
 * нельзя ничем. Поэтому здесь: ровно 44 символа, только стандартный алфавит, только один
 * '=' в конце, ровно 32 байта на выходе. */
static int b64v(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int xs_key_decode(const char *b64, uint8_t out[32]) {
    if (strlen(b64) != XS_KEY_B64) return -1;
    if (b64[XS_KEY_B64 - 1] != '=') return -1;
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;
    for (int i = 0; i < XS_KEY_B64 - 1; i++) {
        int v = b64v((unsigned char)b64[i]);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= 32) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xFF);
        }
    }
    /* 43 символа дают 258 бит: два лишних обязаны быть нулевыми, иначе это не запись
     * 32 байт, а другая строка, случайно похожая на неё. Проверка дешёвая, а без неё у
     * одного ключа было бы четыре разных написания. */
    if (o != 32 || (acc & ((1u << bits) - 1)) != 0) return -1;
    return 0;
}

void xs_key_encode(const uint8_t key[32], char out[XS_KEY_B64 + 1]) {
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < 30; i += 3) {
        uint32_t v = ((uint32_t)key[i] << 16) | ((uint32_t)key[i + 1] << 8) | key[i + 2];
        out[o++] = A[(v >> 18) & 63];
        out[o++] = A[(v >> 12) & 63];
        out[o++] = A[(v >> 6) & 63];
        out[o++] = A[v & 63];
    }
    uint32_t v = ((uint32_t)key[30] << 16) | ((uint32_t)key[31] << 8);
    out[o++] = A[(v >> 18) & 63];
    out[o++] = A[(v >> 12) & 63];
    out[o++] = A[(v >> 6) & 63];
    out[o++] = '=';
    out[o] = '\0';
}

void xs_key_fp(const uint8_t pub[32], char out[12]) {
    char b[XS_KEY_B64 + 1];
    xs_key_encode(pub, b);
    memcpy(out, b, 8);
    out[8] = '\0';
}

void xs_conf_wipe(struct xs_secrets *s) {
    volatile uint8_t *p = s->priv;
    for (size_t i = 0; i < sizeof(s->priv); i++) p[i] = 0;
    s->has_priv = 0;
}

/* ---- разбор строк ---------------------------------------------------------- */

static int ieq(const char *a, const char *b) {
    for (; *a && *b; a++, b++)
        if ((*a | 32) != (*b | 32)) return 0;
    return *a == *b;
}

static char *trim(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) *--e = '\0';
    return s;
}

/* Целое без знака и без хвоста. Было atol, и хвост после цифр молча отбрасывался:
 * «MTU = 1400abc» давал 1400, «Endpoint = 1.2.3.4:443x» — порт 443 (I-324). Файл строгий
 * (xsconf.h), и опечатка в числе — отказ с номером строки, как опечатка в ключе. Пробелы
 * вокруг значения уже сняты trim. */
static int num_strict(const char *s, long *v) {
    if (*s < '0' || *s > '9') return -1;
    char *e = NULL;
    *v = strtol(s, &e, 10);
    return *e ? -1 : 0;
}

/* Ключи wg, поведение которых движок не реализует. Отвергаются НАЗЫВАЯ замену: человек,
 * скопировавший конфигурацию из wg-quick, обязан узнать, что его PostUp не выполнится, —
 * иначе он будет ждать от туннеля того, чего тот не делает. */
static const struct { const char *key; const char *why; } REFUSED[] = {
    { "Table",        "таблицами маршрутизации владеет apply, см. spec.json" },
    { "FwMark",       "метками владеет ядро (registry), задать их снаружи нельзя" },
    { "PreUp",        "ядро не исполняет команды из конфигурации" },
    { "PostUp",       "ядро не исполняет команды из конфигурации" },
    { "PreDown",      "ядро не исполняет команды из конфигурации" },
    { "PostDown",     "ядро не исполняет команды из конфигурации" },
    { "SaveConfig",   "ядро конфигурацию не перезаписывает" },
    { "PresharedKey", "xsteer не использует предварительный ключ: принять его молча "
                      "значило бы сказать «настроено», не настроив ничего" },
};
#define REFUSED_N (sizeof(REFUSED) / sizeof(REFUSED[0]))

/* Известные ключи — для подсказки при опечатке. Тот же приём, что у «возможно, вы имели в
 * виду» в cli.c: опечатка в имени ключа не должна требовать чтения документации. */
static const char *KNOWN[] = {
    "TrafficClass", "RevokedFile", "ReceiveKbps", "TLSName", "TLSMode", "TLSCA", "TLSCAFile", "LinkKbps", "ResolverPort", "ServiceDir", "Transport", "BrutalBPS", "ProviderRoot", "Certificate", "Revoked", "PrivateKey", "Address", "MTU", "ListenPort", "SNI", "Device", "DNS",
    "Decoy", "DecoyDest", "DecoySNI",
    "PublicKey", "AllowedIPs", "Endpoint", "PersistentKeepalive",
};
#define KNOWN_N (sizeof(KNOWN) / sizeof(KNOWN[0]))

/* Не static: тем же расстоянием подсказывает по опечатке разбор ссылки (xslink.c). Своя копия
 * там означала бы две меры близости на один проект — и однажды разные подсказки на одну
 * опечатку. */
int xs_lev(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la > 32 || lb > 32) return 99;
    int prev[33], cur[33];
    for (size_t j = 0; j <= lb; j++) prev[j] = (int)j;
    for (size_t i = 1; i <= la; i++) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= lb; j++) {
            int c = ((a[i - 1] | 32) == (b[j - 1] | 32)) ? 0 : 1;
            int m = prev[j] + 1;
            if (cur[j - 1] + 1 < m) m = cur[j - 1] + 1;
            if (prev[j - 1] + c < m) m = prev[j - 1] + c;
            cur[j] = m;
        }
        memcpy(prev, cur, sizeof(int) * (lb + 1));
    }
    return prev[lb];
}

static const char *did_you_mean(const char *key) {
    const char *best = NULL;
    int bd = 99;
    for (size_t i = 0; i < KNOWN_N; i++) {
        int d = xs_lev(key, KNOWN[i]);
        if (d < bd) { bd = d; best = KNOWN[i]; }
    }
    return bd <= 3 ? best : NULL;
}

/* Один префикс: «10.0.0.0/24» или «1.2.3.4» (то же, что /32). */
static int parse_pfx(const char *s, struct xs_allowed *a) {
    char buf[64];
    if (strlen(s) >= sizeof(buf)) return -1;
    snprintf(buf, sizeof(buf), "%s", s);
    int plen = 32;
    char *slash = strchr(buf, '/');
    if (slash) {
        *slash = '\0';
        long v;
        if (num_strict(slash + 1, &v) || v > 32) return -1;
        plen = (int)v;
    }
    struct in_addr in;
    if (inet_pton(AF_INET, buf, &in) != 1) return -1;
    uint32_t net = ntohl(in.s_addr);
    uint32_t mask = plen ? (0xFFFFFFFFu << (32 - plen)) : 0;
    /* Хост-биты за маской обнуляются молча, как это делает и wg: «10.0.0.5/24» человек
     * пишет чаще, чем «10.0.0.0/24», и отвергать это значило бы придираться. */
    a->net = net & mask;
    a->mask = mask;
    a->plen = plen;
    return 0;
}

/* Одно имя прикрытия из DecoySNI.
 *
 * Приводится к НИЖНЕМУ РЕГИСТРУ и лишается завершающей точки прямо здесь, а не при сравнении:
 * сравнивать это имя предстоит с именем из чужого ClientHello, то есть на пути, куда попадает
 * кто угодно из интернета, и нормализовать там обе стороны значило бы делать лишнюю работу над
 * недоверенными байтами на каждом неопознанном соединении.
 *
 * Проверка строгая по той же причине, что и у остальных ключей: имя, принятое с мусором внутри,
 * не совпало бы ни с одним настоящим SNI никогда — то есть ключ выглядел бы настроенным и молча
 * не работал. 0 — записано, -1 — не годится, и тогда в why лежит причина. */
static int parse_decoy_name(const char *in, char *out, size_t outn, const char **why) {
    size_t n = strlen(in);
    /* Подстановка отвергается ОТДЕЛЬНОЙ причиной, а не общим «недопустимый символ»: человек,
     * написавший *.example.com, скопировал её из ключа --decoy-sni реализации на Go, где
     * подстановки есть, и обязан узнать, почему здесь их нет, а не гадать об опечатке. */
    if (strchr(in, '*')) {
        *why = "подстановки невозможны: имена разрешаются в адреса один раз при подъёме хаба, "
               "а имя из подстановки становится известно только в момент прихода прибора, то "
               "есть потребовало бы разрешения из цикла воркера";
        return -1;
    }
    if (n && in[n - 1] == '.') n--;          /* завершающая точка — законная форма FQDN */
    if (!n) { *why = "имя пустое"; return -1; }
    if (n >= outn) { *why = "длиннее буфера"; return -1; }
    if (in[0] == '.' || in[0] == '-' || in[n - 1] == '-') {
        *why = "имя не может начинаться с точки или дефиса и кончаться дефисом";
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        char ch = in[i];
        int ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                 (ch >= '0' && ch <= '9') || ch == '-' || ch == '.';
        if (!ok) { *why = "допустимы только буквы, цифры, дефис и точка"; return -1; }
        if (ch == '.' && i && in[i - 1] == '.') { *why = "две точки подряд"; return -1; }
        out[i] = (ch >= 'A' && ch <= 'Z') ? (char)(ch + 32) : ch;
    }
    out[n] = '\0';
    return 0;
}

#define FAIL(...) do { snprintf(err, errn, __VA_ARGS__); return -1; } while (0)

int xs_chain_decode(struct xs_trust *t, const char *val) {
    size_t n = strlen(val);
    if (!n || t->chain_n || n % 2 || n > 2 * sizeof(t->chain)) return -1;
    for (size_t j = 0; j < n; j++) {
        const char *digits = "0123456789abcdefABCDEF";
        const char *d = strchr(digits, val[j]);
        if (!d) return -1;
        int v = (int)(d - digits);
        if (v >= 16) v -= 6;
        if (j % 2) t->chain[j/2] |= (uint8_t)v;
        else t->chain[j/2] = (uint8_t)(v << 4);
    }
    t->chain_n = n/2;
    return xs_leaf(t,NULL) ? 0 : -1;
}

/* Автономные утилиты без криптографии отклоняют именной профиль. */
extern int xs_bind_node(struct xs_conf *) __attribute__((weak));

size_t xs_b64_encode(char *out, const uint8_t *data, size_t n) {
    static const char a[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o=0;
    for (size_t j=0;j<n;j+=3) {
        unsigned v=(unsigned)data[j]<<16;
        if (j+1<n) v|=(unsigned)data[j+1]<<8;
        if (j+2<n) v|=data[j+2];
        out[o++]=a[v>>18];
        out[o++]=a[(v>>12)&63];
        out[o++]=j+1<n ? a[(v>>6)&63] : '=';
        out[o++]=j+2<n ? a[v&63] : '=';
    }
    out[o]=0;
    return o;
}

static int decode64(uint8_t *out, size_t cap, size_t *written, const char *b, size_t n) {
    if (!n || n%4 || *written) return -1;
    size_t pad=(b[n-1]=='=')+(b[n-2]=='=');
    if (n/4*3-pad>cap) return -1;
    unsigned bits=0, acc=0;
    for (size_t i=0; i<n-pad; i++) {
        int v=b64v((unsigned char)b[i]);
        if (v<0) return -1;
        acc=(acc<<6)|(unsigned)v;
        bits+=6;
        if (bits>=8) out[(*written)++]=(uint8_t)(acc>>(bits-=8));
    }
    return (acc & ((1u<<bits)-1)) ? -1 : 0;
}

static int parse_text(const char *text, size_t n, enum xs_role role,
                  struct xs_conf *c, struct xs_secrets *s, char *err, size_t errn) {
    memset(c, 0, sizeof(*c));
    memset(s, 0, sizeof(*s));
    if (n > XS_CONF_MAX) FAIL("файл больше %d КиБ", XS_CONF_MAX / 1024);

    if (memchr(text, 0, n)) FAIL("нулевой байт в конфигурации");
    int in_peer = -1;                 /* -1 — секции ещё не было; -2 — [Interface] */
    int have_addr = 0, tls_node = 0, legacy = 0, tls_mode = 0;
    int line_no = 0;
    const char *p = text;
    const char *end = text + n;

    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        /* Две тысячи, а не пятьсот: AllowedIPs едет ОДНОЙ строкой через запятую, и полный
         * туннель с исключениями — до шестидесяти четырёх префиксов (XS_ALLOWED_MAX) — это
         * под тысячу символов. С прежними 512 такая строка отвергалась как «слишком длинная»
         * ещё до подсчёта префиксов, то есть у самого частого сценария. */
        if (len>=11 && !memcmp(p,"# XNodes64 ",11)) {
            if (len && p[len-1]=='\r') len--;
            if (decode64(c->nodes,sizeof c->nodes,&c->nodes_n,p+11,len-11)) FAIL("ошибка XNodes64");
            p=nl ? nl+1 : end;
            line_no++;
            continue;
        }
        char raw[2400];
        if (len >= sizeof(raw)) FAIL("строка %d: слишком длинная", line_no + 1);
        memcpy(raw, p, len);
        raw[len] = '\0';
        p = nl ? nl + 1 : end;
        line_no++;
        if (!strncmp(raw,"# XToken ",9) && len<=73 && len>=9 && !strpbrk(raw+9,"\r\n"))
            memcpy(c->label,raw+9,len-9+1);
        if (!strncmp(raw,"# XNodesHex ",12) && len>12 && len<=12+2*sizeof(c->nodes) && !(len%2) &&
            strspn(raw+12,"0123456789abcdef")==len-12) {
            if (c->nodes_n) FAIL("повтор каталога");
            c->nodes_n=(len-12)/2;
            for (size_t j=0;j<c->nodes_n;j++) sscanf(raw+12+2*j,"%2hhx",c->nodes+j);
        }

        /* Комментарий в конце строки: «#» после пробела или табуляции и всё за ним. Так
         * пишет пояснения docs/xsteer.md («MTU = 1439  # необязательно…») и так же срезает
         * их wg-quick. Снимается до разбора значения и у всех ключей: иначе строгий разбор
         * чисел (I-324) отвергал бы пример из нашего же документа, а «Decoy = proxy  # …»
         * не читался и раньше. «#» вплотную к значению — часть значения: хвост без пробела
         * («1400#x») остаётся отказом, как и любой хвост после числа. */
        for (char *h = raw; *h; h++)
            if (*h == '#' && h > raw && (h[-1] == ' ' || h[-1] == '\t')) { *h = '\0'; break; }
        char *line = trim(raw);
        if (!*line || *line == '#' || *line == ';') continue;

        if (*line == '[') {
            char *close = strchr(line, ']');
            if (!close) FAIL("строка %d: секция без закрывающей скобки", line_no);
            *close = '\0';
            char *name = trim(line + 1);
            if (ieq(name, "Interface")) in_peer = -2;
            else if (ieq(name, "Peer")) {
                if (c->peer_n >= XS_PEERS_MAX)
                    FAIL("строка %d: пиров больше %d", line_no, XS_PEERS_MAX);
                in_peer = (int)c->peer_n++;
            }
            /* Неизвестная секция — отказ, а не «все её ключи неизвестны»: иначе один
             * опечатанный заголовок породил бы десяток жалоб на ключи, и настоящая
             * причина утонула бы в них. */
            else FAIL("строка %d: неизвестная секция [%s] (нужна [Interface] или [Peer])",
                      line_no, name);
            continue;
        }

        char *eq = strchr(line, '=');
        if (!eq) FAIL("строка %d: нет знака равенства", line_no);
        *eq = '\0';
        char *key = trim(line);
        char *val = trim(eq + 1);
        if (!*key) FAIL("строка %d: пустое имя ключа", line_no);
        if (!*val) FAIL("строка %d: у ключа %s нет значения", line_no, key);
        if (in_peer == -1) FAIL("строка %d: ключ %s вне секции", line_no, key);

        for (size_t i = 0; i < REFUSED_N; i++)
            if (ieq(key, REFUSED[i].key))
                FAIL("строка %d: ключ %s не поддерживается — %s",
                     line_no, REFUSED[i].key, REFUSED[i].why);

        if (in_peer == -2) {                    /* [Interface] */
            struct xs_trust *t = &c->trust;
            if (ieq(key, "ProviderRoot")) {
                if (t->enabled || xs_key_decode(val, t->root) || !memcmp(t->root, (uint8_t[32]){0}, 32))
                    FAIL("строка %d: ошибочный или повторный ProviderRoot", line_no);
                t->enabled = s->provider = 1;
            } else if (ieq(key, "TrafficClass")) {
                int proto=!strncmp(val,"udp/",4) ? 17 : !strncmp(val,"tcp/",4) ? 6 : 0;
                const char *port=proto ? val+4 : "";
                const char *end=port+strspn(port,"0123456789");
                unsigned long number=strtoul(port,NULL,10);
                int kind=!strcmp(end,"/normal") ? 0 : !strcmp(end,"/xlossless") ? 1 :
                         !strcmp(end,"/bulk") ? 2 : -1;
                if (!proto || !number || number>65535 || kind<0 || c->traffic_n>=64 || role!=XS_ROLE_SPOKE)
                    FAIL("строка %d: нужен TrafficClass вида udp/порт/xlossless, tcp/порт/bulk или normal",line_no);
                c->traffic[c->traffic_n++]=(struct xs_traffic){(uint8_t)proto,(uint8_t)kind,(uint16_t)number};
            } else if (ieq(key, "RevokedFile")) {
                if (role!=XS_ROLE_SPOKE || *c->revoked_file || !*val || strlen(val)>=sizeof c->revoked_file)
                    FAIL("строка %d: нужен один RevokedFile клиента",line_no);
                strcpy(c->revoked_file,val);
            } else if (ieq(key, "Revoked")) {
                if (t->revoked_n >= 64 || xs_key_decode(val, t->revoked[t->revoked_n]))
                    FAIL("строка %d: неверный Revoked или больше 64 ключей", line_no);
                t->revoked_n++;
            } else if (ieq(key, "Certificate")) {
                if (xs_chain_decode(t, val)) FAIL("строка %d: неверный Certificate", line_no);
            } else if (ieq(key, "ResolverPort")) {
                if (role != XS_ROLE_HUB || c->resolver_port || strlen(val) > 5 ||
                    strspn(val, "0123456789") != strlen(val) || atoi(val) < 1 || atoi(val) > 65535)
                    FAIL("строка %d: неверный ResolverPort хаба", line_no);
                c->resolver_port = atoi(val);
            } else if (ieq(key, "ServiceDir")) {
                if (role != XS_ROLE_HUB || *c->service_dir || strlen(val) >= sizeof(c->service_dir))
                    FAIL("строка %d: ServiceDir допускается один раз у хаба", line_no);
                strcpy(c->service_dir, val);
            } else if (ieq(key, "TLSMode")) {
                if (tls_mode++ || (strcmp(val,"legacy") && strcmp(val,"required"))) FAIL("недопустимый TLSMode");
                legacy = !strcmp(val,"legacy");
            } else if (ieq(key,"TLSName")) {
                if (*c->tls_name || !*val || strlen(val)>=sizeof c->tls_name || strpbrk(val," \t/*"))
                    FAIL("неверное имя TLSName");
                tls_node = !strcmp(val,"@node");
                strcpy(c->tls_name,val);
            } else if (ieq(key,"TLSCAFile")) {
                if (*c->tls_ca_file || strlen(val)>=sizeof c->tls_ca_file || val[0]!='/')
                    FAIL("для TLSCAFile нужен абсолютный путь к PEM");
                strcpy(c->tls_ca_file,val);
            } else if (ieq(key,"TLSCA")) {
                uint8_t der[1536];
                size_t written=0;
                if (*c->tls_ca || strlen(val)>=sizeof c->tls_ca ||
                    decode64(der,sizeof der,&written,val,strlen(val)) || !written || der[0]!=0x30)
                    FAIL("неверный TLSCA");
                strcpy(c->tls_ca,val);
                memcpy(c->ca_der,der,written);
                c->ca_n=written;
            } else if (ieq(key, "Transport")) {
                if (*c->transport || (strcmp(val,"tcp") && strcmp(val,"quic") && strcmp(val,"auto")))
                    FAIL("строка %d: Transport требует tcp, quic или auto", line_no);
                strcpy(c->transport, val);
            } else if (ieq(key, "ReceiveKbps")) {
                unsigned long long rate = strtoull(val, NULL, 10);
                if (role != XS_ROLE_SPOKE || rate > 10000000 || strspn(val, "0123456789") != strlen(val))
                    FAIL("строка %d: неверный ReceiveKbps", line_no);
                c->receive_kbps = (uint32_t)rate;
            } else if (ieq(key, "LinkKbps")) {
                unsigned long long rate = strtoull(val, NULL, 10);
                if (!rate || rate > UINT32_MAX || c->link_kbps || strspn(val, "0123456789") != strlen(val))
                    FAIL("строка %d: неверный LinkKbps", line_no);
                c->link_kbps = (uint32_t)rate;
            } else if (ieq(key, "BrutalBPS")) {
                char *end;
                unsigned long long rate = strtoull(val, &end, 10);
                if (*end || rate < 1024 || rate > UINT32_MAX || strspn(val, "0123456789") != strlen(val))
                    FAIL("строка %d: неверный BrutalBPS", line_no);
                c->brutal_bps = (uint32_t)rate;
            } else if (ieq(key, "PrivateKey")) {
                if (xs_key_decode(val, s->priv) != 0)
                    FAIL("строка %d: PrivateKey должен быть 32 байта в base64 "
                         "(%d символа, как у wg genkey)", line_no, XS_KEY_B64);
                s->has_priv = 1;
            } else if (ieq(key, "Address")) {
                struct xs_allowed a;
                /* IPv6 отвергается ЯВНО. Маршрутизация в движке только про IPv4, и
                 * принять адрес значило бы обещать то, чего нет: туннель поднялся бы, а
                 * трафик не пошёл. */
                if (strchr(val, ':'))
                    FAIL("строка %d: Address только IPv4 — маршрутизация ядра steer про IPv4",
                         line_no);
                if (parse_pfx(val, &a) != 0)
                    FAIL("строка %d: Address должен быть вида 10.0.0.2/24", line_no);
                struct in_addr in;
                char host[64];
                snprintf(host, sizeof(host), "%s", val);
                char *sl = strchr(host, '/');
                if (sl) *sl = '\0';
                if (inet_pton(AF_INET, host, &in) != 1)
                    FAIL("строка %d: Address не разобран", line_no);
                c->addr = ntohl(in.s_addr);
                c->addr_plen = a.plen;
                have_addr = 1;
            } else if (ieq(key, "MTU")) {
                long v;
                if (num_strict(val, &v) != 0)
                    FAIL("строка %d: MTU — нужно число, а не «%s»", line_no, val);
                if (v < 576 || v > XS_LINK_MAX)
                    FAIL("строка %d: MTU вне разумного (576..%d)", line_no, XS_LINK_MAX);
                c->mtu = (int)v;
            } else if (ieq(key, "ListenPort")) {
                long v;
                if (num_strict(val, &v) != 0)
                    FAIL("строка %d: ListenPort — нужно число, а не «%s»", line_no, val);
                if (v < 1 || v > 65535) FAIL("строка %d: ListenPort вне 1..65535", line_no);
                c->listen_port = (int)v;
            } else if (ieq(key, "SNI")) {
                if (strlen(val) >= sizeof(c->sni))
                    FAIL("строка %d: SNI длиннее %zu", line_no, sizeof(c->sni) - 1);
                snprintf(c->sni, sizeof(c->sni), "%s", val);
            } else if (ieq(key, "DNS")) {
                /* ПРИНИМАЕТСЯ, НО НЕ ПРИМЕНЯЕТСЯ, и это осознанный размен.
                 *
                 * Прежде ключ отвергал файл целиком. Отказ был честным (именами на роутере
                 * распоряжается dnsmasq, и трогать резолвер из туннеля здесь нельзя), но он
                 * ломал главное свойство формата, записанное в шапке этого файла и в conf.go
                 * реализации на Go: конфигурация носится между роутером и десктопом, и файл,
                 * принятый одной реализацией и отвергнутый другой, означает, что «настроено»
                 * зависит от того, куда его положили. Десктопный клиент DNS применяет, поэтому
                 * его файл обязан читаться и здесь.
                 *
                 * Молча проглотить тоже нельзя: человек, написавший DNS, ждёт, что запросы
                 * пойдут в туннель. Поэтому ключ запоминается счётчиком, а сказать о нём
                 * ОДИН РАЗ при подъёме — дело того, кто поднимает (xsclient.c): разбор здесь
                 * чистая функция и в журнал не пишет. */
                /* Разбираются АДРЕСА, а не строка целиком: в файле их пишут через запятую, и
                 * «DNS: 1 адр.» на строке из двух означало бы, что разбор понял её не так, как
                 * человек.
                 *
                 * КАЖДЫЙ ПРОВЕРЯЕТСЯ как литерал IPv4 — так же, как это делает половина на Go.
                 * Прежде здесь считались запятые и больше ничего, и «DNS = не-адрес» проходил
                 * тут и отвергался там: тот самый случай, когда «настроено» зависит от того,
                 * куда файл положили. */
                {
                    const char *q = val;
                    while (*q) {
                        while (*q == ' ' || *q == '\t' || *q == ',') q++;
                        if (!*q) break;
                        const char *e = q;
                        while (*e && *e != ',') e++;
                        size_t n2 = (size_t)(e - q);
                        while (n2 > 0 && (q[n2 - 1] == ' ' || q[n2 - 1] == '\t')) n2--;
                        if (n2 == 0) { q = e; continue; }
                        if (c->dns_n >= XS_DNS_MAX)
                            FAIL("строка %d: адресов DNS больше %d", line_no, XS_DNS_MAX);
                        if (n2 >= sizeof(c->dns[0]))
                            FAIL("строка %d: адрес DNS длиннее %zu знаков", line_no,
                                 sizeof(c->dns[0]) - 1);
                        char one[16];
                        memcpy(one, q, n2);
                        one[n2] = '\0';
                        struct in_addr din;
                        if (inet_pton(AF_INET, one, &din) != 1)
                            FAIL("строка %d: DNS «%s» — нужен адрес IPv4", line_no, one);
                        memcpy(c->dns[c->dns_n], one, n2 + 1);
                        c->dns_n++;
                        q = e;
                    }
                }
            } else if (ieq(key, "Decoy")) {
                /* Режим называется словом, а не числом: в журнале и в файле должно стоять то
                 * же слово, что в документации и в ключе --decoy реализации на Go. */
                if (ieq(val, "alert")) c->decoy = XS_DECOY_ALERT;
                else if (ieq(val, "silent")) c->decoy = XS_DECOY_SILENT;
                else if (ieq(val, "reset")) c->decoy = XS_DECOY_RESET;
                else if (ieq(val, "proxy")) c->decoy = XS_DECOY_PROXY;
                else FAIL("строка %d: Decoy: неизвестный режим %s (alert, silent, reset "
                          "или proxy)", line_no, val);
            } else if (ieq(key, "DecoyDest")) {
                /* Адрес сайта-прикрытия. Литерал IPv4 и порт — те же требования, что у
                 * Endpoint: соединяться с прикрытием приходится из цикла воркера, где нет ни
                 * одного блокирующего вызова, а разрешение имени им и было бы. */
                char *colon = strrchr(val, ':');
                if (!colon) FAIL("строка %d: DecoyDest должен быть вида адрес:порт", line_no);
                *colon = '\0';
                long port;
                if (num_strict(colon + 1, &port) != 0)
                    FAIL("строка %d: DecoyDest: порт — нужно число, а не «%s»",
                         line_no, colon + 1);
                if (port < 1 || port > 65535)
                    FAIL("строка %d: DecoyDest: порт вне 1..65535", line_no);
                struct in_addr in;
                if (inet_pton(AF_INET, val, &in) != 1)
                    FAIL("строка %d: DecoyDest задаётся адресом, а не именем: разрешение "
                         "имени пошло бы через DNS из цикла, где нет блокирующих вызовов",
                         line_no);
                if (strlen(val) >= sizeof(c->decoy_dest))
                    FAIL("строка %d: DecoyDest длиннее буфера", line_no);
                snprintf(c->decoy_dest, sizeof(c->decoy_dest), "%s", val);
                c->decoy_port = (int)port;
            } else if (ieq(key, "DecoySNI")) {
                /* Имена прикрытия, которые хабу разрешено обслуживать: список через запятую,
                 * ровно как у AllowedIPs. Здесь имя ПРОВЕРЯЕТСЯ и нормализуется, а разрешается
                 * в адрес — один раз при подъёме хаба (xshub.c); почему так и почему подстановок
                 * нет, написано у поля decoy_sni в xsconf.h.
                 *
                 * Ключ называется так же, как --decoy-sni у реализации на Go: одно и то же
                 * свойство обязано называться одним словом в файле, в журнале и в документации
                 * обеих половин — тот же довод, что у Decoy выше. */
                char *save = val;
                while (*save) {
                    char *comma = strchr(save, ',');
                    if (comma) *comma = '\0';
                    char *item = trim(save);
                    if (*item) {
                        const char *why = "";
                        if (c->decoy_sni_n >= XS_DECOY_SNI_MAX)
                            FAIL("строка %d: DecoySNI: имён больше %d", line_no,
                                 XS_DECOY_SNI_MAX);
                        if (parse_decoy_name(item, c->decoy_sni[c->decoy_sni_n],
                                             XS_DECOY_SNI_LEN, &why) != 0)
                            FAIL("строка %d: DecoySNI: имя %s не годится — %s",
                                 line_no, item, why);
                        c->decoy_sni_n++;
                    }
                    if (!comma) break;
                    save = comma + 1;
                }
            } else if (ieq(key, "Device")) {
                /* Имя устройства ядра: те же ограничения, что у ip link — буквы, цифры и
                 * несколько знаков, короче IFNAMSIZ. Иначе `ip` откажет уже на подъёме, а
                 * там ошибку видно хуже, чем здесь с номером строки. */
                if (strlen(val) >= sizeof(c->device))
                    FAIL("строка %d: Device длиннее %zu", line_no, sizeof(c->device) - 1);
                for (const char *p = val; *p; p++)
                    if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                          (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.'))
                        FAIL("строка %d: Device: недопустимый символ %c", line_no, *p);
                snprintf(c->device, sizeof(c->device), "%s", val);
            } else {
                const char *hint = did_you_mean(key);
                c->unknown_n++;
                /* Ближайший известный ключ — он сам: ключ из [Peer], поставленный сюда.
                 * Подсказка «возможно, PublicKey» к PublicKey ничего не говорит (I-324). */
                if (hint && ieq(hint, key))
                    FAIL("строка %d: ключ %s пишется в секции [Peer], а стоит в [Interface] — "
                         "перенесите его", line_no, key);
                if (hint) FAIL("строка %d: неизвестный ключ %s — возможно, %s",
                               line_no, key, hint);
                FAIL("строка %d: неизвестный ключ %s", line_no, key);
            }
            continue;
        }

        struct xs_peer *pe = &c->peer[in_peer];
        if (ieq(key, "PublicKey")) {
            if (xs_key_decode(val, pe->pub) != 0)
                FAIL("строка %d: PublicKey должен быть 32 байта в base64", line_no);
        } else if (ieq(key, "AllowedIPs")) {
            char *save = val;
            while (*save) {
                char *comma = strchr(save, ',');
                if (comma) *comma = '\0';
                char *item = trim(save);
                if (*item) {
                    if (pe->allowed_n >= XS_ALLOWED_MAX)
                        FAIL("строка %d: префиксов у пира больше %d",
                             line_no, XS_ALLOWED_MAX);
                    if (parse_pfx(item, &pe->allowed[pe->allowed_n]) != 0)
                        FAIL("строка %d: AllowedIPs: не разобран префикс %s", line_no, item);
                    pe->allowed_n++;
                }
                if (!comma) break;
                save = comma + 1;
            }
        } else if (ieq(key, "Endpoint")) {
            if (*c->trust.expected || pe->endpoint_port) FAIL("повтор Endpoint");
            if (xs_node_name((const uint8_t *)val,strlen(val))) {
                strcpy(c->trust.expected,val);
                continue;
            }
            char *colon = strrchr(val, ':');
            if (!colon) FAIL("строка %d: Endpoint должен быть вида адрес:порт", line_no);
            *colon = '\0';
            long port;
            if (num_strict(colon + 1, &port) != 0)
                FAIL("строка %d: Endpoint: порт — нужно число, а не «%s»", line_no, colon + 1);
            if (port < 1 || port > 65535)
                FAIL("строка %d: Endpoint: порт вне 1..65535", line_no);
            struct in_addr in;
            if (inet_pton(AF_INET, val, &in) != 1)
                FAIL("строка %d: Endpoint задаётся адресом, а не именем: разрешение имени "
                     "пошло бы через DNS, который сам может идти в этот туннель", line_no);
            if (strlen(val) >= sizeof(pe->endpoint))
                FAIL("строка %d: Endpoint длиннее буфера", line_no);
            snprintf(pe->endpoint, sizeof(pe->endpoint), "%s", val);
            pe->endpoint_port = (int)port;
        } else if (ieq(key, "PersistentKeepalive")) {
            long v;
            if (num_strict(val, &v) != 0)
                FAIL("строка %d: PersistentKeepalive — нужно число, а не «%s»", line_no, val);
            if (v < 0 || v > 3600)
                FAIL("строка %d: PersistentKeepalive вне 0..3600", line_no);
            pe->keepalive = (int)v;
            pe->keepalive_set = 1;
        } else {
            const char *hint = did_you_mean(key);
            c->unknown_n++;
            if (hint && ieq(hint, key))
                FAIL("строка %d: ключ %s пишется в секции [Interface], а стоит в [Peer] — "
                     "перенесите его", line_no, key);
            if (hint) FAIL("строка %d: неизвестный ключ %s — возможно, %s",
                           line_no, key, hint);
            FAIL("строка %d: неизвестный ключ %s", line_no, key);
        }
    }

    /* ---- проверки целого файла ---------------------------------------------
     *
     * Роль в файле не написана: её задаёт подкоманда, которая файл читает. Но разбор один
     * — иначе получились бы два представления об одной сущности, ровно то, от чего
     * предупреждает шапка spec.h, — поэтому требования проверяются здесь, по роли. */
    if (!c->trust.enabled && (c->traffic_n || *c->revoked_file || c->resolver_port || *c->service_dir || c->receive_kbps || c->brutal_bps || c->link_kbps || *c->transport || c->trust.chain_n || c->trust.revoked_n))
        FAIL("для параметров xsteer 2 нужен ProviderRoot");
    if (role==XS_ROLE_HUB && *c->trust.expected) FAIL("имя входа у хаба");
    if (role == XS_ROLE_HUB && c->trust.enabled && !c->trust.chain_n)
        FAIL("хабу провайдера нужен Certificate");
    if (!s->has_priv) FAIL("нет PrivateKey в [Interface]");
    if (!have_addr) FAIL("нет Address в [Interface]");
    if (!c->peer_n) FAIL("нет ни одной секции [Peer]");

    for (size_t i = 0; i < c->peer_n; i++) {
        struct xs_peer *pe = &c->peer[i];
        int zero = 1;
        for (int k = 0; k < 32; k++) if (pe->pub[k]) { zero = 0; break; }
        if (zero) FAIL("пир %zu: нет PublicKey", i + 1);
        if (!pe->allowed_n) FAIL("пир %zu: нет AllowedIPs", i + 1);
        /* Один и тот же публичный ключ у двух пиров — это либо копипаста, либо попытка
         * завести двух пиров с одним ключом. И то и другое означает, что трафик достанется
         * непредсказуемому из них: хаб ищет пира по ключу. */
        for (size_t k = 0; k < i; k++)
            if (memcmp(pe->pub, c->peer[k].pub, 32) == 0)
                FAIL("пиры %zu и %zu: один и тот же PublicKey", k + 1, i + 1);
    }

    int tls = *c->tls_name || *c->tls_ca || *c->tls_ca_file;
    if ((tls || tls_mode) && !c->trust.enabled) FAIL("внешний TLS требует ProviderRoot");
    if (tls && (legacy || role != XS_ROLE_SPOKE || !*c->tls_name ||
                (*c->tls_ca && *c->tls_ca_file) || (tls_node && !*c->trust.expected)))
        FAIL("несовместимые настройки TLS");
    if (c->trust.enabled && !legacy && (role == XS_ROLE_HUB || !*c->tls_name))
        FAIL("нужен TLSName у клиента или явный TLSMode = legacy");
    if (c->nodes_n >= 4 && c->nodes[3] >= '4' && (!tls_node || !c->ca_n))
        FAIL("подписанная политика требует TLSName = @node и TLSCA");
    if (c->trust.enabled && !*c->transport) strcpy(c->transport,"auto");
    if (role == XS_ROLE_SPOKE) {
        if (c->listen_port)
            FAIL("ListenPort — это конфигурация хаба: пир никуда не слушает");
        /* Защита от зондирования — про слушающий порт, а пир никуда не слушает. Принять ключ
         * молча значило бы сказать «настроено», не настроив ничего. */
        if (c->decoy || c->decoy_port || c->decoy_sni_n)
            FAIL("Decoy — это конфигурация хаба: неопознанные приходят на слушающий порт, "
                 "а пир никуда не слушает");
        /* Две секции [Peer] у пира означали бы, что часть трафика идёт мимо хаба, а маршрут
         * пир↔пир через хаб — обещание топологии, а не деталь реализации. */
        if (c->peer_n != 1)
            FAIL("у пира ровно одна секция [Peer] — хаб; сети других пиров задаются их "
                 "префиксами в AllowedIPs этого пира");
        if ((c->nodes_n || *c->trust.expected) &&
            (!c->trust.enabled || !xs_bind_node || xs_bind_node(c))) FAIL("неверный каталог или имя хаба");
        if (!c->peer[0].endpoint_port)
            FAIL("единственному пиру нужен Endpoint: соединение начинает пир, а не хаб");
        /* Умолчание wg — 25 секунд, и оно же здесь: пир за NAT обязан поддерживать
         * отображение живым, потому что дозвониться до него хаб не может. Подставляется
         * только когда ключа НЕ БЫЛО: явный ноль означает «выключено», и затирать его
         * умолчанием значило бы не сделать того, о чём попросили. */
        if (!c->peer[0].keepalive_set) c->peer[0].keepalive = 25;
    } else {
        if (!c->listen_port) FAIL("хабу нужен ListenPort");
        /* Режим proxy без адреса прикрытия — это не «работает вполсилы», а хаб, который на
         * каждого неопознанного пытается открыть соединение в никуда и отвечает оповещением,
         * то есть ровно то поведение, от которого настройка и уводит. Отказ здесь, а не в
         * бою: неверная настройка защиты, обнаруженная под зондированием, — защита, которой нет. */
        if (c->decoy == XS_DECOY_PROXY && !c->decoy_port)
            FAIL("Decoy = proxy требует DecoyDest — адрес сайта-прикрытия вида 1.2.3.4:443");
        /* Имена без режима proxy ничего не выбирают: отвечать оповещением, RST или молчанием
         * можно только одним способом, прикрытия в этих режимах нет вовсе. Принять список молча
         * значило бы сказать «настроено», не настроив ничего, — то же правило, что у
         * PresharedKey и у Decoy в конфигурации пира. */
        if (c->decoy_sni_n && c->decoy != XS_DECOY_PROXY)
            FAIL("DecoySNI имеет смысл только при Decoy = proxy: в остальных режимах "
                 "прикрытия нет вовсе и выбирать нечего");
        for (size_t i = 0; i < c->peer_n; i++)
            if (c->peer[i].endpoint_port)
                FAIL("пир %zu: Endpoint в конфигурации хаба бессмыслен — пира живут за "
                     "NAT и приходят сами", i + 1);
        /* Пересечение префиксов двух пиров ОТВЕРГАЕТСЯ, а не разрешается «последний
         * победил», как это делает wg. На хабе неоднозначность означает молчаливый увод
         * трафика к другой пиру, и найти такое по симптому нельзя: работает, но не туда. */
        for (size_t i = 0; i < c->peer_n; i++)
            for (size_t k = 0; k < i; k++)
                for (size_t a = 0; a < c->peer[i].allowed_n; a++)
                    for (size_t b = 0; b < c->peer[k].allowed_n; b++) {
                        struct xs_allowed *x = &c->peer[i].allowed[a];
                        struct xs_allowed *y = &c->peer[k].allowed[b];
                        uint32_t m = x->mask & y->mask;
                        if ((x->net & m) == (y->net & m))
                            FAIL("пиры %zu и %zu: AllowedIPs пересекаются — хаб не смог бы "
                                 "решить, кому отдать пакет", k + 1, i + 1);
                    }
    }
    return 0;
}

int xs_conf_parse(const char *text, size_t n, enum xs_role role,
                  struct xs_conf *c, struct xs_secrets *s, char *err, size_t errn) {
    int rc = parse_text(text, n, role, c, s, err, errn);
    if (rc) xs_conf_wipe(s);
    return rc;
}

/* Локальный список только растёт. Повреждённая замена файла
 * не снимает ранее принятых запретов и не даёт частичного результата. */
int xs_refresh_revoked(struct xs_conf *c) {
    if (!*c->revoked_file) return 0;
    struct stat st;
    int fd=open(c->revoked_file,O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return -1;
    int rc=-1;
    char *buf=malloc(XS_CONF_MAX+1);
    if (!buf || fstat(fd,&st) || !S_ISREG(st.st_mode)) goto done;
    size_t n=0;
    for (;;) {
        ssize_t got=read(fd,buf+n,XS_CONF_MAX+1-n);
        if (got<0 && errno==EINTR) continue;
        if (got<0 || (size_t)got>XS_CONF_MAX-n) goto done;
        if (!got) break;
        n+=(size_t)got;
    }
    if (memchr(buf,0,n)) goto done;
    buf[n]=0;
    struct xs_trust t=c->trust;
    char *save=NULL;
    const char *spaces=" \t\r\n\v\f";
    for (char *p=strtok_r(buf,spaces,&save);p;p=strtok_r(NULL,spaces,&save)) {
        uint8_t key[32];
        if (xs_key_decode(p,key) || !memcmp(key,(uint8_t[32]){0},32)) goto done;
        size_t j=0;
        while (j<t.revoked_n && memcmp(t.revoked[j],key,32)) j++;
        if (j<t.revoked_n) continue;
        if (j==64) goto done;
        memcpy(t.revoked[t.revoked_n++],key,32);
    }
    rc=t.revoked_n!=c->trust.revoked_n;
    c->trust=t;
done:
    close(fd);
    if (buf) steer_wipe(buf,XS_CONF_MAX+1);
    free(buf);
    return rc;
}

int xs_conf_load(const char *path, enum xs_role role,
                 struct xs_conf *c, struct xs_secrets *s, char *err, size_t errn) {
    /* lstat, а не stat: символьная ссылка отвергается до открытия. Нацеленная на
     * /etc/shadow, она положила бы его содержимое в текст ошибки разбора, то есть в
     * журнал и в diag. */
    struct stat st;
    if (lstat(path, &st) != 0) FAIL("%s: %s", path, strerror(errno));
    if (!S_ISREG(st.st_mode)) FAIL("%s: не обычный файл", path);
    /* Доступ «остальным» — ОТКАЗ, а не предупреждение. Приватный ключ, читаемый nobody
     * (под которым на OpenWrt живут dnsmasq и uhttpd), — это чужой пир в вашей звезде;
     * запустить туннель «пока так» значило бы согласиться с этим навсегда, а
     * предупреждение в журнале procd не читает никто. Команда даётся готовой. */
    if (st.st_mode & (S_IROTH | S_IWOTH | S_IXOTH))
        FAIL("%s: файл доступен всем — приватный ключ обязан быть закрыт: chmod 600 %s",
             path, path);
    if (st.st_size > XS_CONF_MAX) FAIL("%s: больше %d КиБ", path, XS_CONF_MAX / 1024);

    FILE *f = fopen(path, "r");
    if (!f) FAIL("%s: %s", path, strerror(errno));
    char buf[XS_CONF_MAX + 1];
    size_t got = fread(buf, 1, sizeof buf, f);
    int bad = ferror(f);
    fclose(f);
    if (bad) {
        steer_wipe(buf, got);
        FAIL("%s: ошибка чтения", path);
    }
    int rc = xs_conf_parse(buf, got, role, c, s, err, errn);
    steer_wipe(buf, got);
    if (!rc && xs_refresh_revoked(c)<0) {
        xs_conf_wipe(s);
        FAIL("не удалось прочесть RevokedFile или неверный список ключей");
    }
    return rc;
}

void xs_identity_json(FILE *out, const struct xs_conf *c) {
    if (!c->trust.enabled || c->peer_n!=1) return;
    fputs(",\"node\":\"",out);
    if (*c->trust.expected) fprintf(out,"%s\",\"node_id\":\"",c->trust.expected);
    for (size_t j=0;j<6;j++) fprintf(out,"%02x",c->peer[0].pub[j]);
    fputs("\",\"token_label\":\"",out);
    for (const unsigned char *p=(const unsigned char *)c->label; *p; p++) {
        if (*p=='"' || *p=='\\') fputc('\\',out);
        if (*p>=32) fputc(*p,out);
    }
    fputc('"',out);
    const uint8_t *leaf = xs_leaf(&c->trust,NULL);
    if (leaf) {
        const uint8_t *b=leaf+16;
        unsigned long long end=0;
        for (int j=0;j<8;j++) end=(end<<8)|b[j];
        fprintf(out,",\"device_until\":%llu",end);
    }
}

void xs_conf_json(FILE *out, const struct xs_conf *c) {
    char addr[16];
    struct in_addr in;
    in.s_addr = htonl(c->addr);
    inet_ntop(AF_INET, &in, addr, sizeof(addr));
    fprintf(out, "{\"schema\":1,\"address\":\"%s/%d\",\"mtu\":%d,\"peers\":[",
            addr, c->addr_plen, c->mtu ? c->mtu : XS_MTU_DEF);
    for (size_t i = 0; i < c->peer_n; i++) {
        const struct xs_peer *pe = &c->peer[i];
        char fp[12];
        xs_key_fp(pe->pub, fp);
        fprintf(out, "%s{\"key\":\"%s\",\"keepalive\":%d,\"endpoint\":", i ? "," : "",
                fp, pe->keepalive);
        if (pe->endpoint_port) fprintf(out, "\"%s:%d\"", pe->endpoint, pe->endpoint_port);
        else fprintf(out, "null");
        fprintf(out, ",\"allowed\":[");
        for (size_t a = 0; a < pe->allowed_n; a++) {
            char net[16];
            in.s_addr = htonl(pe->allowed[a].net);
            inet_ntop(AF_INET, &in, net, sizeof(net));
            fprintf(out, "%s\"%s/%d\"", a ? "," : "", net, pe->allowed[a].plen);
        }
        fprintf(out, "]}");
    }
    fprintf(out, "]");
    if (c->trust.enabled) {
        char fp[12];
        xs_key_fp(c->trust.root, fp);
        fprintf(out, ",\"protocol\":2,\"provider\":\"%s\",\"chain\":[", fp);
        for (size_t j = 0; j < c->trust.chain_n; j += XS_CERT_SIZE + c->trust.chain[j+5]) {
            const uint8_t *b = c->trust.chain + j;
            unsigned long long end = 0;
            for (int k = 16; k < 24; k++) end = (end << 8) | b[k];
            xs_key_fp(b + 32, fp);
            fprintf(out, "%s{\"key\":\"%s\",\"role\":%u,\"until\":%llu,\"services\":%u}",
                    j ? "," : "", fp, b[4], end, (b[6] << 8) | b[7]);
        }
        fprintf(out, "]");
    }
    xs_identity_json(out,c);
    fprintf(out, "}");
}
