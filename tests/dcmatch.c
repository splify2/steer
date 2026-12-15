/* Куда вести дата-центр Telegram: адрес назначения → номер ДЦ и номер ДЦ → путь.
 *
 * Два вопроса в одном стенде, потому что это две половины одного решения моста: сначала он
 * узнаёт, В КАКОЙ дата-центр шёл клиент, потом — КАК его туда вести (своим доменом, общим
 * или напрямую, не перехватывая). Ошибка в любой из половин выглядит одинаково — «Telegram
 * не работает», — и разделять их по файлам значило бы проверять половину пути.
 *
 * ЗАЧЕМ ОТДЕЛЬНЫЙ СТЕНД. Мост берёт номер ДЦ из адреса, куда шёл клиент, и пишет его в хвост
 * рукопожатия. Ошибка здесь не видна ничем: соединение устанавливается, точка отвечает, а
 * ключ клиента не подходит к чужому ДЦ — Telegram просто не работает. Именно так и вышло на
 * живом роутере: таблица знала девять адресов поимённо, клиент пошёл на 149.154.167.222, мост
 * сказал «не наш дата-центр» и пропустил соединение мимо себя.
 *
 * Файл включает исходник моста: dc_of и dc_add статические, и дотянуться до них иначе
 * значило бы добавить в движок подкоманду ради стенда (тот же приём, что в dnsmatch.c). */
#include <stddef.h>
#include "../src/proto/tgws/tgws.c"

/* Заглушки того, что мост берёт из соседних файлов: стенд проверяет одну таблицу, и тянуть
 * ради неё TLS-часть значило бы собирать полдвижка с настоящей криптобиблиотекой. Гамма
 * AES-CTR подменена тождеством — шифр здесь не проверяется (его векторы — в scryptomatch.c). */
int xc_random(unsigned char *out, size_t n) { memset(out, 0, n); return 0; }
int xc_x25519_keypair(unsigned char priv[32], unsigned char pub[32])
                                        { memset(priv, 0, 32); memset(pub, 0, 32); return 0; }
int reality_build_hello_carry(const struct reality_cfg *cfg, struct reality_state *st,
                              const struct reality_carrier *car,
                              unsigned char *out, size_t out_n, size_t *out_len)
                                        { (void)cfg; (void)st; (void)car; (void)out;
                                          (void)out_n; *out_len = 0; return -1; }
int tls13_handshake(struct tls13 *t, int fd, const unsigned char *ch, size_t n,
                    const unsigned char *ss)
                                        { (void)t; (void)fd; (void)ch; (void)n; (void)ss; return -1; }
int tls13_has_record(const struct tls13 *t) { (void)t; return 0; }
int tls13_write(struct tls13 *t, const unsigned char *d, size_t n)
                                        { (void)t; (void)d; (void)n; return -1; }
int tls13_read(struct tls13 *t, unsigned char *o, size_t c, size_t *g)
                                        { (void)t; (void)o; (void)c; *g = 0; return -1; }
void tls13_free(struct tls13 *t) { (void)t; }
int tls12_handshake(struct tls13 *t, int fd, const char *sni)
{ (void)t; (void)fd; (void)sni; return -1; }
int sc_aesctr_init(struct sc_aesctr *c, const unsigned char key[32], const unsigned char iv[16])
                                        { (void)key; (void)iv; c->ready = 1; return 0; }
int sc_aesctr_xor(struct sc_aesctr *c, const unsigned char *in, unsigned char *out, size_t n)
                                        { (void)c; memmove(out, in, n); return 0; }
void sc_aesctr_free(struct sc_aesctr *c) { c->ready = 0; }

static int fails;

/* Простое утверждение: то, у чего нет ни адреса, ни ДЦ, — карта путей и отставки доменов. */
static void yes(int cond, const char *what) {
    if (cond) { printf("%-46s ok\n", what); return; }
    printf("%-46s БРАК\n", what);
    fails++;
}

static void eq(const char *ip, short want_dc, short want_media, const char *what) {
    struct in_addr a;
    short media = 0;
    short dc;
    inet_pton(AF_INET, ip, &a);
    dc = dc_of(a.s_addr, &media);
    if (dc == want_dc && media == want_media) {
        printf("%-46s ok\n", what);
        return;
    }
    printf("%-46s БРАК: %s → ДЦ %d%s, ждали %d%s\n", what, ip,
           dc, media ? " (медийный)" : "", want_dc, want_media ? " (медийный)" : "");
    fails++;
}

int main(void) {
    dc_table_init(NULL, 0);

    /* Ровно тот случай, из-за которого Telegram не работал на живом роутере. */
    eq("149.154.167.41",  2, 0, "соседний адрес подсети — тот же ДЦ");
    eq("149.154.167.40",  2, 0, "и ещё один соседний");

    /* Поимённые записи обязаны перекрывать подсеть: маска длиннее. */
    eq("149.154.167.91",  4, 0, "исключение внутри подсети сильнее");
    eq("149.154.167.51",  2, 0, "адрес и подсеть говорят одно");
    eq("149.154.175.100", 3, 0, "третий ДЦ в подсети первого");
    eq("149.154.175.50",  1, 0, "первый ДЦ");

    /* МЕДИЙНЫМИ АДРЕСА НЕ ПОМЕЧАЮТСЯ — см. пояснение в таблице. Клиент не говорит, медийное
     * ли это соединение, и наша догадка по адресу ломала отправку сообщений: точка отдавала
     * клиента файловому серверу. Обычная точка обслуживает и переписку, и файлы. */
    eq("149.154.164.250", 4, 0, "адрес не помечен медийным");
    eq("149.154.167.151", 2, 0, "и этот тоже");
    eq("149.154.167.222", 2, 0, "самый нагруженный адрес — обычный ДЦ2");
    eq("149.154.165.96",  4, 0, "подсеть четвёртого ДЦ");

    /* Подсети целиком. */
    eq("91.108.56.200",   5, 0, "подсеть /22 пятого ДЦ");
    eq("91.105.192.7",    2, 0, "подсеть /23");

    eq("149.154.175.101", 3, 0, "ДЦ3, не подсеть ДЦ1");
    eq("149.154.175.102", 3, 0, "файловый адрес ДЦ3, знак задаёт клиент");
    eq("149.154.167.118", 4, 0, "файловый адрес ДЦ4 в подсети ДЦ2");
    eq("91.105.192.100", 203, 0, "точный адрес ДЦ203");
    yes(dc_repr(203) == inet_addr("91.105.192.100"), "прямую пробу ДЦ203 есть куда отправить");
    {
        char hosts[2][160];
        const char *const routes[] = { "2 direct", "203 ws tg.example", "203m direct" };
        route_init(routes, 1);
        yes(route_map_dc(203, 0) == 2, "без собственной строки 203 наследует маршрут 2");
        route_init(routes, 2);
        yes(route_map_dc(203, 1) == 203 && route_domain(203, 1), "медиа наследует свой 203 ws");
        route_init(routes, 3);
        yes(route_map_dc(203, 1) == 203 && route_direct_now(203, 1, 1), "203m direct действует отдельно");
        tgws_hosts_at("tg.example", 203, 1, hosts);
        yes(ws_second_name(hosts[0], hosts[1], 500, 1), "быстрый отказ допускает второй дозвон CF");
        yes(!ws_second_name(hosts[0], hosts[1], 1000, 1), "после таймаута CF не повторяется то же имя");
        tgws_hosts_at(TG_WS_DOMAIN, 2, 1, hosts);
        yes(ws_second_name(hosts[0], hosts[1], 1000, 1), "у Telegram остаются обе разные точки");
        tgws_hosts_at("tg.example", 203, 1, hosts);
        yes(!strcmp(hosts[0], "kws203.tg.example"), "номер 203 сохраняется и у CF");
    }

    /* У этого стенда гамма нулевая. Пакеты test DC не переписываются в production. */
    for (int sign = -1; sign <= 1; sign += 2) {
        unsigned char hs[HS_LEN] = {0}, copy[HS_LEN], tag = 0;
        memset(hs + TAG_POS, 0xee, 4);
        short dc = 0, media = 0;
        uint16_t test = (uint16_t)(sign * 10003);
        hs[DC_POS] = (unsigned char)test; hs[DC_POS + 1] = test >> 8;
        memcpy(copy, hs, sizeof hs);
        yes(!hs_read_dc(hs, 3, 0, &tag, &dc, &media) && !memcmp(copy, hs, sizeof hs),
            "тестовый ДЦ идёт насквозь с исходным init");
    }

    /* Чужое остаётся чужим: иначе мост перехватывал бы то, что должен пропускать. */
    eq("8.8.8.8",         0, 0, "чужой адрес — не наш ДЦ");
    eq("149.155.167.51",  0, 0, "соседняя чужая сеть — не наш ДЦ");

    /* Файл дополняет встроенную таблицу и перекрывает её при равной маске. */
    dc_add("203.0.113.0/24", 3, 0);
    eq("203.0.113.9",     3, 0, "запись из файла работает");
    dc_add("203.0.113.9",  4, 1);
    eq("203.0.113.9",     4, 1, "адрес из файла точнее подсети");
    dc_add("203.0.113.0/24", 5, 0);
    eq("203.0.113.10",    5, 0, "повтор той же маски заменяет прежнюю");

    /* ---- выравнивание контекстов AES -------------------------------------------------
     *
     * Ловушка, стоившая разбора с ядерным SIGSEGV при mbedtls: раундовые ключи AES читаются
     * выровненными командами (AES-NI, ARMv8 Crypto), и контекст на стеке по адресу, кратному
     * четырём, ронял setkey. Теперь выравнивание — свойство типа struct sc_aesctr (SC_ALIGN в
     * src/lib/scrypto.h), см. шапку src/proto/tgws/tgws.c.
     *
     * Проверять тут нечего, кроме одного: что объявление выравнивания на месте и доходит до
     * хранилища внутри struct obf. Снятое, оно не ломает ни сборку, ни один стенд — падение
     * случается на живом роутере и только когда кадр стека сложится не так. */
    yes(_Alignof(struct obf) >= 16, "у контекстов обфускации выравнивание на 16");
    yes(offsetof(struct obf, enc.st) % 16 == 0, "первый контекст AES выровнен");
    yes(offsetof(struct obf, dec.st) % 16 == 0, "второй тоже");

    /* ---- карта «дата-центр → путь» --------------------------------------------------
     *
     * Она и есть солянка: у ДЦ2 один домен, у ДЦ4 другой, медийный ДЦ2 не перехватывается
     * вовсе. До неё домен был один на все дата-центры, и домен с пятью живыми точками из
     * шести не работал ровно у того ДЦ, где лежит ключ авторизации человека. */
    {
        /* Настройка routes плагина — строки как есть. */
        static const char *const lines[] = {
            "# карта",
            "2   ws      dva.example.org",
            "2m  direct",
            "4   ws      chetyre.example.org",
            "5   direct",
            "9   ws",                /* без домена — строка негодная, называется и пропускается */
            "77  direct",            /* номера такого ДЦ нет */
            "4 ws a.example b",      /* лишнее слово — негодная */
        };
        route_init(lines, sizeof(lines) / sizeof(lines[0]));

        yes(route_domain(2, 0) && !strcmp(route_domain(2, 0), "dva.example.org"),
            "у ДЦ2 свой домен");
        yes(route_domain(4, 0) && !strcmp(route_domain(4, 0), "chetyre.example.org"),
            "у ДЦ4 другой — это и есть солянка");
        yes(route_domain(1, 0) == NULL, "ДЦ без строки идёт общим порядком");
        yes(route_domain(9, 0) == NULL, "строка без домена не принимается");
        yes(route_domain(2, 1) == NULL, "у медийного ДЦ2 домена нет — он идёт напрямую");

        time_t now = 1000000;
        yes(route_direct_now(2, 1, now), "медийный ДЦ2 — напрямую");
        yes(route_direct_now(5, 0, now), "пятый — напрямую");
        yes(!route_direct_now(2, 0, now), "обычный ДЦ2 — не напрямую");
        yes(!route_direct_now(1, 0, now), "ДЦ без строки — не напрямую");

        /* Карту пишет подбор, а его ответ стареет: провайдер закрывает дата-центр когда
         * хочет. Отказ боем снимает прямой путь на несколько минут — иначе каждое
         * соединение платило бы ожиданием заново. */
        route_direct_failed(2, 1, now);
        yes(!route_direct_now(2, 1, now), "после отказа боем прямой путь снят");
        yes(!route_direct_now(2, 1, now + DIRECT_BAD_S - 1), "и держится снятым");
        yes(route_direct_now(2, 1, now + DIRECT_BAD_S), "а потом пробуем снова");
        yes(route_direct_now(5, 0, now), "отказ у одного ДЦ не трогает другой");

        /* Отставка домена после 503 хранится ПО ИМЕНИ: у каждого ДЦ своя очередь доменов,
         * и номер в списке перестал что-либо значить — два домена делили бы одну отставку. */
        yes(dom_ok_now("a.example.org", now), "незнакомый домен не в отставке");
        dom_cool("a.example.org", now + 60);
        yes(!dom_ok_now("a.example.org", now), "отставленный домен виден");
        yes(dom_ok_now("b.example.org", now), "а соседний не задет");
        yes(dom_ok_now("a.example.org", now + 60), "отставка кончается по сроку");

        /* Прямая проба ходит по ТОЧНОМУ адресу: подсеть адресом не является. */
        yes(dc_repr(2) != 0, "у ДЦ2 есть точный адрес для прямой пробы");
        yes(dc_repr(5) != 0, "и у пятого тоже");
        yes(dc_repr(8) == 0, "у несуществующего ДЦ адреса нет");
        {
            struct in_addr a;
            short m = 0;
            a.s_addr = dc_repr(4);
            yes(dc_of(a.s_addr, &m) == 4, "точный адрес ДЦ4 опознаётся как ДЦ4");
        }
    }

    /* Одна и та же очередь используется обычным и фоновым дозвоном. */
    {
        const char *const pool[] = { "b.tg.example", "B.tg.example", TG_WS_DOMAIN, "c.tg.example" };
        domain_init("tg.example");
        alt_init(pool, 4);
        route_init(NULL, 0);
        const char *const picked[] = { "2 ws b.tg.example" };
        tgws_route_pick(picked, 1);
        struct dial_list l = dial_domains(2, 0, 1, 100);
        yes(l.n == 3 && !strcmp(l.v[0], TG_WS_DOMAIN) && !strcmp(l.v[1], pool[0]), "старый порядок: Telegram, замер, свой");
        g_cf_priority = 1;
        l = dial_domains(2, 0, 1, 100);
        yes(l.n == 3 && !strcmp(l.v[0], pool[0]) && !strcmp(l.v[2], TG_WS_DOMAIN), "CF перед прямым WS, для него оставлена попытка");
        g_cf_balance = 1;
        const char *const ring[] = { "tg.example", pool[0], pool[3], "tg.example" };
        for (size_t i = 0; i < 4; i++) {
            l = dial_domains(2, 0, 1, 100);
            yes(l.n == 3 && !strcmp(l.v[0], ring[i]), "круг без дублей и без закрепления замером");
        }
        dom_cool(pool[0], 102);
        l = dial_domains(2, 0, 1, 100);
        yes(!strcmp(l.v[0], pool[3]), "круг пропускает отставленный домен");
        route_init(picked, 1);
        l = dial_domains(2, 0, 1, 103);
        yes(!strcmp(l.v[0], pool[0]), "явный маршрут после отставки снова первый среди CF");
        dom_cool(TG_WS_DOMAIN, 200); dom_cool(pool[0], 200);
        dom_cool(pool[3], 200); dom_cool("tg.example", 200);
        l = dial_domains(2, 0, 1, 105);
        yes(l.n == 1 && !strcmp(l.v[0], pool[0]), "все в отставке: только один дозвон");
        domain_init(TG_WS_DOMAIN); alt_init(NULL, 0); route_init(NULL, 0);
        l = dial_domains(2, 0, 1, 300);
        yes(l.n == 1 && !strcmp(l.v[0], TG_WS_DOMAIN), "пустой CF-пул не отключает Telegram");
    }

    if (fails) { printf("\nбрак: %d\n", fails); return 1; }
    printf("\nкуда вести дата-центр: все проверки прошли\n");
    return 0;
}
