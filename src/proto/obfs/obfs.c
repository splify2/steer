/* Поддельный TCP: сегменты с настоящим заголовком TCP и датаграммной семантикой — транспорт xsteer
 * (src/proto/xsteer: xsconn.c, xshub.c, xsclient.c). Здесь общее для клиента и хаба: сборка и разбор
 * сегмента, контрольные суммы, номер подтверждения, сырой сокет с фильтром BPF, метка сокета наверх и
 * правило против RST ядра.
 *
 * ПОЧЕМУ ПОДДЕЛЬНЫЙ, А НЕ НАСТОЯЩИЙ TCP. Датаграммы поверх настоящего TCP — это TCP-over-TCP: внешний
 * слой переспрашивает потерянное, внутренний тоже, и одна потеря превращается в лавину повторов.
 * Поэтому заголовок TCP настоящий (рукопожатие, номера, флаги — всё, на что смотрят межсетевые экраны
 * и NAT), а семантика датаграммная: ни повторов, ни окна, ни контроля потока. Одна датаграмма — один
 * сегмент.
 *
 * ПОЧЕМУ СЫРОЙ СОКЕТ, А НЕ TUN. TUN требует ip_forward, правила NAT и на OpenWrt зоны fw4 для своего
 * интерфейса; сырой сокет не требует ничего из этого: пакет уходит с настоящего адреса.
 *
 * ЦЕНА СЫРОГО СОКЕТА — ОДНО ПРАВИЛО. У ядра нет сокета на наш порт, и на входящий сегмент оно отвечает
 * RST, обрывая нашу же сессию. Поэтому процесс ставит себе правило, гасящее ИСХОДЯЩИЙ RST в сторону
 * собеседника, и снимает его при выходе (obfs_guard_up). Правило живёт в отдельной таблице, а не в
 * `inet steer`: её `apply` пересобирает целиком. RST ядро при этом всё равно собирает на каждый
 * принятый сегмент, а на приёме клонирует skb для каждого сырого сокета — цена растёт с числом
 * воркеров; замер — tests/transportcost.sh.
 *
 * Шифрования здесь нет: его делает протокол поверх (xsteer).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include "obfs.h"
#include "run.h"
#include "sockmark.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_TUNNEL


/* ---- заголовки на проводе -------------------------------------------------
 *
 * Свои структуры, а не <netinet/ip.h> и <netinet/tcp.h>: имена полей там зависят от
 * libc и от feature-макросов, и один и тот же файл собирается по-разному под glibc и
 * musl. Здесь важен байтовый порядок полей, а не удобство. */
struct ip4_hdr {
    uint8_t  vhl, tos;
    uint16_t len, id, off;
    uint8_t  ttl, proto;
    uint16_t sum;
    uint32_t src, dst;
};

struct tcp_hdr {
    uint16_t sport, dport;
    uint32_t seq, ack;
    uint8_t  off;               /* верхние 4 бита — длина заголовка в 32-битных словах */
    uint8_t  flags;
    uint16_t win, sum, urp;
};

#define TH_SYN 0x02
#define TH_ACK 0x10

/* Окно объявляем максимальное без масштабирования. Меньшее не даёт ничего: потока мы
 * не контролируем, а маленькое окно заставило бы conntrack по дороге считать наши же
 * сегменты вышедшими за его пределы и метить их invalid. */
#define OBFS_WIN 65535

/* Больше одной датаграммы WireGuard в сегмент не кладём, поэтому предел — самая
 * большая датаграмма, которую туннель может породить, с запасом на служебные пакеты. */
#define OBFS_MAX_PAYLOAD 1600

/* ---- контрольные суммы -----------------------------------------------------
 *
 * Сумма считается по КАЖДОМУ пакету и проходит по всей нагрузке, то есть на гигабите
 * это гигабайт чтений в секунду — здесь стоит считать словами, а не байтами. Складываем
 * 32-битными кусками в 64-битный накопитель: переносы копятся внутри и сворачиваются
 * один раз в конце, а не на каждом шаге.
 *
 * Порядок байтов не трогаем нарочно. Сумма в интернете симметрична относительно
 * перестановки байтов в паре: посчитать её в «неправильном» порядке и один раз
 * переставить байты результата — то же самое, что считать в правильном. Поэтому
 * промежуточные слова читаются как есть, а разворот делается единожды в csum_fin. */
/* Слагаемые читаются 32-битными словами В ПОРЯДКЕ МАШИНЫ, а не парами байт.
 *
 * Прежний код собирал пары вручную (`p[0] << 8 | p[1]`) и объяснял это тем, что выигрыш
 * от слов «пара процентов», а невыровненное чтение на MIPS стоит ловушки ядра. Обе
 * половины довода не действуют:
 *
 *   * «Пара процентов» верна для -O2 и неверна для -Os, а базовый пакет (вместе с этим
 *     файлом) собирается именно с -Os — там компилятор цикл пар не разворачивает и не
 *     векторизует. Замер на нагрузке 1400 байт: 428 нс парами против 110 нс словами.
 *   * Ловушки нет: memcpy четырёх байт выравнивания не требует, компилятор на MIPS
 *     выпускает lwl/lwr. Этот же приём уже едет в пакете на тех же целях —
 *     src/tunnel/tun.c читает словами через memcpy ровно так.
 *
 * Порядок байтов не трогается ни разу за проход, и это ключ к скорости. Сумма в
 * интернете симметрична относительно перестановки байтов в паре: сложив единицы В
 * ПОРЯДКЕ МАШИНЫ и один раз переставив байты результата, получаем то же число.
 * Перестановку делает htons в csum_fin — на big-endian он ничего не делает, там сумма
 * уже в нужном порядке, а на little-endian меняет байты местами. Никаких #if.
 *
 * Хвост дописывается нулём в двухбайтовый буфер и читается ТАК ЖЕ, как остальные
 * единицы, — иначе последний байт пришлось бы класть в разную половину на разных
 * машинах, и именно там такая правка обычно и ломается.
 *
 * Проверять эквивалентность обязательно: ошибка в сумме не проявляется явно — пакет
 * молча отбрасывается стеком той стороны. См. стенд obfsmatch: он сверяет эту функцию с
 * независимой построчной реализацией на всех длинах и смещениях. */
static uint32_t csum_add(const void *data, size_t len, uint32_t acc) {
    const uint8_t *p = data;
    uint64_t s = acc;
    while (len >= 16) {
        uint32_t w0, w1, w2, w3;
        memcpy(&w0, p, 4); memcpy(&w1, p + 4, 4);
        memcpy(&w2, p + 8, 4); memcpy(&w3, p + 12, 4);
        s += (uint64_t)w0 + w1 + w2 + w3;
        p += 16; len -= 16;
    }
    while (len >= 4) {
        uint32_t w;
        memcpy(&w, p, 4);
        s += w;
        p += 4; len -= 4;
    }
    if (len >= 2) {
        uint16_t h;
        memcpy(&h, p, 2);
        s += h;
        p += 2; len -= 2;
    }
    if (len) {
        uint8_t tail[2] = { p[0], 0 };
        uint16_t h;
        memcpy(&h, tail, 2);
        s += h;
    }
    while (s >> 32) s = (s & 0xFFFFFFFF) + (s >> 32);
    return (uint32_t)s;
}

static uint16_t csum_fin(uint32_t acc) {
    while (acc >> 16) acc = (acc & 0xFFFF) + (acc >> 16);
    /* htons здесь — не «положить на провод», а перестановка байтов суммы из порядка
     * машины в порядок сети, тот единственный раз за пакет, ради которого весь проход
     * выше идёт без перестановок. На big-endian это тождество. */
    return (uint16_t)(~htons((uint16_t)acc) & 0xFFFF);
}

/* Псевдозаголовок TCP: адреса, протокол и длина. Ядро сырому сокету сумму не считает —
 * сегмент с неверной суммой уйдёт, и стек той стороны отбросит его молча, поэтому
 * считаем сами; на входе по той же причине проверяем. */
static uint16_t tcp_sum_parts(uint32_t saddr, uint32_t daddr, const void *seg, size_t len,
                              const void *data, size_t data_len) {
    size_t total = len + data_len;
    uint8_t ph[12];
    memcpy(ph, &saddr, 4);
    memcpy(ph + 4, &daddr, 4);
    ph[8] = 0;
    ph[9] = 6;                                  /* IPPROTO_TCP */
    ph[10] = (uint8_t)(total >> 8);
    ph[11] = (uint8_t)(total & 0xFF);
    uint32_t acc = csum_add(ph, sizeof(ph), 0);
    acc = csum_add(seg, len, acc);
    if (data_len) acc = csum_add(data, data_len, acc);
    return csum_fin(acc);
}

uint16_t obfs_tcp_csum(uint32_t saddr, uint32_t daddr, const void *seg, size_t len) {
    return tcp_sum_parts(saddr, daddr, seg, len, NULL, 0);
}

/* У первого куска чётная длина. Хвост может начинаться на любой границе. */
uint16_t obfs_tcp_csum_parts(uint32_t saddr, uint32_t daddr, const uint8_t hdr[20],
                             const uint8_t *data, size_t n) {
    return tcp_sum_parts(saddr, daddr, hdr, 20, data, n);
}

/* ---- сборка и разбор сегмента ---------------------------------------------- */
/* Возвращает длину сегмента в buf. buf должен вмещать 60 + OBFS_MAX_PAYLOAD. */
size_t obfs_build(uint8_t *buf, uint32_t saddr, uint32_t daddr,
                  uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack,
                  uint8_t flags, int with_mss, const void *payload, size_t plen) {
    struct tcp_hdr *t = (struct tcp_hdr *)buf;
    size_t hlen = sizeof(*t);

    memset(t, 0, sizeof(*t));
    t->sport = htons(sport);
    t->dport = htons(dport);
    t->seq = htonl(seq);
    t->ack = htonl(ack);
    t->flags = flags;
    t->win = htons(OBFS_WIN);

    /* MSS в SYN — не оптимизация, а правдоподобие: SYN вообще без опций встречается так
     * редко, что сам по себе служит признаком. Заодно честно называет размер сегмента
     * промежуточным узлам. Апстрим опции не читает: полезную нагрузку он берёт по длине
     * заголовка, и лишние четыре байта её не сдвигают. */
    if (with_mss) {
        buf[hlen++] = 2; buf[hlen++] = 4;
        buf[hlen++] = (uint8_t)((1500 - 40) >> 8);
        buf[hlen++] = (uint8_t)((1500 - 40) & 0xFF);
    }
    /* Масштаб окна — только по просьбе (OBFS_OPT_SCALE) и только в SYN. Зачем он нужен и
     * что без него измерено на живом роутере — в obfs.h. Раскладка: NOP, затем опция 3
     * длиной 3 со множителем; NOP впереди выравнивает опции на четыре байта, как это делают
     * настоящие стеки. */
    if (with_mss >= OBFS_OPT_SCALE) {
        buf[hlen++] = 1;                       /* NOP */
        buf[hlen++] = 3; buf[hlen++] = 3;
        buf[hlen++] = OBFS_WSCALE;
        /* РАЗРЕШЕНИЕ SACK. Не для дела — у нас нет повторных передач и подтверждать выборочно
         * нечего, — а для облика: его посылают все современные стеки, и отсутствие видно первым же
         * пакетом соединения, бесплатно для наблюдателя.
         *
         * Найдено сравнением с настоящим трафиком (стенд tests/xhttp-compare.sh в репозитории
         * xsteer): у эталона в SYN стояло MSS, SACK_PERM, TS, NOP, WS, у нас — MSS, NOP, WS.
         * Порядок MSS, NOP, WS, NOP, NOP, SACK_PERM — виндовый; именно виндовый, потому что метки
         * времени (TS) мы позволить себе не можем: они стоят 12 байт в КАЖДОМ сегменте, и 61 байт
         * накладных превратился бы в 73. Linux и macOS метки посылают, Windows по умолчанию нет,
         * значит профиль обязан быть виндовым целиком, а не наполовину.
         *
         * Объявленный и неиспользуемый SACK нормален и для настоящих стеков: пока потерь нет, его
         * не видно. */
        buf[hlen++] = 1;                       /* NOP */
        buf[hlen++] = 1;                       /* NOP */
        buf[hlen++] = 4; buf[hlen++] = 2;      /* SACK permitted */
    }
    t->off = (uint8_t)((hlen / 4) << 4);

    if (plen) memcpy(buf + hlen, payload, plen);
    size_t total = hlen + plen;
    t->sum = htons(obfs_tcp_csum(saddr, daddr, buf, total));
    return total;
}

/* Сырой сокет отдаёт пакет целиком, начиная с IP-заголовка; фрагменты ядро собирает до
 * выдачи, поэтому здесь всегда целый сегмент. Возврат -1 — «не наше или битое»:
 * вызывающий просто продолжает цикл, потому что на сыром сокете чужие пакеты — норма. */
int obfs_parse(const uint8_t *pkt, size_t n, struct obfs_seg *s) {
    if (n < sizeof(struct ip4_hdr)) return -1;
    const struct ip4_hdr *ip = (const struct ip4_hdr *)pkt;
    if ((ip->vhl >> 4) != 4) return -1;
    size_t ihl = (size_t)(ip->vhl & 0x0F) * 4;
    if (ihl < sizeof(struct ip4_hdr) || n < ihl + sizeof(struct tcp_hdr)) return -1;
    /* RAW отдаёт уже собранный пакет. Не принимать обрезанный хвост за GRO. */
    if (ip->proto != 6 || ntohs(ip->len) != n || (ntohs(ip->off) & 0x3fff)) return -1;

    const struct tcp_hdr *t = (const struct tcp_hdr *)(pkt + ihl);
    size_t thl = (size_t)(t->off >> 4) * 4;
    if (thl < sizeof(struct tcp_hdr) || ihl + thl > n) return -1;

    size_t seglen = n - ihl;
    /* Контрольная сумма TCP проверяется только у сегмента КАНАЛЬНОГО размера, и это не
     * послабление, а единственно верное поведение.
     *
     * В сырой сокет пакеты приходят ПОСЛЕ сборки GRO: идущие подряд сегменты одного потока ядро
     * склеивает в один, обновляет длину в заголовке IP, но поле суммы TCP оставляет от ПЕРВОГО
     * сегмента — своему стеку оно уже не нужно (skb помечен как проверенный), а нам достаётся
     * заведомо несходящееся число. Проверено на живом сервере: склеенные сегменты 2514 и 2904
     * байта, tcpdump на обоих пишет «cksum 0x... (incorrect)». То есть проверка суммы отвергала
     * КАЖДЫЙ склеенный пакет — а с ним и все записи, которые в нём лежали.
     *
     * Цена была измерена там же: интернет через туннель 0,58 Мбит/с против 33 при выключенном
     * GRO, при нуле потерь на самом канале. Половина на Go суммы не проверяет вовсе и потому этой
     * беды не знала — расхождение реализаций, которое стоило пятидесяти раз по скорости.
     *
     * Сегмент длиннее канального предела не может прийти из сети: его не пронесёт ни один путь с
     * MTU 1500. Значит он собран НАШИМ ЖЕ ядром, и сумма в нём устарела по построению. Проверять
     * её здесь нечем и незачем: целостность обеспечивает тег AEAD (у xsteer) или сам WireGuard
     * (у обфускации), а сумма TCP — только дешёвый предфильтр от чужого мусора на порту. */
    if (seglen + ihl <= OBFS_CSUM_MAX &&
        obfs_tcp_csum(ip->src, ip->dst, pkt + ihl, seglen) != 0) return -1;

    s->saddr = ip->src;
    s->daddr = ip->dst;
    s->sport = ntohs(t->sport);
    s->dport = ntohs(t->dport);
    s->seq = ntohl(t->seq);
    s->ack = ntohl(t->ack);
    s->flags = t->flags;
    s->payload = pkt + ihl + thl;
    s->plen = seglen - thl;
    return 0;
}

/* Обновление ack по принятому сегменту: двигаем только вперёд и без требования
 * строгого порядка — повторов у нас нет, и требовать их семантику значило бы врать
 * самому себе. Сравнение через знаковую разность, иначе переполнение uint32 на
 * четырёх гигабайтах трафика откатило бы ack к началу и conntrack по дороге счёл бы
 * весь поток недействительным. */
uint32_t obfs_next_ack(uint32_t have, uint32_t seq, size_t plen) {
    uint32_t want = seq + (uint32_t)plen;
    return ((int32_t)(want - have) > 0) ? want : have;
}

/* ---- отбор пакетов в ядре --------------------------------------------------
 *
 * Сырой сокет получает КОПИЮ каждого TCP-пакета, доставляемого локально, — и это не
 * мелочь, а главная цена конструкции. На сервере обфускации локально доставляется в том
 * числе всё, что несёт сам туннель: пакет приходит к нам поддельным TCP, мы отдаём его
 * WireGuard, тот расшифровывает — и расшифрованный TCP снова доставляется локально,
 * снова попадая в очередь нашего сокета. Чем быстрее идёт туннель, тем больше мусора мы
 * копируем в userspace, тем чаще переполняется очередь, тем больше НАСТОЯЩИХ сегментов
 * теряется. Обратная связь с положительным знаком: скорость падала на глазах, а
 * /proc/net/raw показывал сотни тысяч drops на сокете, из которого никто не читает.
 *
 * Отбор поэтому делает ядро. Фильтр классический (cBPF), потому что он нужен на сокете
 * и должен работать на musl-роутере без libbpf и без прав на bpf(2).
 *
 * Смещения: у сырого сокета AF_INET данные начинаются с IP-заголовка, поэтому 12 — это
 * адрес источника, а длина заголовка берётся из младшего полубайта нулевого байта
 * (идиома `ldxb 4*([0]&0xf)`), после чего порты лежат по X+0 и X+2. Проверено не по
 * документации, а стендом: при неверном смещении не приходит вообще ничего.
 */
#include <linux/filter.h>

static void raw_filter(int fd, struct sock_filter *code, unsigned short n) {
    struct sock_fprog p;
    p.len = n;
    p.filter = code;
    /* Отказ не смертелен: без фильтра всё работает, просто дороже. Ругаться здесь
     * значило бы пугать там, где деградация измерима и не фатальна. */
    setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &p, sizeof(p));
}

/* Клиент: только наша четвёрка. */
void obfs_filter_quad(int fd, uint32_t server_be, uint16_t sport, uint16_t dport) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD  | BPF_W   | BPF_ABS, 12),                  /* ip saddr */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ntohl(server_be), 0, 6),
        BPF_STMT(BPF_LDX | BPF_B   | BPF_MSH, 0),                   /* X = ihl */
        BPF_STMT(BPF_LD  | BPF_H   | BPF_IND, 0),                   /* tcp sport */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, sport, 0, 3),
        BPF_STMT(BPF_LD  | BPF_H   | BPF_IND, 2),                   /* tcp dport */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, dport, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xFFFFFFFF),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    raw_filter(fd, code, sizeof(code) / sizeof(code[0]));
}

/* Сервер: всё, что адресовано порту обфускации. Клиенты заранее неизвестны, поэтому
 * четвёрку здесь не проверить — но порт отсекает ровно тот мусор, ради которого фильтр
 * и заводится. */
void obfs_filter_port(int fd, uint16_t port) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LDX | BPF_B   | BPF_MSH, 0),
        BPF_STMT(BPF_LD  | BPF_H   | BPF_IND, 2),                   /* tcp dport */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xFFFFFFFF),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    raw_filter(fd, code, sizeof(code) / sizeof(code[0]));
}

/* То же, но с раскладкой по воркерам: сокету достаются только сегменты, у которых младшие
 * биты ПОРТА ИСТОЧНИКА равны id. Так каждый поток получает свою долю соединений, и ни одно
 * соединение не приходит двум потокам — а значит окно приёма, ключи и счётчик nonce остаются
 * личной собственностью потока и не требуют ни одного замка на горячем пути (тот же довод, что
 * записан про очереди TUN в tun.h).
 *
 * Раскладка ИМЕННО по порту источника, а не по адресу: за одним NAT может сидеть вся звезда,
 * и по адресу все соединения достались бы одному потоку. Маска обязана быть степенью двойки
 * минус один: у cBPF нет деления, а «и» с маской — одна инструкция.
 *
 * Порядок проверок — сначала порт назначения (он отбивает основную массу чужого), потом
 * раскладка: ядро исполняет фильтр на каждый локально доставляемый TCP-сегмент, и лишняя
 * работа здесь платится на всём трафике машины, а не только на нашем. */
void obfs_filter_port_shard(int fd, uint16_t port, uint16_t mask, uint16_t id) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LDX | BPF_B   | BPF_MSH, 0),
        BPF_STMT(BPF_LD  | BPF_H   | BPF_IND, 2),                   /* tcp dport */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, port, 0, 4),
        BPF_STMT(BPF_LD  | BPF_H   | BPF_IND, 0),                   /* tcp sport */
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, mask),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, id, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xFFFFFFFF),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    raw_filter(fd, code, sizeof(code) / sizeof(code[0]));
}

/* Сокеты, которые только отправляют: не принимать ничего. Без этого connect()'нутый
 * сокет сессии копил очередь на мегабайт и складывал туда весь встречный поток —
 * именно он и дал 146 тысяч drops на первом же замере под нагрузкой. */
void obfs_filter_none(int fd) {
    struct sock_filter code[] = { BPF_STMT(BPF_RET | BPF_K, 0) };
    raw_filter(fd, code, 1);
}

/* ---- метка сокета наверх (via) ----------------------------------------------
 *
 * Состояние процесса, а не параметр каждого вызова: помощник обслуживает ровно один выход, и
 * метку выхода ему называют при старте. Протаскивать её аргументом через obfs_raw_open значило
 * бы менять сигнатуру у хаба и сервера, которым метка не нужна никогда. Смысл и доводы — в
 * obfs.h у obfs_set_sock_mark. */
static uint32_t g_sock_mark;
static int g_sock_mark_req;

void obfs_set_sock_mark(uint32_t mark, int required) {
    g_sock_mark = mark;
    g_sock_mark_req = mark && required;
}

int obfs_mark_sock(int fd) {
    if (steer_sock_mark(fd, g_sock_mark) == 0) return 0;
    if (!g_sock_mark_req) return 0;
    /* Одна строка на процесс: повторы соединения идут с нарастающей паузой, и журнал из
     * одинаковых строк ничего не прибавил бы к первой. Причина — почти всегда нет
     * CAP_NET_ADMIN у процесса, то есть чинится запуском, а не повтором. */
    static int told;
    int e = errno;
    if (!told) {
        told = 1;
        log_error("via: cannot set mark 0x%08x on the server socket (%s), connection not opened: without the "
                  "mark it would bypass the via output", g_sock_mark, strerror(e));
    }
    errno = e;
    return -1;
}

/* ---- сырой сокет ----------------------------------------------------------- */
/* connect() на сыром сокете ничего не шлёт: он фиксирует получателя и заставляет ядро
 * выбрать маршрут, а с ним и адрес источника — тот самый, который нужен контрольной
 * сумме. Спрашивать адрес у интерфейса нельзя: их несколько, и правильный знает только
 * таблица маршрутизации. */
static int raw_open(uint32_t daddr, uint32_t saddr_want, uint32_t *saddr_out, int client);

/* Сюда приходят только клиенты (обфускатор и xsteer), поэтому метка via ставится здесь, а не в
 * obfs_raw_open_from: у хаба и сервера её нет. */
int obfs_raw_open(uint32_t daddr, uint32_t *saddr_out) {
    return raw_open(daddr, 0, saddr_out, 1);
}

/* saddr_want — адрес, С КОТОРОГО обязаны уходить наши пакеты; 0 означает «выбери сам, ядро».
 *
 * ЗАЧЕМ ЕГО НАЗЫВАТЬ. Хаб отвечает пиру тем адресом, НА КОТОРЫЙ пир написал, а не тем, который
 * ядро выберет для обратного маршрута. У хаба с одним адресом это одно и то же, у многоадресного —
 * нет, и расхождение ломает туннель МОЛЧА: фильтр на сокете пира пропускает только сегменты с
 * адреса хаба (obfs_filter_quad), и ответ с другого адреса ядро пира отбрасывает ещё до нашего
 * кода. Найдено стендом переезда в реализации на Go (tests/roam.sh): пир, пришедший к тому же хабу
 * другим путём, получал в ответ тишину. */
int obfs_raw_open_from(uint32_t daddr, uint32_t saddr_want, uint32_t *saddr_out) {
    return raw_open(daddr, saddr_want, saddr_out, 0);
}

static int raw_open(uint32_t daddr, uint32_t saddr_want, uint32_t *saddr_out, int client) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (fd < 0) return -1;
    /* Метка via — до connect(): маршрут, устройство и адрес источника выбираются там, и выбирает
     * их ядро уже по метке, то есть по таблице выхода-цели. */
    if (client && obfs_mark_sock(fd) != 0) { close(fd); return -1; }

    /* Не ставим DF: путь с меньшим MTU при ошибке в настройке даст фрагментацию, а не
     * тихую пропажу больших пакетов. */
    int mtu_mode = IP_PMTUDISC_DONT;
    setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &mtu_mode, sizeof(mtu_mode));
    int buf = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf));

    if (saddr_want) {
        /* Отказ здесь НЕ отказ отправки: адрес мог уехать между приёмом сегмента и этой строкой, и
         * тогда лучше ответить с того, который выберет ядро, чем не ответить вовсе. */
        struct sockaddr_in me;
        memset(&me, 0, sizeof(me));
        me.sin_family = AF_INET;
        me.sin_addr.s_addr = saddr_want;
        (void)bind(fd, (struct sockaddr *)&me, sizeof(me));
    }

    struct sockaddr_in to;
    memset(&to, 0, sizeof(to));
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = daddr;
    if (connect(fd, (struct sockaddr *)&to, sizeof(to)) != 0) { close(fd); return -1; }

    struct sockaddr_in me;
    socklen_t ml = sizeof(me);
    if (getsockname(fd, (struct sockaddr *)&me, &ml) != 0) { close(fd); return -1; }
    if (saddr_out) *saddr_out = me.sin_addr.s_addr;

    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return fd;
}

/* ---- правило против RST ядра ----------------------------------------------
 *
 * Ядро видит входящие сегменты (сырой сокет получает КОПИЮ, а не перехватывает их) и,
 * не найдя своего сокета, отвечает RST — то есть рвёт нашу же сессию. Гасим ровно
 * исходящий RST этого потока и только его.
 *
 * Своя таблица, а не `inet steer`: ту `apply` удаляет и создаёт заново при каждом
 * сохранении настроек, и правило исчезало бы вместе с ней. Цепочка на выход — чтобы
 * два выхода не гасили правила друг друга при остановке. */
static char g_chain[64];
static int g_chain_up;

/* Вид в имени цепочки ('o' — обфускатор, 'x' — xsteer): у них одна таблица, но свои
 * цепочки, иначе выход из одного процесса снимал бы правило другого. Таблица общая
 * НАРОЧНО — вторая означала бы вторую строку уборки в init-скрипте, вторую запись в
 * контракте и второй способ забыть одну из них. Имя таблицы историческое: «steer_obfs»
 * теперь про поддельный TCP вообще, а не только про обфускацию WireGuard. */
/* ДЛИНА — НЕ БОЛЬШЕ 31 СИМВОЛА. Ядра до 4.14 (NFT_CHAIN_MAXNAMELEN = 32 вместе с нулём;
 * на стенде tools/vm49 с 4.9 цепочка в 31 символ создаётся, в 32 — отказ) не примут имя
 * длиннее, а это ядро телефона (beryllium, 4.9) и старых роутеров. Имя выхода бывает до 31
 * символа, метка сервера — «srv» с портом, и «o_» с выходом в 30-31 символ цепочки не давало:
 * обфускатор оставался без правила против RST, то есть сессии рвало собственное ядро.
 *
 * Короткое имя остаётся КАК БЫЛО, до символа: по нему экземпляр снимает свою цепочку при
 * выходе, и переименование на уже работающих роутерах оставило бы старую висеть. Длинное —
 * это начало имени и восемь шестнадцатеричных цифр FNV-1a от ПОЛНОГО имени: одно начало не
 * склеивает два выхода, у которых общие первые двадцать символов (у каждого своя цепочка,
 * иначе выход одного снимал бы правило другого — см. выше). */
#define OBFS_CHAIN_MAX 31
static void chain_name(char kind, const char *out, char *dst, size_t n) {
    char full[128];
    size_t k = 0;
    full[k++] = kind; full[k++] = '_';
    for (size_t i = 0; out[i] && k + 1 < sizeof(full); i++) {
        char c = out[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_';
        full[k++] = ok ? c : '_';
    }
    full[k] = '\0';
    if (k > OBFS_CHAIN_MAX) {
        uint32_t h = 2166136261u;
        for (const char *p = out; *p; p++) h = (h ^ (unsigned char)*p) * 16777619u;
        /* 2 + 20 + 1 + 8 = 31. */
        snprintf(full + 22, sizeof(full) - 22, "_%08x", h);
    }
    size_t len = strlen(full);
    if (len >= n) len = n - 1;
    memcpy(dst, full, len);
    dst[len] = '\0';
}

void obfs_guard_down(void) {
    if (!g_chain_up) return;
    const char *del[] = { "nft", "delete", "chain", "inet", "steer_obfs", g_chain, NULL };
    run_quiet(del);
    g_chain_up = 0;
}

static void guard_sig(int sig) {
    obfs_guard_down();
    _exit(128 + sig);
}

/* Возвращает 0, если правило встало. Отказ не смертелен на сервере, где порт может быть
 * закрыт политикой firewall (тогда RST не порождается вовсе), но на клиенте означает,
 * что первую же сессию оборвёт собственное ядро — поэтому вызывающий говорит об этом
 * громко, а не молча продолжает. */
int obfs_guard_up(char kind, const char *label, const char *peer_addr, int port,
                  int is_server) {
    /* Имя цепочки обязано быть РАЗНЫМ у разных экземпляров, и это не аккуратность.
     * Серверные экземпляры звались одинаково («server»), поэтому второй сервер,
     * поднятый на другом порту, при выходе снимал цепочку первого — и тот оставался
     * работать без правила против RST. Снаружи это выглядело как «туннель отвалился
     * сам по себе»: ядро начинало отвечать RST на каждое рукопожатие, клиент рвал
     * сессию, пробовал с нового порта и так по кругу. Проверено на живом сервере,
     * ценой упавшего туннеля. Порт в имени делает экземпляры независимыми. */
    char label_buf[64];
    if (is_server) snprintf(label_buf, sizeof(label_buf), "srv%d", port);
    else snprintf(label_buf, sizeof(label_buf), "%.40s", label);
    chain_name(kind, label_buf, g_chain, sizeof(g_chain));
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%d", port);

    const char *tab[] = { "nft", "add", "table", "inet", "steer_obfs", NULL };
    if (run_quiet(tab) != 0) return -1;
    /* Снять хвост от прошлого падения: процесс мог уйти по SIGKILL, и тогда цепочка
     * осталась, а `add` поверх неё правило задвоил бы. */
    const char *delc[] = { "nft", "delete", "chain", "inet", "steer_obfs", g_chain, NULL };
    run_quiet(delc);
    /* Приоритет raw, а не filter, и это разница между «работает» и «не работает».
     *
     * conntrack смотрит исходящий пакет на приоритете -200, то есть РАНЬШЕ цепочки
     * filter. Пока правило стояло там, RST ядра успевал перевести запись conntrack в
     * состояние CLOSE и лишь потом отбрасывался — а дальше каждый наш сегмент был для
     * conntrack недействительным, и штатное правило fw4 «Prevent NAT leakage»
     * (oifname wan ct state invalid drop) выбрасывало его, возвращая нам EPERM.
     * Симптом был из самых злых: туннель то работает, то теряет большинство пакетов,
     * и виновата якобы обфускация, а не одно число в приоритете цепочки.
     *
     * raw (-300) выполняется раньше conntrack, поэтому RST ядра не доживает даже до
     * учёта: запись остаётся ESTABLISHED, и наши пакеты никого не смущают. */
    const char *addc[] = { "nft", "add", "chain", "inet", "steer_obfs", g_chain,
                           "{ type filter hook output priority raw; policy accept; }",
                           NULL };
    if (run_quiet(addc) != 0) return -1;

    /* Клиент: RST, адресованный серверу обфускации. Сервер: RST, уходящий с нашего
     * порта кому угодно — клиентов много и заранее они неизвестны.
     *
     * Маска `& rst == rst` вместо голого `flags rst` — потому что ядро отвечает на SYN
     * закрытого порта не чистым RST, а RST+ACK, и запись без маски в части версий nft
     * читается как сравнение поля флагов ЦЕЛИКОМ. Тогда правило ловит RST на данные и
     * пропускает ровно тот, который рвёт рукопожатие. Здешний nft вёл себя правильно и
     * без маски, но зависеть от версии в правиле, от которого зависит связь, незачем.
     *
     * `tcp window 0` отделяет RST ЯДРА от НАШЕГО. Ядро шлёт RST на несуществующее
     * соединение всегда с нулевым окном, а мы объявляем 65535 — и нам этот RST нужен:
     * им сервер сообщает клиенту, что сессии больше нет (например, после перезапуска).
     * Без такого различения клиент узнавал бы об этом только по тишине, то есть через
     * минуту, и перезапуск сервера стоил бы минуты простоя туннеля. */
    const char *rule_c[] = { "nft", "add", "rule", "inet", "steer_obfs", g_chain,
                             "ip", "daddr", peer_addr, "tcp", "dport", portbuf,
                             "tcp", "flags", "&", "rst", "==", "rst",
                             "tcp", "window", "0", "counter", "drop", NULL };
    const char *rule_s[] = { "nft", "add", "rule", "inet", "steer_obfs", g_chain,
                             "tcp", "sport", portbuf,
                             "tcp", "flags", "&", "rst", "==", "rst",
                             "tcp", "window", "0", "counter", "drop", NULL };
    if (run_quiet(is_server ? rule_s : rule_c) != 0) return -1;

    g_chain_up = 1;
    atexit(obfs_guard_down);
    signal(SIGTERM, guard_sig);
    signal(SIGINT, guard_sig);
    return 0;
}
