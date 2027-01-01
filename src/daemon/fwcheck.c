#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <time.h>
#include <ifaddrs.h>

#include "spec.h"
#include "awg.h"
#include "hwid.h"
#include "cli.h"
#include "srs.h"
#include "ctl.h"
#include "daemon.h"
#include "kind.h"
#include "nftdump.h"
#include "run.h"

#include "rtnl.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_APPLY

/* steer не меняет чужих зон. masq и masq6 извне — основания НЕ ставить своё
 * правило; действующие правила steer учитываются отдельно только для отчёта. */
/* Is DEVICE named here as a whole token? Substring matching is not good enough in
 * either direction: looking for it quoted missed fw4 entirely (see below), while a
 * bare substring would let "warp" answer for "warp0". */
static int names_device(const char *hay, const char *device) {
    size_t n = strlen(device);
    for (const char *p = strstr(hay, device); p; p = strstr(p + 1, device)) {
        char before = p == hay ? ' ' : p[-1];
        char after = p[n];
        int lb = (before >= 'a' && before <= 'z') || (before >= 'A' && before <= 'Z')
                 || (before >= '0' && before <= '9');
        int la = (after >= 'a' && after <= 'z') || (after >= 'A' && after <= 'Z')
                 || (after >= '0' && after <= '9');
        if (!lb && !la) return 1;
    }
    return 0;
}

/* Имя цепочки — первое слово: и в заголовке (`chain srcnat_vpn {`), и в переходе
 * (`jump srcnat_vpn comment ...`) оно стоит первым и кончается пробелом или скобкой. */
static void chain_token(const char *s, char *out, size_t cap) {
    size_t i = 0;
    while (*s == ' ' || *s == '\t') s++;
    while (i + 1 < cap && s[i] && s[i] != ' ' && s[i] != '\t' && s[i] != '\n'
           && s[i] != '{' && s[i] != ';')
        out[i] = s[i], i++;
    out[i] = 0;
}

/* Зона fw4 по имени её цепочки подмены: fw4 зовёт её srcnat_<зона> (шаблон zone-masq.uc). Не
 * такое имя — цепочка не зоны fw4 (своя таблица человека), и зону не назвать: out пуст. */
static void zone_of_chain(const char *tok, char *out, size_t n) {
    if (!strncmp(tok, "srcnat_", 7) && tok[7]) snprintf(out, n, "%s", tok + 7);
}

/* Имена цепочек, растущий список без повторов: у fw4 на роутере с десятками зон их больше
 * шестнадцати (раньше — таблица на 16, и цепочка сверх неё теряла masquerade выхода). */
struct fwc_chains { char **v; size_t n, cap; };

static void remember_chain(struct fwc_chains *t, const char *name) {
    if (!*name) return;
    for (size_t i = 0; i < t->n; i++)
        if (!strcmp(t->v[i], name)) return;
    if (t->n == t->cap) {
        size_t cap = t->cap ? t->cap * 2 : 16;
        char **g = realloc(t->v, cap * sizeof(*g));
        if (!g) return;
        t->v = g;
        t->cap = cap;
    }
    char *d = strdup(name);
    if (d) t->v[t->n++] = d;
}

static void chains_free(struct fwc_chains *t) {
    for (size_t i = 0; i < t->n; i++) free(t->v[i]);
    free(t->v);
}

/* Два дампа набора правил, у каждого свой кэш на процесс.
 *
 * ТЕКСТ ОТ ЯДРА ПО NETLINK (nl_dump) — для fw_check, то есть для status и diag. status интерфейс
 * опрашивает раз в несколько секунд, и `sh -c nft -t list ruleset` на каждый вызов — два
 * процесса ради одного вопроса (docs/architecture.md, «4а», «Сокет и протокол»). Текст
 * собирает src/lib/nftdump.c в форме `nft -t list ruleset` — ровно в объёме того, что читает
 * fw_check ниже, — и разбор остаётся одним: тем, что закрыт стендом fwmatch на дампах с живого
 * fw4. Стенд же сверяет, что оба текста дают fw_check один ответ на наборе правил в ядре.
 *
 * ТЕКСТ ОТ `nft` (nft_dump) — для предупреждений apply (traceroute_hops, соседи на битах 16-23):
 * им нужны числа масок и `ct state untracked` в той форме, как их печатает nft, а apply и без
 * того работает детьми с `nft -f`. Переводить их на netlink значило бы повторить печать nft
 * целиком ради того, что читается раз на применение.
 *
 * Генератор читает внешний ruleset до загрузки. После успешного `nft -f` apply сбрасывает
 * кэш для отчёта, а демон — перед каждым ответом status/diag (fwcheck_reset_cache).
 *
 * Кэш всегда либо NULL, либо получен malloc'ом: tests/fwmatch.c сбрасывает его между
 * пробами через fwcheck_reset_cache(), изображая свежий процесс на каждую пробу. */
#define FW_LINE_CAP 2048
struct fwidx { const char *dump; size_t *off; size_t n; };

/* Длина куска строки с позиции p — как у dump_line с буфером FW_LINE_CAP. */
static size_t chunk_len(const char *p) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) + 1 : strlen(p);
    return len > FW_LINE_CAP - 1 ? FW_LINE_CAP - 1 : len;
}

static void fwidx_build(struct fwidx *x, const char *dump) {
    x->dump = dump;
    x->off = NULL;
    x->n = 0;
    size_t cap = 0;
    for (const char *p = dump; p && *p; ) {
        size_t len = chunk_len(p);
        if (!strncmp(p, "table ", 6) || memmem(p, len, "chain ", 6) ||
            memmem(p, len, "masquerade", 10) || memmem(p, len, "snat", 4)) {
            if (x->n == cap) {
                size_t nc = cap ? cap * 2 : 256;
                size_t *g = realloc(x->off, nc * sizeof(*g));
                if (!g) { free(x->off); x->off = NULL; x->n = 0; x->dump = NULL; return; }
                x->off = g;
                cap = nc;
            }
            x->off[x->n++] = (size_t)(p - dump);
        }
        p += len;
    }
}

static void fwidx_free(struct fwidx *x) {
    free(x->off);
    memset(x, 0, sizeof(*x));
}

static struct fwidx g_nl_idx;

static char *g_nft_dump, *g_nl_dump;

/* Сброс кэша дампа — единственное, что стенду нужно от него самого, а не через fw_check().
 * Кэши — static (правило юнит-стендов, docs/architecture.md, раздел 4: только то, что
 * пересекает границу файла, выходит из static, и то функцией, а не голым указателем). */
void fwcheck_reset_cache(void) {
    free(g_nft_dump);
    g_nft_dump = NULL;
    free(g_nl_dump);
    g_nl_dump = NULL;
    fwidx_free(&g_nl_idx);
}

static const char *nl_dump(void) {
    if (g_nl_dump) return g_nl_dump;
    g_nl_dump = nfd_ruleset_text();
    /* Ядро не ответило (нет прав, нет nf_tables) — пустой текст, как у nft, которому нечего
     * напечатать: обе проверки тогда честно говорят «не видно». Пустой — тоже в кэш. */
    if (!g_nl_dump) g_nl_dump = calloc(1, 1);
    return g_nl_dump ? g_nl_dump : "";
}

static const char *nft_dump(void) {
    if (g_nft_dump) return g_nft_dump;
    size_t cap = 65536, n = 0;
    char *buf = malloc(cap);
    if (!buf) return ""; /* не кэшируем — следующий вызов попробует снова */
    FILE *f = popen("nft -t list ruleset 2>/dev/null || "
                    "nft list ruleset 2>/dev/null", "r");
    if (!f) { buf[0] = '\0'; return g_nft_dump = buf; }
    for (;;) {
        if (n + 4096 + 1 > cap) {
            char *nb = realloc(buf, cap *= 2);
            if (!nb) break; /* сколько влезло — с тем и работаем */
            buf = nb;
        }
        size_t r = fread(buf + n, 1, 4096, f);
        if (!r) break;
        n += r;
    }
    pclose(f);
    buf[n] = '\0';
    return g_nft_dump = buf;
}

/* Следующая «строка» кэша с семантикой fgets: длинная строка выдаётся кусками
 * по cap-1 — читатели ниже написаны в этих терминах. Возвращает позицию
 * продолжения или NULL в конце. */
static const char *dump_line(const char *p, char *line, size_t cap) {
    if (!p || !*p) return NULL;
    size_t len = 0;
    while (len < cap - 1 && p[len] && p[len] != '\n') len++;
    if (len < cap - 1 && p[len] == '\n') len++;
    memcpy(line, p, len);
    line[len] = '\0';
    return p + len;
}

/* ИНДЕКС ДАМПА — один на дамп, а не проход по всему дампу на каждый выход. status зовёт fw_check
 * на каждый выход с устройством, и прежде каждый вызов перебирал все строки набора правил: при
 * десятках выходов и тысячах правил fw4 это было главной ценой ответа. Строки, которые
 * fw_check_dump читает независимо от устройства, — заголовки таблиц, цепочки, подмена
 * (masquerade/snat) — собираются один раз (их смещения, по кускам dump_line); строки с самим
 * устройством находятся поиском имени по всему дампу (strstr), и разбираются только оба множества
 * по порядку. Ответ тот же, что у полного прохода: состояние разбора (таблица, цепочка) меняют
 * только строки индекса. */
static struct fwcheck fw_check_idx(const struct fwidx *x, const char *device);

struct fwcheck fw_check(const char *device) {
    const char *d = nl_dump();
    if (g_nl_idx.dump != d) {
        fwidx_free(&g_nl_idx);
        fwidx_build(&g_nl_idx, d);
    }
    if (g_nl_idx.dump == d) return fw_check_idx(&g_nl_idx, device);
    return fw_check_dump(d, device);    /* нет памяти под индекс — полным проходом */
}

/* Семейства правила подмены — битами: 1 — IPv4, 2 — IPv6.
 *
 * ПО СЕМЕЙСТВАМ (с 1.10, шаг 8). fw4 пишет masquerade зоны правилом на семейство: `meta nfproto
 * ipv4 masquerade` — это masq зоны, `meta nfproto ipv6 masquerade` — masq6 (шаблон
 * zone-masq.uc). Прежде проверка засчитывала любое такое правило за оба семейства, и выход с одним
 * masq6 получал «NAT есть» для IPv4 (а с одним masq — для IPv6, которого нет). Выход, несущий
 * IPv6, без подмены IPv6 отправляет в туннель адреса клиентов как есть — и ответ не вернётся,
 * если хост их не маршрутизует; ровно это diag и должен называть отдельно.
 *
 * Откуда семейство: слово `nfproto ipv4|ipv6` в правиле (его печатает и nft, и текст от ядра —
 * nftdump.c), иначе адреса в правиле (`ip saddr`, `ip6 daddr` — у nft зависимость от семейства не
 * печатается), иначе семейство таблицы: ip — IPv4, ip6 — IPv6, inet — оба. Правило без семейства в
 * inet (`oifname "wg0" masquerade`, как пишут руками) подменяет оба — так его и считаем. */
static unsigned rule_fams(const char *line, unsigned table_fams) {
    if (strstr(line, "nfproto ipv4")) return 1;
    if (strstr(line, "nfproto ipv6")) return 2;
    if (strstr(line, "ip6 saddr") || strstr(line, "ip6 daddr") || strstr(line, "snat ip6 to"))
        return 2;
    if (strstr(line, "ip saddr") || strstr(line, "ip daddr") || strstr(line, "snat ip to"))
        return 1;
    return table_fams;
}

static unsigned table_fams_of(const char *line) {
    const char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (!strncmp(p, "table ip6 ", 10)) return 2;
    if (!strncmp(p, "table ip ", 9)) return 1;
    return 3;
}

struct fwcheck fw_check_dump(const char *dump, const char *device) {
    struct fwidx x;
    fwidx_build(&x, dump);
    struct fwcheck r = fw_check_idx(&x, device);
    fwidx_free(&x);
    return r;
}

/* Следующая строка с устройством от позиции from: начало её куска (как у dump_line) или NULL. */
static const char *next_dev_chunk(const char *dump, const char *from, const char *device) {
    const char *q = strstr(from, device);
    if (!q) return NULL;
    const char *ls = q;
    while (ls > dump && ls[-1] != '\n') ls--;
    for (;;) {
        size_t len = chunk_len(ls);
        if (q < ls + len) return ls < from ? from : ls;
        ls += len;
    }
}

/* jump ссылается на цепочку только в той же таблице. */
static void finish_table(struct fwcheck *r, struct fwc_chains *dev_chain, struct fwc_chains masq_chain[2]) {
    for (int fam = 0; fam < 2; fam++) {
        int *got = fam ? &r->masq6 : &r->masqueraded;
        for (size_t i = 0; i < dev_chain->n && !*got; i++)
            for (size_t k = 0; k < masq_chain[fam].n; k++)
                if (!strcmp(dev_chain->v[i], masq_chain[fam].v[k])) {
                    *got = 1;
                    if (fam) zone_of_chain(dev_chain->v[i], r->zone6, sizeof(r->zone6));
                    break;
                }
    }
    chains_free(dev_chain);
    chains_free(&masq_chain[0]);
    chains_free(&masq_chain[1]);
    *dev_chain = (struct fwc_chains){0};
    masq_chain[0] = masq_chain[1] = (struct fwc_chains){0};
}

static struct fwcheck fw_check_idx(const struct fwidx *x, const char *device) {
    const char *dump = x->dump;
    struct fwcheck r;
    memset(&r, 0, sizeof(r));
    if (!dump) return r;   /* дампа нет или нет памяти под индекс — «не видно», как у пустого */
    /* Зона может называться не так, как устройство, и тогда оба признака ниже молчат:
     * fw4 пишет имя ЗОНЫ и в имя цепочки (`srcnat_vpn`), и в комментарий правила
     * ("Masquerade IPv4 vpn traffic"), а устройство называет ТОЛЬКО на переходе в эту
     * цепочку: `oifname "warp0" jump srcnat_vpn`. Снято с fw4 25.12: при зоне с именем,
     * отличным от имени устройства, во всём наборе нет ни одной строки, где устройство
     * стояло бы рядом со словом masquerade, — и выход получал «нет masquerade» при
     * включённом masq (splicicd#8). Поэтому цепочка, в которую устройство уходит по oif,
     * засчитывается вместе со своим содержимым. Порядок строк не предполагается: дамп
     * может назвать цепочку и до перехода, и после, поэтому оба множества собираются за
     * один проход и пересекаются в конце. */
    /* Цепочки с подменой — по семейству отдельно (masq_chain[0] — IPv4, [1] — IPv6): у зоны fw4 в
     * одной цепочке srcnat_<зона> бывает одно правило, другое или оба. */
    struct fwc_chains dev_chain = {0}, masq_chain[2] = {{0}, {0}};
    unsigned tfams = 3;
    /* Без содержимого именованных наборов (как у `nft -t`): проверка смотрит на имена
     * устройств в правилах и цепочках, а элементы наборов ей не нужны — при этом их бывают
     * десятки тысяч, и полный дамп на слабом роутере стоил секунды НА КАЖДЫЙ ВЫЗОВ. */
    const char *pos = dump;
    char line[2048];
    char chain[128] = "";
    int in_steer = 0;
    /* Своя таблица — заголовок `table inet <имя> {` с именем ЦЕЛИКОМ. Раньше это был поиск
     * подстроки «table inet steer» в каждой строке: чужая таблица `inet steerbox` (или любая, чьё
     * имя начинается с нашего) считалась своей и пропускалась, и выход с masquerade в ней получал
     * «нет NAT». Строка-образец собиралась snprintf на КАЖДУЮ строку дампа — половина времени
     * fw_check на большом наборе правил fw4. */
    char want[80];
    const int want_n = snprintf(want, sizeof(want), "table inet %s", nft_table());
    const size_t dev_n = strlen(device);
    char quoted[80], oif[96];
    snprintf(quoted, sizeof(quoted), "\"%s\"", device);
    snprintf(oif, sizeof(oif), "oifname %s", quoted);
    size_t ii = 0;
    const char *dv = dev_n ? next_dev_chunk(dump, dump, device) : NULL;
    int dev_more = dv != NULL;   /* искать ли устройство дальше: больше не нашлось — не искать */
    for (;;) {
        /* Следующая по порядку строка — из индекса или с устройством; одна и та же — один раз. */
        const char *xi = ii < x->n ? dump + x->off[ii] : NULL;
        if (!xi && !dv) break;
        if (xi && (!dv || xi <= dv)) {
            pos = xi;
            ii++;
            if (dv == xi) dv = NULL;
        } else {
            pos = dv;
            dv = NULL;
        }
        if (!dv && dev_more) {
            const char *after = pos + chunk_len(pos);
            dv = *after ? next_dev_chunk(dump, after, device) : NULL;
            dev_more = dv != NULL;
        }
        dump_line(pos, line, sizeof(line));
        /* Своя таблица — факт для status, но не masq зоны для следующей генерации. */
        if (!strncmp(line, "table ", 6)) {
            finish_table(&r, &dev_chain, masq_chain);
            chain[0] = 0;
            in_steer = !strncmp(line, want, (size_t)want_n) &&
                       (line[want_n] == ' ' || line[want_n] == '{' || line[want_n] == '\n' ||
                        line[want_n] == '\0');
            tfams = table_fams_of(line);
        }
        const char *c = strstr(line, "chain ");
        if (c) chain_token(c + 6, chain, sizeof(chain));
        if (in_steer) {
            if (dev_n && strstr(line, "masquerade") && strstr(line, oif)) {
                if (!strcmp(chain, "postrouting_nat4")) r.steer4 = 1;
                if (!strcmp(chain, "postrouting_nat6")) r.steer6 = 1;
            }
            continue;
        }

        /* Устройство в строке — один поиск на строку: у большинства строк fw4 его нет, и
         * дальше им проверять нечего, кроме подмены в цепочке, названной устройством. */
        const int dev_here = dev_n && strstr(line, device) && names_device(line, device);
        if (dev_here) r.in_firewall = 1;
        /* NAT меняет план генерации: имя зоны или комментарий не доказывают, что
         * в неё уходит это устройство (wg0 и wg0.1 могут быть в разных зонах). */
        char *comment = strstr(line, " comment ");
        if (comment) *comment = 0;
        const char *out = strstr(line, "oifname ");
        if (!out) out = strstr(line, "oif ");
        const char *match = out ? strchr(out, ' ') + 1 : "";
        const char *key = strstr(match, quoted), *end = strchr(match, '}');
        int matches = dev_n && key && (key == match || (*match == '{' && end && key < end));
        const char *j = strstr(line, "jump ");
        if (j && matches) {
            char t[64];
            chain_token(j + 5, t, sizeof t);
            remember_chain(&dev_chain, t);
        }
        if (strstr(line, "masquerade") || strstr(line, "snat")) {
            unsigned f = rule_fams(line, tfams);
            if (matches) {
                if (f & 1) r.masqueraded = 1;
                if (f & 2) r.masq6 = 1;
            } else if (!out) {
                char t[64];
                chain_token(chain, t, sizeof t);
                for (int k = 0; k < 2; k++)
                    if (f & (1u << k)) remember_chain(&masq_chain[k], t);
            }
        }
    }
    finish_table(&r, &dev_chain, masq_chain);
    return r;
}

/* Только на платформе с fw4 (plat()->fw4) — см. конец cmd_apply. */
void report_traceroute_dep(const struct spec *sp) {
    if (!sp->traceroute_hops) return;
    /* Say the useless case out loud rather than leaving the operator to discover it
     * as a column of asterisks. */
    for (size_t i = 0; i < sp->out_n; i++) {
        if (!out_has_device(&sp->out[i])) continue;
        if (fw_check(sp->out[i].device).masqueraded) {
            log_warn("traceroute_hops will not work for output %s: %s masquerades, ICMP errors arrive at the "
                     "router address and need conntrack to be returned to the client", sp->out[i].name,
                     sp->out[i].device);
            return;
        }
    }
    /* Дамп nft: ищется `ct state untracked … accept` в той форме, как его печатает nft. */
    const char *pos = nft_dump();
    int ok = 0;
    char line[2048];
    while ((pos = dump_line(pos, line, sizeof(line))) != NULL)
        if (strstr(line, "untracked") && strstr(line, "accept")) ok = 1;
    if (!ok)
        log_warn("traceroute_hops is on, but no firewall rule accepts untracked packets, hops will show as "
                 "asterisks; add once in the firewall: accept ct state untracked icmp type time-exceeded towards "
                 "%s", sp->lan_dev[0]);
}

#define FW4_TORRENT_HELPER "/usr/lib/steer/fw4-torrent"

int fw4_offload_available(void) {
    return plat()->fw4 && access("/sbin/fw4", X_OK) == 0;
}

enum fw4_offload_state fw4_offload_status(void) {
    if (!fw4_offload_available()) return FW4_OFFLOAD_ABSENT;
    const char *cmd[] = { FW4_TORRENT_HELPER, "status", NULL };
    switch (run(cmd)) {
    case FW4_OFFLOAD_GUARDED: return FW4_OFFLOAD_GUARDED;
    case FW4_OFFLOAD_ABSENT: return FW4_OFFLOAD_ABSENT;
    case FW4_OFFLOAD_DISABLED: return FW4_OFFLOAD_DISABLED;
    case FW4_OFFLOAD_UNGUARDED: return FW4_OFFLOAD_UNGUARDED;
    default: return FW4_OFFLOAD_ERROR;
    }
}

void fw4_offload_update(int enable) {
    if (!fw4_offload_available()) return;
    /* Ручная сборка без пакетного помощника не ставила include и не должна шуметь без torrent. */
    if (!enable && access(FW4_TORRENT_HELPER, X_OK) != 0) return;
    const char *cmd[] = { FW4_TORRENT_HELPER, enable ? "enable" : "disable", NULL };
    if (run(cmd) != 0)
        log_warn("cannot %s the selective fw4 offload bypass (rule or UCI include); check 'steer diag' and "
                 "uncommitted firewall changes", enable ? "set up" : "remove");
}

#define FASTPATH_HELPER "/usr/lib/steer/fastpath"

/* lan.offload: список устройств — помощнику, таблицу inet steer_fast ведёт он (files/usr/lib/steer/fastpath). */
void fastpath_update(const struct spec *sp) {
    if (!plat()->fw4) return;
    int on = sp && sp->lan_offload;
    if (access(FASTPATH_HELPER, X_OK) != 0) {
        if (on) log_warn("lan.offload is on, but %s is missing", FASTPATH_HELPER);
        return;
    }
    const char *off[] = { FASTPATH_HELPER, "disable", NULL };
    if (!on) {
        if (run(off) != 0) log_warn("cannot remove the fast path of tunnel connections");
        return;
    }
    const char **cmd = calloc(sp->lan_dev_n + sp->out_n + 5, sizeof(*cmd));
    if (!cmd) return;
    size_t n = 0;
    cmd[n++] = FASTPATH_HELPER;
    cmd[n++] = "update";
    cmd[n++] = "-l";
    for (size_t i = 0; i < sp->lan_dev_n; i++) cmd[n++] = sp->lan_dev[i];
    cmd[n++] = "-t";
    for (size_t i = 0; i < sp->out_n; i++)
        if (out_has_device(&sp->out[i]) && sp->out[i].device[0]) cmd[n++] = sp->out[i].device;
    if (run(cmd) != 0) log_warn("cannot set up the fast path of tunnel connections, they work without it");
    free(cmd);
}

/* Наличие flowtable само по себе ничего не включает. Проверка должна стоять
 * перед действием в том же правиле; эквивалентные обходы (jump, исключение IP
 * и т. п.) намеренно не пытаемся доказать по сокращённому дампу. Это текст
 * собственного декодера netlink (nftdump.c), не вывода nft: префикс /1 и AND
 * с константой в ядре представлены одной и той же маской и сравнением. */
int firewall_flow_offload_unguarded(void) {
    const char *pos = nl_dump();
    char line[FW_LINE_CAP];
    while ((pos = dump_line(pos, line, sizeof(line))) != NULL) {
        int quoted = 0, guarded = 0;
        static const char guard[] = "ct mark & 0x80000000 == 0x00000000";
        for (const char *p = line; *p; p++) {
            if (quoted && *p == '\\' && p[1]) { p++; continue; }
            if (*p == '"') quoted = !quoted;
            if (quoted || (p != line && p[-1] != ' ' && p[-1] != '\t')) continue;
            if (!strncmp(p, guard, sizeof(guard) - 1) && p[sizeof(guard) - 1] == ' ')
                guarded = 1;
            if (!guarded && !strncmp(p, "flow offload", 12) &&
                (p[12] == '\0' || p[12] == '\n' || p[12] == ' ')) return 1;
        }
    }
    return 0;
}

/* ЧУЖИЕ ПРАВИЛА НА БИТАХ 16-23 — предупреждение, а не отказ.
 *
 * Поле метки движка — биты 20-27 (STEER_MARK_MASK, контракт). Tailscale и pbr держат свою
 * метку маской 0x00ff0000, то есть битами 16-23, и на битах 20-23 два поля ПЕРЕСЕКАЮТСЯ —
 * подробно у STEER_MARK_MASK в spec.h. Раскладку не меняем: это контракт, и сдвиг поля
 * означал бы новые метки у всех выходов на всех роутерах. Зато говорим, когда соседство
 * действительно есть, — иначе его последствия выглядят как «канал иногда идёт мимо выхода»
 * без единой строки в журнале.
 *
 * Признак — число в выражении с меткой в ЧУЖОЙ таблице: 0x00ff0000 (маска поля 16-23) или
 * 0xff00ffff (она же, дополнением: «стереть биты 16-23»). Так их печатает nft и для
 * Tailscale (снято с роутера: `meta mark set mark and 0xff00ffff xor 0x40000`), и для
 * всякого, кто метит по той же схеме. Разбираются числа, а не строка: ведущие нули nft то
 * печатает, то нет.
 *
 * Не отказ, потому что соседство законно и чаще всего безвредно: Tailscale переписывает
 * метку в хуке forward, то есть ПОСЛЕ решения о маршруте, и ip rule выхода его не замечает;
 * единственный наш читатель метки после forward — очередь модуля DPI — узнаёт выход по
 * метке соединения. Отказ применить спеку на роутере с Tailscale снял бы маршрутизацию у
 * людей, у которых всё работает. Вредные случаи — чужое правило, которое метит ТОТ ЖЕ пакет
 * в prerouting после нас (стирает наши биты — пакет уходит по main, мимо выхода и мимо
 * запрета on_fail=drop), или до нас (мы стираем его биты 20-23 — его политика на этом
 * пакете перестаёт совпадать), — по дампу не отличить, поэтому о них говорится словами.
 *
 * Возвращает, о скольких таблицах сказано: стенд fwmatch проверяет признак на дампах. */
int report_mark_overlap(void) {
    /* Поле целиком выше бита 23 (мини-сборка моста живёт в бите 28) — с масками 16-23 оно не
     * пересекается, и говорить не о чем. */
    if (STEER_MARK_LOBIT > 23) return 0;
    const char *pos = nft_dump();
    char line[2048], table[96] = "";
    struct fwc_chains said = {0};   /* названные таблицы — без предела (прежде — не больше 8) */
    int n_said = 0;
    while ((pos = dump_line(pos, line, sizeof(line))) != NULL) {
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!strncmp(p, "table ", 6)) {
            snprintf(table, sizeof(table), "%s", p + 6);
            char *b = strchr(table, '{');
            if (b) *b = '\0';
            for (size_t k = strlen(table); k && table[k - 1] == ' '; k--) table[k - 1] = '\0';
            continue;
        }
        if (!*table || !strstr(p, "mark")) continue;
        /* Своя таблица — «семейство имя», имя вторым словом. */
        const char *tn = strchr(table, ' ');
        if (tn && !strcmp(tn + 1, nft_table())) continue;
        int hit = 0;
        for (const char *q = p; (q = strstr(q, "0x")) != NULL; q += 2) {
            unsigned long v = strtoul(q, NULL, 16);
            if (v == 0x00ff0000ul || v == 0xff00fffful) { hit = 1; break; }
        }
        if (!hit) continue;
        size_t before = said.n;
        remember_chain(&said, table);
        if (said.n == before) continue;   /* уже названа (или нет памяти) */
        n_said++;
        /* Биты — из базы и ширины поля (STEER_MARK_LOBIT/HIBIT), а не строкой: у сборки под
         * Android поле 22-27, и пересекается оно с 16-23 на двух битах, а не на четырёх. */
        log_warn("table %s marks packets with mask 0x00ff0000 (bits 16-23, as Tailscale and pbr do), steer uses "
                 "bits %d-%d: marks overlap on bits %d-23, a policy of either side may stop working", table,
                 STEER_MARK_LOBIT, STEER_MARK_HIBIT, STEER_MARK_LOBIT);
    }
    chains_free(&said);
    return n_said;
}

struct nat6_net nat6_net_read(const struct spec *sp) {
    struct nat6_net net = { .global = plat()->fw4 && lan_has_global_v6(sp) };
    if (net.global) net.n = rtnl_default_names(AF_INET6, &net.uplinks);
    return net;
}

int nat6_uplink(const struct nat6_net *net, const char *dev) {
    for (int i = 0; i < net->n; i++)
        if (!strcmp(dev, net->uplinks[i])) return 1;
    return 0;
}

/* У interface-члена устройство нередко заводит netifd, а не движок (тогда
 * device_owner его не знает). Ищем член по устройству и во вложенных группах. */
static const struct output *member_for_device(const struct spec *sp, const struct output *o,
                                              const char *dev, int depth) {
    const struct group_cfg *g = out_group(o);
    if (!g || depth > 8) return o;
    for (size_t k = 0; k < g->members_n; k++) {
        /* spec_out: член бывает безымянным (устройство из `devices`), и его номер — не место в out[]. */
        const struct output *m = spec_out(sp, g->members[k]);
        if (m != o && !strcmp(m->device, dev)) return member_for_device(sp, m, dev, depth + 1);
    }
    return o;
}

int out_ipv6_mode_dev(const struct spec *sp, const struct output *o, const char *dev) {
    enum out_ipv6 m = out_ipv6_mode(o);
    if (m != OUT_V6_KIND) return m;
    const struct output *leaf = member_for_device(sp, o, dev, 0);
    m = out_ipv6_mode(leaf);
    if (m != OUT_V6_KIND) return m;
    m = out_ipv6_mode(out_for_device(sp, leaf, dev));
    if (m != OUT_V6_KIND) return m;
    /* У двух interface может быть одно устройство. Явное решение учитывает и build_nat. */
    for (size_t i = 0; i < sp->out_n; i++) {
        const struct output *a = &sp->out[i];
        if (!out_group(a) && !strcmp(dev, a->device) && out_ipv6_mode(a) != OUT_V6_KIND)
            return out_ipv6_mode(a);
    }
    return OUT_V6_KIND;
}

int output_nat6_missing(const struct spec *sp, const struct output *o, struct fwcheck fw,
                        const struct nat6_net *net) {
    const struct output *leaf = out_for_device(sp, member_for_device(sp, o, o->device, 0), o->device);
    return fw.in_firewall && !fw.masq6 && !fw.steer6 && net->global && out_route6(o) &&
           out_route6(leaf) && !out_self_natting(leaf) && strcmp(o->device, "lo") &&
           out_ipv6_mode_dev(sp, o, o->device) == OUT_V6_KIND && !nat6_uplink(net, o->device);
}

/* Только на платформе с fw4. */
void report_output_deps(const struct spec *sp) {
    struct nat6_net net = nat6_net_read(sp);
    for (size_t i = 0; i < sp->out_n; i++) {
        const struct output *o = &sp->out[i];
        if (!out_has_device(o)) continue;
        struct fwcheck c = fw_check(o->device);
        if (!c.in_firewall)
            log_warn("output %s: firewall does not know device %s, replies will be dropped until it is added to "
                     "a zone", o->name, o->device);
        else if (!c.masqueraded && !c.steer4 && !out_self_natting(out_for_device(sp, o, o->device)))
            log_warn("output %s: no masquerade/snat rule for %s, packets may leave with LAN addresses", o->name,
                     o->device);
        if (output_nat6_missing(sp, o, c, &net))
            log_warn("output %s: %s has no IPv6 masquerade%s", o->name, o->device, net.n < 0 ? " (IPv6 uplink "
                     "not found in main)" : "");
    }
    free(net.uplinks);
}
