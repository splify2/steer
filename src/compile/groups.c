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

#include "spec.h"
#include "awg.h"
#include "hwid.h"
#include "cli.h"
#include "srs.h"
#include "ctl.h"
#include "groups.h"
#include "nftcompat.h"
#include "daemon.h"

/* Дописать адресный список в группу, растя вектор вдвое. Отказ памяти здесь — это «правила
 * не собрать», поэтому громкий (в struct err, а не в stderr — см. правило 5, раздел 2
 * docs/architecture.md): тихо потерянный список превратил бы узкий канал в широкий. */
static int group_add_file(struct group *g, const char *path, struct err *e) {
    if (g->files_n == g->files_cap) {
        size_t cap = g->files_cap ? g->files_cap * 2 : 8;
        const char **p = realloc(g->files, cap * sizeof(*p));
        if (!p) return err_setf(e, "compile.no_memory", "out of memory building channel groups");
        g->files = p;
        /* Составной набор: сужение каждого файла — параллельно, той же ёмкости. */
        if (g->composite) {
            const struct l4match **q = realloc(g->files_l4, cap * sizeof(*q));
            if (!q) return err_setf(e, "compile.no_memory", "out of memory building channel groups");
            g->files_l4 = q;
        }
        g->files_cap = cap;
    }
    g->files[g->files_n++] = path;
    return 0;
}

static int group_add_srs(struct group *g, const struct srs_psel *ps, struct err *e) {
    if (g->srs_n == g->srs_cap) {
        size_t cap = g->srs_cap ? g->srs_cap * 2 : 4;
        const struct srs_psel **p = realloc(g->srs, cap * sizeof(*p));
        if (!p) return err_setf(e, "compile.no_memory", "out of memory building channel groups");
        g->srs = p;
        g->srs_cap = cap;
    }
    g->srs[g->srs_n++] = ps;
    return 0;
}

void groups_free(struct groups *gr) {
    for (size_t i = 0; i < gr->n; i++) {
        free(gr->g[i].files);
        free(gr->g[i].files_l4);
        free(gr->g[i].srs);
        free(gr->g[i].members);
    }
    gr->n = 0;
    for (size_t i = 0; i < gr->plans_n; i++) srs_plan_free(&gr->plans[i]);
    gr->plans_n = 0;
    /* Сами массивы остаются на повторный разбор (build_groups зовёт groups_free первым и тут же
     * наполняет заново): реаллокаций меньше. Насовсем отдаёт groups_release. */
}

void groups_release(struct groups *gr) {
    groups_free(gr);
    free(gr->g);
    free(gr->plans);
    gr->g = NULL;
    gr->plans = NULL;
    gr->cap = gr->plans_cap = 0;
}

/* Новая обнулённая группа в конце: массив растёт вдвое. NULL — нехватка памяти (err заполнен). */
static struct group *group_new(struct groups *gr, struct err *e) {
    if (gr->n == gr->cap) {
        size_t nc = gr->cap ? gr->cap * 2 : 16;
        struct group *p = realloc(gr->g, nc * sizeof(*p));
        if (!p) { err_setf(e, "compile.no_memory", "out of memory building channel groups"); return NULL; }
        gr->g = p;
        gr->cap = nc;
    }
    struct group *g = &gr->g[gr->n++];
    memset(g, 0, sizeof(*g));
    g->fam = 3;
    return g;
}

static int same_from(const struct spec *sp, const struct spec_rule *c, const struct group *g) {
    const struct spec_client *w = rule_who(sp, c);
    if (w->from_n != g->from_n) return 0;
    for (size_t i = 0; i < w->from_n; i++)
        if (strcmp(w->from[i], g->from[i]) != 0) return 0;
    return 1;
}

/* Built once per run: the first channel of a group fixes its place, so "first match wins"
 * still reads off the spec.
 *
 * ПРОХОДОВ ДВА, И ПЕРВЫЙ — ПРАВИЛА НА УСТРОЙСТВО. Порядок совпадения в цепочке и есть
 * приоритет: правило заканчивается `return`, поэтому побеждает первое совпавшее. Пока
 * порядок читался только со спеки, правило «этот телефон не маршрутизируем» работало ровно
 * до тех пор, пока человек держал его выше глобальных: стоило добавить новое глобальное и
 * поставить его первым — и исключение для телефона перестало действовать, молча.
 *
 * Владелец потребовал обратного: правило на устройство старше глобального ВСЕГДА. Значит
 * приоритет обязан быть свойством правила, а не порядка в списке, — и обеспечивается он
 * здесь, а не просьбой к человеку не переставлять строки.
 *
 * Внутри каждой из двух групп порядок спеки сохраняется: два правила на разные устройства
 * или два глобальных по-прежнему читаются сверху вниз, как и раньше. */
/* Сужения нет — для составной группы: у её элементов оно своё, у правила — никакого. */
static const struct l4match L4_NONE;

static void member_add(struct group *g, const char *name) {
    for (size_t i = 0; i < g->members_n; i++) if (g->members[i] == name) return;
    if (g->members_n == g->members_cap) {
        size_t nc = g->members_cap ? g->members_cap * 2 : 4;
        const char **p = realloc(g->members, nc * sizeof(*p));
        if (!p) return;                 /* список имён — подпись счётчика, потеря не страшна */
        g->members = p;
        g->members_cap = nc;
    }
    g->members[g->members_n++] = name;
}

/* Правило с наборами sing-box: группы — по его раскладке (src/model/srsplan.c). Части раскладки
 * ложатся в группы по тем же правилам слияния, что обычные правила: обычная часть — к группе с
 * тем же выходом, клиентами, режимом и сужением (в том числе к группе обычного правила);
 * составная — к составной с тем же выходом и клиентами; доп. часть — своей группой всегда. */
static int add_srs_channel(const struct spec *sp, struct groups *gr, const struct spec_rule *c,
                           int seg, struct err *e) {
    if (gr->plans_n == gr->plans_cap) {
        size_t nc = gr->plans_cap ? gr->plans_cap * 2 : 8;
        struct srs_plan *np = realloc(gr->plans, nc * sizeof(*np));
        if (!np) return err_setf(e, "compile.no_memory", "out of memory building channel groups");
        gr->plans = np;
        gr->plans_cap = nc;
    }
    struct srs_plan *pl = &gr->plans[gr->plans_n];
    if (srs_plan_rule(sp, c, -1, pl, e) != 0) return -1;
    gr->plans_n++;
    const struct spec_list *l = rule_list(sp, c);
    const char *out = rule_out(sp, c)->name;
    const char (*from)[64] = rule_who(sp, c)->from;
    size_t from_n = rule_who(sp, c)->from_n;
    for (size_t pi = 0; pi < pl->n; pi++) {
        const struct srs_part *p = &pl->p[pi];
        int domains = p->has_dom;
        int composite = p->kind == SP_COMPOSITE;
        /* Сужение части, совпавшее с сужением канала, — указателем на сужение КАНАЛА: имя набора
         * тогда то же, что у канала с proto/ports (group_set_name нумерует сужения каналов). */
        const struct l4match *l4 = composite ? &L4_NONE :
                                   l4match_same(&p->l4, &l->l4) ? &l->l4 : &p->l4;
        struct group *g = NULL;
        if (p->kind != SP_EXTRA)
            for (size_t k = 0; k < gr->n && !g; k++) {
                struct group *h = &gr->g[k];
                if (strcmp(h->out, out) != 0 || h->all || h->extra) continue;
                if (h->seg != seg) continue;
                if (h->composite != composite) continue;
                if (domains && h->domains && h->realip != c->realip) continue;
                if (!same_from(sp, c, h)) continue;
                if (h->famreq != c->family || h->famblk != c->fam_block) continue;
                if (!composite && !l4match_same(h->l4, l4)) continue;
                g = h;
            }
        if (!g) {
            g = group_new(gr, e);
            if (!g) return -1;
            g->out = out;
            g->famreq = c->family;
            g->famblk = c->fam_block;
            g->realip = c->realip;
            g->from = from;
            g->from_n = from_n;
            g->l4 = l4;
            g->composite = composite;
            g->seg = seg;
            if (p->kind == SP_EXTRA) {
                g->extra = p->id;
                g->all = p->all;
                g->xsrc = p->src;
                g->xsrc_n = p->src_n;
                g->xcidr = p->xcidr;
                /* Приложения набора — «кому» этой группы: тем же видом «uid:N», что у канала на
                 * телефон, поэтому правило строит тот же local_who. Имя считается по «кому»
                 * канала: оно и отличает группы, а UID приложений в спеке не записан. */
                if (p->uid_n) {
                    g->from = (const char (*)[64])p->uid;
                    g->from_n = p->uid_n;
                }
                group_set_name_extra(sp, g->name, sizeof(g->name), g->out,
                                     p->all ? "all" : domains ? "dom" : "ip", from, from_n,
                                     c->realip, p->id, seg);
            } else if (composite) {
                group_set_name_mixed(sp, g->name, sizeof(g->name), g->out,
                                     domains ? "dom" : "ip", from, from_n, c->realip, seg);
            } else {
                group_set_name(sp, g->name, sizeof(g->name), g->out, domains ? "dom" : "ip",
                               from, from_n, c->realip, l4, seg);
            }
            set_name_famtag(g->name, sizeof(g->name), rule_famtag(c));
        }
        if (domains) {
            if (!g->domains) g->realip = c->realip;
            g->domains = 1;
        }
        if (p->own) {
            g->dfiles_n += l->domains_n;
            for (size_t f = 0; f < l->prefixes_n; f++) {
                if (group_add_file(g, l->prefixes_files[f], e) != 0) return -1;
                if (g->composite) g->files_l4[g->files_n - 1] = &l->l4;
            }
        }
        for (size_t k = 0; k < p->sel_n; k++)
            if (group_add_srs(g, &p->sel[k], e) != 0) return -1;
        member_add(g, c->name);
    }
    return 0;
}

int build_groups(const struct spec *sp, struct groups *gr, struct err *e) {
    /* Прежние векторы файлов не теряются: повторный разбор в том же значении их отдаёт. */
    groups_free(gr);
    /* Части групп — по порядку правил (rule_segs, model/parse.c): правило не сливается с группой,
     * если между ними стоит правило другого действия, способное забрать те же пакеты. */
    int *segs = rule_segs(sp);
    if (!segs) return err_setf(e, "compile.no_memory", "out of memory building channel groups");
    for (int pass = 0; pass < 2; pass++)
    for (size_t i = 0; i < sp->rule_n; i++) {
        const struct spec_rule *c = &sp->rule[i];
        const struct spec_list *l = rule_list(sp, c);
        const char *out = rule_out(sp, c)->name;
        /* Первый проход берёт только правила на устройство, второй — только остальные. */
        if ((pass == 0) != (c->dev_scope != 0)) continue;
        /* Выключенное правило не превращается ни в набор, ни в правило — то есть его нет в
         * ядре так же, как если бы его не было в спеке. Именно этого от выключателя и ждут:
         * «выключено» обязано значить «не действует», а не «действует тише». */
        if (c->disabled) continue;
        /* Канал с наборами sing-box — по своей раскладке (у набора бывает своё сужение у каждой
         * клаузы, свои условия и исключения). Канал без них — ровно как раньше, до байта. */
        int seg = segs[i];
        if (l->srs_n) {
            if (add_srs_channel(sp, gr, c, seg, e) != 0) { free(segs); return -1; }
            continue;
        }
        int domains = l->domains_n > 0;
        /* Правило, забирающее ВЕСЬ трафик: у него нет набора вовсе. */
        int all = l->all;
        size_t k = 0;
        for (; k < gr->n; k++) {
            struct group *g = &gr->g[k];
            if (strcmp(g->out, out) != 0) continue;
            /* Составные и доп. группы — только каналов с наборами (add_srs_channel). */
            if (g->composite || g->extra) continue;
            /* «Весь трафик» и «трафик из списка» — РАЗНЫЕ группы, даже когда выход и
             * клиенты совпадают. Слияние их было молчаливой потерей: правило группы
             * получало имя _ip и начинало проверять набор, то есть канал «весь трафик
             * этой сети в туннель» превращался в «только адреса из списка», и об этом не
             * сообщалось ни отказом, ни в status, ни в diag. */
            if (g->all != all) continue;
            /* Другая часть — другая группа: между ними правило с другим действием (rule_segs). */
            if (g->seg != seg) continue;
            /* Вид больше НЕ разделяет группы: адресное и доменное правило одного сервиса,
             * ведущие в один outbound для одних клиентов, — это одно правило и один набор.
             * Разделение по виду было следствием запрета смешивать, а не требованием ядра. */
            if (domains && g->domains && g->realip != c->realip) continue;
            if (!same_from(sp, c, g)) continue;
            /* Политика семейства IP — тоже ключ: «только IPv4» и «оба» — разные половины набора и
             * разные правила (R-154), слить их значило бы дать одним клиентам политику других. */
            if (g->famreq != c->family || g->famblk != c->fam_block) continue;
            /* СУЖЕНИЕ ПО ПРОТОКОЛУ И ПОРТАМ РАЗДЕЛЯЕТ ГРУППЫ так же, как выход и клиенты.
             *
             * Слить их было бы молчаливой потерей смысла в обе стороны сразу: набор у группы
             * один, правило одно, и ограничение либо распространилось бы на чужие адреса
             * (сузили то, чего человек не просил), либо пропало бы вовсе — а «пропало»
             * означает весь TCP к Cloudflare в туннель, потому что канал Discord это
             * 104.16.0.0/12 плюс udp 50000-65535. Об этом не сообщил бы ни отказ, ни status,
             * ни diag: правила выглядят применёнными. Та же болезнь, от которой выше
             * разделены группы `all` и списочные. */
            if (!l4match_same(g->l4, &l->l4)) continue;
            break;
        }
        if (k == gr->n) {
            struct group *g = group_new(gr, e);
            if (!g) { free(segs); return -1; }
            g->out = out;
            g->seg = seg;
            g->famreq = c->family;
            g->famblk = c->fam_block;
            g->domains = 0;
            g->all = all;
            g->realip = c->realip;
            g->from = rule_who(sp, c)->from;
            g->from_n = rule_who(sp, c)->from_n;
            g->l4 = &l->l4;
            /* Имя ставим предварительно, окончательное — ниже: домены могут прийти вторым
             * правилом, и тогда набор обязан называться _dom, иначе резолвер его не найдёт
             * (он вычисляет имя сам, той же функцией group_set_name). */
            group_set_name(sp, g->name, sizeof(g->name), g->out, all ? "all" : domains ? "dom" : "ip",
                           g->from, g->from_n, g->realip, g->l4, g->seg);
            set_name_famtag(g->name, sizeof(g->name), fam_tag_of(g->famreq, g->famblk));
        }
        struct group *g = &gr->g[k];
        /* Домены только помечаем: их файлы читает резолвер. Режим берём у первого доменного
         * правила в группе — у адресного его нет вовсе, и брать оттуда нечего. */
        if (domains) {
            if (!g->domains) g->realip = c->realip;
            g->domains = 1;
            g->dfiles_n += l->domains_n;
        }
        for (size_t f = 0; f < l->prefixes_n; f++)
            if (group_add_file(g, l->prefixes_files[f], e) != 0) { free(segs); return -1; }
        member_add(g, c->name);
    }
    free(segs);
    /* Окончательные имена. Группа с доменами — всегда _dom, потому что имя набора резолвер
     * вычисляет тем же правилом и по-другому его не найдёт. Группы `any` не трогаем: у них
     * набора нет вовсе. */
    for (size_t i = 0; i < gr->n; i++) {
        struct group *g = &gr->g[i];
        /* Половины по политике семейства (R-154) — у каждой группы, и у «весь трафик» тоже: ей
         * нужно знать, оставлять ли правилу IPv4 или IPv6 и отвергать ли IPv6 клиентов. Тем же
         * решением, что у резолвера (dom6_ok). */
        {
            const struct output *fo = out_by_name(sp, g->out);
            int v6 = fo && dom6_ok(sp, fo, g->from, g->from_n);
            struct spec_rule fr = { .family = g->famreq, .fam_block = g->famblk };
            g->fam = rule_fam_eff(&fr, v6, &g->blocked);
        }
        if (!g->files_n && !g->srs_n && !g->domains) continue;
        /* Доп. группа названа при заведении — её «кому» бывает UID приложений, а имя считается
         * по «кому» канала; дописываться в неё некому. */
        if (g->extra) continue;
        if (g->composite)
            group_set_name_mixed(sp, g->name, sizeof(g->name), g->out, g->domains ? "dom" : "ip",
                                 g->from, g->from_n, g->realip, g->seg);
        else
            group_set_name(sp, g->name, sizeof(g->name), g->out, g->domains ? "dom" : "ip",
                           g->from, g->from_n, g->realip, g->l4, g->seg);
        set_name_famtag(g->name, sizeof(g->name), fam_tag_of(g->famreq, g->famblk));
        /* Половина IPv6 доменной группы — тем же решением, что у резолвера (dom6_ok): он
         * кладёт адреса в «<имя>6», только если у группы есть набор и правило IPv6. */
        const struct output *o = out_by_name(sp, g->out);
        g->dom6 = g->domains && o && (g->fam & 2) && dom6_ok(sp, o, g->from, g->from_n);
    }
    /* Страховка, а не проверка входа: имя обязано быть уникальным по построению, и если
     * оно всё-таки повторилось — значит различитель не различил (например, два имени
     * выхода совпали после обрезки до 18 символов). Молчать здесь нельзя: именно молчание
     * и было прежней бедой — ядро сливает одноимённые наборы, и трафик уходит не туда без
     * единой строки. Лучше громкий отказ применить спеку, чем тихая ошибка маршрутизации. */
    for (size_t i = 0; i < gr->n; i++)
        for (size_t k = i + 1; k < gr->n; k++)
            if (!strcmp(gr->g[i].name, gr->g[k].name))
                return err_setf(e, "compile.group_name_twice", "два разных набора каналов получили одно имя %s — "
                    "укоротите или разведите имена выходов", gr->g[i].name);
    return 0;
}

int has_domains(const struct groups *gr) {
    for (size_t i = 0; i < gr->n; i++) if (gr->g[i].domains) return 1;
    return 0;
}

int has_fakeip(const struct groups *gr) {
    for (size_t i = 0; i < gr->n; i++)
        if (gr->g[i].domains && !gr->g[i].realip) return 1;
    return 0;
}

int has_fakeip6(const struct groups *gr) {
    for (size_t i = 0; i < gr->n; i++)
        if (gr->g[i].dom6 && !gr->g[i].realip) return 1;
    return 0;
}

/* Адрес это или MAC. Различаем по двоеточию: у IPv4 его нет, у MAC их пять.
 *
 * Зачем MAC вообще. «Только этот телевизор» — обычная просьба, а адрес у него меняется: DHCP
 * выдаёт другой после перезагрузки, и правило начинает касаться не того устройства. MAC
 * привязан к железу и живёт, пока живёт устройство.
 *
 * Чего он НЕ умеет: MAC виден только у соседа по L2. За вторым роутером или повторителем в
 * пакете будет MAC этого роутера, а не устройства, и правило накроет всех, кто за ним. Это
 * свойство сети, а не наша недоделка, но сказать об этом обязаны — в интерфейсе есть подсказка. */
/* С 1.9 в «кому» бывают и адреса IPv6, у которых тоже двоеточия (пять — у «a::b:c:d:e»): форма
 * MAC проверяется по группам, одним определением с разбором спеки (spec_is_mac в parse.c). */
int is_mac(const char *s) {
    return spec_is_mac(s);
}


/* Группа каналов на сам телефон, а не на клиентов раздачи (см. from_is_local в spec.h).
 * Смешанных групп не бывает: спека отвергает «кому» из себя и клиентов сразу. */
int group_is_local(const struct group *g) {
    return g->from_n && from_is_local(g->from[0]);
}

int has_local(const struct groups *gr) {
    for (size_t i = 0; i < gr->n; i++) if (group_is_local(&gr->g[i])) return 1;
    return 0;
}

/* Есть ли доменный канал на сам телефон. Тогда DNS приложений заворачивается к резолверу —
 * см. nft_emit_output_dns в generate.c. */
int has_local_domains(const struct groups *gr) {
    for (size_t i = 0; i < gr->n; i++)
        if (group_is_local(&gr->g[i]) && gr->g[i].domains) return 1;
    return 0;
}

/* Есть ли в спеке туннель через via — тогда его сокет несёт STEER_TUNNEL_BIT, и заворот DNS
 * обязан его пропускать (см. local_dns_redirect в generate.c). */
int has_via(const struct spec *sp) {
    for (size_t i = 0; i < sp->out_n; i++) if (sp->out[i].over[0]) return 1;
    return 0;
}

/* Похожа ли строка на адрес или префикс IPv4. Только форма, без проверки диапазонов:
 * нам надо отличить «1.2.3.0/24» от «amazon.com», а не проверять корректность маски —
 * второе сделает nft, и его сообщение об одном плохом элементе понятно. */
/* Одна половина: «A.B.C.D» или «A.B.C.D/N». Точную проверку значений делает nft — здесь
 * различается ФОРМА, чтобы отделить адресный список от доменного. */
/* Прочитать список и посчитать, сколько строк в нём НЕ адреса.
 *
 * Отдельным проходом, до генерации: сообщение об ошибке должно появиться раньше, чем
 * мы начнём собирать набор, и раньше, чем что-либо будет применено. */
/* Испорченные адреса (по форме адрес, но негодный — parse.c, «что такое строка списка») входят в
 * bad и считаются ещё и отдельно, со своей первой строкой: о них говорится иначе, чем об именах. */
struct list_broken { size_t n, line; char sample[104]; };

static int count_list(const char *path, size_t *total, size_t *bad, size_t *v6,
                      char *first_bad, size_t first_bad_n, size_t *first_bad_line,
                      struct list_broken *br, struct err *e) {
    FILE *in = fopen(path, "r");
    /* Отказ здесь — почти всегда гонка: readability уже проверена вызывающим мгновением
     * раньше (см. check_address_lists), и попасть сюда можно только если список исчез
     * между той проверкой и этим чтением. Редкость причины не повод оставить die() — правило
     * 5 касается любого пути, даже маловероятного. */
    if (!in) return err_setf(e, "compile.list_unreadable", "%s: cannot read a channel's list", path);
    char line[512];
    size_t lineno = 0;
    *total = *bad = *v6 = 0;
    memset(br, 0, sizeof(*br));
    if (first_bad_n) first_bad[0] = '\0';
    while (fgets(line, sizeof(line), in)) {
        lineno++;
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#' || *p == ';') continue;
        (*total)++;
        /* Строка IPv6 — адрес, но другого набора (парного «<имя>6»): считается отдельно. */
        int fam = spec_line_family(p);
        if (fam == 6) (*v6)++;
        if (fam) continue;
        if (spec_line_is_addr(p)) {
            if (!br->n++) {
                snprintf(br->sample, sizeof(br->sample), "%.100s", p);
                br->line = lineno;
            }
            (*bad)++;
            continue;
        }
        if (!(*bad)++ && first_bad_n) {
            /* Точность в формате, а не только размер буфера: строка из файла бывает
             * длиннее образца, и обрезать её надо явно, а не «как получится». */
            snprintf(first_bad, first_bad_n, "%.100s", p);
            if (first_bad_line) *first_bad_line = lineno;
        }
    }
    fclose(in);
    return 0;
}

/* Проверить списки адресных каналов ДО того, как что-то применится.
 *
 * Зачем это здесь, а не «пусть nft разберётся». nft разбирается плохо: один доменный
 * список, подключённый как адресный, даёт «syntax error, unexpected string» с указанием
 * на середину строки в восемь тысяч символов — и отвергает НАБОР ЦЕЛИКОМ, то есть вся
 * маршрутизация остаётся на прежних правилах, а человек видит, что его выбор не подействовал,
 * без единого намёка на причину. Так и случилось: список «Хостинги и CDN» у издателя лежит
 * в адресных категориях и обещает 5444 подсети, а внутри 250 доменов и ни одного адреса.
 *
 * Поэтому разделяем два случая, и это не педантизм:
 *   весь список не адреса  — это НЕ ТОТ список, отказываемся и говорим, что делать;
 *   несколько строк плохие — это мусор в файле, предупреждаем и пропускаем их, потому что
 *                            ронять канал из 19 тысяч префиксов из-за одной строки хуже. */
int check_address_lists(struct groups *gr, struct err *e) {
    /* Наборы sing-box: что снято при чтении и раскладке — по строке на причину (печатается
     * здесь, в apply, а не в build_groups: status и explain строят группы на каждый опрос). */
    for (size_t i = 0; i < gr->plans_n; i++) {
        const char *w = gr->plans[i].warn;
        while (*w) {
            size_t n = strcspn(w, "\n");
            fprintf(stderr, LOG_W "%.*s\n", (int)n, w);
            w += n;
            if (*w == '\n') w++;
        }
    }
    for (size_t i = 0; i < gr->n; i++) {
        struct group *g = &gr->g[i];
        g->srs_addrs = g->srs_addrs6 = 0;
        for (size_t k = 0; k < g->srs_n; k++) {
            const struct srs_psel *ps = g->srs[k];
            for (size_t c = 0; c < ps->ncl; c++)
                if (ps->sel[c >> 3] & (1u << (c & 7))) {
                    const struct srs_clause *cl = srs_clause(ps->set, c);
                    if (cl->kind != SRS_C_CIDR) continue;
                    g->srs_addrs += cl->n_v4;
                    /* Доп. группе набор IPv6 не положен (её условия есть только для IPv4). */
                    if (!g->extra) g->srs_addrs6 += cl->n_v6;
                }
        }
    }
    for (size_t i = 0; i < gr->n; i++) {
        struct group *g = &gr->g[i];
        /* Непрочитанный файл выбрасывается из группы ЗДЕСЬ, до подсчёта и до генерации:
         * дальше по коду его отсутствие уже не отличить от «списка не было», а разница
         * важна — про пропажу надо сказать. Причина почти всегда одна: обновление образа
         * сохранило спеку (она в keep.d) и не сохранило каталог списков — он там не
         * объявлен намеренно, это решение владельца (splicicd#6). */
        size_t kept = 0;
        for (size_t k = 0; k < g->files_n; k++) {
            FILE *probe = fopen(g->files[k], "r");
            if (probe) {
                fclose(probe);
                /* Сужение принадлежит файлу и перемещается вместе с ним. */
                g->files[kept] = g->files[k];
                if (g->composite) g->files_l4[kept] = g->files_l4[k];
                kept++;
                continue;
            }
            fprintf(stderr, LOG_W "%s: список канала не читается (%s) — его адреса в набор "
                            "не попадут\n", g->files[k], strerror(errno));
        }
        g->files_n = kept;
        if (!g->files_n && !g->srs_n && !g->domains && !g->all) {
            /* Ни одного читаемого адресного списка, доменов нет. Канал остаётся пустым —
             * почему именно так, сказано у поля `emptied`. */
            g->emptied = 1;
            fprintf(stderr, LOG_W "канал «%s»: ни один из его списков не читается — правило "
                            "остаётся, но не совпадает ни с чем\n",
                    g->members_n ? g->members[0] : g->name);
        }
        /* Раньше здесь стоял пропуск доменных групп целиком. Теперь у группы могут быть и
         * адресные файлы: пропускать её значило бы не заметить пустой или сломанный список. */
        for (size_t k = 0; k < g->files_n; k++) {
            size_t total = 0, bad = 0, v6 = 0, bad_line = 0;
            char sample[128];
            struct list_broken br;
            if (count_list(g->files[k], &total, &bad, &v6, sample, sizeof(sample), &bad_line,
                           &br, e) != 0)
                return -1;
            g->addrs += total - bad - v6;
            g->addrs6 += v6;
            /* Испорченные адреса — одной строкой на список, и набор собирается без них: раньше
             * такая строка уходила в текст набора, и nft отвергал его целиком. Дальше список
             * судится по остальным строкам. */
            if (br.n) {
                fprintf(stderr, LOG_W "%s: испорченных адресных строк %zu из %zu, пропускаю их "
                                "(первая — %zu: «%s»)\n",
                        g->files[k], br.n, total, br.line, br.sample);
                total -= br.n;
                bad -= br.n;
                if (!total) continue;
            }
            if (!total) {
                fprintf(stderr, LOG_W "%s: список пуст — канал «%s» ничего не поймает\n",
                        g->files[k], g->members_n ? g->members[0] : g->name);
                continue;
            }
            /* РАНЬШЕ ЗДЕСЬ БЫЛ ОТКАЗ, и он был прав. Список без единого адреса,
             * подключённый адресным ключом, означал канал, который не поймает ничего:
             * компилятор брал из файла только адреса, а доменные строки не брал никто.
             * Отказ с указанием файла и первой строки был единственным способом это
             * назвать — nft на таком списке отвергает НАБОР ЦЕЛИКОМ с указанием на
             * середину строки в восемь тысяч символов.
             *
             * С гибридными списками это перестало быть ошибкой: доменные строки из этого
             * же файла теперь берёт резолвер (load_rules_into в dnsd/rules.c), и список из одних
             * имён просто работает — как доменный. Тот самый список «Хостинги и CDN» у
             * издателя, из-за которого отказ и появился (лежит в адресных категориях,
             * внутри 250 имён и ни одного адреса), заработал сам собой.
             *
             * Строка всё равно печатается, и с уровнем: канал, у которого в наборе нет ни
             * одного адреса, — это законное, но НЕОЖИДАННОЕ состояние, и человек, который
             * выбирал «подсети», должен узнать, что получил маршрутизацию по именам. */
            if (bad == total) {
                char who[128];
                if (g->members_n > 1)
                    snprintf(who, sizeof(who), "%.60s (и ещё %zu в том же наборе)",
                             g->members[0], g->members_n - 1);
                else
                    snprintf(who, sizeof(who), "%.60s",
                             g->members_n ? g->members[0] : g->name);
                /* По именам канал работает, только когда у его группы есть доменный набор,
                 * то есть рядом стоит канал с доменными списками того же выхода, тех же
                 * клиентов и того же сужения (build_groups; резолвер повторяет это же
                 * решение в dch_join_domain_group). Без такого соседа имена из файла не
                 * берёт никто, и обещать «будет работать» значило бы соврать. */
                if (g->domains)
                    fprintf(stderr, LOG_W "%s: адресов нет вовсе, только имена (%zu) — канал "
                                    "«%s» будет работать по именам через резолвер. Первая "
                                    "строка: «%s»\n",
                            g->files[k], total, who, sample);
                else
                    fprintf(stderr, LOG_W "%s: адресов нет вовсе, только имена (%zu) — канал "
                                    "«%s» ничего не поймает: имена резолвер берёт у каналов с "
                                    "доменными списками, а у этого их нет. Подключите файл "
                                    "доменным списком (domains_files). Первая строка: «%s»\n",
                            g->files[k], total, who, sample);
                continue;
            }
            if (bad)
                fprintf(stderr, LOG_W "%s: строк не-адресов %zu из %zu, пропускаю их "
                                "(первая — %zu: «%s»)\n",
                        g->files[k], bad, total, bad_line, sample);
        }
    }
    return 0;
}

