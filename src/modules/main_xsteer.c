/* Программа плагина xsteer (plugins/xsteer/plugin.json): помощник выхода `xsteer` (клиент звезды),
 * хук check, приглашения и команды управления профилями обеих версий.
 * С ядром — только через API (src/plugkit). Без {conf} `xsteer --config --device` поднимает клиент
 * на готовом устройстве (режим netifd), спеки не касаясь. */
#include <stdio.h>
#include <dirent.h>
#include <sys/stat.h>
#include "platform.h"
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "xsservice.h"
#include "xspath.h"
#include <string.h>

#include "plugkit.h"
#include "xscmd.h"
#include "xshook.h"
#include "xsinvite.h"
#include "xsremote.h"
#include "wipe.h"

static int r_bootstrap(const struct pk_args *a) {
    char link[XS_INVITE_MAX+2];
    if (!fgets(link,sizeof link,stdin)) return 1;
    link[strcspn(link,"\r\n")]=0;
    int rc=xs_bootstrap(link,a->pos[0]);
    steer_wipe(link,sizeof link);
    return rc;
}


static int r_run(const struct pk_args *a) {
    int st = pk_has(a, "stream"), nst = pk_has(a, "no-stream");
    const char *sp = pk_opt(a, "stream-port");
    if (nst && (st || sp))
        pk_fail("флаги --no-stream и %s противоречат друг другу — оставьте один", st ? "--stream" : "--stream-port");
    int port = (int)pk_opt_long(a, "stream-port", 0, 1, 65535);
    return cmd_xsteer(a->out, pk_opt(a, "config"), pk_opt(a, "device"), st || sp ? 1 : nst ? -1 : 0, port);
}
static int r_peers(const struct pk_args *a) {
    if (!a->out) pk_fail("xsteer-peers: нужен --conf — файл настройки выхода (команду зовёт ядро: steer xsteer-peers <выход>)");
    return cmd_xsteer_peers(a->out, pk_opt(a, "config"));
}
static int r_key(const struct pk_args *a) { (void)a; return cmd_xsteer_key(); }
static int r_check(const struct pk_args *a) { return cmd_xsteer_check(pk_opt(a, "config")); }
static int r_link(const struct pk_args *a) {
    return cmd_xsteer_link(a->npos ? a->pos[0] : pk_opt(a, "config"), pk_opt(a, "name"));
}

static int r_lossless(const struct pk_args *a) {
    return cmd_xsteer_lossless(a->pos[0], (int)pk_opt_long(a, "port", 5355, 1, 65535));
}
static int r_dns(const struct pk_args *a) {
    return cmd_xsteer_dns(a->pos[0], (int)pk_opt_long(a, "port", 5354, 1, 65535));
}
static int r_enroll(const struct pk_args *a) {
    long wait=pk_opt_long(a,"wait",0,0,86400);
    uint64_t end=xp_us()+(uint64_t)wait*1000000;
    for (;;) {
        int rc=cmd_xsteer_service(a->pos[0],NULL,a->pos[1],0);
        if (rc!=2 || xp_us()+5000000>end) return rc;
        sleep(5);
    }
}
static int r_down(const struct pk_args *a) { return cmd_xsteer_down(a->pos[0],a->pos[1],a->pos[2]); }
static int r_probe(const struct pk_args *a) { return cmd_xsteer_probe(a->pos[0]); }

/* Один профиль может использоваться несколькими выходами. Связываем
 * снимки по отпечатку устройства, даже если изменился ключ выхода. */
static void status_dir(const char *dir,const char *device,int *comma) {
    DIR *d=opendir(dir);
    if (!d) return;
    struct dirent *e;
    while ((e=readdir(d))) {
        const char *name=e->d_name;
        size_t n=strlen(name);
        if (n<6 || strcmp(name+n-5,".json") ||
            (strncmp(name,"xsteer-",7) && (n<13 || strcmp(name+n-12,".status.json")))) continue;
        char path[4352],err[128];
        if (snprintf(path,sizeof path,"%s/%s",dir,name)>=(int)sizeof path) continue;
        struct stat st;
        if (lstat(path,&st) || !S_ISREG(st.st_mode) || st.st_size>65536) continue;
        struct pkj *j=pkj_load(path,err,sizeof err);
        if (!j) continue;
        const char *id=pkj_str(pkj_get(j,"device_id"));
        const char *out=pkj_str(pkj_get(j,"out"));
        const char *why=pkj_str(pkj_get(j,"last_switch_reason"));
        int pinned=0,up=0;
        const char *end=out;
        if (end) while ((unsigned char)*end>=32 && *end!='"' && *end!='\\') end++;
        if (id && !strcmp(id,device) && out && *out && !*end && why &&
            strspn(why,"abcdefghijklmnopqrstuvwxyz")==strlen(why) &&
            !pkj_bool(pkj_get(j,"pinned"),&pinned) && !pkj_bool(pkj_get(j,"up"),&up)) {
            printf("%s{\"out\":\"%s\",\"up\":%s,\"pinned\":%s,\"last_switch_reason\":\"%s\"}",
                   *comma ? "," : "",out,up ? "true" : "false",pinned ? "true" : "false",why);
            *comma=1;
        }
        pkj_free(j);
    }
    closedir(d);
}

static int show_profile(const struct pk_args *a, int nodes) {
    struct xs_conf c;
    struct xs_secrets sec={0};
    char err[256];
    int rc=1;
    if (xs_conf_load(a->pos[0],XS_ROLE_SPOKE,&c,&sec,err,sizeof err)) {
        fprintf(stderr,"%s\n",err);
    } else if (a->npos==3) {
        if (xs_select_node(&c,a->pos[1]) || xs_save_settings(&c,&sec,a->pos[2]))
            fprintf(stderr,"проверьте ноду, транспорт и путь нового файла\n");
        else rc=0;
    } else if (nodes) {
        struct xp_list *l=malloc(sizeof *l);
        if (l && !xp_verify(l,c.nodes,c.nodes_n,&c.trust,(uint64_t)time(NULL))) {
            for (unsigned i=0;i<l->count;i++) {
                const struct xp_node *v=l->node+i;
                printf("%c\t%s\t%s\t%s\t%s%s\t%u\t%u\n",memcmp(c.peer->pub,v->key,32)?' ':'*',
                       v->name,v->country,v->display,(v->modes&1)?"tcp ":"",(v->modes&2)?"quic":"",
                       v->load,v->rtt);
            }
            rc=0;
        } else fprintf(stderr,"нет действительного подписанного каталога\n");
        free(l);
    } else {
        printf("{\"protocol\":%d,\"transport\":\"%s\"",c.trust.enabled?2:1,c.transport);
        xs_identity_json(stdout,&c);
        const uint8_t *leaf=xs_leaf(&c.trust,NULL);
        if (leaf) {
            char device[12],dir[4096];
            int comma=0;
            xs_key_fp(leaf+32,device);
            fputs(",\"outputs\":[",stdout);
            status_dir(steer_state_dir(),device,&comma);
            snprintf(dir,sizeof dir,"%s/plugin/xsteer",steer_state_dir());
            status_dir(dir,device,&comma);
            fputc(']',stdout);
        }
        puts("}");
        rc=0;
    }
    xs_conf_wipe(&sec);
    return rc;
}
static int r_status(const struct pk_args *a) { return show_profile(a,0); }
static int r_nodes(const struct pk_args *a) { return show_profile(a,1); }
static int r_revocations(const struct pk_args *a) { return cmd_xsteer_service(a->pos[0], NULL, a->pos[1], 1); }
static int r_fetch(const struct pk_args *a) { return cmd_xsteer_service(a->pos[0], a->pos[1], a->pos[2], 0); }
static int r_hook(const struct pk_args *a) { (void)a; return xs_check_hook(); }
static int r_remote(const struct pk_args *a) {
    const char *dir = pk_opt(a, "dir"), *run = pk_opt(a, "run"), *helper = pk_opt(a, "exec");
    return cmd_xsteer_remote(a->pos[0], dir ? dir : "/etc/steer/remote", run ? run : "/var/run/steer-remote",
                             helper ? helper : "/usr/libexec/steer-ui-remote-exec");
}
static int r_remote_key(const struct pk_args *a) { return cmd_xsteer_remote_key(a->npos ? a->pos[0] : "/etc/steer/remote"); }

static const struct pk_cmd CMDS[] = {
    { "xsteer", "[<выход>]", 0, 1, "config: device: stream no-stream stream-port:",
      "поднять клиент xsteer: для выхода по его {conf} или для готового устройства (--config, --device)", 0, r_run },
    { "xsteer-peers", "<выход>", 1, 1, "config:", "узлы звезды выхода и его живое состояние", 0, r_peers },
    { "xsteer-lossless", "ПРОФИЛЬ", 1, 1, "port:", "локальный UDP для xlossless", 0, r_lossless },
    { "xsteer-dns", "ПРОФИЛЬ", 1, 1, "port:", "локальный UDP для xdns", 0, r_dns },
    { "xsteer-bootstrap", "НОВЫЙ", 1, 1, "", "настройка по ссылке xsteer 2 со стандартного ввода", 0, r_bootstrap },
    { "xsteer-enroll", "ПРОФИЛЬ НОВЫЙ", 2, 2, "wait:", "заявка и получение сертификата через xlink", 0, r_enroll },
    { "xsteer-revocations", "ПРОФИЛЬ НОВЫЙ", 2, 2, "", "получить список отзыва через xlink", 0, r_revocations },
    { "xsteer-fetch", "ПРОФИЛЬ SHA256 НОВЫЙ", 3, 3, "", "скачать опубликованный объект через xdown", 0, r_fetch },
    { "xsteer-status", "ПРОФИЛЬ", 1, 1, "", "нода, метка и срок сертификата в JSON", 0, r_status },
    { "xsteer-nodes", "ПРОФИЛЬ", 1, 1, "", "показать каталог нод", 0, r_nodes },
    { "xsteer-select", "ПРОФИЛЬ ИМЯ_ИЛИ_СТРАНА НОВЫЙ", 3, 3, "", "выбрать ноду", 0, r_nodes },
    { "xsteer-probe", "ПРОФИЛЬ", 1, 1, "", "измерить путь через xlink", 0, r_probe },
    { "xsteer-down", "ПРОФИЛЬ SHA256 НОВЫЙ", 3, 3, "", "скачать объект по частям", 0, r_down },
    { "xsteer-key", "", 0, 0, "", "новый ключ клиента", 0, r_key },
    { "xsteer-check", "", 0, 0, "config:", "проверить файл настройки", 0, r_check },
    { "xsteer-link", "[<файл|ссылка|->]", 0, 1, "config: name:", "ссылка на настройку", 0, r_link },
    { "xsteer-remote", "ПРОФИЛЬ", 1, 1, "dir: run: exec:", "удалённый доступ к роутеру через ноду: служебная сессия xlink", 0, r_remote },
    { "xsteer-remote-key", "[КАТАЛОГ]", 0, 1, "", "ключ роутера для удалённого доступа (создать и показать открытый)", 0, r_remote_key },
    { "check", "", 0, 0, "", "хук check вида xsteer", 0, r_hook },
};

PK_PROGRAM("xsteer", CMDS);
