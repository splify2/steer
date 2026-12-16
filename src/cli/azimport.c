/* Ссылка и .conf только со stdin. Без каталога — просмотр видов.
 * Запись после проверки ВСЕХ контейнеров, без замены чужих файлов.
 * В stdout только фрагмент спеки с путями. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "amnezia.h"
#include "jsonw.h"
#include "wipe.h"

static int save(int dir,const char *name,const struct amnezia_output *o) {
    int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    size_t pos=0;
    while (pos<o->len) {
        ssize_t n=write(fd,o->text+pos,o->len-pos);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) break;
        pos+=n;
    }
    if (close(fd) || pos!=o->len) { unlinkat(dir,name,0); return -1; }
    return 0;
}
int cmd_amnezia_import(const char *dir) {
    char *buf=malloc(AMNEZIA_INPUT_MAX+1);
    struct amnezia_result r;
    char err[256]="ошибка чтения";
    if (!buf) return 1;
    size_t n=fread(buf,1,AMNEZIA_INPUT_MAX+1,stdin);
    int bad=ferror(stdin) || amnezia_import(buf,n,&r,err,sizeof err);
    steer_wipe(buf,n); free(buf);
    if (bad) { fprintf(stderr,"steer[warn] amnezia-import: %s\n",err); return 2; }
    char names[AMNEZIA_MAX_OUTPUTS][40];
    if (dir) {
        if (*dir!='/' || strlen(dir)>210 || strpbrk(dir,"\"\\\r\n\t")) goto fail;
        int fd=open(dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) goto fail;
        for (size_t i=0;i<r.count;i++) {
            snprintf(names[i],sizeof names[i],"amnezia-%zu.%s",i+1,r.output[i].protocol?"sub":"conf");
            if (save(fd,names[i],&r.output[i])) {
                while (i) unlinkat(fd,names[--i],0);
                close(fd);
                goto fail;
            }
        }
        close(fd);
    }
    fputs("{\"outputs\":{",stdout);
    for (size_t i=0;i<r.count;i++) {
        const struct amnezia_output *o=&r.output[i];
        printf("%s\"amnezia-%zu\":{\"kind\":\"%s\"",i?",":"",i+1,o->kind);
        if (o->protocol) printf(",\"protocol\":\"%s\"",o->protocol);
        if (dir) {
            char path[256];
            snprintf(path,sizeof path,"%.210s/%.39s",dir,names[i]);
            printf(",\"%s\":",o->protocol?"subscription":"conf");
            jsonw_str(stdout,path);
        }
        putchar('}');
    }
    puts("}}");
    amnezia_free(&r);
    return fflush(stdout)?1:0;
fail:
    amnezia_free(&r);
    fprintf(stderr,"steer[warn] amnezia-import: нужен абсолютный путь к каталогу и свободные имена файлов\n");
    return 1;
}
