/* Сверка векторов пакета invite из Go с реализацией net1. */
#include <stdio.h>
#include <string.h>
#include "xsinvite.h"
int main(int argc, char **argv) {
    if (argc!=3) return 2;
    for (int i=1;i<=2;i++) {
        char link[XS_INVITE_MAX];
        const char *pin=i==1 ? "" : "74825916";
        FILE *f=fopen(argv[i],"r");
        if (!f || !fgets(link,sizeof link,f)) return 1;
        fclose(f);
        link[strcspn(link,"\r\n")]=0;
        unsigned char body[XS_PROFILE_PAD];
        size_t n=0;
        if (xs_invite_open(link,pin,body,&n)!=1 || n!=102) return 1;
        for (size_t j=0;j<n;j++) if (body[j]!=j+1) return 1;
        if (xs_invite_open(link,"другой PIN",body,&n)>=0) return 1;
        link[120]=link[120]=='x'?'y':'x';
        if (xs_invite_open(link,pin,body,&n)>=0) return 1;
    }
    puts("Ссылки xsteer 2 с PIN и без PIN совпали с Go");
    return 0;
}
