/* Стенд удалённого доступа (tests/xsremote.sh): команда xsteer-remote без ядра и плагинов. */
#include <stdio.h>
#include <string.h>
#include "xsremote.h"

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "key")) return cmd_xsteer_remote_key(argv[2]);
    if (argc == 6 && !strcmp(argv[1], "run")) return cmd_xsteer_remote(argv[2], argv[3], argv[4], argv[5]);
    fprintf(stderr, "xsremote key КАТАЛОГ | run ПРОФИЛЬ КАТАЛОГ RUN ПОМОЩНИК\n");
    return 2;
}
