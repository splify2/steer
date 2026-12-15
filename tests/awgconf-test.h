/* Сбои чтения и переполнение как на ARM32, только при сборке awgconf.c
 * для awgmatch. Подмена после libc работает и при _FORTIFY_SOURCE. */
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>
ssize_t test_read(int,void *,size_t);
unsigned long test_strtoul(const char *,char **,int);
#define read test_read
#define strtoul test_strtoul
