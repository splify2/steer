#ifndef STEER_OUTPUT_FILE_H
#define STEER_OUTPUT_FILE_H

#include <stdio.h>
#include <sys/stat.h>

/* Обычный файл готовим рядом с целью. srs-read закрывает все выходы до первой
 * замены, fit публикует их по очереди. Нулевые поля обязательны при создании. */
struct output_file {
    const char *name;       /* путь пользователя, NULL у stdout и stderr */
    FILE *file;
    char *resolved;         /* цель символической ссылки */
    const char *target;
    char *temp;
    mode_t mode;
    struct stat previous;
    int existed;
    const char *published_dir;
};

enum output_policy { OUTPUT_SRS, OUTPUT_FIT };
int output_open(struct output_file *out, enum output_policy policy);
int output_close(struct output_file *out, int check);
int output_publish(struct output_file *out);
int output_sync_dir(const char *dir);
void output_dispose(struct output_file *out);

#endif
