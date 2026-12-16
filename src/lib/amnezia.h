#ifndef STEER_AMNEZIA_H
#define STEER_AMNEZIA_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Граница JNI. Нет файлов, сети и журнала. text принадлежит результату,
 * содержит ключи и не годится для диагностики. Входом владеет вызывающий.
 * Для awg это содержимое conf. Для tunnel — файл subscription с одним
 * узлом в формате Xray JSON (vless) либо SIP002 (shadowsocks). */
#define AMNEZIA_INPUT_MAX (1024u * 1024u)
#define AMNEZIA_MAX_OUTPUTS 32
struct amnezia_output {
    const char *kind, *protocol;
    char *text;
    size_t len;
};
struct amnezia_result {
    size_t count;
    struct amnezia_output output[AMNEZIA_MAX_OUTPUTS];
};
int amnezia_import(const char *input, size_t n, struct amnezia_result *out, char *error, size_t cap);
void amnezia_free(struct amnezia_result *out);
#ifdef __cplusplus
}
#endif
#endif
