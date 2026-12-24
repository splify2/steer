#ifndef STEER_TLSWHY_H
#define STEER_TLSWHY_H

#include <string.h>

/* Причина отказа TLS для журнала: он английский, а tls13_verify_reason и certv_strerror — русские ответы (их
 * печатают status и пробы). Отрывок текста → слова журнала; полноту сверяет tests/logtext.py. */
static inline const char *tls_why_find(const char *ru) {
    static const struct { const char *ru, *en; } T[] = {
        { "сертификат сервера не разобрался", "server certificate cannot be parsed" },
        { "нет хранилища корней", "no root certificates, install ca-bundle" },
        { "не сошёлся с корнями", "certificate is not trusted, expired or issued for another name" },
        { "подпись сервера неверна", "bad server signature" },
        { "не закреплён (pcs)", "certificate fingerprint is not pinned (pcs)" },
        { "которого мы не предлагали", "server used a signature algorithm that was not offered" },
        { "узел не признал ключ", "the server did not accept the REALITY key and answered as the cover site" },
        { "подпись ML-DSA-65", "ML-DSA-65 signature does not match pqv" },
        { "не прислал сертификат", "server sent no certificate" },
        { "не прислал подпись", "server sent no signature" },
        { "сжал сертификат", "server sent a compressed certificate that was not requested" },
    };
    for (size_t i = 0; ru && i < sizeof(T) / sizeof(T[0]); i++)
        if (strstr(ru, T[i].ru)) return T[i].en;
    return NULL;
}

static inline const char *tls_why_en(const char *ru) {
    const char *en = tls_why_find(ru);
    return en ? en : "certificate check failed";
}

#endif
