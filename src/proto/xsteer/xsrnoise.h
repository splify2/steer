/* Сквозной канал удалённого доступа «устройство ↔ роутер»: Noise IK (привязанное устройство)
 * и Noise IKpsk1 (привязка по коду из QR), X25519, AES-256-GCM, SHA-256 — по спецификации Noise,
 * ревизия 34, без отступлений. Тот же шаблон реализует PWA через WebCrypto (ui/src/remote/noise.ts
 * в luci-app-steer); тестовый вектор общий (tests/xsrnoisematch.c).
 *
 * Нода между сторонами видит только эти байты. Роутер всегда отвечающий: ключ устройства он
 * знает из привязки (IK) или получает в первом сообщении под ключом из кода привязки (IKpsk1).
 *
 * Повтор. Транспортные сообщения идут по надёжному упорядоченному потоку, номер — неявный
 * счётчик: повтор, перестановка или подмена кадра не расшифровываются, и поток закрывается.
 * Повтор первого сообщения рукопожатия отсекает кэш эфемерных ключей (xsremote.c). */
#ifndef STEER_XSRNOISE_H
#define STEER_XSRNOISE_H
#include <stddef.h>
#include <stdint.h>
#include "scrypto.h"

#define RN_KEY 32
#define RN_TAG 16
#define RN_HASH 32
/* e, зашифрованный s с тегом, тег пустой нагрузки. */
#define RN_MSG1_MIN (RN_KEY + RN_KEY + RN_TAG + RN_TAG)
#define RN_MSG2_MIN (RN_KEY + RN_TAG)

enum rn_mode { RN_IK = 0, RN_IKPSK1 = 1 };

struct rn_hs {
    int mode, initiator, has_k;
    uint64_t n;
    uint8_t h[RN_HASH], ck[RN_HASH], k[RN_KEY];
    uint8_t s[RN_KEY], s_pub[RN_KEY], e[RN_KEY], e_pub[RN_KEY], rs[RN_KEY], re[RN_KEY], psk[RN_KEY];
};

struct rn_session {
    struct sc_aead tx, rx;
    uint64_t txn, rxn;
    int ready;
};

/* rs — статический ключ ответчика (у инициатора обязателен, у ответчика игнорируется).
 * psk — только для RN_IKPSK1. prologue связывает рукопожатие с номером канала. */
int rn_init(struct rn_hs *hs, enum rn_mode mode, int initiator, const uint8_t s[RN_KEY],
            const uint8_t rs[RN_KEY], const uint8_t psk[RN_KEY], const uint8_t *prologue, size_t pn);
/* e == NULL — эфемерный ключ из ГСЧ; явный — только для тестовых векторов. */
int rn_write1(struct rn_hs *hs, const uint8_t e[RN_KEY], const uint8_t *payload, size_t n,
              uint8_t *out, size_t cap, size_t *outn);
/* Ответчик: после успеха hs->rs и hs->re — ключи инициатора, payload расшифрован. */
int rn_read1(struct rn_hs *hs, const uint8_t *msg, size_t n, uint8_t *payload, size_t cap, size_t *pn);
int rn_write2(struct rn_hs *hs, const uint8_t e[RN_KEY], const uint8_t *payload, size_t n,
              uint8_t *out, size_t cap, size_t *outn, struct rn_session *s);
int rn_read2(struct rn_hs *hs, const uint8_t *msg, size_t n, uint8_t *payload, size_t cap, size_t *pn,
             struct rn_session *s);
/* Короткая строка сверки привязки: шесть цифр из хеша рукопожатия после первого сообщения. */
void rn_sas(const uint8_t h[RN_HASH], char out[7]);
/* out — n + RN_TAG байт. */
int rn_seal(struct rn_session *s, const uint8_t *p, size_t n, uint8_t *out);
/* Ошибка — подмена, повтор или пропуск: поток дальше использовать нельзя. */
int rn_open(struct rn_session *s, const uint8_t *c, size_t n, uint8_t *out);
void rn_hs_wipe(struct rn_hs *hs);
void rn_session_free(struct rn_session *s);
#endif
