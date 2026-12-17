/* Удалённый доступ к роутеру через ноду xsteer: постоянная служебная сессия xlink (режим 5)
 * независимо от выходов, потоки xlink 60–65 (docs/xsteer-remote.md) и сквозной канал Noise
 * «устройство ↔ роутер» (xsrnoise.h). Вызовы устройства исполняет помощник SteerUI (ubus под
 * сессией роли устройства); роутер его только запускает и передаёт ему строки JSON.
 *
 * Файлы в DIR (пишет SteerUI, читает этот процесс): router.key (закрытый ключ X25519, base64url),
 * devices.json (включатель, устройства, незавершённые привязки). В RUN (пишет этот процесс):
 * state.json (связь, кто подключён, коды сверки привязок) и journal.jsonl (события). */
#ifndef STEER_XSREMOTE_H
#define STEER_XSREMOTE_H
#include <stddef.h>
#include <stdint.h>

int cmd_xsteer_remote(const char *profile, const char *dir, const char *run, const char *helper);
/* Создать ключ роутера, если его нет, и напечатать открытую половину (base64url). */
int cmd_xsteer_remote_key(const char *dir);

/* Для тестов: base64url без выравнивания. */
size_t xr_b64url(const uint8_t *in, size_t n, char *out);
int xr_unb64url(const char *in, uint8_t *out, size_t want);
#endif
