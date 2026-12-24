#ifndef STEER_TLSSTREAM_H
#define STEER_TLSSTREAM_H
/* TLS 1.3 клиентом поверх TCP как обычный поток. Принимает владение fd, проводит рукопожатие (не дольше 5 с) и
 * возвращает неблокирующий сокет с открытым текстом либо -1. Сервер проверяется по корням pem или, если pem NULL,
 * файла file (пусто — системные), имя — name, ALPN — alpn, и без его подтверждения соединения нет.
 *
 * Код — в tlstcp.c, а не в одноимённом файле: замыкание сборочных списков (tests/buildmatch.sh) ищет .c по имени
 * включённого заголовка, и xsquic.c потянул бы клиент TLS в хаб, которому он не нужен (как у dupq.h). */
int qcssl_tcp(int fd, const char *name, const char *alpn, const char *pem, const char *file);
#endif
