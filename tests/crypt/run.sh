#!/bin/sh
# Своя криптография (src/crypt) против эталонов: всё, что проверяется на машине сборки за минуту-другую.
#
#     sh tests/crypt/run.sh            CC, BUILD; CRYPT_ROUNDS — кругов случайной сверки (300)
#
#   crdiff     примитивы против OpenSSL на случайных длинах и смещениях, по каждому набору расширений процессора;
#   crdiff32   то же, но 32-битными путями (CR_FORCE32): их в поставке большинство — mips, armv7;
#   x509diff   цепочки сертификатов против OpenSSL: таблица случаев, случайные цепочки, порча байт;
#   x509fuzz   разбор испорченных сертификатов и PEM под ASan и UBSan;
#   tlscmatch  клиент TLS 1.3 (src/proto/tls/tlsc.c, tlstcp.c) против сервера OpenSSL 3.5: рукопожатия, отказы, билеты,
#              0-RTT, порча байт, поток поверх TCP — под ASan и UBSan;
#   crkat      контрольные суммы векторов на архитектурах поставки под qemu-user (нужен zig);
#   ctcheck    ветвления и адреса по секрету — valgrind (нужен он сам).
# Чего на машине нет, то пропускается вслух. Wycheproof (tests/crypt/wyche.sh) качает векторы и потому отдельно.
set -eu
cd "$(dirname "$0")/../.."
CC=${CC:-cc}
B=${BUILD:-build}
D=$B/crypt
N=${CRYPT_ROUNDS:-300}
mkdir -p "$D"
SAN="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"
W="-Wall -Wextra -Wno-missing-field-initializers -Wno-unused-const-variable -Wno-deprecated-declarations"
printf '#include <openssl/evp.h>\nint main(void){return EVP_sha256()==0||EVP_PKEY_Q_keygen==0;}\n' > "$D/probe.c"
# shellcheck disable=SC2086
if $CC -o "$D/probe" "$D/probe.c" -lcrypto >/dev/null 2>&1; then
    $CC -O2 -g $W -o "$D/crdiff" tests/crypt/crdiff.c src/crypt/cr_*.c -lcrypto
    "$D/crdiff" "$N"
    $CC -O2 -g $W -DCR_FORCE32 -o "$D/crdiff32" tests/crypt/crdiff.c src/crypt/cr_*.c -lcrypto
    "$D/crdiff32" "$N"
    $CC $SAN $W -Isrc/crypt -o "$D/x509diff" tests/crypt/x509diff.c src/crypt/cr_*.c -lcrypto 2>/dev/null ||
        $CC -O2 $W -Isrc/crypt -o "$D/x509diff" tests/crypt/x509diff.c src/crypt/cr_*.c -lcrypto
    "$D/x509diff" "$N"
else
    echo "crypt: заголовков OpenSSL 3 нет — сверки с ним (crdiff, x509diff) ПРОПУЩЕНЫ"
fi
# shellcheck disable=SC2086
if $CC $SAN $W -Isrc/crypt -Itests -o "$D/x509fuzz" tests/crypt/x509fuzz.c src/crypt/cr_*.c 2>/dev/null && "$D/x509fuzz" 10 >/dev/null 2>&1; then
    "$D/x509fuzz" 200000 "$(date +%s)" /etc/ssl/certs/ca-certificates.crt
else
    echo "crypt: санитайзеров нет — x509fuzz идёт без них"
    $CC -O2 $W -Isrc/crypt -Itests -o "$D/x509fuzz" tests/crypt/x509fuzz.c src/crypt/cr_*.c
    "$D/x509fuzz" 200000
fi
# Серверу QUIC у OpenSSL нужны колбэки 3.5 (SSL_set_quic_tls_cbs) и подмена getrandom и часов при компоновке.
T="tests/crypt/tlscmatch.c src/proto/tls/tlsc.c src/proto/tls/tlstcp.c src/proto/tls/tlsroots.c src/crypt/cr_*.c"
TL="-Wl,--wrap=getrandom,--wrap=clock_gettime -lssl -lcrypto -lpthread"
printf '#include <openssl/ssl.h>\nint main(void){return SSL_set_quic_tls_cbs(0,0,0);}\n' > "$D/probe.c"
# shellcheck disable=SC2086
if ! $CC -o "$D/probe" "$D/probe.c" -Wl,--wrap=getrandom -lssl -lcrypto >/dev/null 2>&1; then
    echo "crypt: OpenSSL 3.5 с QUIC (или -Wl,--wrap) нет — tlscmatch ПРОПУЩЕН"
elif $CC $SAN $W -Isrc/crypt -Isrc/proto/tls -o "$D/tlscmatch" $T $TL 2>/dev/null; then
    "$D/tlscmatch" "$N"
else
    $CC -O2 $W -Isrc/crypt -Isrc/proto/tls -o "$D/tlscmatch" $T $TL
    "$D/tlscmatch" "$N"
fi
BUILD="$B" sh tests/crypt/crkat.sh
BUILD="$B" sh tests/crypt/ctcheck.sh
echo "crypt: проверки прошли"
