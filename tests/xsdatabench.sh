#!/bin/sh
set -eu
b=${BUILD:-build}
w=$b/wolfssl-host
src=${XS_CHANNEL_SRC:-src/proto/xsteer}
# shellcheck disable=SC2046
"${CC:-cc}" -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -I"$src" $(make -s print-inc) tests/xsdatabench.c "$src/xschannel.c" \
    "$src/xsqos.c" "$src/xsroute.c" "$src/xsepoch.c" "$src/xswire.c" \
    src/proto/xsteer/xsprovider.c src/proto/tls/reality.c src/proto/tls/tls13.c \
    "$w/scrypto-cc.o" "$w/libwolfssl-cc.a" -lm -lpthread -o "$b/xsdatabench"
exec "$b/xsdatabench"
