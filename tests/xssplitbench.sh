#!/bin/sh
set -eu
b=${BUILD:-build}
mkdir -p "$b"
# shellcheck disable=SC2046
"${CC:-cc}" -O2 -Wall -Wextra -ffunction-sections -fdata-sections -Wl,--gc-sections \
    $(make -s print-inc) tests/xssplitbench.c src/proto/xsteer/xsconn.c \
    src/proto/obfs/obfs.c -o "$b/xssplitbench"
"$b/xssplitbench"
