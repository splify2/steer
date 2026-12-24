#!/bin/sh
# Из корня репозитория: sh tests/pluginmgr-reopen.sh
set -eu
CC=${CC:-cc}
t=$(mktemp -d "${TMPDIR:-/tmp}/pm-reopen-build.XXXXXX")
trap 'rm -rf "$t"' EXIT
. build/sources.sh
inc=$(for d in $(profile_var INC_DIRS); do printf -- '-I%s ' "$d"; done)
# shellcheck disable=SC2086
$CC -O0 -g $inc $(profile_var THIRD_DEFS) \
    -DSTEER_VERSION="\"$(cat VERSION)\"" -o "$t/steerd-pm" \
    $(profile_src extended) $(profile_var PLUGMGR_SRC) tests/pluginmgr-reopen-fault.c \
    -Wl,--wrap=rename -Wl,--wrap=unlink -Wl,--wrap=wandev_start -Wl,--wrap=clock_gettime -lpthread
python3 tests/pluginmgr-reopen.py "$t/steerd-pm"
