#!/bin/sh
# Модуль Go не меняем. Для сборки без сети достаточно трёх модулей x/
# из местного кеша. Подмена зависимостей ограничена временным go.mod.
set -eu
root=$PWD
build=$(realpath "${BUILD:-build}")
dir=$build/awg-cross
ref=$(realpath "${AMNEZIAWG_GO:-../amneziawg-go}")
mkdir -p "$dir"
lib=${WOLFSSL_LIBRARY:-$build/wolfssl-host/awg.a}
lib=$(realpath "$lib")
export GOCACHE="${AWG_GOCACHE:-$dir/cache}"
export CGO_CFLAGS="-O2 -I$root/src/kinds -I$root/src/lib -I$root/src/proto/awg"
export CGO_LDFLAGS="$dir/libawg.a $lib -lm -pthread"
cc=${CC:-cc}
objects=
for f in src/lib/awgconf.c src/lib/awgparams.c src/lib/scrypto.c src/crypt/cr_*.c ${AWG_SRCS:?запустите make awg-userspace-memory}; do
    objects="$objects $dir/$(basename "$f").o"
    $cc -O2 -Wall -Wextra -Werror $STEER_INC $(cat "$lib.cflags") -c "$f" -o "$dir/$(basename "$f").o"
done
ar rcs "$dir/current.a" $objects
mv "$dir/current.a" "$dir/libawg.a"
$cc -O2 -Wall -Wextra -Werror $CGO_CFLAGS tests/awg-unit.c -Wl,--wrap=socket,--wrap=bind $CGO_LDFLAGS -o "$dir/unit"
"$dir/unit"
cd "$dir"
cp "$root/tests/awg-cross.go" main.go
# Кеш cgo не замечает изменения статических библиотек в LDFLAGS.
cksum libawg.a "$lib" "$root/src/proto/awg/awgwire.h" | sed 's|^|// |' >> main.go
cat > go.mod <<END
module steer.test/awg
go 1.25.0
require github.com/amnezia-vpn/amneziawg-go/v3 v3.0.0
replace github.com/amnezia-vpn/amneziawg-go/v3 => $ref
END
cp "$ref/go.sum" go.sum
cache=$(go env GOMODCACHE)
for dep in crypto net sys; do
    ver=$(awk -v d="golang.org/x/$dep" '$1==d{print $2}' "$ref/go.mod")
    path=$cache/golang.org/x/$dep@$ver
    if [ ! -d "$path" ]; then
        path=$(find "$cache/golang.org/x" -maxdepth 1 -name "$dep@v*" -type d | sort -V | tail -1)
        if [ -n "$path" ]; then
            echo "replace golang.org/x/$dep => $path" >> go.mod
            echo "кеш Go: ${path##*/}"
        fi
    fi
done
go build -mod=mod -o cross .
./cross memory
