#!/bin/sh
# Реальные пакетные хуки и подписанный внешний tgws, без роутера. Пример после сборки:
# OPKG_TOOLS=/путь/к/корню-с-bin/opkg-и-lib sh tests/plugin-reinstall.sh \
#   out/steer-core-….ipk out/steer-core-….apk tgws-….s2p ключ-плагина.pub
# Каждый менеджер работает только в своём одноразовом контейнере без сети. Синтетическая
# нижняя версия отличается метаданными, верхняя — неизменённый пакет сборки.
# STEER_PLUGIN_CLEANUP_DELAY — задержка postrm в секундах (по умолчанию 60).
set -eu
ipk=$(realpath "${1:?нужен x86_64 ipk}"); apk=$(realpath "${2:?нужен x86_64 apk}")
s2p=$(realpath "${3:?нужен подписанный tgws.s2p}"); pub=$(realpath "${4:?нужен открытый ключ}")
delay=${STEER_PLUGIN_CLEANUP_DELAY:-60}
case "$delay" in 0*|*[!0-9]*) echo "нужна положительная целая задержка в секундах" >&2; exit 2;; esac
for fmt in apk ipk; do
    set --
    if [ "$fmt" = ipk ]; then
        if [ ! -x "${OPKG_TOOLS:-}/bin/opkg" ]; then echo 'opkg: ПРОПУСК (нужен OPKG_TOOLS)'; continue; fi
        set -- -v "$(realpath "$OPKG_TOOLS"):/tools:ro"
    fi
    docker run --rm -i --network none -e STEER_PLUGIN_CLEANUP_DELAY="$delay" "$@" -v "$ipk:/pkg/new.ipk:ro" -v "$apk:/pkg/new.apk:ro" \
        -v "$s2p:/pkg/tgws.s2p:ro" -v "$pub:/pkg/key.pub:ro" alpine:latest sh -es -- "$fmt" <<'INNER'
fmt=$1
cd /tmp
mkdir -p ctl outer keys/plugins /etc/steer
cp /pkg/key.pub keys/plugins/test.pub
export STEER_SPEC=/etc/steer/spec.yaml STEER_PLUGIN_KEYS=/tmp/keys STEER_PLUGIN_ARCH=x86_64
printf 'version: 2\noutputs:\n  d: {kind: direct}\n' > "$STEER_SPEC"
# Номер версии читаем из пакета, а не угадываем по имени файла.
tar -xzf /pkg/new.ipk -C outer
tar -xzf outer/control.tar.gz -C ctl
ver=$(sed -n 's/^Version: //p' ctl/control)
case "$fmt" in
ipk)
    opkg() { LD_LIBRARY_PATH=/tools/lib /tools/bin/opkg -f /etc/opkg.conf "$@"; }
    mkdir -p /usr/lib/opkg/info
    printf 'dest root /\narch all 1\narch x86_64 10\n' > /etc/opkg.conf
    for dep in nftables ip-full conntrack kmod-nft-queue kmod-tun; do
        : > "/usr/lib/opkg/info/$dep.list"
        printf 'Package: %s\nVersion: 1\nArchitecture: all\nStatus: install ok installed\n\n' "$dep" >> /usr/lib/opkg/status
    done
    sed -i 's/^Version: .*/Version: 0.1-1/' ctl/control
    tar -czf outer/control.tar.gz -C ctl .
    tar -czf old.ipk -C outer ./debian-binary ./control.tar.gz ./data.tar.gz
    opkg install /tmp/old.ipk
    upgrade() { opkg install /pkg/new.ipk; }
    reinstall() { opkg install --force-reinstall /pkg/new.ipk; }
    remove_core() { opkg remove steer-core; }
    version() { opkg status steer-core | sed -n 's/^Version: //p'; };;
apk)
    ver=${ver%-*}-r${ver##*-}
    mkdir -p data empty repo/x86_64
    apk extract --allow-untrusted --destination data /pkg/new.apk >/dev/null
    apk mkpkg --info name:steer-core --info version:0.1-r1 --info arch:x86_64 \
        --script pre-install:ctl/preinst --script post-install:ctl/postinst \
        --script pre-upgrade:ctl/preinst --script post-upgrade:ctl/postinst \
        --script pre-deinstall:ctl/prerm --script post-deinstall:ctl/postrm -F data -o old.apk
    # В контейнере нет пакетов OpenWrt; заменяем только системные зависимости, не хуки ядра.
    apk mkpkg --info name:test-deps --info version:1 --info arch:x86_64 \
        --info 'provides:nftables=1 ip-full=1 conntrack=1 kmod-nft-queue=1 kmod-tun=1' -F empty -o deps.apk
    cp /pkg/new.apk "repo/x86_64/steer-core-$ver.apk"
    apk mkndx --allow-untrusted -o repo/x86_64/APKINDEX.tar.gz repo/x86_64/*.apk
    # Передать хукам тестовую задержку: по умолчанию apk очищает окружение.
    apk_local() { apk --preserve-env --allow-untrusted --no-network --no-cache --repositories-file /dev/null -X /tmp/repo "$@"; }
    apk_local add /tmp/deps.apk /tmp/old.apk
    # Установка файла закрепляет его по хешу в world. Далее обычное обновление из фида.
    sed -i 's/^steer-core><.*/steer-core/' /etc/apk/world
    upgrade() { apk_local upgrade steer-core; }
    reinstall() { apk_local fix --reinstall steer-core; }
    remove_core() { apk_local del steer-core; }
    version() { apk_local list -I steer-core | sed 's/^steer-core-//;s/ .*//'; };;
esac
steer plugin install --file /pkg/tgws.s2p
printf 'version: 2\noutputs:\n  telegram: {kind: tgws}\n' > "$STEER_SPEC"
p=/usr/lib/steer/plugins/tgws
e=/etc/steer/plugins
mkdir -p "$e/conf/tgws" "$e/cache" "$e/repos.d"
printf 'репозитории\n' > "$e/repos.d/marker"
printf 'настройки\n' > "$e/conf/tgws/settings.json"
printf 'кэш\n' > "$e/cache/marker"
# Включая бинарник, исходный MANIFEST и его подпись, а также реестр с происхождением из файла.
test -s "$p/MANIFEST.sig"
find "$p" -type f | sort | xargs sha256sum > sums
sha256sum "$e/conf/tgws/settings.json" "$e/repos.d/marker" "$STEER_SPEC" > settings.sums
sha256sum "$e/state.json" "$e/cache/marker" >> sums
for action in upgrade reinstall; do
    # Менеджер может завершиться успешно с «unavailable, skipped» — требуем распаковки.
    rm -f /usr/share/steer/steer-abi
    "$action"
    test -s /usr/share/steer/steer-abi
    test "$(version)" = "$ver"
    # Дождаться и postrm прежнего ядра, и фонового migrate/update из postinst (sleep 15).
    if [ "$action" = reinstall ]; then
        wait_s=$STEER_PLUGIN_CLEANUP_DELAY
        [ "$wait_s" -ge 15 ] || wait_s=15
        sleep "$((wait_s + 2))"
    fi
    sha256sum -c sums >/dev/null
    sha256sum -c settings.sums >/dev/null
    steer plugin list --json | grep -q '"id":"tgws"'
    echo "$fmt $action: tgws сохранён"
done
# Те же байты, но другая ось ядра. Неудача должна быть видна и вызывающему с --json.
if STEER_PLUGIN_CRYPTO=4.0 steer plugin migrate --json > result; then exit 1; fi
grep -q '"ok":false' result
grep -Fq 'tgws' result
# Ось tgws берётся из его манифеста и меняется вместе с библиотеками ядра — проверяем форму и ось ядра.
grep -Eq 'требует steer-crypto \^[0-9]+\.[0-9]+, у ядра 4\.0' result
sha256sum -c sums >/dev/null
echo "$fmt: несовместимость названа, плагин сохранён"
# Ничьи пустые каталоги остаются после снятия файлов пакета. Непустую ветку ключей надо сохранить.
seed=/usr/share/steer/seed/test/1
keys=/usr/share/steer/keys
mkdir -p "$seed" "$keys/test-empty" "$keys/test-local"
printf 'локальный ключ\n' > "$keys/test-local/key.pub"
remove_core
test ! -e /usr/sbin/steerd
sha256sum -c sums >/dev/null  # postrm не чистит синхронно
sleep "$((STEER_PLUGIN_CLEANUP_DELAY + 2))"
for path in /usr/lib/steer/plugins "$e/cache" "$e/state.json" /usr/share/steer/seed "$keys/test-empty"; do
    [ ! -e "$path" ] || { echo "$fmt remove: остался $path" >&2; exit 1; }
done
test -s "$keys/test-local/key.pub"
sha256sum -c settings.sums >/dev/null
echo "$fmt remove: файлы плагинов, кэш и реестр удалены; настройки сохранены"
INNER
done
