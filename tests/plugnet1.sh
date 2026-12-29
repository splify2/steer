#!/bin/sh
# Протокол-плагин поднимается из каталога плагинов (раскладка 2.1, build/sources.mk, «РАСКЛАДКА 2.1»).
#
# Ядро — каталог, в котором ТОЛЬКО steerd и его библиотеки (ни steer-vless, ни ссылок рядом), плагины —
# отдельный каталог в раскладке роутера (<корень>/<id>/bin/<id>, <корень>/net1/lib/libs2p-net.so.1),
# STEER_PLUGINS_ROOT указывает на него (src/kinds/plugin.c). Проверяется:
#   • без плагина команды протокола нет («нет такой команды»), вид в спеке — отказ «нужен плагин» (имя —
#     из индекса семени), с плагином — работают, и steerd отдаёт команду программе плагина;
#   • программа плагина находит net1 сама (RUNPATH $ORIGIN/../../net1/lib, без LD_LIBRARY_PATH) и не
#     связана с libsteer;
#   • программа знает выход только из {conf} (`--conf`, src/plugkit): `--spec` она не принимает, а
#     подкоманду по имени выхода ядро исполняет с {conf} этого выхода — то же, что программа с {conf};
#   • под root — настоящий туннель VLESS (tests/run-tunnel.sh) с ядром из этого каталога и плагином
#     из каталога плагинов;
#   • QEMU=1 — то же на стенде OpenWrt (tools/vmrouter хаба: VMR=путь к vmrouter.sh) сборкой musl
#     (MUSL_LIBS, по умолчанию build/libs/x86_64 — её кладёт `STEER_ARCH=x86_64 ./build.sh`).
#
#     LIBS=build/libs-host sh tests/plugnet1.sh
set -u
cd "$(dirname "$0")/.."
LIBS="$(cd "${LIBS:-build/libs-host}" 2>/dev/null && pwd)" || { echo "plugnet1: нет раскладки (tests/libs-test.sh) — пропуск"; exit 0; }
[ -x "$LIBS/steerd" ] && [ -f "$LIBS/plugins/net1/lib/libs2p-net.so.1" ] ||
    { echo "plugnet1: в $LIBS нет раскладки 2.1 — пропуск"; exit 0; }
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL %s\n  ожидалось: %s\n  вышло:     %s\n' "$1" "$2" "$3"
    fi
}
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/core" "$W/plugins" "$W/none"
cp "$LIBS/steerd" "$LIBS"/libsteer.so.* "$LIBS"/libsteer-wolfssl.so.* "$LIBS"/libsteer-ngtcp2.so.* "$W/core/"
cp -R "$LIBS/plugins/." "$W/plugins/"
# Манифесты и схемы ключей — те, что едут в .s2p (plugins/<id>/ дерева, build/pack-s2p.sh): ядро читает их
# реестром (src/kinds/plugin.c), и виды протоколов на стенде — виды плагинов, а не встроенные записи.
VER="$(cat VERSION)"
for d in plugins/*/; do
    q="$(basename "$d")"
    [ -d "$W/plugins/$q" ] || continue
    cp -R "$d." "$W/plugins/$q/"
    sed -i "s/\"@VERSION@\"/\"$VER\"/" "$W/plugins/$q/plugin.json"
done
CORE="$W/core/steerd"
# Библиотеки криптографии ядра (libsteer-wolfssl, libsteer-ngtcp2) net1 ищет там, где их кладёт пакет, — в /usr/lib, пути
# загрузчика по умолчанию (2.1.4, ось steer-crypto); на стенде этот путь — $W/core и для программ плагинов тоже (ниже, где
# проверяется, что net1 находится по RUNPATH, — тоже он: в $W/core net1 нет).
LD_LIBRARY_PATH="$W/core"; export LD_LIBRARY_PATH
P="$W/plugins"
run_core() { _d="$1"; shift; env -u STEER_MODULE_DIR LD_LIBRARY_PATH="$W/core" STEER_PLUGINS_ROOT="$_d" STEER_PLUGINS_ETC="$W/petc" "$CORE" "$@"; }

U=11111111-2222-3333-4444-555555555555
printf 'vless://%s@192.0.2.1:443?security=tls&sni=a.test#A\nvless://%s@192.0.2.2:443?security=none&type=tcp#B\n' "$U" "$U" > "$W/sub.txt"
printf 'hysteria2://p@192.0.2.4:443/?sni=h.test#H\n' > "$W/hy.txt"
mkdir -p "$W/etc"
cat > "$W/etc/spec.yaml" <<SPEC
version: 2
outputs:
  vl: { kind: tunnel, protocol: vless, subscription: $W/sub.txt }
  hy: { kind: tunnel, protocol: hysteria2, subscription: $W/hy.txt }
SPEC

# ---- без плагина -------------------------------------------------------------------------------
o="$(run_core "$W/none" vless-nodes "$W/sub.txt" 2>&1)"; r=$?
check "без плагина: steerd vless-nodes — код 2 и «нет такой команды»" "2 1" \
    "$r $(printf '%s' "$o" | grep -c 'нет такой команды')"
mkdir -p "$W/seed"
printf '{"plugins":{"vless":{"versions":[{"version":"%s","provides":{"kinds":["tunnel:vless"]}}]}}}\n' "$VER" > "$W/seed/index.json"
o="$(STEER_PLUGIN_SEED="$W/seed" run_core "$W/none" apply --dry-run --spec "$W/etc/spec.yaml" --state-dir "$W/st0" 2>&1)"
# Плагина нет — apply отказывает словами «нужен плагин» (кто даёт вид — из provides.kinds индекса семени;
# при старте демона такой выход живёт по on_fail).
check "  спека с vless — отказ «нужен плагин vless»" "1" \
    "$(printf '%s' "$o" | grep -c 'нужен плагин vless')"

# ---- с плагином ----------------------------------------------------------------------------------
a="$(run_core "$P" vless-nodes "$W/sub.txt" 2>&1; echo "rc=$?")"
b="$(env LD_LIBRARY_PATH="$W/core" "$P/vless/bin/vless" vless-nodes "$W/sub.txt" 2>&1; echo "rc=$?")"
check "с плагином: steerd vless-nodes отвечает как программа плагина (вывод и код)" "$b" "$a"
check "  и это перечень узлов, а не отказ" "1 0" \
    "$(printf '%s' "$a" | grep -c '"name":"B"') $(printf '%s' "$a" | grep -c 'нужен пакет')"
a="$(run_core "$P" vless-nodes vl --spec "$W/etc/spec.yaml" --state-dir "$W/st1" 2>&1; echo "rc=$?")"
check "steerd vless-nodes <выход>: ядро даёт программе {conf} выхода — перечень его узлов" "1 rc=0" \
    "$(printf '%s' "$a" | grep -c '"output":"vl".*"name":"B"') $(printf '%s' "$a" | tail -1)"
o="$(run_core "$P" apply --dry-run --spec "$W/etc/spec.yaml" --state-dir "$W/st1" 2>&1)"
check "  спека с vless и hysteria2 принимается: виды плагинов, без «нужен плагин»" "0 0" \
    "$(printf '%s' "$o" | grep -c 'требует пакет') $(printf '%s' "$o" | grep -c 'нужен плагин')"

# ---- программа плагина сама по себе ---------------------------------------------------------------
if command -v readelf >/dev/null 2>&1; then
    for m in vless hysteria2; do
        check "плагин $m: NEEDED из нашего — только libs2p-net.so.1" "libs2p-net.so.1" \
            "$(readelf -d "$P/$m/bin/$m" | sed -n 's/.*Shared library: \[\(lib\(steer\|s2p\)[^]]*\)\]/\1/p' | tr '\n' ' ' | sed 's/ $//')"
    done
fi
if command -v ldd >/dev/null 2>&1; then
    check "net1 находится по RUNPATH из каталога плагинов, без LD_LIBRARY_PATH" "$P/vless/bin/../../net1/lib/libs2p-net.so.1" \
        "$(env LD_LIBRARY_PATH="$W/core" ldd "$P/vless/bin/vless" | sed -n 's/.*libs2p-net.so.1 => \([^ ]*\) .*/\1/p')"
fi
mv "$P/net1" "$W/net1.away"
o="$(env LD_LIBRARY_PATH="$W/core" "$P/vless/bin/vless" vless-nodes "$W/sub.txt" 2>&1)"; r=$?
check "без net1 плагин не стартует, загрузчик называет libs2p-net.so.1" "1" \
    "$([ "$r" != 0 ] && printf '%s' "$o" | grep -c 'libs2p-net.so.1' || echo 0)"
mv "$W/net1.away" "$P/net1"

# ---- --conf {conf} -------------------------------------------------------------------------------
mkdir -p "$W/pst"
cat > "$W/vl.json" <<CONF
{"api":"1.1","plugin":{"id":"vless","version":"x"},
 "output":{"name":"vl","kind":"tunnel:vless","keys":{"subscription":"$W/sub.txt"},"device":"","mark":"0x00300000",
           "mark_mask":"0x0ff00000","table":302,"ipv6":true,"on_fail":"drop","over":null,"sock_mark":"0x00000000",
           "sock_mark_required":false,"tcp_port":0,"ports":[],"queues":[]},
 "paths":{"etc":"$W/nonexistent-etc","state":"$W/nonexistent-state","plugin":"$P/vless","plugin_state":"$W/pst"},
 "platform":"openwrt"}
CONF
a="$(env LD_LIBRARY_PATH="$W/core" "$P/vless/bin/vless" vless-nodes vl --conf "$W/vl.json" 2>&1; echo "rc=$?")"
b="$(run_core "$P" vless-nodes vl --spec "$W/etc/spec.yaml" --state-dir "$W/st2" 2>&1; echo "rc=$?")"
# Программа знает о выходе только {conf}: спеки человека и каталогов ядра (их в {conf} нарочно нет на
# диске) она не читает — перечень тот же, что у ядра, давшего ей {conf} по спеке.
check "--conf {conf}: выход только из {conf}, без спеки человека — то же, что через ядро" "$b" "$a"
o="$(env LD_LIBRARY_PATH="$W/core" "$P/vless/bin/vless" vless-nodes vl --spec "$W/etc/spec.yaml" 2>&1)"; r=$?
check "  --spec программа плагина не принимает (код 2)" "2 1" "$r $(printf '%s' "$o" | grep -c -- '--spec')"
check "  и это перечень узлов выхода" "1" "$(printf '%s' "$a" | grep -c '"name":"A"')"
o="$(env LD_LIBRARY_PATH="$W/core" "$P/vless/bin/vless" vless-nodes vl --conf "$W/nope.json" 2>&1)"; r=$?
check "--conf без файла — код 2 со словами" "2 1" "$r $(printf '%s' "$o" | grep -c 'не читается')"

# Правила fm принадлежат выходу. Заменяем подписку, сохраняя спеку.
cat > "$W/etc/fm.yaml" <<SPEC
version: 2
outputs:
  demo: { kind: tunnel, protocol: vless, subscription: $W/fm.txt, fm_on: [Alpha], fm_off: Beta }
SPEC
fm_list() {
    run_core "$P" vless-nodes "$1" --spec "$W/etc/fm.yaml" --state-dir "$W/st2" 2>/dev/null
}
printf 'vless://%s@a.example:443?security=tls#Alpha\n' "$U" > "$W/fm.txt"
check "fm: включён для Alpha" 1 \
    "$(fm_list demo | grep -c '"name":"Alpha"[^}]*"fm_override":"on"[^}]*"fm":"tlshello"')"
printf 'vless://%s@b.example:443?security=tls#Beta\nvless://%s@c.example:443?security=tls#Alpha\n' \
    "$U" "$U" > "$W/fm.new"
mv "$W/fm.new" "$W/fm.txt"
o="$(fm_list demo)"
check "fm: узел переехал на другой номер и адрес" 1 \
    "$(printf '%s' "$o" | grep -c '"index":1,"name":"Alpha"[^}]*"fm_override":"on"[^}]*"fm":"tlshello"')"
check "fm: появившийся Beta получил своё правило" 1 \
    "$(printf '%s' "$o" | grep -c '"name":"Beta"[^}]*"fm_override":"off"')"
check "fm: сам файл остался без разбиения" 1 \
    "$(fm_list "$W/fm.txt" | grep '"name":"Alpha"' | grep -Evc '"fm_override"|"fm":"tlshello"')"

# hysteria2 по {conf}: ключи пула (silence) и снятый IPv6 доходят до разбора, узел честно не отвечает.
cat > "$W/pst/hy.json" <<CONF
{"api":"1.1","plugin":{"id":"hysteria2","version":"x"},
 "output":{"name":"hy","kind":"tunnel:hysteria2","keys":{"subscription":"$W/hy.txt","silence":30},"device":"",
           "mark":"0x00300000","table":302,"ipv6":false,"sock_mark":"0x00000000","sock_mark_required":false,"tcp_port":0},
 "paths":{"plugin_state":"$W/pst"},"platform":"openwrt"}
CONF
o="$(timeout 30 env LD_LIBRARY_PATH="$W/core" "$P/hysteria2/bin/hysteria2" hysteria2 hy --conf "$W/pst/hy.json" 2>&1)"
check "hysteria2 --conf: выход из {conf} разобран, узлы подписки перебраны" "1 1" \
    "$(printf '%s' "$o" | grep -c 'INFO hysteria2: nodes: 1 (skipped 0') $(printf '%s' "$o" | grep -c 'ERROR hysteria2: no node of the subscription answers')"
check "  модели спеки ядра у программы нет: ничего, кроме файла состояния, она не пишет" "hy.json hy.status.json" \
    "$(ls "$W/pst" | grep '^hy' | tr '\n' ' ' | sed 's/ $//')"

# ---- настоящий туннель под root -------------------------------------------------------------------
if [ "$(id -u)" = 0 ] && command -v python3 >/dev/null 2>&1; then
    o="$(STEER="$CORE" LD_LIBRARY_PATH="$W/core" STEER_PLUGINS_ROOT="$P" STEER_PLUGINS_ETC="$W/petc" sh tests/run-tunnel.sh 2>&1)"; r=$?
    check "туннель VLESS: ядро без модулей рядом, плагин из каталога плагинов (tests/run-tunnel.sh)" "0" "$r"
    [ "$r" = 0 ] || printf '%s\n' "$o" | tail -15 | sed 's/^/    /'
    # Демон с супервизором: виды tunnel:vless — из манифеста плагина (реестр, src/kinds/plugin.c),
    # помощник — программа плагина с --conf {conf}, файл кладёт демон (helpers.c). Стенд tests/sigpipe.sh
    # (два выхода vless, закрытие соединений узлом на скорости) — на ядре без модулей рядом.
    mkdir -p "$W/sp"
    cp "$W/core/"* "$W/sp/"
    cp -R "$P" "$W/sp/plugins"
    o="$(LIBS="$W/sp" STEER_PLUGINS_ETC="$W/petc" sh tests/sigpipe.sh 2>&1)"; r=$?
    check "демон: выходы вида плагина vless, помощник по манифесту с {conf} (tests/sigpipe.sh)" "0 1" \
        "$r $(printf '%s\n' "$o" | tail -1 | grep -c ', 0 fail$')"
    [ "$r" = 0 ] || printf '%s\n' "$o" | grep -v '^ *ok\|^узел' | tail -15 | sed 's/^/    /'
else
    echo "plugnet1: туннель — нужен root и python3 (пропуск этой части)"
fi

# ---- QEMU (OpenWrt 25.12.5 x86-64, musl) ----------------------------------------------------------
if [ "${QEMU:-0}" = 1 ]; then
    VMR="${VMR:-../tools/vmrouter/vmrouter.sh}"
    ML="$(cd "${MUSL_LIBS:-build/libs/x86_64}" 2>/dev/null && pwd)" || ML=""
    if [ -z "$ML" ] || [ ! -f "$ML/plugins/net1/lib/libs2p-net.so.1" ] || [ ! -f "$VMR" ]; then
        echo "plugnet1: QEMU — нет сборки musl 2.1 ($ML) или $VMR (пропуск)"
    else
        mkdir -p "$W/q/core" "$W/q/plugins"
        cp "$ML/steerd" "$ML"/libsteer.so.* "$ML"/libsteer-wolfssl.so.* "$W/q/core/"
        cp -R "$ML/plugins/." "$W/q/plugins/"
        for q in $(ls "$W/q/plugins"); do
            cp -R "plugins/$q/." "$W/q/plugins/$q/"
            sed -i "s/\"@VERSION@\"/\"$VER\"/" "$W/q/plugins/$q/plugin.json"
        done
        cp "$W/sub.txt" "$W/hy.txt" "$W/q/"
        sed "s#$W/#/tmp/plugnet1/#g" "$W/etc/spec.yaml" > "$W/q/spec.yaml"
        tar -C "$W/q" -czf "$W/q.tgz" .
        sh "$VMR" ssh 'rm -rf /tmp/plugnet1; mkdir -p /tmp/plugnet1' >/dev/null 2>&1
        sh "$VMR" put "$W/q.tgz" /tmp/plugnet1/q.tgz >/dev/null 2>&1
        R="$(sh "$VMR" ssh 'cd /tmp/plugnet1 && tar -xzf q.tgz && Q=/tmp/plugnet1 &&
            echo "direct:$(plugins/vless/bin/vless vless-nodes $Q/sub.txt 2>&1 | grep -c "\"name\":\"B\"")" &&
            echo "core:$(LD_LIBRARY_PATH=$Q/core STEER_PLUGINS_ROOT=$Q/plugins STEER_PLUGINS_ETC=$Q/petc core/steerd vless-nodes $Q/sub.txt 2>&1 | grep -c "\"name\":\"B\"")" &&
            echo "none:$(LD_LIBRARY_PATH=$Q/core STEER_PLUGINS_ROOT=/nonexistent core/steerd vless-nodes $Q/sub.txt 2>&1 | grep -c "нет такой команды")" &&
            echo "apply:$(LD_LIBRARY_PATH=$Q/core STEER_PLUGINS_ROOT=$Q/plugins STEER_PLUGINS_ETC=$Q/petc core/steerd apply --dry-run --spec $Q/spec.yaml --state-dir $Q/st 2>&1 | grep -c "требует пакет\|нужен плагин")" &&
            echo "hy2:$(plugins/hysteria2/bin/hysteria2 hysteria2-nodes $Q/hy.txt 2>&1 | grep -c "\"name\":\"H\"")" &&
            echo "ldd:$(ldd plugins/vless/bin/vless 2>&1 | grep -c "net1/lib/libs2p-net.so.1")"' 2>&1)"
        for k in "direct:1:плагин vless на OpenWrt: перечень узлов, net1 по RUNPATH (musl \$ORIGIN)" \
                 "core:1:steerd на OpenWrt исполняет плагин из каталога плагинов" \
                 "none:1:без каталога плагинов — команды vless-nodes нет" \
                 "apply:0:спека с vless и hysteria2 принимается ядром с плагинами (без «нужен плагин»)" \
                 "hy2:1:плагин hysteria2 на OpenWrt: перечень узлов" \
                 "ldd:1:загрузчик musl берёт net1 из каталога плагинов"; do
            _k="${k%%:*}"; _r="${k#*:}"; _v="${_r%%:*}"; _t="${_r#*:}"
            check "QEMU: $_t" "$_v" "$(printf '%s\n' "$R" | sed -n "s/^$_k://p")"
        done
        sh "$VMR" ssh 'rm -rf /tmp/plugnet1' >/dev/null 2>&1
    fi
fi

echo "plugnet1: $pass ok, $fail fail"
[ "$fail" = 0 ]
