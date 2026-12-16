#!/bin/sh
# Менеджер плагинов (`steer plugin …`, src/pluginmgr; plugin-sdk: s2p.md, index.md) на настоящих архивах,
# индексах и ключах, собранных инструментом s2p из plugin-sdk, и настоящей подписи Ed25519 (wolfSSL).
#
# Репозиторий раздаёт локальный python http.server; каталоги менеджера — во временном месте
# (STEER_PLUGIN_DIR, _ETC, _KEYS, _SEED, _RUN, _TMP, _KEEPD), архитектура — STEER_PLUGIN_ARCH, место на
# разделе — STEER_PLUGIN_FREE (подмена statvfs), системные пакеты — STEER_PLUGIN_PKG (заглушка apk/opkg).
#
# Что проверяется: установка с зависимостью; отказ по месту числами; подмена архива на зеркале; чужой
# ключ (индекс, архив, сторонний репозиторий); несовместимая версия и выбор совместимой; обновление и
# откат по scripts/postinst (bad_versions); удаление (зависимые, выходы спеки, --force, --purge); ensure
# из семени без сети; задания; busy; установка из файла (--unsigned); репозитории (add/list/del);
# системные пакеты (и альтернативы «a|b») и пути ядра; keep.d; с демоном (root и unshare) — команды
# plugin-* сокета, событие plugin подписчику и plugin-reload.
#
#   sh tests/pluginmgrmatch.sh [steerd с менеджером]
# Без аргумента — собирает его сам (профиль extended + PLUGMGR_SRC + wolfSSL из $BUILD/wolfssl-host, как
# tests/ext-test.sh). Нет wolfSSL, s2p или python3 — громкий пропуск; PM_STRICT=1 превращает его в ошибку.
set -u
BUILD=${BUILD:-build}
CC=${CC:-cc}
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PM_EXPECT_CRYPTO=${PM_EXPECT_CRYPTO:-$(tr -d '\r' < src/cli/cli.h | sed -n 's/^#define CLI_STEER_CRYPTO "\(.*\)"$/\1/p')}
[ -n "$PM_EXPECT_CRYPTO" ] || { echo "pluginmgrmatch: current crypto axis unavailable"; exit 2; }
skip() {
    if [ "${PM_STRICT:-0}" = 1 ]; then
        echo "pluginmgrmatch: $1 — ОШИБКА (strict)" >&2; exit 2
    fi
    echo "pluginmgrmatch: $1 — ПРОПУСК"; exit 0
}
command -v python3 >/dev/null 2>&1 || skip "python3 нет"
S2P="${S2P:-}"
if [ "${PM_STRICT:-0}" = 1 ] && { [ -z "$S2P" ] || [ ! -x "$S2P" ]; }; then
    skip "нужен исполняемый S2P"
fi
if [ -z "$S2P" ]; then
    for c in "$(command -v s2p 2>/dev/null)" ../plugin-sdk/bin/s2p ../../plugin-sdk/bin/s2p \
             /home/yo1nk/splicicd/plugin-sdk/bin/s2p; do
        [ -n "$c" ] && [ -x "$c" ] && { S2P="$c"; break; }
    done
fi
[ -n "$S2P" ] && [ -x "$S2P" ] || skip "инструмента s2p нет (S2P=… или plugin-sdk/bin/s2p)"
S2P="$(cd "$(dirname "$S2P")" && pwd)/$(basename "$S2P")"

BIN="${1:-${PMSTEERD:-}}"
if [ -z "$BIN" ]; then
    CCTAG=$(printf '%s' "$CC" | tr -c 'a-zA-Z0-9' '_')
    WLIB="$BUILD/wolfssl-host/libwolfssl-$CCTAG.a"
    [ -f "$WLIB" ] || skip "нет $WLIB (make ext-test собирает его)"
    . build/sources.sh
    INC="$(for d in $(profile_var INC_DIRS); do printf -- '-I%s ' "$d"; done) $(profile_var THIRD_DEFS)"
    WCF=$(cat "$WLIB.cflags")
    # shellcheck disable=SC2086
    $CC -O2 -g -w $INC $WCF -c src/lib/scrypto.c -o "$BUILD/wolfssl-host/scrypto-pm-$CCTAG.o" || exit 1
    SRC="$(for f in $(profile_src extended) $(profile_var PLUGMGR_SRC); do
        [ "$f" = "$(profile_var CRYPTO_SRC)" ] || printf '%s ' "$f"; done)"
    echo "pluginmgrmatch: собираю steerd с менеджером плагинов..."
    # shellcheck disable=SC2086
    $CC -O1 -g -w $INC -DSTEER_VERSION='"2.1.0"' -o "$BUILD/steerd-pm" $SRC "$BUILD/wolfssl-host/scrypto-pm-$CCTAG.o" \
        "$WLIB" -lpthread || exit 1
    BIN="$BUILD/steerd-pm"
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
[ -x "$BIN" ] || { echo "pluginmgrmatch: нет $BIN"; exit 2; }

if [ "${PM_INNER:-}" != 1 ]; then
    if [ "$(id -u)" = 0 ] && unshare -n true 2>/dev/null; then
        parent_ns=$(readlink /proc/self/ns/net) || skip "не удалось проверить исходный сетевой namespace"
        PM_INNER=1 PM_PARENT_NETNS="$parent_ns" S2P="$S2P" exec unshare -n sh "$0" "$BIN"
    elif [ "${PM_STRICT:-0}" = 1 ]; then
        skip "блоку с демоном нужны root и отдельный сетевой namespace (unshare)"
    fi
fi
if [ "${PM_INNER:-}" = 1 ]; then
    if [ "${PM_STRICT:-0}" = 1 ]; then
        self_ns=$(readlink /proc/self/ns/net) || skip "не удалось проверить сетевой namespace"
        [ -n "${PM_PARENT_NETNS:-}" ] && [ "$self_ns" != "$PM_PARENT_NETNS" ] ||
            skip "блок с демоном не изолирован от исходного сетевого namespace"
    fi
    ip link set lo up 2>/dev/null || {
        [ "${PM_STRICT:-0}" != 1 ] || skip "не удалось поднять loopback в отдельном namespace"
    }
fi

T="$(mktemp -d /tmp/pluginmgrmatch.XXXXXX)"
HP="" D="" SUBP=""
trap 'kill $HP $D $SUBP 2>/dev/null; rm -rf "$T"' EXIT
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); else
        fail=$((fail + 1)); printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
has() {   # описание, подстрока, текст
    case "$3" in *"$2"*) pass=$((pass + 1)) ;; *)
        fail=$((fail + 1)); printf 'FAIL %s\n  нет подстроки: %s\n  текст: %s\n' "$1" "$2" "$3" ;; esac
}
jq_() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }

UPDATE_TEST="$PWD/tests/pluginmgr-update.py"
cd "$T" || exit 1
"$S2P" keygen -o idx >/dev/null && "$S2P" keygen -o proto >/dev/null && "$S2P" keygen -o plg >/dev/null &&
    "$S2P" keygen -o evil >/dev/null && "$S2P" keygen -o third >/dev/null || { echo "s2p keygen не работает"; exit 1; }
mkdir -p keys/index keys/protocols keys/plugins etc/repos.d root run tmp seed repo src dist
cp idx.pub keys/index/ && cp proto.pub keys/protocols/ && cp plg.pub keys/plugins/

# Плагин: mk ИМЯ ВЕРСИЯ 'доп. поля JSON' [postinst-код]
mk() {
    d="src/$1-$2"
    rm -rf "$d"; mkdir -p "$d/bin"
    # steer.links исполняет только steer-api 1.3 и новее — s2p требует ^1.3 у таких манифестов.
    api='^1.0'; case "$3" in *'"platform"'*) api='^1.4' ;; *'"links"'*) api='^1.3' ;; esac
    printf '{"schema":1,"id":"%s","version":"%s","name":"%s","compat":{"steer-api":"%s"},"arch":"all"%s}\n' \
        "$1" "$2" "$1" "$api" "$3" > "$d/plugin.json"
    printf '#!/bin/sh\necho %s %s\n' "$1" "$2" > "$d/bin/$1"
    chmod 755 "$d/bin/$1"
    if [ -n "${4:-}" ]; then
        mkdir -p "$d/scripts"
        printf '#!/bin/sh\n[ "$1" = --check ] && exit 0\necho "postinst $STEER_PLUGIN_ID $1" >> %s/postinst.log\nexit %s\n' "$T" "$4" > "$d/scripts/postinst"
        chmod 755 "$d/scripts/postinst"
    fi
}
build() {   # КАТАЛОГ КЛЮЧ
    "$S2P" build "$1" --key "$2" -o dist >/dev/null 2>&1 || { echo "s2p build $1 не прошёл"; exit 1; }
}
index() {   # индекс репозитория splify2 из dist, подпись ключом index
    "$S2P" index dist -o repo --repo splify2 --pub proto.pub --pub plg.pub --key "${1:-idx.sec}" \
        --mirror https://127.0.0.1:1/ --meta meta.json ${2:-} >/dev/null 2>idx.err || { cat idx.err; exit 1; }
}
cat > meta.json <<'E'
{"plugins":{"net1":{"key_role":"protocols","default":true},"foo":{"key_role":"protocols","default":true},
"bar":{"key_role":"plugins"},"big":{"key_role":"protocols"},"neu":{"key_role":"protocols"},"cry":{"key_role":"protocols"},"evil":{"key_role":"protocols"},
"pk":{"key_role":"plugins"},"kern":{"key_role":"plugins"},"tg":{"key_role":"protocols"}}}
E
mk net1 1.2.0 ''
mk foo 1.0.0 ',"requires":{"plugins":{"net1":"^1.2"}},"steer":{"commands":[{"name":"foo-hello","prog":"bin/foo"}],"kinds":[{"name":"tunnel:foo","helper":{"prog":"bin/foo"}}]},"scripts":{"postinst":"scripts/postinst"},"keep":["/etc/foo"],"permissions":["fs:/etc/foo"]' 0
mk neu 1.0.0 ''
mk neu 2.0.0 ''
sed -i 's/"steer-api":"\^1.0"/"steer-api":"^9.0"/' src/neu-2.0.0/plugin.json
# cry 2.0.0 связан с библиотеками криптографии ядра другой сборки (ось steer-crypto, 2.1.4).
mk cry 1.0.0 ''
mk cry 2.0.0 ''
sed -i 's/"steer-api":"\^1.0"/"steer-api":"^1.0","steer-crypto":"^9.0"/' src/cry-2.0.0/plugin.json
# Пустые requires и conflicts: s2p index их не пишет — сверка индекса с архивом считает их отсутствием.
mk bar 1.0.0 ',"requires":{"plugins":{},"system":[]},"conflicts":[],"steer":{"commands":[{"name":"bar-x","prog":"bin/bar"}]}'
mk big 1.0.0 ''
head -c 300000 /dev/urandom > src/big-1.0.0/bin/blob
mk evil 1.0.0 ''
mk pk 1.0.0 ',"requires":{"system":["kmod-test|kmod-alt"]},"permissions":["system-packages"]'
mk kern 1.0.0 ',"requires":{"kernel":["/nonexistent/steer-test-path"]}'
# tg: полный вариант большой, облегчённый (variant: lite) маленький — одна версия, один id.
mk tg 1.0.0 ''
head -c 400000 /dev/urandom > src/tg-1.0.0/bin/blob
mk tglite 1.0.0 ',"variant":"lite"'
sed -i 's/"id":"tglite"/"id":"tg"/; s/"name":"tglite"/"name":"tg"/' src/tglite-1.0.0/plugin.json
mv src/tglite-1.0.0/bin/tglite src/tglite-1.0.0/bin/tg
for p in net1-1.2.0 foo-1.0.0 neu-1.0.0 neu-2.0.0 cry-1.0.0 cry-2.0.0 big-1.0.0 tg-1.0.0 tglite-1.0.0; do build "src/$p" proto.sec; done
build src/bar-1.0.0 plg.sec
build src/pk-1.0.0 plg.sec
build src/kern-1.0.0 plg.sec
# evil: архив протокола подписан ключом plugins (а индекс говорит key_role protocols).
build src/evil-1.0.0 plg.sec
"$S2P" index dist -o repo --repo splify2 --pub proto.pub --pub plg.pub --key idx.sec --mirror https://127.0.0.1:1/ \
    --meta meta.json >/dev/null 2>idx.err || { cat idx.err; exit 1; }

python3 - "$T/repo" > port.txt 2>http.log <<'PY' &
import http.server, socketserver, sys, os, functools
# Каталог — путём, а не chdir: стенд подменяет repo целиком (rm -rf, mv), и cwd сервера осиротел бы.
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k): super().__init__(*a, directory=sys.argv[1], **k)
    def do_GET(self):
        if self.path in ("/offline/index.json", "/wrong304/index.json"):
            name = self.path.split("/")[1]
            with open(name + ".requests", "ab") as log:
                log.write(b"x")
                code = 304 if name == "wrong304" and log.tell() <= 3 else 503
            self.send_response(code)
            self.end_headers()
            return
        if self.path.startswith("/removed/"):
            if self.path.endswith("/index.json"):
                os.unlink("removed/ETC/repos.d/splify2.json")
            self.path = self.path.replace("/removed/", "/core/")
        super().do_GET()
    def log_message(self, *a): pass
class S(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
srv = S(("127.0.0.1", 0), H)
print(srv.server_address[1], flush=True)
srv.serve_forever()
PY
HP=$!
i=0; while [ ! -s port.txt ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
PORT=$(cat port.txt)
printf '{"id":"splify2","url":"http://127.0.0.1:%s/","official":true,"priority":0,"keys":[]}\n' "$PORT" > etc/repos.d/splify2.json

export STEER_PLUGIN_DIR="$T/root" STEER_PLUGIN_ETC="$T/etc" STEER_PLUGIN_KEYS="$T/keys" STEER_PLUGIN_SEED="$T/seed"
export STEER_PLUGIN_RUN="$T/run" STEER_PLUGIN_TMP="$T/tmp" STEER_PLUGIN_KEEPD="$T/keepd" STEER_PLUGIN_ARCH=x86_64
export STEER_SOCKET="$T/none.sock" STEER_PLUGIN_SPEC="$T/spec.yaml" STEER_PLUGIN_HOST_API="" STEER_PLUGIN_SPLIFY2="" STEER_PLUGIN_PANEL_DIR="$T/nopanel"
export STEER_PLUGIN_AUTO=0
P() { "$BIN" plugin "$@"; }

crypto_boundary_regression() {
# Compatibility must reject the old init protocol before installing/loading it.
before=""; [ ! -f root/cry/plugin.json ] || before="$(jq_ 'd["version"]' < root/cry/plugin.json)"
mk cry 3.0.0 ''
mk cry 3.1.0 ''
mk cry 4.0.0 ''
for pair in "3.0.0:1.0" "3.1.0:3.0" "4.0.0:$PM_EXPECT_CRYPTO"; do
    pkg=${pair%:*}
    axis=${pair#*:}
    sed -i 's/"steer-api":"\^1.0"/"steer-api":"^1.0","steer-crypto":"^'"$axis"'"/' "src/cry-$pkg/plugin.json"
    build "src/cry-$pkg" proto.sec
done
index
P search --json >/dev/null 2>&1
o="$(P install cry 3.0.0 --json 2>/dev/null)"; rc=$?
check "crypto boundary: old ^1.x package rejected before install" "1" "$rc"
has "crypto boundary: error identifies old protocol and current axis" "требует steer-crypto ^1.0, у ядра $PM_EXPECT_CRYPTO" "$o"
o="$(P install cry 3.1.0 --json 2>/dev/null)"; rc=$?
check "crypto boundary: ^3.0 package of 2.7.1 rejected before install" "1" "$rc"
has "crypto boundary: mistaken 2.7.1 axis" "требует steer-crypto ^3.0, у ядра $PM_EXPECT_CRYPTO" "$o"
o="$(P install cry 4.0.0 --json 2>/dev/null)"; rc=$?
check "crypto boundary: current ^$PM_EXPECT_CRYPTO package accepted" "0 4.0.0" "$rc $(printf '%s\n' "$o" | jq_ 'd["version"]')"
P remove cry --json >/dev/null 2>&1
rm -rf repo/cry/3.0.0 repo/cry/3.1.0 repo/cry/4.0.0
rm -f dist/cry-3.0.0-all.s2p dist/cry-3.1.0-all.s2p dist/cry-4.0.0-all.s2p
index
P search --json >/dev/null 2>&1
[ -z "$before" ] || P install cry "$before" --json >/dev/null 2>&1
}
if [ "${PM_CRYPTO_ONLY:-0}" = 1 ]; then
    crypto_boundary_regression
    printf "crypto-boundary: %s passed, %s failed\n" "$pass" "$fail"
    [ "$fail" = 0 ]; exit $?
fi

package_floor_regression() {
# Package version and ABI number are separate. ABI1.5 first appears in package
# 1.6.0; an already installed package1.5.0 must not satisfy its new consumers.
export STEER_SOCKET="$T/none.sock"
python3 - meta.json <<'PY'
import json,sys
p=sys.argv[1];d=json.load(open(p))
for name in ("n1floor","flowfloor"): d["plugins"][name]={"key_role":"protocols"}
json.dump(d,open(p,"w"))
PY
mk n1floor 1.5.0 ''
mk flowfloor 1.0.0 ',"requires":{"plugins":{"n1floor":"^1.6.0"}}'
build src/n1floor-1.5.0 proto.sec
build src/flowfloor-1.0.0 proto.sec
index
P search --json >/dev/null 2>&1
P install n1floor 1.5.0 --json >/dev/null 2>&1
o="$(P install flowfloor --json 2>err.txt)"; rc=$?
check "package floor: installed1.5.0 cannot satisfy API first provided by package1.6.0" "1 1.5.0 no" \
    "$rc $(jq_ 'd["version"]' < root/n1floor/plugin.json) $([ -d root/flowfloor ] && echo yes || echo no)"
mk n1floor 1.6.0 ''
build src/n1floor-1.6.0 proto.sec
index
P search --json >/dev/null 2>&1
o="$(P install flowfloor --json 2>err.txt)"; rc=$?
check "package floor: planner upgrades old dependency before its new consumer" "0 1.6.0 n1floor,flowfloor" \
    "$rc $(jq_ 'd["version"]' < root/n1floor/plugin.json) $(printf '%s\n' "$o" | jq_ '",".join(x["id"] for x in d["installed"])')"

}
if [ "${PM_FLOOR_ONLY:-0}" = 1 ]; then
    package_floor_regression
    printf "package-floor: %s passed, %s failed\n" "$pass" "$fail"
    [ "$fail" = 0 ]; exit $?
fi

python3 "$UPDATE_TEST" "$BIN" "$S2P" "$PORT" || fail=$((fail + 1))

# ---- версия ядра для оси compat ----
check "steer version --json: core, api, abi, crypto" "${PM_EXPECT_CORE:-2.1.0} 1.7 1.0 $PM_EXPECT_CRYPTO" \
    "$("$BIN" version --json | jq_ 'd["core"]+" "+d["api"]+" "+d["abi"]+" "+d["crypto"]')"

# ---- каталог ----
o="$(P search --json)"
check "search: каталог из индекса" "bar big cry evil foo kern net1 neu pk tg" "$(printf '%s\n' "$o" | jq_ '" ".join(sorted(p["id"] for p in d["plugins"]))')"
check "  neu: показана совместимая 1.0.0, самая новая 2.0.0" "1.0.0 2.0.0" \
    "$(printf '%s\n' "$o" | jq_ '[p["version"]+" "+p["latest"] for p in d["plugins"] if p["id"]=="neu"][0]')"
check "  repo list: официальный" "splify2 True" "$(P repo list --json | jq_ 'd["repos"][0]["name"]+" "+str(d["repos"][0]["official"])')"
check "  кэш индекса с ETag" "yes" "$([ -s run/splify2/index.json ] && [ -s run/splify2/index.json.sig ] && echo yes)"

# ---- установка с зависимостью ----
o="$(P install foo --json 2>err.txt)"; rc=$?
check "install foo: код 0" "0" "$rc"
check "  net1 раньше foo" "net1,foo" "$(printf '%s\n' "$o" | jq_ '",".join(x["id"] for x in d["installed"])')"
check "  файлы на месте" "yes" "$([ -x root/foo/bin/foo ] && [ -f root/net1/plugin.json ] && [ -f root/foo/MANIFEST.sig ] && echo yes)"
check "  .stage и .prev пусты" "" "$(ls root/.stage root/.prev 2>/dev/null | grep -v ':$' | tr -d '\n')"
check "  postinst с пустой прежней версией" "postinst foo " "$(cat postinst.log)"
o="$(P list --json)"
check "list: состояние, репозиторий, доверие" "enabled splify2 official" \
    "$(printf '%s\n' "$o" | jq_ '[p["state"]+" "+p["repo"]+" "+p["trust"] for p in d["plugins"] if p["id"]=="foo"][0]')"
check "  поля манифеста: kinds, compat, used_by" "['tunnel:foo'] ^1.0 ['foo']" \
    "$(printf '%s\n' "$o" | jq_ 'str([p for p in d["plugins"] if p["id"]=="foo"][0]["kinds"])+" "+[p for p in d["plugins"] if p["id"]=="foo"][0]["compat"]["steer-api"]+" "+str([p for p in d["plugins"] if p["id"]=="net1"][0]["used_by"])')"
check "  state.json: from network" "network" "$(jq_ 'd["plugins"]["foo"]["from"]' < etc/state.json)"
has "keep.d: каталоги плагинов и keep" "/etc/foo" "$(cat keepd)"
has "  и корень плагинов" "$T/root/" "$(cat keepd)"
check "status foo: файлы сходятся с MANIFEST" "True" "$(P status foo --json | jq_ 'd["plugins"][0]["files_ok"]')"
echo x >> root/foo/bin/foo
check "  испорченный файл виден" "False" "$(P status foo --json | jq_ 'd["plugins"][0]["files_ok"]')"
P install foo 1.0.0 --json >/dev/null 2>&1   # та же версия — нечего делать, файл остаётся испорченным
cp src/foo-1.0.0/bin/foo root/foo/bin/foo

# ---- несовместимая версия ----
o="$(P install neu --json 2>/dev/null)"
check "install neu: взята совместимая 1.0.0 (2.0.0 требует steer-api ^9)" "1.0.0" "$(printf '%s\n' "$o" | jq_ 'd["version"]')"
o="$(P install neu 2.0.0 --json 2>/dev/null)"; rc=$?
check "install neu 2.0.0: отказ" "1" "$rc"
has "  причина с числами" "требует steer-api ^9.0, у ядра 1.7" "$o"
o="$(P install cry --json 2>/dev/null)"
check "install cry: взята 1.0.0 (2.0.0 требует библиотеки ядра steer-crypto ^9)" "1.0.0" "$(printf '%s\n' "$o" | jq_ 'd["version"]')"
o="$(P install cry 2.0.0 --json 2>/dev/null)"; rc=$?
check "install cry 2.0.0: отказ" "1" "$rc"
has "  причина: ось и обе версии" "требует steer-crypto ^9.0, у ядра $PM_EXPECT_CRYPTO" "$o"
o="$(STEER_PLUGIN_CRYPTO= P install cry 2.0.0 --json 2>/dev/null)"
has "  ядро без библиотек (статическая сборка): «нет»" "требует steer-crypto ^9.0, у ядра нет" "$o"

# ---- место ----
o="$(STEER_PLUGIN_FREE=1000 P install big --json 2>/dev/null)"; rc=$?
check "нет места: отказ" "1" "$rc"
has "  называет нужное и свободное" "нужно 294 КБ, свободно 1 КБ" "$o"
check "  ничего не поставлено" "no" "$([ -d root/big ] && echo yes || echo no)"
o="$(STEER_PLUGIN_FREE=100000000:10 P install big --json 2>/dev/null)"
has "  во /tmp тоже считается" "нет места во временном каталоге" "$o"

# ---- облегчённый вариант, когда на полный нет места ----
o="$(STEER_PLUGIN_FREE=200000 P install tg --json 2>/dev/null)"; rc=$?
check "на полный tg нет места, облегчённый помещается: поставлен lite" "0 lite" "$rc $(jq_ 'd["plugins"]["tg"].get("variant","full")' < etc/state.json)"
has "  причина в state.json с числами" "облегчённый вариант: на полный нет места" "$(jq_ 'd["plugins"]["tg"]["why"]' < etc/state.json)"
P remove tg --json >/dev/null 2>&1

# ---- подмена архива на зеркале ----
cp repo/bar/1.0.0/bar-1.0.0-all.s2p bar.orig
printf 'X' | dd of=repo/bar/1.0.0/bar-1.0.0-all.s2p bs=1 seek=100 conv=notrunc 2>/dev/null
o="$(P install bar --json 2>/dev/null)"; rc=$?
check "подменённый архив: отказ" "1" "$rc"
has "  по сумме из подписанного индекса" "не совпал с подписанным индексом" "$o"
cp bar.orig repo/bar/1.0.0/bar-1.0.0-all.s2p
# Архив длиннее размера из подписанного индекса: отказ на байте сверх него, а не после скачивания
# мегабайта на флеш; во временном каталоге ничего не остаётся.
BARSZ=$(wc -c < bar.orig | tr -d ' ')
head -c 1048576 /dev/zero >> repo/bar/1.0.0/bar-1.0.0-all.s2p
o="$(P install bar --json 2>/dev/null)"; rc=$?
check "архив длиннее размера из индекса: отказ" "1" "$rc"
has "  подмена, с размером из индекса" "байт — больше $BARSZ) — подмена" "$o"
check "  во временном каталоге пусто" "" "$(ls tmp 2>/dev/null | grep '\.s2p$')"
cp bar.orig repo/bar/1.0.0/bar-1.0.0-all.s2p
# Индекс зеркала больше 16 МиБ — отказ с числом до чтения в память.
cp repo/index.json index.orig
python3 -c 'import sys; open(sys.argv[1], "w").write("{" + " " * (17 << 20) + "}")' repo/index.json
rm -rf run/splify2
o="$(P search --json 2>/dev/null)"
has "индекс больше 16 МиБ: отказ с числом" "байт — больше 16777216" "$o"
cp index.orig repo/index.json
rm -rf run/splify2

# ---- чужой ключ ----
o="$(P install evil --json 2>/dev/null)"; rc=$?
check "архив протокола подписан ключом plugins: отказ" "1" "$rc"
has "  называет номер ключа" "подписан ключом $(sed -n 2p plg.pub | python3 -c 'import sys,base64;print(base64.b64decode(sys.stdin.read())[2:10].hex())')" "$o"
# Индекс, подписанный чужим ключом (зеркало подменило и индекс, и подпись).
cp -r repo repo.good
"$S2P" index dist -o repo --repo splify2 --pub proto.pub --pub plg.pub --key evil.sec --mirror https://127.0.0.1:1/ \
    --meta meta.json --replace >/dev/null 2>&1
rm -rf run/splify2
o="$(P search --json 2>/dev/null)"
has "индекс чужим ключом не принят" "такого ключа у ядра нет" "$o"
rm -rf repo && mv repo.good repo

# Подписанные индексы с чужим id и истёкшим сроком: проверяем не только отказ,
# но и сохранение значений из разобранного документа в диагностике.
cp repo/index.json index.good
cp repo/index.json.sig index.good.sig
"$S2P" index dist -o foreign-index --repo other --pub proto.pub --pub plg.pub --key idx.sec \
    --mirror https://127.0.0.1:1/ --meta meta.json >/dev/null 2>&1 || exit 1
cp foreign-index/index.json repo/index.json
cp foreign-index/index.json.sig repo/index.json.sig
rm -rf run/splify2
o="$(P search --json 2>/dev/null)"
has "чужой подписанный индекс называет его id" "назван «other»" "$o"
"$S2P" index dist -o expired-index --repo splify2 --pub proto.pub --pub plg.pub --key idx.sec \
    --mirror https://127.0.0.1:1/ --meta meta.json --now 2001-01-01T00:00:00Z >/dev/null 2>&1 || exit 1
cp expired-index/index.json repo/index.json
cp expired-index/index.json.sig repo/index.json.sig
rm -rf run/splify2
o="$(P search --json 2>/dev/null)"
has "просроченный индекс называет срок" "просрочен (2001-01-31T00:00:00Z)" "$o"
cp index.good repo/index.json
cp index.good.sig repo/index.json.sig

# ---- откат индекса ----
cp etc/repos.d/splify2.json repo.bak
python3 - etc/repos.d/splify2.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["last_generated"] = "2099-01-01T00:00:00Z"; json.dump(d, open(sys.argv[1], "w"))
PY
rm -rf run/splify2
o="$(P search --json 2>/dev/null)"
has "индекс старее виденного отвергнут" "старее уже виденного" "$o"
has "отказ отката называет сохранённое время" "2099-01-01T00:00:00Z" "$o"
has "отказ отката называет время индекса" "$(jq_ 'd["generated"]' < repo/index.json)" "$o"
cp repo.bak etc/repos.d/splify2.json

# ---- обновление и откат ----
mk foo 1.1.0 ',"requires":{"plugins":{"net1":"^1.2"}},"steer":{"commands":[{"name":"foo-hello","prog":"bin/foo"}],"kinds":[{"name":"tunnel:foo","helper":{"prog":"bin/foo"}}]},"scripts":{"postinst":"scripts/postinst"},"keep":["/etc/foo"],"permissions":["fs:/etc/foo"]' 3
build src/foo-1.1.0 proto.sec
index
P search --json >/dev/null 2>&1   # list берёт только кэш индекса; search освежает его
check "list: доступно обновление 1.1.0" "1.1.0" "$(P list --json | jq_ '[p["update"] for p in d["plugins"] if p["id"]=="foo"][0]')"
: > postinst.log
o="$(P update foo --json 2>err.txt)"; rc=$?
check "update foo до 1.1.0 с упавшим postinst: отказ" "1" "$rc"
has "  причина — проверка здоровья и возврат" "возвращена прежняя версия" "$o"
check "  стоит прежняя 1.0.0" "foo 1.0.0" "$(root/foo/bin/foo)"
check "  state.json: 1.0.0, 1.1.0 в bad_versions" "1.0.0 True" \
    "$(jq_ 'd["plugins"]["foo"]["version"]+" "+str("1.1.0" in d["plugins"]["foo"]["bad_versions"])' < etc/state.json)"
check "  .prev убран" "no" "$([ -d root/.prev/foo ] && echo yes || echo no)"
o="$(P update foo --json 2>/dev/null)"
check "повторное обновление 1.1.0 не берёт" "[]" "$(printf '%s\n' "$o" | jq_ 'str(d["updated"])')"
mk foo 1.2.0 ',"requires":{"plugins":{"net1":"^1.2"}},"steer":{"commands":[{"name":"foo-hello","prog":"bin/foo"}],"kinds":[{"name":"tunnel:foo","helper":{"prog":"bin/foo"}}]},"scripts":{"postinst":"scripts/postinst"},"keep":["/etc/foo"],"permissions":["fs:/etc/foo"]' 0
build src/foo-1.2.0 proto.sec
index
: > postinst.log
# Подписанный локальный плагин не попадает в dist, откуда строится индекс: как внешний tgws.
mk tgws 1.0.0 ''
"$S2P" build src/tgws-1.0.0 --key plg.sec -o local-dist >/dev/null || exit 1
P install --file local-dist/tgws-1.0.0-all.s2p --json >/dev/null || exit 1
find root/tgws -type f | sort | xargs sha256sum > tgws.sums
local_state=$(jq_ 'd["plugins"]["tgws"]' < etc/state.json)
o="$(P update --json 2>/dev/null)"; rc=$?
check "update (все): foo 1.0.0 → 1.2.0" "0 foo 1.2.0 1.0.0" "$rc $(printf '%s\n' "$o" | jq_ '" ".join(x["id"]+" "+x["version"]+" "+x["old"] for x in d["updated"])')"
check "  update сохранил файлы внешнего tgws" "0" "$(sha256sum -c tgws.sums >/dev/null; echo $?)"
check "  update сохранил запись tgws из --file" "$local_state" "$(jq_ 'd["plugins"]["tgws"]' < etc/state.json)"
P remove tgws --json >/dev/null || exit 1
check "  postinst получил прежнюю версию" "postinst foo 1.0.0" "$(cat postinst.log)"
check "  на месте 1.2.0" "foo 1.2.0" "$(root/foo/bin/foo)"
o="$(P install foo 1.1.0 --json 2>/dev/null)"; rc=$?
check "явная версия из bad_versions ставится только явно (и откатывается снова)" "1" "$rc"

# ---- фоновое обновление: окно, отзыв по безопасности ----
mk foo 1.3.0 ',"requires":{"plugins":{"net1":"^1.2"}},"steer":{"commands":[{"name":"foo-hello","prog":"bin/foo"}],"kinds":[{"name":"tunnel:foo","helper":{"prog":"bin/foo"}}]},"scripts":{"postinst":"scripts/postinst"},"keep":["/etc/foo"],"permissions":["fs:/etc/foo"]' 0
build src/foo-1.3.0 proto.sec
index
WIN="$(python3 -c 'import time; t=time.localtime(time.time()+7200); u=time.localtime(time.time()+10800); print("%02d:%02d-%02d:%02d" % (t.tm_hour, t.tm_min, u.tm_hour, u.tm_min))')"
python3 - etc/state.json "$WIN" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["auto_window"] = sys.argv[2]; json.dump(d, open(sys.argv[1], "w"))
PY
o="$(P update --auto --json 2>/dev/null)"
check "update --auto вне окна: ждёт окна" "[] 1" "$(printf '%s\n' "$o" | jq_ 'str(d["updated"])+" "+str(d["waiting"])')"
check "  срок следующего прохода — к началу окна" "yes" "$(python3 - etc/state.json "$WIN" <<'PY'
import json, sys, time, calendar
d = json.load(open(sys.argv[1])); nx = calendar.timegm(time.strptime(d["auto"]["next"], "%Y-%m-%dT%H:%M:%SZ"))
print("yes" if 7000 < nx - time.time() < 7200 + 700 else "no %s" % (nx - time.time()))
PY
)"
check "  last_check записан" "yes" "$(jq_ '"yes" if d["auto"]["last_check"] else "no"' < etc/state.json)"
o="$(P update --auto --if-stale --json 2>/dev/null)"
has "--if-stale: проверка была только что — пропуск" "skipped" "$o"
"$S2P" index dist -o repo --repo splify2 --pub proto.pub --pub plg.pub --key idx.sec --mirror https://127.0.0.1:1/ \
    --meta meta.json --yank foo@1.2.0 --why "уязвимость" --security >/dev/null 2>&1
P search --json >/dev/null 2>&1
check "list: стоящая отозвана по безопасности" "уязвимость True" \
    "$(P list --json | jq_ '[str(p.get("yanked"))+" "+str(p.get("update_security")) for p in d["plugins"] if p["id"]=="foo"][0]')"
o="$(P update --auto --json 2>/dev/null)"
check "update --auto: отозванная по безопасности меняется сразу, вне окна" "foo 1.3.0" \
    "$(printf '%s\n' "$o" | jq_ '" ".join(x["id"]+" "+x["version"] for x in d["updated"])')"

# ---- autoupdate, enable, disable ----
P autoupdate foo off --json >/dev/null
check "autoupdate off" "False" "$(jq_ 'd["plugins"]["foo"]["auto_update"]' < etc/state.json)"
P autoupdate foo on --json >/dev/null
P disable foo --json >/dev/null
check "disable" "disabled" "$(jq_ 'd["plugins"]["foo"]["state"]' < etc/state.json)"
P enable foo --json >/dev/null
check "enable" "enabled" "$(jq_ 'd["plugins"]["foo"]["state"]' < etc/state.json)"

# У стоящего foo диапазон ^1.2 разрешает обновление net1. Решает проба настоящего
# конструктора s2pcheck.c с отпечатком 1.9.10 из abi.lst и с текущим заголовком.
if [ "$(uname -m)" = x86_64 ]; then
    mkdir -p candidate/lib
    cp -R "$ROOT/plugins/net1/." candidate/
    n1ver="$(jq_ 'd["version"]' < candidate/plugin.json)"
    n1old="$(awk '$1 == "1.9.10" {print $3}' "$ROOT/build/net1/abi.lst")"
    cat > old.h <<E
#include "s2pnet.h"
#undef S2P_NET_ABI_MINOR
#define S2P_NET_ABI_MINOR 8
#define s2p_net_fingerprint_calc() UINT64_C(0x$n1old)
E
    # Сборка до расширения qc_cfg уже называла свой ABI 1.9.
    echo '#include "s2pnet.h"
#define s2p_net_fingerprint_calc() UINT64_C(0xe4b4d7d54aab128e)' > draft.h
    sed 's/e4b4d7d54aab128e/e4983fb090285882/' draft.h > before-xhttp.h
    echo 'int main(void) { return 3; }' > main.c
    (
        cd "$ROOT" || exit 1
        . build/sources.sh
        set --
        for dir in $(profile_var INC_DIRS); do set -- "$@" "-I$dir"; done
        lib="$T/candidate/lib/libs2p-net.so.1"
        $CC "$@" -shared -fPIC src/net1/s2pnet.c -Wl,-soname,libs2p-net.so.1 -o "$lib" || exit 1
        $CC "$@" -include "$T/old.h" src/net1/s2pcheck.c "$T/main.c" "$lib" -o "$T/old" || exit 1
        $CC "$@" -include "$T/draft.h" src/net1/s2pcheck.c "$T/main.c" "$lib" -o "$T/draft" || exit 1
        $CC "$@" -include "$T/before-xhttp.h" src/net1/s2pcheck.c "$T/main.c" "$lib" -o "$T/before-xhttp" || exit 1
        $CC "$@" src/net1/s2pcheck.c "$T/main.c" "$lib" -o "$T/new"
    ) || exit 1
    "$S2P" build candidate --arch x86_64 --key proto.sec -o . >/dev/null || exit 1
    cp root/foo/bin/foo original
    cp old root/foo/bin/foo
    o="$(P install --file "net1-$n1ver-x86_64.s2p" --json 2>err.txt)"; rc=$?
    check "net1: отказ до подмены со старым плагином" "1 plugin.lib_abi_breaks foo 1.2.0" \
        "$rc $(printf '%s' "$o" | jq_ 'd.get("code","")+" "+d.get("args",{}).get("deps","")') $(jq_ 'd["version"]' < root/net1/plugin.json)"
    has "  причина и способ обновления" "у плагина $n1old" "$o"
    has "  обновление вместе" "steer plugin migrate" "$o"
    cp draft root/foo/bin/foo
    o="$(P install --file "net1-$n1ver-x86_64.s2p" --json 2>err.txt)"; rc=$?
    check "net1: несовместимый qc_cfg при том же minor" "1 1.2.0" "$rc $(jq_ 'd["version"]' < root/net1/plugin.json)"
    has "  причина — прежний отпечаток ABI 1.9" "у плагина e4b4d7d54aab128e" "$o"
    cp before-xhttp root/foo/bin/foo
    o="$(P install --file "net1-$n1ver-x86_64.s2p" --json 2>err.txt)"; rc=$?
    check "net1: несовместимый XHTTP при том же minor" "1 1.2.0" "$rc $(jq_ 'd["version"]' < root/net1/plugin.json)"
    has "  причина — прежний отпечаток XHTTP" "у плагина e4983fb090285882" "$o"
    cp new root/foo/bin/foo
    P install --file "net1-$n1ver-x86_64.s2p" --json >out.txt 2>err.txt
    check "net1: с новым плагином обновление проходит" "0 $n1ver" "$? $(jq_ 'd["version"]' < root/net1/plugin.json)"
    cp original root/foo/bin/foo
fi

# ---- удаление ----
o="$(P remove net1 --json 2>/dev/null)"; rc=$?
check "remove net1, нужный foo: отказ" "1" "$rc"
has "  называет зависимого" "нужен плагинам foo" "$o"
check "  машинная часть: code и args (docs/errors.md)" "plugin.needed_by_plugins plugin=net1 users=foo" \
    "$(printf '%s' "$o" | jq_ 'd["code"]+" id="+d["args"]["id"]+" users="+d["args"]["users"]' | sed 's/ id=/ plugin=/')"
printf 'outputs:\n  nl: { kind: tunnel, protocol: foo, subscription: sub/nl }\n  de: { kind: tunnel, protocol: foo }\n' > spec.yaml
mkdir -p etc/conf/foo && echo 1 > etc/conf/foo/x
o="$(P remove foo --json 2>/dev/null)"; rc=$?
check "remove foo, чей вид в спеке: отказ" "1" "$rc"
has "  называет выходы" "выходы nl, de — вида tunnel:foo" "$o"
check "  машинная часть: plugin.needed_by_outputs, outputs в args" "plugin.needed_by_outputs" "$(printf '%s' "$o" | jq_ 'd["code"]')"
o="$(P remove nosuch --json 2>/dev/null)"
check "remove неустановленного: plugin.not_installed и id" "plugin.not_installed nosuch" "$(printf '%s' "$o" | jq_ 'd["code"]+" "+d["args"]["id"]')"
o="$(P install 'a b' --json 2>/dev/null)"
check "install с негодным именем: plugin.bad_name, args пуст" "plugin.bad_name {}" "$(printf '%s' "$o" | jq_ 'd["code"]+" "+str(d["args"])')"
o="$(P remove foo --force --json 2>/dev/null)"; rc=$?
check "remove --force" "0" "$rc"
check "  каталог и запись убраны, настройки остались" "no no yes" \
    "$([ -d root/foo ] && echo yes || echo no) $(python3 -c 'import json;print("yes" if "foo" in json.load(open("etc/state.json"))["plugins"] else "no")') $([ -f etc/conf/foo/x ] && echo yes || echo no)"
mkdir -p etc/conf/net1 && echo 1 > etc/conf/net1/x
P remove net1 --purge --json >/dev/null 2>&1
check "remove --purge убирает и настройки" "no no" "$([ -d root/net1 ] && echo yes || echo no) $([ -d etc/conf/net1 ] && echo yes || echo no)"
rm -f spec.yaml

# ---- системные пакеты и пути ядра ----
cat > pkg.sh <<E
#!/bin/sh
case "\$1" in
installed) grep -qx "\$2" "$T/pkgs" 2>/dev/null ;;
add) [ "\$2" = kmod-test ] && echo "\$2" >> "$T/pkgs" && echo "add \$2" >> "$T/pkg.log" ;;
esac
E
chmod 755 pkg.sh
o="$(STEER_PLUGIN_PKG="$T/pkg.sh" P install pk --json 2>/dev/null)"; rc=$?
check "requires.system: пакет поставлен менеджером" "0 add kmod-test" "$rc $(cat pkg.log 2>/dev/null)"
check "  записан в system_ours и system плагина" "kmod-test kmod-test" \
    "$(jq_ '" ".join(d["system_ours"])+" "+" ".join(d["plugins"]["pk"]["system"])' < etc/state.json)"
# Альтернативы «a|b»: пробуются по порядку, пока одна не встанет. Заглушка pkga.sh ставит только имена из
# переменной PKG_OK и пишет каждую попытку в pkg.log; отказ печатает, как apk, последней строкой.
cat > pkga.sh <<E
#!/bin/sh
case "\$1" in
installed) grep -qx "\$2" "$T/pkgs" 2>/dev/null ;;
add) echo "try \$2" >> "$T/pkg.log"
    case " \$PKG_OK " in *" \$2 "*) echo "\$2" >> "$T/pkgs" ;; *) echo "fetch"; echo "ERROR: \$2 (no such package)" >&2; exit 1 ;; esac ;;
esac
E
chmod 755 pkga.sh
P remove pk --json >/dev/null 2>&1
: > pkgs; : > pkg.log
o="$(STEER_PLUGIN_PKG="$T/pkga.sh" PKG_OK="" P install pk --json 2>/dev/null)"; rc=$?
check "requires.system a|b: не встала ни одна — отказ, пробовались обе по порядку" "1 try kmod-test try kmod-alt" "$rc $(tr '\n' ' ' < pkg.log | sed 's/ $//')"
check "  code и список всех альтернатив в args" "plugin.packages_failed pk kmod-test, kmod-alt" \
    "$(printf '%s' "$o" | jq_ 'd["code"]+" "+d["args"]["id"]+" "+d["args"]["pkgs"]')"
has "  текст называет обе" "не поставился ни один из пакетов kmod-test, kmod-alt" "$o"
has "  и причину утилиты по каждой" "kmod-test: ERROR: kmod-test (no such package); kmod-alt: ERROR: kmod-alt (no such package)" "$o"
check "  плагин не встал" "no" "$(jq_ '"yes" if "pk" in d["plugins"] else "no"' < etc/state.json)"
: > pkg.log
o="$(STEER_PLUGIN_PKG="$T/pkga.sh" P ensure pk --pkg standin-pkg --json 2>/dev/null)"; rc=$?
check "  изнутри транзакции пакета: отказ без вызова утилиты" "1 " "$rc $(cat pkg.log)"
has "    называет все альтернативы и пакет транзакции" "нужен один из пакетов kmod-test, kmod-alt — поставьте его после установки standin-pkg" "$o"
has "    code" '"plugin.needs_package_any_after"' "$o"
o="$(STEER_PLUGIN_PKG="$T/pkga.sh" PKG_OK="kmod-alt" P install pk --json 2>err.txt)"; rc=$?
check "requires.system a|b: первой в фидах нет — встала вторая" "0 try kmod-test try kmod-alt" "$rc $(tr '\n' ' ' < pkg.log | sed 's/ $//')"
check "  в system плагина и в system_ours — та, что поставлена" "kmod-alt True False" \
    "$(jq_ '" ".join(d["plugins"]["pk"]["system"])+" "+str("kmod-alt" in d["system_ours"])+" "+str("kmod-test" in d["plugins"]["pk"]["system"])' < etc/state.json)"
has "  ход работ называет пробуемый пакет" "пакет kmod-alt для pk (вариант 2 из 2)" "$(cat err.txt)"
P remove pk --json >/dev/null 2>&1
echo kmod-alt > pkgs; : > pkg.log
o="$(STEER_PLUGIN_PKG="$T/pkga.sh" PKG_OK="kmod-test kmod-alt" P install pk --json 2>/dev/null)"; rc=$?
check "requires.system a|b: вторая уже стоит — ничего не ставится" "0 " "$rc $(cat pkg.log)"
check "  и в system плагина ничего не записано" "" "$(jq_ '" ".join(d["plugins"]["pk"].get("system", []))' < etc/state.json)"
# Первая уже стоит: ничего не ставится, и плагину пакет не записывается — снятие плагина его не снимет.
P remove pk --json >/dev/null 2>&1
echo kmod-test > pkgs; : > pkg.log
o="$(STEER_PLUGIN_PKG="$T/pkga.sh" PKG_OK="kmod-test kmod-alt" P install pk --json 2>/dev/null)"; rc=$?
check "requires.system a|b: первая уже стоит — ничего не ставится" "0 " "$rc $(cat pkg.log)"
check "  и в system плагина ничего не записано" "" "$(jq_ '" ".join(d["plugins"]["pk"].get("system", []))' < etc/state.json)"
# Обе в фидах: ставится первая, вторая не пробуется.
P remove pk --json >/dev/null 2>&1
: > pkgs; : > pkg.log
o="$(STEER_PLUGIN_PKG="$T/pkga.sh" PKG_OK="kmod-test kmod-alt" P install pk --json 2>/dev/null)"; rc=$?
check "requires.system a|b: обе в фидах — встала первая, вторая не пробовалась" "0 try kmod-test" "$rc $(tr '\n' ' ' < pkg.log | sed 's/ $//')"
check "  в system плагина — первая" "kmod-test" "$(jq_ '" ".join(d["plugins"]["pk"].get("system", []))' < etc/state.json)"
P remove pk --json >/dev/null 2>&1
o="$(P install kern --json 2>/dev/null)"; rc=$?
check "requires.kernel: пути нет — отказ" "1" "$rc"
has "  называет путь" "нет /nonexistent/steer-test-path" "$o"

# ---- steer.links (steer-api 1.3): пути в системе, которые ведёт менеджер ----
# Корень путей — STEER_PLUGIN_SYSROOT; владелец пути в базе пакетов — STEER_PLUGIN_PKG owner.
export STEER_PLUGIN_SYSROOT="$T/sys"
mkdir -p sys/usr/bin
python3 - meta.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for i in ("ln", "lnbad", "lnocc", "lndup", "lnsys"): d["plugins"][i] = {"key_role": "plugins"}
json.dump(d, open(sys.argv[1], "w"))
PY
LNF='"steer":{"links":[{"path":"/usr/bin/lnprog","target":"bin/ln"},{"path":"/etc/config/lnconf","target":"defaults/lnconf","mode":"conf"}]},"permissions":["fs:/usr/bin/lnprog","fs:/etc/config/lnconf"]'
mkln() {  # ВЕРСИЯ ДОП_ПОЛЯ [postinst-код]
    mk ln "$1" ",$2" ${3:-}
    mkdir -p "src/ln-$1/defaults"; echo "option x default" > "src/ln-$1/defaults/lnconf"
    [ -f "src/ln-$1/bin/lnextra" ] || cp "src/ln-$1/bin/ln" "src/ln-$1/bin/lnextra"
    build "src/ln-$1" plg.sec
}
mkln 1.0.0 "$LNF"
mk lnbad 1.0.0 ',"steer":{"links":[{"path":"/usr/bin/lnbad","target":"bin/lnbad"}]}'
mk lnocc 1.0.0 ',"steer":{"links":[{"path":"/usr/bin/occ","target":"bin/lnocc"}]},"permissions":["fs:/usr/bin/occ"]'
mk lndup 1.0.0 ',"steer":{"links":[{"path":"/usr/bin/lnprog","target":"bin/lndup"}]},"permissions":["fs:/usr/bin/lnprog"]'
mk lnsys 1.0.0 ',"requires":{"system":["standin-pkg"]},"permissions":["system-packages"]'
for p in lnocc lndup lnsys; do build "src/$p-1.0.0" plg.sec; done
# Два разных барьера: SDK обязан отклонить неверный манифест до сборки;
# менеджер должен проверять также архивы, созданные не этим упаковщиком.
"$S2P" build src/lnbad-1.0.0 --key plg.sec -o dist >lnbad-build.out 2>lnbad-build.err; rc=$?
check "links: SDK отвергает путь без fs" "yes" "$([ "$rc" -ne 0 ] && echo yes || echo no)"
has "  SDK называет отсутствие права" "не разрешена правом fs:" "$(cat lnbad-build.err)"
# Контрольный корректный unsigned-архив от того же SDK; меняем только plugin.json
# и его запись в MANIFEST, сохраняя порядок/режимы. Это намеренно не подписанный
# вредоносный fixture для --file --unsigned, а не артефакт SDK или релиза.
mk lnfixture 1.0.0 ',"steer":{"links":[{"path":"/usr/bin/lnfixture","target":"bin/lnfixture"}]},"permissions":["fs:/usr/bin/lnfixture"]'
"$S2P" build src/lnfixture-1.0.0 --unsigned -o udist >/dev/null 2>lnfixture-build.err || { cat lnfixture-build.err; exit 1; }
python3 - udist/lnfixture-1.0.0-all.s2p udist/lnfixture-bad.s2p <<'PYFIX'
import hashlib, io, json, sys, tarfile
with tarfile.open(sys.argv[1], 'r:gz') as src:
    entries = [(m, src.extractfile(m).read() if m.isfile() else None) for m in src]
assert [m.name for m, _ in entries[:3]] == ['plugin.json', 'MANIFEST', 'MANIFEST.sig']
assert entries[2][1] == b''
doc = json.loads(entries[0][1]); del doc['permissions']
data = (json.dumps(doc, separators=(',', ':')) + '\n').encode()
manifest = entries[1][1].decode().splitlines()
for i, line in enumerate(manifest):
    fields = line.split(' ', 3)
    if len(fields) == 4 and fields[3] == 'plugin.json':
        fields[0], fields[1] = hashlib.sha256(data).hexdigest(), str(len(data))
        manifest[i] = ' '.join(fields)
        break
else: raise SystemExit('plugin.json отсутствует в MANIFEST')
entries[0] = (entries[0][0], data)
entries[1] = (entries[1][0], ('\n'.join(manifest) + '\n').encode())
with tarfile.open(sys.argv[2], 'w:gz', format=tarfile.USTAR_FORMAT) as dst:
    for m, content in entries:
        if content is not None:
            m.size = len(content)
        dst.addfile(m, io.BytesIO(content) if content is not None else None)
PYFIX
[ "$?" = 0 ] || { echo "lnfixture: не удалось подготовить архив"; exit 1; }
index
P search --json >/dev/null 2>&1
o="$(P install ln --json 2>err.txt)"; rc=$?
check "links: install ln" "0" "$rc"
check "  ссылка ведёт в каталог плагина" "$T/root/ln/bin/ln" "$(readlink sys/usr/bin/lnprog)"
check "  программа запускается по системному пути" "ln 1.0.0" "$(sys/usr/bin/lnprog)"
check "  копия настроек (mode: conf) на месте" "option x default" "$(cat sys/etc/config/lnconf)"
has "  копия настроек — в keep.d" "/etc/config/lnconf" "$(cat keepd)"
echo "option x mine" > sys/etc/config/lnconf
mkln 1.1.0 "$LNF"
index
P search --json >/dev/null 2>&1
o="$(P update ln --json 2>/dev/null)"; rc=$?
check "links: обновление ln 1.1.0" "0 ln 1.1.0" "$rc $(sys/usr/bin/lnprog)"
check "  правленые настройки не перезаписаны" "option x mine" "$(cat sys/etc/config/lnconf)"
# 1.2.0 добавляет путь и падает в postinst: откат возвращает 1.1.0, новый путь снят, прежний цел.
mkln 1.2.0 '"steer":{"links":[{"path":"/usr/bin/lnprog","target":"bin/ln"},{"path":"/usr/bin/lnextra","target":"bin/lnextra"},{"path":"/etc/config/lnconf","target":"defaults/lnconf","mode":"conf"}]},"permissions":["fs:/usr/bin/","fs:/etc/config/lnconf"],"scripts":{"postinst":"scripts/postinst"}' 3
index
P search --json >/dev/null 2>&1
o="$(P update ln --json 2>/dev/null)"; rc=$?
check "links: обновление с упавшим postinst — откат" "1 ln 1.1.0" "$rc $(sys/usr/bin/lnprog)"
has "  откат — по postinst, а не по проверке манифеста" "возвращена прежняя версия" "$o"
check "  путь новой версии снят при откате" "no" "$([ -e sys/usr/bin/lnextra ] || [ -L sys/usr/bin/lnextra ] && echo yes || echo no)"
o="$(P install --file udist/lnfixture-1.0.0-all.s2p --unsigned --json 2>/dev/null)"; rc=$?
check "links: контрольный архив SDK устанавливается" "0" "$rc"
P remove lnfixture --force --json >/dev/null 2>&1
o="$(P install --file udist/lnfixture-bad.s2p --unsigned --json 2>/dev/null)"; rc=$?
check "links: менеджер отвергает архив без fs" "1 plugin.link_perm" "$rc $(printf '%s\n' "$o" | jq_ 'd["code"]')"
has "  менеджер называет запрещённую ссылку" "ссылка /usr/bin/lnfixture без права fs:" "$o"
check "  ссылка не создана" "no" "$([ -e sys/usr/bin/lnfixture ] || [ -L sys/usr/bin/lnfixture ] && echo yes || echo no)"
check "  плагин не установлен" "no" "$([ -e root/lnfixture ] && echo yes || echo no)"
o="$(P install lndup --json 2>/dev/null)"; rc=$?
check "links: путь чужого плагина — отказ" "1" "$rc"
has "  называет плагин" "путь /usr/bin/lnprog уже занят плагином ln" "$o"
echo real > sys/usr/bin/occ
cat > pkgo.sh <<E
#!/bin/sh
case "\$1" in
owner) [ "\$2" = /usr/bin/occ ] && echo real-pkg ;;
installed) false ;;
*) exit 1 ;;
esac
E
chmod 755 pkgo.sh
o="$(STEER_PLUGIN_PKG="$T/pkgo.sh" P install lnocc --json 2>/dev/null)"; rc=$?
check "links: путь занят файлом пакета — отказ" "1" "$rc"
has "  называет пакет" "/usr/bin/occ принадлежит пакету real-pkg" "$o"
check "  чужой файл цел" "real" "$(cat sys/usr/bin/occ)"
rm -f sys/usr/bin/lnprog
o="$(P ensure ln --json 2>/dev/null)"; rc=$?
check "links: ensure стоящего плагина возвращает убранную ссылку" "0 ln 1.1.0" "$rc $(sys/usr/bin/lnprog)"
o="$(P remove ln --json 2>/dev/null)"; rc=$?
check "links: снятие убирает ссылку, настройки остаются" "0 no option x mine" \
    "$rc $([ -L sys/usr/bin/lnprog ] && echo yes || echo no) $(cat sys/etc/config/lnconf)"
P install ln 1.1.0 --json >/dev/null 2>&1
P remove ln --purge --json >/dev/null 2>&1
check "  --purge убирает и копию настроек" "no" "$([ -e sys/etc/config/lnconf ] && echo yes || echo no)"
# requires.system изнутри транзакции пакета (скрипт пакета standin-pkg зовёт ensure --pkg standin-pkg):
# пакета ещё нет в базе, и звать apk нельзя — пакет считается стоящим.
o="$(STEER_PLUGIN_PKG="$T/pkgo.sh" P install lnsys --json 2>/dev/null)"; rc=$?
check "requires.system: пакета нет, поставить нечем — отказ" "1" "$rc"
o="$(STEER_PLUGIN_PKG="$T/pkgo.sh" P ensure lnsys --pkg standin-pkg --json 2>/dev/null)"; rc=$?
check "  --pkg standin-pkg: пакет этой транзакции считается стоящим" "0" "$rc"
P remove lnsys --json >/dev/null 2>&1
unset STEER_PLUGIN_SYSROOT

# ---- steer.platform (steer-api 1.4): настройки платформы от включённых плагинов ----
python3 - meta.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for i in ("pf", "pf2"): d["plugins"][i] = {"key_role": "plugins"}
json.dump(d, open(sys.argv[1], "w"))
PY
mk pf 1.0.0 ',"steer":{"platform":{"mark_field":"0x000000ff","rule_pref":100,"mark_restore":true,"router_self":true}}'
mk pf2 1.0.0 ',"steer":{"platform":{"mark_field":"0x0000ff00","router_self":false}}'
for p in pf pf2; do build "src/$p-1.0.0" plg.sec; done
index
P search --json >/dev/null 2>&1
printf '#!/bin/sh\necho "$1" >> "%s/initd.log"\n' "$T" > initd.sh; chmod 755 initd.sh
export STEER_PLUGIN_INITD="$T/initd.sh"
o="$(P install pf --json 2>/dev/null)"; rc=$?
check "platform: install pf" "0" "$rc"
check "  platform.env — что просит плагин" "STEER_MARK_FIELD=0x000000ff STEER_RULE_PREF=100 STEER_MARK_RESTORE=1 STEER_ROUTER_SELF=1" \
    "$(tr '\n' ' ' < etc/platform.env | sed 's/ $//')"
o="$(P install pf2 --json 2>&1)"; rc=$?
check "platform: второй плагин с другим полем ставится" "0" "$rc"
has "  предупреждение называет обоих" "steer.platform.mark_field: плагин pf2 просит 0x0000ff00, действует 0x000000ff от pf" "$o"
check "  действует стоявший раньше" "STEER_MARK_FIELD=0x000000ff" "$(grep MARK_FIELD etc/platform.env)"
P disable pf --json >/dev/null 2>&1
check "platform: выключенный плагин не просит — действует второй" "STEER_MARK_FIELD=0x0000ff00" "$(cat etc/platform.env)"
P remove pf2 --json >/dev/null 2>&1
check "  ни один не просит — файла нет" "no" "$([ -e etc/platform.env ] && echo yes || echo no)"
P remove pf --json >/dev/null 2>&1
unset STEER_PLUGIN_INITD

# ---- busy ----
python3 - "$T/root/.lock" > lock.ready <<'PY' &
import fcntl, sys, time
f = open(sys.argv[1], "a"); fcntl.flock(f, fcntl.LOCK_EX); print("ok", flush=True); time.sleep(5)
PY
LP=$!
i=0; while [ ! -s lock.ready ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
o="$(P install bar --json 2>/dev/null)"; rc=$?
check "занятый менеджер: busy" "1" "$rc"
has "  слово busy в начале" '"error":"busy:' "$o"
check "  чтение работает и под чужой блокировкой" "0" "$(P list --json >/dev/null 2>&1; echo $?)"
kill $LP 2>/dev/null; wait $LP 2>/dev/null

# ---- задания ----
o="$(P install bar --job --json)"
J="$(printf '%s\n' "$o" | jq_ 'd["job"]')"
check "install --job: номер задания сразу" "yes" "$([ -n "$J" ] && echo yes)"
check "  pid задания записан до ответа (job сразу видит его живым)" "yes" "$([ -s "run/jobs/$J/pid" ] && echo yes)"
i=0; st=running
while [ "$st" = running ] && [ $i -lt 100 ]; do
    st="$(P job "$J" --json | jq_ 'd["state"]')"; sleep 0.1; i=$((i + 1))
done
check "  задание: done" "done" "$st"
check "  итог — ответ менеджера" "bar" "$(P job "$J" --json | jq_ 'd["result"]["id"]')"
check "  нет такого задания" "1" "$(P job 1-1 --json >/dev/null 2>&1; echo $?)"

# ---- установка из файла ----
P remove bar --json >/dev/null 2>&1
"$S2P" build src/bar-1.0.0 --unsigned -o udist >/dev/null 2>&1
o="$(P install --file udist/bar-1.0.0-all.s2p --json 2>/dev/null)"; rc=$?
check "файл без подписи без --unsigned: отказ" "1" "$rc"
has "  причина" "не подписан" "$o"
o="$(P install --file udist/bar-1.0.0-all.s2p --unsigned --json 2>/dev/null)"; rc=$?
check "  с --unsigned — ставится, помечен" "0 unsigned False" \
    "$rc $(P list --json | jq_ '[p["trust"]+" "+str(p["auto_update"]) for p in d["plugins"] if p["id"]=="bar"][0]')"
P remove bar --json >/dev/null 2>&1
o="$(P install --file dist/bar-1.0.0-all.s2p --json 2>/dev/null)"; rc=$?
check "подписанный файл ставится" "0" "$rc"
"$S2P" build src/bar-1.0.0 --key evil.sec -o edist >/dev/null
P remove bar --json >/dev/null 2>&1
o="$(P install --file edist/bar-1.0.0-all.s2p --json 2>/dev/null)"; rc=$?
check "файл чужим ключом: отказ" "1" "$rc"
has "  причина" "такого ключа у ядра нет" "$o"

# ---- id и version из plugin.json архива — в путь только по правилам имени и версии ----
# Архив без подписи, в нём plugin.json с id, уводящим за каталог плагинов (MANIFEST переписан под
# новый plugin.json, заголовок прежний — «bar 1.0.0»): прежде pm_rmrf и rename шли по
# <root>/.stage/<id>-<версия> ДО сверки с заголовком, и мишень снаружи стиралась и подменялась.
# Мишень — $T/evil-1.0.0 и $T/victim с файлом-свидетелем.
craft() {  # ВХОД ВЫХОД ID ВЕРСИЯ
    python3 - "$@" <<'PY'
import hashlib, io, sys, tarfile
src, dst, nid, nver = sys.argv[1:5]
tin = tarfile.open(src, "r:gz")
mem = [(m, tin.extractfile(m).read() if m.isfile() else None) for m in tin.getmembers()]
import json
for i, (m, b) in enumerate(mem):
    if m.name == "plugin.json":
        j = json.loads(b); j["id"] = nid; j["version"] = nver
        pj = json.dumps(j).encode(); mem[i] = (m, pj)
for i, (m, b) in enumerate(mem):
    if m.name == "MANIFEST":
        out = []
        for ln in b.decode().split("\n"):
            f = ln.split(" ", 3)
            if len(f) == 4 and f[3] == "plugin.json":
                ln = "%s %d %s plugin.json" % (hashlib.sha256(pj).hexdigest(), len(pj), f[2])
            out.append(ln)
        mem[i] = (m, "\n".join(out).encode())
tout = tarfile.open(dst, "w:gz", format=tarfile.USTAR_FORMAT)
for m, b in mem:
    if b is not None: m.size = len(b); tout.addfile(m, io.BytesIO(b))
    else: tout.addfile(m)
tout.close()
PY
}
P remove bar --json >/dev/null 2>&1
mkdir -p evil-1.0.0 victim && echo keep > evil-1.0.0/witness && echo keep > victim/witness
craft udist/bar-1.0.0-all.s2p evil-id.s2p ../../evil 1.0.0
o="$(P install --file evil-id.s2p --unsigned --json 2>/dev/null)"; rc=$?
check "plugin.json с id «../../evil»: отказ" "1" "$rc"
has "  код отказа" "plugin.bad_id_version" "$o"
check "  мишень снаружи цела" "keep" "$(cat evil-1.0.0/witness 2>/dev/null)"
craft udist/bar-1.0.0-all.s2p evil-ver.s2p bar "1.0.0+/../../../victim"
o="$(P install --file evil-ver.s2p --unsigned --json 2>/dev/null)"; rc=$?
check "plugin.json с версией «1.0.0+/../../../victim»: отказ" "1" "$rc"
has "  код отказа" "plugin.bad_id_version" "$o"
check "  мишень снаружи цела" "keep" "$(cat victim/witness 2>/dev/null)"
check "  в .stage ничего не осталось" "" "$(ls root/.stage 2>/dev/null)"
check "  bar не поставлен" "no" "$([ -d root/bar ] && echo yes || echo no)"

# ---- сторонний репозиторий ----
mkdir -p repo3 dist3
mk qux 1.0.0 ''
"$S2P" build src/qux-1.0.0 --key third.sec -o dist3 >/dev/null
"$S2P" index dist3 -o repo3 --repo third --pub third.pub --key third.sec --mirror https://127.0.0.1:1/ >/dev/null 2>&1
cp -r repo3 repo/third
KID="$(sed -n 2p third.pub | python3 -c 'import sys,base64;print(base64.b64decode(sys.stdin.read())[2:10].hex())')"
EID="$(sed -n 2p evil.pub | python3 -c 'import sys,base64;print(base64.b64decode(sys.stdin.read())[2:10].hex())')"
o="$(P repo add "http://127.0.0.1:$PORT/third/" "$EID" --json < evil.pub 2>/dev/null)"; rc=$?
check "repo add с ключом не того издателя: отказ" "1" "$rc"
has "  индекс подписан другим ключом" "такого ключа у ядра нет" "$o"
o="$(P repo add "http://127.0.0.1:$PORT/third/" "$EID" --json < third.pub 2>/dev/null)"; rc=$?
check "repo add: номер ключа не совпал" "1" "$rc"
o="$(P repo add "http://127.0.0.1:$PORT/third/" "$KID" --json < third.pub 2>/dev/null)"; rc=$?
check "repo add: подключён под именем из индекса" "0 third $KID" "$rc $(printf '%s\n' "$o" | jq_ 'd["name"]+" "+d["key_id"]')"
check "  repo list: не официальный" "third False" \
    "$(P repo list --json | jq_ '[r["name"]+" "+str(r["official"]) for r in d["repos"] if r["name"]=="third"][0]')"
o="$(P install qux --json 2>/dev/null)"; rc=$?
check "  плагин стороннего репозитория ставится" "0 third-party" \
    "$rc $(P list --json | jq_ '[p["trust"] for p in d["plugins"] if p["id"]=="qux"][0]')"
o="$(P repo del splify2 --json 2>/dev/null)"; rc=$?
check "официальный не отключается" "1" "$rc"
P repo del third --json >/dev/null
check "repo del: файл и ключи убраны" "no no" \
    "$([ -f etc/repos.d/third.json ] && echo yes || echo no) $([ -d etc/keys/third ] && echo yes || echo no)"

# ---- ensure из семени без сети ----
P remove qux --json >/dev/null 2>&1; P remove pk --json >/dev/null 2>&1; P remove neu --json >/dev/null 2>&1; P remove cry --json >/dev/null 2>&1
rm -rf root/foo root/net1
python3 - etc/state.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["plugins"] = {}; json.dump(d, open(sys.argv[1], "w"))
PY
cp repo/index.json repo/index.json.sig seed/
cp repo/net1/1.2.0/net1-1.2.0-all.s2p repo/foo/1.3.0/foo-1.3.0-all.s2p seed/
rm -rf run/splify2
printf '{"id":"splify2","url":"http://127.0.0.1:1/","official":true,"priority":0,"keys":[]}\n' > etc/repos.d/splify2.json
o="$(P ensure foo --json 2>err.txt)"; rc=$?
check "ensure без сети: из семени" "0 net1:seed,foo:seed" "$rc $(printf '%s\n' "$o" | jq_ '",".join(x["id"]+":"+x["from"] for x in d["installed"])')"
check "  стоит версия семени" "foo 1.3.0" "$(root/foo/bin/foo)"
check "семя после установки: архивы вставших плагинов сняты, индекс остался (2.1.4)" "no no yes yes" \
    "$([ -e seed/net1-1.2.0-all.s2p ] && echo yes || echo no) $([ -e seed/foo-1.3.0-all.s2p ] && echo yes || echo no) $([ -f seed/index.json ] && echo yes || echo no) $([ -f seed/index.json.sig ] && echo yes || echo no)"
has "  и говорит, сколько освободил" "семя: убраны архивы стоящих плагинов (foo 1.3.0, net1 1.2.0)" "$(cat err.txt)"
o="$(P ensure foo net1 --json 2>/dev/null)"; rc=$?
check "ensure: повтор с зависимостью завершается без ошибок" "0" "$rc"
check "ensure уже стоящих — ничего не ставит" "[] ['foo', 'net1']" "$(printf '%s\n' "$o" | jq_ 'str(d["installed"])+" "+str(d["present"])')"
P remove foo --force --json >/dev/null 2>&1
o="$(P ensure foo --json 2>/dev/null)"; rc=$?
check "снятый плагин без сети: архива в семени уже нет — отказ" "1" "$rc"
has "  причина: нужна сеть" "нужна сеть" "$o"
# Новый пакет ядра кладёт семя заново (seed_put): переход ниже идёт по нему.
seed_put() { cp repo/index.json repo/index.json.sig seed/; cp repo/net1/1.2.0/net1-1.2.0-all.s2p repo/foo/1.3.0/foo-1.3.0-all.s2p seed/; }
# migrate (переход 2.0.x → 2.1, migration-2.1.md, 3.3): плагины — по видам выходов спеки и по прежним пакетам модулей
# (migrate.json), из семени без сети; `steer-tgws` пакетом остаётся и плагином не ставится; готовый переход
# получает имя migrate.done.json.
P remove foo --force --json >/dev/null 2>&1; P remove net1 --force --json >/dev/null 2>&1
seed_put
printf 'version: 2\noutputs:\n  d: { kind: direct }\n  f: { kind: tunnel, protocol: foo, subscription: /x }\n' > mspec.yaml
o="$(STEER_SPEC="$T/mspec.yaml" P migrate --json 2>err.txt)"; rc=$?
check "migrate по спеке: плагин вида tunnel:foo и его net1 — из семени" "0 net1:seed,foo:seed" \
    "$rc $(printf '%s\n' "$o" | jq_ '",".join(x["id"]+":"+x["from"] for x in d["installed"])')"
P remove foo --force --json >/dev/null 2>&1; P remove net1 --force --json >/dev/null 2>&1
seed_put
printf 'version: 2\noutputs:\n  d: { kind: direct }\n' > mspec0.yaml
printf '{"packages":["steer-foo","steer-tgws"]}\n' > etc/migrate.json
o="$(STEER_SPEC="$T/mspec0.yaml" P migrate --json 2>err.txt)"; rc=$?
check "migrate по прежним пакетам: steer-foo → плагин foo, steer-tgws пропущен" "0 net1:seed,foo:seed" \
    "$rc $(printf '%s\n' "$o" | jq_ '",".join(x["id"]+":"+x["from"] for x in d["installed"])')"
check "  готовый переход: migrate.done.json есть, migrate.json нет" "yes no" \
    "$([ -f etc/migrate.done.json ] && echo yes || echo no) $([ -f etc/migrate.json ] && echo yes || echo no)"
o="$(STEER_SPEC="$T/mspec.yaml" P migrate --json 2>/dev/null)"
check "повторный migrate ничего не ставит" "[] ['foo', 'net1']" "$(printf '%s\n' "$o" | jq_ 'str(d["installed"])+" "+str(d["present"])')"
# Выход вида официального плагина, которого в семени нет (tgws — из репозитория splify2-extended-plugins): migrate
# его не ставит (переход идёт без сети), неудачей не считает и говорит, что сделать; переход завершается.
printf 'version: 2\noutputs:\n  d: { kind: direct }\n  tg: { kind: tgws, domain: ex.co.uk, on_fail: drop }\n' > mspec_tg.yaml
printf '{"packages":["steer-tgws"]}\n' > etc/migrate.json
o="$(STEER_SPEC="$T/mspec_tg.yaml" P migrate --json 2>err.txt)"; rc=$?
check "migrate: выход tgws без плагина в семени — не неудача, ставить нечего" "0 []" \
    "$rc $(printf '%s\n' "$o" | jq_ 'str(d["installed"])')"
check "  и говорит, что сделать" "1" "$(grep -c 'поставьте плагин tgws (steer plugin install tgws, нужна сеть)' err.txt)"
check "  переход завершён" "yes no" \
    "$([ -f etc/migrate.done.json ] && echo yes || echo no) $([ -f etc/migrate.json ] && echo yes || echo no)"
# migrate обновляет стоящие плагины из семени: версия семени выше стоящей — ставится (net1 1.2.0 → 1.3.0), та же —
# нет; плагин из чужого репозитория не трогается.
mk net1 1.3.0 ''
build src/net1-1.3.0 proto.sec
index
cp repo/index.json repo/index.json.sig seed/
cp repo/net1/1.3.0/net1-1.3.0-all.s2p seed/
python3 - etc/state.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["plugins"]["net1"]["repo"] = "third"; json.dump(d, open(sys.argv[1], "w"))
PY
o="$(STEER_SPEC="$T/mspec.yaml" P migrate --json 2>/dev/null)"
check "migrate: плагин из чужого репозитория не обновляется" "[] 1.2.0" \
    "$(printf '%s\n' "$o" | jq_ 'str(d["installed"])+" "+json.load(open("etc/state.json"))["plugins"]["net1"]["version"]')"
python3 - etc/state.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["plugins"]["net1"]["repo"] = "splify2"; json.dump(d, open(sys.argv[1], "w"))
PY
o="$(STEER_SPEC="$T/mspec.yaml" P migrate --json 2>/dev/null)"; rc=$?
check "migrate: версия семени выше стоящей — обновление из семени" "0 net1 1.3.0 1.2.0 seed" \
    "$rc $(printf '%s\n' "$o" | jq_ '" ".join(x["id"]+" "+x["version"]+" "+x["old"]+" "+x["from"] for x in d["installed"])')"
check "  на месте 1.3.0" "1.3.0" "$(jq_ 'd["version"]' < root/net1/plugin.json)"
o="$(STEER_SPEC="$T/mspec.yaml" P migrate --json 2>/dev/null)"
check "migrate: версия та же — ничего не обновляет" "[]" "$(printf '%s\n' "$o" | jq_ 'str(d["installed"])')"
# Пометка «ядро не перечитало плагины» (прежнее поведение метило версию и при ошибке, бывшей до установки) снимается при
# переходе на новое ядро; прочие пометки остаются.
python3 - etc/state.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["plugins"]["foo"]["bad_versions"] = {"9.9.9": "ядро не перечитало плагины: spec.yaml:3: outputs.w: нужен reload", "9.9.8": "postinst вернул 3"}
json.dump(d, open(sys.argv[1], "w"))
PY
STEER_SPEC="$T/mspec.yaml" P migrate --json >/dev/null 2>&1
check "migrate: пометка с ошибкой перечитывания снята, чужая осталась" "['9.9.8']" \
    "$(jq_ 'str(sorted(d["plugins"]["foo"].get("bad_versions", {})))' < etc/state.json)"
rm -f etc/migrate.done.json
check "migrate: семя обновлённой net1 снято после установки" "no" "$([ -e seed/net1-1.3.0-all.s2p ] && echo yes || echo no)"
cp repo/foo/1.3.0/foo-1.3.0-all.s2p seed/
printf 'X' | dd of=seed/foo-1.3.0-all.s2p bs=1 seek=200 conv=notrunc 2>/dev/null
P remove foo --force --json >/dev/null 2>&1
o="$(P ensure foo --json 2>/dev/null)"; rc=$?
check "испорченное семя: отказ" "1" "$rc"
has "  причина" "испорчен" "$o"
printf '{"id":"splify2","url":"http://127.0.0.1:%s/","official":true,"priority":0,"keys":[]}\n' "$PORT" > etc/repos.d/splify2.json

# ---- ABI библиотек (pminst.c, «ABI библиотек»): та же версия библиотеки, другая сборка ----
# Плагин-библиотека abl1 (type: library, libs2p-abl.so.1) и зависимые abu, abv. «Сборка» — строка в файле
# библиотеки; программа зависимого сверяет её со своей, как s2pcheck.c у net1: не та — строка «steer: библиотека …»
# и код 2; STEER_LIB_PROBE=1 — «подходит» и код 0. Так 2.1.0-g3d6c8f1 выпустила net1 1.3.0 с другой раскладкой
# под прежней версией: она вставала, а каждый плагин на ней потом откатывался.
mkabl() {   # ВЕРСИЯ СБОРКА
    d="src/abl1-$1-$2"; rm -rf "$d"; mkdir -p "$d/lib"
    printf '{"schema":1,"id":"abl1","version":"%s","name":"abl1","type":"library","compat":{"steer-api":"^1.0"},"arch":"all","libs":[{"soname":"libs2p-abl.so.1","file":"lib/libs2p-abl.so.1","abi":"1.0"}]}\n' "$1" > "$d/plugin.json"
    printf '%s\n' "$2" > "$d/lib/libs2p-abl.so.1"
}
mkabu() {   # ИМЯ ВЕРСИЯ СБОРКА
    d="src/$1-$2-$3"; rm -rf "$d"; mkdir -p "$d/bin"
    printf '{"schema":1,"id":"%s","version":"%s","name":"%s","compat":{"steer-api":"^1.0"},"arch":"all","requires":{"plugins":{"abl1":"^1.0"}},"steer":{"commands":[{"name":"%s-x","prog":"bin/%s"}]}}\n' \
        "$1" "$2" "$1" "$1" "$1" > "$d/plugin.json"
    cat > "$d/bin/$1" <<E
#!/bin/sh
# DT_NEEDED libs2p-abl.so.1
L="\${LD_LIBRARY_PATH:-\$(dirname "\$0")/../../abl1/lib}"
b="\$(cat "\${L%%:*}/libs2p-abl.so.1")"
[ "\$b" = "$3" ] || { echo "steer: библиотека abl1 собрана с другой раскладкой структур, чем плагин (сборка \$b, у плагина $3)" >&2; exit 2; }
[ "\${STEER_LIB_PROBE:-}" = 1 ] && { echo "steer: abl1 подходит"; exit 0; }
echo "$1 $2 $3"
E
    chmod 755 "$d/bin/$1"
}
abuild() { "$S2P" build "$1" --key plg.sec -o "$2" >/dev/null 2>"$T/abuild.err" || { cat "$T/abuild.err"; echo "s2p build $1 не прошёл"; exit 1; }; }
mkdir -p adA adB
mkabl 1.0.0 A; mkabu abu 1.0.0 A; mkabu abv 1.0.0 A
for p in abl1-1.0.0-A abu-1.0.0-A abv-1.0.0-A; do abuild "src/$p" adA; done
mkabl 1.0.0 B; mkabu abu 1.0.0 B; mkabu abv 1.0.0 B
for p in abl1-1.0.0-B abu-1.0.0-B abv-1.0.0-B; do abuild "src/$p" adB; done
o="$(P install --file adA/abl1-1.0.0-all.s2p --file adA/abu-1.0.0-all.s2p --file adA/abv-1.0.0-all.s2p --json 2>err.txt)"; rc=$?
check "abi: библиотека и зависимые сборки A из файлов одной командой" "0 abl1,abu,abv" \
    "$rc $(printf '%s\n' "$o" | jq_ '",".join(x["id"] for x in d["installed"])')"
check "  программа на месте и работает" "abu 1.0.0 A" "$(root/abu/bin/abu)"
o="$(P install --file adB/abl1-1.0.0-all.s2p --json 2>err.txt)"; rc=$?
check "abi: abl1 1.0.0 другой сборки одна — отказ до установки" "1 plugin.lib_abi_breaks" "$rc $(printf '%s\n' "$o" | jq_ 'd["code"]')"
check "  подстановки: id, version, зависимые" "abl1 1.0.0 abu, abv" \
    "$(printf '%s\n' "$o" | jq_ 'd["args"]["id"]+" "+d["args"]["version"]+" "+d["args"]["deps"]')"
has "  why — строка отказа программы" "другой раскладкой структур" "$(printf '%s\n' "$o" | jq_ 'd["args"]["why"]')"
check "  стоящая библиотека не тронута, зависимые работают" "A abu 1.0.0 A" "$(cat root/abl1/lib/libs2p-abl.so.1) $(root/abu/bin/abu)"
o="$(P install --file adB/abu-1.0.0-all.s2p --json 2>err.txt)"; rc=$?
check "abi: зависимый другой сборки один — отказ до установки" "1 plugin.lib_abi_mismatch abl1" \
    "$rc $(printf '%s\n' "$o" | jq_ 'd["code"]+" "+d["args"]["lib"]')"
check "  стоит прежний" "abu 1.0.0 A" "$(root/abu/bin/abu)"
# Выход из тупика «по одному нельзя»: все вместе одной командой, библиотека — первой, в каком порядке ни назови.
o="$(P install --file adB/abu-1.0.0-all.s2p --file adB/abv-1.0.0-all.s2p --file adB/abl1-1.0.0-all.s2p --json 2>err.txt)"; rc=$?
check "abi: abl1, abu, abv сборки B одной командой — встали, библиотека первой" "0 abl1,abu,abv" \
    "$rc $(printf '%s\n' "$o" | jq_ '",".join(x["id"] for x in d["installed"])')"
check "  все — сборки B" "B abu 1.0.0 B abv 1.0.0 B" "$(cat root/abl1/lib/libs2p-abl.so.1) $(root/abu/bin/abu) $(root/abv/bin/abv)"
# Библиотека сломана, а внешних плагинов в семени ещё нет. Нельзя сообщать об
# удачной переустановке: подписанные сборки остаются на месте до явной замены.
printf 'A\n' > root/abl1/lib/libs2p-abl.so.1
sha256sum root/abu/bin/abu root/abu/MANIFEST.sig etc/state.json > external.sums
o="$(STEER_SPEC="$T/mspec0.yaml" P migrate --json 2>err.txt)"; rc=$?
check "migrate: внешний плагин с неподходящим ABI — отказ" "1 False" "$rc $(printf '%s' "$o" | jq_ 'd["ok"]')"
has "  причина для внешнего плагина" "abu 1.0.0 несовместим по ABI" "$(cat err.txt)"
check "  файлы, подпись и реестр не менялись" 0 "$(sha256sum -c external.sums >/dev/null; echo $?)"
# Сломанное состояние, как у 2.1.0-g3d6c8f1 (библиотека встала без зависимых): migrate ставит из семени заново
# и библиотеку, и зависимых — при той же версии.
for p in abl1 abu abv; do cp "adB/$p-1.0.0-all.s2p" dist/; done
index
cp repo/index.json repo/index.json.sig seed/
cp adB/abl1-1.0.0-all.s2p adB/abu-1.0.0-all.s2p adB/abv-1.0.0-all.s2p seed/
printf 'A\n' > root/abl1/lib/libs2p-abl.so.1
o="$(root/abu/bin/abu 2>&1)"; rc=$?
check "abi: сломанное состояние — зависимый не запускается" "2" "$rc"
o="$(STEER_SPEC="$T/mspec0.yaml" P migrate --json 2>err.txt)"; rc=$?
check "migrate: несовместимые по ABI ставятся из семени заново при той же версии" "0 abl1:seed,abu:seed,abv:seed" \
    "$rc $(printf '%s\n' "$o" | jq_ '",".join(sorted(x["id"]+":"+x["from"] for x in d["installed"]))')"
has "  и говорит, что несовместимо" "несовместимы со стоящими библиотеками: abu, abv" "$(cat err.txt)"
check "  после migrate всё сборки B и работает" "B abu 1.0.0 B abv 1.0.0 B" "$(cat root/abl1/lib/libs2p-abl.so.1) $(root/abu/bin/abu) $(root/abv/bin/abv)"
o="$(STEER_SPEC="$T/mspec0.yaml" P migrate --json 2>/dev/null)"
check "  повторный migrate ничего не ставит" "[]" "$(printf '%s\n' "$o" | jq_ 'str(d["installed"])')"
# Установка из файла поверх плагина из репозитория оставляет его репозиторий (pm_inst_set с тем же указателем читал
# освобождённую память — repo становился пустым, и migrate потом не обновлял такой плагин из семени).
P install --file adB/abu-1.0.0-all.s2p --json >/dev/null 2>&1
check "  --file поверх плагина из репозитория: repo тот же" "splify2" "$(jq_ 'd["plugins"]["abu"]["repo"]' < etc/state.json)"
# Обновление библиотеки из индекса: новая сборка не подходит к стоящим зависимым — они берутся в ту же установку
# одной группой из своего репозитория.
mkabl 1.1.0 C; mkabu abu 1.1.0 C; mkabu abv 1.1.0 C
for p in abl1-1.1.0-C abu-1.1.0-C abv-1.1.0-C; do abuild "src/$p" dist; done
index
rm -rf run/splify2
# Первый зависимый расширяет план, второй недоступен. При realloc прежний адрес
# элемента библиотеки больше нельзя читать даже при формировании списка отказов.
cp etc/state.json abi-state.json
python3 - <<'PYABI'
import json
s = json.load(open("abi-state.json"))
s["plugins"]["abv"]["repo"] = "missing"
json.dump(s, open("etc/state.json", "w"))
PYABI
o="$(P update abl1 --json 2>abi-err.txt)"; rc=$?
check "abi: отказ второго зависимого после расширения плана" "1 plugin.lib_abi_no_update B" \
    "$rc $(printf '%s\n' "$o" | jq_ 'd["code"]') $(cat root/abl1/lib/libs2p-abl.so.1)"
mv abi-state.json etc/state.json
o="$(P update abl1 --json 2>err.txt)"; rc=$?
check "update abl1: несовместимые зависимые обновлены вместе с ней" "0 abl1 1.1.0,abu 1.1.0,abv 1.1.0" \
    "$rc $(printf '%s\n' "$o" | jq_ '",".join(sorted(x["id"]+" "+x["version"] for x in d["updated"]))')"
has "  и говорит почему" "abl1 1.1.0 несовместима со стоящими abu, abv — они ставятся вместе с ней" "$(cat err.txt)"
check "  всё сборки C" "C abu 1.1.0 C abv 1.1.0 C" "$(cat root/abl1/lib/libs2p-abl.so.1) $(root/abu/bin/abu) $(root/abv/bin/abv)"
P remove abu --force --json >/dev/null 2>&1; P remove abv --force --json >/dev/null 2>&1; P remove abl1 --force --json >/dev/null 2>&1

# ---- с демоном: plugin-* сокета, событие plugin, plugin-reload ----
if [ "${PM_INNER:-}" = 1 ]; then
    echo "pluginmgrmatch: блок с демоном (изолированный netns)"
    mkdir -p st
    printf 'version: 2\noutputs:\n  d: { kind: direct }\n' > dspec.yaml
    export STEER_SOCKET="$T/s.sock"
    # Срок автообновления уже прошёл: демон зовёт `plugin update --auto` через секунду после старта.
    python3 - etc/state.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); d["auto"] = {"next": "2000-01-01T00:00:00Z"}; json.dump(d, open(sys.argv[1], "w"))
PY
    # Демон читает плагины по своим переменным (реестр ядра): те же каталоги, что у менеджера.
    export STEER_PLUGINS_ROOT="$T/root" STEER_PLUGINS_ETC="$T/etc"
    STEER_PLUGIN_AUTO=1 "$BIN" daemon --socket "$T/s.sock" --spec "$T/dspec.yaml" --state-dir "$T/st" 2>d.err &
    D=$!
    i=0; while [ ! -S s.sock ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    python3 - "$T/s.sock" > events.txt <<'PY' &
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"subscribe\n")
s.settimeout(30); buf = b""; end = time.time() + 30
while time.time() < end:
    try:
        d = s.recv(4096)
    except Exception:
        break
    if not d: break
    buf += d
    sys.stdout.write(d.decode()); sys.stdout.flush()
    if b'"state":"removed"' in buf: break
PY
    SUBP=$!
    sleep 0.5
    o="$("$BIN" ctl --socket "$T/s.sock" plugin-install foo)"
    check "ctl plugin-install foo: код 0" "0" "$(printf '%s\n' "$o" | jq_ 'd["code"]')"
    has "  stdout — ответ менеджера" '\"id\":\"foo\"' "$o"
    o="$("$BIN" ctl --socket "$T/s.sock" plugin-list)"
    check "ctl plugin-list" "foo,net1" "$(printf '%s\n' "$o" | jq_ '",".join(sorted(p["id"] for p in json.loads(d["stdout"])["plugins"]))' 2>/dev/null || echo "$o")"
    o="$("$BIN" ctl --socket "$T/s.sock" plugin-remove foo force)"
    check "ctl plugin-remove foo force" "0" "$(printf '%s\n' "$o" | jq_ 'd["code"]')"
    o="$("$BIN" ctl --socket "$T/s.sock" plugin-install '../x' 2>&1)"
    has "ctl: имя плагина проверяется до запуска" "bad-request" "$o"
    wait $SUBP 2>/dev/null
    has "событие plugin подписчику: enabled" '"ev":"plugin","id":"foo","state":"enabled","version":"1.3.0"' "$(cat events.txt)"
    has "  и removed" '"ev":"plugin","id":"foo","state":"removed"' "$(cat events.txt)"
    has "plugin-reload дошёл до демона: reload спеки" '"ev":"applied","by":"reload"' "$(cat events.txt)"
    i=0; while [ "$(jq_ 'd.get("auto",{}).get("last_check") or ""' < etc/state.json)" = "" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
    check "таймер демона: фоновое обновление прошло по сроку из state.json" "yes" \
        "$([ -n "$(jq_ 'd.get("auto",{}).get("last_check") or ""' < etc/state.json)" ] && echo yes)"
    # ---- здоровье: откат только если установка УХУДШИЛА состояние; группа — одна проверка и откат целиком ----
    FOOK=',"requires":{"plugins":{"net1":"^1.2"}},"steer":{"commands":[{"name":"foo-hello","prog":"bin/foo"}],"kinds":[{"name":"tunnel:foo","helper":{"prog":"bin/foo"}}]}'
    "$BIN" ctl --socket "$T/s.sock" plugin-install foo >/dev/null 2>&1
    # (а) спека негодна ещё до установки (вид warp без плагина): установка не делает хуже — плагин остаётся.
    printf 'version: 2\noutputs:\n  a: { kind: warp }\n' > dspec.yaml
    "$BIN" ctl --socket "$T/s.sock" plugin-reload >/dev/null 2>&1
    mk foo 1.5.1 "$FOOK"
    "$S2P" build src/foo-1.5.1 --unsigned -o udist >/dev/null 2>&1
    o="$(P install --file udist/foo-1.5.1-all.s2p --unsigned --json 2>/dev/null)"; rc=$?
    check "здоровье: ошибка перечитывания была и до установки — плагин остаётся" "0 1.5.1" "$rc $(jq_ 'd["plugins"]["foo"]["version"]' < etc/state.json)"
    # Установка УХУДШИЛА: спека была здорова, postinst её испортил — откат.
    printf 'version: 2\noutputs:\n  d: { kind: direct }\n' > dspec.yaml
    "$BIN" ctl --socket "$T/s.sock" plugin-reload >/dev/null 2>&1
    mk foo 1.5.2 "$FOOK"
    mkdir -p src/foo-1.5.2/scripts
    printf '#!/bin/sh\n[ "$1" = --check ] && exit 0\nprintf "outputs: [" > %s/dspec.yaml\nexit 0\n' "$T" > src/foo-1.5.2/scripts/postinst
    chmod 755 src/foo-1.5.2/scripts/postinst
    sed -i 's/"arch":"all"/"arch":"all","scripts":{"postinst":"scripts\/postinst"}/' src/foo-1.5.2/plugin.json
    "$S2P" build src/foo-1.5.2 --unsigned -o udist >/dev/null 2>&1
    o="$(P install --file udist/foo-1.5.2-all.s2p --unsigned --json 2>/dev/null)"; rc=$?
    check "здоровье: установка ухудшила (перечитывание теперь не удаётся) — откат" "1 1.5.1" "$rc $(jq_ 'd["plugins"]["foo"]["version"]' < etc/state.json)"
    printf 'version: 2\noutputs:\n  d: { kind: direct }\n' > dspec.yaml
    P enable foo --json >/dev/null 2>&1
    # Плагин с хуком expand, которого требует спека: установка перечитывает плагины и заново готовит спеку
    # (а не требует reload), проверка здоровья проходит, выход разворачивается.
    mk xpw 1.0.0 ',"permissions":["spec.transform"],"steer":{"kinds":[{"name":"xpw","caps":["mark"],"resources":{"ports":1},"expand":{"prog":"bin/expand","argv":["{out}"]}}]}'
    printf '#!/bin/sh\ncat >/dev/null\nn="$1"\nprintf %s "{\\"self\\":{\\"kind\\":\\"group\\",\\"pick\\":\\"order\\",\\"members\\":[\\"$n.1\\"],\\"on_fail\\":\\"drop\\"},\\"outputs\\":{\\"$n.1\\":{\\"kind\\":\\"interface\\",\\"device\\":\\"lo\\"}},\\"helper\\":true}"\n' "'%s\\n'" > src/xpw-1.0.0/bin/expand
    printf '#!/bin/sh\nexit 0\n' > src/xpw-1.0.0/bin/xpwh
    chmod 755 src/xpw-1.0.0/bin/expand src/xpw-1.0.0/bin/xpwh
    "$S2P" build src/xpw-1.0.0 --unsigned -o udist >/dev/null 2>&1
    # Старая версия того же плагина — без хука expand (так стоял warpbox до 2.1.0).
    mk xpw 0.9.0 ',"steer":{"kinds":[{"name":"xpw","caps":["mark"]}]}'
    "$S2P" build src/xpw-0.9.0 --unsigned -o udist >/dev/null 2>&1
    P install --file udist/xpw-0.9.0-all.s2p --unsigned --json >/dev/null 2>&1
    printf 'version: 2\noutputs:\n  w1: { kind: xpw }\n' > dspec.yaml
    "$BIN" ctl --socket "$T/s.sock" plugin-reload >/dev/null 2>&1
    o="$(P install --file udist/xpw-1.0.0-all.s2p --unsigned --json 2>err.txt)"; rc=$?
    check "плагин с expand, которого требует спека: установка проходит" "0" "$rc"
    o="$("$BIN" ctl --socket "$T/s.sock" status)"
    check "  выход развёрнут: подготовленная спека, группа с членом" "group lo" \
        "$(printf '%s\n' "$o" | jq_ 'json.loads(d["stdout"])["outputs"]["w1"]["kind"]+" "+json.loads(d["stdout"])["outputs"]["w1"]["device"]')"
    P remove xpw --force --json >/dev/null 2>&1
    printf 'version: 2\noutputs:\n  d: { kind: direct }\n' > dspec.yaml
    "$BIN" ctl --socket "$T/s.sock" plugin-reload >/dev/null 2>&1
    # Обновление из семени группой (migrate): новая версия net1 и foo встают вместе, проверка здоровья одна на группу;
    # не прошла — откатываются обе.
    P remove foo --force --json >/dev/null 2>&1
    P ensure foo --json >/dev/null 2>&1
    check "  до группы: net1 1.3.0, foo 1.3.0 из семени" "1.3.0 1.3.0" "$(jq_ 'd["plugins"]["net1"]["version"]+" "+d["plugins"]["foo"]["version"]' < etc/state.json)"
    mk net1 1.4.0 ''
    build src/net1-1.4.0 proto.sec
    mk foo 1.6.0 "$FOOK"
    mkdir -p src/foo-1.6.0/scripts
    printf '#!/bin/sh\n[ "$1" = --check ] && exit 0\nprintf "outputs: [" > %s/dspec.yaml\nexit 0\n' "$T" > src/foo-1.6.0/scripts/postinst
    chmod 755 src/foo-1.6.0/scripts/postinst
    sed -i 's/"arch":"all"/"arch":"all","scripts":{"postinst":"scripts\/postinst"}/' src/foo-1.6.0/plugin.json
    build src/foo-1.6.0 proto.sec
    index
    cp repo/index.json repo/index.json.sig seed/
    cp repo/net1/1.4.0/net1-1.4.0-all.s2p repo/foo/1.6.0/foo-1.6.0-all.s2p seed/
    o="$(P migrate --json 2>err.txt)"; rc=$?
    check "группа: foo 1.6.0 портит спеку — откатываются и foo, и net1" "1 1.3.0 1.3.0" \
        "$rc $(jq_ 'd["plugins"]["net1"]["version"]+" "+d["plugins"]["foo"]["version"]' < etc/state.json)"
    has "  проверка здоровья одна, на группу" "проверка здоровья группы" "$(cat err.txt)"
    printf 'version: 2\noutputs:\n  d: { kind: direct }\n' > dspec.yaml
    "$BIN" ctl --socket "$T/s.sock" plugin-reload >/dev/null 2>&1
    # Следующий пакет ядра приносит исправленную группу.
    mk net1 1.4.1 ''
    build src/net1-1.4.1 proto.sec
    mk foo 1.7.0 "$FOOK"
    build src/foo-1.7.0 proto.sec
    index
    cp repo/index.json repo/index.json.sig seed/
    cp repo/net1/1.4.1/net1-1.4.1-all.s2p repo/foo/1.7.0/foo-1.7.0-all.s2p seed/
    o="$(P migrate --json 2>err.txt)"; rc=$?
    check "группа: здоровая — net1 и foo обновлены" "0 1.4.1 1.7.0" \
        "$rc $(jq_ 'd["plugins"]["net1"]["version"]+" "+d["plugins"]["foo"]["version"]' < etc/state.json)"
    check "  проверка здоровья одна на группу, не по плагину" "1 0" \
        "$(grep -c 'проверка здоровья группы' err.txt) $(grep -c 'проверка здоровья foo\|проверка здоровья net1' err.txt)"
    # ABI: отказ expand делает соответствующий выход unavail (steer-api 3.5),
    # а reload остальных выходов продолжает работать. Совместимый сосед ставится
    # независимо от неисправного abx; причина отказа остаётся в журнале.
    P install --file adB/abl1-1.0.0-all.s2p --file adB/abu-1.0.0-all.s2p --json >/dev/null 2>&1
    mk abx 1.0.0 ',"permissions":["spec.transform"],"requires":{"plugins":{"abl1":"^1.0"}},"steer":{"kinds":[{"name":"abx","caps":["mark"],"resources":{"ports":1},"expand":{"prog":"bin/expand","argv":["{out}"]}}]}'
    cat > src/abx-1.0.0/bin/expand <<'E'
#!/bin/sh
# DT_NEEDED libs2p-abl.so.1
L="${LD_LIBRARY_PATH:-$(dirname "$0")/../../abl1/lib}"
b="$(cat "${L%%:*}/libs2p-abl.so.1")"
[ "$b" = B ] || { echo "steer: библиотека abl1 собрана с другой раскладкой структур, чем плагин (сборка $b, у плагина B, процесс $$)" >&2; exit 2; }
[ "${STEER_LIB_PROBE:-}" = 1 ] && { echo "steer: abl1 подходит"; exit 0; }
cat >/dev/null
printf '{"self":{"kind":"group","pick":"order","members":["%s.1"],"on_fail":"drop"},"outputs":{"%s.1":{"kind":"interface","device":"lo"}}}\n' "$1" "$1"
E
    chmod 755 src/abx-1.0.0/bin/expand
    abuild src/abx-1.0.0 adB
    o="$(P install --file adB/abx-1.0.0-all.s2p --json 2>err.txt)"; rc=$?
    check "abi с демоном: abx (хук expand на abl1) встал" "0" "$rc"
    printf 'version: 2\noutputs:\n  a1: { kind: abx }\n' > dspec.yaml
    o="$("$BIN" ctl --socket "$T/s.sock" plugin-reload)"
    check "  спека с выходом abx перечитана" "0" "$(printf '%s\n' "$o" | jq_ 'd["code"]')"
    # Библиотека другой сборки встала без зависимых (как net1 у 2.1.0-g3d6c8f1): MANIFEST другой — другая сборка.
    printf 'A\n' > root/abl1/lib/libs2p-abl.so.1
    echo >> root/abl1/MANIFEST
    : > d.err
    o="$("$BIN" ctl --socket "$T/s.sock" plugin-reload 2>&1)"
    check "  reload продолжает работать при недоступном выходе" "0" "$(printf '%s\n' "$o" | jq_ 'd["code"]')"
    has "  журнал называет ABI-отказ хука abx" "другой раскладкой структур" "$(cat d.err)"
    o="$("$BIN" ctl --socket "$T/s.sock" status)"
    check "  неисправный выход отмечен unavail с владельцем abx" "abx" \
        "$(printf '%s\n' "$o" | jq_ 'json.loads(d["stdout"])["outputs"]["a1"]["unavail"]["plugin"]')"
    o="$(P install --file adA/abu-1.0.0-all.s2p --json 2>err.txt)"; rc=$?
    check "abi с демоном: совместимый abu ставится при отказе expand соседа" "0 A" \
        "$rc $(root/abu/bin/abu | cut -d' ' -f3)"
    o="$("$BIN" ctl --socket "$T/s.sock" status)"
    check "  установка abu не скрыла недоступность abx" "abx" \
        "$(printf '%s\n' "$o" | jq_ 'json.loads(d["stdout"])["outputs"]["a1"]["unavail"]["plugin"]')"
    printf 'version: 2\noutputs:\n  d: { kind: direct }\n' > dspec.yaml
    for p in abx abu abl1; do P remove $p --force --json >/dev/null 2>&1; done
    "$BIN" ctl --socket "$T/s.sock" plugin-reload >/dev/null 2>&1
    kill $D 2>/dev/null; wait $D 2>/dev/null; D=""
else
    echo "pluginmgrmatch: блок с демоном ПРОПУЩЕН — нужен root и unshare (сеть демона и reload)"
fi

package_floor_regression
# Terminal fixture: installing newer signed cry versions intentionally changes
# manager history; do not let that history affect unrelated update-window tests.
crypto_boundary_regression

printf '\npluginmgrmatch: %s passed, %s failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
