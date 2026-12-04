#!/bin/sh
# Golden tests for the compiler: spec in, ruleset text out. No router, no nft, no
# network — the whole reason the engine is a compiler rather than a daemon.
set -u
BIN="${STEER:-./build/steer}"
[ -x "$BIN" ] || { echo "not built: $BIN (make)"; exit 2; }

pass=0 fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
S="--state-dir $tmp/state"
# Разметка каналов на ingress (compile/generate.c, «разметка на ingress») зависит от ядра и от
# того, есть ли на машине устройства раздачи; золотые тексты стенда — раскладка без неё, явно,
# чтобы вывод не менялся от машины к машине (на машине с br-lan и новым ядром ingress встал бы
# сам). Раскладку с ingress проверяет свой раздел в конце — с STEER_NFT_INGRESS=all.
STEER_NFT_INGRESS=0; export STEER_NFT_INGRESS

check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); else
        fail=$((fail + 1))
        printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}

# Мост Telegram (kind: tgws) — вид плагина tgws (plugins/tgws): стенд идёт с каталогом плагинов дерева
# (tests/plugroot.sh — манифесты и программа хуков build/pkhooks). Сам вид проверяет tests/tgwsmatch.sh;
# здесь tgws — просто выход без устройства.
sh tests/plugroot.sh "$tmp/plugins" "${BUILD:-build}" || { echo "gen: каталог плагинов не собран"; exit 2; }
STEER_PLUGINS_ROOT="$tmp/plugins"; STEER_PLUGINS_ETC="$tmp/plugetc"; export STEER_PLUGINS_ROOT STEER_PLUGINS_ETC

printf '203.0.113.0/24\n198.51.100.5\n' > "$tmp/a.lst"

printf '198.51.100.5\n' > "$tmp/b.lst"

spec() { sed "s|TMP|$tmp|g" > "$tmp/spec.json"; }

spec <<'EOF'
{ "schema": 1,
  "from_default": ["192.168.1.0/24"],
  "outputs": {
    "direct": { "kind": "direct" },
    "vpn":    { "kind": "interface", "device": "wg0" }
  },
  "channels": [
    { "name": "keep",    "match": { "prefixes_file": "TMP/b.lst" }, "out": "direct" },
    { "name": "blocked", "match": { "prefixes_file": "TMP/a.lst" }, "out": "vpn" }
  ] }
EOF

out="$("$BIN" apply --dry-run --spec "$tmp/spec.json" $S)"

# Метка ставится ЧТЕНИЕМ-МОДИФИКАЦИЕЙ, а не перезаписью слова. Проверяется отдельно от
# золотого текста, потому что расхождение в нём говорит «что-то изменилось», а нужно
# «сохраняются ли чужие биты»: слово метки общее с mwan3 (маска 0x3F00), pbr и sqm, и
# перезапись выключала их политику молча, а чужая перезапись — нашу (I-135).
check "метка ставится без затирания чужих бит" "1" \
    "$(printf '%s\n' "$out" | grep -c 'meta mark set mark and 0xf00fffff or 0x40100000')"
# В метке ДВА бита, и второй (0x40000000) чужой: им системный обход zapret узнаёт «этот
# трафик не мой». Стоит он у всякого выхода, кроме direct — см. отдельный раздел ниже.
# Маска при этом та же: 0xf00fffff это ~0x0ff00000, наши восемь бит и ничего больше.
check "и вместе с ней стоит бит «не для общего обхода»" "1" \
    "$(printf '%s\n' "$out" | grep -c 'or 0x40100000')"
# Метка СОЕДИНЕНИЯ рядом с меткой пакета. Без неё запись conntrack не связана с выходом
# вообще (в дампе mark=0), и сделать с уже установленным соединением нельзя ничего: ни
# понять, каким выходом оно идёт, ни снять его при смене маршрута. Замер на роутере показал,
# зачем это нужно: при включённой выгрузке потоков (flow_offloading) наша цепочка видит
# 2-7 пакетов соединения вместо одиннадцати тысяч, то есть решение о маршруте для
# установленного соединения больше не пересматривается, и запрет on_fail=drop до него не
# доходит (R-096).
check "метка соединения ставится рядом с меткой пакета" "1" \
    "$(printf '%s\n' "$out" | grep -c 'ct mark set mark')"
check "перезаписи слова метки не осталось" "0" \
    "$(printf '%s\n' "$out" | grep -cE 'meta mark set 0x')"

# The whole ruleset, once: a diff here is a behaviour change, which is exactly what
# a golden test is for.
want="$(cat <<'EOF'
table inet steer {
    set direct_ip {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { 198.51.100.5 }
    }
    set vpn_ip {
        type ipv4_addr
        flags interval
        auto-merge
        elements = { 203.0.113.0/24, 198.51.100.5 }
    }
    chain prerouting_mark {
        type filter hook prerouting priority mangle + 1; policy accept;
        ip saddr { 192.168.1.0/24 } ip daddr @direct_ip counter return comment "steer:direct_ip"
        ip saddr { 192.168.1.0/24 } ip daddr @vpn_ip meta mark set mark and 0xf00fffff or 0x40100000 ct mark set mark counter return comment "steer:vpn_ip"
    }

    chain postrouting_down {
        type filter hook postrouting priority srcnat + 10; policy accept;
        ip daddr { 192.168.1.0/24 } ip saddr @direct_ip counter comment "steer-down:direct_ip"
        ip daddr { 192.168.1.0/24 } ip saddr @vpn_ip counter comment "steer-down:vpn_ip"
    }
    chain postrouting_guard {
        type filter hook postrouting priority filter; policy accept;
        meta mark and 0x0ff00000 == 0x00000000 return
        meta mark and 0x0ff00000 == 0x00100000 oifname != "wg0" counter drop comment "steer-guard:vpn"
    }
    chain postrouting_nat4 {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wg0" meta nfproto ipv4 counter masquerade comment "steer-nat4:vpn"
    }
    chain prerouting_dns {
        type nat hook prerouting priority dstnat - 2; policy accept;
        ip saddr 192.168.1.0/24 udp dport 53 counter redirect to :5300
        meta nfproto ipv6 iifname "br-lan" udp dport 53 counter redirect to :5300
        ip saddr 192.168.1.0/24 tcp dport 53 counter redirect to :5300
        meta nfproto ipv6 iifname "br-lan" tcp dport 53 counter redirect to :5300
    }
}
EOF
)"
check "generates the expected ruleset" "$want" "$out"

# Встречная цепочка обязана считать в POSTROUTING, и это не косметика приоритетов.
#
# У доменного канала в наборе лежат fake-IP, а у ответного пакета адрес источника переводится
# обратно в fake-IP манипуляцией ИСТОЧНИКА — то есть в postrouting. В prerouting там стоит
# настоящий адрес сервера при любом приоритете, набор не совпадает, и доменные каналы вечно
# показывали бы нуль скачанного при работающем правиле и идущем трафике. Проверено опытом:
# build/natorder.sh, мегабайт через fake-IP дал в prerouting нуль, в postrouting 1 050 921
# байт. Перенести цепочку обратно стоит одного слова, а замечается это только по нулям в
# интерфейсе, которые легко списать на «ещё не качали».
check "встречная цепочка считает в postrouting" "1" \
    "$(printf '%s\n' "$out" | grep -c 'hook postrouting priority srcnat + 10')"
# Цепочек в prerouting теперь две, и это не ослабление проверки, а её уточнение.
#
# Первая — метка, она в filter и проходит КАЖДЫЙ пакет; ради этого проверка и стоит.
# Вторая — перенаправление DNS, и с запуска 65 она стоит всегда, а не по факту доменных
# каналов (решение владельца: резолвер держим постоянно, иначе доменность зависит от
# содержимого списков и может перевернуться ночным обновлением). Цена у неё другого
# порядка: хук nat, то есть только первый пакет соединения, и внутри сразу `udp dport 53`.
#
# Проверяется поэтому не число, а СОСТАВ: считающая цепочка ровно одна, вторая — именно
# DNS, и никакой третьей. Появится третья — стенд покраснеет так же, как раньше.
check "считающая цепочка в prerouting ровно одна" "1" \
    "$(printf '%s\n' "$out" | grep -c 'filter hook prerouting')"
check "и вторая — это перенаправление DNS" "1" \
    "$(printf '%s\n' "$out" | grep -c 'chain prerouting_dns')"
check "и больше в prerouting никого" "2" \
    "$(printf '%s\n' "$out" | grep -c 'hook prerouting')"
check "и не ставит метку" "0" \
    "$(printf '%s\n' "$out" | sed -n '/chain postrouting_down/,/^    }/p' | grep -c 'meta mark set')"
# Вердикта тоже быть не должно: цепочка только считает, решения принимает prerouting_mark.
check "и не выносит вердиктов" "0" \
    "$(printf '%s\n' "$out" | sed -n '/chain postrouting_down/,/^    }/p' | grep -cE ' (return|accept|drop)$')"

# ---- перенос счётчиков через apply -------------------------------------------
#
# apply заменяет таблицу новой, а счётчики живут в правилах — значит без переноса
# каждый apply обнуляет объёмы. Само по себе незаметно, но обновление списков вызывает apply
# по расписанию, раз в сутки: объёмы в интерфейсе оказывались «с пяти утра», причём молча.
#
# Счётчики движок читает у ядра по netlink (src/lib/nftdump.c), поэтому состояние ставится
# настоящим nft в своём сетевом пространстве (нужен root) — и проверяется то, что здесь и может
# сломаться: чтение счётчиков по комментарию правила и подстановка значений в новые правила.
# Перенос ПО ИМЕНИ, а не по позиции: правила перетасовываются при правке спеки, и перенос по
# номеру приписал бы каналу чужой трафик.
cat > "$tmp/carry.nft" <<'NFT'
table inet steer {
  set vpn_ip { type ipv4_addr; flags interval; }
  set direct_ip { type ipv4_addr; flags interval; }
  # Порядок нарочно обратный порядку каналов в спеке: перенос обязан идти по имени.
  chain prerouting_mark {
    ip saddr { 192.168.1.0/24 } ip daddr @vpn_ip meta mark set meta mark & 0xf01fffff | 0x40100000 counter packets 7 bytes 700 return comment "steer:vpn_ip"
    ip saddr { 192.168.1.0/24 } ip daddr @direct_ip counter packets 3 bytes 300 return comment "steer:direct_ip"
  }
  chain postrouting_down {
    ip daddr { 192.168.1.0/24 } ip saddr @vpn_ip counter packets 9 bytes 90000 comment "steer-down:vpn_ip"
  }
}
NFT
# Под снимком (tests/snapshot.sh, SNAP_STAGE) — всегда ветка «без root»: иначе этот вызов есть
# только у root, и номера всех следующих снимков сдвигаются (выпуск в Actions идёт не от root).
if [ -z "${SNAP_STAGE:-}" ] && [ "$(id -u)" = 0 ] && command -v nft >/dev/null 2>&1 && unshare -n true 2>/dev/null; then
carried="$(unshare -n sh -c 'nft -f "$1" && shift && exec "$@"' sh "$tmp/carry.nft" \
    $BIN apply --dry-run --spec "$tmp/spec.json" $S 2>/dev/null)"

check "перенос: наружу по direct_ip" "1" \
    "$(printf '%s\n' "$carried" | grep -c 'counter packets 3 bytes 300 return comment "steer:direct_ip"')"
check "перенос: наружу по vpn_ip" "1" \
    "$(printf '%s\n' "$carried" | grep -c 'counter packets 7 bytes 700 return comment "steer:vpn_ip"')"
check "перенос: внутрь по vpn_ip" "1" \
    "$(printf '%s\n' "$carried" | grep -c 'counter packets 9 bytes 90000 comment "steer-down:vpn_ip"')"
# Канала, которого в ядре не было, переносить нечего — и выдумывать значение нельзя.
check "чего не было, то остаётся нулём" "1" \
    "$(printf '%s\n' "$carried" | grep -c 'ip saddr @direct_ip counter comment "steer-down:direct_ip"')"
else
    echo "gen: нет root, nft или своего сетевого пространства — перенос счётчиков не проверен"
fi
# Ноль печатается коротким `counter`: иначе вывод на чистой машине менялся бы без причины.
check "нули не пишутся числами" "0" \
    "$(printf '%s\n' "$out" | grep -c 'counter packets 0 bytes 0')"

# ---- выключенное правило ------------------------------------------------------
#
# «Выключено» обязано значить «не действует», а не «действует тише»: правило не превращается ни
# в набор, ни в правило ядра. Проверяется именно на выводе компилятора, потому что ошибка здесь
# выглядела бы безобиднее всего — интерфейс показывает выключатель, а трафик продолжает идти.
# Адрес у выключенного списка СВОЙ, которого нет во включённом: иначе «не попал в набор»
# проверялось бы адресом, который туда попадает законно, и тест прошёл бы при сломанном коде.
printf '10.77.77.0/24\n' > "$tmp/off.lst"
cat > "$tmp/off.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "on",  "match": { "prefixes_file": "$tmp/a.lst" }, "out": "vpn" },
    { "name": "off", "enabled": false, "match": { "prefixes_file": "$tmp/off.lst" }, "out": "vpn" }
  ] }
EOF
offout="$("$BIN" apply --dry-run --spec "$tmp/off.json" --state-dir "$tmp/state-off")"
check "включённое рядом с выключенным работает" "1" \
    "$(printf '%s\n' "$offout" | grep -c 'comment "steer:vpn_ip"')"
# Оба правила ведут в один выход и один вид, то есть слиплись бы в одну группу. Попади
# выключенное в неё — его адрес оказался бы в наборе.
check "список выключенного в набор не попал" "0" \
    "$(printf '%s\n' "$offout" | grep -c '10.77.77.0/24')"
# И одного набора с одним правилом достаточно: выключенное не создаёт своих.
check "лишних наборов не появилось" "1" \
    "$(printf '%s\n' "$offout" | grep -c '    set ')"

# Спека без поля обязана значить то же, что значила: умолчание — включено.
check "поля нет — правило работает" "1" \
    "$(printf '%s\n' "$out" | grep -c 'comment "steer:vpn_ip"')"

# Выключенное правило не проверяется: иначе сломанное правило нельзя было бы выключить,
# только удалить.
cat > "$tmp/offbad.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "bad", "enabled": false, "match": { "any": true }, "out": "vpn" }
  ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/offbad.json" --state-dir "$tmp/state-ob" >/dev/null 2>&1
check "выключенное правило не мешает применить спеку" "0" "$?"

# ---- «кому» по MAC ------------------------------------------------------------
#
# Адрес у устройства меняется (DHCP выдаёт другой после перезагрузки), и правило начинает
# касаться не того. MAC живёт, пока живёт устройство. На встречном пути наш клиент —
# ПОЛУЧАТЕЛЬ, поэтому там ether daddr, а не saddr: перепутать их значит считать нуль
# скачанного при работающем правиле.
cat > "$tmp/mac.json" <<EOF
{ "schema": 1,
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "tv", "from": ["a4:83:e7:2c:11:0f"],
      "match": { "prefixes_file": "$tmp/a.lst" }, "out": "vpn" }
  ] }
EOF
macout="$("$BIN" apply --dry-run --spec "$tmp/mac.json" --state-dir "$tmp/state-mac")"
check "MAC в метке: ether saddr" "1" \
    "$(printf '%s\n' "$macout" | grep -c 'ether saddr { a4:83:e7:2c:11:0f } ip daddr @vpn_ip')"
check "MAC на встречном пути: ether daddr" "1" \
    "$(printf '%s\n' "$macout" | grep -c 'ether daddr { a4:83:e7:2c:11:0f } ip saddr @vpn_ip')"
check "и никакого ip saddr с MAC-ом" "0" \
    "$(printf '%s\n' "$macout" | grep -c 'ip saddr { a4:')"

# Смешивать адреса и MAC-и в одном правиле нельзя: nft не умеет «или» внутри правила, и
# молчаливая половина означала бы, что часть устройств правило не касается.
cat > "$tmp/mix.json" <<EOF
{ "schema": 1,
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "mix", "from": ["192.168.1.5", "a4:83:e7:2c:11:0f"],
      "match": { "prefixes_file": "$tmp/a.lst" }, "out": "vpn" }
  ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/mix.json" --state-dir "$tmp/state-mix" >/dev/null 2>&1
# Сравниваем с фактом отказа, а не с числом: код у die свой (2), и привязка к нему сделала бы
# тест хрупким к тому, что нас здесь не касается.
check "смешанное «кому» отвергается" "отказ" "$([ $? -ne 0 ] && echo отказ || echo приняло)"

# Precedence is the spec's central promise: 198.51.100.5 is in BOTH lists, and the
# rule that claims it must be the one written first.
first="$(printf '%s\n' "$out" | grep -n 'comment "steer:' | head -1 | sed 's/.*steer://; s/".*//')"
# The order of GROUPS follows the first channel that created each, so "first match
# wins" still reads off the spec even though several channels may share one rule.
check "first channel in the spec is first in the chain" "direct_ip" "$first"

# A direct output claims the packet and marks nothing — the point of `return`.
check "direct output sets no mark" "0" \
    "$(printf '%s\n' "$out" | grep 'steer:direct_ip' | grep -c 'meta mark set')"

# ---- domain channels ---------------------------------------------------------
# A domain channel's set is filled by the resolver, but the RULE still has to test
# it. Emitting the daddr match only for prefix channels once left a domain channel
# matching everything from the LAN and marking it all into that tunnel.
printf 'example.com\n' > "$tmp/d.lst"
cat > "$tmp/dspec.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"], "lan_device": "br-lan",
  "outputs": { "geo": { "kind": "interface", "device": "tun0" } },
  "channels": [ { "name": "dom", "match": { "domains_file": "$tmp/d.lst" }, "out": "geo" } ] }
EOF
# Раздача поддельных адресов резолвером: apply засевает ею карту подмены (emit_fakeip_elements),
# чтобы пересборка таблицы не оставляла карту пустой до перезапуска dnsd. Строка без настоящего
# адреса, повтор поддельного и адрес вне 198.18.0.0/15 — пропускаются.
mkdir -p "$tmp/state-dom"
printf 'a.example\t198.18.0.1\t203.0.113.10\nb.example\t198.18.0.2\nc.example\t198.18.0.1\t203.0.113.11\nd.example\t10.0.0.1\t203.0.113.12\nf.example\t0xc6120009\t203.0.113.20\ne.example\t198.18.0.3\t203.0.113.13\n' > "$tmp/state-dom/fakeip.state"
dout="$("$BIN" apply --dry-run --spec "$tmp/dspec.json" --state-dir "$tmp/state-dom")"
check "карта подмены засеяна раздачей резолвера" "1" \
    "$(printf '%s\n' "$dout" | grep -c '198.18.0.1 : 203.0.113.10')"
check "и последней строкой тоже" "1" "$(printf '%s\n' "$dout" | grep -c '198.18.0.3 : 203.0.113.13')"
check "запись без настоящего адреса в карту не попала" "0" "$(printf '%s\n' "$dout" | grep -c '198.18.0.2')"
check "повтор поддельного адреса пропущен — nft отверг бы двойной ключ" "0" \
    "$(printf '%s\n' "$dout" | grep -c '203.0.113.11')"
check "адрес вне 198.18.0.0/15 в карту не попал" "0" "$(printf '%s\n' "$dout" | grep -c '10.0.0.1 :')"
# В карту едет РАЗОБРАННЫЙ адрес, а не байты файла. inet_aton принимает не только точечную
# запись: «0xc6120009» — то же самое 198.18.0.9, и проверку диапазона такая строка проходит. Но
# nft такого ключа не понимает, а `nft -f` отвергает набор ЦЕЛИКОМ — то есть одна строка файла
# состояния оставила бы роутер вообще без правил.
check "нетипичная запись адреса приведена к точечной" "1" \
    "$(printf '%s\n' "$dout" | grep -c '198.18.0.9 : 203.0.113.20')"
check "и байты файла в набор не уехали" "0" "$(printf '%s\n' "$dout" | grep -c '0xc6120009')"
check "domain channel still tests its set" "1" \
    "$(printf '%s\n' "$dout" | grep 'steer:geo_dom' | grep -c 'ip daddr @geo_dom')"
check "domain set is declared empty, with timeouts" "1" \
    "$(printf '%s\n' "$dout" | grep -A3 'set geo_dom {' | grep -c 'flags interval,timeout')"
check "fake-IP DNAT appears with a domain channel" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'dnat ip to ip daddr map @fakeip')"
# У разворота fake-IP счётчик обязателен, и это не единообразие ради единообразия.
# Правило отвечает на единственный вопрос, который встаёт, когда «домены не работают»:
# доехал ли поддельный адрес до роутера вообще. Без счётчика «клиент не прислал» и
# «прислал, а мы не развернули» различаются только tcpdump'ом, а у клиента из mesh-VPN
# (Tailscale, ZeroTier) первое — обычное дело: 198.18.0.0/15 идёт в туннель, только если
# роутер объявил этот диапазон маршрутом.
check "у разворота fake-IP есть счётчик" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'counter dnat ip to ip daddr map @fakeip')"
check "DNS redirect covers IPv6 too" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'nfproto ipv6 iifname "br-lan" udp dport 53')"
# Пакет к пулу fake-IP не выходит в mesh-VPN и в устройства клиентов: Tailscale уводил такой пакет в
# tailscale0, пир возвращал его, и очередь установщиков стека туннеля забивалась кругом (I-558).
check "пул fake-IP не уходит в tailscale и в устройство клиентов" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'ip daddr 198.18.0.0/15 oifname { "tailscale\*", "zt\*", "br-lan" } counter drop')"
check "… у охранной цепочки хук postrouting" "1" \
    "$(printf '%s\n' "$dout" | grep -A1 'chain postrouting_fakeguard' | grep -c 'hook postrouting')"
check "без доменных каналов охраны пула нет" "0" "$(printf '%s\n' "$out" | grep -c 'fakeguard')"
# No domain channel means none of that plumbing should exist at all.
check "no fake-IP plumbing without domain channels" "0" \
    "$(printf '%s\n' "$out" | grep -c 'fakeip')"

# explain must consult a domain channel's set as well — those hold the fake IPs,
# which are precisely the addresses someone asks explain about.
check "explain queries domain channels too" "1" \
    "$(STEER_EXPLAIN_TRACE=1 "$BIN" explain 198.18.0.1 --spec "$tmp/dspec.json" \
        --state-dir "$tmp/state-dom" 2>&1 | grep -c 'geo_dom')"

# realip mode exists so traceroute stays legible: no DNAT means the kernel does not
# rewrite ICMP errors, so hops show real routers instead of the fake address.
cat > "$tmp/rspec.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"], "lan_device": "br-lan",
  "outputs": { "geo": { "kind": "interface", "device": "tun0" } },
  "channels": [ { "name": "dom", "match": { "domains_file": "$tmp/d.lst", "mode": "realip" }, "out": "geo" } ] }
EOF
rout="$("$BIN" apply --dry-run --spec "$tmp/rspec.json" --state-dir "$tmp/state-r")"
check "realip needs no fake-IP translation" "0" "$(printf '%s\n' "$rout" | grep -c 'fakeip')"
# Two rules, not one: IPv4 by subnet and IPv6 by device — a client that prefers the
# router's IPv6 resolver must not slip past the proxy.
check "realip still redirects DNS on both families" "2" \
    "$(printf '%s\n' "$rout" | grep -c 'udp dport 53 counter redirect')"
# TCP/53 так же: переспрос после усечённого ответа (TC=1) идёт по TCP, и мимо резолвера он
# увёл бы имя от канала.
check "realip redirects DNS over TCP on both families" "2" \
    "$(printf '%s\n' "$rout" | grep -c 'tcp dport 53 counter redirect')"
check "realip channel still has its set" "1" \
    "$(printf '%s\n' "$rout" | grep -c 'ip daddr @geo_dom')"

sed 's/"mode": "realip"/"mode": "nonsense"/' "$tmp/rspec.json" > "$tmp/rbad.json"
"$BIN" apply --dry-run --spec "$tmp/rbad.json" --state-dir "$tmp/state-r" >/dev/null 2>&1
check "refuses an unknown mode" "2" "$?"

# Intermediate traceroute hops: untracking ICMP time-exceeded stops the kernel from
# rewriting its source to the fake address. Only type 11 — dest-unreachable must stay
# tracked or path-MTU discovery breaks.
sed 's/"schema": 1,/"schema": 1, "traceroute_hops": true,/' "$tmp/dspec.json" > "$tmp/tspec.json"
tout="$("$BIN" apply --dry-run --spec "$tmp/tspec.json" --state-dir "$tmp/state-t")"
check "untracks time-exceeded when asked" "1" \
    "$(printf '%s\n' "$tout" | grep -c 'icmp type time-exceeded counter notrack')"
check "leaves dest-unreachable tracked" "0" \
    "$(printf '%s\n' "$tout" | grep -c 'destination-unreachable')"
check "off by default" "0" "$(printf '%s\n' "$dout" | grep -c notrack)"

# ---- several lists in one channel -------------------------------------------
# Enabling "youtube" and "google" must not force two channels: as far as routing is
# concerned they are one destination. The lists are read as several files rather than
# concatenated by the caller — duplicating list bytes to express "and" costs overlay
# space on the box that has least of it.
printf '10.1.0.0/24\n' > "$tmp/m1.lst"
printf '10.2.0.0/24\n10.1.0.0/24\n' > "$tmp/m2.lst"
cat > "$tmp/mspec.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "many",
                  "match": { "prefixes_files": ["$tmp/m1.lst", "$tmp/m2.lst"] },
                  "out": "vpn" } ] }
EOF
mout="$("$BIN" apply --dry-run --spec "$tmp/mspec.json" --state-dir "$tmp/state-m")"
# Two lists, one output: one set and one rule, not two of each. On the weak box that
# is the difference between walking two rules per packet and walking a dozen.
check "one set from several lists" "1" "$(printf '%s\n' "$mout" | grep -c 'set vpn_ip')"
check "and one rule" "1" "$(printf '%s\n' "$mout" | grep -c 'comment "steer:vpn_ip"')"
check "all three entries present" "1" \
    "$(printf '%s\n' "$mout" | grep -c 'elements = { 10.1.0.0/24, 10.2.0.0/24, 10.1.0.0/24 }')"
# The duplicate is not deduplicated in text on purpose: the kernel folds it via
# auto-merge, which is cheaper than us rewriting the list.
check "auto-merge lets the kernel fold the duplicate" "1" \
    "$(printf '%s\n' "$mout" | grep -A3 'set vpn_ip' | grep -c 'auto-merge')"

# ---- одно правило про СЕРВИС, а не про вид списка -----------------------------
#
# Адреса и домены в одном правиле разрешены. Раньше запрещались: набор один, а заполняются они
# по-разному — адреса из файла при компиляции, домены кладёт резолвер. Из этого следовало, что
# человек выбирает не сервис, а вид списка, и «YouTube адресами» с «YouTube доменами» жили
# двумя правилами.
#
# Ограничение оказалось нашим: набор с `flags interval,timeout` держит и постоянные элементы, и
# временные. Проверяется здесь, потому что сломать это легко и незаметно — набор без timeout
# примет адреса из файла и молча откажет резолверу, а выглядит это как «домены не работают».
cat > "$tmp/xspec.json" <<EOF
{ "schema": 1, "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "mixed",
                  "match": { "prefixes_files": ["$tmp/m1.lst"], "domains_files": ["$tmp/d.lst"] },
                  "out": "vpn" } ] }
EOF
mixout="$("$BIN" apply --dry-run --spec "$tmp/xspec.json" --state-dir "$tmp/state-m" 2>&1)"
check "адреса и домены в одном правиле принимаются" "1" \
    "$(printf '%s\n' "$mixout" | grep -c 'set vpn_dom {')"
check "набор смешанного правила с timeout" "1" \
    "$(printf '%s\n' "$mixout" | grep -A2 'set vpn_dom {' | grep -c 'flags interval,timeout')"
# Выход interface несёт IPv6 — у доменной группы парный набор IPv6 с тем же timeout: туда
# резолвер кладёт поддельные IPv6 (fake-IP v6), docs/architecture.md, «4б».
check "и парный набор IPv6 доменной группы — тоже с timeout" "1" \
    "$(printf '%s\n' "$mixout" | grep -A2 'set vpn_dom6 {' | grep -c 'flags interval,timeout')"
check "и адреса из файла в нём есть" "1" \
    "$(printf '%s\n' "$mixout" | grep -c 'elements = {')"
check "набора _ip при этом не появилось" "0" \
    "$(printf '%s\n' "$mixout" | grep -c 'set vpn_ip')"

# Два ОТДЕЛЬНЫХ правила одного сервиса — адресное и доменное — в один outbound и для одних
# клиентов сливаются в один набор. Это и есть «выбирать по сервису»: два способа описать одно и
# то же перестают быть двумя правилами в ядре.
cat > "$tmp/twospec.json" <<EOF
{ "schema": 1, "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "адресами", "match": { "prefixes_files": ["$tmp/m1.lst"] }, "out": "vpn" },
    { "name": "доменами", "match": { "domains_files": ["$tmp/d.lst"] }, "out": "vpn" }
  ] }
EOF
twoout="$("$BIN" apply --dry-run --spec "$tmp/twospec.json" --state-dir "$tmp/state-two" 2>&1)"
# Набор IPv4 один; рядом — его парный набор IPv6 (доменная группа выхода с IPv6), и у правила
# v6-двойник с тем же комментарием — счётчик канала остаётся одним числом.
check "два правила одного сервиса — один набор" "1" \
    "$(printf '%s\n' "$twoout" | grep -c '    set vpn_dom {')"
check "  и его пара IPv6 — единственный второй набор" "2" \
    "$(printf '%s\n' "$twoout" | grep -c '    set ')"
check "и одно правило в цепочке метки" "1" \
    "$(printf '%s\n' "$twoout" | grep 'comment \"steer:' | grep -c 'ip daddr @vpn_dom ')"
check "  и его v6-двойник" "1" \
    "$(printf '%s\n' "$twoout" | grep 'comment \"steer:' | grep -c 'ip6 daddr @vpn_dom6 ')"

# ---- вывод `steer fit` годен каналу как есть ----------------------------------
# Фиттер объединяет два соседних адреса, не складывающихся в выровненный префикс, в
# ДИАПАЗОН — «10.0.0.1-10.0.0.2». Проверка формы отвергала дефис, поэтому подогнанный
# список терял такие строки, а на списке из одной такой строки движок объявлял файл
# доменным и советовал «подключите как доменный». То есть главный путь работы с большим
# списком — ужать и подать каналу — заканчивался пустым каналом и советом не по делу.
printf '10.0.0.1\n10.0.0.2\n' > "$tmp/pair.lst"
"$BIN" fit "$tmp/pair.lst" > "$tmp/fitted.lst" 2>/dev/null
check "fit объединяет пару в диапазон" "10.0.0.1-10.0.0.2" "$(cat "$tmp/fitted.lst")"
cat > "$tmp/fitspec.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "ужатый", "match": { "prefixes_files": ["$tmp/fitted.lst"] }, "out": "vpn" } ] }
EOF
fitout="$("$BIN" apply --dry-run --spec "$tmp/fitspec.json" --state-dir "$tmp/state-fit" 2>&1)"
check "диапазон уезжает в набор" "1" \
    "$(printf '%s\n' "$fitout" | grep -c 'elements = { 10.0.0.1-10.0.0.2 }')"
check "и список не назван доменным" "0" \
    "$(printf '%s\n' "$fitout" | grep -c 'это доменный список')"
# Дефис не должен превратить в адрес что попало: доменное имя с дефисом обязано остаться
# доменным, иначе проверка «адресный список или доменный» перестанет различать их вовсе.
printf 'my-site.example\n' > "$tmp/dash.lst"
cat > "$tmp/dashspec.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "дефис", "match": { "prefixes_files": ["$tmp/dash.lst"] }, "out": "vpn" } ] }
EOF
# Сообщение сменилось вместе со смыслом: список из одних имён в адресном ключе перестал
# быть отказом (гибридные списки — резолвер берёт из того же файла доменные строки, если у
# группы есть доменный набор), но
# остался НЕОЖИДАННЫМ состоянием, о котором человеку говорят. Проверка по-прежнему про
# классификатор: если бы `my-site.example` сочли адресом, не было бы ни этой строки, ни
# доменного правила — имя молча уехало бы в набор nft и отвергло бы его целиком.
check "имя с дефисом адресом не считается" "1" \
    "$("$BIN" apply --dry-run --spec "$tmp/dashspec.json" --state-dir "$tmp/state-dash" 2>&1 |
       grep -c 'адресов нет вовсе, только имена')"
check "и apply на таком списке больше не падает" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/dashspec.json" --state-dir "$tmp/state-dash" \
       >/dev/null 2>&1; echo $?)"
# И имя обязано доехать до набора nft НЕ адресом: элементов в наборе ноль.
check "имя в набор адресом не уехало" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/dashspec.json" --state-dir "$tmp/state-dash" 2>/dev/null |
       grep -c 'my-site.example')"
# Набор без единого адреса объявляется БЕЗ строки elements: `elements = {  }` nft не
# принимает и отвергает весь набор правил, то есть dry-run выше был зелёным, а настоящий
# apply на таком списке снимал бы маршрутизацию целиком.
check "пустой набор без пустой строки elements" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/dashspec.json" --state-dir "$tmp/state-dash" 2>/dev/null |
       grep -c 'elements = {  *}')"
# И человеку не обещают «будет работать по именам», когда доменного набора у канала нет:
# имена из адресного файла резолвер берёт только в доменной группе.
check "без доменного соседа сказано, что канал ничего не поймает" "1" \
    "$("$BIN" apply --dry-run --spec "$tmp/dashspec.json" --state-dir "$tmp/state-dash" 2>&1 |
       grep -c 'ничего не поймает')"

# ---- правило на устройство старше глобального ВСЕГДА --------------------------
#
# Порядок совпадения в цепочке и есть приоритет: правило заканчивается `return`, поэтому
# побеждает первое совпавшее. Пока порядок читался только со спеки, правило «этот телефон
# не маршрутизируем» работало ровно до тех пор, пока человек держал его выше глобальных —
# стоило добавить новое глобальное и поставить первым, и исключение перестало действовать,
# молча.
#
# Поэтому глобальное правило в спеке ниже стоит ПЕРВЫМ: проверяется, что приоритет — это
# свойство правила, а не порядка в списке.
cat > "$tmp/devspec.json" <<EOF
{ "schema": 2, "from_default": ["192.168.1.0/24"],
  "outputs": { "direct": { "kind": "direct" },
               "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "global", "out": "vpn", "match": { "prefixes_files": ["$tmp/p.lst"] } },
    { "name": "laptop", "out": "direct", "scope": "device",
      "from": ["192.168.1.55"], "match": { "any": true } },
    { "name": "phone", "out": "vpn", "scope": "device",
      "from": ["aa:bb:cc:dd:ee:ff"], "match": { "any": true } } ] }
EOF
devout="$("$BIN" apply --dry-run --spec "$tmp/devspec.json" --state-dir "$tmp/state-dev" 2>&1)"
check "спека с правилами на устройство применяется" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/devspec.json" --state-dir "$tmp/state-dev" \
       >/dev/null 2>&1; echo $?)"
# Порядок строк в цепочке — это и есть проверка приоритета.
devseq="$(printf '%s\n' "$devout" | sed -n '/chain prerouting_mark/,/^    }/p' |
          sed -n 's/.*comment "steer:\([a-z0-9_]*\)".*/\1/p' | tr '\n' ' ')"
check "оба устройства впереди глобального, хотя в спеке оно первое" \
    "direct_all_c1 vpn_all_c2 vpn_ip " "$devseq"
# Ноутбук «мимо туннеля»: правило заканчивается return и НИЧЕГО не метит.
check "правило «не маршрутизировать» метку не ставит" "0" \
    "$(printf '%s\n' "$devout" | grep 'steer:direct_all_c1' | grep -c 'meta mark set')"
# Телефон по MAC: ether saddr, а не ip saddr — адрес по DHCP сменится, MAC нет.
check "правило по MAC ловит по ether saddr" "1" \
    "$(printf '%s\n' "$devout" | grep -c 'ether saddr { aa:bb:cc:dd:ee:ff }')"
# И его трафик уходит в туннель с чужим битом: обход его трогать не должен.
check "весь трафик устройства уходит в туннель" "1" \
    "$(printf '%s\n' "$devout" | grep 'ether saddr' | grep -c 'or 0x40100000')"

# `any` без allow_all у правила на устройство ЗАКОНЕН: общий запрет заведён против «все
# клиенты без интернета и починка с провода», а здесь цена ошибки — один хозяин.
check "у правила на устройство any не требует allow_all" "0" \
    "$(printf '%s\n' "$devout" | grep -ci 'allow_all')"
# А у глобального по-прежнему требует.
cat > "$tmp/allspec.json" <<EOF
{ "schema": 2, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "all", "out": "vpn", "match": { "any": true } } ] }
EOF
check "у глобального any по-прежнему требует allow_all" "1" \
    "$("$BIN" apply --dry-run --spec "$tmp/allspec.json" --state-dir "$tmp/state-dev2" 2>&1 |
       grep -c 'allow_all')"

# ПОДСЕТЬ В ПРАВИЛЕ НА УСТРОЙСТВО — ОТКАЗ. Иначе приоритет достался бы не телефону, а
# половине сети, и достался бы тихо: снаружи такое правило выглядит точно так же.
cat > "$tmp/netspec.json" <<EOF
{ "schema": 2, "from_default": ["192.168.1.0/24"],
  "outputs": { "direct": { "kind": "direct" } },
  "channels": [ { "name": "half", "out": "direct", "scope": "device",
                  "from": ["192.168.1.0/24"], "match": { "any": true } } ] }
EOF
check "подсеть в правиле на устройство отвергнута" "1" \
    "$("$BIN" apply --dry-run --spec "$tmp/netspec.json" --state-dir "$tmp/state-dev3" 2>&1 |
       grep -c 'только одиночных')"
# Пустой `from` — тоже отказ: правило «на устройство» без хозяина действует на всех, то есть
# получает приоритет устройства, будучи глобальным. Самое опасное из недоразумений.
cat > "$tmp/emptyspec.json" <<EOF
{ "schema": 2, "from_default": ["192.168.1.0/24"],
  "outputs": { "direct": { "kind": "direct" } },
  "channels": [ { "name": "nohost", "out": "direct", "scope": "device",
                  "match": { "any": true } } ] }
EOF
check "правило на устройство без хозяина отвергнуто" "1" \
    "$("$BIN" apply --dry-run --spec "$tmp/emptyspec.json" --state-dir "$tmp/state-dev4" 2>&1 |
       grep -c 'нет ни одного хозяина')"
# И ключ `scope` — поле схемы 2: в спеке schema 1 он отвергается, а не игнорируется. Иначе
# движок постарше положил бы правило в порядке спеки, и приоритет пропал бы молча.
cat > "$tmp/s1spec.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "direct": { "kind": "direct" } },
  "channels": [ { "name": "dev", "out": "direct", "scope": "device",
                  "from": ["192.168.1.55"], "match": { "any": true } } ] }
EOF
check "scope в спеке schema 1 отвергнут" "1" \
    "$("$BIN" apply --dry-run --spec "$tmp/s1spec.json" --state-dir "$tmp/state-dev5" 2>&1 |
       grep -c 'schema 2')"

# ---- группы с разными клиентами получают РАЗНЫЕ наборы -----------------------
# Имя набора собиралось только из выхода и вида, а группы разделяются ещё и по `from` и по
# режиму. Двум группам доставалось одно имя, ядро сливало наборы в один, и список,
# заведённый «только для телевизора», уезжал в туннель для всей сети — без отказа, без
# предупреждения, потому что nft принимает два объявления одного набора.
cat > "$tmp/twofrom.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "телевизор", "from": ["192.168.1.5"], "match": { "prefixes_files": ["$tmp/m1.lst"] }, "out": "vpn" },
    { "name": "остальные", "match": { "prefixes_files": ["$tmp/m2.lst"] }, "out": "vpn" }
  ] }
EOF
tfout="$("$BIN" apply --dry-run --spec "$tmp/twofrom.json" --state-dir "$tmp/state-tf" 2>&1)"
check "разные клиенты — два РАЗНЫХ набора" "2" \
    "$(printf '%s\n' "$tfout" | grep -c '^    set ')"
check "и одноимённых наборов среди них нет" "2" \
    "$(printf '%s\n' "$tfout" | sed -n 's/^    set \([a-z0-9_]*\) .*/\1/p' | sort -u | wc -l)"
check "клиент по умолчанию сохраняет прежнее имя набора" "1" \
    "$(printf '%s\n' "$tfout" | grep -c '^    set vpn_ip {')"

# Доменные каналы: свой список клиентов и свой режим тоже обязаны давать свой набор,
# иначе резолвер кладёт fake-IP и настоящие адреса в один набор.
cat > "$tmp/threedom.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "d1", "match": { "domains_files": ["$tmp/d.lst"] }, "out": "vpn" },
    { "name": "d2", "match": { "domains_files": ["$tmp/d.lst"], "mode": "realip" }, "out": "vpn" },
    { "name": "d3", "from": ["192.168.1.9"], "match": { "domains_files": ["$tmp/d.lst"] }, "out": "vpn" }
  ] }
EOF
tdout="$("$BIN" apply --dry-run --spec "$tmp/threedom.json" --state-dir "$tmp/state-td" 2>&1)"
check "fakeip, realip и свои клиенты — три разных набора" "3" \
    "$(printf '%s\n' "$tdout" | sed -n 's/^    set \([a-z0-9_]*\) .*/\1/p' | grep -v '6$' | sort -u | wc -l)"
# Половина IPv6 в наборе правил — у fakeip и realip клиентов по умолчанию, но не у клиента из
# одного адреса IPv4: его IPv6 правилом не узнать.
check "  пары IPv6 — у fakeip и realip, у клиента из адреса IPv4 — нет" "vpn_dom6 vpn_dom_c0r6" \
    "$(printf '%s\n' "$tdout" | sed -n 's/^    set \([a-z0-9_]*6\) .*/\1/p' | sort | paste -sd' ')"

# Канал «весь трафик» рядом со списочным того же выхода: раньше они сливались в одну
# группу, правило получало имя _ip и начинало проверять набор — то есть «весь трафик этой
# сети в туннель» молча превращался в «только адреса из списка».
cat > "$tmp/anymix.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "список", "match": { "prefixes_files": ["$tmp/m1.lst"] }, "out": "vpn" },
    { "name": "всё",    "match": { "any": true, "allow_all": true }, "out": "vpn" }
  ] }
EOF
amout="$("$BIN" apply --dry-run --spec "$tmp/anymix.json" --state-dir "$tmp/state-am" 2>&1)"
check "any рядом со списком остаётся отдельным правилом" "1" \
    "$(printf '%s\n' "$amout" | grep 'comment \"steer:vpn_all\"' | grep -c 'ip saddr')"
# С 1.9 у него v6-двойник под тем же именем: клиенты по умолчанию — подсеть IPv4, и IPv6 их
# забирается по устройству (docs/architecture.md, «4б»).
check "  и его двойник IPv6 — по устройству" "1" \
    "$(printf '%s\n' "$amout" | grep 'comment \"steer:vpn_all\"' | grep -c 'iifname "br-lan" meta nfproto ipv6')"
check "и это правило безусловное — набор оно не проверяет" "0" \
    "$(printf '%s\n' "$amout" | grep 'steer:vpn_all' | grep -c 'daddr @')"

# ---- трафик в туннель общий обход не трогает ----------------------------------
#
# Бит ZAPRET_SKIP_MARK (0x40000000) — чужой: это тот бит, по которому цепочка системного
# zapret говорит «этот пакет не мой» (её условие входа — `meta mark & 0x40000000 == 0`).
# Когда-то мы ставили его только своему обработчику обхода, и трафик, уходящий в туннель,
# по-прежнему проходил через общий обход.
#
# Почему это вредно, а не просто бесполезно: пакет, уходящий в туннель, DPI видит снаружи
# как сам туннель — полезной нагрузки там не разобрать, — но nfqws при этом рассинхронизирует
# и режет ВНЕШНИЕ пакеты, то есть трогает транспорт туннеля, и рукопожатие может не сойтись.
#
# kind=direct — единственное исключение, и оно же смысл прямого канала: там общий обход
# обязан работать.
#
# Выходов в фикстуре ТРИ, и мост Telegram здесь не для полноты: у него вид выхода без
# устройства (вид плагина tgws), и забытым `case` он оказался бы первым.
# kind=vless и kind=xsteer базовая сборка не принимает вовсе, поэтому их доля правила
# проверяется по самой функции — см. out_skips_zapret в tests/specmatch.c.
printf '203.0.113.0/24\n' > "$tmp/p.lst"
printf '104.16.0.0/12\n' > "$tmp/p2.lst"
cat > "$tmp/skipspec.json" <<EOF
{ "schema": 1, "from_default": ["192.168.1.0/24"],
  "outputs": { "direct": { "kind": "direct" },
               "vpn": { "kind": "interface", "device": "wg0" },
               "tg": { "kind": "tgws", "domain": "ex.co.uk" } },
  "channels": [ { "name": "t", "out": "vpn", "match": { "prefixes_files": ["$tmp/p.lst"] } },
                { "name": "g", "out": "tg", "match": { "prefixes_files": ["$tmp/p2.lst"] } },
                { "name": "d", "out": "direct", "match": { "prefixes_files": ["$tmp/p.lst"] } } ] }
EOF
skipout="$("$BIN" apply --dry-run --spec "$tmp/skipspec.json" --state-dir "$tmp/state-skip" 2>/dev/null)"
# 0x40100000 = метка выхода 0x00100000 плюс чужой бит 0x40000000.
check "туннельному выходу ставится бит «не мой» для zapret" "1" \
    "$(printf '%s\n' "$skipout" | grep 'steer:vpn_ip' | grep -c 'or 0x40100000')"
check "мосту telegram — тот же бит" "1" \
    "$(printf '%s\n' "$skipout" | grep 'steer:tg_ip' | grep -c 'or 0x40200000')"
# И маска остальных бит не пострадала: своё слово мы по-прежнему затираем целиком, а чужие
# (mwan3, pbr, sqm) сохраняем чтением-модификацией.
check "и маска своего слова осталась прежней" "2" \
    "$(printf '%s\n' "$skipout" | grep -c 'mark and 0xf00fffff or 0x4')"
# У прямого канала разметки нет вовсе (он заканчивается `return`), поэтому чужого бита у него
# быть не может ни в каком виде.
check "прямой канал метку не ставит" "0" \
    "$(printf '%s\n' "$skipout" | grep 'steer:direct_ip' | grep -c 'meta mark set')"
check "прямому каналу чужой бит не ставится" "0" \
    "$(printf '%s\n' "$skipout" | grep 'steer:direct_ip' | grep -c '0x40')"
# ГЛАВНАЯ ПРОВЕРКА ПРАВИЛА, и она нарочно НЕ перечисляет виды выхода: перечисли — и стенд
# знал бы про виды ровно столько же, сколько забытый `case`, из-за которого правка и
# понадобилась. Спрашивается свойство: раз метка ставится, чужой бит обязан стоять.
check "метку без чужого бита не ставит никто" "0" \
    "$(printf '%s\n' "$skipout" | grep 'meta mark set mark and' | grep -vc 'or 0x4')"

# ---- does the spec need the resolver ----------------------------------------
# The init script asks the engine this. It used to grep the spec for the literal
# `"domains_file"`, and when the plural `domains_files` arrived the match stopped
# matching: the resolver did not start while apply still installed the DNS redirect,
# so every LAN query went to a closed port. DNS died on a live router.
#
# С ЗАПУСКА 65 ОТВЕТ ВСЕГДА «ДА», и это решение владельца, а не упрощение стенда.
# Перенаправление DNS стоит постоянно, значит резолвер, к которому оно ведёт, обязан
# существовать постоянно вместе с ним — иначе воспроизводится ровно та беда, ради которой
# эта проверка и заведена: правило есть, слушать некому, запросы уходят в закрытый порт.
#
# Почему ответ перестал зависеть от спеки: доменность канала стала зависеть от СОДЕРЖИМОГО
# файлов списков (домен и подсеть лежат в одном файле), то есть могла бы перевернуться
# ночным обновлением списков, которое зовёт apply напрямую, минуя синхронизацию force_dns
# в управляющем слое. Постоянный резолвер убирает переменную, а с ней и гонку.
"$BIN" needs-dnsd --spec "$tmp/dspec.json" --state-dir "$tmp/state-n" >/dev/null 2>&1
check "needs-dnsd: yes for a domain channel" "0" "$?"
"$BIN" needs-dnsd --spec "$tmp/spec.json" --state-dir "$tmp/state-n" >/dev/null 2>&1
check "needs-dnsd: yes for address channels too" "0" "$?"
# Отказ на непонятой спеке обязан остаться: init-скрипт не должен поднимать резолвер под
# конфигурацию, которую apply отвергнет.
printf '%s' '{"schema":99,"outputs":{},"channels":[]}' > "$tmp/badschema.json"
"$BIN" needs-dnsd --spec "$tmp/badschema.json" --state-dir "$tmp/state-n" >/dev/null 2>&1
check "needs-dnsd: отказ на непонятой спеке" "2" "$?"

# And the shipped init script must ASK rather than guess, or the same trap returns
# the next time a key is renamed.
# Путь от КОРНЯ репозитория, откуда стенд и запускается (make test). Он был написан как
# `../files/...`, то есть указывал наружу репозитория, файл не находился никогда, и обе
# проверки молча не выполнялись — счётчик о них даже не знал. Поэтому существование файла
# теперь само по себе проверка: если путь снова уедет, стенд об этом скажет.
init=files/etc/init.d/steer
check "init-скрипт найден" "1" "$([ -f "$init" ] && echo 1 || echo 0)"
if [ -f "$init" ]; then
    # Считается ВЫЗОВ, а не упоминание: слово needs-dnsd встречается ещё и в комментарии
    # рядом, поэтому счёт по всему файлу давал 2 и проверка не прошла бы, даже когда всё
    # в порядке. Проверить это раньше было нельзя — путь к файлу был неверен, и стенд
    # молчал (см. выше).
    #
    # С шага 6 (docs/architecture.md, раздел 4а) спрашивать движку больше некому: резолвер,
    # сторож и помощники — дети демона, и решает о них демон своим кодом (needs-dnsd — то же
    # dnsd_wanted у супервизора). Прежняя ловушка — сторож, не запущенный на конфигурации без
    # доменов, — теперь закрыта тем, что экземпляр один и сторож у него всегда (--watch).
    check "init script does not grep the spec for keys" "0" \
        "$(grep -c "grep -q '\"domains" "$init")"
    check "init-скрипт держит один экземпляр — демон со сторожем и супервизором" "1 1" \
        "$(grep -c '^[^#]*procd_open_instance' "$init") $(grep -c '^[^#]*daemon --watch --supervise' "$init")"
    check "  ни сторожа, ни резолвера отдельными экземплярами" "0" \
        "$(grep -cE '^[^#]*(steer failover|steer dnsd|procd_open_instance (failover|dnsd))' "$init")"
fi

# ---- kind=zapret убран из ядра: отказ с названием замены ------------------------------------
# Обход DPI теперь даёт модуль recheck; в спеке v1 и v2 старый вид отвергается ясным сообщением,
# а не «неизвестным kind».
cat > "$tmp/zap.json" <<EOF
{ "schema": 1, "lan_devices": ["br-lan"],
  "outputs": { "direct": { "kind": "direct" }, "yt": { "kind": "zapret" } },
  "channels": [ { "name": "ю", "match": { "prefixes_file": "$tmp/a.lst" }, "out": "yt" } ] }
EOF
zout="$("$BIN" apply --dry-run --spec "$tmp/zap.json" --state-dir "$tmp/state-z" 2>&1)"
check "kind zapret в v1 отвергается" "2" "$?"
check "и названа замена" "1" "$(printf '%s\n' "$zout" | grep -c 'recheck.*kind: direct')"
cat > "$tmp/zap2.yaml" <<EOF
version: 2
outputs:
  yt: { kind: zapret }
EOF
zout="$("$BIN" apply --dry-run --spec "$tmp/zap2.yaml" --state-dir "$tmp/state-z" 2>&1)"
check "kind zapret в v2 отвергается" "2" "$?"
check "с номером строки и колонки и заменой" "1" "$(printf '%s\n' "$zout" | grep -c '3:.*recheck.*kind: direct')"

# ---- перехват Telegram (kind: tgws) — tests/tgwsmatch.sh ---------------------------------------

# ---- `any` без списков: согласие требуется независимо от вида выхода -----------------------
#
# Канал `any` без списков уводит В ВЫХОД ВЕСЬ трафик клиентов, и движок этого не разрешает без
# явного `allow_all`. Но проверка стояла ЗА `continue` по «у выхода нет устройства» — и потому
# не срабатывала там, где последствие самое тяжёлое: у kind=tgws устройства нет по
# определению, значит весь трафик локальной сети уходил в мост, а при on_fail=drop умирал
# целиком. Воспроизведено на стенде в QEMU: спека принималась, правило выходило без
# `ip daddr @набор`, счётчик рос на любом трафике клиента.
#
# Проверяются все три случая: запрет там, где его не было, и оба законных обхода запрета.
cat > "$tmp/any-zap.json" <<EOF
{ "schema": 1, "outputs": { "direct": {"kind":"direct"}, "zt": {"kind":"tgws","domain":"ex.co.uk"} },
  "channels": [ { "name": "c", "out": "zt", "match": { "any": true } } ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/any-zap.json" --state-dir "$tmp/state-any" >/dev/null 2>&1
check "any без списков на выход БЕЗ устройства отвергается" "2" "$?"
check "и сказано, что делать" "1" \
    "$("$BIN" apply --dry-run --spec "$tmp/any-zap.json" --state-dir "$tmp/state-any" 2>&1 |
       grep -c 'allow_all')"
# Осознанное «весь трафик» — законно и проходит.
cat > "$tmp/any-ok.json" <<EOF
{ "schema": 1, "outputs": { "direct": {"kind":"direct"}, "zt": {"kind":"tgws","domain":"ex.co.uk"} },
  "channels": [ { "name": "c", "out": "zt", "match": { "any": true, "allow_all": true } } ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/any-ok.json" --state-dir "$tmp/state-any" >/dev/null 2>&1
check "any с allow_all проходит" "0" "$?"
# Правило на ОДНО устройство согласия не требует: цена ошибки — один хозяин, и он её заметит.
# Это и есть «весь трафик телефона в туннель» и «этот ноутбук не маршрутизируем».
cat > "$tmp/any-dev.json" <<EOF
{ "schema": 2, "lan_devices": ["br-lan"],
  "outputs": { "direct": {"kind":"direct"}, "zt": {"kind":"tgws","domain":"ex.co.uk"} },
  "channels": [ { "name": "d", "out": "zt", "scope": "device", "from": ["192.168.1.50"],
                  "match": { "any": true } } ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/any-dev.json" --state-dir "$tmp/state-any" >/dev/null 2>&1
check "any на одно устройство проходит без allow_all" "0" "$?"

# ---- подпись таблицы каналов: хватит ли резолверу SIGHUP -----------------------------------
#
# ЗАЧЕМ ЭТО ВООБЩЕ ЕСТЬ. reload_dnsd всегда посылал резолверу TERM, а procd поднимает его
# заново через свою паузу (respawn 3600 5 0). Заворот `udp dport 53 -> :5300` в это время
# стоит, слушать некому — и ВСЯ локальная сеть получает «port unreachable» на каждый запрос
# имени. Замерено на стенде в QEMU: ровно 5 секунд после КАЖДОГО «Применить», включая ночное
# обновление списков. По HUP резолвер перечитывает списки, не теряя запросов, но состава
# каналов не пересобирает — значит различать два случая обязан движок, а не init-скрипт.
#
# Здесь проверяется ровно то, на что опирается init-скрипт: подпись устойчива к повторному
# вызову и МЕНЯЕТСЯ, когда меняется то, чего HUP не умеет.
# Спека с доменным каналом — та же, на которой проверяется весь доменный путь ниже.
sig1="$("$BIN" dnsd-sig --spec "$tmp/dspec.json" --state-dir "$tmp/state-sig" 2>/dev/null)"
check "подпись печатается по строке на доменный канал" "1" "$(printf '%s\n' "$sig1" | grep -c .)"
check "в строке набор, режим и файл" "1" \
    "$(printf '%s\n' "$sig1" | grep -c '^[a-z0-9_]*_dom|[01]|')"
# Семейства канала — тоже в подписи: половина IPv6 правила (выход сменили на несущий IPv6)
# меняет таблицу каналов, а HUP её не пересобирает.
check "в строке — семейства канала (4 или 46)" "1" \
    "$(printf '%s\n' "$sig1" | grep -Ec '^[a-z0-9_]*_dom\|[01]\|(4|46)\|')"
sig2="$("$BIN" dnsd-sig --spec "$tmp/dspec.json" --state-dir "$tmp/state-sig" 2>/dev/null)"
check "повторный вызов даёт то же самое — иначе HUP не выбрать никогда" "$sig1" "$sig2"
# Другой файл списка — другая таблица: перечень файлов берётся из спеки при запуске, и HUP
# его не пересоберёт. Подпись обязана разойтись, иначе мы пошлём HUP там, где нужен
# перезапуск, и человек получит старые каналы при новых правилах.
sed 's#"domains_file": "[^"]*"#"domains_file": "'"$tmp"'/other.lst"#' "$tmp/dspec.json" > "$tmp/dspec-other.json"
printf 'other.example\n' > "$tmp/other.lst"
sig3="$("$BIN" dnsd-sig --spec "$tmp/dspec-other.json" --state-dir "$tmp/state-sig" 2>/dev/null)"
check "смена файла списка меняет подпись" "no" \
    "$([ "$sig1" = "$sig3" ] && echo yes || echo no)"
# И резолвер кладёт ТУ ЖЕ подпись в каталог состояния — иначе сравнивать нечего. Запускать
# его здесь нельзя (нужна сеть и netlink), поэтому проверяется шов: команда обязана
# принимать --state-dir, иначе стенд писал бы подпись в /var/lib настоящей системы.
# Две строки: сама строка использования и описание флага в перечне ниже.
check "команда объявлена с --state-dir" "2" \
    "$("$BIN" help dnsd-sig 2>&1 | grep -c 'state-dir')"

if [ -f "$init" ]; then
    # reload_zapret остался для splify2, который его зовёт: теперь это «демон, перечитай спеку».
    check "есть reload_zapret" "1" "$(grep -c '^reload_zapret()' "$init")"
    check "reload_zapret объявлен в EXTRA_COMMANDS" "1" \
        "$(grep -c '^EXTRA_COMMANDS=.*reload_zapret' "$init")"
    # Сигнал уходит ИМЕНОВАННЫМ экземплярам, а не '*': звёздочка уже однажды убивала
    # туннели на каждое «Сохранить и применить» (см. reload_dnsd там же).
    check "reload_zapret не сигналит всем подряд" "0" \
        "$(sed -n '/^reload_zapret()/,/^}/p' "$init" | grep -c "procd_send_signal steer '\*'")"
fi

# ---- пустая спека законна ----------------------------------------------------
# Отказ на ней запирал настройку наглухо: чтобы завести канал, нужен выход, а сохранить
# выход без каналов движок не давал. Из такого тупика нельзя выйти изнутри интерфейса.
printf '{"schema":1,"outputs":{},"channels":[]}' > "$tmp/empty.json"
"$BIN" apply --dry-run --spec "$tmp/empty.json" --state-dir "$tmp/state-e" >"$tmp/eo" 2>&1
check "пустая спека компилируется" "0" "$?"
check "и даёт таблицу с пустой цепочкой" "1" "$(grep -c 'chain prerouting_mark' "$tmp/eo")"
check "без наборов" "0" "$(grep -c '    set ' "$tmp/eo")"

printf '{"schema":1,"outputs":{"vpn":{"kind":"interface","device":"wg0"}},"channels":[]}' > "$tmp/only.json"
"$BIN" apply --dry-run --spec "$tmp/only.json" --state-dir "$tmp/state-e" >/dev/null 2>&1
check "выходы без каналов — законное состояние" "0" "$?"

# ---- защита от конфигураций, отрезающих роутер -------------------------------
# Всё это компилируется и применяется без жалоб, а замечается как "роутер пропал".
# Отказать дешевле, чем объяснять, как чинить коробку, до которой не достучаться.
cat > "$tmp/all.json" <<EOF
{ "schema": 1, "outputs": { "o": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "все", "match": { "any": true }, "out": "o" } ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/all.json" --state-dir "$tmp/state-g" >/dev/null 2>&1
check "канал any без списка отвергается" "2" "$?"

# ...но остаётся выразимым, когда это правда то, что нужно.
sed 's/"any": true/"any": true, "allow_all": true/' "$tmp/all.json" > "$tmp/allok.json"
"$BIN" apply --dry-run --spec "$tmp/allok.json" --state-dir "$tmp/state-g" >/dev/null 2>&1
check "с allow_all он проходит" "0" "$?"

sed 's/"device": "wg0"/"device": "br-lan"/' "$tmp/allok.json" > "$tmp/loop.json"
"$BIN" apply --dry-run --spec "$tmp/loop.json" --state-dir "$tmp/state-g" >/dev/null 2>&1
check "выход в локальный мост отвергается" "2" "$?"

sed 's/"device": "wg0"/"devices": ["wg0","wg0"]/' "$tmp/allok.json" > "$tmp/dup.json"
"$BIN" apply --dry-run --spec "$tmp/dup.json" --state-dir "$tmp/state-g" >/dev/null 2>&1
check "дубликат устройства отвергается" "2" "$?"

# Сообщение обязано называть виновника: "steer: " без текста — это отказ, из
# которого нельзя понять, что чинить.
msg="$("$BIN" apply --dry-run --spec "$tmp/loop.json" --state-dir "$tmp/state-g" 2>&1 | tail -1)"
check "и объясняет, что не так" "1" "$(printf '%s' "$msg" | grep -c 'br-lan')"

# ---- клиенты не только из br-lan (splify2#16) --------------------------------
# Роутер бывает выходной точкой не только для своего моста: у человека к домашним
# устройствам добавились хосты из Tailscale/ZeroTier, для которых он шлюз. Клиенты таких
# сетей выбираются ПО УСТРОЙСТВУ, а не по подсети, и это не стилистика: у tailscale0 адрес
# на роутере /32, то есть выведенная из него «подсеть» — сам роутер, и адресный способ здесь
# не работает в принципе.
# Выходов два, а не один: адресный и доменный канал в ОДИН выход для одних клиентов
# сливаются в одну группу (это отдельное свойство компилятора), и имена наборов зависели бы
# от порядка. Разными выходами группы гарантированно две — vpn_ip и geo_dom.
cat > "$tmp/lan.json" <<EOF
{ "schema": 1, "lan_devices": ["br-lan", "tailscale0", "ztrq4abcde"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" },
               "geo": { "kind": "interface", "device": "tun0" } },
  "channels": [ { "name": "списки", "match": { "prefixes_files": ["$tmp/a.lst"] }, "out": "vpn" },
                { "name": "домены", "match": { "domains_files": ["$tmp/d.lst"] }, "out": "geo" } ] }
EOF
lout="$("$BIN" apply --dry-run --spec "$tmp/lan.json" --state-dir "$tmp/state-lan")"
check "правило канала висит на всех перечисленных устройствах" "1" \
    "$(printf '%s\n' "$lout" | grep 'steer:vpn_ip' |
       grep -c 'iifname { "br-lan", "tailscale0", "ztrq4abcde" }')"
# Встречный путь — это тот же клиент, но ПОЛУЧАТЕЛЬ: там устройство исходящее.
check "встречное правило висит на них же, но как oifname" "1" \
    "$(printf '%s\n' "$lout" | grep 'steer-down:vpn_ip' |
       grep -c 'oifname { "br-lan", "tailscale0", "ztrq4abcde" }')"
# Одно правило на оба семейства: пометки nfproto нет, потому что имя устройства одинаково
# верно и для IPv4, и для IPv6 — прежняя асимметрия (IPv4 по адресу, IPv6 по устройству)
# держалась только на том, что подсеть была единственным способом сказать «наши».
check "DNS заворачивается по устройствам одним правилом" "1" \
    "$(printf '%s\n' "$lout" |
       grep -c 'iifname { "br-lan", "tailscale0", "ztrq4abcde" } udp dport 53 counter redirect')"
check "TCP/53 заворачивается по тем же устройствам" "1" \
    "$(printf '%s\n' "$lout" |
       grep -c 'iifname { "br-lan", "tailscale0", "ztrq4abcde" } tcp dport 53 counter redirect')"
check "и без пометки семейства" "0" \
    "$(printf '%s\n' "$lout" | grep 'udp dport 53' | grep -c 'nfproto')"
# Ровно одно правило на канал, а не два: «или» внутри правила nft не выражается, и добавлять
# второе значило бы менять смысл уже написанного from_default (см. отказ ниже).
check "правило у канала одно" "1" \
    "$(printf '%s\n' "$lout" | grep -c 'comment "steer:vpn_ip"')"

# Одиночная форма остаётся сокращением для списка из одного, и текст правила у неё прежний:
# без фигурных скобок, ровно так, как печатает сам nft.
cat > "$tmp/lan1.json" <<EOF
{ "schema": 1, "lan_device": "br-lan",
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "списки", "match": { "prefixes_files": ["$tmp/a.lst"] }, "out": "vpn" } ] }
EOF
l1="$("$BIN" apply --dry-run --spec "$tmp/lan1.json" --state-dir "$tmp/state-lan1")"
check "одно устройство печатается без скобок" "1" \
    "$(printf '%s\n' "$l1" | grep 'steer:vpn_ip' | grep -c 'iifname "br-lan" ip daddr')"

# Петля проверяется по ВСЕМУ списку: выход в tailscale0, с которого мы забираем клиентов,
# закольцуется ровно так же, как выход в br-lan, и отличать одно от другого нечем.
sed 's/"device": "wg0"/"device": "tailscale0"/' "$tmp/lan.json" > "$tmp/lanloop.json"
"$BIN" apply --dry-run --spec "$tmp/lanloop.json" --state-dir "$tmp/state-lan" >/dev/null 2>&1
check "выход в любое из локальных устройств отвергается" "2" "$?"

# Обе формы сразу — противоречие, а не обогащение: молча взять одну значило бы, что половина
# написанного человеком не действует, и понять это было бы нечем.
cat > "$tmp/lanboth.json" <<EOF
{ "schema": 1, "lan_device": "br-lan", "lan_devices": ["br-lan", "tailscale0"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [ { "name": "с", "match": { "prefixes_files": ["$tmp/a.lst"] }, "out": "vpn" } ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/lanboth.json" --state-dir "$tmp/state-lan" >/dev/null 2>&1
check "lan_device и lan_devices вместе отвергаются" "2" "$?"

sed 's/"br-lan", "tailscale0", "ztrq4abcde"/"br-lan", "br-lan"/' "$tmp/lan.json" > "$tmp/landup.json"
"$BIN" apply --dry-run --spec "$tmp/landup.json" --state-dir "$tmp/state-lan" >/dev/null 2>&1
check "дубликат в списке устройств отвергается" "2" "$?"

sed 's/"br-lan", "tailscale0", "ztrq4abcde"/"br lan"/' "$tmp/lan.json" > "$tmp/lanbad.json"
"$BIN" apply --dry-run --spec "$tmp/lanbad.json" --state-dir "$tmp/state-lan" >/dev/null 2>&1
check "негодное имя устройства отвергается" "2" "$?"

# from_default вместе с НЕСКОЛЬКИМИ устройствами — отказ, и это главное решение всей правки.
# Взять только подсети значило бы, что человек добавил tailscale0 и ничего не изменилось.
# Взять и то, и другое — хуже: from_default пишут, чтобы клиентов ОГРАНИЧИТЬ (гостевая
# подсеть на том же мосту нарочно вне списка), и правило по iifname молча забрало бы её.
sed 's/"schema": 1,/"schema": 1, "from_default": ["192.168.1.0\/24"],/' "$tmp/lan.json" \
    > "$tmp/lanboth2.json"
"$BIN" apply --dry-run --spec "$tmp/lanboth2.json" --state-dir "$tmp/state-lan" >/dev/null 2>&1
check "from_default вместе с несколькими устройствами отвергается" "2" "$?"
msg="$("$BIN" apply --dry-run --spec "$tmp/lanboth2.json" --state-dir "$tmp/state-lan" 2>&1 | tail -1)"
check "и объясняет, что убрать" "1" "$(printf '%s' "$msg" | grep -c 'from_default')"

# ...а с ОДНИМ устройством — законно и значит ровно то, что значило: так написаны все спеки,
# сделанные до появления перечня, и ломать их нельзя.
sed 's/"schema": 1,/"schema": 1, "from_default": ["192.168.1.0\/24"],/' "$tmp/lan1.json" \
    > "$tmp/lanold.json"
lold="$("$BIN" apply --dry-run --spec "$tmp/lanold.json" --state-dir "$tmp/state-lan")"
check "старая форма (подсети плюс один мост) работает как раньше" "1" \
    "$(printf '%s\n' "$lold" | grep 'steer:vpn_ip' | grep -c 'ip saddr { 192.168.1.0/24 }')"

# ---- failover ----------------------------------------------------------------
# devices — это приоритет, и единственное число остаётся сокращением для одного,
# чтобы прежние спеки не сломались.
cat > "$tmp/fo.json" <<EOF
{ "schema": 1,
  "outputs": { "o": { "kind": "interface", "devices": ["wg0", "wg1"], "on_fail": "drop" } },
  "channels": [ { "name": "c", "match": { "domains_files": ["$tmp/d.lst"] }, "out": "o" } ] }
EOF
"$BIN" apply --dry-run --spec "$tmp/fo.json" --state-dir "$tmp/state-f" >/dev/null 2>&1
check "список устройств принимается" "0" "$?"

sed 's/"on_fail": "drop"/"on_fail": "чепуха"/' "$tmp/fo.json" > "$tmp/fobad.json"
"$BIN" apply --dry-run --spec "$tmp/fobad.json" --state-dir "$tmp/state-f" >/dev/null 2>&1
check "неизвестный on_fail отвергается" "2" "$?"

# ---- refusals ---------------------------------------------------------------
# Guessing at an unknown schema would mean compiling a config we do not understand
# into firewall rules.
#
# Число здесь ТРОЙКА, а не двойка: двойку движок теперь понимает (см. раздел про порты
# ниже). Смысл проверки от этого не изменился — стеречь она обязана не конкретное число, а
# отказ на major, которого сборка не знает.
sed 's/"schema": 1/"schema": 3/' "$tmp/spec.json" > "$tmp/s2.json"
"$BIN" apply --dry-run --spec "$tmp/s2.json" $S >/dev/null 2>&1
check "refuses an unknown schema" "2" "$?"

sed 's/"out": "vpn"/"out": "nope"/' "$tmp/spec.json" > "$tmp/s3.json"
"$BIN" apply --dry-run --spec "$tmp/s3.json" $S >/dev/null 2>&1
check "refuses a channel pointing at a missing output" "2" "$?"

sed 's/"kind": "interface", "device": "wg0"/"kind": "interface"/' "$tmp/spec.json" > "$tmp/s4.json"
"$BIN" apply --dry-run --spec "$tmp/s4.json" $S >/dev/null 2>&1
check "refuses an interface output with no device" "2" "$?"

# An address from the command line reaches an nft invocation. This used to go
# through system(), which made `explain '$(...)'` a command-injection hole.
"$BIN" explain '$(id)' --spec "$tmp/spec.json" $S >/dev/null 2>&1
check "refuses an address that is not address-shaped" "2" "$?"

# ---- registry ----------------------------------------------------------------
# An output must keep its mark across runs: a reshuffle leaves stale `ip rule`
# entries pointing at the wrong table, and traffic silently takes another path.
mkdir -p "$tmp/state"
printf 'vpn 100000 300\n' > "$tmp/state/registry"
before="$(cat "$tmp/state/registry")"
sed 's|"vpn":    { "kind": "interface", "device": "wg0" }|"vpn": { "kind": "interface", "device": "wg0" }, "extra": { "kind": "interface", "device": "wg1" }|' \
    "$tmp/spec.json" > "$tmp/s5.json"
"$BIN" apply --dry-run --spec "$tmp/s5.json" $S >/dev/null 2>&1
check "dry-run with a new output leaves the registry unchanged" "$before" \
    "$(cat "$tmp/state/registry")"
plan="$("$BIN" apply-plan --spec "$tmp/s5.json" $S 2>/dev/null)"
check "the plan keeps the existing mark and gives the new output its own" \
    "$(printf 'vpn 100000 300\nextra 200000 301')" \
    "$(printf '%s\n' "$plan" | awk '$1 == "out" && ($2 == "vpn" || $2 == "extra") {print $2, $3, $4}')"

# ---- пропавший список канала не рушит ВЕСЬ набор правил -----------------------
# Так выглядит роутер после обновления образа: спека выжила (она в keep.d), а каталог
# списков нет — он в архив не берётся намеренно, это решение владельца (splicicd#6): десятки
# файлов и сотни килобайт, а списки восстанавливаются по расписанию. Обоснование опиралось
# на «отсутствующий список не мешает применению», и это оказалось неверно: apply умирал на
# первом же непрочитанном файле (код возврата 2), таблицы не появлялось вовсе, и весь трафик
# роутера шёл напрямую — включая каналы, чьи списки были на месте (I-136).
#
# Правильное поведение: пропавший список убирает из набора СВОИ адреса и ничего больше.
# Канал при этом обязан остаться в наборе правил ПУСТЫМ, а не исчезнуть: правило без
# `ip daddr @набор` — это «весь трафик этих клиентов в туннель», то есть пропавший список
# молча превратил бы узкий канал в полный туннель.
printf '198.51.100.5\n' > "$tmp/keep2.lst"
spec <<'EOF'
{ "schema": 1,
  "from_default": ["192.168.1.0/24"],
  "outputs": {
    "direct": { "kind": "direct" },
    "vpn":    { "kind": "interface", "device": "wg0" }
  },
  "channels": [
    { "name": "цел",    "match": { "prefixes_file": "TMP/keep2.lst" }, "out": "direct" },
    { "name": "пропал", "match": { "prefixes_file": "TMP/gone.lst" },  "out": "vpn" }
  ] }
EOF
gout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/state-gone" 2>"$tmp/gerr")"
check "пропавший список: apply не умирает" "0" "$?"
check "пропавший список: назван в предупреждении" "1" \
    "$(grep -c 'gone.lst' "$tmp/gerr")"
check "пропавший список: уцелевший канал на месте" "1" \
    "$(printf '%s\n' "$gout" | grep -c 'elements = { 198.51.100.5 }')"
check "пропавший список: его канал остался ПУСТЫМ, а не исчез" "1" \
    "$(printf '%s\n' "$gout" | grep -c 'ip daddr @vpn_ip')"
check "пропавший список: правило не стало безусловным" "0" \
    "$(printf '%s\n' "$gout" | grep 'steer:vpn_ip' | grep -vc 'ip daddr')"
check "пропавший список: набор объявлен" "1" \
    "$(printf '%s\n' "$gout" | grep -c 'set vpn_ip {')"

# Второй случай: у канала два списка, один пропал. Уцелевший обязан доехать — иначе правка
# лечила бы «весь роутер напрямую» ценой «канал молча стал пустым».
printf '203.0.113.0/24\n' > "$tmp/half.lst"
spec <<'EOF'
{ "schema": 1,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "две половины",
      "match": { "prefixes_files": ["TMP/half.lst", "TMP/gone.lst"] }, "out": "vpn" }
  ] }
EOF
hout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/state-half" 2>/dev/null)"
check "один из двух списков пропал: уцелевший доехал" "1" \
    "$(printf '%s\n' "$hout" | grep -c 'elements = { 203.0.113.0/24 }')"

# ---- schema 2: у канала появилось измерение «протокол и порты» ---------------
#
# ЗАЧЕМ ЭТО ВООБЩЕ. Списки itdoginfo/allow-domains публикуются двоичными `.srs`, и из 25
# файлов релиза 24 разбираются, а `discord.srs` отвергается с кодом 2: он описывает не
# домены, а `network: udp` плюс `ip_cidr 104.16.0.0/12` плюс `port_range 50000:65535,
# 19000:20000`. Взять его подсети и отбросить порты нельзя — 104.16.0.0/12 это Cloudflare,
# и весь TCP к нему уехал бы в туннель молча.
#
# ЗАЧЕМ ЧИСЛО СХЕМЫ, А НЕ ПРОСТО НОВЫЙ КЛЮЧ. Неизвестный КЛЮЧ старый движок пропускает
# (js_skip в src/lib/jsonr.c), и это правильно для всего, что совпадение РАСШИРЯЕТ: не понял —
# ничего не потерял. Порты совпадение СУЖАЮТ, и пропущенный ключ означает «сузить забыли»
# — то есть ровно тот молчаливый весь-TCP-в-туннель, от которого мы отказывались в srs.c.
# Поэтому major поднят: старый движок обязан отвергнуть спеку ЦЕЛИКОМ (exit 2), а не понять
# её наполовину. Управляющий слой это переживает: spec_set проверяет спеку через
# `apply --dry-run` ДО записи на диск, видит код 2 и говорит человеку «обновите движок».

# Схема 2 сама по себе не меняет НИЧЕГО: та же спека с другим числом обязана дать
# побайтово тот же набор правил. Иначе поднятие major стало бы вторым изменением поведения,
# спрятанным за первым.
spec <<'EOF'
{ "schema": 1,
  "from_default": ["192.168.1.0/24"],
  "outputs": {
    "direct": { "kind": "direct" },
    "vpn":    { "kind": "interface", "device": "wg0" }
  },
  "channels": [
    { "name": "keep",    "match": { "prefixes_file": "TMP/b.lst" }, "out": "direct" },
    { "name": "blocked", "match": { "prefixes_file": "TMP/a.lst" }, "out": "vpn" }
  ] }
EOF
cp "$tmp/spec.json" "$tmp/v1.json"
sed 's/"schema": 1/"schema": 2/' "$tmp/v1.json" > "$tmp/v2.json"
o1="$("$BIN" apply --dry-run --spec "$tmp/v1.json" --state-dir "$tmp/st-v1" 2>/dev/null)"
o2="$("$BIN" apply --dry-run --spec "$tmp/v2.json" --state-dir "$tmp/st-v2" 2>/dev/null)"
check "схема 2 принимается" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/v2.json" --state-dir "$tmp/st-v2" >/dev/null 2>&1; echo $?)"
check "схема 2 без новых полей даёт тот же набор правил" "$o1" "$o2"

# Канал Discord: подсети плюс udp плюс два диапазона портов.
printf '104.16.0.0/12\n' > "$tmp/dc.lst"
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "discord", "out": "vpn",
      "match": { "prefixes_files": ["TMP/dc.lst"],
                 "proto": "udp", "ports": ["50000-65535", "19000-20000"] } }
  ] }
EOF
dout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-dc" 2>/dev/null)"
check "канал с портами компилируется" "0" "$?"
# ОДНО правило, а не два: «tcp или udp» внутри правила nft не выражается, и если бы
# протокол печатался словом `tcp dport`/`udp dport`, смесь пришлось бы разбивать на два
# правила — с двумя счётчиками и с порядком, который спекой уже не читается. Поэтому
# `meta l4proto` плюс `th dport`: одна форма и для одного протокола, и для двух.
check "ограничение попало в правило разметки" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'meta l4proto udp th dport { 50000-65535, 19000-20000 }')"
check "правило у канала по-прежнему одно" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'steer:vpn_ip_c0_p1"')"
# `th dport` НИКОГДА не печатается без `meta l4proto` перед ним, и это не стиль. `th` —
# это смещение в транспортном заголовке: у протокола без портов (icmp, esp, gre) по этому
# смещению лежат чужие байты, и правило совпало бы на них. Протокол сужает раньше, чем
# читается порт.
check "порты без указания протокола не печатаются" "0" \
    "$(printf '%s\n' "$dout" | grep 'th dport' | grep -vc 'meta l4proto')"
# Доменной части у такого канала нет: доменных списков у него нет, и в ядре стоит только
# vpn_ip_c0_p1. Резолвер прежде заводил ему vpn_dom_c0_p1 — набор, которого нет, — и имя,
# совпавшее с его правилом, получало поддельный адрес в никуда (SERVFAIL на окно пересборки).
check "резолвер не заводит доменный набор каналу без доменов" "0" \
    "$("$BIN" dnsd-sig --spec "$tmp/spec.json" --state-dir "$tmp/st-dc" 2>/dev/null | grep -c _dom)"
# А адресный канал, который компилятор кладёт в доменную группу соседа (тот же выход, те же
# клиенты, то же сужение), у резолвера в этой группе и остаётся — гибридные списки.
printf 'example.org\n' > "$tmp/dcnames.lst"
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "имена", "out": "vpn", "match": { "domains_files": ["TMP/dcnames.lst"] } },
    { "name": "гибрид", "out": "vpn", "match": { "prefixes_files": ["TMP/dc.lst"] } },
    { "name": "голос", "out": "vpn",
      "match": { "prefixes_files": ["TMP/dc.lst"], "proto": "udp", "ports": ["50000-65535"] } }
  ] }
EOF
# Семейство в подписи — «46»: у выхода-интерфейса есть IPv6, и набор vpn_dom6 компилятор заводит.
hsig="$("$BIN" dnsd-sig --spec "$tmp/spec.json" --state-dir "$tmp/st-dch" 2>/dev/null)"
check "гибридный канал в доменной группе соседа" "vpn_dom|0|46|$tmp/dcnames.lst|$tmp/dc.lst" "$hsig"
hout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-dch" 2>/dev/null)"
check "и компилятор завёл ровно эти наборы" "set vpn_dom {|set vpn_dom6 {|set vpn_ip_c0_p1 {" \
    "$(printf '%s\n' "$hout" | grep -o 'set [a-z0-9_]* {' | paste -sd'|')"
# Встречный путь: клиент — ПОЛУЧАТЕЛЬ, значит порт сервера здесь исходящий. Без зеркала
# счётчик скачанного считал бы и тот TCP, который правило разметки не берёт, — то есть
# врал бы ровно на ту величину, ради которой заведены порты.
check "встречная цепочка зеркалит порты как sport" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'meta l4proto udp th sport { 50000-65535, 19000-20000 }')"
# Набор адресов остался обычным: порты — свойство ПРАВИЛА, а не элементов набора.
check "набор канала на месте" "1" \
    "$(printf '%s\n' "$dout" | grep -c 'elements = { 104.16.0.0/12 }')"

# Протокол без портов — законное сужение («весь UDP к этим адресам»), и `th` тогда не
# печатается вовсе.
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "quic", "out": "vpn",
      "match": { "prefixes_files": ["TMP/dc.lst"], "proto": "udp" } }
  ] }
EOF
pout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-p" 2>/dev/null)"
# Сужение стоит ПЕРЕД поиском по набору: сравнение одного байта протокола дешевле поиска в
# наборе, и для канала «только UDP» оно отбрасывает весь TCP роутера до поиска, а не после.
check "протокол без портов: сужение по протоколу есть" "1" \
    "$(printf '%s\n' "$pout" | grep -c 'meta l4proto udp ip daddr @vpn_ip_c0_p1 meta mark set')"
check "протокол без портов: порты не выдуманы" "0" \
    "$(printf '%s\n' "$pout" | grep -c 'th dport')"

# Порты без протокола — «и TCP, и UDP на этих портах». Одним правилом, потому что
# `meta l4proto { tcp, udp }` это множество, а не «или».
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "web", "out": "vpn",
      "match": { "prefixes_files": ["TMP/dc.lst"], "ports": ["443"] } }
  ] }
EOF
wout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-w" 2>/dev/null)"
check "порты без протокола: оба протокола одним правилом" "1" \
    "$(printf '%s\n' "$wout" | grep -c 'meta l4proto { tcp, udp } th dport 443')"
# Один порт печатается без фигурных скобок — так же, как одно устройство в emit_ifs, и по
# той же причине: так это печатает сам nft.
check "один порт печатается без скобок" "0" \
    "$(printf '%s\n' "$wout" | grep -c 'th dport { 443 }')"
# Явное «both» — это ЗАПИСАННОЕ умолчание, а не третье поведение: сужения по протоколу из
# него не выходит, только носитель для портов.
sed 's/"ports": \["443"\]/"proto": "both", "ports": ["443"]/' "$tmp/spec.json" > "$tmp/both.json"
bout="$("$BIN" apply --dry-run --spec "$tmp/both.json" --state-dir "$tmp/st-b" 2>/dev/null)"
check "proto both значит то же, что отсутствие proto" "$wout" "$bout"

# ---- поля схемы 2 в спеке schema 1 — ОТКАЗ, а не молчаливый пропуск ----------
# Молчаливый пропуск здесь и есть та самая беда: человек написал порты, движок их не
# понял, канал забрал весь трафик к Cloudflare, и сказать об этом было бы нечем.
spec <<'EOF'
{ "schema": 1,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "discord", "out": "vpn",
      "match": { "prefixes_files": ["TMP/dc.lst"], "proto": "udp", "ports": ["50000-65535"] } }
  ] }
EOF
msg="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-o" 2>&1 >/dev/null)"
check "поля схемы 2 при schema 1 отвергаются" "2" \
    "$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-o" >/dev/null 2>&1; echo $?)"
check "и сказано, что поднять" "1" "$(printf '%s' "$msg" | grep -c 'schema')"
check "и назван канал" "1" "$(printf '%s' "$msg" | grep -c 'discord')"

# ---- порты БЕЗ списка адресов — это недописанная настройка -------------------
# «Канал ловит по портам» выразить нечем и не нужно: без списка адресов правило накрыло бы
# весь трафик клиентов на этих портах. Проверка «matches nothing» обязана остаться в силе —
# новые поля источником совпадения не являются.
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "только порты", "out": "vpn",
      "match": { "proto": "udp", "ports": ["50000-65535"] } }
  ] }
EOF
nmsg="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-n" 2>&1 >/dev/null)"
check "порты без списка: отказ" "2" \
    "$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-n" >/dev/null 2>&1; echo $?)"
check "порты без списка: отказ тот же, что был" "1" \
    "$(printf '%s' "$nmsg" | grep -c 'matches nothing')"

# ---- каналы с РАЗНЫМИ портами не сливаются в одну группу ---------------------
# Слияние здесь было бы молчаливой потерей смысла в обе стороны сразу: набор один, а
# правило одно, и ограничение по портам либо распространилось бы на чужие адреса (сузили
# то, чего не просили), либо пропало бы вовсе (весь TCP к Cloudflare в туннель). Поэтому
# протокол и порты входят в ключ слияния наравне с выходом и списком клиентов.
#
# Имя набора при этом обязано РАЗОЙТИСЬ: ядро сливает одноимённые наборы молча, и без
# различителя два канала одного выхода делили бы один набор адресов (см. from_disc в
# src/model/parse.c — та же беда и то же лечение).
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "youtube", "out": "vpn", "match": { "prefixes_files": ["TMP/a.lst"] } },
    { "name": "discord", "out": "vpn",
      "match": { "prefixes_files": ["TMP/dc.lst"], "proto": "udp", "ports": ["50000-65535"] } }
  ] }
EOF
sout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-s" 2>/dev/null)"
check "канал без портов сохранил прежнее имя набора" "1" \
    "$(printf '%s\n' "$sout" | grep -c 'set vpn_ip {')"
check "канал с портами получил свой набор" "1" \
    "$(printf '%s\n' "$sout" | grep -c 'set vpn_ip_c0_p1 {')"
check "правил стало два" "2" \
    "$(printf '%s\n' "$sout" | grep -c 'steer:vpn_ip')"
check "адреса не перемешались" "1" \
    "$(printf '%s\n' "$sout" | grep -c 'elements = { 104.16.0.0/12 }')"
check "ограничение стоит только у своего правила" "1" \
    "$(printf '%s\n' "$sout" | grep -c 'th dport')"

# ...а каналы с ОДИНАКОВЫМ сужением сливаются, как сливались всегда: иначе предел в 64
# канала расходовался бы на то, что для ядра одно и то же правило.
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "dc1", "out": "vpn",
      "match": { "prefixes_files": ["TMP/a.lst"], "proto": "udp", "ports": ["50000-65535"] } },
    { "name": "dc2", "out": "vpn",
      "match": { "prefixes_files": ["TMP/dc.lst"], "proto": "udp", "ports": ["50000-65535"] } }
  ] }
EOF
mout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-m" 2>/dev/null)"
check "одинаковое сужение: правило одно" "1" \
    "$(printf '%s\n' "$mout" | grep -c 'steer:vpn_ip_c0_p1"')"
check "одинаковое сужение: набор один и общий" "1" \
    "$(printf '%s\n' "$mout" | grep -c 'elements = { 203.0.113.0/24, 198.51.100.5, 104.16.0.0/12 }')"

# ---- негодные записи портов отвергаются громко ------------------------------
# Не педантизм: `nft -f` отвергает НАБОР ПРАВИЛ ЦЕЛИКОМ на одном плохом элементе, и тогда
# на роутере остаются прежние правила, а человек видит, что его выбор не подействовал, без
# единого намёка на причину. Тот же довод, что у check_address_lists в src/compile/groups.c.
portspec() {
    sed "s|PORTS|$1|" > "$tmp/pp.json" <<EOF
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "p", "out": "vpn",
      "match": { "prefixes_files": ["$tmp/dc.lst"], "ports": PORTS } }
  ] }
EOF
    "$BIN" apply --dry-run --spec "$tmp/pp.json" --state-dir "$tmp/st-pp" >/dev/null 2>&1
    echo $?
}
check "порт 0 отвергается"                    "2" "$(portspec '["0"]')"
check "порт 65536 отвергается"                "2" "$(portspec '["65536"]')"
check "перевёрнутый диапазон отвергается"     "2" "$(portspec '["9-1"]')"
check "не число отвергается"                  "2" "$(portspec '["abc"]')"
check "двоеточие вместо тире отвергается"     "2" "$(portspec '["50000:65535"]')"
check "пустая строка отвергается"             "2" "$(portspec '[""]')"
check "число вместо строки отвергается"       "2" "$(portspec '[443]')"
check "висящая запятая отвергается"           "2" "$(portspec '["443",]')"
# Пересечение и повтор — тоже отказ, и по той же причине, что негодная запись: nft не
# принимает множество с накладывающимися интервалами и отвергает весь набор правил.
check "повтор диапазона отвергается"          "2" "$(portspec '["443", "443"]')"
check "пересечение диапазонов отвергается"    "2" "$(portspec '["1-100", "50-60"]')"
check "соседние диапазоны законны"            "0" "$(portspec '["1-100", "101-200"]')"
# Неизвестный протокол — отказ: угадать, что имел в виду человек, значит однажды не сузить
# там, где он считает, что сузил.
protospec() {
    sed "s|PROTO|$1|" > "$tmp/pr.json" <<EOF
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "p", "out": "vpn",
      "match": { "prefixes_files": ["$tmp/dc.lst"], "proto": "PROTO" } }
  ] }
EOF
    "$BIN" apply --dry-run --spec "$tmp/pr.json" --state-dir "$tmp/st-pr" >/dev/null 2>&1
    echo $?
}
check "неизвестный proto отвергается" "2" "$(protospec sctp)"
check "proto tcp принимается"         "0" "$(protospec tcp)"

# ---- explain не переоценивает совпадение ------------------------------------
# Адрес лежит в наборе — но канал сужен по портам, и «идёт в туннель» верно не для всего
# его трафика. Прежний ответ был бы правдой лишь наполовину, а по нему настраивают.
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" } },
  "channels": [
    { "name": "весь udp", "out": "vpn",
      "match": { "any": true, "allow_all": true, "proto": "udp", "ports": ["50000-65535"] } }
  ] }
EOF
eout="$("$BIN" explain 104.16.0.1 --spec "$tmp/spec.json" --state-dir "$tmp/st-e" 2>/dev/null)"
check "explain называет сужение канала" "1" \
    "$(printf '%s\n' "$eout" | grep -c 'udp 50000-65535')"

# ---- упавший выход, пущенный напрямую, идёт через общий обход ----------------
# Правило разметки ставит бит 0x40000000 («не для zapret») безусловно. При on_fail=direct и
# on_fail=zapret сторож, уронив выход, отдаёт его трафик таблице main — открытому пути, — и
# там бит обязан сниматься: иначе «напрямую» значило «напрямую и мимо обхода». Снимает его
# цепочка prerouting_failopen по набору меток, который ведёт сторож.
for of in direct zapret; do
spec <<EOF
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0", "on_fail": "$of" } },
  "channels": [ { "name": "a", "match": { "prefixes_file": "TMP/a.lst" }, "out": "vpn" } ] }
EOF
fout="$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-fo-$of" 2>/dev/null)"
check "on_fail=$of: набор выходов, пущенных напрямую" "1" \
    "$(printf '%s\n' "$fout" | grep -c 'set failopen {')"
check "on_fail=$of: бит «не для zapret» снимается с их пакетов сразу после разметки" "1" \
    "$(printf '%s\n' "$fout" | grep -c 'meta mark and 0x0ff00000 @failopen meta mark set mark and 0xbfffffff')"
done
# При on_fail=drop напрямую не идёт ничего — ни набора, ни лишнего поиска на каждый пакет.
spec <<'EOF'
{ "schema": 2,
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0", "on_fail": "drop" } },
  "channels": [ { "name": "a", "match": { "prefixes_file": "TMP/a.lst" }, "out": "vpn" } ] }
EOF
check "on_fail=drop: цепочки снятия бита нет" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-fo-drop" 2>/dev/null |
       grep -c failopen)"
# --dry-run печатает сам набор правил — строк замены таблицы (они есть только в файле для
# `nft -f` при настоящем apply) в нём нет.
check "dry-run без строк замены таблицы" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/spec.json" --state-dir "$tmp/st-fo-drop" 2>/dev/null |
       grep -c '^delete table')"

# ---- раскладка одна: nat в inet (раскладку для Linux 4.9 убрали, I-541) ---------------------
printf '198.51.100.0/24\n' > "$tmp/lp.lst"
cat > "$tmp/legacy.json" <<EOF
{ "schema": 2, "traceroute_hops": true, "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "device": "wg0" },
               "tg":  { "kind": "tgws", "domain": "ex.co.uk" } },
  "channels": [ { "name": "d", "match": { "domains_file": "$tmp/d.lst",
                                          "prefixes_files": ["$tmp/lp.lst"] }, "out": "vpn" },
                { "name": "t", "match": { "prefixes_file": "$tmp/b.lst" }, "out": "tg" } ] }
EOF
mout="$("$BIN" apply --dry-run --spec "$tmp/legacy.json" --state-dir "$tmp/st-legacy" 2>"$tmp/legacy.err")"
check "спека компилируется" "0" "$?"
check "одна таблица inet" "1" "$(printf '%s\n' "$mout" | grep -c '^table ')"
check "интервальный набор со сроками — один доменный набор" "1" \
    "$(printf '%s\n' "$mout" | grep -c 'set vpn_dom {')"
check "про старое ядро ни слова" "0" "$(grep -c 'старого ядра\|не знает notrack' "$tmp/legacy.err")"

# ---- разметка на ingress (compile/generate.c, «разметка на ingress») -----------------------
# STEER_NFT_INGRESS=all — ядро «принимает» inet ingress, и устройства раздачи «есть»: текст не
# зависит от машины. Что ingress ставится только на существующие устройства, проверяет
# ingressns.sh на настоящем ядре; здесь — устройство, которого точно нет, при STEER_NFT_INGRESS=1.
chain_of() { printf '%s\n' "$1" | sed -n "/^    chain $2 {/,/^    }/p"; }
spec <<'EOF'
{ "schema": 1,
  "from_default": ["192.168.1.0/24"],
  "outputs": {
    "direct": { "kind": "direct" },
    "vpn":    { "kind": "interface", "device": "wg0" }
  },
  "channels": [
    { "name": "keep",    "match": { "prefixes_file": "TMP/b.lst" }, "out": "direct" },
    { "name": "blocked", "match": { "prefixes_file": "TMP/a.lst" }, "out": "vpn" }
  ] }
EOF
iout="$(STEER_NFT_INGRESS=all "$BIN" apply --dry-run --spec "$tmp/spec.json" $S)"
want="$(cat <<'EOF'
    chain ingress_mark {
        type filter hook ingress device "br-lan" priority filter + 10; policy accept;
        meta mark and 0x0ff00000 == 0x00000000 meta mark set mark and 0xf00fffff or 0x0f000000 comment "steer-ingress"
        ip saddr { 192.168.1.0/24 } ip daddr @direct_ip counter return comment "steer:direct_ip"
        ip saddr { 192.168.1.0/24 } ip daddr @vpn_ip meta mark set mark and 0xf00fffff or 0x40100000 counter return comment "steer:vpn_ip"
    }
    chain prerouting_mark {
        type filter hook prerouting priority mangle + 1; policy accept;
        iifname "br-lan" meta mark and 0x0ff00000 vmap { 0x0f000000 : goto ingress_seen, 0x00100000 : goto ingress_ct } comment "steer-ingress"
        ip saddr { 192.168.1.0/24 } ip daddr @direct_ip counter return comment "steer:direct_ip"
        ip saddr { 192.168.1.0/24 } ip daddr @vpn_ip meta mark set mark and 0xf00fffff or 0x40100000 ct mark set mark counter return comment "steer:vpn_ip"
    }
    chain ingress_seen {
        meta mark set mark and 0xf00fffff
    }
    chain ingress_ct {
        ct mark set mark
    }
EOF
)"
check "ingress: разметка на ingress моста, метка соединения и «разобран» — в prerouting" "$want" \
    "$(printf '%s\n' "$iout" | sed -n '/^    chain ingress_mark {/,/^    chain ingress_ct {/p;/^    chain ingress_ct {/,/^    }/p' | uniq)"
check "ingress: на ingress нет ни одного выражения ct" "0" \
    "$(chain_of "$iout" ingress_mark | grep -c ' ct ')"

# Сложная спека: MAC и адреса обоих семейств в «кому», несколько устройств раздачи, сужение по
# портам, доменный канал, «весь трафик», группы order/latency/balance, блок, мост Telegram.
printf '10.20.0.0/16\n2001:db8:20::/48\n' > "$tmp/ing-w.lst"
printf 'work.example\n' > "$tmp/ing-w.dom"
printf '149.154.160.0/20\n' > "$tmp/ing-t.lst"
cat > "$tmp/ing.yaml" <<EOF
version: 2
lan: { devices: [br-lan, tailscale0] }
clients:
  kids: { mac: [aa:bb:cc:dd:ee:01] }
  tv:   { addr: [192.168.1.50, fd00::50] }
lists:
  work:  { prefixes_file: $tmp/ing-w.lst, domains_file: $tmp/ing-w.dom }
  voice: { prefixes_file: $tmp/ing-w.lst, proto: udp, ports: [50000-65535] }
  tgl:   { prefixes_file: $tmp/ing-t.lst }
  keep:  { prefixes_file: $tmp/b.lst }
outputs:
  wg0:  { kind: interface, device: wg0 }
  wg1:  { kind: interface, device: wg1 }
  res:  { kind: group, pick: order, members: [wg0, wg1], on_fail: drop }
  fast: { kind: group, pick: latency, members: [wg0, wg1], tolerance: 50 }
  bal:  { kind: group, pick: balance, members: [wg0, wg1] }
  dpi:  { kind: block }
  tg:   { kind: tgws, domain: ex.co.uk }
  dir:  { kind: direct }
rules:
  - { name: keep,  to: [keep], out: dir }
  - { name: kids,  for: [kids], to: all, out: res }
  - { name: work,  to: [work], out: fast }
  - { name: voice, for: tv, to: voice, out: res }
  - { name: bulk,  for: tv, to: all, out: bal }
  - { name: zap,   to: [keep], out: dpi }
  - { name: tgr,   to: [tgl], out: tg }
EOF
IS="--spec $tmp/ing.yaml --state-dir $tmp/st-ing"
iout="$(STEER_NFT_INGRESS=all "$BIN" apply --dry-run $IS 2>/dev/null)"
check "ingress, сложная спека: компилируется" "0" "$?"
pout="$(STEER_NFT_INGRESS=0 "$BIN" apply --dry-run $IS 2>/dev/null)"
check "ingress: цепочка на всех устройствах раздачи" "1" \
    "$(printf '%s\n' "$iout" | grep -c 'type filter hook ingress devices = { "br-lan", "tailscale0" } priority filter + 10;')"
# Запасные правила prerouting — те же, что без ingress, до байта: весь prerouting_mark без
# первого правила (узнавание разобранного).
check "ingress: запасные правила prerouting — прежние до байта" \
    "$(chain_of "$pout" prerouting_mark)" \
    "$(chain_of "$iout" prerouting_mark | grep -v 'comment "steer-ingress"$')"
# Правила ingress — те же правила каналов в том же порядке, без метки соединения; у групп с картой
# (balance и закрепляющие order/latency, compile/balance.c) — метка группы вместо перехода в её
# цепочку (ниже отдельно): их правила сравниваются по именам каналов, а не текстом.
carded="$(chain_of "$pout" prerouting_mark | sed -n 's/.*goto bal_[0-9]* comment "\(steer:[^"]*\)".*/\1"/p')"
check "ingress: правила каналов — те же, в том же порядке, без ct mark" \
    "$(chain_of "$pout" prerouting_mark | sed '1,2d;$d' | grep -v 'goto bal_' | sed 's/ ct mark set mark//')" \
    "$(chain_of "$iout" ingress_mark | sed '1,3d;$d' | grep -vF "$carded")"
check "ingress: каналы групп с картой (balance, order, latency) — те же и на ingress" \
    "$(printf '%s\n' "$carded" | sort)" \
    "$(chain_of "$iout" ingress_mark | grep -oF "$carded" | sort)"
iplan="$("$BIN" apply-plan $IS --nftc 0 2>/dev/null)"
regmark() { printf '0x%08x' "0x$(printf '%s\n' "$iplan" | awk -v o="$1" '$1 == "out" && $2 == o { print $3 }')"; }
bmark="$(regmark bal)"
bchain="$(chain_of "$pout" prerouting_mark | sed -n 's/.*counter goto \(bal_[0-9]*\) comment "steer:bal_all.*/\1/p' | head -n 1)"
check "ingress: balance — метка группы на ingress (IPv4 и IPv6)" "2" \
    "$(chain_of "$iout" ingress_mark | grep -c "meta mark set mark and 0xf00fffff or $bmark counter return comment \"steer:bal_all")"
check "ingress: balance — prerouting по метке группы идёт в её цепочку" "1" \
    "$(chain_of "$iout" prerouting_mark | grep -c "$bmark : goto $bchain")"
# Ключи карты — ровно метки, которые ставит ingress_mark (поле метки), и «разобран».
keys_set="$(chain_of "$iout" ingress_mark | sed -n 's/.* or 0x\(.\)\(..\)\(.....\) .*/0x0\2\3/p' | sort -u)"
keys_map="$(chain_of "$iout" prerouting_mark | sed -n 's/.*vmap { \(.*\) }.*/\1/p' | tr ',' '\n' |
    sed -n 's/^ *\(0x[0-9a-f]*\) : .*/\1/p' | sort -u)"
check "ingress: ключи карты — метки ingress и «разобран»" "$keys_set" "$keys_map"
check "ingress: мост Telegram (без метки соединения) — просто выход" "1" \
    "$(chain_of "$iout" prerouting_mark | grep -c "$(regmark tg) : return")"
check "ingress: блок — с меткой соединения" "1" \
    "$(chain_of "$iout" prerouting_mark | grep -c "$(regmark dpi) : goto ingress_ct")"

# Откаты: там, где ingress не ставится, текст — прежний, до байта.
sed 's/devices: \[br-lan, tailscale0\]/devices: [nosuch-steer0]/' "$tmp/ing.yaml" > "$tmp/ing-nodev.yaml"
check "ingress: устройства раздачи нет — ingress не ставится, текст прежний" \
    "$(STEER_NFT_INGRESS=0 "$BIN" apply --dry-run --spec "$tmp/ing-nodev.yaml" --state-dir "$tmp/st-ing" 2>/dev/null)" \
    "$(STEER_NFT_INGRESS=1 "$BIN" apply --dry-run --spec "$tmp/ing-nodev.yaml" --state-dir "$tmp/st-ing" 2>/dev/null)"
sed 's/tolerance: 50 }/tolerance: 50, idle_timeout: 600 }/' "$tmp/ing.yaml" > "$tmp/ing-idle.yaml"
check "ingress: группа latency с idle_timeout — тоже на ingress (сторож считает трафик и в ingress_mark)" "1" \
    "$(STEER_NFT_INGRESS=all "$BIN" apply --dry-run --spec "$tmp/ing-idle.yaml" --state-dir "$tmp/st-ing" 2>/dev/null |
       grep -c 'hook ingress')"
# Телефон (устройства раздачи по требованию) — androidmatch.sh: здесь платформа — у бинарника
# стенда (platmatch гоняет этот стенд и сборкой под телефон с платформой openwrt).

# ---- IPv6 от хоста: ключ ipv6 у выхода (шаг 8 выпуска 1.10) ----------------------------------
# Спека без ключа — прежний набор правил до байта (снимок: прежние вызовы стендов совпадают).
# С ключом: routed — набор v6donor с префиксом хоста, «всё несовпавшее из префикса — в донора»
# последним правилом разметки, запрет источника из префикса мимо донора и ULA-источника в донора
# (forward_v6), IPv6 правил в другие выходы — отказ (forward_v6 по метке), их доменные группы без
# половины IPv6; nat — своя цепочка masquerade IPv6 на устройство выхода; off — отказ по метке.
# Устройство раздачи — несуществующее: префикс без prefix: выводится по адресам устройства
# раздачи, и на машине стенда его нет — вывод от машины не зависит.
printf '203.0.113.0/24\n2001:db8:a::/48\n' > "$tmp/h6a.lst"
printf '198.51.100.0/24\n2001:db8:b::/48\n' > "$tmp/h6b.lst"
printf '2001:db8:c::/48\n' > "$tmp/h6c.lst"
printf 'host.example\n' > "$tmp/h6a.dom"
printf 'other.example\n' > "$tmp/h6b.dom"
h6spec() {   # h6spec ФАЙЛ КЛЮЧИ_ДОНОРА КЛЮЧИ_ВТОРОГО
    cat > "$1" <<EOF
version: 2
lan: { devices: [steer-nolan0] }
lists:
  a:  { prefixes_file: $tmp/h6a.lst }
  b:  { prefixes_file: $tmp/h6b.lst }
  c:  { prefixes_file: $tmp/h6c.lst }
  da: { domains_file: $tmp/h6a.dom }
  db: { domains_file: $tmp/h6b.dom }
outputs:
  host:  { kind: interface, device: wg1$2 }
  other: { kind: interface, device: wg2$3 }
  dir:   { kind: direct }
rules:
  - { name: a,  to: a,  out: host }
  - { name: b,  to: b,  out: other }
  - { name: c,  to: c,  out: dir }
  - { name: da, to: da, out: host }
  - { name: db, to: db, out: other }
EOF
}
H6="--state-dir $tmp/st-h6"
h6spec "$tmp/h6r.yaml" ', ipv6: routed, prefix: "2001:db8:1::/56"' ''
h6r="$("$BIN" apply --dry-run --spec "$tmp/h6r.yaml" $H6 2>/dev/null)"
check "ipv6 routed: компилируется" "0" "$?"
check "ipv6 routed: набор v6donor с префиксом хоста" "1" \
    "$(printf '%s\n' "$h6r" | sed -n '/set v6donor {/,/}/p' | grep -c 'elements = { 2001:db8:1::/56 }')"
check "ipv6 routed: «всё несовпавшее из префикса — в донора» — последним правилом разметки" \
    'ip6 saddr @v6donor ip6 daddr != @v6donor ip6 daddr != { fc00::/7, fe80::/10, ff00::/8 } meta mark set mark and 0xf00fffff or 0x40100000 ct mark set mark counter return comment "steer-v6donor:host"' \
    "$(chain_of "$h6r" prerouting_mark | sed -n '$!p' | tail -n 1 | sed 's/^ *//')"
check "ipv6 routed: источник из префикса — только в донора и в LAN" "1" \
    "$(chain_of "$h6r" forward_v6 | grep -c 'ip6 saddr @v6donor ip6 daddr != @v6donor oifname != { "wg1", "steer-nolan0" } counter reject with icmpx type admin-prohibited comment "steer-v6src:host"')"
check "ipv6 routed: ULA-источник в донора — отказ, если префикс не ULA" "1" \
    "$(chain_of "$h6r" forward_v6 | grep -c 'oifname "wg1" ip6 saddr fc00::/7 ip6 saddr != @v6donor counter reject')"
check "ipv6 routed: IPv6 правил во второй выход — отказ по его метке" "1" \
    "$(chain_of "$h6r" forward_v6 | grep -c 'comment "steer-v6drop:other"')"
# Парный набор у группы второго выхода есть — ради строк IPv6 адресного списка, — но без срока:
# резолвер в него адресов не кладёт (dom6_ok — нет), и AAAA её имён пуст.
# Доменные правила da и db стоят ниже правила c (dir) — у них своя часть группы (_s2, порядок правил).
check "ipv6 routed: доменная группа второго выхода — набор IPv4 есть, двойника IPv6 нет" "1 0" \
    "$(printf '%s\n' "$h6r" | grep -c 'set other_dom_s2 {') $(printf '%s\n' "$h6r" | grep -c 'set other_dom_s26 {')"
check "ipv6 routed: доменная группа донора — с половиной IPv6" "1" \
    "$(printf '%s\n' "$h6r" | sed -n '/set host_dom_s26 {/,/}/p' | grep -c 'flags interval,timeout')"
check "ipv6 routed: у донора своя метка и в postrouting_guard" "1" \
    "$(chain_of "$h6r" postrouting_guard | grep -c 'comment "steer-guard:host"')"
check "ipv6 routed: резолвер — у имён второго выхода только IPv4" "46 4" \
    "$("$BIN" dnsd-table --spec "$tmp/h6r.yaml" $H6 2>/dev/null | awk -F'|' '$5 == "da" { a = $4 } $5 == "db" { b = $4 } END { print a, b }')"
# Без prefix: — префикс выводится по адресам раздачи; на стенде их нет: набор пуст, apply говорит,
# чего не хватает.
h6spec "$tmp/h6d.yaml" ', ipv6: routed' ''
h6d_err="$("$BIN" apply --dry-run --spec "$tmp/h6d.yaml" $H6 2>&1 >/dev/null)"
check "ipv6 routed без prefix: набор объявлен без элементов" "0" \
    "$("$BIN" apply --dry-run --spec "$tmp/h6d.yaml" $H6 2>/dev/null | sed -n '/set v6donor {/,/}/p' | grep -c elements)"
check "ipv6 routed без prefix: apply говорит, чего не хватает" "1" \
    "$(printf '%s\n' "$h6d_err" | grep -c 'задайте ip6prefix у интерфейса wg1 и ip6assign у LAN (или prefix: у выхода)')"
# ingress: правило «всё несовпавшее» и на ingress, а метка донора — в карте узнавания.
h6i="$(STEER_NFT_INGRESS=all "$BIN" apply --dry-run --spec "$tmp/h6r.yaml" $H6 2>/dev/null)"
check "ipv6 routed, ingress: «всё несовпавшее» — и в ingress_mark" "1" \
    "$(chain_of "$h6i" ingress_mark | grep -c 'comment "steer-v6donor:host"')"
check "ipv6 routed, ingress: метка донора в карте prerouting_mark" "1" \
    "$(chain_of "$h6i" prerouting_mark | grep -c '0x00100000 : goto ingress_ct')"
h6spec "$tmp/h6n.yaml" ', ipv6: nat' ', ipv6: nat'
h6n="$("$BIN" apply --dry-run --spec "$tmp/h6n.yaml" $H6 2>/dev/null)"
check "ipv6 nat: masquerade IPv6 своей цепочкой — на оба выхода" "2" \
    "$(chain_of "$h6n" postrouting_nat6 | grep -c 'meta nfproto ipv6 counter masquerade comment "steer-nat6:')"
check "ipv6 nat: цепочка — nat на srcnat" "1" \
    "$(chain_of "$h6n" postrouting_nat6 | grep -c 'type nat hook postrouting priority srcnat; policy accept;')"
check "ipv6 nat: набора v6donor и отказов по источнику нет" "0" "$(printf '%s\n' "$h6n" | grep -c 'v6donor')"
h6spec "$tmp/h6o.yaml" ', ipv6: off' ''
h6o="$("$BIN" apply --dry-run --spec "$tmp/h6o.yaml" $H6 2>/dev/null)"
check "ipv6 off: IPv6 правил выхода — отказ по метке" "1" \
    "$(chain_of "$h6o" forward_v6 | grep -c 'comment "steer-v6drop:host"')"
check "ipv6 off: у второго выхода без ключа IPv6 прежний (не отвергается)" "0" \
    "$(chain_of "$h6o" forward_v6 | grep -c 'steer-v6drop:other')"

# ---- ПОРЯДОК ПРАВИЛ ПРИ ПЕРЕСЕЧЕНИИ СПИСКОВ (rule_segs, model/parse.c) ---------------------------
# Правила одного выхода с одними клиентами сливаются в один набор, и место набора — у первого из
# них. Если между ними стоит правило другого выхода, позднее правило поднималось бы выше него:
# [insta→A, youtube→B, google→A], youtube.com есть и у google — и уходил в A. Теперь google — своя
# часть (A_dom_s2) ПОСЛЕ правила youtube, и в цепочке, и в таблице резолвера (первый канал имени —
# первое правило). Без барьера между правилами одного выхода — слияние как раньше, наборов не больше.
printf 'instagram.com\n' > "$tmp/ord-insta.dom"
printf 'youtube.com\n' > "$tmp/ord-yt.dom"
printf 'google.com\nyoutube.com\n' > "$tmp/ord-g.dom"
printf '10.1.0.0/16\n' > "$tmp/ord-a.lst"
printf '10.1.2.0/24\n' > "$tmp/ord-b.lst"
printf '10.1.2.0/24\n10.3.0.0/16\n' > "$tmp/ord-c.lst"
ordspec() {   # ordspec ФАЙЛ ПРАВИЛА...
    f="$1"; shift
    {
        cat <<EOF
version: 2
lan: { devices: [steer-nolan0] }
clients:
  p1: { mac: [aa:bb:cc:dd:ee:01] }
  p2: { mac: [aa:bb:cc:dd:ee:02] }
  pn: { addr: [192.168.1.0/24] }
lists:
  insta: { domains_file: $tmp/ord-insta.dom }
  yt:    { domains_file: $tmp/ord-yt.dom }
  g:     { domains_file: $tmp/ord-g.dom }
  ia:    { prefixes_file: $tmp/ord-a.lst }
  ib:    { prefixes_file: $tmp/ord-b.lst }
  ic:    { prefixes_file: $tmp/ord-c.lst }
outputs:
  A: { kind: interface, device: wg1 }
  B: { kind: interface, device: wg2 }
rules:
EOF
        for r in "$@"; do printf '  - %s\n' "$r"; done
    } > "$f"
}
ORD="--state-dir $tmp/st-ord"
ord_marks() { chain_of "$1" prerouting_mark | grep ' ip daddr ' | sed -n 's/.*comment "steer:\([^"]*\)".*/\1/p' | tr '\n' ' ' | sed 's/ $//'; }
ord_table() { "$BIN" dnsd-table --spec "$1" $ORD 2>/dev/null | awk -F'|' 'NR > 1 { printf "%s%s:%s", n++ ? " " : "", $1, $5 }'; }

ordspec "$tmp/ord1.yaml" '{ name: insta, to: insta, out: A }' '{ name: youtube, to: yt, out: B }' \
    '{ name: google, to: g, out: A }'
ord1="$("$BIN" apply --dry-run --spec "$tmp/ord1.yaml" $ORD 2>/dev/null)"
check "порядок: [insta→A, youtube→B, google→A] — google своей частью после youtube" \
    "A_dom B_dom A_dom_s2" "$(ord_marks "$ord1")"
check "порядок: резолвер — каналы в том же порядке (первый канал youtube.com — youtube→B)" \
    "A_dom:insta B_dom:youtube A_dom_s2:google" "$(ord_table "$tmp/ord1.yaml")"
check "порядок: у части свой двойник IPv6 и своя строка снятия метки" "1 1" \
    "$(printf '%s\n' "$ord1" | grep -c 'set A_dom_s26 {') $(chain_of "$ord1" postrouting_down | grep -c 'ip saddr @A_dom_s2 ')"
ordspec "$tmp/ord2.yaml" '{ name: insta, to: insta, out: A }' '{ name: google, to: g, out: A }' \
    '{ name: youtube, to: yt, out: B }'
check "порядок: правила одного выхода подряд — один набор, как раньше" \
    "A_dom B_dom" "$(ord_marks "$("$BIN" apply --dry-run --spec "$tmp/ord2.yaml" $ORD 2>/dev/null)")"
check "порядок: правила одного выхода подряд — резолвер сливает их в один канал" \
    "A_dom:insta B_dom:youtube" "$(ord_table "$tmp/ord2.yaml")"
# Адресные списки: 10.1.2.0/24 у ib (B) и у ic (A) — решает ib, он выше.
ordspec "$tmp/ord3.yaml" '{ name: a, to: ia, out: A }' '{ name: b, to: ib, out: B }' '{ name: c, to: ic, out: A }'
ord3="$("$BIN" apply --dry-run --spec "$tmp/ord3.yaml" $ORD 2>/dev/null)"
check "порядок: адресные списки — A, B, затем вторая часть A" "A_ip B_ip A_ip_s2" "$(ord_marks "$ord3")"
check "порядок: адрес из обоих списков — в наборе B и во второй части A, не в первой" "0 1 1" \
    "$(printf '%s\n' "$ord3" | sed -n '/set A_ip {/,/}/p' | grep -c '10.1.2.0/24') $(printf '%s\n' "$ord3" | sed -n '/set B_ip {/,/}/p' | grep -c '10.1.2.0/24') $(printf '%s\n' "$ord3" | sed -n '/set A_ip_s2 {/,/}/p' | grep -c '10.1.2.0/24')"
# Общий домен раньше конкретного: решает порядок правил, а не длина суффикса.
ordspec "$tmp/ord4.yaml" '{ name: g, to: g, out: A }' '{ name: yt, to: yt, out: B }'
check "порядок: имя в двух правилах — первый канал у верхнего правила, не у более точного" \
    "A_dom:g B_dom:yt" "$(ord_table "$tmp/ord4.yaml")"
# Правило того же выхода, но другого действия (quic: block) — тоже барьер.
ordspec "$tmp/ord5.yaml" '{ name: insta, to: insta, out: A }' '{ name: q, to: yt, out: A, quic: block }' \
    '{ name: google, to: g, out: A }'
check "порядок: правило того же выхода с quic: block между — барьер" \
    "A_dom A_dom_c0_p1 A_dom_s2" \
    "$(ord_marks "$("$BIN" apply --dry-run --spec "$tmp/ord5.yaml" $ORD 2>/dev/null)")"
# Тот же выход с другими портами — не барьер: пакет, совпавший с обоими, уходит туда же.
ordspec "$tmp/ord9.yaml" '{ name: insta, to: insta, out: A }' '{ name: p, to: ib, out: A }' \
    '{ name: google, to: g, out: A }'
sed -i 's|^  ib: .*|  ib:    { prefixes_file: '"$tmp"'/ord-b.lst, proto: udp, ports: ["50000-65535"] }|' "$tmp/ord9.yaml"
check "порядок: правило того же выхода с другими портами между — не барьер" \
    "A_dom A_ip_c0_p1" "$(ord_marks "$("$BIN" apply --dry-run --spec "$tmp/ord9.yaml" $ORD 2>/dev/null)")"
# Правило другого выхода на ДРУГОЕ устройство (MAC без общих) — не барьер: пакеты не пересекаются.
ordspec "$tmp/ord6.yaml" '{ name: i1, for: p1, to: insta, out: A }' '{ name: y2, for: p2, to: yt, out: B }' \
    '{ name: g1, for: p1, to: g, out: A }'
check "порядок: между правилами устройства p1 — правило устройства p2 — сливаются" \
    "A_dom_c0 B_dom_c1" "$(ord_marks "$("$BIN" apply --dry-run --spec "$tmp/ord6.yaml" $ORD 2>/dev/null)")"
# А правило на подсеть, в которую входит устройство, — барьер.
ordspec "$tmp/ord7.yaml" '{ name: i1, for: p1, to: insta, out: A }' '{ name: yn, for: pn, to: yt, out: B }' \
    '{ name: g1, for: p1, to: g, out: A }'
check "порядок: правило на подсеть между правилами устройства — барьер" \
    "A_dom_c0 B_dom_c1 A_dom_c0_s2" "$(ord_marks "$("$BIN" apply --dry-run --spec "$tmp/ord7.yaml" $ORD 2>/dev/null)")"
# Выключенное правило барьером не служит.
ordspec "$tmp/ord8.yaml" '{ name: insta, to: insta, out: A }' '{ name: youtube, to: yt, out: B, enabled: false }' \
    '{ name: google, to: g, out: A }'
check "порядок: выключенное правило между — не барьер" \
    "A_dom" "$(ord_marks "$("$BIN" apply --dry-run --spec "$tmp/ord8.yaml" $ORD 2>/dev/null)")"

# У доменного списка адреса появятся от резолвера; у ещё не загруженного
# каталожного .srs адресов нет вовсе. Ни один из них не равнозначен to: all.
cat > "$tmp/domain-only.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
lists:
  web: { domains_file: $tmp/ord-yt.dom }
  catalog: { srs: $tmp/not-downloaded.srs }
outputs:
  vpn: { kind: interface, device: wg1 }
  wan: { kind: interface, device: wg2 }
rules:
  - { to: web, out: vpn }
  - { to: catalog, out: wan }
  - { to: all, out: vpn, family: 4, quic: block, torrent: block }
EOF
only="$("$BIN" apply --dry-run --spec "$tmp/domain-only.yaml" --state-dir "$tmp/st-only")"
check "доменный и пустой каталожный наборы: apply" "0" "$?"
check "доменный канал: скачанное ищется в наборах резолвера IPv4 и IPv6" "2" \
    "$(chain_of "$only" postrouting_down | grep -Ec 'ip6? saddr @vpn_dom6? counter comment')"
check "пустой адресный канал: скачанное ищется в его пустом наборе" "1" \
    "$(chain_of "$only" postrouting_down | grep -c 'ip saddr @wan_ip.* counter comment')"
check "to: all, family: 4: вниз только IPv4" "1" \
    "$(chain_of "$only" postrouting_down | grep -c 'oifname "br-lan" meta nfproto ipv4 counter comment')"
check "to: all, family: 4: QUIC и торренты не перехватывают IPv6" "2" \
    "$(chain_of "$only" prerouting_mark | grep -Ec 'comment "steer-(quic|torrent):vpn_all')"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
