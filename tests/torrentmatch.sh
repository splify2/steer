#!/bin/sh
# Ключ `torrent` правила (compile/torrent.c): разбор, текст набора правил и — с настоящим ядром —
# распознавание образцов, запоминание сокета и пира, block и direct.
#
# Часть 1 (без привилегий): разбор и отказы, spec convert, место перехода в цепочку распознавания
# (раньше метки правила), без ingress, без ключа — ни наборов, ни цепочек.
# Часть 2 (сетевые пространства: root или unshare -r): клиент C → роутер → «туннель» T (выход
# kind=interface) и «провайдер» W (маршрут по умолчанию); адрес 203.0.113.9 есть и у T, и у W, а
# приёмник пишет, с какого порта источника что пришло, — так виден путь. Образцы — torrent-samples.py:
# всё, что Xray-core или sing-box назовут bittorrent, не должно дойти до T; обычное (HTTP, TLS, QUIC,
# DNS, STUN, простой UDP) — доходит.
# Нет unshare/nsenter/nft/python3 или пространства не завести — часть 2 пропускается вслух.
set -u
BIN="${STEER:-./build/steer}"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
HERE="$(cd "$(dirname "$0")" && pwd)"
[ -x "$BIN" ] || { echo "not built: $BIN (make)"; exit 2; }
pass=0 fail=0
check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); else
        fail=$((fail + 1))
        printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}
done_() { echo "torrentmatch: $pass ok, $fail failed"; [ "$fail" = 0 ]; exit $?; }

if [ "${TORRENT_INNER:-}" != 1 ]; then
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '203.0.113.0/24\n' > "$tmp/a.lst"
dry() { STEER_NFT_INGRESS=all "$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" 2>&1; }
spec() {
    cat > "$tmp/s.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
lists:
  a: { prefixes_file: $tmp/a.lst }
outputs:
  wg0: { kind: interface, device: wg0 }
  wg1: { kind: interface, device: wg1 }
  dir: { kind: direct }
  blk: { kind: block }
rules:
$1
EOF
}

# ---- 1. разбор и текст ----------------------------------------------------------------------
python3 "$HERE/torrent-samples.py" ref >"$tmp/ref" 2>&1
check "образцы: логика Xray и sing-box согласна с их тестами, steer не уже их" "0" "$?"
grep -q 'REF-FAIL\|NARROWER' "$tmp/ref" && cat "$tmp/ref"

spec '  - { name: a, to: [a], out: wg1, torrent: direct }
  - { name: rest, to: all, out: wg0, torrent: block }'
out="$(dry)"
check "torrent: block и direct приняты" "0" "$(STEER_NFT_INGRESS=all "$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" >/dev/null 2>&1; echo $?)"
for o in "set torrent_src {" "set torrent_src6 {" "set torrent_peer {" "set torrent_peer6 {" \
         "chain torrent_block {" "chain torrent_block_hit {" "chain torrent_direct {" "chain torrent_direct_hit {"; do
    check "есть: $o" "1" "$(printf '%s\n' "$out" | grep -c "^ *$o")"
done
check "наборы памяти: dynamic,timeout, потолок и срок" "4 4 4" \
    "$(printf '%s\n' "$out" | grep -A4 'set torrent_' | grep -c 'flags dynamic,timeout') $(printf '%s\n' "$out" | grep -A4 'set torrent_' | grep -c 'size 65535') $(printf '%s\n' "$out" | grep -A4 'set torrent_' | grep -c 'timeout 10m')"
# Переход в распознавание — раньше метки своей группы, а «весь трафик» не трогает свою сеть.
jr="$(printf '%s\n' "$out" | grep -n 'jump torrent_direct comment "steer-torrent:wg1_ip' | cut -d: -f1)"
mr="$(printf '%s\n' "$out" | grep -n 'comment "steer:wg1_ip' | head -n 1 | cut -d: -f1)"
check "переход в torrent_direct раньше метки правила a" "1" "$([ -n "$jr" ] && [ -n "$mr" ] && [ "$jr" -lt "$mr" ] && echo 1)"
check "«весь трафик»: распознавание только для интернета, оба семейства" "2" \
    "$(printf '%s\n' "$out" | grep 'jump torrent_block comment "steer-torrent:wg0_all' | grep -c 'daddr != {')"
check "direct: поток, открытый через выход, — отказ; остальное — без метки" "3" \
    "$(printf '%s\n' "$out" | sed -n '/chain torrent_direct_hit {/,/^    }$/p' | grep -c 'ct mark and 0x0ff00000 != 0x00000000\|counter accept comment "steer-torrent:direct"')"
check "block: без accept" "0" "$(printf '%s\n' "$out" | sed -n '/chain torrent_block_hit {/,/^    }$/p' | grep -c accept)"
check "с torrent разметки на ingress нет" "0" "$(printf '%s\n' "$out" | grep -c 'hook ingress')"
check "снимаем только запрет не-P2P до filter/forward" "1" \
    "$(printf '%s\n' "$out" | grep -c 'ct mark and 0x90000000 == 0x80000000 ct packets > 16 ct mark set ct mark and 0x7fffffff')"
check "ни одного update на пути повтора" "0" "$(printf '%s\n' "$out" | grep -c 'update @torrent_')"
rules="$(printf '%s\n' "$out" | sed -n '
    /chain torrent_block {/,/^    }$/p
    /chain torrent_block_peer {/,/^    }$/p
    /chain torrent_block_learn {/,/^    }$/p
    /chain torrent_block_hit {/,/^    }$/p
    /chain torrent_block_tcp8 {/,/^    }$/p
    /chain torrent_block_tail8 {/,/^    }$/p
    /chain torrent_ctmark {/,/^    }$/p
    /chain forward_torrent {/,/^    }$/p
    /chain prerouting_mark {/,/^    }$/p
')"
if [ "${TORRENT_RECORD:-0}" = 1 ]; then
    printf '%s\n' "$rules" > "$HERE/golden/torrent-rules.nft"
fi
check "снимок nft: окно, сигнатуры, память, вердикт и сохранение метки" \
    "$(cat "$HERE/golden/torrent-rules.nft")" "$rules"
# При mesh в ct mark остаются биты соседей. По ним нельзя ни пропускать
# выход block, ни считать прямое соединение уже открытым через туннель.
sed -i '/^version:/a dns: { mesh_clients: true }' "$tmp/s.yaml"
mesh="$(dry)"
check "mesh: block сверяет только поле выхода на forward и output" 4 \
    "$(printf '%s\n' "$mesh" | grep 'steer:block:blk' | grep -c 'ct mark and 0x0f000000 == ')"
check "mesh: torrent direct не считает чужие биты меткой выхода" 2 \
    "$(printf '%s\n' "$mesh" | sed -n '/chain torrent_direct_hit {/,/^    }$/p' | grep -c 'ct mark and 0x0f000000 != 0x00000000')"
# Правило без ключа своей группы не теряет: его трафик в распознавание не идёт.
spec '  - { name: a, to: [a], out: wg1 }
  - { name: rest, to: all, out: wg0, torrent: block }'
out="$(dry)"
check "правило без ключа — без перехода" "0" "$(printf '%s\n' "$out" | grep -c 'steer-torrent:wg1')"
check "только block — цепочки direct нет" "0" "$(printf '%s\n' "$out" | grep -c 'chain torrent_direct')"
spec '  - { name: rest, to: all, out: wg0 }'
out="$(dry)"
check "без ключа — ни наборов, ни цепочек" "0" "$(printf '%s\n' "$out" | grep -c torrent)"
spec '  - { name: rest, to: all, out: wg0, torrent: allow }'
check "allow — записанное умолчание" "0" "$(dry | grep -c torrent)"
spec '  - { name: k, to: all, out: dir, torrent: block }'
check "block у правила direct — законно (торренты этих клиентов не идут никуда)" "2" "$(dry | grep -c 'jump torrent_block')"

refused() {   # refused ЧТО ОЖИДАЕМЫЙ_КУСОК
    msg="$("$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" 2>&1 >/dev/null)"
    check "$1" "1" "$(printf '%s' "$msg" | grep -c "$2")"
}
spec '  - { name: k, to: all, out: wg0, torrent: off }'
refused "torrent: неизвестное значение" "«off» — нужен block"
spec '  - { name: k, to: all, out: blk, torrent: block }'
refused "torrent у выхода block — отказ" "torrent у выхода block"
spec '  - { name: k, to: all, out: dir, torrent: direct }'
refused "torrent: direct у выхода direct — отказ" "и так идёт"

# spec convert неподвижен: ключ печатается правилом, копии списка — нет.
spec '  - { name: a, to: [a], out: wg1, torrent: direct, quic: block }
  - { name: rest, to: all, out: wg0, torrent: block }'
"$BIN" spec convert --spec "$tmp/s.yaml" > "$tmp/c1.yaml" 2>&1
"$BIN" spec convert --spec "$tmp/c1.yaml" > "$tmp/c2.yaml" 2>&1
check "spec convert печатает ключ и неподвижен" "1 1 1" \
    "$(grep -c 'torrent: direct' "$tmp/c1.yaml") $(grep -c 'torrent: block' "$tmp/c1.yaml") $(cmp -s "$tmp/c1.yaml" "$tmp/c2.yaml" && echo 1)"
check "  и без копий списка" "1" "$(grep -c '^  a:' "$tmp/c1.yaml")"
check "spec-schema знает ключ" "1" "$("$BIN" spec-schema --json 2>/dev/null | grep -o '"torrent"' | head -n 1 | grep -c torrent)"

# Наборы .srs: plain (telegram.srs), uniform (udp 50000-65535), composite (mixed.srs / discord.srs).
cat > "$tmp/srs.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
lists:
  tg: { srs: [$HERE/srs/telegram.srs] }
  uf: { srs: [$HERE/srs/uniform.srs] }
  mx: { srs: [$HERE/srs/mixed.srs] }
  dc: { srs: [$HERE/srs/discord.srs] }
outputs:
  wg0: { kind: interface, device: wg0 }
rules:
  - { name: mx_allow, to: [mx], out: wg0 }
  - { name: dc_dir, to: [dc], out: wg0, torrent: direct }
  - { name: tg_blk, to: [tg], out: wg0, torrent: block }
  - { name: uf_dir, to: [uf], out: wg0, torrent: direct }
EOF
srs_out="$(STEER_NFT_CONCAT=1 "$BIN" apply --dry-run --spec "$tmp/srs.yaml" --state-dir "$tmp/st_srs" 2>/dev/null)"
check "srs: composite allow и direct — разные наборы" "1 1" \
    "$(printf '%s\n' "$srs_out" | grep -c '^    set wg0_dom_c0_m {') $(printf '%s\n' "$srs_out" | grep -c '^    set wg0_dom_c0_d {')"
check "srs: allow без jump, direct и block с jump" "0 2 2" \
    "$(printf '%s\n' "$srs_out" | grep -c 'steer-torrent:wg0_dom_c0_m"') $(printf '%s\n' "$srs_out" | grep -c 'jump torrent_direct comment "steer-torrent:wg0_dom_c0_d"') $(printf '%s\n' "$srs_out" | grep -c 'jump torrent_block comment "steer-torrent:wg0_dom_c0_p2_s2"')"
check "srs: uniform udp с jump torrent_direct" "1" \
    "$(printf '%s\n' "$srs_out" | grep -c 'meta l4proto udp th dport 50000-65535.*jump torrent_direct')"
srs_dns="$(STEER_NFT_CONCAT=1 "$BIN" dnsd-table --spec "$tmp/srs.yaml" 2>/dev/null)"
check "srs: dnsd-table совпадает с именами наборов (m и d)" "1 1" \
    "$(printf '%s\n' "$srs_dns" | grep -c '^wg0_dom_c0_m|') $(printf '%s\n' "$srs_dns" | grep -c '^wg0_dom_c0_d|')"
cat > "$tmp/srs_mx.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
lists:
  mx: { srs: [$HERE/srs/mixed.srs] }
outputs:
  wg0: { kind: interface, device: wg0 }
rules:
  - { name: mx_dir, to: [mx], out: wg0, torrent: direct }
EOF
srs_mx="$(STEER_NFT_CONCAT=1 "$BIN" apply --dry-run --spec "$tmp/srs_mx.yaml" --state-dir "$tmp/st_mx" 2>/dev/null)"
check "srs: не суженная подсеть в составном наборе с torrent — 0-255 . 0-65535" "1" \
    "$(printf '%s\n' "$srs_mx" | grep -c '198\.51\.100\.128/25 \. 0-255 \. 0-65535')"
srs_split="$(STEER_NFT_CONCAT=0 "$BIN" apply --dry-run --spec "$tmp/srs_mx.yaml" --state-dir "$tmp/st_mxs" 2>/dev/null)"
check "srs: без составных наборов все части с torrent имеют jump" "4" \
    "$(printf '%s\n' "$srs_split" | grep -c 'jump torrent_direct comment "steer-torrent:')"
# Самое длинное имя: длинный выход, вторая часть группы, сотня групп клиентов, набор IPv6.
{
    printf 'version: 2\nlan: { devices: [br-lan] }\nclients:\n'
    i=0; while [ $i -lt 110 ]; do printf '  c%d: { mac: ["02:00:00:00:00:%02x"] }\n' $i $i; i=$((i + 1)); done
    printf 'lists:\n  mx: { srs: [%s] }\n  tg: { srs: [%s] }\n' "$HERE/srs/mixed.srs" "$HERE/srs/telegram.srs"
    printf 'outputs:\n  a_very_long_output_name_1: { kind: interface, device: wg0 }\n  w: { kind: interface, device: wg1 }\nrules:\n'
    i=0; while [ $i -lt 110 ]; do
        printf '  - { name: a%d, for: [c%d], to: [mx], out: a_very_long_output_name_1, torrent: direct }\n' $i $i
        printf '  - { name: b%d, for: [c%d], to: [tg], out: w }\n' $i $i
        printf '  - { name: d%d, for: [c%d], to: [mx], out: a_very_long_output_name_1, torrent: direct }\n' $i $i
        i=$((i + 1)); done
} > "$tmp/long.yaml"
srs_long="$(STEER_NFT_CONCAT=1 "$BIN" apply --dry-run --spec "$tmp/long.yaml" --state-dir "$tmp/st_long" 2>&1)"
check "srs: имена наборов уложились в 31 символ и не повторяются" "1 0 0" \
    "$(printf '%s\n' "$srs_long" | awk '$1 == "set" && $3 == "{" { n++; if (length($2) > 31) l++; if (s[$2]++) d++ } END { print (n > 200), l + 0, d + 0 }')"
"$BIN" spec convert --spec "$tmp/srs.yaml" > "$tmp/sc1.yaml" 2>&1
"$BIN" spec convert --spec "$tmp/sc1.yaml" > "$tmp/sc2.yaml" 2>&1
check "srs: spec convert с torrent неподвижен" "1" "$(cmp -s "$tmp/sc1.yaml" "$tmp/sc2.yaml" && echo 1)"

# ---- 2. ядро ------------------------------------------------------------------------------------
skip2() {
    echo "torrentmatch: часть 2 пропущена — $1"
    [ "${TORRENT_REQUIRE_NETNS:-0}" != 1 ] || fail=$((fail + 1))
    done_
}
for t in ip nft unshare nsenter python3; do command -v $t >/dev/null 2>&1 || skip2 "нет $t"; done
if [ "$(id -u)" = 0 ]; then un="unshare -nm"; else un="unshare -rnm"; fi
$un true 2>/dev/null || skip2 "$un недоступен"
set +e
TORRENT_INNER=1 STEER="$BIN" $un sh "$0" > "$tmp/inner" 2>&1
rc=$?
cat "$tmp/inner"
ip=$(sed -n 's/^inner: \([0-9]*\) ok, \([0-9]*\) failed$/\1 \2/p' "$tmp/inner")
pass=$((pass + ${ip%% *}))
fail=$((fail + ${ip##* }))
[ -z "$ip" ] && [ "$rc" != 0 ] && fail=$((fail + 1))
done_
fi

# ---- часть 2, внутри своего пространства ---------------------------------------------------------
mount --make-rprivate / 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
ip link set lo up
nft add table inet tm_probe 2>/dev/null || { echo "nf_tables недоступен"; exit 2; }
nft delete table inet tm_probe
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 2>/dev/null
tmp="$(mktemp -d)"
pids=""
trap 'for p in $pids; do kill $p 2>/dev/null; done; rm -rf "$tmp"' EXIT
unshare -n sleep 600 >/dev/null 2>&1 & C=$!
unshare -n sleep 600 >/dev/null 2>&1 & T=$!
unshare -n sleep 600 >/dev/null 2>&1 & W=$!
pids="$C $T $W"
sleep 0.3
IC="nsenter -t $C -n"; IT="nsenter -t $T -n"; IW="nsenter -t $W -n"
link() {   # link ЗДЕСЬ ТАМ PID АДРЕС_ЗДЕСЬ АДРЕС_ТАМ
    ip link add "$1" type veth peer name "$2"
    ip link set "$2" netns "$3"
    ip addr add "$4" dev "$1"
    ip link set "$1" up
    nsenter -t "$3" -n ip link set lo up
    nsenter -t "$3" -n ip addr add "$5" dev "$2"
    nsenter -t "$3" -n ip link set "$2" up
}
link br-lan c0 "$C" 192.168.1.1/24 192.168.1.2/24
link t0 t1 "$T" 10.9.0.1/30 10.9.0.2/30
link w0 w1 "$W" 10.0.0.1/30 10.0.0.2/30
ip route add default via 10.0.0.2
# Выход interface на Ethernet идёт через шлюз устройства в main (без шлюза он ждёт маршрут).
# Посторонний префикс через T даёт t0 шлюз и не меняет путь к проверочному адресу.
ip route add 198.51.100.0/24 via 10.9.0.2
$IC ip route add default via 192.168.1.1
for ns in $T $W; do
    nsenter -t "$ns" -n ip addr add 203.0.113.9/32 dev lo
    nsenter -t "$ns" -n sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null
done
$IT ip route add 192.168.1.0/24 via 10.9.0.1
$IW ip route add 192.168.1.0/24 via 10.0.0.1
$IT sysctl -qw net.ipv4.conf.t1.proxy_arp=1
S="$HERE/torrent-samples.py"
ports="53 443 3478"
i=0
while [ $i -lt 120 ]; do ports="$ports $((42000 + i))"; i=$((i + 1)); done
$IT python3 "$S" recv "$tmp/T.log" $ports >/dev/null 2>&1 & pids="$pids $!"
$IW python3 "$S" recv "$tmp/W.log" $ports >/dev/null 2>&1 & pids="$pids $!"
sleep 0.5

cat > "$tmp/s.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
outputs:
  tun: { kind: interface, device: t0, on_fail: drop }
rules:
  - { name: all, to: all, out: tun, torrent: block }
EOF
"$BIN" apply --spec "$tmp/s.yaml" --state-dir "$tmp/st" >"$tmp/apply.out" 2>&1
check "apply с torrent: block проходит" "0" "$?"
[ -s "$tmp/apply.out" ] && grep -i 'error\|ошибк\|отказ' "$tmp/apply.out"

# Где прошёл образец: T (туннель), W (напрямую) или нигде. Ключ — порт источника.
where() {
    sleep 0.3
    t=$(awk -v p="$1" '$1 == p && $2 > 0' "$tmp/T.log" 2>/dev/null | wc -l)
    w=$(awk -v p="$1" '$1 == p && $2 > 0' "$tmp/W.log" 2>/dev/null | wc -l)
    if [ "$t" -gt 0 ]; then echo T; elif [ "$w" -gt 0 ]; then echo W; else echo -; fi
}
sp=30000 dp=42000
send() {   # send ОБРАЗЕЦ [ПОРТ_НАЗН] → порт источника в p
    sp=$((sp + 1))
    d="${2:-}"
    if [ -z "$d" ]; then dp=$((dp + 1)); d=$dp; fi
    $IC python3 "$S" send "$1" 203.0.113.9 "$d" "$sp" </dev/null >/dev/null 2>&1
    p=$sp
}
python3 "$S" list > "$tmp/list"
tcount() {
    nft list chain inet steer torrent_block_hit 2>/dev/null | sed -n 's/.*counter packets \([0-9]*\).*/\1/p' |
        awk '{ s += $1 } END { print s + 0 }'
}
while read -r name proto want fixed; do
    [ "$fixed" = 0 ] && fixed=""
    c0=$(tcount)
    send "$name" $fixed
    got=$(where "$p")
    if [ "$want" = bt ]; then exp=-; else exp=T; fi
    # DNS (порт 53) клиентов забирает резолвер роутера, до T он не доходит и без ключа: здесь
    # проверка — что распознавание его не тронуло.
    if [ "$fixed" = 53 ]; then
        [ "$(tcount)" = "$c0" ] && got=T || got=-
    fi
    check "block: $name ($proto, ждём $([ "$want" = bt ] && echo 'отказ' || echo 'в туннель'))" "$exp" "$got"
done < "$tmp/list"
python3 "$S" stream-list > "$tmp/streams"
while read -r name want; do
    c0=$(tcount)
    send "$name"
    if [ "$want" = bt ]; then
        check "block: $name, в том числе первый сегмент не доставлен" "-" "$(where "$p")"
        check "block: $name, есть отказ" "1" "$([ "$(tcount)" -gt "$c0" ] && echo 1)"
    else
        check "block: $name пропущен" "T" "$(where "$p")"
        check "block: $name, нет отказа" "$c0" "$(tcount)"
    fi
done < "$tmp/streams"

if [ "${TORRENT_LOAD:-0}" = 1 ]; then
    nft flush set inet steer torrent_src
    nft flush set inet steer torrent_peer
    nft insert rule inet steer torrent_block_learn counter comment '"torrent-test:learn"'
    learned() {
        nft list chain inet steer torrent_block_learn |
            sed -n 's/.*counter packets \([0-9]*\).*torrent-test:learn.*/\1/p'
    }
    c0=$(tcount)
    $IC python3 -c "
import socket, time
import importlib
from pathlib import Path
sp = importlib.util.spec_from_file_location('samples', Path('$S'))
m = importlib.util.module_from_spec(sp)
sp.loader.exec_module(m)
for data in (m.utp(4, 0, 0), b'opaque replay'):
    for port in range(10000, 20000):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind(('192.168.1.2', port))
            s.sendto(data, ('203.0.113.9', 42110))
        if port % 100 == 0:
            time.sleep(.005)
    time.sleep(.3)
"
    check "10k UDP: генератор окончил два прохода" "0" "$?"
    check "10k UDP: 10000 проходов обучения, повтор не доходит до add" "10000" "$(learned)"
    check "10k UDP: все первые и повторные пакеты отвергнуты" "20000" "$(( $(tcount) - c0 ))"
fi

# Запоминание: SYN uTP с порта P — дальше любой UDP с P не в туннель; с другого порта — в туннель.
sp=31000
send utp-syn
$IC python3 -c "
import socket; u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('0.0.0.0', $p)); u.sendto(b'plain after syn', ('203.0.113.9', 42100))"
check "память сокета: обычная датаграмма с порта торрента — отказ" "-" "$(where "$p")"
send udp-plain 42100; p2=$p
check "  а с другого порта — в туннель" "T" "$(where "$p2")"
# uTP ST_SYN с расширениями на уже отвеченном (established) UDP-потоке — отказ.
sp=31050
rm -f "$tmp/est.ready"
$IT python3 -c "
import socket
from pathlib import Path
u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
u.bind(('203.0.113.9', 42200))
Path('$tmp/est.ready').touch()
u.settimeout(2)
try:
    d, a = u.recvfrom(2048)
    u.sendto(b'ok', a)
    u.settimeout(0.8)
    d2, a2 = u.recvfrom(2048)
    with open('$tmp/T.log', 'a') as f:
        f.write('%d %d\n' % (a2[1], len(d2)))
except Exception:
    pass
" >/dev/null 2>&1 & pids="$pids $!"
i=0
while [ ! -e "$tmp/est.ready" ] && [ "$i" -lt 40 ]; do i=$((i + 1)); sleep 0.025; done
est_got="$($IC python3 -c "
import socket, importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location('samples', Path('$S'))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
u=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.bind(('0.0.0.0', $sp))
u.settimeout(1)
u.sendto(b'hi', ('203.0.113.9', 42200))
try:
    r, _ = u.recvfrom(64)
    if r == b'ok': print('est_ok')
except Exception:
    pass
u.sendto(m.utp(4, 2, 0) + bytes([0, 8, 1, 2, 3, 4, 5, 6, 7, 8]), ('203.0.113.9', 42200))
" 2>/dev/null)"
check "block: established UDP-поток получил ответ до utp-syn-extbits" "est_ok" "$est_got"
check "block: utp-syn-extbits на established UDP-потоке — отказ" "-" "$(where "$sp")"
# Пир: SYN uTP к 42101 — затем TCP к тому же пиру с «шифрованной» нагрузкой (MSE) — отказ; к 42102 — проходит.
send utp-syn 42101
send tcp-tls-hello 42101; p3=$p
check "память пира: TCP к пиру из uTP (как MSE) — отказ" "-" "$(where "$p3")"
send tcp-tls-hello 42102; p4=$p
check "  к другому порту — в туннель" "T" "$(where "$p4")"
# Пир на порту ниже 1024 не запоминается: адрес из роя бывает чужим (CDN на 443), и память закрыла
# бы клиенту обычный HTTPS к нему. Само соединение с признаком отвергается.
send tcp-bt-handshake 443; p5=$p
check "рукопожатие к порту 443 — отказ" "-" "$(where "$p5")"
send tcp-http-get 443; p6=$p
check "  а обычный TCP к тому же адресу и порту — в туннель (пир < 1024 не запомнен)" "T" "$(where "$p6")"
check "status: поле torrent со счётчиком отказов" "1" \
    "$("$BIN" status --spec "$tmp/s.yaml" --state-dir "$tmp/st" 2>/dev/null | grep -c '"torrent":{"blocked":{"packets":[1-9]')"
check "status: запомнены сокеты и пиры" "1" \
    "$("$BIN" status --spec "$tmp/s.yaml" --state-dir "$tmp/st" 2>/dev/null | grep -c '"remembered":{"sockets":[1-9][0-9]*,"peers":[1-9]')"

# ---- direct: первая датаграмма — напрямую (W); рукопожатие в открытом через туннель TCP — сброс,
# следующее соединение к тому же пиру — напрямую с первого пакета.
nft flush set inet steer torrent_src 2>/dev/null
nft flush set inet steer torrent_peer 2>/dev/null
sed -i 's/torrent: block/torrent: direct/' "$tmp/s.yaml"
"$BIN" apply --spec "$tmp/s.yaml" --state-dir "$tmp/st" >/dev/null 2>&1
check "apply с torrent: direct проходит" "0" "$?"
sp=32000 dp=42030
send utp-syn; check "direct: SYN uTP — напрямую" "W" "$(where "$p")"
send sb-tracker-1; check "direct: UDP-трекер — напрямую" "W" "$(where "$p")"
send dht-ping; check "direct: DHT — напрямую" "W" "$(where "$p")"
send udp-plain; check "direct: обычный UDP — в туннель" "T" "$(where "$p")"
send tcp-http-get; check "direct: обычный TCP — в туннель" "T" "$(where "$p")"
send tcp-bt-handshake 42050
check "direct: рукопожатие в TCP, открытом через туннель, — не доходит" "-" "$(where "$p")"
send tcp-bt-handshake 42050
check "  следующее соединение к тому же пиру — напрямую" "W" "$(where "$p")"
check "status: пущенное напрямую посчитано" "1" \
    "$("$BIN" status --spec "$tmp/s.yaml" --state-dir "$tmp/st" 2>/dev/null | grep -c '"direct":{"packets":[1-9]')"
# ACK завершает TCP-рукопожатие, но ещё не содержит первых байтов BitTorrent.
# Flowtable может запомнить маршрут через туннель именно между этими событиями.
nft -f - <<'NFT'
table inet torrent_test_flow {
    flowtable ft {
        hook ingress priority 0
        devices = { br-lan, t0, w0 }
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
        counter comment "flow offload — только текст"
    }
}
NFT
flow_diag() {
    "$BIN" diag --spec "$tmp/s.yaml" --state-dir "$tmp/st" 2>/dev/null |
        grep -c '"torrent_flow_offload"'
}
check "таблица без действия offload не вызывает предупреждение" "0" "$(flow_diag)"
nft add rule inet torrent_test_flow forward 'meta l4proto { tcp, udp } flow add @ft counter'
check "включение flow offload на стенде" "0" "$?"
check "diag предупреждает о несовместимости flow offload и torrent" "1" "$(flow_diag)"
"$BIN" apply --spec "$tmp/s.yaml" --state-dir "$tmp/st" >"$tmp/flow-apply.out" 2>&1
check "apply с чужим flow offload проходит" "0" "$?"
check "apply тоже предупреждает о flow offload" "1" \
    "$(grep -c 'WARN apply: the torrent policy may not work' "$tmp/flow-apply.out")"

send_bt_after_ack() {
    $IC python3 -c "
import socket, sys, time
with socket.create_connection(('203.0.113.9', 42101), 2, ('192.168.1.2', int(sys.argv[1]))) as conn:
    time.sleep(.25)
    conn.sendall(b'\x13BitTorrent protocol' + bytes(48))
" "$1" </dev/null >/dev/null 2>&1
}
send_bt_after_ack 32501
check "ограничение offload: первый пакет BitTorrent достигает туннеля" "T" "$(where 32501)"

# Проверяем Steer + условие ровно в том правиле, которое добавляет поток.
# Сначала оставляем ещё одно незащищённое действие: оно не должно скрыться в diag.
nft insert rule inet torrent_test_flow forward \
    'ct mark & 0x80000000 == 0 meta l4proto { tcp, udp } flow add @ft counter'
check "diag ищет все действия, а не только первое" "1" "$(flow_diag)"
nft flush chain inet torrent_test_flow forward
nft add rule inet torrent_test_flow forward \
    'ct mark & 0x80000000 == 0 meta l4proto { tcp, udp } flow add @ft counter'
check "добавлено двустороннее условие на conntrack" "0" "$?"
check "diag не предупреждает для guard в самом правиле" "0" "$(flow_diag)"
send_bt_after_ack 32502
check "с guard: первый пакет BitTorrent сброшен" "-" "$(where 32502)"
send_bt_after_ack 32503
check "с guard: известный пир приходит напрямую" "W" "$(where 32503)"
send tcp-http-get 42102
check "с guard: обычный TCP остаётся в туннеле" "T" "$(where "$p")"

if command -v conntrack >/dev/null 2>&1; then
    wait_file() {
        i=0
        while [ ! -e "$1" ] && [ "$i" -lt 100 ]; do i=$((i + 1)); sleep .03; done
        [ -e "$1" ]
    }
    watch_flow() {
        # source, sport, dport, ожидаемые mark и OFFLOAD до и после нагрузки.
        sport="$2"
        $IC python3 -c "
import socket, time
from pathlib import Path
with socket.create_connection(('203.0.113.9', $3), 2, ('$1', $sport)) as s:
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    Path('$tmp/$sport.ready').touch()
    until = time.monotonic() + 5
    while not Path('$tmp/$sport.go').exists() and time.monotonic() < until:
        time.sleep(.01)
    for i in range(40):
        s.sendall(b'ordinary traffic')
        time.sleep(.02)
    Path('$tmp/$sport.sent').touch()
    time.sleep(3)
" & window_pid=$!; pids="$pids $window_pid"
        conn() { conntrack -L -f ipv4 -p tcp --sport "$sport" 2>/dev/null; }
        check "$sport: TCP установлен до передачи данных" "0" "$(wait_file "$tmp/$sport.ready"; echo $?)"
        sleep .15  # завершающий ACK должен пройти через forward до снимка
        before="$(conn)"
        check "$sport: состояние соединения до данных" "$4 $5" \
            "$(printf '%s\n' "$before" | sed -n 's/.* mark=\([0-9]*\).*/\1/p') $(printf '%s\n' "$before" | grep -c '\[OFFLOAD\]')"
        touch "$tmp/$sport.go"
        check "$sport: прошло окно распознавания" "0" "$(wait_file "$tmp/$sport.sent"; echo $?)"
        after="$(conn)"
        check "$sport: OFFLOAD после окна" "$6" "$(printf '%s\n' "$after" | grep -c '\[OFFLOAD\]')"
        [ "$6" != 0 ] || check "$sport: биты не сняты у P2P" "$4" \
            "$(printf '%s\n' "$after" | sed -n 's/.* mark=\([0-9]*\).*/\1/p')"
        wait "$window_pid"
    }
    # 42101 уже известен как P2P, а direct ведёт его с первого пакета в WAN.
    watch_flow 192.168.1.2 32507 42101 2415919104 0 0
    # Контроли идут через WAN, не смешиваем offload с кэшированием маршрута по fwmark.
    $IC ip addr add 192.168.1.3/24 dev c0
    cat > "$tmp/window.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
clients:
  reviewed: { addr: [192.168.1.2] }
outputs:
  wan: { kind: direct }
rules:
  - { name: reviewed, for: reviewed, to: all, out: wan, torrent: block }
  - { name: other, to: all, out: wan }
EOF
    "$BIN" apply --spec "$tmp/window.yaml" --state-dir "$tmp/st" >/dev/null 2>&1
    check "применена политика block для проверки окна" "0" "$?"
    watch_flow 192.168.1.2 32508 42102 2147483648 0 1
    watch_flow 192.168.1.3 32509 42102 0 1 1
    $IC ip addr del 192.168.1.3/24 dev c0
else
    echo "torrentmatch: проверка [OFFLOAD] требует conntrack"
    [ "${TORRENT_REQUIRE_NETNS:-0}" != 1 ] || fail=$((fail + 1))
fi

# Для любого P2P (в том числе незнакомого или шифрованного) выделяют устройство.
# Оно идёт напрямую уже по первому пакету, и сохранение маршрута в flowtable безопасно.
nft flush chain inet torrent_test_flow forward
nft add rule inet torrent_test_flow forward 'meta l4proto { tcp, udp } flow add @ft counter'
$IC ip addr add 192.168.1.3/24 dev c0
cat > "$tmp/p2p.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
clients:
  p2p: { addr: [192.168.1.2] }
outputs:
  tun: { kind: interface, device: t0, on_fail: drop }
  wan: { kind: direct }
rules:
  - { name: general, to: all, out: tun }
  - { name: p2p-wan, scope: device, for: p2p, to: all, out: wan }
EOF
"$BIN" apply --spec "$tmp/p2p.yaml" --state-dir "$tmp/st" >"$tmp/p2p-apply.out" 2>&1
check "применён отдельный direct для устройства P2P" "0" "$?"
check "diag не предупреждает о torrent при правиле direct без сниффинга" "0" \
    "$("$BIN" diag --spec "$tmp/p2p.yaml" --state-dir "$tmp/st" 2>/dev/null | grep -c '"torrent_flow_offload"')"
send_bt_after_ack 32504
check "устройство P2P: TCP идёт напрямую даже с flow offload" "W" "$(where 32504)"
$IC python3 -c "
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('192.168.1.2', 32505))
    sock.sendto(b'opaque payload', ('203.0.113.9', 42103))
with socket.create_connection(('203.0.113.9', 42104), 2, ('192.168.1.3', 32506)) as conn:
    conn.sendall(b'ordinary traffic')
" </dev/null >/dev/null 2>&1
check "устройство P2P: UDP без известной сигнатуры идёт напрямую" "W" "$(where 32505)"
check "другой клиент остаётся в туннеле" "T" "$(where 32506)"

nft delete table inet torrent_test_flow
"$BIN" apply --spec "$tmp/s.yaml" --state-dir "$tmp/st" >/dev/null 2>&1
check "возвращено правило с политикой torrent" "0" "$?"
check "после удаления flow offload предупреждение исчезает" "0" "$(flow_diag)"

echo "inner: $pass ok, $fail failed"
