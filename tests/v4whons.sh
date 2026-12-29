#!/bin/sh
# IPv6 клиента, заданного одними адресами IPv4 (generate.c, group_v4who_guard): не уходит напрямую
# мимо выхода. Свои сетевые пространства: клиенты C1 (в правиле) и C2 (нет), роутер, интернет W.
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN="${STEER:-$HERE/../build/steer}"
case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
if [ "${V4WHO_INNER:-0}" != 1 ]; then
    for t in ip nft unshare nsenter ping; do
        command -v $t >/dev/null 2>&1 || { echo "v4whons: пропущен — нет $t"; exit 0; }
    done
    if [ "$(id -u)" = 0 ]; then un="unshare -nm"; else un="unshare -rnm"; fi
    $un true 2>/dev/null || { echo "v4whons: пропущен — $un недоступен"; exit 0; }
    V4WHO_INNER=1 STEER="$BIN" exec $un sh "$0"
fi
mount --make-rprivate / 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
tmp="$(mktemp -d)"; pids=""; pass=0; fail=0
trap 'for p in $pids; do kill $p 2>/dev/null; done; rm -rf "$tmp"' EXIT
check() { if [ "$2" = "$3" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL: $1: ждали «$2», вышло «$3»"; fi; }
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_dad=0
ip link add br-lan type bridge; ip link set br-lan up
ip addr add 192.168.1.1/24 dev br-lan; ip addr add 2001:db8:1::1/64 dev br-lan nodad
ns() { unshare -n sleep 100 >/dev/null 2>&1 & pids="$pids $!"; NS=$!; sleep 0.2; }
client() { # имя номер
    ns; eval "$1=$NS"
    ip link add "$1" type veth peer name eth0 netns "$NS"
    ip link set "$1" master br-lan; ip link set "$1" up
    n="nsenter -t $NS -n"
    $n sysctl -qw net.ipv6.conf.default.accept_dad=0
    $n ip addr add "192.168.1.$2/24" dev eth0; $n ip addr add "2001:db8:1::$2/64" dev eth0 nodad
    $n ip link set eth0 up; $n ip route add default via 192.168.1.1; $n ip -6 route add default via 2001:db8:1::1
}
client C1 50; client C2 51
ns; W=$NS; n="nsenter -t $W -n"
ip link add wan type veth peer name eth0 netns "$W"; ip link set wan up
ip addr add 10.0.0.1/30 dev wan; ip addr add 2001:db8:f::1/64 dev wan nodad
$n ip link set lo up; $n ip link set eth0 up
$n ip addr add 10.0.0.2/30 dev eth0; $n ip addr add 2001:db8:f::2/64 dev eth0 nodad
$n ip addr add 203.0.113.9/32 dev lo; $n ip addr add 2001:db8:9::9/128 dev lo nodad
$n ip addr add 2001:db8:a::9/128 dev lo nodad
$n ip route add default via 10.0.0.1; $n ip -6 route add default via 2001:db8:f::1
ip route add default via 10.0.0.2; ip -6 route add default via 2001:db8:f::2
p6() { nsenter -t "$1" -n ping -6 -c 1 -W 1 "$2" >/dev/null 2>&1 && echo открыт || echo закрыт; }
p4() { nsenter -t "$1" -n ping -4 -c 1 -W 1 203.0.113.9 >/dev/null 2>&1; }
load() { nft delete table inet steer 2>/dev/null; "$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" > "$tmp/r.nft" 2>"$tmp/err" && nft -f "$tmp/r.nft" || { cat "$tmp/err"; check "$1: набор правил загружен" 1 0; }; }
echo 2001:db8:9::/48 > "$tmp/six.lst"
spec() { cat > "$tmp/s.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
clients: { tv: { addr: [$1] } }
lists: { six: { prefixes_file: $tmp/six.lst } }
outputs: { wg0: { kind: interface, device: wg0 } }
rules:
  - { name: tv, for: tv, to: $2, out: wg0 }
EOF
}
for c in $C1 $C2; do for i in 1 2 3 4 5 6 7 8; do [ "$(p6 $c 2001:db8:9::9)" = открыт ] && break; sleep 0.3; done; done
check "стенд: IPv6 C1 без правил" открыт "$(p6 $C1 2001:db8:9::9)"
for who in 192.168.1.50 192.168.1.48/31,192.168.1.50/32 192.168.1.40-192.168.1.50; do
    ip neigh flush dev br-lan
    spec "$(echo $who | sed 's/,/, /')" all; load "$who"
    p4 $C1; p4 $C2
    check "$who: IPv6 клиента правила не идёт напрямую" закрыт "$(p6 $C1 2001:db8:9::9)"
    check "$who: IPv6 соседа не задет" открыт "$(p6 $C2 2001:db8:9::9)"
    check "$who: IPv6 роутера клиенту доступен" открыт "$(p6 $C1 2001:db8:1::1)"
done
# Засев из таблицы соседей: после apply клиент ещё ничего не послал по IPv4.
ping -c 1 -W 1 192.168.1.50 >/dev/null 2>&1
spec 192.168.1.50 all; load засев
check "засев: IPv6 закрыт до первого соединения IPv4" закрыт "$(p6 $C1 2001:db8:9::9)"
# Список с подсетью IPv6: отказ только к ней.
spec 192.168.1.50 six; load список; p4 $C1
check "список: подсеть списка закрыта" закрыт "$(p6 $C1 2001:db8:9::9)"
check "список: прочий IPv6 открыт" открыт "$(p6 $C1 2001:db8:a::9)"
# family: 4 у клиентов по устройству: IPv6 закрыт, но глобальный адрес роутера доступен.
cat > "$tmp/s.yaml" <<EOF
version: 2
lan: { devices: [br-lan] }
outputs: { wg0: { kind: interface, device: wg0 } }
rules:
  - { name: all4, to: all, out: wg0, family: 4 }
EOF
load "family: 4"
check "family: 4: IPv6 в интернет закрыт" закрыт "$(p6 $C1 2001:db8:9::9)"
check "family: 4: глобальный адрес роутера доступен" открыт "$(p6 $C1 2001:db8:1::1)"
echo "v4whons: $pass ok, $fail failed"
[ "$fail" = 0 ]
