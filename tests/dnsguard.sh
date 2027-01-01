#!/bin/sh
# dns.guard — чужой DNS клиентов: правила steer в настоящем ядре, настоящие запросы.
#
# Пространства имён: роутер, клиент и «свой» DNS в одной подсети (как AdGuard Home на NAS), снаружи
# два чужих сервера. Каждый сервер отвечает своим адресом, поэтому по ответу видно, кто ответил;
# на :5300 роутера стоит вместо резолвера такой же ответчик.
#
# Проверяется: без защиты всё забирает резолвер; block отвергает чужое сразу, а не молчанием;
# свой, разрешённые и адрес роутера работают; main ходит наверх через резолвер; redirect отдаёт
# чужие запросы main и ответ доходит до клиента из той же подсети, даже когда весь трафик клиента
# идёт в выход; allow пропускает; порт 853; only_external; разбор и печать спеки.
set -u
BIN="${STEER:-./build/steer}"
[ -x "$BIN" ] || { echo "dnsguard: не собран $BIN (make)"; exit 2; }
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
for t in python3 nft ip unshare; do command -v $t >/dev/null 2>&1 || { echo "dnsguard: нет $t — пропускаю"; exit 0; }; done
if [ "${DNSGUARD_INNER:-}" != 1 ]; then
    [ "$(id -u)" = 0 ] || { echo "dnsguard: нужен root — пропускаю"; exit 0; }
    unshare -nm true 2>/dev/null || { echo "dnsguard: unshare недоступен — пропускаю"; exit 0; }
    DNSGUARD_INNER=1 STEER="$BIN" exec unshare -nm sh "$0" "$@"
fi
mount -t tmpfs t /run || exit 0
nft add table inet probe 2>/dev/null || { echo "dnsguard: nf_tables недоступен — пропускаю"; exit 0; }
nft delete table inet probe
tmp="$(mktemp -d)"
trap 'kill $(cat "$tmp"/pid.* 2>/dev/null) 2>/dev/null; rm -rf "$tmp"' EXIT
pass=0 fail=0
ok() { pass=$((pass + 1)); }
bad() { fail=$((fail + 1)); printf 'FAIL dnsguard: %s\n  %s\n' "$1" "$2"; }

ip link set lo up
ip link add br-lan type bridge && ip addr add 192.168.77.1/24 dev br-lan && ip addr add fd77::1/64 dev br-lan nodad && ip link set br-lan up
# Сосед: имя, адрес, мост или внешний линк.
host() {
    ip netns add "$1"; ip link add "v$1" type veth peer name eth0 netns "$1"
    ip -n "$1" link set lo up; ip -n "$1" link set eth0 up; ip link set "v$1" up
}
for h in cl:50 cl2:51 main:2; do n=${h%:*}; host "$n"; ip link set "v$n" master br-lan
    ip -n "$n" addr add "192.168.77.${h#*:}/24" dev eth0; ip -n "$n" addr add "fd77::${h#*:}/64" dev eth0 nodad
    ip -n "$n" route add default via 192.168.77.1; ip -n "$n" route add default via fd77::1; done
host wan; ip addr add 203.0.113.1/24 dev vwan; ip addr add fd99::1/64 dev vwan nodad
for a in 203.0.113.8/24 203.0.113.9/24 10.9.9.9/32 fd99::8/64; do ip -n wan addr add $a dev eth0 $(case $a in *:*) echo nodad;; esac); done
ip route add 10.9.9.9 via 203.0.113.8; ip -n wan route add default via 203.0.113.1; ip -n wan route add fd77::/64 via fd99::1
echo 1 > /proc/sys/net/ipv4/ip_forward; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
ip link add vpn0 type dummy; ip link set vpn0 up

cat > "$tmp/srv.py" <<'P'
import socket,sys,threading
# сервер: адрес порт ответ — UDP и TCP; ответ — четыре байта адреса отвечающего
def udp(fam,a,p,r):
    s=socket.socket(fam,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((a,p)); ev.release()
    while True:
        d,c=s.recvfrom(999); s.sendto(r,c)
def tcp(fam,a,p,r):
    s=socket.socket(fam); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((a,p)); s.listen(9); ev.release()
    while True: c,_=s.accept(); c.sendall(r); c.close()
ev=threading.Semaphore(0); n=0
for e in sys.argv[2:]:
    a,p,r=e.split(','); fam=socket.AF_INET6 if ':' in a else socket.AF_INET
    for f in (udp,tcp): threading.Thread(target=f,args=(fam,a,int(p),r.encode()),daemon=True).start(); n+=1
for _ in range(n): ev.acquire()
open(sys.argv[1],'w').close(); threading.Event().wait()
P
cat > "$tmp/ask.py" <<'P'
import socket,sys,time
# спросить: udp|tcp адрес порт → ответ, «отказ» (сразу) или «молчание»
k,a,p=sys.argv[1:4]; fam=socket.AF_INET6 if ':' in a else socket.AF_INET
s=socket.socket(fam,socket.SOCK_DGRAM if k=='udp' else socket.SOCK_STREAM); s.settimeout(1.5)
try:
    s.connect((a,int(p)))
    if k=='udp': s.send(b'?')
    print(s.recv(99).decode())
except socket.timeout: print('молчание')
except OSError: print('отказ')
P
python3 "$tmp/srv.py" "$tmp/up1" 0.0.0.0,5300,steer fd77::1,5300,steer & echo $! > "$tmp/pid.1"
ip netns exec main python3 "$tmp/srv.py" "$tmp/up2" 192.168.77.2,53,main 192.168.77.2,853,main & echo $! > "$tmp/pid.2"
ip netns exec wan python3 "$tmp/srv.py" "$tmp/up3" 203.0.113.8,53,wan8 203.0.113.9,53,wan9 203.0.113.8,853,wan8 203.0.113.9,853,wan9 10.9.9.9,53,priv fd99::8,53,wan6 fd99::8,853,wan6 & echo $! > "$tmp/pid.3"
i=0; while [ ! -e "$tmp/up1" ] || [ ! -e "$tmp/up2" ] || [ ! -e "$tmp/up3" ]; do i=$((i + 1)); [ $i -gt 50 ] && { echo "dnsguard: серверы не поднялись"; exit 1; }; sleep .1; done

# Спека: $1 — содержимое dns.guard, $2 — dns клиента cl2, $3 — правило «всё в выход»
spec() {
    { echo 'version: 2'; echo 'lan: { devices: [br-lan] }'
      [ -n "$1" ] && printf 'dns:\n  guard: { %s }\n' "$1"
      echo 'clients:'; echo "  two: { addr: [192.168.77.51]${2:+, dns: [$2]} }"
      echo 'outputs:'; echo '  vpn: { kind: interface, device: vpn0, ipv6: off }'; echo '  direct: { kind: direct }'
      echo 'rules:'
      if [ -n "${3:-}" ]; then echo '  - { name: all, to: all, out: vpn }'
      else echo '  - { name: two, for: [two], to: all, out: direct }'; fi
      } > "$tmp/s.yaml"
}
load() {
    "$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" > "$tmp/rules" 2>"$tmp/err" || { bad "$1: спека отвергнута" "$(cat "$tmp/err")"; return 1; }
    nft delete table inet steer 2>/dev/null; nft -f "$tmp/rules" 2>"$tmp/err" || { bad "$1: nft отверг правила" "$(head -n 5 "$tmp/err")"; return 1; }
}
ask() { # ask имя откуда udp|tcp адрес порт ожидание
    got=$(ip netns exec "$2" python3 "$tmp/ask.py" "$3" "$4" "$5")
    [ "$got" = "$6" ] && ok || bad "$1: $2 $3 $4:$5" "ждали «$6», получили «$got»"
}

spec ''; load "без защиты" && {
    ask "без защиты" cl udp 203.0.113.8 53 steer; ask "без защиты" cl udp 192.168.77.1 53 steer; ask "без защиты" cl tcp 203.0.113.8 853 wan8; }

spec 'enabled: true, main: 192.168.77.2, allow: [203.0.113.9], block_dot: true' 203.0.113.8; load block && {
    for k in udp tcp; do
        ask block cl $k 203.0.113.8 53 отказ; ask block cl $k 203.0.113.9 53 wan9; ask block cl $k 192.168.77.1 53 steer
        ask "block: DNS клиента" cl2 $k 203.0.113.8 53 wan8; ask "block: 853" cl $k 203.0.113.8 853 отказ
        ask "block: 853 разрешённого" cl $k 203.0.113.9 853 wan9; ask "block: main наверх" main $k 203.0.113.8 53 steer
    done
    ask "block: частный адрес" cl udp 10.9.9.9 53 отказ; ask "block: IPv6" cl udp fd99::8 53 отказ; ask "block: IPv6 роутера" cl udp fd77::1 53 steer
    ask "block: DoT main" main tcp 203.0.113.8 853 wan8; }

spec 'enabled: true, only_external: true'; load "block без main" && {
    ask "block без main" cl udp 203.0.113.8 53 отказ; ask "only_external" cl udp 10.9.9.9 53 priv
    ask "block без main" cl udp 192.168.77.1 53 steer; ask "block без block_dot" cl tcp 203.0.113.8 853 wan8; }

for all in '' all; do
    spec 'enabled: true, main: 192.168.77.2, other: redirect, allow: [10.9.9.9]' '' "$all"; load "redirect $all" && {
        for k in udp tcp; do ask "redirect $all" cl $k 203.0.113.8 53 main; ask "redirect $all: роутер" cl $k 192.168.77.1 53 main; done
        ask "redirect $all: main наверх" main udp 203.0.113.8 53 steer; ask "redirect $all: IPv6" cl udp fd99::8 53 отказ
        [ -n "$all" ] || ask "redirect: разрешённый" cl udp 10.9.9.9 53 priv; }
done

spec 'enabled: true, other: redirect'; load "redirect без main" && ask "redirect без main" cl udp 203.0.113.8 53 steer
spec 'enabled: true, other: allow, main: 192.168.77.2'; load allow && {
    ask allow cl udp 203.0.113.8 53 wan8; ask allow cl udp 192.168.77.1 53 steer; ask "allow: main наверх" main udp 203.0.113.8 53 steer; ask "allow: IPv6" cl udp fd99::8 53 wan6; }

# ---- спека: выключенная защита ничего не меняет, печать неподвижна, отказы называют ключ ---------
spec ''; "$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" > "$tmp/r0" 2>&1
spec 'main: 192.168.77.2, block_dot: true'; "$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" > "$tmp/r1" 2>&1
cmp -s "$tmp/r0" "$tmp/r1" && ok || bad "выключенная защита меняет правила" "$(diff "$tmp/r0" "$tmp/r1" | head -n 5)"
spec 'enabled: true, main: 192.168.77.2, other: redirect, only_external: true, block_dot: true, allow: [203.0.113.9, "fd99::8"]' 203.0.113.8
"$BIN" spec convert --spec "$tmp/s.yaml" > "$tmp/c1.yaml" 2>"$tmp/err"; "$BIN" spec convert --spec "$tmp/c1.yaml" > "$tmp/c2.yaml" 2>>"$tmp/err"
if [ -s "$tmp/c1.yaml" ] && cmp -s "$tmp/c1.yaml" "$tmp/c2.yaml" && [ "$(grep -cE 'main: |other: redirect|only_external: true|block_dot: true|allow: |dns: \[' "$tmp/c1.yaml")" -ge 6 ]; then ok
else bad "spec convert" "$(cat "$tmp/err" "$tmp/c1.yaml" | head -n 30)"; fi
refuse() { spec "$1"; out=$("$BIN" apply --dry-run --spec "$tmp/s.yaml" --state-dir "$tmp/st" 2>&1 >/dev/null) && bad "принято: $1" "" || case "$out" in *"$2"*) ok ;; *) bad "$1" "$out" ;; esac; }
refuse 'enabled: true, main: "fd77::2"' dns.guard.main
refuse 'enabled: true, other: drop' dns.guard.other
refuse 'enabled: true, allow: [dns.google]' dns.guard.allow
refuse 'enable: true' enable

echo "dnsguard: $pass прошло, $fail упало"
[ "$fail" = 0 ]
