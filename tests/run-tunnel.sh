#!/bin/sh
# Прогон ЦЕЛОГО туннеля на локальном стенде: без узла подписки и без интернета.
#
# Что здесь проверяется и почему только так. TCP клиента через слушатель модуля (R-152: перенаправление
# nat; здесь его ставит стенд, tests/lib-redir.sh) и раскладка соединений по потокам живут только на
# настоящем трафике — модульным тестом их не достать.
# Пока трафик брался у узла подписки, каждая проверка зависела от чужого сервера: «не
# восстановилось после потерь» было не отличить от «узел лёг», и дважды именно на этом всё и
# остановилось.
#
# Стенд: своё сетевое пространство, в нём поддельный сервер VLESS на 127.0.0.1 (tests/
# fake-vless.py), поднятый steer туннель и wget как клиент. Потери вносятся правилом nft на входе
# слушателя модуля (петля, порт 9480): TCP клиента теперь ведёт ядро, и проверяется, что путь сокета
# переживает его повторы.
#
# Использование: tests/run-tunnel.sh [потери_в_процентах] [потоков]
set -eu
cd "$(dirname "$0")/.."

LOSS="${1:-0}"
STREAMS="${2:-1}"
# Восемь мегабайт, а не двадцать: стенд проверяет ВОССТАНОВЛЕНИЕ, а не скорость, и
# двадцать здесь ехали бы долго по причине, к туннелю не относящейся. Клиент на стенде
# локальный, поэтому наш сегмент в 18 КБ приходит ему ОДНИМ сегментом, а не тринадцатью, и
# его ядро придерживает подтверждение отложенным таймером. На настоящей сети сегмент
# нарезается, подтверждения идут густо, и этого замедления нет.
MB=8
LIBS="${LIBS:-$(dirname "${STEER:-./build/libs-host/steerd}")}"
LIBS="$(cd "$LIBS" && pwd)"
BIN="${VLESS_CLIENT:-$LIBS/plugins/vless/bin/vless}"
[ -x "$BIN" ] || { echo "нет бинарника: $BIN (раскладку build/libs-host собирает make libs-test)"; exit 2; }
# steerd динамический: libsteer.so и libsteer-wolfssl.so лежат рядом с ним, а не в системных путях.
LD_LIBRARY_PATH="$(cd "$(dirname "$BIN")" && pwd)${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"; export LD_LIBRARY_PATH

NS=steer-tunnel-$$
UUID=8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124
PORT=10800
# Узел стенда — на обычном адресе, а не на петле: движок отвергает узел в 127.0.0.0/8
# как «отвечать некому» (sub.c), и стенд от этого не поднимался вовсе.
# NODE=2001:db8:66::1 — тот же прогон с узлом по адресу IPv6 (issue #7); в ссылке адрес — в скобках.
NODE="${NODE:-10.66.0.1}"
case "$NODE" in *:*) NODE_URL="[$NODE]"; NODE_PFX=128 ;; *) NODE_URL="$NODE"; NODE_PFX=32 ;; esac
WORK="$(mktemp -d)"

cleanup() {
    [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null || true
    [ -n "${TUN_PID:-}" ] && kill "$TUN_PID" 2>/dev/null || true
    ip netns pids "$NS" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns delete "$NS" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

printf '%s\n' "vless://$UUID@$NODE_URL:$PORT?security=none&type=tcp#local" > "$WORK/sub.txt"
python3 - "$WORK" <<'PYCONF'
import json, os, sys
w=sys.argv[1]
conf={"api":"1.5","plugin":{"id":"vless","version":"fixture"},
      "output":{"name":"vl","kind":"tunnel:vless","device":"vl",
                "keys":{"subscription":os.path.join(w,"sub.txt"),"nodes":[0]},
                "mark":"0x00100000","mark_mask":"0x0ff00000","table":100,
                "sock_mark":"0","sock_mark_required":False,"ipv6":False,"tcp_port":9480},
      "paths":{"plugin_state":os.path.join(w,"state")}}
with open(os.path.join(w,"conf.json"),"w") as f:json.dump(conf,f)
PYCONF

ip netns delete "$NS" 2>/dev/null || true
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up
# Адрес узла живёт на dummy внутри пространства: снаружи он не виден, а петлёй не является.
ip netns exec "$NS" ip link add stand type dummy
ip netns exec "$NS" ip addr add "$NODE/$NODE_PFX" dev stand
ip netns exec "$NS" ip link set stand up

# Сервер и туннель — внутри пространства: сервер слушает на 127.0.0.1, туннель туда и ходит.
ip netns exec "$NS" python3 tests/fake-vless.py --port "$PORT" --uuid "$UUID" --mb "$MB" --bind "$NODE" \
    > "$WORK/srv.log" 2>&1 &
SRV_PID=$!
sleep 1

# Один поток без потерь (проход, где счёт вызовов не искажает повторы): туннель под strace, считаем
# epoll_ctl. Читающий дескриптор соединения стоит в epoll по фронту и не снимается на каждое закрытие окна
# клиента, поэтому за 8 МБ вызовов единицы; прежде была пара DEL/ADD на каждое закрытие окна (323 на этот же
# прогон). Без strace проверка пропускается.
TRACE=""
if [ "$LOSS" = 0 ] && [ "$STREAMS" = 1 ] && command -v strace >/dev/null 2>&1; then
    TRACE="strace -f -qq -e trace=epoll_ctl -o $WORK/ctl.txt"
fi
ip netns exec "$NS" env STEER_TUN_STATS=1 $TRACE "$BIN" vless vl \
    --conf "$WORK/conf.json" > "$WORK/tun.log" 2>&1 &
TUN_PID=$!

# Ждём появления устройства, а не спим наугад: подъём занимает разное время.
for _ in $(seq 50); do
    ip netns exec "$NS" ip link show vl >/dev/null 2>&1 && break
    sleep 0.2
done
if ! ip netns exec "$NS" ip link show vl >/dev/null 2>&1; then
    echo "устройство vl не поднялось:"; sed 's/^/  /' "$WORK/tun.log"; exit 1
fi
sed -n 's/^/  /p' "$WORK/tun.log" | grep -iE "разгрузк|потоков" || true

# Куда угодно, кроме localhost: адрес поддельному серверу не важен, важно попасть в туннель.
TARGET=203.0.113.7
ip netns exec "$NS" ip route replace "$TARGET/32" dev vl
. tests/lib-redir.sh
redir_dev "$NS" vl

if [ "$LOSS" != 0 ]; then
    ip netns exec "$NS" nft add table inet loss
    ip netns exec "$NS" nft add chain inet loss input \
        '{ type filter hook input priority -300; policy accept; }'
    ip netns exec "$NS" nft add rule inet loss input iifname lo tcp dport 9480 \
        numgen random mod 100 lt "$LOSS" counter drop
fi

# Ждём ТОЛЬКО закачки. Голый `wait` ждал бы ещё сервер и туннель — а они не завершаются
# никогда, и прогон висел до внешнего таймаута, выглядя как зависший туннель.
#
# Скачиваем В ФАЙЛ и сверяем размер: «код возврата 0» без проверки длины однажды уже
# показал 3200 Мбит/с за ноль секунд, то есть измерил не то.
# Считаем вызовы во время передачи. Регистрация постоянных дескрипторов при
# старте зависит от числа рабочих потоков и не относится к обработке окна.
if [ -n "$TRACE" ]; then
    trace_start=$(grep -c 'epoll_ctl(' "$WORK/ctl.txt" || true)
fi
s=$(date +%s.%N)
pids=""
i=1; while [ "$i" -le "$STREAMS" ]; do
    ( ip netns exec "$NS" wget -q -O "$WORK/dl.$i" -T 120 "http://$TARGET/x" || true ) &
    pids="$pids $!"
    i=$((i+1))
done
for pid in $pids; do wait "$pid" || true; done
e=$(date +%s.%N)

want=$((MB * 1024 * 1024))
ok=0; i=1
while [ "$i" -le "$STREAMS" ]; do
    got=$(wc -c < "$WORK/dl.$i" 2>/dev/null || echo 0)
    if [ "$got" = "$want" ]; then ok=$((ok+1)); else echo "    поток $i: $got из $want байт"; fi
    i=$((i+1))
done
dropped=0
[ "$LOSS" != 0 ] && dropped=$(ip netns exec "$NS" nft list table inet loss 2>/dev/null |
    sed -n 's/.*packets \([0-9]*\).*/\1/p' | head -1)

if [ -n "$TRACE" ]; then
    trace_end=$(grep -c 'epoll_ctl(' "$WORK/ctl.txt" || true)
    ctl=$((trace_end - trace_start))
    [ "$ctl" -gt 0 ] || { echo "ОШИБКА: strace не увидел epoll_ctl при открытии потока"; exit 1; }
    echo "  epoll_ctl за прогон: $ctl"
    if [ "$ctl" -gt 32 ]; then
        echo "  ОШИБКА: epoll_ctl $ctl раз за $MB МБ (ждали не больше 32): подписка дескрипторов снова перестраивается на каждом проходе"
        exit 1
    fi
fi
# Какие потоки реально работали: «стало быстрее» и «всё село в одну очередь» в остальных
# числах выглядят одинаково.
busy=$(grep -o '^tun-stats\[[0-9]\]' "$WORK/tun.log" 2>/dev/null | sort -u | tr -d 'tun-satsm[]' | tr '\n' ' ')
work=$(grep '^tun-stats' "$WORK/tun.log" 2>/dev/null | grep -v ' 0.0 МБ/с ' |
    grep -o '^tun-stats\[[0-9]\]' | sort -u | wc -l)
echo "  потоков с трафиком: $work (всего отчитывалось: $busy)"

awk -v s="$s" -v e="$e" -v ok="$ok" -v n="$STREAMS" -v mb="$MB" -v l="$LOSS" -v d="${dropped:-0}" 'BEGIN{
  t=e-s
  printf "  потери %s%%, потоков %s: дошло %d/%d за %.1f с", l, n, ok, n, t
  if (ok==n) printf " = %.0f Мбит/с", n*mb*8/t
  printf ", отброшено %s\n", d
  exit (ok==n ? 0 : 1)}'
