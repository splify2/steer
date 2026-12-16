#!/bin/sh
# UDP с Vision и без него против Xray-core (XRAY=/путь/к/xray) и sing-box (SINGBOX=/путь/к/sing-box).
#
# Автовыбор у узла с flow=xtls-rprx-vision даёт Mux.Cool с рамками XUDP поверх потока Vision.
# Команду 2 с дополнением Vision не принимает ни Xray-core, ни sing-box. Без дополнения Xray её принимает.
# Формат рамок сверялся по исходникам обоих серверов, но исходник — не провод: заголовок запроса Mux без порта
# и адреса выяснился только прогоном (sing-box читал лишние байты как начало потока и рвал соединение).
# Этот стенд гоняет провод: клиент — дайлер VLESS (tests/xudpprobe.c), сервер — настоящий, за ним эхо UDP.
#
# Сервер — TLS с самоподписанным листом (openssl), клиент закрепляет его отпечаток (`pcs`): заодно это ещё
# одна проверка закрепления против настоящего сервера. Узел по имени localhost, а не по 127.0.0.1: разбор
# подписки отбрасывает узлы «отвечать некому» (127.0.0.0/8), и стенд обязан идти тем же разбором.
#
# Чего нет — пропуск ГРОМКИЙ (echo + выход 0), как у venc.sh: молчаливый пропуск читается как «прошло».
set -eu
cd "$(dirname "$0")/.."
BUILD=${BUILD:-build}
PROBE="$BUILD/xudpprobe"
[ -x "$PROBE" ] || { echo "xudp: нет $PROBE (собирает tests/ext-test.sh)"; exit 2; }
command -v python3 >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 || {
	echo "xudp: ПРОПУСК — нужны python3 и openssl. Это не падение."; exit 0; }
HAVE_X=0; HAVE_S=0
[ -n "${XRAY:-}" ] && [ -x "$XRAY" ] && HAVE_X=1
[ -n "${SINGBOX:-}" ] && [ -x "$SINGBOX" ] && HAVE_S=1
if [ $HAVE_X = 0 ] && [ $HAVE_S = 0 ]; then
	echo "xudp: ПРОПУСК — нет серверов (XRAY=/путь/к/xray и/или SINGBOX=/путь/к/sing-box). Это не падение."
	exit 0
fi

W=$(mktemp -d)
PIDS=""
cleanup() { for p in $PIDS; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT INT TERM

BASE=$((21000 + $$ % 20000))
BAD=$((BASE + 5)); ECHO=$((BASE + 1)); XP_VIS=$((BASE + 2)); XP_PLAIN=$((BASE + 3)); SB_VIS=$((BASE + 4)); SB_PLAIN=$((BASE + 6))
U=00000000-0000-0000-0000-000000000001

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$W/k.pem" -out "$W/c.pem" \
	-subj "/CN=test.example" -days 2 -addext "subjectAltName=DNS:test.example" 2>/dev/null
PCS=$(openssl x509 -in "$W/c.pem" -outform DER | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n')

python3 - "$ECHO" "$BAD" <<'PY' &
import socket, sys, select
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1])))
bad = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
bad.bind(("127.0.0.1", int(sys.argv[2])))
while True:
    for sock in select.select([s, bad], [], [])[0]:
        d, a = sock.recvfrom(65535)
        sock.sendto(b"echo:" + (d if sock is s else d[:-1] + b"!"), a)
PY
PIDS="$PIDS $!"

if [ $HAVE_X = 1 ]; then
	# finalRules allow: freedom по умолчанию не соединяется с loopback и частными адресами.
	cat > "$W/x.json" <<EOF
{"log": {"loglevel": "info"},
 "inbounds": [
  {"listen": "127.0.0.1", "port": $XP_VIS, "protocol": "vless",
   "settings": {"clients": [{"id": "$U", "flow": "xtls-rprx-vision"}], "decryption": "none"},
   "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "$W/c.pem", "keyFile": "$W/k.pem"}]}}},
  {"listen": "127.0.0.1", "port": $XP_PLAIN, "protocol": "vless",
   "settings": {"clients": [{"id": "$U"}], "decryption": "none"},
   "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "$W/c.pem", "keyFile": "$W/k.pem"}]}}}],
 "routing": {"rules": [{"type": "field", "network": "udp", "port": "53,443", "outboundTag": "echo"}]},
 "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}},
               {"tag": "echo", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:$ECHO", "finalRules": [{"action": "allow"}]}}]}
EOF
	"$XRAY" run -c "$W/x.json" >"$W/x.log" 2>&1 &
	PIDS="$PIDS $!"
	echo "xudp: сервер — $("$XRAY" version 2>/dev/null | head -1)"
fi
if [ $HAVE_S = 1 ]; then
	cat > "$W/s.json" <<EOF
{"log": {"level": "warn"},
 "inbounds": [{"type": "vless", "tag": "plain", "listen": "127.0.0.1", "listen_port": $SB_PLAIN,
   "users": [{"uuid": "$U"}],
   "tls": {"enabled": true, "server_name": "test.example", "certificate_path": "$W/c.pem", "key_path": "$W/k.pem"}},
   {"type": "vless", "tag": "in", "listen": "127.0.0.1", "listen_port": $SB_VIS,
   "users": [{"uuid": "$U", "flow": "xtls-rprx-vision"}],
   "tls": {"enabled": true, "server_name": "test.example", "certificate_path": "$W/c.pem", "key_path": "$W/k.pem"}}],
 "outbounds": [{"type": "direct", "tag": "d"}]}
EOF
	"$SINGBOX" run -c "$W/s.json" >"$W/s.log" 2>&1 &
	PIDS="$PIDS $!"
	echo "xudp: сервер — $("$SINGBOX" version 2>/dev/null | head -1)"
fi
sleep 2

export XUDP_CHECK_ECHO=1
FAILS=0
run() { # название порт flow
	name=$1; port=$2; flow=$3
	url="vless://$U@localhost:$port?type=tcp&security=tls&sni=test.example&pcs=$PCS${flow:+&flow=$flow}${4:-}"
	for mode in single burst; do
		if [ $mode = burst ]; then export BURST=1; else unset BURST || true; fi
		if out=$(timeout 40 "$PROBE" "$url" 127.0.0.1 "$ECHO" 5 2>&1); then
			echo "  ok   $name ($mode)"
		else
			echo "  FAIL $name ($mode)"; echo "$out" | sed 's/^/       /'; FAILS=$((FAILS + 1))
		fi
	done
	unset BURST || true
	# Тот же размер, испорчен только последний байт. Таймаут или отказ соединения не считается.
	rc=0
	out=$(timeout 40 "$PROBE" "$url" 127.0.0.1 "$BAD" 1 2>&1) || rc=$?
	if [ "$rc" = 7 ]; then echo "  ok   $name (подмена обнаружена)"
	else echo "  FAIL $name (подмена, код $rc)"; echo "$out"; FAILS=$((FAILS + 1)); fi
}
[ $HAVE_X = 1 ] && run "Xray, vision: Mux и XUDP" $XP_VIS xtls-rprx-vision
[ $HAVE_X = 1 ] && run "Xray, явная команда 2 без дополнений" $XP_VIS xtls-rprx-vision "&packetEncoding=none"
[ $HAVE_X = 1 ] && run "Xray, без flow: автовыбор XUDP" $XP_PLAIN ""
[ $HAVE_X = 1 ] && run "Xray, без flow: команда 2" $XP_PLAIN "" "&packetEncoding=none"
[ $HAVE_S = 1 ] && run "sing-box, vision: Mux и XUDP" $SB_VIS xtls-rprx-vision

[ $HAVE_X = 1 ] && run "Xray, XUDP без Vision" $XP_PLAIN "" "&packetEncoding=xudp"
[ $HAVE_S = 1 ] && run "sing-box, XUDP без Vision" $SB_PLAIN "" "&packetEncoding=xudp"

# Эхо вернётся и при неверном выборе команды. Смотрим, что разобрал сам Xray
# до перенаправления на локальное эхо (занимать системные 53 и 443 не нужно).
check_cmd() {
	dst=$1; option=$2; cmd=$3
	url="vless://$U@localhost:${4:-$XP_PLAIN}?security=tls&sni=test.example&pcs=$PCS$option"
	offset=$(wc -c < "$W/x.log")
	if [ "$cmd" = 3 ]; then target=tcp:v1.mux.cool:; else target=udp:127.0.0.1:$dst; fi
	if out=$(timeout 15 "$PROBE" "$url" 127.0.0.1 "$dst" 1 2>&1); then
		for i in 1 2 3 4 5; do
			if tail -c "+$((offset + 1))" "$W/x.log" | grep -Fq "proxy/vless/inbound: received request for $target"; then
				echo "  ok   Xray, UDP/$dst$option, команда $cmd"
				return
			fi
			sleep 0.1
		done
	fi
	echo "  FAIL Xray, UDP/$dst$option, ожидалась команда $cmd"; echo "$out"
	tail -c "+$((offset + 1))" "$W/x.log"
	FAILS=$((FAILS + 1))
}
if [ $HAVE_X = 1 ]; then
	check_cmd "$ECHO" "" 3
	check_cmd 53 "" 2
	check_cmd 443 "" 2
	check_cmd "$ECHO" "&packetEncoding=" 2
	check_cmd 53 "&packetEncoding=xudp" 3
	check_cmd 443 "&packetEncoding=xudp" 3
	check_cmd 53 "&flow=xtls-rprx-vision" 3 "$XP_VIS"
	check_cmd 443 "&flow=xtls-rprx-vision" 3 "$XP_VIS"
	check_cmd 443 "&flow=xtls-rprx-vision-udp443" 3 "$XP_VIS"
	check_cmd "$ECHO" "&flow=xtls-rprx-vision&packetEncoding=none" 2 "$XP_VIS"
fi

[ $FAILS = 0 ] && echo "xudp: все проверки прошли" || { echo "xudp: провалов: $FAILS"; exit 1; }
