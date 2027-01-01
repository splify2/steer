#!/bin/sh
# Помощник lan.offload (files/usr/lib/steer/fastpath) на подставных nft и /sys: без NET_ADMIN.
# Живьём, с flowtable ядра, он проверяется в виртуальной машине: в контейнерах nf_flow_table нет.
set -eu
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export T
PATH="$T:$PATH"; export PATH
sed -e "s|^STATE=.*|STATE=$T/run/fp|" -e "s|^NET=.*|NET=$T/net|" files/usr/lib/steer/fastpath > "$T/hook"
chmod +x "$T/hook"
cat > "$T/nft" <<'MOCK'
#!/bin/sh
case "$*" in
    'list table inet steer_fast') [ -f "$T/table" ] ;;
    'delete table inet steer_fast') rm "$T/table" ;;
    '-f -') cat > "$T/new"; echo x >> "$T/loads"; [ ! -e "$T/refuse" ] || exit 1; mv "$T/new" "$T/table" ;;
    *) exit 99 ;;
esac
MOCK
chmod +x "$T/nft"
pass=0; fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass + 1)); else fail=$((fail + 1)); printf 'FAIL fastpathmatch: %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"; fi; }
dev() { mkdir -p "$T/net/$1"; echo "$2" > "$T/net/$1/ifindex"; : > "$T/net/$1/uevent"; }
loads() { wc -l < "$T/loads" | tr -d ' '; }
devices() { sed -n 's/.*devices = { \(.*\) }/\1/p' "$T/table"; }
: > "$T/loads"
dev eth0 2; dev lan1 3; dev lan2 4; dev br-lan 5; dev wg0 6
: > "$T/net/lan1/lower_eth0"
mkdir -p "$T/net/br-lan/brif/lan1" "$T/net/br-lan/brif/lan2"

"$T/hook" update -l br-lan -t wg0 wg1
check "порты моста и живой туннель; отсутствующий пропущен" '"lan1","lan2","wg0"' "$(devices)"
check "правила — по мосту, а не по портам" 2 "$(grep -c 'ifname { "br-lan" }' "$T/table")"
check "медленный путь торрентов и DPI — в каждом правиле" 2 "$(grep -c 'ct mark & 0x80000000 == 0 .*flow add @ft' "$T/table")"
check "только соединения выходов" 2 "$(grep -c 'ct mark & 0x0ff00000 != 0 .*flow add @ft' "$T/table")"
"$T/hook" refresh
check "ничего не изменилось — в ядро не идёт" 1 "$(loads)"
dev wg0 16; "$T/hook" refresh
check "туннель создан заново — таблица пересобрана" 2 "$(loads)"
dev wg1 17; "$T/hook" refresh
check "появился второй туннель" '"lan1","lan2","wg0","wg1"' "$(devices)"
rm "$T/table"; "$T/hook" refresh
check "таблицу сняли снаружи — возвращена" yes "$([ -f "$T/table" ] && echo yes)"
dev lan1.5 20; echo DEVTYPE=vlan > "$T/net/lan1.5/uevent"; : > "$T/net/lan1.5/lower_lan1"
"$T/hook" update -l lan1.5 -t wg0
check "VLAN — по порту под ним, порт DSA остаётся собой" '"lan1","wg0"' "$(devices)"
touch "$T/refuse"; dev wg0 30
check "отказ ядра — код 1 и без таблицы" "1 no" "$("$T/hook" refresh && echo 0 || echo "$?") $([ -f "$T/table" ] && echo yes || echo no)"
rm "$T/refuse"; "$T/hook" refresh
check "после отказа следующее событие ставит таблицу" yes "$([ -f "$T/table" ] && echo yes)"
rm -r "$T/net/wg0" "$T/net/wg1"; "$T/hook" refresh
check "туннелей нет — таблицы нет" no "$([ -f "$T/table" ] && echo yes || echo no)"
dev wg0 40; "$T/hook" update -l br-lan -t wg0; "$T/hook" disable; "$T/hook" refresh
check "после disable событие таблицу не возвращает" no "$([ -f "$T/table" ] && echo yes || echo no)"
check "негодное имя — отказ" 2 "$("$T/hook" update -l 'a;b' -t wg0 >/dev/null 2>&1 && echo 0 || echo "$?")"
printf 'fastpathmatch: %s passed, %s failed\n' "$pass" "$fail"
[ "$fail" = 0 ]
