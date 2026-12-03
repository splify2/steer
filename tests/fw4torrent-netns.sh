#!/bin/sh
# Run from the repository root with CAP_SYS_ADMIN and CAP_NET_ADMIN (outside the sandbox).
# Real nftables, fake OpenWrt/UCI; no changes to the host firewall or /etc/config.
exec unshare -n -- sh -es <<'NETNS'
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
realnft=$(command -v nft)
ip link add lan0 type veth peer name wan0
ip link set lan0 up
ip link set wan0 up
load_fw4() {
    "$realnft" -f - <<'NFT'
table inet fw4
flush table inet fw4
table inet fw4 {
    flowtable ft {
        hook ingress priority filter;
        devices = { lan0, wan0 };
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        meta l4proto { tcp, udp } flow offload @ft
        ct state vmap { established : accept, related : accept } comment "!fw4: Handle forwarded flows"
    }
}
NFT
}
touch "$T/fw4"; chmod +x "$T/fw4"
# UCI registration is covered by fw4torrentmatch.sh. The fake fw4 sources the hook itself.
printf '#!/bin/sh\ncase "$1" in -q) exit 1 ;; changes) exit 0 ;; esac\n' > "$T/uci"
chmod +x "$T/uci"
sed -e "s|^fw4=.*|fw4=$T/fw4|" -e "s|^lock=.*|lock=$T/lock|" \
    -e "s|^active=.*|active=$T/active|" -e "s|^helper=.*|helper=$T/hook|" \
    files/usr/lib/steer/fw4-torrent > "$T/hook"
chmod +x "$T/hook"
PATH="$T:$PATH"; export PATH
list() { "$realnft" -a list chain inet fw4 forward; }
load_fw4
original=$(list | sed 's/ # handle [0-9][0-9]*$//')
ft=$("$realnft" -a list flowtable inet fw4 ft)
"$T/hook" enable
"$T/hook" status
# Check the action and ownership here; hook status checks the guard regardless
# of whether the local nft uses ct mark 0x00000000/1 or an explicit AND.
list | grep -Eq 'flow (add|offload) @ft comment "steer:fw4-torrent-offload"'
first=$(list)
"$T/hook" enable
[ "$(list)" = "$first" ]
[ "$("$realnft" -a list flowtable inet fw4 ft)" = "$ft" ]
"$realnft" delete table inet fw4
load_fw4
(flock -x 9; sh -c 'exec 9>&-; . "$0"' "$T/hook") 9>"$T/lock"
"$T/hook" status
"$T/hook" disable
[ "$(list | sed 's/ # handle [0-9][0-9]*$//')" = "$original" ]
"$realnft" delete table inet fw4
rc=0; "$T/hook" status || rc=$?
[ "$rc" = 10 ]
echo 'fw4torrent-netns: OK'
NETNS
