#!/bin/sh
# Stateful nft/UCI doubles: no NET_ADMIN and no writes to the machine's firewall.
set -eu
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
export T
PATH="$T:$PATH"
export PATH
helper=files/usr/lib/steer/fw4-torrent
# Same production script, all absolute paths moved into this test's private directory.
sed -e "s|^fw4=.*|fw4=$T/fw4|" -e "s|^lock=.*|lock=$T/lock|" \
    -e "s|^active=.*|active=$T/active|" -e "s|^helper=.*|helper=$T/hook|" "$helper" > "$T/hook"
chmod +x "$T/hook"
H="$T/hook"
cat > "$T/nft" <<'MOCK'
#!/bin/sh
set -eu
case "$*" in
    '-a -n list chain inet fw4 forward') cat "$T/chain" ;;
    'list tables inet') [ ! -f "$T/chain" ] || echo 'table inet fw4' ;;
    '-f -')
        IFS= read -r cmd
        printf '%s\n' "$cmd" >> "$T/commands"
        [ ! -e "$T/fail-write" ] || exit 1
        # Replace in place and preserve the handle, as nft does. Render the guard in
        # older nft (prefix) or >=1.1.1 (AND) spelling rather than echoing the input.
        h=${cmd#'replace rule inet fw4 forward handle '}
        rule=${h#* }
        h=${h%% *}
        guard='ct mark & 0x80000000 == 0 '
        if [ "$rule" != "${rule#"$guard"}" ]; then
            rule="$(cat "$T/render") ${rule#"$guard"}"
        fi
        rule=$(printf '%s\n' "$rule" | sed 's/ flow offload / flow add /; s/{ tcp, udp }/{ 6, 17 }/')
        sed "/ # handle $h\$/c\\		$rule # handle $h" "$T/chain" > "$T/result"
        mv "$T/result" "$T/chain"
        ;;
    *) exit 99 ;;
esac
MOCK
cat > "$T/uci" <<'MOCK'
#!/bin/sh
set -eu
cfg=$T/config
case "$1" in
    -q) shift ;;
    -t) delta=$2/uci; shift 2 ;;
esac
case "$1" in
    get)
        [ -f "$cfg" ] || exit 1
        awk -F= -v key="$2" '$1==key { print $2; found=1 } END { exit !found }' "$cfg"
        ;;
    changes) [ ! -f "$T/pending" ] || cat "$T/pending" ;;
    set) printf '%s\n' "$2" >> "${delta:?}" ;;
    delete) : > "${delta:?}" ;;
    commit)
        [ "$2" = firewall ]; [ ! -f "$T/pending" ]; [ ! -f "$T/fail-commit" ]
        printf 'commit\n' >> "$T/commits"
        if [ -s "${delta:?}" ]; then cp "$delta" "$cfg"; else rm -f "$cfg"; fi
        ;;
    *) exit 99 ;;
esac
MOCK
chmod +x "$T/nft" "$T/uci"
status() {
    got=0; "$H" "$2" || got=$?
    [ "$got" = "$1" ] || { echo "fw4 torrent: $2 returned $got, expected $1" >&2; exit 1; }
}
stock='meta l4proto { tcp, udp } flow offload @ft'
guard='ct mark & 0x80000000 == 0 '
tag=' comment "steer:fw4-torrent-offload"'
printf '%s\n' 'ct mark & 0x80000000 == 0x00000000' > "$T/render"
# No OpenWrt: no UCI, lock or nft mutations, even with a table of the same name.
cp tests/fixtures/fw4/forward-24.10.nft "$T/chain"
status 10 status
status 0 enable
status 0 disable
[ ! -e "$T/lock" ]; [ ! -e "$T/commands" ]; [ ! -e "$T/config" ]
rm "$T/chain"
touch "$T/fw4"; chmod +x "$T/fw4"
status 10 status
status 0 enable  # configured even when fw4 has not started yet
[ -f "$T/config" ]; [ ! -e "$T/commands" ]
status 0 disable

for release in 23.05 24.10; do
    fixture=tests/fixtures/fw4/forward-$release.nft
    case "$release" in
        23.05) handle=38; printf '%s\n' 'ct mark 0x00000000/1' > "$T/render" ;;
        24.10) handle=120; printf '%s\n' 'ct mark & 0x80000000 == 0x00000000' > "$T/render" ;;
    esac
    cp "$fixture" "$T/chain"
    : > "$T/commands"; : > "$T/commits"
    status 12 status
    status 0 enable
    status 0 status
    status 0 enable  # second apply must do neither another replace nor an UCI commit
    [ "$(cat "$T/commits")" = commit ]
    grep -Fxq 'firewall.steer_torrent_offload.type=script' "$T/config"
    grep -Fxq 'firewall.steer_torrent_offload.fw4_compatible=1' "$T/config"
    base="replace rule inet fw4 forward handle $handle "
    [ "$(cat "$T/commands")" = "$base$guard$stock$tag" ]
    # Model fw4 reload with a different handle and an already held fw4.lock (source, not exec).
    sed "s/# handle $handle\$/# handle 355/" "$fixture" > "$T/chain"
    (flock -x 9; sh -c 'exec 9>&-; . "$0"' "$H") 9>"$T/lock"
    status 0 status
    status 0 disable
    status 12 status
    status 0 disable
    [ ! -e "$T/config" ]; [ ! -e "$T/active" ]
    exp=$(printf '%s\n' "$base$guard$stock$tag" \
        "replace rule inet fw4 forward handle 355 $guard$stock$tag" \
        "replace rule inet fw4 forward handle 355 $stock")
    [ "$(cat "$T/commands")" = "$exp" ]
    grep -q "flow add @ft # handle 355" "$T/chain"
    # No stale include from a prior boot/reload may re-enable the guard after disable.
    sh -c '. "$0"' "$H"
    [ "$(cat "$T/commands")" = "$exp" ]
    sed '/flow add\|flow offload/d' "$fixture" > "$T/chain"
    status 11 status
    status 0 enable
    status 0 disable
    [ "$(cat "$T/commands")" = "$exp" ]
done

fixture=tests/fixtures/fw4/forward-24.10.nft
: > "$T/commands"
cp tests/fixtures/fw4/forward-guard-prefix.nft "$T/chain"
status 0 status
status 0 enable
[ ! -s "$T/commands" ]
status 0 disable
[ "$(cat "$T/commands")" = "replace rule inet fw4 forward handle 4 $stock" ]
status 12 status
: > "$T/commands"
# Build chain dumps for the accepted spellings and both guard positions. An
# existing manual guard is not ours to restore; the exact tagged one is.
printf '%s\n' \
    'ct mark & 0x80000000 == 0x00000000' \
    'ct mark & 0x80000000 == 0' \
    'ct mark & 0x80000000 0x00000000' \
    'ct mark & 2147483648 == 0' \
    'ct mark 0x00000000/1' \
    'ct mark 0x0/1' \
    'ct mark 0/1' \
    'ct mark == 0x00000000/1' |
while IFS= read -r expr; do
    awk -v guard="$expr" '/flow add/ {
        pos = index($0, "meta l4proto")
        $0 = substr($0, 1, pos-1) guard " " substr($0, pos)
    } { print }' \
        "$fixture" > "$T/chain"
    status 0 status
    status 0 enable
    status 0 disable
    [ ! -s "$T/commands" ]
    awk -v guard="$expr" -v tag="$tag" '/flow add/ {
        pos = index($0, "flow add @ft")
        $0 = substr($0, 1, pos-1) guard " flow add @ft" tag substr($0, pos+length("flow add @ft"))
        sub(/tcp, udp/, "6, 17")
    } { print }' "$fixture" > "$T/chain"
    status 0 status
    status 0 enable
    [ ! -s "$T/commands" ]
    status 0 disable
    [ "$(cat "$T/commands")" = "replace rule inet fw4 forward handle 120 $stock" ]
    status 12 status
    : > "$T/commands"
done
for bad in '' 'ct mark 0x00000000/2 ' 'ct mark 0x80000000/1 ' \
           'ct mark != 0x00000000/1 ' 'ct mark & 0x40000000 == 0 '; do
    awk -v guard="$bad" -v tag="$tag" '/flow add/ {
        pos = index($0, "meta l4proto")
        $0 = substr($0, 1, pos-1) guard substr($0, pos)
        sub(/@ft/, "@ft" tag)
    } { print }' "$fixture" > "$T/chain"
    status 12 status
    status 12 enable
    status 0 disable
    [ ! -s "$T/commands" ] # our comment alone does not prove what the rule does
done
sed '/flow add/{p;s/handle 120/handle 125/;}' "$fixture" > "$T/chain"
status 12 enable
status 0 disable
[ ! -s "$T/commands" ] # two stock-looking rules: no guess
sed 's/flow add @ft/flow add @vendor_ft/' "$fixture" > "$T/chain"
status 12 status
status 12 enable
status 0 disable
[ ! -s "$T/commands" ] # unmatched vendor expression: warn, do not rewrite
cp "$fixture" "$T/chain"
printf 'firewall.steer_torrent_offload=include\nfirewall.steer_torrent_offload.path=/etc/other\n' > "$T/config"
status 1 enable
status 0 status
status 0 disable
grep -q '^firewall.steer_torrent_offload.path=/etc/other$' "$T/config"
rm "$T/config"
cp "$fixture" "$T/chain"
touch "$T/fail-commit" "$T/fail-write"
status 1 enable
status 12 status
[ ! -e "$T/config" ]
rm "$T/fail-commit" "$T/fail-write"
status 0 enable
status 0 status
printf 'firewall.@defaults[0].flow_offloading_hw=1\n' > "$T/pending"
status 1 disable
status 12 status
[ ! -e "$T/active" ]; [ -f "$T/config" ]
sh -c '. "$0"' "$H"
status 12 status
rm "$T/pending"
status 0 disable
[ ! -e "$T/config" ]
echo 'fw4torrentmatch: OK'
