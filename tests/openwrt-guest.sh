# Executed by procd only inside the disposable x86/64 guest.
# Require a QEMU-only marker before touching any guest files.
[ -r /sys/class/dmi/id/product_serial ] || exit 1
[ "$(cat /sys/class/dmi/id/product_serial)" = steer-disposable-qemu ] || exit 1
exec >/dev/ttyS0 2>&1
set -eu
trap 'echo GATE-FAIL; sync; poweroff -f' EXIT
cd /
umask 077
. /etc/openwrt_release
echo "GUEST $DISTRIB_DESCRIPTION $DISTRIB_TARGET"
test "$DISTRIB_RELEASE" = 24.10.5
echo "GATE-BOOT $(cat /proc/sys/kernel/random/boot_id)"
if [ -f /gate/reboot ]; then
    test ! -f /gate.tgz
    test ! -e /opt/gate/core
    test ! -e /etc/steer/lists/catalog/drop.lst
    test ! -e /tmp/admin
    sha256sum -c /gate/sums
    test "$(ls -ln /etc/steer/spec.json | awk '{print $1,$3,$4}')" = "-rw------- 0 0"
    test "$(ls -ln /usr/lib/steer/plugins/proxy/bin/proxy | awk '{print $1,$3,$4}')" = "-r-x------ 0 0"
    opkg install /gate/old.ipk
    steer spec convert --json --spec /etc/steer/spec.json >/gate/after
    test "$(sha256sum /gate/before | cut -d" " -f1)" = "$(sha256sum /gate/after | cut -d" " -f1)"
    echo GATE-FIRMWARE-PASS
    trap - EXIT
    sync
    poweroff -f
    exit 0
fi
tar xzf /gate.tgz
opkg install /gate/old.ipk
mkdir -p /etc/steer/lists/custom /etc/steer/plugins /etc/steer/lists/catalog
echo '{"version":2,"outputs":{"deny":{"kind":"block"}},"rules":[{"name":"stop","to":"all","out":"deny"}]}' >/etc/steer/spec.json
echo 'example.test' >/etc/steer/lists/custom/keep.lst
echo '{"schema":1,"plugins":{}}' >/etc/steer/plugins/state.json
echo cache >/etc/steer/lists/catalog/drop.lst
mkdir -p /etc/steer/subs/edge /etc/steer/awg /etc/steer/xsteer /etc/steer/warp
for item in select sub.txt sub.userinfo subs/edge/sub.txt awg/profile.conf xsteer/peer warp/state.json; do
    echo "fixture" >"/etc/steer/$item"
done
find /etc/steer /usr/lib/steer/plugins -type f | grep -v '/catalog/' | sort | xargs sha256sum >/gate/sums
test "$(wc -l </gate/sums)" = 13
steer spec convert --json --spec /etc/steer/spec.json >/gate/before
echo SCHEMA-BEGIN
SPLIFY2_NO_EXT=1 /usr/libexec/rpcd/splify2 list
echo SCHEMA-END
/etc/init.d/rpcd restart
sleep 3
ubus -v list splify2 >/tmp/names
while read -r name; do grep -q "\"$name\"" /tmp/names || { echo "missing $name"; exit 1; }; done </gate/names
echo GATE-RPCD
ubus call splify2 prefs_set '{"ui_lang":"ru"}' | grep -q '"ok": true'
ubus call splify2 prefs_get | grep -q '"ui_lang": "ru"'
ubus call splify2 ui_set '{"state":"wizard-test"}' | grep -q '"ok": true'
ubus call splify2 ui_get | grep -q wizard-test
ubus call splify2 paths | grep -q /etc/steer
ubus call splify2 leases | grep -q leases
ubus call splify2 i18n_get '{"lang":"ru"}' | grep -q dicts
echo GATE-PREFS
for method in spec_get spec_yaml spec_schema dev_stats devices client_nets net_info; do
    ubus -t 25 call splify2 "$method" '{}' >/tmp/reply
    case "$method" in
        spec_get) grep -q '"version": 2' /tmp/reply; grep -q '"deny"' /tmp/reply;;
        spec_yaml) grep -q '"yaml": "version: 2' /tmp/reply;;
        spec_schema) grep -q '"source": "core"' /tmp/reply; grep -q '"schema"' /tmp/reply;;
        dev_stats) grep -Fq '"devices": {' /tmp/reply;;
        devices) grep -Fq '"devices": [' /tmp/reply;;
        client_nets) grep -Fq '"nets": [' /tmp/reply;;
        net_info) grep -q '"active_clients": 0' /tmp/reply;;
    esac
    echo "GATE-UBUS $method"
done
for method in engine_state sub_list sub_info steer_modules; do
    echo "GATE-CALL $method"
    printf '{}\n' | SPLIFY2_NO_EXT=1 /usr/libexec/rpcd/splify2 call "$method" >/tmp/reply
    case "$method" in
        engine_state) grep -q '"instances"' /tmp/reply; grep -q '"log"' /tmp/reply;;
        sub_list) grep -q '"subs"' /tmp/reply; grep -q '"name": "main"' /tmp/reply;;
        sub_info) grep -q '"present": true' /tmp/reply; grep -q '"bytes": 8' /tmp/reply;;
        steer_modules) grep -q '"name": "proxy", "installed": true' /tmp/reply;;
    esac
done
opkg install /gate/new.ipk
test -x /opt/gate/core
sha256sum -c /gate/sums
cat >/tmp/config <<'DOC'
{"version":3,"plugin_remotes":{"linked":{"url":"https://github.com/splify2/steer-protocols","trust":"steer-linked-prototype-v1"}},"plugins":{"proxy":{"remote":"linked","package":"steer-protocols","version":"0.0.0"}},"inbounds":{"local":{"plugin":"socks:proxy","flow":["stream"],"options":{},"listen":{"address":"127.0.0.1","port":19880}}},"outbounds":{"deny":{"type":"block"}},"routing":{"default":"deny","rules":[]}}
DOC
head -c 32 /dev/urandom | hexdump -v -e '1/1 "%02x"' >/tmp/admin
chmod 700 /gate
/opt/gate/ld --library-path /opt/gate /opt/gate/core --config /tmp/config --control /gate/core.sock &
core=$!
/opt/gate/ld --library-path /opt/gate /opt/gate/ui --port 19881 --assets /opt/gate/assets --admin-file /tmp/admin --core-control /gate/core.sock &
ui=$!
sleep 3
kill -0 "$core"
test -S /gate/core.sock
for item in index.html app.js app.css config-model.js; do
    url="$item"
    [ "$item" != index.html ] || url=""
    wget -T 10 -O /tmp/item "http://127.0.0.1:19881/$url"
    test "$(sha256sum /tmp/item | cut -d" " -f1)" = "$(sha256sum "/opt/gate/assets/$item" | cut -d" " -f1)"
    echo "GATE-ASSET $item"
done
for pid in "$core" "$ui"; do grep -E '^Vm(RSS|HWM)' "/proc/$pid/status"; done
kill "$core" "$ui"
wait "$core"
wait "$ui"
echo GATE-UI
sysupgrade -b /tmp/keep.tgz
tar tzf /tmp/keep.tgz >/tmp/contents
if grep -E 'drop.lst|tmp/admin|opt/gate/' /tmp/contents; then exit 1; fi
echo 'changed' >/etc/steer/spec.json
rm /etc/steer/lists/custom/keep.lst /etc/steer/plugins/state.json
sysupgrade -r /tmp/keep.tgz
sha256sum -c /gate/sums
test "$(ls -ln /etc/steer/spec.json | awk '{print $1,$3,$4}')" = "-rw------- 0 0"
echo GATE-RESTORE
opkg remove steer-gate
test ! -e /opt/gate/core
sha256sum -c /gate/sums
opkg install /gate/old.ipk
steer spec convert --json --spec /etc/steer/spec.json >/gate/after
test "$(sha256sum /gate/before | cut -d" " -f1)" = "$(sha256sum /gate/after | cut -d" " -f1)"
opkg remove steer-gate
test ! -e /usr/sbin/steer
sha256sum -c /gate/sums
echo GATE-PASS
opkg install /gate/new.ipk
# Keep only test instruments explicitly. Steer configuration comes from keep.d.
touch /gate/reboot
printf '%s\n' /etc/rc.local /gate/reboot /gate/before /gate/old.ipk /gate/sums >>/etc/sysupgrade.conf
cp /gate.img.gz /tmp/firmware.img.gz
sysupgrade -T /tmp/firmware.img.gz
echo GATE-FLASH
trap - EXIT
sync
exec sysupgrade -v /tmp/firmware.img.gz
