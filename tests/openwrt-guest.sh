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
if [ ! -f /gate/reboot ]; then tar xzf /gate.tgz; fi
case "$(cat /gate/format)" in
    yaml) spec=/etc/steer/spec.yaml; other=/etc/steer/spec.json;;
    json) spec=/etc/steer/spec.json; other=/etc/steer/spec.yaml;;
    *) exit 1;;
esac
test ! -e "$other"
echo "GATE-SPEC $spec"
if [ -f /gate/reboot ]; then
    test ! -f /gate.tgz
    test ! -e /opt/gate/core
    test ! -e /etc/steer/lists/catalog/drop.lst
    test ! -e /tmp/admin
    sha256sum -c /gate/sums
    test "$(ls -ln "$spec" | awk '{print $1,$3,$4}')" = "-rw------- 0 0"
    test "$(ls -ln /usr/lib/steer/plugins/proxy/bin/proxy | awk '{print $1,$3,$4}')" = "-r-x------ 0 0"
    opkg install /gate/old.ipk
    steer spec convert --json --spec "$spec" >/gate/after
    test "$(sha256sum /gate/before | cut -d" " -f1)" = "$(sha256sum /gate/after | cut -d" " -f1)"
    sha256sum -c /gate/settings-sums
    for path in /etc/steer/plugins/conf/*/settings.json; do
        test "$(ls -ln "$path" | awk '{print $1,$3,$4}')" = "-rw------- 0 0"
    done
    echo GATE-SETTINGS-RESTORED
    echo GATE-FIRMWARE-PASS
    trap - EXIT
    sync
    poweroff -f
    exit 0
fi
opkg install /gate/old.ipk
mkdir -p /etc/steer/lists/custom /etc/steer/plugins /etc/steer/lists/catalog
if [ "$spec" = /etc/steer/spec.yaml ]; then
    cat >"$spec" <<'YAML'
version: 2
outputs:
  deny: {kind: block}
rules:
  - {name: stop, to: all, out: deny}
YAML
else
    echo '{"version":2,"outputs":{"deny":{"kind":"block"}},"rules":[{"name":"stop","to":"all","out":"deny"}]}' >"$spec"
fi
echo 'example.test' >/etc/steer/lists/custom/keep.lst
echo '{"schema":1,"plugins":{}}' >/etc/steer/plugins/state.json
echo cache >/etc/steer/lists/catalog/drop.lst
mkdir -p /etc/steer/subs/edge /etc/steer/awg /etc/steer/xsteer /etc/steer/warp
for item in select sub.txt sub.userinfo subs/edge/sub.txt awg/profile.conf xsteer/peer warp/state.json; do
    echo "fixture" >"/etc/steer/$item"
done
sha256sum /etc/steer/plugins/conf/*/settings.json >/gate/settings-sums
test "$(wc -l </gate/settings-sums)" = 7
find /etc/steer /usr/lib/steer/plugins -type f | grep -v '/catalog/' | grep -v '/settings.json$' | sort | xargs sha256sum >/gate/sums
test "$(wc -l </gate/sums)" = 13
steer spec convert --json --spec "$spec" >/gate/before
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
test -x /etc/init.d/steer
/etc/init.d/steer start
read_service() {
    ubus call service list '{"name":"steer"}' >/tmp/service
    core=$(jsonfilter -i /tmp/service -e '@.steer.instances.core.pid')
    ui=$(jsonfilter -i /tmp/service -e '@.steer.instances.ui.pid')
    test "$core" -gt 1 && test "$ui" -gt 1 && test "$core" != "$ui" || exit 1
    kill -0 "$core"
    kill -0 "$ui"
    test -S /gate/core.sock
}
sleep 3
read_service
echo GATE-PROCD-START
sh /gate/native.sh
cp "$spec" "$other"
if sh /gate/native.sh >/tmp/ambiguous 2>&1; then exit 1; fi
grep -q '^FAIL OpenWrt spec$' /tmp/ambiguous
rm "$other"
echo GATE-AMBIGUOUS-REJECTED
ubus -t 25 call splify2 engine_state '{}' >/tmp/engine
test "$(jsonfilter -i /tmp/engine -e '@.instances.core.pid')" = "$core"
test "$(jsonfilter -i /tmp/engine -e '@.instances.ui.pid')" = "$ui"
original_core=$core
original_ui=$ui
kill -TERM "$ui"
sleep 4
read_service
test "$core" = "$original_core"
test "$ui" != "$original_ui"
echo GATE-PROCD-RESTART
original_ui=$ui
kill -TERM "$core"
sleep 4
read_service
test "$core" != "$original_core"
test "$ui" = "$original_ui"
echo GATE-CORE-RESTART
for item in index.html app.js app.css config-model.js; do
    url="$item"
    [ "$item" != index.html ] || url=""
    wget -T 10 -O /tmp/item "http://127.0.0.1:19881/$url"
    test "$(sha256sum /tmp/item | cut -d" " -f1)" = "$(sha256sum "/opt/gate/assets/$item" | cut -d" " -f1)"
    echo "GATE-ASSET $item"
done
# All state changes below are in the private guest, with no NIC or device access.
post_ui() {
    body="$2"
    {
        printf 'POST /api/v1/%s HTTP/1.1\r\nHost: 127.0.0.1:19881\r\nOrigin: http://127.0.0.1:19881\r\n' "$1"
        if [ "$1" = login ]; then
            printf 'Authorization: Bearer %s\r\n' "$(cat /tmp/admin)"
        else
            printf 'Cookie: %s\r\nX-Steer-CSRF: %s\r\n' "$cookie" "$csrf"
        fi
        printf 'Content-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "${#body}" "$body"
    } | nc 127.0.0.1 19881 > /tmp/response
    grep -q '^HTTP/1.1 200 ' /tmp/response || { echo "GATE-ERROR $1"; head -n 1 /tmp/response; exit 1; }
    tr -d '\r' </tmp/response | sed '1,/^$/d' >/tmp/rpc-body
}
post_ui login '{}'
cookie=$(sed -n 's/^Set-Cookie: \([^;]*\);.*/\1/p' /tmp/response)
csrf=$(sed -n 's/^X-Steer-CSRF: \([0-9a-f]*\).*/\1/p' /tmp/response)
test -n "$cookie" && test "${#csrf}" = 64
for method in paths xsteer_state awg_list steer_modules recheck_info engine spec_schema; do
    echo "GATE-ADAPTER $method"
    post_ui "splify2/$method" '{"args":{}}'
    case "$method" in
        paths) grep -q '"spec_dir"' /tmp/rpc-body;;
        xsteer_state|awg_list) grep -q '"tunnels"' /tmp/rpc-body;;
        steer_modules) grep -q '"proxy"' /tmp/rpc-body;;
        recheck_info) grep -q '"resources"' /tmp/rpc-body;;
        engine) grep -q '"present"' /tmp/rpc-body;;
        spec_schema) grep -q '"schema"' /tmp/rpc-body;;
    esac
done
echo GATE-ADAPTER sub_set
post_ui splify2/sub_set '{"args":{"name":"temp","title":"fixture","links":"socks://127.0.0.1:1080"},"confirm":"sub_set"}'
grep -q '127.0.0.1:1080' /etc/steer/subs/temp.txt
echo GATE-ADAPTER sub_del
post_ui splify2/sub_del '{"args":{"name":"temp"},"confirm":"sub_del"}'
test ! -f /etc/steer/subs/temp.txt
# No optional plugins are installed. Check the old host's refusals, too.
# Invalid names and plan-only purge keep jobs, keys and packages untouched.
while read -r method; do
    args='{}'
    case "$method" in
        paths|xsteer_state|awg_list|steer_modules|recheck_info|engine|spec_schema|sub_set|sub_del) continue;;
        plugin_call) args='{"id":"lists-catalog","method":"local_lists","params":{}}';;
        plugin_*) args='{"id":"bad id"}';;
        purge) args='{"plan":true}';;
        recheck_set) args='{"interface":"invalid name"}';;
        steer_install|splify2_install) args='{"version":"invalid"}';;
        steer_module_add|steer_module_del) args='{"module":"invalid"}';;
    esac
    case "$method" in
        lists|allow_domains|sub_quota|xsteer_link|lists_source|fetch_mode|hysteria2_nodes|proxy_nodes|plugin_job|plugin_settings_get)
            payload="{\"args\":$args}";;
        *) payload="{\"args\":$args,\"confirm\":\"$method\"}";;
    esac
    echo "GATE-ADAPTER $method"
    post_ui "splify2/$method" "$payload"
    case "$method" in
        spec_heal) grep -q '"healed"' /tmp/rpc-body;;
        *) grep -Eq '"ok":[[:space:]]*false' /tmp/rpc-body || { echo "unexpected result for $method"; exit 1; };;
    esac
done </gate/grants
sha256sum -c /gate/sums
echo GATE-ADAPTER-PASS
# Replay local methods with real plugin code from the same commit, in the
# disposable guest only. Simulate the installed state without running an updater.
cp /etc/steer/plugins/state.json /tmp/empty-state
mv /gate/plugins/lists-catalog /gate/plugins/subscriptions /usr/lib/steer/plugins/
echo '{"schema":1,"plugins":{"lists-catalog":{"state":"enabled","repo":"splify2"},"subscriptions":{"state":"enabled","repo":"splify2"}}}' >/etc/steer/plugins/state.json
rm -f /var/run/splify2/ext.reg
# As during rpcd registration, build the alias registry before the first call.
/usr/libexec/rpcd/splify2 list >/tmp/registered
test -s /var/run/splify2/ext.reg
plugin_ui() {
    echo "GATE-PLUGIN $1"
    post_ui "splify2/$1" "$2"
    case "$1" in
        plugin_call|fetch_mode) ! grep -q '"error"' /tmp/rpc-body || exit 1;;
        *) grep -Eq '"ok":[[:space:]]*true' /tmp/rpc-body || { head -c 260 /tmp/rpc-body; exit 1; };;
    esac
    grep -q "$3" /tmp/rpc-body || { head -c 260 /tmp/rpc-body; exit 1; }
}
post_ui splify2/plugin_settings_get '{"args":{"id":"lists-catalog"}}'
test "$(jsonfilter -i /tmp/rpc-body -e '@.values.list_shrink_factor')" = 6
post_ui splify2/plugin_settings_get '{"args":{"id":"subscriptions"}}'
test "$(jsonfilter -i /tmp/rpc-body -e '@.values.quota_interval')" = 0
cp /etc/steer/plugins/conf/lists-catalog/settings.json /tmp/old-settings
plugin_ui plugin_settings_set '{"args":{"id":"lists-catalog","values":{"list_shrink_factor":7}},"confirm":"plugin_settings_set"}' lists-catalog
plugin_ui plugin_settings_get '{"args":{"id":"lists-catalog"}}' list_shrink_factor
test "$(jsonfilter -i /tmp/rpc-body -e '@.values.list_shrink_factor')" = 7
plugin_ui plugin_call '{"args":{"id":"lists-catalog","method":"local_lists","params":{}},"confirm":"plugin_call"}' keep.lst
catalog=/etc/steer/plugins/conf/lists-catalog/manifest.json
echo '{"ok":true,"lists":[{"id":"fixture-catalog"}]}' >"$catalog"
plugin_ui lists '{"args":{}}' fixture-catalog
test "$(jsonfilter -i /tmp/rpc-body -e '@.lists[0].id')" = fixture-catalog
plugin_ui allow_domains '{"args":{}}' tag_default
test -n "$(jsonfilter -i /tmp/rpc-body -e '@.services[0].id')"
# A partial upload must not publish the list. Compare both completed files.
first=$(cut -c1-128 /gate/sample.b64)
last=$(cut -c129- /gate/sample.b64)
post_ui splify2/list_srs_put "{\"args\":{\"name\":\"sample\",\"data\":\"$first\",\"final\":false},\"confirm\":\"list_srs_put\"}"
test "$(jsonfilter -i /tmp/rpc-body -e '@.ok')" = true
test ! -e /etc/steer/lists/custom/sample.lst
test ! -e /etc/steer/lists/custom/domains/sample.lst
plugin_ui list_srs_put "{\"args\":{\"name\":\"sample\",\"data\":\"$last\",\"append\":true,\"final\":true,\"filename\":\"sample.srs\"},\"confirm\":\"list_srs_put\"}" prefixes
for kind in pfx dom; do
    file=/etc/steer/lists/custom/sample.lst
    [ "$kind" = pfx ] || file=/etc/steer/lists/custom/domains/sample.lst
    test "$(sha256sum "$file" | cut -d' ' -f1)" = "$(sha256sum /gate/sample.$kind | cut -d' ' -f1)"
done
plugin_ui lists_source_set '{"args":{"url":"https://catalog.test/lists.json"},"confirm":"lists_source_set"}' catalog.test
plugin_ui lists_source '{"args":{}}' catalog.test
plugin_ui fetch_mode_set '{"args":{"mode":"off"},"confirm":"fetch_mode_set"}' off
plugin_ui fetch_mode '{"args":{}}' off
plugin_ui sub_set '{"args":{"name":"temp","title":"fixture","links":"socks://127.0.0.1:1080"},"confirm":"sub_set"}' temp
plugin_ui sub_rename '{"args":{"name":"temp","title":"renamed"},"confirm":"sub_rename"}' renamed
plugin_ui sub_auto '{"args":{"name":"temp","minutes":0},"confirm":"sub_auto"}' '"auto"'
test "$(jsonfilter -i /tmp/rpc-body -e '@.auto')" = 0
plugin_ui sub_del '{"args":{"name":"temp"},"confirm":"sub_del"}' ok
cp /tmp/old-settings /etc/steer/plugins/conf/lists-catalog/settings.json
sha256sum -c /gate/settings-sums
echo GATE-SETTINGS
mv /usr/lib/steer/plugins/lists-catalog /usr/lib/steer/plugins/subscriptions /gate/plugins/
mv /tmp/empty-state /etc/steer/plugins/state.json
sha256sum -c /gate/sums
echo GATE-PLUGINS-PASS
# A replacement UI must not accept the previous process's session.
original_ui=$ui
original_core=$core
kill -KILL "$ui"
sleep 5
read_service
test "$core" = "$original_core"
test "$ui" != "$original_ui"
printf 'GET /api/v1/config HTTP/1.1\r\nHost: 127.0.0.1:19881\r\nCookie: %s\r\nConnection: close\r\n\r\n' "$cookie" |
    nc 127.0.0.1 19881 >/tmp/expired
grep -q '^HTTP/1.1 401 ' /tmp/expired
post_ui login '{}'
echo GATE-SESSION-REVOKED
for pid in "$core" "$ui"; do grep -E '^Vm(RSS|HWM)' "/proc/$pid/status"; done
/etc/init.d/steer stop
sleep 3
test ! -e "/proc/$core" && test ! -e "/proc/$ui" || exit 1
echo GATE-PROCD-PASS
echo GATE-UI
sysupgrade -b /tmp/keep.tgz
tar tzf /tmp/keep.tgz >/tmp/contents
if grep -E 'drop.lst|tmp/admin|opt/gate/' /tmp/contents; then exit 1; fi
echo 'changed' >"$spec"
rm /etc/steer/lists/custom/keep.lst /etc/steer/plugins/state.json
sysupgrade -r /tmp/keep.tgz
sha256sum -c /gate/sums
test "$(ls -ln "$spec" | awk '{print $1,$3,$4}')" = "-rw------- 0 0"
echo GATE-RESTORE
opkg remove steer-core
test ! -e /opt/gate/core
test ! -e /etc/init.d/steer
echo GATE-INIT-REMOVED
sha256sum -c /gate/sums
opkg install /gate/old.ipk
steer spec convert --json --spec "$spec" >/gate/after
test "$(sha256sum /gate/before | cut -d" " -f1)" = "$(sha256sum /gate/after | cut -d" " -f1)"
opkg remove steer-core
test ! -e /usr/sbin/steer
sha256sum -c /gate/sums
echo GATE-PASS
opkg install /gate/new.ipk
# Keep only test instruments explicitly. Steer configuration comes from keep.d.
touch /gate/reboot
printf '%s\n' /etc/rc.local /gate/reboot /gate/format /gate/before /gate/old.ipk /gate/sums /gate/settings-sums >>/etc/sysupgrade.conf
cp /gate.img.gz /tmp/firmware.img.gz
sysupgrade -T /tmp/firmware.img.gz
echo GATE-FLASH
trap - EXIT
sync
exec sysupgrade -v /tmp/firmware.img.gz
