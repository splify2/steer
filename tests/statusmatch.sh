#!/bin/sh
# Верхний уровень `steer status`: то, по чему управляющий слой узнаёт ПОКОЛЕНИЕ движка,
# прежде чем писать в спеку поле, которого движок постарше не поймёт.
#
# Почему это отдельный стенд, а не строка в climatch.sh. Там проверяется РАЗБОР аргументов —
# что вызов splify2 не отвергнут; здесь — СОДЕРЖИМОЕ ответа, и ломается оно иначе: ответ
# приходит, разбирается, просто в нём нет признака. Тогда интерфейс считает движок старым и
# запирает возможности, которые есть, — или, что дороже, считает новым и пишет в спеку поле,
# которое будет пропущено молча (трафик через узел, которого никто не выбирал).
#
# Бинарник — build/diagsim (тот же довод, что в diagmatch.sh); вид vless — из манифеста плагина.
set -u
BIN="${DIAG:-./build/diagsim}"
[ -x "$BIN" ] || { echo "not built: $BIN (make test)"; exit 2; }
# Счётчики каналов и признаки фаервола status берёт у ядра по netlink, а не у nft: в пространстве
# хоста он увидел бы чужие таблицы. Поэтому — своё сетевое пространство (с root), пустое; без root
# ядро на вопросы не отвечает, и ответ тот же, что в пустом пространстве.
if [ "${STATUSMATCH_INNER:-}" != 1 ] && [ "$(id -u)" = 0 ] && unshare -n true 2>/dev/null; then
    STATUSMATCH_INNER=1 exec unshare -n sh "$0" "$@"
fi

pass=0 fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/state"
# Вид vless — из манифеста плагина vless (каталог плагинов стенда, tests/plugroot.sh).
sh tests/plugroot.sh "$tmp/plugins" "$(dirname "$BIN")" || { echo "statusmatch: каталог плагинов не собран"; exit 2; }
STEER_PLUGINS_ROOT="$tmp/plugins"; STEER_PLUGINS_ETC="$tmp/plugetc"; export STEER_PLUGINS_ROOT STEER_PLUGINS_ETC

check() {
    if [ "$2" = "$3" ]; then pass=$((pass + 1)); else
        fail=$((fail + 1))
        printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}

# Таблицы движка в ядре нет: счётчики каналов при этом не читаются, а верхний уровень ответа от
# них не зависит вовсе — ровно то, что здесь проверяется.

cat > "$tmp/spec.json" <<EOF
{
  "schema": 1,
  "lan_devices": ["tailscale0", "zt7bcxxxxx"],
  "outputs": {
    "loc": { "kind": "vless", "sub_file": "$tmp/sub.txt", "device": "lo" },
    "pool": { "kind": "interface", "devices": ["nodev0", "lo"], "on_fail": "drop" },
    "direct": { "kind": "direct" }
  },
  "channels": []
}
EOF

out="$($BIN status --spec "$tmp/spec.json" --state-dir "$tmp/state" 2>/dev/null)"

# ---- признак поколения ------------------------------------------------------
# Перечень умений печатается ВСЕГДА и верхним уровнем — то есть виден на роутере, где нет ни
# одного выхода kind=vless. До 1.3.0 признаком служило поле `nodes` у такого выхода, и там,
# где выхода подписки нет (xsteer плюс wireguard), узнать поколение было нечем — а именно там
# смешанный пул нужнее всего, и именно там старый движок молча уводит канал в blackhole.
check "перечень умений напечатан" "1" \
      "$(printf '%s' "$out" | grep -c '"features":\[')"
for f in lan_devices nodes pool active_device groups balance_by node_only node_only_name node_names group_only node_geo lat_score active_nodes block spec_json pool_latency dns_groups dns_other dns_fragment dns_h3; do
    check "умение $f названо" "1" "$(printf '%s' "$out" | grep -c "\"$f\"")"
done
# schema остаётся единицей: перечень умений — не новая версия контракта, а рассказ о том, что
# внутри одной и той же. Сдвинуть здесь число значило бы, что всякий установленный
# управляющий слой немедленно объявит движок неподдерживаемым.
check "schema не тронута" "1" \
      "$(printf '%s' "$out" | sed -n 's/^{"schema":\([0-9]*\).*/\1/p')"

# ---- перечень устройств ------------------------------------------------------
# Устройства здесь нарочно отсутствующие: status рассказывает о ПРИМЕНЁННОМ, а не о том, что
# сейчас поднято, — присутствие проверяет diag. Заодно `lo` остаётся свободным под устройство
# выхода: выход в устройство из lan_devices — петля, и спека с ним отвергается загрузкой.
check "lan_devices отданы списком" "1" \
      "$(printf '%s' "$out" | grep -c '"lan_devices":\["tailscale0","zt7bcxxxxx"\]')"

# ---- выход вида плагина: плагин и его состояние ----------------------------------
# Ключи вида (nodes и прочие) ядро не печатает: оно их не знает, их знает плагин (поколение ядра —
# по перечню умений выше). Выход называет плагин и версию, а файл состояния помощника
# (<state>/plugin/<id>/<выход>.status.json) идёт полем plugin.state и прежним полем протокола.
check "выход вида плагина называет плагин" "1" \
      "$(printf '%s' "$out" | grep -c '"loc":{"kind":"vless".*"plugin":{"id":"vless","version":"[^"]*"}')"
mkdir -p "$tmp/state/plugin/vless"
printf '{"pid":%d,"active":[{"n":2,"name":"nl-2"}],"want":1}\n' "$$" > "$tmp/state/plugin/vless/loc.status.json"
outp="$($BIN status --spec "$tmp/spec.json" --state-dir "$tmp/state" 2>/dev/null)"
check "  состояние помощника — полем plugin.state" "1" \
      "$(printf '%s' "$outp" | grep -c '"state":{"pid":[0-9]*,"active":\[{"n":2,"name":"nl-2"}\],"want":1}}')"
check "  и прежним полем протокола (vless)" "1" \
      "$(printf '%s' "$outp" | grep -c '}},"vless":{"pid":[0-9]*,"active":\[{"n":2,"name":"nl-2"}\],"want":1}')"
printf '{"pid":%d,"exits":[{"node":"первый","ip":"203.0.113.1","cc":"DE","at":77},{"node":"другой","ip":"2001:db8::8","cc":"NL","at":78}]}\n' "$$" > "$tmp/state/plugin/vless/loc.status.json"
outp="$("$BIN" status --spec "$tmp/spec.json" --state-dir "$tmp/state")"
check "общий status: оба узла, адрес не из endpoint, время из наблюдения" '203.0.113.1 DE 77 2 2001:db8::8' \
    "$(printf '%s' "$outp" | python3 -c 'import json,sys; o=json.load(sys.stdin)["outputs"]["loc"]; print(o["exit_ip"],o["exit_cc"],o["exit_at"],len(o["exits"]),o["exits"][1]["ip"])')"
# У вложенной группы адрес берётся у выбранного листа; у warp — у члена, не из endpoint.
cat > "$tmp/nested.yaml" <<EOF
version: 2
outputs:
  loc: {kind: tunnel, protocol: vless, subscription: ./sub.txt, device: lo}
  g: {kind: group, members: [loc]}
  outer: {kind: group, members: [g], only: DE}
  cf: {kind: warp, count: 2}
EOF
mkdir -p "$tmp/state/plugin/warpbox"
printf '{"pid":%d,"members":[{"out":"cf.1","ip":"192.0.2.1","geo":{"ip":"198.51.100.1","seen_country":"FR","observed_at":80}}]}\n' "$$" > "$tmp/state/plugin/warpbox/cf.status.json"
"${STEER:-./build/steer}" apply --dry-run --spec "$tmp/nested.yaml" --state-dir "$tmp/state" >/dev/null
check "подготовлена спека с вложенной группой и WARP" 0 "$?"
"$BIN" status --spec "$tmp/nested.yaml" --state-dir "$tmp/state" | python3 -c '
import sys,json
o=json.load(sys.stdin)["outputs"]
assert o["outer"]["exit_ip"] == o["loc"]["exit_ip"] == "203.0.113.1"
assert [(r["member"],r["node"]) for r in o["outer"]["exits"]] == [("g","первый"),("g","другой")]
assert o["cf.1"]["exits"] == [{"node":"cf.1","ip":"198.51.100.1","cc":"FR","at":80}]
assert o["outer"]["group"]["countries"]["sources"] == {"g":"exit"}
assert o["cf.2"]["exits"] == [] and "exit_ip" not in o["cf.2"]'
check "условия выбора IP группы и членов WARP" 0 "$?"
printf '{"pid":999999999,"active":[]}\n' > "$tmp/state/plugin/vless/loc.status.json"
outp="$($BIN status --spec "$tmp/spec.json" --state-dir "$tmp/state" 2>/dev/null)"
check "  файл мёртвого процесса не печатается" "0" "$(printf '%s' "$outp" | grep -c '"vless":{')"
rm -rf "$tmp/state/plugin"

# ---- устройство выхода: то, что несёт трафик СЕЙЧАС ---------------------------
# Сторож увёл пул на запасное устройство и записал это в active. Без чтения записи status
# отдавал первого кандидата — отсутствующий nodev0 с "up":false, то есть рисовал поломку на
# работающем выходе.
printf 'pool lo\n' > "$tmp/state/active"
outa="$($BIN status --spec "$tmp/spec.json" --state-dir "$tmp/state" 2>/dev/null)"
check "пул назван активным устройством" "1" \
      "$(printf '%s' "$outa" | grep -c '"pool":{"kind":"interface","device":"lo","up":true')"
check "список кандидатов при этом прежний" "1" \
      "$(printf '%s' "$outa" | grep -c '"devices":\["nodev0","lo"\]')"

# ---- снимок состояния и --fast ------------------------------------------------
# ЗАЧЕМ ЭТО ПРОВЕРЯТЬ СТЕНДОМ. `--fast` отдаёт то, что движок ЗАПОМНИЛ, и ошибка здесь
# молчаливая по построению: ответ приходит, разбирается, выглядит правдоподобно — и
# описывает прошлое. Признаки, по которым спрашивающий отличает память от измерения
# (`cached` и `at`), поэтому и есть единственная защита, и её отсутствие ничем больше не
# видно.
snap="$tmp/state/status.json"

check "полный вызов запомнил ответ" "1" "$([ -s "$snap" ] && echo 1 || echo 0)"
# Признака памяти у живого ответа нет: он там значил бы «это не измерение», то есть ровно
# наоборот. Проверяется отсутствие, а не значение false — поля нет вовсе.
check "живой ответ не помечен памятью" "0" \
      "$(printf '%s' "$outa" | grep -c '"cached"')"
check "время сборки названо" "1" \
      "$(printf '%s' "$outa" | grep -c '^{"schema":1,"at":[0-9]\{9,\}')"
check "умение названо в перечне" "1" \
      "$(printf '%s' "$outa" | grep -c '"status_cache"')"

fast="$($BIN status --spec "$tmp/spec.json" --state-dir "$tmp/state" --fast 2>/dev/null)"
check "запомненный ответ помечен памятью" "1" \
      "$(printf '%s' "$fast" | grep -c ',"cached":true}$')"
# Тело — ДОСЛОВНО то же: `--fast` не пересобирает ответ, он его отдаёт. Сравнение строкой,
# а не по полям, потому что проверяется именно это свойство.
check "тело запомненного ответа дословно совпадает" "$outa" \
      "$(printf '%s' "$fast" | sed 's/,"cached":true}$/}/')"

# Спека при --fast не читается вовсе: смысл ключа в том, чтобы не делать работу. Значит и
# негодная спека ему не мешает — он отвечает тем, что было применено, пока она была годной.
# Проверяется подменой спеки на мусор, а не её удалением: отсутствующий файл движок мог бы
# пропустить и по другой причине.
printf 'не json\n' > "$tmp/broken.json"
fastb="$($BIN status --spec "$tmp/broken.json" --state-dir "$tmp/state" --fast 2>/dev/null)"
check "негодная спека --fast не мешает" "$fast" "$fastb"

# Обрубок снимка (оборванная запись, чужой файл) НЕ отдаётся: половина JSON, выданная за
# ответ движка, — это разбор, падающий у спрашивающего далеко от причины. Вместо этого
# считается всё честно, то есть ключ пустотой не отвечает никогда.
printf '{"schema":1,"at' > "$snap"
fastt="$($BIN status --spec "$tmp/spec.json" --state-dir "$tmp/state" --fast 2>/dev/null)"
check "обрубок снимка не отдаётся" "0" \
      "$(printf '%s' "$fastt" | grep -c '"cached"')"
check "вместо обрубка посчитан честный ответ" "1" \
      "$(printf '%s' "$fastt" | grep -c '"outputs":{"loc"')"
check "обрубок при этом заменён свежим снимком" "0" \
      "$(grep -c '^{"schema":1,"at$' "$snap")"

# Снимка нет вовсе — то же самое: считаем всё.
rm -f "$snap"
fastn="$($BIN status --spec "$tmp/spec.json" --state-dir "$tmp/state" --fast 2>/dev/null)"
check "без снимка --fast считает сам" "1" \
      "$(printf '%s' "$fastn" | grep -c '"outputs":{"loc"')"
check "и снимок после этого появился" "1" "$([ -s "$snap" ] && echo 1 || echo 0)"

# Снимок написать НЕЧЕМ, а ответ обязан прийти: снимок это ускорение, и терять из-за него
# сам ответ было бы обменом наоборот.
#
# Каталог берётся под /proc, а не через chmod: стенды здесь гоняются и от root, а ему права
# каталога не мешают — проверка через chmod была бы зелёной, ничего не проверяя. Под /proc
# mkdir отказывает всем.
fastro="$($BIN status --spec "$tmp/spec.json" --state-dir /proc/steer-statusmatch 2>/dev/null)"
check "неписуемый снимок не отменяет ответ" "1" \
      "$(printf '%s' "$fastro" | grep -c '"outputs":{"loc"')"
check "и памятью такой ответ не помечен" "0" \
      "$(printf '%s' "$fastro" | grep -c '"cached"')"

# Один снимок помощника даёт сведения и для status, и для diag.
mkdir -p "$tmp/state/plugin/xsteer"
cat > "$tmp/xs.json" <<EOF_SPEC
{"schema":1,"outputs":{"xm":{"kind":"xsteer","conf":"$tmp/xm.conf","device":"xs-home","on_fail":"direct"}},"channels":[]}
EOF_SPEC
printf '%s\n' '{"schema":1,"protocol":2,"node":"0123456789ab","token_label":"Ноутбук","device_until":1893456000}' > "$tmp/state/plugin/xsteer/xm.status.json"
xs="$($BIN status --spec "$tmp/xs.json" --state-dir "$tmp/state" 2>/dev/null)"
check "status передаёт сроки сертификата устройства" "1" "$(printf '%s' "$xs" | grep -c '"device_until":1893456000')"
report="$($BIN diag --spec "$tmp/xs.json" --state-dir "$tmp/state" 2>/dev/null)"
check "diag показывает ноду и метку устройства" "1" "$(printf '%s' "$report" | grep -c 'device_certificate.*0123456789ab.*Ноутбук')"
check "diag показывает срок сертификата в UTC" "1" "$(printf '%s' "$report" | grep -c '01.01.2030 00:00 UTC')"

printf '%s\n' '{"schema":1,"protocol":2,"node":"aa.example.xst","node_id":"0123456789ab","token_label":"Ноутбук","device_until":1893456000}' > "$tmp/state/plugin/xsteer/xm.status.json"
report="$($BIN diag --spec "$tmp/xs.json" --state-dir "$tmp/state" 2>/dev/null)"
check "diag показывает имя ноды перед ID" "1" "$(printf '%s' "$report" | grep -c 'device_certificate.*aa.example.xst.*0123456789ab.*Ноутбук')"

printf '\n%d проверок пройдено' "$pass"
if [ "$fail" -gt 0 ]; then printf ', %d ПРОВАЛЕНО\n' "$fail"; exit 1; fi
printf '\nвсе проверки прошли\n'
