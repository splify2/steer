#!/bin/sh
# Диагностика (`steer diag`) на фикстурах: без роутера, в своих пространствах имён.
#
# Почему стенд шелловый, а не на C. diag — подкоманда, которая почти целиком состоит из вопросов
# к системе: таблица и наборы nf_tables, маршрут IPv6, живые процессы. Проверять её по функциям
# нечего, зато поставить ядру нужное состояние и посмотреть на JSON — ровно то, что делает
# человек, когда читает вывод diag на роутере.
#
# Раньше состояние подставлялось подменой nft, pgrep и ip в PATH. Теперь diag этих команд не
# запускает вовсе (ядро — по netlink, процессы — обходом /proc), поэтому стенд живёт в своём
# сетевом пространстве (набор правил и маршруты заводят настоящие nft и ip) и в своём
# пространстве PID со своим /proc (резолвер «запущен» ровно тогда, когда его запустил стенд).
# Нужны root, unshare и nft; без них стенд пропускается.
#
# Бинарник отдельный (build/diagsim): спека с `kind: vless` отвергается парсером базовой
# сборки, а именно VLESS-выход интересен диагностике — см. tests/vless-stub.c.
set -u
DIAG="${DIAG:-./build/diagsim}"
[ -x "$DIAG" ] || { echo "not built: $DIAG (make test)"; exit 2; }
if [ "${DIAGMATCH_INNER:-}" != 1 ]; then
    if [ "$(id -u)" = 0 ] && command -v nft >/dev/null 2>&1 &&
       unshare -n -p -f -m --mount-proc true 2>/dev/null; then
        DIAGMATCH_INNER=1 exec unshare -n -p -f -m --mount-proc sh "$0" "$@"
    fi
    echo "diagmatch: нет root, nft или своих пространств имён — пропущен"
    exit 0
fi
ip link set lo up
# Свой sysfs: diag смотрит устройства по /sys/class/net, а sysfs показывает сеть того
# пространства, в котором его смонтировали. Без перемонтирования стенд читал устройства ХОСТА —
# на машине с настоящим wg0 «выход в wg0» был у стенда живым, на машине без него — пропавшим.
mount -t sysfs sysfs /sys 2>/dev/null || echo "diagmatch: свой sysfs не смонтирован — устройства читаются с хоста"

pass=0 fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# Манифесты и схемы официальных плагинов; pkhooks исполняет только тестовые
# хуки, а не настоящие команды плагинов (в частности не vless-nodes).
sh tests/plugroot.sh "$tmp/plugins" "$(dirname "$DIAG")" || exit 2
STEER_PLUGINS_ROOT="$tmp/plugins" STEER_PLUGINS_ETC="$tmp/plugetc"
export STEER_PLUGINS_ROOT STEER_PLUGINS_ETC

check() {
    if [ "$2" = "$3" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
    fi
}

# ---- окружение: таблица движка в ядре своего пространства --------------------
# Таблица на месте, встречная цепочка тоже: так проверки 1-2 дают ok и не шумят в выводе, а
# интересующие нас проверки остаются единственными находками. Наборы каналов пусты. Резолвер не
# запущен и IPv6 наружу нет: обе проверки при этом молчат либо ругаются предсказуемо.
{ nft add table inet steer &&
  nft add set inet steer vpn_ip '{ type ipv4_addr; flags interval; }' &&
  nft add chain inet steer prerouting_mark &&
  nft add chain inet steer postrouting_down; } || { echo "diagmatch: nft не прошёл"; exit 1; }

# spec NAME KIND — конфигурация с одним адресным каналом в выход указанного вида.
#
# Локальная переменная называется outdef, а НЕ out. Раньше здесь было `out`, то есть то же
# имя, в котором ниже лежит отчёт diag: вызов `spec vless vless` затирал отчёт интерфейсного
# выхода куском JSON, и две проверки после него сравнивали пустоту с пустотой, а «у vless
# проверок больше» превращалось в «4 больше 0» — истинное при любом поведении движка.
spec() {
    if [ "$2" = "vless" ]; then
        outdef='"vpn": { "kind": "vless", "sub_file": "/etc/steer/sub.json", "on_fail": "drop" }'
    else
        outdef='"vpn": { "kind": "interface", "devices": ["wg0"], "on_fail": "drop" }'
    fi
    # Локальное устройство здесь `lo`, а не `br-lan`, и это не описка. diag проверяет
    # перечисленные устройства по /sys/class/net, и `br-lan` в окружении стенда не
    # существует — то есть КАЖДАЯ фикстура несла бы лишний warn, а две проверки ниже стоят
    # ровно на том, что счётчик warn остаётся нулём. `lo` есть везде, включая контейнер
    # сборки. Сама проверка «устройства нет» стоит отдельным блоком в конце файла.
    cat > "$tmp/$1.json" <<EOF
{
  "schema": 1,
  "lan_device": "lo",
  "from_default": ["192.168.1.0/24"],
  "outputs": { $outdef, "direct": { "kind": "direct" } },
  "channels": [
    { "name": "cloudflare", "match": { "prefixes_files": ["$tmp/cf.lst"] }, "out": "vpn" }
  ]
}
EOF
}
echo '104.16.0.0/13' > "$tmp/cf.lst"

# verdict ID < вывод diag — приговор проверки с данным id, пусто если проверки нет.
verdict() { sed -n "s/.*{\"id\":\"$1\",\"verdict\":\"\([a-z]*\)\".*/\1/p" | head -1; }
# count — сколько всего проверок в отчёте.
count() { tr ',' '\n' | grep -c '"id":'; }

# ---- отчёт вообще собирается ------------------------------------------------
spec iface interface
out="$($DIAG diag --spec "$tmp/iface.json" 2>/dev/null)"
check "отчёт начинается со schema" "1" "$(printf '%s' "$out" | sed -n 's/.*"schema":\([0-9]*\).*/\1/p')"
check "таблица найдена" "ok" "$(printf '%s' "$out" | verdict table)"
check "встречная цепочка найдена" "ok" "$(printf '%s' "$out" | verdict down_chain)"

# ---- UDP через VLESS: заметки БОЛЬШЕ НЕТ (I-026 снят) ------------------------
# Прежде здесь проверялось, что движок говорит «выход VLESS несёт только TCP». Туннель
# теперь несёт UDP командой VLESS 2 (QUIC, WireGuard, игры), и заметка убрана: сообщение о
# снятом ограничении хуже молчания — по нему уходят настраивать обход, которого не нужно.
#
# Проверка осталась, но с обратным ожиданием: пусто. Так поломка «заметку вернули вместе с
# копипастой» будет видна сразу.
spec vless vless
outv="$($DIAG diag --spec "$tmp/vless.json" 2>/dev/null)"
check "выход vless: про UDP молчим (UDP поддержан)" "" "$(printf '%s' "$outv" | verdict udp)"
check "выход interface: про UDP молчим" "" "$(printf '%s' "$out" | verdict udp)"

# ---- публичный резолвер внутри списка канала (I-030) ------------------------
# Категории издателя собираются по ASN целиком, поэтому 8.8.8.0/24 (Google Public DNS)
# лежит внутри «YouTube» и «Google», а 1.1.1.0/24 — внутри «Cloudflare». Уйдя в туннель
# VLESS, запросы к такому резолверу теперь ПРОХОДЯТ — но у UDP поток к узлу свой на каждую
# пару адрес-порт, а DNS берёт новый порт на каждый запрос: имя разрешается ценой отдельного
# рукопожатия с узлом. Поэтому заметка осталась, а приговор стал мягче.
echo '1.1.1.0/24' >> "$tmp/cf.lst"
outr="$($DIAG diag --spec "$tmp/vless.json" 2>/dev/null)"
check "резолвер в списке: сказано" "note" "$(printf '%s' "$outr" | verdict resolver)"
check "назван сам адрес" "1" \
      "$(printf '%s' "$outr" | grep -c '1\.1\.1\.0/24' || true)"
# Приговор note, а не warn: имена разрешаются, поломки нет — а warn на постоянном условии
# красит исправный роутер в жёлтый навсегда (та же причина, что у doh).
check "note не идёт в счётчик warn" "0" "$(printf '%s' "$outr" | sed -n 's/.*"warn":\([0-9]*\).*/\1/p')"

# Выход-устройство несёт UDP ядром, своих потоков к узлу там нет — говорить не о чем.
outri="$($DIAG diag --spec "$tmp/iface.json" 2>/dev/null)"
check "выход interface: про резолвер молчим" "" "$(printf '%s' "$outri" | verdict resolver)"

# С доменными правилами есть перенаправление DNS, и цену платят только клиенты вне
# from_default. Приговор тот же note, но текст другой — проверяем, что он про перенаправление.
echo 'example.com' > "$tmp/dom.lst"
sed 's#"prefixes_files": \["'"$tmp"'/cf.lst"\]#"prefixes_files": ["'"$tmp"'/cf.lst"], "domains_files": ["'"$tmp"'/dom.lst"]#' \
    "$tmp/vless.json" > "$tmp/vless-dom.json"
outrd="$($DIAG diag --spec "$tmp/vless-dom.json" 2>/dev/null)"
check "есть редирект DNS: он и назван" "1" \
      "$(printf '%s' "$outrd" | grep -c 'from_default прикрывает' || true)"

# Список без резолверов — молчим: иначе метка станет постоянной.
grep -v '^1\.1\.1\.0/24$' "$tmp/cf.lst" > "$tmp/cf-clean.lst"
sed "s#$tmp/cf.lst#$tmp/cf-clean.lst#" "$tmp/vless.json" > "$tmp/vless-clean.json"
outrc="$($DIAG diag --spec "$tmp/vless-clean.json" 2>/dev/null)"
check "список без резолверов: молчим" "" "$(printf '%s' "$outrc" | verdict resolver)"

# ---- отчёт остаётся разбираемым --------------------------------------------
# Здесь стояло «проверок с vless больше, чем без него». Лишней у vless была ровно заметка
# про UDP, и когда её убрали (I-026, см. выше), утверждение стало неверным — но заметить
# это было нельзя: переменная с отчётом интерфейсного выхода затиралась вызовом spec(), и
# сравнение вырождалось в «4 больше 0», истинное всегда.
#
# Проверяется то, что осталось правдой: отчёт разбираем для обоих видов выхода, и состав
# проверок у них ОДИНАКОВ — то есть vless больше не порождает заметок про самого себя.
check "отчёт с vless разбираем" "1" \
      "$([ "$(printf '%s' "$outv" | count)" -gt 0 ] && echo 1 || echo 0)"
# У vless своих заметок нет. Была ipv6_output (1.9: IPv6 его правил отбрасывается, а не идёт напрямую), но
# с 2.1.0 туннель несёт IPv6 (стек src/tunnel, D-S3.1), и заметка у него не печатается: она — про выход,
# который IPv6 не несёт (xsteer, tgws, `ipv6: off`).
check "vless не добавляет своих заметок" \
      "$(printf '%s' "$out" | count)" "$(printf '%s' "$outv" | count)"
check "  ipv6_output у vless нет — IPv6 он несёт" "" "$(printf '%s' "$outv" | verdict ipv6_output)"
check "  у интерфейса её тоже нет" "" "$(printf '%s' "$out" | verdict ipv6_output)"

# ---- подъём выхода vless: перебор узлов больше не выглядит отказом (I-100) ----
# Устройство туннеля vless появляется только ПОСЛЕ выбора узла, а при `node: -1` выбор — это
# перебор подписки с таймаутом восемь секунд на узел. Пока перебор идёт, устройства нет, и
# раньше diag говорил «устройства нет, туннель не поднят» — то есть в точности то же, что при
# настоящем отказе. На трёх десятках нерабочих узлов исправная настройка минутами выглядела
# сломанной, а настоящий отказ — медленной проверкой.
#
# Клиент теперь пишет ход перебора файлом в state_dir, а diag его читает. Проверяются все
# ветви, включая обе защиты от устаревания: без них новый канал состояния сам стал бы
# источником лжи — «проверяю узлы» навсегда после убитого процесса.
mkdir -p "$tmp/state"
probe() { printf '%s\n' "$1" > "$tmp/state/probe-vpn"; }
dg() { $DIAG diag --spec "$tmp/vless.json" --state-dir "$tmp/state" 2>/dev/null; }
st() { $DIAG status --spec "$tmp/vless.json" --state-dir "$tmp/state" 2>/dev/null; }
missing_device() {
    dg > "$tmp/diag-output.json"
    st > "$tmp/status-output.json"
    python3 - "$tmp/diag-output.json" "$tmp/status-output.json" <<'PY'
import json, sys
try:
    diag, status = (json.load(open(p)) for p in sys.argv[1:])
    device = status["outputs"]["vpn"]["device"]
    assert isinstance(device, str) and device and status["outputs"]["vpn"]["kind"] == "vless"
    matches = [x for x in diag["checks"] if x.get("id") == "output"
               and x.get("what") == f"выход vpn: устройства {device} нет"]
    assert len(matches) == 1 and matches[0]["verdict"] == "fail"
    assert matches[0]["why"] == "туннель не поднят — смотрите журнал ядра steer"
    print("yes")
except (OSError, ValueError, KeyError, AssertionError, TypeError):
    print("no")
PY
}
# what у проверки с данным id — им и отличаются три случая одного «устройства нет».
what() { sed -n 's/.*{"id":"output","verdict":"[a-z]*","what":"\([^"]*\)".*/\1/p' | head -1; }

rm -f "$tmp/state/probe-vpn"
check "файла состояния нет — приговор прежний" "fail" "$(dg | verdict output)"

probe "probing 3 26 $$ $(date +%s)"
check "идёт перебор: это совет, а не находка" "note" "$(dg | verdict output)"
check "названы номер узла и сколько их всего" "1" \
      "$(dg | what | grep -c 'проверяю узлы, 3 из 26')"
# Совет не идёт в счётчик warn: иначе на исправном роутере всё время подъёма горела бы
# жёлтая метка, а она учит не смотреть на проверки вовсе.
check "перебор не считается предупреждением" "0" \
      "$(dg | sed -n 's/.*"warn":\([0-9]*\).*/\1/p')"

# Первая защита от устаревания: «проверяю» верно, только пока жив написавший процесс.
probe "probing 3 26 999999 $(date +%s)"
check "перебор от мёртвого процесса читается как «не знаем»" "fail" "$(dg | verdict output)"
check "и приговор называет реальное устройство выхода и причину" "yes" "$(missing_device)"

probe "failed 0 26 999999 $(date +%s)"
check "ни один узел не ответил — отказ, а не «устройства нет»" "fail" "$(dg | verdict output)"
check "названо, сколько узлов проверено" "1" \
      "$(dg | what | grep -c 'ни один узел подписки не ответил (проверено 26)')"

probe "failed 0 0 999999 $(date +%s)"
check "узлов в подписке нет — сказано именно это" "1" \
      "$(dg | what | grep -c 'в подписке нет пригодных узлов')"

# Вторая защита: приговор переживает смерть процесса намеренно (procd поднимает клиента
# заново каждые пять секунд), но живёт, пока свеж. Старше двух минут — никто больше не
# пробует, и говорить за него нельзя.
probe "failed 0 26 999999 $(( $(date +%s) - 200 ))"
check "устаревший приговор не выдаётся за свежий" "yes" "$(missing_device)"

# Мусор в файле — тоже «не знаем»: разбор обязан отличать «нечего сказать» от «сломано».
probe "какая-то ерунда"
check "неразбираемый файл читается как «не знаем»" "yes" "$(missing_device)"

# ---- то же поле в status: интерфейс не должен гадать -------------------------
probe "probing 7 26 $$ $(date +%s)"
check "status несёт ход перебора" "1" \
      "$(st | grep -c '"probe":{"state":"probing","node":7,"total":26}')"
probe "failed 0 26 999999 $(date +%s)"
check "status несёт и отказ" "1" \
      "$(st | grep -c '"probe":{"state":"failed","total":26}')"
rm -f "$tmp/state/probe-vpn"
check "нечего сказать — поля нет вовсе" "0" "$(st | grep -c '"probe"')"

# ---- выбранные узлы подписки в status ----------------------------------------
#
# С 2.1 выбор сообщает настоящий плагин vless-nodes полем chosen; status
# объявляет умение nodes, но больше не выдаёт outputs.vpn.nodes (contract-v1).
# pkhooks — не реализация vless-nodes и здесь chosen не проверяет.
status_nodes_contract() {
    python3 -c 'import json,sys
try:
 d=json.load(sys.stdin); o=d["outputs"]["vpn"]
 assert "nodes" in d["features"] and o["kind"] == "vless" and "unavail" not in o and o["plugin"]["id"] == "vless" and "nodes" not in o
 print("yes")
except (ValueError,KeyError,TypeError,AssertionError): print("no")'
}
check "status: доступный vless объявляет умение nodes без устаревшего поля выхода" "yes" \
      "$(st | status_nodes_contract)"
sed 's/"on_fail": "drop"/"on_fail": "drop", "nodes": [6, 7, 12]/' \
    "$tmp/vless.json" > "$tmp/vless-nodes.json"
check "status: выбор не появляется устаревшим полем даже при заданных nodes" "yes" \
      "$($DIAG status --spec "$tmp/vless-nodes.json" 2>/dev/null | status_nodes_contract)"
mkdir -p "$tmp/no-plugins"
check "status: отсутствующий плагин не принимается за доступный vless" "no" \
      "$(STEER_PLUGINS_ROOT="$tmp/no-plugins" st | status_nodes_contract)"
check "status: отсутствие vless отмечено как unavail" "yes" \
      "$(STEER_PLUGINS_ROOT="$tmp/no-plugins" st | python3 -c 'import json,sys
try:
 o=json.load(sys.stdin)["outputs"]["vpn"]; print("yes" if o["unavail"]["plugin"] == "vless" else "no")
except (ValueError,KeyError,TypeError): print("no")')"
# У выхода без подписки поля нет вовсе: кандидаты kind=interface — устройства, и пустой
# `nodes` рядом с ними читался бы как «узлы есть, но не выбраны».
#
# Ищется `"nodes":` с двоеточием, а не одно имя: верхним уровнем status печатает перечень
# умений, и слово `nodes` стоит там ВСЕГДА как имя умения (см. tests/statusmatch.sh). Поиск
# по одному имени с появлением перечня стал бы вечнозелёным и перестал бы стеречь то, ради
# чего заведён.
check "status: у выхода-интерфейса поля нет" "0" \
      "$($DIAG status --spec "$tmp/iface.json" 2>/dev/null | grep -c '"nodes":')"

# ---- локальные устройства: перечислено одно, а на роутере его нет (splify2#16) -----
#
# Правило по `iifname` грузится и на отсутствующее устройство — так и задумано, иначе
# перезагрузка роутера оставляла бы человека без правил, пока не поднимется tailscale0. Но
# «правило есть, устройства нет» означает «правило не сработает ни разу», и у человека,
# опечатавшегося в имени, картина ровно та же, что у исправной настройки. Отвечает на это
# diag, и вот чем именно.
cat > "$tmp/lan.json" <<EOF
{
  "schema": 1,
  "lan_devices": ["lo", "нетакого0"],
  "outputs": { "vpn": { "kind": "interface", "devices": ["wg0"] }, "direct": { "kind": "direct" } },
  "channels": [
    { "name": "cloudflare", "match": { "prefixes_files": ["$tmp/cf.lst"] }, "out": "vpn" }
  ]
}
EOF
# Имя с кириллицей до /sys/class/net не доходит: состав имени проверяется при загрузке
# спеки, потому что оно уходит и в текст правил, и в командные строки.
check "негодное имя устройства — отказ загрузки" "2" \
      "$($DIAG diag --spec "$tmp/lan.json" >/dev/null 2>&1; echo $?)"

sed -i 's/"нетакого0"/"zt7bcxxxxx"/' "$tmp/lan.json"
outl="$($DIAG diag --spec "$tmp/lan.json" 2>/dev/null)"
# Приговор общий по проверке: первым идёт `lo`, он есть, поэтому ok; отсутствующее
# устройство ищем по тексту, а не по первому приговору.
check "существующее устройство — ok" "1" \
      "$(printf '%s' "$outl" | grep -c '{"id":"lan_device","verdict":"ok","what":"трафик забирается с lo"')"
check "отсутствующее — warn, и названо по имени" "1" \
      "$(printf '%s' "$outl" | grep -c '{"id":"lan_device","verdict":"warn","what":"zt7bcxxxxx перечислен')"
# Предупреждение, а не поломка: остальные перечисленные устройства при этом работают, и
# красить весь роутер в красный из-за выключенного Tailscale нельзя.
check "отсутствие устройства — не поломка" "0" \
      "$(printf '%s' "$outl" | grep -c '{"id":"lan_device","verdict":"fail"')"
# И то же поле в status: интерфейсу нужно знать, с чего забирается трафик, не читая спеку.
check "status перечисляет локальные устройства" "1" \
      "$($DIAG status --spec "$tmp/lan.json" 2>/dev/null | grep -c '"lan_devices":\["lo","zt7bcxxxxx"\]')"

# ---- br_netfilter: кадры внутри моста идут через ip-хуки netfilter -----------
#
# Модуль br_netfilter вместе с `net.bridge.bridge-nf-call-iptables=1` заставляет кадры,
# ходящие ВНУТРИ моста (клиент↔клиент по LAN), проходить через ip-хуки netfilter. Значит наше
# перенаправление порта 53 начинает касаться и запросов, которые из роутера не выходят вовсе:
# правило `... udp dport 53 redirect to :5300` условия на ПОЛУЧАТЕЛЯ не имеет, и запрос
# клиента к DNS-серверу на той же LAN (Pi-hole, второй роутер, AdGuard на NAS) заворачивается
# к нам. Выглядит это как «мой Pi-hole перестал получать запросы» при исправной настройке
# steer, и объяснить это без приговора нечем.
#
# Приговор warn, а не note: в отличие от совета про DoH, это не свойство мира, а
# переключаемая настройка ЭТОЙ системы с наблюдаемым следствием. Модуль при этом НЕ
# выключается: он чужой, у него бывают причины (docker, libvirt), и наше дело сказать.
#
# Путь к sysctl берётся из STEER_BRIDGE_NF, иначе стенду нечего проверять: загрузить модуль в
# контейнере сборки нельзя, а приговор обязан стеречься так же, как остальные.
cat > "$tmp/nobr.json" <<EOF
{
  "schema": 1,
  "lan_device": "lo",
  "from_default": ["192.168.1.0/24"],
  "outputs": { "vpn": { "kind": "interface", "devices": ["wg0"] }, "direct": { "kind": "direct" } },
  "channels": [
    { "name": "cloudflare", "match": { "prefixes_files": ["$tmp/cf-clean.lst"] }, "out": "vpn" }
  ]
}
EOF
dgb() { STEER_BRIDGE_NF="$1" $DIAG diag --spec "$tmp/nobr.json" 2>/dev/null; }

# Модуль не загружен — файла нет вовсе. Это хорошее состояние, и сказать о нём надо: «нечего
# не сказано» человек читает как «не проверяли».
check "модуля нет: ok" "ok" "$(dgb "$tmp/нетфайла" | verdict bridge_nf)"
# Модуль загружен, но выключен — то же самое хорошее состояние.
printf '0\n' > "$tmp/brnf"
check "модуль есть, выключен: ok" "ok" "$(dgb "$tmp/brnf" | verdict bridge_nf)"
# Включён — предупреждение.
printf '1\n' > "$tmp/brnf"
check "включён: предупреждение" "warn" "$(dgb "$tmp/brnf" | verdict bridge_nf)"
check "включён: сказано про DNS внутри LAN" "1" \
      "$(dgb "$tmp/brnf" | grep -c 'bridge-nf-call-iptables')"
# Приговор обязан идти в счётчик warn: это находка, а не совет.
check "включён: считается предупреждением" "1" \
      "$(dgb "$tmp/brnf" | sed -n 's/.*"warn":\([0-9]*\).*/\1/p')"
# И не поломка: маршрутизация работает, объяснять надо чужую жалобу, а не свою.
check "включён: не поломка" "0" \
      "$(dgb "$tmp/brnf" | grep -c '{"id":"bridge_nf","verdict":"fail"')"
# Мусор в файле читается как «не знаем» и молчит: приговор наугад хуже молчания.
printf 'ерунда\n' > "$tmp/brnf"
check "мусор в файле: молчим" "" "$(dgb "$tmp/brnf" | verdict bridge_nf)"

# ---- masquerade в пуле: приговор по ВЛАДЕЛЬЦУ устройства ----------------------
#
# Пул разнородных туннелей — это выход kind=interface, в devices которого названо устройство,
# созданное выходом kind=vless или kind=xsteer. Приговор «нужен ли masquerade» брался по виду
# выхода, который устройство НАЗВАЛ, поэтому на исправно собранном пуле висело вечное «нет
# masquerade»: жёлтая метка, от которой перестают смотреть на проверки вовсе. Той же болезнью
# болел device_healthy_for, там она стоила дороже (пул уходил в blackhole).
#
# Фикстура требует УСТРОЙСТВА, которое существует: до fw_check диагностика не доходит, пока
# устройства нет в /sys/class/net. Поэтому и туннель, и пул смотрят в `lo`, а фаервол
# подменён так, чтобы устройство было в зоне и masquerade у него НЕ БЫЛО, — иначе проверка
# уходила бы в ветку «NAT есть» и не значила бы ничего. Блок последний в файле: подменённый
# набор правил здесь другой, и восстанавливать его больше некому.
nft add table inet fw4
nft add chain inet fw4 forward_lan
nft add rule inet fw4 forward_lan oifname '"lo"' accept
cat > "$tmp/pool.json" <<EOF
{
  "schema": 1,
  "lan_devices": ["zt7bcxxxxx"],
  "from_default": ["192.168.1.0/24"],
  "outputs": {
    "loc": { "kind": "vless", "sub_file": "/etc/steer/sub.json", "device": "lo" },
    "pool": { "kind": "interface", "devices": ["lo"], "on_fail": "drop" },
    "direct": { "kind": "direct" }
  },
  "channels": [
    { "name": "cloudflare", "match": { "prefixes_files": ["$tmp/cf.lst"] }, "out": "pool" }
  ]
}
EOF
outp="$($DIAG diag --spec "$tmp/pool.json" 2>/dev/null)"
check "пул: устройство туннеля в зоне" "1" \
      "$(printf '%s' "$outp" | grep -c '"what":"выход pool: устройство lo в зоне"')"
check "пул: masquerade не требуется" "0" \
      "$(printf '%s' "$outp" | grep -c 'у lo нет masquerade')"
# Приговор владельца при этом остаётся его собственным: у выхода vless он был верен и раньше.
check "владелец устройства: masquerade не требуется" "1" \
      "$(printf '%s' "$outp" | grep -c '"what":"выход loc: устройство lo в зоне"')"

# ---- пул судится по устройству, которое НЕСЁТ ТРАФИК, а не по первому в списке ----
#
# Тот же пул, но кандидатов два, и основной на роутере отсутствует: сторож увёл трафик на
# запасное устройство и записал это в `active`. Без чтения этой записи diag выносил приговор
# первому кандидату — «выход pool: устройства nodev0 нет», fail, — то есть рисовал поломку
# на работающем выходе, а вместе с ней и вечное «нет masquerade» из-за того, что владелец
# спрашивался про не то устройство.
mkdir -p "$tmp/state"
cat > "$tmp/pool2.json" <<EOF
{
  "schema": 1,
  "lan_devices": ["zt7bcxxxxx"],
  "from_default": ["192.168.1.0/24"],
  "outputs": {
    "loc": { "kind": "vless", "sub_file": "/etc/steer/sub.json", "device": "lo" },
    "pool": { "kind": "interface", "devices": ["nodev0", "lo"], "on_fail": "drop" },
    "direct": { "kind": "direct" }
  },
  "channels": [
    { "name": "cloudflare", "match": { "prefixes_files": ["$tmp/cf.lst"] }, "out": "pool" }
  ]
}
EOF
printf 'pool lo\n' > "$tmp/state/active"
outp2="$($DIAG diag --spec "$tmp/pool2.json" --state-dir "$tmp/state" 2>/dev/null)"
check "пул: приговор про активное устройство" "1" \
      "$(printf '%s' "$outp2" | grep -c '"what":"выход pool: устройство lo в зоне"')"
check "пул: про отсутствующий первый кандидат молчим" "0" \
      "$(printf '%s' "$outp2" | grep -c 'устройства nodev0 нет')"
check "пул: masquerade не требуется и здесь" "0" \
      "$(printf '%s' "$outp2" | grep -c 'нет masquerade')"

# Записи сторожа нет вовсе (он ещё не проходил): берётся первый СУЩЕСТВУЮЩИЙ кандидат — то
# же самое устройство, к которому привяжет таблицу apply. Связывать выход с отсутствующим
# устройством, когда рядом есть существующее, незачем ни в маршрутизации, ни в отчёте.
rm -f "$tmp/state/active"
outp3="$($DIAG diag --spec "$tmp/pool2.json" --state-dir "$tmp/state" 2>/dev/null)"
check "пул без записи сторожа: первый существующий кандидат" "1" \
      "$(printf '%s' "$outp3" | grep -c '"what":"выход pool: устройство lo в зоне"')"

# ---- выход в отказе: сторож поставил on_fail --------------------------------------
#
# Запись «-» в active — сторож не нашёл живого устройства и поставил on_fail. Устройство при этом
# может быть на месте и поднято (lo здесь — «поднято»), и раньше status отдавал `up: true`, а diag
# — «устройство в зоне»: интерфейс рисовал живым выход, чей трафик стоит.
printf 'pool - 0\n' > "$tmp/state/active"
stf="$($DIAG status --spec "$tmp/pool2.json" --state-dir "$tmp/state" 2>/dev/null)"
check "отказ: status — up false и failed true у выхода" "1" \
      "$(printf '%s' "$stf" | grep -c '"pool":{"kind":"interface","device":"lo","up":false,"failed":true,')"
check "отказ: у соседнего выхода failed нет" "0" \
      "$(printf '%s' "$stf" | grep -c '"loc":{[^}]*"failed"')"
check "отказ: умение названо" "1" "$(printf '%s' "$stf" | grep -o '"features":\[[^]]*\]' | grep -c '"failed"')"
dgf="$($DIAG diag --spec "$tmp/pool2.json" --state-dir "$tmp/state" 2>/dev/null)"
check "отказ: diag — fail, трафик канала остановлен" "1" \
      "$(printf '%s' "$dgf" | grep -c '{"id":"output","verdict":"fail","what":"выход pool: lo не отвечает, трафик канала остановлен"')"
rm -f "$tmp/state/active"
check "без отказа: failed нет" "0" \
      "$($DIAG status --spec "$tmp/pool2.json" --state-dir "$tmp/state" 2>/dev/null | grep -c '"failed":true')"

# ---- число адресов в наборе — у ядра, столько же, сколько у nft ---------------------
nft add element inet steer vpn_ip '{ 104.16.0.0/13, 1.1.1.0/24, 9.9.9.9 }'
want="$(nft list set inet steer vpn_ip | tr ',' '\n' | grep -c '[0-9]\.[0-9]')"
check "набор: адресов в ядре — столько, сколько элементов печатает nft" "1" \
      "$($DIAG diag --spec "$tmp/iface.json" 2>/dev/null | grep -c "\"verdict\":\"ok\",\"what\":\"канал vpn_ip: адресов в ядре $want\"")"

# ---- резолвер жив — по /proc своего пространства PID -----------------------------
check "резолвера нет — fail" "fail" "$($DIAG diag --spec "$tmp/vless-dom.json" 2>/dev/null | verdict dnsd)"
mkdir -p "$tmp/fake"
ln -s "$(realpath "$DIAG")" "$tmp/fake/steerd"
"$tmp/fake/steerd" dnsd --spec "$tmp/vless-dom.json" --state-dir "$tmp/state" --listen-port 15330 2>"$tmp/dnsd.err" &
FPID=$!
for _i in $(seq 1 50); do [ -S "$tmp/state/dnsd.sock" ] && break; sleep .1; done
check "отдельный …/steerd dnsd — ok" "ok" "$($DIAG diag --spec "$tmp/vless-dom.json" --state-dir "$tmp/state" 2>/dev/null | verdict dnsd)"
kill "$FPID" 2>/dev/null
wait "$FPID" 2>/dev/null

# ---- IPv6 наружу — маршрут по умолчанию в таблице main -------------------------
check "маршрута IPv6 нет — проверки нет" "" "$($DIAG diag --spec "$tmp/iface.json" 2>/dev/null | verdict ipv6)"
if ip link add d6 type dummy 2>/dev/null && ip link set d6 up && ip -6 route add default dev d6 2>/dev/null; then
    # С 1.9 правила разбирают IPv6 сами (выход с IPv6 ведёт его своей таблицей, on_fail=drop
    # действует на оба семейства) — прежний fail «каналы IPv6 не разбирают» снят.
    check "маршрут IPv6 есть — ok, правила его разбирают" "ok" \
          "$($DIAG diag --spec "$tmp/iface.json" 2>/dev/null | verdict ipv6)"
    ip link del d6
else
    echo "diagmatch: dummy-устройства или IPv6 нет — проверка IPv6 пропущена"
fi

# ---- группа из обёрток: устройство проверяется ОДИН раз ----------------------------------
#
# splify2 пишет пул v2 группой, члены которой — именованные выходы-обёртки «<пул>.<устройство>»
# вида interface, а устройство такой обёртки часто создаёт другой выход (туннель части пула).
# Диагностика проверяла каждое устройство дважды — у туннеля и у обёртки, — а группу ещё и
# третий раз по её нынешнему устройству: на роутере владельца шесть строк на три устройства,
# «выход wg0-1: … вне зоны» и тут же «выход wg0.wg0-1: … вне зоны». Обёртка, чьё устройство
# есть у выхода вне группы, и группа, чьё нынешнее устройство — у её же именованного члена,
# отдельной строки не получают.
if ip link add gd1 type dummy 2>/dev/null && ip link add gd2 type dummy 2>/dev/null &&
   ip link set gd1 up && ip link set gd2 up; then
    cat > "$tmp/grp.json" <<GRP
{
  "version": 2,
  "outputs": {
    "direct": { "kind": "direct" },
    "t1":     { "kind": "interface", "device": "gd1" },
    "g":      { "kind": "group", "pick": "order", "members": ["g.gd1", "g.gd2"], "on_fail": "drop" },
    "g.gd1":  { "kind": "interface", "device": "gd1" },
    "g.gd2":  { "kind": "interface", "device": "gd2" }
  },
  "lists": { "cf": { "prefixes_file": ["$tmp/cf.lst"] } },
  "rules": [ { "name": "cf", "to": ["cf"], "out": "g" } ]
}
GRP
    outg="$($DIAG diag --spec "$tmp/grp.json" 2>/dev/null)"
    check "группа: устройство туннеля — строкой его выхода" "1" \
          "$(printf '%s' "$outg" | grep -c '"what":"выход t1: ')"
    check "группа: обёртка того же устройства строки не получает" "0" \
          "$(printf '%s' "$outg" | grep -c '"what":"выход g.gd1: ')"
    check "группа: сама группа по устройству члена строки не получает" "0" \
          "$(printf '%s' "$outg" | grep -c '"what":"выход g: ')"
    check "группа: член со своим устройством проверяется" "1" \
          "$(printf '%s' "$outg" | grep -c '"what":"выход g.gd2: ')"
    # Мёртвый член живой группы — не отказ (2.4.10): на него не ссылается ни правило, ни апстрим
    # DNS, группа ведёт трафик через живого соседа. Прежде — fail «трафик канала остановлен» и
    # красная строка в панели при работающей сети. Мертвы все — прежний fail.
    cat > "$tmp/grpm.json" <<GRPM
{
  "version": 2,
  "outputs": {
    "direct": { "kind": "direct" },
    "g":  { "kind": "group", "pick": "order", "members": ["m1", "m2"], "on_fail": "drop" },
    "m1": { "kind": "interface", "device": "gd1" },
    "m2": { "kind": "interface", "device": "gd2" }
  },
  "lists": { "cf": { "prefixes_file": ["$tmp/cf.lst"] } },
  "rules": [ { "name": "cf", "to": ["cf"], "out": "g" } ]
}
GRPM
    mkdir -p "$tmp/gstate"
    printf 'm1 - 0\ng m2\n' > "$tmp/gstate/active"
    outm="$($DIAG diag --spec "$tmp/grpm.json" --state-dir "$tmp/gstate" 2>/dev/null)"
    check "группа: мёртвый член при живом соседе — warn с тем, через кого группа" "1" \
          "$(printf '%s' "$outm" | grep -c '{"id":"output","verdict":"warn","what":"выход m1: gd1 не отвечает — группа g работает через m2"')"
    printf 'm1 - 0\nm2 - 0\ng -\n' > "$tmp/gstate/active"
    outm="$($DIAG diag --spec "$tmp/grpm.json" --state-dir "$tmp/gstate" 2>/dev/null)"
    check "группа: мертвы все — по-прежнему fail" "1" \
          "$(printf '%s' "$outm" | grep -c '{"id":"output","verdict":"fail","what":"выход m1: gd1 не отвечает, трафик канала остановлен"')"
    # Член, на которого правило ссылается и напрямую, — fail: его трафик стоит.
    sed 's/"out": "g" }/"out": "g" }, { "name": "own", "to": ["cf"], "out": "m1" }/' "$tmp/grpm.json" > "$tmp/grpd.json"
    printf 'm1 - 0\ng m2\n' > "$tmp/gstate/active"
    outm="$($DIAG diag --spec "$tmp/grpd.json" --state-dir "$tmp/gstate" 2>/dev/null)"
    check "группа: член и в своём правиле — fail" "1" \
          "$(printf '%s' "$outm" | grep -c '{"id":"output","verdict":"fail","what":"выход m1: gd1 не отвечает, трафик канала остановлен"')"
    ip link del gd1; ip link del gd2
else
    echo "diagmatch: dummy-устройств нет — проверка группы из обёрток пропущена"
fi

# ---- устройство есть, но выключено (down) --------------------------------------------------
#
# status отдаёт такому выходу `up: false` без `failed` (сторож мог ещё не успеть или выход не в
# группе), а diag видел только «есть ли /sys/class/net/<имя>» и шёл дальше к зоне и NAT: на
# выключенном wg0 отчёт молчал о главном. Теперь — отказ «устройство выключено».
if ip link add wg0 type dummy 2>/dev/null; then
    outd="$($DIAG diag --spec "$tmp/iface.json" 2>/dev/null)"
    check "устройство down: отказ" "fail" "$(printf '%s' "$outd" | verdict output)"
    check "устройство down: так и названо" "1" \
          "$(printf '%s' "$outd" | grep -c '"what":"выход vpn: устройство wg0 выключено')"
    ip link set wg0 up
    outu="$($DIAG diag --spec "$tmp/iface.json" 2>/dev/null)"
    check "устройство поднято: про «выключено» молчим" "0" \
          "$(printf '%s' "$outu" | grep -c 'выключено')"
    ip link del wg0
else
    echo "diagmatch: dummy-устройств нет — проверка выключенного устройства пропущена"
fi

printf '\n%d проверок пройдено' "$pass"
if [ "$fail" -gt 0 ]; then printf ', %d ПРОВАЛЕНО\n' "$fail"; exit 1; fi
printf '\nвсе проверки прошли\n'
