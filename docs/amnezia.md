# AmneziaVPN, AmneziaWG и WireGuard

Steer подключает профили WireGuard и AmneziaWG как выход `kind: awg`. Профиль можно взять из AmneziaVPN (ссылка `vpn://`) или из обычного файла wg-quick `.conf`.

Нужен плагин `awg`: проверьте `steer plugin list`. Если в экспорте AmneziaVPN есть VLESS или Shadowsocks, для них нужны плагины `vless` и `proxy`.

## Через SteerUI

1. «Правила и VPN» → «Подключение» → «WireGuard / AmneziaWG».
2. Вставьте ссылку `vpn://` или загрузите `.conf`, нажмите «Предпросмотр». Панель покажет все подключения из экспорта.
3. Нажмите «Импортировать». Выберите подключение в правиле и нажмите «Сохранить и применить».

Подробнее — в [руководстве SteerUI](https://github.com/splify2/luci-app-steer/blob/main/docs/guide.md#amneziavpn-amneziawg-и-wireguard).

Ключ подписки сервиса Amnezia (`api_config`, `auth_data.api_key`) не подходит: в нём нет клиентского профиля, только доступ к шлюзу. Экспортируйте конфигурацию подключения в приложении Amnezia и импортируйте её.

## Через командную строку

Передавайте профиль через stdin, чтобы ключи не попали в список процессов и историю команд.

```sh
# посмотреть, что внутри
steer amnezia-import < /tmp/connection.txt

# сохранить профили и получить фрагмент спеки
mkdir -p -m 700 /etc/steer/awg/imported
steer amnezia-import /etc/steer/awg/imported < /tmp/connection.txt
```

Вторая команда сохраняет файлы `amnezia-1.conf`, `amnezia-2.sub` и т. д. с правами `0600` и печатает фрагмент [спеки v2](spec-v2.md). Настройки она не применяет. Имена в каталоге должны быть свободны, для нового импорта берите другой каталог. Файлы храните как приватные ключи.

| Что в экспорте | Выход | Файл |
|---|---|---|
| AmneziaWG, AmneziaWG 2, WireGuard | `kind: awg`, поле `conf` | `.conf` |
| Xray с VLESS | `kind: tunnel`, `protocol: vless`, поле `subscription` | один outbound Xray JSON |
| Shadowsocks, SSXray | `kind: tunnel`, `protocol: shadowsocks`, поле `subscription` | одна строка `ss://` |

OpenVPN, Cloak, IKEv2 и другие протоколы не поддерживаются: ссылка с ними отклоняется целиком. Правила Xray и настройки сервера не переносятся.

## Выход в спеке

```yaml
version: 2
lan: { devices: [br-lan] }
lists:
  selected: { domains_file: lists/custom/selected.dom }
outputs:
  home:
    kind: awg
    conf: /etc/steer/awg/imported/amnezia-1.conf
    userspace: auto
    on_fail: drop
rules:
  - { name: selected, to: [selected], out: home }
```

```sh
steer apply --dry-run && steer apply
steer status
```

Каталоги `awg/` и `lists/custom/` сохраняются при sysupgrade.

### userspace

| Значение | Что происходит |
|---|---|
| `auto` (по умолчанию) | Модуль ядра Linux, если он есть и подходит. Иначе TUN. На Android всегда TUN |
| `required` | Всегда TUN |
| `off` | Только модуль ядра. На Android отклоняется |

Для TUN на OpenWrt нужны `kmod-tun` и запущенная служба Steer: туннель держит helper `awg-userspace` под watchdog службы. Разовый `steer apply` без службы процесс туннеля не держит. Если ни один peer не отвечает, helper сообщает об отказе и срабатывает `on_fail` выхода.

TUN есть только в полной сборке `steer-core`, в минимальной (`base`) — только модуль ядра. WARP (`warpbox`) всегда использует модуль ядра. Счётчики peer видны только в режиме модуля ядра.

## Что поддерживается в .conf

- `[Interface]` и до восьми `[Peer]`. Обязательны `Address`, `PrivateKey`, у peer — `PublicKey`, `AllowedIPs`, `Endpoint`. IPv6 в `Endpoint` пишется в квадратных скобках.
- `ListenPort`, `PresharedKey`, IPv4 и IPv6 внутри туннеля. Peer выбирается по самому длинному совпавшему префиксу.
- MTU по умолчанию 1420, минимум 1280. При большом `S4` уменьшите MTU.
- `PersistentKeepalive` по умолчанию выключен.
- Параметры AmneziaWG: `Jc`, `Jmin`, `Jmax`, `S1`…`S4`, `H1`…`H4` (число или диапазон), `I1`…`I5` с тегами `<b 0xaaff>`, `<r N>`, `<rd N>`, `<rc N>`, `<t>`, `<d>`, `<ds>`, `<dz N>`.
- AmneziaWG 2: `HeaderProtectionKey` (каждый префикс S от 12 байт), `ContentPaddingAddition`, `RandomTrailers`, `DisableCookies`, `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`, `RelayKey`, `RelayPath`.
- `DNS`, `Table`, `FwMark`, `SaveConfig` и скрипты wg-quick не применяются и удаляются при импорте. DNS обслуживает резолвер Steer.

Ограничения:

- Пакеты больше MTU туннеля отбрасываются. Пока сеанс с peer не установлен, в очереди ждут до 32 пакетов.
- В TUN действует предел 1024 случайных пакета `Jc` и 1 МиБ на их суммарный размер.
- `RandomTrailers` и `RelayPath` работают, только если сервер их разрешает.
- Отключённый `AdvancedSecurity` у отдельного peer вместе с общими параметрами обфускации работает только в модуле ядра.
- Импорт: вход и распакованный JSON до 1 МиБ, один `.conf` до 256 КиБ, до 32 выходов из одной ссылки.

## Для разработчиков

### Android (JNI)

Заголовки: [amnezia.h](../src/lib/amnezia.h), [awgfd.h](../src/proto/awg/awgfd.h), [awg.h](../src/kinds/awg.h).

- `amnezia_import(buf, len, &result)` разбирает ссылку в памяти, ничего не пишет на диск и не открывает сокеты. Возвращает 0 при успехе. В `result.output[i]` — `kind`, `protocol` (у awg `NULL`), `text`, `len`. После использования — `amnezia_free(&result)`.
- `awg_conf_parse` даёт адреса и MTU для `VpnService.Builder`. Затем `awg_secrets_wipe` и `awg_conf_free`.
- `awg_run_fd` — блокирующий цикл туннеля, вызывается в рабочем потоке:

```c
struct awg_fd_options opts = {
    .tun = tun_fd, .stop = stop_fd, .network = network_fd,
    .arg = service, .protect = protect_udp, .state = tunnel_state
};
int rc = awg_run_fd(&opts, output->text, output->len);
```

| Поле | Что это |
|---|---|
| `tun` | неблокирующий fd TUN без PI |
| `stop` | любое событие завершает цикл. `tun` и `stop` закрывает приложение |
| `network` | fd, в который приложение пишет при смене сети (pipe или eventfd). −1 — без уведомлений |
| `protect` | вызывает `VpnService.protect(fd)` до bind, возвращает 0 при успехе. Можно не задавать, если процесс уже исключён из VPN |
| `state(arg, mtu)` | готовность принимать пакеты; `mtu = 0` — связь потеряна |

`awg_run_fd` возвращает 0 при остановке, 1 при ошибке канала, 2 при ошибке профиля. Имена `Endpoint` разрешаются через `getaddrinfo` при запуске и смене сети.

### Формат ссылки vpn://

JSON, сжатый qCompress (4 байта длины big-endian и поток zlib), в base64url. Проверяются размер, конец потока и Adler-32. Вложенный `last_config` может содержать клиентские поля или `config`. Также принимается JSON Xray с `outbounds`.

### Тесты

```sh
make amnezia-import-test
AMNEZIAWG_GO=../amneziawg-go make awg-userspace-memory
AMNEZIAWG_GO=../amneziawg-go make awg-userspace-interop
```

Нужны Go, cgo и wolfSSL проекта. Для готового архива wolfSSL задайте `WOLFSSL_LIBRARY` с соседним файлом `.cflags`. Тесты не создают настоящий TUN и не требуют root.
