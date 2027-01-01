# Trojan, Shadowsocks, SOCKS, HTTP, VMess и MASQUE

Эти протоколы даёт плагин `proxy`. Проверьте `steer plugin status proxy`, установите при необходимости: `steer plugin install proxy`. Вместе с ним ставится библиотека `net1`.

Выход — `kind: tunnel` с `protocol: trojan`, `shadowsocks`, `socks`, `http`, `vmess` или `masque` ([MASQUE](#masque) — без подписки, ключи в спеке). Клиент работает через TUN, нужен `kmod-tun` (зависимость `steer-core`).

## Что поддерживается

| Протокол | Транспорт и безопасность | TCP | UDP |
|---|---|---|---|
| `trojan` | tcp, grpc, xhttp, ws, httpupgrade; tls или reality | да | да |
| `shadowsocks` | tcp | да | да, кроме 2022 |
| `socks` | tcp | да | только socks5 (UDP ASSOCIATE) |
| `http` | tcp или tls (CONNECT) | да | нет |
| `vmess` | tcp, grpc, xhttp, ws, httpupgrade; tls | да | да |

- **trojan** — те же транспорты и Reality, что у [VLESS](vless.md): слой транспорта общий.
- **shadowsocks** — AEAD `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`; SIP022 `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, в том числе multi-user `iPSK:uPSK`; `none` и `plain` без шифрования.
- **socks** — socks5 с логином и паролем или без; socks4 и socks4a.
- **http** — HTTP CONNECT, по желанию поверх TLS (`https://`), с basic auth.
- **vmess** — только AEAD (alterId 0), шифр тела `aes-128-gcm` или `chacha20-poly1305` (`auto` = aes-128-gcm).

ICMP не пересылается: на всё, кроме TCP и UDP, клиент отвечает ICMP «port unreachable».

## Что не поддерживается

| Что | Что будет |
|---|---|
| UDP у shadowsocks 2022 | TCP работает, UDP через такой узел отклоняется с причиной в журнале |
| UDP у socks4/4a и HTTP CONNECT | протокол не умеет UDP, датаграммы отклоняются |
| IPv6 у socks4/4a | в socks4 нет адресов IPv6, соединение к IPv6 не открывается |
| vmess с `security: none` или `zero` | узел пропускается: без AEAD нет проверки целостности |
| vmess с alterId ≠ 0 | узел пропускается: старый формат заголовка снят в самом vmess |
| shadowsocks с `?plugin=` (v2ray-plugin, obfs) | узел пропускается с причиной |
| vmess с `tls=reality` | узел пропускается: в JSON v2rayN нет полей Reality |

## Ссылки узлов

Подписка — список ссылок по строке или тот же список в base64. Ссылки других протоколов не мешают. Узлы, которые клиент не потянет, пропускаются с причиной: её показывает `steer proxy-nodes`, поле `skipped_reasons`.

### trojan

```
trojan://пароль@хост:порт?security=tls&sni=&type=&path=&host=&…#имя
```

Параметры те же, что у [`vless://`](vless.md): `type`, `security` (tls, reality с `pbk` и `sid`), `sni`, `fp`, `path`, `host`, `serviceName`, `authority`, `mode`, `extra`, `alpn`, `pcs`/`vcn`, `allowInsecure`. Пароль — всё до `@`, с percent-encoding. Без TLS trojan не работает.

Узел с `allowInsecure` берётся, только если у выхода стоит `insecure: true`. Иначе он пропускается с причиной «allowInsecure: включите insecure у выхода явно».

### shadowsocks (SIP002)

```
ss://base64url(метод:пароль)@хост:порт#имя
ss://метод:пароль@хост:порт#имя
```

Для 2022 пароль — PSK в base64 (16 или 32 байта): `ss://2022-blake3-aes-128-gcm:<base64>@…`. Multi-user — `…:<iPSK>:<uPSK>@…`.

### socks

```
socks5://[user:pass@]хост:порт#имя
socks://хост:порт          # то же, что socks5
socks4://хост:порт#имя
socks4a://хост:порт#имя
```

У socks4 нет пароля: ссылка socks4 с паролем пропускается.

### http

```
http://[user:pass@]хост:порт#имя
https://[user:pass@]хост:порт?sni=#имя
```

У `https://` те же параметры сертификата, что у trojan (`sni`, `pcs`/`vcn`, `allowInsecure`), и то же правило для `allowInsecure`. Без `sni` имя берётся из адреса. IP-адрес без `sni` пропускается: сертификат не с чем сверить.

### vmess (v2rayN)

```
vmess://base64(JSON)
```

Поля JSON: `add`, `port`, `id`, `aid` (только 0), `scy` (auto, aes-128-gcm, chacha20-poly1305), `net` (tcp, ws, grpc, httpupgrade; `h2` читается как xhttp), `type`, `host`, `path`, `tls`, `sni`, `fp`, `ps` (имя). `alpn` не читается. `allowInsecure` в ссылке vmess не читается: сертификат не проверяется только при `insecure: true` у выхода.

## Выход в спеке

```yaml
outputs:
  nl: { kind: tunnel, protocol: trojan,      subscription: sub/nl, nodes: [0, 2], over: wg0 }
  ss: { kind: tunnel, protocol: shadowsocks, subscription: sub/ss }
  vm: { kind: tunnel, protocol: vmess,       subscription: sub/vm, insecure: true }
```

Ключи те же, что у VLESS ([спека v2](spec-v2.md)):

- `subscription` — файл подписки;
- `nodes` — номера узлов; без него берётся первый ответивший;
- `device`, `over`, `exclude`;
- `only`, `exclude_name` — фильтр узлов по стране (флаг в имени) или части имени;
- `pick`, `tolerance`, `active`, `by`, `interval`, `silence` — пул узлов: сколько работают одновременно, как делятся соединения, как часто проверяются.

Ключа `transport` нет: транспорт берётся из ссылки. `insecure` есть только у протоколов с TLS (trojan, vmess, http). Без плагина `proxy` `steer apply` откажет: «нужен плагин proxy — поставить».

## UDP по источнику

У trojan, shadowsocks и socks5 адрес назначения едет в каждой датаграмме, поэтому одна сессия UDP обслуживает все назначения одного порта клиента (NAT по источнику, endpoint-independent, как у mihomo). Узел видит один исходный порт на все назначения: STUN, игры и WebRTC получают тот же внешний порт к любому собеседнику, а ответ может прийти и не от того, кому слали. DNS (порт 53) идёт по-прежнему отдельной короткой сессией на вопрос. Прежнее поведение (сессия на назначение) — переменная окружения `STEER_TUN_NOCONE=1` у клиента.

## MASQUE

`protocol: masque` — туннель MASQUE: connect-ip поверх HTTP/3 (RFC 9484), как у Cloudflare WARP. В отличие от остальных протоколов здесь нет подписки и узлов: ключи и точка пишутся прямо в выходе, как `type: masque` у mihomo. Регистрацию устройства (ключи и адреса) делает сторонняя утилита — например, usque; Steer её не выполняет.

```yaml
outputs:
  warp:
    kind: tunnel
    protocol: masque
    private_key: "MHcCAQEEI…"          # ключ клиента P-256
    public_key: "MFkwEwYHKoZ…"          # ключ сервера (endpoint)
    address: 172.16.0.2                 # адрес туннеля, выданный при регистрации
    address6: "2606:4700:110:8a…"       # необязателен
    server: 162.159.198.1               # по умолчанию; можно имя
    port: 443
```

| Ключ | Что | Формат |
|---|---|---|
| `private_key` | ключ клиента P-256 | base64 сырых 32 байт, SEC1 (`EC PRIVATE KEY`) или PKCS#8; можно PEM целиком |
| `public_key` | ключ сервера, сверяется вместо цепочки сертификатов | base64 SubjectPublicKeyInfo (DER или PEM) или 65 байт точки |
| `address`, `address6` | адреса туннеля | IPv4 обязателен, IPv6 по желанию |
| `server`, `port` | точка | адрес или имя; по умолчанию `162.159.198.1:443` |
| `sni` | имя в ClientHello | по умолчанию `consumer-masque.cloudflareclient.com` |

Клиент поднимает TUN с именем устройства выхода и MTU 1280, подключается по QUIC с клиентским сертификатом из `private_key` и шлёт IP-пакеты датаграммами QUIC. При обрыве переподключается сам (пауза от 1 до 30 с). Демону сообщает `up`, когда CONNECT принят, и `down` с причиной — когда нет. Разбор ключей проверяет хук `check`: `steer check` откажет с причиной, не запуская туннель.

До 2.8 MASQUE был частью плагина `warpbox` вместе с регистрацией WARP и подбором точек. Этот плагин, а также `tgws`, `obfs` и `recheck`, в 2.8 убраны: спека с `kind: warp`, `tgws` или `recheck` загружается, но такой выход недоступен.

## Как выбирается узел

Демон запускает клиент `bin/proxy` из каталога плагина. Клиент берёт кандидатов (`nodes` или все пригодные) и проверяет их одновременно: handshake и запрос к 1.1.1.1:80 через узел. Если узел на связи, но эта цель молчит или узел в ней отказал, запрос повторяется к 216.239.32.21:80 (`connectivitycheck.gstatic.com`). На каждую попытку — до 8 секунд на подключение и до 8 на ответ. Первый ответивший становится узлом выхода. После этого клиент поднимает устройство и сообщает демону `up`, маршрут ставит демон.

Дальше работает пул узлов, как у VLESS ([VLESS, «Узлы выхода»](vless.md)): одновременно `active` узлов, каждый проверяется раз в `interval`, зависшие соединения рвутся после `silence`. Мёртвый узел заменяется следующим кандидатом без перезапуска клиента. Когда живых узлов не осталось, демон получает `down`.

С явным `nodes: [N]` устройство принимает трафик ещё до проверки, но `up` и активный узел в статусе появятся только после ответа. До него в файле состояния стоит `health_pending: true`.

## Команды

```sh
steer proxy-nodes <выход|/файл> [--insecure]
steer proxy-probe <выход|/файл> [--node N] [--timeout С] [--insecure]
```

- `proxy-nodes` выводит узлы подписки в JSON.
- `proxy-probe` проверяет узлы и показывает задержку или причину отказа.
  В JSON поле `handshake_ms` содержит время подключения к прокси, а `ttfb_ms` — время от отправки запроса до первых данных от цели через прокси. Значение -1 означает, что измерения нет.

Для файла номера сквозные по всем пяти протоколам, для выхода — внутри его протокола. `--insecure` работает только с файлом: узлы trojan и https с `allowInsecure` попадают в список, как у выхода с `insecure: true`. Кроме общих полей, у узла печатаются `transport`, у shadowsocks `method`, у vmess `cipher`, у TLS и Reality `fp`, если задан ([contract-v1](contract-v1.md), раздел 6).

## status и diag

В `steer status` у выхода есть `plugin` (`id`, `version`, `state`) и, пока клиент работает, объект с именем протокола: `node`, `protocol`, `up`, `want`, `slots`, `by` и `active` — активные узлы с номерами и именами (при `pick: latency` ещё `pick` и `latency`).

`steer diag` проверяет, что клиент запущен и соединение поднято, и предупреждает, если активных узлов меньше `active`.

## Ограничения

- Клиент не передаёт имена: сервер видит IP назначения.
- Узел может быть задан именем, IPv4 или IPv6 (`[2001:db8::1]:1080`). С `over` — только IPv4, см. [VLESS, «Адрес узла»](vless.md#адрес-узла-имя-ipv4-ipv6).
- В сборке для Android плагина `proxy` нет, как и `hysteria2`.
