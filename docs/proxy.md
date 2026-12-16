# Trojan, Shadowsocks, SOCKS, HTTP и VMess

Эти протоколы даёт плагин `proxy`. Проверьте `steer plugin status proxy`, установите при необходимости: `steer plugin install proxy`. Вместе с ним ставится библиотека `net1`.

Выход — `kind: tunnel` с `protocol: trojan`, `shadowsocks`, `socks`, `http` или `vmess`. Клиент работает через TUN, нужен `kmod-tun` (зависимость `steer-core`).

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

## Как выбирается узел

Демон запускает клиент `bin/proxy` из каталога плагина. Клиент берёт кандидатов (`nodes` или все пригодные) и проверяет их одновременно: handshake и запрос к 1.1.1.1:80 через узел, не дольше 8 секунд на узел. Первый ответивший становится узлом выхода. После этого клиент поднимает устройство и сообщает демону `up`, маршрут ставит демон.

Дальше работает пул узлов, как у VLESS ([VLESS, «Узлы выхода»](vless.md)): одновременно `active` узлов, каждый проверяется раз в `interval`, зависшие соединения рвутся после `silence`. Мёртвый узел заменяется следующим кандидатом без перезапуска клиента. Когда живых узлов не осталось, демон получает `down`.

С явным `nodes: [N]` устройство принимает трафик ещё до проверки, но `up` и активный узел в статусе появятся только после ответа. До него в файле состояния стоит `health_pending: true`.

## Команды

```sh
steer proxy-nodes <выход|/файл> [--insecure]
steer proxy-probe <выход|/файл> [--node N] [--timeout С] [--insecure]
```

- `proxy-nodes` выводит узлы подписки в JSON.
- `proxy-probe` проверяет узлы и показывает задержку или причину отказа.

Для файла номера сквозные по всем пяти протоколам, для выхода — внутри его протокола. `--insecure` работает только с файлом: узлы trojan и https с `allowInsecure` попадают в список, как у выхода с `insecure: true`. Кроме общих полей, у узла печатаются `transport`, у shadowsocks `method`, у vmess `cipher`, у TLS и Reality `fp`, если задан ([contract-v1](contract-v1.md), раздел 6).

## status и diag

В `steer status` у выхода есть `plugin` (`id`, `version`, `state`) и, пока клиент работает, объект с именем протокола: `node`, `protocol`, `up`, `want`, `slots`, `by` и `active` — активные узлы с номерами и именами (при `pick: latency` ещё `pick` и `latency`).

`steer diag` проверяет, что клиент запущен и соединение поднято, и предупреждает, если активных узлов меньше `active`.

## Ограничения

- Клиент не передаёт имена: сервер видит IP назначения.
- Узел может быть задан именем, IPv4 или IPv6 (`[2001:db8::1]:1080`). С `over` — только IPv4, см. [VLESS, «Адрес узла»](vless.md#адрес-узла-имя-ipv4-ipv6).
- В сборке для Android плагина `proxy` нет, как и `hysteria2`.
