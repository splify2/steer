# Steer

Steer — ядро маршрутизации для роутеров с OpenWrt. Вы задаёте правила для всей сети или отдельных устройств и выбираете, какие сервисы открывать напрямую, а какие через туннель.

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/steer/issues) · [CloudTips](https://pay.cloudtips.ru/p/fb925110) · [Криптовалюта](#поддержать-проект)

## Установка

Для установки через SSH нужны права root и доступ к репозиториям OpenWrt для загрузки зависимостей. Если у вас установлен `steer-box-connector`, [сначала проверьте совместимость](docs/guide.md#обновление).

1. Выполните `grep '^DISTRIB_ARCH=' /etc/openwrt_release`. Скачайте из [релиза Steer 2.7.2](https://github.com/splify2/steer/releases/tag/v2.7.2) пакет `steer-core` с этой архитектурой и скопируйте его в `/tmp` на роутере.
2. Выберите команды для своего менеджера пакетов. Замените `x86_64` на свою архитектуру.

```sh
# OpenWrt 25.12
apk update
apk add --allow-untrusted /tmp/steer-core-2.7.2-1_x86_64.apk
```

```sh
# OpenWrt 24.10 или 23.05
opkg update
opkg install /tmp/steer-core-2.7.2-1_x86_64.ipk
```

Проверьте `steer version` и `steer plugin list`. Для управления через LuCI [установите SteerUI](docs/guide.md#steerui).

## Поддержка

Вопросы задавайте в [Telegram](https://t.me/ssplify). В [issue](https://github.com/splify2/steer/issues) укажите модель роутера, версию OpenWrt, вывод `steer version` и `steer diag`. Уберите ключи, адреса серверов и ссылки подписок.

## Поддержать проект

[CloudTips](https://pay.cloudtips.ru/p/fb925110)

<details>
<summary>Донаты в криптовалюте</summary>

**Bitcoin (BTC)**

`bc1q0d2j8zgrfnr33j83y9hza3mk0py8xtpzg5wxxv`

<img src="docs/img/donate-btc.png" width="144" alt="QR для Bitcoin (BTC)">

**TON и USDT в сети TON**

`UQA_zsyjS1uVC4r0aGfCiY6skZvMsqeeUb7K425eq42KYVai`

<img src="docs/img/donate-ton.png" width="144" alt="QR для TON и USDT в сети TON">

В кошельке выберите Toncoin (TON) или USDT. Отправляйте USDT только в сети TON. Ethereum и Tron для этого адреса не подходят.

**Только ETH в сети Ethereum**

`0xD6dc71Eba770A4527a94FBa9D369cf6f2B2CFB15`

<img src="docs/img/donate-eth.png" width="144" alt="QR для ETH в сети Ethereum">

</details>

## Первое правило без панели

Понадобятся LAN `br-lan` и настроенный интерфейс WireGuard `wg0`. Подставьте имена своих устройств. Если вы уже управляете правилами через SteerUI, меняйте их в панели.

1. Выполните `mkdir -p /etc/steer/lists/custom`. В файл `/etc/steer/lists/custom/vpn.dom` запишите `example.org`. Дополнительные домены указывайте по одному на строку.
2. Сохраните пример в `/etc/steer/spec.yaml`. Если уже есть `spec.yaml` или `spec.json`, сделайте резервную копию и добавьте правило в существующую конфигурацию. При наличии обоих файлов ядро вернёт ошибку.

```yaml
version: 2
lan: { devices: [br-lan] }
lists:
  selected: { domains_file: lists/custom/vpn.dom }
outputs:
  vpn: { kind: interface, device: wg0, on_fail: drop }
rules:
  - { name: sites, to: [selected], out: vpn }
```

Проверьте конфигурацию и примените её. Последняя команда покажет, какое правило и выход выбраны для домена.

```sh
steer apply --dry-run && steer apply
steer status
steer explain example.org
```

Steer проверяет правила сверху вниз до первого совпадения. В примере `example.org` и его поддомены идут через `wg0`, остальной трафик напрямую. При отказе `wg0` параметр `on_fail: drop` блокирует трафик правила. Для правил по доменам устройства должны использовать DNS роутера.

## Документация

- [Установка, обновление и диагностика](docs/guide.md) · [Формат v2](docs/spec-v2.md) · [CLI и события](docs/ctl.md) · [Коды ошибок](docs/errors.md)
- [WireGuard и AmneziaWG](docs/amnezia.md) · [VLESS](docs/vless.md) · [Hysteria 2](docs/hysteria2.md) · [Прокси и MASQUE](docs/proxy.md)
- [Протокол и сеть нод xsteer](docs/xsteer.md) · [Плагины](https://github.com/splify2/plugins) · [Изменения](CHANGELOG.md)

## Для разработчиков

[Архитектура](docs/architecture.md) · [Схема конфигурации](docs/spec-schema.md) · [SDK плагинов](https://github.com/splify2/plugin-sdk)

Для сборки пакетов нужен Docker. Чтобы включить архивы плагинов, добавьте `s2p` из SDK в `PATH`. Без `STEER_ARCH` скрипт собирает все цели из [build/arches.sh](build/arches.sh).

```sh
STEER_ARCH=x86_64 ./build.sh
```

## Лицензия

[GPL-3.0](LICENSE). У libyaml и ngtcp2 свои лицензии (MIT). wolfSSL (GPL-3.0) нужна только стендам, в поставку не входит.
