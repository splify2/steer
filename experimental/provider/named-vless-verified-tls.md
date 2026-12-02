# Managed Full на Linux: именованный VLESS/TCP с проверкой TLS 1.3

Это отдельный **volatile** профиль прототипа ветки. Нужны одновременно бинарник
`steer-prototype-named-vless-tls` и единственная дополнительная опция:

```sh
"$BUILD/steer-prototype-named-vless-tls" --config spec.json --control ctl.sock --named-vless-verified-tls
```

Обычный Full и Nano такую опцию не принимают. Без опции новый бинарник не принимает
TLS-документ. Профиль не входит в `all`, пакетный VLESS или SKU Nano. Он несовместим
с `--state-dir`, опциями ёмкости и другими режимами запуска.

## Что принимает конфигурация

Только v3: один включённый loopback-вход SOCKS TCP без аутентификации, один
именованный выход `vless:bundle`, `routing.default` указывает на этот выход,
`routing.rules` пуст. Peer задан числовым IP и портом; DNS-имя для SNI и проверки
сертификата задаётся **отдельно**. Пример фрагмента существующей v3 спеки
(объявления linked-плагина и входа не показаны):

```json
{
  "secrets": {
    "id": {"kind":"uuid", "source":"env", "name":"VLESS_UUID"},
    "ca": {"kind":"certificate", "source":"env", "name":"VLESS_CA_FILE"}
  },
  "outbounds": {"proxy": {
    "plugin":"vless:bundle", "endpoint":{"address":"127.0.0.1", "port":8443},
    "transport":{"type":"tcp"}, "security":{"type":"tls", "server_name":"peer.test", "verify":true},
    "options":{"uuid":{"secret":"id"}, "ca_bundle":{"secret":"ca"}}
  }},
  "routing": {"default":"proxy", "rules":[]}
}
```

`VLESS_UUID` содержит UUID, `VLESS_CA_FILE` — **абсолютный путь** к непустому
обычному файлу до 65 536 байт (симлинк на такой файл допустим). Несмотря на имя
`ca_bundle`, принимается ровно один PEM-блок `CERTIFICATE`, с `CA:TRUE`; если
указан `KeyUsage`, он должен разрешать `keyCertSign`. Ни список корней, ни leaf
в качестве pin, ни inline PEM, ни системный trust не поддерживаются. `verify`
можно опустить, но нельзя выключить. Нет direct/резервного выхода, UDP, REALITY,
Vision, ALPN-опций или отката на plaintext. В `STATUS.capabilities` только профиль
`named-vless-verified-tls-v1`, `spec_v3_vless_tcp_verified_tls_outbound: true` и
провайдеры `socks`, `vless`. `GET` возвращает ссылки, а не значения секретов.

## Кто владеет trust и когда освобождается поколение

* При старте хост читает CA до dispatch. При каждом `VALIDATE`/`APPLY` конфигурационный
  worker открывает файл, проверяет тип/размер по открытому FD и читает ограниченный
  снимок. Проверка роли CA и создание trust используют одни и те же байты; файл не
  переоткрывается между ними. Удаление файла влияет на следующий prepare, но не на
  новые CONNECT уже опубликованного поколения. Для ротации запишите новый файл и
  замените его через rename, а не переписывайте содержимое на месте.
* До успешного bind trust принадлежит результату prepare, затем временным credentials;
  `VALIDATE`, отмена, устаревшая ревизия и rollback не публикуют его. Bind передаёт
  владение TLS backend **только при успехе**. Поколение учитывает TLS отдельно, даже
  когда верхний VLESS ещё не создан. В таблице маршрутов виден только VLESS, не его
  нижние TLS/native bindings. Старые клиенты сохраняют старое поколение.
* Порядок освобождения: маршруты → VLESS → TLS вместе с trust → native → слот.
  Публичный timeout не означает, что worker закончил читать proof/trust. При stop
  после всех поколений хост останавливает общий TLS worker, ждёт drained и на
  следующем обороте owner loop уничтожает worker до loop/buffers. Для зависшего
  foreign job нет принудительного free и обещания ограниченного времени остановки.
* `VALIDATE=200` — локальная проверка модели и материала, не проверка удалённой
  цепочки или свободного порта. Корректный, но чужой CA может получить `APPLY=200`:
  затем CONNECT будет отклонён. Некорректный материал и поздний конфликт bind дают
  `422`, занятость обоих слотов поколений — `503`; отказ не заменяет текущую ревизию.

| Бюджет | Граница |
|---|---|
| Клиенты и поколения | 4 публичных клиента на процесс, включая handshake; 2 связанных поколения до фактического destroy. На worker может готовиться ещё один несвязанный trust. |
| Один TLS binding | 4 контекста, 2 handshake, 16 операций, 128 КиБ очереди и 512 КиБ учтённых handshake bytes. Не обещание двух одновременных успешных handshake. |
| Общий TLS worker | 1 поток, 4 jobs до release, 64 КиБ на вход и 128 КиБ на сумму входов. Конфигурационный worker отдельный. |
| Общий пул SDK / FD | 32 буфера, 403 632 учитываемых байта; soft `NOFILE` ≥128. Не предел RSS и не резерв свободных FD. |

## Воспроизведение

Из корня core. Нужны Linux с `/proc`, права на отдельные net/mount/PID namespaces
и монтирование `/proc`, `ip` (iproute2), util-linux `unshare` с `--kill-child`, GNU
`timeout`, Python 3.9+, OpenSSL CLI с `req -addext`, GNU make, GCC и linker с
`--wrap`. Укажите абсолютные пути к `SDK`, `PROTOCOLS`, локальным `XRAY`, `NANO_BIN`
и архивам `NGTCP2_LIB`, `WOLFSSL_SERVER_LIB` с соответствующими `.cflags`
(профиль wolfSSL server, validate ECC import, POSIX time-safe). См. также
[сборку зависимостей Full/Nano](direct-tcp-budget.md#воспроизведение). Готовый
`steer-nano` используется только как отрицательный контроль, не пересобирается.

```sh
: "${SDK:?}" "${PROTOCOLS:?}" "${NGTCP2_LIB:?}" "${WOLFSSL_SERVER_LIB:?}" "${XRAY:?}" "${NANO_BIN:?}"
export SDK PROTOCOLS NGTCP2_LIB WOLFSSL_SERVER_LIB XRAY NANO_BIN
BUILD=$(mktemp -d)
make -C experimental/provider -j1 CC=gcc BUILD="$BUILD" named-vless-verified-test
```

Повторите последнюю строку с тем же `BUILD`, если входы сборки не менялись.
При смене SDK, архивов или флагов используйте новый `BUILD`. Агрегат вызывает:

* `named-vless-verified-xray-test` — обычный кандидат **без обёрток**, отдельный
  Full без capability, Nano, два TLS Xray и рабочий plaintext Xray. Проверяет байты
  через Apply, CA/имя, fail-closed, rollback и возврат FD. UDP/WAN не задействованы.
* `named-vless-verified-guard-test` — только `named-vless-tls-pause-test` и Xray;
  `NANO_BIN` не нужен. Линкерная обёртка удерживает реальный verifier до чтения
  proof/trust, затем сообщает его настоящий результат. Вторая однократно отклоняет
  создание VLESS после TLS bind. Нет подмены криптографического результата.

Каждый стенд поднимает только `lo` в собственном netns, с отдельным PID namespace
и `/proc`. При недоступных prerequisites нет fallback на сеть хоста или успешного
skip. [Фактические результаты приёмки](named-vless-verified-tls-results.md) не
являются замером ёмкости [plain VLESS 32/48/96](named-vless-tcp-budget.md).
