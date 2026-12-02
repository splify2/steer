# Managed Full на Linux: именованный VLESS/TCP с проверкой TLS 1.3

Это отдельный профиль прототипа ветки. Нужны одновременно бинарник
`steer-prototype-named-vless-tls` и флаг ниже. Без каталога состояния режим **volatile**:

```sh
"$BUILD/steer-prototype-named-vless-tls" --config spec.json --control ctl.sock --named-vless-verified-tls
```

Обычный Full и Nano такую опцию не принимают. Без опции новый бинарник не принимает
TLS-документ. Профиль не входит в `all`, пакетный VLESS или SKU Nano. Единственное разрешённое сочетание — с `--state-dir DIR`
([сохранение и восстановление](#сохранение-и-восстановление)). Опции ёмкости, WG
и `--experimental-durable-split` с этим профилем несовместимы.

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

## Сохранение и восстановление

```sh
# DIR — уже существующий закрытый каталог владельца процесса (например, mode 0700).
"$BUILD/steer-prototype-named-vless-tls" --config spec.json --control ctl.sock \
  --named-vless-verified-tls --state-dir "$DIR"
```

Это тот же loopback-профиль с лимитами 4/2 и теми же private-job pins, не новый
вариант VLESS. Используется [стандартный atomic store](prototype_store.md): один
владелец `.writer.lock`; `config.json` (0600) содержит только `revision`, метку
`format: steer-spec-v3` и канонический `document` с env-ссылками. Ни значения
UUID, ни пути из env, ни байты CA, ни флаг запуска в запись не входят. Не
помещайте в каталог сами файлы секретов. `GET` и `STATUS` показывают `persistence`.

* При первом запуске без записи `--config` задаёт ревизию 1. До `READY` хост
  готовит runtime и выполняет начальную запись. При restart *существующая*
  запись имеет приоритет: строгий профиль проверяется заново, UUID и CA читаются
  из текущего окружения. Негодный CA или повреждённая запись — отказ запуска,
  без замены записью из seed. Хранилище само не включает TLS без флага.
* Для ротации оператора: атомарно замените PEM по тому же пути, затем пришлите
  **тот же документ** в `APPLY` с текущей ревизией. Это не no-op. `VALIDATE`
  разрешает актуальные refs, но не публикует trust и не пишет на диск. Старый
  CONNECT сохраняет прежний binding; новый после Apply использует новый снимок.
  До Apply новые соединения используют старый снимок даже после замены файла.
  После restart файловый CA перечитывается **без** увеличения сохранённой ревизии.
* Битый PEM, leaf вместо CA или недоступный путь дают `422` до записи. Но
  корректный CA чужого издателя невозможно отличить локально: `APPLY=200`
  сохраняет ревизию, последующий CONNECT отказывает без fallback. Это **не**
  rollback. Вернуть доверие можно новым Apply с правильным CA.
* На один хост по-прежнему один TLS worker и один конфигурационный worker; в
  режиме с диском добавляется только **уже существующий** последовательный
  writer store. После prepare owner проверяет CAS (`409` при несовпадении),
  состояние запроса и его deadline. Просроченный prepare или неполный bind
  не передаётся writer’у. Занятый worker или оба слота дают `503`.
* После передачи **полного** кандидата writer’у отключение клиента не отменяет
  транзакцию. Ошибка до `rename` — старая ревизия и runtime. Если `rename`
  состоялся, но `fsync` каталога не прошёл, файл уже виден: `APPLY` отвечает
  `503`, **`applied:true`, `durability_uncertain:true` и новая ревизия**. Runtime
  соответствует видимой записи. Это не поздний результат prepare и не гарантия
  сохранности после потери питания. После потерянного ответа проверяйте `GET` и
  ревизию, а не повторяйте Apply вслепую. Stop ждёт writer и private jobs; время
  остановки при зависшем I/O не гарантируется.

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

**Отдельная проверка `--state-dir`** из того же каталога core:

```sh
make -C experimental/provider -j1 CC=gcc BUILD="$BUILD" named-vless-verified-state-test
```

Нужны те же локальные зависимости и права на namespaces, но не `NANO_BIN`.
Обычный Full передаёт байты через два настоящих Xray с одинаковым SNI и разными
CA. Прозрачный loopback TCP-посредник выбирает peer только для нового сокета:
документ, порт и DNS-имя не меняются. Отдельно проверяются сбои fsync с
тестовой `.so`, реальный deadline чтения CA и удержание verifier при SIGTERM
с отдельным guard-бинарником. В нормальном сетевом прогоне нет инъекций.
См. [фактический результат durable-gate](named-vless-verified-state-results.md).
