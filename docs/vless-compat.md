# VLESS в Steer 2.4.10 и форматы панелей

Документ дополняет [руководство клиента](vless.md). Сверка на 12 декабря 2026 года
относится к исходящему VLESS. В колонке «Было» указано поведение базы `53088184`.
«Да» в обеих колонках означает, что соответствующая возможность уже работала.

Эталон JSON и поведения клиента — Xray-core `ea4ba94`. Формат ссылки проверялся
по генераторам 3x-ui `ed2edf6`, Remnawave `6853666` и Marzban `7f396db`.
Для второго клиента использованы исходники sing-box `f2f39e6`.
Локальные серверы для проверки обмена — Xray 26.11.9 (`676eaf6`) и sing-box 1.14.7.
Версия бинарника Xray и ревизия исходников различаются.

## Какие данные приносит подписка

| Источник | Где смотреть в эталоне | Что важно при импорте |
|---|---|---|
| 3x-ui | `internal/sub/service.go`, `json_service.go`, `clash_service.go` | Списки ссылок, JSON, YAML. У XHTTP отдельный `x_padding_bytes` бывает вместе с `extra`. У REALITY ключ может называться `password`. |
| Remnawave | `src/modules/subscription-template/generators/`, генераторы `xray`, `xray-json`, `mihomo` и `singbox` | В ссылке встречаются `mode=multi`, `authority`, `extra`, `pcs`, `vcn`, `pqv`. В JSON возможны `null` и старая форма `vnext`. Mihomo передаёт `packet-encoding: xudp`. |
| Marzban | `app/subscription/v2ray.py` | Ссылки с `urlencode`, в том числе пробелы как `+` в JSON параметра `extra`. Встречаются `splithttp`, `vnext` и `grpcSettings.user_agent`. |
| sing-box | `option/vless.go`, `protocol/vless/outbound.go` | В `outbounds` адрес задают `server` и `server_port`, пользователя — `uuid`. TLS, REALITY и uTLS находятся внутри `tls`, транспорт — в `transport`. |
| Clash / Mihomo | Генераторы 3x-ui и Remnawave | Узлы в `proxies`. Читаются блоки и записи в фигурных скобках, в том числе с CRLF. Клиент не разворачивает произвольные YAML-алиасы, группы и правила маршрутизации. |

Импорт извлекает узлы из списка ссылок, JSON-объекта с `outbounds`, массива
конфигураций или YAML. Поддержаны UTF-8 BOM и обёртка base64. Пустые элементы
массива, `null` вместо необязательного значения и неизвестные ключи пропускаются.
При чтении файла декодирование выполняется в том же буфере. Длина известных полей
проверяется после раскрытия `%XX`. В списке `outbounds` поля чужих протоколов не разбираются. В старом `vnext` читается
первый объект сервера, в его `users` — первый объект пользователя. В `extra` знак `+` обозначает пробел, для
буквального плюса пишите `%2B`. В пути и имени сервиса буквальный `+` сохраняется.

## Пользователь, UDP и мультиплексирование

Эталон — `infra/conf/vless.go`, `proxy/vless/account.go` и `proxy/vless/outbound/outbound.go`.

| Параметр Xray | Ссылка или другой формат и умолчание | Было | Стало |
|---|---|---|---|
| `address`, `port`, `id` | `vless://id@host:port`, IPv6 в скобках. UUID или 1–30 байт для вывода UUID | Да, id без раскрытия | Да, включая `%40` в id |
| `settings`, старое `vnext[].users[]` | Xray требует плоские настройки, `vnext` удалён | Обе формы | Обе формы для совместимости со старыми подписками |
| `flow` | Пусто, `xtls-rprx-vision` или `xtls-rprx-vision-udp443` | Любой непустой `flow` включал Vision на TCP | Только три перечисленные формы с учётом регистра. В ссылке раскрывается `%XX`, суффикс снимается в запросе. Неизвестное значение и имя узла видны в `skipped_reasons` |
| UDP/443 | Клиент Xray отклоняет обычный Vision на UDP/443, суффикс разрешает | Решение у маршрутизатора | Без изменения. У обеих форм по умолчанию XUDP |
| `encryption` | В актуальном JSON обязательно, `none` отключает. В ссылке часто опущено | Да | Да, опущенное и пустое по-прежнему означают `none` |
| `mlkem768x25519plus` | `native`, `xorpub`, `random`, затем `1rtt`/`0rtt`, параметры набивки, ключи X25519 и ML-KEM-768 | Да | Да, в том числе цепочка реле и замена просроченного билета |
| `packetEncoding` | В этом Xray такого ключа нет. Автовыбор XUDP при Vision или вне портов 53 и 443. В sing-box `packet_encoding` по умолчанию `xudp`, пустая строка отключает | Только с Vision | Правило Xray `singleXUDP` по порту назначения. Явное поле в ссылке и JSON, `packet_encoding` в sing-box и `packet-encoding` в YAML имеют приоритет. `xudp` всегда выбирает Mux, прочие строки (включая пустую) — команду 2 без `flow`. JSON `null` оставляет автовыбор. `packetaddr` не реализован |
| `multiplex.maxInnerConns`, `xudpMaxInnerConns` | Нули отключают пулы. Старый `outbounds[].mux` с `enabled` и `concurrency` больше не управляет этим в Xray | Нет | Один поток на цель, запасные соединения Steer |
| `multiplex.maxReuseTimes`, `xudpMaxReuseTimes`, `xudpProxyUDP443` | У включённого пула 1024, 1024, `reject`. Также `allow` и `skip` | Нет | Политика маршрутизации Steer, нет общей сессии Mux для разных целей |
| `level`, `email`, `seed`, `reverse` (`tag`, `sniffing`), `testpre`, `testseed` | Метаданные и возможности процесса Xray. `seed` в этой ревизии в аккаунт не копируется | Нет | Не импортируются. Для предварительных соединений у Steer свой пул |

Индексы в `nodes` и `vless-nodes` по-прежнему идут с нуля среди пригодных узлов.
После отказа ранее принятому узлу последующие индексы сдвинутся. При выборе
по номеру сверьте список после обновления. Имена из ссылок, YAML и `tag`
сохраняются. Суффикс `remarks` считается по всем исходящим VLESS до отсева,
поэтому после пропуска второго узла третий остаётся «Группа (3)».
В `skipped_reasons` одинаковые причины сгруппированы, у каждой приведён первый
пример. Если пригодных узлов нет и подписка отклонена, ответ об ошибке
включает первую причину. Прежний файл сохраняется.

## Транспорты

См. `infra/conf/transport_internet.go`, `infra/conf/transport_method.go` и
`transport/internet/grpc/{config,dial}.go`. Имя транспорта в ссылке задаёт `type`.

| Поле | Формат и поведение Xray | Было | Стало |
|---|---|---|---|
| `method`, `network` | `method` главнее, по умолчанию TCP | Только `network` | Оба, регистр имён транспортов не важен |
| `rawSettings`, `tcpSettings` | `raw` и `tcp`, первым берётся `rawSettings` | Неполный выбор секции | Да |
| `header.type` | Без заголовка или `none`. Для `http` есть `request` с `version`, `method`, `path` и `headers`, `response` с `version`, `status`, `reason` и `headers`. Панели пишут `headerType=http`, `host` и `path` | Только без HTTP | Так же. HTTP на TCP отклоняется с причиной |
| `wsSettings` | `ws`/`websocket`, `path`, `host`, `headers`, ранние данные `?ed=N` | Да | Да, только выбранная секция. `Host` из заголовков запасной |
| `heartbeatPeriod` | В ссылках Remnawave и JSON WS, ноль отключает периодические ping | Нет | Ответ на ping есть, собственного таймера нет |
| `httpupgradeSettings` | `httpupgrade`, `path`, `host`, `headers`, `?ed=N`. Клиент Xray отвергает `Host` внутри `headers` | Да | Да, включая выбор секции при соседнем `wsSettings` |
| `acceptProxyProtocol` | Серверное поле RAW, WS и HTTPUpgrade | — | Не применяется к исходящему соединению |
| `grpcSettings.serviceName` | `serviceName`, по умолчанию пусто. В sing-box `service_name`, в Mihomo `grpc-opts.grpc-service-name` | Простое имя | Кодирование сегментов и полный путь. `lab/1` даёт `/lab%2F1/Tun`. В `/a/b/Call\|Multi` последний сегмент задаёт методы |
| `multiMode` | `mode=gun` по умолчанию или `mode=multi` | Режим ссылки | Также JSON `multiMode: true` выбирает `TunMulti` |
| `authority` | `authority` в ссылке или JSON. Затем имя TLS, домен без REALITY, иначе цель с портом | Игнорировалось | Отдельный выбор с поддержкой IPv6, `host` не подменяет `authority` |
| `user_agent` | JSON. Пусто или `chrome`, `firefox`, `edge`, `golang` либо строка | Фиксированный `grpc-go/1.60.0` | Как в Xray, версии браузеров фиксированы, `golang` даёт пустое значение |
| `idle_timeout`, `health_check_timeout`, `permit_without_stream`, `initial_windows_size` | Нулевые значения оставляют настройки grpc-go | Нет | Собственные окна HTTP/2 и таймауты Steer |
| `address`, `port` в `streamSettings`, `sockopt` | Переопределения транспорта и сокета | Нет | Адрес берётся из настроек узла, сокетом управляет маршрутизатор |
| `finalmask.tcp`, маска `fragment` | `packets` (`tlshello` или номера записей), `length`, `delay`, `lengths`, `delays`, `maxSplit`. В ссылке — `fm` | Нет | Да, для ClientHello у TLS и REALITY. См. ниже |
| `kcp`/`mkcp`, `hysteria`, `masque`, `xdrive` | Отдельные реализации транспорта. Старые `http`, `h2`, `h3`, `quic` удалены как самостоятельные транспорты | Нет | Нет носителя VLESS этих типов. Плагин Hysteria2 самостоятельный |

### Нарезка ClientHello

Маска `fragment` из `streamSettings.finalmask.tcp` помогает там, где посредник
обрывает рукопожатие по имени сервера в ClientHello.

- `packets: "tlshello"` делит ClientHello на записи TLS длиной `length`. При одной
  нулевой `delay` все записи уходят одной отправкой, иначе каждая отдельно с паузой.
- Пустое `packets` и диапазон, начинающийся с 1, режут первую запись в сокет, то есть
  тот же ClientHello, на отдельные отправки. Следующие записи Steer не режет.
  Диапазон, начинающийся позже, на ClientHello не влияет и пропускается.
- В `lengths` и `delays` до 8 диапазонов, задержка до 1000 мс. Значения вне этих
  пределов и нулевая последняя длина исключают узел с причиной
  «негодный fragment в finalmask».
- Берётся первая маска `fragment`. У `downloadSettings` XHTTP маска своя.
- В Clash и sing-box этой настройки у узла нет, поэтому для них нарезка не включается.

## Остальные методы Xray и настройки сокета

Для этих секций поддержка в Steer не менялась. Это отдельные протоколы или
настройки процесса Xray. Присутствие невыбранной секции не мешает загрузке
другого транспорта. Значения по умолчанию приведены для Xray.

| Секция | Поля и значения по умолчанию | Было и стало в Steer |
|---|---|---|
| `kcpSettings` | `mtu` 1350, `tti` 50, `uplinkCapacity` 5, `downlinkCapacity` 20, `cwndMultiplier` 1, `maxSendingWindow` 2097152. В `Build` не передаются старые `header` и `seed` | Нет KCP поверх UDP |
| `hysteriaSettings` | `version` 2, `auth`, `udpIdleTimeout` 60 с. Серверный `masquerade` содержит `type`, `dir`, `url`, `rewriteHost`, `xForwarded`, `insecure`, `content`, `headers`, `statusCode` | Нет VLESS поверх Hysteria |
| `masqueSettings` | `host`, `path` (обычно `/.well-known/masque/ip/*/*/`), `user`, `pass`, `headers`, `warp` (`privateKey`, `publicKey`, `address`), `xmux` (1 соединение, 1800–3000 с) | Нет VLESS поверх MASQUE |
| `xdriveSettings` | `remoteFolder`, `service` (`google-drive`, `s3`, `template`, `local`), `secrets`, `template`, `s3` (`endpoint`, `region`, `bucket`, `pathStyle`), `xmux`. По умолчанию `segmentBytes` 524288, `flushIntervalMs` 20, `pollIntervalMs` 50, `maxPollIntervalMs` 500, `sessionTtlSeconds` 300, `concurrency` 8, `eagerWindowMs` 2000, `holeTimeoutMs` 30000 | Нет транспорта через хранилище объектов |
| `sockopt` | `mark`, `interface`, `tproxy`, `domainStrategy`, `dialerProxy`, `addressPortStrategy`, `penetrate`, `v6only`, `acceptProxyProtocol`, `trustedXForwardedFor`, `tcpFastOpen`, `tcpKeepAliveInterval`, `tcpKeepAliveIdle`, `tcpCongestion`, `tcpWindowClamp`, `tcpMaxSeg`, `tcpUserTimeout`, `tcpMptcp` | Не читаются. Метку и подложку определяет выход Steer |
| `sockopt.happyEyeballs`, `sockopt.customSockopt` | Для перебора адресов есть `prioritizeIPv6`, `tryDelayMs`, `interleave`, `maxConcurrentTry`. Для параметров ОС — `system`, `network`, `level`, `opt`, `value`, `type` | Адреса перебирает `trdial.c`. Произвольные параметры ОС из подписки не устанавливаются |
| `finalmask` | Наборы `tcp`, `udp` и объект `quicParams` | Из `tcp` читается `fragment`, остальные маски и параметры QUIC не импортируются |

## XHTTP

Эталон — `SplitHTTPConfig.Build` и `transport/internet/splithttp/{config,dialer,xpadding,hub}.go`.
Значения в `extra` передают объектом в JSON и строкой JSON с процентным кодированием в ссылке.
При импорте из Mihomo имена находятся в `xhttp-opts`.

| Поле | Формат и умолчание Xray | Было | Стало |
|---|---|---|---|
| `xhttpSettings`, `splithttpSettings`, `extra` | `xhttp`/`splithttp`. Первая секция приоритетна, `extra` заменяет остальные поля кроме `host`, `path`, `mode` | Плоский поиск отдельных имён | Выбор секции и объекта независимо от порядка ключей. Вложенные одноимённые ключи не мешают |
| `mode` | `auto` выбирает `stream-one` с REALITY, иначе `packet-up`. При REALITY с отдельным скачиванием выбирается `stream-up` | Три режима | Все три режима, включая выбор при отдельном скачивании. Транспорт HTTP/2, включая h2c без TLS. Ветвей HTTP/1.1 и HTTP/3 нет |
| `host`, `path` | Имя узла HTTP, затем SNI, затем адрес. Пустой путь даёт `/` | Не хватало YAML host, query попадала до сессии | Сохраняется `host` из YAML, кодируется путь, query следует за сессией и номером POST |
| `headers` | Словарь строк без `Host`. Поддерживается параметр `User-Agent` | Игнорировался | На GET и каждом POST, включая два специальных пакетных варианта. Общий предел поля 191 байт со служебными метками. Имена HTTP/2 строчные. Недопустимые заголовки и переполнение исключают узел |
| `xPaddingBytes` | Число или диапазон. Ноль и отсутствие дают 100–1000 | Ноль мог дать пустую набивку и HTTP 400 | Ноль исправлен. В ссылке также `x_padding_bytes` из 3x-ui, в YAML `x-padding-bytes` |
| `xPaddingObfsMode` | `false` использует `Referer` и `x_padding` | Обычная набивка и два специальных пакетных варианта | Добавлен `true` с сессией и номером в пути во всех трёх режимах |
| `xPaddingPlacement`, `xPaddingKey`, `xPaddingHeader` | `queryInHeader`, `x_padding`, `X-Padding` при включённой опции | Два специальных варианта | При обычном расположении сессии поддерживаются `queryInHeader`, `header`, `cookie`, `query` |
| `xPaddingMethod` | `repeat-x` или `tokenish` | Оба в специальных вариантах | Оба при включённой обфускации до 1000 байт. `tokenish` без включения опции по-прежнему исключает узел |
| `noGRPCHeader` | `false`, в YAML `no-grpc-header` | Игнорировалось | При `true` нет автоматического Content-Type на потоковом POST |
| `sessionIDPlacement`, `sessionIDKey`, `seqPlacement`, `seqKey` | Оба по умолчанию `path`. Для query/cookie — `x_session`, `x_seq`, для header — `X-Session`, `X-Seq` | Частично | `path` и сочетания с `seqPlacement=query` из [таблицы клиента](vless.md#формат-подписки). В обоих вариантах можно передать дополнительные `headers` |
| `sessionIDTable`, `sessionIDLength` | UUID при пустой таблице. Возможны именованные алфавиты и свой ASCII. В YAML `session-table`, `session-length` | UUID | UUID v4, параметры алфавита и длины не применяются |
| `uplinkHTTPMethod`, `uplinkDataPlacement`, `uplinkDataKey` | `POST`, `auto`/`body`. Возможны заголовки `X-Data` и cookie `x_data` | Частично | Тело POST или специальный пакетный вариант с заголовками и GET/POST. Данных в cookie нет |
| `uplinkChunkSize` | В заголовках по умолчанию 3000–4000, в cookie 2048–3072 байта | Фиксировано | В заголовках до 3500 знаков на часть, до 4000 исходных байт на пакет |
| `scMaxEachPostBytes` | 1 000 000, YAML `sc-max-each-post-bytes` | Число или диапазон | Также в `extra`. Steer выбирает размер для каждого POST |
| `scMinPostsIntervalMs` | 30 мс | Нет | В `packet-up` первый запрос отправляется сразу. До следующего действует таймер сеанса. Число или диапазон в мс, в YAML `sc-min-posts-interval-ms` |
| `noSSEHeader`, `scMaxBufferedPosts`, `scStreamUpServerSecs`, `serverMaxHeaderBytes` | Серверные поля, по умолчанию `false`, 30, 20–80 с, 8192 байта | — | Не настраивают клиент |
| `xmux` | Без `xmux` и у пустого блока `maxConnections=3`, `hMaxRequestTimes=600-900`, `hMaxReusableSecs=1800-3000`. Ещё `maxConcurrency`, `cMaxReuseTimes`, `hKeepAlivePeriod` | Нет | Общие соединения HTTP/2. Поддержаны все шесть полей. В YAML — `xhttp-opts.xmux` с именами через дефис, например `max-concurrency`. Поле `reuse-settings` не применяется |
| `downloadSettings` | По умолчанию нет. Отдельная конфигурация потока для скачивания | Нет | Собственные `address`, `port`, `network`, `security` и настройки XHTTP в JSON или `extra`. Для `stream-up` и `packet-up`. Вложенное скачивание и сочетание с `stream-one` исключают узел |
| `h2Params` | Настройки сервера HTTP/2 в `splithttp/hub.go` | Нет | Клиент их не применяет |

### Общие соединения и раздельное скачивание

Все профили XHTTP используют общий цикл HTTP/2. Если `xmux` отсутствует,
пуст или все шесть полей равны нулю, действуют умолчания Xray.
Первые три сеанса одного профиля по мере необходимости открывают по связи
(`maxConnections=3`). Следующий сеанс случайно выбирает одну из пригодных.
Ограничения числа сеансов `maxConcurrency` и `cMaxReuseTimes` равны нулю
(без лимита). Для каждой новой связи отдельно выбираются число запросов
из `600-900` и срок из `1800-3000` секунд. Как в `crypto.RandBetween` Xray,
верхняя граница исключена. У `downloadSettings` свой пул с теми же умолчаниями.

При ненулевом поле `xmux` остальные поля остаются нулевыми, если не заданы.
Отдельного выключателя в Xray нет. Чтобы не делить связь между одновременными
сеансами, задайте `"xmux": {"maxConcurrency": 1}`. Чтобы каждый новый сеанс
получал новую связь даже после закрытия предыдущего, задайте
`"xmux": {"cMaxReuseTimes": 1}`. GET и POST одного сеанса могут идти по одной связи.

У `packet-up` без заданного интервала между POST действует 30 мс.
Нулевой интервал также выбирает 30 мс. Диапазон с нулевой нижней и положительной
верхней границей отключает ожидание, как в Xray.

- `maxConcurrency` ограничивает число одновременных сеансов на связи.
  При собственных настройках `maxConnections` открывает связи до заданного
  числа и затем распределяет сеансы по нагрузке. Одновременно задавать два
  положительных предела нельзя.
- `cMaxReuseTimes` считает сеансы, включая первый. `hMaxRequestTimes` считает
  запросы, в том числе GET и каждый пакет. `hMaxReusableSecs` ограничивает
  возраст связи для новых запросов. Значения можно задавать диапазонами.
  При исчерпании лимита запросов, истечении времени или GOAWAY следующий
  пакет получает новую пригодную связь. Принятые потоки продолжают обмен.
- `hKeepAlivePeriod` задаёт секунды без чтения до периодического PING.
  Ноль означает 45 с на занятой связи. Явно заданный положительный период
  действует и на свободной. На ответ даётся 15 с. Steer хранит до восьми
  свободных соединений на процесс до 300 с.
- Перед открытием сеанса после 25 с без чтения Steer ждёт подтверждения
  одного общего PING до 600 мс. При молчании он один раз меняет связь
  до отправки заголовков. Отрицательный `hKeepAlivePeriod` выключает
  оба вида PING, тогда после паузы сразу выбирается свежая связь.
- Скачивание использует тот же идентификатор сеанса. Ему нужны адрес,
  порт и транспорт `xhttp` или `splithttp`. Можно выбрать собственные путь,
  Host, заголовки, `xmux` и защиту `none`, `tls` или `reality`. Проверка
  сертификатов следует правилам выхода для обоих направлений. Вложенная
  конфигурация `download-settings` в YAML не поддержана.

Пример блока `xhttpSettings` для двух TLS-адресов одного сервера с общей
таблицей сеансов. Защита выгрузки задаётся во внешнем `streamSettings`.

```json
{
  "path": "/up",
  "mode": "packet-up",
  "xmux": {"maxConcurrency": 4, "hMaxRequestTimes": "600-900"},
  "scMinPostsIntervalMs": "30-50",
  "downloadSettings": {
    "address": "down.example.org",
    "port": 443,
    "network": "xhttp",
    "security": "tls",
    "tlsSettings": {"serverName": "down.example.org", "alpn": ["h2"]},
    "xhttpSettings": {"path": "/down", "xmux": {"maxConnections": 2}}
  }
}
```

## TLS и REALITY

Эталон — `infra/conf/transport_security.go`, `transport/internet/tls/tls.go` и
`transport/internet/reality`. Принимаемые форматы значения важнее сходства имён.
В частности, отпечаток ClientHello, хеш сертификата и хеш открытого ключа
проверяются разными механизмами.

| Поле | Ссылка, альтернативное имя и поведение Xray | Было | Стало |
|---|---|---|---|
| `security` | `none` по умолчанию, `tls`, `reality`. REALITY в Xray разрешена для RAW, XHTTP и gRPC | Возможна подмена полей соседней секцией | Читается только активная секция. Steer сохраняет и ранее допустимые сочетания |
| `serverName` | `sni`, `server_name` в sing-box, `servername` в Mihomo | Да | Также процентная запись в ссылке. В TLS запасное имя — домен узла. IP без SNI отклоняется. У REALITY SNI может отсутствовать |
| `alpn` | Список, в ссылке через запятую. У Xray набор на проводе также зависит от uTLS и транспорта | Браузерная пара или HTTP/1.1 у Upgrade | Для TLS отдельно `h2`, `http/1.1` или оба в указанном порядке. Иначе пара `h2,http/1.1`. Для WS и HTTPUpgrade только HTTP/1.1. REALITY оставляет профиль браузера |
| `fingerprint` | `fp`, `tls.utls.fingerprint` или `client-fingerprint`. В Xray пустое имя выбирает Chrome | Chrome, Firefox, Safari и `random` | Имена без учёта регистра, включая `HelloFirefox_148`, `HelloSafari_26_3` и соответствующие `_Auto`. `random` выбирает одно из трёх семейств на процесс |
| Другие uTLS-профили | `ios`, `android`, `edge`, `360`, `qq`, `randomized`, `randomizednoalpn`, `hellogolang`, исторические версии и `unsafe` зависят от реализации Xray и типа защиты | Нет | Имена без отдельного профиля дают Chrome. Нет побайтовой эквивалентности всем версиям uTLS |
| `pinnedPeerCertSha256` | `pcs`, SHA-256 DER в hex, через запятую. В YAML это `fingerprint` | Да | Да. Лист и удостоверяющий центр проверяются по-разному, см. [проверку сертификата](vless.md#проверка-сертификата-узла) |
| `verifyPeerCertByName` | `vcn`, имена через запятую | Да | Да |
| `pinnedPeerCertificateChainSha256` | Старое закрепление цепочки, отсутствует в текущем `TLSConfig` | Игнорировалось | Узел отклоняется с пояснением даже при наличии `pcs` или разрешённом `insecure`. Хеш цепочки не равен хешу сертификата или SPKI. У Xray проверяется только выбранная секция защиты |
| `certificate_public_key_sha256` | sing-box, SHA-256 SPKI | Да | Да, отдельно от `pcs` |
| `allowInsecure` | `allowInsecure`/`insecure`, `skip-cert-verify` в YAML. Xray удалил `allowInsecure: true` | Требует разрешения в спеке | Как прежде, подписка сама не отключает проверку |
| `echConfigList` | `ech`, `ech-opts.config`, `tls.ech.config` | Готовый список base64 | Да, X25519, HKDF-SHA256 и AES-128-GCM либо ChaCha20-Poly1305. Нет DNS-загрузки, `echSockopt`, HRR с ECH и повтора с открытым именем |
| `minVersion`, `maxVersion`, `cipherSuites`, `curvePreferences` | В ссылках встречается `cs` | Нет | Согласуется TLS 1.3, наборы задаёт профиль клиента. При поддержке обеих сторон есть гибрид X25519MLKEM768 |
| `enableSessionResumption`, `disableSystemRoot`, `useSystemCA` | Политика сеансов и хранилищ Xray | Нет | Свои корни и политика доверия. Билет VLESS encryption не является билетом TLS |
| `certificates`, `rejectUnknownSni`, `echServerKeys`, `masterKeyLog` | Ключевые материалы, серверные параметры и диагностика | Нет | Из подписки не загружаются. Вложенные `certificateFile`, `certificate`, `keyFile`, `key`, `usage`, `ocspStapling`, `oneTimeLoading` и `buildChain` не применяются |
| REALITY `password` / `publicKey` | `pbk`, `public_key` в sing-box, `reality-opts.public-key` в Mihomo. Ключ X25519 в base64url | Только `publicKey` в Xray JSON | Непустой `password` приоритетен при любом порядке полей. `pbk` раскрывает `%XX` |
| `shortId` | `sid`, `short_id`, `short-id`. От 0 до 16 hex-цифр, чётная длина | Да | Также процентная запись. Формат проверяется при сборке ClientHello |
| `mldsa65Verify` | `pqv`, в YAML `reality-opts.mldsa65-verify` или `pqv` | Да | Да. При наличии ключа обязательна корректная подпись ML-DSA-65 |
| `spiderX` | `spx`, по умолчанию `/`. Относится к запасному посещению сайта при неудаче REALITY | Нет | Дополнительные HTTP-запросы к сайту не выполняются |
| Сервер REALITY | `show`, `target`/`dest`, `type`, `xver`, `serverNames`, `privateKey`, `minClientVer`, `maxClientVer`, `maxTimeDiff`, `shortIds`, `mldsa65Seed`, `limitFallbackUpload`, `limitFallbackDownload` | — | Не импортируются. Версия клиента в `session_id` — 26.11.9. Проверено на локальном Xray с `minClientVer` и `maxClientVer`, равными 26.11.9 |

## Проверки на локальных серверах

Обычные тесты `submatch`, `subpq`, `grpcmatch`, `xhupmatch`, `xhttp-wire-test`,
`pqfallbackmatch` и `tunnelmatch` не требуют внешнего сервера. Для проверки с
независимым сервером нужны локальные исполняемые файлы и уже собранный wolfSSL
с файлом флагов `.cflags`. Пример для Xray с переменными `WOLFSSL_LIB` и `XRAY`
и для sing-box с `SINGBOX` приведён ниже.

```sh
python3 tests/transportprobe_build.py --wolfssl-library "$WOLFSSL_LIB" --output build/transportprobe
python3 -B tests/transport_interop.py --probe build/transportprobe --xray "$XRAY" --xmux
python3 -B tests/transport_interop.py --probe build/transportprobe --xray "$XRAY" --xmux --relay-sing-box "$SINGBOX"
python3 -B tests/transport_interop.py --probe build/transportprobe --xray "$XRAY" --subscription --network grpc
python3 -B tests/transport_interop.py --probe build/transportprobe --xray "$XRAY" --subscription --xhttp-padding 0
python3 -B tests/transport_interop.py --probe build/transportprobe --xray "$XRAY" --subscription --padding-place cookie
python3 -B tests/transport_interop.py --probe build/transportprobe --sing-box "$SINGBOX" --subscription --network ws
```

Без `--xmux` стенд XHTTP проверяет четыре разных ответа на трёх TCP-соединениях.
Вариант `--subscription` читает ссылку, Xray JSON и YAML без блока `xmux`.
В режиме `--xmux` стенд задаёт собственные пределы, открывает два сеанса,
считает TCP-соединения и сверяет два разных ответа. В `stream-up` и `packet-up` скачивание идёт через другой порт.
В `packet-up` проверяются три запроса по 16 байт или меньше с интервалом 75 мс.
XHTTP принимает Xray 26.11.9. У sing-box 1.14.7 нет входа XHTTP, поэтому
`--relay-sing-box` проверяет передачу обоих направлений через его TCP-входы.
Для проверки собственного транспорта sing-box служит пример с WS.

Стенд запускает временный сервер и эхо на петлевом адресе. Профили собираются
из примеров формата панелей, без загрузки пользовательской подписки. Стенд
подставляет локальный адрес, порт и тестовый UUID, доверяет временному сертификату.
В `packet-up` сервер ограничивает POST 24 байтами, чтобы проверить разбиение
запроса. Для gRPC с Xray клиент читает старый `vnext`, для REALITY — `password`
при наличии устаревшего `publicKey`. Успешное эхо проверяет обмен в данном случае. Содержимое заголовков
проверяют отдельно по HPACK, проверку сертификатов и ECH — отдельные стенды.
У `--padding-place` есть четыре значения из таблицы XHTTP. Параметр `--reality-mask`
при `--network tcp --reality` принимает путь к серверу из `tests/transport_oracle.go`.
В этом режиме Xray принимает только версию клиента 26.11.9. Обычный и
гибридный ClientHello сверяются с образцами в `tests/hellofreeze.c`.

Для UDP стенд `tests/xudp.sh` использует `xudpprobe` из `tests/ext-test.sh`.
Порты назначения 53 и 443 Xray перенаправляет на местное эхо. Стенд сверяет
команду по журналу Xray, поскольку при неверном выборе формата эхо тоже
может вернуться. Для sing-box с Vision оставьте XUDP включённым.
