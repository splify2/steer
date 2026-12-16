# Параметры клиента Hysteria2

Сверка для ветки steer 2.4.10. Столбец «Было» относится к `75de384d`.
Параметры ниже описывают **узел подписки**. Конфиг приложения Hysteria целиком в steer не загружается.
[Примеры и синтаксис](hysteria2.md#формат-узла) приведены отдельно.

## Адрес, авторизация и TLS

| Hysteria и официальный URI | sing-box | Xray-core | Было | Стало в steer |
|---|---|---|---|---|
| `server`, схемы `hysteria2`, `hy2`, порт 443 | `server`, `server_port` | `protocol: hysteria`, `settings.version: 2`, `address`, `port` | Да | Обе схемы, DNS, IPv4, IPv6 в скобках. В JSON нужен порт или список портов |
| `auth`, URI `user[:pass]@` | `password` | `streamSettings.hysteriaSettings.auth` | Да | Пароль целиком до 191 байта. Различены `+` в userinfo и в query, поддержаны экранированные ключи JSON |
| `tls.sni`, URI `sni`, иначе хост | `tls.server_name` | `tlsSettings.serverName` | Да | Для IP проверяется SAN IP, расширение SNI с адресом не отправляется |
| `tls.insecure`, URI `insecure`, по умолчанию false | `tls.enabled: true`, `tls.insecure` | `allowInsecure` снят | URI и sing-box | Добавлены форма `t` и `skip-cert-verify` в Mihomo. Всегда проверяем явно заданный pin |
| `tls.pinSHA256`, URI `pinSHA256` | `certificate_public_key_sha256` сверяет **ключ** | `pinnedPeerCertSha256` | Один отпечаток, массив мог пропускаться | До четырёх SHA-256 DER листа, с `:` или `-`, список через запятую либо массив в JSON. В Mihomo поле `fingerprint`. Проверка до отправки пароля |
| `tls.ca`, `clientCertificate`, `clientKey` | `certificate`, `certificate_path`, `client_certificate`, `client_key` и варианты путей | `certificates` | Системные корни | Системные корни, без импорта клиентского ключа и произвольных файлов из подписки. При ошибке чтения корней соединение отклоняется |
| `tls.ech`, URI `ech` | `tls.ech` | `echConfigList` | Нет | ECH не реализован. В URI опция игнорируется, в sing-box узел с ней пропускается |
| HTTP/3, отдельного параметра ALPN в URI нет | `tls.alpn` | `tlsSettings.alpn` | `h3`, дополнительные поля sing-box не принимались | Всегда `h3`. Поля панели `alpn`, `fp`, `client-fingerprint`, `vcn` не меняют рукопожатие или проверяемое имя |

**Разница при проверке сертификата.** Hysteria с `insecure: false` требует обычной проверки
цепочки и дополнительно совпадения pin. В steer сохранено прежнее правило, при котором
отпечаток заменяет проверку цепочки. SPKI из sing-box имеет другой смысл, такой узел пропускается.
Если панель экспортировала только флаг отключения проверки, восстановить исходный pin из него нельзя.

## Транспорт и обфускация

| Hysteria | sing-box | Xray-core | Было | Стало в steer |
|---|---|---|---|---|
| `transport.type` по умолчанию `udp` | UDP | `streamSettings.network: hysteria` | QUIC поверх UDP | Без изменений |
| Порты и диапазоны в `server` | `server_ports` со строками `начало:конец` | `finalmask.udp[].type: udphop`, `settings.remotePorts` | Диапазон в URI, `mport`, Xray | Добавлены sing-box, `ports`, старый `quicParams.udpHop.ports`. Одиночный порт заменяет основной. До восьми диапазонов |
| `transport.udp.hopInterval` по умолчанию 30 с, минимум 5 с | `hop_interval` по умолчанию 30 с | `udphop.settings.interval` | Фиксированный период | От 5 до 3600 целых секунд. URI принимает `hop-interval`, `hop_interval`, `hopInterval`, также `5s` и `1m` |
| `minHopInterval`, `maxHopInterval` вместо фиксированного периода | `hop_interval`, `hop_interval_max` | Интервал `10-20`, `mode`, `remoteIPs` | Нет разброса | При каждом прыжке выбираются период до следующего прыжка и порт назначения, открывается новый локальный сокет. Предыдущий принимает до следующей смены. Смена IP не поддержана |
| `obfs.type`, URI `obfs`, по умолчанию нет | `obfs.type` | Маска `salamander` | Salamander и Gecko, в sing-box только Salamander | Добавлены `plain` в URI, Gecko в sing-box и оба вида в Mihomo. Неизвестный тип отклоняется |
| `obfs.salamander.password`, `obfs.gecko.password`, URI `obfs-password` | `obfs.password` | `settings.password` | Да | 4–128 байт. Правила query распространяются на пароли с пробелами и плюсами |
| `obfs.gecko.minPacketSize`, `maxPacketSize`, по умолчанию 512 и 1200 | `min_packet_size`, `max_packet_size` | `settings.packetSize` диапазоном | Только Xray | Также URI 3x-ui, sing-box, Mihomo и `fm`. Верхняя граница 2048 |
| TCP и UDP, сервер сообщает `Hysteria-UDP` | `network` строкой или массивом, по умолчанию оба | `hysteriaSettings.udpIdleTimeout` относится к серверу | Требовались оба транспорта | Соблюдаются `tcp`, `udp`, оба и пустой список, в Mihomo также `udp: false`. Запрет не считается сбоем узла |
| `fastOpen` по умолчанию false | Отдельного параметра HY2 нет | Отдельного параметра HY2 нет | Нет | `fastOpen=1` или `fast-open` в ссылке, `fast-open` в Mihomo. Данные уходят до TCPResponse, при отказе поток обрывается |
| `lazy` по умолчанию false | Жизненный цикл клиента sing-box | Жизненный цикл Xray | Нет | По умолчанию подключение при запуске. При `lazy=1` в URI или `lazy: true` в описании узла рабочий ждёт первого TCP или UDP. [Готовность и перевыбор](hysteria2.md#отложенное-подключение) |

## Скорость и QUIC

Имена Xray в таблице относятся к `streamSettings.finalmask.quicParams`. Для sing-box поля
QUIC располагаются на верхнем уровне исходящего. В ссылке поддерживаются имена полей окон
и таймеров из конфигов. Сам клиент Hysteria не переносит эти поля в URI.

| Hysteria | sing-box | Xray-core | Было | Стало в steer |
|---|---|---|---|---|
| `bandwidth.up`, `down`, по умолчанию 0 | `up_mbps`, `down_mbps` | `brutalUp`, `brutalDown` | Общий разбор чисел URI и Xray | Без единиц в Xray бит/с, в URI и Mihomo Мбит/с. Принимаются `bps`, `kbps`, `mbps`, `gbps`, `tbps`. В sing-box целые Мбит/с |
| `bandwidth.disableLossCompensation` по умолчанию false | `brutal_debug` управляет журналом | `brutalDisableLossCompensation`, `debug` | Нет | Компенсация потерь в патче ngtcp2. Переключателя и специального журнала нет |
| `congestion.type` по умолчанию `bbr`, также `reno` | Без заданной полосы BBR | `congestion` пусто, `brutal`, `bbr`, `reno`, `force-brutal` | BBR или Brutal | `congestion=reno` выбирает Reno вместо BBR. В Xray явные `reno` и `bbr` отменяют `brutalUp`. Принудительного Brutal нет |
| `congestion.bbrProfile` по умолчанию `standard` | `bbr_profile` | `bbrProfile` | BBR ngtcp2 | Профилей `standard`, `conservative`, `aggressive` из quic-go нет |
| `quic.initStreamReceiveWindow`, `maxStreamReceiveWindow` по 8 МиБ | `stream_receive_window` | Оба имени как в Hysteria | 8 МиБ на одного рабочего | При двух разных границах ngtcp2 увеличивает окно от начального до максимального по скорости чтения и RTT. При одной границе размер фиксирован |
| `quic.initConnReceiveWindow`, `maxConnReceiveWindow` по 20 МиБ | `connection_receive_window` | `initConnectionReceiveWindow`, `maxConnectionReceiveWindow` | 16 МиБ на одного рабочего | Тот же принцип. По умолчанию 16 МиБ. Для фиксированных 20 МиБ задайте `maxConnReceiveWindow=20971520` |
| `quic.maxIdleTimeout` по умолчанию 30 с | `idle_timeout` | `maxIdleTimeout` 30 с | Только `silence` | 4–120 с у узла. Явный `silence` приоритетнее, в том числе при пробе выхода |
| `quic.keepAlivePeriod` по умолчанию 10 с | `keep_alive_period` | `keepAlivePeriod`, при 0 клиент Xray не задаёт 10 с | Минимум из 10 с и трети простоя | Период 2–60 с, не больше трети простоя. Короткий срок сервера также учитывается |
| `quic.disablePathMTUDiscovery`, по умолчанию false | `disable_path_mtu_discovery`, `initial_packet_size` | `disablePathMTUDiscovery` | Нет настройки | Пробы PMTU включены. Отключаются через `disablePathMTUDiscovery=1`, поле sing-box или `disable-mtu-discovery: true` в Mihomo. Начальный размер пакета не задаётся |
| `quic.disableChromeParrot` по умолчанию false | `disable_chrome_parrot` | `disableChromeParrot` | Нет | TLS wolfSSL и QUIC ngtcp2 без имитации Chrome |
| `DisableGSO` в core, в приложении связан с mimic | — | `disableGSO` | Автоматически | `disableGSO=1` выключает UDP_SEGMENT. По умолчанию доступность определяет ядро. Приём через GRO настраивается независимо |
| Ограничения входящих потоков и stateless reset | `max_concurrent_streams` | `maxIncomingStreams`, `disableStatelessReset` | Нет настройки | Из подписки не настраиваются |
| `quic.sockopts.bindInterface`, `fwmark`, `fdControlUnixSocket` | Поля Dial, в том числе `bind_interface`, `routing_mark`, `detour` | `sockopt` | Метка от steer | Маршрут и метку задаёт выход steer. Ограничения пути sing-box могут приводить к пропуску узла |

По умолчанию рабочим выделяются доли 8/16 МиБ, минимум 2/4 МиБ соответственно.
Заданные окна принимаются от 16 КиБ до 64 МиБ, делятся между рабочими с минимумом 16 КиБ.
Единицы размеров — байты, KB, MB, KiB и MiB. `up` делится между активными отправителями.
Сервер получает `down` отдельно для каждого соединения. Предупреждение выводится один раз.
Для `Hysteria-CC-RX: auto` выбирается BBR или явно запрошенный Reno, при нуле остаётся свой предел, иначе меньший из двух.

## Настройки приложения и сервера

| Группа Hysteria | Аналог или назначение | Поддержка в steer до и после |
|---|---|---|
| `realm.stunServers`, `stunTimeout`, `punchTimeout`, `insecure`, `ipMode`, `portMapping.enabled/timeout/lifetime` | В sing-box `realm.server_url`, `token`, `realm_id`, `stun_servers`, `ip_version`, `port_mapping`, `http_client` | Нет службы согласования адресов Realm и обхода NAT |
| `mimic.enabled/interface/xdpMode/path/extraArgs` | Отдельный процесс Hysteria | Нет |
| `socks5.listen/username/password/disableUDP`, `http.listen/username/password/realm` | Локальные слушатели | Управляются отдельно от узла, настройки приложения не импортируются |
| `tcpForwarding[].listen/remote`, `udpForwarding[].listen/remote/timeout` | Перенаправление портов | Вне формата узла |
| `tcpTProxy.listen`, `udpTProxy.listen/timeout`, `tcpRedirect.listen` | Перехват трафика | Правила и слушатели создаёт steer |
| `tun.name/mtu/timeout`, `address.ipv4/ipv6`, `route.ipv4/ipv6/ipv4Exclude/ipv6Exclude` | Устройство и маршруты | Задаются на уровне выхода steer |
| `sniff`, `masquerade`, серверный `udpIdleTimeout` | Обработка запроса сервером | У клиента остаётся авторизация POST по HTTP/3. Успех требует статуса 233, обычный ответ сайта означает отказ |

## Что экспортируют панели

- 3x-ui `ed2edf6`, `internal/sub/service.go:1674–1835` и `clash_service.go:548–628`.
  Пишет URI с числовым портом и `mport`, размерами Gecko, списком pin и полями TLS. В YAML
  `fingerprint` обозначает сертификат, `client-fingerprint` задаёт вид клиента.
- Remnawave backend `6853666`, `src/modules/subscription-template/generators/`.
  В `xray.generator.service.ts:174–210` объект масок передаётся параметром `fm`.
  `mihomo.generator.service.ts:666–758` и `singbox.generator.service.ts:272–352`
  переносят разные наборы полей. При экспорте pin проверьте, остался ли сам отпечаток.
- В просмотренном Marzban `7f396db` нет генератора Hysteria2. Совместимость с иными
  версиями или форками Marzban этим сравнением не установлена.

Сверка по исходникам Hysteria `503144a` (`app/cmd/client.go:74–247, 334–621`,
`core/client/config.go`, `core/client/client.go`, `extras/transport/udphop/conn.go`),
sing-box `f2f39e6` (`option/hysteria2.go`, `option/http.go`, `protocol/hysteria2/outbound.go`)
и Xray-core `ea4ba94` (`infra/conf/hysteria.go`, `transport_method.go:767`,
`transport_finalmask.go:799,1307,1386`, `transport/internet/hysteria/dialer.go:87–219`).
Для URI использованы форматы приложения Hysteria и генераторов панелей.

## Проверка на loopback

`make hy2-interop-local-test` использует локальные переменные `HY2_SERVER`, `SING_BOX`
(исполняемые файлы), `NGTCP2_LIBRARY`, `WOLFSSL_LIBRARY` (архивы с соседними `.cflags`).
Нужны Python 3 и openssl. Сценарий запускает два независимых сервера на 127.0.0.1,
создаёт временный сертификат и передаёт события непосредственно дайлеру без TUN.
Проверяются первое открытие TCP и UDP при `lazy`, рост обоих окон с 16 до 64 КиБ
при быстрой выдаче данных, ответ после паузы 13,5 с с двумя сменами локального порта,
фрагментация UDP, допуск по второму pin, отказ в авторизации, смена форматов и обфускации.

В отдельном опыте после 3000 байт запроса передаётся FIN, цель ждёт 250 мс и отвечает
131072 байтами. С Hysteria 2.14.0 получено 0, с sing-box 1.14.7 получено 131072.
Без раннего FIN оба вернули 131072. В `core/server/copy.go:45–84` копирование заканчивается
по первому завершившемуся направлению, затем `core/server/server.go:343–353` закрывает оба
соединения. Искусственная задержка FIN не даёт гарантии и мешает протоколам, ожидающим EOF.
