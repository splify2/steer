# Telegram → WebSocket: сверка с апстримами на 3 декабря 2026 года

## Что нового в мосте (SteerUI)

Все четыре переключателя — **настройки плагина**, тип `boolean`, по умолчанию **выключены**. Применяются при перезапуске помощника. Для уже работающего выхода менять спеку не нужно.

| Ключ | Подпись | Когда включать |
|---|---|---|
| `default_domains` | Использовать встроенный список доменов Cloudflare | Если нужны чужие публичные посредники в дополнение к своим. 20 зон поставляются с плагином; роутер не скачивает список. |
| `cf_balance` | Чередовать домены Cloudflare | Если один домен перегружен. Меняется первая зона каждого **нового дозвона**, в том числе в тёплый запас. Не делит один поток или файл между зонами. |
| `cf_priority` | Пробовать Cloudflare до прямого WebSocket | Если прямой WS Telegram у ДЦ2/4 часто молчит. Это приоритет **между WS-путями**, не запрет прямого TCP или WARP. |
| `upstream_ipv6` | Разрешить IPv6 для подключения к WebSocket | Если у роутера есть рабочий IPv6 до точек. A и AAAA пробуются в системном порядке; перехват клиентов остаётся IPv4. |

У чужого посредника видны адрес роутера и характеристики трафика. Если приемлемы только свои посредники, оставьте `default_domains` выключенным. `domains` пополняет список в заданном порядке; одинаковые DNS-имена учитываются один раз независимо от регистра. `domain` можно опустить, если включён `default_domains` или список `domains` содержит домен.

**Локализация.** Проверена панель splify2 `v26.11.7 (29.11.2026)`: [rpcd отдаёт схему без преобразования][panel-rpc], [autoform передаёт тексты в `T()`][panel-form], [rpcd собирает словари включённых плагинов][panel-lang]. Поэтому английские `title` и `description` — в схеме, их буквальные переводы — в `plugins/tgws/i18n/core/ru.json`. `settings.<имя>.title` из `i18n/ru.json` эта форма не читает. Манифест `plugin.json` не менялся.

## С чем сравнивали

Проверены Git-история, `HEAD` ветки по умолчанию и последние опубликованные релизы GitHub. Даты — даты публикации (UTC). Ссылки на исходники закреплены за коммитами, не за плавающим `main`.

| Проект | Срез | Источники и лицензия |
|---|---|---|
| Flowseal (Python) | `v1.12.0` · 23.11.2026 · `3fc8b9e` | [Список зон][zones], [настройки][py-config], [приоритеты fallback][py-bridge], [CF-дозвон][py-dial], [ДЦ и WS-пути][py-dc]. [MIT][py-license]. |
| valnesfjord (Rust) | `v2.7.3` · 02.12.2026 · `944256c` | [CLI и нормализация][rs-cli], [таблица назначений][rs-socks], [выбор имени и повтор][rs-ws], [встроенный резерв][rs-domains], [заметки выпуска][rs-news]. [MIT][rs-license]. |
| spatiumstas (Go MTProto) | `0.14` · 23.11.2026 · `fc6d64a`, ветка `main-go` | [Константы][go-data], [состояние доменов][go-pool], [транспорт][go-dial], [жизненный цикл][go-server]. В [пакетном Makefile][go-license] заявлена MIT, отдельного корневого LICENSE в этом срезе нет. |
| d0mhate (Go Manager) | `v1.4.1` · 01.05.2026 · `57a83f3` | Это и SOCKS5, и MTProto, не только установщик. [Адреса][mgr-dc], [конфигурация и встроенный список][mgr-config], [ротация][mgr-balance], [соединение WS][mgr-ws]. [MIT][mgr-license]. Майская ветка [preview][mgr-preview] не является новым стабильным выпуском. |

Перенесены данные публичного списка и соответствия адресов, а не реализации шифрования, сетевые библиотеки, установщики или исходники этих проектов.

## Происхождение зон

Порядок после декодирования: Flowseal, список загрузки Rust и встроенный список Go совпадают. Встроенный резерв Rust — первые пять, Manager — первые восемь. Объединение содержит 20 уникальных имён.

| Зоны | Закреплённые источники |
|---|---|
| `pclead.co.uk`, `offshor.co.uk`, `cakeisalie.co.uk`, `noskomnadzor.co.uk`, `lovetrue.co.uk` | [Flowseal][zones], [Go][go-data], [Rust: загрузка][rs-domains], [Rust: резерв][rs-domains], [Manager][mgr-config] |
| `sorokdva.co.uk`, `pyatdesyatdva.co.uk`, `kartoshka.co.uk` | [Flowseal][zones], [Go][go-data], [Rust: загрузка][rs-domains], [Manager][mgr-config] |
| `sorokodin.co.uk`, `pyatdesyatodin.co.uk`, `notelega.co.uk`, `ebally.co.uk`, `nebally.co.uk`, `havegreatday.co.uk`, `pomogite.co.uk`, `fixtelega.co.uk`, `sadnews.co.uk`, `onedaychamp.co.uk`, `stopblocking.co.uk`, `nothingthere.co.uk` | [Flowseal][zones], [Go][go-data], [Rust: загрузка][rs-domains] |

## Сопоставление

| Возможность | Flowseal | rs | Go | Go Manager | steer 2.3.0 → решение |
|---|---|---|---|---|---|
| Кто подключается | MTProxy-клиент | MTProxy, отдельно SOCKS5 только для Telegram | MTProxy | SOCKS5 и MTProto | **Не переносить входы**: у нас IPv4 TCP redirect из LAN; назначение известно через `SO_ORIGINAL_DST`. Ни порта для приложения, ни секрета ему не нужно. |
| Публичные CF-зоны | 20 встроенных; обновление файла, проверка минимального числа зон | `--default-domains` добавляет список Flowseal при старте, 5 встроенных на случай неудачи, фоновый повтор | 20 встроенных; свой список/URL, периодическое обновление | 8 встроенных; источники встроенный/заданный | Были только `domain` и `domains`. **Добавлен** явный выбор снимка из 20. Без загрузчика: доступность GitHub, имена посредников и время запуска не должны меняться без решения владельца. |
| Как делится нагрузка | Выбор для ДЦ, перемешанный резерв, запоминает успех | RR независимо по зонам и Workers; участвует и прогрев | Удачный домен ДЦ, перемешанные запасные, лимит попыток | RR при включённом балансировщике | Были порядок списка, `pick`, отставки. **Добавлен** `cf_balance`: один атомарный счётчик на процесс выхода; успешный замер WS не закрепляет домен поверх ротации. Явная `routes: N ws …` важнее ротации; измеренный/явный `direct` продолжает действовать. |
| Приоритет транспорта | Прямой WS при настроенном ДЦ; затем Worker/CF/TCP | Настраиваемый порядок классов; прежний `--cf-priority` разворачивается в порядок доступных транспортов | Прямой WS можно отключить для конкретного ДЦ; затем Worker/CF/TCP | `UseCFProxyFirst` у обоих входов | **Добавлен** `cf_priority`: меняет местами CF и прямой WS, оставляя живой прямой WS запасным в бюджете трёх доменов. Не заменяет порядок прямых TCP-маршрутов, WARP или ручной WS-домен. Если все кандидаты отставлены, один всё же проверяется. |
| Адрес назначения, медиасоединения, 203 | Знает номер из init; таблица *исходящих* IP ДЦ1–5,203 | Для SOCKS есть также точная карта назначений IPv4/IPv6 и адреса медиа | Таблица исходящих TCP IP, не таблица перехвата | Карта точных IPv4/медиа и префиксов IPv6 | **Исправлены исключения** `/32` внутри известных подсетей: `149.154.175.101` и `.102` → 3, `149.154.167.118` → 4, `91.105.192.100` → 203. Соседей не перемаркировываем. Знак из init важнее IP; по умолчанию не объявляем адрес исключительно медийным. `dc_addresses` по-прежнему может переопределить `/32` и указать `media`. |
| Имена WS | Прямо `kwsN[-1]`, у CF `kwsN` | То же, `kws203` у CF, не `kws2` | Прямой WS и CF различаются, у CF исходный номер | `WSDomains` отдельно от `CFWSDomain` | **Уже есть** `/apiws`, `kwsN-1` для прямой медийной точки, отдельный `kws203` у посредника. **Исправлено**: `203 ws …` и `203m direct` действительно участвуют в выборе; где нет своей строки, сохранено наследование от 2. |
| Обфускация, границы сообщений | Снимает входной секрет, строит исходящий init, разбирает MTProto-пакеты | Аналогично; различает клиентские режимы | Аналогично; splitter | Есть отдельные SOCKS и MTProxy обработчики | **Уже есть** abridged/intermediate/padded (`ef/ee/dd`), правка номера без смены ключа и пакетная нарезка. Перешифрование по proxy-secret здесь испортило бы исходный поток. |
| Test DC | Сдвиг 10000, `/apiws_test`, принудительный test-режим; обычный CF не используется | Обычный `/apiws` | Обычный `/apiws` | Путь WS настраивается | **Перенесено распознавание** явного ±10001…10003: оставить соединение исходному адресу, не подменять номер production-ДЦ. Не добавлять глобальный test-режим или произвольный путь: общая зона не становится тестовым сервером от смены URL. ДЦ203 — не такой тестовый номер. |
| HTTP/2 медиа и Workers | Отдельный транспорт к `/api`; Worker туннелирует TCP к IP ДЦ | H2 сессии медиа, `--no-h2`, Worker | Worker, резерв/прогрев; CF-медиа по WS | В рассматриваемом релизе обычный WS | **Не переносить как опции WS**: H2 требует преобразования MTProto-конвертов и мультиплексирования, а Worker — отдельного сервера, адреса назначения в запросе и своей политики квот. Для опубликованных DNS-зон и прозрачного `/apiws` это не исправление пути. |
| TLS, fake-TLS и открытый HTTP | Проверяет цепочку; fake-TLS на входе; после тайм-аута возможен HTTP | WebPKI, исключения при fronting/явном разрешении; fake-TLS на входе; HTTP fallback выключен по умолчанию | Fake-TLS/защита от повтора, TLS, HTTP после тайм-аута | Fake-TLS на входе; в WS-клиенте `InsecureSkipVerify` | **Не переносить** fake-TLS, смену SNI и автоматическое снятие TLS. Внешний TLS steer **не проверяет сертификат**, MTProto самостоятельно аутентифицирует ДЦ; это не подтверждает личность посредника и не скрывает от него метаданные. Для данной задачи политику доверия не меняем. |
| Отказ точки, таймеры, запас | Отставки CF/Worker, запас, таймеры соединений | Раздельные сроки по транспорту, быстрый повтор, бюджет fd, освобождение резерва | Deadline на весь init, accept с паузой, watchdog, TCP keepalive и пул | Cooldown маршрута, пул, TCP fallback | Уже были тёплые WS, проверка FIN перед выдачей, cooldown, 300 с без прикладных данных и ответ на входящий ping. **Перенесены** общий срок 10 с на 64 байта init, пауза accept при нехватке ресурсов, освобождение одного резервного fd при EMFILE/ENFILE и TCP keepalive на исходящем сокете. Повтор того же имени допускается после быстрого сбоя, не после полного срока. |
| IPv6 и политика маршрутизации | Для `--dc-ip` парсер IPv4, WS-дозвон по системному имени | Есть IPv6 у SOCKS и исходящих целей, проверка локального маршрута, `--outbound-mark` | Дозвон по имени системным dialer | IPv6 назначения SOCKS распознаются отдельно | **Добавлен только исходящий IPv6** по явной настройке; порядок адресов резолвера, без параллельной гонки. Перехват IPv6 потребовал бы IPv6 listener, original-dst, nft и проверки всей цепочки; одна новая таблица этого не даёт. Уже есть привязка WARP и метка сокета, произвольную метку в настройки не добавляли. |

## Что действительно менялось

- **Список, не измерение доступности.** Сравнение [изменения от 23 июня][zones-june] со срезом ноября не показывает дальнейших правок файла зон. Ни список релизов, ни имя в этом файле не доказывают, что конкретный домен сейчас отвечает или окончательно сломан у конкретного провайдера. Сайты не опрашивались; локальный `pick` проверяет обмен с ДЦ, а не просто DNS.
- **12 октября, Rust:** [изменение SOCKS][rs-oct] добавило в частности медийные `149.154.165.136` (4) и `91.108.56.147` (5). У steer **номера уже совпадали по подсетям**; нет причины дублировать все `/32` или принудительно ставить минус при отсутствии номера в init. Найденная ошибка по `.100` ДЦ203 — давнее расхождение таблиц, не свидетельство переезда Telegram в декабре.
- **4 октября, Python; 4 ноября, Rust:** [Python][py-h2] и [Rust][rs-h2] добавили HTTP/2 для медиа. Это дополнительный путь, а не переименование `/apiws`. [Rust 2.7.3][rs-news] исправил допустимую набивку незашифрованного конверта именно на H2 (до 256 байт); переносить этот лимит в WS splitter не надо.
- **19–23 ноября:** [Rust][rs-life] исправлял жизненный цикл соединений; [Flowseal][py-nov] и [Go 0.14][go-release] добавили переход с WSS на HTTP при тайм-ауте. Go различает тайм-аут, ошибку сертификата и HTTP-ответ; Worker 429 учитывает `Retry-After` или сброс суточной квоты. Это разные причины отказа, не подтверждение блокировки всех зон CF.
- **2 декабря, Rust 2.7.3:** [заметки и исправления][rs-news] различают отвал клиента и half-close во время установки, освобождают запас при нехватке fd, учитывают доступность семейства исходящего адреса. Для steer перенесены применимые ограничения ресурсов, **не** Rust runtime: синхронные DNS/TCP/TLS операции в потоке всё ещё могут ждать своего срока после ухода клиента. Переигрывать уже начатую прикладную сессию на другом домене нельзя.

## Разбор командной строки Rust v2.7.3

Пример Zapret Manager: `--host 0.0.0.0 --port 2443` открывает **входной** MTProxy на всех IPv4-интерфейсах и порту 2443, `--secret` задаёт клиентский секрет. `--default-domains` добавляет общественные зоны к заданным, `--cf-balance` чередует их при дозвоне, `--cf-priority` выбирает порядок транспортов, а не DNS/IP края. Если нет `--dc-ip`, но запрошены CF-зоны, rs не подставляет неявные прямые WS-IP ДЦ2/4. Это не три имени одной и той же функции. У steer публичного слушателя MTProxy и клиентского секрета нет.

Остальные параметры сгруппированы по назначению; первичный источник — [clap-конфигурация][rs-cli].

| Флаги | Что именно задают в rs |
|---|---|
| `--host`, `--port`, `--secret`, `--listen-faketls-domain`, `--link-ip`, `--print-links` | Bind MTProxy (порт по умолчанию 1443), один или несколько секретов, входной fake-TLS SNI, отдельно рекламируемый адрес; вывести ссылки и выйти. |
| `--socks-enabled`, `--socks-host`, `--socks-port`, `--socks-dc` | Отдельный Telegram-only SOCKS5 listener, по умолчанию адрес/порт `127.0.0.1:1080`; пользовательские соответствия signed DC:IP для назначения. |
| `--dc-ip`, `--mtproto-proxy`, `--cf-domain`, `--cf-worker-domain` (алиас `--cfproxy-worker-domain`), `--cf-ip` | Переназначить адрес для прямого WS по ДЦ (последний пригодный при повторах); цепочка резервных MTProxy; список DNS-зон и отдельно Workers; предпочтительные адреса краёв CF, не адреса ДЦ. |
| `--default-domains`, `--cf-balance`, `--cf-priority`, `--pinned-upstream`, `--pinned-media-upstream` | Источник имён, ротация и порядок классов соответственно. Скрытый совместимый `--cf-priority` разворачивается в **настроенные** `cfworker,cfproxy,ws,mtproto,tcp`, если нет явного pin для класса. Явный список ограничивает fallback перечисленными классами; media может иметь собственный порядок. |
| `--cf-disable-tls`, `--cf-http-fallback`, `--no-h2`, `--danger-accept-invalid-certs` | Принудительный plaintext у CF; отдельно разрешение HTTP-повтора после тайм-аута WSS; отказаться от H2-медиа в пользу WS; отключить проверку сертификатов. |
| `--fronting-domain`, `--fronting-cooldown`, `--fronting-fail-cooldown` | SNI для прямого WS; два старых интервала принимаются для совместимости и **игнорируются**. |
| `--outbound-proxy`, `--no-outbound-proxy`, `--no-proxy`, `--outbound-mark` | Прокси исходящих соединений, запрет его использования, исключения по адресу/домену/сети, Linux socket mark. Не относятся к входному SOCKS. |
| `--buf-kb`, `--pool-size`, `--pool-max-age`, `--max-connections` | Размер буфера — опция совместимости без эффекта; глубина и возраст тёплого запаса; потолок соединений (иначе вычисляется из лимита fd). |
| `--handshake-timeout`, `--client-idle-timeout`, `--tcp-fallback-timeout` | Срок чтения входного init, простоя клиента и соединения к TCP fallback. В rs значения в секундах. |
| `--ws-connect-timeout`, `--ws-fail-probe-timeout`, `--ws-fail-cooldown`, `--ws-redirect-cooldown`, `--ip-fail-cooldown` | Срок обычного и короткого проверочного прямого WS-дозвона, отставки после сбоя, HTTP redirect и тайм-аута TCP к IP. |
| `--upstream-connect-timeout`, `--upstream-fail-cooldown`, `--cf-connect-timeout`, `--cf-fail-cooldown` | Время попытки/отставки соответственно для запасного MTProxy и CF. Не общий срок клиентской сессии. |
| `--check`, `--check-listener`, `--verbose` (`-v`), `--quiet` (`-q`), `--log-file`, `--help`, `--version` | Диагностика путей; проверка и своего входа с ответом `resPQ` (подразумевает `--check`); подробность, подавление, файл логов; справка и версия. В steer отдельная команда — `tgws-probe`; постоянные таймеры не превращали в набор полей панели. |

[zones]: https://github.com/Flowseal/tg-ws-proxy/blob/3fc8b9ee984fc36f52d59b2323735dc8d681864d/.github/cfproxy-domains.txt
[py-config]: https://github.com/Flowseal/tg-ws-proxy/blob/3fc8b9ee984fc36f52d59b2323735dc8d681864d/proxy/config.py
[py-bridge]: https://github.com/Flowseal/tg-ws-proxy/blob/3fc8b9ee984fc36f52d59b2323735dc8d681864d/proxy/bridge.py
[py-dial]: https://github.com/Flowseal/tg-ws-proxy/blob/3fc8b9ee984fc36f52d59b2323735dc8d681864d/proxy/cf_websocket.py
[py-dc]: https://github.com/Flowseal/tg-ws-proxy/blob/3fc8b9ee984fc36f52d59b2323735dc8d681864d/proxy/utils.py
[py-license]: https://github.com/Flowseal/tg-ws-proxy/blob/3fc8b9ee984fc36f52d59b2323735dc8d681864d/LICENSE
[zones-june]: https://github.com/Flowseal/tg-ws-proxy/commit/ce6a456bd15f7da3eb17db904fd9e95405fc966f
[py-h2]: https://github.com/Flowseal/tg-ws-proxy/commit/48954ff9ab7ab2bcf1e86555162b0f0a683066dd
[py-nov]: https://github.com/Flowseal/tg-ws-proxy/commit/4a338a0f5f58b1d11360df0b023d2f13eaf1d742
[rs-cli]: https://github.com/valnesfjord/tg-ws-proxy-rs/blob/944256c70699799886e890560c79eb461e450b6f/src/config.rs
[rs-socks]: https://github.com/valnesfjord/tg-ws-proxy-rs/blob/944256c70699799886e890560c79eb461e450b6f/src/inbound/socks.rs
[rs-ws]: https://github.com/valnesfjord/tg-ws-proxy-rs/blob/944256c70699799886e890560c79eb461e450b6f/src/ws_client.rs
[rs-domains]: https://github.com/valnesfjord/tg-ws-proxy-rs/blob/944256c70699799886e890560c79eb461e450b6f/src/default_domains.rs
[rs-news]: https://github.com/valnesfjord/tg-ws-proxy-rs/blob/944256c70699799886e890560c79eb461e450b6f/docs/release-notes/2.7.3.md
[rs-license]: https://github.com/valnesfjord/tg-ws-proxy-rs/blob/944256c70699799886e890560c79eb461e450b6f/LICENSE
[rs-oct]: https://github.com/valnesfjord/tg-ws-proxy-rs/commit/5a555540dae7a0e8bd3496d33a804e44b9db16bd
[rs-h2]: https://github.com/valnesfjord/tg-ws-proxy-rs/commit/1849600768f7d6b5b4836b4a650d2c0d442b66de
[rs-life]: https://github.com/valnesfjord/tg-ws-proxy-rs/commit/c42c41088f115e6ed100655dd31c61169b50f23d
[go-data]: https://github.com/spatiumstas/tg-ws-proxy-go/blob/fc6d64aff39fb46efa6a3413180afaf9bb43084d/src/constants.go
[go-pool]: https://github.com/spatiumstas/tg-ws-proxy-go/blob/fc6d64aff39fb46efa6a3413180afaf9bb43084d/src/cfproxy_domains.go
[go-dial]: https://github.com/spatiumstas/tg-ws-proxy-go/blob/fc6d64aff39fb46efa6a3413180afaf9bb43084d/src/transport.go
[go-server]: https://github.com/spatiumstas/tg-ws-proxy-go/blob/fc6d64aff39fb46efa6a3413180afaf9bb43084d/src/server.go
[go-license]: https://github.com/spatiumstas/tg-ws-proxy-go/blob/fc6d64aff39fb46efa6a3413180afaf9bb43084d/Makefile
[go-release]: https://github.com/spatiumstas/tg-ws-proxy-go/commit/fc6d64aff39fb46efa6a3413180afaf9bb43084d
[mgr-dc]: https://github.com/d0mhate/-tg-ws-proxy-Manager-go/blob/57a83f3f13fd58915f394d53547edc0db93277b7/internal/telegram/dc.go
[mgr-config]: https://github.com/d0mhate/-tg-ws-proxy-Manager-go/blob/57a83f3f13fd58915f394d53547edc0db93277b7/internal/config/config.go
[mgr-balance]: https://github.com/d0mhate/-tg-ws-proxy-Manager-go/blob/57a83f3f13fd58915f394d53547edc0db93277b7/internal/cfbalance/balancer.go
[mgr-ws]: https://github.com/d0mhate/-tg-ws-proxy-Manager-go/blob/57a83f3f13fd58915f394d53547edc0db93277b7/internal/wsbridge/bridge.go
[mgr-license]: https://github.com/d0mhate/-tg-ws-proxy-Manager-go/blob/57a83f3f13fd58915f394d53547edc0db93277b7/LICENSE
[mgr-preview]: https://github.com/d0mhate/-tg-ws-proxy-Manager-go/commit/8f8e45fcb955b3af23da8095d56c48e087b7332b
[panel-rpc]: https://github.com/splify2/splify2/blob/b5e967c9162f3b4e07ad45f9661c5e8785a41247/files/usr/lib/splify2/rpcd/m-plugin.sh
[panel-form]: https://github.com/splify2/splify2/blob/b5e967c9162f3b4e07ad45f9661c5e8785a41247/luci/htdocs/luci-static/resources/view/splify2/core/autoform.js
[panel-lang]: https://github.com/splify2/splify2/blob/b5e967c9162f3b4e07ad45f9661c5e8785a41247/files/usr/lib/splify2/rpcd/m-engine.sh
