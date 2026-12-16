# Steer 3.0.0: состав системы, миграция и план исполнения

Статус: план реализации. Решения дополняют [основную архитектуру](universal-core.md),
не являются заявлением о готовом релизе. Linux server — первая целевая поставка;
универсальность архитектуры не означает одновременную готовность всех ОС.

## 1. Что означает версия 3.0.0

Первый выпуск 3.0.0 допускается после Linux gates A–E ниже: работающий core без
UI, единый shared runtime, новая plugin boundary, inbound/outbound текущих
протокольных семейств по объявленной матрице, реальная панель и проверенная
миграция Linux-установок. Непроверенная комбинация протокола не рекламируется.
OpenWrt cutover — отдельный gate F; до него существующая 2.x поставка остаётся
поддерживаемой. Windows/Android и feasibility iOS — gate G и не блокируют Linux
3.0.0. Это порядок поставок, а не разрешение ломать платформенные контракты.

Версия 3.0.0 core не автоматически означает SDK 3.0 или provider API 3.0:
оси версий независимы. RC не становится stable из-за готовности интерфейса.

### Как принимаем предрелиз Linux

| Этап | Что предъявляет команда | Условие перехода |
|---|---|---|
| 1. Аудит 2.x | Карта подсистем на конкретном коммите: что изучено, что не покрыто, где нарушается контракт и кто от него зависит | У каждого блокирующего дефекта есть приоритет, затрагиваемый сценарий и способ проверки; предположения отмечены отдельно |
| 2. Исправления и оптимизация | Регрессия на старом поведении, минимальное исправление, повторный тест. Для оптимизаций — одинаковая нагрузка до и после | Сохраняются контракт 2.x и последняя рабочая конфигурация; нет необъяснённой деградации задержек, памяти или FD |
| 3. Реализация 3.0 | Spec → Validate/Apply → реальный трафик. Для каждой возможности UI есть подтверждение ядра. Для WG проверяется двусторонний peer | Объявленные входы и выходы проходят независимую проверку на одной сборке, включая отказ upstream без обхода правила, откат и restart |
| 4. Кандидат | Воспроизводимая сборка из опубликованных SHA, совместимость Linux, чистая установка/обновление/откат, нагрузочные и ресурсные замеры | Зафиксированы команды, окружение и результаты по A–E; не осталось открытого блокера или непроверенной обязательной комбинации |

Изменения принимаются небольшими коммитами в ветках подготовки. Успешный
push фиксирует состояние исходников; чтобы признать его кандидатом, проверки
повторяют из чистого checkout с теми же зависимостями.

### Что проверено для переключения и ёмкости на Linux

| Путь | Проверенное поведение | Граница проверки |
|---|---|---|
| VLESS, автовыбор узла | Заголовок без данных цели и пустой кадр Vision не дают успеха; поздние данные в пределах исходного срока — дают. `make vless-probe-stream-test`; отдельный тест с настоящим TCP входит в `ext-test`. | Проверка кандидата, а не перенос соединения между прокси. |
| VLESS/proxy, ручной узел | `tests/pool-initial-watch-netns.py`: до ответа на пробу реальный LAN GET проходит, но `up` и подтверждённого активного узла нет. После подтверждённого отказа восстановление происходит в том же PID. | Пакетный VLESS/TCP и SOCKS5 на Linux. Ранняя привязка маршрута без `up` требует обновлённых демона и модуля net1. |
| VLESS, восстановление слота | [Пакетный тест с двумя узлами](vless.md#проверка-восстановления-недоступного-слота): запасной начинает пробу, пока прежний ещё не ответил; `up` только после данных цели. | Замер от начала повторного круга уже недоступного слота, не от первого потерянного пакета. |
| VLESS, большой активный пул | `tests/vless-active-netns.py PACKAGE XRAY`: 70, с `--heap-slots` — 1024/1056. После смены хвоста состав остальных сохранён, через новый вход проверены байты. `make pool-active-consumer-test` отдельно проверяет запрос `helper`: точный список, только число или ещё нет сведений. | Это ёмкость пула пакетного помощника, не лимит потоков именованного выхода Full v3. |
| VLESS/proxy, планировщик проб | [CPU при выборе следующей проверки](vless.md#стоимость-выбора-следующей-проверки): от 1024 слотов индекс удешевляет пачку и срочный вызов хвостового слота. `make pool-watch-scheduler-test` проверяет порядок, пробуждение и работу без индекса при нехватке памяти. | Одиночный срочный вызов первого слота дороже. Параллелизм сетевых проб не изменён. |
| VLESS/proxy, `pick: latency` | [Массовая замена и занятый пул](vless.md#переназначение-слотов-при-pick-latency): сокращено время под общим замком после замера кандидатов. `make pool-latency-rebalance-test` сверяет назначения и поколения. | Это выбор по готовым оценкам, не ускорение сетевого замера и не миграция старого TCP. |
| VLESS, отправка обычного TCP | [Пакетный A/B с независимым Xray](vless.md#проверка-пропускной-способности-vless-tcp): укрупнение записи снизило CPU помощника на PUT; отдельный тест проверяет очередь и FIN при короткой записи. | На канале с ограничениями 100/200 Мбит/с нет прироста полезной скорости. Не распространяется на TLS, Vision и UDP. |
| Hysteria2, помощник под демоном | Для вручную указанного узла готовый TUN отличим от подтверждённой авторизации. Быстрый тест и проверка с независимым сервером описаны в [слежке за узлом](hysteria2.md#слежка-за-узлом). | Сигнал здоровья узла не означает, что доступна любая конкретная цель. |
| Hysteria2, восстановление из `down` | [Два сквозных стенда](hysteria2.md#слежка-за-узлом): запасной получает раннюю пробу, а новый PID сам проходит `/auth`; проверяются его `up` и SHA-256 ответа. При повторном отказе авторизации нет перезапуска. | На стенде 18,52 → 3,56 с от подтверждённого `down` до GET; это **новое** TCP-соединение. С единственным адресом остаётся пауза 15 с. |
| Hysteria2, TCP пакетного помощника | [Проверка 19 загрузок по 8 МиБ](hysteria2.md#проверка-целостности-длинного-tcp-ответа): остановка уже подтверждённой отправки не отбрасывает хвост ответа, принятого с FIN. | Не относится к именованным выходам Full v3; сброс направления приёма остаётся ошибкой. |
| Сторож выходов | `make watch-confirm-test` проверяет путь от `up/down` помощника до таймера сторожа. Подтверждённое изменение не ждёт 5 с топологической паузы и не отменяет незавершённую пробу. | Нулевой срок таймера — не нулевое время переключения маршрута; задержка действующего прохода и гистерезис остаются. |
| Full v3, direct TCP | На 100/1000 реле SOCKS5/VLESS проверены данные на старых сокетах после Apply, повторное занятие слотов и возврат FD. Для очереди готовых реле и таймеров есть [парные замеры CPU и команды](../experimental/provider/direct-tcp-budget.md). | Бюджет `direct` не увеличивает лимиты named HY2/WG. Замеров OpenWrt и гарантии переноса TCP при гибели старого выхода здесь нет. |
| Full v3, именованный TCP-выход VLESS | [32 по умолчанию; 48 или 96 по явной опции](../experimental/provider/named-vless-tcp-budget.md). Два независимых Xray: сохранение всех N старых соединений при Apply, отказ N+1, возврат FD. | Предел общий на процесс: 1 старый + до 95 новых. Для 96 нужен soft `NOFILE ≥ 576`. Только plain VLESS TCP или block; не замер скорости или TLS. |
| Full v3, именованный VLESS с проверкой TLS 1.3 | [Отдельная сборка и флаг](../experimental/provider/named-vless-verified-tls.md): Apply между двумя Xray; [проверка `--state-dir`](../experimental/provider/named-vless-verified-state-results.md) — ротация CA при неизменном документе и restart с той же ревизией. | 4 клиента, 2 поколения на процесс. На диске только документ со ссылками, формат и ревизия. Не пакетная поставка, не Nano и не TLS на 32/48/96. |
| Full v3, именованный TCP-выход HY2 | [16 по умолчанию, 24/32 по явной опции](../experimental/provider/named-hy2-tcp-budget.md): отказ N+1, 32 потока сохраняют прежний маршрут при Apply, новые получают новую политику. Замеры FD и RSS — с независимым сервером. | Общие 32 входных TCP-реле на процесс: 1 старый оставляет место для 31 нового. Бюджеты HY2 inbound и UDP не меняются. |
| Full v3, именованный UDP-выход HY2 | [UDP24 по явному флагу](../experimental/provider/named-hy2-udp-budget.md): 24 числовые цели с реальным обменом, отказ 25-й, 1 старый + 23 новых через Apply. | До 1000 байт; общий предел на процесс, не на поколение. Требует `NOFILE ≥ 224`; несовместимо с режимом verified VLESS TLS. |
| Full v3, закрытие именованного HY2 TCP | [Отдельный сквозной тест](../experimental/provider/named-hy2-tcp-budget.md#закрытие-response-first-tcp-отдельный-gate) проверяет полный ответ после `STOP_SENDING(0)`, а также сброс при потере неподтверждённой отправки. Проверяется возврат FD после закрытия. | Подтверждение QUIC относится к байтам транспорта, не к их обработке целевым приложением. |
| Full v3, полезная скорость HY2 TCP | Два раздельных A/B при добавленных 8 мс RTT: [окно отправки](../experimental/provider/named-hy2-tcp-budget.md#полезная-скорость-одного-потока-и-цена-окна-отправки) — PUT 7,55 → 14,86 МиБ/с; [приём длинных ответов](../experimental/provider/named-hy2-tcp-budget.md#окно-приёма-для-длинных-ответов) — GET 7,17 → 11,25 МиБ/с. | Проверены 32 независимых тела в каждом направлении. Для 32 длинных GET: +2 МиБ ёмкости колец, медиана разницы RSS после разогрева +2688 КиБ. Не замер WAN. |

### Что из 2.x нельзя переносить без исправления

Исходная точка сравнения — тег `v2.1.4` (`70d11eb`); первый разбор
Linux-путей выполнен на `2d189f9`. Это разные снимки. Приёмка следующих
изменений требует проверки поведения, а не только успешной сборки:

- **Планирование.** На временном реестре воспроизведена смена назначений
  mark/table после расчёта кандидата (`src/model/registry.c`,
  `src/daemon/apply.c`). `check`, `status` и `apply-plan` должны оставлять
  активные назначения неизменными, включая случай, когда реестра ещё нет.
- **Потерянный ответ Apply.** В legacy CLI прослежен путь от ошибки ответа
  к запуску локального движка (`src/client/main.c`). До переноса этого
  поведения тест на подставном сокете должен различить недоступный демон до
  отправки и неизвестный результат уже отправленной операции.
- **DNS.** Регрессия подтвердила потерю предыдущей таблицы на ошибочном
  полном обновлении. Приёмка включает также файлы правил и привязки upstream:
  ошибочный или неполный кандидат не должен менять обслуживаемые запросы.
  Отдельный локальный gate `make dns-late-upstream-test` проверяет задержанный
  UDP-ответ прежнего upstream при смене таблицы без перезапуска резолвера:
  новый запрос того же имени должен получить и закэшировать ответ нового
  upstream. Нужны Linux, `unshare -n`, `ip` и права на netns и UDP-порт 53;
  gate создаёт только loopback-серверы и временное состояние. Первоначальный
  клиент проверяется отдельно: на измеренных снимках снятие старого upstream
  завершало его запрос SERVFAIL до выпуска задержанного ответа; это не
  считается проверкой нового кэша.
  `make dns-reused-upstream-cache-test` отдельно удерживает ответ на сохранённом
  UDP-сокете upstream при перестановке серверов в новой таблице. Старый клиент
  получает ответ своего upstream, но новая таблица не принимает его в свой
  кэш: первый новый запрос идёт к выбранному серверу, последующие — из кэша.
  Контроль rules-only HUP отдельно проверяет, что он не отменяет запись ответа
  ожидавшего запроса в прежний кэш.
  Оба gate требуют тех же прав на приватный netns и UDP-порт 53.
- **Установка и поставка.** В pluginmgr между переименованием каталогов и
  сохранением реестра есть окно сбоя; для него нужна проверка после остановки
  процесса, а не только штатный health rollback. Отдельный критерий CI:
  предрелиз не меняет стабильные каналы, а отсутствие `s2p` не засчитывается
  как успешная проверка подписи и отката.
- **Привилегированный Apply и net1.** Откат файла спеки не подтверждает
  восстановление nft, маршрутов и WG. Для каждого из них нужен наблюдаемый
  результат операции. Legacy `stack`/`pool` с глобальным состоянием остаётся
  в отдельном процессе до проверки независимых экземпляров и их остановки.

### Что входит и что исключено

- Входит: server/client/gateway в общей модели, shared networking runtime,
  v1/v2 compatibility, v3 intent + lock, SDK, protocol/feature plugins C/Rust,
  Steer UI, upstream compatibility lab и resource gates.
- Все настоящие протоколы получают server/client направления, где протокол
  их определяет. Feature/service integration (WARP registration, subscriptions)
  не превращается в выдуманный self-hosted протокол. WG — symmetric device peer.
- Mieru не реализуется. Пример внешнего provider не создаёт задачу его портирования.
- Нет обязательных Kubernetes, облачной control plane, Redis, SQL-сервера,
  Node/Go runtime, Electron или процесса на каждого пользователя/протокол.
- Cluster/multi-node orchestration, billing и HA consensus не входят в 3.0.0.
  UI управляет одним ядром; API не закрывает возможность внешней оркестрации.

## 2. Состав поставки и процессы

```mermaid
flowchart TB
  browser[Steer UI browser assets] --> ui[Optional Steer UI host C/Rust]
  cli[Steer CLI] --> control[Core control supervisor]
  ui -->|versioned local API| control
  control --> config[Intent + lock + secrets + journal]
  control --> manager[One plugin manager]
  control --> broker[Optional privilege broker]
  control --> data[Dataplane process]
  data --> policy[Compiled routing and DNS policy]
  data --> runtime[Core-owned IO/TLS/QUIC/TUN runtime]
  data --> providers[Trusted native protocol providers]
  broker --> os[OS devices/routes/firewall]
```

Core daemon — control/supervision, не web server. Dataplane отдельным процессом
на Linux/OpenWrt позволяет UI/CLI восстановить routing после падения provider.
Это одна граница на dataplane, не per-flow IPC. На mobile library embedding
supervision выполняет platform host, process split не навязывается расширению.
Management plugin работает от непривилегированного пользователя. Core broker
имеет allowlisted typed operations; UI не получает shell/root session.

Первый Linux proxy-only profile не требует root, nftables или TUN. Privileged
capture/WG отдельно запрашивает capability и явную конфигурацию. Linux adapters:
epoll/timerfd/eventfd, sockets, netlink, service integration systemd с ручным
foreground запуском для теста. OpenWrt adapter: musl, procd, ubus/netifd bridge,
firewall ownership и sysupgrade. OpenWrt UI не требует LuCI/rpcd как обязательного
host; переходный LuCI launcher может открывать тот же UI через adapter.

Core package содержит CLI/control/dataplane и только выбранные core runtime
libraries. TLS/QUIC/TUN build features исключаются, если профиль ими не пользуется.
Provider packages и optional UI ставятся существующим manager. `steer_main` и
`steer_extended` — aliases/meta bundles: resolution раскрывает concrete packages,
providers и зависимости. До реализации meta bundle разрешён прямой alias
отдельного пакета; фиктивный `steer-main` не публикуется как готовая поставка.
Rust компоненты используют тот же C ABI; Rust toolchain нужен при сборке, не
на целевом устройстве. Browser TypeScript допустим как build source, plugin host
и server-side logic остаются C/Rust.

Config/secrets/journal размещаются через platform paths API. Linux defaults:
`/etc/steer` intent/trust/config, `/var/lib/steer` durable state/packages,
`/run/steer` sockets/ephemeral data. Это новая layout policy, не молчаливый перенос
существующих plugins paths. OpenWrt сохраняет текущие пути до отдельного migration
plan. Core CLI показывает effective paths. Relative files считаются от файла
intent, не от cwd сервиса; stdin требует явно определённого base directory.

## 3. Реальные точки изменений в существующем коде

| Исходная область | Изменение | Что нельзя потерять |
|---|---|---|
| `src/model/parse.c`, `v1.c`, `v2.c` | Добавить v3 parser/normalizer рядом | Старые formats/errors, strict v2, дубликаты YAML/JSON |
| `src/model/spec.h` | Ввести отдельную portable flow IR и adapter legacy model | Текущая модель связана с nft/marks; rename недостаточен |
| `src/compile/generate.c` | Оставить Linux policy backend; общий policy compiler отделить | Guards, IPv6, fake-IP, fail-closed, ingress semantics |
| `src/daemon/apply.c` | Generation prepare/commit/journal orchestration | Реальные side effects и rollback, current apply compatibility |
| `src/daemon/recon.c` | Reconcile intent/active/resources с generation ID | Kernel drift и частичное применение |
| `src/daemon/supd.c` | Native provider host + legacy helper adapter | hello/API/id, orphan cleanup, events и DNS adoption |
| `src/daemon/loop.*` | Portable loop interface, Linux backend сохранить | Deferred event deletion, explicit fd ownership |
| `src/dnsd/tabfmt.c`, `adopt.*` | Versioned policy snapshot и generation adoption | DNS не перечитывает spec, resolver continuity |
| `src/net1/s2pnet.h`, `build/net1/libs2p-net.map` | Core runtime ownership + новый opaque ABI | Старый fingerprint/exports/SONAME/RUNPATH |
| `src/tunnel/stack.*`, `dialer.h`, `pool.c` | Per-instance state, lifecycle/cancel, host services | TLS/global state, detached threads, readiness/flow lifetime |
| `src/proto/*`, `plugins/*` | По одному provider переносить в новый repo | История, license notices, codecs и package IDs |
| `src/proto/xsteer/xshub.c`, `src/proto/obfs/obfs.c` | Адаптировать существующие server modes | Они уже существуют; не переписывать wire вслепую |

Первый blocking audit перед shared-process runtime: устранить process-global
и `__thread` конфигурацию, detached ownership и предположения «один dialer на
процесс» в stack/pool. До прохождения multi-instance stress старые реализации
остаются legacy helpers. Перенос файла в core не делает его reentrant.

**Пакетный вход после слияния 2.7.0.** В `stack_run_fd` и
`stack_run_fd_ex` хост передаёт готовый дескриптор. Для TCP из этого TUN
`src/tunnel/stack.c` вызывает `host_input`. Обрабатываются TCP и UDP по
IPv4 и IPv6. На роутере сохраняется отдельный путь Linux NAT tcp-redir.
Проверки на пакетной паре включают потери, SACK, FIN/RST, порядок
ответов, UDP и отказ ICMP. Для G2 нужны нативная проверка VpnService,
PMTU, фрагменты, границы памяти и завершение при отзыве разрешения.
Сравнение с другой реализацией должно учитывать этот действующий путь.
До выбора реализации проводится сравнительный prototype существующего
лицензионно совместимого lightweight C/Rust stack и текущего пути. Новый TCP
stack с нуля не пишется по умолчанию. Выбор dependency принимается по conformance,
размеру, CPU/RAM и поддерживаемым targets, не по названию языка. Gate G TCP TUN
заблокирован до этого измеренного решения; Linux socket gate от него независим.

## 4. Полная модель конфигурации поверх первого draft

Сейчас SDK валидирует минимальный draft; таблица ниже задаёт план полной модели,
а не существующую schema. Каждый раздел получает schema, semantic validator,
IR mapping и fixtures до использования UI. Неизвестные поля отвергаются.

| Раздел | Владелец / семантика |
|---|---|
| `plugin_remotes`, `plugins` | SDK/manager: источники, aliases, package constraints; локальный lock |
| `inbounds` | Protocol providers; listener, users/auth refs, protocol options, budgets |
| `outbounds` | Provider либо direct/block/interface/group; `over` dependency, failure policy |
| `capture` | Core adapter: disabled/socket-only по умолчанию; device/TUN/transparent profiles |
| `clients` | Группы source CIDR/MAC/UID/process по доступным capabilities |
| `lists` | Immutable verified snapshots domain/prefix/SRS, update отдельно от apply |
| `routing` | Ordered rules, explicit default, family, source/destination/user/inbound matching |
| `dns` | Resolver groups, bootstrap, per-route context, cache, fake-IP/real-IP policies |
| `users` | Proxy principals, credential refs, enabled/expiry/quota/concurrency policies |
| `secrets` | Typed local references, ключи не в intent/share/export |
| `subscriptions` | Ingested remote node snapshots; credentials/fetch policy/schedule refs |
| `features` | WARP и другие feature instances через provider alias/schema |
| `limits` | Global/per-listener/per-user budgets; bounded defaults соответствующего profile |

`management` host settings и admin users хранятся отдельно от routing intent:
импорт чужой proxy subscription не меняет bind/auth UI. Чистые UI preferences
не вызывают reload routing. Генерируемые nodes именуются стабильными IDs, не
индексом в списке; обновление подписки не переназначает существующую rule другому
серверу. Удаление referenced node даёт явный validation error либо выбранную
policy migration, не silent direct fallback.

Rule semantics: OR внутри набора значений одного поля, AND между полями;
первое совпадение, затем explicit default. Отрицания задаются явно, не строковыми
эвристиками. Empty match означает match-all только в явном правиле; empty list
отвергается. Rule имеет стабильный ID для UI/errors; порядок — порядок массива.
Rule matching по process/MAC недоступно на platforms без соответствующей
атрибуции и отвергается при validate. Remote inbound не получает выдуманный MAC.

`over` и DNS bootstrap формируют directed dependency graph. Циклы через groups,
resolvers, dialers и subscriptions fetch отвергаются вместе, не отдельными
проверками каждого раздела. Настоящий destination domain сохраняется до policy;
fallback на IP не снимает явный запрет домена. DNS address cache привязан к
routing context/network generation. Fake-IP mapping сохраняет lifetime активных
flows при reload, диапазоны проверяются на коллизии. Failure modes DNS/IPv6 не
становятся незаметной утечкой напрямую.

Packet device ingress (WG/TUN) — отдельный вариант inbound без обязательного
`listen: address/port`. SDK draft и C-компилятор уже выражают plugin device ingress
через `flow: [device]` и `device: {name: …}` без фиктивного порта. Это проверка
формата, не managed Apply. WG peer allowed IPs и конфликт ownership должны
проверяться до активации; plugin пишет desired peer state, broker применяет
netlink diff.

## 5. Пользователи, подписки и durable state

Proxy user ID отделён от management account. Provider объявляет поддержанные
credential kinds (UUID/password/public key/token) и проверяет их через core
auth service с локальным cache. Account disabled/expired запрещает новые flows;
немедленное закрытие существующих — отдельная явная revoke policy. Квоты считают
определённый byte domain (application ingress/egress отдельно), чтобы transport
overhead и repeated accounting не удваивали потребление. Политика overshoot при
шардинге ограничена выданными budget grants и описывается в API.

Durable accounting checkpoint отдельно от hot counters. На каждом пакете нет
fsync/SQL; периодический compact journal с monotonic sequence/checksum и recovery.
После crash показывается граница точности quota, вместо обещания идеального
billing. Операторские события содержат ID, результат, actor, transaction ID,
не сырые credentials. Retention/максимальный размер задаются profile.

Подписки имеют input snapshot + normalized node snapshot + source provenance.
Fetch выполняется job с timeout/size bounds/redirect policy; новая remote data
сначала parse/validate/diff. Последний хороший snapshot остаётся при ошибке.
Расписание не применяет произвольную смену inbound/auth/trust roots. Share links
выдаются только для поддержанной комбинации protocol/transport/security; public
hostname отделён от bind, secrets раскрываются лишь явно разрешённому пользователю.

Certificate/key lifecycle: импорт/валидация/expiry alerts и transactional rotation
в host services. ACME — поздняя optional feature с явным challenge policy;
первый TLS inbound принимает предоставленный сертификат. Private keys не
пересылаются браузеру при просмотре конфигурации. Offline restore умеет вернуть
ключи с исходными owner/mode, без stdout.

## 6. Steer UI: перенос пользовательских возможностей

Рабочий редактируемый дизайн:
[Steer UI в Figma](https://www.figma.com/design/ffxDrDSnTmHKPW2Mwa1jlI?node-id=6-2).
Компоновка пересматривается по review владельца; исходные raster-концепты
отклонены. Статус экранов и незавершённой QA — `steer-ui/docs/design.md`.

Единый plugin владеет всеми экранами и feature forms. Backend feature logic
может остаться отдельным C/Rust plugin, но не загружает собственный JS экран.
Andromeda используется как UX reference; новый UI не зависит от его LuCI bridge.
Существующие runtime JS extensions продолжаются только в legacy host до adapter
или явного завершения поддержки. Нельзя обещать выполнить старый произвольный
UI plugin как новую schema form без миграции.

| Источник функции | Новый экран/API и критерий |
|---|---|
| `spec_get`, `spec_set`, `applied_get`, `apply` | Config editor + draft/diff/validate/apply; active revision видна |
| `status`, `live`, `engine_state/start/stop` | Overview, отдельные control/dataplane states; stop не убивает UI |
| `explain`, `outbound_probe`, `dns_probe`, `diag` | Diagnose route; причина выбора, timeout и отменяемые jobs |
| `lists-*` plugin | Lists; source/snapshot/edit/update, сохранение ссылок и last-good |
| `sub_*`, `subscriptions` plugin | Subscriptions; import/refresh/quota/auto-update без смены node IDs |
| `backup_*` plugin | Backup/restore plan, secret policy, validation и rollback |
| `plugins_*`, `repos_*`, updater | One manager через plan/job API, signer/version/impact, offline rollback |
| `devices`, `leases`, `client_nets`, `dev_stats` | Platform-aware clients/devices; unavailable показан явно |
| `conns`, `dns_log`, `support_report` | Connections/events/diagnostic export с redaction и bounded retention |
| VLESS/HY2/proxy/xsteer/AWG forms | Inbound/outbound inspector из capability/schema + специализированный UX |
| WARP/recheck/другие features | Встроенные разделы Steer UI, логика остаётся feature provider |
| Новая server functionality | Users, credentials, shares, quotas, expiry, sessions, certificate status |

Source inventory: splify2 `files/usr/lib/splify2/methods.tsv`, Andromeda
`ui/src/lib/rpc.ts`, `specv2.ts`, `subs.ts`, `subnodes.ts`, `quota.ts`, `probe.ts`,
`components/VlessScreen.tsx` и `XsteerPanel.tsx`. Перечень переносится с fixtures
старых данных. Compatibility adapter сохраняет shape/version существующего RPC
там, где поддержка обещана; новые права не наследуются без проверки ACL.

Главная рабочая область: inbound cards → ordered routing rules → outbound cards;
это отражение данных, не обязательный свободный canvas. Для больших наборов —
фильтруемая таблица с тем же selection/inspector. Справа contextual inspector,
внизу постоянный draft status и Apply. Ошибка привязана к полю; закрытие inspector
не теряет draft. Keyboard navigation, readable contrast, отсутствие status-only
цвета, responsive layout обязательны. UI language EN default, RU и Simplified
Chinese; README имеет те же переключатели, API codes не локализуются.

Визуальный источник — действующий splify2/Andromeda и предоставленный владельцем
скриншот, не произвольная новая тема. Сохраняются компактный левый rail, крупные
секционные блоки со вложенными карточками, стеклянные поверхности, мягкие
фиолетовые/циановые/лиловые пятна на графитовом фоне и фиолетовый accent. Source
tokens: Andromeda `ui/andromeda/tokens/{colors,glass,typography,radii}.css`.
Базовый accent `#5e72e4` допускает пользовательский override (как в референсе);
green `#2dce89` — success, не цвет навигации/основного action. Onest + JetBrains
Mono, body 14px, card headings 15px, section 22px; radii 16/12/10px по вложенности.
Стекло внутри блоков не требует backdrop blur на каждой карточке. Новый код UI
реализует этот visual contract без зависимости от LuCI/старого frontend host.
Блоки входов/правил/выходов могут располагаться секциями по вертикали: три
узкие колонки не навязываются в ущерб привычной плотности и читаемости.

Минимальный browser stack: TypeScript + Preact/Vite для статической сборки,
CSS tokens и собственные доступные controls, без тяжёлой canvas library или
runtime schema framework на каждом поле. Это выбранный build stack, а не
новая server runtime dependency. Bundle budget измеряется gzip/brotli и heap
на слабом клиенте; lazy modules для diagnostics и больших таблиц. Browser assets
пакуются с UI plugin, внешние CDN не обязательны. Schema validation server-side
авторитетна; client-side лишь ускоряет feedback.

## 7. Миграция без потери поведения

| Старое | Новое | Gate сохранения |
|---|---|---|
| v1 schema + legacy paths | Legacy adapter → IR; explicit convert | Golden parse/compile и absolute path provenance |
| v2 `outputs`, `rules` | v3 outbounds/routing | IDs/order/fail policy/groups/over/family preserved |
| v2 `lan`, `clients`, lists | Capture/source selectors/list snapshots | ingress/fake-IP/IPv6/kernel guards equivalence |
| DNS rule/upstream settings | DNS context graph | No loop/leak, cache/fake-IP lifetime |
| net1-linked helper | Legacy runtime рядом с новым | Same ABI/RUNPATH, offline revert old binaries |
| protocol helper/kind | Provider + legacy package compatibility | Both directional interop + old fixtures |
| rpcd/LuCI/Andromeda settings | UI adapter/import | ACL/secrets/preferences/dependent plugins accounted |

Порядок каждого upgrade: inventory → backup с hashes/ownership → offline
dependency closure → convert рядом → validate → dry-run diff/network impact →
prepare → switch service generation → smoke → acceptance. Не класть рядом
spec.yaml и spec.json в текущий default location: старый parser отвергает две
спеки. Staging имеет отдельный каталог, активный путь переключается явно.

Power loss тестируется после каждого persistent шага. Journal различает
prepared/commit-intent/active/draining/finished; startup сверяет active pointer,
пакеты и реальные OS resources. Нельзя откатить только конфиг при уже обновлённом
native ABI. Rollback closure включает core/runtime/plugins/config/secrets schema/
service registration и artifact cache. GC не удаляет предыдущую принятую closure
до успешного upgrade и отдельной retention policy. Невозможность восстановить
OS state — degraded с recovery instruction, не «успешный откат».

Экспериментальный первый слой для частного временного Linux prefix —
`experimental/offline-bundle/bundle.py`. Он не устанавливает службу и сам по
себе не мигрирует legacy intent или не закрывает gate E. Оператор заранее
доверяет локальному SHA256 manifest; проверки подписи релиза нет. Manifest
содержит `core`, необязательную пару `ui` + `assets/index.html`/`assets/**`,
а для состояния — `state/FORMAT` и `state/**` с SHA256. Лишние файлы и ссылки
отвергаются. При установке кодовая generation неизменяема, а state-копия
отдельно writable в `states/<generation>`; `state-dir` выдаёт каталог,
связанный с тем же атомарным `active` pointer. Rollback проверяет предыдущий
код и state-format marker до переключения. Marker — заявление упаковщика, не
проверка формата данных; совместимость всё равно должен подтвердить supervisor.
Состояние runtime изменяемо, поэтому его hash после старта намеренно не
сверяется с исходным seed manifest. Зависимости среды (например libc) не
включены.

Для [проверки C1](steer-3.0-acceptance.md) разрешён необязательный полный
набор `legacy/` из пяти программ net1 выпуска 2.7.0, 2.7.1 или 2.7.2 и трёх библиотек. По умолчанию
комплект собирается на 2.7.2: у пары 2.7.1 + net1 1.17.0 ось steer-crypto 3.0, и следующее обновление
ядра один раз пометит её плагины несовместимыми, а ось 2.3 у 2.7.2 совместима с 2.7.0 и последующими.
Группы путей `NET1_BY_RELEASE` заданы в установщике. Одновременно включать
две серии ngtcp2 нельзя. Только сами программы
получают право запуска. Для старого процесса следует один раз разрешить
`active` в конкретный каталог поколения и передать его подкаталог `legacy`
в LD_LIBRARY_PATH только этому процессу. Путь до libs2p-net.so.1 остаётся
в RUNPATH старой программы. Загрузчик нового ядра не зависит от net1.
При выборе через менеджер ключ `install --net1-stage DIR` задаёт закрытый
каталог с `etc/state.json` и `plugins/` после `plugin ensure nano-net1`
из подписанного seed. Тогда сам файл net1 исключается из входного каталога
комплекта, его SHA-256 по-прежнему обязателен в доверенном манифесте.
Подробности и команды проверки приведены в [приёмке](steer-3.0-acceptance.md#выбор-net1-и-откат).

```sh
mkdir -m 700 /tmp/my-steer-test
python3 experimental/offline-bundle/bundle.py --prefix /tmp/my-steer-test install /path/to/bundle --manifest /path/to/trusted.json
python3 experimental/offline-bundle/bundle.py --prefix /tmp/my-steer-test status
python3 experimental/offline-bundle/bundle.py --prefix /tmp/my-steer-test rollback
python3 -m unittest discover -s experimental/offline-bundle -p 'test_*.py' -v
```

Prefix должен уже существовать, быть абсолютным, без ссылок в пути, принадлежать
вызывающему пользователю и быть закрыт для остальных. Файлы копируются в новый
вызывающему пользователю и закрыт для остальных. Кодовые файлы доступны только
для чтения, но владелец может изменить права: это не защита от злонамеренного
владельца. Конфигурация пользователя не читается и не изменяется. Прерванная
подготовка может оставить невыбранную generation/state; автоматической очистки
и проверки power-loss recovery нет. Это не service activation и не production
migration.

`tools/gate_e_preflight.py` с реальным parser CLI v2.1.4 блокирует переход
LAN-capture/rules в loopback SOCKS: это разные ingress semantics. Disposable
unprivileged supervisor fixture проверяет отдельный clean v3 start и привязку
реальных v2.1.4/v3 executable к разным state generations; он не переносит
legacy intent. Парный тест содержит journal serialization из детерминированного
fake-backend coordinator fixture, не состояние настоящего kernel WireGuard и
не доказательство восстановления WG runtime. Отказ loopback preflight не
переключает legacy generation.

Отдельный [Linux LAN compatibility profile](gate-e-preflight.md#linux-lan-compatibility-profile)
переносит один явный `br-lan → to: all → внешний wg0` в план с хешем исходника.
Его исполняет поставляемый рядом `legacy-gateway-v2`, не native v3. Частный
netns-тест проверяет один и тот же LAN-клиент до переноса, после switch и после
offline rollback, включая отсутствие обхода при блокировке транспорта WG.
Помимо cold one-shot Apply, [частный supervisor](gate-e-preflight.md#private-service-switch-and-recovery)
проверяет запуск обеих пар через `daemon --apply`, защищённый stop/down/switch/start,
возврат после отказа запуска и холодный перезапуск службы с тем же LAN-клиентом.
Невозможность восстановления видна как `degraded`. Отдельно [проверка загрузки
гостя](gate-e-preflight.md#three-actual-systemd-guest-boots-on-one-offline-disk)
запускает systemd на одном ext4-диске KVM: legacy → reboot с выбранным
кандидатом → offline rollback → reboot с прежней парой. У всех трёх загрузок
разные `boot_id` и тот же IPv4 LAN-клиент и WG-пиры. Отдельный
[тест нештатной остановки гостя](gate-e-preflight.md#abrupt-guest-stop-and-guarded-recovery)
проверяет две точки: работающий кандидат и выбранный, но ещё не готовый
кандидат при upgrade. После replay ext4 оператор явно выбирает запуск проверенной
пары или возврат прежней, пока LAN закрыт. Это `SIGKILL` QEMU с `cache=none`,
не потеря питания носителя хоста. Произвольные точки сбоя и E4 в целом остаются открыты.

Concurrent applies сериализуются core; expected revision перепроверяется в
commit после validate. Idempotency key привязан к actor + normalized payload hash:
тот же key/то же тело возвращает job, другое тело — conflict. Apply не fetch-ит
пакеты. UI закрытие соединения не отменяет уже принятый job; cancellation до
commit, после commit — отдельная rollback transaction.

## 8. Нагрузки, CI и критерии выпуска

### Стабильность перед расширением runtime

Перенос существующих протоколов в общий runtime не переносит автоматически
доказательство их корректности. Приоритет разработки — устранить подтверждённые
потери данных, зависания и ошибки многопоточного исполнения до расширения
использующего эти пути прототипа. Внешний аудит является набором гипотез:
каждую сверяем с текущим кодом и закреплёнными зависимостями, затем проверяем
воспроизводящим тестом. Предложенный в аудите патч не является контрактом.

- TCP: half-close передаётся после всех принятых байтов, направление ответа
  остаётся открытым; медленное продвижение не считается зависанием. При отказе
  дочитать принятый хвост нельзя сообщать клиенту успешный конец потока.
- Протоколы: границы чтений, TLS records и кадров независимы. Проверки включают
  разрыв заголовка/паддинга, несколько сообщений за одно чтение, KeyUpdate и
  частичную запись управляющего сообщения при заполненной очереди.
- Workers: одинаковые данные и сценарии выполняются с одним и несколькими
  рабочими. Отказ отдельного потока не закрывает соседние; перегруженный worker
  не должен блокировать весь распределитель. Исправность одного worker не
  скрывает непригодность остальных для новых подключений.
- Восстановление: проверяются обрыв и возврат сети, отказ выбранного узла,
  исчерпание очередей и повторное подключение. Ошибка конечного адресата
  отделяется от отказа узла; повторные попытки ограничены по времени и ресурсам.
- Ресурсы: после повторяющихся циклов connect/close/reload память, дескрипторы,
  потоки и незавершённые операции возвращаются к ограниченному базовому уровню.
  Ограничения фрагментов применяются до выделения памяти и сложения размеров.

Короткие regression tests дополняются длительным прогоном смешанного TCP/UDP
трафика с медленным чтением, потерями, задержками и восстановлением. Для каждого
прогона фиксируются длительность, concurrency, число workers, внесённые отказы,
целостность переданных данных, время восстановления и динамика ресурсов.
Отсутствие падения процесса само по себе не доказывает успешную передачу.
WSL подтверждает Linux-функциональность в условиях стенда; native OpenWrt budgets
и длительный выпускной прогон остаются отдельными проверками.

Legacy ABI не расширяется чтением новых полей за концом старых структур.
Новые возможности жизненного цикла передаются явно через versioned/sized
extension и отдельную точку входа; старые entry points сохраняют свой контракт.
Старый provider без half-close capability не объявляется поддерживающим её.
Возможность определяется для готовой сессии с учётом её транспорта, до обработки
первого EOF; наличие таблицы callbacks у семейства протоколов недостаточно.
Причина завершения чтения передаётся отдельно от capability: неизвестная ошибка
не превращается в чистый EOF. При серверном half-close направление загрузки
остаётся рабочим и подчиняется общей политике простоя и ограничениям ресурсов.

При добавлении exports net1 сохраняются все имена поддерживаемой major-линии,
даже если новые исходники плагинов перестали их вызывать. Генератор экспорта
не должен удалять их по одному лишь отсутствию текущего потребителя.
`requires.plugins.net1` задаёт диапазон **версий пакета**, а не номер ABI:
нижняя граница должна соответствовать первой поставке с нужными функциями.
Package version и ABI minor могут различаться. Проверка обновления включает
выбор зависимости менеджером, старый бинарный плагин с новой библиотекой и
отказ нового плагина со старой библиотекой до изменения рабочего состояния.
Совпадение fingerprint размеров структур не заменяет проверки смещений полей
и реального обмена данными через прежний бинарный контракт.

Functional matrix: Linux glibc/musl x86_64/aarch64; OpenWrt ARM/MIPS targets по
текущим поддерживаемым packages; Windows и mobile добавляются native jobs после
backend readiness. Cross-compile не считается runtime test. WSL даёт functional
Linux evidence, не kernel WG/OpenWrt/native performance certification.

Protocol matrix на каждый variant: upstream→Steer, Steer→upstream, old→new,
IPv4/IPv6/domain, TCP half-close, UDP association, errors/auth, reload/drain,
packet loss/reorder/MTU. Hysteria2 server добавляется только после реальных
HTTP3 auth/status233/datagram/masquerade tests. VLESS basic не маркирует Reality,
Vision/XUDP/encryption как поддержанные. WG gate включает настоящий kmod,
peer rotation/allowed IP conflicts/device removal/route cleanup.

Performance baseline pinned 2.x и candidate на одной машине/toolchain/flags:
core-only/proxy-only/full protocols/UI idle/UI active; 1/100/1000 concurrent flows
как starting workloads с масштабированием к RAM target, long/short TCP, small UDP,
QUIC, reconnect и config churn. Метрики: stripped/package/dependency closure
size, PSS/RSS/peak install RAM, allocations/flow, CPU/Gbit, p50/p95/p99, throughput,
startup/apply/drain. Числовые ceilings фиксируются первым baseline commit;
до него нет утверждения «ресурсы сохранены». Любой необъяснённый regression
блокирует gate; изменение budget — отдельное архитектурное решение.

CI tiers: быстрые parser/ABI/lifecycle unit/fuzz regression; Linux integration
и pinned upstream matrix; nightly stress/sanitizers/fuzz; native resource matrix
перед release. В artifacts сохраняются commands, commit/toolchain/kernel/flags,
raw results и machine profile. Производительность не измеряется под sanitizer.

## 9. Последовательность PR и задания реализации

Все задачи исполняются по контрактам архитектора. У каждого PR один владелец
файлов; review сверяет поведение, ресурсный budget и migration impact.

| PR | Repo / изменение | Зависимость | Приёмка |
|---|---|---|---|
| A1 | SDK: minimal v3/lock validation | Нет | Invalid input/refs/identity, legacy suite |
| A2 | Steer: reproducible baseline + ABI export capture | Нет | Raw evidence, pinned closure, rollback artifacts |
| A3 | SDK: provider C header + Rust fixture + schema2 | ABI draft | Layout/cancel/ownership/missing caps, old manager rejects |
| A4 | Steer: v3 parser → portable IR + legacy adapter | A1 | Golden v1/v2 unchanged; complete errors, no apply yet |
| B1 | Steer: runtime instance extraction + host mock | A2/A3 | Multiple instances, no global leakage, bounded teardown |
| B2 | Protocols: SOCKS inbound/outbound native provider | B1/A4 | TCP+UDP upstream, auth, half-close, policy direct/block |
| B3 | Steer: generation/journal/recovery + local API | B2 | Restart/port conflict/concurrent apply/power loss |
| C1 | Steer/SDK: core runtime packaging + net1 coexistence | B gates | Old binaries load, offline rollback, size/RAM comparison |
| C2 | Protocols: extract existing C codecs/providers individually | C1 | Per-family history/license/regression, no source deletion first |
| D1 | Protocols: VLESS inbound variants | C2, TLS extension contract | Pinned Xray interop per variant |
| D2 | Protocols: Hysteria2 inbound | C2, QUIC server host | H3 auth/datagrams/loss/masquerade |
| D3 | Steer/protocols: kernel WG/AWG device provider | B3, broker | Real kernel peers/routes/cleanup |
| D4 | Protocols: HTTP/SS/Trojan/VMess/xsteer + feature adapters | C2 | All supported family rows classified/tested |
| E1 | UI: static layout + C/Rust host transport/auth | B3 | Auth/CSRF/session/error/offline-state checks |
| E2 | UI/core: users/subscriptions/DNS/plugin jobs | E1 + schemas | Actual end-to-end, stale revision, secret redaction |
| E3 | UI: splify2 feature parity/import | E2 | Feature table fixtures, backup/restore, accessibility |
| E4 | Steer/UI: Linux legacy migration и recovery | C/D/E1–E3 | Linux install/upgrade/remove/offline rollback; обязательный stable gate |
| F1 | Steer/connector/UI: OpenWrt migration и integration | C/D/E gates | Install/upgrade/remove/offline/sysupgrade/native budgets |
| G1 | Core: Windows native backend | B API stable | Native socket/IOCP, service/recovery; driver separate |
| G2 | Core: TCP packet engine + Android host | Packet prototype | VpnService TCP/UDP, protect/revoke/lifecycle |
| G3 | Core: iOS feasibility | G2 contracts | NE entitlement/device packet flow/memory/lifecycle |

D/E могут идти параллельно после соответствующих API. Нельзя назначать агенту
«сделать весь inbound» до A3/B1; сначала контракт, затем один проверяемый путь.
Нельзя свести gate E к screenshot или mock API. Protocol upstream audit/probe,
capability query и revision guard — подготовка A, не завершённые B–E.

## 10. Открытые измеримые решения

| Вопрос | Как принимается решение | Что блокирует |
|---|---|---|
| Portable TCP/IP dependency | C/Rust prototype, license/perf/conformance review | Android/iOS full packet mode, не Linux proxy |
| Shared runtime resource ceilings | Native pinned baseline по профилям | Объявление performance parity и stable release |
| Reality TLS extension details | Existing call-site audit + pinned Xray fixtures | Reality inbound; basic SOCKS независим |
| iOS viability | Entitlement и device prototype, не simulator-only | Только iOS promise |
| xsteer upstream source reuse | License provenance per exact source file | Копирование upstream; existing local code сохраняется |
| Isolated provider process mode | Real threat boundary + measured relay overhead | Optional isolation; trusted shared mode отдельно |

Это ограниченные engineering gates с доказательствами, не отложенный выбор
общей архитектуры. Формат, владельцы, основной execution mode, этапы и критерии
выше определены. Коммиты используют фактическую identity владельца без
автоматических attribution/co-author trailers; публикация релизов отдельна.

Платформенные первоисточники: Android [VPN guide](https://developer.android.com/develop/connectivity/vpn)
для prepare/protect и lifecycle; Apple [NEPacketTunnelProvider](https://developer.apple.com/documentation/NetworkExtension/NEPacketTunnelProvider)
для packet-tunnel extension и entitlement. Эти APIs не доказывают готовность
Steer backend. Проверены при подготовке плана 16 ноября 2026 года.
