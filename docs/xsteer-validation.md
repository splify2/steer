# Проверка xsteer 2

Стенд рассчитан на Linux и два соседних дерева исходников. Другой путь
к реализации Go задаёт XSTEER_GO. Для проверки CLI нужны Python 3 и
собранная хостовая раскладка плагина с net1. Стенд создаёт временные
ключи, слушателей и файлы заново на каждый запуск.

```sh
export CC=cc
export STEER_NGTCP2="$PWD/.ngtcp2"
make -j4
make -j4 build/pkhooks build/abihost build/steer-android
sh tests/ext-test.sh
sh tests/xsprovider-suite.sh
sh tests/xssplitbench.sh
make -k test
export XSTEER_C="$PWD/build/xsinterop"
cd ../xsteer-go
go vet ./...
go test -race -count=1 ./...
go test -count=1 -v crypto/mlkem
GOMAXPROCS=1 go test -run '^$' -bench '^BenchmarkServiceWrite$' -benchmem -count=5 -benchtime=500ms ./noise
cd mobile
go vet ./...
go test -race -count=1 ./...
```

## Матрица и ограничения

| Проверяемое поведение | Проверка | Граница результата |
|---|---|---|
|Ключи и ссылки xslink, конфигурация, keepalive, MTU|xsconfmatch, xslinkmatch, conf, xscheck-secret.sh|Старый формат покрыт векторами. Профиль с корнем нельзя экспортировать в xs://.|
|ClientHello, IK, флаги, ответ на ошибку версии|chellomatch, hellofreeze, xsloop, noise.TestVersions, noise.TestFlagSplitВОбеСтороны|Запуск против всех выпущенных бинарников отсутствует.|
|Эпохи, предыдущий ключ, граница окна, пачки, фрагменты, повтор|xsepochmatch, xswirematch, xsstreammatch, xsconnmatch, noise, wire, link|Обмен через границы эпох проверен отдельно от коротких сеансов C↔Go.|
|Хаб, маршруты, MTU, MSS, подмена адреса, выбор пира|hubmatch, xsroutematch, route, hub, xsinterop-route.c|В C↔Go проверены пакеты IPv4 и отсев чужого адреса. Реальный TUN и изменение маршрутов ядра недоступны.|
|Обход /32, сторож, повтор после смены сети, завершение|tun/routes_linux_test.go, client/stream_test.go, client/shutdown_test.go, spokematch|Вызовы платформы на физических устройствах, netns и переключение Wi-Fi на LTE не проверялись.|
|Обычный клиент, встраивание, несколько очередей, GSO/GRO|tun, client, mobile, Android.bp, сборки CLI Go для ARMv7 и Windows amd64|Готовые приложения Android и iOS и драйверы на устройствах не испытывались.|
|Администрирование, состояние, конфигурация плагина|pkhooks, libs-test, проверка exports, CLI check, xsprovider-cli.py|Общий формат JSON сохранён, расширена диагностика xtun. Для остальных служб нет единой живой статистики.|
|ML-KEM-768 и XSC2|scryptomatch, тесты crypto/mlkem, provider, cmd/xsteer, TestInterop|Проверены векторы, отказы и обмен двух реализаций. Формальной сертификации и независимой экспертизы конструкции нет.|
|xtun|TestInterop и TestInteropRun|Стандартный клиент Go с устройством в памяти, общий код сессии C, обработка пачки на обоих хабах и переход к TCP при отсутствии UDP.|
|xlink|TestInterop, TestMergeRevoked, xsprovider-cli.py|Ожидание, одобрение, выдача, отказ без права, объединение отзывов. Двусторонние пробы по TCP и QUIC.|
|Диагностика xlink|xspathmatch, xlink.TestModel, TestChoose, TestBook|Модель на 8 Мбит/с, рост RTT, пределы процессора и аплинка, ровное приложение, возврат на основной путь.|
|Смена входа|TestAutoPlateau, TestInteropRelay, TestInteropSwitch, TestInteropMesh|На петле с настоящими рукопожатиями. Полку задают темп источника и счётчик потерь. Проверены обе роли в цепочке C↔Go, фильтр выхода, подпись и срок каталога, обмен замерами хабов, отказ хабу вне списка, смена порта у одного из двух параллельных соединений.|
|xdown|TestInterop и xsprovider-cli.py|Анонимная докачка, неверный корень, неопубликованный объект и повреждённый префикс файла. Один поток на объект.|
|xdns|TestInterop, TestDNSCache, xsprovider-cli.py|Запрос и ответ через оба клиента с локальным резолвером. Работа в живом dnsd на роутере не проверялась.|
|xlossless|TestInterop, noise/datagram_test.go, xsprovider-cli.py|Подмена, повтор и эхо UDP через QUIC DATAGRAM. Сервер C только на стенде. Нет замера задержки под конкурирующей нагрузкой.|

Тесты TestInterop используют обе роли C на TCP и QUIC. Негативные
проверки цепочек и ожидание одобрения выполняются на TCP. Основные
положительные случаи используют цепочку с перекрёстной подписью
корня и промежуточным издателем. В TestInteropRun клиент Go
с Transport=auto соединяется с концом C, принимающим только один
из транспортов. Тесты на петле не доказывают миграцию живых сессий.

## Воспроизведение исправлений

* В steer на исходной логике падала проверка позднего подтверждения
  в tests/hubmatch.c. Сохраняется старшее из двух значений метки.
* В Go на базе e408cd3 падали TestEvictedReplay, TestRecordCeiling,
  TestBatchLimits, TestEverySplit, TestFirstFragment, TestPartialRecord,
  TestConcurrentWipe, TestLineBoundaries, TestLossReportRace,
  TestKeyLifetime и TestStreamShortWrite. Для проверок гонок обязателен
  ключ `-race`. Эти тесты запускаются копированием соответствующих
  новых файлов тестов в отдельное дерево старого исходного кода.
* В обеих прежних CLI tests/xscheck-secret.sh находил закрытый ключ
  ссылки. На промежуточных версиях проверка нулевого корня в C,
  лишнего обращения к nft в Go и TestIssuerBounds также падали
  до исправления.
* Для фаззинга по отдельности запускаются цели FuzzReasm,
  FuzzBatchIter, FuzzRecParse, FuzzFrame в wire, FuzzChain и FuzzIssue
  в provider, FuzzParse и FuzzParseLink в conf, FuzzQuestion и
  FuzzRevocations в service. Пример запуска
  `go test -run '^$' -fuzz '^FuzzChain$' -fuzztime=6s ./provider`.

## Измерения

Хост x86-64, AMD Ryzen 9 7950X3D. В таблице приведены медианы.
Для проверки повторяемости стоит исключить параллельную сборку и
зафиксировать частоту процессора. В этом прогоне частота не фиксировалась.

| Нагрузка | До | После |
|---|---:|---:|
|xsbench 1400 0.4 1, AES-128-GCM, 3 прогона|3721,62 МБ/с|3495,80 МБ/с|
|xsbench 1400 0.4 1, ChaCha20-Poly1305, 3 прогона|446,63 МБ/с|428,92 МБ/с|
|xs_conn_split_mm, 1400 байт, 5 пар|303,09 нс|61,38 нс|
|xs_conn_split_mm, 7000 байт, 5 пар|1511,29 нс|299,30 нс|
|Go Session.Write для 8168 байт xdown, 5 прогонов|3373 нс|1661 нс|
|Выделения Go на ту же запись|3, всего 17 680 байт|1, всего 16 байт|

Базовый xsbench не вызывает изменённый участок подготовки sendmmsg.
Его исходники в обоих прогонах одинаковы. Общего выигрыша этот замер
не показал. В xssplitbench проверяются контрольные суммы для всех длин
от 1 до 8191. В Go сравнивается запись в локальный приёмник до и после
повторного использования буфера. Измерений канала с потерями, памяти
реального роутера и длительной нагрузки на ARM нет.
