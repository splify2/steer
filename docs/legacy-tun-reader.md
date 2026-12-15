# Перегрузка общей очереди TUN

Выпущенный читатель 2.7 при заполнении кольца SPSC даёт рабочему до
20 мс на освобождение места. После этого пакет учитывается как потерянный.
Блокировка одного рабочего может задержать другого. Для 64 пакетов
только ожидание даёт до 1,28 с. Ранее ветка 3.0 отбрасывала их сразу.

`make test` запускает `tunreadermatch` с поданным дескриптором без привилегий.
Проверяются три сценария — обычная передача, остановка владельца полного
кольца и возобновление после потерь. У свободного кольца допуск составляет
300 мс. В перегруженных сценариях дополнительно учитываются 64 интервала
ожидания и отдельно проверяются 64 ожидания, 64 потери, порядок пакетов
и восстановление. Это проверка маленьких пакетов в кольце на 256 мест.
Большие пакеты передаются через отдельную очередь.

## Проверка с инструментированием

```sh
TSAN_OPTIONS=halt_on_error=1 SANITIZE=thread sh tests/tun-reader-build.sh /tmp/reader-tsan
unshare -n -- env STEER_TEST_READER_NETNS=1 TSAN_OPTIONS=halt_on_error=1 /tmp/reader-tsan/reader --tun
```

For ASan/UBSan use `SANITIZE=address` and the corresponding halt/leak options.
Kernel mode refuses the initial namespace and creates a temporary TUN interface
inside the disposable namespace. It disables automatic IPv6 DAD/RS only on that
fixture interface, then injects real IPv4 UDP through kernel routing/TUN. It does
not change the live host network. GSO is disabled for this44byte packet test.
