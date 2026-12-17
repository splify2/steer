# steer-obfs для VPS

Сервер принимает трафик плагина `obfs` по TCP и передаёт UDP локальному WireGuard. Установите его на том же Linux-сервере с systemd, где уже работает WireGuard.

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/steer/issues) · [Поддержать проект](https://pay.cloudtips.ru/p/fb925110)

## Установка

Выберите архив `steer-obfs` для `x86_64` или `aarch64` в [последнем релизе](https://github.com/splify2/steer/releases/latest) или [ветке dist-vps](https://github.com/splify2/steer/tree/dist-vps). В примере входящий TCP-порт 4567, локальный UDP-порт WireGuard 51820.

```sh
V=2.7.3   # версия скачанного архива
tar -xzf steer-obfs-$V-x86_64.tar.gz
cd obfs-x86_64
sudo sh install.sh --port 4567 --forward 127.0.0.1:51820
systemctl status steer-obfs
```

## Поддержка

Вопросы задавайте в [Telegram](https://t.me/ssplify). В [issue](https://github.com/splify2/steer/issues) укажите архитектуру VPS, версию Steer и фрагмент `journalctl -u steer-obfs` без адресов и ключей.

[CloudTips](https://pay.cloudtips.ru/p/fb925110) · [Донаты в криптовалюте](https://github.com/splify2/steer#поддержать-проект)

## Настройка

На роутере установите `steer plugin install obfs` и задайте блок `obfs` у выхода `kind: interface` по [инструкции](https://github.com/splify2/steer/blob/main/docs/guide.md#обфускация-wireguard-поверх-tcp).

На сервере установщик размещает бинарник в `/usr/local/sbin/steer`, настройки в `/etc/default/steer-obfs` и запускает службу `steer-obfs`. Повторный запуск обновляет бинарник и настройки. Для сборки из исходников нужны Git, Make и компилятор C.

```sh
git clone https://github.com/splify2/steer
cd steer
sudo sh server/install.sh --port 4567 --forward 127.0.0.1:51820
```

## Что нужно открыть

- **TCP на порт обфускации** (в примере 4567) — со стороны интернета. Это единственное, что
  видно снаружи; UDP-порт WireGuard наружу открывать больше не нужно и **лучше закрыть**:
  смысл затеи в том, чтобы снаружи не было видно UDP.
- Порт WireGuard остаётся слушать на `127.0.0.1` или на всех адресах — сюда приходит уже
  локальный трафик.

Правило против RST ставит сам процесс (таблица nft `inet steer_obfs`) и снимает его при
остановке. Оно нужно потому, что сокета на этом порту у ядра нет, и на входящий сегмент оно
ответило бы RST, обрывая сессию. Если на сервере нет `nft`, поставьте эквивалент вручную:

```sh
iptables -I OUTPUT -p tcp --sport 4567 --tcp-flags RST RST -j DROP
```

## MTU

Внешний конверт — 20 байт IP плюс 20 байт TCP, сам WireGuard — ещё 32. Значит

```
MTU интерфейса wg = MTU канала − 72      (1428 при обычных 1500)
```

и он **обязан совпадать на обеих сторонах туннеля**. Расхождение не ломает связь целиком:
маленькие пакеты ходят, большие пропадают — самый трудный в диагностике случай.

## Совместимость

Формат на проводе совместим с [phantun](https://github.com/dndx/phantun): вместо этого
сервера может стоять `phantun_server`, а вместо клиента на роутере — `phantun_client`. Отличия
нашей стороны — случайный начальный номер, MSS в SYN и регулярные подтверждения — это поля,
которые вторая сторона игнорирует.

Разница в требованиях к системе: `phantun_server` работает через TUN и требует `ip_forward`,
DNAT на адрес tun-пира и правило NAT. Здесь ничего этого нет — сырой сокет и одно правило.

## Чего этот слой не делает

Не шифрует (это делает WireGuard) и не защищает от активного зондирования: поток без
ретрансмиссий и без обновлений окна отличим от настоящего TCP при целенаправленном анализе.
Задача — пройти там, где UDP режут или пропускают по белому списку протоколов, а не спрятаться
от исследователя.

## Лицензия

[GPL-3.0](https://github.com/splify2/steer/blob/main/LICENSE).
