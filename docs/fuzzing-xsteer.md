# Фаззинг разборов xsteer

Цели libFuzzer для разборов xsteer, до которых дотягивается сеть. Исходник
[`tests/fuzz/xsfuzz.c`](../tests/fuzz/xsfuzz.c), сборка и прогон
[`tests/fuzz/xsfuzz.sh`](../tests/fuzz/xsfuzz.sh). Серверные декодеры Protocols (VLESS, REALITY,
Hysteria2, Trojan, Shadowsocks, VMess, HTTP, SOCKS) — в splify2/steer-protocols, `docs/fuzzing.md`.

| Цель | Что разбирает | Кто присылает |
|---|---|---|
| `fuzz-xs-hello` | ClientHello с msg1 Noise IK: `xs_hs_server_read`, затем ответ `xs_hs_server_write` | Любой из интернета, до аутентификации |
| `fuzz-xs-response` | Ответ узла: `xs_hs_response_complete`, `xs_hs_client_finish` | Узел, к которому подключается пир |
| `fuzz-xs-wire` | Запись, пачка кадров, проба, эхо, MTU, потери, подтверждения QoS, кадр службы, отчёт xlink, TTL, MSS и хеш потока IP-пакета, имена узлов | Пир после рукопожатия и пакеты, которые хаб пересылает |

Начальный корпус — настоящие ClientHello и ответы хаба на фиксированных ключах стенда; их пишет
тот же файл, собранный с `-DXS_SEEDS`.

```sh
sh tests/fuzz/xsfuzz.sh 900      # секунд на цель; 0 — только собрать
```

Нужны clang с libFuzzer и исходники wolfSSL (`build/wolfssl/fetch.sh`).

## Результат первого прогона, 16.12.2026

15 минут на цель, по два процесса, clang 18, ASan+UBSan. Находок нет.

| Цель | Запусков | Покрытие ветвей в разборах |
|---|---:|---|
| xs-hello | ≈ 50 млн | `xs_hs_server_read` 67,5 %, `chello.c` 90,3 % |
| xs-response | ≈ 3,4 млн | `xs_hs_response_complete` 100 %, `xs_hs_client_finish` 13,8 % |
| xs-wire | ≈ 1,19 млрд | `xs_rec_parse` 85,7 %, `xs_batch_iter` 94,4 %, `xq_pure_ack` 93,8 %, `xq_ack_batch` 75 %, `xs_mss_clamp` 95,5 %, `xs_ttl_dec`, `xs_flow_hash`, `xp_decode`, пробы и эхо — 100 % |

Что не покрыто и почему:

- Ветви `xs_hs_server_read` после расшифровки msg1 мутации не проходят: тег AEAD не сходится.
  Расшифрованная часть разбирается `payload_unpack` из массива фиксированной длины
  `XS_SID_PLAIN`, переменных длин в ней нет.
- `xs_hs_client_finish` после ServerHello закрыт тем же образом: разбор идёт после проверки
  ключей, на которые фаззер не выходит. Ответ присылает узел, которому пир уже доверился по
  ключу из приглашения.
