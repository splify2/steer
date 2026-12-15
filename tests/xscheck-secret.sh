#!/bin/sh
# Проверяем обе программы без вывода даже тестового приватного ключа.
set -eu
key=6Gtidge6FqhO_0LhrAWpRiyYaKdLZF_gib_HePLC9GU
url="xs://$key@127.0.0.1:1234?pk=QYkH5bWOsEOCgIMldHPATSG7yvNyJ8st7o_HMelWKxs&ip=10.77.0.2/24&allowed=0.0.0.0/0"
rc=0
for tool in c go; do
    if [ "$tool" = c ]; then
        report=$("$1" xsteer-check --config "$url" 2>&1) || { echo "C — отказ проверки"; exit 2; }
    else
        report=$("$2" check "$url" 2>&1) || { echo "Go — отказ проверки"; exit 2; }
    fi
    case "$report" in
        *"$key"*) echo "$tool — в отчёте оказался ключ"; rc=1 ;;
        *) echo "$tool — ключа в отчёте нет" ;;
    esac
done
exit "$rc"
