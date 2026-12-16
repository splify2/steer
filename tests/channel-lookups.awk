# У списочного канала поиск в собственном наборе обязателен ДО счётчика/действия.
# Проверяем объявленный набор, даже если в нём нет элементов. Работает и для составного ключа адрес . протокол . порт.
$1 == "chain" { chain = $2 }
$1 == "set" { sets[FILENAME, $2] = 1 }
/comment "steer(-down|-quic|-torrent|-port|-port-local|-v6)?:/ {
    name = $NF
    sub(/^"[^:]*:/, "", name)
    sub(/"$/, "", name)
    down = $NF ~ /^"steer-down:/
    addr = down ? "saddr" : "daddr"
    port = down ? "sport" : "dport"
    key = " " addr " (\\. meta l4proto \\. th " port " )?@"
    cond = $0
    sub(/ (counter|meta mark set|ct mark set|goto|jump|reject|return|dnat) .*/, "", cond)
    if (!((FILENAME, name) in sets)) {
        # Вспомогательные цепочки (например, torrent_block_hit) не привязаны к каналу.
        if (chain !~ /^(prerouting_mark|ingress_mark|output_mark|postrouting_down|input_down)$/) next
        # У to: all ограничение по клиенту или метке остаётся и без набора.
        if (name ~ /_all(_[a-z0-9]+)*[vwk]?$/ &&
            cond ~ / (iifname|oifname|ether [sd]addr|ip6? [sd]addr|meta skuid|ct mark and) /) next
    }
    if (cond " " ~ (" ip" key name " ") || cond " " ~ (" ip6" key name "6 ")) next
    print FILENAME ":" FNR ": нет поиска в наборе канала: " $0
    failed = 1
}
END { exit failed }
