# Sourced by run-hy2.sh inside its private mount/network namespaces.
hy2_netem_stats() {
    ip netns exec "$1" tc -s -j qdisc show dev "$2" >"$WORK/qdisc.$2" || return 1
    python3 - "$WORK/qdisc.$2" "$2" "$3" <<'PY'
import json, math, sys
with open(sys.argv[1]) as f:
    roots = [q for q in json.load(f) if q.get("root") and q["kind"] == "netem"]
if len(roots) != 1:
    sys.exit(f"{sys.argv[2]}: expected one root netem qdisc")
q = roots[0]
opt = q["options"]
if not (math.isclose(opt["delay"]["delay"], .020, abs_tol=.000001) and
        math.isclose(opt["loss-random"]["loss"], .05, abs_tol=.000001)):
    sys.exit(f"{sys.argv[2]}: unexpected netem settings: {opt}")
if sys.argv[3] == "end":
    if not q["packets"] or not q["drops"]:
        sys.exit(f"{sys.argv[2]}: no evidence of traffic and drops")
    print(f'{sys.argv[2]}: packets={q["packets"]}, drops={q["drops"]}')
PY
}

hy2_netem_profile() {
    write_sub "$2"
    start_client || { echo "$1: клиент не поднялся" >&2; return 1; }
    # Never publish a curl average for a prefix, a redirect or an incomplete PUT.
    rm -f "$WORK/bench.get" "$WORK/bench.reply"
    bench_d=$(nsc curl --noproxy '*' -fsS -m 120 -o "$WORK/bench.get" \
        -w '%{speed_download}' "http://$TARGET/big.bin") || return 1
    [ "$(wc -c <"$WORK/bench.get")" -eq 8388608 ] &&
        [ "$(sha256sum "$WORK/bench.get" | cut -d' ' -f1)" = "$WANT_SHA" ] ||
        { echo "$1: размер или SHA-256 ответа GET не совпал" >&2; return 1; }
    bench_u=$(nsc curl --noproxy '*' -fsS -m 120 -o "$WORK/bench.reply" \
        -w '%{speed_upload}' -T "$WORK/bench.up" "http://$TARGET/up-sha256") || return 1
    [ "$(cat "$WORK/bench.reply")" = "3000000 $bench_sha" ] ||
        { echo "$1: цель не подтвердила размер и SHA-256 тела PUT" >&2; return 1; }
    python3 - "$WORK/state/hy.status.json" "$3" "$4" <<'PY' || return 1
import json, sys, time
end = time.monotonic() + 6
s = {}
while True:
    try:
        with open(sys.argv[1]) as f:
            s = json.load(f)
    except FileNotFoundError:
        pass
    if s.get("up") and s.get("cc") == sys.argv[2] and s.get("brutal_bps") == int(sys.argv[3]):
        break
    if time.monotonic() >= end:
        sys.exit(f"expected active {sys.argv[2]} ({sys.argv[3]} B/s), last state: {s}")
    time.sleep(.1)
PY
    stop_client
    LC_ALL=C awk -v n="$1" -v d="$bench_d" -v u="$bench_u" 'BEGIN {
        if (d+0 <= 0 || u+0 <= 0) exit 1
        printf "  %-34s загрузка %7.2f Мбит/с   выгрузка %7.2f Мбит/с\n", n, d*8/1e6, u*8/1e6
    }' >>"$WORK/bench.results"
}

hy2_netem() {
    echo "Замер: 5% потерь, задержка 20 мс в каждую сторону"
    start_server "" || return 1
    for ns in "$NSC" "$NSS"; do
        d=hy2-c; [ "$ns" = "$NSS" ] && d=hy2-s
        ip netns exec "$ns" tc qdisc replace dev "$d" root netem delay 20ms loss 5% || return 1
        hy2_netem_stats "$ns" "$d" start || return 1
    done
    head -c 3000000 "$WORK/www/big.bin" >"$WORK/bench.up" || return 1
    bench_sha=$(sha256sum "$WORK/bench.up" | cut -d' ' -f1)
    : >"$WORK/bench.results"
    hy2_netem_profile "BBR (up не задан)" "$URI#bbr" bbr 0 || return 1
    hy2_netem_profile "Brutal up=down=100 Мбит/с" "$URI&up=100&down=100#br100" brutal 12500000 || return 1
    hy2_netem_profile "Brutal up=down=20 Мбит/с" "$URI&up=20&down=20#br20" brutal 2500000 || return 1
    hy2_netem_stats "$NSC" hy2-c end && hy2_netem_stats "$NSS" hy2-s end || return 1
    cat "$WORK/bench.results"
    # The caller's EXIT trap destroys both namespaces (including their qdiscs).
}
