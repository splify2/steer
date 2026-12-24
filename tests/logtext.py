#!/usr/bin/env python3
"""Сторож текста журнала: он английский, с меткой из src/lib/log.h.

1. В вызовах журнала (log_*, и обёртки над ними) нет кириллицы, а прежних меток steer[warn] — нигде в src.
2. Стек TUN, транспорты, TLS и QUIC не пишут в stderr мимо журнала.
3. Каждая русская причина отказа узла в src/proto и src/tunnel, доходящая до журнала, переводится (whyen.c).
Довод: программа, собранная из tests/whyentool.c и src/proto/whyen.c."""
import glob, re, subprocess, sys

CALL = re.compile(r"\b(log_(?:error|warn|info|debug|trace|write|vwrite|ascii|crash)|TR|QLOG|QNOW|q_log|q_log_now|NL_DBG|"
                  r"nft_say|defrag_say|mtu_apply|engine_log|vm_exhaust|node_id_refused|ut_why|WHY_EN)\s*\(")
CYR = re.compile("[а-яёА-ЯЁ]")
STR = re.compile(r'"((?:[^"\\\n]|\\.)*)"')
bad = 0


def fail(f, s, pos, what):
    global bad
    bad += 1
    print("FAIL %s:%d: %s" % (f, s.count("\n", 0, pos) + 1, what))


def call_end(s, i):
    depth, q = 0, None
    while i < len(s):
        c = s[i]
        if q:
            if c == "\\":
                i += 1
            elif c == q:
                q = None
        elif s.startswith("/*", i):
            i = s.index("*/", i) + 1
        elif c in "\"'":
            q = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i + 1
        i += 1
    return len(s)


def nocomment(s):
    """Комментарии — пробелами той же длины: номера строк остаются."""
    return re.sub(r'"(?:[^"\\\n]|\\.)*"|/\*.*?\*/|//[^\n]*',
                  lambda m: m[0] if m[0][0] == '"' else re.sub(r"[^\n]", " ", m[0]), s, flags=re.S)


# Здесь причины складываются по-разному (возвратом, полем, через fail()) — берётся каждая строка файла.
WHOLE = {"src/proto/hysteria2/hy2conn.c", "src/proto/transport/trvenc.c", "src/proto/tls/httpc.c",
         "src/tunnel/pool.c", "src/tunnel/poolstart.h"}
WHOLE_NOT = re.compile("должно быть поровну|активных узлов|кандидатов в подписке|active или|остальные кандидаты|узлы живы|"
                       "шапка сессии")
calls, why = 0, {}
for f in sorted(glob.glob("src/**/*.[ch]", recursive=True)):
    if "third_party" in f or f == "src/lib/log.h":
        continue
    s = nocomment(open(f, encoding="utf-8").read())
    for m in re.finditer(r"steer\[(warn|info|venc|pq)\]", s):
        fail(f, s, m.start(), "прежняя метка " + m[0])
    for m in CALL.finditer(s):
        calls += 1
        t = "".join(x[1] for x in STR.finditer(s[m.start():call_end(s, m.end() - 1)]))
        if CYR.search(t):
            fail(f, s, m.start(), "кириллица в журнале: " + t[:80])
        # Строка, собранная в буфер выше в той же функции; log_ascii и why_en её проверят или переведут сами.
        if m[1] == "log_ascii":
            continue
        arg = STR.sub('""', s[m.end():call_end(s, m.end() - 1)])
        arg = re.sub(r"\b(log_ascii|why_en|WHY_EN|tls_why_en|err_reason3?)\s*\([^()]*(\([^()]*\)[^()]*)*\)", "", arg)
        top = s.rfind("\n}", 0, m.start())
        for b in set(re.findall(r"\b[a-z_]\w*\b(?!\s*[(\[.]|->)", arg)):
            for x in re.finditer(r"snprintf\s*\(\s*%s\s*(?:\+[^,]*)?," % b, s[top:m.start()]):
                u = "".join(y[1] for y in STR.finditer(s[top + x.start():s.index(";", top + x.start())]))
                if CYR.search(u):
                    fail(f, s, top + x.start(), "кириллица в журнале через %s: %s" % (b, u[:80]))
    if re.match(r"src/(tunnel|proto/(transport|tls|quic|obfs))/", f):
        for m in re.finditer(r"fprintf\s*\(\s*stderr|\bperror\s*\(", s):
            fail(f, s, m.start(), "вывод в stderr мимо журнала")
    if re.match(r"src/(tunnel|proto/(transport|tls|quic|vless|hysteria2|proxy|xsteer|obfs))/", f):
        for m in re.finditer(r"(?:snprintf\s*\(\s*[^,;]*\b\w*why\w*\s*,|\bwhy\w*(?:\[\])?\s*=|session_down_why\s*\(|"
                             r"stream_down_why\s*\(|snprintf\s*\([^;\x22]*reason|\bclosed\s*\(q,|"
                             r"_strerror\(int rc\) \{)", s):
            end = s.index("\n}", m.start()) if "strerror" in m[0] else s.index(";", m.start())
            for x in STR.finditer(s, m.start(), end):
                if CYR.search(x[1]):
                    why.setdefault(x[1], "%s:%d" % (f, s.count("\n", 0, x.start()) + 1))
    if f in ("src/daemon/urltest.c", "src/daemon/folat.c", "src/daemon/foalive.c", "src/proto/tls/urltls.c"):
        for x in STR.finditer(s):
            if CYR.search(x[1]):
                fail(f, s, x.start(), "причина замера идёт в журнал: " + x[1])
    if f in WHOLE:
        for x in STR.finditer(s):
            if CYR.search(x[1]) and not re.search(r"(_Static_assert\([^;]*|evline_emit\([^;]*|g_note[^;]*)$", s[:x.start()]) and not WHOLE_NOT.search(x[1]):
                why.setdefault(x[1], "%s:%d" % (f, s.count("\n", 0, x.start()) + 1))

if calls < 700:
    bad += 1
    print("FAIL вызовов журнала найдено всего %d — сторож их не видит" % calls)

# Причины, которых в журнале не бывает: ответ команды или ошибка настройки (своё место у каждой).
ANSWERS = re.compile(r"src/proto/(vless/(subfetch|sub|subjson|sublink)\.|xsteer/(xsconf|xspath|xsremote|xsadmin)|"
                     r"(hysteria2/hy2sub|proxy/pxsub)\.|tls/(wbhttps|plughttp|wbjson|urltls|tlsprobe)|transport/trpath)")
rows = [(w, re.sub(r"\\(.)", r"\1", re.sub(r"%[-+ 0-9.*]*(?:ll|l|z|h)*([a-zA-Z])",
        lambda m: "7" if m[1] in "duxXi" else "x", w))) for w, at in why.items() if not ANSWERS.match(at)]
if len(rows) < 100:
    bad += 1
    print("FAIL причин отказа найдено всего %d" % len(rows))
got = subprocess.run([sys.argv[1]], input="".join(r + "\n" for _, r in rows).encode(), capture_output=True, check=True).stdout.decode().split("\n")
for (w, _), g in zip(rows, got):
    if CYR.search(g) or "see the reason in" in g:
        bad += 1
        print("FAIL %s: причина не переведена в src/proto/whyen.c: %s -> %s" % (why[w], w, g))
print("logtext: вызовов журнала %d, причин отказа %d, ошибок %d" % (calls, len(rows), bad))
sys.exit(1 if bad else 0)
