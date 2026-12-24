#!/usr/bin/env python3
"""Журнал движка (src/lib/log.c): метки, отбор по уровню, заголовок и приоритет syslog, занятый и пропавший
сокет, длинные строки и UTF-8, несколько строк в одном сообщении, дети после fork и exec, смена уровня на ходу,
предел DEBUG. logtool — tests/logtool.c."""
import os, re, socket, subprocess, sys, tempfile, time

TOOL = os.path.abspath(sys.argv[1])
ok = bad = 0


def check(name, want, got):
    global ok, bad
    if want == got:
        ok += 1
    else:
        bad += 1
        print("FAIL %s\n  want: %r\n  got:  %r" % (name, want, got))


def env(**kw):
    e = {k: v for k, v in os.environ.items() if not k.startswith("STEER_")}
    e.update(kw)
    return e


def run(*a, **kw):
    r = subprocess.run([TOOL, *map(str, a)], capture_output=True, env=env(**kw), timeout=60)
    return r.stdout.decode(), r.stderr.decode(errors="surrogateescape")


# --- stderr: метка, компонент, отбор
out, err = run("e", "one", "w", "two", "i", "three", "d", "four")
check("метки и компонент; DEBUG по умолчанию выключен",
      ["ERROR failover: one", "WARN failover: two", "INFO failover: three"], err.splitlines())
for lv, want in [("error", "E"), ("warn", "EW"), ("info", "EWI"), ("debug", "EWID"), ("err", "E"), ("warning", "EW")]:
    err = run("e", "x", "w", "x", "i", "x", "d", "x", STEER_LOG_LEVEL=lv)[1]
    check("уровень " + lv, want, "".join(l[0] for l in err.splitlines()))
check("уровень одного компонента", ["DEBUG dnsd: b"],
      run("d", "a", "D", "b", STEER_LOG_LEVEL="debug:dnsd,vless")[1].splitlines())
check("компонент тише остальных", ["DEBUG dnsd: b"],
      run("i", "a", "D", "b", STEER_LOG_LEVEL="debug error:failover")[1].splitlines())
check("негодный уровень из окружения — обычный", ["INFO failover: a"],
      run("i", "a", "d", "b", STEER_LOG_LEVEL="loud")[1].splitlines())
check("трасса своей переменной идёт мимо уровня", ["DEBUG failover: x"], run("t", "x")[1].splitlines())
check("разбор и печать уровней",
      "info\ndebug\nwarn debug:failover,dnsd\nbad loud\nbad nosuch\nbad -\nwarn debug:failover,dnsd\n",
      run("get", "set", "debug", "get", "set", "warn;debug:dnsd,failover", "get", "set", "loud", "set",
          "debug:nosuch", "set", " ", "get")[0])
ns, n = run("cost")[0].split()
check("выключенный DEBUG не вычисляет аргументы", "0", n)
check("  и стоит меньше 10 нс (%s)" % ns, True, float(ns) < 10)

# --- сообщения из нескольких строк, управляющие байты, длина
check("несколько строк — у каждой своя метка", ["WARN failover: a", "WARN failover: b"],
      run("w", "a\n\nb\n")[1].splitlines())
check("управляющие байты не доходят", ["INFO failover: a [31mb c"], run("i", "a\x1b[31mb\tc")[1].splitlines())
check("битый UTF-8 заменён", ["INFO failover: a?b"],
      subprocess.run([TOOL.encode(), b"i", b"a\xffb"], capture_output=True, env=env()).stderr.decode().splitlines())
for pad in range(4):
    line = run("i", "x" * pad + "я" * 2000)[1]
    check("обрезка на границе UTF-8 (%d)" % pad, (True, True, True),
          (line.endswith("я...\n"), len(line.encode()) <= 905, "\udcd1" not in line))

# --- syslog
tmp = tempfile.mkdtemp()
path = os.path.join(tmp, "log")
S = dict(STEER_LOG_TARGET="syslog", STEER_SYSLOG_SOCK=path)
HDR = re.compile(r"<(\d+)>(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [ 123]\d \d\d:\d\d:\d\d steer\[(\d+)\]: (.*)", re.S)


def server():
    if os.path.exists(path):
        os.unlink(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    s.bind(path)
    s.settimeout(0.3)
    return s


def drain(s):
    r = []
    try:
        while True:
            m = HDR.fullmatch(s.recv(4096).decode())
            r.append((int(m[1]), int(m[3]), m[4]) if m else None)
    except socket.timeout:
        return r


s = server()
p = subprocess.Popen([TOOL, "e", "a", "w", "b", "i", "c\nd", "t", "f"], env=env(**S), stderr=subprocess.PIPE)
err = p.communicate()[1]
check("syslog: приоритет, pid и текст", [(27, p.pid, "ERROR failover: a"), (28, p.pid, "WARN failover: b"),
      (30, p.pid, "INFO failover: c"), (30, p.pid, "INFO failover: d"), (31, p.pid, "DEBUG failover: f")], drain(s))
check("  и ничего в stderr", b"", err)

p = subprocess.Popen([TOOL, "i", "parent", "fork", "child", "i", "again"], env=env(**S))
p.wait()
got = drain(s)
check("ребёнок после fork: свой pid, без повторов", (["INFO failover: parent", "INFO failover: child", "INFO failover: again"], True),
      ([g[2] for g in got], got[0][1] == got[2][1] == p.pid != got[1][1]))

# Уровень на ходу у ребёнка после exec: родитель меняет страницу, ребёнок видит без сигналов.
p = subprocess.Popen([TOOL, "share", "run", "d", "early", "sleep", "600", "d", "late", "D", "other", ";", "sleep", "200",
                      "set", "debug:failover", "reap"], env=env(**S))
p.wait()
check("смена уровня доходит до детей", ["DEBUG failover: late"], [g[2] for g in drain(s)])
check("ребёнок наследует назначение без окружения",  ["INFO failover: x"],
      run("share", "run", "i", "x", ";", "reap")[1].splitlines())
check("чужой дескриптор под номером страницы не принят", ["INFO failover: x"],
      run("i", "x", "d", "y", STEER_LOG_SHM="0:1")[1].splitlines())

check("переключение в syslog и обратно", ["INFO failover: a", "INFO failover: c"],
      run("i", "a", "syslog", "1", "i", "b", "syslog", "0", "i", "c", STEER_SYSLOG_SOCK=path)[1].splitlines())
check("  строка между ними — в syslog", ["INFO failover: b"], [g[2] for g in drain(s)])

# Занятый logd: никто не читает. Процесс не стоит, строки ждут, лишние сосчитаны.
t = time.monotonic()
p = subprocess.Popen([TOOL, "n", "3000", "wait", "i", "after", "flush"], env=env(**S), stdin=subprocess.PIPE,
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
time.sleep(0.4)
check("занятый logd не держит процесс", None, p.poll())
got = drain(s)
p.stdin.write(b"\n")
p.stdin.flush()
got += drain(s)
err = p.communicate()[1]
got += drain(s)
txt = [g[2] for g in got]
lost = [int(m[1]) for m in (re.fullmatch(r"WARN steer: (\d+) log lines lost, syslog was busy", x) for x in txt) if m]
seen = [x for x in txt if x.startswith("INFO failover: line")]
check("  дошедшие и сосчитанные потери в сумме — все", 3000, len(seen) + sum(lost))
check("  потери были и названы один раз", 1, len(lost))
check("  порядок сохранён, последняя строка дошла", (True, "INFO failover: after"),
      (seen == ["INFO failover: line %d" % i for i in range(len(seen))], txt[-1]))
check("  в stderr ничего", b"", err)

s.close()
os.unlink(path)
check("сокета нет — stderr", ["WARN failover: a"], run("w", "a", **S)[1].splitlines())

# logd перезапущен: соединение заводится заново.
s = server()
p = subprocess.Popen([TOOL, "i", "a", "wait", "i", "b"], env=env(**S), stdin=subprocess.PIPE)
check("до перезапуска logd", ["INFO failover: a"], [g[2] for g in drain(s)])
s.close()
s = server()
p.communicate(b"\n")
check("после перезапуска logd", ["INFO failover: b"], [g[2] for g in drain(s)])

# Предел DEBUG: всплеск, затем сводка.
p = subprocess.Popen([TOOL, "g", "2000", "w", "kept", "sleep", "1100", "flush"], env=env(STEER_LOG_LEVEL="debug"),
                     stderr=subprocess.PIPE, stdout=subprocess.PIPE)
err = p.communicate()[1].decode().splitlines()
n = sum(l.startswith("DEBUG failover: line") for l in err)
sup = [int(m[1]) for m in (re.match(r"DEBUG steer: (\d+) debug messages suppressed", l) for l in err) if m]
check("DEBUG ограничен, подавленные сосчитаны", (True, 2000), (400 <= n < 700, n + sum(sup)))
check("  предупреждения предел не трогает", True, "WARN failover: kept" in err)

# Android: протокол logdw.
s = server()
subprocess.run([TOOL, "w", "a"], env=env(STEER_LOG_TARGET="logcat", STEER_SYSLOG_SOCK=path))
d = s.recv(4096)
check("logcat: буфер, уровень, тег, текст", (0, 5, b"steer\0WARN failover: a\0"), (d[0], d[11], d[12:]))

print("logmatch: %d passed, %d failed" % (ok, bad))
sys.exit(1 if bad else 0)
