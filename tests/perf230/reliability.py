"""Отказы проверочных целей, узлов и линка; idle/bulk/churn на настоящем туннеле."""
import os
import re
import signal
import subprocess as sp
import sys
import threading
import time
from pathlib import Path
import json

from lab import ORIGIN, OTHER, PORT, PROBES, children, need, nft, nft_json, node_ip, run, save, wait
from matrix import rows

FALSE = ('one-probe-packet', 'first-target-down', 'both-targets-down', 'slow-first-byte', 'cpu-busy')
TRUE = ('node-down', 'link-down', 'pool-recovery')
PROTOCOLS = ('vless', 'hysteria2')
IDLE_SAMPLE_S = .1


def target_services(lab):
    path = lab.tmp/'probe-fault.json'
    save(path, {})
    for addr in PROBES:
        lab.service('internet', 'http', addr, 80, path)
    return path


def launch_worker(lab, ns, mode, *args):
    return lab.start(ns, mode, sys.executable, '-Bu', lab.work/'traffic.py', mode, *map(str, args))


def await_file(p, path, seconds=20):
    return wait(str(path), lambda: need(p.poll() is None, f'генератор {p.args} завершился: {p.returncode}') or
                path.exists(), seconds)


def expect_get(lab, dst, peer, port=8080):
    def probe():
        try:
            got = lab.worker('lan', 'get', dst, port, '/', 1)['result']
        except sp.CalledProcessError:
            return False  # helper уже up, но публикация FIB/первая сессия ещё в работе
        need(got == peer, f'GET {dst}:{port} = {got}, ожидалось {peer}')
        return True
    wait(f'первый подтверждённый GET {dst}:{port} через {peer}', probe, 10)


class Subscription:
    def __init__(self, lab):
        self.sock = lab.control('subscribe')
        self.sock.settimeout(None)
        self.events = []
        self.path = lab.log/'ctl.jsonl'
        self.ready = threading.Event()
        self.error = None
        self.thread = threading.Thread(target=self.read, daemon=True)

    def read(self):
        try:
            with self.sock.makefile('rb') as f, self.path.open('w') as log:
                ack = json.loads(f.readline())
                need(ack.get('cmd') == 'subscribe' and ack.get('code') == 0, ack)
                self.ready.set()
                for line in f:
                    obj = dict(at=time.monotonic(), **json.loads(line))
                    log.write(json.dumps(obj, ensure_ascii=False)+'\n')
                    log.flush()
                    self.events.append(obj)
        except Exception as e:
            self.error = e

    def __enter__(self):
        self.thread.start()
        if not self.ready.wait(3):
            self.__exit__()
            raise RuntimeError(f'нет подписки ctl: {self.error}')
        return self

    def verify(self):
        need(self.error is None and self.thread.is_alive(), f'потеряна подписка ctl: {self.error}')

    def __exit__(self, *_):
        self.sock.shutdown(2)
        self.thread.join(3)
        self.sock.close()


def failover(lab, a, case):
    proto, scenario = case['protocol'], case['scenario']
    false = scenario in FALSE
    primary = lab.upstream(proto, 0)
    faults = target_services(lab)
    target, spare_target = ORIGIN[4], OTHER[4]
    for addr in (target, spare_target):
        lab.service('internet', 'http', addr, 8080, '-')
    lab.service('internet', 'stream', target, 9100, '-')
    lab.counters(guard=True)
    keys = {'active': 1} if proto == 'vless' else {}
    path = lab.output(proto, (0, 1), interval=5, **keys)
    # Независимый контроль готовности резерва. Начинает принимать только после выбора primary.
    witness = lab.output(proto, (1,), interval=60, **keys)
    app_list = [target, *PROBES] if proto == 'hysteria2' else [target]
    lab.apply({'lists': {'bench': lab.targets(*app_list), 'reserve': lab.targets(spare_target, label='reserve')},
               'outputs': {'path': path, 'reserve': witness},
               'rules': [{'name': 'bench', 'to': 'bench', 'out': 'path'},
                         {'name': 'reserve', 'to': 'reserve', 'out': 'reserve'}]})

    def state():
        return lab.state(proto)

    with Subscription(lab) as sub:
        lab.wait_tunnel(proto, node='primary', timeout=45, upstream=primary)
        expect_get(lab, target, 'primary')
        reserve = lab.upstream(proto, 1)
        lab.wait_tunnel(proto, 'reserve', 'spare', timeout=90, upstream=reserve)
        expect_get(lab, spare_target, 'spare')
        # Логировать независимый ответ до отказа и доказать, что измеряемый путь не стал reserve сам.
        expect_get(lab, target, 'primary')
        init = state()
        baseline = lab.ctl('helper path')
        hb, gets, stop = (lab.log/'heartbeat.jsonl', lab.log/'gets.jsonl', lab.tmp/'stop')
        h = launch_worker(lab, 'lan', 'heartbeat', target, hb, stop)
        await_file(h, hb)
        g = launch_worker(lab, 'lan', 'gets', target, gets, stop)
        await_file(g, gets)
        wait('GET primary в непрерывном наблюдении', lambda: any(r['result'] == 'primary' for r in rows(gets)))
        b = lab.counts()
        daemon_log = next(lab.log.glob('*-steerd.log'))
        log_pos = daemon_log.stat().st_size
        node_down = []
        event_start = len(sub.events)
        start = time.monotonic()
        delay = None
        cpus = []
        before_cpu = None
        probe = None
        if scenario == 'one-probe-packet':
            # numgen starts with zero: ровно один подходящий пакет, затем только counter.
            ns = 'internet' if proto == 'vless' else 'node0'
            filt = (f'ip saddr 10.30.0.1 ip daddr {PROBES[0]} tcp dport 80 tcp flags & (syn | ack) == syn'
                    if proto == 'vless' else f'ip daddr {node_ip(0)} udp dport {PORT} @th,64,8 & 0xf0 == 0xc0')
            nft(ns, 'table inet fault { counter lost {}\n chain input { type filter hook input priority -100; '
                f'policy accept;\n{filt} numgen inc mod 2147483647 == 0 counter name lost drop\n}}\n}}')
            if proto == 'hysteria2':
                # При свежем RX сторож не запускает нового QUIC сеанса. Вызов того же
                # hy2_probe через CLI даёт отдельный Initial без вмешательства в helper.
                probe = lab.start('', 'probe', lab.exe, 'hysteria2-probe', path['subscription'],
                                  '--node', '0', '--timeout', '8', env=lab.env)
        elif scenario in ('first-target-down', 'both-targets-down', 'slow-first-byte'):
            delay = 3 + (case['repeat']-1) % 4 if scenario == 'slow-first-byte' else a.observe+12
            save(faults, {p: delay for p in (PROBES if scenario == 'both-targets-down' else PROBES[:1])})
            if proto == 'hysteria2':
                # Это НЕ цели встроенного watcher HY2. Доказываем прикладной отказ через тот же узел.
                for target_ip in PROBES:
                    launch_worker(lab, 'lan', 'get', target_ip, 80, '/explicit-probe', 8)
        elif scenario == 'cpu-busy':
            before_cpu = core_times()
            for cpu in before_cpu:
                cpus.append(lab.start('', 'cpu', 'taskset', '-c', str(cpu), sys.executable,
                                      '-Bu', lab.work/'traffic.py', 'cpu'))
        elif scenario == 'link-down':
            run('ip', 'link', 'set', 'node0', 'down')
        else:
            primary.kill()
            primary.wait(timeout=5)
            if scenario == 'pool-recovery':
                reserve.kill()
                reserve.wait(timeout=5)
        applied = time.monotonic()
        end = applied + (a.observe if false else a.fault_timeout)
        restore = None
        down = helper_down = None
        switched = 0
        epochs = []
        previous = init
        first = None
        while time.monotonic() < end:
            sub.verify()
            need(g.poll() is None and lab.daemon.poll() is None, 'observer или steerd завершился')
            changes = [r for r in sub.events[event_start:] if r.get('out') == 'path']
            s = state()
            if s and (s.get('node'), s.get('up'), s.get('pid')) != (
                    previous.get('node'), previous.get('up'), previous.get('pid')):
                epochs.append(dict(at=time.monotonic(), state=s))
                switched += int(s.get('up') is True and bool(s.get('node')) and s['node'] != init.get('node') and
                                s['node'] != previous.get('node'))
                previous = s
            helper_down = next((r['at'] for r in changes if r.get('ev') == 'helper-down'), None)
            if proto == 'vless':
                # При быстром замещении единственного слота пул может не публиковать
                # helper-down вообще (pl_check → pl_refill → pl_publish). Вердикт
                # по primary пишется до refill и есть также в 2.2.6.
                with daemon_log.open('rb') as f:
                    f.seek(log_pos)
                    for line in f:
                        if not line.endswith(b'\n'):
                            break
                        log_pos += len(line)
                        if 'узел primary не отвечает:'.encode() in line:
                            node_down.append({'at': time.monotonic(), 'line': line.decode(errors='replace').strip()})
            down = min([r['at'] for r in node_down] + ([helper_down] if helper_down else []), default=None)
            if not false:
                got = [r for r in rows(gets) if r['start'] >= (restore or applied) and r['result'] == 'spare']
                first = got[0]['at'] if got else None
                if scenario == 'pool-recovery' and restore is None and helper_down and time.monotonic() >= helper_down+5:
                    since = [r for r in rows(gets) if r['start'] >= helper_down]
                    need(since and not any(r['result'] in ('primary', 'spare', 'wan') for r in since),
                         ('сквозной путь в all-down', since))
                    restore = time.monotonic()
                    reserve = lab.upstream(proto, 1)
                    restore_ready = time.monotonic()
                if first and down and (scenario != 'pool-recovery' or restore):
                    # Дать старому соединению закончить ещё один heartbeat (или подтвердить выживание).
                    time.sleep(1)
                    break
            time.sleep(.05)
        after_cpu = core_times() if cpus else None
        stop.touch()
        need(g.wait(timeout=5) == 0 and h.wait(timeout=5) == 0, 'ошибка клиентского наблюдателя')
        sub.verify()
        events = [r for r in sub.events[event_start:] if r.get('out') == 'path']
        down_count = sum(r.get('ev') == 'helper-down' for r in events)
        restarts = lab.ctl('helper path')['restarts'] - baseline['restarts']
        need(restarts >= 0, 'счётчик рестартов сбросился')
        trans = lab.counts()
        path_delta = {k: v-b[k] for k, v in trans.items()}
        need(not path_delta['wan4'] and not any(r['result'] == 'wan' for r in rows(gets)), ('утечка WAN', path_delta))
        beat = [r for r in rows(hb) if r['at'] >= applied]
        got = [r for r in rows(gets) if r['start'] >= applied]
        native_hits = [r for r in rows(Path(str(faults)+'.hits')) if r['at'] >= applied]
        answers = [r for r in rows(Path(str(faults)+'.answers')) if r['at'] >= applied]
        metrics = {'down_count': down_count, 'restarts': restarts, 'switches': switched,
                   'primary_node_down_count': len(node_down),
                   'old_flow_survived': int(bool(beat and beat[-1]['status'] == 'ok' and h.returncode == 0)),
                   'primary_gets': sum(r['result'] == 'primary' for r in got),
                   'spare_gets': sum(r['result'] == 'spare' for r in got)}
        proof = dict(old_flow=beat, initial=init, final=state(), status_changes=epochs, events=events,
                     origin_nft=path_delta, probe_hits=native_hits, probe_answers=answers, primary_node_down=node_down,
                     applied_at=applied, injection_s=applied-start,
                     probe_first_byte_delay_s=delay, poll_interval_s=.05)
        if scenario == 'one-probe-packet':
            proof['dropped_packets'] = next(e['counter']['packets'] for e in nft_json(ns, 'list', 'counter',
                                                                                    'inet', 'fault', 'lost') if 'counter' in e)
            need(proof['dropped_packets'] == 1, 'одиночная потеря не воспроизведена')
            if probe:
                proof['explicit_auth_probe_rc'] = probe.wait(timeout=4)
        if delay is not None:
            expected = set(PROBES if scenario == 'both-targets-down' else PROBES[:1])
            observed = {r['target'] for r in native_hits if r['peer'] == 'primary' and r['action'] == delay}
            need(expected <= observed, ('не наблюдался запрос с заданным fault', expected, observed))
            if scenario == 'first-target-down':
                need(any(r['target'] == PROBES[1] and r['peer'] == 'primary' and r['action'] == 'ok' for r in native_hits),
                     'не было контрольного обращения ко второй цели')
            if scenario == 'slow-first-byte':
                delays = [r['first_byte_s'] for r in answers if r['peer'] == 'primary' and r['action'] == delay]
                need(delays and min(delays) >= delay, ('нет подтверждения задержки первого байта', delays))
        if cpus:
            usage = [cpu_ticks(p.pid) / os.sysconf('SC_CLK_TCK') for p in cpus]
            need(len(usage) == 2 and all(u >= a.observe*.1 for u in usage), ('недостаточная CPU нагрузка', usage))
            utilization = {i: 100*(1-(after_cpu[i][1]-idle)/(after_cpu[i][0]-total))
                           for i, (total, idle) in before_cpu.items()}
            need(min(utilization.values()) >= 95, ('CPU не насыщен', utilization))
            proof.update(burner_cpu_s=usage, cpu_busy_pct=utilization)
            for p in cpus:
                p.send_signal(signal.SIGTERM)
        if false:
            need(metrics['primary_gets'] > 0 and path_delta['node04'] > 0, 'нет живого сквозного контрольного трафика')
            metrics.update(false_down=max(down_count, len(node_down)), false_restarts=restarts,
                           false_switches=max(switched, int(metrics['spare_gets'] > 0)))
        else:
            # Отсутствие результата — измеренный timeout, не успешный SKIP и не число для p95.
            metrics.update(fault_to_down_s=None if down is None else down-start,
                           fault_to_helper_down_s=None if helper_down is None else helper_down-start,
                           fault_to_get_s=None if first is None else first-start,
                           down_to_get_s=None if first is None or down is None else max(0, first-down))
            if restore:
                metrics['restore_to_get_s'] = None if first is None else first-restore
                proof.update(reserve_restarted_at=restore, reserve_listening_at=restore_ready)
            proof['timed_out'] = not (first and down and path_delta['node14'] > 0)
        return {'metrics': metrics, 'proof': proof}


def core_times():
    wanted = sorted(os.sched_getaffinity(0))
    usage = {}
    for line in Path('/proc/stat').read_text().splitlines():
        label, *fields = line.split()
        if label.startswith('cpu') and label[3:].isdigit() and (i := int(label[3:])) in wanted:
            vals = list(map(int, fields[:8]))  # guest/guest_nice уже входят в user/nice
            usage[i] = sum(vals), vals[3]+vals[4]
    need(sorted(usage) == wanted, ('/proc/stat: нет выбранных CPU', wanted, usage))
    return {i: usage[i] for i in wanted}


def cpu_ticks(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return int(fields[11])+int(fields[12])


def proc(pid):
    base = Path('/proc')/str(pid)
    status = (base/'status').read_text()
    mem = (base/'smaps_rollup').read_text()
    def field(txt, key):
        return int(re.search(rf'^{key}:\s+(\d+)', txt, re.M)[1])
    return dict(cpu_s=cpu_ticks(pid)/os.sysconf('SC_CLK_TCK'),
                rss_kib=field(mem, 'Rss'), pss_kib=field(mem, 'Pss'),
                threads=field(status, 'Threads'), fd=len(list((base/'fd').iterdir())))


def task_counters(pid):
    """Срез живых нитей. starttime из stat различает повторное использование TID."""
    result = {}
    for task in (Path('/proc')/str(pid)/'task').iterdir():
        def identity():
            fields = (task/'stat').read_text().rsplit(')', 1)[1].split()
            return int(task.name), int(fields[19])  # поле 22: ticks от загрузки
        try:
            key = identity()
            status = (task/'status').read_text()
            voluntary = int(re.search(r'^voluntary_ctxt_switches:\s+(\d+)', status, re.M)[1])
            slices = int((task/'schedstat').read_text().split()[2])
            if key == identity():
                result[key] = (voluntary, slices)
        except (FileNotFoundError, ProcessLookupError):
            pass  # Нить уже вышла; накопленные дельты остаются в IdleCounters.
    return result


class IdleCounters:
    def __init__(self, ticks):
        self.start_ticks = ticks
        self.last = {}
        self.first = set()
        self.live = set()
        self.delta = {}
        self.last_seen = {}
        self.samples = 0

    def update(self, tasks, elapsed):
        if not self.samples:
            self.first = set(tasks)
        for key, counts in tasks.items():
            _, birth = key
            # У рождённой в окне нити все уже набранные переключения относятся к idle.
            # starttime округлён до jiffy: пограничный tick считаем консервативно.
            old = self.last.get(key, (0, 0) if self.samples and birth > self.start_ticks else counts)
            delta = tuple(now-prev for now, prev in zip(counts, old, strict=True))
            need(min(delta) >= 0, ('немонотонный счётчик нити', key, old, counts))
            self.delta[key] = tuple(x+y for x, y in zip(self.delta.get(key, (0, 0)), delta, strict=True))
            self.last_seen[key] = elapsed
            self.last[key] = counts
        self.live = set(tasks)
        self.samples += 1

    def report(self):
        return {'observed_voluntary_cs': sum(v[0] for v in self.delta.values()),
                'observed_sched_slices': sum(v[1] for v in self.delta.values()),
                'samples': self.samples,
                'threads': [{'tid': k[0], 'start_ticks': k[1], 'at_start': k in self.first,
                             'at_end': k in self.live, 'last_seen_s': self.last_seen[k],
                             'voluntary_cs': v[0], 'sched_slices': v[1]}
                            for k, v in sorted(self.delta.items())]}


def observe_idle(pids, seconds):
    start = time.monotonic()
    ticks = int(time.clock_gettime(time.CLOCK_BOOTTIME)*os.sysconf('SC_CLK_TCK'))
    counters = {name: IdleCounters(ticks) for name in pids}
    gap, previous = 0., start
    while True:
        now = time.monotonic()
        gap, previous = max(gap, now-previous), now
        for name, pid in pids.items():
            tasks = task_counters(pid)
            need(any(tid == pid for tid, _ in tasks), f'{name}: потерян лидер PID {pid} в idle')
            counters[name].update(tasks, now-start)
        left = start+seconds-time.monotonic()
        if now >= start+seconds:
            break
        time.sleep(max(0, min(IDLE_SAMPLE_S, left)))
    return {'interval_s': IDLE_SAMPLE_S, 'elapsed_s': now-start, 'max_gap_s': gap,
            'processes': {k: v.report() for k, v in counters.items()}}


def kernel():
    ct = int(Path('/proc/sys/net/netfilter/nf_conntrack_count').read_text())
    slab = {}
    for line in Path('/proc/slabinfo').read_text().splitlines()[2:]:
        name, active, allocated, size, *_ = line.split()
        if name.startswith(('nf_conntrack', 'nft', 'nf_tables')):
            slab[name] = dict(active=int(active), allocated=int(allocated), bytes=int(allocated)*int(size))
    need(any(x.startswith('nf_conntrack') for x in slab), 'нет slabinfo nf_conntrack')
    return {'nf_conntrack_count': ct, 'host_slab': slab}


def resources(lab, a, case):
    count, workers = case['sessions'], case['workers']
    target = ORIGIN[4]
    lab.counters(guard=True)
    # Сокращаем только посмертные записи, не established; не делаем conntrack -F перед post.
    run('sysctl', '-qw', *[f'net.netfilter.nf_conntrack_tcp_timeout_{state}=5' for state in
                         ('close', 'close_wait', 'fin_wait', 'last_ack', 'time_wait')])
    bulk_bytes = a.bulk_mib*1024**2
    os.environ['PERF_BULK_BYTES'] = str(bulk_bytes)
    target_services(lab)
    lab.service('internet', 'http', target, 8080, '-')
    lab.service('internet', 'stream', target, 9100, '-')
    peer = lab.upstream('vless', 0)
    lab.apply({'lists': {'bench': lab.targets(target)}, 'outputs': {'path': lab.output('vless', interval=60)},
               'rules': [{'name': 'bench', 'to': 'bench', 'out': 'path'}]}, workers=workers)
    ready = lab.wait_tunnel('vless', upstream=peer)
    pid = ready['pid']
    need(pid in children(lab.daemon.pid), f'VLESS PID {pid} не ребёнок steerd')
    log = next(lab.log.glob('*-steerd.log'))
    def worker_count():
        need(pid in children(lab.daemon.pid), f'первоначальный VLESS PID {pid} завершился')
        counts = re.findall(r'потоков (\d+) из (\d+) запрошенных', log.read_text())
        return tuple(map(int, counts[-1])) if counts else None
    actual = wait('подтверждение числа workers', worker_count, 8)
    need(actual == (workers, workers), f'VLESS workers: поднялось {actual[0]}, запрошено {workers}')
    expect_get(lab, target, 'primary')
    time.sleep(a.settle)

    def snapshot():
        need(lab.state('vless').get('pid') == pid and lab.daemon.poll() is None, 'PID изменился при idle/churn')
        return {'at': time.monotonic(), 'vless': proc(pid), 'steerd': proc(lab.daemon.pid), **kernel()}

    def close_sessions(proc_, signal_file):
        signal_file.touch()
        need(proc_.wait(timeout=45) == 0, 'ошибка клиента sessions')

    def open_sessions(seq):
        files = [lab.tmp/f'{seq}-{part}' for part in ('ready', 'close', 'verify')]
        start = time.monotonic()
        p = launch_worker(lab, 'lan', 'sessions', target, count, *files)
        await_file(p, files[0], 120)
        return p, files[1], files[2], time.monotonic()-start

    baseline = snapshot()
    before = lab.counts()
    p, stop, verify, opened = open_sessions('hold')
    evidence = {'sessions_origin_nft': lab.evidence(before, 'node04') if count else {}}
    pre_idle = snapshot()
    idle_sched = observe_idle({'vless': pid, 'steerd': lab.daemon.pid}, a.idle)
    post_idle = snapshot()
    need(p.poll() is None, 'клиент sessions потерян до bulk')
    before = lab.counts()
    start = time.monotonic()
    got = lab.worker('lan', 'get', target, 8080, '/bulk', 15, bulk_bytes, timeout=160)['result']
    elapsed = time.monotonic()-start
    post_bulk = snapshot()
    need(got == bulk_bytes, ('bulk bytes', got, bulk_bytes))
    evidence['bulk_origin_nft'] = lab.evidence(before, 'node04')
    close_sessions(p, verify)
    need(Path(str(verify)+'.done').exists(), 'нет сквозного ответа после idle/bulk')
    time.sleep(a.settle)
    cycles = []
    for i in range(10):
        b = lab.counts()
        p, stop, _, t = open_sessions(i)
        during = snapshot()
        close_sessions(p, stop)
        cycles.append({'opened_s': t, 'during': during,
                       'origin_nft': lab.evidence(b, 'node04') if count else {}})
    time.sleep(a.settle)
    final = snapshot()
    snapshots = [baseline, pre_idle, post_idle, post_bulk, final, *(x['during'] for x in cycles)]
    metrics = {'bulk_mbit_s': 8*got/elapsed/1e6, 'sessions_open_s': opened, 'bulk_bytes': got,
               'nf_conntrack_peak': max(s['nf_conntrack_count'] for s in snapshots),
               'nf_conntrack_residual': final['nf_conntrack_count']-baseline['nf_conntrack_count'],
               'host_slab_peak_bytes': max(sum(x['bytes'] for x in s['host_slab'].values()) for s in snapshots)}
    for who in ('vless', 'steerd'):
        def delta(a1, a0, key):
            return a1[who][key]-a0[who][key]
        idle_window = post_idle['at']-pre_idle['at']
        sched = idle_sched['processes'][who]
        sampled_seconds = idle_sched['elapsed_s']
        metrics.update({f'{who}_cpu_s_gib': delta(post_bulk, post_idle, 'cpu_s')/(got/1024**3),
                        f'{who}_idle_cpu_s_per_s': delta(post_idle, pre_idle, 'cpu_s')/idle_window,
                        f'{who}_idle_voluntary_cs_per_s': sched['observed_voluntary_cs']/sampled_seconds,
                        f'{who}_idle_sched_slices_per_s': sched['observed_sched_slices']/sampled_seconds,
                        f'{who}_idle_departed_threads': sum(not t['at_end'] for t in sched['threads'])})
        for name in ('fd', 'threads', 'pss_kib', 'rss_kib'):
            metrics[f'{who}_{name}_peak'] = max(s[who][name] for s in snapshots)
            metrics[f'{who}_{name}_residual'] = delta(final, baseline, name)
    need(lab.counts()['wan4'] == 0, 'утечка ресурсов в WAN')
    return {'metrics': metrics, 'proof': dict(evidence, baseline=baseline, idle_start=pre_idle,
            idle_end=post_idle, idle_sched=idle_sched, bulk_end=post_bulk, cycles=cycles, after_churn=final, worker_log=log.name)}
