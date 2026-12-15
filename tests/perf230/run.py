#!/usr/bin/env python3
"""Драйвер замеров Steer 2.3.0. --dry-run/--list не требуют root и не создают netns."""
import argparse
import itertools
import json
import math
import os
import re
import resource
import shutil
import signal
import socket
import statistics
import subprocess as sp
import sys
import tempfile
from pathlib import Path

from lab import MTU, Lab, cell_protocol, custody, need, private_mounts, save, stage
from matrix import MODES, P2P_MODES, direct, p2p
from reliability import FALSE, TRUE, PROTOCOLS, IDLE_SAMPLE_S, failover, resources

SUITES = dict(direct=direct, p2p=p2p, failover=failover, resources=resources)
UNSHARE = ('unshare', '--net', '--mount', '--pid', '--fork', '--kill-child', '--mount-proc',
           '--propagation', 'private')
SELF = Path(__file__).resolve()


def definitions(suite):
    if suite == 'direct':
        return [dict(ipv=f, mode=m, offload=o) for f, o, m in itertools.product((4, 6), (False, True), MODES)]
    if suite == 'p2p':
        return [dict(ipv=f, mode=m) for f, m in itertools.product((4, 6), P2P_MODES)]
    if suite == 'failover':
        return [dict(protocol=p, scenario=s) for p, s in itertools.product(PROTOCOLS, FALSE+TRUE)]
    return [dict(sessions=s, workers=w) for s, w in itertools.product((0, 100, 1000), (1, 2, 4))]


def key(suite, fields):
    return '-'.join([suite, *(str(f'v{v}' if k == 'ipv' else 'on' if v is True else 'off' if v is False else v)
                              for k, v in fields.items())])


def plan(a):
    selected = []
    pattern = re.compile(a.only)
    for suite in a.suites:
        cells = []
        for fields in definitions(suite):
            label = key(suite, fields)
            if not pattern.search(label):
                continue
            n = a.repeats or (a.false_repeats if fields.get('scenario') in FALSE else a.true_repeats
                              if suite == 'failover' else 5)
            cells.append(dict(suite=suite, key=label, n=n, **fields))
        selected.extend(cells)
    need(selected, 'фильтр не выбрал ни одной ячейки')
    return selected


def schedule(cells):
    # Перемежать режимы внутри круга. Поворачиваем порядок между повторами.
    for i in range(1, max(c['n'] for c in cells)+1):
        for suite in SUITES:
            active = [c for c in cells if c['suite'] == suite and c['n'] >= i]
            if active:
                shift = (i-1) % len(active)
                for c in active[shift:]+active[:shift]:
                    yield dict(c, repeat=i)


def summarize(data):
    result = {}
    for name in sorted({k for r in data for k in r['metrics']}):
        values = sorted(r['metrics'][name] for r in data if r['metrics'].get(name) is not None)
        result[name] = dict(n=len(values), missing=len(data)-len(values),
                            median=statistics.median(values) if values else None,
                            p95=values[math.ceil(.95*len(values))-1] if values else None)
    return result


def score(report, baseline=None):
    values = report['summary']
    goals, incomplete = [], []
    report.pop('pct_of_bare', None)
    if baseline:
        report['comparison'] = {'baseline_version': baseline['version'], 'baseline_log': baseline.get('log'),
                                'cells': {}}
    for c in report['plan']:
        k, suite = c['key'], c['suite']
        items = report['samples'][k]
        if len(items) != c['n'] or any(r['proof'].get('timed_out') for r in items):
            incomplete.append(k)
        if k in incomplete:
            continue  # Не сравнивать частичную ячейку с полным N.
        s = values[k]
        if baseline and k in baseline['summary'] and k not in baseline.get('incomplete', []):
            pairs = {}
            for m, old in baseline['summary'][k].items():
                if m not in s:
                    continue
                pairs[m] = metrics = {}
                for statistic in ('median', 'p95'):
                    before, after = old[statistic], s[m][statistic]
                    metrics[statistic] = dict(before=before, after=after,
                        delta=None if before is None or after is None else after-before,
                        pct_change=None if not before or after is None else 100*(after-before)/before)
            report['comparison']['cells'][k] = pairs
        if suite == 'direct':
            base_key = key('direct', {'ipv': c['ipv'], 'mode': 'bare', 'offload': c['offload']})
            base = values.get(base_key)
            if not base or len(report['samples'][base_key]) != c['n']:
                continue  # --only мог намеренно исключить базу, это не полный A/B.
            relative = {}
            for m, row in s.items():
                if m not in base:
                    continue
                relative[m] = {p: round(100*row[p]/base[m][p], 4) if base[m][p] else None for p in ('median', 'p95')}
                if c['mode'] not in ('bare', 'vless') and (m.startswith('tcp_') or m == 'udp_received_pps'):
                    threshold = 97 if m.startswith('tcp_') else 95
                    goals.append(dict(cell=k, metric=m, min_pct=threshold, actual_pct=relative[m]['median'],
                                      met=relative[m]['median'] is not None and relative[m]['median'] >= threshold))
            report.setdefault('pct_of_bare', {})[k] = relative
        if suite == 'p2p' and c['mode'] != 'unprotected':
            for m in ('fp', 'supported_fn'):
                actual = sum(r['metrics'][m] for r in items)
                goals.append(dict(cell=k, metric=m, max=0, actual=actual, met=actual == 0))
        if suite == 'failover' and c['scenario'] in FALSE:
            for m in ('false_down', 'false_restarts', 'false_switches'):
                actual = sum(r['metrics'][m] for r in items)
                goals.append(dict(cell=k, metric=m, max=0, actual=actual, met=actual == 0, repeats=len(items)))
        if suite == 'failover' and c['scenario'] in ('node-down', 'link-down'):
            actual = s['down_to_get_s']['p95']
            goals.append(dict(cell=k, metric='down_to_get_s.p95', max=2, actual=actual,
                              met=actual is not None and actual <= 2))
        if suite == 'resources':
            for m in ('vless_fd_residual', 'steerd_fd_residual', 'nf_conntrack_residual'):
                actual = max(r['metrics'][m] for r in items)
                goals.append(dict(cell=k, metric=m, max=0, actual=actual, met=actual <= 0))
            if baseline and c['sessions'] == 1000 and k in baseline['summary'] and k not in baseline.get('incomplete', []):
                for m, threshold in [('vless_cpu_s_gib', 80), ('vless_idle_voluntary_cs_per_s', 70), ('vless_pss_kib_peak', 100),
                                     ('host_slab_peak_bytes', 100)]:
                    denom = baseline['summary'][k].get(m, {}).get('median')
                    pct = None if not denom else 100*s[m]['median']/denom
                    goals.append(dict(cell=k, metric=m, max_pct=threshold, actual_pct=pct,
                                      met=pct is not None and pct <= threshold))
    report.update(goals=goals, incomplete=incomplete)


def arguments(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('suite_pos', metavar='suite', nargs='?', choices=(*SUITES, 'all'))
    ap.add_argument('--suite', choices=(*SUITES, 'all'), help='выбор стенда (вместо позиционного suite)')
    ap.add_argument('--steer-bin', type=Path, default=os.environ.get('STEER_BIN', 'build/libs-host/steerd'))
    ap.add_argument('--pkg', type=Path, default=os.environ.get('PKG', 'build/libs-host'))
    ap.add_argument('--xray', type=Path, default=os.environ.get('XRAY', '/root/.cache/xray/26.11.9/xray'))
    ap.add_argument('--hy2', type=Path, default=os.environ.get('HY2', '/root/.cache/upstream/hysteria-linux-amd64'))
    ap.add_argument('--repeats', type=int, help='N для всех ячеек; иначе 5 и 100/20 для failover')
    ap.add_argument('--false-repeats', type=int, default=100)
    ap.add_argument('--true-repeats', type=int, default=20)
    ap.add_argument('--duration', type=int, default=5, help='секунд на операцию TCP/UDP/P2P')
    ap.add_argument('--udp-pps', type=int, default=50000, help='предложенная нагрузка 64 B payload')
    ap.add_argument('--flows', type=int, default=10000, help='уникальные UDP source ports, 1..10000')
    ap.add_argument('--observe', type=int, default=50, help='окно ложного failover, секунды (не менее 45)')
    ap.add_argument('--fault-timeout', type=int, default=145, help='правое цензурирование отказов, секунды')
    ap.add_argument('--idle', type=int, default=20, help='окно измерения idle, секунды')
    ap.add_argument('--settle', type=int, default=15, help='ожидание стабилизации ресурсов, секунды')
    ap.add_argument('--bulk-mib', type=int, default=128)
    ap.add_argument('--only', '--filter', default='.', help='regex по ключу ячейки; --list печатает ключи')
    ap.add_argument('--plugin-meta', type=Path, help='каталог plugins из исходников этой сборки, если PKG без метаданных')
    ap.add_argument('--output', type=Path, help='файл сводного JSON; по умолчанию в журнале /tmp/perf230-*')
    ap.add_argument('--baseline', type=Path, help='завершённый JSON 2.2.6 для целей ресурсов')
    ap.add_argument('--enforce', action='store_true', help='код 1 также при нарушении целей из report.goals')
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--dry-run', action='store_true')
    mode.add_argument('--list', action='store_true')
    a = ap.parse_args(argv)
    for name in ('steer_bin', 'pkg', 'xray', 'hy2'):
        setattr(a, name, getattr(a, name).resolve())
    if (a.repeats is not None and a.repeats < 1 or min(a.false_repeats, a.true_repeats) < 1 or
            a.duration < 2 or not 1 <= a.flows <= 10000 or a.udp_pps < 1 or a.observe < 45 or
            a.fault_timeout < 45 or a.idle < 1 or a.settle < 6 or not 1 <= a.bulk_mib <= 1024):
        ap.error('проверьте диапазоны repeats, duration≥2, flows≤10000, observe/fault-timeout≥45, settle≥6, bulk-mib≤1024')
    if a.suite and a.suite_pos and a.suite_pos not in ('all', a.suite):
        ap.error(f'противоречат позиционный suite={a.suite_pos} и --suite={a.suite}')
    a.suite = a.suite or a.suite_pos or 'all'
    a.suites = list(SUITES) if a.suite == 'all' else [a.suite]
    if a.plugin_meta is not None:
        a.plugin_meta = a.plugin_meta.resolve()
    try:
        re.compile(a.only)
    except re.error as e:
        ap.error(f'--only: {e}')
    return a


def meta(a, cells):
    return dict(schema=1, plan=cells, cpus=sorted(os.sched_getaffinity(0))[:2], mtu=MTU,
                settings={**{k: getattr(a, k) for k in ('duration', 'udp_pps', 'flows', 'observe', 'fault_timeout',
                                                        'idle', 'settle', 'bulk_mib')},
                          'idle_sample_s': IDLE_SAMPLE_S},
                inputs={**{k: str(getattr(a, k)) for k in ('steer_bin', 'pkg', 'xray', 'hy2')},
                        'plugin_meta': str(a.plugin_meta) if a.plugin_meta else None})


def inner(argv):
    parent, log, cell, *args = argv
    need(os.getpid() == 1 and all(a != b for a, b in zip(custody(), json.loads(parent), strict=True)) and
         socket.if_nameindex() == [(1, 'lo')], 'отказ: запущено не в пустых private net/mount/PID namespaces')
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda n, _: sys.exit(128+n))
    a, c = arguments(args), json.loads(cell)
    work = private_mounts(Path(log))
    name = f'{c["key"]}-{c["repeat"]:03d}'
    suite = c['suite']
    # До входа в любой Lab уже проверена принадлежность всех пространств этому запуску.
    with Lab(work, name, n=2 if suite == 'failover' else 1, mirror=suite == 'p2p') as lab:
        sample = SUITES[suite](lab, a, c)
        save(lab.log/'sample.json', dict(sample, repeat=c['repeat']))


def cell_records(cells):
    return {c['key']: dict(status='pending', attempted=0, valid=0, failures=[]) for c in cells}


def collect(report, baseline, enforce, measure, checkpoint):
    for c in schedule(report['plan']):
        k, i = c['key'], c['repeat']
        print(f'perf230: {k} {i}/{c["n"]}', file=sys.stderr, flush=True)
        sample, error = measure(c)
        cell, samples = report['cells'][k], report['samples'][k]
        cell['attempted'] += 1
        if error is not None:
            cell['failures'].append(dict(error, repeat=i))
            cell['status'] = 'failed'
            print(f'perf230: {k} #{i} failed: {error["reason"]}', file=sys.stderr, flush=True)
        else:
            samples.append(sample)
            cell['valid'] += 1
            if not cell['failures']:
                cell['status'] = 'measured' if cell['valid'] == c['n'] else 'running'
            report['summary'][k] = summarize(samples)
        checkpoint()
    score(report, baseline)
    report['failed'] = [k for k, row in report['cells'].items() if row['status'] == 'failed']
    missed_goals = any(not g['met'] for g in report['goals'])
    report['status'] = 'failed' if report['failed'] else 'thresholds-missed' if missed_goals else 'measured'
    return int(bool(report['failed']) or (enforce and missed_goals))


def run_cell(a, c, cpus, parent, log, argv, env):
    directory = log/f'{c["key"]}-{c["repeat"]:03d}'
    logfile = directory.with_suffix('.log')
    sample_path = directory/'sample.json'
    failure = {'log': str(logfile), 'directory': str(directory), 'stage': 'measurement'}
    # При истечении бюджета убиваем только process group этого private PID namespace.
    timeout = max(600, 180+a.fault_timeout, 60+6*a.duration+180)
    if c['suite'] == 'resources':
        timeout = max(timeout, 12*165 + a.idle + 3*a.settle + 180)
    try:
        with logfile.open('wb') as err:
            proc = sp.Popen(['taskset', '-c', cpus, *UNSHARE, sys.executable, '-Bu', SELF, '--inner', parent,
                             str(log), json.dumps(c), *argv], stdout=err, stderr=sp.STDOUT, env=env,
                            start_new_session=True)
            try:
                rc = proc.wait(timeout=timeout)
            except BaseException:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                raise
        if rc:
            tail = logfile.read_text(errors='replace').splitlines()[-8:]
            reason = next((s.removeprefix('perf230: ') for s in reversed(tail) if s.startswith('perf230: ')),
                          tail[-1] if tail else 'процесс завершился без диагностики')
            return None, dict(failure, reason=reason, exit_code=rc)
        if not sample_path.is_file():
            return None, dict(failure, reason='процесс завершился без sample.json', exit_code=rc)
        sample = json.loads(sample_path.read_text())
        need(isinstance(sample, dict) and sample.get('repeat') == c['repeat'] and
             isinstance(sample.get('metrics'), dict) and isinstance(sample.get('proof'), dict) and sample['metrics'],
             'невалидный формат sample.json')
        for value in sample['metrics'].values():
            need(value is None or isinstance(value, (int, float)) and math.isfinite(value),
                 'нечисловая метрика в sample.json')
        if sample['proof'].get('timed_out'):
            return None, dict(failure, reason='таймаут сценария: нет подтверждённого down / GET через резерв',
                              sample=str(sample_path))
        return sample, None
    except sp.TimeoutExpired:
        return None, dict(failure, reason=f'родительский таймаут ячейки ({timeout} с)')
    except (OSError, ValueError, RuntimeError) as e:
        return None, dict(failure, reason=str(e))


def outer(argv):
    a = arguments(argv)
    cells = plan(a)
    report = meta(a, cells)
    if a.list:
        for c in cells:
            print(f'{c["key"]}\tN={c["n"]}')
        return 0
    if a.dry_run:
        report.update(status='plan-only', samples_planned=sum(c['n'] for c in cells),
                      topology='lan → br-lan/router → WAN → internet; router ↔ node0[/node1] ↔ internet',
                      direct_actions=['TCP upload/download P=1,8', 'UDP 64 B', 'curl DNS cold/warm', 'kernel path proof'],
                      p2p_actions=['corpus first/repeat', 'UDP source-port reuse', '10k-profile load/set counts'],
                      resource_actions=['idle', 'verified bulk', '10 churn cycles', 'return to baseline'])
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    need(os.geteuid() == 0, 'нужен root вне песочницы (план: --dry-run)')
    need(len(report['cpus']) == 2, 'нужны 2 разрешённых CPU')
    names = {c['suite'] for c in cells}
    protocols = {p for c in cells if (p := cell_protocol(c))}
    tools = {'taskset', 'unshare', 'mount', 'ip', 'ss', 'sysctl', 'nft', 'conntrack'}
    required_by = {'direct': ('iperf3', 'curl'), 'hysteria2': ('openssl',)}
    optional = {name for group in names | protocols for name in required_by.get(group, ())}
    missing = sorted(tool for tool in tools if not shutil.which(tool))
    need(not missing, f'отсутствуют инструменты: {missing}')
    # Только после проверки root и доступности namespace. Ничего не применять в хостовом netns.
    pf = sp.run([*UNSHARE, 'true'], capture_output=True, text=True)
    need(pf.returncode == 0, f'private namespaces недоступны: {pf.stderr.strip()}')
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need(hard == resource.RLIM_INFINITY or hard >= 32768, 'hard limit open files < 32768')
    resource.setrlimit(resource.RLIMIT_NOFILE, (32768, hard))
    log = Path(tempfile.mkdtemp(prefix='perf230-', dir='/tmp'))
    output = a.output.resolve() if a.output else log/'report.json'
    print(f'perf230: журнал {log}; отчёт {output}', file=sys.stderr, flush=True)
    env = {'PATH': os.environ['PATH'], 'LC_ALL': 'C', 'HOME': '/run', 'TZ': 'UTC'}
    inventory, version, sources, problems = stage(a, log/'inputs', cells, env)
    report.update(log=str(log), status='running', kernel=os.uname().release, machine=os.uname().machine,
                  clk_tck=os.sysconf('SC_CLK_TCK'), samples={c['key']: [] for c in cells}, summary={},
                  sha256=inventory, version=version, plugin_metadata=sources,
                  input_errors=problems, cells=cell_records(cells))
    report['oracle_sha256'] = {k: report['sha256'][p] for k, p in report['inputs'].items()
                               if k in ('xray', 'hy2') and p in report['sha256']}
    report['versions'] = {k: (r.stdout+r.stderr).strip().splitlines()[0] for k, flag in
                          [('ip', '-V'), ('nft', '-V'), ('conntrack', '-V'), ('iperf3', '-v'), ('curl', '-V')]
                          if k in tools | optional and shutil.which(k) and (r := sp.run([k, flag], capture_output=True, text=True)).returncode == 0
                          and (r.stdout+r.stderr).strip()}
    cpuinfo = Path('/proc/cpuinfo').read_text()
    report['cpu_model'] = next((line.split(':', 1)[1].strip() for line in cpuinfo.splitlines()
                                if line.startswith(('model name', 'Hardware')) and ':' in line), None)
    baseline = json.loads(a.baseline.read_text()) if a.baseline else None
    if baseline:
        for k in ('settings', 'cpus', 'kernel', 'machine', 'mtu', 'cpu_model'):
            need(report[k] == baseline[k], f'несопоставимая база: {k}')
        need(baseline['status'] in ('measured', 'thresholds-missed', 'timeouts', 'failed'), 'база не содержит замеров')
        for k in ('oracle_sha256', 'versions'):
            need(all(v == baseline[k].get(n) for n, v in report[k].items()), f'несопоставимая база: {k}')
        for cell in cells:
            count = len(baseline.get('samples', {}).get(cell['key'], []))
            need(count == cell['n'], f'несопоставимая база: {cell["key"]}, N={count}, нужно {cell["n"]}')
    cpus = ','.join(map(str, report['cpus']))
    parent = json.dumps(custody())
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        def measure(c):
            proto = cell_protocol(c)
            deps = ('net1', proto, 'xray' if proto == 'vless' else 'hy2') if proto else ()
            errors = [problems[d] for d in deps if d in problems]
            if proto and not Path('/dev/net/tun').is_char_device():
                errors.append('нет /dev/net/tun')
            errors.extend(f'нет {t}' for group in (c['suite'], proto) for t in required_by.get(group, ())
                          if not shutil.which(t))
            if errors:
                return None, {'reason': '; '.join(errors), 'stage': 'inputs'}
            return run_cell(a, c, cpus, parent, log, argv, env)

        return collect(report, baseline, a.enforce, measure, lambda: save(output, report))
    except (Exception, KeyboardInterrupt) as e:
        report.update(status='error', error=str(e) or type(e).__name__)
        raise
    finally:
        save(output, report)
        shutil.rmtree(log/'inputs')


if __name__ == '__main__':
    try:
        argv = sys.argv[1:]
        if argv[:1] == ['--inner']:
            inner(argv[1:])
        else:
            sys.exit(outer(argv))
    except (OSError, RuntimeError, ValueError, sp.SubprocessError, KeyboardInterrupt) as e:
        print(f'perf230: {e or type(e).__name__}', file=sys.stderr)
        sys.exit(2)
