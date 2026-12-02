"""DIRECT и P2P: квантификация и проверка тракта для каждой ячейки."""
import ipaddress
import json
import subprocess as sp
import sys
import time

from lab import (CLIENT, ORIGIN, OTHER, PROBES, WAN_SOURCE6,
                 comments, need, net, nft, nft_json, offloaded, run, save, text, wait)
from traffic import corpus

MODES = ('bare', 'ip', 'realip', 'fakeip', 'vless')
P2P_MODES = ('off', 'unprotected', 'protected')
CURL = ('curl', '-q', '--noproxy', '*', '-fsS')


def rows(path):
    if not path.exists():
        return []
    # Запись может быть видна читателю до перевода строки.
    return [json.loads(s) for s in path.read_text().split('\n')[:-1]]


def witness(lab, fam, on):
    """Offload вообще работает (в т.ч. когда туннель/исключение его обходит)."""
    dst = OTHER[fam]
    lab.service('internet', 'stream', dst, 9100, '-')
    ready, stop = lab.tmp/'witness.ready', lab.tmp/'witness.stop'
    p = lab.start('lan', 'witness', sys.executable, '-Bu', lab.work/'traffic.py', 'dial', dst, '9100', ready, stop)
    wait('контрольный TCP', lambda: need(p.poll() is None, 'нет контрольного TCP') or ready.exists())
    sample = lambda: lab.ct(fam, 'tcp', dst, 9100, CLIENT[fam])
    lines = wait('conntrack контрольного TCP', lambda: ct if bool(offloaded(ct := sample())) == on else [])
    save(lab.log/'wan-witness.json', {'ipv': fam, 'expect_offload': on, 'entries': lines})
    if fam == 6:
        need(any(line.split().count(f'dst={WAN_SOURCE6}') == 1 for line in lines),
             f'контрольный TCP IPv6 не подтвердил NAT66: {lines}')
    stop.touch()
    need(p.wait(timeout=5) == 0, 'witness TCP')
    return lines


def chain_packets(lab, name):
    return sum(x['counter']['packets'] for row in nft_json('', 'list', 'chain', 'inet', 'steer', name)
               for x in row.get('rule', {}).get('expr', []) if 'counter' in x)


def end_path(lab, fam, mode, before, previous_rules, previous_tun=None, udp=False, address=None):
    evidence = {'origin_nft': lab.evidence(before, ('node0' if mode == 'vless' else 'wan') + str(fam))}
    if mode == 'bare':
        return evidence
    now = lab.steer_rules()
    labels = sorted({r['comment'] for row in now if (r := row.get('rule')) and
                     r.get('comment', '').startswith('steer:')})
    matches = {c: comments(now, c)-comments(previous_rules, c) for c in labels}
    need(sum(matches.values()) > 0, f'{mode} IPv{fam}: нет совпадения единственного канала: {matches}')
    evidence['rule_packets'] = matches
    if mode == 'fakeip':
        evidence['fake_dnat_packets'] = chain_packets(lab, 'prerouting_dnat') - sum(
            x['counter']['packets'] for row in previous_rules if row.get('rule', {}).get('chain') == 'prerouting_dnat'
            for x in row['rule']['expr'] if 'counter' in x)
        mapping = text('nft', 'get', 'element', 'inet', 'steer', 'fakeip' if fam == 4 else 'fakeip6', '{', address, '}')
        evidence['fake_map'] = mapping.strip()
        need(evidence['fake_dnat_packets'] > 0 and ORIGIN[fam] in mapping, 'нет срабатывания DNAT fake-IP / карты')
    if mode == 'vless':
        if udp:
            evidence['tun_tx_packets'] = lab.tun('vless')['tx']['packets'] - previous_tun['tx']['packets']
            need(evidence['tun_tx_packets'] > 0, 'UDP-контроль не попал в TUN')
        else:
            evidence['tcp_redir'] = comments(now, 'steer-tcp-redir') - comments(previous_rules, 'steer-tcp-redir')
            need(evidence['tcp_redir'] > 0, 'TCP-контроль не попал в REDIRECT')
    return evidence


def direct(lab, a, case):
    fam, mode, on = case['ipv'], case['mode'], case['offload']
    dst = ORIGIN[fam]
    lab.firewall(on, software_tunnel=mode == 'vless')
    lab.counters(guard=mode == 'vless')
    dnslog = lab.log/'dns.jsonl'
    lab.service('internet', 'dns', OTHER[4], 53, dnslog)
    lab.service('', 'dns-forward', '127.0.0.1', 53, OTHER[4])
    lab.service('internet', 'http', dst, 8080, '-')
    if mode != 'bare':
        out = {'kind': 'direct'}
        to = lab.targets(dst)
        spec = {}
        if mode == 'vless':
            faults = lab.tmp/'targets.json'
            save(faults, {})
            for probe in PROBES:
                lab.service('internet', 'http', probe, 80, faults)
            peer = lab.upstream(mode, 0)
            out = lab.output(mode, interval=60)
        if mode in ('realip', 'fakeip'):
            domains = lab.tmp/'domains'
            domains.write_text('bench.test\n')
            to = {'domains_file': str(domains)}
            spec['dns'] = {'mode': mode, 'cache': 1024, 'upstreams': {'oracle': {'url': f'udp://{OTHER[4]}:53'}}}
        rule = {'name': 'bench', 'to': 'bench', 'out': 'path', 'family': fam}
        if mode in ('realip', 'fakeip'):
            rule['dns'] = 'oracle'
        lab.apply(dict(spec, lists={'bench': to}, outputs={'path': out}, rules=[rule]))
        if mode == 'vless':
            lab.wait_tunnel(mode, upstream=peer)
    data = {'metrics': {}, 'proof': {'offload_witness': witness(lab, fam, on)}}
    metrics, proof = data['metrics'], data['proof']
    steer = lab.steer_rules if mode != 'bare' else list

    def dns_count(host):
        return sum(row['name'] == host for row in rows(dnslog))

    host = 'measure.bench.test'
    address = None
    for cache in ('cold', 'warm'):
        b, rules, seen = lab.counts(), steer(), dns_count(host)
        result = text(*net('lan'), *CURL, f'-{fam}', '--max-time', '5', '-w',
                      '\n%{http_code} %{remote_ip} %{time_namelookup} %{time_connect} %{time_starttransfer}',
                      f'http://{host}:8080/')
        body, meta = result.strip().rsplit('\n', 1)
        code, address, dns, connect, ttfb = meta.split()
        need(code == '200' and body.strip() == ('primary' if mode == 'vless' else 'wan'), result)
        expect = ipaddress.ip_network('198.18.0.0/15' if fam == 4 else 'fdfe:dcba:9876::/96')
        need(ipaddress.ip_address(address) in expect if mode == 'fakeip' else address == dst, (mode, address))
        delta = dns_count(host) - seen
        cached = cache == 'warm' and mode in ('realip', 'fakeip')
        need(delta == 0 if cached else delta > 0, (cache, mode, 'upstream DNS', delta))
        proof[cache] = dict(end_path(lab, fam, mode, b, rules, address=address), address=address, upstream_queries=delta)
        metrics.update({f'{cache}_{name}_ms': float(v)*1000 for name, v in
                        [('dns', dns), ('connect', connect), ('ttfb', ttfb)]})

    for streams in (1, 8):
        for reverse in (False, True):
            label = f'tcp_{"down" if reverse else "up"}_p{streams}'
            port = str(5203+2*(streams == 8)+reverse)
            server = lab.start('internet', 'iperf-'+port, 'iperf3', '-s', '-B', dst, '-p', port)
            wait(f'iperf3 :{port} слушает', lambda: need(server.poll() is None, 'iperf3 server завершился') or
                 text(*net('internet'), 'ss', '-Hlnt', f'sport = :{port}').strip())
            b, rules = lab.counts(), steer()
            path = lab.log/f'{label}.json'
            with path.open('wb') as f, (lab.log/f'{label}.stderr').open('wb') as err:
                p = sp.Popen([*net('lan'), 'iperf3', '-J', f'-{fam}', '-c', address, '-p', port, '-t',
                              str(a.duration), '-P', str(streams), *(['-R'] if reverse else [])], stdout=f, stderr=err)
                lab.procs.append(p)
            def tracked():
                need(p.poll() is None, f'{label}: iperf3 завершился до снимка conntrack')
                ct = lab.ct(fam, 'tcp', address, port, CLIENT[fam])
                return ct if len(ct) >= streams+1 and (offloaded(ct) >= streams if on and mode != 'vless'
                                                       else not offloaded(ct)) else None
            ct = wait(f'{label}: активные потоки в conntrack', tracked, a.duration+5)
            need(p.wait(timeout=a.duration+20) == 0, f'{label}: ошибка iperf3')
            stats = json.loads(path.read_text())
            need(not stats.get('error'), stats.get('error'))
            end = stats['end']['sum_received']
            need(end['bytes'] > 0 and end['bits_per_second'] > 0, end)
            metrics[label+'_mbit_s'] = end['bits_per_second']/1e6
            proof[label] = dict(end_path(lab, fam, mode, b, rules, address=address), conntrack=ct)

            server.terminate()
            server.wait(timeout=5)

    lab.service('internet', 'pps', dst, 5202, '-')
    b, rules = lab.counts(), steer()
    tun = lab.tun('vless') if mode == 'vless' else None
    sync, go = lab.tmp/'udp.sport', lab.tmp/'udp.go'
    p = lab.start('lan', 'udp-load', sys.executable, '-Bu', lab.work/'traffic.py', 'udp-load', address, '5202',
                  str(a.duration), str(a.udp_pps), sync, go)
    wait('UDP roundtrip', lambda: need(p.poll() is None, 'udp-load завершился до roundtrip') or sync.exists(), 5)
    sport = int(sync.read_text())
    seen = []

    def tracked_udp():
        nonlocal seen
        need(p.poll() is None, 'udp-load завершился в фазе прогрева')
        seen = [line for line in lab.ct(fam, 'udp', address, 5202, CLIENT[fam])
                if f' sport={sport} dport=5202 ' in line]
        return seen if seen and bool(offloaded(seen)) == (on and mode != 'vless') else None

    try:
        ct = wait('активный UDP в conntrack до замера', tracked_udp, 5)
    finally:
        save(lab.log/'udp-conntrack.json', {'sport': sport, 'expect_offload': on and mode != 'vless', 'entries': seen})
    go.touch()
    need(p.wait(timeout=a.duration+15) == 0, 'udp-load завершился с ошибкой')
    udp = json.loads((lab.log/f'{lab.serial:03}-udp-load.log').read_text())
    proof['udp'] = dict(end_path(lab, fam, mode, b, rules, tun, udp=True, address=address), conntrack=ct, traffic=udp)
    metrics.update(udp_received_pps=udp['received_pps'], udp_loss_pct=udp['loss_pct'])
    return data


SETS = ('torrent_src', 'torrent_src6', 'torrent_peer', 'torrent_peer6')


def occupancy():
    result = {}
    for name in SETS:
        data = nft_json('', 'list', 'set', 'inet', 'steer', name)
        s, = (r['set'] for r in data if 'set' in r)
        result[name] = {'elements': len(s.get('elem', [])), 'capacity': s['size']}
    return result


def p2p(lab, a, case):
    fam, mode = case['ipv'], case['mode']
    on = mode != 'off'
    dst = ORIGIN[fam]
    lab.firewall(on, fam if mode == 'protected' else None, original_only=fam == 6)
    lab.counters()
    lab.service('', 'dns', '127.0.0.1', 53, lab.log/'dns.jsonl')
    corpus_rows = corpus()
    ports = {port or 42000+i for i, (_, (_, _, port, _)) in enumerate(corpus_rows.items())} | {43001, 43002, 43003}
    portlist = ','.join(map(str, sorted(ports)))
    lab.service('node0', 'echo', dst, portlist, 'node')
    lab.service('internet', 'echo', dst, portlist, 'wan')
    lab.apply({'lists': {'bench': lab.targets(dst)}, 'outputs': {'relay': {'kind': 'interface', 'device': 'node0',
                         'on_fail': 'drop'}},
               'rules': [{'name': 'bench', 'to': 'bench', 'out': 'relay', 'torrent': 'block', 'family': fam}]}, watch=False)
    if fam == 6:
        # IPv6 flowtable ищет обратный путь с fwmark исходного пакета. В
        # искусственном relay без SNAT default dev node0 тогда затеняет LAN.
        # После apply: Steer ставит своё правило раньше найденных правил.
        run('ip', '-6', 'rule', 'add', 'pref', '1', 'to', 'fd00:17::/64', 'lookup', 'main')
    # Check before the corpus, independent of status output of any version of Steer.
    witness_ct = witness(lab, fam, on)
    metrics = dict(tp=0, fp=0, fn=0, tn=0, supported_fn=0, prefix_delivered=0)
    proof = {'offload_witness': witness_ct, 'samples': {}}

    def blocked():
        return comments(nft_json('', 'list', 'chain', 'inet', 'steer', 'torrent_block_hit'), 'steer-torrent:block')

    def send(name, port, sport, repeat=False):
        before, wan = blocked(), lab.counts()[f'wan{fam}']
        dns = chain_packets(lab, 'prerouting_dns') if port == 53 else 0
        if name == 'tcp-bt-handshake' and not repeat:
            sync, go = lab.tmp/'syn.ready', lab.tmp/'payload.go'
            p = lab.start('lan', 'split-control', sys.executable, '-Bu', lab.work/'traffic.py', 'packet',
                          dst, str(port), str(sport), name, '0', sync, go)
            wait('ACK первого TCP', lambda: need(p.poll() is None, 'нет SYN/ACK до payload') or sync.exists())
            ct = wait('offload перед первым payload', lambda: lines if bool(offloaded(lines := lab.ct(
                fam, 'tcp', dst, port, CLIENT[fam]))) == (mode == 'unprotected') else [])
            go.touch()
            need(p.wait(timeout=5) == 0, 'ошибка TCP corpus witness')
            res = json.loads((lab.log/f'{lab.serial:03}-split-control.log').read_text())
            res['before_payload_conntrack'] = ct
        else:
            res = lab.worker('lan', 'packet', dst, port, sport, name, int(repeat))
        res['reject_packets'] = blocked() - before
        res['wan_packets'] = lab.counts()[f'wan{fam}'] - wan
        tags = set(res['replies'])
        if port == 53:
            res['dns_redirect_packets'] = chain_packets(lab, 'prerouting_dns') - dns
            need(res['reject_packets'] or res['dns_redirect_packets'] > 0, ('DNS не дошёл до redirect', res))
        need(tags <= ({'dns'} if port == 53 else {'node'}) and res['wan_packets'] == 0, ('утечка P2P/ошибочный путь', name, res))
        need(res['reject_packets'] > 0 or tags, ('нет вердикта P2P и нет доставки', name, res))
        res['path'] = ('partial-rejected' if tags else 'rejected') if res['reject_packets'] else 'dns-router' if port == 53 else 'node'
        return res

    def clean_sets():
        nft('', ''.join(f'flush set inet steer {s}\n' for s in SETS))

    # Контроль проверяет маршрут к node до попытки отличить блокирование от недоставки.
    proof['relay_control'] = send('udp-plain', 43001, 24999)
    need(proof['relay_control']['path'] == 'node', 'P2P: нет прямого контроля маршрута через interface')
    for i, (name, (proto, parts, port, expected)) in enumerate(corpus_rows.items()):
        clean_sets()
        port = port or 42000+i
        first = send(name, port, 25000+i)
        is_blocked = first['path'] == 'rejected'
        metrics['tp' if is_blocked and expected else 'fp' if is_blocked else 'fn' if expected else 'tn'] += 1
        metrics['supported_fn'] += int(expected and not is_blocked and name not in ('bt-split', 'mse-first'))
        metrics['prefix_delivered'] += int(first['path'] == 'partial-rejected')
        sport = 25000+i if proto == 'udp' and port != 53 else 26000+i
        repeat = send(name, port, sport, repeat=True)
        proof['samples'][name] = dict(expected_positive=expected, payload_sizes=[len(p) for p in parts],
                                       first=first, repeat=repeat)
    clean_sets()
    proof['udp_cross_destination'] = {'first': send('utp-syn', 43001, 27000),
                                     'reuse': send('utp-syn', 43002, 27000, repeat=True),
                                     'fresh_port': send('utp-syn', 43002, 27001, repeat=True)}
    clean_sets()
    proof['sets_empty'] = occupancy()
    sync, go = lab.tmp/'flows.ready', lab.tmp/'flows.go'
    p = lab.start('lan', 'p2p-load', sys.executable, '-Bu', lab.work/'traffic.py', 'p2p-load', dst, '43003',
                  str(a.flows), str(a.duration), sync, go)
    wait('подготовка UDP-потоков', lambda: need(p.poll() is None, 'p2p-load завершился') or sync.exists(), 30)
    proof['sets_loaded'] = occupancy()
    b, w = blocked(), lab.counts()[f'wan{fam}']
    go.touch()
    need(p.wait(timeout=a.duration+15) == 0, 'ошибка p2p-load')
    load = json.loads((lab.log/f'{lab.serial:03}-p2p-load.log').read_text())
    delta = blocked()-b
    need(load['sent'] >= a.flows and 0 <= delta <= load['sent'] and lab.counts()[f'wan{fam}'] == w,
         ('pps', load, delta))
    proof['sets_after'] = occupancy()
    proof['load'] = dict(load, rejected=delta)
    metrics.update(sent_pps=load['sent']/load['seconds'], classified_pps=delta/load['seconds'])
    for name, s in proof['sets_loaded'].items():
        metrics[name+'_elements'] = s['elements']
    return {'metrics': metrics, 'proof': proof}
