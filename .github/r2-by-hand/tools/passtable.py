#!/usr/bin/env python3
"""One table of a pass of iperf3: each test with what came, and what the processor did on both machines.

Usage: passtable.py <evidence folder> <prefix> <machine of the client: host|vm> [<file of the client>]

It reads <prefix>-from-<client>.txt (or the file that is named), what the script
of the client printed, and
<prefix>-cpu-watch-<host|vm>.out, what the watcher wrote on each machine: every
2 seconds the processor time of tuntap-server and of iperf3 there, and how busy
the processor was. The clocks of the two machines agree within a second.
"""
import re
import sys


def seconds(hms):
    h, m, s = hms.split(':')
    return int(h) * 3600 + int(m) * 60 + float(s)


def read(path):
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        return [l.rstrip('\r\n') for l in fh]


def tests(path):
    """The tests as the client's script tells them: name, start, end, the lines of iperf3."""
    out, cur = [], None
    for l in read(path):
        m = re.match(r'=== (.+): iperf3 .*started at (\d\d:\d\d:\d\d\.\d+)$', l)
        if m:
            cur = {'name': m.group(1), 'start': seconds(m.group(2)), 'lines': []}
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'RESULT: exit code (\d+) after ([\d.]+) seconds, ended at (\d\d:\d\d:\d\d\.\d+); tuntap-server here used ([\d.]+) seconds', l)
        if m:
            cur.update(code=int(m.group(1)), end=seconds(m.group(3)), cpu_client=float(m.group(4)))
        elif 'bits/sec' in l or 'Mbits/sec' in l or 'Kbits/sec' in l:
            cur['lines'].append(l.strip())
    return out


def watch(path):
    rows = []
    for l in read(path):
        m = re.match(r'(\d\d:\d\d:\d\d\.\d+) (\S+) (\S+) (\S+)$', l.strip())
        if m:
            rows.append((seconds(m.group(1)), m.group(2), m.group(3), m.group(4)))
    return rows


def num(s):
    try:
        return float(s)
    except ValueError:
        return None


def clock(sec):
    sec = int(sec)
    return '%02d:%02d:%02d' % (sec // 3600, sec % 3600 // 60, sec % 60)


def during(rows, a, b):
    """What changed between the last sample before a and the first sample after b.

    tuntap-server is the same process from one test to the next, so a difference
    says what the test cost. iperf3 is a new process for each test on the machine
    of the client, so the most it reached in the test is taken there.
    """
    before = [r for r in rows if r[0] <= a]
    after = [r for r in rows if r[0] >= b]
    if not before or not after:
        return None
    first, last = before[-1], after[0]
    mid = [r for r in rows if a <= r[0] <= b]
    load = [num(r[3]) for r in mid]
    load = [x for x in load if x is not None]

    def delta(i):
        x, y = num(first[i]), num(last[i])
        return None if x is None or y is None else y - x
    iperf_in = [num(r[2]) for r in mid]
    iperf_in = [x for x in iperf_in if x is not None]
    return {'sec': last[0] - first[0], 'tuntap': delta(1), 'iperf': delta(2),
            'iperf_most': max(iperf_in) if iperf_in else None,
            'load': sum(load) / len(load) if load else None, 'n': len(mid)}


def fmt(x, unit=''):
    return '-' if x is None else '%.1f%s' % (x, unit)


def main():
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__)
    folder, prefix, client = sys.argv[1:4]
    client_file = sys.argv[4] if len(sys.argv) == 5 else '%s-from-%s.txt' % (prefix, client)
    ts = tests('%s/%s' % (folder, client_file))
    order = [client] + [m for m in ('host', 'vm') if m != client]
    watches = {m: watch('%s/%s-cpu-watch-%s.out' % (folder, prefix, m)) for m in order}
    for m in order:
        rows = watches[m]
        print('the watcher on the %s: %d samples, from %s to %s' % (
            m, len(rows), clock(rows[0][0]) if rows else '-', clock(rows[-1][0]) if rows else '-'))
    print('| Test | What came | Lost | %s: tuntap-server, processor s | %s: tuntap-server, processor s | Load, %s / %s |' % (client, order[1], order[0], order[1]))
    print('| --- | --- | --- | --- | --- | --- |')
    for t in ts:
        came, lost = '', ''
        if t['lines']:
            m = re.search(r'([\d.]+) ([KMG])bits/sec(?:\s+([\d.]+) ms\s+(\d+)/(\d+)\s+\(([\de.+]+)%\))?', t['lines'][-1])
            if m:
                came = '%s %sbits/s' % (m.group(1), m.group(2))
                if m.group(6):
                    lost = '%s %% (%s of %s datagrams)' % (m.group(6).replace('1e+02', '100'), m.group(4), m.group(5))
        d = {m: during(watches[m], t['start'], t['end']) for m in order}
        def cell(m):
            x = d[m]
            if x is None:
                return '-'
            return '%s of %s s; iperf3 %s s' % (
                fmt(x['tuntap']), fmt(x['sec']),
                fmt(x['iperf_most'] if m == client else x['iperf']))
        print('| %s | %s | %s | %s | %s | %s / %s |' % (
            t['name'], came or ('exit code %d, no line of iperf3' % t.get('code', -1)), lost,
            cell(client), cell(order[1]),
            fmt(d[client]['load'] if d[client] else None, ' %'), fmt(d[order[1]]['load'] if d[order[1]] else None, ' %')))


if __name__ == '__main__':
    main()
