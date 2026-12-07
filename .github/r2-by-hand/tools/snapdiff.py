#!/usr/bin/env python3
"""What changed between the two snapshots of a pass on each machine.

Usage: snapdiff.py <evidence folder> <prefix>

It reads <prefix>-before-<host|vm>.txt and <prefix>-after-<host|vm>.txt, the
output of scripts/stats-now.ps1, and prints the difference of every counter.
"""
import re
import sys


def read(path):
    with open(path, encoding='utf-8', errors='replace', newline='') as fh:
        return [l.rstrip('\r\n') for l in fh]


def counters(lines):
    """The counters of one snapshot, under a name."""
    c, machine = {}, '?'
    for l in lines:
        m = re.match(r'--- now on (\S+) at', l)
        if m:
            machine = m.group(1)
        m = re.match(r'wireguard to (\S+): tx_bytes (\d+), rx_bytes (\d+)', l)
        if m:
            c['wireguard sent, bytes'] = int(m.group(2))
            c['wireguard received, bytes'] = int(m.group(3))
        m = re.match(r'cpu tuntap-server pid \d+: ([\d.]+) seconds', l)
        if m:
            c['processor time of tuntap-server, s'] = float(m.group(1))
        m = re.match(r'tcp (Segments Retransmitted|Segments Received|Segments Sent)\s+= (\d+)', l)
        if m:
            c['tcp ' + m.group(1).lower()] = int(m.group(2))
        m = re.match(r'udp (No Ports|Receive Errors|Datagrams Received|Datagrams Sent)\s+= (\d+)', l)
        if m:
            c['udp ' + m.group(1).lower()] = int(m.group(2))
        m = re.match(r'ip (Received Packets Discarded|Packets Delivered)\s+= (\d+)', l)
        if m:
            c['ip ' + m.group(1).lower()] = int(m.group(2))
        m = re.match(r'nic tuntap: received (\d+) packets \((\d+) bytes\), sent (\d+) \((\d+) bytes\); errors in (\d+), out (\d+); discarded in (\d+), out (\d+)', l)
        if m:
            g = [int(x) for x in m.groups()]
            c.update({'adapter: taken by tuntap-server, packets': g[0], 'adapter: taken by tuntap-server, bytes': g[1],
                      'adapter: given by the system, packets': g[2], 'adapter: given by the system, bytes': g[3],
                      'adapter: errors in': g[4], 'adapter: errors out': g[5],
                      'adapter: discarded in (decrypted, not taken by the system)': g[6],
                      'adapter: discarded out (given by the system, not taken by tuntap-server)': g[7]})
        m = re.match(r'nic (Wi-Fi|Ethernet): received (\d+) packets \((\d+) bytes\), sent (\d+) \((\d+) bytes\); errors in (\d+), out (\d+)', l)
        if m:
            g = [int(x) for x in m.groups()[1:]]
            c.update({'%s: received, packets' % m.group(1): g[0], '%s: sent, packets' % m.group(1): g[2],
                      '%s: errors in' % m.group(1): g[4], '%s: errors out' % m.group(1): g[5]})
    return machine, c


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    folder, prefix = sys.argv[1:3]
    for m in ('host', 'vm'):
        a = read('%s/%s-before-%s.txt' % (folder, prefix, m))
        b = read('%s/%s-after-%s.txt' % (folder, prefix, m))
        if not a or not b:
            print('--- %s: a snapshot is missing' % m)
            continue
        ta = next((l for l in a if l.startswith('--- ')), '')
        tb = next((l for l in b if l.startswith('--- ')), '')
        _, ca = counters(a)
        machine, cb = counters(b)
        print('--- %s, %s to %s' % (machine, ta.split(' at ')[-1].split(',')[0], tb.split(' at ')[-1].split(',')[0]))
        for k in cb:
            if k not in ca:
                continue
            d = cb[k] - ca[k]
            if d == 0 and 'errors' not in k:
                continue
            print('    %-64s %+d' % (k, d))


if __name__ == '__main__':
    main()
