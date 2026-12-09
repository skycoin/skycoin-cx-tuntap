// Sample data for the design of the small tuntap window. It stands in for
// the local API of tuntap-server, with the same fields as
// internal/webui/mock.js, so the design shows real states. Times are kept
// as milliseconds since 1970.
'use strict';

(function () {
  const SEC = 1000;
  const MIN = 60 * SEC;
  const HOUR = 60 * MIN;
  const MiB = 1048576;

  const KEY = {
    client: '993edce624abf43e1d3d914ccf580afb1393026c302a6c3dd45492b4aa4e44a8',
    hub: 'cd084df5abd77ba11715dca75821036ee6209f7274de1051882722aca7217ea7',
    c3: '5b1869d83702f81cbcd771a2e114096a695d1c2edfd40f0f8e9ca813f31485a4',
    c4: '86bb29247bafa5e88c2d6212846ce2ef7aaa9c55784b8209a5e27bf805d151b2',
    c5: '92952cc870a0cee447c8776886d13ce62ac8bd6a42682dc4d3797b7b7db3dab8',
    c6: 'a37468d631d9cdb17659c27d5de676899d5c349a599a8ccbd72283496f659d23',
    c7: '40a227ea8bcb9cda15fb4bc57821820aeb9733e2f8ed2636193cd5eb644b82bf',
    c8: 'f917226e366dc2b156713328c623f4196d6df1116383bd13b7bcd3a50fda0072',
  };

  const SCENARIOS = [
    ['client', 'A client, up'],
    ['hub', 'A hub with seven clients'],
    ['fresh', 'A new installation'],
    ['warning', 'Up, with a warning'],
    ['busy', 'Busy, bringing it up'],
    ['down', 'Down'],
    ['failed', 'Could not come up'],
    ['badconfig', 'config.json has an error'],
    ['offline', 'The service is not running'],
    ['noaccess', 'Not opened as administrator'],
  ];

  // The .cx files in the folder of the CX programs, next to the binaries.
  const CX_FOLDER = ['counter.cx', 'hello.cx', 'reporter.cx', 'ticker.cx', 'worker.cx'];

  function conn(t, verdict, direction, protocol, src, sp, dst, dp, first, last, packets, bytes, icmp) {
    const c = { verdict, direction, protocol, src, dst, first_seen: t - first, last_seen: t - last, packets, bytes };
    if (sp) c.src_port = sp;
    if (dp) c.dst_port = dp;
    if (icmp) c.icmp = icmp;
    return c;
  }

  function clientConns(t) {
    return [
      conn(t, 'allow', 'out', 'tcp', '10.10.0.2', 50112, '10.10.0.1', 22, 31 * MIN, SEC, 18420, 2731008),
      conn(t, 'allow', 'in', 'tcp', '10.10.0.1', 22, '10.10.0.2', 50112, 31 * MIN, SEC, 21977, 11954176),
      conn(t, 'allow', 'out', 'tcp', '10.10.0.2', 50420, '10.10.0.1', 8080, 12 * MIN, 2 * SEC, 9310, 1992294),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5353, '224.0.0.251', 5353, 9 * MIN, 4 * SEC, 61, 8113),
      conn(t, 'allow', 'in', 'tcp', '10.10.0.1', 8080, '10.10.0.2', 50420, 12 * MIN, 2 * SEC, 14882, 19189760),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5355, '224.0.0.252', 5355, 9 * MIN, 11 * SEC, 24, 1632),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 59812, '239.255.255.250', 1900, 8 * MIN, 40 * SEC, 12, 2148),
      conn(t, 'deny', 'out', 'tcp', '10.10.0.2', 50311, '10.10.0.66', 445, 2 * MIN, 58 * SEC, 6, 312),
      conn(t, 'allow', 'out', 'udp', '10.10.0.2', 137, '10.10.0.255', 137, 9 * MIN, 2 * MIN, 14, 1316),
      conn(t, 'allow', 'out', 'icmp', '10.10.0.2', 0, '10.10.0.1', 0, 4 * MIN, 3 * MIN, 20, 1200, 'echo request'),
      conn(t, 'allow', 'in', 'icmp', '10.10.0.1', 0, '10.10.0.2', 0, 4 * MIN, 3 * MIN, 20, 1200, 'echo reply'),
      conn(t, 'deny', 'out', 'icmpv6', 'fe80::5d1c:2e4f:a7b3:91c0', 0, 'ff02::2', 0, 9 * MIN, 3 * MIN, 4, 192, 'type 133, code 0'),
    ];
  }

  function hubConns(t) {
    return [
      conn(t, 'allow', 'in', 'tcp', '10.10.0.2', 50112, '10.10.0.1', 22, 31 * MIN, SEC, 18420, 2731008),
      conn(t, 'allow', 'out', 'tcp', '10.10.0.1', 22, '10.10.0.2', 50112, 31 * MIN, SEC, 21977, 11954176),
      conn(t, 'allow', 'in', 'tcp', '10.10.0.6', 52211, '10.10.0.1', 8080, 6 * MIN, 2 * SEC, 4410, 690176),
      conn(t, 'allow', 'out', 'tcp', '10.10.0.1', 8080, '10.10.0.6', 52211, 6 * MIN, 2 * SEC, 6020, 7745536),
      conn(t, 'deny', 'in', 'tcp', '10.10.0.5', 49822, '10.10.0.1', 445, 5 * MIN, 6 * SEC, 31, 1612),
      conn(t, 'deny', 'in', 'icmp', '10.10.0.5', 0, '10.10.0.1', 0, 5 * MIN, 9 * SEC, 44, 2640, 'echo request'),
      conn(t, 'deny', 'out', 'udp', '10.10.0.1', 5353, '224.0.0.251', 5353, 30 * MIN, 12 * SEC, 190, 25270),
      conn(t, 'allow', 'in', 'icmp', '10.10.0.8', 0, '10.10.0.1', 0, 2 * MIN, 20 * SEC, 12, 720, 'echo request'),
      conn(t, 'allow', 'out', 'icmp', '10.10.0.1', 0, '10.10.0.8', 0, 2 * MIN, 20 * SEC, 12, 720, 'echo reply'),
      conn(t, 'allow', 'in', 'udp', '10.10.0.3', 61733, '10.10.0.1', 53, 9 * MIN, 47 * SEC, 88, 6512),
      conn(t, 'allow', 'out', 'udp', '10.10.0.1', 53, '10.10.0.3', 61733, 9 * MIN, 47 * SEC, 88, 11264),
      conn(t, 'deny', 'out', 'icmpv6', 'fe80::a11:3cff:fe42:7d01', 0, 'ff02::16', 0, 30 * MIN, 5 * MIN, 9, 684, 'type 143, code 0'),
    ];
  }

  // A new installation passes nothing: what the system says on any
  // network is dropped by the default.
  function freshConns(t) {
    return [
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5353, '224.0.0.251', 5353, 4 * MIN, 3 * SEC, 22, 2926),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 137, '10.10.0.255', 137, 4 * MIN, 31 * SEC, 9, 846),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5355, '224.0.0.252', 5355, 4 * MIN, 52 * SEC, 8, 544),
      conn(t, 'deny', 'out', 'icmpv6', 'fe80::5d1c:2e4f:a7b3:91c0', 0, 'ff02::2', 0, 4 * MIN, 2 * MIN, 3, 144, 'type 133, code 0'),
    ];
  }

  function cxSet(t) {
    return [
      {
        name: 'worker', file: 'worker.cx', args: ['--mode', 'fast'], autostart: true, restart: 'on-failure', memory: 256 * MiB, enable: [],
        state: 'running', pid: 4120, started_at: t - 3 * MIN - 12 * SEC,
      },
      {
        name: 'ticker', file: 'ticker.cx', args: [], autostart: true, restart: 'always', memory: 64 * MiB, enable: [],
        state: 'running', pid: 5232, started_at: t - 41 * MIN,
      },
      {
        name: 'reporter', file: 'reporter.cx', args: ['--every', '60'], autostart: true, restart: 'on-failure', memory: 128 * MiB, enable: ['file'],
        state: 'exited', pid: 0, exit: { code: 3 }, started_at: t - 14 * SEC, ended_at: t - 8 * SEC, restart_at: t + 22 * SEC, restarts: 4,
      },
      {
        name: 'sync', file: 'sync.cx', args: ['--peer', '10.10.0.1'], autostart: true, restart: 'never', memory: 256 * MiB, enable: ['net'],
        state: 'stopped', pid: 0, error: 'sync.cx is not in the folder of the CX programs',
      },
      {
        name: 'hello', file: 'hello.cx', args: [], autostart: false, restart: 'never', memory: 256 * MiB, enable: [],
        run: true, state: 'exited', pid: 0, exit: { code: 0 }, started_at: t - 2 * MIN - 2 * SEC, ended_at: t - 2 * MIN,
      },
    ];
  }

  function cxLogs() {
    const worker = ['worker 0.3.1: mode fast, 4 jobs at a time'];
    let ms = 7;
    for (let n = 1790; n < 1838; n++) {
      ms = 7 + ((n * 7) % 13);
      worker.push(`job ${n} done in ${ms} ms`);
    }
    worker.push('\u001b[32mqueue empty\u001b[0m, waiting for work');
    return {
      hello: ['Hello World!'],
      reporter: ['reporter 1.2: a report every 60 s', 'reading data/counts.csv', 'cannot read data/counts.csv: no such file', 'it fails'],
      sync: [],
      ticker: Array.from({ length: 60 }, () => 'tick'),
      worker,
    };
  }

  function clientStatus(t) {
    return {
      version: '0.0.0',
      state: 'up',
      busy: false,
      adapter: 'tuntap',
      address: '10.10.0.2',
      routes: ['10.10.0.0/24'],
      mtu: 1420,
      error: '',
      role: 'client',
      public_key: KEY.client,
      udp_port: 58213,
      peers: [
        { public_key: KEY.hub, address: '10.10.0.1', endpoint: '203.0.113.7:51820', last_handshake: t - 14 * SEC, tx_bytes: 2516582, rx_bytes: 9542041 },
      ],
      filter: { default: 'deny', allow: ['10.10.0.0/24'], deny: ['10.10.0.66/32'] },
      warning: '',
    };
  }

  function hubStatus(t) {
    const peer = (key, address, endpoint, hs, tx, rx) => ({
      public_key: key, address, endpoint, last_handshake: hs === null ? 0 : t - hs, tx_bytes: tx, rx_bytes: rx,
    });
    return {
      version: '0.0.0',
      state: 'up',
      busy: false,
      adapter: 'tuntap',
      address: '10.10.0.1',
      routes: ['10.10.0.0/24'],
      mtu: 1420,
      error: '',
      role: 'hub',
      public_key: KEY.hub,
      udp_port: 51820,
      peers: [
        peer(KEY.client, '10.10.0.2', '198.51.100.23:58213', 9 * SEC, 19084902, 4299161),
        peer(KEY.c3, '10.10.0.3', '192.0.2.44:61002', 47 * SEC, 812442, 1630208),
        peer(KEY.c4, '10.10.0.4', '', null, 0, 0),
        peer(KEY.c5, '10.10.0.5', '198.51.100.80:49731', 31 * SEC, 31744, 288112),
        peer(KEY.c6, '10.10.0.6', '203.0.113.140:53324', 112 * SEC, 8250163, 1103872),
        peer(KEY.c7, '10.10.0.7', '192.0.2.201:50877', 3 * HOUR + 12 * MIN, 51200, 48128),
        peer(KEY.c8, '10.10.0.8', '198.51.100.9:41120', 20 * SEC, 62211, 70144),
      ],
      filter: { default: 'deny', allow: ['10.10.0.0/24', 'fd00:10::/64'], deny: ['10.10.0.5/32'] },
      warning: '',
    };
  }

  // downStatus is a client whose adapter is down: no transport, so no
  // handshake and no counter.
  function downStatus(t, busy, error) {
    const st = clientStatus(t);
    st.state = 'down';
    st.busy = busy;
    st.error = error;
    st.udp_port = 0;
    st.peers = st.peers.map((p) => Object.assign(p, { last_handshake: 0, tx_bytes: 0, rx_bytes: 0 }));
    return st;
  }

  function make(name) {
    const t = Date.now();
    const w = { name, status: null, conns: [], cx: cxSet(t), logs: cxLogs(), folder: CX_FOLDER.slice(), fail: null };
    switch (name) {
      case 'hub':
        w.status = hubStatus(t);
        w.conns = hubConns(t);
        break;
      case 'fresh':
        w.status = clientStatus(t);
        w.status.peers = [];
        w.status.filter = { default: 'deny', allow: [], deny: [] };
        w.conns = freshConns(t);
        w.cx = [];
        break;
      case 'warning':
        w.status = clientStatus(t);
        w.status.warning = 'The firewall rule for the tunnel adapter could not be made: the Windows Firewall service (MpsSvc) does not run.';
        w.conns = clientConns(t);
        break;
      case 'busy':
        w.status = downStatus(t, true, 'creating the adapter "tuntap": The device is not ready for use.');
        break;
      case 'down':
        w.status = downStatus(t, false, '');
        break;
      case 'failed':
        w.status = downStatus(t, false, 'wintun.dll was not found next to tuntap-server.exe, and not in System32: The specified module could not be found.');
        break;
      case 'badconfig':
        w.status = downStatus(t, false, '"10.10.0.9/24" has bits after the network; write it as 10.10.0.0/24');
        Object.assign(w.status, { address: '', routes: [], mtu: 0, role: '', peers: [], filter: { default: '', allow: [], deny: [] } });
        w.badconfig = true;
        w.cx = [];
        break;
      case 'offline':
        w.fail = { code: 503, text: 'The tuntap service is not running.' };
        w.cx = [];
        break;
      case 'noaccess':
        w.fail = { code: 403, text: 'The local socket of the service opens only for administrators.' };
        w.cx = [];
        break;
      default:
        w.status = clientStatus(t);
        w.conns = clientConns(t);
    }
    return w;
  }

  window.TTData = { SCENARIOS, make, KEY, MiB };
})();
