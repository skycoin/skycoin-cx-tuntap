// Sample data for the design preview of the tuntap web GUI: a stand-in for
// the local API of tuntap-server, as tuntap-gui forwards it. It is not a
// part of the GUI, and tuntap-gui does not embed it.
//
// app.js loads it when index.html is opened as a file, or with
// ?demo=<scenario> in the address. The bar at the bottom of the page
// changes the scenario; ?nobar leaves the bar out.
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
    ['busy', 'Busy after a boot'],
    ['down', 'Down'],
    ['failed', 'Down: wintun.dll is missing'],
    ['badconfig', 'config.json cannot be read'],
    ['warning', 'Up, with a warning'],
    ['offline', 'The service is not running'],
    ['lost', 'The service stops after 8 seconds'],
    ['noaccess', 'No access'],
  ];

  const iso = (t) => new Date(t).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const rnd = (a, b) => a + Math.floor(Math.random() * (b - a + 1));
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function fail(status, message) {
    const err = new Error(message);
    err.status = status;
    return err;
  }

  // pub is what the API sends: the sample without its working fields.
  const pub = (v) => JSON.parse(JSON.stringify(v, (k, x) => (k.startsWith('_') ? undefined : x)));

  function conn(t, verdict, direction, protocol, src, sp, dst, dp, first, last, packets, bytes, more) {
    const c = {
      verdict,
      direction,
      protocol,
      src,
      dst,
      first_seen: iso(t - first),
      last_seen: iso(t - last),
      packets,
      bytes,
    };
    if (sp) c.src_port = sp;
    if (dp) c.dst_port = dp;
    return Object.assign(c, more || {});
  }

  // _pps: packets a second while it is live; _every: one packet every so
  // many seconds; _size: bytes a packet.
  function clientConns(t) {
    return [
      conn(t, 'allow', 'out', 'tcp', '10.10.0.2', 50112, '10.10.0.1', 22, 31 * MIN, SEC, 18420, 2731008, { _pps: 6, _size: 96 }),
      conn(t, 'allow', 'in', 'tcp', '10.10.0.1', 22, '10.10.0.2', 50112, 31 * MIN, SEC, 21977, 11954176, { _pps: 8, _size: 540 }),
      conn(t, 'allow', 'out', 'tcp', '10.10.0.2', 50420, '10.10.0.1', 8080, 12 * MIN, 2 * SEC, 9310, 1992294, { _pps: 3, _size: 210 }),
      conn(t, 'allow', 'in', 'tcp', '10.10.0.1', 8080, '10.10.0.2', 50420, 12 * MIN, 2 * SEC, 14882, 19189760, { _pps: 5, _size: 1290 }),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5353, '224.0.0.251', 5353, 9 * MIN, 4 * SEC, 61, 8113, { _every: 9, _size: 133 }),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5355, '224.0.0.252', 5355, 9 * MIN, 11 * SEC, 24, 1632, { _every: 23, _size: 68 }),
      conn(t, 'deny', 'out', 'tcp', '10.10.0.2', 50311, '10.10.0.66', 445, 2 * MIN, 58 * SEC, 6, 312),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 59812, '239.255.255.250', 1900, 8 * MIN, 40 * SEC, 12, 2148),
      conn(t, 'allow', 'out', 'udp', '10.10.0.2', 137, '10.10.0.255', 137, 9 * MIN, 2 * MIN, 14, 1316),
      conn(t, 'allow', 'out', 'icmp', '10.10.0.2', 0, '10.10.0.1', 0, 4 * MIN, 3 * MIN, 20, 1200, { icmp: 'echo request' }),
      conn(t, 'allow', 'in', 'icmp', '10.10.0.1', 0, '10.10.0.2', 0, 4 * MIN, 3 * MIN, 20, 1200, { icmp: 'echo reply' }),
      conn(t, 'deny', 'out', 'icmpv6', 'fe80::5d1c:2e4f:a7b3:91c0', 0, 'ff02::2', 0, 9 * MIN, 3 * MIN, 4, 192, { icmp: 'type 133, code 0' }),
    ];
  }

  function hubConns(t) {
    return [
      conn(t, 'allow', 'in', 'tcp', '10.10.0.2', 50112, '10.10.0.1', 22, 31 * MIN, SEC, 18420, 2731008, { _pps: 6, _size: 96 }),
      conn(t, 'allow', 'out', 'tcp', '10.10.0.1', 22, '10.10.0.2', 50112, 31 * MIN, SEC, 21977, 11954176, { _pps: 8, _size: 540 }),
      conn(t, 'allow', 'in', 'tcp', '10.10.0.6', 52211, '10.10.0.1', 8080, 6 * MIN, 2 * SEC, 4410, 690176, { _pps: 3, _size: 160 }),
      conn(t, 'allow', 'out', 'tcp', '10.10.0.1', 8080, '10.10.0.6', 52211, 6 * MIN, 2 * SEC, 6020, 7745536, { _pps: 4, _size: 1300 }),
      conn(t, 'deny', 'in', 'tcp', '10.10.0.5', 49822, '10.10.0.1', 445, 5 * MIN, 6 * SEC, 31, 1612, { _every: 7, _size: 52 }),
      conn(t, 'deny', 'in', 'icmp', '10.10.0.5', 0, '10.10.0.1', 0, 5 * MIN, 9 * SEC, 44, 2640, { icmp: 'echo request', _every: 5, _size: 60 }),
      conn(t, 'allow', 'in', 'icmp', '10.10.0.8', 0, '10.10.0.1', 0, 2 * MIN, 20 * SEC, 12, 720, { icmp: 'echo request' }),
      conn(t, 'allow', 'out', 'icmp', '10.10.0.1', 0, '10.10.0.8', 0, 2 * MIN, 20 * SEC, 12, 720, { icmp: 'echo reply' }),
      conn(t, 'allow', 'in', 'udp', '10.10.0.3', 61733, '10.10.0.1', 53, 9 * MIN, 47 * SEC, 88, 6512),
      conn(t, 'allow', 'out', 'udp', '10.10.0.1', 53, '10.10.0.3', 61733, 9 * MIN, 47 * SEC, 88, 11264),
      conn(t, 'deny', 'out', 'udp', '10.10.0.1', 5353, '224.0.0.251', 5353, 30 * MIN, 12 * SEC, 190, 25270, { _every: 9, _size: 133 }),
      conn(t, 'deny', 'out', 'icmpv6', 'fe80::a11:3cff:fe42:7d01', 0, 'ff02::16', 0, 30 * MIN, 5 * MIN, 9, 684, { icmp: 'type 143, code 0' }),
    ];
  }

  // A new installation passes nothing: what Windows says on any network
  // is dropped by the default.
  function freshConns(t) {
    return [
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5353, '224.0.0.251', 5353, 4 * MIN, 3 * SEC, 22, 2926, { _every: 9, _size: 133 }),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 137, '10.10.0.255', 137, 4 * MIN, 31 * SEC, 9, 846),
      conn(t, 'deny', 'out', 'udp', '10.10.0.2', 5355, '224.0.0.252', 5355, 4 * MIN, 52 * SEC, 8, 544),
      conn(t, 'deny', 'out', 'icmpv6', 'fe80::5d1c:2e4f:a7b3:91c0', 0, 'ff02::2', 0, 4 * MIN, 2 * MIN, 3, 144, { icmp: 'type 133, code 0' }),
    ];
  }

  function cxSet(t) {
    return [
      {
        name: 'hello', file: 'hello.cx', args: [], autostart: false, restart: 'never', memory: 256 * MiB, enable: [],
        run: true, state: 'exited', pid: 0, exit: { code: 0 }, started_at: iso(t - 2 * MIN - 2 * SEC), ended_at: iso(t - 2 * MIN),
      },
      {
        name: 'reporter', file: 'reporter.cx', args: ['--every', '60'], autostart: true, restart: 'on-failure', memory: 128 * MiB, enable: ['file'],
        state: 'exited', pid: 0, exit: { code: 3 }, started_at: iso(t - 14 * SEC), ended_at: iso(t - 8 * SEC), restart_at: iso(t + 8 * SEC), restarts: 4,
      },
      {
        name: 'sync', file: 'sync.cx', args: ['--peer', '10.10.0.1'], autostart: true, restart: 'never', memory: 256 * MiB, enable: ['net'],
        state: 'stopped', pid: 0, error: 'sync.cx is not in the folder of the CX programs',
      },
      {
        name: 'ticker', file: 'ticker.cx', args: [], autostart: true, restart: 'always', memory: 64 * MiB, enable: [],
        state: 'running', pid: 5232, started_at: iso(t - 41 * MIN),
      },
      {
        name: 'worker', file: 'worker.cx', args: ['--mode', 'fast'], autostart: true, restart: 'on-failure', memory: 256 * MiB, enable: [],
        state: 'running', pid: 4120, started_at: iso(t - 3 * MIN - 12 * SEC),
      },
    ];
  }

  function cxLogs() {
    const worker = ['worker 0.3.1: mode fast, 4 jobs at a time'];
    for (let n = 1790; n < 1838; n++) worker.push(`job ${n} done in ${rnd(7, 19)} ms`);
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
        {
          public_key: KEY.hub, address: '10.10.0.1', endpoint: '203.0.113.7:51820',
          last_handshake: iso(t - 14 * SEC), tx_bytes: 2516582, rx_bytes: 9542041, _live: 1,
        },
      ],
      filter: { default: 'deny', allow: ['10.10.0.0/24'], deny: ['10.10.0.66/32'] },
      warning: '',
    };
  }

  function hubStatus(t) {
    const peer = (key, address, endpoint, hs, tx, rx, live) => ({
      public_key: key, address, endpoint, last_handshake: hs === null ? '' : iso(t - hs), tx_bytes: tx, rx_bytes: rx, _live: live,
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
        peer(KEY.client, '10.10.0.2', '198.51.100.23:58213', 9 * SEC, 19084902, 4299161, 1),
        peer(KEY.c3, '10.10.0.3', '192.0.2.44:61002', 47 * SEC, 812442, 1630208, 0.3),
        peer(KEY.c4, '10.10.0.4', '', null, 0, 0, 0),
        peer(KEY.c5, '10.10.0.5', '198.51.100.80:49731', 31 * SEC, 31744, 288112, 0.2),
        peer(KEY.c6, '10.10.0.6', '203.0.113.140:53324', 112 * SEC, 8250163, 1103872, 0.8),
        peer(KEY.c7, '10.10.0.7', '192.0.2.201:50877', 3 * HOUR + 12 * MIN, 51200, 48128, 0),
        peer(KEY.c8, '10.10.0.8', '198.51.100.9:41120', 20 * SEC, 62211, 70144, 0.1),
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
    st.peers = st.peers.map((p) => Object.assign(p, { last_handshake: '', tx_bytes: 0, rx_bytes: 0, _live: 0 }));
    return st;
  }

  function scenario(name, t) {
    switch (name) {
      case 'hub':
        return { status: hubStatus(t), conns: hubConns(t), cx: cxSet(t) };
      case 'fresh': {
        const st = clientStatus(t);
        st.peers = [];
        st.filter = { default: 'deny', allow: [], deny: [] };
        return { status: st, conns: freshConns(t), cx: [] };
      }
      case 'busy':
        return {
          status: downStatus(t, true, 'making the adapter: creating the adapter "tuntap": The device is not ready for use.'),
          conns: [],
          cx: cxSet(t),
        };
      case 'down':
        return { status: downStatus(t, false, ''), conns: [], cx: cxSet(t) };
      case 'failed':
        return {
          status: downStatus(
            t,
            false,
            'making the adapter: wintun.dll was not found next to tuntap-server.exe, and not in System32: The specified module could not be found.',
          ),
          conns: [],
          cx: cxSet(t),
        };
      case 'badconfig': {
        const st = downStatus(
          t,
          false,
          'config.json: invalid config: "10.10.0.9/24": 10.10.0.9/24 has bits after the network; write it as 10.10.0.0/24',
        );
        Object.assign(st, { address: '', routes: [], mtu: 0, role: '', peers: [], filter: { default: '', allow: [], deny: [] } });
        return { status: st, conns: [], cx: [] };
      }
      case 'warning': {
        const st = clientStatus(t);
        st.warning = 'the firewall rule for the tunnel adapter "tuntap" could not be made: the Windows Firewall service (MpsSvc) does not run';
        return { status: st, conns: clientConns(t), cx: cxSet(t) };
      }
      case 'offline':
        return { fail: fail(503, 'The tuntap service is not running. Start it with "net start tuntap".') };
      case 'noaccess':
        return { fail: fail(403, 'The token is missing or wrong.') };
      default:
        return { status: clientStatus(t), conns: clientConns(t), cx: cxSet(t) };
    }
  }

  function api(name) {
    let t = Date.now();
    const started = t;
    const world = scenario(name, t);
    if (world.fail) {
      return {
        async call() {
          await sleep(rnd(40, 120));
          throw world.fail;
        },
      };
    }
    const st = world.status;
    let conns = world.conns;
    const cx = world.cx;
    const logs = cxLogs();
    let ticks = 0;
    let nextPort = 50600;

    const log = (name, ...lines) => {
      const all = logs[name] || (logs[name] = []);
      all.push(...lines);
      if (all.length > 2000) all.splice(0, all.length - 2000);
    };

    function begin(i, now) {
      i.state = 'running';
      i.pid = rnd(500, 4800) * 4; // Windows gives process ids in steps of 4
      i.started_at = iso(now);
      delete i.exit;
      delete i.restart_at;
      delete i.error;
      if (i.name === 'reporter') {
        i._crashAt = now + 6 * SEC;
        log('reporter', 'reporter 1.2: a report every 60 s', 'reading data/counts.csv');
      }
      if (i.name === 'hello') {
        i._doneAt = now + 1200;
        log('hello', 'Hello World!');
      }
      if (i.name === 'worker') log('worker', 'worker 0.3.1: mode fast, 4 jobs at a time');
    }

    function end(i, now, code) {
      i.state = 'exited';
      i.pid = 0;
      i.ended_at = iso(now);
      i.exit = { code };
    }

    // tick moves the sample on by a second, as a tunnel in use would.
    function tick() {
      t = Date.now();
      ticks += 1;
      if (st.state === 'up' && !st.busy) {
        for (const p of st.peers) {
          if (!p._live) continue;
          p.tx_bytes += Math.round(rnd(900, 5200) * p._live);
          p.rx_bytes += Math.round(rnd(2400, 22000) * p._live);
          if (t - Date.parse(p.last_handshake) > 2 * MIN) p.last_handshake = iso(t);
        }
        for (const c of conns) {
          if (c._pps && Math.random() < 0.85) {
            const n = rnd(1, c._pps * 2);
            c.packets += n;
            c.bytes += n * c._size;
            c.last_seen = iso(t);
          } else if (c._every && ticks % c._every === 0) {
            c.packets += 1;
            c.bytes += c._size;
            c.last_seen = iso(t);
          }
        }
        // Now and then a connection that is new to the table.
        if (ticks % 17 === 0 && name !== 'fresh') {
          const hub = st.role === 'hub';
          nextPort += rnd(3, 40);
          conns.push(
            hub
              ? conn(t, 'deny', 'in', 'tcp', '10.10.0.5', nextPort, '10.10.0.1', 3389, 0, 0, 2, 104)
              : conn(t, 'deny', 'out', 'tcp', '10.10.0.2', nextPort, '10.10.0.66', 3389, 0, 0, 2, 104),
          );
        }
        // An entry goes after 10 minutes without a packet.
        conns = conns.filter((c) => t - Date.parse(c.last_seen) < 10 * MIN);
      }
      for (const i of cx) {
        if (i.state === 'running') {
          if (i.name === 'ticker') log('ticker', 'tick', 'tick', 'tick', 'tick', 'tick');
          if (i.name === 'worker' && ticks % 3 === 0) log('worker', `job ${1838 + Math.floor(ticks / 3)} done in ${rnd(7, 19)} ms`);
          if (i._crashAt && t >= i._crashAt) {
            delete i._crashAt;
            log('reporter', 'cannot read data/counts.csv: no such file', 'it fails');
            end(i, t, 3);
            i.restarts = (i.restarts || 0) + 1;
            i.restart_at = iso(t + Math.min(60, 2 ** Math.min(i.restarts, 6)) * SEC);
          }
          if (i._doneAt && t >= i._doneAt) {
            delete i._doneAt;
            end(i, t, 0);
          }
        }
        if (i.state === 'exited' && i.restart_at && t >= Date.parse(i.restart_at)) begin(i, t);
      }
    }
    setInterval(tick, SEC);

    const find = (n) => cx.find((i) => i.name === n);

    async function act(n, action) {
      const i = find(n);
      if (!i) throw fail(404, `there is no instance with the name "${n}"`);
      // Stop asks the process to end, and ends it after 5 s: on Windows a
      // program that loops does not end before.
      const stop = async () => {
        if (i.state !== 'running') {
          delete i.restart_at;
          return;
        }
        i.state = 'stopping';
        await sleep(i.name === 'reporter' || i.name === 'hello' ? 300 : 5 * SEC);
        i.state = 'stopped';
        i.pid = 0;
        i.ended_at = iso(Date.now());
        delete i._crashAt;
        delete i._doneAt;
        delete i.exit;
      };
      const start = async () => {
        await sleep(rnd(250, 500));
        if (i.name === 'sync') {
          i.state = 'stopped';
          i.error = 'sync.cx is not in the folder of the CX programs';
          throw fail(500, i.error);
        }
        begin(i, Date.now());
      };
      if (action === 'start') {
        if (i.state === 'running' || i.state === 'stopping') throw fail(409, `cannot be done, as the instance runs: "${n}"`);
        await start();
      } else if (action === 'stop') {
        await stop();
      } else {
        await stop();
        await start();
      }
      return pub(i);
    }

    return {
      async call(method, path) {
        await sleep(rnd(30, 120));
        if (name === 'lost' && Date.now() - started > 8 * SEC) {
          throw fail(503, 'The tuntap service is not running. Start it with "net start tuntap".');
        }
        const url = new URL(path, 'http://127.0.0.1');
        const p = url.pathname;
        if (method === 'GET' && p === '/v1/status') return pub(st);
        if (method === 'GET' && p === '/v1/conns') {
          if (st.state !== 'up') return [];
          return pub(conns.slice().sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen)));
        }
        if (method === 'GET' && p === '/v1/cx') return pub(cx);
        let m = p.match(/^\/v1\/cx\/([a-z0-9_-]+)\/(start|stop|restart)$/);
        if (m && method === 'POST') return act(m[1], m[2]);
        m = p.match(/^\/v1\/cx\/([a-z0-9_-]+)\/logs$/);
        if (m && method === 'GET') {
          if (!find(m[1])) throw fail(404, `there is no instance with the name "${m[1]}"`);
          const lines = Math.min(1000, Number(url.searchParams.get('lines')) || 50);
          return (logs[m[1]] || []).slice(-lines);
        }
        throw fail(404, `no such path: ${method} ${p}`);
      },
    };
  }

  // bar is the bar of the design preview: the scenario, and the others as
  // links. Links and not a select: WebKit gives a select an inline style,
  // which the Content-Security-Policy of tuntap-gui reports.
  function bar(current) {
    const params = new URLSearchParams(location.search);
    if (params.has('nobar')) return;
    const chosen = SCENARIOS.find(([key]) => key === current) || SCENARIOS[0];
    const make = (tag, cls, text) => {
      const el = document.createElement(tag);
      if (cls) el.className = cls;
      if (text) el.textContent = text;
      return el;
    };
    const box = make('div', 'demo');
    box.setAttribute('role', 'region');
    box.setAttribute('aria-label', 'Design preview');
    const details = make('details');
    const summary = make('summary', null, `Sample data: ${chosen[1]}`);
    const list = make('ul');
    for (const [key, text] of SCENARIOS) {
      const link = make('a', null, text);
      params.set('demo', key);
      link.href = `?${params.toString()}${location.hash}`;
      if (key === chosen[0]) link.setAttribute('aria-current', 'true');
      // The hash of the page at the time of the click, not of the load
      link.addEventListener('click', () => {
        link.href = link.href.replace(/#.*$/, '') + location.hash;
      });
      const item = make('li');
      item.append(link);
      list.append(item);
    }
    details.append(summary, list);
    box.append(make('span', 'demo-say', 'Design preview'), details);
    document.body.append(box);
  }

  window.TuntapMock = { api, bar };
})();
