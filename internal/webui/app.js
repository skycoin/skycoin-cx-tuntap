// tuntap web GUI.
//
// The page shows the state of the tunnel and controls the CX instances,
// through the local API of the server, which tuntap-gui forwards
// (playbook, M5). The lists and the peers are shown and not changed here:
// they change with the CLI, and the page gives the command for it.
//
// Plain JavaScript, no framework and no file from outside (rule B4). Every
// value from the server goes into the page as text, never as HTML, and no
// inline style is set, so the page runs under a Content-Security-Policy of
// 'self' (S5).
'use strict';

(function () {
  const POLL_MS = 2000;
  // WireGuard drops a session after 180 s without a handshake. A peer with
  // an older one is idle: the next packet makes a new handshake.
  const FRESH_S = 180;
  const ROWS = 300;       // entries of the connection table shown at once
  const MAX_RULES = 1024; // rules in a list (docs/design/M3-allow-deny-lists.md)
  const SIGN_PEERS = 6;   // peers drawn on the sign; the others are counted
  const ROUTES = ['status', 'peers', 'lists', 'connections', 'cx'];
  const TITLES = {
    status: 'Status',
    peers: 'Peers',
    lists: 'Lists',
    connections: 'Connections',
    cx: 'CX programs',
  };
  const NB = '\u00a0'; // between a number and its unit

  // ------------------------------------------------------------------
  // Building the page
  // ------------------------------------------------------------------

  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  // h makes an element. Text goes in as text, never as HTML.
  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    if (props) {
      for (const name of Object.keys(props)) {
        const value = props[name];
        if (value === undefined || value === null || value === false) continue;
        if (name === 'class') el.className = value;
        else if (name === 'text') el.textContent = value;
        else if (name === 'on') {
          for (const type of Object.keys(value)) el.addEventListener(type, value[type]);
        } else if (name === 'style') {
          throw new Error('no inline style: the Content-Security-Policy refuses it');
        } else el.setAttribute(name, value === true ? '' : String(value));
      }
    }
    add(el, kids);
    return el;
  }

  function add(el, kids) {
    for (const kid of kids) {
      if (kid === undefined || kid === null || kid === false) continue;
      if (Array.isArray(kid)) add(el, kid);
      else el.append(kid instanceof Node ? kid : String(kid));
    }
  }

  const SVG = 'http://www.w3.org/2000/svg';

  function svg(tag, attrs) {
    const el = document.createElementNS(SVG, tag);
    for (const name of Object.keys(attrs)) el.setAttribute(name, attrs[name]);
    return el;
  }

  // glyph is a sign of a state: a blue disc with an arrow for what goes on,
  // a red disc with a bar (no entry) for what is dropped, a yellow triangle
  // for what is temporary, a triangle with a red rim for what failed, a
  // grey ring for what is off, and a blue square for what is to be done.
  function glyph(kind, way) {
    const s = svg('svg', { viewBox: '0 0 24 24', class: `g g-${kind}`, 'aria-hidden': 'true', focusable: 'false' });
    const put = (tag, attrs) => s.append(svg(tag, attrs));
    const mark = (fill) => {
      put('rect', { x: '10.85', y: '8.6', width: '2.3', height: '6.6', rx: '0.6', class: fill });
      put('circle', { cx: '12', cy: '17.9', r: '1.35', class: fill });
    };
    switch (kind) {
      case 'pass': {
        put('circle', { cx: '12', cy: '12', r: '11.5', class: 'g-blue' });
        const arrow = { d: 'M5.4 10.5h8.3V6.9L19 12l-5.3 5.1v-3.6H5.4z', class: 'g-white' };
        if (way === 'in') arrow.transform = 'rotate(180 12 12)';
        put('path', arrow);
        break;
      }
      case 'drop':
        put('circle', { cx: '12', cy: '12', r: '11.5', class: 'g-red' });
        put('rect', { x: '4.6', y: '9.7', width: '14.8', height: '4.6', rx: '0.4', class: 'g-white' });
        break;
      case 'temp':
        put('path', { d: 'M12 2.2 22.8 21H1.2z', class: 'g-yellow' });
        mark('g-black');
        break;
      case 'danger':
        put('path', { d: 'M12 3 22 20.6H2z', class: 'g-danger' });
        mark('g-black');
        break;
      case 'done':
        put('circle', { cx: '12', cy: '12', r: '9.6', class: 'g-ring' });
        put('path', { d: 'M7.6 12.3l3 3 5.9-6.1', class: 'g-tick' });
        break;
      case 'info':
        put('rect', { x: '1', y: '1', width: '22', height: '22', rx: '4', class: 'g-blue' });
        put('circle', { cx: '12', cy: '6.6', r: '1.75', class: 'g-white' });
        put('rect', { x: '10.35', y: '9.8', width: '3.3', height: '9', rx: '0.6', class: 'g-white' });
        break;
      default:
        put('circle', { cx: '12', cy: '12', r: '9.6', class: 'g-ring' });
    }
    return s;
  }

  // swap replaces what a part of the page holds. The control that had the
  // focus gets it back, found by its data-key; when it is gone, the first
  // control of the same thing gets it ("cx:worker:stop" -> "cx:worker:").
  function swap(host, ...kids) {
    const active = document.activeElement;
    const key = active && active !== document.body && host.contains(active) && active.dataset
      ? active.dataset.key
      : null;
    host.replaceChildren();
    add(host, kids);
    if (!key) return;
    const keyed = $$('[data-key]', host);
    let again = keyed.find((el) => el.dataset.key === key);
    if (!again && key.includes(':')) {
      const group = key.slice(0, key.lastIndexOf(':') + 1);
      again = keyed.find((el) => el.dataset.key.startsWith(group));
    }
    if (again) again.focus({ preventScroll: true });
  }

  // selecting says that text is selected in el: the page then waits with
  // its update, so that the selection is not lost.
  function selecting(el) {
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed || sel.rangeCount === 0) return false;
    return el.contains(sel.getRangeAt(0).commonAncestorContainer);
  }

  // ------------------------------------------------------------------
  // Words and numbers
  // ------------------------------------------------------------------

  function plural(n, one, many) {
    return `${n}${NB}${n === 1 ? one : many || one + 's'}`;
  }

  function joinWords(items) {
    if (items.length < 2) return items.join('');
    return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
  }

  // size is a number of bytes as the CLI says it, so the page and the CLI
  // show the same numbers (cmd/tuntap-cli, size).
  function size(n) {
    const k = 1024;
    if (n < k) return `${n}${NB}B`;
    if (n < k * k) return `${(n / k).toFixed(1)}${NB}kB`;
    if (n < k * k * k) return `${(n / (k * k)).toFixed(1)}${NB}MB`;
    return `${(n / (k * k * k)).toFixed(1)}${NB}GB`;
  }

  function rate(perSecond) {
    return `${size(Math.max(0, Math.round(perSecond)))}/s`;
  }

  function memory(n) {
    const mib = n / 1048576;
    if (mib >= 1024 && Number.isInteger(mib / 1024)) return `${mib / 1024}${NB}GiB`;
    if (Number.isInteger(mib)) return `${mib}${NB}MiB`;
    return size(n);
  }

  function count(n) {
    return Number(n).toLocaleString('en-US');
  }

  function seconds(iso, now) {
    const t = Date.parse(iso);
    return Number.isNaN(t) ? null : Math.max(0, Math.floor((now - t) / 1000));
  }

  function two(n) {
    return String(n).padStart(2, '0');
  }

  function stamp(t) {
    const d = new Date(t);
    return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
  }

  function clock(t) {
    const d = new Date(t);
    return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
  }

  // ago is a time the server sent (RFC 3339), in words from now. A day or
  // more ago it is the date: then the time itself is what matters.
  function ago(iso, now) {
    if (!iso) return '';
    const s = seconds(iso, now || Date.now());
    if (s === null) return iso;
    if (s < 60) return `${s}${NB}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}${NB}min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}${NB}h ago`;
    return `on ${stamp(Date.parse(iso))}`;
  }

  function until(iso, now) {
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return '';
    return `in${NB}${Math.max(0, Math.round((t - (now || Date.now())) / 1000))}${NB}s`;
  }

  // when is a time of the connection table: the clock, and the date when
  // it is not today.
  function when(iso) {
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return iso || '';
    const d = new Date(t);
    const today = new Date();
    return d.toDateString() === today.toDateString() ? clock(t) : stamp(t);
  }

  function hostPort(address, port) {
    if (!port) return address;
    return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`;
  }

  function protocolOf(c) {
    let p = c.protocol;
    if (c.icmp) p += ` ${c.icmp}`;
    if (c.fragment) p += ' fragment';
    return p;
  }

  // printable is s as it can be shown. A control character, and one that is
  // not printable, as one that turns the direction of the text, is shown as
  // its escape, as the CLI does (cmd/tuntap-cli, printable; S3-02).
  function printable(s) {
    const text = String(s);
    if (/^[\x20-\x7e\t]*$/.test(text)) return text;
    let out = '';
    for (const ch of text) {
      if (ch === '\t' || ch === ' ' || /[\p{L}\p{M}\p{N}\p{P}\p{S}]/u.test(ch)) {
        out += ch;
        continue;
      }
      const c = ch.codePointAt(0);
      out += c < 0x80 ? `\\x${c.toString(16).padStart(2, '0')}` : `\\u${c.toString(16).padStart(4, '0')}`;
    }
    return out;
  }

  function arg(a) {
    return a === '' || /[\s"]/.test(a) ? JSON.stringify(a) : a;
  }

  const keyGroups = (hex) => hex.match(/.{1,8}/g) || [];

  function base64Of(hex) {
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) return '';
    let bin = '';
    for (let i = 0; i < 64; i += 2) bin += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
    return btoa(bin);
  }

  const shortKey = (hex) => (hex.length > 16 ? `${hex.slice(0, 8)}…${hex.slice(-6)}` : hex);

  // ------------------------------------------------------------------
  // Addresses and rules, read as the filter reads them
  // (docs/design/M3-allow-deny-lists.md, sections 2 to 4)
  // ------------------------------------------------------------------

  function v4(s) {
    const parts = s.split('.');
    if (parts.length !== 4) return null;
    let n = 0n;
    for (const p of parts) {
      if (!/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255) return null;
      n = (n << 8n) | BigInt(p);
    }
    return n;
  }

  function v6(text) {
    let s = text;
    let low = null;
    if (s.includes('.')) {
      const at = s.lastIndexOf(':');
      low = v4(s.slice(at + 1));
      if (low === null) return null;
      s = `${s.slice(0, at + 1)}0:0`;
    }
    const halves = s.split('::');
    if (halves.length > 2) return null;
    const head = halves[0] === '' ? [] : halves[0].split(':');
    const tail = halves.length === 2 && halves[1] !== '' ? halves[1].split(':') : [];
    const have = head.length + tail.length;
    if (halves.length === 1 ? have !== 8 : have > 7) return null;
    const groups = [...head, ...Array(8 - have).fill('0'), ...tail];
    let n = 0n;
    for (const g of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      n = (n << 16n) | BigInt(parseInt(g, 16));
    }
    if (low !== null) n = (n & ~0xffffffffn) | low;
    return n;
  }

  // readAddress reads one address. One in the IPv6 form of an IPv4 address
  // (::ffff:10.0.0.1) is read as the IPv4 address, as the filter reads a
  // packet (design note, section 3).
  function readAddress(text) {
    const s = text.trim();
    if (!s) return { error: 'empty' };
    if (s.includes('/')) return { error: 'network' };
    if (s.includes('%')) return { error: 'zone' };
    if (s.includes(':')) {
      const n = v6(s);
      if (n === null) return { error: 'bad' };
      if (n >> 32n === 0xffffn) {
        const v = n & 0xffffffffn;
        const dotted = [24n, 16n, 8n, 0n].map((b) => String((v >> b) & 255n)).join('.');
        return { fam: 4, n: v, show: dotted, mapped: true };
      }
      return { fam: 6, n, show: s.toLowerCase() };
    }
    const n = v4(s);
    return n === null ? { error: 'bad' } : { fam: 4, n, show: s };
  }

  function readRule(text) {
    const [a, l] = String(text).split('/');
    const fam = a.includes(':') ? 6 : 4;
    const bits = fam === 4 ? 32 : 128;
    const n = fam === 4 ? v4(a) : v6(a);
    const len = l === undefined ? bits : Number(l);
    if (n === null || !Number.isInteger(len) || len < 0 || len > bits) return null;
    return { fam, bits, n, len, text };
  }

  function covers(rule, addr) {
    if (rule.fam !== addr.fam) return false;
    const shift = BigInt(rule.bits - rule.len);
    return rule.n >> shift === addr.n >> shift;
  }

  // judge is the verdict of the filter for an address, by the rule order of
  // the design note: the deny list, then the allow list, then the default.
  function judge(addr, filter) {
    if (!filter || !filter.default) return { verdict: 'deny', by: 'none' };
    const best = (list) =>
      (list || [])
        .map(readRule)
        .filter((r) => r && covers(r, addr))
        .sort((a, b) => b.len - a.len)[0];
    const deny = best(filter.deny);
    const allow = best(filter.allow);
    if (deny) return { verdict: 'deny', by: 'deny', rule: deny.text, alsoAllow: allow ? allow.text : '' };
    if (allow) return { verdict: 'allow', by: 'allow', rule: allow.text };
    return { verdict: filter.default === 'allow' ? 'allow' : 'deny', by: 'default' };
  }

  function reason(j) {
    switch (j.by) {
      case 'deny':
        return `In the deny list: ${j.rule}`;
      case 'allow':
        return `In the allow list: ${j.rule}`;
      case 'none':
        return 'The lists could not be read';
      default:
        return `In neither list, and the default is ${j.verdict}`;
    }
  }

  function explain(text, j) {
    switch (j.by) {
      case 'deny':
        return j.alsoAllow
          ? `${text} is in the deny list (${j.rule}). It is in the allow list too (${j.alsoAllow}), and the deny list wins.`
          : `${text} is in the deny list (${j.rule}).`;
      case 'allow':
        return `${text} is in the allow list (${j.rule}).`;
      case 'none':
        return 'The lists could not be read, so nothing passes.';
      default:
        return `${text} is in neither list, so the default applies: ${j.verdict}.`;
    }
  }

  // fixFor is what changes the verdict for an address: the commands of the
  // CLI, which is where the lists change.
  function fixFor(text, j, filter) {
    if (j.by === 'none') return null;
    if (j.verdict === 'allow') return { say: 'To drop it:', cmds: [`tuntap-cli deny add ${text}`] };
    if (j.by === 'deny') {
      const passesThen = j.alsoAllow || filter.default === 'allow';
      return passesThen
        ? { say: 'To let it pass, take the rule off the deny list:', cmds: [`tuntap-cli deny remove ${j.rule}`] }
        : {
            say: 'To let it pass, take the rule off the deny list, and allow the address:',
            cmds: [`tuntap-cli deny remove ${j.rule}`, `tuntap-cli allow add ${text}`],
          };
    }
    return { say: 'To let it pass:', cmds: [`tuntap-cli allow add ${text}`] };
  }

  // farEnd is the address the filter matched: the one at the other end
  // (design note, section 3).
  function farEnd(c) {
    return c.direction === 'out' ? { address: c.dst, port: c.dst_port } : { address: c.src, port: c.src_port };
  }

  // usual says why a drop is to be expected: Windows sends to multicast
  // addresses (mDNS, LLMNR, SSDP, router solicitations) on every network,
  // the tunnel too.
  function usual(a) {
    const multicast = a.fam === 4 ? a.n >> 28n === 14n : a.n >> 120n === 0xffn;
    if (multicast) {
      return `${a.show} is a multicast address. Windows sends to such addresses on every network it is on, so a drop of it is usual.`;
    }
    if (a.fam === 4 && a.n === 0xffffffffn) {
      return `${a.show} is the broadcast address. Windows sends to it on every network it is on, so a drop of it is usual.`;
    }
    return '';
  }

  // ------------------------------------------------------------------
  // The API, through tuntap-gui
  // ------------------------------------------------------------------

  function failure(status, message) {
    const err = new Error(message);
    err.status = status;
    return err;
  }

  // http calls tuntap-gui, which forwards to the local socket of the server.
  // The token is in a cookie, which the browser sends by itself.
  const http = {
    async call(method, path) {
      let res;
      try {
        res = await fetch(path, {
          method,
          credentials: 'same-origin',
          cache: 'no-store',
          headers: { Accept: 'application/json' },
        });
      } catch (err) {
        throw failure(0, 'tuntap-gui does not answer.');
      }
      const text = await res.text();
      let body = null;
      if (text) {
        try {
          body = JSON.parse(text);
        } catch (err) {
          body = null;
        }
      }
      if (!res.ok) {
        const said = body && typeof body.error === 'string' && body.error;
        throw failure(res.status, said || `tuntap-gui answered ${res.status}.`);
      }
      return body;
    },
  };

  let api = http; // the design preview puts its sample data here
  const get = (path) => api.call('GET', path);
  const post = (path) => api.call('POST', path);

  // ------------------------------------------------------------------
  // State
  // ------------------------------------------------------------------

  const S = {
    route: 'status',
    status: null,
    conns: null,
    cx: null,
    contact: { ok: null, at: 0, error: null },
    rates: new Map(), // public key -> what went over the tunnel, and how fast
    copied: { key: '', until: 0 },
    keyForm: 'hex',
    check: '',
  };

  // The connection table
  const C = {
    verdict: 'all',
    dir: 'all',
    find: '',
    paused: false,
    pausedAt: 0,
    frozen: null,
    limit: ROWS,
    open: new Set(),
    seen: null,
    sig: '',
  };

  // The CX instances
  const X = {
    rows: new Map(), // name -> its part of the page
    busy: new Map(), // name -> the action that runs
    err: new Map(),  // name -> why the last action failed
    logs: new Map(), // name -> the log that is open
  };

  const narrow = window.matchMedia('(max-width: 58rem)');

  function noteRates(st, now) {
    const seen = new Set();
    for (const p of st.peers || []) {
      seen.add(p.public_key);
      const before = S.rates.get(p.public_key);
      const r = { txBytes: p.tx_bytes, rxBytes: p.rx_bytes, at: now, known: false, tx: 0, rx: 0 };
      if (before && now > before.at && p.tx_bytes >= before.txBytes && p.rx_bytes >= before.rxBytes) {
        const dt = (now - before.at) / 1000;
        r.known = true;
        r.tx = (p.tx_bytes - before.txBytes) / dt;
        r.rx = (p.rx_bytes - before.rxBytes) / dt;
      }
      S.rates.set(p.public_key, r);
    }
    for (const key of Array.from(S.rates.keys())) if (!seen.has(key)) S.rates.delete(key);
  }

  function allRates() {
    const all = { known: false, tx: 0, rx: 0 };
    for (const r of S.rates.values()) {
      if (!r.known) continue;
      all.known = true;
      all.tx += r.tx;
      all.rx += r.rx;
    }
    return all;
  }

  function toneOf(st) {
    if (!st) return 'none';
    if (st.busy) return 'yellow';
    return st.state === 'up' ? 'blue' : 'grey';
  }

  function wordOf(st) {
    if (st.busy) return 'Busy';
    return st.state === 'up' ? 'Up' : 'Down';
  }

  function filterOf(st) {
    return (st && st.filter) || { default: '', allow: [], deny: [] };
  }

  // handshake says how a peer is, by its last handshake.
  function handshake(p, st, now) {
    if (st.state !== 'up') return { kind: 'off', text: 'Adapter down', sub: '' };
    if (!p.last_handshake) return { kind: 'temp', text: 'None yet', sub: 'since the adapter came up' };
    const s = seconds(p.last_handshake, now);
    if (s !== null && s <= FRESH_S) return { kind: 'pass', text: ago(p.last_handshake, now), sub: '' };
    return { kind: 'off', text: ago(p.last_handshake, now), sub: 'Idle: the next packet makes a new one' };
  }

  // ------------------------------------------------------------------
  // Pieces used on every page
  // ------------------------------------------------------------------

  function say(text) {
    const el = $('#announce');
    el.textContent = '';
    window.setTimeout(() => {
      el.textContent = text;
    }, 60);
  }

  function copyButton(text, key, label, aria) {
    const done = S.copied.key === key && Date.now() < S.copied.until;
    return h(
      'button',
      {
        type: 'button',
        class: 'copy',
        'data-key': key,
        'aria-label': aria || null,
        on: { click: () => copy(text, key) },
      },
      done ? 'Copied' : label || 'Copy',
    );
  }

  async function copy(text, key) {
    const back = document.activeElement;
    let ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch (err) {
      ok = false;
    }
    if (!ok) {
      const area = h('textarea', { class: 'vh', readonly: true, 'aria-hidden': 'true' });
      area.value = text;
      document.body.append(area);
      area.select();
      try {
        ok = document.execCommand('copy');
      } catch (err) {
        ok = false;
      }
      area.remove();
      if (back && back.focus) back.focus({ preventScroll: true });
    }
    S.copied = { key: ok ? key : '', until: Date.now() + 1800 };
    say(ok ? `Copied: ${text}` : 'The browser did not let the page copy. Select the text and copy it.');
    render();
    window.setTimeout(render, 1900);
  }

  // cmd is a command for the CLI, with a button that copies it.
  function cmd(text, key) {
    return h(
      'span',
      { class: 'cmd' },
      h('code', { text }),
      copyButton(text, key || `cmd:${text}`, 'Copy', `Copy the command ${text}`),
    );
  }

  function notice(kind, title, lines, extra) {
    return h(
      'div',
      { class: 'notice', 'data-kind': kind },
      glyph(kind),
      h(
        'div',
        null,
        h('p', { class: 'notice-title', text: title }),
        (Array.isArray(lines) ? lines : [lines]).filter(Boolean).map((line) => h('p', { class: 'notice-body', text: line })),
        extra || null,
      ),
    );
  }

  function empty(title, lines, extra) {
    return h(
      'div',
      { class: 'empty' },
      h('p', { class: 'empty-title', text: title }),
      (lines || []).map((line) => h('p', { class: 'quiet', text: line })),
      extra || null,
    );
  }

  // cliBox says what the page does not do, and the commands that do it.
  function cliBox(intro, rows, outro) {
    return h(
      'section',
      { class: 'cli', 'aria-label': 'With the CLI' },
      h('p', { class: 'cli-say', text: intro }),
      h(
        'ul',
        { class: 'cli-list' },
        rows.map(([what, command]) => h('li', null, h('span', { class: 'cli-what', text: what }), cmd(command))),
      ),
      outro ? h('p', { class: 'cli-say hint', text: outro }) : null,
    );
  }

  function keyBox(hex, where, aria) {
    const b64 = base64Of(hex);
    const asB64 = S.keyForm === 'base64' && b64;
    const shown = asB64
      ? h('code', { class: 'key', text: b64 })
      : h('code', { class: 'key' }, keyGroups(hex).map((g) => h('span', { text: g })));
    return h(
      'div',
      { class: 'keybox' },
      shown,
      h(
        'div',
        { class: 'keybox-do' },
        copyButton(asB64 ? b64 : hex, `${where}:copy`, 'Copy', aria),
        b64
          ? h(
              'button',
              {
                type: 'button',
                class: 'btn-text',
                'data-key': `${where}:form`,
                on: {
                  click: () => {
                    S.keyForm = asB64 ? 'hex' : 'base64';
                    render();
                  },
                },
              },
              asB64 ? 'Show as hex' : 'Show as base64',
            )
          : null,
      ),
    );
  }

  // ------------------------------------------------------------------
  // The top bar, and the page when nothing answers
  // ------------------------------------------------------------------

  function renderTop() {
    const st = S.status;
    const lost = S.contact.ok === false;
    $('#plate').dataset.tone = lost ? 'none' : toneOf(st);
    $('#brand-state').textContent = lost ? 'No contact' : st ? wordOf(st) : 'Connecting';
    $('#n-peers').textContent = st ? String((st.peers || []).length) : '';
    $('#n-conns').textContent = S.conns ? String(S.conns.length) : '';
    $('#n-cx').textContent = S.cx ? String(S.cx.length) : '';
    const contact = $('#contact');
    contact.dataset.ok = S.contact.ok === null ? 'wait' : S.contact.ok ? 'yes' : 'no';
    let text = 'Connecting';
    if (S.contact.ok) text = 'Live';
    else if (lost) text = S.contact.at ? `No answer since ${clock(S.contact.at)}` : 'No answer';
    $('#contact-text').textContent = text;
    document.title = S.route === 'status' && st && !lost ? `tuntap: ${wordOf(st)}` : `${TITLES[S.route]} - tuntap`;
  }

  // blocked says that the views cannot be shown: nothing was ever read, or
  // the page has no access.
  function blocked() {
    if (S.contact.ok !== false) return !S.status;
    return !S.status || (S.contact.error && S.contact.error.status === 403);
  }

  function showViews() {
    const hide = blocked();
    for (const v of $$('.view')) v.hidden = hide || v.dataset.view !== S.route;
  }

  function renderOutage() {
    const host = $('#outage');
    const main = $('#main');
    const err = S.contact.error;
    showViews();
    if (S.contact.ok !== false || !err) {
      host.replaceChildren();
      main.classList.remove('is-stale');
      return;
    }
    const noAccess = err.status === 403;
    const stale = !!S.status && !noAccess;
    let title;
    const lines = [];
    if (noAccess) {
      title = 'No access';
      lines.push('This page has no access to tuntap. Start tuntap-gui again: it opens a page that has access.');
    } else if (err.status === 0) {
      title = 'tuntap-gui does not answer';
      lines.push('The program that serves this page has ended. Start tuntap-gui again.');
    } else {
      title = 'The server does not answer';
      lines.push(err.message);
    }
    if (stale) lines.push(`The page shows what was known at ${clock(S.contact.at)}, and tries again every 2 seconds.`);
    else if (!noAccess) lines.push('The page tries again every 2 seconds.');
    swap(host, h('div', { class: stale ? 'notices notices-stale' : 'outage' }, notice('danger', title, lines)));
    main.classList.toggle('is-stale', stale);
  }

  // ------------------------------------------------------------------
  // Status: the sign
  // ------------------------------------------------------------------

  function signLine(st) {
    if (st.busy) return 'The server is bringing the adapter up or down.';
    if (st.state === 'up') {
      const routes = st.routes || [];
      return routes.length
        ? `Traffic for ${joinWords(routes)} goes through the tunnel.`
        : 'The adapter is up, and no route leads into it.';
    }
    if (st.error) return 'The adapter could not come up, so nothing goes through the tunnel.';
    return 'Nothing goes through the tunnel. To bring it up:';
  }

  function cxKind(i) {
    if (i.state === 'running') return 'running';
    if (i.state === 'stopping') return 'stopping';
    if (i.state === 'exited') {
      if (i.restart_at) return 'waiting';
      if (i.exit && (i.exit.code !== 0 || i.exit.signal)) return 'failed';
      return 'ended';
    }
    return i.error ? 'failed' : 'stopped';
  }

  function cxSummary(list) {
    if (!list) return '';
    if (!list.length) return 'None registered';
    const n = {};
    for (const i of list) n[cxKind(i)] = (n[cxKind(i)] || 0) + 1;
    const words = {
      running: 'running',
      waiting: 'starting again',
      stopping: 'stopping',
      failed: 'failed',
      ended: 'ended',
      stopped: 'stopped',
    };
    return joinWords(Object.keys(words).filter((k) => n[k]).map((k) => `${n[k]} ${words[k]}`));
  }

  // stops is what the sign says at each stop of the packet path.
  function stops(st, now) {
    const f = filterOf(st);
    const drops = (S.conns || []).filter((c) => c.verdict === 'deny').length;
    const r = allRates();
    const small = (text, cls) => h('span', { class: `m-small${cls ? ` ${cls}` : ''}`, text });

    const origin = [
      h('span', { class: 'm-kicker', text: 'This machine' }),
      h('span', { class: 'm-big', text: st.address || 'No address' }),
      small([st.adapter ? `Adapter ${st.adapter}` : '', st.mtu ? `MTU ${st.mtu}` : ''].filter(Boolean).join(', ')),
    ];

    const filter = [h('span', { class: 'm-label', text: 'Filter' })];
    if (!f.default) {
      filter.push(small('The lists could not be read. Nothing passes.', 'm-alarm'));
    } else {
      filter.push(small(`${plural(f.allow.length, 'allow rule')}, ${plural(f.deny.length, 'deny rule')}`));
      filter.push(small(f.default === 'deny' ? 'The rest is dropped' : 'The rest passes'));
    }
    if (drops) {
      filter.push(
        h(
          'a',
          { class: 'm-drops', href: '#connections/dropped', 'data-key': 'sign:drops' },
          glyph('drop'),
          plural(drops, 'dropped connection'),
        ),
      );
    }

    const transport = [h('span', { class: 'm-label', text: 'WireGuard' })];
    if (st.state !== 'up') transport.push(small('Off while the adapter is down'));
    else {
      if (st.udp_port) transport.push(small(`UDP port ${st.udp_port}`));
      if (r.known) transport.push(small(`${rate(r.tx)} out, ${rate(r.rx)} in`));
    }

    const routes = (st.routes || []).map((route) => h('span', { class: 'route', text: route }));

    // A client shows its hub in full. A hub shows each client in two lines:
    // the Peers page has the endpoints.
    const hub = st.role === 'hub';
    const peers = st.peers || [];
    const items = peers.slice(0, SIGN_PEERS).map((p) => {
      const hs = handshake(p, st, now);
      let line = 'No handshake yet';
      if (hs.kind === 'off' && st.state !== 'up') line = 'Adapter down';
      else if (p.last_handshake) line = `Handshake ${ago(p.last_handshake, now)}`;
      return {
        end: false,
        body: [
          hub ? null : h('span', { class: 'm-kicker', text: 'Hub' }),
          h('span', { class: 'm-big', text: p.address }),
          hub ? null : small(p.endpoint || 'No endpoint'),
          h('span', { class: 'm-small' }, hs.kind === 'temp' ? glyph('temp') : null, line),
        ],
      };
    });
    if (peers.length > SIGN_PEERS) {
      items.push({
        end: false,
        body: [
          h('a', { class: 'm-more', href: '#peers', 'data-key': 'sign:more' }, `${plural(peers.length - SIGN_PEERS, 'more client')}`),
        ],
      });
    }
    if (!peers.length) {
      items.push({
        end: true,
        body: [
          h('span', { class: 'm-big', text: hub ? 'No clients yet' : 'No hub yet' }),
          small(hub ? 'A client is added with tuntap-cli peer add' : 'The hub is added with tuntap-cli peer add'),
        ],
      });
    }

    const cx = [
      h('a', { class: 'm-cx-link', href: '#cx', 'data-key': 'sign:cx' }, 'CX programs'),
      h('span', { class: 'm-cx-sum', text: cxSummary(S.cx) }),
      h('span', { class: 'm-cx-note', text: 'Off the packet path' }),
    ];

    return { origin, filter, transport, routes, peers: items, cx };
  }

  // mapAcross draws the packet path from left to right, as a direction sign.
  function mapAcross(st, now) {
    const s = stops(st, now);
    const deco = (cls) => h('span', { class: cls, 'aria-hidden': 'true' });
    return h(
      'div',
      { class: 'map', 'data-fork': s.peers.length > 1 ? 'many' : 'one' },
      h('div', { class: 'm-origin' }, s.origin),
      deco('m-line'),
      deco('m-dot m-dot-origin'),
      deco('m-gate'),
      h('div', { class: 'm-filter' }, s.filter),
      deco('m-dot m-dot-transport'),
      h('div', { class: 'm-transport' }, s.transport),
      h('div', { class: 'm-routes', 'aria-label': 'Routes into the tunnel' }, s.routes),
      h(
        'ul',
        { class: 'm-peers', 'aria-label': st.role === 'hub' ? 'Clients' : 'Hub' },
        s.peers.map((p) => h('li', { class: 'm-peer' }, deco(p.end ? 'm-end' : 'm-arrow'), p.body)),
      ),
      h('div', { class: 'm-cx' }, h('p', { class: 'm-cx-label' }, s.cx)),
    );
  }

  // mapDown draws the same path from top to bottom, for a narrow window.
  function mapDown(st, now) {
    const s = stops(st, now);
    const deco = (cls) => h('span', { class: cls, 'aria-hidden': 'true' });
    return h(
      'div',
      null,
      h(
        'ol',
        { class: 'vmap' },
        h('li', { class: 'v-stop v-origin' }, deco('v-mark v-dot'), s.origin),
        h('li', { class: 'v-stop' }, deco('v-mark v-gate'), s.filter),
        h('li', { class: 'v-stop' }, deco('v-mark v-dot v-ring'), s.transport),
        s.routes.length ? h('li', { class: 'v-stop v-routes' }, s.routes) : null,
        h(
          'li',
          null,
          h('ul', { class: 'v-peers' }, s.peers.map((p) => h('li', { class: 'v-peer' }, deco(p.end ? 'm-end' : 'm-arrow'), p.body))),
        ),
      ),
      h('div', { class: 'v-cx' }, h('p', { class: 'm-cx-label' }, s.cx)),
    );
  }

  function buildSign(st, now) {
    // After a failure the command is in the notice, with what to fix first.
    const down = !st.busy && st.state !== 'up' && !st.error;
    return h(
      'section',
      { class: 'sign', 'data-tone': toneOf(st), 'aria-label': 'The tunnel' },
      h(
        'div',
        { class: 'sign-head' },
        h('p', { class: 'sign-word', text: wordOf(st) }),
        h('p', { class: 'sign-line', text: signLine(st) }),
        down ? cmd('tuntap-cli up', 'sign:up') : null,
      ),
      narrow.matches ? mapDown(st, now) : mapAcross(st, now),
    );
  }

  // setup is what a new installation still lacks before a packet can pass:
  // a peer, and a rule that lets the network of the tunnel pass.
  function setup(st) {
    if (st.busy || !st.role) return [];
    const f = filterOf(st);
    const hub = st.role === 'hub';
    const steps = [];
    if (!(st.peers || []).length) {
      steps.push(
        hub
          ? ['Add each client, by its public key and its address in the tunnel:', 'tuntap-cli peer add <public-key> <address>']
          : [
              'Add the hub, by its public key, its address in the tunnel, and where it is reached:',
              'tuntap-cli peer add <public-key> <address> <endpoint>',
            ],
      );
    }
    if (f.default === 'deny' && !(f.allow || []).length) {
      const net = (st.routes || [])[0] || '<network>';
      steps.push(['Let the network of the tunnel pass. Until then the filter drops every packet:', `tuntap-cli allow add ${net}`]);
    }
    return steps;
  }

  function statusNotices(st) {
    const out = [];
    if (st.error) {
      if (st.busy) out.push(notice('temp', 'The server tries again', st.error));
      else if (st.state === 'up') out.push(notice('danger', 'The server reports an error', st.error));
      else {
        out.push(
          notice('danger', 'The adapter could not come up', [st.error, 'When that is fixed, bring it up:'], cmd('tuntap-cli up', 'notice:up')),
        );
      }
    }
    if (st.filter && !st.filter.default && !st.error) {
      out.push(notice('danger', 'The lists could not be read', 'Nothing passes until config.json can be read.'));
    }
    if (st.warning) out.push(notice('temp', st.state === 'up' ? 'Up, with a warning' : 'Warning', st.warning));
    const steps = setup(st);
    if (steps.length) {
      out.push(
        notice(
          'info',
          steps.length === 1 ? 'One step is left' : `${steps.length === 2 ? 'Two' : steps.length} steps are left`,
          'Run these in a command prompt that runs as administrator.',
          h(
            'ol',
            { class: 'steps' },
            steps.map(([text, command]) => h('li', null, h('p', { text }), cmd(command, `step:${command}`))),
          ),
        ),
      );
    }
    return out;
  }

  function renderDrops(st, now) {
    const host = $('#status-drops');
    const all = (S.conns || []).filter((c) => c.verdict === 'deny');
    if (!all.length) {
      swap(
        host,
        h('p', {
          class: 'quiet',
          text:
            st.state === 'up'
              ? 'Nothing was dropped in the last 10 minutes.'
              : 'Nothing yet. The table starts empty when the adapter comes up.',
        }),
      );
      return;
    }
    const f = filterOf(st);
    const list = h(
      'ul',
      { class: 'drops' },
      all.slice(0, 5).map((c) => {
        const far = farEnd(c);
        const addr = readAddress(far.address);
        const j = addr.error ? null : judge(addr, f);
        const what = `${protocolOf(c)}${c.dst_port ? ` to port ${c.dst_port}` : ''}, ${c.direction === 'out' ? 'going out' : 'coming in'}`;
        return h(
          'li',
          { class: 'drop' },
          glyph('drop'),
          h('span', { class: 'drop-addr', text: far.address }),
          h('span', { class: 'drop-what', text: what }),
          h('span', { class: 'drop-when', text: ago(c.last_seen, now) }),
          j ? h('span', { class: 'drop-why', text: reason(j) }) : null,
        );
      }),
    );
    const more = h('a', {
      class: 'more',
      href: '#connections/dropped',
      'data-key': 'drops:all',
      text: all.length > 5 ? `All ${all.length} dropped connections` : 'Open the connection table',
    });
    swap(host, list, more);
  }

  function renderMachine(st) {
    const quiet = (text) => h('span', { class: 'quiet', text });
    const role = { hub: 'Hub', client: 'Client' }[st.role] || 'Not known: config.json could not be read';
    let port = quiet('None while the adapter is down');
    if (st.udp_port) port = st.role === 'hub' ? String(st.udp_port) : [String(st.udp_port), quiet(', chosen by the system')];
    const rows = [
      ['Address', st.address || quiet('None')],
      ['Routes', (st.routes || []).length ? st.routes.join(', ') : quiet('None')],
      ['Adapter', [st.adapter || 'tuntap', st.mtu ? `, MTU ${st.mtu}` : '']],
      ['Role', role],
      ['UDP port', port],
      [
        'Public key',
        st.public_key
          ? keyBox(st.public_key, 'machine-key', 'Copy the public key of this machine')
          : quiet('Not known: the private key could not be read'),
      ],
      ['Version', st.version || quiet('Not known')],
    ];
    swap(
      $('#status-machine'),
      h('dl', { class: 'facts' }, rows.map(([term, value]) => [h('dt', { text: term }), h('dd', null, value)])),
    );
  }

  function renderStatus() {
    const st = S.status;
    const now = Date.now();
    swap($('#sign'), buildSign(st, now));
    swap($('#status-notices'), statusNotices(st));
    renderDrops(st, now);
    renderMachine(st);
  }

  // ------------------------------------------------------------------
  // Peers
  // ------------------------------------------------------------------

  function renderPeers() {
    const st = S.status;
    const now = Date.now();
    const peers = st.peers || [];
    const hub = st.role === 'hub';
    let lede = 'The role of this machine is not known: config.json could not be read.';
    if (hub) {
      lede = st.udp_port
        ? `This machine is the hub. Each client reaches it on UDP port ${st.udp_port}, and the hub learns where a client is from its first packet.`
        : 'This machine is the hub. Each client reaches it on its UDP port, and the hub learns where a client is from its first packet.';
    } else if (st.role === 'client') {
      lede = 'This machine is a client. Its one peer is the hub, which it reaches at the endpoint of the hub.';
    }
    $('#peers-lede').textContent = lede;

    swap(
      $('#peers-key'),
      st.public_key
        ? h(
            'section',
            { class: 'give', 'aria-label': 'The key of this machine' },
            h(
              'h2',
              null,
              hub ? 'Each client needs this key' : 'The hub needs this key',
              h('span', {
                class: 'sub',
                text: hub
                  ? 'The public key of this hub, for tuntap-cli peer add on each client.'
                  : 'The public key of this machine, for tuntap-cli peer add on the hub.',
              }),
            ),
            keyBox(st.public_key, 'peers-key', 'Copy the public key of this machine'),
          )
        : null,
    );

    let table;
    if (!peers.length) {
      table = empty(
        hub ? 'No clients yet' : 'No hub yet',
        [
          hub
            ? 'A client becomes a peer of the hub by its public key and its address in the tunnel:'
            : 'Name the hub by its public key, its address in the tunnel, and where it is reached:',
        ],
        cmd(hub ? 'tuntap-cli peer add <public-key> <address>' : 'tuntap-cli peer add <public-key> <address> <endpoint>', 'peers:add'),
      );
    } else {
      const rows = peers.map((p) => {
        const hs = handshake(p, st, now);
        const r = S.rates.get(p.public_key);
        const moving = r && r.known && st.state === 'up' && (p.tx_bytes > 0 || p.rx_bytes > 0);
        return h(
          'tr',
          null,
          h(
            'td',
            null,
            h(
              'div',
              { class: 'cell-state' },
              glyph(hs.kind),
              h('div', null, h('span', { class: 'peer-addr', text: p.address }), hub ? null : h('span', { class: 'sub', text: 'Hub' })),
            ),
          ),
          h(
            'td',
            { 'data-label': 'Endpoint' },
            p.endpoint ? h('span', { class: 'ep', text: p.endpoint }) : h('span', { class: 'quiet', text: hub ? 'Not reached yet' : 'None' }),
          ),
          h('td', { 'data-label': 'Last handshake' }, h('span', { text: hs.text }), hs.sub ? h('span', { class: 'sub', text: hs.sub }) : null),
          h('td', { class: 'num', 'data-label': 'Sent' }, h('span', { text: size(p.tx_bytes) }), moving ? h('span', { class: 'sub', text: rate(r.tx) }) : null),
          h('td', { class: 'num', 'data-label': 'Received' }, h('span', { text: size(p.rx_bytes) }), moving ? h('span', { class: 'sub', text: rate(r.rx) }) : null),
          h(
            'td',
            { 'data-label': 'Public key' },
            h(
              'span',
              { class: 'key-short' },
              h('code', { text: shortKey(p.public_key), title: p.public_key }),
              copyButton(p.public_key, `peer:${p.public_key}:copy`, 'Copy', `Copy the public key of ${p.address}`),
            ),
          ),
        );
      });
      const head = ['Peer', 'Endpoint', 'Last handshake', 'Sent', 'Received', 'Public key'];
      table = [
        h(
          'div',
          { class: 'table-wrap' },
          h(
            'table',
            { class: 't t-stack' },
            h('thead', null, h('tr', null, head.map((t, i) => h('th', { scope: 'col', class: i === 3 || i === 4 ? 'num' : null, text: t })))),
            h('tbody', null, rows),
          ),
        ),
        peers.some((p) => !p.last_handshake) && st.state === 'up'
          ? h('p', {
              class: 'hint',
              text: 'No handshake means that no packet of that machine came through. Check the public key on both machines, the firewall rule of the hub for its UDP port, and the endpoint.',
            })
          : null,
      ];
    }
    swap($('#peers-table'), table);

    swap(
      $('#peers-cli'),
      cliBox(
        'Peers are added and taken away with the CLI, in a command prompt that runs as administrator.',
        [
          ['Add a peer', hub ? 'tuntap-cli peer add <public-key> <address>' : 'tuntap-cli peer add <public-key> <address> <endpoint>'],
          ['Take a peer away', 'tuntap-cli peer remove <public-key>'],
          ['Print the key of this machine', 'tuntap-cli key'],
        ],
      ),
    );
  }

  // ------------------------------------------------------------------
  // Lists
  // ------------------------------------------------------------------

  function ruleNote(text) {
    const r = readRule(text);
    if (!r) return '';
    if (r.len === r.bits) return 'One address';
    if (r.len === 0) return r.fam === 4 ? 'Every IPv4 address' : 'Every IPv6 address';
    if (r.fam === 4) return `${count(2 ** (32 - r.len))} addresses`;
    return `An IPv6 network of /${r.len}`;
  }

  function ruleList(kind, rules, f) {
    const allow = kind === 'allow';
    const head = h(
      'div',
      { class: 'rules-head' },
      glyph(allow ? 'pass' : 'drop'),
      h('h2', { text: allow ? 'Allow list' : 'Deny list' }),
      h('span', { class: 'rules-n', text: `${rules.length} of ${count(MAX_RULES)} rules` }),
    );
    let body;
    if (!rules.length) {
      const routes = (S.status && S.status.routes) || [];
      body = allow
        ? h(
            'div',
            { class: 'rules-empty' },
            h('p', {
              text:
                f.default === 'deny'
                  ? 'Empty. With the default deny, nothing passes until a rule is added, as the network of the tunnel:'
                  : 'Empty. With the default allow, everything passes that the deny list does not drop.',
            }),
            f.default === 'deny' ? cmd(`tuntap-cli allow add ${routes[0] || '10.10.0.0/24'}`, 'lists:first') : null,
          )
        : h('div', { class: 'rules-empty' }, h('p', { text: 'Empty. No rule drops an address.' }));
    } else {
      body = h(
        'ul',
        { class: 'rules' },
        rules.map((rule) =>
          h(
            'li',
            { class: 'rule', 'data-rule': rule },
            h('span', { class: 'rule-text', text: rule }),
            h('span', { class: 'rule-note', text: ruleNote(rule) }),
            copyButton(
              `tuntap-cli ${kind} remove ${rule}`,
              `rule:${kind}:${rule}`,
              'Copy remove command',
              `Copy the command that takes ${rule} off the ${kind} list`,
            ),
          ),
        ),
      );
    }
    return h('section', { class: 'rules-col', 'aria-label': allow ? 'Allow list' : 'Deny list' }, head, body);
  }

  function renderLadder(f) {
    const steps = [
      ['Not IP, or the header cannot be read', '', 'deny'],
      ['The address is in the deny list', plural(f.deny.length, 'rule'), 'deny'],
      ['The address is in the allow list', plural(f.allow.length, 'rule'), 'allow'],
      [
        'In neither list: the default',
        f.default ? `The default is ${f.default}. It is set in config.json.` : 'The default could not be read.',
        f.default === 'allow' ? 'allow' : 'deny',
      ],
    ];
    swap(
      $('#ladder'),
      steps.map(([cond, sub, v]) =>
        h(
          'li',
          null,
          h('span', { class: 'ladder-if' }, cond, sub ? h('span', { class: 'sub', text: sub }) : null),
          h('span', { class: 'ladder-then' }, glyph(v === 'allow' ? 'pass' : 'drop'), v === 'allow' ? 'Passes' : 'Dropped'),
        ),
      ),
    );
  }

  function renderCheck() {
    const out = $('#check-out');
    const f = filterOf(S.status);
    const text = S.check.trim();
    let found = [];
    if (!text) {
      out.replaceChildren();
    } else {
      const a = readAddress(text);
      if (a.error) {
        const why = {
          network: 'Check one address, not a network: 10.10.0.7, not 10.10.0.0/24.',
          zone: 'An address of the tunnel has no zone: leave out the part from %.',
          bad: 'That is not an address. Write one as 10.10.0.7 or fd00::7.',
        }[a.error];
        swap(out, h('p', { class: 'quiet', text: why || '' }));
      } else {
        const j = judge(a, f);
        found = [j.rule, j.alsoAllow].filter(Boolean);
        const fix = fixFor(a.show, j, f);
        swap(
          out,
          h(
            'div',
            { class: 'verdict' },
            glyph(j.verdict === 'allow' ? 'pass' : 'drop'),
            h(
              'div',
              null,
              h('p', { class: 'verdict-word', text: j.verdict === 'allow' ? `${a.show} passes` : `${a.show} is dropped` }),
              a.mapped ? h('p', { class: 'quiet', text: `${text} is read as ${a.show}, as the filter reads a packet.` }) : null,
              h('p', { text: explain(a.show, j) }),
              fix ? [h('p', { class: 'quiet', text: fix.say }), fix.cmds.map((c) => h('div', null, cmd(c, `check:${c}`)))] : null,
            ),
          ),
        );
      }
    }
    for (const li of $$('.rule', $('#lists-cols'))) li.classList.toggle('is-found', found.includes(li.dataset.rule));
  }

  function renderLists() {
    const st = S.status;
    const f = filterOf(st);
    swap(
      $('#lists-notices'),
      !f.default
        ? notice('danger', 'The lists could not be read', ['Nothing passes until config.json can be read.', st.error || ''])
        : null,
    );
    renderLadder(f);
    swap($('#lists-cols'), ruleList('allow', f.allow || [], f), ruleList('deny', f.deny || [], f));
    renderCheck();
    swap(
      $('#lists-cli'),
      cliBox(
        'The lists change only with the CLI, in a command prompt that runs as administrator. A change applies at once, and is saved in config.json.',
        [
          ['Let an address or a network pass', 'tuntap-cli allow add <rule>'],
          ['Drop an address or a network', 'tuntap-cli deny add <rule>'],
          ['Take a rule off the allow list', 'tuntap-cli allow remove <rule>'],
          ['Take a rule off the deny list', 'tuntap-cli deny remove <rule>'],
        ],
        'A rule is an address, as 10.10.0.1, or a network, as 10.10.0.0/24. The default is changed by hand in config.json, and applies at the next tuntap-cli up.',
      ),
    );
  }

  // ------------------------------------------------------------------
  // Connections
  // ------------------------------------------------------------------

  function connKey(c) {
    return [c.verdict, c.direction, c.protocol, c.src, c.src_port || '', c.dst, c.dst_port || '', c.icmp || '', c.fragment ? 'f' : ''].join('|');
  }

  function found(c, words) {
    if (!words.length) return true;
    const hay = [
      hostPort(c.src, c.src_port),
      hostPort(c.dst, c.dst_port),
      protocolOf(c),
      c.verdict === 'allow' ? 'passed' : 'dropped',
      c.direction,
    ]
      .join(' ')
      .toLowerCase();
    return words.every((w) => hay.includes(w));
  }

  function connDetail(c, f) {
    const far = farEnd(c);
    const a = readAddress(far.address);
    const parts = [
      h('p', {
        class: 'detail-say',
        text: `The filter matched ${far.address}, the address at the other end. ${c.verdict === 'allow' ? 'Its packets passed.' : 'Its packets were dropped.'}`,
      }),
    ];
    if (!a.error) {
      const j = judge(a, f);
      const now =
        j.verdict === c.verdict
          ? `With the lists as they are now: ${explain(a.show, j)}`
          : `The lists changed since: ${explain(a.show, j)} It ${j.verdict === 'allow' ? 'passes' : 'is dropped'} now.`;
      parts.push(h('p', { class: 'detail-say', text: now }));
      const note = c.verdict === 'deny' ? usual(a) : '';
      if (note) parts.push(h('p', { class: 'detail-say', text: note }));
      const fix = fixFor(a.show, j, f);
      if (fix) {
        parts.push(h('p', { class: 'detail-say quiet', text: fix.say }));
        for (const c2 of fix.cmds) parts.push(h('div', null, cmd(c2, `fix:${c2}`)));
      }
    }
    return parts;
  }

  function renderConns() {
    const st = S.status;
    const data = (C.paused ? C.frozen : S.conns) || [];
    const f = filterOf(st);
    const words = C.find.toLowerCase().split(/\s+/).filter(Boolean);

    let pass = 0;
    for (const c of data) if (c.verdict === 'allow') pass += 1;
    $('#n-all').textContent = String(data.length);
    $('#n-allow').textContent = String(pass);
    $('#n-deny').textContent = String(data.length - pass);
    for (const b of $$('[data-verdict]')) b.setAttribute('aria-pressed', String(b.dataset.verdict === C.verdict));
    for (const b of $$('[data-dir]')) b.setAttribute('aria-pressed', String(b.dataset.dir === C.dir));
    const pause = $('#conns-pause');
    pause.setAttribute('aria-pressed', String(C.paused));
    pause.textContent = C.paused ? 'Resume' : 'Pause';
    const note = $('#conns-paused');
    note.hidden = !C.paused;
    note.textContent = C.paused ? `Paused at ${clock(C.pausedAt)}. Packets that came after are not shown.` : '';

    const shown = data.filter(
      (c) =>
        (C.verdict === 'all' || c.verdict === C.verdict) &&
        (C.dir === 'all' || c.direction === C.dir) &&
        found(c, words),
    );
    const page = shown.slice(0, C.limit);
    const keys = page.map(connKey);
    const copiedNow = Date.now() < S.copied.until ? S.copied.key : '';
    const sig = JSON.stringify([
      C.verdict,
      C.dir,
      C.find,
      C.limit,
      Array.from(C.open),
      copiedNow,
      f,
      shown.length,
      page.map((c) => [c.packets, c.bytes, c.last_seen]),
      keys,
      st.state,
    ]);
    if (sig === C.sig) return;
    C.sig = sig;

    const host = $('#conns-table');
    const before = C.seen;
    C.seen = new Set(data.map(connKey));

    if (!data.length) {
      swap(
        host,
        st.state === 'up'
          ? empty('No packets yet', ['Nothing has passed or been dropped since the adapter came up.'])
          : empty('The adapter is down', ['The table starts empty each time the adapter comes up.']),
      );
      return;
    }
    if (!shown.length) {
      swap(
        host,
        empty(
          'Nothing matches',
          [`None of the ${data.length} entries matches what is chosen above.`],
          h(
            'button',
            {
              type: 'button',
              class: 'btn',
              'data-key': 'conns:clear',
              on: {
                click: () => {
                  C.verdict = 'all';
                  C.dir = 'all';
                  C.find = '';
                  $('#conns-find').value = '';
                  render();
                },
              },
            },
            'Show all entries',
          ),
        ),
      );
      return;
    }

    const rows = [];
    page.forEach((c, i) => {
      const key = keys[i];
      const pass = c.verdict === 'allow';
      const open = C.open.has(key);
      const id = `conn-${i}`;
      const out = c.direction === 'out';
      rows.push(
        h(
          'tr',
          { class: before && !before.has(key) ? 'is-new' : null },
          h(
            'td',
            null,
            h(
              'button',
              {
                type: 'button',
                class: 'why',
                'aria-expanded': String(open),
                'aria-controls': open ? id : null,
                'data-key': `conn:${key}`,
                on: {
                  click: () => {
                    if (C.open.has(key)) C.open.delete(key);
                    else C.open.add(key);
                    render();
                  },
                },
              },
              glyph(pass ? 'pass' : 'drop', c.direction),
              pass ? 'Passed' : 'Dropped',
            ),
          ),
          h('td', { class: 'way', 'data-label': 'Way' }, h('span', { text: out ? 'Out' : 'In' })),
          h('td', { 'data-label': 'Protocol' }, h('span', { text: protocolOf(c) })),
          h('td', { 'data-label': 'From' }, h('span', { class: out ? 'ep' : 'ep ep-far', text: hostPort(c.src, c.src_port) })),
          h('td', { 'data-label': 'To' }, h('span', { class: out ? 'ep ep-far' : 'ep', text: hostPort(c.dst, c.dst_port) })),
          h('td', { class: 'num', 'data-label': 'First seen' }, h('span', { title: c.first_seen, text: when(c.first_seen) })),
          h('td', { class: 'num', 'data-label': 'Last seen' }, h('span', { title: c.last_seen, text: when(c.last_seen) })),
          h('td', { class: 'num', 'data-label': 'Packets' }, h('span', { text: count(c.packets) })),
          h('td', { class: 'num', 'data-label': 'Bytes' }, h('span', { text: size(c.bytes) })),
        ),
      );
      if (open) rows.push(h('tr', { class: 'detail', id }, h('td', { colspan: '9' }, connDetail(c, f))));
    });

    const head = ['Verdict', 'Way', 'Protocol', 'From', 'To', 'First seen', 'Last seen', 'Packets', 'Bytes'];
    swap(
      host,
      h(
        'div',
        { class: 'table-wrap' },
        h(
          'table',
          { class: 't t-stack' },
          h('caption', {
            text: 'The address in bold is the one the filter matched: the other end. Open a verdict to see why, with the lists as they are now.',
          }),
          h('thead', null, h('tr', null, head.map((t, i) => h('th', { scope: 'col', class: i >= 5 ? 'num' : null, text: t })))),
          h('tbody', null, rows),
        ),
      ),
      shown.length > page.length
        ? h(
            'button',
            {
              type: 'button',
              class: 'btn show-more',
              'data-key': 'conns:more',
              on: {
                click: () => {
                  C.limit += ROWS;
                  render();
                },
              },
            },
            `Show ${Math.min(ROWS, shown.length - page.length)} more of ${shown.length}`,
          )
        : null,
    );
  }

  // ------------------------------------------------------------------
  // CX programs
  // ------------------------------------------------------------------

  function endedHow(i) {
    if (!i.exit) return 'Ended';
    return i.exit.signal ? `Ended by the signal ${i.exit.signal}` : `Ended with code ${i.exit.code}`;
  }

  function restarts(i) {
    if (!i.restarts) return '';
    return `Started again ${i.restarts === 1 ? 'once' : `${i.restarts} times`} after it ended by itself.`;
  }

  function cxWords(i, kind, now) {
    switch (kind) {
      case 'running':
        return { title: 'Running', line: `Process ${i.pid}, started ${ago(i.started_at, now)}.` };
      case 'stopping':
        return { title: 'Stopping', line: `Process ${i.pid} was asked to end, and is ended after 5 seconds.` };
      case 'waiting':
        return {
          title: `Starting again ${until(i.restart_at, now)}`,
          line: [`${endedHow(i)}, ${ago(i.ended_at, now)}.`, restarts(i)].filter(Boolean).join(' '),
        };
      case 'failed':
        if (i.exit) {
          return { title: endedHow(i), line: [i.ended_at ? `${ago(i.ended_at, now)}.` : '', restarts(i)].filter(Boolean).join(' ') };
        }
        return { title: 'Could not start', line: '' };
      case 'ended':
        return { title: 'Ended', line: `With code 0, ${ago(i.ended_at, now)}.` };
      default:
        return { title: 'Stopped', line: i.ended_at ? `Since ${ago(i.ended_at, now)}.` : 'Not started since the server started.' };
    }
  }

  function cxFacts(i) {
    const facts = [
      i.run ? 'Run once' : i.autostart ? 'Starts with the server' : 'Started by hand',
      { never: 'Never restarts', 'on-failure': 'Restarts when it fails', always: 'Restarts whenever it ends' }[i.restart] ||
        `Restart: ${printable(i.restart)}`,
      `Up to ${memory(i.memory)} of memory`,
    ];
    if (i.enable && i.enable.length) facts.push(`May use the libraries ${joinWords(i.enable.map(printable))}`);
    return `${facts.join('. ')}.`;
  }

  async function cxDo(name, action) {
    if (X.busy.has(name)) return;
    X.busy.set(name, action);
    X.err.delete(name);
    render();
    try {
      const st = await post(`/v1/cx/${encodeURIComponent(name)}/${action}`);
      if (st && st.name) S.cx = (S.cx || []).map((i) => (i.name === st.name ? st : i));
      if (st && st.name) say(`${name}: ${cxWords(st, cxKind(st), Date.now()).title}.`);
    } catch (err) {
      const msg = `Could not ${action} ${name}: ${err.message}`;
      X.err.set(name, msg);
      say(msg);
    } finally {
      X.busy.delete(name);
      render();
      refreshSoon();
    }
  }

  // cxActions are the buttons of an instance. A stop of an instance that
  // waits to start again only takes the restart away, and says so.
  function cxActions(i, kind) {
    const busy = X.busy.get(i.name);
    const button = (action, label, going, cls) =>
      h(
        'button',
        {
          type: 'button',
          class: `btn${cls ? ` ${cls}` : ''}`,
          'data-key': `cx:${i.name}:${action}`,
          'aria-disabled': busy || kind === 'stopping' ? 'true' : null,
          on: {
            click: () => {
              if (!X.busy.has(i.name) && kind !== 'stopping') cxDo(i.name, action);
            },
          },
        },
        busy === action ? going : label,
      );
    const out = [];
    if (kind === 'running') out.push(button('stop', 'Stop', 'Stopping…'), button('restart', 'Restart', 'Restarting…'));
    else if (kind === 'stopping') out.push(button('stop', 'Stopping…', 'Stopping…'));
    else if (kind === 'waiting') {
      out.push(button('start', 'Start now', 'Starting…', 'btn-go'), button('stop', 'Cancel restart', 'Cancelling…'));
    } else out.push(button('start', 'Start', 'Starting…', 'btn-go'));
    const open = X.logs.has(i.name);
    out.push(
      h(
        'button',
        {
          type: 'button',
          class: 'btn',
          'aria-expanded': String(open),
          'aria-controls': open ? `log-${i.name}` : null,
          'data-key': `cx:${i.name}:log`,
          on: { click: () => toggleLog(i.name) },
        },
        open ? 'Hide log' : 'Show log',
      ),
    );
    return out;
  }

  function cxSay(kind, text) {
    return h('p', { class: 'cx-say' }, glyph(kind), h('span', { class: 'cx-say-text', text: printable(text) }));
  }

  function cxMain(i, now) {
    const kind = cxKind(i);
    const g = { running: 'pass', stopping: 'temp', waiting: 'temp', failed: 'danger', ended: 'done', stopped: 'off' }[kind];
    const words = cxWords(i, kind, now);
    const err = X.err.get(i.name);
    return [
      glyph(g),
      h('div', null, h('h2', { class: 'cx-name', text: i.name }), i.run ? h('span', { class: 'cx-tag', text: 'cx run' }) : null),
      h(
        'div',
        null,
        h('p', { class: 'cx-state', text: words.title }),
        words.line ? h('p', { class: 'cx-when', text: words.line }) : null,
        h('p', { class: 'cx-prog', text: printable([i.file, ...(i.args || [])].map(arg).join(' ')) }),
        h('p', { class: 'cx-facts', text: cxFacts(i) }),
        i.error ? cxSay('danger', i.error) : null,
        i.warning ? cxSay('temp', i.warning) : null,
        err ? cxSay('danger', err) : null,
      ),
      h('div', { class: 'cx-actions' }, cxActions(i, kind)),
    ];
  }

  function toggleLog(name) {
    if (X.logs.has(name)) X.logs.delete(name);
    else {
      X.logs.set(name, { lines: 50, follow: true, text: null, error: '', at: 0, pending: false });
      fetchLog(name);
    }
    render();
  }

  async function fetchLog(name) {
    const log = X.logs.get(name);
    if (!log || log.pending) return;
    log.pending = true;
    try {
      const lines = await get(`/v1/cx/${encodeURIComponent(name)}/logs?lines=${log.lines}`);
      log.text = (Array.isArray(lines) ? lines : []).map(printable).join('\n');
      log.error = '';
      log.at = Date.now();
    } catch (err) {
      log.error = `The log could not be read: ${err.message}`;
    }
    log.pending = false;
    if (S.route === 'cx') render();
  }

  // makeLog makes the log panel of an instance. The number of lines is a
  // row of buttons and not a select: WebKit gives a select an inline style
  // of its own, which the Content-Security-Policy reports.
  function makeLog(name, log) {
    const counts = [50, 200, 1000];
    const sizes = counts.map((n) =>
      h(
        'button',
        {
          type: 'button',
          'aria-pressed': String(n === log.lines),
          on: {
            click: () => {
              log.lines = n;
              sizes.forEach((b, k) => b.setAttribute('aria-pressed', String(counts[k] === n)));
              fetchLog(name);
            },
          },
        },
        count(n),
      ),
    );
    const lines = h(
      'span',
      { class: 'log-lines' },
      h('span', { id: `log-${name}-n`, text: 'Show the last' }),
      h('span', { class: 'seg', role: 'group', 'aria-labelledby': `log-${name}-n` }, sizes),
      'lines',
    );
    const follow = h('input', {
      type: 'checkbox',
      checked: log.follow,
      on: {
        change: (e) => {
          log.follow = e.target.checked;
          if (log.follow) fetchLog(name);
          render();
        },
      },
    });
    const note = h('span', { class: 'log-note' });
    const body = h('pre', { class: 'log-body', tabindex: '0', 'aria-label': `What ${name} printed` });
    const root = h(
      'section',
      { class: 'log', id: `log-${name}`, 'aria-label': `Log of ${name}` },
      h(
        'div',
        { class: 'log-bar' },
        h('h3', { class: 'log-title', text: `What ${name} printed` }),
        lines,
        h('label', null, follow, 'Follow'),
        note,
      ),
      body,
    );
    return { root, body, note, started: false };
  }

  function updateLog(view, log) {
    if (log.error) view.note.textContent = log.error;
    else if (log.at) view.note.textContent = log.follow ? `Read at ${clock(log.at)}, and every 2 seconds` : `Read at ${clock(log.at)}`;
    if (selecting(view.body)) return;
    const text = log.text === null ? 'Reading the log…' : log.text || 'Nothing printed yet.';
    if (view.body.textContent === text) return;
    const b = view.body;
    const atEnd = b.scrollHeight - b.scrollTop - b.clientHeight < 24;
    b.textContent = text;
    if (log.follow && (atEnd || !view.started)) b.scrollTop = b.scrollHeight;
    view.started = log.text !== null;
  }

  function renderCX() {
    const host = $('#cx-list');
    const list = S.cx || [];
    const now = Date.now();
    if (!list.length) {
      X.rows.clear();
      swap(
        host,
        empty(
          'No CX programs',
          ['Put a .cx file in C:\\Program Files\\tuntap\\cx, which only administrators can write, and register it:'],
          cmd('tuntap-cli cx add <name> <file.cx>', 'cx:add'),
        ),
      );
    } else {
      for (const el of Array.from(host.children)) if (!el.classList.contains('cx')) el.remove();
      const names = new Set(list.map((i) => i.name));
      for (const [name, row] of Array.from(X.rows)) {
        if (names.has(name)) continue;
        row.root.remove();
        X.rows.delete(name);
        X.logs.delete(name);
      }
      list.forEach((inst, at) => {
        let row = X.rows.get(inst.name);
        if (!row) {
          row = { root: h('article', { class: 'cx', 'aria-label': inst.name }), main: h('div', { class: 'cx-main' }), log: null };
          row.root.append(row.main);
          X.rows.set(inst.name, row);
        }
        if (host.children[at] !== row.root) host.insertBefore(row.root, host.children[at] || null);
        if (!selecting(row.main)) swap(row.main, cxMain(inst, now));
        const log = X.logs.get(inst.name);
        if (!log && row.log) {
          row.log.root.remove();
          row.log = null;
        }
        if (log) {
          if (!row.log) {
            row.log = makeLog(inst.name, log);
            row.root.append(row.log.root);
          }
          updateLog(row.log, log);
        }
      });
    }
    swap(
      $('#cx-cli'),
      cliBox(
        'Programs are registered, taken away and run once with the CLI, in a command prompt that runs as administrator. A .cx file must be in C:\\Program Files\\tuntap\\cx.',
        [
          ['Register a program', 'tuntap-cli cx add <name> <file.cx>'],
          ['Run a program once', 'tuntap-cli cx run <file.cx>'],
          ['Take a program away', 'tuntap-cli cx remove <name>'],
        ],
      ),
    );
  }

  // ------------------------------------------------------------------
  // Drawing, reading, and the way between the pages
  // ------------------------------------------------------------------

  function render() {
    renderTop();
    renderOutage();
    if (blocked()) return;
    const view = $(`#view-${S.route}`);
    if (view && S.route !== 'cx' && selecting(view)) return;
    switch (S.route) {
      case 'peers':
        renderPeers();
        break;
      case 'lists':
        renderLists();
        break;
      case 'connections':
        renderConns();
        break;
      case 'cx':
        renderCX();
        break;
      default:
        renderStatus();
    }
  }

  let timer = 0;
  let reading = false;

  async function refresh() {
    if (reading) return;
    reading = true;
    window.clearTimeout(timer);
    try {
      const conns = !(S.route === 'connections' && C.paused);
      const [st, table, cx] = await Promise.all([
        get('/v1/status'),
        conns ? get('/v1/conns') : Promise.resolve(null),
        get('/v1/cx'),
      ]);
      const now = Date.now();
      noteRates(st, now);
      S.status = st;
      if (table) S.conns = Array.isArray(table) ? table : [];
      S.cx = Array.isArray(cx) ? cx : [];
      S.contact = { ok: true, at: now, error: null };
      if (S.route === 'cx') for (const [name, log] of X.logs) if (log.follow) fetchLog(name);
    } catch (err) {
      S.contact = { ok: false, at: S.contact.at, error: err };
    }
    reading = false;
    render();
    if (!document.hidden) timer = window.setTimeout(refresh, POLL_MS);
  }

  function refreshSoon() {
    window.clearTimeout(timer);
    timer = window.setTimeout(refresh, 250);
  }

  function route() {
    const raw = decodeURIComponent(location.hash.replace(/^#/, ''));
    const [name, sub] = raw.split('/');
    const next = ROUTES.includes(name) ? name : 'status';
    if (next === 'connections' && sub === 'dropped') {
      C.verdict = 'deny';
      C.dir = 'all';
      C.limit = ROWS;
      history.replaceState(null, '', '#connections');
    }
    S.route = next;
    for (const a of $$('.tabs a')) {
      if (a.dataset.route === next) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    C.sig = '';
    render();
  }

  function wire() {
    for (const b of $$('[data-verdict]')) {
      b.addEventListener('click', () => {
        C.verdict = b.dataset.verdict;
        C.limit = ROWS;
        render();
      });
    }
    for (const b of $$('[data-dir]')) {
      b.addEventListener('click', () => {
        C.dir = b.dataset.dir;
        C.limit = ROWS;
        render();
      });
    }
    $('#conns-find').addEventListener('input', (e) => {
      C.find = e.target.value;
      C.limit = ROWS;
      render();
    });
    $('#conns-pause').addEventListener('click', () => {
      C.paused = !C.paused;
      if (C.paused) {
        C.frozen = S.conns;
        C.pausedAt = Date.now();
      } else {
        C.frozen = null;
        refreshSoon();
      }
      say(C.paused ? 'The connection table is paused.' : 'The connection table follows again.');
      render();
    });
    $('#check').addEventListener('submit', (e) => e.preventDefault());
    $('#check-input').addEventListener('input', (e) => {
      S.check = e.target.value;
      renderCheck();
    });
    window.addEventListener('hashchange', () => {
      route();
      $('#main').focus({ preventScroll: true });
      window.scrollTo(0, 0);
    });
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) window.clearTimeout(timer);
      else refresh();
    });
    narrow.addEventListener('change', render);
  }

  function start() {
    wire();
    route();
    refresh();
  }

  // The design preview: opened as a file, or with ?demo in the address, the
  // page reads sample data from mock.js in place of the server. tuntap-gui
  // does not embed mock.js.
  function boot() {
    const params = new URLSearchParams(location.search);
    if (location.protocol !== 'file:' && !params.has('demo')) {
      start();
      return;
    }
    const script = document.createElement('script');
    script.src = 'mock.js';
    script.onload = () => {
      api = window.TuntapMock.api(params.get('demo'));
      window.TuntapMock.bar(params.get('demo'));
      start();
    };
    script.onerror = () => start();
    document.head.append(script);
  }

  boot();
})();
