// The small tuntap window, as the program shows it.
//
// TT.mount(container, options) draws one window into container and makes
// it work against the service, through live: what the program gives the
// page (main.js). The forms of it are those of the design of the window
// (new-app-ui), which shows the same window against sample data.
//
// Options: live (main.js), world (the world as the service says it is
// now), theme ("light" or "dark"), platform ("win", "mac", "linux" or "android"), and
// onRender, called after every drawing with the app.
//
// The app of Android shows this page too (platform "android"). What a phone
// has not is left out there: the command line, the service, the shortcuts,
// and programs of one's own. What is its own is under "The phone", below.
//
// Nothing here reaches the service by itself. Every change is a command
// of the CLI, asked through live.run, and the world is what the service
// says after it.
'use strict';

(function () {
  const SEC = 1000;
  const MIN = 60 * SEC;
  const HOUR = 60 * MIN;
  const MiB = 1048576;

  // ---------- Small helpers ----------

  const esc = (s) =>
    String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

  const plural = (n, one, many) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

  function bytes(n) {
    if (n < 1000) return `${n} B`;
    const u = ['kB', 'MB', 'GB', 'TB'];
    let v = n;
    let i = -1;
    do {
      v /= 1000;
      i += 1;
    } while (v >= 1000 && i < u.length - 1);
    return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
  }

  function dur(ms) {
    const s = Math.max(0, Math.round(ms / SEC));
    if (s < 60) return `${s} s`;
    const m = Math.floor(s / 60);
    if (m < 60) return `${m} min`;
    const h = Math.floor(m / 60);
    if (h < 24) return m % 60 ? `${h} h ${m % 60} min` : `${h} h`;
    const d = Math.floor(h / 24);
    return d === 1 ? '1 day' : `${d} days`;
  }

  // An element whose text is a time that moves: data-ago holds the time,
  // data-fmt how it reads. The ticker updates them in place.
  const AGO = {
    ago: (t) => `${dur(Date.now() - t)} ago`,
    for: (t) => dur(Date.now() - t),
    in: (t) => (t > Date.now() ? `in ${dur(t - Date.now())}` : 'now'),
  };
  const ago = (t, fmt = 'ago') => `<span data-ago="${esc(t)}" data-fmt="${esc(fmt)}">${esc(AGO[fmt](t))}</span>`;

  const shellArg = (a) => (a === '' || /[\s"'$`\\]/.test(a) ? JSON.stringify(a) : a);
  const splitArgs = (s) => (String(s).match(/"[^"]*"|\S+/g) || []).map((a) => a.replace(/^"|"$/g, ''));

  function memText(b) {
    if (b >= 1024 * MiB && b % (1024 * MiB) === 0) return `${b / (1024 * MiB)}GiB`;
    return `${Math.round(b / MiB)}MiB`;
  }

  // ---------- Addresses and rules ----------

  function parseIP(s) {
    s = String(s).trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
      const p = s.split('.').map(Number);
      if (p.some((x) => x > 255)) return null;
      return { v: 4, n: p.reduce((a, x) => (a << 8n) | BigInt(x), 0n), len: 32 };
    }
    if (s.includes(':') && /^[0-9a-fA-F:]+$/.test(s)) {
      const halves = s.split('::');
      if (halves.length > 2) return null;
      const head = halves[0] ? halves[0].split(':') : [];
      const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
      let groups = head;
      if (halves.length === 2) {
        const fill = 8 - head.length - tail.length;
        if (fill < 1) return null;
        groups = [...head, ...Array(fill).fill('0'), ...tail];
      }
      if (groups.length !== 8 || groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) return null;
      return { v: 6, n: groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n), len: 128 };
    }
    return null;
  }

  function fmtIP(v, n) {
    if (v === 4) return [24n, 16n, 8n, 0n].map((b) => String((n >> b) & 255n)).join('.');
    const g = [];
    for (let i = 7; i >= 0; i--) g.push(((n >> BigInt(i * 16)) & 0xffffn).toString(16));
    let best = -1;
    let bestLen = 1;
    for (let i = 0; i < 8; i++) {
      let j = i;
      while (j < 8 && g[j] === '0') j++;
      if (j - i > bestLen) {
        best = i;
        bestLen = j - i;
      }
    }
    if (best < 0) return g.join(':');
    return `${g.slice(0, best).join(':')}::${g.slice(best + bestLen).join(':')}`;
  }

  // parseRule reads what an administrator types for a list: an address or
  // a network. It says what is wrong as the server does.
  function parseRule(text) {
    const t = String(text).trim();
    if (!t) return { empty: true };
    const [a, bitsText, extra] = t.split('/');
    const ip = parseIP(a);
    if (!ip || extra !== undefined) return { err: `${t} is not an address or a network.` };
    let bits = ip.len;
    if (bitsText !== undefined) {
      if (!/^\d{1,3}$/.test(bitsText) || Number(bitsText) > ip.len) return { err: `/${bitsText} is not a prefix length for this address.` };
      bits = Number(bitsText);
    }
    const all = (1n << BigInt(ip.len)) - 1n;
    const host = (1n << BigInt(ip.len - bits)) - 1n;
    const net = ip.n & (all ^ host);
    const rule = `${fmtIP(ip.v, net)}/${bits}`;
    if (net !== ip.n) return { err: `${t} has bits after the network; write it as ${rule}.`, fix: rule };
    let size;
    if (bits === ip.len) size = 'One address.';
    else if (ip.v === 4) size = `${plural(2 ** (32 - bits), 'address', 'addresses')}, ${fmtIP(4, net)} to ${fmtIP(4, net | host)}.`;
    else size = `A network of /${bits}.`;
    return { ok: true, rule, v: ip.v, n: net, bits, len: ip.len, size };
  }

  function contains(ruleText, ipText) {
    // A rule may say a protocol and a port after the network
    // (M-Fixing, part 2). The check of an address is of the address
    // alone, so it reads the network, the first word of the rule.
    const r = parseRule(String(ruleText).trim().split(/\s+/)[0]);
    const ip = parseIP(ipText);
    if (!r.ok || !ip || ip.v !== r.v) return false;
    const shift = BigInt(r.len - r.bits);
    return ip.n >> shift === r.n >> shift;
  }

  // inside is the addresses of IPv4 that one of IPv6 may stand for, as the
  // service has them (filter.Inside): NAT64 and 6to4.
  function inside(ipText) {
    const ip = parseIP(ipText);
    if (!ip || ip.v !== 6) return [];
    const v4 = (...from) => fmtIP(4, from.reduce((a, i) => (a << 8n) | ((ip.n >> BigInt(120 - 8 * i)) & 255n), 0n));
    if (contains('64:ff9b::/96', ipText)) return [v4(12, 13, 14, 15)];
    if (contains('2002::/16', ipText)) return [v4(2, 3, 4, 5)];
    if (contains('64:ff9b:1::/48', ipText)) return [v4(6, 7, 9, 10), v4(7, 9, 10, 11), v4(9, 10, 11, 12), v4(12, 13, 14, 15)];
    return [];
  }

  // stops says whether a rule of the deny list names an address, or one that
  // it stands for.
  const stops = (rule, addr) => contains(rule, addr) || inside(addr).some((a) => contains(rule, a));

  // judge says what the filter does with an address: deny is checked
  // first, then allow, then the default.
  function judge(filter, addr) {
    const d = filter.deny.find((r) => stops(r, addr));
    if (d) return { pass: false, list: 'deny', rule: d };
    const a = filter.allow.find((r) => contains(r, addr));
    if (a) return { pass: true, list: 'allow', rule: a };
    return { pass: filter.default === 'allow', list: 'default' };
  }

  // denies is the rule of the deny list that names the other end of a
  // connection as the lists are now: its address, and the protocol and the
  // port when the rule says them. While there is one, no rule of the allow
  // list lets the connection pass.
  function denies(filter, addr, protocol, port) {
    return filter.deny.find((rule) => {
      const [, proto, ports] = String(rule).trim().split(/\s+/);
      if (!stops(rule, addr)) return false;
      if (proto && proto !== (protocol === 'icmpv6' ? 'icmp' : protocol)) return false;
      const [first, last = first] = (ports || '').split('-').map(Number);
      return !ports || (first <= port && port <= last);
    });
  }

  // ---------- The names of CX programs ----------
  //
  // The service takes a name of 1 to 32 letters in lower case, digits, "-"
  // and "_", the first a letter or a digit, that is not "run" and not a
  // name that Windows reads as a device (cxmgr.ValidName). The page says
  // the same before the command is run, and proposes only such a name.

  const NAME_MAX = 32;
  const NAME_LETTERS = /^[a-z0-9][a-z0-9_-]*$/;
  const NAME_DEVICE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/;

  // nameWrong says in what a name is wrong, and '' of a name that the
  // service takes.
  function nameWrong(name) {
    if (!name) return 'The name is missing.';
    if (name.length > NAME_MAX) return `At most ${NAME_MAX} characters.`;
    if (name === 'run') return 'The name "run" is the one that "cx run" needs for itself.';
    if (NAME_DEVICE.test(name)) return `Windows reads "${name}" as a device, and not as a folder.`;
    if (name !== name.toLowerCase()) return 'Letters in lower case only.';
    if (!NAME_LETTERS.test(name)) return 'Letters in lower case, digits, - and _ only, and a letter or a digit first.';
    return '';
  }

  // fileName is the name of a .cx file without its folders and without
  // ".cx". The service names a run after it (engine, runInstance).
  function fileName(file) {
    const text = String(file);
    const base = text.slice(text.lastIndexOf('/') + 1);
    return base.endsWith('.cx') ? base.slice(0, -3) : base;
  }

  // nameOf is the name that the form proposes for a program of this file:
  // the name of the file, in the letters that a name may have. It is ''
  // when that gives no name the service takes: then the field is empty,
  // and the administrator gives the name.
  function nameOf(file) {
    const name = fileName(file)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/^[^a-z0-9]+/, '')
      .slice(0, NAME_MAX);
    return nameWrong(name) ? '' : name;
  }

  // ---------- Marks and icons ----------

  // The marks of road signs, as in the web GUI: a blue disc with an arrow
  // for what is up, passes or runs; a red disc with a bar for what is
  // dropped; a yellow triangle for what is temporary; a white triangle
  // with a red rim for what failed; a grey ring for what is off; a blue
  // square for something to do.
  function mark(kind, size = 18) {
    const o = `<svg class="mark" width="${size}" height="${size}" viewBox="0 0 24 24" aria-hidden="true">`;
    switch (kind) {
      case 'up':
        return `${o}<circle cx="12" cy="12" r="11" fill="#0e4f8b"/><path d="M5.8 12h8" stroke="#fff" stroke-width="2.6" stroke-linecap="round"/><path d="M12.4 7.4 18.6 12l-6.2 4.6z" fill="#fff"/></svg>`;
      case 'deny':
        return `${o}<circle cx="12" cy="12" r="11" fill="#c1121c"/><rect x="5.2" y="10.1" width="13.6" height="3.8" rx=".4" fill="#fff"/></svg>`;
      case 'busy':
        return `${o}<path d="M12 2.4 22.4 20.6H1.6z" fill="#f2b500" stroke="#1e1e1e" stroke-width="1.3" stroke-linejoin="round"/></svg>`;
      case 'failed':
        return `${o}<path d="M12 3 21.6 20H2.4z" fill="#fff" stroke="#c1121c" stroke-width="2.8" stroke-linejoin="round"/><rect x="11" y="9" width="2" height="6" rx=".6" fill="#1e1e1e"/><circle cx="12" cy="17.2" r="1.15" fill="#1e1e1e"/></svg>`;
      case 'off':
        return `${o}<circle class="m-ring" cx="12" cy="12" r="9.4" fill="none" stroke-width="2.8"/></svg>`;
      case 'info':
        return `${o}<rect x="1.5" y="1.5" width="21" height="21" rx="3" fill="#0e4f8b"/><circle cx="12" cy="7.4" r="1.7" fill="#fff"/><rect x="10.5" y="10.4" width="3" height="8.2" rx=".5" fill="#fff"/></svg>`;
      case 'up-plate':
        return `${o}<circle cx="12" cy="12" r="11" fill="#fff"/><path d="M5.8 12h8" stroke="#0e4f8b" stroke-width="2.6" stroke-linecap="round"/><path d="M12.4 7.4 18.6 12l-6.2 4.6z" fill="#0e4f8b"/></svg>`;
      case 'off-plate':
        return `${o}<circle cx="12" cy="12" r="9.4" fill="none" stroke="#fff" stroke-width="2.8"/></svg>`;
      case 'busy-plate':
        return `${o}<circle cx="12" cy="12" r="9.4" fill="none" stroke="#1e1e1e" stroke-opacity=".22" stroke-width="2.8"/><path class="spin" d="M12 2.6a9.4 9.4 0 0 1 9.4 9.4" fill="none" stroke="#1e1e1e" stroke-width="2.8" stroke-linecap="round"/></svg>`;
      default:
        return '';
    }
  }

  const ICON = {
    dots: ['f', '<circle cx="3.3" cy="8" r="1.35"/><circle cx="8" cy="8" r="1.35"/><circle cx="12.7" cy="8" r="1.35"/>'],
    plus: ['s', '<path d="M8 3.2v9.6M3.2 8h9.6"/>'],
    search: ['s', '<circle cx="7" cy="7" r="4.2"/><path d="m10.2 10.2 3.4 3.4"/>'],
    pause: ['s', '<path d="M5.6 3.6v8.8M10.4 3.6v8.8"/>'],
    play: ['f', '<path d="M5 3.1v9.8a.5.5 0 0 0 .76.43l7.6-4.9a.5.5 0 0 0 0-.86l-7.6-4.9A.5.5 0 0 0 5 3.1z"/>'],
    stop: ['f', '<rect x="4" y="4" width="8" height="8" rx="1.2"/>'],
    restart: ['s', '<path d="M12.8 8.2A4.8 4.8 0 1 1 11.3 4.6"/><path d="M12.9 2.6v2.8h-2.8"/>'],
    copy: ['s', '<rect x="5.6" y="5.6" width="7.6" height="7.6" rx="1.4"/><path d="M10.4 3.4H4.2a.8.8 0 0 0-.8.8v6.2"/>'],
    close: ['s', '<path d="m4.2 4.2 7.6 7.6M11.8 4.2l-7.6 7.6"/>'],
    term: ['s', '<path d="m3.2 4.6 3.2 3.2-3.2 3.2M8.2 11.4h4.8"/>'],
    check: ['s', '<path d="m3.4 8.4 3 3 6.2-6.6"/>'],
    chev: ['s', '<path d="m6 3.6 4.2 4.4L6 12.4"/>'],
    min: ['s', '<path d="M3.5 8h9"/>'],
    pin: ['s', '<path d="M9.8 2.6 13.4 6.2 11 7.2 8.6 9.6l.4 2.6-1 1L5 10.2 2.4 12.8M5.2 5.4 4.2 6.4 6.8 9l2.2-2.2"/><path d="m6 4.6 3.2-3"/>'],
  };

  function icon(name, size = 16) {
    const [kind, body] = ICON[name];
    const paint = kind === 'f' ? 'fill="currentColor"' : 'fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"';
    return `<svg width="${size}" height="${size}" viewBox="0 0 16 16" ${paint} aria-hidden="true">${body}</svg>`;
  }

  // ---------- Drawing in place ----------

  // morph makes the children of an element those of another, and keeps every
  // element that stays what it was. A phone needs that: the keyboard belongs
  // to the field it was opened for, and letters are lost when the field is
  // another one after each of them; and a finger that scrolls or touches
  // holds on to the element under it. The field that is typed in keeps what
  // it has: the page has it from there.
  function morph(old, now) {
    let x = old.firstChild;
    let y = now.firstChild;
    while (y) {
      const nextY = y.nextSibling;
      if (!x) old.appendChild(y);
      else {
        const nextX = x.nextSibling;
        if (!sameNode(x, y)) old.replaceChild(y, x);
        else if (x.nodeType !== Node.ELEMENT_NODE) {
          if (x.data !== y.data) x.data = y.data;
        } else {
          for (const { name } of [...x.attributes]) if (!y.hasAttribute(name)) x.removeAttribute(name);
          for (const { name, value } of [...y.attributes]) if (x.getAttribute(name) !== value) x.setAttribute(name, value);
          if (x.tagName === 'INPUT') {
            if (x !== document.activeElement && x.value !== y.value) x.value = y.value;
            x.checked = y.checked;
          }
          morph(x, y);
        }
        x = nextX;
      }
      y = nextY;
    }
    while (x) {
      const nextX = x.nextSibling;
      x.remove();
      x = nextX;
    }
  }

  // sameNode says whether an element is the one of before: the same kind,
  // and the same field, tab or layer.
  function sameNode(x, y) {
    if (x.nodeType !== y.nodeType || x.nodeName !== y.nodeName) return false;
    if (x.nodeType !== Node.ELEMENT_NODE) return true;
    const of = (e) => [e.dataset.in, e.dataset.pane, (e.getAttribute('class') || '').split(' ')[0]].join();
    return of(x) === of(y);
  }

  // ---------- The commands of the CLI ----------

  const COMMANDS = [
    ['status', '', 'show the state of the adapter and the capture'],
    ['up', '', 'bring the adapter up'],
    ['down', '', 'take the adapter down'],
    ['capture', '[on|off]', 'say whether the traffic of the machine is captured, or turn that on or off'],
    ['allow list', '', 'list the rules that let traffic pass'],
    ['allow add', '<rule>', 'let the traffic to an address or a network pass'],
    ['allow remove', '<rule>', 'take a rule away'],
    ['deny list', '', 'list the rules that drop traffic'],
    ['deny add', '<rule>', 'drop the traffic to an address or a network'],
    ['deny remove', '<rule>', 'take a rule away'],
    ['conns', '', 'show what passed and what was dropped'],
    ['cx list', '', 'list the CX programs and their state'],
    ['cx files', '', 'list the .cx files that a program can run'],
    ['cx add', '[-autostart] [-restart …] [-memory …] [-enable …] [-events …] [-control …] <name> <file.cx> [args]', 'keep a CX program in config.json'],
    ['cx start', '<name>', 'start a program'],
    ['cx stop', '<name>', 'ask a program to end'],
    ['cx restart', '<name>', 'stop a program and start it again'],
    ['cx logs', '<name>', 'show the last lines a program printed'],
    ['cx run', '[-memory …] [-enable …] [-events …] [-control …] <file.cx> [args]', 'run a CX program once'],
    ['cx remove', '<name>', 'take a program out of config.json'],
    ['version', '', 'print the version'],
  ];

  // ---------- The window ----------

  function mount(container, opts = {}) {
    const app = {
      opts,
      w: opts.world,
      pending: false,
      ui: {
        tab: 'lists',
        theme: opts.theme || 'light',
        platform: opts.platform || 'win',
        pinned: !!opts.world.pinned,
        signIn: !!opts.world.sign_in,
        going: '',
        sheet: null,
        menu: null,
        pal: null,
        toast: null,
        check: '',
        traffic: { verdict: 'all', find: '', findOpen: false, paused: false },
        fresh: {},
        // On the phone: the page of the kill switch in place of the tabs.
        kill: false,
      },
    };
    const phone = () => app.ui.platform === 'android';
    const mod = () => (app.ui.platform === 'mac' ? '⌘' : 'Ctrl');
    const linux = () => app.ui.platform === 'linux';
    // On macOS and on Linux the rights are those of root.
    const unix = () => app.ui.platform === 'mac' || linux();
    // cxRights is what a CX process may do on the machine, for the notes
    // under the programs. On Windows it is not the service: it runs as
    // LOCAL SERVICE with a token of its own, of low rights, and it writes
    // only in the folder of its instance (S4-01; internal/svc,
    // cxtoken_windows.go). Where the service starts the process as itself
    // (cxproc_other.go), the note says that.
    const cxRights = () =>
      linux()
        ? 'A program does not have the rights of the CX TUNTAP service: it runs as the account tuntap-cx, and can write only in its own folder.'
        : app.ui.platform === 'mac'
        ? 'Programs run with the rights of the CX TUNTAP service.'
        : 'A program does not have the rights of the CX TUNTAP service: it runs as LOCAL SERVICE with low rights, and can write only in its own folder.';
    const keyOf = (k) => (k ? String(k) : '');

    // ----- World changes -----
    //
    // Nothing here changes the world by itself. Every change is a command
    // of the CLI, asked through the program (live.run): the same words as
    // under the forms of the sheets, and what the command answered is
    // shown. The world is what the service says after the command.

    const live = opts.live;
    const st = () => app.w.status;

    function toast(text, undo, stay) {
      app.ui.toast = { text, undo, id: Math.random() };
      app.ui.fresh.toast = true;
      const id = app.ui.toast.id;
      if (!stay) {
        setTimeout(() => {
          if (app.ui.toast && app.ui.toast.id === id) {
            app.ui.toast = null;
            render();
          }
        }, 5200);
      }
    }

    // What one copy can carry. The program takes at most COPY_MAX bytes of
    // text (bridge.go, maxCopyBytes). And a call to the program is at most
    // CALL_MAX characters long with what JSON adds: the runtime cuts a
    // longer call into pieces, and the program refuses pieces. The rest of
    // a call is the word of the run and a few names.
    const COPY_MAX = 512 * 1024;
    const CALL_MAX = 500000;
    function carried(text) {
      return new TextEncoder().encode(text).length <= COPY_MAX
        && JSON.stringify(JSON.stringify({ text })).length <= CALL_MAX;
    }

    // tail is the text, or the end of it that one copy can carry: of a
    // long log the last lines, which are the ones that are looked for. It
    // begins at a whole line when there is one.
    function tail(text) {
      if (carried(text)) return text;
      let fits = 0; // so many characters from the end are carried
      let over = text.length; // and so many are not
      while (over - fits > 1) {
        const mid = Math.floor((fits + over) / 2);
        if (carried(text.slice(text.length - mid))) fits = mid;
        else over = mid;
      }
      let end = text.slice(text.length - fits);
      const line = end.indexOf('\n');
      if (line >= 0 && line < end.length - 1) end = end.slice(line + 1);
      // not from the middle of a character that takes two places
      const first = end.charCodeAt(0);
      if (first >= 0xdc00 && first <= 0xdfff) end = end.slice(1);
      return end;
    }

    // copy asks the program to put text on the clipboard, and says so
    // when it did: the window is drawn again then, as no click does it.
    // A text that is too long for one copy is copied from where it fits,
    // and the window says that too (S5-16).
    function copy(text, what) {
      const part = tail(text);
      live.call('copy', { text: part }).then((r) => {
        if (r.error) toast(r.error, null, true);
        else if (part.length < text.length) toast(`Copied the end of ${what}: all of it is too long for one copy.`);
        else toast(`Copied ${what}.`);
        render();
      }, (err) => {
        toast(`It could not be copied: ${err && err.message ? err.message : err}`, null, true);
        render();
      });
    }

    // take makes w the world. A command that was going on ended when the
    // service is no longer busy.
    function take(w) {
      if (w.status) {
        w.status.going = app.ui.going;
        if (!w.status.busy) app.ui.going = '';
      }
      app.ui.pinned = !!w.pinned;
      app.ui.signIn = !!w.sign_in;
      // Paused: the connections stay as they were.
      if (app.ui.traffic.paused && w.status) w.conns = app.w.conns;
      app.w = w;
      render();
    }

    // ask calls the bridge, and says what went wrong. The answer is what
    // the bridge gives, or null.
    async function ask(name, args) {
      let r;
      try {
        r = await live.call(name, args || {});
      } catch (e) {
        r = { error: `The program did not answer: ${e && e.message ? e.message : e}` };
      }
      if (r && r.error) toast(r.error, null, true);
      return r;
    }

    // doing keeps a second change from starting while one goes on.
    function doing(promise) {
      if (app.pending) return Promise.resolve(false);
      app.pending = true;
      render();
      return Promise.resolve(promise).finally(() => {
        app.pending = false;
        render();
      });
    }

    // change runs a command that changes the tunnel. ok is shown when it
    // went well, and undo takes the change back. It says whether it went
    // well.
    async function change(argv, ok, undo) {
      let r;
      try {
        r = await live.run({ argv });
      } catch (e) {
        r = { code: 1, err: `The program did not answer: ${e && e.message ? e.message : e}` };
      }
      if (r.world) take(r.world);
      if (r.code !== 0) {
        const said = (r.err || r.out || '').trim();
        toast(said || 'It did not work.', null, true);
        return false;
      }
      if (ok) toast(ok, undo ? () => doing(change(undo)) : null);
      return true;
    }

    function goUp() {
      app.ui.going = 'up';
      return change(['up'], phone() ? 'CX TUNTAP is on.' : 'The adapter is up.');
    }

    function goDown() {
      app.ui.going = 'down';
      return change(['down'], phone() ? offText() : 'The adapter is down. Nothing goes through it.');
    }

    function toggleUp() {
      const s = st();
      if (!s || s.busy) return Promise.resolve(false);
      if (s.state === 'up') return goDown();
      return goUp();
    }

    // retry is "Try again" and "Read it again": the service reads
    // config.json at every status, and "up" brings the adapter up.
    function retry() {
      if (app.w.fail) return live.refresh();
      if (app.w.badconfig) return live.refresh().then(() => {
        if (app.w.badconfig) toast('config.json still has the error.', null, true);
      });
      return goUp();
    }

    function addRule(list, rule, quiet) {
      return change([list, 'add', rule], quiet ? '' : `${list === 'allow' ? 'Allowed' : 'Denied'} ${rule}. Saved in config.json.`, [list, 'remove', rule]);
    }

    function removeRule(list, rule, quiet) {
      return change([list, 'remove', rule], quiet ? '' : `Took ${rule} out of the ${list} list.`, [list, 'add', rule]);
    }

    // both says the addresses of a machine as one text: its address, and
    // its second when it has one, of the other family.
    const both = (x) => [x && x.address, x && (x.address6 || x.address4)].filter(Boolean).join(', ');

    // ----- The phone -----

    // offText says what a phone does while tuntap is off. While it is on,
    // tuntap knows whether Android blocks the rest (kill_switch); it is asked
    // before tuntap goes off.
    const offText = () =>
      st() && st().kill_switch
        ? 'CX TUNTAP is off. Android lets nothing leave until it is on again.'
        : 'CX TUNTAP is off. The phone uses the internet as before.';

    // What the programs of the app do, by their names.
    const PROGRAMS = {
      decide: 'Decides by the port alone, for every app and address',
      forward: 'Sends them elsewhere',
      events: 'Prints what happens',
      hello: 'Prints one line',
    };

    // fileOf is the file of a program, without its folder: "decide.cx".
    const fileOf = (i) => i.file.slice(i.file.lastIndexOf('/') + 1);
    const mayDecide = (i) => (i.control || []).includes('decide');

    // deciderFile is the file of the program that decides now, and '' when
    // the lists are alone.
    function deciderFile() {
      const i = st() && st().decider ? cxByName(st().decider) : null;
      return i ? fileOf(i) : '';
    }

    // byText is who decided of a connection, in the words of the phone.
    function byText(c) {
      if (c.by === 'default') return 'no program decided';
      if (c.by && c.by !== 'allow' && c.by !== 'deny') {
        const i = cxByName(c.by);
        return `decided by ${i ? fileOf(i) : c.by}`;
      }
      return `${c.by || c.verdict} list`;
    }

    const PORT = /^\d{1,5}$/;
    function forwardWrong(v) {
      const addr = v.addr.trim();
      const port = v.port.trim();
      if (addr && !parseIP(addr)) return `${addr} is not an address, as 192.0.2.7.`;
      if (port && (!PORT.test(port) || Number(port) < 1 || Number(port) > 65535)) return `${port} is not a port, from 1 to 65535.`;
      return '';
    }

    const cxByName = (name) => app.w.cx.find((i) => i.name === name);

    function cxStart(name, args = []) {
      return change(['cx', 'start', name, ...args], phone() && mayDecide(cxByName(name) || {}) ? `${name}.cx decides now.` : `Started ${name}.`);
    }

    function cxStop(name, quiet) {
      return change(['cx', 'stop', name], quiet ? '' : `Stopped ${name}.`);
    }

    function cxRestart(name) {
      return change(['cx', 'restart', name], `Restarting ${name}.`);
    }

    // cxRemove takes a program off the list. One that was run once is
    // not in config.json (S5-21), so the toast does not say it was taken
    // out of it. It is looked up before the command: after it, the world
    // no longer has the program.
    function cxRemove(name) {
      const one = cxByName(name);
      const ran = one && one.run;
      const said = ran ? `Removed ${name}. It was run once, and was never in config.json.`
        : `Removed ${name} from config.json.`;
      return change(['cx', 'remove', name], `${said} Its log and folder stay.`);
    }

    // programArgv is "cx add" or "cx run" as the CLI takes the words:
    // the flags go before the name and the file, and what comes after the
    // file is the program's own.
    function programArgv(sub, v, withName) {
      const argv = ['cx', sub];
      if (withName && v.autostart) argv.push('-autostart');
      if (withName && v.restart !== 'never') argv.push('-restart', v.restart);
      if (Number(v.memory) !== 256 * MiB) argv.push('-memory', String(Number(v.memory)));
      const libs = [v.file_ ? 'file' : '', v.net ? 'net' : ''].filter(Boolean);
      if (libs.length) argv.push('-enable', libs.join(','));
      if (withName) argv.push(v.name.trim());
      argv.push(v.file);
      return argv.concat(splitArgs(v.args));
    }

    function addProgram(v) {
      return change(programArgv('add', v, true), `Added ${v.name.trim()}. Saved in config.json.`, ['cx', 'remove', v.name.trim()]);
    }

    // runOnce runs a program once. The service names the run after its
    // file, without its folders and without ".cx": the log of that name
    // opens.
    function runOnce(v, quiet) {
      const name = fileName(v.file);
      return change(programArgv('run', v, false), quiet ? '' : `Running ${v.file} once.`).then((ok) => {
        if (ok && !quiet && cxByName(name)) openSheet('logs', name);
        return ok;
      });
    }

    // ----- Sheets, menus, palette -----

    function openSheet(type, id, v) {
      app.ui.menu = null;
      app.ui.pal = null;
      app.ui.sheet = { type, id: keyOf(id), v: Object.assign(defaults(type, id), v || {}) };
      app.ui.fresh.sheet = true;
      app.ui.focusFirst = true;
    }

    function defaults(type, id) {
      switch (type) {
        case 'addRule':
          return { list: id === 'deny' ? 'deny' : 'allow', text: '' };
        case 'addProgram': {
          // The first file that no program has yet. With no file in the
          // folder the form has none, and nothing can be added from it.
          const file = app.w.folder.find((f) => !app.w.cx.some((i) => i.file === f)) || app.w.folder[0] || '';
          return { file, name: nameOf(file), named: false, args: '', restart: 'on-failure', memory: String(256 * MiB), file_: false, net: false, autostart: true };
        }
        case 'run':
          return { file: app.w.folder[0] || '', args: '', memory: String(256 * MiB), file_: false, net: false };
        case 'logs':
          return { follow: true };
        case 'forward': {
          const [addr = '', port = ''] = (cxByName('forward') || { args: [] }).args;
          return { addr, port };
        }
        default:
          return {};
      }
    }

    function openMenu(type, id) {
      const same = app.ui.menu && app.ui.menu.type === type && app.ui.menu.id === keyOf(id);
      app.ui.menu = same ? null : { type, id: keyOf(id) };
      app.ui.fresh.menu = !same;
      app.ui.focusMenu = !same;
    }

    function openPal(q) {
      if (!app.ui.pal) {
        app.ui.pal = { q: q || '', sel: 0, out: [] };
        app.ui.fresh.pal = true;
      }
      app.ui.menu = null;
      app.ui.sheet = null;
      app.ui.focusCmd = true;
    }

    function closeTop() {
      const ui = app.ui;
      if (ui.menu) {
        const m = ui.menu;
        ui.menu = null;
        ui.refocus = `[data-act="menu"][data-arg="${m.type}"][data-id="${cssEsc(m.id)}"]`;
        return true;
      }
      if (ui.pal) {
        // The focus leaves the command line, or it would open again.
        ui.pal = null;
        ui.refocus = app.w.fail || app.w.badconfig ? '.plate button' : '.tab[aria-selected="true"]';
        return true;
      }
      if (ui.sheet) {
        ui.sheet = null;
        return true;
      }
      if (ui.kill) {
        ui.kill = false;
        return true;
      }
      return false;
    }

    const cssEsc = (s) => (window.CSS && CSS.escape ? CSS.escape(s) : s);

    // ----- Rendering -----

    function html() {
      const w = app.w;
      const ui = app.ui;
      const attrs = [
        `data-theme="${ui.theme}"`,
        `data-platform="${ui.platform}"`,
        ui.pinned ? 'data-pinned' : '',
        ui.pal ? 'data-pal' : '',
      ].join(' ');
      const blocked = w.fail || w.badconfig;
      return `<div class="tt" ${attrs} role="region" aria-label="CX TUNTAP">
        ${ui.pinned ? titlebar() : ''}
        ${plate()}
        ${notices()}
        ${blocked ? whole() : tabs() + (ui.kill ? killPage() : pane())}
        ${phone() ? '' : footer()}
        ${toastHTML()}
        ${layers()}
        <p class="vh" aria-live="polite">${ui.toast ? esc(ui.toast.text) : ''}</p>
      </div>`;
    }

    function titlebar() {
      if (app.ui.platform === 'mac') {
        // The lights do what the buttons do on Windows: the red one closes,
        // which brings back the flyout (the program goes on in the tray),
        // and the yellow one minimizes. The window of macOS has none of its
        // own here, for it is without a frame. The green one is drawn off:
        // zooming is for a window that fills a screen, and this one is as
        // narrow as the flyout.
        return `<div class="titlebar"><span class="mac-lights"><button data-act="pin" aria-label="Close" title="Close"></button><button data-act="minimize" aria-label="Minimize" title="Minimize" tabindex="-1"></button><i class="off" aria-hidden="true"></i></span><span class="titlebar-name">CX TUNTAP</span></div>`;
      }
      return `<div class="titlebar"><span class="titlebar-name">CX TUNTAP</span>
        <button class="tb-btn" data-act="pin" aria-label="Back to the tray" title="Back to the tray">${icon('pin', 14)}</button>
        <button class="tb-btn" data-act="minimize" aria-label="Minimize" tabindex="-1">${icon('min', 14)}</button>
        <button class="tb-btn tb-close" data-act="pin" aria-label="Close" tabindex="-1">${icon('close', 14)}</button></div>`;
    }

    function moreButton() {
      const open = app.ui.menu && app.ui.menu.type === 'main';
      return `<button class="p-icon" data-act="menu" data-arg="main" data-id="" data-fk="main-menu" aria-haspopup="menu" aria-expanded="${!!open}" aria-label="More" title="More">${icon('dots')}</button>`;
    }

    // route is the line under the sign: the addresses of this machine on
    // the adapter.
    function route() {
      const s = st();
      return `<div class="p-route">
        <span class="p-big">${esc(phone() ? s.address : both(s))}</span>
        <span></span>
        <span></span>
        <span class="p-small">${phone() ? 'this phone' : 'this machine'}</span>
      </div>`;
    }

    function plate() {
      const w = app.w;
      const s = w.status;
      let tone;
      let m;
      let title;
      let top = '';
      let body = '';
      let acts = '';
      if (w.fail && w.fail.code === 503) {
        tone = 'down';
        m = mark('off-plate', 26);
        title = 'Service not running';
        body = `<p class="p-text">The adapter is down, and nothing can be changed until the CX TUNTAP service runs again.</p>`;
        acts = `<button class="pbtn solid" data-act="startService" data-fk="plate-act">Start the service</button>`;
      } else if (w.fail) {
        tone = 'info';
        m = mark('info', 24);
        title =
          w.fail.code === 403
            ? unix()
              ? 'CX TUNTAP needs the rights of root'
              : 'CX TUNTAP needs administrator rights'
            : phone()
              ? 'CX TUNTAP did not answer'
              : 'The service did not answer';
        body = `<p class="p-text p-err">${esc(w.fail.text)}</p>`;
        acts = `<button class="pbtn solid" data-act="${w.fail.code === 403 ? 'elevate' : 'retry'}" data-fk="plate-act">${w.fail.code === 403 && linux() ? 'Give the password' : 'Try again'}</button>`;
      } else if (w.badconfig) {
        tone = 'failed';
        m = mark('failed', 24);
        title = 'config.json has an error';
        body = `<p class="p-text p-err">${esc(s.error)}</p>`;
        acts = phone() ? '' : `<button class="pbtn solid" data-act="openConfig" data-fk="plate-act">Open config.json</button><button class="pbtn" data-act="retry">Read it again</button>`;
      } else if (s.busy) {
        tone = 'busy';
        m = mark('busy-plate', 26);
        title = phone() ? (s.going === 'down' ? 'Turning off' : 'Turning on') : s.going === 'down' ? 'Taking it down' : 'Bringing it up';
        body = phone()
          ? route()
          : s.going === 'down'
            ? `<p class="p-text">The service is closing the connections and taking the adapter away.</p>`
            : `<p class="p-text">The service is making the adapter. After a restart${unix() ? '' : ' of Windows'} this can take a minute.</p>` +
              (s.error ? `<p class="p-text p-err">Last try: ${esc(s.error)}</p>` : '');
      } else if (s.state === 'down' && s.error) {
        tone = 'failed';
        m = mark('failed', 24);
        title = phone() ? 'CX TUNTAP could not turn on' : 'The adapter could not come up';
        body = `<p class="p-text p-err">${esc(s.error)}</p>`;
        acts = `<button class="pbtn solid" data-act="retry" data-fk="plate-act">Try again</button><button class="pbtn" data-act="copy" data-arg="${esc(s.error)}" data-id="the error">Copy the error</button>`;
      } else if (s.state === 'down') {
        tone = 'down';
        m = mark('off-plate', 26);
        title = phone() ? 'Off' : 'Down';
        top = `<button class="pbtn solid" data-act="toggleUp" data-fk="plate-act">${phone() ? 'Turn on' : 'Bring up'}</button>`;
        body = route();
      } else {
        tone = 'up';
        m = mark('up-plate', 26);
        title = phone() ? 'On' : 'Up';
        top = `<button class="pbtn" data-act="toggleUp" data-fk="plate-act">${phone() ? 'Turn off' : 'Take down'}</button>`;
        body = route();
      }
      return `<header class="plate" data-tone="${tone}">
        <div class="p-top">${m}<h2 class="p-title">${title}</h2>${top}${moreButton()}</div>
        ${body}
        ${acts ? `<div class="p-actions">${acts}</div>` : ''}
      </header>`;
    }

    function notices() {
      const s = st();
      if (!s || app.w.badconfig) return '';
      const out = [];
      if (s.warning) {
        out.push(`<div class="note" data-kind="warn" role="status">${mark('busy', 16)}<span>${esc(s.warning)}</span></div>`);
      }
      if (phone()) {
        if (s.state === 'up' && !s.busy && !s.filter.allow.length && !s.decider) {
          out.push(`<div class="note">${mark('info', 16)}<span><b>Nothing passes.</b> No program decides, and the allow list is empty.</span>
            <span class="note-acts"><button class="btn small primary" data-act="cxStart" data-arg="decide" data-fk="note-act">Let decide.cx decide</button></span></div>`);
        }
        return out.join('');
      }
      if (s.state === 'up' && !s.busy && !s.filter.allow.length && s.routes.length) {
        out.push(`<div class="note">${mark('info', 16)}<span><b>Nothing passes yet.</b> An address in neither list gets the default, deny, and that is every address now.</span>
          <span class="note-acts"><button class="btn small primary" data-act="allowRoute" data-fk="note-act">Allow ${esc(s.routes[0])}</button><button class="btn small ghost" data-act="tab" data-arg="lists">See the lists</button></span></div>`);
      }
      return out.join('');
    }

    function tabs() {
      const s = st();
      const w = app.w;
      const T = [
        ['lists', 'Lists', s.filter.allow.length + s.filter.deny.length],
        ['traffic', 'Traffic', w.conns.length],
        ['programs', 'Programs', w.cx.length],
      ];
      return `<nav class="tabs" role="tablist" aria-label="Pages">${T.map(
        ([id, label, n], i) =>
          `<button class="tab" role="tab" id="tab-${id}" data-act="tab" data-arg="${id}" data-fk="tab-${id}" aria-selected="${app.ui.tab === id}" tabindex="${app.ui.tab === id ? 0 : -1}" ${phone() ? '' : `title="${label} (${mod()} ${i + 1})"`}>${label}<span class="tab-n">${n ? n + (id === 'traffic' ? w.more_conns || 0 : 0) : ''}</span></button>`,
      ).join('')}</nav>`;
    }

    function pane() {
      const t = app.ui.tab;
      const inner = t === 'traffic' ? paneTraffic() : t === 'programs' ? panePrograms() : paneLists();
      return `<main class="pane" role="tabpanel" aria-labelledby="tab-${t}" data-pane="${t}">${inner}</main>`;
    }

    function empty(m, title, text, acts) {
      return `<div class="empty">${m}<h3>${title}</h3><p>${text}</p>${acts ? `<div class="acts">${acts}</div>` : ''}</div>`;
    }

    function rowMore(type, id, label) {
      const open = app.ui.menu && app.ui.menu.type === type && app.ui.menu.id === keyOf(id);
      return `<button class="r-more" data-act="menu" data-arg="${type}" data-id="${esc(id)}" aria-haspopup="menu" aria-expanded="${!!open}" aria-label="More for ${esc(label)}">${icon('dots')}</button>`;
    }

    function rowAttrs(act, arg, id, menuType, extra = '') {
      const open = app.ui.menu && app.ui.menu.type === menuType && app.ui.menu.id === keyOf(id);
      return `class="row${open || extra ? ' is-open' : ''}" ${act ? `data-act="${esc(act)}" data-arg="${esc(arg)}" role="button" tabindex="0"` : ''} data-id="${esc(id)}" data-menu="${esc(menuType)}" data-fk="row-${esc(menuType)}-${esc(id)}"`;
    }

    // Lists

    function paneLists() {
      const s = st();
      const f = s.filter;
      const q = app.ui.check;
      let out = `<span>Type an address to see which rule decides for it.</span>`;
      let hit = null;
      if (q.trim()) {
        const ip = parseIP(q);
        if (!ip) out = `<span>${esc(q.trim())} is not an address yet.</span>`;
        else {
          const j = judge(f, q.trim());
          hit = j.list === 'default' ? 'default' : `${j.list}:${j.rule}`;
          if (j.list === 'deny') out = `${mark('deny', 16)}<span><b>Dropped</b> by deny ${esc(j.rule)}. Deny wins over allow.</span>`;
          else if (j.list === 'allow') out = `${mark('up', 16)}<span><b>Passes</b> by allow ${esc(j.rule)}.</span>`;
          else if (phone() && deciderFile()) out = `${mark('info', 16)}<span>In neither list: <b>${esc(deciderFile())} decides</b>.</span>`;
          else out = `${mark('deny', 16)}<span><b>Dropped</b> by the default: it is in neither list. <button class="linkbtn" data-act="sheet" data-arg="addRule" data-id="allow" data-v="${esc(q.trim())}">Allow it</button></span>`;
        }
      }
      const ruleRow = (list, r) => {
        const p = parseRule(r);
        return `<div ${rowAttrs('', '', `${list}:${r}`, 'rule', hit === `${list}:${r}`)} aria-label="${list} ${esc(r)}">
          ${mark(list === 'deny' ? 'deny' : 'up')}
          <span class="r-main"><span class="r-title">${esc(r)}</span><span class="r-sub">${p.ok ? esc(p.size.replace(/\.$/, '')) : ''}</span></span>
          <span class="r-side"></span>
          ${rowMore('rule', `${list}:${r}`, r)}
        </div>`;
      };
      const section = (list, title, text) => `<section class="sec" aria-label="${title}">
        <div class="sec-h"><h3>${title}</h3><button class="btn small" data-act="sheet" data-arg="addRule" data-id="${list}" data-fk="add-${list}">${icon('plus', 14)} Add</button></div>
        <p class="sec-p">${text}</p>
        ${f[list].length ? f[list].map((r) => ruleRow(list, r)).join('') : `<p class="sec-empty">No rule.</p>`}
      </section>`;
      return `<form class="check" data-act="noop" autocomplete="off">
          <label for="check-${uid}">Check an address</label>
          <input class="field sign" id="check-${uid}" data-in="check" data-fk="check" placeholder="10.10.0.7" spellcheck="false" value="${esc(q)}">
          <p class="check-out" aria-live="polite">${out}</p>
        </form>
        ${section('deny', 'Deny', `Checked first. A match is dropped, whatever the allow list says.`)}
        ${section('allow', 'Allow', `A match passes.`)}
        <section class="sec" aria-label="Everything else">
          <div class="sec-h"><h3>Everything else</h3></div>
          <p class="sec-p">${phone() ? 'The program decides about what neither list names.' : 'An address in neither list gets the default.'}</p>
          ${phone() && deciderFile() ? `<div class="row${hit === 'default' ? ' is-open' : ''}">${mark('info')}<span class="r-main"><span class="r-title">${esc(deciderFile())} decides</span><span class="r-sub">A CX program, chosen in Programs</span></span><span></span><span></span></div>` : phone() ? `<div class="row${hit === 'default' ? ' is-open' : ''}">${mark('deny')}<span class="r-main"><span class="r-title">Dropped</span><span class="r-sub">No program decides now</span></span><span></span><span></span></div>` : `<div class="row${hit === 'default' ? ' is-open' : ''}">${mark(f.default === 'allow' ? 'up' : 'deny')}<span class="r-main"><span class="r-title">${f.default === 'allow' ? 'Passes' : 'Dropped'}</span><span class="r-sub">The default, set in config.json</span></span><span></span><span></span></div>`}
        </section>
        <p class="foot">The filter matches the address at the other end of each packet, in both directions, and the protocol and the port when a rule gives them. A change applies at once and is saved in config.json.</p>`;
    }

    // Traffic

    // otherEnd is the address at the other end of a connection, and its
    // port: where the packets went, or where they came from.
    function otherEnd(c) {
      return c.direction === 'out' ? { addr: c.dst, port: c.dst_port } : { addr: c.src, port: c.src_port };
    }

    function paneTraffic() {
      const w = app.w;
      const s = st();
      const tf = app.ui.traffic;
      const all = w.conns;
      const pass = all.filter((c) => c.verdict === 'allow').length;
      const seg = (v, label, n) => `<button data-act="verdict" data-arg="${v}" aria-pressed="${tf.verdict === v}">${label}<span class="seg-n">${n}</span></button>`;
      const bar = `<div class="bar">
        <div class="seg" role="group" aria-label="Show">${seg('all', 'All', all.length)}${seg('allow', 'Passed', pass)}${seg('deny', 'Dropped', all.length - pass)}</div>
        <span class="bar-text"></span>
        <button class="iconbtn" data-act="find" data-fk="find-btn" aria-pressed="${tf.findOpen}" aria-label="Find" title="Find (${mod()} F)">${icon('search')}</button>
        <button class="iconbtn" data-act="pause" data-fk="pause-btn" aria-pressed="${tf.paused}" aria-label="${tf.paused ? 'Go on' : 'Pause'}" title="${tf.paused ? 'Go on' : 'Pause'}">${icon(tf.paused ? 'play' : 'pause')}</button>
      </div>`;
      const find = tf.findOpen
        ? `<div class="find"><input class="field" type="search" data-in="find" data-fk="find" placeholder="${phone() ? 'App, address, port or protocol' : 'Address, port or protocol'}" spellcheck="false" value="${esc(tf.find)}" aria-label="Find"></div>`
        : '';
      if (s.state !== 'up' && !all.length) {
        return bar + empty(mark('off', 30), 'Nothing goes through', phone() ? 'CX TUNTAP is off, so there is no traffic to show. Turn it on at the top.' : 'The adapter is down, so there is no traffic to show. Bring it up from the sign at the top.', '');
      }
      const q = tf.find.trim().toLowerCase();
      const list = all
        .map((c, i) => [c, i])
        .filter(([c]) => tf.verdict === 'all' || c.verdict === tf.verdict)
        .filter(([c]) => !q || [c.src, c.dst, c.protocol, String(c.src_port || ''), String(c.dst_port || ''), c.icmp || '', c.app || ''].some((x) => x.toLowerCase().includes(q)));
      const rows = list.map(([c, i]) => connRow(c, i)).join('');
      const paused = tf.paused ? `<p class="foot">Paused. New traffic is counted but not shown until you go on.</p>` : '';
      return `${bar}${find}${paused}${rows || empty('', 'Nothing matches', q ? `No entry has “${esc(tf.find)}”.` : 'No entry of this kind right now.', '')}
        <p class="foot">Each entry is one connection, with the address at the other end. It goes after 10 minutes without a packet.${w.more_conns ? ` The latest ${all.length} are shown; ${w.more_conns.toLocaleString('en-US')} more are not.` : ''}</p>`;
    }

    function connRow(c, i) {
      const r = otherEnd(c);
      const pass = c.verdict === 'allow';
      const what = c.icmp ? `${c.protocol}` : `${c.protocol}${r.port ? ` ${r.port}` : ''}`;
      // Who decided, when somebody did (M-Fixing, part 3): a list, the
      // default, or the name of the instance. Where it went, when it was
      // forwarded, processed, or came to a port a program opened (part 4).
      const by = c.by && !['allow', 'deny', 'default'].includes(c.by) ? `, decided by ${esc(c.by)}` : '';
      const went = c.to ? esc(c.to) : '';
      const sub = `${c.direction === 'out' ? 'Out' : 'In'}, ${c.icmp ? `${esc(c.icmp)}, ` : ''}${plural(c.packets, 'packet', 'packets')}${by}`;
      // What a rule of the deny list names is allowed by taking that rule
      // out, and by no rule of the allow list.
      const rule = pass ? '' : denies(st().filter, r.addr, c.protocol, r.port);
      const quick = pass
        ? ''
        : rule
          ? `<button class="mini r-hover" data-act="confirm" data-arg="removeRule" data-id="${esc(`deny:${rule}`)}" title="${esc(`deny ${rule} drops it`)}">Take rule out…</button>`
          : `<button class="mini r-hover" data-act="sheet" data-arg="addRule" data-id="allow" data-v="${esc(r.addr)}">Allow…</button>`;
      if (phone()) {
        // The app that made it, and who decided. Android does not know the
        // app of a ping, nor of a connection that was gone too soon.
        const to = c.direction === 'out' ? '' : 'in, ';
        return `<div ${rowAttrs('', '', String(i), 'conn')} aria-label="${pass ? 'Passed' : 'Dropped'} ${esc(c.app || '')} ${esc(r.addr)}">
          ${mark(pass ? 'up' : 'deny')}
          <span class="r-main"><span class="r-title">${c.app ? `${esc(c.app)}<small>${esc(r.addr)}</small>` : esc(r.addr)}</span><span class="r-sub">${to}${esc(what)}, ${esc(byText(c))}${went ? ` → ${went}` : ''}</span></span>
          <span class="r-side"><span class="r-num${pass ? '' : ' quiet'}">${ago(c.last_seen)}</span><span class="r-sub">${bytes(c.bytes)}</span></span>
          ${rowMore('conn', String(i), c.app || r.addr)}
        </div>`;
      }
      return `<div ${rowAttrs('', '', String(i), 'conn')} aria-label="${pass ? 'Passed' : 'Dropped'} ${esc(r.addr)}">
        ${mark(pass ? 'up' : 'deny')}
        <span class="r-main"><span class="r-title">${esc(r.addr)}<small>${esc(what)}</small>${went ? `<small> → ${went}</small>` : ''}</span><span class="r-sub">${sub}</span></span>
        <span class="r-side"><span class="${quick ? 'r-rest ' : ''}r-num${pass ? '' : ' quiet'}">${ago(c.last_seen)}</span>${quick}<span class="r-sub">${bytes(c.bytes)}</span></span>
        ${rowMore('conn', String(i), r.addr)}
      </div>`;
    }

    // Programs

    function cxView(i) {
      if (i.state === 'running') return { m: 'up', state: 'Running', sub: `${ago(i.started_at, 'for')}, pid ${i.pid}` };
      if (i.state === 'stopping') return { m: 'busy', state: 'Stopping', sub: 'asked to end' };
      if (i.error) return { m: 'failed', state: 'Cannot start', sub: 'file missing', err: i.error };
      if (i.restart_at && i.restart_at > Date.now()) return { m: 'busy', state: 'Starts again', sub: `${ago(i.restart_at, 'in')}, ${plural(i.restarts || 0, 'restart', 'restarts')}`, err: `ended with code ${i.exit.code}` };
      if (i.state === 'exited' && i.exit && i.exit.code !== 0) return { m: 'failed', state: 'Failed', sub: `code ${i.exit.code}` };
      if (i.state === 'exited') return { m: 'off', state: 'Ended', sub: `code 0, ${ago(i.ended_at)}` };
      return { m: 'off', state: 'Stopped', sub: i.ended_at ? ago(i.ended_at) : 'not started' };
    }

    function panePrograms() {
      const w = app.w;
      if (!w.cx.length) {
        return empty(
          mark('info', 30),
          'No CX programs yet',
          'A program is a .cx file in the folder of the CX programs, next to CX TUNTAP. Add it to keep it, or run it once to try it.',
          `<button class="btn primary" data-act="sheet" data-arg="addProgram" data-fk="empty-act">${icon('plus', 14)} Add program</button><button class="btn" data-act="sheet" data-arg="run">Run once</button>`,
        ) + `<p class="foot">Programs run outside the path of the packets, each in a process of its own. ${cxRights()}</p>`;
      }
      const running = w.cx.filter((i) => i.state === 'running').length;
      if (phone()) {
        return `<div class="bar"><span class="bar-text">${plural(w.cx.length, 'program', 'programs')}, ${running} running</span></div>
          ${w.cx.map(phoneCxRow).join('')}
          <p class="foot">These programs come with the app. A program that decides is asked about every connection that neither list names. One program decides at a time.</p>`;
      }
      return `<div class="bar"><span class="bar-text">${plural(w.cx.length, 'program', 'programs')}, ${running} running</span>
          <button class="btn small ghost" data-act="sheet" data-arg="run" data-fk="bar-run">Run once</button>
          <button class="btn small" data-act="sheet" data-arg="addProgram" data-fk="bar-add">${icon('plus', 14)} Add</button></div>
        ${w.cx.map(cxRow).join('')}
        <p class="foot">Each program runs in a process of its own, outside the packet path, so a program that fails does not take the adapter down. ${cxRights()}</p>`;
    }

    function phoneCxRow(i) {
      const v = cxView(i);
      const target = i.name === 'forward' && i.args.length === 2 && i.state === 'running' ? `Sends them to ${i.args[0]}, port ${i.args[1]}` : '';
      const line = v.err ? `<span class="r-sub bad">${esc(v.err)}</span>` : `<span class="r-sub">${esc(target || PROGRAMS[i.name] || fileOf(i))}</span>`;
      return `<div ${rowAttrs('sheet', 'logs', i.name, 'cx')} aria-label="Program ${esc(i.name)}, ${v.state}">
        ${mark(v.m)}
        <span class="r-main"><span class="r-title">${esc(i.name)}</span>${line}</span>
        <span class="r-side"><span class="r-num${v.m === 'up' ? '' : ' quiet'}">${v.state}</span><span class="r-sub">${i.decides ? 'decides now' : i.state === 'running' ? ago(i.started_at, 'for') : v.sub}</span></span>
        ${rowMore('cx', i.name, i.name)}
      </div>`;
    }

    // killPage is the way to the kill switch of Android, which an app can
    // neither turn on nor off.
    function killPage() {
      const step = (n, title, text) => `<li><span class="step-n">${n}</span><span><b>${title}</b>${text ? `<small>${text}</small>` : ''}</span></li>`;
      return `<main class="pane kill" data-pane="kill">
        <button class="linkbtn back" data-act="close" data-fk="kill-back">‹ Back</button>
        <h3>Nothing leaves without CX TUNTAP</h3>
        ${st().kill_switch ? `<p class="kill-on">${mark('up', 18)}<span><b>This is on.</b> Android stops all traffic while CX TUNTAP is off.</span></p>` : ''}
        <p>Android can stop all traffic while CX TUNTAP is off. Only you can turn this on:</p>
        <ol class="steps">
          ${step(1, 'Open the VPN settings', 'The button below opens them.')}
          ${step(2, 'Tap the wheel next to CX TUNTAP')}
          ${step(3, 'Turn on “Always-on VPN”', 'CX TUNTAP then starts with the phone.')}
          ${step(4, 'Turn on “Block connections without VPN”')}
        </ol>
        <button class="btn primary wide" data-act="vpnSettings" data-fk="kill-open">Open the VPN settings</button>
      </main>`;
    }

    function cxRow(i) {
      const v = cxView(i);
      const running = i.state === 'running';
      const line = v.err ? `<span class="r-sub bad">${esc(v.err)}</span>` : `<span class="r-sub">${esc([i.file, ...i.args].join(' '))}${i.run ? ', run once' : ''}</span>`;
      const quick = i.state === 'stopping' ? '' : `<button class="mini icon r-hover" data-act="${running ? 'cxStop' : 'cxStart'}" data-arg="${esc(i.name)}" aria-label="${running ? 'Stop' : 'Start'} ${esc(i.name)}" title="${running ? 'Stop' : 'Start'}">${icon(running ? 'stop' : 'play', 12)}</button>`;
      return `<div ${rowAttrs('sheet', 'logs', i.name, 'cx')} aria-label="Program ${esc(i.name)}, ${v.state}">
        ${mark(v.m)}
        <span class="r-main"><span class="r-title">${esc(i.name)}</span>${line}</span>
        <span class="r-side"><span class="${quick ? 'r-rest ' : ''}r-num${v.m === 'up' ? '' : ' quiet'}">${v.state}</span>${quick}<span class="r-sub">${v.sub}</span></span>
        ${rowMore('cx', i.name, i.name)}
      </div>`;
    }

    // The page in place of the tabs, when the service cannot be reached
    // or config.json cannot be read.

    // whole is the text of the window when the plate says that something
    // is wrong, and there are no tabs.
    function whole() {
      const w = app.w;
      if (phone()) {
        // Nobody can open config.json on a phone, and only the app writes it.
        return w.badconfig
          ? `<div class="whole"><h3>What to do</h3><p>CX TUNTAP cannot read its settings, and stays off. Clear the storage of the app in the settings of Android: it then starts as new, with empty lists.</p></div>`
          : `<div class="whole"><h3>Why this happens</h3><p>The part of CX TUNTAP that the traffic ends in does not run. The app starts it again by itself, and this page follows.</p><p>While CX TUNTAP is on, the traffic waits, and does not go around it.</p></div>`;
      }
      if (w.badconfig) {
        return `<div class="whole"><h3>What to do</h3>
          <p>The service read config.json at its start and stopped at this line. The adapter stays down until the file is right.</p>
          <ol><li>Open config.json and correct the line.</li><li>Save it, and choose Read it again.</li></ol>
          <p>The lists and the CX programs come back with the file; nothing in them is lost.</p></div>`;
      }
      if (w.fail.code === 503) {
        if (unix()) {
          return `<div class="whole"><h3>Why this happens</h3>
          <p>The service was stopped, or it is not installed on this ${linux() ? 'machine' : 'Mac'}. Nothing can change until it runs again.</p>
          <p>Start the service does what this does from a terminal with the rights of root:</p>${cli('sudo tuntap service start')}
          <p>${cli('sudo tuntap install')} installs it, when it is not installed.</p>
          <p>CX TUNTAP checks every second, and shows the adapter as soon as the service answers.</p></div>`;
        }
        return `<div class="whole"><h3>Why this happens</h3>
          <p>The service was stopped, or it did not start with Windows. Nothing can change until it runs again.</p>
          <p>Start the service does what this does from a command prompt that runs as administrator:</p>${cli('net start tuntap')}
          <p>CX TUNTAP checks every second, and shows the adapter as soon as the service answers.</p></div>`;
      }
      if (w.fail.code === 403 && linux()) {
        return `<div class="whole"><h3>Why this happens</h3>
          <p>The service answers only root, and this window runs as you. When it opens, the desktop asks for the password of an administrator: with it, a small part of CX TUNTAP runs as root and passes on what the window asks, until the window is closed.</p>
          <p>Give the password asks again. The adapter and the programs go on without this window.</p></div>`;
      }
      if (w.fail.code === 403) {
        const who =
          app.ui.platform === 'mac'
            ? 'The service answers only programs that have the rights of root. CX TUNTAP has them when it is started with sudo, from a terminal.'
            : 'The service answers only programs that run as administrator. CX TUNTAP runs as administrator: Windows asks for it when the program starts.';
        return `<div class="whole"><h3>Why this happens</h3>
          <p>${who} So this is not expected to happen.</p>
          <p>Choose Try again. If it stays, the log of the service says why: tuntap.log, in the state folder.</p></div>`;
      }
      return `<div class="whole"><h3>Why this happens</h3>
        <p>The service did not answer in time, or said what it should not. It may be starting, or something is wrong with the machine.</p>
        <p>What it said is at the sign, above. The log of the service says more: tuntap.log, in the state folder.</p></div>`;
    }

    function footer() {
      const q = app.ui.pal ? app.ui.pal.q : '';
      return `<div class="cmd" data-act="openPal">
        <span class="cmd-prompt">${icon('term')}</span>
        <input class="cmd-in" data-in="cmd" data-fk="cmd" placeholder="Type a command, like allow add 10.10.0.7" aria-label="Command" spellcheck="false" autocomplete="off" value="${esc(q)}" ${app.ui.pal ? 'aria-expanded="true"' : ''}>
        <span class="kbd">${mod()} K</span>
      </div>`;
    }

    function toastHTML() {
      const t = app.ui.toast;
      if (!t) return '';
      return `<div class="toast${app.ui.fresh.toast ? ' enter' : ''}" role="status"><span>${esc(t.text)}</span>${t.undo ? '<button data-act="undo">Undo</button>' : ''}<button data-act="toastClose" aria-label="Close">${icon('close', 12)}</button></div>`;
    }

    function cli(text) {
      if (phone()) return '';
      return `<div class="cli"><span class="cli-label">CLI</span><code title="${esc(text)}">${esc(text)}</code><button class="iconbtn" data-act="copy" data-arg="${esc(text)}" data-id="the command" aria-label="Copy the command" title="Copy">${icon('copy', 14)}</button></div>`;
    }

    // ----- Layers -----

    function layers() {
      const ui = app.ui;
      let out = '';
      if (ui.sheet) out += `<div class="scrim${ui.fresh.sheet ? ' enter' : ''}" data-act="close"></div>${sheetHTML()}`;
      if (ui.pal) out += `<div class="scrim${ui.fresh.pal ? ' enter' : ''}" data-act="close"></div>${palHTML()}`;
      if (ui.menu) out += menuHTML();
      return out;
    }

    function sheetHead(title, lede, m) {
      return `<div class="sh-head">${m || ''}<div class="sh-titles"><h2 class="sh-title" id="sh-${uid}">${title}</h2>${lede ? `<p class="sh-lede">${lede}</p>` : ''}</div>
        <button class="iconbtn" data-act="close" aria-label="Close" title="Close (Esc)">${icon('close')}</button></div>`;
    }

    function sheetWrap(inner, tall) {
      return `<div class="sheet${tall ? ' tall' : ''}${app.ui.fresh.sheet ? ' enter' : ''}" role="dialog" aria-modal="true" aria-labelledby="sh-${uid}">${inner}</div>`;
    }

    function dialogWrap(inner) {
      return `<div class="dialog${app.ui.fresh.sheet ? ' enter' : ''}" role="alertdialog" aria-modal="true" aria-labelledby="sh-${uid}">${inner}</div>`;
    }

    function sheetHTML() {
      const sh = app.ui.sheet;
      switch (sh.type) {
        case 'addRule':
          return sheetAddRule(sh.v);
        case 'machine':
          return sheetMachine();
        case 'logs':
          return sheetLogs(sh.id, sh.v);
        case 'phone':
          return sheetPhone();
        case 'forward':
          return sheetForward(sh.v);
        case 'addProgram':
          return sheetAddProgram(sh.v);
        case 'run':
          return sheetRun(sh.v);
        case 'confirm':
          return dialogConfirm(sh.id);
        case 'about':
          if (phone()) return dialogWrap(`<h2 id="sh-${uid}">CX TUNTAP ${esc(app.w.version)}</h2><p>CX TUNTAP captures the traffic of this phone. The lists and a CX program say what passes. Nothing is sent to another machine for it.</p><p>It goes on when this screen is closed. The notification says so, and turns it off.</p><div class="sh-btns"><button class="btn primary" data-act="close" data-fk="dlg-ok">Close</button></div>`);
          return dialogWrap(`<h2 id="sh-${uid}">CX TUNTAP ${esc(app.w.version)}</h2><p>The window of CX TUNTAP. It shows the adapter and the capture that the CX TUNTAP service runs, and changes them as the CLI does.</p><p>The service and the adapter keep running when this window closes.</p><div class="sh-btns"><button class="btn primary" data-act="close" data-fk="dlg-ok">Close</button></div>`);
        default:
          return '';
      }
    }

    // Validation of the forms

    function checkRule(v) {
      const f = st().filter;
      const p = parseRule(v.text);
      if (!p.ok) return p;
      // A rule may say a protocol and a port after the network
      // (M-Fixing, part 2): tcp or udp with a port, icmp with none.
      const proto = v.proto || '';
      const port = (v.port || '').trim();
      if (proto && !['tcp', 'udp', 'icmp'].includes(proto)) return { err: `${proto} is not a protocol: tcp, udp or icmp.` };
      if (proto === 'icmp' && port) return { err: 'A rule of icmp says no port: a ping has none.' };
      if (port && !proto) return Object.assign(p, { ok: false, err: 'A port comes with a protocol, tcp or udp.' });
      if (port) {
        const m = port.match(/^(\d{1,5})(-(\d{1,5}))?$/);
        const bad = !m || Number(m[1]) < 1 || Number(m[1]) > 65535 || (m[3] && (Number(m[3]) < Number(m[1]) || Number(m[3]) > 65535));
        if (bad) return { err: `${port} is not a port, or a first and a last of a row, from 1 to 65535.` };
      }
      p.rule = [p.rule, proto, port].filter(Boolean).join(' ');
      const other = v.list === 'allow' ? 'deny' : 'allow';
      if (f[v.list].includes(p.rule)) return Object.assign(p, { ok: false, err: `It is in the ${v.list} list already.` });
      const ip = fmtIP(p.v, p.n);
      const within = f[other].find((r) => (other === 'deny' ? stops(r, ip) : contains(r, ip)));
      if (within && v.list === 'allow') p.note = `deny ${within} covers it, and deny wins: it will still be dropped.`;
      if (within && v.list === 'deny') p.note = `It is inside allow ${within}. Deny wins, so it will be dropped.`;
      if (f[other].includes(p.rule)) p.note = `It is in the ${other} list. Adding it here ${v.list === 'deny' ? 'drops it' : 'changes nothing: deny wins'}.`;
      return p;
    }

    function sheetAddRule(v) {
      const p = checkRule(v);
      const deny = v.list === 'deny';
      const proto = v.proto || '';
      let hint = '<p class="hint">One address, as 10.10.0.7, or a network, as 10.10.0.0/24. With a protocol and a port, the rule is for that alone, as 10.0.0.0/8 tcp 443.</p>';
      if (p.err) hint = `<p class="hint bad">${esc(p.err)}${p.fix && !v.proto && !v.port ? ` <button class="linkbtn" data-act="fixRule" data-arg="${esc(p.fix)}">Use ${esc(p.fix)}</button>` : ''}</p>`;
      else if (p.ok) hint = `<p class="hint">${esc(p.size)}</p>${p.note ? `<p class="hint bad">${esc(p.note)}</p>` : ''}`;
      const rule = p.ok ? p.rule : v.text.trim() || '<rule>';
      const seg = (id, label) => `<button data-act="setv" data-arg="proto" data-id="${id}" aria-pressed="${proto === id}" data-fk="seg-proto-${id}">${label}</button>`;
      return sheetWrap(`${sheetHead('Add a rule', 'It applies at once, and is saved in config.json.')}
        <div class="sh-body">
          <div class="seg wide" role="group" aria-label="List">
            <button data-act="setv" data-arg="list" data-id="allow" aria-pressed="${!deny}" data-fk="seg-allow">Allow: let it pass</button>
            <button data-act="setv" data-arg="list" data-id="deny" aria-pressed="${deny}" data-fk="seg-deny">Deny: drop it</button>
          </div>
          <label class="lab" for="rt-${uid}">Address or network</label>
          <input class="field sign" id="rt-${uid}" data-in="v.text" data-fk="f-text" value="${esc(v.text)}" placeholder="10.10.0.0/24" spellcheck="false" aria-invalid="${!!p.err}">
          <label class="lab">Protocol, and the port at the other end</label>
          <div class="seg wide" role="group" aria-label="Protocol">
            ${seg('', 'Every protocol')}${seg('tcp', 'tcp')}${seg('udp', 'udp')}${seg('icmp', 'icmp')}
          </div>${proto && proto !== 'icmp' ? `
          <input class="field sign" data-in="v.port" data-fk="f-port" value="${esc(v.port || '')}" placeholder="443, or 6881-6999" spellcheck="false">` : ''}
          ${hint}
        </div>
        <div class="sh-foot">${cli(`tuntap ${v.list} add ${rule}`)}<div class="sh-btns"><button class="btn" data-act="close">Cancel</button><button class="btn ${deny ? 'danger' : 'primary'}" data-act="submit" ${p.ok ? '' : 'disabled'}>${deny ? 'Deny' : 'Allow'}${p.ok ? ` ${esc(p.rule)}` : ''}</button></div></div>`);
    }

    // The capture is switched here, with the yes of the administrator as
    // every change of the window is (M-Fixing, part 5). The DNS servers
    // and the kill switch are under capture only: there is none outside
    // it (M6).
    function sheetMachine() {
      const s = st();
      return sheetWrap(`${sheetHead('This machine', 'The adapter of this machine.')}
        <div class="sh-body"><dl class="facts">
          <dt>Address</dt><dd class="sign">${esc(s.address || '—')}</dd>
          <dt>Network</dt><dd class="sign">${esc(s.routes.join(', ') || '—')}</dd>
          <dt>Adapter</dt><dd>${esc(s.adapter)}, MTU ${s.mtu || '—'}</dd>
          <dt>Capture</dt><dd class="with-btn"><span id="capture">${s.capture ? 'on' : 'off'}</span><button class="btn small" data-act="captureSwitch" data-id="capture">${s.capture ? 'Turn off' : 'Turn on'}</button></dd>${s.capture && s.dns && s.dns.length ? `
          <dt>DNS</dt><dd class="sign">${esc(s.dns.join(', '))}</dd>` : ''}${s.capture ? `
          <dt>Kill switch</dt><dd class="with-btn"><span id="kill-switch">${s.kill_switch ? 'on' : 'off'}</span><button class="btn small" data-act="killSwitch" data-id="kill switch">${s.kill_switch ? 'Turn off' : 'Turn on'}</button></dd>` : ''}
          <dt>Version</dt><dd>${esc(s.version)}</dd>
        </dl></div>
        <div class="sh-foot">${cli('tuntap status')}<div class="sh-btns"><button class="btn" data-act="openConfig">Open config.json</button><button class="btn primary" data-act="close" data-fk="dlg-ok">Done</button></div></div>`);
    }

    function sheetPhone() {
      const s = st();
      return sheetWrap(`${sheetHead('This phone', 'What CX TUNTAP has on it.')}
        <div class="sh-body"><dl class="facts">
          <dt>Address</dt><dd class="sign">${esc(both(s) || '—')}</dd>
          <dt>Captured</dt><dd>${s.state === 'up' ? 'All traffic, but that of CX TUNTAP itself' : 'Nothing: CX TUNTAP is off'}</dd>
          <dt>Kill switch</dt><dd class="with-btn"><span>${s.kill_switch ? 'on' : s.state === 'up' ? 'off' : 'known while CX TUNTAP is on'}</span><button class="btn small" data-act="killPage">Show the way</button></dd>
          <dt>Version</dt><dd>${esc(s.version)}</dd>
        </dl></div>
        <div class="sh-foot"><div class="sh-btns"><button class="btn primary" data-act="close" data-fk="dlg-ok">Done</button></div></div>`);
    }

    function sheetForward(v) {
      const wrong = forwardWrong(v);
      const ok = !wrong && v.addr.trim() && v.port.trim();
      return sheetWrap(`${sheetHead('Send connections elsewhere', 'forward.cx decides then, in the place of the program that decides now.')}
        <div class="sh-body">
          <label class="lab" for="fa-${uid}">Address</label>
          <input class="field sign" id="fa-${uid}" data-in="v.addr" data-fk="f-addr" value="${esc(v.addr)}" placeholder="192.0.2.7" inputmode="text" autocapitalize="off" autocomplete="off" spellcheck="false">
          <label class="lab" for="fp-${uid}">Port</label>
          <input class="field sign" id="fp-${uid}" data-in="v.port" data-fk="f-port" value="${esc(v.port)}" placeholder="8443" inputmode="numeric" autocomplete="off">
          <p class="hint${wrong ? ' bad' : ''}">${wrong ? esc(wrong) : 'Every connection that neither list names goes there, and not where it was going. Names and pings pass as before.'}</p>
        </div>
        <div class="sh-foot"><div class="sh-btns"><button class="btn" data-act="close">Cancel</button><button class="btn primary" data-act="submit" ${ok ? '' : 'disabled'}>Start</button></div></div>`);
    }

    function logLine(l) {
      let out = '';
      for (const ch of String(l)) {
        const c = ch.codePointAt(0);
        if (c < 0x20 || c === 0x7f) out += `<span class="esc">\\x${c.toString(16).padStart(2, '0')}</span>`;
        else out += esc(ch);
      }
      return /fail|cannot|error/i.test(l) ? `<span class="bad">${out}</span>` : out;
    }

    // What an instance may do for as long as its program runs, as
    // "tuntap cx list" says it: what it may ask of tuntap, and the events
    // it is told.
    const controlSays = {
      status: 'read the status',
      lists: 'change the allow and deny lists',
      tunnel: 'take the adapter up and down',
      decide: 'decide of the connections the lists do not name',
      forward: 'forward a connection to another place',
      process: 'be the end of a connection',
      ports: 'open ports at the address of CX TUNTAP',
    };
    function cxStanding(i) {
      const notes = [];
      const control = i.control || [], events = i.events || [];
      if (i.decides) notes.push('Decides of the connections the lists do not name');
      if ((i.ports || []).length) notes.push(`Has open ports at the address of CX TUNTAP: ${i.ports.join(', ')}`);
      if (control.length) notes.push(`May ask CX TUNTAP to ${control.map((w) => controlSays[w] || w).join(', ')}`);
      if (events.length) notes.push(`Is told these events: ${events.join(', ')}`);
      return notes;
    }

    function sheetLogs(name, v) {
      const i = cxByName(name);
      if (!i) return '';
      const cv = cxView(i);
      const lines = app.w.logs[name] || [];
      const running = i.state === 'running';
      const restart = { never: 'Never restarted', 'on-failure': 'Restarted when it fails', always: 'Always restarted' }[i.restart];
      const meta = [
        `${[i.file, ...i.args].join(' ')}`,
        i.run ? 'Run once, not saved' : restart,
        `At most ${memText(i.memory).replace(/(\d)([MG])/, '$1 $2')}`,
        i.enable.length ? `May use the ${i.enable.join(' and ')} ${i.enable.length > 1 ? 'libraries' : 'library'}` : 'No system library',
        i.autostart ? (phone() ? 'Starts with CX TUNTAP' : 'Starts with the service') : 'Started by hand',
        ...cxStanding(i),
      ];
      const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);
      return sheetWrap(`${sheetHead(esc(name), `${cv.state}, ${cv.sub}${cv.err ? `. ${esc(cap(cv.err))}.` : ''}`, mark(cv.m, 22))}
        <div class="log-bar">
          ${running ? `<button class="btn small" data-act="cxStop" data-arg="${esc(name)}" data-fk="log-main">${icon('stop', 12)} Stop</button>` : `<button class="btn small primary" data-act="cxStart" data-arg="${esc(name)}" data-fk="log-main" ${i.state === 'stopping' ? 'disabled' : ''}>${icon('play', 12)} Start</button>`}
          <button class="btn small" data-act="cxRestart" data-arg="${esc(name)}" ${i.state === 'stopping' ? 'disabled' : ''}>${icon('restart', 14)} Restart</button>
          <span class="spacer"></span>
          <label class="checkrow follow"><input type="checkbox" data-in="v.follow" ${v.follow ? 'checked' : ''}> Follow</label>
          <button class="iconbtn" data-act="copy" data-arg="${esc(lines.join('\n'))}" data-id="the log" aria-label="Copy the log" title="Copy the log">${icon('copy')}</button>
        </div>
        <div class="log" tabindex="0" aria-label="Log of ${esc(name)}" data-follow="${v.follow}">${lines.length ? lines.map(logLine).join('\n') : '<span class="log-empty">The program has printed nothing yet.</span>'}</div>
        <p class="log-meta">${meta.map(esc).join('. ')}.</p>
        <div class="sh-foot">${cli(`tuntap cx logs ${name}`)}<div class="sh-btns"><button class="btn ghost left" data-act="confirm" data-arg="removeCx" data-id="${esc(name)}"${phone() ? ' hidden' : ''}>Remove…</button><button class="btn primary" data-act="close" data-fk="dlg-ok">Done</button></div></div>`, true);
    }

    const MEM = [64, 128, 256, 512, 1024].map((m) => m * MiB);

    function programFields(v, withName) {
      const taken = withName && app.w.cx.some((i) => i.name === v.name.trim());
      // What is wrong with the name is said as the service would say it,
      // before the command is run. An empty field says nothing yet.
      const badName = withName && v.name.trim() ? nameWrong(v.name.trim()) : '';
      return {
        html: `<label class="lab" for="pf-${uid}">File</label>
          <select class="field" id="pf-${uid}" data-in="v.file" data-fk="f-file">${app.w.folder.map((f) => `<option ${f === v.file ? 'selected' : ''}>${esc(f)}</option>`).join('')}</select>
          <p class="hint">The .cx files in the folder of the CX programs. <button class="linkbtn" data-act="openFolder">Open the folder</button></p>
          ${withName ? `<label class="lab" for="pn-${uid}">Name</label><input class="field sign" id="pn-${uid}" data-in="v.name" data-fk="f-name" value="${esc(v.name)}" spellcheck="false" aria-invalid="${!!(taken || badName)}">
          ${taken ? '<p class="hint bad">A program with this name exists.</p>' : badName ? `<p class="hint bad">${esc(badName)}</p>` : '<p class="hint">How the program is shown, and called at the CLI.</p>'}` : ''}
          <label class="lab" for="pr-${uid}">Arguments</label>
          <input class="field mono" id="pr-${uid}" data-in="v.args" data-fk="f-args" value="${esc(v.args)}" placeholder="--mode fast" spellcheck="false">
          <div class="two">
            ${withName ? `<div><label class="lab" for="ps-${uid}">Restart</label><select class="field" id="ps-${uid}" data-in="v.restart">${[['never', 'Never'], ['on-failure', 'When it fails'], ['always', 'Always']].map(([k, l]) => `<option value="${k}" ${v.restart === k ? 'selected' : ''}>${l}</option>`).join('')}</select></div>` : ''}
            <div><label class="lab" for="pm-${uid}">Memory, at most</label><select class="field" id="pm-${uid}" data-in="v.memory">${MEM.map((m) => `<option value="${m}" ${String(m) === v.memory ? 'selected' : ''}>${memText(m).replace('MiB', ' MiB').replace('GiB', ' GiB')}</option>`).join('')}</select></div>
          </div>
          <label class="checkrow"><input type="checkbox" data-in="v.file_" ${v.file_ ? 'checked' : ''}><span>May read and write files<small>The file library of CX, in the program's own folder.</small></span></label>
          <label class="checkrow"><input type="checkbox" data-in="v.net" ${v.net ? 'checked' : ''}><span>May open network connections<small>The net library of CX.</small></span></label>`,
        ok: !!v.file && (!withName || (v.name.trim() && !taken && !badName)),
      };
    }

    function programFlags(v, withName) {
      const f = [];
      if (withName && v.autostart) f.push('-autostart');
      if (withName && v.restart !== 'never') f.push(`-restart ${v.restart}`);
      if (Number(v.memory) !== 256 * MiB) f.push(`-memory ${memText(Number(v.memory))}`);
      const libs = [v.file_ ? 'file' : '', v.net ? 'net' : ''].filter(Boolean);
      if (libs.length) f.push(`-enable ${libs.join(',')}`);
      return f;
    }

    function sheetAddProgram(v) {
      const pf = programFields(v, true);
      const args = splitArgs(v.args).map(shellArg);
      const cmd = ['tuntap cx add', ...programFlags(v, true), v.name.trim() || '<name>', v.file, ...args].join(' ');
      return sheetWrap(`${sheetHead('Add a CX program', 'It is kept in config.json, and starts with Start or with the service.')}
        <div class="sh-body">${pf.html}
          <label class="checkrow"><input type="checkbox" data-in="v.autostart" ${v.autostart ? 'checked' : ''}><span>Start it with the service</span></label>
        </div>
        <div class="sh-foot">${cli(cmd)}<div class="sh-btns"><button class="btn" data-act="close">Cancel</button><button class="btn primary" data-act="submit" ${pf.ok ? '' : 'disabled'}>Add program</button></div></div>`, true);
    }

    function sheetRun(v) {
      const pf = programFields(v, false);
      const args = splitArgs(v.args).map(shellArg);
      const cmd = ['tuntap cx run', ...programFlags(v, false), v.file, ...args].join(' ');
      return sheetWrap(`${sheetHead('Run a program once', 'It is not saved, and it is named after its file. Its log opens when it starts.')}
        <div class="sh-body">${pf.html}</div>
        <div class="sh-foot">${cli(cmd)}<div class="sh-btns"><button class="btn" data-act="close">Cancel</button><button class="btn primary" data-act="submit" ${pf.ok ? '' : 'disabled'}>${icon('play', 12)} Run</button></div></div>`, true);
    }

    function dialogConfirm(id) {
      const [what, ...rest] = id.split('|');
      const arg = rest.join('|');
      let title = '';
      let text = '';
      let cmd = '';
      let btn = 'Remove';
      if (what === 'removeRule') {
        const list = arg.slice(0, arg.indexOf(':'));
        const rule = arg.slice(arg.indexOf(':') + 1);
        title = `Take ${esc(rule)} out of the ${list} list?`;
        text = list === 'allow' ? 'What it let pass is judged again: by another allow rule, or else by the default, deny.' : 'What it dropped is judged by the allow list again.';
        cmd = `tuntap ${list} remove ${rule}`;
        btn = 'Take it out';
      } else if (what === 'removeCx') {
        title = `Remove ${esc(arg)}?`;
        const i = cxByName(arg);
        // A program that was run once is not in config.json (S5-21).
        text = i && i.run ? 'It was run once, and is not in config.json. It is taken off the list.'
          : `${i && i.state === 'running' ? 'It stops, and it' : 'It'} is taken out of config.json.`;
        text += ' Its log and its folder stay.';
        cmd = `tuntap cx remove ${arg}`;
      } else if (what === 'stopDecider') {
        title = `Stop ${esc(arg)}?`;
        text = 'No program decides then. What the allow list does not name is dropped, and most apps have no internet.';
        btn = 'Stop it';
      }
      return dialogWrap(`<h2 id="sh-${uid}">${title}</h2><p>${text}</p>${cli(cmd)}
        <div class="sh-btns"><button class="btn" data-act="close" data-fk="dlg-cancel">Cancel</button><button class="btn danger" data-act="confirmYes" data-fk="dlg-ok">${btn}</button></div>`);
    }

    // Menus

    function menuItems() {
      const m = app.ui.menu;
      const s = st();
      const w = app.w;
      const item = (label, act, arg, id, extra = {}) => ({ label, act, arg, id, ...extra });
      const sep = { sep: true };
      switch (m.type) {
        case 'main': {
          const ok = !!s && !w.badconfig;
          if (phone()) {
            return [
              item('This phone…', 'sheet', 'phone', '', { off: !ok }),
              item('Kill switch…', 'killPage', '', '', { off: !ok }),
              item('Copy my address', 'copy', s ? both(s) : '', 'your address', { off: !ok }),
              sep,
              item('About CX TUNTAP', 'sheet', 'about'),
            ];
          }
          return [
            item('This machine…', 'sheet', 'machine', '', { off: !ok }),
            item('Copy my address', 'copy', s ? both(s) : '', 'your address', { off: !ok, key: s && s.address }),
            sep,
            item('Open config.json', 'openConfig'),
            item('Open the CX folder', 'openFolder'),
            sep,
            ...(linux() ? [] : [item('Keep open as a window', 'pin', '', '', { check: app.ui.pinned })]),
            item('Start at sign-in', 'signIn', '', '', { check: app.ui.signIn }),
            sep,
            item('About CX TUNTAP', 'sheet', 'about'),
            item('Quit CX TUNTAP', 'quit', '', '', { small: 'The service and the adapter keep running', key: `${mod()} Q` }),
          ];
        }
        case 'rule': {
          const i = m.id.indexOf(':');
          const list = m.id.slice(0, i);
          const rule = m.id.slice(i + 1);
          const other = list === 'allow' ? 'deny' : 'allow';
          return [
            item('Copy', 'copy', rule, 'the rule'),
            item(`Move to the ${other} list`, 'moveRule', m.id),
            sep,
            item('Take it out…', 'confirm', 'removeRule', m.id, { danger: true }),
          ];
        }
        case 'conn': {
          const c = w.conns[Number(m.id)];
          if (!c) return [];
          const r = otherEnd(c);
          const one = r.addr.includes(':') ? `${r.addr}/128` : `${r.addr}/32`;
          const rule = c.verdict === 'allow' ? '' : denies(s.filter, r.addr, c.protocol, r.port);
          return [
            c.verdict === 'allow'
              ? item(`Deny ${r.addr}…`, 'sheet', 'addRule', 'deny', { v: r.addr })
              : rule
                ? item(`Take deny ${rule} out…`, 'confirm', 'removeRule', `deny:${rule}`, { danger: true })
                : item(`Allow ${r.addr}…`, 'sheet', 'addRule', 'allow', { v: r.addr }),
            item('Check in the lists', 'checkIn', r.addr),
            item('Copy address', 'copy', r.addr, 'the address'),
            sep,
            { head: true, label: `${c.verdict === 'allow' ? 'Passed' : 'Dropped'} ${c.direction === 'out' ? 'going out' : 'coming in'}`, small: `${c.src}${c.src_port ? `:${c.src_port}` : ''} to ${c.dst}${c.dst_port ? `:${c.dst_port}` : ''}, first seen ${dur(Date.now() - c.first_seen)} ago`, one },
          ];
        }
        case 'cx': {
          const i = cxByName(m.id);
          if (!i) return [];
          const running = i.state === 'running';
          if (phone()) {
            const start = mayDecide(i) ? 'Let it decide' : 'Start';
            return [
              running ? item(i.decides ? 'Stop…' : 'Stop', 'cxStop', i.name) : item(i.name === 'forward' ? `${start}…` : start, 'cxStart', i.name, '', { off: i.state === 'stopping' }),
              ...(running && i.name === 'forward' ? [item('Another address…', 'sheet', 'forward')] : []),
              item('Restart', 'cxRestart', i.name, '', { off: !running }),
              item('Show the log', 'sheet', 'logs', i.name),
            ];
          }
          return [
            running ? item('Stop', 'cxStop', i.name) : item('Start', 'cxStart', i.name, '', { off: i.state === 'stopping' }),
            item('Restart', 'cxRestart', i.name, '', { off: i.state === 'stopping' }),
            item('Show the log', 'sheet', 'logs', i.name),
            sep,
            item('Remove…', 'confirm', 'removeCx', i.name, { danger: true }),
          ];
        }
        default:
          return [];
      }
    }

    function menuHTML() {
      const items = menuItems();
      return `<div class="menu${app.ui.fresh.menu ? ' enter' : ''}" role="menu" data-menu-of="${app.ui.menu.type}">${items
        .map((it) => {
          if (it.sep) return '<div class="mi-sep" role="separator"></div>';
          if (it.head) return `<div class="mi-head" role="presentation"><span>${esc(it.label)}<small>${esc(it.small)}</small></span></div>`;
          const check = it.check !== undefined ? (it.check ? icon('check', 14) : '') : '';
          return `<button class="mi${it.danger ? ' danger' : ''}" role="${it.check !== undefined ? 'menuitemcheckbox' : 'menuitem'}" ${it.check !== undefined ? `aria-checked="${it.check}"` : ''} data-act="${it.act}" data-arg="${esc(it.arg || '')}" data-id="${esc(it.id || '')}" ${it.v ? `data-v="${esc(it.v)}"` : ''} ${it.off ? 'disabled' : ''} tabindex="-1">
            <span>${check}</span><span>${esc(it.label)}${it.small ? `<small>${esc(it.small)}</small>` : ''}</span><span class="mi-k">${it.key && it.act !== 'copy' ? esc(it.key) : ''}</span></button>`;
        })
        .join('')}</div>`;
    }

    // The palette

    function palMatches(q) {
      const words = q.trim().toLowerCase().replace(/^tuntap\s+/, '');
      if (!words) return COMMANDS;
      return COMMANDS.filter(([name]) => name.startsWith(words) || words.startsWith(`${name} `) || words === name || name.includes(words));
    }

    function palHTML() {
      const p = app.ui.pal;
      const list = palMatches(p.q);
      const sel = Math.min(p.sel, Math.max(0, list.length - 1));
      const out = p.out.length
        ? `<div class="pal-out" aria-live="polite">${p.out
            .map((o) => `<span class="in">› ${esc(o.in)}</span>\n${o.bad ? `<span class="bad">${esc(o.text)}</span>` : esc(o.text)}`)
            .join('\n\n')}</div>`
        : '';
      return `<div class="pal${app.ui.fresh.pal ? ' enter' : ''}" role="dialog" aria-label="Commands">${out}
        <div class="pal-list" role="listbox" aria-label="Commands of the CLI">
          <p class="pal-h">${list.length ? 'The commands of CX TUNTAP. Tab fills one in, Enter runs it.' : 'No command starts so. Enter runs it anyway and shows the answer.'}</p>
          ${list
            .map(
              ([name, args, text], i) =>
                `<button class="pal-item" role="option" aria-selected="${i === sel}" data-act="palPick" data-arg="${esc(name)}" data-has-args="${args ? 1 : 0}" tabindex="-1"><code>${esc(name)}${args ? ` <i>${esc(args)}</i>` : ''}</code><span>${esc(text)}</span></button>`,
            )
            .join('')}
        </div></div>`;
    }

    // run is the CLI in the window: the program runs the command as
    // tuntap would, and shows what it said. The command line of the
    // window is cut into words as Windows cuts the command line of a
    // program, so quotes work there as they do in a command prompt.
    async function run(line) {
      const p = app.ui.pal;
      const text = String(line).trim().replace(/^tuntap\s+/, '');
      p.q = '';
      p.sel = 0;
      if (!text) return;
      const at = p.out.push({ in: text, text: '…', bad: false }) - 1;
      render();
      let r;
      try {
        r = await live.run({ line: text });
      } catch (e) {
        r = { code: 1, err: `The program did not answer: ${e && e.message ? e.message : e}` };
      }
      if (app.ui.pal !== p) return; // the command line was closed meanwhile
      const said = [r.out, r.err].map((x) => String(x || '').trim()).filter(Boolean).join('\n');
      p.out[at] = { in: text, text: said || '(the command said nothing)', bad: r.code !== 0 };
      if (r.world) take(r.world);
      else render();
    }

    // ----- Submit -----

    // submit asks the service for what the sheet says. The sheet closes
    // when it went well; when it did not, it stays as it was, and what the
    // service said is shown.
    function submit() {
      const sh = app.ui.sheet;
      if (!sh) return;
      const v = sh.v;
      let asked;
      if (sh.type === 'addRule') {
        const p = checkRule(v);
        if (!p.ok) return;
        asked = addRule(v.list, p.rule);
      } else if (sh.type === 'addProgram') {
        if (!programFields(v, true).ok) return;
        asked = addProgram(v);
      } else if (sh.type === 'forward') {
        if (forwardWrong(v) || !v.addr.trim() || !v.port.trim()) return;
        asked = cxStart('forward', [v.addr.trim(), v.port.trim()]);
      } else if (sh.type === 'run') {
        if (!programFields(v, false).ok) return;
        app.ui.tab = 'programs';
        app.ui.sheet = null;
        doing(runOnce(v));
        return;
      } else return;
      doing(asked.then((ok) => {
        if (!ok) return;
        app.ui.sheet = null;
        if (sh.type === 'addRule' && app.ui.tab !== 'traffic') app.ui.tab = 'lists';
        if (sh.type === 'addProgram') app.ui.tab = 'programs';
      }));
    }

    function confirmYes() {
      const [what, ...rest] = app.ui.sheet.id.split('|');
      const arg = rest.join('|');
      app.ui.sheet = null;
      let asked;
      if (what === 'removeRule') {
        const i = arg.indexOf(':');
        asked = removeRule(arg.slice(0, i), arg.slice(i + 1));
      } else if (what === 'removeCx') {
        // A program that runs is stopped first: the service does not take
        // away what runs.
        asked = (async () => {
          const i = cxByName(arg);
          if (i && i.state === 'running' && !(await cxStop(arg, true))) return false;
          return cxRemove(arg);
        })();
      } else if (what === 'stopDecider') {
        asked = cxStop(arg);
      } else return;
      doing(asked);
    }

    // ----- Actions -----

    function act(name, arg, id, el) {
      const ui = app.ui;
      const w = app.w;
      switch (name) {
        case 'noop':
          return false;
        case 'tab':
          ui.tab = arg;
          ui.menu = null;
          ui.kill = false;
          ui.refocus = `[data-fk="tab-${arg}"]`;
          break;
        case 'menu':
          openMenu(arg, id);
          break;
        case 'sheet': {
          const v = el.dataset.v;
          if (arg === 'addRule') {
            let text = v || '';
            if (text && parseIP(text)) text = text.includes(':') ? `${text}/128` : `${text}/32`;
            openSheet('addRule', id || 'allow', { text, list: id || 'allow' });
          } else if (arg === 'about') openSheet('about');
          else openSheet(arg, id);
          break;
        }
        case 'confirm':
          openSheet('confirm', `${arg}|${id}`);
          break;
        case 'confirmYes':
          confirmYes();
          break;
        case 'close':
          closeTop();
          break;
        case 'submit':
          submit();
          break;
        case 'setv':
          ui.sheet.v[arg] = id;
          break;
        case 'fixRule':
          ui.sheet.v.text = arg;
          ui.refocus = '[data-fk="f-text"]';
          break;
        case 'toggleUp':
          doing(toggleUp());
          break;
        case 'retry':
          doing(Promise.resolve(retry()));
          break;
        case 'startService':
          doing(ask('startService').then((r) => {
            if (r && !r.error) {
              take(r);
              toast('The service runs.');
            }
          }));
          break;
        case 'elevate':
          // On Windows the program runs as administrator by its manifest,
          // so the service does not say no there. Where it does, asking
          // again is all the window can do. On Linux the desktop asks for the
          // password, and the window shows the adapter when it was given.
          doing(ask('elevate').then((r) => r && !r.error && take(r)));
          break;
        case 'allowRoute':
          doing(addRule('allow', st().routes[0]));
          break;
        case 'copy':
          copy(arg, id || 'it');
          ui.menu = null;
          break;
        case 'openConfig':
        case 'openFolder':
          ui.menu = null;
          doing(ask(name));
          break;
        case 'pin':
          // "Keep open as a window" is a window that stays: it has a title
          // bar, a button in the taskbar, and it does not go back to the
          // tray when it loses the focus.
          ui.menu = null;
          if (linux()) {
            // The window is always one that is kept open: this puts it away.
            live.call('setPinned', { on: false });
            break;
          }
          ui.pinned = !ui.pinned;
          live.call('setPinned', { on: ui.pinned });
          if (!ui.pinned) live.call('hide', {});
          break;
        case 'minimize':
          live.call('minimize', {});
          break;
        case 'killSwitch': {
          ui.menu = null;
          const on = !st().kill_switch;
          doing(change(['kill-switch', on ? 'on' : 'off'], on
            ? 'The kill switch is on: when the capture ends by itself, nothing leaves this machine until it is on again.'
            : 'The kill switch is off: when the capture ends by itself, this machine uses the internet as before.'));
          break;
        }
        case 'captureSwitch': {
          ui.menu = null;
          const on = !st().capture;
          doing(change(['capture', on ? 'on' : 'off'], on
            ? 'The traffic of the machine is captured: what its programs send comes into the adapter, and what the lists let through goes on by the network card. Nothing comes into the machine from outside while it is on.'
            : 'The traffic of the machine is not captured: what its programs send goes by the network card.'));
          break;
        }
        case 'signIn': {
          ui.menu = null;
          const on = !ui.signIn;
          doing(ask('setSignIn', { on }).then((r) => {
            if (r && !r.error) {
              app.ui.signIn = on;
              toast(on ? 'CX TUNTAP opens in the tray at sign-in.' : 'CX TUNTAP no longer opens at sign-in.');
              live.refresh();
            }
          }));
          break;
        }
        case 'quit':
          ui.menu = null;
          live.call('quit', {});
          break;
        case 'undo':
          if (ui.toast && ui.toast.undo) ui.toast.undo();
          ui.toast = { text: 'Undone.', id: Math.random() };
          ui.fresh.toast = true;
          break;
        case 'toastClose':
          ui.toast = null;
          break;
        case 'verdict':
          ui.traffic.verdict = arg;
          break;
        case 'find':
          ui.traffic.findOpen = !ui.traffic.findOpen;
          if (!ui.traffic.findOpen) ui.traffic.find = '';
          else ui.refocus = '[data-fk="find"]';
          break;
        case 'pause':
          ui.traffic.paused = !ui.traffic.paused;
          if (!ui.traffic.paused) live.refresh();
          break;
        case 'moveRule': {
          const i = arg.indexOf(':');
          const list = arg.slice(0, i);
          const rule = arg.slice(i + 1);
          const other = list === 'allow' ? 'deny' : 'allow';
          ui.menu = null;
          doing((async () => {
            if (!(await removeRule(list, rule, true))) return;
            if (!(await addRule(other, rule, true))) return;
            toast(`Moved ${rule} to the ${other} list.`, () => doing((async () => {
              if (!(await removeRule(other, rule, true))) return;
              await addRule(list, rule, true);
            })()));
          })());
          break;
        }
        case 'checkIn':
          ui.menu = null;
          ui.kill = false;
          ui.tab = 'lists';
          ui.check = arg;
          break;
        case 'killPage':
          ui.menu = null;
          ui.sheet = null;
          ui.kill = true;
          break;
        case 'vpnSettings':
          ask('vpnSettings').then(() => render());
          break;
        case 'cxStart':
          ui.menu = null;
          if (phone() && arg === 'forward') {
            openSheet('forward');
            break;
          }
          doing(cxStart(arg));
          break;
        case 'cxStop':
          ui.menu = null;
          if (phone() && (cxByName(arg) || {}).decides) {
            openSheet('confirm', `stopDecider|${arg}`);
            break;
          }
          doing(cxStop(arg));
          break;
        case 'cxRestart':
          ui.menu = null;
          doing(cxRestart(arg));
          break;
        case 'openPal':
          if (!ui.pal) openPal();
          break;
        case 'palPick': {
          const has = el.dataset.hasArgs === '1';
          if (has) {
            ui.pal.q = `${arg} `;
            ui.focusCmd = true;
          } else run(arg);
          ui.focusCmd = true;
          break;
        }
        default:
          return false;
      }
      return true;
    }

    // ----- Events -----

    container.addEventListener('click', (e) => {
      const ui = app.ui;
      const el = e.target.closest('[data-act]');
      if (ui.menu && !e.target.closest('.menu') && !(el && el.dataset.act === 'menu')) {
        ui.menu = null;
        render();
        return;
      }
      if (!el || !container.contains(el)) return;
      if (el.dataset.act === 'openPal' && e.target.closest('.cmd-in') === null && ui.pal) return;
      if (act(el.dataset.act, el.dataset.arg, el.dataset.id, el, e) !== false) render();
    });

    container.addEventListener('contextmenu', (e) => {
      const row = e.target.closest('.row[data-menu]');
      if (!row || !container.contains(row)) return;
      app.ui.menu = null;
      openMenu(row.dataset.menu, row.dataset.id);
      render();
    });

    container.addEventListener('focusin', (e) => {
      if (rendering) return;
      if (e.target.dataset && e.target.dataset.in === 'cmd' && !app.ui.pal) {
        openPal();
        render();
      }
    });

    container.addEventListener('input', (e) => {
      const k = e.target.dataset.in;
      if (!k) return;
      const val = e.target.type === 'checkbox' ? e.target.checked : e.target.value;
      const ui = app.ui;
      if (k === 'cmd') {
        if (!ui.pal) openPal();
        ui.pal.q = val;
        ui.pal.sel = 0;
      } else if (k === 'check') ui.check = val;
      else if (k === 'find') ui.traffic.find = val;
      else if (k.startsWith('v.') && ui.sheet) {
        const f = k.slice(2);
        ui.sheet.v[f] = val;
        if (f === 'name') ui.sheet.v.named = true;
        if (f === 'file' && ui.sheet.type === 'addProgram' && !ui.sheet.v.named) ui.sheet.v.name = nameOf(val);
      }
      render();
    });

    // The keys are heard on the document, and not on the container: while
    // nothing has the focus, as when the window has just opened or after a
    // click beside the buttons, a key goes to the body, which is around the
    // container. Esc and the command line were dead then (seen on macOS, 23
    // December 2026).
    document.addEventListener('keydown', (e) => onKey(e));
    container.addEventListener('submit', (e) => e.preventDefault());

    function onKey(e) {
      const ui = app.ui;
      const modKey = ui.platform === 'mac' ? e.metaKey : e.ctrlKey;
      const t = e.target;
      if (e.key === 'Escape') {
        e.preventDefault();
        if (closeTop()) render();
        else if (!ui.pinned && !phone()) live.call('hide', {});
        return;
      }
      if (modKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openPal();
        render();
        return;
      }
      if (modKey && /^[1-3]$/.test(e.key) && !app.w.fail && !app.w.badconfig) {
        e.preventDefault();
        act('tab', ['lists', 'traffic', 'programs'][Number(e.key) - 1]);
        render();
        return;
      }
      if (modKey && e.key.toLowerCase() === 'n' && st() && !app.w.badconfig) {
        e.preventDefault();
        const map = { lists: 'addRule', programs: 'addProgram' };
        if (map[ui.tab]) {
          openSheet(map[ui.tab], ui.tab === 'lists' ? 'allow' : '');
          render();
        }
        return;
      }
      if (modKey && e.key.toLowerCase() === 'f' && ui.tab === 'traffic') {
        e.preventDefault();
        ui.traffic.findOpen = true;
        ui.refocus = '[data-fk="find"]';
        render();
        return;
      }
      // The menu: arrows move, Enter chooses.
      if (ui.menu && t.closest && t.closest('.menu')) {
        const items = [...container.querySelectorAll('.menu .mi:not(:disabled)')];
        const i = items.indexOf(t);
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          const n = items[(i + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length];
          if (n) n.focus();
        }
        return;
      }
      // The palette.
      if (ui.pal && t.dataset && t.dataset.in === 'cmd') {
        const list = palMatches(ui.pal.q);
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          ui.pal.sel = (Math.min(ui.pal.sel, list.length - 1) + (e.key === 'ArrowDown' ? 1 : -1) + list.length) % Math.max(1, list.length);
          render();
        } else if (e.key === 'Tab' && list.length) {
          e.preventDefault();
          const [name, args] = list[Math.min(ui.pal.sel, list.length - 1)];
          ui.pal.q = `${name}${args ? ' ' : ''}`;
          render();
        } else if (e.key === 'Enter') {
          e.preventDefault();
          const q = ui.pal.q.trim();
          const exact = COMMANDS.some(([n]) => q === n || q.startsWith(`${n} `));
          if (!exact && list.length && q && !q.includes(' ')) {
            const [name, args] = list[Math.min(ui.pal.sel, list.length - 1)];
            if (args) ui.pal.q = `${name} `;
            else run(name);
          } else run(q);
          render();
        }
        return;
      }
      // A row works as a button.
      if ((e.key === 'Enter' || e.key === ' ') && t.classList && t.classList.contains('row') && t.dataset.act) {
        e.preventDefault();
        t.click();
        return;
      }
      if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
        const row = t.closest && t.closest('.row[data-menu]');
        if (row) {
          e.preventDefault();
          openMenu(row.dataset.menu, row.dataset.id);
          render();
        }
        return;
      }
      // Enter in a form of a sheet adds.
      if (e.key === 'Enter' && ui.sheet && t.tagName === 'INPUT' && t.type !== 'checkbox') {
        e.preventDefault();
        submit();
        render();
        return;
      }
      // Arrows move between the tabs.
      if ((e.key === 'ArrowRight' || e.key === 'ArrowLeft') && t.getAttribute && t.getAttribute('role') === 'tab') {
        const ids = ['lists', 'traffic', 'programs'];
        const i = ids.indexOf(ui.tab);
        act('tab', ids[(i + (e.key === 'ArrowRight' ? 1 : -1) + 3) % 3]);
        render();
      }
    }

    // ----- Render, keeping focus and scroll -----

    const uid = Math.random().toString(36).slice(2, 7);
    let rendering = false;

    function render() {
      rendering = true;
      try {
        draw();
      } finally {
        rendering = false;
      }
    }

    function draw() {
      const ui = app.ui;
      const active = document.activeElement;
      let fk = null;
      let sel = null;
      if (active && container.contains(active) && active.dataset) {
        fk = active.dataset.fk || null;
        if (fk && typeof active.selectionStart === 'number') {
          try {
            sel = [active.selectionStart, active.selectionEnd];
          } catch (err) {
            sel = null;
          }
        }
      }
      const paneEl = container.querySelector('.pane');
      const scroll = paneEl ? [paneEl.dataset.pane, paneEl.scrollTop] : null;
      const logEl = container.querySelector('.log');
      const logScroll = logEl ? logEl.scrollTop : 0;

      if (phone() && app.mounted) {
        const now = document.createElement('template');
        now.innerHTML = html();
        morph(container, now.content);
      } else container.innerHTML = html();

      const np = container.querySelector('.pane');
      if (np && scroll && scroll[0] === np.dataset.pane) np.scrollTop = scroll[1];
      const nl = container.querySelector('.log');
      if (nl) nl.scrollTop = nl.dataset.follow === 'true' ? nl.scrollHeight : logScroll;

      let target = null;
      if (ui.focusMenu) target = container.querySelector('.menu .mi:not(:disabled)');
      else if (ui.focusCmd) target = container.querySelector('[data-fk="cmd"]');
      else if (ui.focusFirst) target = container.querySelector('.sheet input, .sheet select, .dialog [data-fk="dlg-ok"], .sheet [data-fk="dlg-ok"], .sheet [data-fk="log-main"]');
      else if (ui.refocus) target = container.querySelector(ui.refocus);
      else if (fk) target = container.querySelector(`[data-fk="${cssEsc(fk)}"]`);
      if (target && !(phone() && target === document.activeElement)) {
        target.focus({ preventScroll: true });
        if (target === container.querySelector(`[data-fk="${cssEsc(fk || '')}"]`) && sel && typeof target.setSelectionRange === 'function') {
          try {
            target.setSelectionRange(sel[0], sel[1]);
          } catch (err) {
            /* not a text field */
          }
        } else if (ui.focusCmd && typeof target.setSelectionRange === 'function') {
          const n = target.value.length;
          target.setSelectionRange(n, n);
        }
      }
      ui.focusMenu = ui.focusCmd = ui.focusFirst = false;
      ui.refocus = null;
      placeMenu();
      ui.fresh = {};
      app.mounted = true;
      if (app.opts.onRender) app.opts.onRender(app);
    }

    function placeMenu() {
      const m = app.ui.menu;
      if (!m) return;
      const menu = container.querySelector('.menu');
      const win = container.querySelector('.tt');
      const anchor = container.querySelector(`[data-act="menu"][data-arg="${m.type}"][data-id="${cssEsc(m.id)}"]`) || container.querySelector(`.row[data-menu="${m.type}"][data-id="${cssEsc(m.id)}"]`);
      if (!menu || !win || !anchor) return;
      const wr = win.getBoundingClientRect();
      const ar = anchor.getBoundingClientRect();
      const scale = wr.width / win.offsetWidth || 1;
      const mw = menu.offsetWidth;
      const mh = menu.offsetHeight;
      let left = (ar.right - wr.left) / scale - mw;
      let top = (ar.bottom - wr.top) / scale + 4;
      if (top + mh > win.offsetHeight - 8) top = (ar.top - wr.top) / scale - mh - 4;
      left = Math.max(8, Math.min(left, win.offsetWidth - mw - 8));
      top = Math.max(8, top);
      menu.style.left = `${left}px`;
      menu.style.top = `${top}px`;
    }

    if (opts.toast) toast(opts.toast, opts.toastUndo ? () => {} : null, true);
    if (opts.sheet) openSheet(opts.sheet[0], opts.sheet[1], opts.sheet[2]);
    if (opts.menu) openMenu(opts.menu[0], opts.menu[1]);
    if (opts.palette) openPal(opts.palette.q || '');

    app.render = render;
    app.set = (k, v) => {
      app.ui[k] = v;
      render();
    };
    // take is how the program gives the page a new world between two
    // commands; busyNow says whether somebody is in the middle of typing,
    // when the window must not be drawn again. On a phone the field stays
    // (morph), also when it has the focus and the keyboard is closed.
    app.take = (w) => take(w);
    // back is the back key of a phone: it closes what lies on top, and says
    // whether there was something.
    app.back = () => {
      const was = closeTop();
      if (was) render();
      return was;
    };
    app.busyNow = () => {
      const a = document.activeElement;
      return (!phone() && !!(a && a.matches && a.matches('.tt input, .tt select, .tt textarea'))) ||
        !!(window.getSelection && !window.getSelection().isCollapsed);
    };
    app.key = onKey;

    render();

    return app;
  }

  // ---------- The ticker: times that move ----------
  //
  // The times of the world are moments (milliseconds since 1970); what is
  // shown is how long ago. The ticker says it again every second, in
  // place, without drawing the window again.

  setInterval(() => {
    document.querySelectorAll('[data-ago]').forEach((el) => {
      const f = AGO[el.dataset.fmt] || AGO.ago;
      el.textContent = f(Number(el.dataset.ago));
    });
  }, 1000);

  window.TT = { mount, mark, icon, COMMANDS };
})();
