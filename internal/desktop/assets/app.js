// The small tuntap window, as the program shows it.
//
// TT.mount(container, options) draws one window into container and makes
// it work against the service, through live: what the program gives the
// page (main.js). The forms of it are those of the design of the window
// (new-app-ui), which shows the same window against sample data.
//
// Options: live (main.js), world (the world as the service says it is
// now), theme ("light" or "dark"), platform ("win" or "mac"), and onRender,
// called after every drawing with the app.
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
  const LIVE = 3 * MIN; // a peer is heard when its handshake is newer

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
    heard: (t) => `hub, heard ${dur(Date.now() - t)} ago`,
    for: (t) => dur(Date.now() - t),
    in: (t) => (t > Date.now() ? `in ${dur(t - Date.now())}` : 'now'),
  };
  const ago = (t, fmt = 'ago') => `<span data-ago="${esc(t)}" data-fmt="${esc(fmt)}">${esc(AGO[fmt](t))}</span>`;

  const shortKey = (k) => `${k.slice(0, 6)}…${k.slice(-4)}`;

  function base64(hex) {
    let bin = '';
    for (let i = 0; i < hex.length; i += 2) bin += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
    return btoa(bin);
  }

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
    const r = parseRule(ruleText);
    const ip = parseIP(ipText);
    if (!r.ok || !ip || ip.v !== r.v) return false;
    const shift = BigInt(r.len - r.bits);
    return ip.n >> shift === r.n >> shift;
  }

  // judge says what the filter does with an address: deny is checked
  // first, then allow, then the default.
  function judge(filter, addr) {
    const d = filter.deny.find((r) => contains(r, addr));
    if (d) return { pass: false, list: 'deny', rule: d };
    const a = filter.allow.find((r) => contains(r, addr));
    if (a) return { pass: true, list: 'allow', rule: a };
    return { pass: filter.default === 'allow', list: 'default' };
  }

  // hubUse says what the lists of a hub make of one of its clients
  // (S6-05), from what the service says of each address of the client:
  // whether the hub forwards for it, which only a rule of the deny list
  // stops, and whether it reaches the hub itself. null for a peer that the
  // service said nothing of: the peer of a client, or an older service.
  function hubUse(p) {
    const use = p.use || [];
    if (!use.length) return null;
    const all = use.every((u) => u.forwarded);
    const none = use.every((u) => !u.forwarded);
    const rules = (list) => [...new Set(list.filter(Boolean))].join(', ');
    // short is for a row, where a long line is cut; text is the whole of it.
    let short, text;
    if (all) short = text = 'May use the hub';
    else if (none) {
      short = 'Forwarded nothing';
      text = `Forwarded nothing: deny ${rules(use.map((u) => u.denied_by))}`;
    } else {
      short = 'Forwarded in part';
      text = use.map((u) => `${u.address} ${u.forwarded ? 'may use the hub' : `is forwarded nothing: deny ${u.denied_by}`}`).join('; ');
    }
    const why = (u) => (u.rule ? `${u.by} ${u.rule}` : 'the default');
    let reach;
    if (use.every((u) => u.hub)) reach = `May reach the hub itself: ${rules(use.map(why))}`;
    else if (use.every((u) => !u.hub)) reach = `May not reach the hub itself: ${rules(use.map(why))}`;
    else reach = use.map((u) => `${u.address} ${u.hub ? 'may reach' : 'may not reach'} the hub itself: ${why(u)}`).join('; ');
    return { all, none, short, text, reach };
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

  // ---------- The commands of the CLI ----------

  const COMMANDS = [
    ['status', '', 'show the state of the tunnel'],
    ['up', '', 'bring the adapter up'],
    ['down', '', 'take the adapter down'],
    ['key', '[-base64]', 'print the public key of this machine'],
    ['peer list', '', 'list the peers'],
    ['peer add', '<public-key> <address> [<endpoint>]', 'make another machine a peer'],
    ['peer remove', '<public-key>', 'take a peer away'],
    ['allow list', '', 'list the rules that let traffic pass'],
    ['allow add', '<rule>', 'let the traffic to an address or a network pass'],
    ['allow remove', '<rule>', 'take a rule away'],
    ['deny list', '', 'list the rules that drop traffic'],
    ['deny add', '<rule>', 'drop the traffic to an address or a network'],
    ['deny remove', '<rule>', 'take a rule away'],
    ['conns', '', 'show what passed and what was dropped'],
    ['cx list', '', 'list the CX programs and their state'],
    ['cx files', '', 'list the .cx files that a program can run'],
    ['cx add', '[-autostart] [-restart …] [-memory …] [-enable …] [-events …] [-control …] [-remote …] <name> <file.cx> [args]', 'keep a CX program in config.json'],
    ['cx start', '<name>', 'start a program'],
    ['cx stop', '<name>', 'ask a program to end'],
    ['cx restart', '<name>', 'stop a program and start it again'],
    ['cx logs', '<name>', 'show the last lines a program printed'],
    ['cx run', '[-memory …] [-enable …] [-events …] [-control …] <file.cx> [args]', 'run a CX program once'],
    ['cx remove', '<name>', 'take a program out of config.json'],
    ['cx open', '<name> <address|any> […]', 'let these peers start and stop a program from their machine'],
    ['cx close', '<name> [address …]', 'take that away again, from everybody with no address'],
    ['cx remote', '[-port N] [-lines N] <address> list | start|stop|restart|logs <name>', 'ask a peer for the programs it opened to this machine'],
    ['version', '', 'print the version'],
  ];

  // ---------- The window ----------

  function mount(container, opts = {}) {
    const app = {
      opts,
      w: opts.world,
      pending: false,
      ui: {
        tab: 'peers',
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
      },
    };
    const mod = () => (app.ui.platform === 'mac' ? '⌘' : 'Ctrl');
    // cxRights is what a CX process may do on the machine, for the notes
    // under the programs. On Windows it is not the service: it runs as
    // LOCAL SERVICE with a token of its own, of low rights, and it writes
    // only in the folder of its instance (S4-01; internal/svc,
    // cxtoken_windows.go). Where the service starts the process as itself
    // (cxproc_other.go), the note says that.
    const cxRights = () =>
      app.ui.platform === 'mac'
        ? 'Programs run with the rights of the tuntap service.'
        : 'A program does not have the rights of the tuntap service: it runs as LOCAL SERVICE with low rights, and can write only in its own folder.';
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
      return change(['up'], 'The tunnel is up.');
    }

    function goDown() {
      app.ui.going = 'down';
      return change(['down'], 'The tunnel is down. Nothing goes through it.');
    }

    function toggleUp(confirmed) {
      const s = st();
      if (!s || s.busy) return Promise.resolve(false);
      if (s.state === 'up') {
        if (s.role === 'hub' && !confirmed) {
          openSheet('confirm', 'down');
          return Promise.resolve(false);
        }
        return goDown();
      }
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

    function addPeer(key, address, endpoint) {
      const argv = ['peer', 'add', key, address];
      if (endpoint) argv.push(endpoint);
      return change(argv, `Added the peer ${address}.`, ['peer', 'remove', key]);
    }

    function removePeer(key) {
      const p = st() && st().peers.find((q) => q.public_key === key);
      const back = p ? ['peer', 'add', p.public_key, both(p)].concat(p.endpoint ? [p.endpoint] : []) : null;
      return change(['peer', 'remove', key], 'Removed the peer.', back);
    }

    const cxByName = (name) => app.w.cx.find((i) => i.name === name);

    function cxStart(name) {
      return change(['cx', 'start', name], `Started ${name}.`);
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
        case 'addPeer':
          return { key: '', address: '', endpoint: '' };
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
      return `<div class="tt" ${attrs} role="region" aria-label="tuntap">
        ${ui.pinned ? titlebar() : ''}
        ${plate()}
        ${notices()}
        ${blocked ? whole() : tabs() + pane()}
        ${footer()}
        ${toastHTML()}
        ${layers()}
        <p class="vh" aria-live="polite">${ui.toast ? esc(ui.toast.text) : ''}</p>
      </div>`;
    }

    function titlebar() {
      if (app.ui.platform === 'mac') {
        return `<div class="titlebar"><span class="mac-lights" aria-hidden="true"><i></i><i></i><i></i></span><span class="titlebar-name">tuntap</span></div>`;
      }
      return `<div class="titlebar"><span class="titlebar-name">tuntap</span>
        <button class="tb-btn" data-act="pin" aria-label="Back to the tray" title="Back to the tray">${icon('pin', 14)}</button>
        <button class="tb-btn" data-act="minimize" aria-label="Minimize" tabindex="-1">${icon('min', 14)}</button>
        <button class="tb-btn tb-close" data-act="pin" aria-label="Close" tabindex="-1">${icon('close', 14)}</button></div>`;
    }

    function moreButton() {
      const open = app.ui.menu && app.ui.menu.type === 'main';
      return `<button class="p-icon" data-act="menu" data-arg="main" data-id="" data-fk="main-menu" aria-haspopup="menu" aria-expanded="${!!open}" aria-label="More" title="More">${icon('dots')}</button>`;
    }

    function route(down) {
      const s = st();
      const hub = s.role === 'hub';
      let to;
      let toSub;
      if (hub) {
        const n = s.peers.length;
        const heard = s.peers.filter(isLive).length;
        to = n ? plural(n, 'client', 'clients') : 'No clients yet';
        toSub = down ? 'not reached' : n ? `${heard} heard in the last 3 min` : 'add them in Peers';
      } else if (!s.peers.length) {
        to = 'No hub yet';
        toSub = 'add it in Peers';
      } else {
        const p = s.peers[0];
        to = esc(both(p));
        if (down) toSub = 'hub, not reached';
        else if (p.last_handshake) toSub = ago(p.last_handshake, 'heard');
        else toSub = 'hub, not heard yet';
      }
      return `<div class="p-route">
        <span class="p-big">${esc(both(s))}</span>
        <span class="p-arrow${down ? ' dashed' : ''}" aria-hidden="true"><i></i><svg width="10" height="12" viewBox="0 0 10 12"><path d="M0 0 10 6 0 12z" fill="currentColor"/></svg></span>
        <span class="p-big p-r">${to}</span>
        <span class="p-small">${hub ? 'this hub' : 'this machine'}</span>
        <span></span>
        <span class="p-small p-r">${toSub}</span>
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
        body = `<p class="p-text">The tunnel is down, and nothing can be changed until the tuntap service runs again.</p>`;
        acts = `<button class="pbtn solid" data-act="startService" data-fk="plate-act">Start the service</button>`;
      } else if (w.fail) {
        tone = 'info';
        m = mark('info', 24);
        title = w.fail.code === 403 ? 'tuntap needs administrator rights' : 'The service did not answer';
        body = `<p class="p-text p-err">${esc(w.fail.text)}</p>`;
        acts = `<button class="pbtn solid" data-act="${w.fail.code === 403 ? 'elevate' : 'retry'}" data-fk="plate-act">Try again</button>`;
      } else if (w.badconfig) {
        tone = 'failed';
        m = mark('failed', 24);
        title = 'config.json has an error';
        body = `<p class="p-text p-err">${esc(s.error)}</p>`;
        acts = `<button class="pbtn solid" data-act="openConfig" data-fk="plate-act">Open config.json</button><button class="pbtn" data-act="retry">Read it again</button>`;
      } else if (s.busy) {
        tone = 'busy';
        m = mark('busy-plate', 26);
        title = s.going === 'down' ? 'Taking it down' : 'Bringing it up';
        body =
          s.going === 'down'
            ? `<p class="p-text">The service is closing the tunnel and taking the adapter away.</p>`
            : `<p class="p-text">The service is making the adapter. After a restart${app.ui.platform === 'mac' ? '' : ' of Windows'} this can take a minute.</p>` +
              (s.error ? `<p class="p-text p-err">Last try: ${esc(s.error)}</p>` : '');
      } else if (s.state === 'down' && s.error) {
        tone = 'failed';
        m = mark('failed', 24);
        title = 'The adapter could not come up';
        body = `<p class="p-text p-err">${esc(s.error)}</p>`;
        acts = `<button class="pbtn solid" data-act="retry" data-fk="plate-act">Try again</button><button class="pbtn" data-act="copy" data-arg="${esc(s.error)}" data-id="the error">Copy the error</button>`;
      } else if (s.state === 'down') {
        tone = 'down';
        m = mark('off-plate', 26);
        title = 'Down';
        top = `<button class="pbtn solid" data-act="toggleUp" data-fk="plate-act">Bring up</button>`;
        body = route(true);
      } else {
        tone = 'up';
        m = mark('up-plate', 26);
        title = 'Up';
        top = `<button class="pbtn" data-act="toggleUp" data-fk="plate-act">Take down</button>`;
        body = route(false);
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
      if (s.state === 'up' && !s.busy && !s.filter.allow.length && s.routes.length) {
        out.push(`<div class="note">${mark('info', 16)}<span><b>Nothing passes yet.</b> An address in neither list gets the default, deny, and that is every address now.</span>
          <span class="note-acts"><button class="btn small primary" data-act="allowRoute" data-fk="note-act">Allow ${esc(s.routes[0])}</button><button class="btn small ghost" data-act="tab" data-arg="lists">See the lists</button></span></div>`);
      }
      return out.join('');
    }

    const isLive = (p) => p.last_handshake && Date.now() - p.last_handshake < LIVE && st().state === 'up';

    function tabs() {
      const s = st();
      const w = app.w;
      const T = [
        ['peers', 'Peers', s.peers.length],
        ['lists', 'Lists', s.filter.allow.length + s.filter.deny.length],
        ['traffic', 'Traffic', w.conns.length],
        ['programs', 'Programs', w.cx.length],
      ];
      return `<nav class="tabs" role="tablist" aria-label="Pages">${T.map(
        ([id, label, n], i) =>
          `<button class="tab" role="tab" id="tab-${id}" data-act="tab" data-arg="${id}" data-fk="tab-${id}" aria-selected="${app.ui.tab === id}" tabindex="${app.ui.tab === id ? 0 : -1}" title="${label} (${mod()} ${i + 1})">${label}<span class="tab-n">${n || ''}</span></button>`,
      ).join('')}</nav>`;
    }

    function pane() {
      const t = app.ui.tab;
      const inner = t === 'lists' ? paneLists() : t === 'traffic' ? paneTraffic() : t === 'programs' ? panePrograms() : panePeers();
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

    // Peers

    function panePeers() {
      const s = st();
      if (!s.peers.length) {
        const text =
          s.role === 'hub'
            ? 'Add each client with its public key and its address in the tunnel. A client gives its key with “key” at its CLI, or under This machine.'
            : 'A client reaches the tunnel through its hub. Add the hub with its public key, its address in the tunnel, and where it is reached.';
        return (
          empty(mark('info', 30), 'No peers yet', text, `<button class="btn primary" data-act="sheet" data-arg="addPeer" data-fk="empty-act">${icon('plus', 14)} Add peer</button>`) +
          `<div class="keyline"><b>The hub needs your key too</b><code>${esc(s.public_key)}</code><button class="btn small" data-act="copy" data-arg="${esc(s.public_key)}" data-id="your public key">${icon('copy', 14)} Copy</button></div>`
        );
      }
      const heard = s.peers.filter(isLive).length;
      const text = s.state === 'up' ? `${plural(s.peers.length, 'peer', 'peers')}, ${heard} heard in the last 3 min` : `${plural(s.peers.length, 'peer', 'peers')}, none reached while down`;
      return `<div class="bar"><span class="bar-text">${text}</span><button class="btn small" data-act="sheet" data-arg="addPeer" data-fk="bar-add">${icon('plus', 14)} Add peer</button></div>
        ${s.peers.map(peerRow).join('')}
        <p class="foot">A peer is heard when it made a handshake in the last 3 minutes. Right-click a peer for more.</p>
        ${meBlock()}`;
    }

    // This machine, at the end of the peers: what the other side needs.
    function meBlock() {
      const s = st();
      return `<section class="me" aria-label="This machine">
        <div class="me-h"><h3>This machine</h3><button class="btn small ghost" data-act="sheet" data-arg="machine">Details</button></div>
        <dl class="me-facts">
          <dt>Address</dt><dd class="sign">${esc(both(s))}</dd>
          <dt>Network</dt><dd class="sign">${esc(s.routes.join(', '))}</dd>${s.dns && s.dns.length ? `
          <dt>DNS</dt><dd class="sign">${esc(s.dns.join(', '))}</dd>` : ''}${s.full_tunnel ? `
          <dt>Kill switch</dt><dd class="with-btn"><span id="kill-switch">${s.kill_switch ? 'on' : 'off'}</span><button class="btn small" data-act="killSwitch" data-id="kill switch">${s.kill_switch ? 'Turn off' : 'Turn on'}</button></dd>` : ''}
          <dt>Public key</dt><dd class="with-btn"><code>${esc(shortKey(s.public_key))}</code><button class="btn small" data-act="copy" data-arg="${esc(s.public_key)}" data-id="your public key">${icon('copy', 14)} Copy</button></dd>
        </dl>
      </section>`;
    }

    function peerRow(p) {
      const s = st();
      const live = isLive(p);
      const role = s.role === 'hub' ? 'client' : 'hub';
      let when;
      if (s.state !== 'up') when = '<span class="r-num quiet">not connected</span>';
      else if (!p.last_handshake) when = '<span class="r-num quiet">never heard</span>';
      else when = `<span class="r-num${live ? '' : ' quiet'}">${ago(p.last_handshake)}</span>`;
      const traffic = p.tx_bytes || p.rx_bytes ? `↑ ${bytes(p.tx_bytes)}  ↓ ${bytes(p.rx_bytes)}` : '&nbsp;';
      const where = p.endpoint ? esc(p.endpoint) : s.role === 'hub' ? 'not seen yet' : 'no endpoint';
      // On a hub: a client that the deny list names is forwarded nothing.
      // It is said before the endpoint: a long line is cut at its end.
      const use = s.role === 'hub' ? hubUse(p) : null;
      const denied = use && !use.all ? `${esc(use.short)} · ` : '';
      return `<div ${rowAttrs('sheet', 'peer', p.public_key, 'peer')} aria-label="Peer ${esc(both(p))}">
        ${mark(live ? 'up' : 'off')}
        <span class="r-main"><span class="r-title">${esc(both(p))}<small>${role}</small></span><span class="r-sub">${denied}${where}</span></span>
        <span class="r-side">${when}<span class="r-sub">${traffic}</span></span>
        ${rowMore('peer', p.public_key, p.address)}
      </div>`;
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
      // On a hub the lists say two things (S6-05): what the clients may reach
      // through the hub, and which clients may use it. The clients are shown
      // with what the lists make of each, and with who is online now.
      const hub = s.role === 'hub';
      const clientRow = (p) => {
        const use = hubUse(p);
        const live = isLive(p);
        const now = s.state !== 'up' ? 'not connected' : live ? 'online' : 'offline';
        return `<div class="row" aria-label="Client ${esc(both(p))}">
          ${mark(use && !use.all ? 'deny' : live ? 'up' : 'off')}
          <span class="r-main"><span class="r-title">${esc(both(p))}</span><span class="r-sub">${use ? esc(use.short) : ''}</span></span>
          <span class="r-side"><span class="r-num${live ? '' : ' quiet'}">${now}</span></span>
          <span></span>
        </div>${use ? `<p class="sec-p">${use.all ? '' : `${esc(use.text)}. `}${esc(use.reach)}.</p>` : ''}`;
      };
      const online = s.peers.filter(isLive).length;
      const clients = !hub ? '' : `<section class="sec" aria-label="On this hub">
          <div class="sec-h"><h3>On this hub</h3></div>
          <p class="sec-p">The lists say two things here. What the clients may reach through the hub: a rule that names an address beyond the hub. And which clients may use the hub: a client that the deny list names is forwarded nothing.</p>
          <p class="sec-p"><b>Clients:</b> ${s.peers.length}, ${online} online now.</p>
          ${s.peers.length ? s.peers.map(clientRow).join('') : `<p class="sec-empty">No client yet.</p>`}
        </section>`;
      return `<form class="check" data-act="noop" autocomplete="off">
          <label for="check-${uid}">Check an address</label>
          <input class="field sign" id="check-${uid}" data-in="check" data-fk="check" placeholder="10.10.0.7" spellcheck="false" value="${esc(q)}">
          <p class="check-out" aria-live="polite">${out}</p>
        </form>
        ${clients}
        ${section('deny', 'Deny', `Checked first. A match is dropped, whatever the allow list says.${hub ? ' On this hub: the clients may not reach it, and a client that is named is forwarded nothing.' : ''}`)}
        ${section('allow', 'Allow', `A match passes.${hub ? ' On this hub: the clients may reach it.' : ''}`)}
        <section class="sec" aria-label="Everything else">
          <div class="sec-h"><h3>Everything else</h3></div>
          <p class="sec-p">An address in neither list gets the default.</p>
          <div class="row${hit === 'default' ? ' is-open' : ''}">${mark(f.default === 'allow' ? 'up' : 'deny')}<span class="r-main"><span class="r-title">${f.default === 'allow' ? 'Passes' : 'Dropped'}</span><span class="r-sub">The default, set in config.json</span></span><span></span><span></span></div>
        </section>
        <p class="foot">The filter matches the address at the other end of each packet, in both directions, and the protocol and the port when a rule gives them. A change applies at once and is saved in config.json.</p>`;
    }

    // Traffic

    function remoteOf(c) {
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
        ? `<div class="find"><input class="field" type="search" data-in="find" data-fk="find" placeholder="Address, port or protocol" spellcheck="false" value="${esc(tf.find)}" aria-label="Find"></div>`
        : '';
      if (s.state !== 'up' && !all.length) {
        return bar + empty(mark('off', 30), 'Nothing goes through', 'The tunnel is down, so there is no traffic to show. Bring it up from the sign at the top.', '');
      }
      const q = tf.find.trim().toLowerCase();
      const list = all
        .map((c, i) => [c, i])
        .filter(([c]) => tf.verdict === 'all' || c.verdict === tf.verdict)
        .filter(([c]) => !q || [c.src, c.dst, c.protocol, String(c.src_port || ''), String(c.dst_port || ''), c.icmp || ''].some((x) => x.toLowerCase().includes(q)));
      const rows = list.map(([c, i]) => connRow(c, i)).join('');
      const paused = tf.paused ? `<p class="foot">Paused. New traffic is counted but not shown until you go on.</p>` : '';
      return `${bar}${find}${paused}${rows || empty('', 'Nothing matches', q ? `No entry has “${esc(tf.find)}”.` : 'No entry of this kind right now.', '')}
        <p class="foot">Each entry is one direction of one connection, with the address at the other end. It goes after 10 minutes without a packet.</p>`;
    }

    function connRow(c, i) {
      const r = remoteOf(c);
      const pass = c.verdict === 'allow';
      const what = c.icmp ? `${c.protocol}` : `${c.protocol}${r.port ? ` ${r.port}` : ''}`;
      const sub = `${c.direction === 'out' ? 'Out' : 'In'}, ${c.icmp ? `${esc(c.icmp)}, ` : ''}${plural(c.packets, 'packet', 'packets')}`;
      const quick = pass ? '' : `<button class="mini r-hover" data-act="sheet" data-arg="addRule" data-id="allow" data-v="${esc(r.addr)}">Allow…</button>`;
      return `<div ${rowAttrs('', '', String(i), 'conn')} aria-label="${pass ? 'Passed' : 'Dropped'} ${esc(r.addr)}">
        ${mark(pass ? 'up' : 'deny')}
        <span class="r-main"><span class="r-title">${esc(r.addr)}<small>${esc(what)}</small></span><span class="r-sub">${sub}</span></span>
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
          'A program is a .cx file in the folder of the CX programs, next to tuntap. Add it to keep it, or run it once to try it.',
          `<button class="btn primary" data-act="sheet" data-arg="addProgram" data-fk="empty-act">${icon('plus', 14)} Add program</button><button class="btn" data-act="sheet" data-arg="run">Run once</button>`,
        ) + `<p class="foot">Programs run outside the tunnel, each in a process of its own. ${cxRights()}</p>`;
      }
      const running = w.cx.filter((i) => i.state === 'running').length;
      return `<div class="bar"><span class="bar-text">${plural(w.cx.length, 'program', 'programs')}, ${running} running</span>
          <button class="btn small ghost" data-act="sheet" data-arg="run" data-fk="bar-run">Run once</button>
          <button class="btn small" data-act="sheet" data-arg="addProgram" data-fk="bar-add">${icon('plus', 14)} Add</button></div>
        ${w.cx.map(cxRow).join('')}
        <p class="foot">Each program runs in a process of its own, outside the packet path, so a program that fails does not touch the tunnel. ${cxRights()}</p>`;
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
      if (w.badconfig) {
        return `<div class="whole"><h3>What to do</h3>
          <p>The service read config.json at its start and stopped at this line. The tunnel stays down until the file is right.</p>
          <ol><li>Open config.json and correct the line.</li><li>Save it, and choose Read it again.</li></ol>
          <p>The lists, the peers and the CX programs come back with the file; nothing in them is lost.</p></div>`;
      }
      if (w.fail.code === 503) {
        return `<div class="whole"><h3>Why this happens</h3>
          <p>The service was stopped, or it did not start with Windows. Nothing can change until it runs again.</p>
          <p>Start the service does what this does from a command prompt that runs as administrator:</p>${cli('net start tuntap')}
          <p>tuntap checks every second, and shows the tunnel as soon as the service answers.</p></div>`;
      }
      if (w.fail.code === 403) {
        return `<div class="whole"><h3>Why this happens</h3>
          <p>The service answers only programs that run as administrator. tuntap runs as administrator: Windows asks for it when the program starts. So this is not expected to happen.</p>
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
        case 'addPeer':
          return sheetAddPeer(sh.v);
        case 'addRule':
          return sheetAddRule(sh.v);
        case 'peer':
          return sheetPeer(sh.id);
        case 'machine':
          return sheetMachine();
        case 'logs':
          return sheetLogs(sh.id, sh.v);
        case 'addProgram':
          return sheetAddProgram(sh.v);
        case 'run':
          return sheetRun(sh.v);
        case 'confirm':
          return dialogConfirm(sh.id);
        case 'about':
          return dialogWrap(`<h2 id="sh-${uid}">tuntap ${esc(app.w.version)}</h2><p>The window of tuntap. It shows the tunnel that the tuntap service runs, and changes it as the CLI does.</p><p>The service and the tunnel keep running when this window closes.</p><div class="sh-btns"><button class="btn primary" data-act="close" data-fk="dlg-ok">Close</button></div>`);
        default:
          return '';
      }
    }

    // Validation of the forms

    function checkPeer(v) {
      const s = st();
      const key = v.key.trim();
      const out = { key: '', address: '', endpoint: '', ok: false };
      if (key && !/^[0-9a-fA-F]{64}$/.test(key) && !/^[A-Za-z0-9+/]{43}=$/.test(key)) out.key = 'A public key is 64 hex digits, or 44 characters of base64. The other machine prints it with “key”.';
      else if (key && s.peers.some((p) => p.public_key === key.toLowerCase() || base64(p.public_key) === key)) out.key = 'This machine is a peer already.';
      else if (key && (key.toLowerCase() === s.public_key || key === base64(s.public_key))) out.key = 'This is the key of this machine.';
      // The addresses as they are written: one, or two with a comma. The
      // second is of the other family than the first.
      const written = v.address.trim().split(',').map((x) => x.trim());
      const a = written[0] || '';
      const more = written[1] || '';
      if (a) {
        const ip = parseIP(a);
        const mine = [s.address, s.address6, s.address4].filter(Boolean);
        const second = more ? parseIP(more) : null;
        if (!ip) out.address = 'Write one address, as 10.10.0.3.';
        else if (written.length > 2) out.address = 'A peer has one address in the tunnel, and at most one more.';
        else if (more && !second) out.address = `The second address, ${more}, is not an IP address.`;
        else if (second && second.v === ip.v) out.address = 'The second address is of the other family than the first.';
        else if (s.routes.length && !s.routes.some((r) => contains(r, a))) out.address = `It is outside ${s.routes.join(', ')}, the network of the tunnel.`;
        else if (mine.includes(a)) out.address = 'This is an address of this machine.';
        else if (more && mine.includes(more)) out.address = 'This is an address of this machine.';
        else if (s.peers.some((p) => [p.address, p.address6, p.address4].includes(a))) out.address = 'Another peer has this address.';
        else if (more && s.peers.some((p) => [p.address, p.address6, p.address4].includes(more))) out.address = 'Another peer has the second address.';
      }
      const e = v.endpoint.trim();
      if (e && !/^(\[[0-9a-fA-F:]+\]|[^\s:]+):\d{1,5}$/.test(e)) out.endpoint = 'Write it as address:port, as 203.0.113.7:51820.';
      out.ok = !!(key && a && !out.key && !out.address && !out.endpoint && (s.role === 'hub' || e));
      return out;
    }

    function sheetAddPeer(v) {
      const s = st();
      const c = checkPeer(v);
      const hub = s.role === 'hub';
      const cmd = `tuntap peer add ${v.key.trim() || '<public-key>'} ${v.address.trim() || '<address>'}${v.endpoint.trim() ? ` ${v.endpoint.trim()}` : hub ? '' : ' <endpoint>'}`;
      const hint = (k, text) => (c[k] ? `<p class="hint bad" id="h-${k}-${uid}">${esc(c[k])}</p>` : `<p class="hint" id="h-${k}-${uid}">${text}</p>`);
      return sheetWrap(`${sheetHead('Add a peer', hub ? 'A client of this hub.' : 'The hub of this tunnel.')}
        <div class="sh-body">
          <label class="lab" for="pk-${uid}">Public key</label>
          <input class="field mono" id="pk-${uid}" data-in="v.key" data-fk="f-key" value="${esc(v.key)}" placeholder="64 hex digits, or base64" spellcheck="false" aria-invalid="${!!c.key}" aria-describedby="h-key-${uid}">
          ${hint('key', 'The other machine prints it with “key” at its CLI.')}
          <label class="lab" for="pa-${uid}">Address in the tunnel</label>
          <input class="field sign" id="pa-${uid}" data-in="v.address" data-fk="f-address" value="${esc(v.address)}" placeholder="${hub ? '10.10.0.9' : '10.10.0.1'}" spellcheck="false" aria-invalid="${!!c.address}" aria-describedby="h-address-${uid}">
          ${hint('address', `Inside ${esc(s.routes.join(', '))}. A machine with two addresses gives both, with a comma.`)}
          <label class="lab" for="pe-${uid}">Where it is reached${hub ? ', if known' : ''}</label>
          <input class="field sign" id="pe-${uid}" data-in="v.endpoint" data-fk="f-endpoint" value="${esc(v.endpoint)}" placeholder="203.0.113.7:51820" spellcheck="false" aria-invalid="${!!c.endpoint}" aria-describedby="h-endpoint-${uid}">
          ${hint('endpoint', hub ? 'A hub leaves this empty: its clients reach it.' : `The public address and the ${s.transport === 'ssh' ? 'TCP' : 'UDP'} port of the hub.`)}
        </div>
        <div class="sh-foot">${cli(cmd)}<div class="sh-btns"><button class="btn" data-act="close">Cancel</button><button class="btn primary" data-act="submit" ${c.ok ? '' : 'disabled'}>Add peer</button></div></div>`);
    }

    function checkRule(v) {
      const f = st().filter;
      const p = parseRule(v.text);
      if (!p.ok) return p;
      const other = v.list === 'allow' ? 'deny' : 'allow';
      if (f[v.list].includes(p.rule)) return Object.assign(p, { ok: false, err: `It is in the ${v.list} list already.` });
      const ip = fmtIP(p.v, p.n);
      const within = f[other].find((r) => contains(r, ip));
      if (within && v.list === 'allow') p.note = `deny ${within} covers it, and deny wins: it will still be dropped.`;
      if (within && v.list === 'deny') p.note = `It is inside allow ${within}. Deny wins, so it will be dropped.`;
      if (f[other].includes(p.rule)) p.note = `It is in the ${other} list. Adding it here ${v.list === 'deny' ? 'drops it' : 'changes nothing: deny wins'}.`;
      return p;
    }

    function sheetAddRule(v) {
      const p = checkRule(v);
      const deny = v.list === 'deny';
      let hint = '<p class="hint">One address, as 10.10.0.7, or a network, as 10.10.0.0/24.</p>';
      if (p.err) hint = `<p class="hint bad">${esc(p.err)}${p.fix ? ` <button class="linkbtn" data-act="fixRule" data-arg="${esc(p.fix)}">Use ${esc(p.fix)}</button>` : ''}</p>`;
      else if (p.ok) hint = `<p class="hint">${esc(p.size)}</p>${p.note ? `<p class="hint bad">${esc(p.note)}</p>` : ''}`;
      const rule = p.ok ? p.rule : v.text.trim() || '<rule>';
      return sheetWrap(`${sheetHead('Add a rule', 'It applies at once, and is saved in config.json.')}
        <div class="sh-body">
          <div class="seg wide" role="group" aria-label="List">
            <button data-act="setv" data-arg="list" data-id="allow" aria-pressed="${!deny}" data-fk="seg-allow">Allow: let it pass</button>
            <button data-act="setv" data-arg="list" data-id="deny" aria-pressed="${deny}" data-fk="seg-deny">Deny: drop it</button>
          </div>
          <label class="lab" for="rt-${uid}">Address or network</label>
          <input class="field sign" id="rt-${uid}" data-in="v.text" data-fk="f-text" value="${esc(v.text)}" placeholder="10.10.0.0/24" spellcheck="false" aria-invalid="${!!p.err}">
          ${hint}
        </div>
        <div class="sh-foot">${cli(`tuntap ${v.list} add ${rule}`)}<div class="sh-btns"><button class="btn" data-act="close">Cancel</button><button class="btn ${deny ? 'danger' : 'primary'}" data-act="submit" ${p.ok ? '' : 'disabled'}>${deny ? 'Deny' : 'Allow'}${p.ok ? ` ${esc(p.rule)}` : ''}</button></div></div>`);
    }

    function sheetPeer(key) {
      const s = st();
      const p = s.peers.find((q) => q.public_key === key);
      if (!p) return '';
      const live = isLive(p);
      const role = s.role === 'hub' ? 'A client of this hub' : 'The hub of this tunnel';
      const j = judge(s.filter, p.address);
      const filt = j.list === 'default' ? `${j.pass ? 'Passes' : 'Dropped'} by the default` : `${j.pass ? 'Passes' : 'Dropped'} by ${j.list} ${j.rule}`;
      const hs = s.state !== 'up' ? 'Not connected: the tunnel is down' : p.last_handshake ? ago(p.last_handshake) : 'Never';
      const keyB64 = app.ui.keyB64;
      const k = keyB64 ? base64(p.public_key) : p.public_key;
      return sheetWrap(`${sheetHead(esc(both(p)), `${role}, ${live ? 'heard lately' : 'not heard lately'}.`, mark(live ? 'up' : 'off', 22))}
        <div class="sh-body"><dl class="facts">
          <dt>Public key</dt><dd class="with-btn"><code>${esc(k)}</code><button class="iconbtn" data-act="copy" data-arg="${esc(k)}" data-id="the key" aria-label="Copy the key" title="Copy">${icon('copy', 14)}</button></dd>
          <dt>Reached at</dt><dd class="sign">${esc(p.endpoint || '—')}</dd>
          <dt>Last handshake</dt><dd>${hs}</dd>
          <dt>Sent</dt><dd class="sign">${bytes(p.tx_bytes)}</dd>
          <dt>Received</dt><dd class="sign">${bytes(p.rx_bytes)}</dd>
          <dt>The lists</dt><dd>${mark(j.pass ? 'up' : 'deny', 14).replace('class="mark"', 'class="mark inl"')} ${esc(filt)}</dd>
        </dl>
        <button class="linkbtn" data-act="keyB64">${keyB64 ? 'Show the key in hex' : 'Show the key in base64'}</button></div>
        <div class="sh-foot">${cli(`tuntap peer remove ${p.public_key}`)}<div class="sh-btns"><button class="btn ghost left" data-act="confirm" data-arg="removePeer" data-id="${esc(p.public_key)}">Remove peer…</button><button class="btn primary" data-act="close" data-fk="dlg-ok">Done</button></div></div>`);
    }

    function sheetMachine() {
      const s = st();
      const k = app.ui.keyB64 ? base64(s.public_key) : s.public_key;
      // WireGuard has a UDP port, on every machine. The transport on SSH
      // has a TCP port, and only where it listens: on a hub.
      const ssh = s.transport === 'ssh';
      let port = s.udp_port ? (s.role === 'hub' ? String(s.udp_port) : `${s.udp_port}, chosen by the system`) : 'none while down';
      if (ssh) port = s.tcp_port ? String(s.tcp_port) : s.role === 'hub' ? 'none while down' : 'none: a client dials its hub';
      return sheetWrap(`${sheetHead('This machine', s.role === 'hub' ? 'The hub of the tunnel.' : 'A client of the tunnel.')}
        <div class="sh-body"><dl class="facts">
          <dt>Address</dt><dd class="sign">${esc(s.address || '—')}</dd>
          <dt>Network</dt><dd class="sign">${esc(s.routes.join(', ') || '—')}</dd>
          <dt>Adapter</dt><dd>${esc(s.adapter)}, MTU ${s.mtu || '—'}</dd>
          ${ssh ? '<dt>Tunnel</dt><dd>over SSH (TCP)</dd>' : ''}
          <dt>${ssh ? 'TCP' : 'UDP'} port</dt><dd>${esc(port)}</dd>
          <dt>Public key</dt><dd class="with-btn"><code>${esc(k)}</code><button class="iconbtn" data-act="copy" data-arg="${esc(k)}" data-id="your public key" aria-label="Copy your public key" title="Copy">${icon('copy', 14)}</button></dd>
          <dt>Version</dt><dd>${esc(s.version)}</dd>
        </dl>
        <button class="linkbtn" data-act="keyB64">${app.ui.keyB64 ? 'Show the key in hex' : 'Show the key in base64'}</button></div>
        <div class="sh-foot">${cli(app.ui.keyB64 ? 'tuntap key -base64' : 'tuntap status')}<div class="sh-btns"><button class="btn" data-act="openConfig">Open config.json</button><button class="btn primary" data-act="close" data-fk="dlg-ok">Done</button></div></div>`);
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
    // "tuntap cx list" says it: what it may ask of tuntap, the events it is
    // told, and the peers that may start and stop it from their machine.
    const controlSays = { status: 'read the status', lists: 'change the allow and deny lists', peers: 'change the peers of a hub', tunnel: 'take the tunnel up and down' };
    function cxStanding(i) {
      const notes = [];
      const control = i.control || [], events = i.events || [], remote = i.remote || [];
      if (control.length) notes.push(`May ask tuntap to ${control.map((w) => controlSays[w] || w).join(', ')}`);
      if (events.length) notes.push(`Is told these events: ${events.join(', ')}`);
      if (remote.length === 1 && remote[0] === 'any') notes.push('Every peer may start and stop it from their machine, also a peer that is added later');
      else if (remote.length) notes.push(`May be started and stopped from ${remote.join(', ')}`);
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
        i.autostart ? 'Starts with the service' : 'Started by hand',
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
        <div class="sh-foot">${cli(`tuntap cx logs ${name}`)}<div class="sh-btns"><button class="btn ghost left" data-act="confirm" data-arg="removeCx" data-id="${esc(name)}">Remove…</button><button class="btn primary" data-act="close" data-fk="dlg-ok">Done</button></div></div>`, true);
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
      const s = st();
      let title = '';
      let text = '';
      let cmd = '';
      let btn = 'Remove';
      if (what === 'removePeer') {
        const p = s.peers.find((q) => q.public_key === arg);
        title = `Remove the peer ${esc(p ? both(p) : '')}?`;
        text = s.role === 'hub' ? 'This client can no longer reach the hub through the tunnel. Add it again with its key to bring it back.' : 'This machine loses its way into the tunnel until the hub is added again.';
        cmd = `tuntap peer remove ${arg}`;
      } else if (what === 'removeRule') {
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
      } else if (what === 'down') {
        title = 'Take the hub down?';
        text = `${plural(s.peers.length, 'client loses', 'clients lose')} the tunnel until the hub is up again.`;
        cmd = 'tuntap down';
        btn = 'Take down';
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
          return [
            item('This machine…', 'sheet', 'machine', '', { off: !ok }),
            item('Copy my address', 'copy', s ? both(s) : '', 'your address', { off: !ok, key: s && s.address }),
            item('Copy my public key', 'copy', s ? s.public_key : '', 'your public key', { off: !ok }),
            sep,
            item('Open config.json', 'openConfig'),
            item('Open the CX folder', 'openFolder'),
            sep,
            item('Keep open as a window', 'pin', '', '', { check: app.ui.pinned }),
            item('Start at sign-in', 'signIn', '', '', { check: app.ui.signIn }),
            sep,
            item('About tuntap', 'sheet', 'about'),
            item('Quit tuntap', 'quit', '', '', { small: 'The service and the tunnel keep running', key: `${mod()} Q` }),
          ];
        }
        case 'peer': {
          const p = s.peers.find((q) => q.public_key === m.id);
          if (!p) return [];
          return [
            item('Details', 'sheet', 'peer', p.public_key),
            item('Copy address', 'copy', p.address, 'the address'),
            item('Copy public key', 'copy', p.public_key, 'the key'),
            item('Check in the lists', 'checkIn', p.address),
            sep,
            item('Remove peer…', 'confirm', 'removePeer', p.public_key, { danger: true }),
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
          const r = remoteOf(c);
          const one = r.addr.includes(':') ? `${r.addr}/128` : `${r.addr}/32`;
          return [
            c.verdict === 'allow'
              ? item(`Deny ${r.addr}…`, 'sheet', 'addRule', 'deny', { v: r.addr })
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
          <p class="pal-h">${list.length ? 'The commands of tuntap. Tab fills one in, Enter runs it.' : 'No command starts so. Enter runs it anyway and shows the answer.'}</p>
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
      if (sh.type === 'addPeer') {
        if (!checkPeer(v).ok) return;
        asked = addPeer(v.key.trim(), v.address.trim(), v.endpoint.trim());
      } else if (sh.type === 'addRule') {
        const p = checkRule(v);
        if (!p.ok) return;
        asked = addRule(v.list, p.rule);
      } else if (sh.type === 'addProgram') {
        if (!programFields(v, true).ok) return;
        asked = addProgram(v);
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
      if (what === 'removePeer') asked = removePeer(arg);
      else if (what === 'removeRule') {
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
      } else if (what === 'down') asked = toggleUp(true);
      else return;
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
          // again is all the window can do.
          doing(live.refresh());
          break;
        case 'allowRoute':
          doing(addRule('allow', st().routes[0]));
          break;
        case 'copy':
          copy(arg, id || 'it');
          ui.menu = null;
          break;
        case 'keyB64':
          ui.keyB64 = !ui.keyB64;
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
            ? 'The kill switch is on: when the tunnel goes down by itself, nothing leaves this machine until it is up again.'
            : 'The kill switch is off: when the tunnel goes down by itself, this machine uses the internet as before the tunnel.'));
          break;
        }
        case 'signIn': {
          ui.menu = null;
          const on = !ui.signIn;
          doing(ask('setSignIn', { on }).then((r) => {
            if (r && !r.error) {
              app.ui.signIn = on;
              toast(on ? 'tuntap opens in the tray at sign-in.' : 'tuntap no longer opens at sign-in.');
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
          ui.tab = 'lists';
          ui.check = arg;
          break;
        case 'cxStart':
          ui.menu = null;
          doing(cxStart(arg));
          break;
        case 'cxStop':
          ui.menu = null;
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
      e.preventDefault();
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

    container.addEventListener('keydown', (e) => onKey(e));
    container.addEventListener('submit', (e) => e.preventDefault());

    function onKey(e) {
      const ui = app.ui;
      const modKey = ui.platform === 'mac' ? e.metaKey : e.ctrlKey;
      const t = e.target;
      if (e.key === 'Escape') {
        e.preventDefault();
        if (closeTop()) render();
        else if (!ui.pinned) live.call('hide', {});
        return;
      }
      if (modKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openPal();
        render();
        return;
      }
      if (modKey && /^[1-4]$/.test(e.key) && !app.w.fail && !app.w.badconfig) {
        e.preventDefault();
        act('tab', ['peers', 'lists', 'traffic', 'programs'][Number(e.key) - 1]);
        render();
        return;
      }
      if (modKey && e.key.toLowerCase() === 'n' && st() && !app.w.badconfig) {
        e.preventDefault();
        const map = { peers: 'addPeer', lists: 'addRule', programs: 'addProgram' };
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
        const ids = ['peers', 'lists', 'traffic', 'programs'];
        const i = ids.indexOf(ui.tab);
        act('tab', ids[(i + (e.key === 'ArrowRight' ? 1 : -1) + 4) % 4]);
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

      container.innerHTML = html();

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
      if (target) {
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
    // when the window must not be drawn again.
    app.take = (w) => take(w);
    app.busyNow = () => {
      const a = document.activeElement;
      return !!(a && a.matches && a.matches('.tt input, .tt select, .tt textarea')) ||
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
