// The board: every screen of the small window, each held at one moment.
'use strict';

(function () {
  const K = TTData.KEY;

  function fig(gridId, title, text, opts) {
    const grid = document.getElementById(gridId);
    const f = document.createElement('figure');
    f.className = 'b-fig';
    const host = document.createElement('div');
    const cap = document.createElement('figcaption');
    const b = document.createElement('b');
    b.textContent = title;
    cap.append(b, text);
    f.append(host, cap);
    grid.append(f);
    return TT.mount(host, Object.assign({ still: true }, opts));
  }

  // The parts of the window, named beside it at the height of each part.
  const anat = TT.mount(document.getElementById('anat-win'), { still: true, scenario: 'warning', tab: 'traffic' });
  const PARTS = [
    ['.plate', 'The plate', 'The state of the tunnel, as a road sign: its colour, a word, and where the tunnel goes. It holds the one thing to do next, and the ⋯ menu of the program.'],
    ['.note', 'A notice', 'Only when something needs an eye: a warning of the service, or nothing allowed yet. It says what to do.'],
    ['.tabs', 'Tabs', 'Peers, Lists, Traffic, Programs, with how many of each. Ctrl 1 to 4.'],
    ['.pane', 'The page of the tab', 'Rows with the mark of a road sign: a blue disc passes or runs, a red disc is dropped, a yellow triangle waits, a ring is off.'],
    ['.cmd', 'The command line', 'The words of tuntap-cli, with the answers of the CLI. Ctrl K.'],
  ];
  function placeNotes() {
    const notes = document.getElementById('anat-notes');
    const win = document.querySelector('#anat-win .tt');
    if (!win || !notes) return;
    notes.textContent = '';
    const top = win.getBoundingClientRect().top;
    let floor = 0;
    PARTS.forEach(([sel, title, text]) => {
      const el = win.querySelector(sel);
      if (!el) return;
      const r = el.getBoundingClientRect();
      const n = document.createElement('div');
      n.className = 'anat-note';
      // At the part, or under the note before it when they would touch.
      const want = Math.round(r.top - top + Math.min(r.height / 2, 22) - 10);
      const y = Math.max(want, floor);
      n.style.top = `${y}px`;
      const d = document.createElement('div');
      const b = document.createElement('b');
      b.textContent = title;
      d.append(b, text);
      n.append(d);
      notes.append(n);
      floor = y + n.offsetHeight + 14;
    });
  }
  placeNotes();
  window.addEventListener('resize', placeNotes);
  void anat;

  // The tabs
  fig('g-tabs', 'Peers, on a hub', 'Each client with its address, where it was last reached, its last handshake and its traffic. A ring: not heard in the last 3 minutes.', { scenario: 'hub', tab: 'peers' });
  fig('g-tabs', 'Lists, with an address checked', 'Deny, then allow, then the default: the order in which a packet is judged. The check says which rule decides, and marks it.', { tab: 'lists', check: '10.10.0.66' });
  fig('g-tabs', 'Traffic', 'Passed and dropped, newest first, with the address at the other end. A dropped row offers Allow on hover.', { tab: 'traffic' });
  fig('g-tabs', 'Programs', 'The CX programs, with their state. On hover a row offers Start or Stop; a click opens its log.', { tab: 'programs' });

  // The states of the plate
  fig('g-states', 'A new installation', 'Up, but the allow list is empty, so nothing passes. The notice offers the network of the tunnel, and Peers asks for the hub.', { scenario: 'fresh' });
  fig('g-states', 'Busy', 'Yellow while the service brings the adapter up. Nothing to press; the last error is shown if it tries again.', { scenario: 'busy' });
  fig('g-states', 'Down', 'Grey. The route is dashed, the peers are rings, and the plate offers Bring up.', { scenario: 'down', tab: 'peers' });
  fig('g-states', 'Could not come up', 'A white plate with a red rim: the error of the service in its own words, and Try again.', { scenario: 'failed', tab: 'programs' });
  fig('g-states', 'config.json has an error', 'The tabs give way to what to do, as nothing in them can be read.', { scenario: 'badconfig' });
  fig('g-states', 'The service is not running', 'Grey, with Start the service. The window checks again every few seconds.', { scenario: 'offline' });
  fig('g-states', 'Not opened as administrator', 'The service only answers administrators, as for the CLI. One button restarts tuntap with the rights.', { scenario: 'noaccess' });

  // Sheets and dialogs
  fig('g-sheets', 'Add a peer', 'Three fields, checked as they are typed. The command for the CLI fills in at the bottom.', { scenario: 'fresh', sheet: ['addPeer', '', { key: K.hub, address: '10.10.0.1', endpoint: '203.0.113.7:51820' }] });
  fig('g-sheets', 'Add a rule, with a mistake', 'The error of the server, before it is sent, with the fix one click away.', { tab: 'lists', sheet: ['addRule', 'allow', { text: '10.10.0.9/24' }] });
  fig('g-sheets', 'Add a rule that deny overrides', 'Allowed by a network, denied one by one: the sheet says what the rule will really do.', { tab: 'lists', sheet: ['addRule', 'deny', { list: 'deny', text: '10.10.0.7' }] });
  fig('g-sheets', 'A peer', 'Everything about one peer, and what the lists do with its address.', { scenario: 'hub', sheet: ['peer', K.c3] });
  fig('g-sheets', 'This machine', 'The address, the network, the adapter and the key, to give to the other side.', { sheet: ['machine'] });
  fig('g-sheets', 'The log of a program', 'The last lines, with control characters shown as the CLI shows them. Start, Stop, Restart above.', { tab: 'programs', sheet: ['logs', 'worker'] });
  fig('g-sheets', 'Add a CX program', 'Only the files of the CX folder. Every choice of cx add, in words.', { tab: 'programs', sheet: ['addProgram', '', { file: 'counter.cx', name: 'counter', args: '--from 10', net: true }] });
  fig('g-sheets', 'Remove, asked first', 'A short question in the middle, with what will happen and the command.', { scenario: 'hub', sheet: ['confirm', `removePeer|${K.c7}`] });
  fig('g-sheets', 'Take a hub down, asked first', 'On a hub only: its clients lose the tunnel. A client goes down at once.', { scenario: 'hub', sheet: ['confirm', 'down|'] });

  // Menus, palette, toast
  fig('g-menus', 'The menu of the program', 'The ⋯ on the plate. Quit says what it does not do.', { menu: ['main', ''] });
  fig('g-menus', 'The menu of a row', 'Right-click a dropped connection: allow it, check it, copy it.', { tab: 'traffic', menu: ['conn', '7'] });
  fig('g-menus', 'The menu of a program', 'Start or Stop, Restart, the log, Remove.', { tab: 'programs', menu: ['cx', 'reporter'] });
  fig('g-menus', 'The command line, as it is typed', 'The commands of tuntap-cli that start so, with what they take. Tab fills in, Enter runs.', { palette: { q: 'allow' } });
  fig('g-menus', 'The command line, with answers', 'The answers of the CLI, in the window. What a command changes, the tabs show at once.', { palette: { run: ['allow add 10.10.0.7', 'cx list'], q: '' } });
  fig('g-menus', 'A change, with Undo', 'Each change says what it did, in the words of its button, and can be undone for a few seconds.', {
    tab: 'lists',
    toast: 'Allowed 10.10.0.7/32. Saved in config.json.',
    toastUndo: true,
    setup: (w) => w.status.filter.allow.push('10.10.0.7/32'),
  });

  // The tray icons
  const icons = document.getElementById('g-icons');
  const STATES = [
    ['up', 'Up'],
    ['down', 'Down'],
    ['busy', 'Busy'],
    ['failed', 'Failed'],
    ['off', 'No service'],
  ];
  const ROWS = [
    ['win', 'on-light', 'Windows, light taskbar'],
    ['win', 'on-dark', 'Windows, dark taskbar'],
    ['mac', 'on-light', 'macOS, light menu bar'],
    ['mac', 'on-dark', 'macOS, dark menu bar'],
  ];
  const cell = (cls, html) => {
    const d = document.createElement('div');
    d.className = cls;
    d.innerHTML = html;
    return d;
  };
  icons.append(cell('ih', ''));
  STATES.forEach(([, l]) => icons.append(cell('ih', l)));
  ROWS.forEach(([os, bg, label]) => {
    icons.append(cell('rl', label));
    STATES.forEach(([s]) => icons.append(cell('ic', `<span class="${bg}">${TT.trayIcon(s, os, 16)}</span><span class="${bg}">${TT.trayIcon(s, os, 32)}</span>`)));
  });

  // The tray menus
  const menus = document.getElementById('g-traymenus');
  const MENUS = [
    ['client', 'win', '', 'The tray menu on Windows', 'A right-click on the icon. Drawn by Windows; it has the state and the one thing to do next.'],
    ['down', 'win', 'dark', 'Down, in dark', 'The first item follows the state: Take down, Bring up, Try again, Start the service.'],
    ['hub', 'mac', '', 'The menu on macOS', 'A right-click or a Control-click on the icon in the menu bar.'],
  ];
  MENUS.forEach(([sc, os, theme, title, text]) => {
    const f = document.createElement('figure');
    const back = document.createElement('div');
    back.className = `os-back${theme ? ' dark' : ''}`;
    back.innerHTML = TT.trayMenu(TTData.make(sc), os, theme);
    const cap = document.createElement('figcaption');
    const b = document.createElement('b');
    b.textContent = title;
    cap.append(b, text);
    f.append(back, cap);
    menus.append(f);
  });

  fig('g-pinned', 'Kept open, on Windows', 'From the ⋯ menu: the same window with a title bar. It stays open when it loses the focus, and can be moved.', { pinned: true, tab: 'traffic' });
  fig('g-pinned', 'The window on macOS', 'Kept open, with the buttons of macOS. As a popover from the menu bar, it has no title bar, as on Windows.', { platform: 'mac', pinned: true, scenario: 'hub', tab: 'programs' });
  fig('g-pinned', 'macOS, from the menu bar', 'The popover: the corners and the text of macOS. ⌘ in place of Ctrl.', { platform: 'mac', scenario: 'client', tab: 'lists' });

  // Dark
  fig('g-dark', 'Peers, in dark', 'The window in the dark appearance of the system.', { theme: 'dark', scenario: 'hub' });
  fig('g-dark', 'Failed, in dark', 'The white plate stays white: a failure should be seen.', { theme: 'dark', scenario: 'failed' });
  fig('g-dark', 'A sheet, in dark', 'The sheets, the fields and the line for the CLI. IPv6 works the same way.', { theme: 'dark', tab: 'lists', sheet: ['addRule', 'allow', { text: 'fd00:10::/64' }] });
  fig('g-dark', 'The log, in dark', 'Logs and commands are on anthracite plates in both appearances.', { theme: 'dark', tab: 'programs', sheet: ['logs', 'reporter'] });
  fig('g-dark', 'The menu, in dark', '', { theme: 'dark', tab: 'programs', menu: ['main', ''] });
  fig('g-dark', 'Busy, in dark', '', { theme: 'dark', scenario: 'busy', tab: 'programs' });
})();
