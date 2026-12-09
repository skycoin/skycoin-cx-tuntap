// The prototype: one tuntap window on a desktop, opened from the tray.
// ?state=hub&os=mac&theme=dark opens it so.
'use strict';

(function () {
  const body = document.body;
  const fly = document.getElementById('flyout');
  const tm = document.getElementById('traymenu');
  const hint = document.getElementById('hint');
  const trays = { win: document.getElementById('tray-win'), mac: document.getElementById('tray-mac') };
  const sel = document.getElementById('c-scenario');
  const pin = document.getElementById('c-pin');
  const q = new URLSearchParams(location.search);

  let platform = q.get('os') === 'mac' ? 'mac' : 'win';
  let theme = q.get('theme') === 'dark' ? 'dark' : 'light';
  let open = true;

  TTData.SCENARIOS.forEach(([k, label]) => sel.add(new Option(label, k)));
  sel.value = TTData.SCENARIOS.some(([k]) => k === q.get('state')) ? q.get('state') : 'client';

  const LABEL = { up: 'up', down: 'down', busy: 'busy', failed: 'could not come up', off: 'the service does not answer' };

  function sync(app) {
    const s = app.trayState();
    trays.win.innerHTML = TT.trayIcon(s, 'win', 16);
    trays.mac.innerHTML = TT.trayIcon(s, 'mac', 16);
    trays.win.title = trays.mac.title = `tuntap: ${LABEL[s]}`;
    fly.toggleAttribute('data-pinned', app.ui.pinned);
    pin.checked = app.ui.pinned;
  }

  const app = TT.mount(fly, { scenario: sel.value, platform, theme, onRender: sync });

  function show(v) {
    open = v;
    fly.classList.toggle('hidden', !open);
    hint.hidden = open;
    trays.win.setAttribute('aria-expanded', String(open));
    trays.mac.setAttribute('aria-expanded', String(open));
    if (open) {
      const first = fly.querySelector('.tab[aria-selected="true"], .plate button');
      if (first) first.focus({ preventScroll: true });
    }
  }

  function setPlatform(p) {
    platform = p;
    body.dataset.platform = p;
    document.querySelectorAll('[data-platform][aria-pressed]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.platform === p)));
    document.querySelectorAll('#k-mod, .k-mod').forEach((k) => {
      k.textContent = p === 'mac' ? '⌘' : 'Ctrl';
    });
    app.set('platform', p);
  }

  function setTheme(t) {
    theme = t;
    body.dataset.theme = t;
    document.querySelectorAll('[data-theme][aria-pressed]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.theme === t)));
    app.set('theme', t);
  }

  document.querySelectorAll('.controls [data-platform]').forEach((b) => b.addEventListener('click', () => setPlatform(b.dataset.platform)));
  document.querySelectorAll('.controls [data-theme]').forEach((b) => b.addEventListener('click', () => setTheme(b.dataset.theme)));
  sel.addEventListener('change', () => {
    app.set('scenario', sel.value);
    show(true);
  });
  pin.addEventListener('change', () => {
    app.set('pinned', pin.checked);
    show(true);
  });

  // The tray icon: a click opens and closes the window, a right-click
  // opens the menu that the system draws.
  Object.values(trays).forEach((t) => {
    t.addEventListener('click', (e) => {
      e.stopPropagation();
      tm.hidden = true;
      show(!open || app.ui.pinned);
    });
    t.addEventListener('contextmenu', (e) => {
      e.preventDefault();
      e.stopPropagation();
      tm.innerHTML = TT.trayMenu(app.w, platform, theme);
      tm.hidden = false;
    });
  });

  tm.addEventListener('click', (e) => {
    const it = e.target.closest('[data-tray]');
    tm.hidden = true;
    if (!it) return;
    const what = it.dataset.tray;
    if (what === 'main') {
      const b = fly.querySelector('.plate [data-act="toggleUp"], .plate [data-act="retry"], .plate [data-act="startService"], .plate [data-act="elevate"]');
      if (b) b.click();
    } else if (what === 'open') show(true);
    else if (what === 'cx') {
      app.ui.tab = 'programs';
      app.render();
      show(true);
    } else if (what === 'copy') {
      try {
        navigator.clipboard.writeText(app.w.status.address).catch(() => {});
      } catch (err) {
        /* no clipboard in the preview */
      }
    } else if (what === 'quit') {
      show(false);
      hint.textContent = 'tuntap quit. The service and the tunnel keep running. Click the tray icon to start it again.';
    }
  });

  // A flyout closes when it loses the focus, as the windows of the tray
  // do. A window that is kept open stays.
  document.addEventListener('mousedown', (e) => {
    if (!tm.hidden && !tm.contains(e.target)) tm.hidden = true;
    if (!open || app.ui.pinned) return;
    if (fly.contains(e.target) || e.target.closest('.controls, .tray-btn, .taskbar, .menubar')) return;
    hint.textContent = 'The window is in the tray. Click the tuntap icon.';
    show(false);
  });

  // The keys of the window work when the focus is on the page around it.
  document.addEventListener('keydown', (e) => {
    if (fly.contains(e.target)) {
      if (e.key === 'Escape' && !e.defaultPrevented && !app.ui.pinned) show(false);
      return;
    }
    if (e.target.closest && e.target.closest('.controls')) return;
    if (!open) return;
    app.key(e);
  });

  setPlatform(platform);
  setTheme(theme);
  show(true);
})();
