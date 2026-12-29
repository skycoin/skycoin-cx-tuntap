// The program behind the window: what the page asks goes to Go through
// the one bridge, and what the service says comes back as the world.
//
// In the program the bridge is that of Wails, and the word of this run is
// in index.html. A test gives another bridge as window.tuntapBridge.

const BRIDGE = 'github.com/skycoin/skycoin-cx-tuntap/internal/desktop.pageBridge.Call';

let wails = null;
if (!window.tuntapBridge) {
  wails = await import('/wails/runtime.js');
}

const token = document.querySelector('meta[name="tuntap-bridge"]').content;

// call asks the bridge. The answer is what Go gave, as an object.
async function call(name, args) {
  if (window.tuntapBridge) return window.tuntapBridge.call(name, args || {});
  const answer = await wails.Call.ByName(BRIDGE, token, name, JSON.stringify(args || {}));
  return typeof answer === 'string' ? JSON.parse(answer) : answer;
}

let app = null;
let lastWorld = ''; // what the window shows, to draw only on a change
let heldWorld = null; // a world that came while somebody was typing

// take shows a world the program gave: not while somebody types or
// selects, as drawing the window again would take that away. The world
// is held until then, and lastWorld stays what the window shows: the
// program gives the same world again every second, and when the typing
// ends the next one is shown. (Taken for shown, it was ignored as "already
// drawn", and the window stayed on the tunnel that was, for as long as
// the world did not change: the S5 Windows run found the window saying
// "up" with the service stopped.) When the world is what the window
// shows again, nothing is held.
function given(w) {
  const key = JSON.stringify(w);
  if (key === lastWorld) {
    heldWorld = null;
    return;
  }
  if (app.busyNow()) {
    heldWorld = w;
    return;
  }
  lastWorld = key;
  app.take(w);
}

function onWorld(w) {
  if (w && typeof w === 'object' && !w.error) given(w);
}

if (window.tuntapBridge) {
  if (window.tuntapBridge.onWorld) window.tuntapBridge.onWorld(onWorld);
} else {
  wails.Events.On('world', (ev) => onWorld(ev.data));
}

const live = {
  call,
  // run is the CLI: the program runs the command, and answers with what
  // it said and the world after it.
  run: (q) => call('cli', q),
  // refresh asks for the world as it is now.
  refresh: async () => {
    const w = await call('snapshot', {});
    if (w && !w.error) {
      lastWorld = '';
      given(w);
    }
    return w;
  },
};

const dark = (m) => (m.matches ? 'dark' : 'light');
const scheme = window.matchMedia('(prefers-color-scheme: dark)');
scheme.addEventListener('change', (e) => app && app.set('theme', dark(e)));

// What the page looks at: the connection table only while its tab is
// open, and the log of a program only while its sheet is. The program
// asks the service for it.
let watching = '';
function watchNow() {
  const sheet = app.ui.sheet;
  const w = {
    conns: app.ui.tab === 'traffic' && !app.w.fail && !app.w.badconfig,
    logs: sheet && sheet.type === 'logs' ? [sheet.id] : [],
  };
  const key = JSON.stringify(w);
  if (key === watching) return;
  watching = key;
  call('watch', w).then((world) => {
    if (world && !world.error) {
      lastWorld = '';
      given(world);
    }
  });
}

// Nothing is dropped on the window, and no file dragged over it opens.
for (const kind of ['dragover', 'drop', 'dragleave']) {
  window.addEventListener(kind, (e) => e.preventDefault());
}
// The web engine shows no menu of its own, on any system and on anything in
// the page. Only Windows can be told so by the program. The runtime of Wails
// leaves the menu on a field and on selected text, and on macOS that menu
// belongs to a program that runs as root. The menu of a row is the page's.
window.addEventListener('contextmenu', (e) => e.preventDefault(), { capture: true });

const first = await call('snapshot', {});
if (first && !first.error) {
  app = window.TT.mount(document.getElementById('window'), {
    live,
    world: first,
    theme: dark(scheme),
    // The program says which system this is: the window has words and keys of its own for each.
    platform: first.platform || 'win',
    onRender: (mounted) => {
      app = mounted; // the window is drawn once before mount returns
      watchNow();
      if (heldWorld && !app.busyNow()) {
        const w = heldWorld;
        heldWorld = null;
        app.take(w);
      }
    },
  });
} else {
  document.getElementById('window').textContent = 'CX TUNTAP cannot open its window: the program did not answer.';
}
window.tuntapApp = app; // for a test that drives the page
// The window is drawn, and the program lets it be seen now, and not before:
// until the page is painted the web view is blank, and white (seen on macOS,
// 21 December 2026). On macOS the window is shown already, and invisible: a
// page is painted there only while its window is shown, and it is painted
// when the second frame begins. On Windows the window is shown after this,
// and a hidden one has no frames to wait for. A page that does not come this
// far is not waited for.
if (first && first.platform === 'mac') {
  await new Promise((painted) => requestAnimationFrame(() => requestAnimationFrame(painted)));
}
call('drawn', {});
