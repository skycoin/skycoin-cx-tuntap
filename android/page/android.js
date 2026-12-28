// The bridge of the page on Android, in the place of the one of Wails
// (internal/desktop/assets/main.js takes it from window.tuntapBridge).
//
// What the page asks goes to the app (MainActivity.java), which turns tuntap
// on and off itself, and passes the rest on to the program (mobile/page.go).
'use strict';

(function () {
  const SECOND = 1000;
  // How long turning on or off may take, from the yes of the user on.
  const TURN_WITHIN = 20 * SECOND;
  // The page is not drawn anew under a finger, nor while it still moves.
  const STILL_AFTER = 0.6 * SECOND;

  // The oldest web engine that runs the page. It is a part of Android that
  // is updated by itself, from the store.
  const ENGINE = 89;
  const engine = /Chrome\/(\d+)/.exec(navigator.userAgent);
  if (engine && Number(engine[1]) < ENGINE) {
    document.getElementById('window').textContent =
      'CX TUNTAP needs a newer "Android System WebView". Update it in the store, and open CX TUNTAP again.';
  }

  // ----- Asking the app -----

  const waiting = new Map();
  let last = 0;

  window.tuntapAnswer = (id, body) => {
    const done = waiting.get(id);
    waiting.delete(id);
    if (done) done(JSON.parse(body));
  };

  const ask = (name, args) =>
    new Promise((done) => {
      last += 1;
      waiting.set(last, done);
      window.tuntapAndroid.call(last, name, JSON.stringify(args || {}));
    });

  // ----- The world -----

  let watch = { conns: false, logs: [] }; // what the page looks at
  let show = () => {}; // gives the page a world

  // A program that does not answer is a world too: the page says so.
  const worldOf = (w) =>
    w && !w.error
      ? w
      : {
          status: null, conns: [], cx: [], logs: {}, folder: [], pinned: false, sign_in: null,
          platform: 'android', version: '', fail: { code: 500, text: (w && w.error) || 'There was no answer.' },
        };

  const world = async () => worldOf(await ask('snapshot', watch));

  // turn turns tuntap on or off, and waits until it is.
  let turning = false;
  async function turn(on) {
    const wrong = async (err) => ({ code: 1, err, world: await world() });
    const asked = await ask(on ? 'turnOn' : 'turnOff');
    if (asked.error) return wrong(asked.error);
    const began = Date.now();
    turning = true;
    try {
      while (Date.now() - began < TURN_WITHIN) {
        const w = await world();
        const s = w.status;
        if (s && !s.busy && (s.state === 'up') === on) return { code: 0, world: w };
        // An error of before stands until tuntap begins to turn on.
        if (on && s && !s.busy && s.error && Date.now() - began > 3 * SECOND) {
          return { code: 1, err: s.error, world: w };
        }
        show(w);
        await new Promise((r) => setTimeout(r, 200));
      }
    } finally {
      turning = false;
    }
    return wrong(on ? 'CX TUNTAP did not turn on.' : 'CX TUNTAP did not turn off.');
  }

  const calls = {
    snapshot: world,
    watch: (args) => {
      watch = args;
      return world();
    },
    cli: async ({ argv }) => {
      if (argv[0] === 'up' || argv[0] === 'down') return turn(argv[0] === 'up');
      const r = await ask('cli', { argv, watch });
      return r.error ? { code: 1, err: r.error } : r;
    },
    copy: (args) => ask('copy', args),
    vpnSettings: () => ask('vpnSettings'),
    drawn: async () => ({}),
  };

  window.tuntapBridge = {
    call: async (name, args) => (calls[name] ? calls[name](args) : { error: `There is no ${name} on a phone.` }),
    onWorld: (fn) => {
      show = fn;
    },
  };

  // The back key: what lies on top is closed, and else the app goes to the
  // background.
  window.tuntapBack = () => !!window.tuntapApp && window.tuntapApp.back();

  // ----- Every second, the world anew -----

  let touched = false;
  let moved = 0;
  const still = () => {
    moved = Date.now();
  };
  window.addEventListener('touchstart', () => (touched = true), { capture: true, passive: true });
  for (const kind of ['touchend', 'touchcancel']) {
    window.addEventListener(kind, (e) => {
      touched = e.touches.length > 0;
      still();
    }, { capture: true, passive: true });
  }
  window.addEventListener('scroll', still, { capture: true, passive: true });

  const mayDraw = () => {
    const app = window.tuntapApp;
    // The menu of a connection is found by its place in the table.
    // While the page is not seen, the program may end, and an answer be one
    // of a program that is gone.
    return app && !document.hidden && !app.ui.menu && !turning && !touched && Date.now() - moved > STILL_AFTER;
  };

  let asking = false;
  async function look() {
    if (asking || !mayDraw()) return;
    asking = true;
    try {
      const w = await world();
      if (mayDraw()) show(w);
    } finally {
      asking = false;
    }
  }
  setInterval(look, SECOND);
  document.addEventListener('visibilitychange', look);
})();
