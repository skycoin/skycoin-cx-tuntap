# tuntap: the small window

The design of the desktop program of tuntap (M5, re-planned on
2026-12-09: a program in its own window in place of the GUI in the
browser). It is a design, not the program: nothing here is built or
embedded, and nothing in it talks to a real service.

    index.html    the prototype: one window on a desktop, opened from the tray
    board.html    every screen at once, each window held at one moment
    README.md     this note
    app.css       the design of the window
    app.js        the window: tabs, menus, sheets, dialogs, command line
    data.js       sample data, with the fields of the local API
    stage.css     the desktop and the board around the window
    stage.js      the desktop of the prototype
    board.js      the board

Open `index.html` or `board.html` in a browser, from disk or served.
`index.html?state=hub&os=mac&theme=dark` opens the prototype so. The
states are `client`, `hub`, `fresh`, `warning`, `busy`, `down`, `failed`,
`badconfig`, `offline` and `noaccess`.

## The idea in one line

tuntap lives in the tray (Windows) or the menu bar (macOS). A click opens
one small window, 380 × 600, that drops open from the icon: a road sign at
the top with the state of the tunnel, four tabs under it, and the command
line of tuntap-cli at the bottom. It is the size of the Tailscale window,
but not its layout: no account header, no list of devices with a switch.

## Size and place

| What                   | Windows 11                                        | macOS                                   |
|------------------------|---------------------------------------------------|-----------------------------------------|
| Opens from             | the icon in the notification area                 | the icon in the menu bar                |
| Where                  | above the taskbar, 12 from the corner             | under the menu bar, under the icon      |
| Size                   | 380 × 600                                         | 380 × 600                               |
| Corners                | 8                                                 | 10                                      |
| Closes                 | when it loses the focus, or with Esc              | the same                                |
| Kept open (⋯ menu)     | a normal window, 380 × 632, with a title bar      | the same, with the buttons of macOS     |
| Right-click on the icon| the tray menu, drawn by Windows                   | the menu, drawn by macOS                |

Sizes are in points at 100 % scale. The window kept open can be moved and
keeps its place. Its height may grow to 900 (more rows); the width stays
380, so every screen in this design stays true.

## The parts of the window

Five parts, always in this order:

1. **The plate.** The state of the tunnel as a road sign: its colour, one
   word, and where the tunnel goes (this machine to the hub, or this hub
   to its clients). It holds the one thing to do next, and the ⋯ menu of
   the program.
2. **A notice**, only when something needs an eye: a warning of the
   service, or "Nothing passes yet" on a new installation, with the
   button that fixes it.
3. **Tabs:** Peers, Lists, Traffic, Programs, each with how many it holds.
4. **The page of the tab:** rows with the mark of a road sign.
5. **The command line:** the words of tuntap-cli, with the answers of the
   CLI.

Only the plate is loud. Everything under it is rows, hairlines and one
accent colour.

## The plate in every state

| State                         | Plate                     | Mark                 | Says                               | Button                    |
|-------------------------------|---------------------------|----------------------|------------------------------------|---------------------------|
| Up                            | blue                      | white disc, arrow    | Up, the route, the last handshake  | Take down                 |
| Down                          | grey, route dashed        | white ring           | Down                               | Bring up                  |
| Busy                          | yellow, black letters     | turning ring         | Bringing it up / Taking it down    | none                      |
| The adapter could not come up | white, red rim            | triangle, red rim    | the error of the service, as is    | Try again, Copy the error |
| config.json has an error      | white, red rim            | triangle, red rim    | the error; the tabs give way       | Open config.json, Read it again |
| The service is not running    | grey                      | white ring           | why, and the command for it        | Start the service         |
| Not opened as administrator   | white, blue rim           | blue square, i       | why                                | Restart as administrator  |

A hub asks before it goes down ("7 clients lose the tunnel"); a client
goes down at once. Up again is one click from the plate or the tray menu.

## The four tabs

**Peers.** One row a peer: its address, client or hub, where it was last
reached, its last handshake, and the bytes each way. A blue disc when it
made a handshake in the last 3 minutes, a ring when not. A click opens the
peer: its full key (hex or base64), the counters, and what the lists do
with its address. Under the peers: this machine, with its address, the
network, and its key to copy for the other side. Empty, it says what a
client or a hub needs, and shows the key of this machine.

**Lists.** "Check an address" at the top: it says which rule decides, and
marks that rule. Then Deny, Allow and Everything else, in the order in
which a packet is judged, so "deny wins" is seen, not explained. Each list
has Add; each rule has Copy, Move to the other list, and Take it out. The
default is shown and not changed: it is set in config.json, as for the
CLI.

**Traffic.** What passed and what was dropped (`conns`), newest first,
with the address at the other end: the one the filter matches. All,
Passed, Dropped; Find; Pause. A dropped row offers Allow on hover, which
opens the Add a rule sheet filled in.

**Programs.** The CX programs with their state: running (blue disc),
stopping or starting again (yellow triangle), failed or cannot start
(triangle with a red rim), stopped or ended (ring). On hover a row offers
Start or Stop; a click opens its log. Above them: Run once and Add.

Every row has a menu, by right-click, by its ⋯ button, or with the Menu
key or Shift+F10.

## Popups

A change opens a **sheet** that rises from the bottom of the window and
covers most of it; the window does not grow. Every sheet checks what is
typed as the server would, before it is sent, and shows the same command
for the CLI at the bottom, with a button that copies it. The command is
the teaching: what the window does, the CLI does in the same words.

| Sheet              | Fields                                              | Command                         |
|--------------------|-----------------------------------------------------|---------------------------------|
| Add a peer         | public key, address in the tunnel, where it is reached | `peer add`                   |
| Add a rule         | Allow or Deny, address or network                   | `allow add`, `deny add`         |
| A peer             | (details)                                           | `peer remove`                   |
| This machine       | (details, key in hex or base64)                     | `status`, `key -base64`         |
| The log of a program | Start or Stop, Restart, Follow, Copy              | `cx logs`, `cx start`, `cx stop`, `cx restart` |
| Add a CX program   | file (only from the CX folder), name, arguments, restart, memory, libraries, start with the service | `cx add` |
| Run a program once | file, arguments, memory, libraries                  | `cx run`                        |

The rule sheet says what a rule will really do: "10.10.0.9/24 has bits
after the network; write it as 10.10.0.0/24" with the fix one click away,
or "It is inside allow 10.10.0.0/24. Deny wins, so it will be dropped."

A **question** in the middle of the window comes only before something
that cuts a connection or forgets something: remove a peer, take a rule
out, remove a program, take a hub down. It says what will happen and
shows the command.

A **toast** above the command line says what a change did, in the words
of its button ("Allowed 10.10.0.7/32. Saved in config.json."), with Undo
for a few seconds where the change can be undone.

## Menus

**The ⋯ menu on the plate:** This machine…, Copy my address, Copy my
public key; Open config.json, Open the CX folder; Keep open as a window,
Start at sign-in; About tuntap; Quit tuntap ("The service and the tunnel
keep running").

**The tray menu** (drawn by the system): the state and the route; the one
thing to do next (Take down, Bring up, Try again, Start the service);
Open tuntap; Copy my address; CX programs ▸ with start and stop; Start at
sign-in; Quit tuntap.

**The tray icon:** on Windows a small plate in the colour of the state
(blue, grey, yellow, white with a red rim, and a crossed outline when the
service does not answer). On macOS a template image in the colour of the
menu bar: filled when up, outline when down, three dots when busy, ! when
failed, crossed when there is no service. Both are on the board at 16 and
32.

## The command line

The bar at the bottom takes every command of tuntap-cli, without
`tuntap-cli` in front (with it works too). Ctrl K (⌘ K) or a click opens
it. It lists the commands that start with what is typed, with what each
takes; Tab fills one in, Enter runs it, and the answer of the CLI shows
above. What a command changes, the tabs show at once. It is the CLI in
the window, as the owner asked: everything the window can do with
buttons, and everything the CLI can do besides.

## Keys

| Key                         | Does                                           |
|-----------------------------|------------------------------------------------|
| Ctrl K / ⌘ K                | the command line                               |
| Ctrl 1–4 / ⌘ 1–4            | the tabs                                       |
| Ctrl N / ⌘ N                | add, in the tab: a peer, a rule, a program     |
| Ctrl F / ⌘ F                | find, in Traffic                               |
| ← →                         | the tabs, when a tab has the focus             |
| Enter, Space                | open the row                                   |
| Menu key, Shift F10         | the menu of the row                            |
| Enter, in a sheet           | the button of the sheet                        |
| Esc                         | close the menu, the sheet or the command line; then the window |

Every control can be reached with Tab and shows its focus.

## The look

The language of the web GUI is kept: the tunnel carries traffic, so the
window speaks in road signs. The plate is the sign; the rows carry its
marks.

| Colour            | Hex       | Mark                       | Means                             |
|-------------------|-----------|----------------------------|-----------------------------------|
| Blue, RAL 5017    | `#0e4f8b` | disc with an arrow         | up, passes, runs                  |
| Red, RAL 3020     | `#c1121c` | disc with a bar (no entry) | dropped                           |
| Yellow, RAL 1023  | `#f2b500` | triangle                   | busy, stopping, starts again      |
| White, red rim    |           | triangle with !            | failed                            |
| Grey, RAL 7043    | `#555d61` | ring                       | down, stopped, not heard          |
| Blue              |           | square with an i           | something to do                   |

The window: traffic white `#f3f4f2`, anthracite letters `#2c3337`. In
dark: `#1d2225` with `#e5e9e7`. The sign colours do not change in dark, as
a road sign does not at night; the failed plate stays white so it is
seen.

Three faces, each with one job:

- the sign face, **Bahnschrift** on Windows and **DIN Alternate** on
  macOS: the plate, the tabs, the titles, the addresses and the numbers;
- the face of the system (Segoe UI, SF Pro): the text;
- monospace (Cascadia Mono, SF Mono): only what is typed at the CLI:
  keys, commands and logs, on anthracite plates in both appearances.

No font or file comes from outside (rule B4). Motion is only an answer:
a sheet rises, a menu opens, a toast comes; the busy ring turns. All of
it stops with "reduce motion".

## Words

One name for one thing, the same in the button, the toast and the tray:

| Thing                    | Word                                   |
|--------------------------|----------------------------------------|
| `up`, `down`             | Bring up, Take down; the state is Up or Down |
| allow and deny           | Allow, Deny; a packet passes or is dropped |
| `conns`                  | Traffic                                |
| a CX instance            | a program; "CX programs" where it must be clear |
| `cx run`                 | Run once                               |
| remove a rule            | Take it out                            |
| the default              | Everything else                        |

Errors of the service are shown as the service says them; the window
adds what to do. Control characters in logs and errors are shown escaped
(`\x1b`), as the CLI shows them.

## What this asks of the program

The design shows the window. These follow from it and are for the M5
design note, not decided here:

- **The rights.** The service answers only administrators, so the window
  needs them as the CLI does; "Not opened as administrator" is the state
  for the other case. Whether the whole program runs elevated, or a small
  part of it does, is a question of the design note (S5, "Where M5 goes
  from here").
- **Start at sign-in** of a program that runs elevated needs a scheduled
  task on Windows, or it asks UAC at every sign-in.
- **What can change.** The window can now do all that the CLI can: the
  lists, the peers, up and down, CX add, run and remove. The web GUI
  could not. S5 asked for this to be looked at again.
- **The toolkit.** The window is plain HTML, CSS and JavaScript with no
  library. If the program shows it in the web engine of the system
  (WebView2, WKWebView), these files can be the start; with native
  widgets, they are the drawing to follow.
- **Peers have no names** in the API, so the window shows addresses and
  short keys. A name would be a change to config.json and the API.
- **Linux** has a tray only on some desktops; it can use the window kept
  open. Android is its own app (M8).
