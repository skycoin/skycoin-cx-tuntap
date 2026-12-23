# M7 — macOS: design note

- Date: 2026-12-21. Author: the M7 maintainer.
- Status: written with the code, at the end of M7. The adapter, the
  routes, the service, the socket, the lock and CX were made without a
  note, each in a commit that says what and why; the window came last,
  after the owner decided on cgo. This note says what was decided for
  the window, what the runs as root found, and what is open.
- It follows the playbook, "M7". The goal, the work list and the "done
  when" are there, and are not said again here.
- The decisions are the owner's, of 2026-12-21: no cgo anywhere, and the
  window is part of M7.

## 1. What is of macOS

| What | Windows | macOS |
| --- | --- | --- |
| The adapter | wintun, a device | utun, named by the system (`tun.CreateTUN("utun")`) |
| Addresses, routes, DNS | the API of Windows | `ifconfig`, `route`, `scutil`, as Tailscale does it |
| The service | a service of Windows | a daemon of launchd, `com.skycoin.tuntap`, as root |
| The socket | a named pipe | a Unix socket in the state folder, 0600 |
| The lock | WFP | rules in an anchor of pf |
| CX | a token of its own for each | the account `_tuntap-cx`, which `install` makes |
| The window | WebView2, as administrator | WebKit, as root (section 2) |

None of it needs cgo. The window was the one point that looked as if it
did: the playbook had it open with the owner (section 10). Wails v3.1.0
has a backend for macOS that calls AppKit and WebKit through purego, with
the tag `purego`. `tools/build` makes the program for darwin with the
tags `production,purego`, and `tools/check` vets, staticchecks and tests
it with them. `CGO_ENABLED=0` stays as it was (B3).

## 2. The window on macOS

### 2.1 It runs as root

Only root can open the socket of the service (`state.ErrNotAdmin`), and a
program that is started from a terminal gets no prompt for the rights in
the middle: macOS has none for that (design M5, section 6). So the window
is started as `sudo tuntap`. Without root it says so, with the words of
`state.ErrNotAdmin`, and ends with the code 1.

With it, the processes of WebKit that show the page run as
root too, where Windows keeps the processes of WebView2 below the
administrator: on Windows the page reaches the elevated program only
through the bridge, and here the page's own processes are elevated. What
keeps it small is what kept it small on Windows: the page is ours and
loads nothing else (design M5, section 3); it reaches Go through one
method, with the word of the run; every change waits for the yes of the
administrator in a box of this program (`consent.go`); and a production
build has neither the context menu nor the inspector of the engine. The
policy of what the page may load (`policy.go`) is the same on both. What
WebKit keeps goes into the home of root (`/var/root`), also when `sudo`
keeps the `HOME` of the user: seen on 23 December 2026.

### 2.2 It does not start at sign-in

Windows has a task that starts the program with the highest rights of the
user, without a prompt. On macOS the program needs root, and nothing may
give it root at a sign-in without a password being given. So there is no
setting (`svc.ErrNoSignIn`), and the menu of the tray has no "Start at
sign-in". The program is started from a terminal, and the words of the
usage, of the CLI and of the server say so.

### 2.3 What it does outside the service

- **Start the service.** `sudo tuntap service start`, by launchd: nothing
  when it runs, `ErrNotInstalled` when `tuntap install` did not run. The
  page says both commands.
- **Open the CX folder.** `open` hands the folder to Finder, which runs as
  the user who is signed in: Finder gets nothing of root, as Explorer gets
  nothing of the administrator's on Windows (S5-05).
- **Open config.json.** No editor is started. An editor that a program
  running as root could start would run as root too, within reach of the
  page, and macOS has no one editor to name as Notepad on Windows. The
  answer says how the file is edited from a terminal, `sudo nano`. The
  page asks for no yes before it, for nothing is changed: what is asked
  is of each system (`openConfigChange`).

### 2.4 The tray

- Wails on macOS keeps the last picture it is given and shows it on a
  light bar and on a dark one, so the program gives one picture for both
  appearances. The outline of Off takes an ink that is read on both.
- Wails calls a click on the tray from inside its call of AppKit, on the
  thread of the run loop, where nothing may wait for that loop: a call
  that asks the window of anything waits for it. So the click is made in
  a worker, as the menu of the tray does with its commands.
- **The flyout opens under the icon.** For a moment after the start the
  bar of the menu has not given the icon its place. Wails places a window
  by the frame of the icon, which is zero then, and the window landed in
  the corner of the screen. Measured on 21 December 2026: `ApplicationStarted`
  at 249 ms, the window there already, and the icon in its place 100 to
  200 ms later. No call of Wails says the frame; only the placement uses
  it. So the window is placed and asked where it went, and in the corner
  it is taken back at once and it is tried again (`atTrayIcon`,
  `putAtTheIcon`). Three recorded starts showed no frame of it in the
  corner.
- A window that is kept open comes down from the level of a menu, where
  the tray put it, to the level of the other windows of the desktop.
  There is no taskbar whose button it would be without.

### 2.5 The page

The page has had words and keys of its own for a Mac since M5: the
command key for the shortcuts, the rights of a CX program, a title bar
with the lights of macOS. But its entry script said `win` come what may,
so it said Ctrl, "a restart of Windows" and `net start tuntap`. The world
says now which system the page is on (`platform`), and the page says:

- `sudo tuntap service start`, and `sudo tuntap install` when the service
  is not installed;
- that tuntap needs the rights of root when the service says no;
- the command key in what it says of the shortcuts.

The lights of the title bar do what the buttons do on Windows: the red
one brings back the flyout, and the yellow one minimizes. The green one
is drawn off, for zooming is for a window that fills a screen.

### 2.6 The window is seen once the page is painted

Until the page is painted the web view is blank, and white: a recording
of the start on macOS, on 21 December 2026, showed the window white for
four frames, 70 ms. The page says when it has drawn the window (`drawn`,
in the bridge).

On Windows the window opens then, and never later than two seconds after
the start.

On macOS that left one white frame, for WebKit paints a page only while
its window is shown. The owner decided on 23 December 2026 to take it
away, with the alpha value of the window (`setAlphaValue:`, a public call
of AppKit). Before the window is shown the first time its alpha is 0. It
is shown at once, and counts as shown for WebKit. The page asks for two
frames, and says that it is drawn when the second begins; then the alpha
is 1. **It is 1 after two seconds in any case,** also when the page says
nothing: a window that nobody sees would still take the clicks.

Measured on 23 December 2026 with a development build, by asking macOS for
the alpha of the window every few milliseconds, three starts: invisible
for 66, 91 and 93 ms, and then seen. The moment at which the window is in
the corner of the screen (the icon has no place yet) is invisible too. No
recording of the screen was made.

The call goes through purego, which Wails uses already: it is a direct
dependency in `go.mod` now, and nothing in `vendor/` changed.

### 2.7 A development build

A development build (without the tag `production`) shows its window
without the rights when `TUNTAP_GUI_DEV` is set, for a developer without
sudo at hand: the service answers it with 403, as it does any program
without the rights, and the log goes to the cache of the user. A
production build never says yes: the flag is a constant there, and the
compiler takes the way out.

## 3. What the runs as root found

The tests that need root ran nine times on a Mac with Apple Silicon
(macOS 27.2.1), by the owner, for sudo asks for a password where this was
coded. The seventh passed nine of nine. The eighth ran on the code of
the window: eight passed, and one stepped aside, for the account
`_tuntap-cx` was on the machine and the test takes no account away that
is there. The ninth, on 23 December 2026, on the code with every fix below
and after `tuntap uninstall`, passed nine of nine. What the others found is in the
code, and in the commits:

- **The adapter keeps the family of the packet before it.** The stack
  behind the adapter read with no room for it: the first packet under
  capture ended the server with a panic, and written with none, nothing of
  the internet came back. An adapter says now what room it needs
  (`tun.Ahead`), in files of ours; the files taken over from wireguard-go
  are as they were (b5af14a).
- **pfctl gives a token, and wants it back.** `pfctl -E` gives one and
  `pfctl -X` needs it: with none, the lock could not let pf go (b5af14a).
- **launchctl returns from bootout before launchd has forgotten the
  service.** bootout waits for that now (b5af14a).
- **The lock of macOS drops, and does not refuse at once.** pf answers a
  blocked TCP connection with a reset only when it could check the
  checksum of the packet (`pf_test_rule` in XNU). This Mac leaves the
  checksum of what it sends to its network card, so the connection is
  dropped and waits for its time-out. The test takes both (b5af14a).
- **No two tests that need root may run at once.** `go test` runs the
  packages in parallel: the test of one took the rules out of the anchor
  while that of another asked whether a connection is refused. Every test
  that needs root holds a lock of the system now (7e47436). And the lock
  is per open file: taken by each test, and the tests of the engine ask
  for it twice, it waited five minutes for itself. It is taken once by a
  test program now (03cbb7c).
- **What the machine sends to its own address on the adapter is not
  answered.** A utun is a point-to-point link without ARP: the kernel has
  no route that loops a packet of the machine back to itself, and it comes
  out of the utun, where nothing had it. The filter writes it back into
  the adapter, as if it came from the wire, before the lists (4526287).
- **Whose end a connection is was asked before the program accepted it.**
  The runner of the CI on macOS found it on 21 December 2026, in the
  second of two runs of the tests a minute apart. The table of sockets is
  read from the descriptors of the processes, and the end of a program in
  a connection that came to its listener is one of its descriptors only
  once it accepted the connection. The stack asks whose end it is as soon
  as its own dial is answered; on a machine with a load that is before
  the accept, and the connection was refused. `OwnsTCPPeer` asks again
  now, for a quarter of a second at most, reading only the sockets of the
  tree (138eb21). A test has a helper that accepts late: on the old code
  it fails as the runner did.

The runs by hand on 22 December 2026 found three more:

- **Under capture nothing reached the internet.** The route to everything
  was made as `0.0.0.0/1` and `128.0.0.0/1`. macOS takes a route that
  begins at `0.0.0.0` for the default route (it got the flag `g` in
  `netstat -rn`), so the adapter became the primary interface, and the
  sockets of tuntap that are bound to the card got "network is
  unreachable". It is made as `1.0.0.0/8`, `2.0.0.0/7` and so on to
  `128.0.0.0/1` now. The test that needs root had only logged that the
  internet did not answer; it asks for the way out of tuntap's own
  sockets now.

- **A stop that was asked for ended with the code 1.** `failed` of the
  server gave 1 for no error too, so launchd took each stop for a crash
  and started the service again: `launchctl stop` did not stop it. No
  error is the code 0 now, and a test holds it.
- **A program that is written over while it runs is killed at its next
  start.** The manual said to copy a new build over the old one. macOS
  keeps the signature of a file that runs, and `cp` writes into that
  file. The manual takes the old files away first now.

The restarts with the capture and the kill switch on, on 23 December 2026,
found two more:

- **The network card got no address for a minute or more.** The lock let
  an answer of DHCP in only when it went to `255.255.255.255`. The server
  of that network sends it to the address it is about to give: the answers
  were seen on the card, 60 ms after each request, and macOS did not get
  them. The answer is let in by its ports now, whatever address it goes
  to, and the one of DHCPv6 from link-local to link-local (RFC 8415).
- **On an open Wi-Fi the machine had no names.** macOS looks for a page to
  sign in at when it joins an open network that it has not checked lately,
  and the card may not be the first network until that ends (its rank is
  "Never"). The lock stops that look, so it never ended, and macOS looks no
  name up while no network may be the first. The adapter is a service of
  the network with an address of IPv4 now, at the rank "Last", for as long
  as it has DNS servers: a card that may be the first stays before it, and
  when none may, the names are looked up through the adapter. The rules of
  the lock are as they were. A Wi-Fi that does want a sign-in needs the
  capture and the kill switch off until that is done.

The same run of the CI found two things in the files of the window that
both systems share, and both are fixed (297cbd2): on windows/386 the
title of the box was in a file that is not built there, and on the runner
of Windows a test shared by both systems asked Wails, which a test has
not. `tools/check` vets windows/386 from now on.

## 4. What was changed on 23 December 2026, after the runs

### 4.1 "capture off" and the DNS servers of the file

`tuntap capture off` was refused on a file whose DNS server is reached only
by the route to everything: without that route `Validate` says that the
server "is not reached through the adapter". The capture stayed on. It was
the design of M6, and so on Windows too. The owner decided:

- `capture off` adds a route of one address (`/32`, or `/128`) for each
  server of `dns` that no other route reaches, and the command names those
  servers;
- `capture on` takes the routes of one address of the servers in `dns` out
  again, or they would pile up in the file. One that somebody wrote by hand
  for such a server goes too: the route to everything has it;
- such a route is not a network of the adapter (`Config.RouteOfDNS`,
  `AdapterNetworks`): what goes to the server is sent on;
- the adapter that is up keeps the servers of `dns` after `capture off`, as
  an `up` with that file gives them to it. The defaults go.

### 4.2 The guard of the service

pf keeps its rules when the program that made them is gone, and the network
settings keep the DNS servers. launchd starts a service that died again,
but one that does not come back left the machine cut off, although the kill
switch was off. So the server starts a second process, `tuntap guard`, and
holds its input open. The input ends when the server ends, in whatever way.
Then the guard takes the DNS servers off, ends the CX processes that are
left, takes the rules off unless the kill switch is on, and ends. One guard
is in charge at a time (`guard.lock`); a new server waits for the one
before. A server that starts cleans up in the same way, for the case that
both were killed.

### 4.3 The rules of the lock

- **A group.** `install` makes the group `_tuntap`, the service puts itself
  in it, and the rules ask for root and that group. Before, every program
  of root was let through, and `airportd` sent while tuntap was dead. A
  program of root can take the group on purpose, and it could take the
  rules off too.
- **Pings.** A ping has no owner for pf, so while there is an adapter every
  ping passes. The rules without an adapter have none for a ping, and the
  guard loads those when the server is gone and the kill switch is on. They
  name no adapter, so an adapter of another program that gets the name of
  ours later is stopped too.
- **DHCP** goes from root alone, out and in, and keeps no state. pf makes a
  state for every rule that does not say `no state`, also for one of what
  comes in; another program on the same port would go by it.
- **What pf remembers.** A state lives on when the rules change, for as long
  as packets come: a ping of before the server died went on, although the
  rules had none for it. `pfctl -F states` clears them when the lock goes
  on, when the adapter changes, and in the guard. A change of the rules for
  the same adapter keeps them, or the connections that tuntap sends on would
  be cut.
- **The place of the anchor.** A `pass quick`, or an anchor of another
  program, before ours means that the lock is not on, and the main ruleset
  is loaded again.
- **The reports of groups of IPv6** of the newer kind (type 143) pass.
- **pf** is asked for a reference of tuntap's own always, also when it is
  on. What it gave is in a file (`pf.token`), so that it is not lost with
  the server.
- **`/etc/pf.conf`** is read by pf as a test before it is put in place, and
  is loaded only when it changed or pf does not know the anchor.

### 4.4 The routes and the DNS servers

- `/sbin/route` can end with 0 although the kernel refused. What it printed
  is read, and the table of the kernel is asked.
- The pieces of all routes are put together, and each is made once.
- A default route of IPv6 that macOS keeps for a tunnel of its own is no
  way to the internet.
- The DNS servers are taken off at every end of the adapter, at the start
  of the service and at `uninstall`, also when there is no adapter.

### 4.5 What the owner accepted

In writing, on 23 December 2026, for macOS:

- The capture for the leak test was made on the network card of the Mac
  itself, and not outside the machine. It shows what the system gives to
  that card, and not what other interfaces send or what the chip of the
  Wi-Fi sends by itself.
- With tuntap killed and the kill switch on, programs of root could still
  send (`airportd` did). The group in the rules is there to narrow that.
- While tuntap runs with the adapter up, a ping of any program that is bound
  to the card goes around the lists and the lock.
- Every CX instance runs as the one account, so a CX program can read and
  change the files of another, and end it.
- A program with the right of Accessibility can say yes in the window of
  root.

Not decided: what goes to the router itself does not come to tuntap under
capture, for macOS keeps a route of one address to it on the card. The lock
stops it (`docs/BUILD.md`, "The network lock on macOS").

## 5. What ran, and what did not

Ran:

- `tools/check`: gofmt, vet and staticcheck for windows, darwin and linux;
  the tests of macOS, also with the tags `production,purego`; and on a
  macOS host the tests of the window with the tag `purego`.
- The tests that need root: the seventh run, nine of nine, and the
  eighth, on the code of the window: eight, and one stepped aside as
  meant. The ninth, on 23 December 2026: nine of nine.
- The runs by hand as root, on 22 and 23 December 2026, on one Mac: the
  "done when" lists of M1, M3, M4, M6 and M-Fixing; a restart with the
  capture and the kill switch on; and
  `tuntap uninstall`, after which nothing was left but the two folders it
  names.
- The CI of the pull request, on runners of macOS, of Windows and of
  Linux, after the three fixes: the tests of the window ran on Windows.
- The proof of the offline build at the end of M7: darwin/arm64,
  darwin/amd64 and windows/amd64, from a fresh clone, with the network
  denied by the sandbox and an empty module cache and build cache
  (`docs/BUILD.md`, "Proof of the offline build").
- The window in a development build, as the user: the start recorded
  five times (the icon's place, the corner, the first frame); a click on
  the tray shows the flyout and hides it; without root the program says so
  and ends.

What section 4 says ran as root too, later on 23 December 2026, on the same
Mac:

- the lock with the group: a page goes through tuntap, and a program of
  root bound to the card does not get out;
- a new address of DHCP under the narrower rules;
- `capture off` and `capture on` with a DNS server that only the capture
  reached;
- the service killed for real. With the kill switch off, the guard took the
  rules and the DNS servers off, and the internet was there. With it on,
  the rules stayed, and in 15 seconds nothing of TCP or UDP left by the
  card but one request of DHCP. Pings left, to the router and to a server
  of Apple, and ARP and the neighbours of IPv6;
- `tuntap uninstall`, with nothing left but the two folders;
- the tests that need root, a tenth time: nine of nine;
- the guard with a CX process that was left when the service was killed: it
  ended it;
- the list of M5 for the window, point by point: the icon, the rules with a
  no and a yes in the box, a CX program added, started, stopped and taken
  away and one run once, the adapter down and up, the capture on and off,
  the command line, no menu of the web engine, the window that stays, no
  open port, the window without a network, and the menu of the icon. One
  fault: Esc and Cmd+K did nothing while nothing in the page had the focus,
  as when the window had just opened. The page listened for keys on its
  container, and such a key goes to the body, which is around it. It
  listens on the document since. The keys were tried again in a
  development build, with events of AppKit, and then by hand as root: they
  work.

What 4.3 says of pings, of DHCP, of what pf remembers and of the place of the
anchor was made after that, and ran as root in the evening of the same day:

- with tuntap killed and the kill switch on, a ping that ran already stopped,
  and in about 35 seconds no ping, no TCP and no UDP left by the card;
- under those rules the card got a new address by DHCP, and a datagram of a
  normal user from the port of DHCP did not leave;
- a `pass quick all` put before the anchor was gone after 2 seconds;
- `install` refused an account of our name that had a shell.

Last, on the finished code, on 23 December 2026 too:

- the tests that need root, an eleventh time: nine of nine, for Apple
  Silicon, and nine of nine again for the Intel build under Rosetta. The
  other tests of the Intel build passed under Rosetta as well, but one,
  which failed now and then on both processors: the stack said that a lost
  adapter is gone an instant before it had closed it. It closes it first
  since, and a test holds the order;
- a restart of the Mac with the capture and the kill switch on: the lock was
  on when the service started, the card got its address by DHCP 18 seconds
  after that, a page went through tuntap, and a program bound to the card
  did not get out, of root or not;
- `capture off` by hand on Windows 10: the routes, the DNS servers of the
  capture and the lock went. DNS servers of config.json stayed on the
  adapter, each with a route of its own, and `capture on` took those routes
  out again. With the adapter down, only config.json changed.

Less than was asked: that nothing leaves around tuntap was looked at on
the card of the Mac itself, and not from outside the machine (4.5).

Not run: the program on a Mac with an Intel processor, and the owner decided
that this is not needed. The Intel build was not installed as a service with
`tuntap install` either, and its window was not opened.

## 6. What is not made

- The hub with forwarding and NAT, which the work list names: M-Fixing
  took the tunnel between machines out, and there is no hub.
- Linux. The window is in files of Windows and of macOS, and its backend
  without cgo is there for Linux too; that is M9.
- Signing and notarization, for M10.
