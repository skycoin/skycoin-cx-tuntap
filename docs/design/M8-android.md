# M8 — Android: design note

- Date: 2026-12-23. Author: the M8 maintainer.
- Status: accepted by the owner on 2026-12-23, with the four decisions of
  section 7. The way of section 2 was tried on a phone on 2026-12-24 and
  holds (section 6). The Go program, the app, its screens and CX are
  written.
- The text of M8 in the playbook was from before M-Fixing: it had a hub,
  peers and a private key. None of them is there any more. This note says
  what M8 is now, and the playbook was written anew after it.

## 1. What it is

An app that captures the traffic of the phone, as tuntap does on Windows
and macOS. Android gives the adapter (`VpnService`), and the traffic ends in
tuntap on the phone. The allow and deny lists say what goes on to the
internet, and a CX program can decide about what the lists do not name.
Nothing goes to another machine.

## 2. How Go is loaded: a program of its own, without cgo

The playbook expected a library with cgo and the NDK. It is not needed. Go
builds a program for Android on ARM64 with `CGO_ENABLED=0`, and the app
starts it as a process of its own.

- The program is in the APK as `libtuntap.so`, for Android runs programs
  only from the folder of the installed libraries.
- The app makes the adapter and hands its file descriptor to the program
  over a Unix socket in the app's private folder. The control API of today
  goes over a socket there too.
- The app keeps the descriptor open. When the program dies, the traffic
  stays captured and goes nowhere, and the app starts the program again.
- The program's own sockets must not come back into the adapter: the app
  leaves itself out of the capture (`addDisallowedApplication`). This holds
  under "Block connections without VPN" too, so `VpnService.protect` is not
  needed.
- Android does not let an app list the network cards. The app tells the
  program the addresses, the networks and every change of Wi-Fi and mobile
  data. It asks Android for the best network that is not a VPN: the default
  network was the adapter itself on Android 17.
- **Names:** the phone asks two fixed addresses, 192.0.2.53 and 192.0.2.54,
  and the program asks the servers of the network of the moment. So a change
  of the network needs no new adapter. The lists and the program that
  decides see the fixed addresses.
- **Pings:** an app may not open a raw socket. The program uses the ping
  sockets that Android gives every app, one for each ping.
- **Kill switch:** the program follows the setting of Android, and has none
  of its own.

## 3. The app

- **Screens:** the page of the desktop window in a `WebView`, with only files
  of the app in it. On top is the state with on and off; under it the tabs
  Lists, Traffic and Programs. For the phone: the full screen, larger places
  to touch, the back key, and no command line and no shortcuts. The few
  classes around the page are Java, not Kotlin (section 5). The page is
  given the files of the app alone, and its network is off. What it asks goes
  to the program over the link; the app does itself only what a program
  cannot: on and off, the settings of Android, and the clipboard. There is no
  way for the page to say any other command (`mobile/page.go`).
  The screens are drawn, with example data:
  [`docs/images/android-screens.png`](../images/android-screens.png).
- **Which app made a connection:** the program asks the app when a connection
  is new, and the app asks Android (`getConnectionOwnerUid`). A connection
  that passes does not wait for the name. One that is refused waits for it,
  at most 0.1 s, for Android knows it only while the socket is there. Android
  says it of TCP and UDP, not of pings. To have names, the app sees the apps
  that the user can open; one without a screen has no name of its own. The
  names stay in the memory of the program.
- **Outside the page:** the question of Android before the first start (may
  this app make a VPN connection), and a notification while tuntap runs,
  with "Turn off".
- **What it stores:** `config.json`, in the app's private folder and out of
  backups. There is no key and no password, so nothing for the Keystore.
- **Kill switch:** the user turns on "Always-on VPN" and "Block connections
  without VPN" in Android. An app cannot do it; the screen shows the way.
- **After an update of the app** tuntap is on again when it was on until then
  (`Updated.java`), and stays off when the phone was started again since, or
  the user stopped the app: Android says how the process ended that tuntap was
  on in. Android 10 does not; there a stop by the user is not seen. Android ends the app for an update, and starts it again by
  itself only as "Always-on VPN". After a start of the phone it is off, unless it
  is that.
- **CX:** `cx` is a second program in the APK, started by tuntap as on the
  desktop. M8 has the example programs that come with the app, and one of
  them can be chosen to decide. Adding a program of one's own comes later.
  They are in the Go program, which writes them into the app's private
  folder at each of its starts, in the place of what was there.
- **Which programs:** `decide.cx`, `forward.cx`, `events.cx` and `hello.cx`.
  `forward.cx` needs an address, which the screen asks for. `process.cx`,
  which was drawn too, is not in the app: it is the end of a connection
  itself, on a port of the phone, and tuntap gives it one only after it saw
  that the port is the program's own. Android does not let an app see whose
  a port is.
- **One program decides at a time.** One that is started takes the place of
  the one that decides, and decides after the next start too. When it does
  not start, the former one decides again.
- **When tuntap dies,** Android ends the CX program with it. A CX program
  that uses more memory than it may (256 MiB) is ended.
- **At the first start** `decide.cx` is chosen already. With empty lists and
  no program that decides, everything is dropped, and "Turn on" would take
  the internet away. `decide.cx` lets pings, names (port 53), web pages
  (80 and 443) and the push messages of Google (TCP port 5228) through, and
  blocks the rest. An app that uses another port is blocked until the user
  allows it or chooses another program. When the program does not run, the
  default of the lists holds: everything is dropped.
- **What `decide.cx` does not look at:** the app and the address. What any
  app sends to one of these ports goes wherever the app wants. The deny list
  stands over it.
- **The rights of a CX program:** Android gives an app one account, so a CX
  program has the account of the app. Two things keep it from what the
  account may do. It gets no system library of `cx` (files, network,
  commands), whatever `config.json` or the control API says. And its process
  runs behind a filter of the kernel (seccomp, `mobile/confine_android.go`)
  that holds even when `cx` itself has a fault: it opens no socket, starts no
  process, changes no file, reaches no service of Android, and sends no
  signal to another process. When the filter cannot be put on, the program
  does not run. A filter sees no path, so the process may still read the
  files of the app, `config.json` too; it can tell nobody but tuntap. Only
  programs that come with the app run in M8.

## 4. Versions

Android 10 (API 29) or newer, on ARM64. API 29 is the first that says which
app made a connection, which the list of connections shows. Without cgo, Go
builds for no other processor of Android.

## 5. The build

`go run ./tools/build -os android` makes the APK with Go, a JDK and the
Android SDK, whose fixed versions go into `docs/BUILD.md`. It calls the
tools of the SDK itself (`aapt2`, `d8`, `zipalign`, `apksigner`). There is no
Gradle, no Kotlin, no NDK and no library from outside, so nothing is
downloaded. The signing key stays out of the repository.

## 6. What was tried, and what comes first

Tried on 2026-12-23: ten packages, with the engine, the lists and the stack,
pass `go vet` for Android without cgo. The tests of the lists, the stack and
the state passed (`-short`) on an emulator with API 37. `cx`, built without
cgo from the source of the version we use (`v0.9.0-alpha2`), ran there too:
`hello.cx`, and `decide.cx`, which answered three questions rightly. All of
it was started from a shell and not from an app.

Tried on 2026-12-24, with a small app, on a phone with Android 16 and on an
emulator with Android 17:

| What | Result |
|---|---|
| The app starts the program and hands over the adapter; a page opens | works |
| The same with "Block connections without VPN" | works |
| Wi-Fi to mobile data and back, also with that setting on | works |
| The program is killed | the traffic stays in the adapter; a new program after about 1 s |
| The whole app is killed, with that setting on | nothing leaves the phone; back after about 2 s |
| An hour in the background, the phone in use | the same program all along |
| An hour asleep in deep doze, on the emulator, with that setting on | the same program all along |
| 23 minutes asleep in deep doze, on the phone, on its cable | the same program all along |

The emulator froze once as a whole in an hour of sleep, for a reason that is
not known; it did not in the next one. Not tried: Android 10, and a long
sleep of the phone without its cable.

The program with the engine, the lists, the names and the pings ran on the
same phone that day: an empty list blocks everything, a rule opens or closes
what it names, and all of it holds after each change of the network.

CX ran there too, from the first start and with empty lists:

| What | Result |
|---|---|
| Pages, names and pings | `decide.cx` lets them through |
| Ports 8080 and 853 | refused at once, by `decide.cx` |
| A rule of the deny list | stands over `decide.cx` |
| `cx` is killed | what is new is refused; it decides again after about 1.5 s |
| tuntap is killed | its `cx` ends too; both are back after about 1.3 s |
| The whole app is killed, with "Block connections without VPN" on | nothing leaves; pages again after about 1.7 s |
| `forward.cx` in the place of `decide.cx` | the connection goes to the other address |
| What a question costs | about 3 ms for each new connection |

The app with its screens, on the same phone and on the emulator with Android
17, the same day:

| What | Result |
|---|---|
| Turning on and off, from the screen and from the notification | works; after it neither the program, the adapter, the service nor the notification is there |
| The app that made each connection | named, also of those that are refused |
| `forward.cx`, with an address given on the screen | decides, also after the app was ended and opened again |
| An hour in the background, the phone awake and on its cable, a page opened each minute | the same program and the same `cx` all along; 17 MB of memory at the start and 32 MB at the end |
| The program is killed while the screen is open | the screen says so, and goes on after about 2 s |
| "Block connections without VPN" on, and tuntap turned off, or the whole app killed (emulator) | nothing leaves |
| Wi-Fi to mobile data and back (emulator) | works |
| The APK built from a copy without Git, with an empty cache of Go and all network refused | works, in 15 s |
| The processor under load (emulator) | 0.05 to 0.07 s for each MB, nearly all of it in the kernel: Android's adapter takes one packet at a time |
| The processor on an idle phone | 1.4 % of one core at first. It was the watch over the memory of `cx`, which read the list of all processes each second; it does so every 10 s now, and about 0.5 % is left |

At first `decide.cx` blocked port 5228 as well, which the push messages of
Google use. When tuntap is turned on, the service of Google that carries them
tries once to go another way: to another address with the same port, or to
port 443. Only port 443 gets through. Of eight trials it was connected after
three; in two it was connected on port 443 and closed that connection again
at once; in three it got none. When it gets none, it keeps to port 5228 and
waits longer after each try, up to 50 minutes: in the hour above it had no
connection at all, and the messages came when tuntap was turned off. With the
rule `0.0.0.0/0 tcp 5228` in the allow list it was connected on port 5228. So
`decide.cx` allows that port now, and it was connected each of five times
that tuntap was turned on.

## 7. Decided

The owner accepted all four as they were proposed.

1. **A program without cgo** (section 2), and not a library with cgo.
2. **Java and no Gradle** (section 5), and not Kotlin. It keeps the
   build without internet.
3. **CX on Android,** with the programs of the app alone (section 3).
   The releases of `skycoin-cx` have no `cx` for Android, so
   we build it from their source and keep it in `third_party` with its hash,
   or ask them to add it to their releases, which is better.
4. **Android 10 and ARM64 only** (section 4).

And the same day, with the screens: `decide.cx` decides from the first start
(section 3).
