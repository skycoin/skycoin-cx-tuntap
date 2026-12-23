# M8 — Android: design note

- Date: 2026-12-23. Author: the M8 maintainer.
- Status: accepted by the owner on 2026-12-23, with the four decisions of
  section 7. No code of M8 is written yet.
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
  leaves itself out of the capture (`addDisallowedApplication`). If that
  fails under "Block connections without VPN", each socket is given to
  `VpnService.protect`.
- Android does not let an app list the network cards. The app tells the
  program the addresses, the networks and every change of Wi-Fi and mobile
  data.

## 3. The app

- **Screens:** the page of the desktop window in a `WebView`, with only files
  of the app in it. On top is the state with on and off; under it the tabs
  Lists, Traffic and Programs. For the phone: the full screen, larger places
  to touch, the back key, and no command line and no shortcuts. The few
  classes around the page are Java, not Kotlin (section 5).
  The screens are drawn, with example data:
  [`docs/images/android-screens.png`](../images/android-screens.png).
- **Outside the page:** the question of Android before the first start (may
  this app make a VPN connection), and a notification while tuntap runs,
  with "Turn off".
- **What it stores:** `config.json`, in the app's private folder and out of
  backups. There is no key and no password, so nothing for the Keystore.
- **Kill switch:** the user turns on "Always-on VPN" and "Block connections
  without VPN" in Android. An app cannot do it; the screen shows the way.
- **CX:** `cx` is a second program in the APK, started by tuntap as on the
  desktop. M8 has the example programs that come with the app, and one of
  them can be chosen to decide. Adding a program of one's own comes later.
- **At the first start** `decide.cx` is chosen already. With empty lists and
  no program that decides, everything is dropped, and "Turn on" would take
  the internet away. `decide.cx` lets pings, names (port 53) and web pages
  (80 and 443) through and blocks the rest. An app that uses another port is
  blocked until the user allows it or chooses another program. When the
  program does not run, the default of the lists holds: everything is
  dropped.
- **The rights of a CX program:** Android gives an app one account, so a CX
  program has the rights of the app: it can read and change `config.json`.
  That is why only programs that come with the app run in M8.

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

First in M8, on a phone, before any screen: a small app that starts the
program, hands over the adapter and opens a page, also with "Block
connections without VPN" on, after a change from Wi-Fi to mobile data, and
after an hour in the background. Android may end the child process of an
app. If this fails, the way back is the library with cgo and the NDK.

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
