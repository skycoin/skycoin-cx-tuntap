# skycoin-cx-tuntap

skycoin-cx-tuntap is tuntap for
[CX](https://github.com/skycoin/skycoin-cx): an adapter whose traffic
CX programs decide about. The project and its repository have this
name. On a screen the app is called **CX TUNTAP**. Its
program is named `tuntap`, and so are its command, its service and its
adapter; the documents say "tuntap" for the program.

tuntap captures the traffic of a machine: what its programs send comes
into an adapter (TUN), and it ends in the program behind the adapter,
on the same machine. It is not a VPN, and nothing goes to another
machine. The allow and deny lists say of a connection, by address, by
protocol and by port, whether tuntap passes it on or drops it; and a
CX program can be asked about every connection the lists do not name,
which decides: it accepts or blocks it, forwards it to another place,
or is the end of it itself. Next to the lists, tuntap runs CX
programs.

It is one program, `tuntap`: the service, the command line and a window
in the tray (on Linux the window is a second file next to it). It is written in Go without cgo. To build it you download
the repository as a ZIP file and install Go 1.27.5. Nothing else is
needed, and from then on no internet connection.

> **State: 0.1.1 is out since 2026-12-30:**
> [installers and archives](https://github.com/skycoin/skycoin-cx-tuntap/releases/tag/v0.1.1)
> for Windows, macOS, Linux and Android. Windows 10 and 11, macOS on Apple
> Silicon and Linux, on Ubuntu 26.04, work: the adapter, the service, every
> command and the window. Android works too, as an app.
> The programs for Windows and macOS are not signed, so both systems warn. They
> will be signed when there are accounts for it ([Signing](#signing)).

**New here? Read the [user guide](docs/USER-GUIDE.md):** which file to download, how to
install it, and the first five minutes. For the computers of others there is the
[administrator guide](docs/ADMIN-GUIDE.md).

- [What it does](#what-it-does)
- [Three ways to use it](#three-ways-to-use-it)
- [Where it runs](#where-it-runs)
- [Not tested yet](#not-tested-yet)
- [Quick start on Windows](#quick-start-on-windows)
- [Quick start on macOS](#quick-start-on-macos)
- [Quick start on Linux](#quick-start-on-linux)
- [Using it](#using-it)
- [CX programs](#cx-programs)
- [Documents](#documents)
- [What does not work on Windows today](#what-does-not-work-on-windows-today)
- [What does not work on macOS today](#what-does-not-work-on-macos-today)
- [What does not work on Linux today](#what-does-not-work-on-linux-today)
- [Still to come](#still-to-come)
- [Decided for now](#decided-for-now)
- [F-Droid](#f-droid)
- [Roadmap](#roadmap)
- [Security](#security)
- [Signing](#signing)
- [Build and check](#build-and-check)
- [Repository layout](#repository-layout)
- [Licence](#licence)

## What it does

- **Capture.** The adapter `tuntap` takes what the programs of the
  machine send. With the capture on (`tuntap capture on`), the routes
  to everything go on the adapter, all traffic of the machine comes
  into it, and tuntap sends what the lists let through on by the
  network card, in the name of the machine. A network that the machine
  is in by a card is decided as everything else is, and still reaches
  it. With the capture off, nothing comes to tuntap but what is sent
  to the network of the adapter: that is for a test, and for the ports
  that a CX program opens.
- **Allow and deny lists.** A filter sits around the adapter and
  decides for a connection by the address of the other end, and, when
  a rule names them, by the protocol and the port. The deny list wins
  over the allow list, and a connection in neither gets the default,
  which is "deny": a new installation passes nothing until an
  administrator allows something. A change from the command line holds
  at once and is saved. `tuntap conns` shows what was decided of each
  connection, and who decided, also of one that the deny list drops.
- **The network lock and the kill switch.** While the capture is on,
  a network lock in the Windows Filtering Platform stops what would go
  around the adapter, and lets the program itself through, to send on
  by the card. Nothing comes into the machine from outside while the
  capture is on, so a session from another machine ends there. The
  kill switch says what happens when the capture ends by itself, as
  when the service dies: with it on, nothing leaves the machine until
  the capture is on again.
- **CX programs.** The service runs programs of
  [CX](https://github.com/skycoin/skycoin-cx) as separate processes:
  start, stop, restart, logs, a start with the service, a restart after
  a failure, a limit of memory. A program is asked once about a
  connection, while its first packet waits, and sees the connection,
  never a packet. When an administrator gives it the word, it decides
  of the connections the lists do not name (accept, block, forward,
  process), opens ports at the address of tuntap, uses the network as
  every program of the machine does, is told what happens to the
  adapter, and can change the lists.
- **A window in the tray.** It shows the state of the adapter, the
  lists, the traffic and the CX programs, and it has every command of
  the command line. It listens on no port.
- **For administrators only.** The service owns the adapter. The
  command line and the window talk to it over a local socket that only
  administrators can open.
- **A build without the network.** Every dependency is in the
  repository. The ZIP file of the repository and Go 1.27.5 are all that
  a build needs: no Git, no make, no C compiler, and nothing is
  downloaded. Any target is built on any system.

The design is modelled on Tailscale, with Eddie (the program of AirVPN)
as the example for the adapter.

## Three ways to use it

tuntap is used in three ways. All three do the same things, because
they ask the same service.

<table>
<tr>
<td width="50%" align="center" valign="top">
<img src="docs/images/window-traffic.png" width="330" alt="The window of tuntap: the adapter is up, and the tab Traffic shows connections that passed and connections that were dropped, with the CX program that decided of each"><br>
<b>1. The window.</b> In the tray, with buttons and forms: the state of the adapter, the lists, the traffic and the CX programs.
</td>
<td width="50%" align="center" valign="top">
<img src="docs/images/palette-commands.png" width="330" alt="The command line of the window, open: the list of the commands of tuntap, each with what it does"><br>
<b>2. The command line of the window.</b> Press <code>Ctrl+K</code> and type a command inside the window. It lists every command and shows the answer.
</td>
</tr>
<tr>
<td colspan="2" align="center">
<img src="docs/images/cli-help.png" width="720" alt="tuntap help in PowerShell, its first page: the usage, the commands of the service, and status, up, down, allow and deny with their options"><br>
<b>3. The terminal.</b> <code>tuntap &lt;command&gt;</code> in a command prompt, in PowerShell or in a script.
</td>
</tr>
</table>

The whole system can be controlled from the terminal alone: the
service, the adapter, the lists, the traffic and the CX programs. The
window does nothing that a command cannot do, and every form of the
window shows the command that it runs.

Each tab of the window, the command line of the window and the main
commands of the terminal are described, with what to do in each, in
[`docs/USING.md`](docs/USING.md).

## Where it runs

| System | State |
|--------|-------|
| Windows 10, 64-bit | Works. Everything in this file was run there. |
| Windows 11, 64-bit | Works, also with Memory Integrity on. Run on Windows 11 Pro 23H2 on 28 and 29 December 2026: the setup program, the adapter, the lists, a CX program, the window, the capture, the kill switch, and a restart of Windows with both on. |
| Windows on ARM64 | Its installer was run on Windows 11: the adapter, the service, the capture, the kill switch, an update from 0.1.0 and a CX program. The window starts there; nobody has looked at it yet. |
| 32-bit Windows | **Not tested yet.** The program is built for it and was not run. It has the commands only: no window and no CX. |
| macOS on Apple Silicon and on Intel | Works on Apple Silicon since M7: the `utun` adapter, a service of launchd, routes and DNS, a network lock with pf, and CX under an account of low rights. Its tests pass on a Mac, and the build without the network is proven for both processors. The tests that need root pass there, and the "done when" lists were run by hand as root on a Mac with Apple Silicon on 22 and 23 December 2026: see [`docs/steps.txt`](docs/steps.txt), M7. The tests of the Intel build pass there under Rosetta; it was not tried on a Mac with an Intel processor. |
| Android 10 or newer, on ARM64 | Works since M8. The app is built from this repository ([`docs/BUILD.md`](docs/BUILD.md)) and was run on a phone with Android 16 and on an emulator with Android 17: the capture of the traffic, the lists, the screens, and a CX program that decides. It was not run on Android 10. |
| Linux with systemd, 64-bit | Works since M9, on Intel and AMD and on ARM64: the adapter, a service of systemd, routes and DNS, a network lock with nftables, and CX under an account of low rights. Run by hand as root on Ubuntu 26.04, on a PC with an Intel processor and, for ARM64, in a virtual machine, with the window on its desktop, GNOME on Wayland. Fedora 45 with SELinux on was run in a virtual machine on ARM64, without the window. The window needs GTK 4 and WebKitGTK 6.0. |

## Not tested yet

These were not run by anybody of the project. The programs are built for them, and may
work. A line goes when it was tested, and the table above then says what was seen.

- [ ] 0.1.1 by hand on a Windows desktop: the window, the capture, the kill switch and a
      restart. 0.1.0 was run so, and GitHub tries the installer of every release on
      Windows, also as an update.
- [ ] Android 10. The oldest that was run is Android 16.
- [ ] A phone that sleeps for hours without its cable.
- [ ] 32-bit Windows.
- [ ] The window on Windows on ARM64. The rest was run there.
- [ ] The window on Fedora, and Debian as a whole.
- [ ] The internet over IPv6 through the capture.

Did you run one of them? Tell us in an
[issue](https://github.com/skycoin/skycoin-cx-tuntap/issues), also when it works.

## Quick start on Windows

This part, and the two after it, build the program from its source. To install a
finished one, read the [user guide](docs/USER-GUIDE.md).

You need one machine with Windows 10 or 11, 64-bit, and the rights of
an administrator on it. To build you need [Go](https://go.dev/dl/)
1.27.5, which is the version of the `toolchain` line in
[`go.mod`](go.mod), on Windows, macOS or Linux. The build needs no
internet connection.

**1. Get the source and build.** Download the repository as a ZIP file
(on GitHub: "Code", then "Download ZIP") and unpack it, or clone it with
Git (`git clone https://github.com/skycoin/skycoin-cx-tuntap.git`). In
its folder:

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off
    go run ./tools/build -os windows -arch amd64

The program is in `out/windows_amd64/`. In PowerShell the first line is
another one: see [`docs/BUILD.md`](docs/BUILD.md#build-environment).

**2. Install.** Copy that folder to `C:\Program Files\tuntap`. Then, in
a command prompt that runs as administrator:

    "C:\Program Files\tuntap\tuntap.exe" install

This makes the service `tuntap` and starts it. From a new terminal the
command is `tuntap`. The adapter is up, with the address `10.10.0.2`
and the network `10.10.0.0/24`; the program opens no port, and no key
is made or asked for.

**3. See the state.**

    tuntap status

    State:    up
    Adapter:  tuntap
    Address:  10.10.0.2
    Routes:   10.10.0.0/24
    MTU:      1420
    Filter:   default deny
    Allow:    (none)
    Deny:     (none)
    Capture:  off
    Version:  0.1.1

Nothing is passed on: the default of the lists is "deny", and both
lists are empty.

**4. Say what may pass.** A rule is an address or a network, and, when
you name them, a protocol and a port:

    tuntap allow add 10.10.0.0/24

The rule holds at once and is saved in `config.json`. One that was
shown on a machine: `tuntap deny add 0.0.0.0/0 tcp 80` stops plain
HTTP for every program of the machine, and HTTPS goes on.

**5. Capture the traffic of the machine.** Say what may pass first,
then turn the capture on:

    tuntap allow add 0.0.0.0/0
    tuntap capture on

The answer says it in plain words: the traffic of the machine is
captured, what the lists let through goes on by the network card, and
nothing comes into the machine from outside while it is on, so a
session from another machine ends there. `tuntap status` says
`Capture: on`, with the network lock and the DNS servers of the
adapter. `tuntap conns` shows the connections.

Back off with:

    tuntap capture off

With the default "deny" and no rule, the answer says so, and nothing
leaves the machine until you allow it.

The whole way, with every step explained and with what to do when a
step fails, is in the tutorial:
[`docs/TUTORIAL.md`](docs/TUTORIAL.md).

## Quick start on macOS

You need one Mac, on Intel or on Apple Silicon, and the password of an
administrator: on macOS the rights of an administrator are those of
root, and every command that asks something of the service needs them.
To build you need Go 1.27.5, on Windows, macOS or Linux.

**1. Get the source and build.** As in step 1 for Windows, with

    go run ./tools/build -arch arm64

for Apple Silicon, and `-arch amd64` for Intel. The program is in
`out/darwin_arm64/` (in `out/darwin_amd64/` for Intel), with `cx` and
the example programs.

**2. Install.** The program files must be in a folder that only root
can change, and `install` wants them in one place:

    sudo mkdir -p /Library/PrivilegedHelperTools/tuntap
    sudo rm -f /Library/PrivilegedHelperTools/tuntap/tuntap /Library/PrivilegedHelperTools/tuntap/cx
    sudo cp -R out/darwin_arm64/. /Library/PrivilegedHelperTools/tuntap/
    sudo /Library/PrivilegedHelperTools/tuntap/tuntap install

The second line is for an update: macOS kills a program whose file was
written over while it ran, so the old files go first.

This makes the service `com.skycoin.tuntap` in launchd, and starts it:
it runs as root, at every boot. It makes the account `_tuntap-cx` that
CX programs run under, and it puts the anchor of the network lock into
pf. From a new terminal `tuntap` can be typed from any folder.

**3. See the state.**

    sudo tuntap status

It says `Adapter: tuntap`, as on Windows: macOS names its adapters
itself (`utun3`, for example), and the name it gave is in the log.

**4. and 5.** The same as on Windows, with `sudo` before each command.

Take everything away with `sudo tuntap uninstall`: the service, the
rules of the lock and their anchor in pf, the account of the CX
processes, and the folder of the programs out of the PATH. The adapter
needs no taking away: a utun ends with the process that opened it.

## Quick start on Linux

You need one machine with systemd and nftables (the program `nft`), as
Ubuntu, Debian and Fedora have them, and the rights of root on it. To
build you need Go 1.27.5, on Windows, macOS or Linux.

**1. Get the source and build.** As in step 1 for Windows, with

    go run ./tools/build -os linux -arch amd64

for Intel and AMD, and `-arch arm64` for ARM. The program is in
`out/linux_amd64/` (in `out/linux_arm64/` for ARM), with `cx` and the
example programs.

**2. Install.** The program files must be in `/opt/tuntap`:

    sudo mkdir -p /opt/tuntap
    sudo cp -r --remove-destination out/linux_amd64/. /opt/tuntap/
    sudo /opt/tuntap/tuntap install

This makes the service `tuntap` of systemd and starts it: it runs as
root, at every boot. It makes the account `tuntap-cx` that CX programs
run under. `tuntap` can be typed from any folder.

**3., 4. and 5.** The same as on Windows, with `sudo` before each
command, and without it for the window: `tuntap`, or tuntap among the
programs of the desktop. It asks for the password itself. It needs GTK 4
and WebKitGTK 6.0 (`libgtk-4-1` and `libwebkitgtk-6.0-4` on Ubuntu), and
says so when they are not there. When you work on the machine over SSH, read this first: with the
capture on nothing comes in from outside, and your session ends there.

Take everything away with `sudo tuntap uninstall`: the service, the rules
of the lock, the routes, and the account of the CX processes.

## Using it

`tuntap` without a word opens the window. On macOS it is started as
`sudo tuntap`, from a terminal: the window needs the rights of root, and
nothing asks for them in the middle of a start. On Linux it is started
without `sudo`, and the desktop asks for the password.
With a word it is a command. Every command needs the rights of an
administrator.

| Command | What it does |
|---------|--------------|
| `tuntap status [-json]` | The state of the adapter, the capture, the lists, what decides |
| `tuntap up`, `tuntap down` | Bring the adapter up, take it down |
| `tuntap allow list`, `allow add`, `allow remove` | What may pass |
| `tuntap deny list`, `deny add`, `deny remove` | What may not; it wins over the allow list |
| `tuntap conns [-json]` | The connections, allowed and denied: what was decided of each, and who decided |
| `tuntap capture [on\|off]` | The capture of the traffic of the machine |
| `tuntap kill-switch [on\|off]` | The kill switch of the capture |
| `tuntap cx ...` | The CX programs: see below |
| `tuntap sign-in [on\|off]` | Whether the window opens at sign-in |
| `tuntap install`, `tuntap uninstall` | The service |
| `tuntap help`, `tuntap version` | Every command, and the version |

`tuntap.exe` has no console of its own, so that a double-click opens no
black window. In cmd the answer is on the screen, and the prompt does
not wait for it. In PowerShell write `tuntap status | Out-Host`, which
waits.

The window, its command line and the terminal are described in
[`docs/USING.md`](docs/USING.md). Every command with its options,
`config.json` field by field, the capture, the network lock and the
kill switch, and what each error means, is in the manual:
[`docs/BUILD.md`](docs/BUILD.md#running-on-windows).

## CX programs

The `.cx` files are in `C:\Program Files\tuntap\cx`, where only
administrators can write. The build puts nine examples there, among
them ones that show the decision (`decide.cx`), a program that is the
end of a connection (`process.cx`), one that opens a port
(`port.cx`) and one that forwards (`forward.cx`).

    tuntap cx files                             the programs that can be run
    tuntap cx run examples/hello.cx             run one once
    tuntap cx logs hello                        what it printed
    tuntap cx add -autostart worker worker.cx   save one as an instance
    tuntap cx start worker
    tuntap cx list

A CX process is not the service: on Windows it runs as `LOCAL SERVICE`
with a restricted token, in a job of its own, and it can write only in
the folder of its instance. What a program may do beyond that is
switched on for one instance, by an administrator:

| Option of `cx add` | What the program gets |
|--------------------|-----------------------|
| `-enable net` | Sockets. What it sends goes into the adapter, as the traffic of every program does, and the lists decide. |
| `-events tunnel,conns` | A line on its input when the adapter goes up or down, and when a connection is first seen or is gone. |
| `-control status,lists,tunnel` | It may ask the server for what the words say, as `@tuntap deny add 10.10.0.9`. |
| `-control decide` | It is asked about every connection the lists do not name, while the first packet waits: it answers accept, block, forward, or process. The deny list stands over it. |
| `-control decide,process` | With `decide`, its answers may join a connection to a port of its own that it listens on: it is the end of it. |
| `-control decide,forward` | With `decide`, its answers may send a connection to another address and port. |
| `-control ports` | It may open up to 16 ports at the address of tuntap, and a program of the machine that connects there reaches the program. No question is asked for what comes to an open port. |

## Documents

| Document | What is in it |
|----------|---------------|
| [`docs/USER-GUIDE.md`](docs/USER-GUIDE.md) | For who uses it: the file to download, install, the first five minutes, rules, the phone, update, uninstall |
| [`docs/ADMIN-GUIDE.md`](docs/ADMIN-GUIDE.md) | For who looks after machines: install without questions, settings, watching, saving, updates, and a machine that has no network |
| [`SECURITY.md`](SECURITY.md) | How to report a problem of security, and what the program promises |
| [`docs/TUTORIAL.md`](docs/TUTORIAL.md) | One Windows machine, step by step: build, install, the lists, capture, the window, the kill switch, CX programs |
| [`docs/USING.md`](docs/USING.md) | The three ways to use tuntap: the window tab by tab, the command line of the window, and the main commands of the terminal |
| [`docs/BUILD.md`](docs/BUILD.md) | The manual: build, install, every command, `config.json`, what is where on the machine, the capture, the lock and the kill switch, CX, the window, and what to do when something fails |
| [`docs/README.md`](docs/README.md) | The list of all documents, with the part of the manual for each task |
| [`docs/design/`](docs/design) | The design notes: the lists, the CX manager, the window, one program, all traffic, and the next step |
| [`docs/HISTORY.md`](docs/HISTORY.md) | What was built, milestone by milestone |
| [`docs/steps.txt`](docs/steps.txt) | Every step of the plan, with what was run for it |
| [`docs/tuntap-design-proposal.txt`](docs/tuntap-design-proposal.txt), [`docs/tuntap-playbook.txt`](docs/tuntap-playbook.txt) | The design, and the plan with the rules of the project |

## What does not work on Windows today

These are limits of the program as it is. Some are meant, and some wait
for a decision; none is on the list of work below.

- **WSL, Docker and virtual machines are not supported yet under
  capture.** While the network lock is on, Windows forwards nothing for
  a virtual machine, a WSL or a container behind the machine (the
  Default Switch of Hyper-V, WSL in NAT mode, Docker, the sharing of a
  connection). A virtual machine that is bridged goes by the network
  with its own address, around the adapter: the lock has no rule at
  the link layer.
- **Only TCP, UDP and a ping of IPv4 pass through.** tuntap ends a
  connection and makes another: a ping of IPv6, and every other
  protocol, comes to no answer. Where the machine has no way to the
  IPv6 internet, what a program sends there is answered "no route",
  and it takes the address of IPv4 of a site at once.
- **Some settings are changed in `config.json`,** with an editor: the
  address and the DNS servers. They hold after `tuntap down` and
  `tuntap up`. The routes are the command `capture` (the routes of the
  local networks are made and taken off by tuntap itself).
- **Everything needs an administrator,** the window too.
- **No console.** cmd and PowerShell do not wait for a command: the
  prompt is back before the answer. `tuntap status | Out-Host` waits in
  PowerShell, and `start /wait tuntap up` in cmd.
- **The window needs the WebView2 Runtime** of Microsoft Edge, installed
  for all users. Windows 10 and Windows 11 have it.
- **CX has no graphics.** The `cx.exe` that is shipped is the core of CX
  without its graphics libraries.
- **The capture can cut a machine off from the network.** With the
  default "deny", no rule and no instance that decides, nothing leaves
  while it is on, and nothing comes in from outside. At its own
  keyboard, `tuntap capture off` gives the network back; when the
  service does not run, `tuntap kill-switch off` and `tuntap down` do.

## What does not work on macOS today

- **The window is started from a terminal,** as `sudo tuntap`. macOS
  has no prompt for the rights in the middle of a start, and nothing
  may give the program root at a sign-in without a password: there is
  no "Start at sign-in". The window runs as root, and so do the
  processes of WebKit that show its page
  ([`docs/design/M7-macos.md`](docs/design/M7-macos.md)). A program that
  has the right of Accessibility can click in it.
- **Everything needs `sudo`.** The command line opens a socket that
  only root can open.
- **No signed programs, and no notarized ones.** macOS says so the
  first time each runs; see [`docs/BUILD.md`](docs/BUILD.md#install-on-macos).
  They will be signed when there is an account for it ([Signing](#signing)).
- **All CX programs run under the one account, `_tuntap-cx`.** On
  Windows each instance has a token of its own, so that one program
  cannot reach the folder of another; on macOS it can.
- **A CX process that the server started is not ended when the server
  dies.** macOS has no job object, as Windows has: what a CX program
  started runs on for a moment, until the guard of the service or the
  next server ends it.
- **The limit of the memory of a CX process is kept by tuntap,** which
  reads the memory of the process and of what it started every second
  and ends them over the limit. macOS keeps no limit of its own.
- **While tuntap runs, the network lock lets every ping through,** and
  what a program of root sends that puts itself in the group of tuntap:
  pf names no program. With tuntap dead and the kill switch on, no ping
  leaves.
- **The network lock goes on when the service starts,** and not at a
  boot, also with the kill switch on: macOS loads the rules at a boot
  and does not turn pf on. What leaves the machine before the service
  has started is not stopped.
- **The Intel build was not tried on a Mac with an Intel processor.**
  Its tests pass on a Mac with Apple Silicon, under Rosetta, those that
  need root too.

## What does not work on Linux today

- **Every command needs `sudo`.** The command line opens a socket that only
  root can open. The window asks for the password when it opens.
- **The window is not at the icon of the tray.** On Wayland no program can
  say where its window goes. It is a window as every other, and closing it
  brings it to the tray. A desktop without a tray has no icon, and closing
  the window ends it there; the service goes on.
- **Containers and virtual machines behind the machine have no network
  while the capture is on.** The lock stops what passes through.
- **All CX programs run under the one account, `tuntap-cx`,** as on
  macOS: one CX program can reach the folder of another.
- **The limit of the memory of a CX process is kept by tuntap,** which
  reads it every second, as on macOS.
- **It needs systemd and nftables.** `tuntap install` says so where one of
  them is not there.

## Still to come

- **Signed programs for Windows and macOS.** 0.1.1 is not signed there. It waits for the
  accounts that sign ([Signing](#signing)). `wintun.dll` is the official one, signed by
  WireGuard LLC.
- **A last run of 0.1.1 by hand on a Windows desktop** ([Not tested yet](#not-tested-yet)).
- **Two pictures of the window** in [`docs/USING.md`](docs/USING.md), the menu and the box
  before a change, still show the name that the app had before.
- **The app on F-Droid** ([below](#f-droid)).

## Decided for now

These work as they are described here. They can be changed later, when somebody needs it.

- **A CX program decides about a connection, and not about each packet.** It is asked once,
  while the first packet waits, and it never sees a packet. That keeps the traffic fast.
- **The adapter is a TUN, and not a TAP:** it takes packets of IP, and no frames of
  Ethernet.
- **What comes to the machine from outside is not decided by the lists or by a program.**
  While the capture is on, nothing comes in. While it is off, the firewall of the system
  decides, as without tuntap.

## F-Droid

**Open: the Android app is not on F-Droid yet.** F-Droid takes an app only
after [6 months of development in public](https://f-droid.org/docs/Inclusion_Policy/),
and closed
[our merge request](https://gitlab.com/fdroid/fdroiddata/-/merge_requests/64720)
on 29 December 2026 for that reason. This repository is public since
4 December 2026.

- [ ] Hand the app in again, from 4 June 2027 on, with the newest release. The
  recipe is ready, and the steps are in
  [`docs/BUILD.md`](docs/BUILD.md#handing-it-in).

Until then the APK is in the
[releases on GitHub](https://github.com/skycoin/skycoin-cx-tuntap/releases). It has
the signature that F-Droid is to give out too, so the app can be updated from
there later without installing it anew.

## Roadmap

Work goes in milestones, and each has a "done when" list in the
playbook. M0 to M9 and M-Fixing are closed: the repository and its
offline build, Windows with the adapter and the service, the lists, the
CX manager, the window, the one program and all traffic, the adapter
that ends in the program, with a CX program that decides, macOS,
Android, and Linux.

| Milestone | What comes with it |
|-----------|--------------------|
| M10, hardening and release | What is still open from the milestones before, installers for every system, signing, the tagged releases (0.1.0 on 2026-12-29, 0.1.1 on 2026-12-30), the upgrade test, and the guides. Open: signing, F-Droid, and a last run of 0.1.1 by hand on Windows. |

The plan is in
[`docs/tuntap-playbook.txt`](docs/tuntap-playbook.txt), and the state of
every step in [`docs/steps.txt`](docs/steps.txt).

## Security

- The service runs as SYSTEM and owns the adapter. The command line and
  the window reach it over a named pipe that only administrators can
  open. On macOS the service runs as root under launchd, and on Linux
  under systemd; the command line reaches it over a Unix socket that only
  root can open.
- Only SYSTEM and administrators can read the state folder, with
  `config.json` and the log. The service refuses to start on a folder
  that another account made.
- The default of the lists is "deny". Windows Firewall lets in on the
  adapter only what the filter passed.
- A CX program is code from others. It runs outside the path of the
  packets, under an account of low rights, and gets the network, events
  or control only when an administrator gives it to that instance. What
  a program asks never takes the network lock off while the kill switch
  is on. The window says what an instance may ask before it is started.
- On macOS the network lock keeps its rules in an anchor of pf that is
  tuntap's own: `/etc/pf.conf` names it and nothing else is changed in
  the rules of Apple, and `tuntap uninstall` takes the lines away.

How to report a problem, and what the program promises, is in
[`SECURITY.md`](SECURITY.md).

## Signing

| System | 0.1.1 | When there are certificates |
|--------|-------|------------------|
| Windows | not signed: "Windows protected your PC" | signed: the programs and the setup program |
| macOS | not signed: macOS cannot check the package | signed, and notarized by Apple |
| Android | signed with the key of the release | the same key |
| Linux | not signed; compare the file with `SHA256SUMS` | the same |

GitHub makes a release, so it signs there too, with what is in the secrets of the
repository (on GitHub: "Settings", "Secrets and variables", "Actions", "New
repository secret"). These are needed:

**Android.** Both are set already.

| Secret | What it is |
|--------|------------|
| `TUNTAP_ANDROID_KEYSTORE` | the keystore with the key of the release, in Base64 |
| `TUNTAP_ANDROID_PASSWORD` | its password |

**macOS.** They need a membership in the Apple Developer Program.

| Secret | What it is |
|--------|------------|
| `TUNTAP_MACOS_CERTIFICATES` | one `.p12` file, in Base64, with two certificates and their keys: "Developer ID Application" for the programs, "Developer ID Installer" for the package |
| `TUNTAP_MACOS_PASSWORD` | the password of that file |
| `TUNTAP_MACOS_API_KEY` | the text of a `.p8` key of the App Store Connect API, with which Apple is asked to notarize |
| `TUNTAP_MACOS_API_KEY_ID` | the ID of that key |
| `TUNTAP_MACOS_API_ISSUER` | the issuer ID that stands above the keys there |

**Windows.** Since June 2023 a new certificate for programs has its key in a device
or in a service, and never in a file. So GitHub needs a service that signs. These
are the secrets for
[Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/quickstart),
which checks who the company is, and takes companies of some countries only. With
another service they have other names.

| Secret | What it is |
|--------|------------|
| `TUNTAP_WINDOWS_TENANT_ID` | the ID of the tenant in Microsoft Entra |
| `TUNTAP_WINDOWS_CLIENT_ID` | the ID of the app registration that may sign (role "Artifact Signing Certificate Profile Signer") |
| `TUNTAP_WINDOWS_CLIENT_SECRET` | a client secret of that app registration |
| `TUNTAP_WINDOWS_ENDPOINT` | the address of the service in the region of the account, as `https://eus.codesigning.azure.net/` |
| `TUNTAP_WINDOWS_ACCOUNT` | the name of the signing account |
| `TUNTAP_WINDOWS_PROFILE` | the name of the certificate profile |

**The secrets alone do not sign yet.** `.github/workflows/release.yml` reads the two
of Android today. The steps for macOS and Windows are added
when there are certificates to try them with. Until then a release for these two
systems comes out unsigned, also with the secrets set. A secret is never in the
repository, in a log or in an issue.

## Build and check

You need the repository, as its ZIP file or as a clone, and Go 1.27.5,
exactly the version of the `toolchain` line in `go.mod`. Nothing else:
no Git, no make, no C compiler, and no internet connection.

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off

    go run ./tools/build                           for this system, into out/
    go run ./tools/build -os windows -arch amd64
    go run ./tools/build -os darwin -arch arm64    or amd64, for a Mac
    go run ./tools/check                           gofmt, dependencies, vet, staticcheck, tests

The ZIP file was built and checked this way with no Git and with the
network denied to the build: see
[the proof](docs/BUILD.md#from-the-zip-file-without-git). The targets,
the checks, and how to add a dependency or a file from others are in
[`docs/BUILD.md`](docs/BUILD.md).

## Repository layout

    cmd/            the one program, tuntap
    internal/       engine, device, filter, forward, netcfg, lock, api, ipc,
                    cxmgr, state, svc, cli, desktop, program
                    (roottest: for the tests that need root on macOS)
    mobile/         what the program needs on Android
    android/        the app of Android, and the recipe for F-Droid
    fastlane/       the texts and the pictures that F-Droid shows
    examples/cx/    example programs of CX; the build ships them
    new-app-ui/     the design of the window, with a page of samples
    packaging/      the texts of the installers, and the scripts that try them
    tools/          build, check, the installers, and the run of F-Droid's recipe,
                    written in Go
    third_party/    files from others (wintun.dll, cx.exe), with SHA-256 and licence,
                    and the list of the code from others in internal/
    vendor/         the Go dependencies
    docs/           tutorial, manual, design notes, proposal and playbook

The rules of the project are in the playbook, section 2: one Go
version, everything in the repository, no download in a build, and
operating-system code only in the platform packages.

## Licence

tuntap is licensed under the [GNU Affero General Public License v3.0](LICENSE)
(AGPL-3.0-only). A commercial licence is also available, for uses that
cannot comply with the AGPL: see
[`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md).

Code and programs from others keep their own licences. All of them, with their
texts, are in [`LICENSES-OTHERS.txt`](LICENSES-OTHERS.txt), which comes with every
build.
Code of others is taken over only under MIT or BSD-3, and with its
notices. Three packages in
`internal/` are such code: the library of the adapter and the addresses
and routes of Windows (WireGuard LLC, MIT), and the named pipe (the Go
authors and Microsoft, BSD-3). None of it has the WireGuard protocol in
it, and tuntap has nothing to do with WireGuard:
[`docs/BUILD.md`](docs/BUILD.md#code-from-others-in-internal) says what
was taken and what is left. The programs use the `x/sys` library
of the Go authors (BSD-3) and the Go package of Wintun (MIT). The window uses
Wails v3 (MIT), which brings `coder/websocket` (ISC),
`go-ole` (MIT), `purego` (Apache-2.0), `godbus` (BSD-2-Clause) and
`golang.org/x/term` (BSD-3-Clause) into `vendor/`. The programs ship
the official `wintun.dll` (WireGuard LLC) and `cx.exe`
(`skycoin/skycoin-cx` `v0.9.0-alpha2`), which is `cx` on macOS, with
their licence texts. The
network lock uses `github.com/tailscale/wf` (BSD-3) and the stack
behind the adapter uses `gvisor.dev/gvisor` (Apache-2.0).
