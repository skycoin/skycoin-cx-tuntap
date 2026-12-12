# tuntap

tuntap is a private network between your own machines. One machine is
the hub and the others are clients. Each client reaches the hub through
an encrypted tunnel (WireGuard, or SSH where a network lets no UDP
pass), and you say with an allow list and a
deny list which addresses may pass. Next to the tunnel, tuntap runs CX
programs: on the machine itself, or on the hub from a client when the
hub lets it.

It is one program, `tuntap`: the service, the command line and a window
in the tray. It is written in Go without cgo. To build it you download
the repository as a ZIP file and install Go 1.27.5. Nothing else is
needed, and from then on no internet connection.

> **State: before the first release (version 0.0.0).** Windows works
> today. macOS, Android and Linux come next, in this order. There is no
> installer and no signed download yet: you build the program and
> install it with one command.

- [What it does](#what-it-does)
- [Three ways to use it](#three-ways-to-use-it)
- [Where it runs](#where-it-runs)
- [Quick start on Windows](#quick-start-on-windows)
- [Using it](#using-it)
- [CX programs](#cx-programs)
- [Documents](#documents)
- [What does not work on Windows today](#what-does-not-work-on-windows-today)
- [Still to come on Windows](#still-to-come-on-windows)
- [Roadmap](#roadmap)
- [Security](#security)
- [Build and check](#build-and-check)
- [Repository layout](#repository-layout)
- [Licence](#licence)

## What it does

- **A tunnel between machines.** The adapter `tuntap` carries packets
  over WireGuard (`wireguard-go`, unchanged) on one UDP port. A hub
  listens, and its clients connect to it. Each machine has a key pair
  that the service makes at its first start, and a machine can have an
  address of IPv4 and one of IPv6 in the tunnel.
- **A second way through: SSH.** Where a network lets no UDP pass, the
  same tunnel goes over an SSH connection, on one TCP port:
  `"transport": "ssh"` in `config.json` of the hub and of its clients.
  A machine is still known by its public key, and nothing else is set.
  Everything else is the same. WireGuard stays the default and the one
  to prefer: a tunnel over TCP stalls on a bad line, and this transport
  is ours. Its security review of 2026-12-13 passed, and its findings
  were fixed the same day; the fixes, with a new making of the host
  key, have had no second reader yet
  ([`docs/reviews/S-SSH.md`](docs/reviews/S-SSH.md)). The hub and its
  clients need the same build of tuntap for it.
- **Allow and deny lists.** A filter sits around the adapter and decides
  for every packet by the address of the other end. The deny list wins
  over the allow list, and an address in neither gets the default, which
  is "deny": a new installation passes nothing until an administrator
  allows something. A change from the command line holds at once and is
  saved. `tuntap conns` shows what passed and what was dropped.
- **All traffic through the hub.** With a default route a client sends
  everything through the tunnel. Names are looked up through it, a
  network lock in the Windows Filtering Platform stops what would go
  around it, and the hub sends what its lists let through to the
  internet in its own name. The kill switch says what happens when the
  tunnel goes down by itself: with it on, nothing leaves the machine.
- **CX programs.** The service runs programs of
  [CX](https://github.com/skycoin/skycoin-cx) as separate processes:
  start, stop, restart, logs, a start with the service, a restart after
  a failure, a limit of memory. No packet goes through a CX program. A
  program can use the tunnel as every program of the machine does, can
  be told what happens to the tunnel, and can change the lists when an
  administrator gives it the word.
- **A program of the hub, started from a client.** A machine can let its
  peers start and stop a CX program of its own. Nobody may by default:
  the administrator opens a program to some clients, or to all.
- **A window in the tray.** It shows the tunnel, the peers, the lists,
  the traffic and the CX programs, and it has every command of the
  command line. It listens on no port.
- **For administrators only.** The service owns the adapter. The command
  line and the window talk to it over a local socket that only
  administrators can open, and the private key never leaves the service.
- **A build without the network.** Every dependency is in the
  repository. The ZIP file of the repository and Go 1.27.5 are all that
  a build needs: no Git, no make, no C compiler, and nothing is
  downloaded. Any target is built on any system.

The design is modelled on Tailscale, with Eddie (the client of AirVPN)
as the example for the adapter.

## Three ways to use it

tuntap is used in three ways. All three do the same things, because
they ask the same service.

<table>
<tr>
<td width="50%" align="center" valign="top">
<img src="docs/images/window-peers.png" width="330" alt="The window of tuntap on a hub: the tunnel is up, and the tab Peers shows one client and the card of this machine"><br>
<b>1. The window.</b> In the tray, with buttons and forms: the tunnel, the peers, the lists, the traffic and the CX programs.
</td>
<td width="50%" align="center" valign="top">
<img src="docs/images/palette.png" width="330" alt="The command line of the window: the word allow is typed, and the list shows allow list, allow add and allow remove"><br>
<b>2. The command line of the window.</b> Press <code>Ctrl+K</code> and type a command inside the window. It lists every command and shows the answer.
</td>
</tr>
<tr>
<td colspan="2" align="center">
<img src="docs/images/cli-help.png" width="720" alt="tuntap help in PowerShell: the usage, the commands of the service, and status, up, down, key, peer and allow with their options"><br>
<b>3. The terminal.</b> <code>tuntap &lt;command&gt;</code> in a command prompt, in PowerShell, in a script or over SSH.
</td>
</tr>
</table>

The whole system can be controlled from the terminal alone: the service,
the tunnel, the peers, the lists, the traffic and the CX programs. The
window does nothing that a command cannot do, and every form of the
window shows the command that it runs.

The pictures are of a hub with one client; the address of the client in
the local network is covered. Each tab of the window, the command line
of the window and the main commands of the terminal are shown, with
what to do in each, in [`docs/USING.md`](docs/USING.md).

## Where it runs

| System | State |
|--------|-------|
| Windows 10, 64-bit | Works. Everything in this file was run there, on two machines. |
| Windows 11, 64-bit | Run as a hub: for the tunnel, and for all traffic of a client. The rest was run on Windows 10 only, and no run was made with Memory Integrity on. |
| Windows on ARM64, and 32-bit Windows | The program is built for them and was not run. The 32-bit build has the commands only: no window and no CX. |
| macOS | Next (M7). The program is built and has every command, but there is no service and no adapter yet. |
| Android | Planned (M8), as a client. |
| Linux | Planned (M9), as a client and as a hub. Built today as on macOS. |

## Quick start on Windows

You need two Windows machines, the rights of an administrator on both,
and a UDP port of the hub (51820) that the clients can reach. To build
you need [Go](https://go.dev/dl/) 1.27.5, which is the version of the
`toolchain` line in [`go.mod`](go.mod), on Windows, macOS or Linux.
The build needs no internet connection.

**1. Get the source and build.** Download the repository as a ZIP file
(on GitHub: "Code", then "Download ZIP") and unpack it, or clone it with
Git. In its folder:

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off
    go run ./tools/build -os windows -arch amd64

The program is in `out/windows_amd64/`. In PowerShell the first line is
another one: see [`docs/BUILD.md`](docs/BUILD.md#build-environment).

**2. Install, on both machines.** Copy that folder to
`C:\Program Files\tuntap`. Then, in a command prompt that runs as
administrator:

    "C:\Program Files\tuntap\tuntap.exe" install

This makes the service `tuntap` and starts it. From a new terminal the
command is `tuntap`.

**3. Make one machine the hub.** A new installation is a client with the
address `10.10.0.2`. On the hub, open
`C:\ProgramData\tuntap\config.json` in an editor that runs as
administrator, write `"role": "hub"` and `"address": "10.10.0.1"`, and
apply it:

    tuntap down
    tuntap up

**4. Make them know each other.** `tuntap key` prints the public key of
a machine.

    tuntap peer add <public key of the client> 10.10.0.2                    on the hub
    tuntap peer add <public key of the hub> 10.10.0.1 203.0.113.7:51820     on the client

`203.0.113.7` stands for the address at which the client reaches the
hub.

**5. Say what may pass,** on both machines. Nothing does until then.

    tuntap allow add 10.10.0.0/24

**6. Try it.**

    tuntap status
    ping 10.10.0.1

The whole way, with every step explained and with what to do when a step
fails, is in the tutorial: [`docs/TUTORIAL.md`](docs/TUTORIAL.md).

## Using it

`tuntap` without a word opens the window. With a word it is a command.
Every command needs the rights of an administrator.

| Command | What it does |
|---------|--------------|
| `tuntap status` | The tunnel, the peers with their last handshake, the lists |
| `tuntap up`, `tuntap down` | Bring the adapter up, take it down |
| `tuntap key` | The public key of this machine |
| `tuntap peer list`, `peer add`, `peer remove` | The other machines of the tunnel |
| `tuntap allow list`, `allow add`, `allow remove` | What may pass |
| `tuntap deny list`, `deny add`, `deny remove` | What may not; it wins over the allow list |
| `tuntap conns` | What passed and what was dropped |
| `tuntap kill-switch [on\|off]` | The kill switch of a full tunnel |
| `tuntap cx ...` | The CX programs: see below |
| `tuntap sign-in [on\|off]` | Whether the window opens at sign-in |
| `tuntap install`, `tuntap uninstall` | The service |
| `tuntap help`, `tuntap version` | Every command, and the version |

`tuntap.exe` has no console of its own, so that a double-click opens no
black window. In cmd the answer is on the screen, and the prompt does
not wait for it. In PowerShell write `tuntap status | Out-Host`, which
waits.

The window, its command line and the terminal are shown in pictures in
[`docs/USING.md`](docs/USING.md). Every command with its options,
`config.json` field by field, full tunnel and kill switch, and what
each error means, is in the manual:
[`docs/BUILD.md`](docs/BUILD.md#running-on-windows).

## CX programs

The `.cx` files are in `C:\Program Files\tuntap\cx`, where only
administrators can write. The build puts a few examples there.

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
| `-enable net` | Sockets. What it sends to an address of the tunnel goes through the tunnel, and the lists decide. |
| `-events tunnel,peers,conns` | A line on its input when the tunnel goes up or down, a peer comes or goes, a connection is first seen or gone. |
| `-control status,lists,peers,tunnel` | It may ask the server for what the words say, as `@tuntap deny add 10.10.0.9`. On a client in a full tunnel, do not give `tunnel` or `peers` yet: see Security. |
| `-remote 10.10.0.2` or `-remote any` | These peers, or every peer (also one that is added later), may start and stop it from their machine. |

**From a client, on the hub.** On the hub the administrator says who
may:

    tuntap cx open worker 10.10.0.2     this client
    tuntap cx open worker any           every client
    tuntap cx close worker              nobody again

On the client:

    tuntap cx remote 10.10.0.1 list
    tuntap cx remote 10.10.0.1 start worker
    tuntap cx remote 10.10.0.1 logs worker
    tuntap cx remote 10.10.0.1 stop worker

A client sends no file and no argument: it starts what the
administrator of the hub saved. The request goes through the tunnel and
has a proof made with the keys of the two machines.

## Documents

| Document | What is in it |
|----------|---------------|
| [`docs/TUTORIAL.md`](docs/TUTORIAL.md) | Two Windows machines, step by step: install, connect, the lists, all traffic, CX programs, a program of the hub from a client |
| [`docs/USING.md`](docs/USING.md) | The three ways to use tuntap, in pictures: the window tab by tab, the command line of the window, and the main commands of the terminal; and how to switch the tunnel to SSH |
| [`docs/BUILD.md`](docs/BUILD.md) | The manual: build, install, every command, `config.json`, what is where on the machine, full tunnel, CX, the window, and what to do when something fails |
| [`docs/README.md`](docs/README.md) | The list of all documents, with the part of the manual for each task |
| [`docs/design/`](docs/design) | The design notes: lists, CX manager, CX and the tunnel, the window, one program, all traffic, the tunnel over SSH |
| [`docs/reviews/`](docs/reviews) | The code review (R) and the security review (S) of each milestone, with their findings |
| [`docs/HISTORY.md`](docs/HISTORY.md) | What was built, milestone by milestone |
| [`docs/steps.txt`](docs/steps.txt) | Every step of the plan, with what was run for it |
| [`docs/tuntap-design-proposal.txt`](docs/tuntap-design-proposal.txt), [`docs/tuntap-playbook.txt`](docs/tuntap-playbook.txt) | The design, and the plan with the rules of the project |

## What does not work on Windows today

These are limits of the program as it is. Some are meant, and some wait
for a decision; none is on the list of work below.

- **WSL, Docker and virtual machines on a client are not supported
  yet.** This is about a client that sends all its traffic through the
  tunnel. While its network lock is on, Windows forwards nothing for a
  virtual machine, a WSL or a container behind it (the Default Switch
  of Hyper-V, WSL in NAT mode, Docker, the sharing of a connection). A
  virtual machine that is bridged goes by the network with its own
  address, around the tunnel: the lock has no rule at the link layer.
- **A client does not reach another client.** The hub carries traffic
  between a client and itself, and from a client to the internet and to
  the network of the hub, and not between two of its clients.
- **The hub must be reached directly.** There is no relay, and nothing
  finds a way through a router by itself: the UDP port of the hub (its
  TCP port, with the tunnel over SSH) must be open to the clients, also
  in a router or a firewall in front of it. Keys and addresses are given
  by hand, with `peer add`.
- **The transport is chosen by hand, and for the whole tunnel.**
  `"transport"` in `config.json` says WireGuard or SSH, the hub and all
  its clients must say the same, and a machine does not change to the
  other by itself when one does not get through.
- **The lists know addresses only.** A rule is for every port and every
  protocol.
- **IPv6 to the internet needs a hub that has it.** Where the hub has
  none, the programs of a client take IPv4 by themselves. A ping of IPv6
  does not cross a hub.
- **A hub is not in a full tunnel itself.** It cannot have a default
  route.
- **Some settings are changed in `config.json`,** with an editor: the
  role, the address, the routes and the DNS servers. They hold after
  `tuntap down` and `tuntap up`.
- **Everything needs an administrator,** the window too.
- **No console.** cmd and PowerShell do not wait for a command: the
  prompt is back before the answer. `tuntap status | Out-Host` waits in
  PowerShell, and `start /wait tuntap up` in cmd.
- **The window needs the WebView2 Runtime** of Microsoft Edge, installed
  for all users. Windows 10 and Windows 11 have it.
- **CX has no graphics.** The `cx.exe` that is shipped is the core of CX
  without its graphics libraries.
- **A program is started only on a peer.** A client asks its hub and a
  hub its clients, for an instance that was saved there. A client cannot
  ask another client, and no `.cx` file is sent.
- **A wrong setting of a full tunnel can cut a machine off from the
  network.** At its own keyboard, `tuntap kill-switch off` and `tuntap
  down` give the network back.

## Still to come on Windows

This is work that is planned, most of it for the release (M10).

- **An installer.** Today the folder is copied by hand and `tuntap
  install` does the rest.
- **Signed programs.** `tuntap.exe` and `cx.exe` are not signed yet;
  `wintun.dll` is the official one, signed by WireGuard LLC.
- **Stronger storage of the private key** (DPAPI). Today it is a file
  that only SYSTEM and administrators can read.
- **An upgrade test:** install the build before, upgrade, and the state
  is kept. A `config.json` of every older version is read today.
- **Runs that were not made:** Windows 11 with Memory Integrity on, a
  current Windows 11 for the later parts, ARM64, and the internet over
  IPv6 through a hub that has it.
- **The fixes of the security review of the newest CX parts.** Events,
  control and the start from another machine were built and run on two
  machines on 2026-12-12. Their security review is done (2026-12-13):
  the code on 2026-12-12, and the checks by hand on the two machines on
  2026-12-12 and 13
  ([`docs/reviews/S-CX-tunnel.md`](docs/reviews/S-CX-tunnel.md)). **It
  failed on two high findings**: in a full tunnel with the kill switch
  on, a CX program with the word `tunnel` took the network lock off by
  asking `down` (CXT-06); and with `tunnel` and `peers` it took the
  place of the hub, so that everything of the client went to an endpoint
  of its own (CXT-08). **Both are fixed (2026-12-13), with the six low
  findings**, and the tests that the record names are in the tree: the
  `down` of a program leaves the lock on while the kill switch is on,
  and a program changes the peers of a hub alone. What is still to come:
  the reviewer has not read the fixes, they were not run on two
  machines with the installed program, the code review, and a run with
  more than one client.
- **The security review of the tunnel over SSH is done (2026-12-13).**
  It was built and run on two machines on 2026-12-12 (split tunnel, full
  tunnel with the kill switch), and reviewed on the code and on the two
  machines ([`docs/reviews/S-SSH.md`](docs/reviews/S-SSH.md)). The record
  passes: no high finding, and the lock lets nothing around it. It had
  two medium findings: a machine that is no peer could leave memory in a
  hub with every failed handshake, and a stolen key of a client let the
  thief be the hub of that client, which WireGuard does not. **Both are
  fixed (2026-12-13), with the low ones and SSH-08**, and the tests are
  in the tree. Two things are open. The fix of the second is a new making
  of the host key, which is ours and which no reviewer has read; the
  record proposed another one, a key of the hub in the config of every
  client, and the owner chose on 2026-12-13 to keep the one that was
  made. And the program with the fixes was not run again on two
  machines. Its code review is still to come. SSH-08, which asked for Go
  1.27.5, is done: the `toolchain` line of `go.mod` is `go1.27.5`, and
  the project is built and tested on it. The
  design is in
  [`docs/design/SSH-transport.md`](docs/design/SSH-transport.md), and
  its section 12 says what the fixes changed. The transport was not run
  over the internet, on a line that loses packets, or with more than one
  client.
- **The low findings** of the reviews that are still open
  ([`docs/reviews/`](docs/reviews)).
- **A user guide, an admin guide, `SECURITY.md`,** and one file with all
  licence notices.
- **The licence, a version number and a tagged release.**

## Roadmap

Work goes in milestones. Each ends with a code review and a security
review, and is closed only when both pass. M0 to M6 are closed: the
repository and its offline build, Windows with the adapter and the
service, the tunnel, the lists, the CX manager, the window, the one
program and all traffic.

| Milestone | What comes with it |
|-----------|--------------------|
| M7, macOS | Everything of Windows on a Mac: the `utun` adapter, a launchd service, routes and DNS, a network lock with pf, the hub with forwarding and NAT, CX under an account of low rights. Intel and Apple Silicon. A Windows machine and a Mac in one tunnel. |
| M8, Android | An app that is a client: the VPN service of Android, screens for the state, the lists and the connections, the key in the Android Keystore, all traffic with "Always-on VPN". CX is not part of it. |
| M9, Linux | Everything of Windows on Linux: `/dev/net/tun`, a systemd service, netlink, a network lock with nftables, CX under an account of low rights. A Linux hub that serves Windows, macOS and Android clients in a full tunnel. |
| M10, hardening and release | The open findings of all reviews, stronger key storage (DPAPI, Keychain), installers for every system, signing, the upgrade test, the guides, and the first tagged release. |

The plan is in
[`docs/tuntap-playbook.txt`](docs/tuntap-playbook.txt), and the state of
every step in [`docs/steps.txt`](docs/steps.txt).

## Security

- The service runs as SYSTEM and owns the adapter. The command line and
  the window reach it over a named pipe that only administrators can
  open.
- Only SYSTEM and administrators can read the state folder, with
  `config.json` and the private key. The service refuses to start on a
  folder that another account made. The private key is in no log and in
  no answer.
- The default of the lists is "deny". Windows Firewall lets in on the
  adapter only what the filter passed.
- A CX program is code from others. It runs outside the path of the
  packets, under an account of low rights, and gets the network, events,
  control or a start from another machine only when an administrator
  gives it to that instance. What a program asks never takes the
  network lock off while the kill switch is on, and never changes the
  hub of a client: the two high findings of the security review of
  2026-12-13 were these, and both are fixed
  ([`docs/reviews/S-CX-tunnel.md`](docs/reviews/S-CX-tunnel.md)). The
  window says what an instance may ask before it is started.
- A hub opens one UDP port; with the tunnel over SSH it is one TCP
  port, and no UDP port. A machine that lets a peer start a CX
  program opens one TCP port, on its address in the tunnel only, and
  only while a program is open to somebody.
- The tunnel over SSH takes a connection only from a machine that has
  the private key of a peer, and gives no shell and no forwarding. A
  machine that is no peer gets no answer from the port. A client takes
  as its hub only the machine that has the private key of the hub. Its
  security review of 2026-12-13 found no high fault and two medium
  ones; they are fixed, and the fixes are not read by a reviewer yet
  ([`docs/reviews/S-SSH.md`](docs/reviews/S-SSH.md)).

Every milestone had a security review, and the findings with what was
done about each are in [`docs/reviews/`](docs/reviews). A `SECURITY.md`
with how to report a problem comes with the release.

## Build and check

You need the repository, as its ZIP file or as a clone, and Go 1.27.5,
exactly the version of the `toolchain` line in `go.mod`. Nothing else:
no Git, no make, no C compiler, and no internet connection.

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off

    go run ./tools/build                           for this system, into out/
    go run ./tools/build -os windows -arch amd64
    go run ./tools/check                           gofmt, vet, staticcheck, tests

The ZIP file was built and checked this way with no Git and with the
network denied to the build: see
[the proof](docs/BUILD.md#from-the-zip-file-without-git). The targets,
the checks, and how to add a dependency or a file from others are in
[`docs/BUILD.md`](docs/BUILD.md).

## Repository layout

    cmd/            the one program, tuntap
    internal/       engine, device, filter, transport, key, netcfg, lock, forward,
                    api, ipc, cxmgr, remote, state, svc, cli, desktop, program
    examples/cx/    example programs of CX; the build ships them
    new-app-ui/     the design of the window, with a page of samples
    tools/          build and check, written in Go
    third_party/    files from others (wintun.dll, cx.exe), with SHA-256 and licence
    vendor/         the Go dependencies
    docs/           tutorial, manual, design notes, reviews, proposal and playbook

The rules of the project are in the playbook, section 2: one Go
version, everything in the repository, no download in a build, and
operating-system code only in the platform packages.

## Licence

The licence of the project is not decided yet (playbook, section 10).
Until it is, no code is taken from other projects. The programs use
the `wireguard-go` library of WireGuard (MIT) and the `x/sys` and
`x/crypto` libraries of the Go authors (BSD-3); the tunnel over SSH
uses the SSH package of `x/crypto`. The window uses
Wails v3 (MIT), which brings `coder/websocket` (ISC),
`go-ole` (MIT), `purego` (Apache-2.0), `godbus` (BSD-2-Clause) and
`golang.org/x/term` (BSD-3-Clause) into `vendor/`. The programs ship
the official `wintun.dll` (WireGuard LLC) and `cx.exe`
(`skycoin/skycoin-cx` `v0.9.0-alpha2`) with their licence texts. The
network lock uses `github.com/tailscale/wf` (BSD-3) and the hub's
forwarding uses `gvisor.dev/gvisor` (Apache-2.0).
