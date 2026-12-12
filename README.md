# tuntap

tuntap is a virtual network interface (TUN) in Go, with one program that
is a server, a command line and a window. It is modelled on Tailscale, with Eddie (AirVPN's client) as
the example for the adapter. It has allow and deny lists for IP
addresses, controlled from the CLI, and it runs CX program instances in
separate processes, outside the main traffic path. It runs on Windows,
macOS, Android and Linux, in this order. The repository builds offline
and holds its own dependencies.

The design is in [`docs/tuntap-design-proposal.txt`](docs/tuntap-design-proposal.txt).
The plan, with every milestone and its tests, is in
[`docs/tuntap-playbook.txt`](docs/tuntap-playbook.txt).

## Status

Work goes in milestones. Each one ends with a code review (R) and a
security review (S), and is closed only when both pass.

| Milestone | What | State |
|-----------|------|-------|
| M0 | Repository and offline build | closed (R0, S0 passed) |
| M1 | Windows: adapter, server, CLI | closed (R1, S1 passed) |
| M2 | Transport (WireGuard), two machines | closed (R2, S2 passed) |
| M3 | Allow / deny lists | closed (R3, S3 passed) |
| M4 | CX manager | closed (R4, S4 passed; S4-01 fixed on Windows on 2026-12-12) |
| M5 | The program of the tray (a desktop program; it was a web GUI first) | closed (R5, S5 passed on the two Windows machines; R5-D05's reading of the Wails packages and S5-17 are for M10 and the owner) |
| M6 | Windows: one program (`tuntap`), and all system traffic | closed (R6 passed on a reduced scope; S6 passed on the two Windows machines; of its three medium findings S6-05 and S6-07 are fixed, and S6-04 is accepted in writing by the owner) |
| M7 | macOS | open |
| M8 | Android | open |
| M9 | Linux | open |
| M10 | Hardening and release | open |

The short list of all steps is in [`docs/steps.txt`](docs/steps.txt).

## What runs today

- **The build.** Any target can be built on any system, with nothing
  but Go. Nothing is downloaded.
- **On Windows (M1):** the server runs as a Windows service, makes the
  adapter `tuntap` with Wintun, sets its address and routes, and the
  CLI has `status`, `up` and `down`. The CLI talks to the service over
  a named pipe that only administrators can open.
- **On Windows (M2):** the adapter carries packets over WireGuard
  (`wireguard-go`, unchanged), and two machines reach each other through
  the tunnel. A machine is a client or a hub, by `config.json`. The
  server makes the key pair of the machine at its first start and keeps
  the private key in the state folder. The CLI has `key`, `peer list`,
  `peer add` and `peer remove`, and `status` shows each peer with its
  last handshake and its counters. `install` makes the firewall rule of
  a hub, and the server keeps it right, also when a hub is made a
  client. Windows Firewall lets nothing come in on the tunnel that has
  no rule: the program makes the rule for the tunnel adapter (M3), and
  the lists say what passes (`docs/BUILD.md`, "Two machines"). The code is tested with the real WireGuard device, over
  UDP on one machine, and the "done when" list ran on two pairs of
  Windows machines. The record of R2 has the runs and the number of the
  throughput (`docs/reviews/R2.md`).
- **The lists (M3):** a filter sits around the
  adapter and the transport sees only what it passes. An address in the
  deny list is dropped, one in the allow list passes, and any other
  gets the default, which is `deny`: a new installation passes nothing
  until an administrator allows something. The address that is matched
  is the other end's. The CLI has `allow list`, `allow add`, `allow
  remove`, the same three for `deny`, and `conns`, which shows what
  passed and what was dropped. A change applies at once and is saved in
  `config.json`. The parser was fuzzed for an hour in the security
  review, without a crash. The "done when" list ran on two Windows
  machines, with the throughput measured, and so did the rule for the
  tunnel adapter (`docs/reviews/R3.md`, `docs/reviews/R2.md`).
- **The CX manager (M4):** the server runs CX program
  instances (`skycoin/skycoin-cx` `v0.9.0-alpha2`) as separate child
  processes outside the packet path (rule C2 enforced by test). `.cx`
  files are accepted only from an administrator-writable `cx` folder
  next to the binaries, launched directly without a shell, with clean
  environments, per-instance sandboxes, rotating 1 MiB logs, stop
  timeouts, restart policies with backoff, and Windows job objects
  (server-wide job established before launch, suspended start assigned
  to the per-instance job before resume with kill on close, commit
  memory limit, and below-normal priority). The CLI has `cx list`,
  `cx add`, `cx remove`, `cx start`, `cx stop`, `cx restart`, `cx run`
  and `cx logs`. R4 and S4 passed on 2026-12-08 after closing R4-01 /
  S4-02, S4-09, and S4-16 alongside S4's fixes (S4-03 to S4-07, S4-15).
  Since 2026-12-12 a CX process on Windows no longer runs under the
  service account (`SYSTEM`): it is `LOCAL SERVICE` with a restricted
  token of low integrity (S4-01). macOS and Linux get the account with
  their service (M7, M9). See
  `docs/reviews/R4.md` and `docs/reviews/S4.md`.
- **CX and the tunnel (2026-12-12):** the uses of CX that the proposal
  names, one by one (`docs/design/CX-and-the-tunnel.md`). No packet
  goes through a CX program in any of them.
  - *Its own traffic.* A CX program with the library `net` opens
    sockets as any program of the machine, so it talks through the
    tunnel and the lists decide. The build puts example programs in
    `cx/examples` next to the program (`hello.cx`, `echo-server.cx`,
    `echo-client.cx`); two of them were run against each other on two
    Windows machines, through the tunnel.
  - *Events.* With `-events tunnel,peers,conns` a program is told what
    happens to the tunnel, as lines on its standard input: the tunnel
    up or down, a peer online or offline, a connection first seen or
    gone. The lines come from what `status` and `conns` read, once a
    second, and never from the packet path; a slow program loses lines
    and the server does not wait. `events.cx` in the examples prints
    them.
  - *Control.* With `-control status,lists,peers,tunnel` a program may
    ask the server for what the words say: a line of its output that
    begins with `@tuntap `, as `@tuntap deny add 10.10.0.9`, and the
    answer is one line on its input (`ok`, `refused` or `error`). An
    instance without the word is refused, and one without `-control`
    asks nothing. The kill switch, the key and the other CX instances
    cannot be asked for. `control.cx` in the examples asks one command;
    on two Windows machines a program on the hub put a client on the
    deny list, and the ping of the client stopped until the program took
    the rule away.
  - *A program of the hub, started from a client.* A machine lets its
    peers start and stop a CX instance of its own. Nobody may by
    default: the administrator opens an instance to some clients, as
    `tuntap cx open worker 10.10.0.2`, or to all of them with `tuntap
    cx open worker any`, and takes it away with `cx close`. On the
    client, `tuntap cx remote 10.10.0.1 list`, `start worker`, `logs
    worker`, `restart worker`, `stop worker`. A client sends no file
    and no argument: it starts what the administrator of the hub
    saved. The request goes through the tunnel to a TCP port (51821)
    that is open only on the address of the tunnel and only while an
    instance is open, and it has a proof made with the keys of the two
    machines; the lists of the tunnel are over it. On two Windows
    machines the client started `echo-server.cx` on the hub, talked to
    it with a program of its own, read its log and stopped it.
- **The program of the tray (M5, closed):** `tuntap-gui` (it is `tuntap`
  since M6) is a desktop program for 64-bit Windows. A double-click starts it; Windows asks
  once for the rights of an administrator, and the sign of the tunnel is
  in the tray. Its window shows the sign of the tunnel, the peers, the
  lists, the traffic and the CX programs, and has every command of
  the command line under its tabs. Every change it makes is a command of the
  CLI, run in its own process; no shell, no other program. It listens on
  no port: the page is in the program (the design of `new-app-ui/`,
  plain HTML, CSS and JavaScript) and is served to the web engine of the
  process (Wails v3), with a content security policy that names no
  other origin. "Start at sign-in" is a task of the Task Scheduler,
  which is a setting of the machine: it is made only with the owner's
  go-ahead. **It was a web GUI in the browser first**, and that failed
  its security review on 2026-12-09 (S5-05, high); the owner then
  decided on the desktop program, and the web GUI is taken out. The
  program ran on the two Windows 10 machines (2026-12-09 and
  2026-12-10): the window, the tray, the sign-in task, a start without
  the rights of an administrator, the link taken away, and the
  throughput. See
  `docs/design/M5-desktop-gui.md`, `docs/reviews/R5.md` and
  `docs/reviews/S5.md`.
- **One program, and all system traffic (M6, closed):**
  `tuntap` is the window of the tray, the service and every command of the
  terminal; `tuntap-cli` and `tuntap-gui` are gone. On Windows it has no
  console, and a command writes to what it was given or to the console
  that started it. With a default route in `routes` all traffic goes
    through the tunnel: the hub stays outside it, the adapter gets DNS servers,
  a network lock in the Windows Filtering Platform stops what would go around,
  and the Windows hub sends what its lists let through to the internet in its
  own name, a ping of IPv4 too. A machine can have an address of IPv4 and one
  of IPv6 in the tunnel. The kill switch is the user's choice of what happens
  when the tunnel goes down by itself. Where the hub has no IPv6, the
  programs of a client take the address of IPv4 of a site by themselves.
  It ran on 2026-12-10 on two machines in the cloud and again on the two
  Windows 10 machines at the desk, with `tuntap install` (the owner gave
  the go-ahead for the settings of those two): the full tunnel with both
  families, names and pages through the hub, a ping relayed, a denied
  address, the kill switch after a crash and after a restart of Windows,
  captures at the card of the client and on the card of the hub, R5
  against R6 in throughput, and `install`, a double-click, "start at
  sign-in" and `uninstall`. Not run: the internet over IPv6 through a hub
  that has it. S6 ran on the two machines at the desk on 2026-12-11: the
  leak test with the tunnel down and the kill switch on (nothing but ARP,
  DHCP and the neighbour discovery of IPv6 on the wire, IPv4 and IPv6),
  and a crash with the kill switch on (nothing leaves until the tunnel
  is up again). Of its three medium findings, S6-05 (a client that the
  hub's lists deny still had the way to the internet) and S6-07 (the
  limits of the hub were not by client, and a connection of TCP never
  ended) are fixed, with tests. On 2026-12-12 the low findings of S6
  were fixed too (S6-10 to S6-17): the lock stands at three places, so a
  connection made before it went on is cut; the same program run as
  another account is let through nowhere; with the kill switch on,
  rules are in force from the first packet of Windows; and `status`
  says what the firewall has. S6-04 is accepted in writing by the
  owner, so **WSL, Docker and virtual machines on a client are not
  supported yet**. What was shown and what was not is in
  `docs/reviews/S6.md`, its last part. See `docs/design/M6-one-program.md`,
  `docs/design/M6-all-traffic.md` and `docs/reviews/S6.md`.
- On macOS and Linux `tuntap` has every command and says that the window
  does not run there yet (M7 and M9).

## Build and check

You need Go, in exactly the version of the `toolchain` line in
`go.mod`, and Git. Nothing else.

    go run ./tools/build                     # for this system, into out/
    go run ./tools/build -os windows -arch amd64
    go run ./tools/check                     # gofmt, vet, staticcheck, tests

Set the build environment of the repository before the outer `go run`:

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off

[`docs/BUILD.md`](docs/BUILD.md) has everything: the targets, the
checks, how to install and run on Windows, `config.json`, and how to
add a dependency or a file from others.

## The one program

    tuntap              the window, in the tray (64-bit Windows); with a word, a command
    tuntap service      the service of tuntap. It owns the adapter and runs as administrator or root.

On Windows, in a command prompt that runs as administrator:

    tuntap install
    tuntap status
    tuntap up
    tuntap down
    tuntap key
    tuntap peer list
    tuntap allow add 10.10.0.0/24     let the network of the tunnel pass
    tuntap conns                      what passed and what was dropped
    tuntap cx files                   the .cx files a program can run
    tuntap cx run hello.cx            run a .cx program once
    tuntap kill-switch on             after a crash, nothing leaves the machine

cmd does not wait for `tuntap` (it has no console): write
`start /wait tuntap up` there, or use PowerShell. `docs/BUILD.md` has
every command, full-tunnel mode, and what to know on Windows.

## Repository layout

    cmd/            the one program, tuntap
    internal/       engine, device, filter, transport, key, netcfg, lock, forward,
                    api, ipc, cxmgr, state, svc, cli, desktop, program
    new-app-ui/     the design of the window, with a page of samples
    tools/          build and check, written in Go
    third_party/    files from others (wintun.dll, cx.exe), with SHA-256 and licence
    vendor/         the Go dependencies
    docs/           proposal, playbook, BUILD.md, design notes, reviews/

The rules of the project are in the playbook, section 2: one Go
version, everything in the repository, no download in a build, and
operating-system code only in the platform packages.

## Licence

The licence of the project is not decided yet (playbook, section 10).
Until it is, no code is taken from other projects. The programs use
the `wireguard-go` library of WireGuard (MIT) and the `x/sys` and
`x/crypto` libraries of the Go authors (BSD-3). The window uses
Wails v3 (MIT), which brings `coder/websocket` (ISC),
`go-ole` (MIT), `purego` (Apache-2.0), `godbus` (BSD-2-Clause) and
`golang.org/x/term` (BSD-3-Clause) into `vendor/`. The programs ship
the official `wintun.dll` (WireGuard LLC) and `cx.exe`
(`skycoin/skycoin-cx` `v0.9.0-alpha2`) with their licence texts. The
network lock uses `github.com/tailscale/wf` (BSD-3) and the hub's
forwarding uses `gvisor.dev/gvisor` (Apache-2.0).
