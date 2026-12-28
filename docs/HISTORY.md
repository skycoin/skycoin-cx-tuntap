# tuntap: what was built, milestone by milestone

This is the record of the work, as it stood in the `README.md` of the
repository until 2026-12-12. On that day the README became the front
page of the project, and this text moved here. A statement of this file
is of its day: what is true now is in [`../README.md`](../README.md),
[`BUILD.md`](BUILD.md) and [`steps.txt`](steps.txt). The paths in the
text are from the top of the repository.

## Status

Work goes in milestones, and each one has a "done when" list in the
playbook.

| Milestone | What | State |
|-----------|------|-------|
| M0 | Repository and offline build | closed |
| M1 | Windows: adapter, server, CLI | closed |
| M2 | Transport (WireGuard), two machines | closed |
| M3 | Allow / deny lists | closed |
| M4 | CX manager | closed (on Windows a CX process has an account of low rights since 2026-12-12) |
| M5 | The program of the tray (a desktop program; it was a web GUI first) | closed (it ran on the two Windows machines; the reading of the Wails packages that ship is for M10) |
| M6 | Windows: one program (`tuntap`), and all system traffic | closed (it ran on the two Windows machines; WSL, Docker and virtual machines on a client are not supported yet, which the owner accepted in writing) |
| M7 | macOS | closed (coded on 2026-12-21, with the window and without cgo (the tests pass on a Mac and the build is proven without the network); the "done when" lists were run by hand as root on 2026-12-22 and 23. The Intel build passed its tests under Rosetta, and was not tried on a Mac with an Intel processor) |
| M8 | Android | closed (coded on 2026-12-24, as an app in Java with the Go program and `cx` in it, without cgo; the "done when" list was run on a phone with Android 16 and on an emulator with Android 17. It was not run on Android 10) |
| M9 | Linux | closed (coded on 2026-12-28, with the window and without cgo; the "done when" lists were run by hand as root on the same day, on a PC with an Intel processor and Ubuntu 26.04. The program for ARM64 was run in a virtual machine. It was not tried on a system with SELinux) |
| M10 | Hardening and release | open |

The short list of all steps is in [`docs/steps.txt`](steps.txt).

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
  Windows machines, with the throughput measured.
- **The lists (M3):** a filter sits around the
  adapter and the transport sees only what it passes. An address in the
  deny list is dropped, one in the allow list passes, and any other
  gets the default, which is `deny`: a new installation passes nothing
  until an administrator allows something. The address that is matched
  is the other end's. The CLI has `allow list`, `allow add`, `allow
  remove`, the same three for `deny`, and `conns`, which shows what
  passed and what was dropped. A change applies at once and is saved in
  `config.json`. The parser was fuzzed for an hour, without a crash.
  The "done when" list ran on two Windows machines, with the throughput
  measured, and so did the rule for the tunnel adapter.
- **The CX manager (M4):** the server runs CX program instances
  (`skycoin/skycoin-cx` `v0.9.0-alpha2`) as separate child processes
  outside the packet path (rule C2 enforced by test). `.cx` files are
  accepted only from an administrator-writable `cx` folder next to the
  binaries, launched directly without a shell, with clean environments,
  per-instance sandboxes, rotating 1 MiB logs, stop timeouts, restart
  policies with backoff, and Windows job objects (server-wide job
  established before launch, suspended start assigned to the
  per-instance job before resume with kill on close, commit memory
  limit, and below-normal priority). The CLI has `cx list`, `cx add`,
  `cx remove`, `cx start`, `cx stop`, `cx restart`, `cx run` and `cx
  logs`. M4 was closed on 2026-12-08. Since 2026-12-12 a CX process on
  Windows no longer runs under the service account (`SYSTEM`): it is
  `LOCAL SERVICE` with a restricted token of low integrity. Since
  2026-12-21 macOS has an account for them too, `_tuntap-cx`, made by
  `tuntap install` (M7), and since 2026-12-28 Linux, `tuntap-cx` (M9).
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
  since M6) is a desktop program for 64-bit Windows. A double-click
  starts it; Windows asks once for the rights of an administrator, and
  the sign of the tunnel is in the tray. Its window shows the sign of
  the tunnel, the peers, the lists, the traffic and the CX programs, and
  has every command of the command line under its tabs. Every change it
  makes is a command of the CLI, run in its own process; no shell, no
  other program. It listens on no port: the page is in the program (the
  design of `new-app-ui/`, plain HTML, CSS and JavaScript) and is served
  to the web engine of the process (Wails v3), with a content security
  policy that names no other origin. "Start at sign-in" is a task of the
  Task Scheduler, which is a setting of the machine: it is made only
  with the owner's go-ahead. **It was a web GUI in the browser first**,
  which started the browser of the user with the rights of the
  administrator. On 2026-12-09 the owner decided on the desktop program,
  and the web GUI is taken out. Since 2026-12-12 a change that the page
  of the window asks for waits for the yes of the administrator. The
  program ran on the two Windows 10 machines (2026-12-09 and
  2026-12-10): the window, the tray, the sign-in task, a start without
  the rights of an administrator, the link taken away, and the
  throughput. See `docs/design/M5-desktop-gui.md`.
- **One program, and all system traffic (M6, closed):** `tuntap` is the
  window of the tray, the service and every command of the terminal;
  `tuntap-cli` and `tuntap-gui` are gone. On Windows it has no console,
  and a command writes to what it was given or to the console that
  started it. With a default route in `routes` all traffic goes through
  the tunnel: the hub stays outside it, the adapter gets DNS servers, a
  network lock in the Windows Filtering Platform stops what would go
  around, and the Windows hub sends what its lists let through to the
  internet in its own name, a ping of IPv4 too. A machine can have an
  address of IPv4 and one of IPv6 in the tunnel. The kill switch is the
  user's choice of what happens when the tunnel goes down by itself.
  Where the hub has no IPv6, the programs of a client take the address
  of IPv4 of a site by themselves. It ran on 2026-12-10 on two machines
  in the cloud and again on the two Windows 10 machines at the desk,
  with `tuntap install` (the owner gave the go-ahead for the settings of
  those two): the full tunnel with both families, names and pages
  through the hub, a ping relayed, a denied address, the kill switch
  after a crash and after a restart of Windows, captures at the card of
  the client and on the card of the hub, the program of M5 against that
  of M6 in throughput, and `install`, a double-click, "start at sign-in"
  and `uninstall`. Not run: the internet over IPv6 through a hub that
  has it. More ran on the two machines at the desk on 2026-12-11: the
  leak test with the tunnel down and the kill switch on (nothing but
  ARP, DHCP and the neighbour discovery of IPv6 on the wire, IPv4 and
  IPv6), and a crash with the kill switch on (nothing leaves until the
  tunnel is up again). Since that day a client that the lists of the hub
  deny has no way to the internet through it, the limits of the hub are
  by client, and a connection of TCP that carries no data for 30 minutes
  is closed, with tests. Since 2026-12-12 the lock stands at three
  places, so a connection made before it went on is cut; the same
  program run as another account is let through nowhere; with the kill
  switch on, rules are in force from the first packet of Windows; and
  `status` says what the firewall has. **WSL, Docker and virtual
  machines on a client are not supported yet**: the owner accepted that
  in writing. See `docs/design/M6-one-program.md` and
  `docs/design/M6-all-traffic.md`.
- On macOS `tuntap` runs since M7 (2026-12-21): a utun for the adapter,
  a daemon of launchd for the service, the routes and the DNS with the
  tools of the system, the network lock in an anchor of pf, and CX
  under an account of low rights. The window is there too, started with
  `sudo tuntap`, and needs no cgo. The tests pass on a Mac with Apple
  Silicon, and the "done when" lists were run by hand as root there on
  2026-12-22 and 23. The tests of the Intel build pass there too, under
  Rosetta; no Mac with an Intel processor has run it.
- On Linux the service and every command run since 2026-12-28 (M9): the
  adapter by `/dev/net/tun`, a service of systemd, the routes with netlink
  in a table of their own, the network lock with nftables, and CX under the
  account `tuntap-cx`. The window came on the same day, with GTK 4 and
  WebKitGTK 6.0 and without cgo: it runs as the user, and a small helper with
  the rights of root opens the socket of the service for it.
