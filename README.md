# tuntap

tuntap is a virtual network interface (TUN) in Go, with a server, a CLI
and a GUI. It is modelled on Tailscale, with Eddie (AirVPN's client) as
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
| M4 | CX manager | closed (R4, S4 passed; S4-01 deferred to before S10) |
| M5 | The program of the tray (a desktop program; it was a web GUI first) | closed (R5, S5 passed on the two Windows machines; R5-D05's reading of the Wails packages and S5-17 are for M10 and the owner) |
| M6 | Windows: one program (`tuntap`), and all system traffic | open; the network part needs the boss's confirmation |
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
  CX still runs under the service account (`SYSTEM` on Windows, S4-01;
  deferred under the playbook and must close before S10). See
  `docs/reviews/R4.md` and `docs/reviews/S4.md`.
- **The program of the tray (M5, closed):** `tuntap-gui` is a desktop
  program for 64-bit Windows. A double-click starts it; Windows asks
  once for the rights of an administrator, and the sign of the tunnel is
  in the tray. Its window shows the sign of the tunnel, the peers, the
  lists, the traffic and the CX programs, and has every command of
  `tuntap-cli` under its tabs. Every change it makes is a command of the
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
- On macOS and Linux the programs start and say that they do not run
  there yet (M7 and M9).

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

## The three programs

    tuntap-server   the service. It owns the adapter and runs as administrator or root.
    tuntap-cli      the command-line client. It talks to the service over the local API.
    tuntap-gui      the program of the tray, with the window of tuntap (64-bit Windows).

On Windows, in a command prompt that runs as administrator:

    tuntap-server install
    tuntap-cli status
    tuntap-cli up
    tuntap-cli down
    tuntap-cli key
    tuntap-cli peer list
    tuntap-cli allow add 10.10.0.0/24     let the network of the tunnel pass
    tuntap-cli conns                      what passed and what was dropped
    tuntap-cli cx files                   the .cx files a program can run
    tuntap-cli cx run hello.cx            run a .cx program once
    tuntap-gui                            the program of the tray, with the window of tuntap

## Repository layout

    cmd/            the three programs
    internal/       engine, device, filter, transport, key, netcfg, lock, api,
                    ipc, cxmgr, state, svc, cli, desktop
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
`x/crypto` libraries of the Go authors (BSD-3). `tuntap-gui` uses
Wails v3 (MIT) for its window, which brings `coder/websocket` (ISC),
`go-ole` (MIT), `purego` (Apache-2.0), `godbus` (BSD-2-Clause) and
`golang.org/x/term` (BSD-3-Clause) into `vendor/`. The programs ship
the official `wintun.dll` (WireGuard LLC) and `cx.exe`
(`skycoin/skycoin-cx` `v0.9.0-alpha2`) with their licence texts.
