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
| M3 | Allow / deny lists | open; the code is in its pull request, its design note is to be reviewed, and R3 and S3 are not run |
| M4 | CX manager | open |
| M5 | Web GUI | open |
| M6 | Windows: all system traffic | open; needs the boss's confirmation |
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
  client. Windows Firewall lets nothing come in on the tunnel that it
  has no rule for, as on any other network of the machine: the
  administrator says what the tunnel lets in (`docs/BUILD.md`, "Two
  machines"). The code is tested with the real WireGuard device, over
  UDP on one machine, and the "done when" list ran on two pairs of
  Windows machines. The record of R2 has the runs and the number of the
  throughput (`docs/reviews/R2.md`).
- **The lists (M3, not yet accepted):** a filter sits around the
  adapter and the transport sees only what it passes. An address in the
  deny list is dropped, one in the allow list passes, and any other
  gets the default, which is `deny`: a new installation passes nothing
  until an administrator allows something. The address that is matched
  is the other end's. The CLI has `allow list`, `allow add`, `allow
  remove`, the same three for `deny`, and `conns`, which shows what
  passed and what was dropped. A change applies at once and is saved in
  `config.json`. The packet parser was fuzzed for ten minutes without a
  crash. The run on two Windows machines and the throughput with the
  filter on are still to do (review R3).
- On macOS and Linux the programs start and say that they do not run
  there yet (M7 and M9).

`tuntap-gui` only prints its version until M5.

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
    tuntap-gui      the web UI on localhost (M5).

On Windows, in a command prompt that runs as administrator:

    tuntap-server install
    tuntap-cli status
    tuntap-cli up
    tuntap-cli down
    tuntap-cli key
    tuntap-cli peer list
    tuntap-cli allow add 10.10.0.0/24     let the network of the tunnel pass
    tuntap-cli conns                      what passed and what was dropped

## Repository layout

    cmd/            the three programs
    internal/       engine, device, filter, transport, key, netcfg, lock, api,
                    ipc, cxmgr, state, svc, webui
    tools/          build and check, written in Go
    third_party/    files from others (wintun.dll), with SHA-256 and licence
    vendor/         the Go dependencies
    docs/           proposal, playbook, BUILD.md, design notes, reviews/

The rules of the project are in the playbook, section 2: one Go
version, everything in the repository, no download in a build, and
operating-system code only in the platform packages.

## Licence

The licence of the project is not decided yet (playbook, section 10).
Until it is, no code is taken from other projects. The programs use
the `wireguard-go` library of WireGuard (MIT) and the `x/sys` and
`x/crypto` libraries of the Go authors (BSD-3), and they ship the
official `wintun.dll` (WireGuard LLC) with its licence text.
