# Building tuntap

The repository builds offline and downloads nothing. Everything the
build needs is in the repository, except the Go toolchain. The rules
are in `tuntap-playbook.txt`, section 2 (B1 to B7) and section 4.

This file is also the manual of the program, from "Running on Windows"
on. For a first walk on two machines, read
[`TUTORIAL.md`](TUTORIAL.md); the list of all documents is in
[`README.md`](README.md) of this folder.

## What must be installed

- **Go**, in exactly the version of the `toolchain` line in `go.mod`.
  `go version` must print it. `tools/build` and `tools/check` stop with
  an error for any other version. The build never downloads another Go
  version.
- **The repository**, as its ZIP file (on GitHub: "Code", then
  "Download ZIP"), unpacked, or as a clone. Git is not needed for the
  ZIP: nothing in the build asks Git for anything.

Nothing else, and no internet connection. There is no make and no shell
script. The Go dependencies are in `vendor/`. The files from others are
in `third_party/`. Server, CLI and GUI have no cgo, so no C compiler is
needed.

Set the build environment below before running `go run ./tools/build`
or `go run ./tools/check`. The outer `go run` starts before either
tool can set its own environment.

## Build

From the root of the repository:

    go run ./tools/build

This builds `tuntap`, the one program, for the machine it runs on, into
`out/<os>_<arch>/`.

For another target:

    go run ./tools/build -os windows -arch amd64

| `-os`     | `-arch`                | Output folder          |
|-----------|------------------------|------------------------|
| `windows` | `amd64`, `arm64`, `386` | `out/windows_<arch>/`   |
| `darwin`  | `amd64`, `arm64`        | `out/darwin_<arch>/`    |
| `linux`   | `amd64`, `arm64`        | `out/linux_<arch>/`     |

`386` is what Go calls x86. Any target can be built on any of the
three systems because the build uses no cgo. Without target flags,
the default follows the installed Go toolchain's OS and architecture.
For Windows the programs end with `.exe`, `wintun.dll` and its
`LICENSE.txt` are copied next to them, and for `amd64` and `arm64`
`cx.exe` and its `LICENSE-cx.txt` are copied next to them too, and the
example programs of CX from `examples/cx` go into `cx/examples`.

`tuntap` is built in two ways. For `windows/amd64` and
`windows/arm64` it is the program of the tray, with no console
(`-H=windowsgui`), and with the build tag `production`, which takes the
developer tools and the context menu out of its web engine. A command
finds the console of the program that started it (M6, "The commands").
For every other target it is a console program that has every command,
and says that the window does not run there yet.

The build script does eight things, in this order:

1. It stops if the installed Go is not the version of `go.mod`.
2. It sets the build environment (next section) for everything it
   starts.
3. It checks every file in `third_party/` against
   `third_party/MANIFEST.txt`: every listed file must be there with its
   SHA-256, and nothing else may be in the folder. It stops if one byte
   of a file differs.
4. For a target where the window runs it checks that the two resource
   files of `tuntap` are the ones this tool makes (next subsection).
5. It builds `tuntap` with `-trimpath`, so that no path of the build
   machine is in it.
6. For Windows it copies `wintun.dll` for the target's architecture
   and its licence next to the programs, and checks their SHA-256 hashes.
7. For Windows `amd64` and `arm64` it copies `cx.exe` and its licence
   (`LICENSE-cx.txt`) next to the programs, and checks their SHA-256
   hashes. `windows/386` has no `cx.exe`.
8. For the same targets it copies the `.cx` files of `examples/cx` into
   `cx/examples` under the output folder. They are ours, so
   `MANIFEST.txt` does not list them; a test holds them equal to the
   programs that the tests run.

### The resource files of tuntap

Windows reads two things from `tuntap.exe` before it runs anything.
The manifest makes it ask for the rights of an administrator when the
program starts, and draw the window as sharp as the screen is. The icon
is the sign of a tunnel that is up. Both are in two object files next to
the program:

    cmd/tuntap/tuntap.manifest
    cmd/tuntap/rsrc_windows_amd64.syso
    cmd/tuntap/rsrc_windows_arm64.syso

The go command links each file into the program it builds for that
architecture. They are never changed by hand. They are made from the
manifest and from the sign (`internal/sign`), on any system:

    go run ./tools/build -resources

Change the manifest or the drawing of the sign, run that, and commit the
files with the change. A build stops when the files are not what the
tool makes, and `tools/build` has a test for it.

## Build environment

Every build runs with these variables (rule B3, and `GOWORK`):

| Variable       | Value           | Meaning                             |
|----------------|-----------------|-------------------------------------|
| `GOFLAGS`      | `-mod=vendor`   | Only `vendor/` is used.             |
| `GOPROXY`      | `off`           | Any download attempt fails.         |
| `GOTOOLCHAIN`  | `local`         | Another Go version is never fetched.|
| `CGO_ENABLED`  | `0`             | Server, CLI and GUI have no cgo.    |
| `GOWORK`       | `off`           | A `go.work` above is ignored.       |

`GOWORK=off` is not in rule B3, but it keeps B2 true. Go looks for a
`go.work` file in every folder above the repository. If it finds one
with a `vendor/` next to it, it takes the dependencies from that
`vendor/` and not from ours, and says nothing (finding S0-01).

`tools/build` and `tools/check` set them for everything they start.
For a go command that you give by hand, set them in the shell first.
macOS and Linux:

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off

Windows PowerShell:

    $env:GOFLAGS = "-mod=vendor"; $env:GOPROXY = "off"; $env:GOTOOLCHAIN = "local"; $env:CGO_ENABLED = "0"; $env:GOWORK = "off"

## Check

    go run ./tools/check

runs these checks, in this order, and stops at the first that fails:

1. `gofmt -l` on our Go files. It must print nothing. `vendor/`,
   `out/`, `testdata/` and `third_party/` are not ours and are not
   checked.
2. `go vet ./...`
3. `go vet ./...` again with `GOOS` set for every other target system
   (`GOOS=windows GOARCH=amd64`, and so on). Go compiles a file named
   `*_windows.go` only for Windows, so without this step nothing would
   check that code on macOS or Linux. Most of the code for a system is
   in such files (rule C1).
4. `go vet` with `GOOS=windows GOARCH=amd64` and the tag `production`
   on the package of the GUI, as `tools/build` builds it: the file that
   says what a production build is has that tag, and nothing else
   compiles it.
5. `go tool staticcheck ./...`. staticcheck is a tool in `go.mod` and
   comes from `vendor/`.
6. `staticcheck ./...` with `GOOS` set, as in step 3. `go tool` cannot
   be used for this: with `GOOS` set it builds staticcheck for that
   system, where it cannot run. `tools/check` builds it once for this
   system instead, out of `vendor/`.
7. `go test ./...`. The tests of the system that runs the check: a
   Windows-only test runs only on Windows.

Run it before every commit to the main branch (rule C6).

Three checks need more than the offline build and are not part of it:

    go test -race ./...

The race detector needs cgo, and a C compiler except on macOS. Run it
as a test only. The shipped programs stay cgo-free.

    go test -run '^$' -fuzz='^FuzzParse$' -fuzztime=10m ./internal/filter

Fuzzing of the packet parser, from M3 on: ten minutes without a crash
(playbook, M3). `-run '^$'` leaves the other tests out. The `^` and the
`$` make the name match `FuzzParse` alone, and not `FuzzParseRule`. Two
more targets are in the package: `FuzzFilter` gives whatever comes
through the whole path of a packet, out of the adapter and into it, and
`FuzzParseRule` whatever comes as a rule. Run them for as long.

A failing input is written to `testdata/fuzz/<name>/`. Keep it there:
every run of the tests goes through it, with the seeds.

    govulncheck ./...

Needs the online vulnerability database. Run it on a machine with
internet before each security review (`S<n>`). It looks only at the
files of the system it runs on, so run it once with `GOOS` set for
every other target system, as in step 3 of the check:

    GOOS=windows govulncheck ./...

`vuln.go.dev` answers 403 to a `HEAD` request and 200 to `GET`. A 403
to a request by hand does not mean that the database cannot be reached:
on 2026-12-10 govulncheck v1.10.0 ran against it from a machine with
internet.

govulncheck must be built with the Go version of `go.mod`: one built
with an older Go cannot read this module and stops with "package
requires newer Go version". Build it with that Go, in a shell without
the build environment, because this step downloads:

    go install golang.org/x/vuln/cmd/govulncheck@latest

## Continuous integration

GitHub Actions runs both commands for every pull request and for
every push to the main branch. The workflow is
`.github/workflows/ci.yml`.

- `Check`: `go run ./tools/check`. It runs on Ubuntu and on Windows.
  The Windows job is the only one that runs the Windows-only tests: the
  named pipe, the protection of the state folder and the security
  descriptors. Tests that need a real installation are skipped there.
  Four of them run by hand on Windows, with administrator rights and
  `TUNTAP_SERVICE_TEST=1`: `TestInstallAndUninstall`,
  `TestFirewallRule` and `TestTunnelFirewallRule` in `internal/svc`,
  and `TestAddressOfAnotherAdapter` in `internal/netcfg`. The comment
  of each test says what it needs. `TestTunnelFirewallRule` makes the
  adapter `tuntap` and takes it away again: run it while the service
  is not up. Two more are opt-in, and need the desktop (M5):
  `TestTheFolderOfTheGUIIsPrivate` in `internal/svc`
  (`TUNTAP_SERVICE_TEST=1`: it makes the folder `%ProgramData%\tuntap-gui`)
   and
  `TestAProgramStartedAsTheDesktopUserHasNoAdministratorRights`
  (`TUNTAP_DESKTOP_TEST=1`: it starts a program as the user of the
  desktop, from a console that runs as administrator).

  The transport is tested with the real WireGuard device on both
  systems: two transports in one process talk to each other over UDP on
  `127.0.0.1`, as two machines do (`internal/transport/wg`), and so do
  two whole engines through the code of the peers (`internal/engine`).
  The transport on SSH is tested the same way, over TCP on `127.0.0.1`
  (`internal/transport/ssh`, and two engines in `internal/engine`).
- `Build`: `go run ./tools/build`, one job for each of the seven
  targets.

`actions/setup-go` puts the Go version of `go.mod` on each runner.
Both jobs download nothing there either (rule B4). The `Build` jobs
run on Ubuntu.

## What a built program says about itself

    go version -m out/windows_amd64/tuntap.exe

lists the build settings: `CGO_ENABLED=0`, `GOOS`, `GOARCH` and
`-trimpath=true`. When the repository is a git clone, it also shows
`vcs.revision` (the commit) and `vcs.modified` (`false` when the
working tree was clean).

## Running on Windows

M1 brings the Windows service, the adapter and the CLI. M2 brings the
transport: a tunnel between two machines, with the peers of a machine in
`config.json` and the private key of the machine in the state folder.
M3 brings the allow and deny lists: a filter around the adapter passes
only what the lists allow, the CLI changes them, and the program makes
the rule of Windows Firewall that lets what the filter passed come in.
M4 brings the CX manager: the server starts, stops, restarts and logs
CX program instances as separate child processes outside the packet
path, with `.cx` files taken only from `C:\Program Files\tuntap\cx`.
M5 brings the program of the tray: the window of tuntap with the sign of
the tunnel, the peers, the lists, the traffic and the CX programs, and
the command line under its tabs. It listens on no port; it runs every
command in its own process, over the server's local socket.
M6 makes it one program, `tuntap`: the window, the service and every
command of the terminal (part 1). And it brings all system traffic: a
full tunnel, DNS on the adapter, the network lock, the kill switch, and
the hub that forwards to the internet (part 2). See "Full-tunnel mode
and the kill switch", `docs/design/M6-one-program.md` and
`docs/design/M6-all-traffic.md`.
macOS (M7) and Linux (M9) do not run yet; the program says so.

### Install

1. Build for Windows (see "Build"). The folder `out/windows_amd64/`
   holds `tuntap.exe`, `wintun.dll`, `LICENSE.txt`, `cx.exe` and
   `LICENSE-cx.txt`, and the folder `cx\examples` with a few programs of
   CX to try. The machine needs the WebView2 Runtime of Microsoft
   Edge for the window, installed for all users; Windows 10 and Windows 11
   have it. A copy that one user installed is refused: the program runs
   as administrator, and it must not load the runtime from a folder that
   user can change (S5-06).
2. Copy that folder, with what is in it, to `C:\Program Files\tuntap`.
   It must be this one
   folder: only administrators can change what is in Program Files,
   and the service runs as SYSTEM. `install` refuses every other
   folder. It also gives the folder (and its `cx` subfolder for `.cx`
   programs, created if absent) a protection of its own: SYSTEM and
   Administrators can change the files, normal users can only read and
   run them.
3. Open a command prompt with "Run as administrator" and run:

       "C:\Program Files\tuntap\tuntap.exe" install

   `install` also puts `C:\Program Files\tuntap` in the PATH of the
   machine, once, so that `tuntap` can be typed from any folder in a new
   terminal (M6). `uninstall` takes it away.

   This makes the state folder `%ProgramData%\tuntap` with a
   `config.json` of default values, registers the service `tuntap`,
   and starts it. The service makes the private key of this machine,
   `private.key`, at its first start, and the adapter `tuntap`. It
   starts by itself after a reboot, and Windows starts it again when it
   ends with an error.

   A new installation is a client (see "Two machines"): it listens on
   no port and needs no firewall rule for a port. When `config.json`
   says `"role": "hub"`, `install` makes an inbound rule `tuntap` in
   Windows Firewall for the UDP port of the hub (for its TCP port, with
   the tunnel over SSH). The server keeps the
   rule right as well: a hub makes it when it comes up, and a machine
   that is a client takes it away at its next start, or when its adapter
   is brought up again, so a port does not stay open after a hub is made
   a client.

   The server makes one more rule, `tuntap tunnel`, when the adapter
   comes up, on a client as on a hub: Windows Firewall lets nothing come
   in on the adapter `tuntap` that has no rule. The rule lets what the
   filter passed come in on that adapter, and on no other network of the
   machine. It is made anew, and on, whenever the adapter comes up, also
   when it was taken away or switched off by hand. It goes with the
   adapter: at `tuntap down`, when the service stops, and at a start of
   the server that finds the tunnel down, so that no rule is left for an
   adapter that is not there. A rule with the name of ours that another
   program made goes before ours is made, a rule for every adapter too,
   and so do two rules with one name. `uninstall` removes both rules, and
   the rules of the network lock, before anything else goes, and
   although the adapter cannot be taken away. An `install` that fails
   removes them too, unless a server of tuntap runs on the machine.

   An `install` over a service that runs stops the service and starts it
   again, so that the new program is the one that runs.

   Windows counts the service as running only once the server has its
   state folder, its log and its local socket: `install` returns then.
   The adapter comes after that, and can take minutes after a boot.
   When the server fails before it is ready, `install` says so instead
   of reporting success. The reason is in the Event Viewer.

Check it:

    Get-Service tuntap
    Get-NetAdapter tuntap
    & "C:\Program Files\tuntap\tuntap.exe" status

### The commands

There is one program (M6). The first word decides what runs; every
command keeps the name it had.

    tuntap                     the window of tuntap, in the tray; a second
                               start shows the window of the first
    tuntap hidden              the same, without opening the window
    tuntap help
    tuntap version

    tuntap run                 the service in this console, for debugging;
                               Ctrl+C stops it
    tuntap service             what Windows starts; not for by hand
    tuntap install             install the service and start it
    tuntap uninstall           stop the service and remove it; the adapter
                               goes with it
    tuntap service start       start the service, when it does not run
    tuntap sign-in [on|off]    whether tuntap opens at sign-in (a setting
                               of the machine)

    tuntap status [-json]
    tuntap up                  makes the adapter and saves that it should be up
    tuntap down                removes the adapter and saves that it should be down
    tuntap key [-base64]       the public key of this machine
    tuntap peer list [-json]
    tuntap peer add <public-key> <address>[,<address of the other family>] [<endpoint>]
    tuntap peer remove <public-key>
    tuntap allow list [-json]
    tuntap allow add <rule>
    tuntap allow remove <rule>
    tuntap deny list [-json]
    tuntap deny add <rule>
    tuntap deny remove <rule>
    tuntap conns [-json]
    tuntap kill-switch [on|off]   the kill switch of a full tunnel
    tuntap cx list [-json]
    tuntap cx files [-json]   the .cx files an instance can run
    tuntap cx add [-autostart] [-restart never|on-failure|always]
                      [-memory <size>] [-enable <libraries>] [-events <kinds>]
                      [-control <words>] [-remote <addresses>]
                      <name> <file.cx> [args]
    tuntap cx remove <name>
    tuntap cx start | stop | restart <name>
    tuntap cx run [-memory <size>] [-enable <libraries>] [-events <kinds>]
                      [-control <words>] <file.cx> [args]
    tuntap cx logs [-lines N] [-json] <name>
    tuntap cx open <name> <address|any> [address ...]   who may start it from another machine
    tuntap cx close <name> [address ...]
    tuntap cx remote [-port N] [-lines N] [-json] <address>
                      list | start <name> | stop <name> | restart <name> | logs <name>

`tuntap help` prints all of this, and a word that is not a command says
so with the exit code 2.

**Where the answer goes on Windows.** `tuntap.exe` has no console, so
that a double-click opens no black window. A command writes to what it
was given at the start when that works (PowerShell, Git Bash and WSL
give pipes; `> file` gives a file). In cmd it writes to the console of
cmd, which is the screen. What follows from that:

- cmd does not wait for a command: the prompt comes back at once, and a
  batch file gets no exit code. To wait, write `start /wait tuntap up`.
  The answer is on the screen either way.
- In PowerShell `tuntap status | Out-Host` waits, and `$LASTEXITCODE`
  has the exit code. Without a pipe PowerShell does not wait either.
- A command typed in a terminal that is not elevated makes Windows ask
  for the rights of an administrator first, as a double-click does. The
  command then waits until the question is answered.
- Started without a terminal (the Task Scheduler, a shortcut with a
  command), a command gives no answer, and still does its work: give it
  a file, as `tuntap status > file`.

A public key is 64 hex characters, or 44 of base64; `key -base64`
prints the base64 form, as the tools of WireGuard do. `status` shows,
for each peer, where it is reached, when the last handshake was, and
how much went over the tunnel to it and came from it. After the peers
it says what the filter does: the default, and both lists.

A rule is an address, `10.10.0.1`, or a network, `10.10.0.0/24`.
`allow add` and `deny add` give it to the filter at once and save it
in `config.json`; `allow remove` and `deny remove` take it away in the
same way. `conns` shows what passed and what the filter dropped. See
"The lists".

Every command needs administrator rights: the local socket is a named
pipe that only SYSTEM and Administrators can open. Started from a
terminal that is not elevated, `tuntap` asks for the rights by its
manifest, as a double-click does, and does not start without them.

`uninstall` keeps the program files, the state folder, the folder
`%ProgramData%\tuntap-gui` and the driver of Wintun, and takes the task
of the sign-in away with the service, and the rules of the network lock
that stayed (M6). The driver stays in the driver store of
Windows, since another program on the machine may use it, as one did on
a machine of the review R2 (docs/reviews/R2.md, R2-04). To remove
everything, delete the three folders. Take the driver away only when no
other program uses Wintun:

    pnputil /enum-drivers
    pnputil /delete-driver oem<N>.inf

The first lists the driver packages of others, each with its published
name (`oem13.inf`, for example) and its original name (`wintun.inf`).
The second takes one away.

### The local API

The CLI is the way to call the server. The API under it is HTTP with
JSON over the local socket. `tuntap` calls it only through the CLI: the
window (M5) runs the CLI in its own process. Every path starts with `/v1`:

| Method and path      | Body                    | Answer                  |
|----------------------|-------------------------|-------------------------|
| `GET /v1/status`     | none                    | the status              |
| `POST /v1/up`        | none                    | the status that follows |
| `POST /v1/down`      | none                    | the status that follows |
| `PUT /v1/kill-switch` | `{"on": true}` or `{"on": false}` | the status that follows |
| `GET /v1/peers`      | none                    | the list of the peers   |
| `POST /v1/peers`     | one peer                | the status that follows |
| `DELETE /v1/peers/{public key}` | none          | the status that follows |
| `GET /v1/allow`, `/v1/deny` | none              | the rules of the list   |
| `POST /v1/allow`, `/v1/deny` | `{"rule": ...}`  | the status that follows |
| `DELETE /v1/allow/{rule}`, `/v1/deny/{rule}` | none | the status that follows |
| `GET /v1/conns`      | none                    | the connection table    |
| `GET /v1/cx`         | none                    | the CX instances        |
| `GET /v1/cx-files`   | none                    | the `.cx` files an instance can run |
| `POST /v1/cx`        | one CX instance         | the instance that follows |
| `POST /v1/cx/run`    | one CX run              | the instance that follows |
| `POST /v1/cx/{name}/start`, `/stop`, `/restart` | none | the instance that follows |
| `GET /v1/cx/{name}/logs?lines=N` | none         | the last lines of the log |
| `DELETE /v1/cx/{name}` | none                  | the instances that follow |
| `POST /v1/cx/{name}/open`, `/close` | `{"addresses": [...]}` | the instance that follows |
| `POST /v1/cx-remote` | `address`, `command`, and `name`, `lines`, `port` when they are needed | what the other machine answered: `address`, `command`, `instances`, `lines` |

The body of `POST /v1/peers` is one peer and nothing more, with the
fields of a peer in `config.json`: `public_key`, `address`, `address6` or
`address4` when the peer has a second address, and `endpoint` when there
is one. The public key in the path of `DELETE` is
64 hex characters or 44 of base64. A body has at most 1 MiB, and a
field that the API does not know is an error. `GET /v1/cx/{name}/logs`
caps its JSON answer to 2 MiB (keeping the newest lines), so even a
control-character flood fits inside the client's 4 MiB response limit.

Every error has one form, `{"error": "..."}`, with its code: 400 for
what cannot be used, 404 for what is not there, 405 for a method that
the path does not take, 409 for what is there already, and 500 for a
fault of the server.

The status is one object. Its fields are `version`, `state`, `busy`,
`adapter`, `address`, `routes`, `mtu`, `error`, `role`, `public_key`,
`udp_port`, `warning`, and `peers`: for each peer its `public_key`,
`address`, `endpoint`, `last_handshake`, `tx_bytes` and `rx_bytes`.
Since the tunnel over SSH (2026-12-12) also `transport`, `"wireguard"`
or `"ssh"`, and with SSH on a hub `tcp_port`, the TCP port it listens
on; `udp_port` is 0 with SSH, and `tcp_port` is left out where there is
none.
Since 2026-12-12 also `online`, which is true when the peer made a
handshake in the last 3 minutes (and, with the tunnel over SSH, its
connection has not ended since), and, on a hub only, `use`: for each
address of the client `address`, `forwarded` (the hub forwards for it),
`denied_by` (the rule of the deny list that stops it, when one does),
`hub` (it may reach the hub itself), `by` ("deny", "allow" or "default")
and `rule` (the rule that decides, when one does).
Since M6 (config version 4): `full_tunnel`, `kill_switch`, `dns` (the
servers of the adapter), `lock` and `lock_error`. Since R6 (config
version 5): `address6` or `address4` on the machine and on a peer that
has a second address. `tuntap status -json`
and `peer list -json` print them as the API sends them. There is no field for a private key.

### What is where

    C:\Program Files\tuntap\                    the programs, wintun.dll and cx.exe
    C:\Program Files\tuntap\cx\                 the .cx programs (admin-writable only)
    %ProgramData%\tuntap\config.json            the configuration, with peers, lists and CX instances
    %ProgramData%\tuntap\private.key            the private key of this machine
    %ProgramData%\tuntap\tuntap.log             the log: two files of 1 MiB at most, a line 4,096 bytes at most
    %ProgramData%\tuntap\cx\<name>.log          per-instance CX log: two files of 1 MiB at most
    %ProgramData%\tuntap\cx\<name>\             per-instance CX sandbox folder
    %ProgramData%\tuntap-gui\                   the log of the program of the tray
    %LOCALAPPDATA%\tuntap-gui\webview\           what the web engine of the window keeps, in the local data of the user
    Task Scheduler, task "\tuntap sign-in"      only when "Start at sign-in" was chosen
    Windows Firewall, inbound rule "tuntap"    only on a hub: its UDP port (its TCP port, with the tunnel over SSH)
    Windows Firewall, inbound rule "tuntap tunnel"   lets in what the filter passed, on the adapter only
    Windows Filtering Platform, provider "tuntap" the network lock: while a full tunnel is up, and what a crash left with the kill switch on
    \\.\pipe\ProtectedPrefix\Administrators\tuntap    the local socket
    Event Viewer, Windows Logs, Application     when the service did not start or ended with an error

A line of the log that comes again and again, as the one of WireGuard
about a peer it cannot reach, is said now and then, with how many times
it came since it was said last: once a minute at first, then less often,
up to once an hour.

Only SYSTEM and Administrators can read the state folder. At every start
the server checks that the folder is the one `install` made: owned by
SYSTEM or Administrators, with the access list that `install` gives it.
A folder that another account made, or that does not have this
protection, makes it refuse to start: another account could have put a
`config.json` in it, and the server would apply those routes as SYSTEM.
Since M2 the same holds for `private.key`: another account that could
write there could give the machine another key, and read every packet
of the tunnel. `private.key` has the strictest protection there is, the
same as `config.json`: only SYSTEM and Administrators reach it. An
administrator must remove such a folder (or give it the protection of
the server) and run `install` again. Do not make the folder by hand:
`install` makes it.

`%ProgramData%\tuntap-gui` has the same protection, and the program
makes it at its first start. It is next to the state folder and not in
it: the program runs as administrator, and its log must not be where
another user can change it. In it is `tuntap-gui.log` (two files of 1
MiB at most). The files of the web engine are not there. The browser
process of WebView2 runs below the administrator, with the rights of
the user, and cannot write in a folder that only SYSTEM and
Administrators reach (S5-07). They are in
`%LOCALAPPDATA%\tuntap-gui\webview`. A program of the same user can
change them: the owner accepted that on 2026-12-09, because the engine
has the rights of that user and nothing more (S5-17).

### config.json

    {
      "version": 9,
      "address": "10.10.0.2",
      "routes": [
        "10.10.0.0/24"
      ],
      "mtu": 1420,
      "up": true,
      "role": "client",
      "port": 51820,
      "transport": "wireguard",
      "peers": [
        {
          "public_key": "the public key of the hub, 64 hex characters",
          "address": "10.10.0.1",
          "endpoint": "203.0.113.7:51820"
        }
      ],
      "filter": {
        "default": "deny",
        "allow": [
          "10.10.0.0/24"
        ],
        "deny": []
      },
      "dns": ["1.1.1.1", "8.8.8.8"],
      "kill_switch": false,
      "cx": {
        "instances": []
      }
    }

The file is written with empty lists as `[]`. A file of version 1 to 8
is read with what is missing as empty or off (default "deny" for
version 1, no CX instances for versions 1 and 2, no `dns` and the kill
switch off for versions 1 to 3, one address for versions 1 to 4, no
`events` in a CX instance for versions 3 to 5, no `control` in one for
versions 3 to 6, no `remote` in one for versions 3 to 7, the transport
of WireGuard for versions 1 to 8) and is written as version 9 the next
time the server saves it. A program of before 2026-12-12 does not read
a file of version 9.

address
  The address of this machine in the tunnel. Every machine needs
  another one.
address6, address4 (can be left out)
  A second address of this machine in the tunnel, of the other family
  than `address`: `address6` next to an address of IPv4, and `address4`
  next to one of IPv6. At most one of the two. A machine needs an
  address of a family to have a route of that family, so a full tunnel
  with `"::/0"` needs an `address6`. Changed by hand; it applies at the
  next `up`, like the address.
routes
  The networks whose traffic goes into the tunnel. A default route
  (`0.0.0.0/0` or `::/0`) is full-tunnel mode (M6): see "Full-tunnel
  mode and the kill switch". A hub cannot have one.
dns (can be left out)
  The DNS servers of the adapter, as addresses. Each must be reached by
  a route, and nothing else is asked: in a full tunnel the names are
  looked up through the tunnel. With none, a full tunnel takes
  1.1.1.1, 8.8.8.8, 2606:4700:4700::1111 and 2001:4860:4860::8888,
  those that the routes reach. Outside a full tunnel the adapter has
  no DNS servers, whatever is here. Changed by hand; it applies at the
  next `up`.
kill_switch (can be left out)
  What happens when a full tunnel goes down by itself: false (off, the
  default) or true (on). See "Full-tunnel mode and the kill switch".
  `tuntap kill-switch on` and `off` change it and apply it at once.
mtu
  From 576 to 1984 on Windows. The transport (wireguard-go) carries
  IP packets of at most 1984 bytes there, and a longer one is lost
  without a word. 1420, the default, is safe.
up
  Whether the adapter should be up. `tuntap up` and `tuntap
  down` set it. The server brings the adapter up at every start when
  it is true.
role
  `client` or `hub`. A new installation is a client. See "Two
  machines".
port
  The port a hub listens on: a UDP port with WireGuard, a TCP port with
  the tunnel over SSH. A client does not use it.
transport (can be left out)
  How the packets go between this machine and its peers: `wireguard`
  (the default) or `ssh`. Both machines of a pair must say the same, so
  a hub and all its clients do. Changed by hand; it applies at the next
  `up`. See "The tunnel over SSH".
peers
  The other machines of the tunnel, each by its public key. `tuntap
  peer add` and `peer remove` change the list; an edit by hand is read
  at the next `up`, or at the next `peer add` or `peer remove`. Of each
  peer:
  public_key
    Its public key, 64 hex characters.
  address
    Its address in the tunnel. Only packets to that address go to the
    peer, and only packets that say they come from it are taken from
    it.
  address6, address4 (can be left out)
    Its second address, when the peer has two: as for this machine.
    `tuntap peer add` takes both with a comma, `10.10.0.3,fd00::3`.
  endpoint (can be left out)
    Where the peer is reached, as `address:port` or `name:port`. A
    client names its hub here. A hub leaves it out for its clients: a
    client reaches the hub first, and the hub learns where the client
    is from that packet.
filter
  What passes through the tunnel (see "The lists"). Of it:
  default
    "deny" or "allow", for an address that is in neither list. It is
    "deny" in a new installation. It is changed by hand here, and the
    change applies at the next `up`, like the address.
  allow
    The rules that let traffic pass: each an address, `10.10.0.1`, or
    a network, `10.10.0.0/24`. `tuntap allow add` and `allow
    remove` change the list and apply it at once; an edit by hand is
    read at the next `up`. The server writes an address as the one
    address it is, `10.10.0.1/32`.
  deny
    The rules that drop traffic, in the same form, changed by `deny
    add` and `deny remove`. They win over the allow list.
cx
  The CX program instances (`instances`, up to 64, and the runs of
  `tuntap cx run` count against the same limit). Each entry has
  `name`, `file` (relative to `C:\Program Files\tuntap\cx`), `args`,
  `autostart`, `restart` (`never`, `on-failure` or `always`), `memory`
  (bytes, 64 MiB to 1 TiB, default 256 MiB), `enable` (CX system
  libraries or `lib.Operation` names), `events` (what the program
  is told of the tunnel: `tunnel`, `peers`, `conns`; none when left
  out), `control` (what the program may ask the server: `status`,
  `lists`, `peers`, `tunnel`; none when left out), and `remote` (the
  peers that may start and stop the instance from their machine: up to
  16 addresses in the tunnel, or `"any"` alone for every peer, also one
  that is added later; nobody when left out). `tuntap cx add`, `cx remove`, `cx open` and
  `cx close` update `config.json`; hand edits apply at the next start
  of the server.
  `remote_port` (can be left out) is the TCP port at which the server
  listens for those peers, on its addresses in the tunnel: 51821 when
  the file names none.

A list holds at most 1024 rules.

The file is UTF-8. A byte order mark in front of it is passed over, since
Windows PowerShell puts one there when it saves as UTF-8. A file in UTF-16
or in UTF-32 is refused, and `status` says to save it as UTF-8.

The address plan is a starting point: the proposal and the playbook do
not give one.

A client has exactly one peer, the hub, and it needs an endpoint. A
hub has as many peers as it likes. A peer cannot have an address of
this machine or of another peer, whichever family, or the public key of
this machine.

Every address of a peer must be reached by a route: the tunnel has a
network of each family whose addresses are used. With addresses of IPv4
only, `10.10.0.0/24` is enough. With `fd00::2` for a client and
`fd00::1` for the hub, put `fd00::/64` in `routes` on both, or nothing
can be sent to the other's address of IPv6. A file that breaks this is
refused, and the error names a route to add.

### private.key

`%ProgramData%\tuntap\private.key` holds the private key of this
machine, as 64 hex characters. A byte order mark in front of the file is
passed over, and nothing else may be in front of the key. The server
makes it at the first start
with `crypto/ecdh` (X25519). The public key that belongs to it is what
the hub needs of a client and a client of its hub: `tuntap key`
prints it. The server never gives the private key out: it is in no log,
in no answer of the API, and in no output of the CLI.

The server reads the key at every start and never replaces it: a new
key would end every tunnel without a word. When the file cannot be read
as a key, the adapter stays down and `status` says why. To make a new
key, delete the file and run `tuntap up`; then give every peer the
new public key.

### Two machines

A tunnel needs a hub and at least one client. Both are this program;
`role` in `config.json` says which one a machine is. The hub listens on
a UDP port and has every other machine as its peer. A client has one
peer, the hub, and reaches it at its endpoint. (On a network that lets
no UDP pass, the same tunnel goes over TCP: see "The tunnel over SSH".)

1. Install on both machines (see "Install").
2. On the machine that is the hub, edit `config.json` in an editor
   that runs as administrator: `"role": "hub"`, an address in the
   tunnel (for example `10.10.0.1`) and the port (`51820` by default).
   Then apply it:

       tuntap down
       tuntap up

   The server makes the firewall rule for the port when the hub comes
   up. When it could not, the hub is up all the same and `status`
   shows a warning: no client can reach it until that is fixed.
3. Read the public key of each machine on that machine:

       tuntap key

4. On the hub, make each client a peer, with the client's public key
   and its address in the tunnel, and no endpoint:

       tuntap peer add <public key of the client> 10.10.0.2

   It goes to the tunnel at once and into `config.json`.
5. On the client, name the hub: its public key, its address in the
   tunnel, and where it is reached on the network. Either edit
   `config.json` (`peers`) and run `tuntap down` and `tuntap
   up`, or, while the adapter is up already:

       tuntap peer add <public key of the hub> 10.10.0.1 203.0.113.7:51820

6. Check it on both machines: `tuntap status` shows the other
   machine under `Peers`. `Handshake` says `(none)` until the first
   packet: a client sends one when the tunnel comes up, and on a hub it
   says `(none)` until a client sends.

   A ping from one machine to the other does not go through by default,
   and neither does a TCP connection: the lists of the filter stop it,
   in step 7. Windows Firewall does not stop it again. It counts the
   adapter `tuntap` as a network of the Public profile, and lets nothing
   come in on it that has no rule, and the program makes that rule:
   `tuntap tunnel`, which lets what the filter passed come in on the
   adapter (see "Install"). So the lists say what reaches this machine
   through the tunnel. When `status` shows a warning that a firewall
   rule could not be made, nothing comes in: see "When something
   fails".

   A block rule of Windows Firewall of your own wins over the rule of the
   program: Windows Firewall blocks before it allows. So an
   administrator can stop more than the lists stop, with a block rule,
   and needs no rule of the program to be off.

   When the hub is behind another firewall, as on a machine in a cloud,
   its UDP port must be open there too. A ping to the public address of
   the hub says nothing about that: the cloud may let TCP in and stop
   UDP.

7. Say what may pass through the tunnel. A new installation passes
   nothing: the filter drops every packet whose address is in neither
   list, since the default is "deny". On each machine, allow what it
   should reach, one machine or the network of the tunnel:

       tuntap allow add 10.10.0.0/24

   It goes to the filter at once and into `config.json`, and it is
   still there after a restart. Until then, `tuntap conns` shows
   each ping as dropped. See "The lists".

**After a restart.** The service starts by itself and brings the
adapter up as `config.json` says. The tunnel comes back without a step
by hand, but not at once: a hub that restarted has no session with its
clients, and does not know where they are until each of them sends. A
client sends a packet every 25 seconds when it has nothing else to
send. When a client sends a packet and nothing comes back for 15
seconds, it begins a new handshake, and tries again every 5 seconds.
In four runs on macOS, with a packet every two seconds, the tunnel was
back after 16 seconds. A client that comes back shakes hands at once.
`TestAChangedListKeepsTheSessionOfThePeersThatStayed` in
`internal/transport/wg` sends a packet every two seconds, and wants the
tunnel back within 30 seconds, and not at once.

On the two machines of the review R2 (docs/reviews/R2.md), after a
restart of the client, the hub had a handshake about 5 seconds after
the service of the client started. After a restart of the hub, the
handshake was back 23 seconds after the service of the hub started. On
those machines the service started 53 and 60 seconds after the boot.

**A peer that went and came back.** On a hub, a peer that is removed
and added again (with `peer remove` and `peer add`) is the same case:
the hub has no session and no endpoint for it, and the client shakes
hands again as after a restart. Take a peer away only when it should
go.

**A wrong key.** When a peer has another key than the other machine
has for it, nothing comes through, and nothing says so on the network:
the packets are dropped in silence. `status` shows `Handshake: (none)`
and `Received: 0 B` for that peer on the machine that has the wrong
key, while `Sent` grows. The other machine still has the right key of
the peer, and shows the time of its last handshake. On a hub, `Endpoint:
(none)` and `Handshake: (none)` say only that the hub has not heard
from that client: it shows the same when the client is off and when the
client cannot reach it. And on a client, a wrong key for the hub looks
the same as a hub that is not reached: `Handshake: (none)` and
`Received: 0 B` while `Sent` grows. Give the right key (`peer remove`
and `peer add`), or `tuntap down` and `up` after a change of the
file: the handshake follows at once.

**Throughput.** Measure it over the tunnel with iperf3: on the hub
`iperf3 -s`, on the client `iperf3 -c 10.10.0.1 -t 30` and once more
with `-R` for the other direction. The MTU of the tunnel is `mtu` from
`config.json`. Measure on a path that loses no packets. On one that
loses, the tunnel gives a fraction of what it can. The processor holds
it back too: `tuntap` takes most of one processor on each side
for 115 to 140 Mbit/s, and a client with one processor gave half of
that. On an old laptop with two cores, shared by the hub and a client
in VirtualBox on it, the tunnel gave 114 to 140 Mbit/s over TCP and
100 Mbit/s of UDP without loss (docs/reviews/R2.md, row 4).

M2 was accepted on 2026-12-08: the review R2 and the security review S2
passed. The runs on two Windows machines are in docs/reviews/R2.md, and
the number that later milestones compare against is in its row 4: the
one of the second run, measured on the two machines that made it. The
lists of M3 ran on the same two machines, with the filter on
(docs/reviews/R3.md).

To change the address or the routes, edit the file in an editor that
runs as administrator. The server reads the file at every `up`, so
`tuntap down` and `tuntap up` apply the change, and nothing
that you edited is lost when the server saves the `up` setting. An `up`
while the adapter is up already leaves the adapter as it is: `status`
shows the address, the routes and the MTU that the adapter has, and the
log says that the file changed. If the file cannot be read at startup,
the adapter stays down. If it becomes invalid while the adapter is
running, `up` reports the error and leaves the adapter running with its
applied settings. `tuntap status` reports the error in both cases.
Since M5 the service reads the file again at every `status`: when it can
be read, the lists, the peers and the CX instances are back without a
restart of the service, and `tuntap up` brings the adapter up. The
window of `tuntap` does both under "Read it again".

If Windows reports an address conflict, choose a different address in
`config.json`. The server leaves the other adapter's address in place.

### The tunnel over SSH

tuntap has two transports: two ways to carry the packets between the
machines. WireGuard is the first and the default; it sends UDP. The
second carries the same packets in an SSH connection, which is TCP. It
is for a network that lets no UDP pass. **Use WireGuard when you can:**
a tunnel over TCP stalls on a line that loses packets, and the
transport on SSH is ours: its security review is done (2026-12-13), and
the fixes of its findings, with a new making of the host key, have had
no second reader yet.

To use it, on the hub and on every client:

1. In `config.json`, add `"transport": "ssh",`.
2. `tuntap down`, then `tuntap up`.

What is different then:

- `port` of the hub is a TCP port, and the endpoint of a client names
  that TCP port (`203.0.113.7:51820`). A router before the hub must send
  TCP to it.
- The rule `tuntap` in Windows Firewall is for that TCP port. The
  server changes it by itself when the hub comes up.
- `tuntap status` has `Tunnel: over SSH (TCP)` and `TCP port:` in the
  place of `UDP port:`. A client has no port: it dials its hub.
- In a full tunnel the network lock lets `tuntap.exe` reach the hub
  over TCP, and not over UDP.
- A client whose connection ended dials again by itself: after a
  second, then after longer waits, 30 seconds at most. The log says
  when a connection ended and when it is back. `tuntap status` says
  "not online" from the moment a connection ended.
- **The hub and its clients need the same build of tuntap**, from the
  change of 2026-12-13 on: the keys of a connection are made in another
  way since then, and a machine with an older program and one with a
  newer do not connect over SSH. Over WireGuard they do.
- A hub answers nothing on its TCP port to a machine that is no peer of
  it: the connection is closed after its first line. `ssh` and
  `ssh-keyscan` against the port get an empty answer.

What is the same: the keys (a peer is its public key, and nothing new
is written anywhere), `peer add` and `peer remove`, the lists, the full
tunnel and the kill switch, the hub that forwards, the CX programs, the
window. A machine on SSH and a machine on WireGuard do not hear each
other.

How the keys of SSH are made of the keys of the machines, what a
machine that is no peer gets, and what was run, is in
`docs/design/SSH-transport.md`.

### The lists

The filter sits around the adapter. Every packet that leaves the
machine and every packet that arrives passes it, and it decides by the
address of the other end: the destination of a packet that leaves, the
source of a packet that arrives. The first line that applies is the
verdict:

1. The packet is not IP, or its header cannot be parsed: it is dropped.
2. The address is in the deny list: dropped.
3. The address is in the allow list: passed.
4. Otherwise the default, "deny" or "allow" in `config.json`.

So the deny list makes exceptions inside an allowed network, and a new
installation, with empty lists and the default "deny", passes nothing
until an administrator allows something. A rule is for every port and
every protocol: ports are not matched.

    tuntap allow add 10.10.0.0/24     the network of the tunnel may pass
    tuntap deny add 10.10.0.9         but this machine may not
    tuntap allow list
    tuntap deny remove 10.10.0.9
    tuntap status                     the default, and both lists

A change is applied at once, without a restart, and saved in
`config.json`. A rule that cannot be used is refused, for example one
with bits after its network (`10.10.0.9/24`): write the network
(`10.10.0.0/24`) or the address alone (`10.10.0.9`). `allow remove`
and `deny remove` need the rule as the server keeps it, which
`allow list` and `status` show: `10.10.0.1/32` for one machine, and
`10.10.0.1` is read as the same rule. An address of IPv6 is written as
it is, `fd00::1` or `fd00::/64`.

**A hand edit and a change through the CLI.** `status`, `allow list`
and `deny list` show what the filter has. An edit of `config.json` by
hand is applied at the next `up`, whenever it is made, and a change
through the CLI does not apply it: `allow add` and `deny add` put the
rule in the lists the filter has and in the lists of the file, each as
it is. So, after an edit by hand, the two can differ until `up`: the
file says what the next `up` applies, and `status` says what passes
now. If `config.json` cannot be saved, the rule is not added either:
the filter keeps what it had. While the adapter is down there is no
filter: a change goes into `config.json` only, `status` shows it, and
`up` applies it.

`tuntap conns` shows what the filter saw: for each connection, in
each direction, whether its packets passed or were dropped, the
addresses and ports, when a packet was seen first and last, and how
many there were. The entry seen last comes first. The table holds at
most 4096 entries, and an entry goes when nothing was seen of it for
ten minutes. It is empty after every `up`. It holds addresses, ports
and counts, never the contents of a packet, and none of it is in the
log.

Windows sends packets of its own into the adapter: to resolve names
(LLMNR, UDP 5355) and to say which multicast groups it is in (IGMP, and
MLD of IPv6). Under the default deny `conns` shows them as dropped.
That is the filter at work, and not a fault. What has to be allowed for
IPv6 through the tunnel, whose neighbor discovery is among them, is not
decided: R3 ran IPv4 only.

The design of the filter is in `docs/design/M3-allow-deny-lists.md`.

### Full-tunnel mode and the kill switch (M6)

With a default route in `routes`, all traffic of the machine goes through
the tunnel. Windows only, for now.

1. On the hub, say what its clients may reach. The lists of the hub decide
   for every packet that it forwards, by where it goes: `tuntap allow add
   0.0.0.0/0` lets everything of IPv4 pass, and a `deny add` wins over it.
   That takes in the network of the hub itself: its clients reach the
   other machines there (a router, a printer), as the hub. Deny that
   network on the hub when they should not (`tuntap deny add
   192.168.1.0/24`). A client never reaches another client of the hub
   through it, nor the hub's machine by its other addresses. The lists of
   the hub are asked of both ends of a packet it forwards: `deny add` of
   the address of a client cuts it off from the hub and from the
   internet, and `conns` shows what it sent as denied. The default and
   the allow list say what may be reached, and are not asked of the
   client itself: a hub whose default is "deny" forwards for its clients
   as before (S6-05, fixed). So the lists of a hub say two things, and
   `tuntap allow list` and `tuntap deny list` show both there: under the
   rules, what the clients may reach through the hub, and a table of the
   clients, each with "online" or "offline", whether it may use the hub
   and whether it may reach the hub itself. A client is online when it
   made a handshake in the last 3 minutes (with the tunnel over SSH:
   and its connection has not ended since); "may use the hub" says what
   the lists allow, also for a client that is away. `tuntap peer list`
   and the Lists tab of the window show the same. With `-json` the list
   commands print the rules alone. `tuntap peer remove` takes the client off
   the hub altogether. The hub keeps each client to 16 connections being
   made, 512 open connections and flows, and 128 pings at once, and it
   closes a connection of TCP that carries no data for 30 minutes and a
   flow of UDP after 2 minutes without a packet (S6-07, fixed).
2. On the client, the same. The lists are on every machine, and with the
   default "deny" and an empty allow list a client passes nothing, also in
   a full tunnel.
3. On the client, put `"0.0.0.0/0"` in `routes` (and `"::/0"` for IPv6,
   with an `address6` for the machine: a route of a family needs an
   address of that family), name the DNS servers in `dns`, then run
   `tuntap down` and `tuntap up`.

What happens then:

- **Routes.** The adapter has a route to everything, with metric 1. The hub
  stays outside the tunnel: its address is found before the routes are set,
  and it keeps the way it had without the tunnel.
- **DNS.** The adapter gets the servers of `dns`. With none there, a full
  tunnel takes 1.1.1.1, 8.8.8.8, 2606:4700:4700::1111 and
  2001:4860:4860::8888, those that the routes reach. Names are looked up
  through the tunnel.
- **The network lock.** Rules in the Windows Filtering Platform stop what
  would go around the tunnel. They permit loopback traffic, the tunnel,
  the UDP that `tuntap.exe` sends to the address and the port of the hub
  (its TCP there, and no UDP, with the tunnel over SSH; and nothing else
  of the program, and only as the account that put the lock on runs it),
  DHCP (a request to the broadcast, or to the servers
  of DHCPv6, and nowhere else) and the neighbour discovery of IPv6, and
  block everything else, IPv4 and IPv6: 52 rules with a tunnel, 44
  without. They stop what the programs of the machine send and take, at
  three places: where a connection is made, where the packets of a
  connection go by, and where Windows forwards a packet of another
  machine. So a connection that a program made before the lock went on
  is cut when the lock goes on. **WSL, Docker and virtual machines on a
  client are not supported yet.** While the lock is on, Windows forwards
  nothing for a virtual machine or a WSL behind this machine (the Default
  Switch of Hyper-V, WSL in NAT mode, Docker, the sharing of a
  connection), and one that is bridged goes by the network with its own
  address, around the tunnel: the lock has no rule at the link layer
  (S6-04; the owner accepted it in writing on 2026-12-11). The rules go
  on before the adapter is made (44 rules), and again with the tunnel
  before the routes, so that nothing goes around the tunnel while they
  are made, and nothing of Windows' own leaves the machine when the
  adapter appears. With the kill switch on, 23 of the rules have a twin
  that is in force from the first packet of Windows, until the firewall
  has loaded the rules that stay (S6-14). A lock that cannot go on
  fails `tuntap up`, and the adapter is not made; a change of the lock
  that is refused changes nothing: the rules that were on still are, and
  the command says it. A change of the rules is one change of the
  firewall, so a server that dies in it leaves the rules as they were
  before it. `tuntap status` shows `Full tunnel: on` and `Lock: on` as
  the firewall has them: the server asks the firewall every 2 s while
  the lock is on, puts the rules on again when they are gone, and says
  `lock_error: whether the network lock is on is not known: ...` when it
  cannot be read. `Lock: on, but: ...` is shown when the rules are on
  and not as asked.
- **Two addresses.** A machine can have an address of IPv4 and one of IPv6
  in the tunnel (`address6` or `address4` in `config.json`; for a peer,
  `tuntap peer add <public-key> 10.10.0.3,fd00::3`). Traffic of both
  families goes through the tunnel, to the DNS servers of `dns` of both.
- **The hub** sends what its lists let through to the internet, in its own
  name: a server on the internet sees the hub, not the client. A ping of
  IPv4 to the internet crosses a hub too: the hub sends it in its own
  name (the owner decided that on 2026-12-10). The internet is reached
  over IPv6 only where the hub has it. Where the hub has no way to the
  IPv6 internet, a client that sends there is answered "no route", and its
  programs take the address of IPv4 of a site at once. A ping of IPv6 does
  not cross a hub, and gets no answer.
- **The kill switch** says what happens when the tunnel goes down by
  itself: the server dies, or the adapter goes. (When only the hub is not
  reached, the tunnel stays up and nothing leaves the machine, whatever
  the switch says.)
  `tuntap kill-switch` says whether it is on; `tuntap kill-switch on` and
  `off` turn it and save it in `config.json` (`kill_switch`).

  | | off (the default) | on |
  |---|---|---|
  | the rules of the lock | go when the server ends | stay in the system |
  | tunnel down by itself | the machine uses the internet as before | nothing leaves the machine |
  | `tuntap down` | the lock goes off | the lock goes off, the same |
  | getting the network back | | `tuntap down`; with no server, `tuntap kill-switch off` |

  `tuntap kill-switch off` also works when the service does not run. With
  the switch on and the tunnel down by itself, the machine cannot be
  reached from another machine either. Turning the switch on while
  `config.json` says the tunnel should be down (after `tuntap down`) only
  saves the setting. `tuntap kill-switch on` and `off` write
  `config.json` first and the lock follows. When the lock cannot, the
  file is put back and the command says it. When the file cannot be put
  back either, `tuntap status` says so after `Lock: on, but:`, until the
  switch is set again.

**A wrong setting can cut a machine off from the network.** Develop on
virtual machines with snapshots, and with the kill switch off. On a
machine that is cut off, at its own keyboard: `tuntap kill-switch off`.

The window shows the DNS servers and the kill switch under "..." and
turns it with a button. The design is in `docs/design/M6-all-traffic.md`.

### CX programs

Put `.cx` files in `C:\Program Files\tuntap\cx\` (only administrators
can write there). Register, run and inspect instances from an
administrator shell:

    tuntap cx add -autostart -restart on-failure worker worker.cx --mode fast
    tuntap cx start worker
    tuntap cx list
    tuntap cx logs -lines 100 worker
    tuntap cx stop worker
    tuntap cx run once.cx

Each instance runs as a direct child process of `tuntap` without
a shell, with a clean environment and its own sandbox folder under
`%ProgramData%\tuntap\cx\<name>\`. On Windows the server places itself
in a server-wide `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` job before
launching any CX process, and creates each instance process suspended so
it is assigned to its own job object (with `KILL_ON_JOB_CLOSE`, its
commit memory limit, and `BELOW_NORMAL_PRIORITY_CLASS`) before its first
instruction runs; if job setup or assignment fails, the process is
terminated and `cx start` fails.

On Windows a CX process does not run as the service, which is `SYSTEM`
(S4-01, fixed on 2026-12-12). It runs as `LOCAL SERVICE` with a token
that the server makes for it: without privileges, restricted to a SID of
its instance, and of low integrity. It can read what every user of the
machine can read, which takes in its program, and it can write only in
the folder of its instance. It cannot read `config.json` or the private
key, cannot use the API, cannot change the program files, and cannot
open the server process or a process of another instance. In the Task
Manager `cx.exe` shows with the user `LOCAL SERVICE`.

The settings under `enable` are still what a program may do in CX, and
the account is what Windows lets the process do whatever the program
tries: `file` reads and writes the sandbox folder, `net` opens sockets,
and `osproc` runs commands with the rights of cx, which are now those of
that account and no longer those of the service. The account does not
take the network away.

To give a program a file, copy the file into the folder of its instance
or make it there: it gets the protection of the folder. A file that is
moved there keeps the protection it had, and the program may not be able
to read it. A program cannot read a file anywhere else that only
administrators or one user can read.

On macOS and Linux a CX process still has the account of the server;
its own account comes with the service of each. The design note is in
`docs/design/M4-cx-manager.md`.

**The examples.** The build puts a few programs in
`C:\Program Files\tuntap\cx\examples`, and `tuntap cx files` lists
them:

    tuntap cx run examples/hello.cx
    tuntap cx logs hello

**A program that uses the network.** A CX program opens sockets with the
library `net` of CX, when its instance has `net` in `-enable`. Its
process is a process of the machine as any other: what it sends to an
address of the tunnel goes through the tunnel, and the lists decide what
passes, as for every program. Two of the examples show it. On one
machine, with its own address in the tunnel:

    tuntap cx add -enable net echo-server examples/echo-server.cx 10.10.0.1 7007
    tuntap cx start echo-server

On another machine of the tunnel:

    tuntap cx run -enable net examples/echo-client.cx 10.10.0.1 7007
    tuntap cx logs echo-client

The log of the client says `got back: hello through the tunnel`, and the
run ends with the code 0. When the lists stop the way, it ends with the
code 4 after ten seconds, and `tuntap conns` on the machine that stopped
it shows the connection with `deny`. A program that listens needs no
rule of its own in Windows Firewall for what comes through the tunnel:
the rule `tuntap tunnel` lets in what the filter passed. For another
network of the machine it needs one, as every program does.

**A program that is told what happens to the tunnel.** With `-events`
an instance names what its program is told of, and the server writes a
line for each event on the standard input of the program. A CX program
reads a line with `os.InputLineRead`. The example prints what it reads:

    tuntap cx add -events tunnel,peers,conns watch examples/events.cx
    tuntap cx start watch
    tuntap cx logs watch

| Kind | The lines |
| --- | --- |
| `tunnel` | `event tunnel up`, `event tunnel down` |
| `peers` | `event peer online <address>`, `event peer offline <address>`, with the address of the peer in the tunnel |
| `conns` | `event conn open <verdict> <direction> <protocol> <source> <source port> <destination> <destination port>`, and the same with `close` |

The first lines after a start say how things are: the tunnel, and each
peer that is online. After that a line comes for each change, up to a
second after the fact. A connection is what `tuntap conns` shows: a
line names addresses and ports, and never what was in a packet. A port
is 0 where the protocol has none. The server does not wait for a
program: one that reads too slowly loses lines, and reads `event lost
<n>` where they are missing. A stop is the end of the input, which
`os.InputLineRead` gives as -1.

**A program that asks the server.** With `-control` an instance names
what its program may ask. None is the default, and then a program can
ask nothing. The program asks with a line of its output that begins with
`@tuntap `, and reads the answer as one line of its input. The example
asks what its arguments say, prints the answer, and ends with the code 0
when the answer is `ok`, and with 1 when it is not:

    tuntap cx run -control status examples/control.cx status
    tuntap cx logs control

    @tuntap status
    answer: ok state=up role=hub address=10.10.0.1 peers=1 online=1

| Word | What the program may ask |
| --- | --- |
| `status` | `status`, `peer list`, `allow list`, `deny list` |
| `lists` | `allow add <rule>`, `allow remove <rule>`, `deny add <rule>`, `deny remove <rule>` |
| `peers` | `peer add <public key> <address> [endpoint]`, `peer remove <public key>`: **on a hub only** |
| `tunnel` | `up`, `down` |

Each command does what the command of `tuntap` with the same words does,
and `config.json` is written as for it, with two things apart (from
2026-12-13, the fixes of the security review):

- **The `down` of a program is not the `down` of an administrator.** In
  a full tunnel with the kill switch on, the adapter goes down and the
  network lock **stays**: nothing leaves the machine until the tunnel is
  up again, as when the hub is away. The answer says so: `ok the tunnel
  is down, and the network lock stays, as the kill switch says: ...`.
  `config.json` still says that the tunnel is to be up, so after a start
  of the machine it is. Only `tuntap down` of an administrator leaves
  the tunnel and takes the lock off. Without the kill switch, or in a
  split tunnel, there is no lock to keep, and a program's `down` is as
  `tuntap down`.
- **A program changes the peers of a hub alone.** On a client, `peer
  add` and `peer remove` are `refused`, also with the word `peers`: the
  one peer of a client is its hub, and who changes it sends everything
  of the client somewhere else.

The answer is one of three:

| The answer begins with | What it says |
| --- | --- |
| `ok` | It is done. After it comes what was asked for: `state=… role=… address=… peers=<count> online=<count>` for `status`; the count and the rules for a list, as `ok 2 10.10.0.0/24 10.10.0.9/32`; the count and `<public key>,<address>,<online or offline>` of each peer for `peer list`. |
| `refused` | The instance may not ask this: its `control` has not the word, or it asks for the peers on a machine that is no hub. Nothing was done. Also when the program asks too fast. |
| `error` | It is no command of the table, or the command failed. The reason follows, as `tuntap` would say it, when the fault is in what was asked (a rule that is no address, a peer that is there already). For every other failure the answer is `error the server could not do it; the log of the server says why`: a program is not told the paths and the faults of the machine. |

Nothing else can be asked: not the kill switch, not `key`, not another
CX instance, not a file. A command is one line of at most 1024 bytes,
and an answer one of at most 4096; a list that is longer is cut after a
whole rule, and the count in front is that of all. A program may ask 20
times at once and 10 times a second after that. Its commands are done
one after another, and each is in the log of the server with what came
of it, as `cx guard: asked "deny add 10.10.0.9": ok`. The line of the
change itself names who asked: `deny add: asked by the CX program of the
instance "guard"`, where a command of an administrator has `asked
through the API`. A command that waits when its instance is stopped is
not done. A program that has `-events` too reads answers and events on
the same input: an event begins with `event`, and an answer never does.

A program with `lists`, `peers` or `tunnel` changes what the machine
lets through. The word is given by an administrator, for one instance,
and the program is still code from others: give the word as you would
give the command.

**A program of the hub, started from a client.** A machine can let its
peers start and stop a CX instance of its own: a hub its clients, and a
client its hub. Nobody may until the administrator of the machine says
so, for each instance. He says it for some peers, or for all:

    tuntap cx add -remote 10.10.0.2 worker worker.cx    open to one client, from the start
    tuntap cx open worker 10.10.0.3 10.10.0.4           open to more
    tuntap cx close worker 10.10.0.3                    not to this one any more
    tuntap cx open worker any                           open to every client
    tuntap cx close worker                              open to nobody

`cx list` says who an instance is open to. `any` is every peer of the
machine, also one that is added later. A change holds from the next
request on and is saved in `config.json`; the process is not touched. A
run of `cx run` is open to nobody.

On the other machine an administrator asks with the address of that
machine in the tunnel:

    tuntap cx remote 10.10.0.1 list
    tuntap cx remote 10.10.0.1 start worker
    tuntap cx remote 10.10.0.1 logs worker
    tuntap cx remote 10.10.0.1 restart worker
    tuntap cx remote 10.10.0.1 stop worker

    CX instances of 10.10.0.1 that are open to this machine: 1
    Name    State    Ended  Since
    worker  running         5s ago

What can be asked is these five. A peer sends no file and no argument:
it starts what the administrator of the other machine saved. Of an
instance it is told the name, the state, the times and the exit code,
and the last lines of its log (50, and up to 200 with `-lines`): not
the file, not the arguments, not the text of an error.

How it goes. The server of the machine that asks connects through the
tunnel to the server of the other, at the TCP port 51821
(`cx.remote_port` in `config.json` of the machine that listens, and
`-port` of `cx remote` for another one). A machine listens there only
on its addresses in the tunnel, and only while its tunnel is up and one
of its instances is open to somebody. Each request has a proof made
with the keys of the two machines, so it comes from the server of a
peer, and not from another program of that machine; the answer has one
too. The lists of the tunnel are over it as over all traffic: a client
on the deny list of the hub reaches nothing of the hub.

| What `cx remote` says | What it means |
| --- | --- |
| `<address> refused` | The other machine does not do this for this one: the instance is not open to it, or is not there, or the machine does not know this one as a peer. It does not say which. On that machine, `cx open <name> <address of this machine>`. |
| `<address> cannot be reached at the port 51821` | Nothing listens there: no instance of that machine is open to anybody, its tunnel is down, or its lists do not let this machine through. |
| `<address> says: ...` | The command was taken and failed, as a start of an instance that runs already. |
| `no peer of this machine has the address` | Only a peer can be asked: a client asks its hub, and a hub its clients. |
| `the tunnel is down` | Bring it up first: the request goes through it. |

Each request is in the log of the server of the machine that was asked,
with the address it came from and what came of it.

The other uses of CX with the tunnel are in
`docs/design/CX-and-the-tunnel.md`.

### The program of the tray

Double-click `tuntap.exe`. Windows asks once for the rights of an
administrator, and the sign of the tunnel is in the tray. A click on the
sign opens the window; a click on it again, Esc, or the focus that goes
to another program closes it. Right-click gives the menu of the tray,
with what the tunnel is and the one thing to do from there; "Quit
tuntap" ends the program. The service and the tunnel go on when it ends.

The window shows the sign of the tunnel, with what is to do ("Bring up",
"Take down", "Try again", "Start the service"), and the tabs Peers,
Lists, Traffic and Programs. Every form says under it the command of the
CLI that does what it does. Under the tabs is the command line (`Ctrl+K`),
with every command of the terminal: the same words, the same answers, as
the program runs the command in its own process. "..." has the rest: the
address and the key of this machine, `config.json` and the folder of the
CX programs, "Keep open as a window", "Start at sign-in" and "Quit".

What to know:

- `tuntap` runs as administrator, with everything in it. The page
  is in the program and loads nothing from anywhere else (a content
  security policy that names no other origin), and the program listens
  on no port: there is no address to open and nothing to reach from
  another program.
- Before the window changes anything, tuntap asks in a box of its own,
  "tuntap asks before a change", with the command that would run: Yes
  makes the change, No does not. For `cx start` and `cx restart` the box
  also says what the instance may do while it runs, without being asked
  again: what its program may ask tuntap to do, which events it is told,
  and which peers may start and stop it from their machine. The same is
  under the log of an instance in the tab Programs. What only shows something is not asked
  about, and the menu of the tray is not. A line that is no command is
  not asked about either (from 2026-12-12): nothing of it would be run,
  and the window says how the command is used. The page of the window runs
  below the administrator, and another program of the same user could
  ask through it; it cannot answer the box. So answer No to a change
  that you did not ask for. A yes in the first second is not taken, and
  the box comes again.
- "Start at sign-in" makes a task in the Task Scheduler of Windows,
  `\tuntap sign-in`, that starts `tuntap` with the highest rights of
  the user when the user signs in. It is a setting of the machine.
  `tuntap uninstall` takes it away, and so does `tuntap sign-in off`.
  It is made only when `tuntap.exe` is in `C:\Program Files\tuntap`: the task starts the
  program with the rights of an administrator without asking, and only
  administrators can change the files there.
- "Keep open as a window" makes the flyout a window that stays: it has
  a button in the taskbar, can be made taller (480 to 900), and does not
  close when the focus goes elsewhere. Its title bar has the way back to
  the tray.
- "Open the CX folder" starts Explorer with the rights of the desktop's
  user, never with those of the administrator (the fix of S5-05). Where
  there is no desktop shell whose token can be borrowed (a session over
  SSH, for example), the window says why and opens nothing.
- "Open config.json" opens the file in Notepad, with the rights of the
  program, because only an administrator can save it.
- When `config.json` has an error, the sign says what is wrong with the
  line, and has "Open config.json" and "Read it again". The service
  reads the file again then; when it is right, the lists, the peers and
  the CX programs are back, and "Bring up" brings the adapter up.
- The window needs the WebView2 Runtime of Microsoft Edge for all
  users. Windows 10 and Windows 11 have it. Without it `tuntap` says so
  before it opens anything; a copy for one user is not used.
- Started while it runs already, the second program only opens the
  window of the first. That is `tuntap` without a word, in a terminal.
- Under "..." are the DNS servers of the adapter and the kill switch,
  with a button to turn it on and off (M6).
- The log of the program is `%ProgramData%\tuntap-gui\tuntap-gui.log`.
  A message of an error that ends the program is shown in a window too.

The design, with what is in the bridge between the page and the service
and why, is in `docs/design/M5-desktop-gui.md`.

### Debugging in a console

    net stop tuntap
    "C:\Program Files\tuntap\tuntap.exe" run

The log then goes to the console and to the log file. The console says
when the server is ready and the CLI can connect. Only one server can
run: a second one does not get the local socket. The firewall rules are
made in the same way from a console, the one of a hub and the one of
the tunnel; that needs the administrator rights too.

## Proof of the offline build

In M0 and before every release (playbook, section 4):

1. Make a fresh clone on a machine with the network switched off.
2. Use an empty Go module cache: set `GOMODCACHE` to an empty folder.
3. Run the build. It must succeed.
4. Look in the module cache. It holds one small file at most, the
   version of the commit of the repository itself: Go writes it when it
   stamps the commit into the programs (`vcs.revision`). No module of
   another project may be there.

macOS and Linux, on a machine that still has network. `GOPROXY=off`
makes every download fail. An empty `GOCACHE` makes the build compile
everything from the repository:

    git clone <address of the repository> tuntap-proof
    cd tuntap-proof
    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off
    export GOMODCACHE=$(mktemp -d) GOCACHE=$(mktemp -d)
    go run ./tools/build -os windows -arch amd64
    go run ./tools/build

On macOS the network can be switched off for the build process alone,
with the sandbox of the system. Local commands still work:

    sandbox-exec -p '(version 1)(allow default)(deny network*)' \
        go run ./tools/build -os windows -arch amd64

### From the ZIP file, without Git

The ZIP file of the repository (on GitHub: "Code", then "Download
ZIP") builds as a clone does, with Go and nothing else. It has no
`.git` folder, so the programs carry no commit: `vcs.revision` and
`vcs.modified` are not in them. Everything else is the same. The folder
in the ZIP has the name of the repository and of the branch.

    unzip tuntap-main.zip
    cd tuntap-main
    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off
    export GOMODCACHE=$(mktemp -d) GOCACHE=$(mktemp -d)
    go run ./tools/build -os windows -arch amd64
    go run ./tools/check

A build from an empty cache writes about 300 MB into `GOCACHE`, and the
check about 1 GB.

2026-12-12: this was run on macOS (Intel) with Go 1.27.4, on the ZIP of
commit `07e3604` (made with `git archive`, as GitHub makes it: 2968
files, 18 MB, no `.git`).

- The builds had the network denied by the sandbox of macOS, and a
  `PATH` with the folder of Go alone (`go` and `gofmt`): no Git and no
  other tool. Each of windows/amd64, windows/arm64, windows/386,
  darwin/amd64, darwin/arm64, linux/amd64 and linux/arm64 was built
  from an empty build cache. The module cache held no file after any
  of them.
- The program for the machine itself ran: `tuntap version` printed
  `tuntap 0.0.0`.
- `go run ./tools/check` ended with "all checks passed": 21 packages
  with tests, none failed, and no file in the module cache. For it the
  sandbox let through only what stays on the machine, because some
  tests talk over the loopback address.

2026-12-13: run again on macOS with Go 1.27.5 (`go version` says
`go1.27.5 darwin/arm64`), after the `toolchain` line of `go.mod` was
changed to it, on the ZIP of commit `e838a2c` (made with `git archive`:
3558 files, 19 MB, no `.git`).

- The builds, as on 2026-12-12: the network denied by the sandbox
  (`curl` in it could not resolve a name), a `PATH` with the folder of
  Go alone, and each of the seven targets from an empty build cache.
  All seven were built, and the module cache held no file after.
- `go run ./tools/check` ended with "all checks passed": 22 packages
  with tests, none failed, and no file in the module cache. The sandbox
  let through only what stays on the machine.
- The first run of the check, on the ZIP of `888a8a4`, failed in one
  test, `TestOnlyUDPCrossesInFragments` of `internal/forward`. It was a
  fault of that test and not of the ZIP or of the new Go: outside the
  sandbox it failed too, 4 times in 120. The server of the test let a
  connection go, and the garbage collector closed it when it chose.
  `e838a2c` is the fix; after it, 0 of 400.
- Not run this time: the program for the machine itself.

Not run: a build on Windows itself from the ZIP. The CI runs
`tools/check` on Windows from a clone, and its builds on Ubuntu.

## Adding or changing a Go dependency

This needs internet, once, on a machine that has it (rules B2 and D1
to D3).

1. Add the module with the version, for example:

       go get golang.org/x/sys@v0.50.0

2. Update the lists and the copies:

       go mod tidy
       go mod vendor

3. Run `go run ./tools/check`.

4. Commit `go.mod`, `go.sum` and `vendor/` together. Read the change
   of `vendor/` like a change of our own code (rule D3).

The commit message must say, for every new module, why it is needed,
its licence, that it is cgo-free, and that it is still maintained
(rule D1).

What to know:

- `go mod vendor` copies only the packages that our code imports, in
  any build configuration, and the tools of `go.mod`. wireguard-go
  lists large modules in its `go.mod` (for example gVisor). They stay
  out of `vendor/` while we do not import them. The same holds for the
  modules that `golang.zx2c4.com/wireguard/windows` lists: only its
  package `tunnel/winipcfg` is vendored, with what that package needs.
- A module that no package imports is dropped by `go mod tidy` and
  `go mod vendor`. Files of another system count as importing: what a
  `*_windows.go` file imports stays in `go.mod` and in `vendor/` when
  the check runs on macOS. (Until M1 a file named `deps.go` with a
  `deps` build tag did this job. It is gone, because real code imports
  those packages now.)
- Check that binaries for each supported target report `CGO_ENABLED=0`
  with `go version -m`. Vendoring includes files for unsupported systems
  such as AIX and GNU Hurd, so finding a cgo file in `vendor/` alone does
  not mean that a supported target uses it.

- Do not copy code of Eddie or of another GPL project (rule D4).

The dependencies of M5, for the record (they come without a commit
message of their own, as D1 wants one):

- `github.com/wailsapp/wails/v3` v3.1.0 (MIT; maintained; it is the
  toolkit of the window, `internal/desktop`). It holds a web engine
  (WebView2 of Microsoft Edge) in the process and needs no cgo for
  that on Windows. For macOS and Linux its window needs cgo, or a
  backend that it calls experimental itself: that is why the GUI is for
  64-bit Windows only in M5, and why it does not come to the other two
  before the owner decides on cgo there (playbook, "Open for the
  boss").
- What Wails brings: `github.com/coder/websocket` v1.8.14 (ISC),
  `github.com/go-ole/go-ole` v1.3.0 (MIT),
  `github.com/ebitengine/purego` v0.11.1 (Apache-2.0; only for the
  systems where the GUI does not run yet),
  `github.com/godbus/dbus/v5` v5.2.2 (BSD-2-Clause) and
  `golang.org/x/term` v0.48.0 (BSD-3-Clause). None of them is imported
  by our code.
- `github.com/BurntSushi/toml` moved from v1.4.1-0.20240526193622 to
  v1.6.0 (MIT), because the `go.mod` of Wails requires it. We do not
  import it ourselves; it comes with the tools.
- `vendor/` grew from 12 MB (1272 files) to 23 MB (2252 files).

## Adding or changing a file from others

Binary files from others live only in `third_party/` (rule B5).

1. Download the package once, by hand, on a machine with internet.
   Use the official source.
2. Check the SHA-256 of the package against the value that the source
   publishes.

       shasum -a 256 <file>        macOS
       sha256sum <file>            Linux
       certutil -hashfile <file> SHA256    Windows

3. Put the file under `third_party/<name>/<version>/`, unchanged, with
   its licence text next to it.
4. List it in `third_party/MANIFEST.txt`.
5. Run `go run ./tools/build`. It stops if a hash does not match.

A line of `MANIFEST.txt` has five fields, separated by ` | `:

    path | version | origin | sha256 | licence

`path` is from the repository root and under `third_party/`. The
header of the file explains the rest. Every file under `third_party/`
must be listed, except `MANIFEST.txt` itself.

### Wintun

`third_party/wintun/0.14.1/` holds `wintun.dll` for `amd64`, `arm64`
and `x86`, and the licence text. It is the official ZIP of wintun.net,
unchanged (rule D5). Its SHA-256, as wintun.net publishes it, is in
`MANIFEST.txt`.

The licence of the prebuilt DLLs allows shipping them only next to
software that uses them through their API, unmodified, with the
licence text next to them. For a new version: download the new ZIP,
check its SHA-256 against wintun.net, add the files and their lines in
`MANIFEST.txt`, remove the old version, and change `wintunVersion` in
`tools/build/main.go`.

### CX

`third_party/cx/v0.9.0-alpha2/` holds `cx.exe` for Windows `amd64` and
`arm64` and its `LICENSE.txt`. The CX repository
(`https://github.com/skycoin/skycoin-cx`) dropped `make build-core`;
its core binary is built without cgo by `make build` (`netgo osusergo`).

To reproduce `cx.exe` from the `v0.9.0-alpha2` tag with Go 1.27.4 (the
same command `skycoin-cx`'s `Makefile` uses for `release-archives`):

    git clone --branch v0.9.0-alpha2 --depth 1 https://github.com/skycoin/skycoin-cx.git
    cd skycoin-cx
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOTOOLCHAIN=local \
      go build -trimpath -ldflags="-s -X main.VERSION=0.9.0-alpha2" \
      -tags="netgo osusergo" -o cx-amd64.exe ./t11-cx-command-cx
    GOOS=windows GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local \
      go build -trimpath -ldflags="-s -X main.VERSION=0.9.0-alpha2" \
      -tags="netgo osusergo" -o cx-arm64.exe ./t11-cx-command-cx

Both outputs are byte-identical to the official release archives and
match the SHA-256 hashes in `third_party/MANIFEST.txt`. CX publishes no
`windows/386` binary.

To run the real-CX tests (`internal/svc`) and CX-load benchmark
(`internal/engine`) on macOS or Linux, build `cx` for the host OS with
the same command (setting `GOOS` and `GOARCH` to the host) and pass its
path in `TUNTAP_CX`:

    TUNTAP_CX=/path/to/cx go test ./internal/svc ./internal/engine

## When something fails

**"Go 1.x is installed, but go.mod fixes 1.y"** (from `tools/build` or
`tools/check`). Install the Go version of the `toolchain` line in
`go.mod`.

**"go: go.mod requires go >= 1.27"** (from a go command that you gave
by hand). Your Go is older than the `go` line of `go.mod`. Install the
version of the `toolchain` line.

**"does not match MANIFEST.txt"**. A file in `third_party/` differs
from the one that was checked in. Restore it with
`git checkout -- <path>`. If the change is wanted, it is a new file
from others: follow the steps above and check its SHA-256 against its
source.

**"is in third_party/, but not in MANIFEST.txt"**. Every file in
`third_party/` must be listed.

**"go: inconsistent vendoring"**. `go.mod` changed and `vendor/` did
not follow. Run `go mod vendor`.

**"Access is denied. Only an administrator can control tuntap"** (from
`tuntap`). Start the command prompt with "Run as administrator".

**"The tuntap service is not running"** (from any command). Start it
with `net start tuntap`. When it is not installed, run `tuntap
install`.

**"the program files are not in Program Files"** (from `tuntap
install`). The programs must be in the folder `tuntap` in Program
Files. See "Running on Windows".

**"the state folder: ... is owned by ..."** or **"the state folder:
... does not have the protection that install gives the state
folder"** (from
`tuntap install`, or in the log when the service starts). The
folder was not made by `install`, or its protection was changed after
that. Another account could have put a `config.json` in it. Remove the
folder (or give it the protection of the server) and run `install`
again. See "What is where".

**"wintun.dll was not found"** (from `tuntap up`, or in the log).
`wintun.dll` must be next to `tuntap`. Copy it from the
build output.

**"the service did not come up: it stopped again with exit code 1,
before the server was ready"** (from `tuntap install`). The
server failed while it started, for example because the protection of
the state folder was changed after `install`. The Event Viewer
(Windows Logs, Application, source `tuntap`) has the reason. Windows
starts the service again after a while, and it fails again until that is
fixed.

**The service is "running" but there is no adapter.** Run `tuntap
status`: it shows the error of the last `up`. After a boot the server
tries for five minutes to make the adapter; while it does, `status`
says so. The log and the Event Viewer have the details.

**"cannot listen on the UDP port 51820: ..."** (from `tuntap up` on a
hub, or in `status` or the log after a boot). Another program has the
port. The server says so at once, and does not try again. Give the hub
another `port` in `config.json`, or end the other program and run
`tuntap up`. On Windows the bind of WireGuard does not fail on a
port that another socket has, so `tuntap` asks for the port of a hub
before WireGuard binds it, and exclusively. That is asked once, before
WireGuard binds: a socket that comes later is not stopped by it.
With the tunnel over SSH the message names the TCP port, and means the
same.

**"ssh: the peer ... is not reached: ... It is dialed again"** (in the
log of a client, with the tunnel over SSH). The hub does not answer at
its endpoint: it is down, its TCP port is not open on the way (a
router, a firewall), or the endpoint is wrong. The client goes on
dialing; the line is written once for a failure that repeats. "...
was connected, and the connection ended" is the same for a connection
that was there. When the hub is reached and does not have this client
as a peer, the reason is "the connection ended": the hub closes the
connection of a machine that is no peer of it and says nothing. The
same is seen when the two machines have builds of tuntap from before
and after 2026-12-13. When the hub is on WireGuard, nothing listens on
its TCP port, and the reason is a timeout or a refused connection.

**"... the machine there showed a host key that is not the peer's: it
does not have the private key of the peer, so it is not the peer"** (in
the log of a client, as the reason of the line above). Something
answered at the endpoint of the hub that is not the hub: the endpoint
names another machine, or a machine on the way answers in its place.
The client sent it nothing of the tunnel, and dials again. Check the
endpoint and the public key of the hub in `config.json`.

**"ssh: connections of machines that are no peers of this machine were
closed: ..."** (in the log of a hub, with the tunnel over SSH; once a
minute at most). Something that is not a client of this hub asked its
TCP port: a scanner of the internet, or a client that the hub does not
have as a peer (`tuntap peer list`). It got nothing, not one byte.

**"ssh: handshakes with the hint of the peer ... from ... failed: ...
After 10 in a minute, one more is closed at once"** (in the log of a
hub, with the tunnel over SSH; once a minute at most for a peer and a
network). A machine began a connection as that client does and did not
end it: it has no key of the client. One such line now and then is a
client on a bad line. Many, minute after minute, is a machine that
sends again what it recorded of the client; it gets nothing by it. While
it goes on, the real client is not let in from the same network either,
until the minute is over.

**"the MTU ... is above 1984"** (from `tuntap up`). On Windows the
transport carries IP packets of at most 1984 bytes. Give the adapter a
smaller `mtu`.

**"asking the adapter for its MTU: ..."** (from `tuntap up`). The
adapter is there but does not say its MTU, so nothing says whether its
packets fit what the transport carries. `tuntap down` and `up` make
the adapter again.

**"the transport stopped by itself"** (in `status`, and in the log).
The transport could not read the adapter any more and closed it: the
adapter was removed by hand, or its driver went away. The server brings
the adapter up again on its own when it was up for a minute or more;
before that, `tuntap up` does it. The setting in `config.json`
stays "up".

**"context canceled"** (from `tuntap up`). Another `up` or a `down`
ended this one: an `up` that runs ends when a newer one comes, so that
nobody waits for the minutes of a boot. When the newer one was an `up`,
it brings the adapter up, which is what both asked for: ask `status`.

**"Handshake: (none)"** for a peer that should be connected, or
`Received: 0 B`. No packet of that machine comes through. See "Two
machines": a wrong key, the firewall rule of the hub, or a wrong
endpoint. When the hub is on a machine in a cloud, the port of the hub
must be open in the firewall of the cloud too, and a ping to the
machine's public address says nothing about UDP.

**"Request timed out." from a ping through the tunnel, or a connection
through the tunnel that gets no answer**, while `status` shows a
handshake on both machines. Two things drop a packet without a word:
the lists of the filter and Windows Firewall. `tuntap conns` on the
machine that sends says which. An entry with `deny`: the filter drops
the address, since it is in the deny list, or in neither list while the
default is "deny". `tuntap status` shows the lists, and
`tuntap allow add <rule>` lets the address pass (step 7 of "Two
machines"). An entry with `allow` and no answer: the packet went
through the tunnel, and Windows Firewall did not let it come in. The
rule of the tunnel could not be made, and `status` shows a warning
(next entry); or a block rule stops it; or the rule `tuntap tunnel` is
off, which lasts until the next `up`. To see what the firewall drops,
switch its log on (`Set-NetFirewallProfile -LogBlocked True`): it is
`C:\Windows\System32\LogFiles\Firewall\pfirewall.log`, and a dropped
packet of the tunnel has an address of the tunnel in it.

**"config.json: invalid config: it is written in UTF-16 or in UTF-32
..."** (from `tuntap up` or `down`, or in `status`). An editor or a
redirection of Windows PowerShell saved the file in UTF-16. Save it as
UTF-8. A byte order mark in front of the file is passed over.

**"Warning: the firewall rule for the UDP port ... could not be made"**
(or "for the TCP port ...", with the tunnel over SSH; from `tuntap
status`). The hub is up, but its port is not open in
Windows Firewall, so no client reaches it. The Windows Firewall service
(`MpsSvc`) must run, and the server needs administrator rights for the
rule. `tuntap down` and `up` try again.

**"Warning: the firewall rule for the tunnel adapter "tuntap" could not
be made"** (from `tuntap status`). The adapter is up, but Windows
Firewall lets nothing come in on it: nothing reaches this machine
through the tunnel, whatever the lists say. As below, the Windows
Firewall service must run. `tuntap down` and `up` try again.

**"the firewall rule of the tunnel could not be taken away"** (from
`tuntap down`, or from the server when it stopped: the adapter is down,
or goes on being down). A rule named `tuntap tunnel` is still in Windows
Firewall. It matches no interface while the adapter is away, and the
next `up` takes every rule with its name away and makes the rule anew.
As above, the Windows Firewall service must run. `tuntap status` shows
a warning when a start of the server could not take it away.

**"Warning: the firewall rule of a hub could not be taken away"** (from
`tuntap status`, on a machine that is a client now). A rule of the
time when the machine was a hub is still in Windows Firewall: its old
port is open, and nothing of tuntap listens on it. As above, the
Windows Firewall service must run. `tuntap down` and `up` try again,
and so does the next start of the server.

**"reading the private key: ..."** (from `tuntap up`, or in
`status`). `private.key` cannot be read as a key. The server does not
replace it, and does not try again: an administrator has to decide. See
"private.key".

**"the public key of this machine"** (from `tuntap up`, or from
`peer add`). A peer must be another machine, with a key of its own.

**"there is a peer with the public key ... already"**, **"there is a
peer at the address ... already"** or **"a client has one peer"** (from
`peer add`). Take that peer away first with `peer remove`.

**'it is neither an address nor a network, like "10.10.0.1" or
"10.10.0.0/24"'**, **"10.10.0.9/24 has bits after the network; write it
as 10.10.0.0/24"**, **"::ffff:10.10.0.1 is an IPv6 form of an IPv4
address; write it as 10.10.0.1"** or **"... has a zone, which an
address of the tunnel cannot have"** (from `allow add`, `deny add`,
`allow remove` and `deny remove`). The rule is written as the message
says it must be: an address alone, `10.10.0.9`, or its network,
`10.10.0.0/24`, and an address of IPv4 not in the form of IPv6.
Nothing was changed.

**"the allow list has the rule ... already"** (from `allow add`). The
list has it. `tuntap allow list` shows the rules of the list; take
one away with `allow remove`.

**"the deny list has no rule ..."** (from `deny remove`). The list has
no such rule. `tuntap deny list` shows the rules it has, in the
form that `remove` takes.

**'config.json: invalid config: "filter": "default" is "block", and it
is "deny" or "allow"'**, **'config.json: invalid config: "10.10.0.9/24":
10.10.0.9/24 has bits after the network; write it as 10.10.0.0/24'**
or **'config.json: invalid config: the allow list has the rule
10.10.0.0/24 twice'** (from `tuntap up`, or in `status`). The lists
in `config.json` cannot be read. The adapter does not come up, so
nothing passes. Correct the file as the message says.

**"config.json: invalid config: it has version 3, and this program reads
versions 1 to 2"** (from `tuntap up`, or in `status`). The file was
written by a program that is newer than this one. Put back a file this
program reads: a file of version 1 or 2.
