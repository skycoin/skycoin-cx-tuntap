# Building tuntap

The repository builds offline and downloads nothing. Everything the
build needs is in the repository, except the Go toolchain. The rules
are in `tuntap-playbook.txt`, section 2 (B1 to B7) and section 4.

## What must be installed

- **Go**, in exactly the version of the `toolchain` line in `go.mod`.
  `go version` must print it. `tools/build` and `tools/check` stop with
  an error for any other version. The build never downloads another Go
  version.
- **Git**, to clone the repository.

Nothing else. There is no make and no shell script. The Go
dependencies are in `vendor/`. The files from others are in
`third_party/`. Server, CLI and GUI have no cgo, so no C compiler is
needed.

Set the build environment below before running `go run ./tools/build`
or `go run ./tools/check`. The outer `go run` starts before either
tool can set its own environment.

## Build

From the root of the repository:

    go run ./tools/build

This builds `tuntap-server`, `tuntap-cli` and `tuntap-gui` for the
machine it runs on, into `out/<os>_<arch>/`.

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
For Windows the programs end with `.exe`, and `wintun.dll` and its
`LICENSE.txt` are copied next to them.

The build script does five things, in this order:

1. It stops if the installed Go is not the version of `go.mod`.
2. It sets the build environment (next section) for everything it
   starts.
3. It checks every file in `third_party/` against
   `third_party/MANIFEST.txt`: every listed file must be there with its
   SHA-256, and nothing else may be in the folder. It stops if one byte
   of a file differs.
4. It builds the three programs with `-trimpath`, so that no path of
   the build machine is in them.
5. For Windows it copies `wintun.dll` for the target's architecture
   and its licence next to the programs, and checks their SHA-256 hashes.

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
4. `go tool staticcheck ./...`. staticcheck is a tool in `go.mod` and
   comes from `vendor/`.
5. `staticcheck ./...` with `GOOS` set, as in step 3. `go tool` cannot
   be used for this: with `GOOS` set it builds staticcheck for that
   system, where it cannot run. `tools/check` builds it once for this
   system instead, out of `vendor/`.
6. `go test ./...`. The tests of the system that runs the check: a
   Windows-only test runs only on Windows.

Run it before every commit to the main branch (rule C6).

Three checks need more than the offline build and are not part of it:

    go test -race ./...

The race detector needs cgo, and a C compiler except on macOS. Run it
as a test only. The shipped programs stay cgo-free.

    go test -fuzz=<name> -fuzztime=10m ./internal/filter

Fuzzing of the packet parser, from M3 on.

    govulncheck ./...

Needs the online vulnerability database. Run it on a machine with
internet before each security review (`S<n>`). It looks only at the
files of the system it runs on, so run it once with `GOOS` set for
every other target system, as in step 3 of the check:

    GOOS=windows govulncheck ./...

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
  Two of them run by hand on Windows, with administrator rights and
  `TUNTAP_SERVICE_TEST=1`: `TestInstallAndUninstall` in `internal/svc`
  and `TestAddressOfAnotherAdapter` in `internal/netcfg`. The comment
  of each test says what it needs.
- `Build`: `go run ./tools/build`, one job for each of the seven
  targets.

`actions/setup-go` puts the Go version of `go.mod` on each runner.
Both jobs download nothing there either (rule B4). The `Build` jobs
run on Ubuntu.

## What a built program says about itself

    go version -m out/windows_amd64/tuntap-server.exe

lists the build settings: `CGO_ENABLED=0`, `GOOS`, `GOARCH` and
`-trimpath=true`. When the repository is a git clone, it also shows
`vcs.revision` (the commit) and `vcs.modified` (`false` when the
working tree was clean).

## Running on Windows

M1 brings the Windows service, the adapter and the CLI. macOS (M7) and
Linux (M9) do not run yet; the programs say so.

### Install

1. Build for Windows (see "Build"). The folder `out/windows_amd64/`
   holds `tuntap-server.exe`, `tuntap-cli.exe`, `tuntap-gui.exe`,
   `wintun.dll` and `LICENSE.txt`.
2. Copy that folder to `C:\Program Files\tuntap`. It must be this one
   folder: only administrators can change what is in Program Files,
   and the service runs as SYSTEM. `install` refuses every other
   folder. It also gives the folder a protection of its own: SYSTEM
   and Administrators can change the files, normal users can only read
   and run them.
3. Open a command prompt with "Run as administrator" and run:

       "C:\Program Files\tuntap\tuntap-server.exe" install

   This makes the state folder `%ProgramData%\tuntap` with a
   `config.json` of default values, registers the service `tuntap`,
   and starts it. The service starts by itself after a reboot, and
   Windows starts it again when it ends with an error. It makes the
   adapter `tuntap`.

   Windows counts the service as running only once the server has its
   state folder, its log and its local socket: `install` returns then.
   The adapter comes after that, and can take minutes after a boot.
   When the server fails before it is ready, `install` says so instead
   of reporting success. The reason is in the Event Viewer.

Check it:

    Get-Service tuntap
    Get-NetAdapter tuntap
    & "C:\Program Files\tuntap\tuntap-cli.exe" status

### The commands

    tuntap-server run         in a console, for debugging; Ctrl+C stops it
    tuntap-server service     what Windows starts; not for by hand
    tuntap-server install
    tuntap-server uninstall   stops and removes the service; the adapter goes with it
    tuntap-server version

    tuntap-cli status [-json]
    tuntap-cli up             makes the adapter and saves that it should be up
    tuntap-cli down           removes the adapter and saves that it should be down
    tuntap-cli version

Both programs need administrator rights. A normal user gets "Access is
denied" from the CLI: the local socket is a named pipe that only SYSTEM
and Administrators can open.

`uninstall` keeps the program files and the state folder. Delete them
by hand to remove everything.

### What is where

    C:\Program Files\tuntap\                    the programs and wintun.dll
    %ProgramData%\tuntap\config.json            the configuration
    %ProgramData%\tuntap\tuntap.log             the log: two files of 1 MiB at most
    \\.\pipe\ProtectedPrefix\Administrators\tuntap    the local socket
    Event Viewer, Windows Logs, Application     when the service did not start or ended with an error

Only SYSTEM and Administrators can read the state folder. At every start
the server checks that the folder is the one `install` made: owned by
SYSTEM or Administrators, with the access list that `install` gives it.
A folder that another account made, or that does not have this
protection, makes it refuse to start: another account could have put a
`config.json` in it, and the server would apply those routes as SYSTEM.
An administrator must remove such a folder (or give it the protection of
the server) and run `install` again. Do not make the folder by hand:
`install` makes it.

### config.json

    {
      "version": 1,
      "address": "10.10.0.2",
      "routes": [
        "10.10.0.0/24"
      ],
      "mtu": 1420,
      "up": true
    }

address
  The address of this machine in the tunnel. Every machine needs
  another one.
routes
  The networks whose traffic goes into the tunnel. A default route
  (`0.0.0.0/0` or `::/0`) is refused until full-tunnel mode exists
  (M6).
mtu
  From 576 to 65535.
up
  Whether the adapter should be up. `tuntap-cli up` and `tuntap-cli
  down` set it. The server brings the adapter up at every start when
  it is true.

The address plan is a starting point: the proposal and the playbook do
not give one.

To change the address or the routes, edit the file in an editor that
runs as administrator. The server reads the file at every `up`, so
`tuntap-cli down` and `tuntap-cli up` apply the change, and nothing
that you edited is lost when the server saves the `up` setting. An `up`
while the adapter is up already leaves the adapter as it is: `status`
shows the address, the routes and the MTU that the adapter has, and the
log says that the file changed. If the file cannot be read at startup,
the adapter stays down. If it becomes invalid while the adapter is
running, `up` reports the error and leaves the adapter running with its
applied settings. `tuntap-cli status` reports the error in both cases.

If Windows reports an address conflict, choose a different address in
`config.json`. The server leaves the other adapter's address in place.

### Debugging in a console

    net stop tuntap
    "C:\Program Files\tuntap\tuntap-server.exe" run

The log then goes to the console and to the log file. The console says
when the server is ready and the CLI can connect. Only one server can
run: a second one does not get the local socket.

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
`tuntap-cli`). Start the command prompt with "Run as administrator".

**"The tuntap service is not running"** (from `tuntap-cli`). Start it
with `net start tuntap`. When it is not installed, run `tuntap-server
install`.

**"the program files are not in Program Files"** (from `tuntap-server
install`). The programs must be in the folder `tuntap` in Program
Files. See "Running on Windows".

**"the state folder: ... is owned by ..."** or **"the state folder:
... does not have the protection that install gives the state
folder"** (from
`tuntap-server install`, or in the log when the service starts). The
folder was not made by `install`, or its protection was changed after
that. Another account could have put a `config.json` in it. Remove the
folder (or give it the protection of the server) and run `install`
again. See "What is where".

**"wintun.dll was not found"** (from `tuntap-cli up`, or in the log).
`wintun.dll` must be next to `tuntap-server.exe`. Copy it from the
build output.

**"the service did not come up: it stopped again with exit code 1,
before the server was ready"** (from `tuntap-server install`). The
server failed while it started, for example because the protection of
the state folder was changed after `install`. The Event Viewer
(Windows Logs, Application, source `tuntap`) has the reason. Windows
starts the service again after a while, and it fails again until that is
fixed.

**The service is "running" but there is no adapter.** Run `tuntap-cli
status`: it shows the error of the last `up`. After a boot the server
tries for five minutes to make the adapter; while it does, `status`
says so. The log and the Event Viewer have the details.
