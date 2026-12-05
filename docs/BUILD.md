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
`LICENSE.txt` are copied next to them. M0's version stubs do not use
Wintun, so its build output is for local verification only.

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

runs these four, in this order, and stops at the first that fails:

1. `gofmt -l` on our Go files. It must print nothing. `vendor/`,
   `out/`, `testdata/` and `third_party/` are not ours and are not
   checked.
2. `go vet ./...`
3. `go tool staticcheck ./...`. staticcheck is a tool in `go.mod` and
   comes from `vendor/`.
4. `go test ./...`

Run it before every commit to the main branch (rule C6).

Three checks need more than the offline build and are not part of it:

    go test -race ./...

The race detector needs cgo, and a C compiler except on macOS. Run it
as a test only. The shipped programs stay cgo-free.

    go test -fuzz=<name> -fuzztime=10m ./internal/filter

Fuzzing of the packet parser, from M3 on.

    govulncheck ./...

Needs the online vulnerability database. Run it on a machine with
internet before each security review (`S<n>`). govulncheck must be
built with the Go version of `go.mod`: one built with an older Go
cannot read this module and stops with "package requires newer Go
version". Build it with that Go, in a shell without the build
environment, because this step downloads:

    go install golang.org/x/vuln/cmd/govulncheck@latest

## Continuous integration

GitHub Actions runs both commands for every pull request and for
every push to the main branch. The workflow is
`.github/workflows/ci.yml`.

- `Check`: `go run ./tools/check`.
- `Build`: `go run ./tools/build`, one job for each of the seven
  targets.

Both jobs run on Ubuntu. `actions/setup-go` puts the Go version of
`go.mod` on the runner. `tools/check` and `tools/build` download
nothing there either (rule B4).

## What a built program says about itself

    go version -m out/windows_amd64/tuntap-server.exe

lists the build settings: `CGO_ENABLED=0`, `GOOS`, `GOARCH` and
`-trimpath=true`. When the repository is a git clone, it also shows
`vcs.revision` (the commit) and `vcs.modified` (`false` when the
working tree was clean).

## Proof of the offline build

In M0 and before every release (playbook, section 4):

1. Make a fresh clone on a machine with the network switched off.
2. Use an empty Go module cache: set `GOMODCACHE` to an empty folder.
3. Run the build. It must succeed.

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
  out of `vendor/` while we do not import them.
- A module that no package imports is dropped by `go mod tidy` and
  `go mod vendor`. `deps.go` pins wireguard-go and `golang.org/x/sys`
  until M1 imports them. Remove a line from it when real code imports
  that package.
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
