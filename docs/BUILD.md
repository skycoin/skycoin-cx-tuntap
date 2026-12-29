# Building tuntap

The repository builds offline and downloads nothing. Everything the
build needs is in the repository, except the Go toolchain. The rules
are in `tuntap-playbook.txt`, section 2 (B1 to B7) and section 4.

This file is also the manual of the program, from "Running on Windows"
on. For a first walk on one machine, read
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

Nothing else, and no internet connection; the app of Android needs two
things more (below). There is no make and no shell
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
The licence of tuntap is copied next to the programs as `LICENSE.txt`, and
`LICENSES-OTHERS.txt` with it: the licences of all code from others that is in the
programs and in cx. That file is written by hand. When something new comes into
the programs, or a new cx, a test says what is missing in it.
For Windows the programs end with `.exe`, and `wintun.dll` and its
`LICENSE-wintun.txt` are copied next to them. For Windows `amd64` and `arm64`,
and for macOS `amd64` and `arm64`, the cx program (`cx.exe` on Windows,
`cx` on macOS) and its `LICENSE-cx.txt` are copied next to them too,
and the example programs of CX from `examples/cx` go into `cx/examples`
on Windows and into `cx-files/examples` on macOS: on macOS the program
has the name `cx`, and a folder cannot have the name of a file.

`tuntap` is built in three ways. For `windows/amd64` and
`windows/arm64` it is the program of the tray, with no console
(`-H=windowsgui`), and with the build tag `production`, which takes the
developer tools and the context menu out of its web engine. A command
finds the console of the program that started it (M6, "The commands").
For `darwin/amd64` and `darwin/arm64` it is the program of the tray too,
as a console program, for it is started from a terminal with `sudo`
(M7, "Running on macOS"): with the tags `production` and `purego`, the
second for the backend of Wails that needs no cgo. For every other
target it is a console program that has every command and no window in
it. On Linux, `amd64` and `arm64`, the window is a program of its own,
`tuntap-window`, built with the same two tags, and `tuntap` starts it
("The window on Linux"). For `windows/386` there is none, and `tuntap`
says so.

The build script does eight things, in this order:

1. It stops if the installed Go is not the version of `go.mod`.
2. It sets the build environment (next section) for everything it
   starts.
3. It checks every file in `third_party/` against
   `third_party/MANIFEST.txt`: every listed file must be there with its
   SHA-256, and nothing else may be in the folder. It stops if one byte
   of a file differs.
4. For Windows, `amd64` and `arm64`, it checks that the two resource
   files of `tuntap` are the ones this tool makes (next subsection).
5. It builds `tuntap`, and for Linux `tuntap-window` too, with
   `-trimpath`, so that no path of the build machine is in them.
6. For Windows it copies `wintun.dll` for the target's architecture
   and its licence next to the programs, and checks their SHA-256 hashes.
7. For Windows, macOS and Linux, `amd64` and `arm64`, it copies the cx
   program and its licence (`LICENSE-cx.txt`) next to the programs, and
   checks their SHA-256 hashes. On macOS and Linux the program gets the
   rights of a program, 0755. `windows/386` has no `cx.exe`.
8. For the same targets it copies the `.cx` files of `examples/cx` into
   `cx/examples` (Windows) or `cx-files/examples` (elsewhere) under the
   output folder. They are ours, so `MANIFEST.txt` does not list them;
   a test holds them equal to the programs that the tests run.

### The resource files of tuntap

Windows reads two things from `tuntap.exe` before it runs anything.
The manifest makes it ask for the rights of an administrator when the
program starts, and draw the window as sharp as the screen is. The icon
is the sign of an adapter that is up. Both are in two object files next
to the program:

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

### The app of Android

    go run ./tools/build -os android -sdk <Android SDK> -jdk <JDK>

This makes `out/android_arm64/tuntap.apk`, for Android 10 or newer on
ARM64. Besides Go it needs two things that cannot be in the repository. They
are installed once, and the build itself downloads nothing:

- **The Android SDK**, with the build-tools `36.0.0` and the platform
  `android-36`. Its folder can be in `ANDROID_HOME` instead of `-sdk`.
- **A JDK**, 17 or newer, and **25 for a release**: another one numbers the
  hidden methods of the classes in another way, so the APK has other bytes. The
  one in Android Studio will do when it is a 25 (on macOS
  `Android Studio.app/Contents/jbr/Contents/Home`). Its folder can be in
  `JAVA_HOME` instead of `-jdk`.

There is no Gradle, no NDK and no library from outside.

| Flag     | Meaning                                                        |
|----------|----------------------------------------------------------------|
| `-key`   | The keystore that signs the APK. Its password is taken from `TUNTAP_KEY_PASSWORD`. Without the flag, a key for tests is made in `out/android_arm64/`. |
| `-debug` | An app that `adb shell run-as com.skycoin.tuntap` can look into. |
| `-unsigned` | Makes `out/android_arm64/tuntap-unsigned.apk` and stops: the APK that is signed later. It wants JDK 25. |
| `-sign`  | Signs that APK with the key of `-key`, into `out/android_arm64/tuntap.apk`, and builds nothing. |
| `-cx`    | A `cx` that was built outside the repository. It must have the SHA-256 that `MANIFEST.txt` has for Android. The programs in `third_party/` may be missing then, for every system; the licence of CX may not, and what is there is checked as always. |

One commit gives the same `tuntap-unsigned.apk` byte for byte, in any folder and on
any system, with the same Go, JDK and build-tools. So the program of the app has
no stamp of Git and no build ID in it. A signature adds one block to the APK, of
the versions 2 and 3, and changes nothing else in it; the build checks that.

Android updates an installed app only with one that has the same key. The
key of a release stays out of the repository. Who has it builds with

    TUNTAP_KEY_PASSWORD=$(cat tuntap-android-release.password) \
      go run ./tools/build -os android -key tuntap-android-release.keystore

`.gitignore` names both files, for they may lie in the folder of the project.

The APK has two programs, under the names of libraries, for Android unpacks
nothing else: tuntap (`libtuntap.so`) and cx (`libcx.so`, from
`third_party/`). The CX programs that it brings are named in
`mobile/programs.go`.

A CX program has the account of the app there, for Android gives no other.
So it gets no system library: an instance with `enable` is not started. And
its process runs behind a filter of the kernel, without sockets, without
other processes, and without writing files. It may still read the files of
the app (`docs/design/M8-android.md`, section 3).

The tests that need Android (`mobile/*_android_test.go`) run on a phone or an
emulator, from a shell:

    GOOS=android GOARCH=arm64 CGO_ENABLED=0 go test -c -o out/mobile.test ./mobile
    adb push out/mobile.test /data/local/tmp/
    adb shell 'cd /data/local/tmp && TMPDIR=/data/local/tmp ./mobile.test -test.v'

`TestRunWithABrokenConfig` makes sockets in a folder, which Android lets no
shell do: it runs in the account of an app of `-debug` (`run-as`).

The screens are a page in a web view: the page of the window of the desktop
(`internal/desktop/assets`), and what a phone needs besides
(`android/page`). The build copies the files as they are. The page needs the
"Android System WebView" in version 89 or newer. That is a part of Android
which the store updates; on an older one the app says so.

To install the app from a computer:

    adb install -r out/android_arm64/tuntap.apk

With `-debug`, the page can be looked into from Chrome on a computer
(`chrome://inspect`).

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
`vendor/` and not from ours, and says nothing.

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
2. `go list -deps ./cmd/tuntap` for each of the seven targets,
   `./cmd/tuntap-window` for Linux, and `./cmd/tuntap-android` for
   `android/arm64`. It must name no package with `wireguard` in its
   path, and none of `crypto/ssh`: tuntap has nothing to do with either.
   And `./cmd/tuntap` on Linux must name none of `wailsapp`: the service
   runs as root, and has no window in it.
3. `go vet ./...`
4. `go vet ./...` again with `GOOS` set for every other target system
   (`GOOS=windows GOARCH=amd64`, and so on). Go compiles a file named
   `*_windows.go` only for Windows, so without this step nothing would
   check that code on macOS or Linux. Most of the code for a system is
   in such files (rule C1).
5. `go vet` on the package of the GUI and on the program that has it,
   as `tools/build` builds them: for `windows/amd64` with the tag
   `production`, for `darwin/amd64` with `production,purego`, and for
   `linux/amd64` with the same two, on `cmd/tuntap-window`. The
   file that says what a production build is has that tag, and nothing
   else compiles it. And once for `windows/386`, where `tuntap` is built
   without the window. And for `android/arm64`, on the packages of the
   program in the app.
6. `go tool staticcheck ./...`. staticcheck is a tool in `go.mod` and
   comes from `vendor/`.
7. `staticcheck ./...` with `GOOS` set, as in step 4. `go tool` cannot
   be used for this: with `GOOS` set it builds staticcheck for that
   system, where it cannot run. `tools/check` builds it once for this
   system instead, out of `vendor/`. Once more for macOS and for Linux
   with the tags `production,purego`, for the code of the window, and
   once for Android, on the packages of step 5.
8. `go test ./...`. The tests of the system that runs the check: a
   Windows-only test runs only on Windows, and one of macOS only on
   macOS. The tests need no rights: what only root or an administrator
   can do is stood in for. The few that do it for real skip themselves
   (below).
9. On macOS: `go test ./...` with the tags `production,purego`, and
   the tests of the window with `purego` alone, as a developer builds it.
   On Linux: the tests of the window with the tags `production,purego`.

Some code was taken over from others and is kept as it was written
("Code from others in internal/", below). vet and staticcheck complain
of fifteen places in it. `tools/check/taken.go` has these complaints,
word for word and by the line, and the check passes over them and over
nothing else.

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

On macOS, the tests that need root:

    TUNTAP_SERVICE_TEST=1 sudo -E env PATH="$PATH" go test -p 1 -run AsRoot -v ./...

They bring a utun up and down with the tools of the system, put the
capture and the network lock on for some seconds, make the account of
the CX processes, and hand a stand-in of the service to launchd. Run
them at the Mac: while the capture is on the machine is cut off from
the network. On a machine with the service of tuntap installed they
skip, where they would take it out. "Tests that need root on macOS"
says what each does.

    govulncheck ./...

Needs the online vulnerability database. Run it on a machine with
internet, at the end of each milestone and before a release. It looks
only at the files of the system it runs on, so run it once with `GOOS`
set for every other target system, as in step 3 of the check:

    GOOS=windows govulncheck ./...

It does not see the code that was taken over into `internal/`: that is
compared by hand ("Code from others in `internal/`").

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
`.github/workflows/ci.yml`. The installers and the release are made by another
one, for a tag alone ("Making a release").

- `Check`: `go run ./tools/check`. It runs on Ubuntu, on Windows and
  on macOS. The Windows job is the only one that runs the Windows-only
  tests: the named pipe, the protection of the state folder and the
  security descriptors. The macOS job is the only one that runs the
  tests of macOS: the utun, the routes, the rules of pf as `pfctl -n`
  reads them, launchd asked about a service that is not there, and
  what the directory service says. Tests that need root are skipped on
  every runner.
  Four of them run by hand on Windows, with administrator rights and
  `TUNTAP_SERVICE_TEST=1`: `TestInstallAndUninstall` and
  `TestTunnelFirewallRule` in `internal/svc`, and
  `TestAddressOfAnotherAdapter` in `internal/netcfg`. The comment
  of each test says what it needs. `TestTunnelFirewallRule` makes the
  adapter `tuntap` and takes it away again: run it while the service
  is not up. Two more are opt-in, and need the desktop (M5):
  `TestTheFolderOfTheGUIIsPrivate` in `internal/svc`
  (`TUNTAP_SERVICE_TEST=1`: it makes the folder `%ProgramData%\tuntap-gui`)
   and
  `TestAProgramStartedAsTheDesktopUserHasNoAdministratorRights`
  (`TUNTAP_DESKTOP_TEST=1`: it starts a program as the user of the
  desktop, from a console that runs as administrator).
- `Build`: `go run ./tools/build`, one job for each of the seven
  targets.

`actions/setup-go` puts the Go version of `go.mod` on each runner. The
tools download nothing there either (rule B4). The macOS runner has Apple
Silicon: the tests of the Intel build run by hand there, if there is an
Intel Mac.

## The archives and the installers

    go run ./tools/build -os linux -arch amd64
    go run ./tools/package -os linux -arch amd64

The second takes the folder that the first made, and puts a ZIP of it and the
installer into `out/release/`. The programs need Go alone. The installers need
a tool of their system besides:

| System | Installer | Made with | Made on |
|--------|-----------|-----------|---------|
| Windows | `...-setup.exe` | Inno Setup 6.6 or newer | Windows |
| macOS | `....pkg` | `pkgbuild`, `productbuild` | macOS |
| Linux | `....deb` and `....rpm` | `dpkg-deb`, `rpmbuild` | Linux |
| Android | `....apk` | what `tools/build` needs for it | any |

`-zip` makes the ZIP alone, on any system. The folder of the build must have the
files of tuntap and no other, or nothing is made.

An installer puts the files where `tuntap install` wants them, and runs it. Over
an older version that is an update: the service is started anew, and the state
folder stays. Before the files go, `tuntap uninstall` runs; when it fails, the
package stays, and says why. The state folder stays then too, but for
`apt purge`, which takes it away with everything in the program folder. macOS has
no way to take a package away: the last page of the installer names the three
commands. The texts of the installers are in `packaging/`.

## Making a release

1. Set the version and its number in `internal/version/version.go`, the one place
   that has them, and run `go run ./tools/build -resources`, which puts it into
   the resource files of Windows. Write what is new for a user of the app into
   `fastlane/metadata/android/en-US/changelogs/`, in a file with the number as
   its name, `100.txt` for 0.1.0. A test misses it otherwise. Bring all that to
   `main`.
2. Put the tag on that commit of `main`, "v" and the version, and push it:

       git tag v0.1.0
       git push origin v0.1.0

GitHub does the rest (`.github/workflows/release.yml`). It runs for such a tag and
never else:

- `Check`, as for every change.
- `Package`: the programs of every target, and of them the archives and the
  installers.
- `Try`: each installer on a machine of GitHub that is thrown away after it.
  The last release is installed and gets settings, the new installer goes over
  it, and it is taken away. Each time the script looks at what is there: the
  service, the adapter, what is left, and whether the update kept both lists, the
  kill switch, a CX program that decides, and a `.cx` file of the user. The
  scripts are in `packaging/try`. The capture is off there, for it would cut the
  machine off from GitHub. The `.rpm` is tried in a container without systemd, where
  the files alone can be looked at. The packages for Intel Macs, for 32-bit
  Windows and the `.rpm` for ARM64 are made and not tried.
- `Release`: the release, with the 17 files and their `SHA256SUMS`.

The jobs `Package android` and `Release` wait for the yes of an administrator of the
repository (the environment `release`): on the page of the run, "Review deployments".

When one thing fails there is no release. A tag of another version than the
programs say, or on a commit that `main` does not have, is refused.

**A trial** has a tag with `-rc` and a number after the version, `v0.1.0-rc1`, on
any commit. All of it runs but the last step: nothing is released, and the files
are with the run, under "Artifacts".

The APK of a release needs the key of the app, once, as two secrets of the
repository. With the GitHub CLI, from the folder that has the two files:

    base64 -i tuntap-android-release.keystore | gh secret set TUNTAP_ANDROID_KEYSTORE
    gh secret set TUNTAP_ANDROID_PASSWORD < tuntap-android-release.password

Only the job that makes the APK reads them, and it refuses a key with another
certificate than the one that the workflow names. A trial without them has an APK
with a key for tests. The programs for Windows and macOS are not
signed: `packaging/release-notes.md` says what a user sees, and is the text of the
release. They will be when there are certificates: the README has the secrets that
this needs ([Signing](../README.md#signing)).

## F-Droid

The app is not on F-Droid yet. F-Droid takes an app that was
[developed in public for at least 6 months](https://f-droid.org/docs/Inclusion_Policy/),
and closed our
[first merge request](https://gitlab.com/fdroid/fdroiddata/-/merge_requests/64720)
on 2026-12-29 for that reason. This repository is public since 2026-12-04, so the
app can be handed in again from 2027-06-04: [Handing it in](#handing-it-in). Until
then the APK comes from the releases on GitHub.

F-Droid builds an app itself, from the source of the tag. When its APK has the
same bytes as ours, it gives out ours, with our signature. So who has the app from
GitHub will be able to update it from F-Droid, and the other way round.

`android/fdroid/com.skycoin.tuntap.yml` is the recipe with which it builds. What it
does that our build does not:

- It takes the prebuilt files out of the tree first: `cx`, `wintun.dll` and the
  resource files of Windows. A test compares that list with `MANIFEST.txt`.
- It builds Go from its source, and `cx` for Android from the commit that
  `MANIFEST.txt` names. `tools/build -cx` takes that `cx` only with the SHA-256 of
  `MANIFEST.txt`. The clone of CX needs its tag: Go writes tag and commit into the
  program, and without them it has another SHA-256.

The texts, the icon and the photos of the screen that F-Droid shows are in
`fastlane/metadata/android/en-US/`.

### Checking it as F-Droid does

    go run ./tools/fdroid

runs `fdroid lint`, `fdroid checkupdates` and `fdroid build`, with the scanner, in
the image of F-Droid's build server, for the commit that is checked out. It is no
part of the build: it needs Docker, some GB of disk and the internet. The image
is for Intel and AMD. In `out/fdroid/` it leaves `tuntap-unsigned.apk` and the
recipe in the form in which F-Droid wants it. With `-signed <apk>` it also puts the
signature of that APK onto the one it built, as F-Droid does with a release.

Without such a computer, GitHub runs it: the workflow "F-Droid", which is started
by hand alone, on the page "Actions" or with `gh workflow run fdroid.yml`. With
`-f release=v0.1.0` it takes the APK of that release for `-signed`.

### Handing it in

Not before 2027-06-04, and with the newest release:

1. Take the newest release, or make one as above. The APK in it is what F-Droid
   compares with.
2. Bring the recipe to that version. It has one entry under `Builds`, for 0.1.1:
   change its `versionName`, its `versionCode` and its `commit`, which is the full
   hash of the commit with the tag (`git rev-parse v0.1.1^{commit}` for 0.1.1), and
   `CurrentVersion` and `CurrentVersionCode` at the end. `AllowedAPKSigningKeys`
   stays as long as the key does. Commit that: the recipe is not in the APK, so the
   bytes stay the ones of the tag.
3. Run `go run ./tools/fdroid -signed <the APK of the release>`.
4. Open a merge request at <https://gitlab.com/fdroid/fdroiddata>, with the template
   "New app": `out/fdroid/com.skycoin.tuntap.yml` goes to `metadata/`, and
   `android/fdroid/srclibs/skycoin-cx.yml` to `srclibs/`.

Once it is accepted, F-Droid finds each new tag of a version by itself. A trial
with `-rc` in its tag is passed over. One thing is changed by hand, here and in
F-Droid's copy: the commit of `skycoin-cx`, when `third_party/cx` gets a new
version.

### Signing by hand

GitHub signs the APK of a release with the key in its secrets. By hand, on the
commit with the tag, it is the same two steps, with the folders of the SDK and of
the JDK 25 in `ANDROID_HOME` and `JAVA_HOME`:

    go run ./tools/build -os android -unsigned
    TUNTAP_KEY_PASSWORD=$(cat tuntap-android-release.password) \
      go run ./tools/build -os android -sign out/android_arm64/tuntap-unsigned.apk \
      -key tuntap-android-release.keystore

`apksigner` of the build-tools 36.0.0 would write some of the APK anew if it were
not told to leave it alone, and F-Droid would refuse the result. The second
command tells it so, compares the two files after it, and prints the SHA-256 of the
certificate. With another key than the one of the releases it makes no APK.

## What a built program says about itself

    go version -m out/windows_amd64/tuntap.exe

lists the build settings: `CGO_ENABLED=0`, `GOOS`, `GOARCH` and
`-trimpath=true`. When the repository is a git clone, it also shows
`vcs.revision` (the commit) and `vcs.modified` (`false` when the
working tree was clean). The program of the Android app says neither, on purpose
("The app of Android").

## Running on Windows

M1 brings the Windows service, the adapter and the CLI. M3 brings the
allow and deny lists: a filter around the adapter decides for every
connection, the CLI changes the lists, and the program makes the rule
of Windows Firewall that lets what the filter passed come in on the
adapter. M4 brings the CX manager: the server starts, stops, restarts
and logs CX program instances as separate child processes outside the
packet path, with `.cx` files taken only from
`C:\Program Files\tuntap\cx`. M5 brings the program of the tray: the
window of tuntap with the sign of the adapter, the lists, the traffic
and the CX programs, and the command line under its tabs. It listens
on no port; it runs every command in its own process, over the
server's local socket. M6 makes it one program, `tuntap`: the window,
the service and every command of the terminal (part 1). And it brings
the traffic of the whole machine: the capture with DNS on the
adapter, the network lock and the kill switch (part 2). M-Fixing ends
the connections of the machine in the program itself: the stack behind
the adapter takes what a program sends, decides by the lists, and
sends what passes on by the network card; a rule of the lists says a
protocol and a port (parts 1 and 2). See "The capture, and the kill
switch", `docs/design/M6-one-program.md`,
`docs/design/M6-all-traffic.md` and `docs/design/M-Fixing.md`.
macOS runs since M7, with the window ("Running on macOS", below), and
Linux since M9, with the window too ("Running on Linux", below).

### Install

1. Build for Windows (see "Build"). The folder `out/windows_amd64/`
   holds `tuntap.exe`, `wintun.dll`, `cx.exe`, their licences
   (`LICENSE.txt` is the one of tuntap), and the folder `cx\examples` with a
   few programs of CX to try. The machine needs the WebView2 Runtime of Microsoft
   Edge for the window, installed for all users; Windows 10 and Windows 11
   have it. A copy that one user installed is refused: the program runs
   as administrator, and it must not load the runtime from a folder that
   user can change.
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
   and starts it. The service makes the adapter `tuntap`, and it comes
   up: a new installation has the address `10.10.0.2`, the routes
   `["10.10.0.0/24"]`, `up`, and lists with the default "deny" and no
   rule. The program opens no port, so it needs no rule of Windows
   Firewall for one. It starts by itself after a reboot, and Windows
   starts it again when it ends with an error.

   The server makes one rule, `tuntap tunnel`, when the adapter comes
   up: Windows Firewall lets nothing come in on the adapter `tuntap`
   that has no rule. The rule lets what the filter passed come in on
   that adapter, and on no other network of the machine. It is made
   anew, and on, whenever the adapter comes up, also when it was taken
   away or switched off by hand. It goes with the adapter: at `tuntap
   down`, when the service stops, and at a start of the server that
   finds the adapter down, so that no rule is left for an adapter that
   is not there. A rule with the name of ours that another program
   made goes before ours is made, a rule for every adapter too, and so
   do two rules with one name. `uninstall` removes the rule, and the
   rules of the network lock, before anything else goes, and although
   the adapter cannot be taken away. An `install` that fails removes
   them too, unless a server of tuntap runs on the machine.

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
    tuntap allow list [-json]
    tuntap allow add <rule>
    tuntap allow remove <rule>
    tuntap deny list [-json]
    tuntap deny add <rule>
    tuntap deny remove <rule>
    tuntap conns [-json]
    tuntap capture [on|off]       the capture of the traffic of the machine
    tuntap kill-switch [on|off]   the kill switch of the capture
    tuntap cx list [-json]
    tuntap cx files [-json]   the .cx files an instance can run
    tuntap cx add [-autostart] [-restart never|on-failure|always]
                      [-memory <size>] [-enable <libraries>] [-events <kinds>]
                      [-control <words>] <name> <file.cx> [args]
    tuntap cx remove <name>
    tuntap cx start | stop | restart <name>
    tuntap cx run [-memory <size>] [-enable <libraries>] [-events <kinds>]
                      [-control <words>] <file.cx> [args]
    tuntap cx logs [-lines N] [-json] <name>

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

`tuntap status` prints: State, Adapter, Address (and Also when there
is a second address), Routes, MTU, and the Filter: the default, then
Allow and Deny with their rules. Then Capture, whether the traffic of
the machine is captured; Decides, the name of the CX instance that
decides, when one does; and, when the capture or the kill switch has
anything to say, Kill switch, Lock and DNS. Then Warning and Error,
when there are any, and Version.

A rule is an address, `10.10.0.1`, or a network, `10.10.0.0/24`, and,
when they are given, a protocol and a port: `10.0.0.0/8 tcp 443`, or
`0.0.0.0/0 udp 6881-6999` for a row of ports. `allow add` and `deny
add` give the rule to the filter at once and save it in `config.json`;
`allow remove` and `deny remove` take it away in the same way. `conns`
shows the connections that were decided, and who decided: the lists,
the default, or the name of the CX instance; and, for a connection that was forwarded or processed, or
that came to a port a program opened, where it went. See "The lists"
and "CX programs".

Every command needs administrator rights: the local socket is a named
pipe that only SYSTEM and Administrators can open. Started from a
terminal that is not elevated, `tuntap` asks for the rights by its
manifest, as a double-click does, and does not start without them.

`uninstall` keeps the program files, the state folder, the folder
`%ProgramData%\tuntap-gui` and the driver of Wintun, and takes the task
of the sign-in away with the service, and the rules of the network lock
that stayed (M6). The driver stays in the driver store of
Windows, since another program on the machine may use it, as one did on
a test machine. To remove everything, delete the three folders. Take the driver away only when no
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
| `PUT /v1/capture` | `{"on": true}` or `{"on": false}` | the status that follows |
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

A body has at most 1 MiB, and a field that the API does not know is an
error. A body that turns something on or off must say the switch:
`{}`, `null` and `{"on": null}` are refused. `GET /v1/cx/{name}/logs`
caps its JSON answer to 2 MiB (keeping the newest lines), so even a
control-character flood fits inside the client's 4 MiB response limit.

Every error has one form, `{"error": "..."}`, with its code: 400 for
what cannot be used, 404 for what is not there, 405 for a method that
the path does not take, 409 for what is there already, and 500 for a
fault of the server.

The status is one object. Its fields are `version`, `state`, `busy`,
`adapter`, `address`, `address6` or `address4` when the machine has a
second address, `routes`, `mtu`, `error`, `filter` (the default and
both lists), `warning`, `capture` (M-Fixing, part 5: the field was
`full_tunnel`), `decider` (the instance that decides, when one does),
`kill_switch`, `dns` (the servers of the adapter), `lock` and
`lock_error`. `tuntap status -json` prints it as the API sends it.
There is no field for a key.

`GET /v1/conns` returns a list of connection objects (`verdict`,
optional `by` and `to`, `direction`, `protocol`, `src`, `dst`, optional
`src_port`, `dst_port`, `fragment`, `icmp`, `first_seen`, `last_seen`,
`packets` and `bytes`).

`GET /v1/cx` returns a list of instances, and a command for one instance
returns that instance. An instance has always `name`, `file`, `args`,
`autostart`, `restart`, `memory` (in bytes), `enable`, `events`,
`control`, `state` (`stopped`, `running`, `stopping` or `exited`), `pid`
(0 when no process runs), `ports` and `decides`. Where there is something
to say it has these too: `run` (started with `cx run`, and not in
`config.json`), `started_at`, `ended_at` and `restart_at` (the times of
the last start, of the last end and of the start that waits, in RFC
3339), `exit` (how the process ended by itself: an object with `code`,
and `signal` when a signal ended it), `restarts` (how often the server
started it again), `error` and `warning`. `tuntap conns -json` and
`tuntap cx list -json` print those objects as the API sends them.

### What is where

    C:\Program Files\tuntap\                    the programs, wintun.dll and cx.exe
    C:\Program Files\tuntap\cx\                 the .cx programs (admin-writable only)
    %ProgramData%\tuntap\config.json            the configuration, with the lists and the CX instances
    %ProgramData%\tuntap\tuntap.log             the log: two files of 1 MiB at most, a line 4,096 bytes at most
    %ProgramData%\tuntap\cx\<name>.log          per-instance CX log: two files of 1 MiB at most
    %ProgramData%\tuntap\cx\<name>\             per-instance CX sandbox folder
    %ProgramData%\tuntap-gui\                   the log of the program of the tray
    %LOCALAPPDATA%\tuntap-gui\webview\           what the web engine of the window keeps, in the local data of the user
    Task Scheduler, task "\tuntap sign-in"      only when "Start at sign-in" was chosen
    Windows Firewall, inbound rule "tuntap tunnel"   lets in what the filter passed, on the adapter only
    Windows Filtering Platform, provider "tuntap" the network lock: while the capture is on, and what a crash left with the kill switch on
    \\.\pipe\ProtectedPrefix\Administrators\tuntap    the local socket
    Event Viewer, Windows Logs, Application     when the service did not start or ended with an error

A line of the log that comes again and again is said now and then, with
how many times it came since it was said last: once a minute at first,
then less often, up to once an hour.

Only SYSTEM and Administrators can read the state folder. At every start
the server checks that the folder is the one `install` made: owned by
SYSTEM or Administrators, with the access list that `install` gives it.
A folder that another account made, or that does not have this
protection, makes it refuse to start: another account could have put a
`config.json` in it, and the server would apply those routes as SYSTEM.
An administrator must remove such a folder (or give it the protection
of the server) and run `install` again. Do not make the folder by
hand: `install` makes it.

`%ProgramData%\tuntap-gui` has the same protection, and the program
makes it at its first start. It is next to the state folder and not in
it: the program runs as administrator, and its log must not be where
another user can change it. In it is `tuntap-gui.log` (two files of 1
MiB at most). The files of the web engine are not there. The browser
process of WebView2 runs below the administrator, with the rights of
the user, and cannot write in a folder that only SYSTEM and
Administrators reach. They are in `%LOCALAPPDATA%\tuntap-gui\webview`.
A program of the same user can change them: the owner accepted that on
2026-12-09, because the engine has the rights of that user and nothing
more.

### config.json

    {
      "version": 14,
      "address": "10.10.0.2",
      "routes": [
        "10.10.0.0/24"
      ],
      "mtu": 1420,
      "up": true,
      "filter": {
        "default": "deny",
        "allow": [],
        "deny": []
      },
      "cx": {
        "instances": []
      }
    }

This is what a new installation writes. The file is written with empty
lists as `[]`. `dns` and `kill_switch` are not in it until they have a
value.

A file of version 11 or older is read: what it says of the tunnel
between machines (`role`, `port`, `transport` and `peers`, and
`remote` of a CX instance and `remote_port` of `cx`, and `peers` among
the events and the words of control of an instance) is left out, its
lists and its CX instances are kept, and the log says once what was
left out. The file is written as version 14 the next time the server
saves it. The program makes no key file and reads none: a
`private.key` that a program of before left in the state folder stays
where it is, and the text of `tuntap uninstall` says so. The steps of
the versions are in `docs/design/M-Fixing.md`, section 8, and the
comment at the top of `internal/state/config.go` says the same.
Version 13 brought the word `decide` of the control of an instance and
`cx.ask_ms`; version 14 the words `forward`, `process` and `ports`.

address
  The address of this machine on the adapter.
address6, address4 (can be left out)
  A second address of this machine on the adapter, of the other family
  than `address`: `address6` next to an address of IPv4, and `address4`
  next to one of IPv6. At most one of the two. A machine needs an
  address of a family to have a route of that family, so a capture
  with `"::/0"` needs an `address6`. Changed by hand; it applies
  at the next `up`, like the address.
routes
  The networks whose traffic comes into the adapter. The routes to
  everything (`0.0.0.0/0`, and `::/0` with an address of IPv6) are
  the capture: `tuntap capture on` and `tuntap capture off` write
  them and apply them; see "The capture, and the kill switch". With
  them, the routes must also name the network of the adapter, one
  that has the address of the machine: a file with the route to
  everything and no other route is refused, and the error says what
  to write. Nothing is sent on into that network. `capture on`
  completes the networks of the adapter when they are missing; what
  an administrator wrote beside them stays.
dns (can be left out)
  The DNS servers of the adapter, as addresses. Each must be reached
  by a route, and each must be outside the network of the adapter:
  nothing answers there. Under the capture with none named, the
  defaults are used that the routes reach: 1.1.1.1, 8.8.8.8,
  2606:4700:4700::1111 and 2001:4860:4860::8888. Outside the capture
  the adapter has no DNS servers, whatever is here. Changed by hand;
  it applies when the routes are applied.
kill_switch (can be left out)
  What happens when the capture ends by itself, as when the service
  dies: false (off, the default) or true (on). See "The capture, and
  the kill switch". `tuntap kill-switch on` and `off` change it and
  apply it at once.
mtu
  From 576 to 1984 on Windows. 1420, the default, is safe.
up
  Whether the adapter should be up. `tuntap up` and `tuntap
  down` set it. The server brings the adapter up at every start when
  it is true.
filter
  What passes (see "The lists"). Of it:
  default
    "deny" or "allow", for a connection that is in neither list. It is
    "deny" in a new installation. It is changed by hand here, and the
    change applies at the next `up`, like the address.
  allow
    The rules that let traffic pass: each an address, `10.10.0.1`, or
    a network, `10.10.0.0/24`, and, when they are given, a protocol
    and a port, `10.0.0.0/8 tcp 443`. `tuntap allow add` and `allow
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
  libraries or `lib.Operation` names), `events` (what the program is
  told of: `tunnel`, the adapter that goes up or down, and `conns`; none
  when left out), and `control` (what the program may ask the server:
  `status`, `lists`, `tunnel`, `decide`, `forward`, `process`, `ports`;
  none when left out. `decide` needs no other word, `forward` and
  `process` need `decide`, and `ports` opens ports at the address of
  tuntap). `tuntap cx add` and
  `cx remove` update `config.json`; hand edits apply at the next start
  of the server.

A list holds at most 1024 rules.

The file is UTF-8. A byte order mark in front of it is passed over, since
Windows PowerShell puts one there when it saves as UTF-8. A file in UTF-16
or in UTF-32 is refused, and `status` says to save it as UTF-8.

A route of a family needs an address of that family on the adapter: a
file with a route of IPv6 and no `address6` is refused, and the error
says to give the machine one. A route that is a loopback network or a
multicast network is refused.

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
Since M5 the service reads the file again at every `status`: when it
can be read, the lists and the CX instances are back without a
restart of the service, and `tuntap up` brings the adapter up. The
window of `tuntap` does both under "Read it again".

If Windows reports an address conflict, choose a different address in
`config.json`. The server leaves the other adapter's address in place.

### The lists

The filter sits around the adapter. Every packet that the programs of the
machine send into the adapter passes it, and every packet that the
adapter gives them. What goes by another network card does not: while
the capture is off, that is all that has no route into the adapter. What
cannot be parsed is dropped, and the deny list is asked of every packet, by the address
of the other end, its protocol and its port: the destination of a
packet that leaves, the source of a packet that arrives. What the deny
list does not name goes to the connection that the stack is making, and
is decided there, once:

1. The deny list names the connection: dropped.
2. The allow list names it: passed.
3. An instance that decides runs: what it answers is done.
4. Otherwise the default, "deny" or "allow" in `config.json`.

When the lists change, the open connections are asked of them again:
what the deny list names now, or what the allow list had accepted and
no rule names any more, is closed. What a program or the default
accepted stays, unless the deny list names it. So the deny list makes
exceptions inside an allowed network, and a new installation, with
empty lists and the default "deny", passes nothing until an
administrator allows something or a program that decides answers.

A rule is an address (`10.10.0.9`) or a network (`10.10.0.0/24`), and,
when they are given, a protocol (`tcp`, `udp` or `icmp`) and a port:
`10.0.0.0/8 tcp 443`, or `0.0.0.0/0 udp 6881-6999` for a row of ports.
A rule without a protocol is for every protocol and every port. The
port is the one of the other end, as the address is: where a connection
of the machine goes to, or where one comes from.

    tuntap allow add 10.0.0.0/8     the network may pass
    tuntap deny add 10.10.0.9       but this machine may not
    tuntap allow list
    tuntap deny remove 10.10.0.9
    tuntap status                   the default, and both lists

One that was shown on a machine: `tuntap deny add 0.0.0.0/0 tcp 80`
stops plain HTTP for every program of the machine, and HTTPS goes on.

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

`tuntap conns` shows the connections that were decided: whether each
passed or not and who said so, the addresses and ports, when a packet was
seen first and last, and how many there were. A connection is one entry
for both directions: it says who began it, and counts the packets of
both. `deny` without a name behind it is the deny list: a new connection
that one of its rules names, with every packet of it that was dropped,
also those that Windows sends again; or one that was open when the lists
changed, and that they closed. `deny (allow)` is one that the allow list
names and that has nowhere to go: an address of the network of the
adapter at which no program answers. A ping is an `echo request`. A
packet that belongs to no connection, as one to a multicast group, goes
nowhere and is counted nowhere, also when a rule of the deny list names
it. The entry seen last comes first. The table holds at most 4096
entries, and an entry goes when nothing was seen of it for ten minutes.
When the table is full, the entry that was not seen for the longest makes
room: a program that tries thousands of connections, allowed or denied,
pushes those out that are silent. They stay open, and are not shown. The
table is empty after every `up`. It holds addresses, ports and counts,
never the contents of a packet, and none of it is in the log.

Windows sends packets of its own into the adapter: to resolve names
(LLMNR, UDP 5355) and to say which multicast groups it is in (IGMP, and
MLD of IPv6). They go nowhere, whatever the lists say, and `conns` does
not show them. What has to be allowed for IPv6, whose neighbour
discovery is among them, is not decided: the runs were of IPv4.

**Windows Firewall and the adapter.** Windows Firewall counts the
adapter `tuntap` as a network of the Public profile, and lets nothing
come in on it that has no rule. The program makes that rule:
`tuntap tunnel`, which lets what the filter passed come in on the
adapter (see "Install"). When `status` shows a warning that the rule
could not be made, nothing comes in: see "When something fails". A
block rule of Windows Firewall of your own wins over the rule of the
program: Windows Firewall blocks before it allows. So an
administrator can stop more than the lists stop, with a block rule,
and needs no rule of the program to be off.

The design of the filter is in `docs/design/M3-allow-deny-lists.md`.

### The capture, and the kill switch (M6)

The capture of the traffic of the machine is the routes to everything
in `routes` (`0.0.0.0/0`, and `::/0` when the adapter has an address
of IPv6). While the adapter is up, `tuntap capture on` and
`tuntap capture off` apply them at once; while it is down, they write
`config.json`, and `tuntap up` does the rest. On Windows since M6, and
on macOS since M7.

1. Say what may pass first: with the default "deny" and no rule,
   nothing leaves while the capture is on. `tuntap allow add
   0.0.0.0/0` lets everything pass that the deny list does not name.
2. Run `tuntap capture on`.

The command answers in plain words: that the traffic of the machine is
captured, that nothing comes into the machine from outside while it is
on (a session from another machine ends there), and, when the lists
let nothing out, that nothing leaves. `capture` alone says whether the
traffic is captured.

What happens then:

- **Routes.** The adapter has the routes to everything, with metric 1,
  smaller than that of any other network of the machine. The networks
  that the machine is in by a card get a route into the adapter as
  well, with a smaller metric than the one of the card: what a program
  sends to the local network is decided as everything else is, and
  still reaches it. On macOS the router itself is left out of that:
  see "The network lock on macOS". Those routes are never in `config.json`; they are
  made again when the machine changes network, and exactly they are
  taken off when the capture goes off. A route of a card that cannot
  be made is said as a warning in `status`: the capture stays on, and
  the network lock stops the local network.
- **The adapter is up already.** The routes, the DNS servers and the
  metric are set again on the adapter that is up; the adapter is not
  taken down and up. While it is down, the routes go into
  `config.json`, and `tuntap up` puts them on, with the lock.
- **DNS.** The adapter gets the servers of `dns`. Names are looked up
  through the adapter. With none named, the capture takes the defaults
  that the routes reach: 1.1.1.1, 8.8.8.8, 2606:4700:4700::1111 and
  2001:4860:4860::8888. `capture off` takes the defaults away, and they
  are used again at the next capture on. The servers that `dns` names
  stay. One that only the routes to everything reached gets a route of
  its own at `capture off`, of its one address, or it could not be
  reached any more; the command says which. `capture on` takes those
  routes out of `config.json` again.
- **The network lock.** Rules in the Windows Filtering Platform stop
  what would go around the adapter, IPv4 and IPv6. They permit loopback
  traffic, the program itself (its TCP, its UDP and the ping of IPv4,
  on every interface but the adapter, and only as the account that put
  the lock on runs it), DHCP (a request to the broadcast, or to the
  servers of DHCPv6, and nowhere else) and the neighbour discovery of
  IPv6, and block everything else. They stop what the programs of the
  machine send and take, at three places: where a connection is made,
  where the packets of a connection go by, and where Windows forwards
  a packet of another machine. So a connection that a program made
  before the lock went on is cut when the lock goes on. What comes in
  and is stopped gets no answer: Windows would send a reset for a
  packet of TCP, and the Windows Firewall keeps that back only while
  it is on and its service runs, so the lock has rules of its own for
  it. **WSL, Docker and virtual machines are not supported yet under
  the capture.**
  While the lock is on, Windows forwards nothing for a virtual machine
  or a WSL behind this machine (the Default Switch of Hyper-V, WSL in
  NAT mode, Docker, the sharing of a connection), and one that is
  bridged goes by the network with its own address, around the
  adapter: the lock has no rule at the link layer (the owner
  accepted it in writing on 2026-12-11). The rules go on before the
  adapter is made, and before the routes, so that nothing goes around
  the adapter while they are made, and nothing of Windows' own leaves
  the machine when the adapter appears. With the kill switch on, some
  of the rules have a twin that is in force from the first packet of
  Windows, until the firewall has loaded the rules that stay.
  A lock that cannot go on fails what was asked: `capture on` puts
  `config.json` back to the routes it had, and the machine is not
  captured; `tuntap up` fails, and the adapter is not made. When the
  routes cannot go on the adapter, or not off it, the adapter gets back
  what it had, and the command says what went wrong. When that fails
  too, a part of the capture may be on the adapter, and **the lock
  stays on**: `tuntap capture off` tries it again, and `tuntap down`
  takes the adapter and the lock away. A change
  of the rules is one change of the firewall, so a server that dies in
  it leaves the rules as they were before it. `tuntap status` shows
  `Capture: on` and `Lock: on` as the firewall has them: the server asks
  the firewall every 2 s while the lock is on, puts the rules on again
  when they are gone, and says `lock_error: whether the network lock
  is on is not known: ...` when it cannot be read. `Lock: on, but:
  ...` is shown when the rules are on and not as asked.
- **What passes leaves by the card.** tuntap ends a connection and
  makes another: what the lists let through is sent on by the network
  card, in the name of the machine. A server on the internet sees the
  machine. Only TCP, UDP and a ping of IPv4 pass; a ping of IPv6, and
  every other protocol, comes to no answer. The internet is reached
  over IPv6 only where the machine has a way of IPv6; where it has
  none, what a program sends there is answered "no route", and it
  takes the address of IPv4 of a site at once.
- **Two addresses.** A machine can have an address of IPv4 and one of
  IPv6 on the adapter (`address6` or `address4` in `config.json`).
  Traffic of both families goes through the adapter, to the DNS
  servers of `dns` of both. `capture on` puts `::/0` in `routes` only
  when the adapter has an address of that family, and the networks of
  the cards of that family are captured with it.
- **The kill switch** says what happens when the adapter goes down by
  itself: the server dies, or the adapter goes.
  `tuntap kill-switch` says whether it is on; `tuntap kill-switch on`
  and `off` turn it and save it in `config.json` (`kill_switch`).

  | | off (the default) | on |
  |---|---|---|
  | the rules of the lock | go when the server ends (on macOS a second process of the service takes them off) | stay in the system |
  | the capture ends by itself | the machine uses the internet as before | nothing leaves the machine |
  | `tuntap down`, `tuntap capture off` | the lock goes off | the lock goes off, the same |
  | getting the network back | | `tuntap down`; with no server, `tuntap kill-switch off` |

  `tuntap kill-switch off` also works when the service does not run.
  With the switch on and the adapter down by itself, the machine
  cannot be reached from another machine either. Turning the switch on
  while `config.json` says the adapter should be down (after `tuntap
  down`) only saves the setting. `tuntap kill-switch on` and `off`
  write `config.json` first and the lock follows. When the lock
  cannot, the file is put back and the command says it. When the file
  cannot be put back either, `tuntap status` says so after `Lock: on,
  but:`, until the switch is set again.

**The capture can cut a machine off from the network.** With the
default "deny", no rule and no instance that decides, nothing leaves
while it is on, and nothing comes in from outside. Develop on virtual
machines with snapshots, and with the kill switch off. On a machine
that is cut off, at its own keyboard: `tuntap capture off`; when the
service does not run: `tuntap kill-switch off`.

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
(since 2026-12-12). It runs as `LOCAL SERVICE` with a token
that the server makes for it: without privileges, restricted to a SID of
its instance, and of low integrity. It can read what every user of the
machine can read, which takes in its program, and it can write only in
the folder of its instance. It cannot read `config.json`, cannot use
the API, cannot change the program files, and cannot open the server
process or a process of another instance. In the Task Manager `cx.exe`
shows with the user `LOCAL SERVICE`.

The settings under `enable` are still what a program may do in CX, and
the account is what Windows lets the process do whatever the program
tries: `file` reads and writes the sandbox folder, `net` opens sockets,
and `osproc` runs commands with the rights of cx, which are now those
of that account and no longer those of the service. The account does
not take the network away.

To give a program a file, copy the file into the folder of its instance
or make it there: it gets the protection of the folder. A file that is
moved there keeps the protection it had, and the program may not be
able to read it. A program cannot read a file anywhere else that only
administrators or one user can read.

What a program prints is read at 1 MiB a second at most, after 4 MiB at
once: one that prints more waits in its print. Nothing limits how much a
program writes into its folder: a program that is not trusted with the
disk is not to be run.

On macOS a CX process runs as the account `_tuntap-cx`, which
`tuntap install` makes ("The account of the CX processes on macOS").
On Linux it is the account `tuntap-cx`. The design note is in
`docs/design/M4-cx-manager.md`.

**The examples.** The build puts nine programs in
`C:\Program Files\tuntap\cx\examples`, and `tuntap cx files` lists
them: control.cx, decide.cx, echo-client.cx, echo-server.cx,
events.cx, forward.cx, hello.cx, port.cx and process.cx. Some of them
are named here.

    tuntap cx run examples/hello.cx
    tuntap cx logs hello

**A program that uses the network.** A CX program opens sockets with
the library `net` of CX, when its instance has `net` in `-enable`. Its
process is a process of the machine as any other: what it sends goes
into the adapter as the traffic of every program does, and the lists
decide what passes. Two of the examples show it: the server listens on
the address and the port it is given, and sends back what comes in;
the client connects, sends one line, and prints what comes back. The
server prints `listening on <address> port <port>`, then `a connection
came in`, `sent back <n> bytes` and `a connection was closed`; the
client prints `connected to <address> port <port>` and
`got back: hello through the tunnel`, and ends with the code 0. When
nothing comes back in ten seconds, it ends with the code 4, and
`tuntap conns` shows what became of the connection.

Both on one machine, as tried on 2026-12-13 (`10.10.0.2` there: the
address of the adapter, which `tuntap status` says):

    tuntap cx add -enable net echo-server examples/echo-server.cx 10.10.0.2 7007
    tuntap cx start echo-server
    tuntap cx run -enable net examples/echo-client.cx 10.10.0.2 7007

The server listens on the address of the adapter, and the client
connects to it. The connection stays on the machine: the lists are not
asked of it, and `tuntap conns` has no line of it (it went with the
default deny and no rule).

**A program that decides.** With `-control decide`, the instance is
asked about every new connection that the lists do not name, while its
first packet waits. The question is one line on the input of the
program, the answer is one line on its output:

    ask 17 out tcp 10.10.0.2 50123 93.184.216.34 443
    @tuntap answer 17 accept
    @tuntap answer 17 block
    @tuntap answer 17 forward 192.0.2.7 8443
    @tuntap answer 17 process 7007

`accept` sends the connection on where it was going; `block` refuses
it, and the program of the machine reads "refused" at once; `forward`
sends it to another address and port; `process` joins it to the port
of the program. An answer that is not one of these, or one that the
words of the instance do not allow, is refused, and the connection
gets the default of the lists. The time limit is `cx.ask_ms` of
`config.json`: 2 seconds, from 100 ms to 10 s. After it, and when no
instance decides, or its questions are full, the connection gets the
default too. The deny list is asked first, and stands over every
answer. `tuntap conns` says who decided, and where a forwarded or processed
connection went.

The example `examples/decide.cx` decides by the port: a ping, a name, the
ports 80 and 443, and TCP port 5228 (the push messages of Google, on a phone
with Android) are accepted, everything else is blocked. It looks at the port
alone: what a program sends to one of these ports is accepted whatever the
program and the address are. The deny list stands over it.

    tuntap cx add -control decide decide-by-port examples/decide.cx
    tuntap cx start decide-by-port
    tuntap status

    Decides:  decide-by-port

Only one instance decides at a time: the start of a second one is
refused while the first runs. An instance that is not running decides
nothing: `status` then says no instance, and every connection gets the
lists and the default.

**A program that is the end of a connection.** With the word
`process` next to `decide`, an answer may join the connection to a
port that the program listens on at `127.0.0.1`. The program is the
end of it: what the program of the machine sent comes out of the
connection of the program. The example answers every connection with
a short page:

    tuntap cx run -enable net -control decide,process examples/process.cx

Point a program of the machine at an address of the network of the
adapter that is not the address of tuntap, as `10.10.0.9:8080`. When
the program has answered, tuntap says `process <number> <port>` on its
input, with the port that its own end came from. `tuntap conns` shows
where the connection went, as `10.10.0.9:8080 -> 127.0.0.1:60810`. The
own port is checked: a listener of another program of the machine is
refused. A flow of UDP that the program was given ends with its process.

**A program that opens ports.** With the word `ports`, the instance
may open up to 16 ports at the address of tuntap, with the commands

    @tuntap port open tcp 8080 7007
    @tuntap port close tcp 8080
    @tuntap port list

on its output. What a program of the machine sends to that port at the
address of tuntap (`10.10.0.1`) comes to the CX program at its own
port (7007 above), with no question each time. The deny list is asked
first. A port closes when the program asks for it, and when its
process ends, stops or restarts. `tuntap cx list` says the ports of an
instance, as `tcp:8080->7007`. The example opens one port and answers
every connection with a short page:

    tuntap cx add -enable net -control ports opener examples/port.cx 8080
    tuntap cx start opener
    curl.exe -s http://10.10.0.1:8080/
    hello from cx port

**A program that forwards.** With the word `forward` next to
`decide`, an answer may send the connection to another address and
port, of the machine or of the network. What is refused as a place:
the network of the adapter, port 0, and everything the deny list
names, by the place it was going to or by the new one. The example
forwards every connection to one place:

    tuntap cx run -control decide,forward examples/forward.cx 192.0.2.7 8443

`conns` says the place after the destination. A connection that the
deny list refuses there gets the default of the lists.

**A program that is told what happens.** With `-events` an instance
names what its program is told of, and the server writes a line for
each event on the standard input of the program. A CX program reads a
line with `os.InputLineRead`. The example prints what it reads:

    tuntap cx add -events tunnel,conns watch examples/events.cx
    tuntap cx start watch
    tuntap cx logs watch

| Kind | The lines |
| --- | --- |
| `tunnel` | `event tunnel up`, `event tunnel down`, for the adapter |
| `conns` | `event conn open <verdict> <direction> <protocol> <source> <source port> <destination> <destination port>`, and the same with `close` |

The first lines after a start say how things are: the adapter up or
down. What is open already is not told again. After that a line comes
for each change, up to a second after the fact. A connection is what
`tuntap conns` shows: a line names addresses and ports, and never what
was in a packet. A port is 0 where the protocol has none.
`<verdict>` is who decided: `allow`, `deny`, `default`, or the name of
the instance. A connection that a rule of the deny list drops is told as
every other: `event conn open deny out tcp ...` once, after its first
packet, and `close` when it leaves the table, ten minutes after its last
one. The server does not wait for a program: one that reads too slowly
loses lines, and reads `event lost <n>` where they are missing. A stop is
the end of the input, which `os.InputLineRead` gives as -1.

**A program that asks the server.** With `-control` an instance names
what its program may ask. None is the default, and then a program can
ask nothing. The program asks with a line of its output that begins
with `@tuntap `, and reads the answer as one line of its input. The
example asks what its arguments say, prints the answer, and ends with
the code 0 when the answer is `ok`, and with 1 when it is not:

    tuntap cx run -control status examples/control.cx status
    tuntap cx logs control

    @tuntap status
    answer: ok state=up address=10.10.0.2

| Word | What the program may ask |
| --- | --- |
| `status` | `status`, `allow list`, `deny list` |
| `lists` | `allow add <rule>`, `allow remove <rule>`, `deny add <rule>`, `deny remove <rule>` |
| `tunnel` | `up`, `down` |
| `ports` | `port open <proto> <port> <own port>`, `port close <proto> <port>`, `port list` |

The words `decide`, `forward` and `process` are not asked here: they
say what the program may answer when a connection is asked of it, and
what it may answer with ("A program that decides"). `forward` and
`process` need `decide`.

Each command does what the command of `tuntap` with the same words
does, and `config.json` is written as for it. One thing is apart (since
2026-12-13):

- **The `down` of a program is not the `down` of an administrator.**
  Under the capture with the kill switch on, the adapter goes down and
  the network lock **stays**: nothing leaves the machine until the
  adapter is up again. The answer says so: `ok the adapter is down, and
  the network lock stays, as the kill switch says: ...`. `config.json`
  still says that the adapter is to be up, so after a start of the
  machine it is. Only `tuntap down` of an administrator leaves the
  adapter down and takes the lock off. Without the kill switch, or
  outside the capture, there is no lock to keep, and a program's
  `down` is as `tuntap down`.

The answer is one of three:

| The answer begins with | What it says |
| --- | --- |
| `ok` | It is done. After it comes what was asked for: `state=… address=…` for `status`; the count and the rules for a list, as `ok 2 10.10.0.0/24 10.10.0.9/32`. |
| `refused` | The instance may not ask this: its `control` has not the word. Nothing was done. Also when the program asks too fast. |
| `error` | It is no command of the table, or the command failed. The reason follows, as `tuntap` would say it, when the fault is in what was asked (a rule that is no address, one that the list has already). For every other failure the answer is `error the server could not do it; the log of the server says why`: a program is not told the paths and the faults of the machine. |

Nothing else can be asked: not the kill switch, not another CX
instance, not a file. A command is one line of at most 1024 bytes, and
an answer one of at most 4096; a list that is longer is cut after a
whole rule, and the count in front is that of all. A program may ask
20 times at once and 10 times a second after that. Its commands are
done one after another, and each is in the log of the server with what
came of it, as `cx guard: asked "deny add 10.10.0.9": ok`. The line of
the change itself names who asked: `deny add: asked by the CX program
of the instance "guard"`, where a command of an administrator has
`asked through the API`. A command that waits when its instance is
stopped is not done. A program that has `-events` too reads answers
and events on the same input: an event begins with `event`, and an
answer never does.

A program with `lists` or `tunnel` changes what the machine lets
through. The word is given by an administrator, for one instance, and
the program is still code from others: give the word as you would give
the command.

The design of the events and of the control is in
`docs/design/CX-and-the-tunnel.md`.

### Still to come

Everything of M-Fixing is built; what is in this manual is what the
program does today. The pictures of the window as it is now (each tab,
the forms, the menu) are in [`USING.md`](USING.md). They are of a
machine whose traffic is not captured: the window while the capture is
on is in no picture yet. The design is in `docs/design/M-Fixing.md`.

### The program of the tray

Double-click `tuntap.exe`. Windows asks once for the rights of an
administrator, and the sign of the adapter is in the tray. A click on
the sign opens the window; a click on it again, Esc, or the focus that
goes to another program closes it. Right-click gives the menu of the
tray, with what the adapter is and the one thing to do from there;
"Quit CX TUNTAP" ends the program. The service and the adapter go on when
it ends.

The window shows the sign of the adapter, with what is to do ("Bring
up", "Take down", "Try again", "Start the service"), and the tabs
Lists, Traffic and Programs. Every form says under it the command of
the CLI that does what it does. Under the tabs is the command line
(`Ctrl+K`), with every command of the terminal: the same words, the
same answers, as the program runs the command in its own process.
"..." has the rest: the address of this machine, `config.json` and the
folder of the CX programs, "Keep open as a window", "Start at sign-in"
and "Quit".

What to know:

- The window is started only once: a second start brings the first one to
  the front. In the same way another program of your session can bring it
  to the front, or keep it from opening, and nothing more. The commands of
  the terminal work then too.
- `tuntap` runs as administrator, with everything in it. The page
  is in the program and loads nothing from anywhere else (a content
  security policy that names no other origin), and the program listens
  on no port: there is no address to open and nothing to reach from
  another program.
- Before the window changes anything, tuntap asks in a box of its own,
  "CX TUNTAP asks before a change", with the command that would run: Yes
  makes the change, No does not. For `cx start` and `cx restart` the box
  also says what the instance may do while it runs, without being asked
  again: what its program may ask tuntap to do, and which events it is
  told. The same is under the log of an instance in the tab Programs.
  What only shows something is not asked
  about, and the menu of the tray is not. A line that is no command is
  not asked about either (from 2026-12-12): nothing of it would be run,
  and the window says how the command is used. The page of the window
  runs below the administrator, and another program of the same user
  could ask through it; it cannot answer the box. So answer No to a
  change that you did not ask for. A yes in the first second is not
  taken, and the box comes again.
- "Start at sign-in" makes a task in the Task Scheduler of Windows,
  `\tuntap sign-in`, that starts `tuntap` with the highest rights of
  the user when the user signs in. It is a setting of the machine.
  `tuntap uninstall` takes it away, and so does `tuntap sign-in off`.
  It is made only when `tuntap.exe` is in `C:\Program Files\tuntap`: the task starts the
  program with the rights of an administrator without asking, and only
  administrators can change the files there.
- "Keep open as a window" makes the flyout a window that stays: it has
  a button in the taskbar, can be made taller (480 to 900), and does
  not close when the focus goes elsewhere. Its title bar has the way
  back to the tray.
- "Open the CX folder" starts Explorer with the rights of the desktop's
  user, never with those of the administrator. Where there is no desktop shell whose token can be borrowed, the window
  says why and opens nothing.
- "Open config.json" opens the file in Notepad, with the rights of the
  program, because only an administrator can save it.
- When `config.json` has an error, the sign says what is wrong with the
  line, and has "Open config.json" and "Read it again". The service
  reads the file again then; when it is right, the lists and the CX
  programs are back, and "Bring up" brings the adapter up.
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
run: a second one does not get the local socket. The rule of the
adapter is made in the same way from a console; that needs the
administrator rights too.

## Running on macOS

M7 brings the program to the Mac as M-Fixing leaves it: the adapter, the
service and every command of the terminal, the lists, the capture, the
CX programs, and the window. The window is made with the backend of
Wails that needs no cgo (the tag `purego`), as the owner decided on
2026-12-21: the programs are built without cgo as before (rule B3). It
is started from a terminal, as `sudo tuntap` ("The window on macOS",
below), and it does not start at sign-in. What was decided and why is
in `docs/design/M7-macos.md`.

What differs from Windows:

- **The rights of an administrator are those of root.** Every command
  that asks something of the service is run with `sudo`. The program
  says so when it is not.
- **The adapter is a utun.** macOS names it itself (`utun3`, for
  example): "status" says `tuntap`, as on Windows, and the log says the
  name macOS gave. It exists only while the service has it open, and it
  takes its address and its routes with it when it goes. Nothing of it
  can be left behind.
- **The address, the routes, the MTU and the DNS servers are set with
  the tools of the system:** `ifconfig`, `route` and `scutil`, as
  Tailscale does it. A route that has a bit to add is made as its two
  halves, one bit more. A route to everything is made as `1.0.0.0/8`,
  `2.0.0.0/7`, `4.0.0.0/6` and so on to `128.0.0.0/1`, and it is so in
  the table of routes: macOS takes a route that begins at `0.0.0.0` for
  the default route, and tuntap's own sockets then have no way out by
  the card. For IPv6 it is `1::/16` to `8000::/1`. The table of
  macOS has room for one route to a network, and a socket that names no
  interface goes by the route of the primary interface unless a longer
  one is there: the halves win by their length.
- **What the machine sends to its own address on the adapter comes out
  of the adapter.** On Windows and Linux the kernel loops such a packet
  back itself, and the adapter never sees it. macOS has no way to: what
  it has is the route that ARP makes for the address of a card, and a
  utun has no ARP. So the packet comes out of the utun, and tuntap
  writes it straight back in, as if it had come from the wire, as
  Tailscale does. A ping of `10.10.0.2` is answered, and a program of
  the machine (a CX program too) connects to the machine's own address,
  as on Windows. The lists are not asked of it and `conns` has no line
  of it: the connection stays on the machine.
- **The network lock keeps its rules in an anchor of pf** that is
  tuntap's own ("The network lock on macOS").
- **The window is started from a terminal,** as `sudo tuntap`, and it
  runs as root. It does not start at sign-in ("The window on macOS").
- **CX programs run under the account `_tuntap-cx`** ("The account of
  the CX processes on macOS").

The build for Intel was not tried on a Mac with an Intel processor:
there was none. It is built the same way as the one for Apple Silicon,
and proven without the network as that one is ("Proof of the offline
build"). Its tests, with those that need root, passed on 2026-12-23 on a
Mac with Apple Silicon, under Rosetta.

### Install on macOS

1. Build for macOS (see "Build"). The folder `out/darwin_arm64/`, or
   `out/darwin_amd64/` for Intel, holds `tuntap`, `cx`, their licences
   and the folder `cx-files/examples` with a few programs of CX to try.
2. Copy that folder, with what is in it, to
   `/Library/PrivilegedHelperTools/tuntap`. It must be this one folder:
   only root can change what is in it, and the service runs as root.
   `install` refuses every other folder. It also gives the folder the
   protection of a folder of programs: root owns everything, a folder
   is 0755, a program 0755 and another file 0644, so that every account
   can read and run what is in it and none but root can change it.
3. In a terminal:

       sudo mkdir -p /Library/PrivilegedHelperTools/tuntap
       sudo rm -f /Library/PrivilegedHelperTools/tuntap/tuntap /Library/PrivilegedHelperTools/tuntap/cx
       sudo cp -R out/darwin_arm64/. /Library/PrivilegedHelperTools/tuntap/
       sudo /Library/PrivilegedHelperTools/tuntap/tuntap install

   The second line is for an update, and does no harm the first time.
   `cp` writes into the file that is there, and macOS remembers the
   signature of a program that runs: written over, every start of it is
   killed ("Killed: 9", and `OS_REASON_CODESIGNING` in `launchctl
   print`), although `codesign -v` finds nothing wrong with the file.
   A new file in its place is not. When it happened, the same four lines
   put it right.

   `install` does these things, in this order:

   - It checks the folder of the programs: `tuntap` and `cx` must be in
     it, and it gives the folder its protection.
   - It makes the state folder `/Library/Application Support/tuntap`
     with a `config.json` of default values: the address `10.10.0.2`,
     the routes `["10.10.0.0/24"]`, `up`, and lists with the default
     "deny" and no rule, as on Windows. What is there must be usable, or
     `install` says so now, and not when the service starts.
   - It puts the anchor of the network lock into `/etc/pf.conf` (two
     lines) and makes the file of the anchor in the state folder.
   - It makes the account `_tuntap-cx` and its group, for the CX
     processes, and the group `_tuntap` for the service ("The network
     lock on macOS").
   - It writes the property list of the service,
     `/Library/LaunchDaemons/com.skycoin.tuntap.plist`, for root alone
     to change. A service that launchd knows is taken out first, after
     it ended: what ran is a version before this one. Then the new one
     is handed to launchd, which starts it at once.
   - It returns when the server answers on its socket: launchd has no
     state to be told of, and a process is not a server. When the server
     fails before it is ready, `install` says so, with how launchd says
     the service ended.
   - At the end it puts `/Library/PrivilegedHelperTools/tuntap` into the
     PATH of the machine, with the file `/etc/paths.d/tuntap`: a new
     terminal has it. When that fails, the service is installed all the
     same, and `install` says what it could not do.

   The service runs as root, starts at every boot, and launchd starts
   it again when it ends with an error. To stop it, launchd sends
   SIGTERM and waits 35 seconds: what the service gives the server to
   stop, and five more. What the service prints before it has a log is
   kept by launchd in `output.log` of the state folder; from then on it
   is in `tuntap.log`.

   The programs are not signed and not notarized (M10). A copy that
   macOS marks as downloaded, as one taken from a browser, is refused at
   its first start, until it is allowed under System Settings, Privacy
   & Security. A build made on the machine itself is not marked.

   An `install` over a service that runs stops it and starts it again,
   so that the new program is the one that runs.

Check it:

    sudo launchctl print system/com.skycoin.tuntap
    sudo tuntap status

### The commands on macOS

The same commands as on Windows, each with `sudo`. Two are of the
service:

- `sudo tuntap service start` starts the daemon when it does not run
  (`launchctl kickstart`), and returns at once when it does. Of a
  service that is not installed it says so.
- `sudo tuntap run` runs the server in the terminal, for debugging: the
  log goes to the terminal and to the log file. It needs root too, and
  only one server can run: stop the service first with
  `sudo launchctl stop com.skycoin.tuntap`. A program that was not
  started by launchd does not say it is the service.

`sudo` takes the first `tuntap` of your PATH, as it does with every
program. Where a program that you do not trust can write into a folder of
your PATH, give the whole path:
`sudo /Library/PrivilegedHelperTools/tuntap/tuntap`.

### The window on macOS

    sudo tuntap

The window needs the rights of root, for only root opens the socket of
the service, and a program that is started from a terminal gets no
prompt for the rights in the middle of a start. Without root it says so
and ends with the code 1. Started while it runs already, the second
program only opens the window of the first, as on Windows.

What is not as on Windows:

- **No "Start at sign-in."** The menu of the tray has no such item.
  Nothing may give the program root at a sign-in without a password
  being given. `tuntap sign-in on` says so.
- **The window runs as root, and so do the processes of WebKit that
  show its page.** On Windows WebView2 stays below the administrator.
  What keeps it small is in `docs/design/M7-macos.md`, section 2.1.
- **The right of Accessibility guards the box that asks for a yes.** On
  Windows a program below the administrator cannot send a click to the
  window of the administrator. On macOS a program can when it has the right
  of Accessibility (System Settings, Privacy & Security), and what such a
  program starts has it too. So it can say yes to a change in the window of
  root. Give that right only to a program you trust with this. The owner
  accepted it on 2026-12-23.
- **"Open config.json" does not open it.** No editor is started from a
  program that runs as root: the window says how to edit the file, with
  `sudo nano`, and asks for no yes.
- **The sign of the tunnel is the same picture on a light bar of the
  menu and on a dark one.**
- **The window is invisible for a moment when it opens the first time.**
  WebKit paints a page only while its window is shown, and the window is
  white until then. So it is shown invisible, and is seen once the page
  says that it is painted: less than a tenth of a second when it was
  measured. After two seconds it is seen in any case. On Windows the
  window is shown once its page is drawn.
- The log of the program is
  `/Library/Application Support/tuntap-gui/tuntap-gui.log`. An error
  that ends the program is said on the terminal.

A developer who has `sudo` at hand sees nothing more than that. One who
has it not can build the window without the tag `production` and set
`TUNTAP_GUI_DEV`:

    go build -tags purego -o /tmp/tuntap ./cmd/tuntap
    TUNTAP_GUI_DEV=1 /tmp/tuntap

Then the window opens without the rights. The service answers it with
403, as it does any program without the rights, so it says that the
service is not running; the log goes to `~/Library/Caches/tuntap-gui/`.
The build has the developer tools of the web engine, so without the
variable it does not run with the rights of an administrator, on any
system. A production build never says yes to the variable.

### What is where on macOS

    /Library/PrivilegedHelperTools/tuntap/           the programs, tuntap and cx
    /Library/PrivilegedHelperTools/tuntap/cx-files/  the .cx programs (only root can change the folder), and examples/ in it
    /Library/LaunchDaemons/com.skycoin.tuntap.plist  launchd: the service com.skycoin.tuntap
    /Library/Application Support/tuntap/config.json  the configuration, with the lists and the CX instances
    /Library/Application Support/tuntap/tuntap.log   the log: two files of 1 MiB at most, a line 4,096 bytes at most
    /Library/Application Support/tuntap/output.log   what the service printed before it had a log, and what launchd keeps of it
    /Library/Application Support/tuntap/tuntap.sock  the local socket, with the rights 0600
    /Library/Application Support/tuntap/cx/<name>.log   the log of a CX instance: two files of 1 MiB at most
    /Library/Application Support/tuntap/cx/<name>/      the folder of a CX instance: the account's, with the rights 0700
    /Library/Application Support/tuntap/pf.conf      the rules of the lock that a boot loads
    /Library/Application Support/tuntap/pf.token     what pf gave tuntap for turning it on, while the lock is on
    /Library/Application Support/tuntap/guard.lock   held locked by the guard of the service; empty
    /etc/pf.conf                                    two lines that name the anchor com.skycoin.tuntap
    /etc/paths.d/tuntap                             the folder of the programs, for the PATH
    /Library/Application Support/tuntap-gui/        the folder of the window (tuntap without a word): its log, tuntap-gui.log
    the account _tuntap-cx, and its group          in the directory service: dscl . -read /Users/_tuntap-cx
    the group _tuntap                              the group of the service: dscl . -read /Groups/_tuntap

Only root can read the state folder, and it is checked at every start
of the server: it must belong to root and let no other account read or
write in it, or the server refuses to start, as on Windows. Other
accounts may pass through the folder and read nothing there: a CX
process comes by this path to the folder of its instance, which is
below `cx` and is its own.

`tuntap uninstall` takes the service out of launchd and the property
list away, takes the rules of the lock off and the anchor out of
`/etc/pf.conf`, takes the DNS servers of the adapter out of the settings
of the network, and takes the account of the CX processes away, the group
of the service and the file of the PATH. When one of these cannot be
done, it does the others and says what is left; run it again then. The
adapter needs no taking away. The folder of the
programs and the state folder stay, with `config.json`, the logs and
the folders of the CX instances, which belong to root after it: delete the
two folders to remove everything.

### The network lock on macOS

The network lock (M6, part 2) is a set of rules in the packet filter of
the system, pf. They are in an anchor of tuntap's own,
`com.skycoin.tuntap`, as Apple asks of every program that uses pf:
`/etc/pf.conf` names the anchor in two lines, before the first rule of
Apple's that filters, and nothing else of Apple's rules is changed. The
lines are made by `tuntap install` and taken away by `tuntap uninstall`.
pf reads the new file as a test before it is put in place, so a file that
pf refuses is never left there.

When `install` or `uninstall` changes `/etc/pf.conf`, or pf does not know
the anchor, the whole file is loaded again. What another program, or macOS
itself (the sharing of the internet, for example), put into the main rules
while the Mac runs is gone then, until that program puts it there again.
An `install` over a version that is there changes nothing in the file and
loads nothing.

The rules are loaded when the capture goes on, and taken off when it
goes off. pf is enabled for it and disabled again by its reference count
(`pfctl -E` and `pfctl -X`), so that pf stays on for whoever else uses
it. tuntap takes a reference of its own also when pf is on already, and
keeps what pf gave for it in `pf.token`, so that a server after one that
was killed can give it back. What goes through:

- the loopback, and the adapter itself;
- what tuntap sends on by the network card, from the sockets it bound
  to it: TCP and UDP of root in the group `_tuntap`, and the pings of
  IPv4. pf names no program, but it knows the account and the group that
  made a socket. The service puts itself in that group, which `install`
  makes and nobody is a member of. So another program of root is stopped,
  unless it takes the group on purpose. pf knows no owner of a ping, so
  **while tuntap runs with the adapter up, a ping of every program passes
  that goes to the card and not into the adapter**: the owner accepted that
  on 2026-12-23. Without the adapter no ping passes;
- what a network needs to work: DHCP, of root alone, as macOS asks with;
  and the neighbour discovery and the reports of groups of IPv6. When
  another program holds the port of DHCP too, macOS may not get an answer
  and the card gets no address, until that program ends.

Everything else is stopped: a connection of TCP is to be refused at once,
a datagram of UDP gets no way, and the rest is dropped. Nothing comes in
from outside. A CX process is not let through: it runs under an account
of its own, so what it sends goes by the routes, into the adapter.

pf remembers what it let through, and does not ask the rules again for what
belongs to it. So tuntap makes it forget (`pfctl -F states`) when the lock
goes on, when the adapter is another one or gone, and when the service
died. That is for the whole machine: what other programs had in pf goes
too, and under the lock it is to be stopped as well.

The lock is asked before every other rule. When a rule that lets traffic
through, or an anchor of another program, comes before it, the lock counts
as off: the service loads `/etc/pf.conf` again, and when the rule is in that
file, `tuntap status` says that the lock is not on and the log names the
rule. An anchor of Apple's is not counted.

An answer of UDP that comes in fragments, larger than the network card
takes in one packet, does not arrive under the lock: pf cannot tell whose
the later fragments are, and drops them. DNS has no such answer in
practice.

One thing is less than was meant. The rules ask pf to answer a blocked connection of TCP with a reset, and pf
does so only for a packet whose checksum it could check. A machine that
leaves the checksum of what it sends to its network card (shown by
`ifconfig en0` as `PARTIAL_CSUM`) does not pass that: there the
connection is dropped, and the program waits for its own time-out
instead of getting "connection refused" at once. Nothing gets through
either way. The Mac on which M7 was tried (macOS 27.2, 21 December 2026)
is of that kind, and the test of the lock accepts both answers.

**When the service dies.** The rules of pf stay when the program that
made them is gone, and so do the DNS servers in the settings of the
network. So the service has a second process, `tuntap guard`, that waits
for the end of the first. When the server is gone, in whatever way, the
guard takes off the DNS servers, ends the CX processes that are left, and
takes the rules of the lock off when the kill switch is off. With the kill
switch on it leaves the rules that a boot loads, which name no adapter and
let no ping out, and makes pf forget the rest. Then it ends. When the guard
is killed with the service, the pings pass until the service starts again. A new server waits for the guard of the one before.

**What goes to the router itself is not decided by the lists.** macOS
keeps a route of its own to the one address of the router, on the card,
and it wins over the routes of tuntap. Under capture a page of the router
does not open for a program, also when the lists allow it: the lock stops
it. The rest of the local network is decided as everything else is.

**What was seen, and what the owner accepted (2026-12-23).** With tuntap
killed and the kill switch on, `airportd`, a program of root, still sent:
the rules let every program of root through then. The owner accepted that,
and the group in the rules is there since to narrow it. With the group, on
2026-12-23, nothing of TCP or UDP left in 15 seconds but one request of
DHCP; pings, ARP and the neighbours of IPv6 did. The pings are stopped
since. That nothing goes around
tuntap was looked at with `tcpdump` on the network card of the Mac itself,
and not from another machine: the owner accepted that as enough. It does
not show what other interfaces send, nor what the chip of the Wi-Fi sends
by itself.

To see the rules:

    sudo pfctl -a com.skycoin.tuntap -sr
    sudo tuntap status          says whether the lock is on, and whether it stays

With the kill switch on, the file of the anchor holds the rules that
need no adapter, and a boot loads them. But macOS does not turn pf on at a
boot: until the service has started and turned it on, nothing is stopped.
There is no kill switch from the first moment of a boot on macOS, as
there is on Windows. With it off, the file is empty, and a boot brings no
lock. The rules name the adapter when the service puts them on: the
server sees when what is on is not as it made it, and puts the lock on
again.

### The account of the CX processes on macOS

A CX program is code from others, and the service runs as root: a CX
process does not run as root (S4-01). `tuntap install` makes an account
for every CX process, `_tuntap-cx`, as the accounts of Apple's services
are: hidden, with no password (nobody can sign in with it), no shell and
no home. Its number is the highest free below 499, under those of Apple
and above those of people. The service makes the account when it is not
there, and starts no CX process when it cannot be had. `tuntap uninstall`
takes it away.

The folder of an instance, `cx/<name>` of the state folder, is the
account's, with what root made in it, and nothing else is: the process
cannot read `config.json` or the log, cannot write in the folder of the
programs, and cannot open the socket of the API. What a program gets
with the tries `file` and `osproc` (see "CX programs") it has as that
account. There is no server that is not root on macOS: the state
folder and the utun are root's, so `tuntap run` needs `sudo` too.

An account or a group of these names that is there already is used only
when it is as tuntap makes it: with no shell, no password, a number below
499, and in no other group; and the group `_tuntap` with no member. Else
`install` says what is not right, and stops.

Less than Windows gives:

- Every instance runs as the one account. On Windows each has a token
  of its own, so that one CX program cannot reach the folder of another;
  on macOS it can read and change its files, and end it. The owner accepted
  that for M7 on 2026-12-23; an account for each instance would close it.
  CX programs that must not see each other belong on Windows until then.
- macOS has no job object. A stop ends a process with all it started,
  by a signal to its process group. A CX program cannot start a process
  that stays: one that leaves the group (`setsid`) is ended with the next
  look at the memory, within a second (on Linux within ten), and at every
  stop. So is every
  other process of the account `_tuntap-cx`, whoever started it. What a
  server that died left running is ended by the guard of the service, or
  by the next server before it starts an instance.
- macOS keeps no limit on the memory of a process. The server reads the
  memory of each CX process, with what it started, every second, and ends
  them when they use more than they may: they can use more than their
  limit for a second.

### Tests that need root on macOS

The tests need no rights, and `tools/check` passes without them: what
only root can do is stood in for. What the system does for real is in
tests that run when `TUNTAP_SERVICE_TEST` is set and the test is root:

    TUNTAP_SERVICE_TEST=1 sudo -E env PATH="$PATH" go test -p 1 -run AsRoot -v ./...

(`internal/roottest` says when they skip.) Run them at the Mac: two of
them cut the machine off from the network for some seconds. On a machine
with the service of tuntap installed, those that would take it out skip.

The packages are tested one after the other (`-p 1`); the whole takes
about a minute. Without `-p 1` `go test` runs them in parallel, and the
tests of two packages change the same things on the machine: on 21
December 2026 the test of the engine, ending, took the rules out of the
anchor of pf while the test of the lock asked whether a connection is
refused, and it went through. Each program of tests keeps the machine to
itself all the same (`roottest`, a lock of the system on
`/var/run/tuntap-as-root.lock`, from its first test to its end), so that
two never run at the same time, however they are started. A program that
waits five minutes for the lock says so and fails. The file stays after
the run: it is root's, empty, and does no harm.

- `internal/engine`: the engine brings a utun up with the tools of the
  system, and down. `ifconfig` shows its address, its netmask and its
  MTU, and the way to the network of the adapter is the adapter in both
  halves of it; a ping of the machine's own address on it is answered,
  and a program of the machine connects to that address; the DNS servers
  the machine is to ask (`scutil --dns`) are what they were. After
  "down" the utun and its routes are gone.
  Under capture, the routes to everything are on the adapter, the lock
  is on, and the DNS servers of the adapter are the first resolvers of
  the machine: a connection of root comes to tuntap and is refused while
  the lists name it not, and goes on when they allow it; "conns" shows
  the refused one. After "capture off" the routes, the lock and the
  resolvers are what they were.
- `internal/lock`: the anchor goes into `/etc/pf.conf` and into pf, and
  the lock goes on: a connection of nobody does not get through (refused
  at once, or dropped and timed out: see "The network lock on macOS"),
  and one of root does. With a group in the rules, a program of root
  outside the group does not get through, and one in it does. With the
  kill switch on, the file of a boot
  holds the rules. Off and uninstalled, `/etc/pf.conf` is what it was.
- `internal/ipc`: the socket is root's with the rights 0600. Nobody is
  refused, a second server does not come up, and the file a dead server
  left goes out of the way.
- `internal/svc`: the account is made with `dscl`, read back and taken
  away; a CX process started under it tries what S4-01 names; and a
  stand-in of the service is handed to launchd, started again when it is
  killed, and ended by the bootout.

## Running on Linux

The service, every command of the terminal and the window are there, as on
macOS. What was decided and why is in `docs/design/M9-linux.md`.

It needs a 64-bit system with systemd, a kernel of 5.4 or later, and
nftables: `install` says so where systemd or `nft` is not there. The window
needs a desktop besides, with GTK 4, WebKitGTK 6.0 and `pkexec`. It was run on
Ubuntu 26.04, and without the window on Fedora 45 with SELinux on.

What differs from macOS:

- **The adapter is named `tuntap`** for the system too: `ip addr show
  tuntap`. It goes when the service ends.
- **No route of the machine is changed.** The routes of the adapter are in
  a table of their own, 29813, and a rule asks it first: `ip rule` shows it
  with the priority 5000. What tuntap itself sends on has a mark, 0x7475,
  and the rule passes it over.
- **The DNS servers** are given to systemd-resolved, for the adapter alone.
  Where the machine does not use it, `/etc/resolv.conf` is put aside as
  `/etc/resolv.conf.before-tuntap` while the capture is on, and comes back.
- **NetworkManager leaves the adapter alone,** by a file that `install`
  writes. Without it, NetworkManager looks for the internet through the
  adapter, and `conns` fills with connections that nobody made.

### Install on Linux

1. Build for Linux (see "Build"). The folder `out/linux_amd64/`, or
   `out/linux_arm64/`, holds `tuntap`, `tuntap-window`, `cx`,
   their licences and the folder `cx-files/examples`. A machine without a
   desktop can do without `tuntap-window`.
2. In a terminal:

       sudo mkdir -p /opt/tuntap
       sudo cp -r --remove-destination out/linux_amd64/. /opt/tuntap/
       sudo /opt/tuntap/tuntap install

   It must be this one folder: `install` refuses every other, and lets only
   root change what is in it. `--remove-destination` is for an update:
   Linux writes into no program that runs ("Text file busy").

   `install` makes the state folder `/var/lib/tuntap`, the account
   `tuntap-cx`, the link `/usr/local/bin/tuntap` and two units of systemd,
   and starts the service. It returns when the server is ready.

   - `tuntap.service` is the server. It runs as root, with only the rights
     it needs, starts at every boot, and systemd starts it again five
     seconds after it ended with an error. When it ends, in whatever way,
     `tuntap guard` runs: it takes off what a server that was killed left,
     and leaves the lock when the kill switch is on.
   - `tuntap-lock.service` loads the rules of the kill switch at a boot,
     before the network comes up. Without the kill switch it does nothing.

Check it:

    systemctl status tuntap
    sudo tuntap status

`sudo systemctl stop tuntap` stops the service, and `sudo tuntap service
start` starts it. `sudo tuntap run` runs the server in the terminal, for
debugging; stop the service first.

### What is where on Linux

    /opt/tuntap/                                   the programs, tuntap, tuntap-window and cx
    /opt/tuntap/cx-files/                          the .cx programs (only root can change the folder), and examples/ in it
    /usr/local/bin/tuntap                          a link to the program
    /etc/systemd/system/tuntap.service             the service
    /etc/systemd/system/tuntap-lock.service        the kill switch at a boot
    /etc/NetworkManager/conf.d/tuntap.conf         NetworkManager leaves the adapter alone (where it is installed)
    /var/lib/tuntap/config.json                    the configuration, with the lists and the CX instances
    /var/lib/tuntap/tuntap.log                     the log: two files of 1 MiB at most
    /var/lib/tuntap/tuntap.sock                    the local socket, with the rights 0600
    /etc/tuntap/lock.nft                           the rules for a boot, while the kill switch is on
    /var/lib/tuntap/cx/<name>.log                  the log of a CX instance: two files of 1 MiB at most
    /var/lib/tuntap/cx/<name>/                     the folder of a CX instance: the account's, with the rights 0700
    the account tuntap-cx, and its group           getent passwd tuntap-cx
    /usr/local/share/applications/skycoin.tuntap.desktop    CX TUNTAP among the programs of the desktop, with its icon in
                                                   /usr/local/share/icons/hicolor/128x128/apps/
    ~/.local/state/tuntap-gui/tuntap-gui.log       the log of the window, in the folder of the user
    ~/.config/autostart/tuntap.desktop             the start at sign-in, of the user, when it is on

What systemd says of the service is in the journal: `journalctl -u tuntap`.

`tuntap uninstall` takes away all of it but the programs and the state
folder: delete `/opt/tuntap` and `/var/lib/tuntap` to remove everything. The
folders of the CX instances belong to root after it. What is in the folder of a
user stays too; a desktop passes over the start at sign-in of a program that is
gone.

### The window on Linux

`tuntap` without a word starts `tuntap-window`, the program of the window, which
is in the same folder. It is a file of its own because a program with the window
in it loads GTK and WebKit when it starts, whatever it was started for: the
service, which runs as root, has neither, and is one file that needs no library.

The window runs as the user, and so do the processes of WebKit that show its
page. Only root can open the socket of the service. So when the window opens the
first time, it starts `tuntap window-helper` with `pkexec`, and the desktop asks
for the password. That process opens connections to the service and hands them to
the window, starts the service when the window asks for it, and does nothing
else. It speaks to the window over a pair of sockets that no other process has,
and ends with it.

With the password given, the window can do what an administrator can, until it is
closed. Another program of the same user could ask through it, or through the menu
of the tray, which every program of the user can reach on Linux. So every change
is asked about in a box, also one of the menu. Answer No to a change that you did
not ask for.

The box is no wall. The window runs as you, and a program that has taken your
session over (it is in your `~/.bashrc`, in what your desktop starts, or it
presses the buttons of other windows) can do in the window what you can. So it is
with `sudo` too. No other program can look into the memory of the window or take
its connection. A user whose programs are not trusted uses the commands, with
`sudo`, from a terminal.

### The network lock on Linux

The lock is one table of nftables, `inet tuntap`: `sudo nft list table inet
tuntap` shows it while the capture is on. No rule of ufw, of firewalld or of
another table is read or changed, and none of them can let through what the
lock stops. It lets through:

- the loopback, and the adapter;
- what tuntap sends on, by its mark, and the answers to it. Only a program
  with `CAP_NET_ADMIN` can set a mark, and such a program can take the lock
  off anyway;
- DHCP, of the accounts of the system alone and not of the CX processes, and
  the neighbour discovery of IPv6.

Everything else is stopped, of IPv4 and IPv6, going out and coming in: a
connection of TCP is refused at once, and a datagram of UDP gets an error at
once. **A session of SSH to the machine ends when the capture goes on.** What
passes through the machine is stopped too: containers and virtual machines
behind it have no network until the capture is off.

With the kill switch on, the rules stay when the server ends. The way out
without the server is `sudo tuntap kill-switch off`.

`nftables.service` takes every rule of the machine away when it is started again
or reads its file again, and so does `nft flush ruleset`. While tuntap runs, it puts
its rules back within some seconds. With the kill switch on, `tuntap-lock.service`
puts those of the kill switch back as soon as `nftables.service` is done, also when
tuntap does not run. After `nft flush ruleset` without tuntap, or when
`nftables.service` is stopped, nobody does: start tuntap, or type
`sudo systemctl restart tuntap-lock`.

### The account of the CX processes on Linux

Every CX process runs as `tuntap-cx`: an account of the system with no
password, no shell and no home, which `tuntap install` makes. No process is
started when the account cannot be had. What the section on macOS says of the
account holds here too: it is one account for all instances, so an instance can
read and change the files of another and end its processes, and the server keeps
the limit of the memory. The owner accepted that for Linux on 2026-12-28, as for
macOS; an account for each instance would close it. Instances that must not reach
each other belong on two machines until then. One thing is better: systemd ends
every CX process with the service, also when the server was killed.

### Tests that need root on Linux

    TUNTAP_SERVICE_TEST=1 sudo -E env PATH="$PATH" go test -run AsRoot -v ./...

Those of the network run in a network, and with an `/etc`, of their own: they
change nothing of the machine, and SSH to it goes on. The one of systemd makes
a service `tuntap` for some seconds, and skips where tuntap is installed.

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

    unzip skycoin-cx-tuntap-main.zip
    cd skycoin-cx-tuntap-main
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

2026-12-14: run again on macOS with Go 1.27.5, after M-Fixing, part 6
took the tunnel between machines out, on the ZIP of commit `caf77d9`
(the code and `vendor/`; made with `git archive`: 3364 files, 19 MB,
no `.git`).

- The builds, as on 2026-12-13: the network denied by the sandbox
  (`curl` in it could not resolve a name), a `PATH` with the folder of
  Go alone (`go` and `gofmt`), and each of the seven targets from an
  empty build cache and an empty module cache. All seven were built, in
  11 to 15 seconds, and the module cache held no file after.
- The program for the machine itself ran: `tuntap version` printed
  `tuntap 0.0.0`.
- `go run ./tools/check` ended with "all checks passed": 17 packages
  with tests (22 before part 6), none failed, and no file in the module
  cache. The sandbox let through only what stays on the machine.

2026-12-21, with M7: `darwin/arm64` and `darwin/amd64` were built on a
Mac with Apple Silicon, with Go 1.27.5, from a fresh clone of the code
of `7705122`, with the network denied by the sandbox and an empty module
cache and build cache. Each built, and the module cache held one file
after each, the version of the commit. The program for the machine ran:
`tuntap version` printed `tuntap 0.0.0`, and its `cx` printed `CX
version 0.9.0-alpha2 darwin/arm64`. The Intel build was not run that
day.

2026-12-21, at the end of M7, with the window: `darwin/arm64`,
`darwin/amd64` and `windows/amd64` were built in the same way, from a
fresh clone of the code of `0fa6ce8`. Each built, and the module cache
held one file after each, the version of the commit. `go version -m`
says of the program of darwin/arm64 that it has `CGO_ENABLED=0` and the
tags `production,purego`, and of the one of windows/amd64 that it has
`CGO_ENABLED=0` and the tag `production`. Run as the user, without
root, the window of darwin/arm64 says that it needs the rights and does
not start, with the code 1. The other targets were built by the CI of
the pull request.

2026-12-28, with M9: `linux/amd64` and `linux/arm64` were built on Ubuntu
26.04 with Go 1.27.5, from a ZIP of the working tree before its commit (no
`.git`), in a network namespace with nothing but the loopback (`curl` in it
could not resolve a name), with a `PATH` with the folder of Go alone, and from
an empty module cache and build cache. Each built in under a minute, and the
module cache held no file after. The program for the machine ran: `tuntap
version` printed `tuntap 0.0.0`, and its `cx` printed `CX version
0.9.0-alpha2 linux/amd64`. A Mac made the same two programs from the same ZIP,
byte for byte. `go run ./tools/check` ended there with "all checks passed": 24
packages with tests, and no file in the module cache. The program for ARM64 was
not run.

2026-12-28, with the window of Linux: the same two targets, in the same way, from
a ZIP of the code of `5727e18`. Each built `tuntap` and `tuntap-window`, the Mac
made the same four programs byte for byte, and the module cache held no file.
`go run ./tools/check` ended with "all checks passed" on both machines, from the
working tree.

2026-12-28, at the end of M9: the same two targets, from the ZIP of `e0874a5`, on
a Mac and on Ubuntu 26.04 for ARM64 in a virtual machine, there in a network
namespace without a network. Both made the same four programs byte for byte, and
the module cache held no file. The program for ARM64 was installed there and ran.
`go run ./tools/check` ended with "all checks passed" on both, from the working
tree.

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
  any build configuration, and the tools of `go.mod`. A module that one
  of ours lists in its `go.mod` stays out of `vendor/` while nothing
  imports it.
- `go list -deps ./cmd/tuntap` names `vendor/golang.org/x/crypto/...`
  packages on every target: those are the copies in the standard library,
  which `crypto/tls` uses, and not ours.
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
  64-bit Windows only in M5. M7 takes that backend for macOS (the tag
  `purego`), by the owner's decision of 2026-12-21
  (`docs/design/M7-macos.md`); what it brings beside is `purego`
  below.
- What Wails brings: `github.com/coder/websocket` v1.8.14 (ISC),
  `github.com/go-ole/go-ole` v1.3.0 (MIT),
  `github.com/ebitengine/purego` v0.11.1 (Apache-2.0; for the backend
  of the window that needs no cgo, on macOS since M7),
  `github.com/godbus/dbus/v5` v5.2.2 (BSD-2-Clause) and
  `golang.org/x/term` v0.48.0 (BSD-3-Clause). None of them is imported
  by our code.
- `github.com/BurntSushi/toml` moved from v1.4.1-0.20240526193622 to
  v1.6.0 (MIT), because the `go.mod` of Wails requires it. We do not
  import it ourselves; it comes with the tools.
- `vendor/` grew from 12 MB (1272 files) to 23 MB (2252 files).

## Code from others in `internal/`

Three packages are code that was taken over from others, moved here and
not rewritten (2026-12-15):

- `internal/tun`, the library of the adapter: Wintun on Windows, utun on
  macOS, `/dev/net/tun` on Linux. With it `internal/tun/tuntest`, a
  helper of our tests, and `internal/tun/rwcancel`, for Linux.
- `internal/ipc/namedpipe`, the named pipe of the local API.
- `internal/netcfg/winipcfg`, the addresses and the routes of Windows.

`third_party/MANIFEST.txt` has for each file where it comes from, at
which version, and every line that changed. The licence stands next to
the files, and each file keeps its copyright line. Such a file is not
made better here: a fault is fixed, with a line in `MANIFEST.txt` that
says what changed, and the complaints in `tools/check/taken.go` are
brought up to date with it.

These files are in no module. So no update brings a fix of them, and
`govulncheck` does not see them. The security review of every milestone
compares them with where they come from, and it is done once more before
a release (playbook, 8.2): what was fixed there since the version in
`MANIFEST.txt` is read, and a fault that is ours too is fixed as above.
On 2026-12-16 nothing had changed there in these files since the
versions that were taken.

### What is left of the WireGuard project

tuntap has nothing to do with WireGuard: the program has no package of
it on any target, and `tools/check` holds that. Two things of the people
who make it cannot go:

- **The driver of the adapter on Windows is Wintun**: `wintun.dll` in
  `third_party/`, and its Go package `golang.zx2c4.com/wintun` in
  `vendor/`. The WireGuard project makes it. It is a TUN driver and no
  VPN: it gives the machine a network card that ends in a program.
  Windows has no other one without a driver of our own.
- **The copyright lines** of the files above. Their licences ask to keep
  them.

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
`arm64`, `cx` for macOS `amd64` and `arm64` (M7), `cx` for Android
(`android-arm64`, M8), and its `LICENSE.txt`. The CX repository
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

The two `cx` of macOS are the programs of the release archives for
`darwin-amd64` and `darwin-arm64`, checked against `SHA256SUMS` and
against the hashes in `MANIFEST.txt`. The one for `arm64` was built
again from the sources with Go 1.27.4, as above with `GOOS=darwin`, and
is the same byte for byte. Where they come from is in the files too: `go version -m cx` names the module
`github.com/skycoin/skycoin-cx v0.9.0-alpha2`, the revision
`020a6bf21557474977290dbf4029217b41eb8ce6` with nothing modified, Go
1.27.4, `CGO_ENABLED=0` and `-trimpath`, as the build information of
the two `cx.exe` does.

The two `cx` of Linux are the programs of the release archives for
`linux-amd64` and `linux-arm64`, checked in the same way on 2026-12-28.
The one for `arm64` was built again in the same way too.

The `cx` of Android is in no release of CX, so it was built for this
repository, on 2026-12-24, with Go 1.27.5, the version of our `go.mod`. In
the clone from above:

    GOOS=android GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=vendor \
      go build -trimpath -ldflags="-s -X main.VERSION=0.9.0-alpha2" \
      -tags="netgo osusergo" -o cx ./t11-cx-command-cx

It gives the SHA-256 of `MANIFEST.txt`, in any folder. A new version of CX
or of Go needs a new build, unless the CX project publishes one.

The real-CX tests (`internal/svc`) and the CX-load benchmark
(`internal/engine`) take the `cx` of `third_party/` for the system and
the processor of the machine, on Windows, on macOS and on Linux. On
another system build `cx` for the host with the command above and pass its path
in `TUNTAP_CX`:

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
`tuntap`). Start the command prompt with "Run as administrator". On macOS
the message is **"Only root can control tuntap on macOS"**: start the
command with `sudo`.

**"The tuntap service is not running"** (from any command). Start it
with `net start tuntap`, and on macOS with `sudo tuntap service start`.
When it is not installed, run `tuntap install`.

**"the program files are not in Program Files"** (from `tuntap
install`). The programs must be in the folder `tuntap` in Program
Files. See "Running on Windows". On macOS the folder is
`/Library/PrivilegedHelperTools/tuntap` ("Install on macOS").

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
starts the service again after a while, and it fails again until that
is fixed. On macOS the reason is in `tuntap.log`, or in `output.log`, of
`/Library/Application Support/tuntap`, and `sudo launchctl print
system/com.skycoin.tuntap` says how the service ended.

**The service is "running" but there is no adapter.** Run `tuntap
status`: it shows the error of the last `up`. After a boot the server
tries for five minutes to make the adapter; while it does, `status`
says so. The log has the details, and on Windows the Event Viewer too.

**"the MTU ... is outside 576 to 1984"** (from `tuntap up`, as
`config.json: invalid config: mtu ... is outside 576 to 1984`). Give
the adapter an `mtu` in between.

**The adapter stops when it cannot be read.** The adapter was removed
by hand, or its driver went away. The server brings the adapter up
again on its own when it was up for a minute or more; before that,
`tuntap up` does it. The setting in `config.json` stays "up".

**"context canceled"** (from `tuntap up`). Another `up` or a `down`
ended this one: an `up` that runs ends when a newer one comes, so that
nobody waits for the minutes of a boot. When the newer one was an `up`,
it brings the adapter up, which is what both asked for: ask `status`.

**"Request timed out." from a ping or a connection that goes through
the adapter, while `status` shows it up.** Two things drop a packet
without a word: the lists of the filter and Windows Firewall. `tuntap
conns` says which. An entry with `deny (default)`: the address is in
neither list, and the default is "deny"; `tuntap allow add <rule>` lets
it pass. An entry with `deny` alone: a rule of the deny list names it,
`tuntap deny list` shows the rules, and `tuntap deny remove <rule>` takes
one out. An entry with `allow`
and no answer: Windows Firewall did not let the answer come in. The
rule `tuntap tunnel` could not be made, and `status` shows a warning
(next entry); or a block rule stops it; or the rule `tuntap tunnel` is
off, which lasts until the next `up`. To see what the firewall drops,
switch its log on (`Set-NetFirewallProfile -LogBlocked True`): it is
`C:\Windows\System32\LogFiles\Firewall\pfirewall.log`, and a dropped
packet of the adapter has an address of the adapter in it.

**"config.json: invalid config: it is written in UTF-16 or in UTF-32
..."** (from `tuntap up` or `down`, or in `status`). An editor or a
redirection of Windows PowerShell saved the file in UTF-16. Save it as
UTF-8. A byte order mark in front of the file is passed over.

**"Warning: the firewall rule for the adapter "tuntap" could not be
made"** (from `tuntap status`). The adapter is up, but Windows
Firewall lets nothing come in on it: nothing reaches this machine
through the adapter, whatever the lists say. The Windows Firewall
service must run. `tuntap down` and `up` try again.

**"the firewall rule of the tunnel could not be taken away"** (from
`tuntap down`, or from the server when it stopped: the adapter is down,
or goes on being down). A rule named `tuntap tunnel` is still in
Windows Firewall. It matches no interface while the adapter is away,
and the next `up` takes every rule with its name away and makes the
rule anew. As above, the Windows Firewall service must run. `tuntap
status` shows a warning when a start of the server could not take it
away.

**'it is neither an address nor a network, like "10.10.0.1" or
"10.10.0.0/24"'**, **"10.10.0.9/24 has bits after the network; write it
as 10.10.0.0/24"**, **"::ffff:10.10.0.1 is an IPv6 form of an IPv4
address; write it as 10.10.0.1"** or **"... has a zone, which the
address of a rule cannot have"** (from `allow add`, `deny add`,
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

**"config.json: invalid config: it has version N, and this program
reads versions 1 to 14"** (from `tuntap up`, or in `status`). The file
was written by a program that is newer than this one. Put back a file
this program reads: a file of version 1 to 14.
