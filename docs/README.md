# The documents of skycoin-cx-tuntap

The program of this repository is named `tuntap`, and the documents
call it so. Start with the user guide. The manual has everything else.

## To use tuntap

| Document | What is in it |
|----------|---------------|
| [`USER-GUIDE.md`](USER-GUIDE.md) | For who downloads it: install, the first five minutes, rules, the phone, update, uninstall |
| [`ADMIN-GUIDE.md`](ADMIN-GUIDE.md) | For who looks after machines: install without questions, settings, watching, saving, updates, and a machine that has no network |
| [`../SECURITY.md`](../SECURITY.md) | How to report a problem of security, and what the program promises |
| [`TUTORIAL.md`](TUTORIAL.md) | One Windows machine, step by step, from the build to a CX program that changes the lists |
| [`USING.md`](USING.md) | The three ways to use tuntap: the window tab by tab, the command line of the window (`Ctrl+K`), and the main commands of the terminal. On macOS the window is started from a terminal, with `sudo tuntap` |
| [`BUILD.md`](BUILD.md) | The manual. It began as the build instructions and kept the name |

The manual, by what you want to do:

| To | Read |
|----|------|
| Build the program, for any system | [Build](BUILD.md#build), [Build environment](BUILD.md#build-environment), [What must be installed](BUILD.md#what-must-be-installed) |
| Install it on Windows | [Install](BUILD.md#install) |
| Install it on macOS, and see what differs there | [Running on macOS](BUILD.md#running-on-macos), [Install on macOS](BUILD.md#install-on-macos), [What is where on macOS](BUILD.md#what-is-where-on-macos) |
| Run the tests that need root on macOS | [Tests that need root on macOS](BUILD.md#tests-that-need-root-on-macos) |
| Look up a command | [The commands](BUILD.md#the-commands) |
| Find a file, a log, a rule or a task of tuntap on the machine | [What is where](BUILD.md#what-is-where) |
| Change a setting | [config.json](BUILD.md#configjson) |
| Say what may pass | [The lists](BUILD.md#the-lists) |
| Capture the traffic of the machine | [The capture, and the kill switch](BUILD.md#the-capture-and-the-kill-switch-m6) |
| Run CX programs: alone, with events, with control | [CX programs](BUILD.md#cx-programs) |
| Use the window | [`USING.md`](USING.md), and for an administrator [The program of the tray](BUILD.md#the-program-of-the-tray) |
| Call the service from a program of your own | [The local API](BUILD.md#the-local-api) |
| Understand a message of the program | [When something fails](BUILD.md#when-something-fails) |
| Build from the ZIP file of the repository, without Git and without the network | [What must be installed](BUILD.md#what-must-be-installed), [From the ZIP file, without Git](BUILD.md#from-the-zip-file-without-git) |
| Check the code, or change what the build takes from others | [Check](BUILD.md#check), [Proof of the offline build](BUILD.md#proof-of-the-offline-build), [Adding or changing a Go dependency](BUILD.md#adding-or-changing-a-go-dependency), [Adding or changing a file from others](BUILD.md#adding-or-changing-a-file-from-others) |

## To know why it is as it is

| Document | What is in it |
|----------|---------------|
| [`tuntap-design-proposal.txt`](tuntap-design-proposal.txt) | The design of the whole |
| [`design/M3-allow-deny-lists.md`](design/M3-allow-deny-lists.md) | The filter and the lists |
| [`design/M4-cx-manager.md`](design/M4-cx-manager.md) | How CX programs are run, and what a CX process may do |
| [`design/CX-and-the-tunnel.md`](design/CX-and-the-tunnel.md) | CX programs that use the network, are told what happens, and change the lists. A dated line at its top says that the tunnel between machines was taken out |
| [`design/M5-desktop-gui.md`](design/M5-desktop-gui.md) | The window |
| [`design/M6-one-program.md`](design/M6-one-program.md) | One program for the service, the commands and the window |
| [`design/M6-all-traffic.md`](design/M6-all-traffic.md) | Full-tunnel mode, the network lock and the kill switch. A dated line at its top says that the tunnel between machines was taken out |
| [`design/SSH-transport.md`](design/SSH-transport.md) | The transport over SSH. A dated line at its top says that the tunnel between machines was taken out |
| [`design/M-Fixing.md`](design/M-Fixing.md) | The next step, written before its code: the adapter ends in the program on the same machine, a CX program decides about each connection, and the tunnel between machines is taken out. Parts 1 to 6 are coded |
| [`design/M8-android.md`](design/M8-android.md) | Android, written before its code: the app, the program without cgo, the build |
| [`BUILD.md`](BUILD.md), "Running on macOS" | What M7 brings to the Mac, and what is not there: the service of launchd, the lock in pf, the account of the CX processes |

## To know what was done, and what was found

| Document | What is in it |
|----------|---------------|
| [`tuntap-playbook.txt`](tuntap-playbook.txt) | The plan: the rules of the project, every milestone with its work and its "done when" list |
| [`steps.txt`](steps.txt) | Every step of the plan, with what was run for it and when |
| [`HISTORY.md`](HISTORY.md) | What was built, milestone by milestone, as the README said it until 2026-12-12 |

What does not work yet, and what comes next, is in the
[`README.md`](../README.md) of the repository.
