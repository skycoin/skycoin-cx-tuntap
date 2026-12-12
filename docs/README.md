# The documents of tuntap

Start with the tutorial. The manual has everything else.

## To use tuntap

| Document | What is in it |
|----------|---------------|
| [`TUTORIAL.md`](TUTORIAL.md) | Two Windows machines, step by step, from the build to a CX program of the hub that a client starts |
| [`USING.md`](USING.md) | The three ways to use tuntap, in pictures: the window tab by tab, the command line of the window (`Ctrl+K`), and the main commands of the terminal; and how to switch the tunnel to SSH |
| [`BUILD.md`](BUILD.md) | The manual. It began as the build instructions and kept the name |

The manual, by what you want to do:

| To | Read |
|----|------|
| Build the program, for any system | [Build](BUILD.md#build), [Build environment](BUILD.md#build-environment), [What must be installed](BUILD.md#what-must-be-installed) |
| Install it on Windows | [Install](BUILD.md#install) |
| Look up a command | [The commands](BUILD.md#the-commands) |
| Find a file, a log, a rule or a task of tuntap on the machine | [What is where](BUILD.md#what-is-where) |
| Change a setting | [config.json](BUILD.md#configjson) |
| Know about the key of a machine | [private.key](BUILD.md#privatekey) |
| Connect a hub and its clients | [Two machines](BUILD.md#two-machines) |
| Say what may pass | [The lists](BUILD.md#the-lists) |
| Send all traffic through the hub | [Full-tunnel mode and the kill switch](BUILD.md#full-tunnel-mode-and-the-kill-switch-m6) |
| Use the tunnel on a network that lets no UDP pass | [The tunnel over SSH](BUILD.md#the-tunnel-over-ssh), and in pictures [`USING.md`](USING.md#4-the-tunnel-over-ssh) |
| Run CX programs: alone, through the tunnel, with events, with control, from another machine | [CX programs](BUILD.md#cx-programs) |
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
| [`design/CX-and-the-tunnel.md`](design/CX-and-the-tunnel.md) | CX programs that use the tunnel, are told of it, change it, and are started from another machine |
| [`design/M5-desktop-gui.md`](design/M5-desktop-gui.md) | The window |
| [`design/M6-one-program.md`](design/M6-one-program.md) | One program for the service, the commands and the window |
| [`design/M6-all-traffic.md`](design/M6-all-traffic.md) | The full tunnel, the network lock, the kill switch, the hub that forwards |
| [`design/SSH-transport.md`](design/SSH-transport.md) | The second transport: the tunnel over SSH (TCP), how its keys are made of the keys of the machines, and what was run |

## To know what was done, and what was found

| Document | What is in it |
|----------|---------------|
| [`tuntap-playbook.txt`](tuntap-playbook.txt) | The plan: the rules of the project, every milestone with its work and its "done when" list |
| [`steps.txt`](steps.txt) | Every step of the plan, with what was run for it and when |
| [`HISTORY.md`](HISTORY.md) | What was built, milestone by milestone, as the README said it until 2026-12-12 |
| [`reviews/`](reviews) | The code review (`R0` to `R6`) and the security review (`S0` to `S6`) of each milestone, with every finding and what was done about it. [`S-manual-SSH-and-CX.md`](reviews/S-manual-SSH-and-CX.md) is the manual for the security review of the tunnel over SSH and of the newest CX parts; the review was made on 2026-12-12 and 13, on the code and on the two Windows machines ([`S-SSH.md`](reviews/S-SSH.md) passes, with two medium findings open; [`S-CX-tunnel.md`](reviews/S-CX-tunnel.md) fails on two high findings in the control of the CX programs) |

What does not work yet, and what comes next, is in the
[`README.md`](../README.md) of the repository.
