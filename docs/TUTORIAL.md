# tuntap tutorial: one Windows machine

This goes from nothing to tuntap running on one Windows machine, and
then through everything tuntap does on it: the lists, the traffic of
the machine, CX programs, and a CX program that changes the lists.

Each part builds on the one before. The manual,
[`BUILD.md`](BUILD.md), has every option and every error; each part
names its section there.

- [What you need](#what-you-need)
- [1. Build the program](#1-build-the-program)
- [2. Install it](#2-install-it)
- [3. What `tuntap status` says](#3-what-tuntap-status-says)
- [4. Say what may pass](#4-say-what-may-pass)
- [5. Capture the traffic of the machine](#5-capture-the-traffic-of-the-machine)
- [6. The window](#6-the-window)
- [7. The kill switch](#7-the-kill-switch)
- [8. A first CX program](#8-a-first-cx-program)
- [9. A CX program that is told what happens](#9-a-cx-program-that-is-told-what-happens)
- [10. A CX program that changes the lists](#10-a-cx-program-that-changes-the-lists)
- [11. Take it off again](#11-take-it-off-again)
- [When a step fails](#when-a-step-fails)

## What you need

- One machine with Windows 10 or Windows 11, 64-bit.
- The rights of an administrator on it.
- To build: Go 1.27.5, on Windows, macOS or Linux. Nothing else, and
  no internet connection.

**How to type a command.** Every command needs a terminal that runs as
administrator: right-click "Command Prompt" or "PowerShell" and choose
"Run as administrator". `tuntap.exe` has no console of its own, so:

- In cmd the answer is on the screen, and the prompt comes back before
  it. Press Enter once to see the prompt again.
- In PowerShell, end a command with `| Out-Host`, as
  `tuntap status | Out-Host`. Then PowerShell waits for the answer.

## 1. Build the program

On any machine with [Go](https://go.dev/dl/) 1.27.5. It must be
exactly this version, the one of the `toolchain` line in `go.mod`; the
build says so when it is another one.

Get the source: download the repository as a ZIP file (on GitHub:
"Code", then "Download ZIP") and unpack it. Git is not needed; with Git,
`git clone https://github.com/skycoin/tuntap.git` gives the same files.
From here on the machine needs no internet connection.

In the folder of the source, on macOS or Linux:

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off
    go run ./tools/build -os windows -arch amd64

On Windows, in PowerShell:

    $env:GOFLAGS = "-mod=vendor"; $env:GOPROXY = "off"; $env:GOTOOLCHAIN = "local"; $env:CGO_ENABLED = "0"; $env:GOWORK = "off"
    go run ./tools/build -os windows -arch amd64

Nothing is downloaded: everything the build takes is in the folder
([the proof](BUILD.md#from-the-zip-file-without-git)). The folder
`out/windows_amd64` now holds:

    tuntap.exe        the program
    wintun.dll        the driver of the adapter, from WireGuard LLC
    cx.exe            the program that runs CX programs
    cx\examples\      five example programs of CX
    LICENSE.txt, LICENSE-cx.txt

Manual: [Build](BUILD.md#build).

## 2. Install it

1. Copy the folder `out/windows_amd64`, with what is in it, to
   `C:\Program Files\tuntap`. It must be this folder: `install` refuses
   every other one.
2. In a terminal that runs as administrator:

       "C:\Program Files\tuntap\tuntap.exe" install

   The answer begins with:

       The service "tuntap" is installed and running. It starts again after a reboot.

   and says where the program, the `.cx` files, `config.json` and the
   log are.

3. Open a new terminal as administrator. From now on the command is
   `tuntap`.

`install` made the service `tuntap`, the folder
`C:\ProgramData\tuntap` with `config.json`, and the adapter `tuntap`.
It is up, with the address `10.10.0.2` and the network `10.10.0.0/24`.
The program opens no port, and no key is made or asked for.

Manual: [Install](BUILD.md#install), [What is where](BUILD.md#what-is-where).

## 3. What `tuntap status` says

    tuntap status

    State:    up
    Adapter:  tuntap
    Address:  10.10.0.2
    Routes:   10.10.0.0/24
    MTU:      1420
    Filter:   default deny
    Allow:    (none)
    Deny:     (none)
    Version:  0.0.0

The routes of a new installation hold the network of the adapter
alone. Nothing comes to tuntap but what is sent to that network: that
is for a test. The filter has the default "deny" and no rule, so
nothing is passed on.

A machine can have a second address, of the other family: `status`
then says `Also:` with it, next to `Address:`. Under full-tunnel mode
(part 5) `status` says `Full tunnel:`, `Kill switch:`, `Lock:` and
`DNS:` as well.

Manual: [The commands](BUILD.md#the-commands).

## 4. Say what may pass

A rule is an address (`10.10.0.9`) or a network (`10.10.0.0/24`), and
when you name them, a protocol (`tcp`, `udp` or `icmp`) and a port, as
`10.0.0.0/8 tcp 443` or `0.0.0.0/0 udp 6881-6999`. A rule without a
protocol is for every protocol and every port.

One that was shown on a machine: stop plain HTTP for every program of
the machine, and let HTTPS go on.

    tuntap deny add 0.0.0.0/0 tcp 80

The rule holds at once, and it is saved in `config.json`. A page over
`http://` does not load; the same page over `https://` does. `ping`
goes on: it is not tcp. Take the rule away again:

    tuntap deny remove 0.0.0.0/0 tcp 80

    tuntap allow list
    tuntap deny list

The deny list wins over the allow list: what one rule of the deny list
names is dropped, whatever the allow list says.

Manual: [The lists](BUILD.md#the-lists).

## 5. Capture the traffic of the machine

Capture is what tuntap is for: all traffic of the machine comes into
the adapter, and what the lists let through leaves by the network
card, in the name of the machine.

**Read this first.** A wrong setting here can cut the machine off from
its network. Try it on a machine whose keyboard you can reach. To get
the network back at any time, at that keyboard:

    tuntap kill-switch off
    tuntap down

1. Open `C:\ProgramData\tuntap\config.json` in an editor that runs as
   administrator. Give `routes` the route to everything next to the
   network of the adapter, and `dns` a server outside that network:

       "routes": [
         "0.0.0.0/0",
         "10.10.0.0/24"
       ],
       "dns": ["1.1.1.1"],

   The file refuses a route to everything without the network of the
   adapter next to it, and a DNS server inside the network of the
   adapter, and says why.

2. Apply it:

       tuntap down
       tuntap up

`tuntap status` now says, under the lists:

    Full tunnel: on
    Kill switch: off
    Lock:        on
    DNS:         1.1.1.1

The network lock stops what would go around the adapter, and lets
tuntap itself through, to send on by the card. A page loads in the
browser, and names are looked up through the adapter.

**What passed, and what was dropped.** `tuntap conns` shows it, the
newest first: the addresses, the ports, when a packet was seen first
and last, and how many there were. Never what was in a packet.

    tuntap conns

    Connections: 64
    Verdict  Dir  Protocol  Source           Destination         First seen  Last seen  Packets  Bytes

A row of the table is one direction of one connection, as
`allow out tcp 10.10.0.2:52970 104.20.23.154:443`: the source is the
address of the adapter, and the destination is where the program of
the machine went to. The count above and the row are of the machine
that the runs of 2026-12-13 were on, under the lock: it held 64
entries, and one page of its browser took 10 packets out and 837 B,
with 14 packets and 5.9 kB back. With the default "deny" and no rule,
nothing leaves the machine: allow what should pass, as in part 4, or
change the default in `config.json`.

To go back to the network of the adapter alone, take `"0.0.0.0/0"`
out of `routes` again, then `tuntap down` and `tuntap up`.

Manual: [Full-tunnel mode and the kill switch](BUILD.md#full-tunnel-mode-and-the-kill-switch-m6).

## 6. The window

Type `tuntap` without a word, or double-click `tuntap.exe`. Windows
asks once for the rights of an administrator, and the sign of the
adapter is in the tray.

- A click on the sign opens the window: the state of the adapter with
  the button for what is to do ("Bring up", "Take down"), and the tabs
  Lists, Traffic and Programs.
- Every form says under it the command that it runs. Under the tabs is
  the command line (`Ctrl+K`), with every command of the terminal.
- Before the window changes anything, a box asks with the command that
  would run. Answer No to a change that you did not ask for.
- "..." has "Open config.json", "Open the CX folder", "Keep open as a
  window" and "Start at sign-in", and the DNS servers and the kill
  switch of full-tunnel mode, with a button.

Closing the window does not stop the adapter: the service runs on.

Each tab, each form and the command line of the window are described in
[`USING.md`](USING.md).

Manual: [The program of the tray](BUILD.md#the-program-of-the-tray).

## 7. The kill switch

The kill switch says what happens when the adapter goes down by
itself, as when the service dies:

    tuntap kill-switch on      then nothing leaves the machine until the adapter is up again
    tuntap kill-switch off     then the machine uses its network as before (the default)
    tuntap kill-switch         says which it is

`tuntap down` takes the adapter and the lock away, whatever the switch
says. `tuntap kill-switch off` works also when the service does not
run: with the switch on and the server dead, nothing leaves the
machine, and that is the way back.

Manual: [Full-tunnel mode and the kill switch](BUILD.md#full-tunnel-mode-and-the-kill-switch-m6).

## 8. A first CX program

tuntap runs programs of [CX](https://github.com/skycoin/skycoin-cx)
next to the adapter, each in a process of its own. The `.cx` files are
in `C:\Program Files\tuntap\cx`, where only administrators can write,
and the build put five examples there.

    tuntap cx files

    examples/control.cx
    examples/echo-client.cx
    examples/echo-server.cx
    examples/events.cx
    examples/hello.cx

Run one once, and read what it printed:

    tuntap cx run examples/hello.cx
    tuntap cx logs hello

    Hello World!

A run is named after its file. To keep a program, save it as an
instance with a name. An instance is in `config.json`, and it can
start with the service and start again after a failure:

    tuntap cx add -autostart -restart on-failure worker examples/hello.cx
    tuntap cx start worker
    tuntap cx list
    tuntap cx logs worker
    tuntap cx stop worker
    tuntap cx remove worker

Your own program goes into `C:\Program Files\tuntap\cx` as a `.cx`
file, and what comes after the file name in `cx add` and `cx run` is
given to the program as its arguments.

A CX program is code from others, so tuntap gives it little: it runs
as `LOCAL SERVICE` with a restricted token, it can write only in the
folder of its instance, and it gets the network, events or control
only when you say so for that instance. The next parts show each.

Manual: [CX programs](BUILD.md#cx-programs).

## 9. A CX program that is told what happens

With `-events` the server writes a line on the input of the program
for each thing that happens. The example prints what it reads.

    tuntap cx run -events tunnel,conns examples/events.cx

It prints `waiting for events`, and then a line for each event:

| Kind | The program is told |
|------|---------------------|
| `tunnel` | `event tunnel up` or `event tunnel down`, for the adapter |
| `conns` | `event conn open ...` and `event conn close ...`, for a connection that is first seen, or is gone: the verdict, the direction, the protocol, and the two ends with their ports, as `event conn open allow out tcp 10.10.0.2 52970 104.20.23.154 443`. Never what was in a packet |

A program that is started is first told how things are: the adapter
up or down. What is open already is not told again. The lines come up
to a second after the fact. No packet waits for the program, and a
program that reads too slowly loses lines: it reads
`event lost <n>` where they are missing.

    tuntap cx logs events

Manual: [CX programs](BUILD.md#cx-programs), "A program that is told
what happens".

## 10. A CX program that changes the lists

With `-control` a program may ask the server for what the words say.
It asks with a line of its output that begins with `@tuntap `, and
reads the answer as one line of its input. The example asks what its
arguments say.

    tuntap cx run -control status examples/control.cx status
    tuntap cx logs control

    @tuntap status
    answer: ok state=up address=10.10.0.2

| Word | What the program may ask |
|------|--------------------------|
| `status` | `status`, `allow list`, `deny list` |
| `lists` | `allow add`, `allow remove`, `deny add`, `deny remove` |
| `tunnel` | `up`, `down` |

A program without the word is refused. With `-control status` this
changes nothing:

    tuntap cx run -control status examples/control.cx deny add 0.0.0.0/0 tcp 80
    tuntap cx logs control

    @tuntap deny add 0.0.0.0/0 tcp 80
    answer: refused the instance may not ask "deny add": its control has not the word lists

With `-control lists` the same program puts the rule on, and plain
HTTP stops, as in part 4:

    tuntap cx run -control lists examples/control.cx deny add 0.0.0.0/0 tcp 80

Take the rule away with `tuntap deny remove 0.0.0.0/0 tcp 80`.

Events and control together make a program that watches the traffic
and decides who may pass. Give a word as you would give the command:
the program is still code from others.

Manual: [CX programs](BUILD.md#cx-programs), "A program that asks the
server".

## 11. Take it off again

    tuntap uninstall

This stops the service and removes it, with the adapter, the rules in
Windows Firewall, the task of "Start at sign-in" and the entry in the
PATH. The answer says what stays: the program files, and the folder
`C:\ProgramData\tuntap` with `config.json` and the log, and a
`private.key` where a program of before left one. Delete the two
folders to remove everything. The driver of Wintun stays in the driver
store of Windows, since another program may use it.

## When a step fails

| What you see | What to look at |
|--------------|-----------------|
| `Access is denied. Only an administrator can control tuntap` | The terminal does not run as administrator. |
| `The tuntap service is not running` | `tuntap service start`, or `tuntap install` when it was never installed. |
| No answer to a command in PowerShell | End the command with `\| Out-Host`. |
| `tuntap status` shows an error of `config.json` | The file has a mistake, and the message names it. Correct it, then `tuntap up`. |
| A page does not load under capture | The lists. `tuntap conns` shows the connection with `deny` where it is dropped; `tuntap allow add <rule>` there, or change the default in `config.json`. |
| `wintun.dll was not found` | The file must be next to `tuntap.exe`: copy it from the build output. |
| The network is gone after part 5 | At the keyboard of the machine: `tuntap kill-switch off`, then `tuntap down`. |

Every message of the program, with what it means, is in the manual:
[When something fails](BUILD.md#when-something-fails). The log of the
service is `C:\ProgramData\tuntap\tuntap.log`.
