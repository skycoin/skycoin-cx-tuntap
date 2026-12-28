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
- [9. A CX program that decides](#9-a-cx-program-that-decides)
- [10. A CX program that is the end of a connection](#10-a-cx-program-that-is-the-end-of-a-connection)
- [11. A CX program that opens a port](#11-a-cx-program-that-opens-a-port)
- [12. A CX program that forwards](#12-a-cx-program-that-forwards)
- [13. A CX program that is told what happens](#13-a-cx-program-that-is-told-what-happens)
- [14. A CX program that changes the lists](#14-a-cx-program-that-changes-the-lists)
- [15. Capture off, and take it off again](#15-capture-off-and-take-it-off-again)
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
`git clone https://github.com/skycoin/skycoin-cx-tuntap.git` gives the
same files.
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
    cx\examples\      nine example programs of CX
    LICENSE.txt       the licence of tuntap, and three of what is from others:
                      LICENSE-wintun.txt, LICENSE-cx.txt and LICENSES-OTHERS.txt

Manual: [Build](BUILD.md#build).

## 2. Install it

1. Copy the folder `out/windows_amd64`, with what is in it, to
   `C:\Program Files\tuntap`. It must be this folder: `install` refuses
   every other one.
2. In a terminal that runs as administrator:

       "C:\Program Files\tuntap\tuntap.exe" install

   In PowerShell a program whose path is in quotes is started with `&`:

       & "C:\Program Files\tuntap\tuntap.exe" install | Out-Host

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
    Capture:  off
    Version:  0.0.0

The routes of a new installation hold the network of the adapter
alone. Nothing comes to tuntap but what is sent to that network: that
is for a test. The filter has the default "deny" and no rule, so
nothing is passed on. `Capture: off` says that the traffic of the
machine is not captured; when an instance that decides runs, `status`
says `Decides:` with its name.

A machine can have a second address, of the other family: `status`
then says `Also:` with it, next to `Address:`. With the capture on
(part 5 of the tutorial) `status` says `Kill switch:`, `Lock:` and `DNS:` as well.

Manual: [The commands](BUILD.md#the-commands).

## 4. Say what may pass

A rule is an address (`10.10.0.9`) or a network (`10.10.0.0/24`), and
when you name them, a protocol (`tcp`, `udp` or `icmp`) and a port, as
`10.0.0.0/8 tcp 443` or `0.0.0.0/0 udp 6881-6999`. A rule without a
protocol is for every protocol and every port.

A rule that stops plain HTTP to every address, and says nothing of
HTTPS:

    tuntap deny add 0.0.0.0/0 tcp 80
    tuntap deny list

    0.0.0.0/0 tcp 80

The rule holds at once for what comes into the adapter, and it is saved
in `config.json`. Today that is the network of the adapter alone; the
next part brings all traffic of the machine there, and the rule shows
what it does. Take it away again:

    tuntap deny remove 0.0.0.0/0 tcp 80

The deny list wins over the allow list: what one rule of the deny list
names is dropped, whatever the allow list says.

Manual: [The lists](BUILD.md#the-lists).

## 5. Capture the traffic of the machine

Capture is what tuntap is for: all traffic of the machine comes into
the adapter, and what the lists let through leaves by the network
card, in the name of the machine.

**Read this first.** While the capture is on, nothing comes into the
machine from outside, so a session from another machine ends there.
And with the default "deny" and no rule, nothing leaves. Try it on a
machine whose keyboard you can reach. To get the network back at any
time, at that keyboard:

    tuntap capture off

Say what may pass first, then turn the capture on:

    tuntap allow add 0.0.0.0/0
    tuntap capture on

    The traffic of the machine is captured: what its programs send
    comes into the adapter, and what the lists let through goes on by
    the network card. Nothing comes into the machine from outside
    while it is on, so a session from another machine ends there.
    What the lists let through leaves by the network card.

`tuntap status` now says, under the lists:

    Capture:  on
    Kill switch: off
    Lock:        on
    DNS:         1.1.1.1, 8.8.8.8

The routes to everything are on the adapter (`Routes:` says them next
to the network of the adapter), the network lock stops what would go
around it, and lets tuntap itself through, to send on by the card. The
DNS servers of the adapter are on it: with none in `config.json`, the
defaults are used. A network that the machine is in by a card, as
`192.168.1.0/24`, is decided as everything else is, and still reaches
the machine: tuntap makes a route for it into the adapter while the
capture is on, and takes it away when the capture is off.

A page loads in the browser, and names are looked up through the
adapter. With the default "deny" and no rule, the answer says so, and
nothing leaves: allow what should pass, as in part 4 of the tutorial,
or change the default in `config.json`.

Now the rule of part 4 does what it says. Put it on, and a page over
`http://` does not load, while the same page over `https://` does.
`ping` goes on: it is not tcp.

    tuntap deny add 0.0.0.0/0 tcp 80
    tuntap deny remove 0.0.0.0/0 tcp 80

**What was decided of a connection, and who decided.** `tuntap conns`
shows it, the newest first: the addresses, the ports, when a packet
was seen first and last, and how many there were. Never what was in a
packet. The first column is the verdict, `allow` or `deny`. `allow`
alone is the allow list. When somebody else decided, the name is behind
it: `deny (default)` for the default of `config.json`, and
`allow (decide)` for the CX instance `decide` (part 9). `deny` alone is
the deny list: the page over `http://` that did not load has such a
line, and `tuntap deny list` shows the rule.

    Verdict  Dir  Protocol  Source           Destination        First seen  Last seen  Packets  Bytes
    allow    out  tcp       10.10.0.2:50902  104.20.23.154:443  1s ago      0s ago     24       6.7 kB
    deny     out  tcp       10.10.0.2:50899  172.66.147.243:80  5s ago      2s ago     3        156 B
    deny     out  tcp       10.10.0.2:50898  104.20.23.154:80   9s ago      6s ago     3        156 B

Each line is one connection. Its three packets are the first one and
two that Windows sent again, because nobody answered. There are two of
them here because the name of the page has two addresses, and both were
tried.

`deny` alone is also a connection that was open when the lists changed,
and that they closed. For a connection that was forwarded or processed,
or that came to a port a program opened, the column of the destination
says where it went, as `192.168.1.138:8099 -> 127.0.0.1:7007`.

To go back to the network of the adapter alone:

    tuntap capture off

The routes to everything go off the adapter, the lock goes off, and
the network of the machine by its card is the machine's again. What
the capture changed in `config.json` is the routes: `capture off`
takes the routes to everything out, and keeps the networks of the
adapter.

Manual: [The capture, and the kill switch](BUILD.md#the-capture-and-the-kill-switch-m6).

## 6. The window

Type `tuntap` without a word, or double-click `tuntap.exe`. On macOS,
type `sudo tuntap` in a terminal. Windows asks once for the rights of
an administrator, and the sign of the adapter is in the tray (in the
bar of the menu on macOS).

- A click on the sign opens the window: the state of the adapter with
  the button for what is to do ("Bring up", "Take down"), and the tabs
  Lists, Traffic and Programs.
- Every form says under it the command that it runs. Under the tabs is
  the command line (`Ctrl+K`), with every command of the terminal.
- Before the window changes anything, a box asks with the command that
  would run. Answer No to a change that you did not ask for.
- "..." has "Open config.json", "Open the CX folder", "Keep open as a
  window" and "Start at sign-in", and the capture of the traffic of
  the machine with its button, and the DNS servers and the kill
  switch of the capture. The capture is switched there as everywhere
  in the window: a box asks before the change.

Closing the window does not stop the adapter: the service runs on.

<img src="images/window-lists.png" width="340" alt="The window of tuntap: the adapter is up, and the tab Lists shows the check of an address, the deny list and the allow list">

Each tab, each form and the command line of the window are shown in
pictures in [`USING.md`](USING.md).

Manual: [The program of the tray](BUILD.md#the-program-of-the-tray).

## 7. The kill switch

The kill switch says what happens when the capture ends by itself, as
when the service dies:

    tuntap kill-switch on      then nothing leaves the machine until the capture is on again
    tuntap kill-switch off     then the machine uses its network as before (the default)
    tuntap kill-switch         says which it is

`tuntap down` and `tuntap capture off` take the adapter and the lock
away, whatever the switch says. `tuntap kill-switch off` works also
when the service does not run: with the switch on and the server dead,
nothing leaves the machine, and that is the way back.

Manual: [The capture, and the kill switch](BUILD.md#the-capture-and-the-kill-switch-m6).

## 8. A first CX program

tuntap runs programs of [CX](https://github.com/skycoin/skycoin-cx)
next to the adapter, each in a process of its own. The `.cx` files are
in `C:\Program Files\tuntap\cx`, where only administrators can write,
and the build put nine examples there.

    tuntap cx files

    examples/control.cx
    examples/decide.cx
    examples/echo-client.cx
    examples/echo-server.cx
    examples/events.cx
    examples/forward.cx
    examples/hello.cx
    examples/port.cx
    examples/process.cx

Run one once, and read what it printed:

    tuntap cx run examples/hello.cx
    tuntap cx logs hello

    Hello World!

A run is named after its file, and stays in `tuntap cx list` when it
has ended, until it is taken away:

    tuntap cx remove hello

To keep a program, save it as an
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

## 9. A CX program that decides

This is the part where a CX program says what happens to a connection.
It is asked once about every connection the lists do not name, while
its first packet waits, and it answers `accept` or `block`. The deny
list stands over it: what a rule of the deny list names is dropped
whatever the program says.

The example decides by the port at the other end: a ping, a name, the
ports 80 and 443, and TCP port 5228 (the push messages of Google, on a
phone) are accepted, everything else is blocked. It looks at no address and
at no program: what goes to one of these ports goes wherever it wants.

It is asked only about what the lists do not name. The rule of part 5
allows everything, and with it no question is asked: take it out. Then
start the program, and turn the capture on again, so that there is
something to decide:

    tuntap allow remove 0.0.0.0/0
    tuntap cx run -control decide examples/decide.cx
    tuntap capture on
    tuntap cx list

    CX instances: 1
    Name    State    Process   Since   Autostart  Restart  File
    decide  running  pid 1234  2s ago  no         never    examples/decide.cx (run)
                                                           decides of the connections the lists do not name
                                                           control decide

`tuntap status` says `Decides: decide`. A page loads (the program
accepted it), and a connection to another port is refused. Each try of
it is refused at once, but Windows tries again some times before it
tells the program, so that takes about two seconds. `tuntap conns` says
who decided:

    tuntap conns

    Verdict         Dir  Protocol  Source            Destination              First seen  Last seen  Packets  Bytes
    allow (decide)  out  tcp       10.10.0.2:52970   104.20.23.154:443        1s ago      now        10       837 B
    deny (decide)   out  tcp       10.10.0.2:53000   192.0.2.9:25             4s ago      2s ago     9        408 B

The deny list stands over the program: with
`tuntap deny add 0.0.0.0/0 tcp 80` on, a page over plain HTTP does not
load although the program would accept it.

A program that answers nothing within the time limit (2 seconds,
`cx.ask_ms` in `config.json`) leaves the connection to the default,
which is "deny": a program that is slow, stuck or dead holds nothing.

Only one instance decides at a time, and the next part has another one.
So turn the capture off, and take this one away:

    tuntap capture off
    tuntap cx stop decide
    tuntap cx remove decide

The rule of part 5 stays out: nothing that follows needs it.

Manual: [CX programs](BUILD.md#cx-programs), "A program that decides".

## 10. A CX program that is the end of a connection

With the words `decide,process`, the program can answer a question
with `process <its own port>`: tuntap joins the connection to the
program listening there, and the program is the end of it. The example
answers every connection with a short page.

    tuntap cx run -enable net -control decide,process examples/process.cx
    tuntap cx logs process

    listening on 127.0.0.1 port 60810

Point a program of the machine at an address of the network of the
adapter that is not the address of tuntap, as `10.10.0.9:8080`. The
program decides, tuntap joins the connection to the CX program, and
`conns` says where it went:

    curl.exe -s http://10.10.0.9:8080/
    hello from cx process

    tuntap conns

    allow (process)  out  tcp  10.10.0.2:60811  10.10.0.9:8080 -> 127.0.0.1:60810  ...

The port of the program is checked: only a listener of the instance's
own process is taken, and one that another program of the machine
holds is refused. Take the program away again:

    tuntap cx stop process
    tuntap cx remove process

Manual: [CX programs](BUILD.md#cx-programs), "A program that is the
end of a connection".

## 11. A CX program that opens a port

With the word `ports`, a program can open a port at the address of
tuntap (`10.10.0.1`), and a program of the machine that connects there
reaches the CX program, with no question each time. The example opens
`tcp 8080` and answers every connection with a short page.

    tuntap cx add -enable net -control ports opener examples/port.cx 8080
    tuntap cx start opener

    curl.exe -s http://10.10.0.1:8080/
    hello from cx port

    tuntap cx list

    opener   running  pid 7260  15s ago  no   never  examples/port.cx 8080
                                                       ports tcp:8080->62985
                                                       libraries net
                                                       control ports

The port closes when the program is stopped, and when it ends by
itself. What the deny list names is dropped before the port is asked.
An instance holds at most 16 ports.

    tuntap cx stop opener
    tuntap cx remove opener

Manual: [CX programs](BUILD.md#cx-programs), "A program that opens
ports".

## 12. A CX program that forwards

With the words `decide,forward`, the program can answer with
`forward <address> <port>`: tuntap sends the connection to another
place, of the machine or of the network, and keeps the protocol. The
example forwards everything to one place. Give it the address and the
port of a server that you can reach, in place of these:

    tuntap cx run -control decide,forward examples/forward.cx 192.0.2.7 8443
    curl.exe -s http://10.10.0.9:8080/

A connection of the machine is decided by the program and comes out
where the program said, from a socket of tuntap bound to the network
card, in the name of the machine. `conns` says the place after the
destination, as `... -> 192.0.2.7:8443`. What the deny list names,
by the place it was going to or by the place the program said, is
refused: the connection gets the default.

    tuntap cx stop forward
    tuntap cx remove forward

Manual: [CX programs](BUILD.md#cx-programs), "A program that forwards".

## 13. A CX program that is told what happens

With `-events` the server writes a line on the input of the program
for each thing that happens. The example prints what it reads.

    tuntap cx run -events tunnel,conns examples/events.cx

It prints `waiting for events`, and then a line for each event:

| Kind | The program is told |
|------|---------------------|
| `tunnel` | `event tunnel up` or `event tunnel down`, for the adapter |
| `conns` | `event conn open ...` and `event conn close ...`, for a connection that is first seen, or is gone: who decided (`allow`, `deny`, `default`, or the name of the instance), the direction, the protocol, and the two ends with their ports, as `event conn open allow out tcp 10.10.0.2 52970 104.20.23.154 443`. Never what was in a packet |

A program that is started is first told how things are: the adapter
up or down. What is open already is not told again. The lines come up
to a second after the fact. No packet waits for the program, and a
program that reads too slowly loses lines: it reads
`event lost <n>` where they are missing.

    tuntap cx logs events
    tuntap cx stop events
    tuntap cx remove events

Manual: [CX programs](BUILD.md#cx-programs), "A program that is told
what happens".

## 14. A CX program that changes the lists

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

With `-control lists` the same program puts the rule on, as you did in
part 4 of the tutorial:

    tuntap cx run -control lists examples/control.cx deny add 0.0.0.0/0 tcp 80
    tuntap deny list

    0.0.0.0/0 tcp 80

Take the rule and the program away:

    tuntap deny remove 0.0.0.0/0 tcp 80
    tuntap cx remove control

Events and control together make a program that watches the traffic
and decides who may pass. Give a word as you would give the command:
the program is still code from others.

Manual: [CX programs](BUILD.md#cx-programs), "A program that asks the
server".

## 15. Capture off, and take it off again

Before the uninstall, the capture off. It says the same when it was off
already:

    tuntap capture off

    The traffic of the machine is not captured: what its programs send
    goes by the network card, and only what is sent to the network of
    the adapter comes to tuntap.

Then:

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
| A page does not load under capture | The lists. `tuntap conns` shows the connection with `deny (default)`, or with the name of the instance that refused it: `tuntap allow add <rule>`, or change the default in `config.json`. With `deny` alone, a rule of `tuntap deny list` names it: `tuntap deny remove <rule>`. |
| `wintun.dll was not found` | The file must be next to `tuntap.exe`: copy it from the build output. |
| The network is gone under the capture | At the keyboard of the machine: `tuntap capture off`. When the service does not run: `tuntap kill-switch off`, then `tuntap down`. |

Every message of the program, with what it means, is in the manual:
[When something fails](BUILD.md#when-something-fails). The log of the
service is `C:\ProgramData\tuntap\tuntap.log`.
