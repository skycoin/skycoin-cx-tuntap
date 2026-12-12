# tuntap tutorial: two Windows machines

This goes from nothing to a tunnel between two Windows machines, and
then through everything tuntap does on it: the lists, all traffic
through the hub, CX programs, and a CX program of the hub that a client
starts.

Each part builds on the one before. Parts 1 to 5 make the tunnel; after
them, take the parts in any order. The manual,
[`BUILD.md`](BUILD.md), has every option and every error; each part
names its section there.

- [What you need](#what-you-need)
- [1. Build the program](#1-build-the-program)
- [2. Install it on both machines](#2-install-it-on-both-machines)
- [3. Make one machine the hub](#3-make-one-machine-the-hub)
- [4. Make the machines know each other](#4-make-the-machines-know-each-other)
- [5. Say what may pass](#5-say-what-may-pass)
- [6. The deny list, and what passed](#6-the-deny-list-and-what-passed)
- [7. The window](#7-the-window)
- [8. All traffic through the hub](#8-all-traffic-through-the-hub)
- [9. A first CX program](#9-a-first-cx-program)
- [10. A CX program that talks through the tunnel](#10-a-cx-program-that-talks-through-the-tunnel)
- [11. A CX program that is told what happens](#11-a-cx-program-that-is-told-what-happens)
- [12. A CX program that changes the lists](#12-a-cx-program-that-changes-the-lists)
- [13. Start a program of the hub from a client](#13-start-a-program-of-the-hub-from-a-client)
- [14. Take it off again](#14-take-it-off-again)
- [When a step fails](#when-a-step-fails)

## What you need

- Two machines with Windows 10 or Windows 11, 64-bit. One will be the
  hub and one the client.
- The rights of an administrator on both.
- A UDP port of the hub that the client can reach: 51820 when you
  change nothing. On one network at home or in an office that is so.
  When a router or a firewall is in front of the hub, the port must be
  open there too. (A network that lets no UDP pass at all: the tunnel
  can go over SSH, on a TCP port. See
  [The tunnel over SSH](BUILD.md#the-tunnel-over-ssh) after this
  tutorial.)
- To build: Go 1.27.5, on Windows, macOS or Linux. Nothing else, and
  no internet connection.

The tutorial uses these addresses. Take your own where they differ.

| | The hub | The client |
|---|---|---|
| Address in the tunnel | `10.10.0.1` | `10.10.0.2` |
| Address in your network | `203.0.113.7` (yours is another one) | any |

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

## 2. Install it on both machines

Do this on the hub and on the client.

1. Copy the folder `out/windows_amd64`, with what is in it, to
   `C:\Program Files\tuntap`. It must be this folder: `install` refuses
   every other one.
2. In a terminal that runs as administrator:

       "C:\Program Files\tuntap\tuntap.exe" install

   The answer is:

       The service "tuntap" is installed and running. It starts again after a reboot.

3. Open a new terminal as administrator. From now on the command is
   `tuntap`:

       tuntap status

`install` made the service `tuntap`, the folder
`C:\ProgramData\tuntap` with `config.json` and the key of the machine,
and the adapter `tuntap`. A new installation is a client with the
address `10.10.0.2`, and it lets nothing pass yet.

Manual: [Install](BUILD.md#install), [What is where](BUILD.md#what-is-where).

## 3. Make one machine the hub

On the hub only. The role and the address are in `config.json`, and
only an administrator can save that file.

1. Open Notepad with "Run as administrator", and open
   `C:\ProgramData\tuntap\config.json`.
2. Change two lines:

       "address": "10.10.0.1",
       "role": "hub",

3. Save, and apply it:

       tuntap down
       tuntap up

`tuntap status` now says `Role: hub`. The hub listens on the UDP port
51820, and tuntap made the rule for that port in Windows Firewall.

A second client needs another address than the first: on it, change
`"address"` to `10.10.0.3` in the same way.

Manual: [Two machines](BUILD.md#two-machines), [config.json](BUILD.md#configjson).

## 4. Make the machines know each other

Each machine has a key pair. The private key stays on the machine; the
public key is what the other machine needs.

On each machine, print its public key:

    tuntap key

On the hub, add the client with the client's key and its address in the
tunnel:

    tuntap peer add <public key of the client> 10.10.0.2

On the client, add the hub with the hub's key, its address in the
tunnel, and where it is reached in your network:

    tuntap peer add <public key of the hub> 10.10.0.1 203.0.113.7:51820

Now `tuntap status` shows the other machine on both:

    Peers:    1
    Peer 10.10.0.1:
      Key:        <public key of the hub>
      Endpoint:   203.0.113.7:51820
      Handshake:  3s ago
      Online:     yes

`Handshake: (none)` on the client means that the hub does not answer:
see [When a step fails](#when-a-step-fails).

Manual: [Two machines](BUILD.md#two-machines). When the network between
the two lets no UDP pass:
[The tunnel over SSH](BUILD.md#the-tunnel-over-ssh).

## 5. Say what may pass

The machines are connected, and a ping still gets no answer:

    ping 10.10.0.1

The filter of tuntap drops every packet whose address is in neither
list, and both lists are empty. Allow the network of the tunnel, on both
machines:

    tuntap allow add 10.10.0.0/24

The rule holds at once and is saved. Now the ping is answered, from the
client to `10.10.0.1` and from the hub to `10.10.0.2`.

The tunnel is made. It comes back by itself after a restart of either
machine; after a restart of the hub that takes up to half a minute.

Manual: [The lists](BUILD.md#the-lists).

## 6. The deny list, and what passed

The deny list wins over the allow list. On the hub, stop the client:

    tuntap deny add 10.10.0.2

The ping of the client to the hub now times out. `tuntap conns` on the
hub shows what the filter saw, the newest first, with `deny` for what it
dropped and `allow` for what it passed: addresses, ports and counts,
never what was in a packet.

Take the rule away again:

    tuntap deny remove 10.10.0.2

    tuntap allow list
    tuntap deny list

On a hub the two list commands also show its clients: which are online,
which may use the hub, and which may reach the hub itself.

A rule is an address (`10.10.0.9`) or a network (`10.10.0.0/24`), for
every port and every protocol.

Manual: [The lists](BUILD.md#the-lists).

## 7. The window

Type `tuntap` without a word, or double-click `tuntap.exe`. Windows asks
once for the rights of an administrator, and the sign of the tunnel is
in the tray.

- A click on the sign opens the window: the state of the tunnel with
  the button for what is to do ("Bring up", "Take down"), and the tabs
  Peers, Lists, Traffic and Programs.
- Every form says under it the command that it runs. Under the tabs is
  the command line (`Ctrl+K`), with every command of the terminal.
- Before the window changes anything, a box asks with the command that
  would run. Answer No to a change that you did not ask for.
- "..." has the address and the key of this machine, "Open config.json",
  "Open the CX folder", "Keep open as a window" and "Start at sign-in".
  The kill switch of a full tunnel (part 8) is on the card "This
  machine" of the tab Peers.

Closing the window does not stop the tunnel: the service runs on.

<img src="images/window-peers.png" width="340" alt="The window of tuntap on the hub: the tunnel is up, and the tab Peers shows the client">

Each tab, each form and the command line of the window are shown in
pictures in [`USING.md`](USING.md).

Manual: [The program of the tray](BUILD.md#the-program-of-the-tray).

## 8. All traffic through the hub

So far only traffic to `10.10.0.0/24` goes through the tunnel. In a full
tunnel the client sends everything through it, and the hub sends it on
to the internet in its own name.

**Read this first.** A wrong setting here can cut the client off from
its network. Try it on a machine whose keyboard you can reach. To get
the network back at any time, at that keyboard:

    tuntap kill-switch off
    tuntap down

WSL, Docker and virtual machines on the client are not supported in a
full tunnel yet.

1. On the hub, say what its clients may reach through it. This lets
   everything of IPv4 pass:

       tuntap allow add 0.0.0.0/0

   That takes in the network of the hub itself, with its router and its
   printers. When the clients should not reach it, deny it, with the
   network that is yours:

       tuntap deny add 192.168.1.0/24

2. On the client, allow the same:

       tuntap allow add 0.0.0.0/0

3. On the client, open `config.json` as in part 3, and put a default
   route into `routes`:

       "routes": [
         "10.10.0.0/24",
         "0.0.0.0/0"
       ],

   Save, and apply it:

       tuntap down
       tuntap up

`tuntap status` on the client now says `Full tunnel: on` and
`Lock: on`. A page that shows your address shows the address of the hub.
The network lock stops what would go around the tunnel, and names are
looked up through it.

**The kill switch** says what happens when the tunnel goes down by
itself, as when the service dies:

    tuntap kill-switch on      then nothing leaves the machine until the tunnel is up again
    tuntap kill-switch off     then the machine uses its network as before (the default)
    tuntap kill-switch         says which it is

`tuntap down` takes the tunnel and the lock away, whatever the switch
says.

To go back to the tunnel of part 5, take `"0.0.0.0/0"` out of `routes`
again, then `tuntap down` and `tuntap up`.

Manual: [Full-tunnel mode and the kill switch](BUILD.md#full-tunnel-mode-and-the-kill-switch-m6).

## 9. A first CX program

tuntap runs programs of [CX](https://github.com/skycoin/skycoin-cx)
next to the tunnel, each in a process of its own. The `.cx` files are in
`C:\Program Files\tuntap\cx`, where only administrators can write, and
the build put five examples there.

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
instance with a name. An instance is in `config.json`, and it can start
with the service and start again after a failure:

    tuntap cx add -autostart -restart on-failure worker examples/hello.cx
    tuntap cx start worker
    tuntap cx list
    tuntap cx logs worker
    tuntap cx stop worker
    tuntap cx remove worker

Your own program goes into `C:\Program Files\tuntap\cx` as a `.cx`
file, and what comes after the file name in `cx add` and `cx run` is
given to the program as its arguments.

A CX program is code from others, so tuntap gives it little: it runs as
`LOCAL SERVICE` with a restricted token, it can write only in the
folder of its instance, and it gets the network, events or control only
when you say so for that instance. The next parts show each.

Manual: [CX programs](BUILD.md#cx-programs).

## 10. A CX program that talks through the tunnel

With `-enable net` a program may open sockets. What it sends to an
address of the tunnel goes through the tunnel, and the lists decide, as
for every program of the machine.

On the hub, save a server that listens on the hub's address in the
tunnel, and start it:

    tuntap cx add -enable net echo-server examples/echo-server.cx 10.10.0.1 7007
    tuntap cx start echo-server

On the client, run the program that talks to it:

    tuntap cx run -enable net examples/echo-client.cx 10.10.0.1 7007
    tuntap cx logs echo-client

    connected to 10.10.0.1 port 7007
    got back: hello through the tunnel

On the hub, `tuntap cx logs echo-server` shows the other side:

    listening on 10.10.0.1 port 7007
    a connection came in
    sent back 24 bytes
    a connection was closed

Keep `echo-server` on the hub: part 13 uses it. Stop it for now:

    tuntap cx stop echo-server

## 11. A CX program that is told what happens

With `-events` the server writes a line on the input of the program for
each thing that happens to the tunnel. The example prints what it
reads. On the hub:

    tuntap cx add -events tunnel,peers,conns watch examples/events.cx
    tuntap cx start watch

Ping the hub from the client, then on the hub:

    tuntap cx logs watch

    waiting for events
    1: event tunnel up
    2: event peer online 10.10.0.2
    3: event conn open allow in icmp 10.10.0.2 0 10.10.0.1 0

| Kind | The program is told |
|------|---------------------|
| `tunnel` | the tunnel went up or down |
| `peers` | a peer came online or went offline |
| `conns` | a connection was first seen, or is gone: addresses and ports, never what was in a packet |

The lines come up to a second after the fact. No packet waits for the
program, and a program that reads too slowly loses lines.

    tuntap cx stop watch
    tuntap cx remove watch

Manual: [CX programs](BUILD.md#cx-programs), "A program that is told what
happens to the tunnel".

## 12. A CX program that changes the lists

With `-control` a program may ask the server for what the words say. It
asks with a line of its output that begins with `@tuntap `, and reads
the answer as one line of its input. The example asks what its arguments
say. On the hub:

    tuntap cx run -control status examples/control.cx status
    tuntap cx logs control

    @tuntap status
    answer: ok state=up role=hub address=10.10.0.1 peers=1 online=1

| Word | What the program may ask |
|------|--------------------------|
| `status` | `status`, `peer list`, `allow list`, `deny list` |
| `lists` | `allow add`, `allow remove`, `deny add`, `deny remove` |
| `peers` | `peer add`, `peer remove` |
| `tunnel` | `up`, `down` |

A program without the word is refused. With `-control status` this
changes nothing:

    tuntap cx run -control status examples/control.cx deny add 10.10.0.2
    tuntap cx logs control

    @tuntap deny add 10.10.0.2
    answer: refused the instance may not ask "deny add": its control has not the word lists

With `-control lists` the same program puts the client on the deny
list, and the ping of the client stops:

    tuntap cx run -control lists examples/control.cx deny add 10.10.0.2

Take the rule away with `tuntap deny remove 10.10.0.2`.

Events and control together make a program that watches the tunnel and
decides who may pass. Give a word as you would give the command: the
program is still code from others.

    tuntap cx remove control

Manual: [CX programs](BUILD.md#cx-programs), "A program that asks the
server".

## 13. Start a program of the hub from a client

The hub can let its clients start and stop a program of its own.
Nobody may by default: the administrator of the hub opens one saved
instance to some clients, or to all.

On the hub, open `echo-server` of part 10 to the client:

    tuntap cx open echo-server 10.10.0.2
    tuntap cx list

    Name         State    Process  Since   Autostart  Restart  File
    echo-server  stopped           (none)  no         never    examples/echo-server.cx 10.10.0.1 7007
                                                               libraries net
                                                               open to 10.10.0.2

On the client, ask the hub by its address in the tunnel:

    tuntap cx remote 10.10.0.1 list

    CX instances of 10.10.0.1 that are open to this machine: 1
    Name         State    Ended  Since
    echo-server  stopped         (none)

    tuntap cx remote 10.10.0.1 start echo-server

    echo-server on 10.10.0.1 is running

The program now runs on the hub. Talk to it from the client as in part
10, and read its log from the client:

    tuntap cx run -enable net examples/echo-client.cx 10.10.0.1 7007
    tuntap cx remote 10.10.0.1 logs echo-server
    tuntap cx remote 10.10.0.1 restart echo-server
    tuntap cx remote 10.10.0.1 stop echo-server

**Who may.** All of it is said on the hub, for each instance:

    tuntap cx open echo-server 10.10.0.3     one more client
    tuntap cx close echo-server 10.10.0.3    not this one any more
    tuntap cx open echo-server any           every client, also one that comes later
    tuntap cx close echo-server              nobody

A new instance can be opened at once, with
`tuntap cx add -remote 10.10.0.2 ...` or `-remote any`.

**What a client can do, and what not.**

- It can list, start, stop and restart an instance that is open to it,
  and read the last lines of its log.
- It sends no file and no argument: it starts what the administrator of
  the hub saved. It cannot add, change or remove an instance.
- For everything else it gets one answer, `10.10.0.1 refused`, whatever
  the reason: the instance is not open to it, or is not there.
- It is told the name and the state of an instance, and not its file or
  its arguments.

The same works the other way: a client can open an instance of its own
to the hub, and the hub asks with `tuntap cx remote 10.10.0.2 ...`. A
client cannot ask another client.

The request goes from service to service through the tunnel, to the TCP
port 51821 of the hub. The hub listens there only on its address in the
tunnel, and only while an instance is open to somebody. Each request
has a proof made with the keys of the two machines, so it comes from the
service of that client and from no other program. The lists are over
it: a client on the deny list of the hub reaches nothing.

Manual: [CX programs](BUILD.md#cx-programs), "A program of the hub,
started from a client".

## 14. Take it off again

    tuntap uninstall

This stops the service and removes it, with the adapter, the rules in
Windows Firewall, the task of "Start at sign-in" and the entry in the
PATH. The program files and the folder `C:\ProgramData\tuntap`, with
`config.json`, the private key and the logs, stay. Delete the two
folders to remove everything. The driver of Wintun stays in the driver
store of Windows, since another program may use it.

## When a step fails

| What you see | What to look at |
|--------------|-----------------|
| `Access is denied. Only an administrator can control tuntap` | The terminal does not run as administrator. |
| `The tuntap service is not running` | `tuntap service start`, or `tuntap install` when it was never installed. |
| No answer to a command in PowerShell | End the command with `\| Out-Host`. |
| `Handshake: (none)` on the client | The hub is not reached. Check the address and the port in `peer add`, that the hub says `Role: hub` and `State: up`, and that its UDP port is open in a router or a firewall in front of it. A wrong public key looks the same. When everything is right and the network lets no UDP pass: [the tunnel over SSH](BUILD.md#the-tunnel-over-ssh). |
| A handshake, and a ping times out | The lists. `tuntap conns` on each machine shows the ping with `deny` where it is dropped; `tuntap allow add 10.10.0.0/24` there. |
| `tuntap status` shows an error of `config.json` | The file has a mistake, and the message names it. Correct it, then `tuntap up`. |
| `cx remote` says `refused` | On the other machine, `tuntap cx open <name> <address of this machine>`. |
| `cx remote` says `cannot be reached at the port 51821` | No instance of the other machine is open to anybody, its tunnel is down, or its lists stop this machine. |
| The network is gone after part 8 | At the keyboard of the machine: `tuntap kill-switch off`, then `tuntap down`. |

Every message of the program, with what it means, is in the manual:
[When something fails](BUILD.md#when-something-fails). The log of the
service is `C:\ProgramData\tuntap\tuntap.log`.
