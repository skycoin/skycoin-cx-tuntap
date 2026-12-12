# Using tuntap: the window, its command line, and the terminal

There are three ways to use tuntap. They do the same things, because all
three ask the same service:

1. **The window**, with buttons and forms. It lives in the tray.
2. **The command line of the window** (the command palette, `Ctrl+K`):
   you type a command inside the window.
3. **The terminal** (the CLI): `tuntap <command>` in a command prompt or
   in PowerShell.

Everything needs the rights of an administrator. Nothing in the window
is done in another way than by a command: every form shows the command
that it runs, so the window also teaches the commands.

The pictures were taken on 2026-12-12 on Windows 10, on a hub
(`10.10.0.1`) with one client (`10.10.0.2`). The address of the client
in the local network is covered in them, and so is the public key of
the hub where a picture has all of it.

- [1. The window](#1-the-window)
- [2. The command line of the window](#2-the-command-line-of-the-window)
- [3. The terminal](#3-the-terminal)
- [4. The tunnel over SSH](#4-the-tunnel-over-ssh)

## 1. The window

**Open it.** Double-click `tuntap.exe`, or type `tuntap` without a word.
Windows asks once for the rights of an administrator, and the sign of
the tunnel is in the tray. A click on the sign opens the window. It
closes with Esc, with a second click on the sign, or when you click
into another program. The service and the tunnel go on.

**The sign at the top** says the state of the tunnel ("Up", "Down"), and
has the button for the one thing to do: "Take down", "Bring up", "Try
again" or "Start the service". Under it is the address of this machine
in the tunnel, what the machine is (a hub or a client), and who is at
the other end.

Under the sign are four tabs.

### Peers

<img src="images/window-peers.png" width="340" alt="The window of tuntap on a hub: the tunnel is up, and the tab Peers shows one client and the card of this machine">

Each peer has a line: its address in the tunnel, what it is, when it
made its last handshake, and how much went to it and came from it. A
peer is "heard" when it made a handshake in the last 3 minutes. With
the tunnel over SSH a peer whose connection has ended is not heard,
from that moment.

The card "This machine" has what the other machine needs for its own
`peer add`: the address, the network and the public key, with "Copy".
On a client that sends all its traffic through the tunnel the card also
has the DNS servers and the kill switch, with a button.

**Add a peer** with "Add peer". The form asks for the public key, the
address in the tunnel, and where the peer is reached. A hub leaves the
last field empty, as its clients reach it.

<img src="images/window-add-peer.png" width="340" alt="The form Add a peer: public key, address in the tunnel, where it is reached, and under it the command tuntap peer add">

**More for one peer:** right-click its line, or click its "...".

<img src="images/window-peer-menu.png" width="340" alt="The menu of a peer: Details, Copy address, Copy public key, Check in the lists, Remove peer">

### Lists

<img src="images/window-lists.png" width="340" alt="The tab Lists: the deny list with one address, the allow list with one network, and the default for everything else">

The tab shows the three things that decide for a packet, in the order
in which they are asked: the deny list, the allow list, and the default
for everything else. Each list has "Add". On a hub the tab also says
what the lists mean there, and for each client whether it may use the
hub.

**Check an address.** Type an address at the top of the tab, and the
window says which rule decides for it.

<img src="images/window-check.png" width="340" alt="Check an address: 10.10.0.9 is dropped by the deny list, and deny wins over allow">

**Add a rule.** Choose "Allow" or "Deny", and give one address or a
network. The rule applies at once and is saved.

<img src="images/window-add-rule.png" width="340" alt="The form Add a rule: allow or deny, an address or a network, and under it the command tuntap deny add">

### Traffic

<img src="images/window-traffic.png" width="340" alt="The tab Traffic: connections with the client that passed, and one to 10.10.0.9 that was dropped">

Each entry is one direction of one connection: the address at the other
end, the protocol and the port, in or out, the packets and the bytes,
and when it was last seen. A blue arrow is traffic that passed, a red
sign is traffic that was dropped. "All", "Passed" and "Dropped" choose
what is shown; the glass searches, and the two bars pause the table.
An entry that was dropped has "Allow..." to let its address pass. An
entry goes after 10 minutes without a packet.

### Programs

<img src="images/window-programs.png" width="340" alt="The tab Programs: one CX program, echo-server, is running">

The tab lists the CX programs that are saved on this machine, each with
its state. "Add" saves a program, and "Run once" runs one without
saving it.

<img src="images/window-add-program.png" width="340" alt="The form Add a CX program: the file, a name, arguments, the restart rule, the limit of memory, and what the program may do">

The form has the file, a name, the arguments, when the program is
started again, its limit of memory, whether it may read and write files
and open network connections, and whether it starts with the service.
Three options are given only at a command line (the one of the window,
or the terminal): `-events`, `-control`, and who may start the program
from another machine (`-remote`, `cx open`, `cx close`).

**A click on a program** opens its log, with "Stop", "Restart" and
"Follow". A right-click on it has "Stop" or "Start", "Restart", "Show
the log" and "Remove".

<img src="images/window-program-log.png" width="340" alt="The log of the program echo-server, with Stop, Restart and Follow, and the command tuntap cx logs echo-server">

### The menu "..."

<img src="images/window-menu.png" width="340" alt="The menu of the window: This machine, Copy my address, Copy my public key, Open config.json, Open the CX folder, Keep open as a window, Start at sign-in, About tuntap, Quit tuntap">

"..." at the top has the rest: the details of this machine, its address
and its public key to copy, `config.json` and the folder of the CX
programs, "Keep open as a window" (the window then stays open and has a
button in the taskbar), "Start at sign-in", and "Quit tuntap". Quitting
ends the window only: the service and the tunnel keep running.

"This machine..." shows what the tunnel is made of on this machine: its
address, the network, the adapter, the port, the public key and the
version. With WireGuard the port is a UDP port. With the tunnel over SSH
(section 4) the sheet has a line "Tunnel: over SSH (TCP)" and the port
is a TCP port, which only a hub has.

<img src="images/window-machine-ssh.png" width="340" alt="The sheet This machine on a hub whose tunnel goes over SSH: address 10.10.0.1, network 10.10.0.0/24, adapter tuntap with MTU 1420, Tunnel: over SSH (TCP), TCP port 51820, the public key (covered in this picture) and the version">

### Before a change, tuntap asks

When the window is about to change something, a box of Windows comes
first: "tuntap asks before a change", with the command that would run.
"Yes" makes the change, "No" does not. What only shows something is not
asked about. Answer "No" to a change that you did not ask for.

A line that is no command, as a mistyped word, is not asked about
either: the window says how the command is used, as a terminal does.

More about the window, with what to know for an administrator, is in
the manual: [The program of the tray](BUILD.md#the-program-of-the-tray).

## 2. The command line of the window

Under the tabs is a line that says "Type a command". Click it, or press
`Ctrl+K`. It is the command palette of the window: every command of the
terminal, typed inside the window.

<img src="images/palette-commands.png" width="340" alt="The command line of the window, open: the list of the commands of tuntap, each with what it does">

- **It lists the commands,** each with its options and with what it
  does. This is also the quickest way to see what tuntap can do.
- **Type, and the list gets shorter.** The arrow keys choose a command,
  Tab fills it in, and Enter runs it.

  <img src="images/palette.png" width="340" alt="The word allow is typed, and the list shows allow list, allow add and allow remove">

- **The answer is shown above the list,** word for word as the terminal
  would print it.

  <img src="images/palette-answer.png" width="340" alt="The command cx files was run, and its answer, the five example programs, is shown above the list">

- **The commands are those of the terminal** without the word `tuntap`:
  `allow add 10.10.0.7`, `cx start worker`, `status`.
- **A command that changes something** is asked about in the box first,
  as every change of the window is.
- Esc closes the line.

## 3. The terminal

Everything that tuntap does can be done from the terminal, without the
window: the service, the tunnel, the peers, the lists, the traffic and
the CX programs. A machine without a desktop, a script and a session
over SSH need nothing else.

    tuntap <command>

<img src="images/cli-help.png" width="760" alt="tuntap help in PowerShell: the usage, the commands of the service, and status, up, down, key, peer and allow with their options">

`tuntap help` prints every command with its options. These are the main
ones:

| Command | What it does |
|---------|--------------|
| `tuntap install`, `tuntap uninstall` | Install the service and start it; stop it and remove it |
| `tuntap status [-json]` | The tunnel, the peers, the lists |
| `tuntap up`, `tuntap down` | Bring the adapter up, take it down |
| `tuntap key [-base64]` | The public key of this machine |
| `tuntap peer list [-json]`, `peer add <key> <address> [<endpoint>]`, `peer remove <key>` | The other machines of the tunnel |
| `tuntap allow list`, `allow add <rule>`, `allow remove <rule>` | What may pass |
| `tuntap deny list`, `deny add <rule>`, `deny remove <rule>` | What may not; it wins over the allow list |
| `tuntap conns [-json]` | What passed and what was dropped |
| `tuntap kill-switch [on\|off]` | The kill switch of a full tunnel |
| `tuntap cx files`, `cx add`, `cx run`, `cx start`, `cx stop`, `cx restart`, `cx logs`, `cx list`, `cx remove` | The CX programs of this machine |
| `tuntap cx open`, `cx close`, `cx remote` | Who may start a program from another machine, and the start of a program of another machine |
| `tuntap sign-in [on\|off]` | Whether the window opens at sign-in |
| `tuntap help`, `tuntap version` | Every command, and the version |

The lists and the tables have `-json`, for a script.

<img src="images/cli-commands.png" width="760" alt="Three commands in PowerShell: tuntap allow list on a hub, tuntap cx list, and tuntap cx logs of a program">

**How to type a command.** The terminal must run as administrator.
`tuntap.exe` has no console of its own, so that a double-click opens no
black window. For the terminal this means:

- In PowerShell, end a command with `| Out-Host`, as in the picture.
  PowerShell then waits for the answer, and `$LASTEXITCODE` has the
  exit code.
- In cmd the answer is on the screen, and the prompt comes back before
  it. `start /wait tuntap up` waits, and gives the exit code.

Every command with all its options, and what each message means, is in
the manual: [The commands](BUILD.md#the-commands) and
[When something fails](BUILD.md#when-something-fails).

## 4. The tunnel over SSH

tuntap has two ways to carry the packets between the machines. The
first is WireGuard, which sends UDP, and it is what a new installation
has. The second is SSH, which is a connection of TCP: it is for a
network that lets no UDP pass. Everything else is the same with both:
the window, the commands, the lists, the full tunnel and the CX
programs.

**Use WireGuard when you can.** A tunnel over TCP stalls on a line that
loses packets, and the tunnel over SSH has had no security review yet.

To switch a tunnel to SSH, on the hub **and** on every client:

1. Open `config.json` ("..." in the window, "Open config.json") and add
   the line `"transport": "ssh",`.
2. Run `tuntap down` and `tuntap up`, or use the button of the sign.

The port of the hub is a TCP port then, with the same number: a router
before the hub must send TCP to it. The service makes the rule in
Windows Firewall by itself. To go back, write `"transport":
"wireguard"`, or take the line out.

<img src="images/cli-status-ssh.png" width="760" alt="In PowerShell on a hub: tuntap status says State up, Role hub, Tunnel: over SSH (TCP), TCP port 51820, and the client is online; the rule tuntap of Windows Firewall is inbound, TCP, port 51820, allow">

`tuntap status` says which one a machine uses. With SSH it has the
lines `Tunnel: over SSH (TCP)` and `TCP port:`; with WireGuard it has
`UDP port:`, as always. A hub on SSH and a client on WireGuard do not
hear each other: the status shows the peer as not online.

How it works, what was tested and what is still open is in
[`design/SSH-transport.md`](design/SSH-transport.md); the setting is in
the manual under [config.json](BUILD.md#configjson).
