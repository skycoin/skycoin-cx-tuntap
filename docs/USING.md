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

On macOS the window is there too, started from a terminal as
`sudo tuntap`; every command is typed with `sudo`
([On macOS](#on-macos), below). On Linux the window is started without
`sudo` and asks for the password itself ([On Linux](#on-linux), below).

The pictures were taken on 2026-12-16 on Windows 10. The adapter is up,
and the traffic of the machine is not captured: the connections in the
pictures are those of the network of the adapter (`10.10.0.0/24`).

- [1. The window](#1-the-window)
- [2. The command line of the window](#2-the-command-line-of-the-window)
- [3. The terminal](#3-the-terminal)

## 1. The window

**Open it.** Double-click `tuntap.exe`, or type `tuntap` without a word
(`sudo tuntap` on macOS, in a terminal). Windows asks once for the
rights of an administrator, and the sign of the adapter is in the tray
(in the bar of the menu on macOS). A click on the sign opens the window. It
closes with Esc, with a second click on the sign, or when you click
into another program. The service and the adapter go on.

**The sign at the top** says the state of the adapter ("Up", "Down"),
and has the button for the one thing to do: "Take down", "Bring up",
"Try again" or "Start the service". Under it is the address of this
machine on the adapter.

Under the sign are three tabs.

### Lists

<img src="images/window-lists.png" width="340" alt="The window of tuntap: the adapter is up, and the tab Lists shows the check of an address, the deny list with one address and one rule with a protocol and a port, and the allow list with one network">

The tab shows the three things that decide for a connection, in the
order in which they are asked: the deny list, the allow list, and the
default for everything else. Each list has "Add".

The default is at the end of the tab. When a CX program that decides
runs, it is asked of a connection that neither list names, and the
default is for what it does not answer.

<img src="images/window-lists-default.png" width="340" alt="The end of the tab Lists: under the allow list, Everything else is dropped, the default, set in config.json">

**Check an address.** Type an address at the top of the tab, and the
window says which rule decides for it.

<img src="images/window-check.png" width="340" alt="Check an address: 10.10.0.9 is dropped by the rule 10.10.0.9/32 of the deny list, and deny wins over allow">

The check is of the address alone. A rule that says a protocol and a
port is named for every address of its network, and holds for that
protocol and that port alone: with `0.0.0.0/0 tcp 80` in the deny list,
the check says of every address that this rule drops it.

**Add a rule.** Choose "Allow" or "Deny", and give one address or a
network, and, when you want, a protocol and a port. The port is the
one at the other end of a connection: one port, as `80`, or a row of
ports, as `6881-6999`. A rule of `icmp` says no port. The rule applies
at once and is saved.

**More for one rule:** right-click its line, or click its "...". The
menu has "Copy", "Move to the allow list" (or to the deny list), and
"Take it out...".

<img src="images/window-add-rule.png" width="340" alt="The form Add a rule: Deny is chosen, with the network 0.0.0.0/0, the protocol tcp and the port 80, and under it the command tuntap deny add 0.0.0.0/0 tcp 80">

### Traffic

<img src="images/window-traffic.png" width="340" alt="The tab Traffic: two connections to the port 8080 at the address of tuntap passed, decided by the program opener, and went to 127.0.0.1:64816; two connections to 10.10.0.7 were dropped, decided by the program decide; one to 10.10.0.9 was dropped by the deny list">

Each entry is one connection that was decided: the address at the other
end, the protocol and the port, in or out, the packets and the bytes,
and when it was last seen. A blue arrow is traffic that passed, a red
sign is traffic that was dropped. "All", "Passed" and "Dropped" choose
what is shown; the glass searches, and the two bars pause the table. An
entry that was dropped shows "Allow..." when the mouse is over it, to
let its address pass. When a rule of the deny list drops it, no rule of
the allow list helps, and the entry has "Take rule out..." in its place,
which takes that rule out of the deny list. An entry goes after 10
minutes without a packet.

**More for one entry:** right-click it, or click its "...". The menu
has the same change for the address ("Deny ..." for an entry that
passed), "Check in the lists" and "Copy address", and it says both ends
of the connection and when it was first seen.

When a CX instance decided, or opened the port, the entry says so:
"decided by decide". An entry without these words was decided by the
lists: by the allow list when it passed, by the deny list or by the
default when it was dropped. `tuntap conns` says which of them (section
3). A connection that a rule of the deny list names has an entry, with
every packet of it that was dropped; so has one that was open when the
lists changed, and that they closed. Where a forwarded or processed
connection went, or where a connection to an open port went, is said
after the destination, as `→ 192.0.2.7:8443`.

### Programs

<img src="images/window-programs.png" width="340" alt="The tab Programs: four CX programs; decide, opener and watch are running, each with its file and its process, and hello has ended with the code 0">

The tab lists the CX programs that are saved on this machine, each with
its state. "Add" saves a program, and "Run once" runs one without
saving it.

<img src="images/window-add-program.png" width="340" alt="The form Add a CX program: the file, a name, arguments, the restart rule, the limit of memory, and what the program may do">

The form has the file, a name, the arguments, when the program is
started again, its limit of memory, whether it may read and write files
and open network connections, and whether it starts with the service.
Two options are given only at a command line (the one of the window,
or the terminal): `-events`, and `-control`.

**A click on a program** opens its log, with "Stop", "Restart" and
"Follow". A right-click on it has "Stop" or "Start", "Restart", "Show
the log" and "Remove".

<img src="images/window-program-log.png" width="340" alt="The log of the program opener, with Stop, Restart and Follow; under the log, what the program may do: it may use the net library, it has the port tcp:8080->64816 open at the address of tuntap, and it may ask tuntap to open ports; and the command tuntap cx logs opener">

Under the log the page says what the program may do for as long as it
runs, as `tuntap cx list` says it: the words of the control by what
they mean — it decides of the connections, it may forward, it may be
the end of a connection, it may open ports — the ports it has open at
the address of tuntap, as `tcp:8080->7007`, and the events it is told
of.

### The menu "..."

<img src="images/window-menu.png" width="340" alt="The menu of the window: This machine, Copy my address, Open config.json, Open the CX folder, Keep open as a window, Start at sign-in, About tuntap, Quit tuntap">

"..." at the top has the rest: the details of this machine and its
address, `config.json` and the folder of the CX programs, "Keep open as
a window" (the window then stays open and has a button in the taskbar),
"Start at sign-in", "About CX TUNTAP" with the version, and "Quit CX TUNTAP".
Quitting ends the window only: the service and the adapter keep
running.

"This machine..." shows what tuntap is on this machine: its address on
the adapter, the network of the adapter, the adapter and the version.
It has the capture of the traffic of the machine, with a button that
turns it. While the capture is on, the sheet has also the DNS servers
of the adapter, when `config.json` names some, and the kill switch,
with a button that turns it. The picture is of a machine whose traffic
is not captured. Like every change of the window, the capture is asked
about in the box first.

<img src="images/window-machine.png" width="340" alt="The sheet This machine: address 10.10.0.2, network 10.10.0.0/24, adapter tuntap with MTU 1420, the capture off with the button Turn on, the version, and under it the command tuntap status">

### Before a change, tuntap asks

When the window is about to change something, a box of Windows comes
first: "CX TUNTAP asks before a change", with the command that would run.
"Yes" makes the change, "No" does not. What only shows something is not
asked about. Answer "No" to a change that you did not ask for.

<img src="images/window-ask.png" width="340" alt="The box tuntap asks before a change: the window of tuntap asks for the change tuntap allow add 10.10.0.7, with Yes and No">

A line that is no command, as a mistyped word, is not asked about
either: the window says how the command is used, as a terminal does.

More about the window, with what to know for an administrator, is in
the manual: [The program of the tray](BUILD.md#the-program-of-the-tray).

## 2. The command line of the window

Under the tabs is a line that says "Type a command". Click it, or press
`Ctrl+K`. It is the command palette of the window: every command of the
terminal, typed inside the window.

<img src="images/palette-commands.png" width="340" alt="The command line of the window, open: the list of the commands of tuntap, each with what it does: status, up, down, capture, allow list, allow add, allow remove, deny list, deny add, deny remove">

- **It lists the commands,** each with its options and with what it
  does. This is also the quickest way to see what tuntap can do.
- **Type, and the list gets shorter.** The arrow keys choose a command,
  Tab fills it in, and Enter runs it.

  <img src="images/palette.png" width="340" alt="The word capture is typed, and the list shows the command capture alone, with what it does">

- **The answer is shown above the list,** word for word as the terminal
  would print it.

  <img src="images/palette-answer.png" width="340" alt="The command capture was run, and its answer is shown above the list: the traffic of the machine is not captured">

- **The commands are those of the terminal** without the word `tuntap`:
  `allow add 10.10.0.7`, `cx start worker`, `status`.
- **A command that changes something** is asked about in the box first,
  as every change of the window is.
- Esc closes the line.

## 3. The terminal

Everything that tuntap does can be done from the terminal, without the
window: the service, the adapter, the lists, the traffic and the CX
programs. A machine without a desktop and a script need nothing else.

    tuntap <command>

<img src="images/cli-help.png" width="760" alt="tuntap help in PowerShell, its first page: the usage, the commands of the service, and status, up, down, allow and deny with their options">

`tuntap help` prints every command with its options. These are the main
ones:

| Command | What it does |
|---------|--------------|
| `tuntap install`, `tuntap uninstall` | Install the service and start it; stop it and remove it |
| `tuntap status [-json]` | The state of the adapter, the capture, the lists, what decides |
| `tuntap up`, `tuntap down` | Bring the adapter up, take it down |
| `tuntap allow list`, `allow add <rule>`, `allow remove <rule>` | What may pass |
| `tuntap deny list`, `deny add <rule>`, `deny remove <rule>` | What may not; it wins over the allow list |
| `tuntap conns [-json]` | The connections, allowed and denied: what was decided of each, and who decided |
| `tuntap capture [on\|off]` | The capture of the traffic of the machine |
| `tuntap kill-switch [on\|off]` | The kill switch of the capture |
| `tuntap cx files`, `cx add`, `cx run`, `cx start`, `cx stop`, `cx restart`, `cx logs`, `cx list`, `cx remove` | The CX programs of this machine |
| `tuntap sign-in [on\|off]` | Whether the window opens at sign-in |
| `tuntap help`, `tuntap version` | Every command, and the version |

The lists and the tables have `-json`, for a script.

<img src="images/cli-status.png" width="760" alt="Three commands in PowerShell: tuntap status, with the lists, Capture off and Decides decide; tuntap deny list; and tuntap conns, with what was decided of each connection and who decided">

<img src="images/cli-commands.png" width="760" alt="Two commands in PowerShell: tuntap cx list, with four instances and what each may do, and tuntap cx logs opener, the log of one program">

**How to type a command.** The terminal must run as administrator.
`tuntap.exe` has no console of its own, so that a double-click opens no
black window. For the terminal this means:

- In PowerShell, end a command with `| Out-Host`, as in `tuntap status
  | Out-Host`. PowerShell then waits for the answer, and `$LASTEXITCODE`
  has the exit code. `tuntap help | more` shows the help page by page.
- In cmd the answer is on the screen, and the prompt comes back before
  it. `start /wait tuntap up` waits, and gives the exit code.

Every command with all its options, and what each message means, is in
the manual: [The commands](BUILD.md#the-commands) and
[When something fails](BUILD.md#when-something-fails).

### On macOS

The commands are the same. What is different:

- **The window is started from a terminal,** as `sudo tuntap`: it needs
  the rights of root, and macOS asks for them nowhere but in `sudo`.
  The sign of the tunnel is in the bar of the menu, at the right. There
  is no "Start at sign-in", and "Open config.json" says how to edit the
  file with `sudo nano` instead of opening it.

- **Every command is typed with `sudo`**, as `sudo tuntap status`: the
  rights of an administrator are those of root on macOS, and a command
  without them says what to do.
- **The program is a console program** on macOS: the answer is on the
  screen, and the prompt comes back when it is done.
- **Install is four lines** (see [Install on
  macOS](BUILD.md#install-on-macos) in the manual): the program files
  go in `/Library/PrivilegedHelperTools/tuntap`, and from a new
  terminal `tuntap` is found from any folder.
- **`tuntap sign-in` does nothing there:** the window does not start at
  sign-in on macOS.
- **The adapter is named `tuntap` in "status"**, and macOS calls it
  `utun` with a number, which the log says.
- **To stop and start the service by hand:**
  `sudo launchctl stop com.skycoin.tuntap` and
  `sudo tuntap service start`.

### On Linux

The commands and the window are the same. What is different:

- **The window is started without `sudo`**, as `tuntap`, or from the list of
  the programs of the desktop. When it opens, the desktop asks for the
  password of an administrator. Without it the window stays, and **Give the
  password** asks again.
- **The window is one that stays,** not one at the icon of the tray. Closing
  it brings it to the tray: a click on the icon opens a menu, and **Open
  tuntap** opens the window. A desktop without a tray has no icon, and closing
  the window ends it; the service goes on.
- **The box before a change comes for the menu of the tray too:** on Linux every
  program of yours can choose in that menu.
- **`tuntap sign-in on` is typed without `sudo`:** it is a setting of yours.
  At a sign-in tuntap starts in the tray, and asks for the password when you
  open the window. It is the tuntap of `/opt/tuntap` that starts: one that you
  run from another folder refuses to set it.
- **Every other command is typed with `sudo`**, as `sudo tuntap status`.
- **Install is three lines** (see [Install on
  Linux](BUILD.md#install-on-linux) in the manual): the program files go in
  `/opt/tuntap`.
- **The capture ends a session of SSH to the machine:** nothing comes in from
  outside while it is on.
- **To stop and start the service by hand:** `sudo systemctl stop tuntap` and
  `sudo tuntap service start`. `journalctl -u tuntap` shows what systemd says
  of it.
