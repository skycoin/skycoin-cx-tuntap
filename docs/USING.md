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

The picture here was taken on 2026-12-12 on Windows 10. The other
pictures were taken out on 2026-12-13, with M-Fixing, part 6: they showed
the window as it was while tuntap still had a tunnel between machines.
They are to be taken again with the window as it is now.

- [1. The window](#1-the-window)
- [2. The command line of the window](#2-the-command-line-of-the-window)
- [3. The terminal](#3-the-terminal)

## 1. The window

**Open it.** Double-click `tuntap.exe`, or type `tuntap` without a word.
Windows asks once for the rights of an administrator, and the sign of
the adapter is in the tray. A click on the sign opens the window. It
closes with Esc, with a second click on the sign, or when you click
into another program. The service and the adapter go on.

**The sign at the top** says the state of the adapter ("Up", "Down"),
and has the button for the one thing to do: "Take down", "Bring up",
"Try again" or "Start the service". Under it is the address of this
machine on the adapter.

Under the sign are three tabs.

### Lists

The tab shows the three things that decide for a connection, in the
order in which they are asked: the deny list, the allow list, and the
default for everything else. Each list has "Add".

**Check an address.** Type an address at the top of the tab, and the
window says which rule decides for it.

**Add a rule.** Choose "Allow" or "Deny", and give one address or a
network, and, when you want, a protocol and a port. The rule applies
at once and is saved.

### Traffic

Each entry is one connection that was decided: the address at the other end, the
protocol and the port, in or out, the packets and the bytes, and when
it was last seen. A blue arrow is traffic that passed, a red sign is
traffic that was dropped. "All", "Passed" and "Dropped" choose what is
shown; the glass searches, and the two bars pause the table. An entry
that was dropped has "Allow..." to let its address pass. When a rule of
the deny list drops it, no rule of the allow list helps, and the entry
has "Take rule out..." in its place, which takes that rule out of the
deny list. An entry goes after 10 minutes without a packet.

Who decided is said with the entry: the allow list (`allow`), the
deny list (`deny`), the default, or the name of the CX instance that
decided or opened the port. `deny` is a new connection that a rule of
the deny list names, with every packet of it that was dropped, or one
that was open when the lists changed, and that they closed. Where a
forwarded or processed connection went, or where a connection to an open
port went, is said after the destination, as `→ 192.0.2.7:8443`.

### Programs

The tab lists the CX programs that are saved on this machine, each with
its state. "Add" saves a program, and "Run once" runs one without
saving it.

<img src="images/window-add-program.png" width="340" alt="The form Add a CX program: the file, a name, arguments, the restart rule, the limit of memory, and what the program may do">

The form has the file, a name, the arguments, when the program is
started again, its limit of memory, whether it may read and write files
and open network connections, and whether it starts with the service.
Two options are given only at a command line (the one of the window,
or the terminal): `-events`, and `-control`.

Under a program the page says what it may do for as long as it runs,
as `tuntap cx list` says it: the words of the control by what they
mean — it decides of the connections, it may forward, it may be the
end of a connection, it may open ports — the ports it has open at the
address of tuntap, as `tcp:8080->7007`, and the events it is told of.

**A click on a program** opens its log, with "Stop", "Restart" and
"Follow". A right-click on it has "Stop" or "Start", "Restart", "Show
the log" and "Remove".

### The menu "..."

"..." at the top has the rest: the details of this machine and its
address, `config.json` and the folder of the CX programs, "Keep open as
a window" (the window then stays open and has a button in the taskbar),
"Start at sign-in", and "Quit tuntap". Quitting ends the window only:
the service and the adapter keep running.

"This machine..." shows what tuntap is on this machine: its address on
the adapter, the adapter and the version. It has the capture of the
traffic of the machine, with a button that turns it; under the capture
it has also the DNS servers of the adapter and the kill switch, with a
button that turns it. Like every change of the window, the capture is
asked about in the box first.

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

- **It lists the commands,** each with its options and with what it
  does. This is also the quickest way to see what tuntap can do.
- **Type, and the list gets shorter.** The arrow keys choose a command,
  Tab fills it in, and Enter runs it.

- **The answer is shown above the list,** word for word as the terminal
  would print it.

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

**How to type a command.** The terminal must run as administrator.
`tuntap.exe` has no console of its own, so that a double-click opens no
black window. For the terminal this means:

- In PowerShell, end a command with `| Out-Host`, as in `tuntap status
  | Out-Host`. PowerShell then waits for the answer, and `$LASTEXITCODE`
  has the exit code.
- In cmd the answer is on the screen, and the prompt comes back before
  it. `start /wait tuntap up` waits, and gives the exit code.

Every command with all its options, and what each message means, is in
the manual: [The commands](BUILD.md#the-commands) and
[When something fails](BUILD.md#when-something-fails).
