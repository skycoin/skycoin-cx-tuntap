# M9 — Linux: design note

- Date: 2026-12-28. Author: the M9 maintainer.
- Status: built. The owner said yes to section 4, the window, on 2026-12-28.
  Section 5 says what the runs found.
- The text of M9 in the playbook is from before M-Fixing. It has a hub with
  forwarding and NAT. There is no tunnel between machines any more, so there
  is no hub, as for M7 and M8. What counts are the "done when" lists of M1 to
  M6 and of M-Fixing, on one Linux machine.

## 1. What is of Linux

| What | macOS | Linux |
| --- | --- | --- |
| The adapter | utun, named by the system | `/dev/net/tun`, with the name `tuntap` |
| Addresses, routes | `ifconfig`, `route` | netlink, with code of our own |
| DNS servers | `scutil` | systemd-resolved, or `/etc/resolv.conf` where it does not run |
| The service | a daemon of launchd | a service of systemd, `tuntap.service`, as root |
| After a crash | a guard process | `ExecStopPost` of the service |
| The socket | in the state folder, 0600 | the same, `/var/lib/tuntap/tuntap.sock` |
| The lock | pf | nftables, in the table `inet tuntap` |
| CX | the account `_tuntap-cx` | the account `tuntap-cx` |
| Programs | `/Library/PrivilegedHelperTools/tuntap` | `/opt/tuntap`, and a link in `/usr/local/bin` |

It needs systemd, nftables (the program `nft`) and a kernel of 5.4 or later.
Nothing needs cgo, and no Go dependency is new.

## 2. The way of the packets

Tried on the kernel 7.0 of Ubuntu 26.04 on 2026-12-28, in a network namespace.

- **A table of routes of our own.** The routes of the adapter are in the
  table 29813, and a rule with the priority 5000 asks it before the table of
  the machine. So no route of the machine is changed, no metric has to win,
  and the networks the machine is in go into the adapter too without a route
  for each.
- **A mark on the sockets of tuntap.** Every socket by which the stack sends
  on has the mark 0x7475 in its lower 16 bits. The rule passes them over, so
  they take the way the machine had without the adapter. The kernel finds that
  way, also when the machine changes its network. Only a program with
  `CAP_NET_ADMIN` can set a mark, and such a program can take the lock off
  anyway.
- **The strict check of the way back.** Where `rp_filter` is 1, the kernel
  drops the answers to those sockets: without the mark, the way back is the
  adapter. The table of the lock puts the mark on the answers, and
  `src_valid_mark` is 1 while the capture is on. It is put back after it.
- **The routes have the scope of a route to somewhere else, not of a link.**
  With the scope of a link, a default route that somebody gives the machine by
  a router ("ip route add default via ...") would land on the adapter.
- **NetworkManager is told to leave the adapter alone,** by a file of `tuntap
  install`. It looked for the internet through the adapter at every "up": forty
  connections in `conns` that nobody made.
- **The rule may be taken away by others.** systemd-networkd takes rules away
  that it does not know when it starts. The rule and the routes are watched
  while the capture is on, and made again. Until then the lock stops what
  would go around the adapter.

## 3. The lock

One table, loaded as one change of nftables: it is there whole or not at all.
All that is not named is dropped, of IPv4 and IPv6, going out, coming in and
passing through.

- Let through: the loopback, the adapter, the marked sockets of tuntap and
  their answers, DHCP, and the neighbour discovery of IPv6.
- A connection of TCP is refused at once, and a datagram of UDP gets an error
  at once. A program does not wait.
- The answers are known by a mark on the connection. A connection from before
  the lock has none, and is cut (S6-17).
- **What passes through the machine is stopped:** containers and virtual
  machines behind it have no network while the capture is on.
- **Kill switch:** the rules stay in the kernel without the server. For a
  start of the machine they are in a file, and `tuntap-lock.service` loads it
  before the network comes up, as Windows does it (S6-14). macOS has a gap
  there. It runs after `nftables.service`, which takes every rule away when it
  starts or reads its file again, and again each time that service does it.

Every CX program runs under `tuntap-cx`: a system account with no password, no
shell and no home. systemd ends what a CX program started when the service
ends, in whatever way. An uninstall gives the folders of the instances to root:
Linux gives the free number of the account to the next one that is made.

Whose a port of the machine is ("process" and "port open") is read from `/proc`.
Linux shares a port only between sockets of one account, so the socket with
which tuntap asks whether a port is shared is given to `tuntap-cx`.

## 4. The window

The window is that of Windows and macOS, with GTK 4 and WebKitGTK 6.0 of the
system, loaded without cgo. The part to decide was how it gets the rights:
only root may talk to the service.

- **The window runs as the user.** When it opens the first time, it asks for
  the password in the dialog of the desktop (polkit, `pkexec`). That starts a
  small second process of tuntap as root (package `helper`). It opens the
  connections to the service and hands them to the window, starts the service,
  and ends with the window. The page and the processes of WebKit never have the
  rights of root. What runs as root is the program that is installed, wherever
  the window was started from.
- **Every change is asked about in a box, also one of the menu of the tray.** On
  Windows no program of the user can choose in that menu. On Linux it is on the
  bus of the desktop (D-Bus), where every program of the user can. So the box
  holds back a program that asks through the page or through the menu. No other
  program can look into the memory of the window or take its connection
  (`PR_SET_DUMPABLE`). What the box does not hold back is a program that has taken
  the session of the user over: it can do in the window what the user can, as
  with `sudo`.
- **Not taken: the window as root**, with `sudo tuntap`, as on macOS. A
  desktop of Wayland is not made for it, the icon in the tray needs the
  session of the user, and WebKit would run as root.

"Start at sign-in" is there too: the window starts without rights, and asks when
it is opened. GNOME shows an icon in the tray only with an extension, which
Ubuntu has on. Where there is none, closing the window ends the program.

Two things came out while it was built:

- **The window is a program of its own, `tuntap-window`,** and not in `tuntap`
  as on Windows and macOS. Wails loads GTK and WebKit when a program that has it
  starts, so the service would have had them, as root. `tuntap` starts it, and
  stays one file that needs no library of the system.
- **It is never a flyout.** On Wayland no program can put its window at the icon
  of the tray. It is the window that is kept open, from the start.

## 5. What the runs found

On 2026-12-28, on one machine with Ubuntu 26.04 (kernel 7.0, systemd 259, an
Intel i3-10100 with 4 cores and 8 threads), on its real network by Wi-Fi.

The "done when" lists of M1, M3 to M6 and M-Fixing were run by hand, with the
program installed. The program for ARM64 was run on the same day in a virtual
machine with Ubuntu 26.04: the tests that need root, the service, CX programs, the
capture, starts of the machine with the kill switch on, and the window. There the
rules of the kill switch were back 60 ms at most after `nftables.service` was
started again or read its file again, with the service of tuntap stopped.
What a packet capture on the card of the first machine showed:

- With the capture on and nothing allowed, 8 seconds of tries left one packet
  on the wire, an answer of ARP.
- With the kill switch on and the server killed, for 15 seconds of tries of root
  and of a normal account: 96 packets came in, and none went out.
- With the kill switch off and the server killed, the machine had its network
  back within half a second. After an uninstall, with the capture and the kill
  switch on, it had it at once, and its rules, routes, tables, accounts and DNS
  servers were those of before.

Three starts of the machine, with a packet capture that began before the network:

- With the kill switch and the capture on, the rules were in the kernel 2.5
  seconds after the start, 1.2 seconds before the network was allowed to come
  up. Until the server ran, only DHCP, ARP and the neighbour discovery of IPv6
  left the card. The server came up by itself with both on.
- systemd ran `tuntap-lock.service` three times during the first of them. All
  three were before the server, so nothing was lost. It counts as running after
  the first time now, and ran once in the next.
- With both off, the service and the adapter came up by themselves, and no rule
  was loaded.

The window was run on the desktop of that Ubuntu (GNOME 50 on Wayland), without a
screen, with a pointer and a keyboard made by the desktop: the box for the
password, a no to it, the helper, up, a rule with a yes, the menu, the tabs, the
close button, a second start, the menu of the tray, the start at sign-in, a
helper that is killed, a service that is stopped and started from the window, and
the end of all of it with "Quit". A CX program was added, started, stopped and
taken away through it, and one was run once. The window and its web engine had no
socket of the internet. In a network namespace with nothing in it the window
showed the state and took a rule away. Without a tray, without WebKitGTK, without
a desktop and as root it does what this note says, or says what is missing. Most
of it ran with the helper let through by a rule of polkit made for the run. The
password was typed into the box once, without that rule: the helper started as
root, and the window showed the state.

The throughput, with a server in a network namespace behind the lock, in Mbit/s:

| | down | up |
| --- | --- | --- |
| without tuntap | 75,900 | 20,200 |
| through the adapter | 1,760 | 3,070 |
| the same, the program that decides at full CPU | 1,520 | 2,870 |
| the same, eight CX programs at full CPU, one for each thread | 1,040 | 1,700 |

The number of M2 is 114 to 140 Mbit/s, on other machines. With every thread
taken, the server shares its cores with the CX programs. A lower class of the
scheduler (`SCHED_IDLE`) for them would give a part of it back (1,440 and
2,040), and would leave a program that decides without a turn on a busy
machine. They have a nice value of 10, as on macOS.
