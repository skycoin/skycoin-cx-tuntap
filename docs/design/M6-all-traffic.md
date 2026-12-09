# M6, part 2 — All system traffic: design note

- Date: 2026-12-10. Author: the M6 maintainer.
- Status: **not reviewed by a second person before coding.** The playbook
  asks for that. The owner confirmed part 2 on 2026-12-10 and said to go on
  without asking, so this note was written with the code and used. It is
  here for R6 and S6.
- What ran on the two Windows machines is in section 7.

## 1. What it is

With a default route in `routes` (`0.0.0.0/0`, `::/0` or both), all traffic
of a client goes through the tunnel. The Windows hub sends it to the
internet in its own name. Nothing can go around the tunnel: a network lock
stops it. What happens when the tunnel goes down by itself is the kill
switch, which the user chooses.

## 2. Routes

- The adapter gets a route to everything, and its metric is 1: smaller than
  that of any other network, so Windows sends everything through the tunnel.
- The hub itself stays outside. Its endpoint is found (`wg.FindEndpoint`)
  **before** the routes are set, and from then on the transport gets the
  numeric address and never the name: the name would be looked up through
  the tunnel. Every address of the hub gets a route of one address, on the
  way the machine had without it. A hub on a network of the machine needs
  none: its network is longer than a default route. A route of one address
  that another program made is left alone.
- The routes that were made are remembered, and `down` takes exactly those
  off. (The first version asked the table of routes again at `down`, which
  then gave one of our own routes as the way, and took nothing off. Found
  while writing this note: the test machines have their hub on their own
  network, where no such route is made.)
- A hub cannot have a default route: it would send its own traffic into the
  tunnel.
- While the adapter is up in full-tunnel mode, the endpoint of the hub
  cannot be changed: `down`, change it, `up`.

## 3. DNS

`dns` in `config.json` (version 4) names the servers of the adapter. Every
one must be reached by a route, or the name is refused. With none, a full
tunnel takes 1.1.1.1, 8.8.8.8, 2606:4700:4700::1111 and 2001:4860:4860::8888,
those that the routes reach. They are reached through the tunnel. The other
adapters keep their servers, but nothing reaches them outside the tunnel:
the lock stops it.

## 4. The lock (Windows)

Rules in the Windows Filtering Platform, with `github.com/tailscale/wf`,
after Tailscale's `wf/firewall.go`. Under a provider and a sublayer of
tuntap, with fixed identifiers, so that what a server that died left is
found again. In the layers that authorize a connection and a received
packet, for IPv4 and for IPv6: 27 rules, 23 without a tunnel.

| Weight | Permitted                                            |
|--------|------------------------------------------------------|
| 15     | loopback; the program `tuntap.exe` itself; the interface of the tunnel |
| 12     | DHCP, DHCPv6, the neighbour discovery of IPv6        |
| 0      | nothing else: blocked                               |

What the program itself sends is its connection to the hub. The rules are
made in this order, permits first: a server that dies in between leaves the
machine reachable.

## 5. Behaviour after a crash: the kill switch

| | off (default) | on |
|----------------------|--------------------------|--------------------------|
| rules                | go with the process      | stay in the system       |
| tunnel down by itself, server dies | machine uses the internet as before | nothing leaves the machine |
| `tuntap down` | lock off | lock off, the same |
| turned off again | | `tuntap down` first; without a server, `tuntap kill-switch off` |
| uninstall | removes what stayed | removes what stayed |

`tuntap kill-switch on` while the tunnel should be up and is not puts the
lock on without the tunnel rule: nothing leaves until the tunnel is up.
Outside full-tunnel mode the setting is only saved.

## 6. The hub

A forwarder (`internal/forward`) sits above the filter. It reads the
adapter, and gives what is for the hub itself to the adapter through the
filter. Everything else goes to a TCP/IP stack in userspace
(`gvisor.dev/gvisor`, netstack): a connection of a client becomes a
connection of the hub to the internet, made from the hub's address. So a
server on the internet side sees the hub. There is no driver, and no rule
of Windows does the translation.

- The lists of the hub decide, by the destination of the internet, as for
  every packet. What is refused is counted in `conns`.
- Not sent: loopback, link-local, multicast, broadcast, and the addresses
  of the hub itself. ICMP does not cross a hub: a ping to the internet
  fails from a client.
- The internet is dialed when a client's connection is real (its handshake
  is complete), and only to the address the client asked for. A UDP flow
  takes answers from its one destination only.
- Limits: 4096 flows, 128 connections being made at once, a dial that
  ends after 20 seconds, a UDP flow that is idle for 2 minutes is dropped.
- The lists are on every machine. A client with the default "deny" and an
  empty allow list passes nothing, also in a full tunnel:
  `tuntap allow add 0.0.0.0/0` on the client too.

Dependencies (rule D1): `github.com/tailscale/wf` (BSD-3, no cgo, kept by
Tailscale) and `gvisor.dev/gvisor` (Apache-2.0, Go only, kept by Google),
with what gVisor needs (`go4.org/netipx`, `google/btree`, `x/time`, …).

## 7. What ran, and what did not

Ran on 2026-12-10, on the two Windows 10 machines, with the build in review
folders and `tuntap run` in place of the service. The client is a virtual
machine; every run that locked it had a task scheduled first that takes the
tunnel down and the lock off three to five minutes later.

- Full tunnel: up, with the lock on and the 27 rules in the firewall. From
  outside the machine was unreachable (its port 22 closed, the whole time),
  and the address of the hub on the network was not reached from it. Through
  the tunnel a name was looked up (1.1.1.1), `http://1.1.1.1/` gave 301 and
  `https://www.google.com/` gave 200 with 89 kB. The hub's `conns` counted
  the same connections, and `netstat` on the hub showed them as made by
  `tuntap.exe`.
- An address denied on the hub (1.1.1.1): the client got nothing from it,
  names (by 8.8.8.8) and Google still worked; the hub's `conns` says `deny`.
- Kill switch on: `down` released the lock. After the server was killed the
  27 rules stayed, the machine stayed unreachable and had no name and no
  HTTP, until `tuntap kill-switch off`, which works without a server.
- Kill switch off: after the server was killed the machine was reachable at
  once, no rule was left, and the internet was used through the network.
- The window shows the two new rows (DNS, kill switch).

Found by these runs and fixed: `tuntap kill-switch on` answered "takes no
body" and did nothing (the server read the body and then refused it); no
test went through the real server for it, and two do now. Multicast packets
of a client were counted as passed and are not any more.

Did not run: a packet capture outside the machine (the leak test of the
playbook); a server on the internet side that logs the address it sees; a
hub reached through a default route (the route of one address: it is tested
without Windows, not on a machine); `uninstall` with rules that stayed;
IPv6 (`::/0`); the button of the kill switch in the window (the command
was run from the terminal); throughput; a machine that changes network
after a crash with a route of one address left in it.

Known: the flows of a client that went away end by the timeouts of the
hub's stack, not at once. macOS and Linux have neither the adapter nor the
lock yet (M7, M9); the forwarder of the hub has nothing of Windows in it.
