# M6, part 2 — All system traffic: design note

- Date: 2026-12-10. Author: the M6 maintainer.
- Status: **not reviewed by a second person before coding.** The playbook
  asks for that. The owner confirmed part 2 on 2026-12-10 and said to go on
  without asking, so this note was written with the code and used. It is
  here for R6 and S6.
- What ran on the two Windows machines is in section 7.
- Changed at R6 (2026-12-10, after the review of Codex): the lock
  (sections 4 and 5), two addresses (section 3) and ping (section 6).
  Each change says so where it is.
- Changed after the repeat of R6 (2026-12-10): the order and the recovery
  of the changes of the lock (section 5), and the kill switch is saved
  before the lock follows (section 6). What ran is at the end of section 9.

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

## 3. Two addresses

A machine has one address in the tunnel (`address`) and may have a
second, of the other family: `address6` next to an address of IPv4, and
`address4` next to one of IPv6 (config version 5). The same for a peer.

A route of a family needs an address of that family. Before R6 a client
could have `0.0.0.0/0` and `::/0` with one address of IPv4: it had a
route to everything of IPv6 and no address to send such a packet from
(R6-02). Such a file is now refused, and the error says which address to
give.

- The adapter gets its address of each family (Windows: one call for
  IPv4 and one for IPv6).
- A peer is its addresses, each as a network of one address in what the
  transport takes from it (`AllowedIPs`), and nothing else. So a packet
  that says it comes from the second address of a peer is taken from
  that peer, and one from an address nobody has is dropped.
- No two machines of the tunnel share an address, whichever family.
- The forwarder of the hub knows the hub by both addresses: a client
  reaches the hub at either.
- `tuntap peer add <public-key> 10.10.0.3,fd00::3`; the API takes
  `address6` or `address4`; the status and the window say both.
- **Every address of a peer must be reached by a route of this machine.**
  The tunnel has a network of each family whose addresses are used, as
  `10.10.0.0/24` and `fd00::/64`, on the hub as on a client. Without it
  nothing can be sent to the peer: found on a machine at R6, where a hub
  with `10.10.0.0/24` only took the ping of its client and could not
  answer it, as Windows had no way to `fd00::2`. Such a file is refused
  now, and the error names a route to add.

## 4. DNS

`dns` in `config.json` (version 4) names the servers of the adapter. Every
one must be reached by a route, or the name is refused. With none, a full
tunnel takes 1.1.1.1, 8.8.8.8, 2606:4700:4700::1111 and 2001:4860:4860::8888,
those that the routes reach. They are reached through the tunnel. The other
adapters keep their servers, but nothing reaches them outside the tunnel:
the lock stops it.

## 5. The lock (Windows)

Rules in the Windows Filtering Platform, with `github.com/tailscale/wf`,
after Tailscale's `wf/firewall.go`. In the layers that authorize a
connection and a received packet, for IPv4 and for IPv6: 25 rules with a
tunnel, 21 without.

| Weight | Permitted                                            |
|--------|------------------------------------------------------|
| 15     | loopback; the interface of the tunnel; the UDP that `tuntap.exe` sends to the address and the port of the hub |
| 12     | DHCP, DHCPv6, the neighbour discovery of IPv6        |
| 0      | nothing else: blocked                               |

The exception for the program is the connection to the hub and nothing
else (R6-03): the application `tuntap.exe`, UDP, to the address of the
hub and to the port it is reached at. The address is a number, because
the endpoint is found before the lock goes on: a name would be looked
up by the name service of the system, which the lock stops. The rules
of a set are made with the block first and the permits after it
(changed after the repeat of R6): a server that dies in between leaves
the machine blocking too much, and never open.

The lock has two modes, each with a provider and a sublayer of its own:

| | kill switch off | kill switch on |
|---|---|---|
| session of WFP | dynamic: what it made goes when the process ends | persistent: it stays until it is taken off |
| provider | `55a4ecf6-2869-498b-9a48-38e42c6c214e` | `4bbf8fc4-4585-4cae-985e-200fdb3c9900` |
| sublayer | `5a5a5c22-eb08-4c13-8be5-70f97344f50f` | `cd4dd51d-1923-4686-b965-3b59e5ce3205` |

(`github.com/tailscale/wf` has no call that changes many objects as
one, so one set is made complete before the other goes.)

- **A change in one mode** adds the rules that are new and then takes
  off the ones that were: there is no moment without the lock.
- **A change of mode** (the kill switch turned on or off) makes the new
  set complete under its own provider, then takes the other off.
- **Refused half-way:** all that was made of the new set is taken off,
  the block last. The rules that were on still are, whole and alone, and
  the error says it. Where no set was on, the four blocks of a set that
  stays are left when all four were made, because nothing else is the
  lock, and `status` says "the network lock is on, but not as asked".
  When the refusal came among the blocks, they go too and nothing is on:
  part of a lock is no lock, and is not said to be one. What is on is
  said to be on only when every family and way is blocked.
- **What a server that died left** is found by its provider at the next
  call. The provider and the sublayer are made only where they are not,
  the set asked for is made whole, the block first, and only then what
  was left goes. When it cannot all be taken off, the error is a
  `lock.Left`: the rules asked for are on and the others are besides
  them. `status` says "rules of before could not all be taken off", and
  the next call takes them off, also one that asks for the same set
  again.
- **At the start of the server**, when config.json says the adapter
  stays down, the lock is off whatever the kill switch says (it keeps
  the lock only while the tunnel should be up): what a server that died
  in a change left is taken off then.

**Why this and not one change of everything at once (R6-R01, after the
repeat of R6).** The library has no call that changes many objects as
one, so a change is ordered by what a server leaves that dies after any
one call. The stand-in for the firewall in the tests of `internal/lock`
counts what must never be: a permit made while its family and way has no
block, and a block gone while a permit of that family and way stays with
no block besides. Both stay at zero through a first set refused at its
first, second, fifth, thirteenth and last rule (with the kill switch off
and on); the process killed after each one change of a first set, of
turning the kill switch on and off with the tunnel up, and of a new
tunnel under rules that stay; and each change with the tunnel up. After
each of those deaths the next server has one whole set when `Enable`
returns, with nothing besides. A cleanup that is refused is said as a
`Left` and is taken off by the next call, also by the same call again.
The first version of this change took the new set off again after a
change that was made and had only rules of before left: the test with a
death after each change found it.

The third review found two more (R6-R01a, R6-R01b), both fixed the same
day. The rules of a change that failed are now taken off before its
session ends: a session that ended can take nothing off, and the
stand-in for the firewall refuses it as the firewall does. A teardown
that is refused is not a teardown: the blocks that went are put back,
and the lock is on, whole, until it is asked off again. The stand-in says
whether every family and way is blocked, and the tests compare it with
what `Enable` and `Disable` leave: on only when all four are, through a
first set refused at its 1st, 3rd, 4th, 5th, 13th and last rule, a
teardown refused at each of the four blocks, and a death after each one
change of a teardown.

Before R6 there was one provider, the old rules went before the new
ones were made, and everything of `tuntap.exe` was permitted (R6-01,
R6-03).

**The lock goes on before the adapter, and again with the tunnel before
the routes** (R6-01, and found on a machine after R6). The way to the hub
is found, the lock goes on without the tunnel rule, and only then is the
adapter made. Before, the adapter was made first, and for a second
Windows answered the new adapter with traffic of its own by the machine's
way to the internet: a capture at the card showed the name service asked
for `client.wns.windows.com` and `time.windows.com`, an NTP packet and
telemetry over TCP, all from the address of the network. Then the rules
are made anew with the tunnel, before the routes: with the routes there
and no lock, traffic would go around the tunnel. A lock that cannot go
on fails `up`: nothing more is made, and the error says "the network
lock". After a `up` that failed the lock goes off again, unless the kill
switch was on. `tuntap kill-switch on` writes config.json first and
makes the lock follow (section 6). When the lock stays on after a failed
`up` (the kill switch was on already), `status` shows `Lock: on`.

## 6. Behaviour after a crash: the kill switch

| | off (default) | on |
|----------------------|--------------------------|--------------------------|
| rules                | go with the process      | stay in the system       |
| `tuntap up`          | the lock goes on before the adapter, and with the tunnel before the routes; without a lock there is no tunnel | the same |
| tunnel down by itself, server dies | machine uses the internet as before | nothing leaves the machine |
| `tuntap down` | lock off | lock off, the same |
| turned off again | | `tuntap down` first; without a server, `tuntap kill-switch off` |
| uninstall | removes what stayed | removes what stayed |

"Should be up" is what config.json says. `tuntap kill-switch on` while
it says up and the adapter is not there (the server died) puts the lock
on without the tunnel rule: nothing leaves until the tunnel is up. After
`tuntap down` it says down: the setting is only saved, and the machine
stays as it was. Outside full-tunnel mode the setting is only saved too.
When the lock cannot go on, the command says it and changes nothing.

**The file comes first (R6-R02, after the repeat of R6).** `tuntap
kill-switch on` or `off` writes config.json first: a restart goes by
it. Then the lock follows. When the lock cannot, config.json is put
back to what it said and nothing is changed, and the command says "the
kill switch is not changed": the file, the rules and `status` agree.
When config.json cannot be put back either, the file says one thing and
the rules are another. `status` says so in `lock_error` ("config.json
says the kill switch is true, but the rules did not follow ...") until
the switch is set again and that is made whole. When the rules asked for
are on and only rules of before could not be taken off, the change
stands, and the command says what is besides the rules. Outside
full-tunnel mode the file is written first too, and nothing is kept of
a change that was not written.

The tests are in `internal/engine/tunnel_test.go`, each with the tunnel
up: the file cannot be written, and the lock is not asked; the lock says
no, and the file goes back; the file cannot go back, and `status` says
it; rules of before are left, and the change stands.

## 7. The hub

A forwarder (`internal/forward`) sits above the filter. It reads the
adapter, and gives what is for the hub itself to the adapter through the
filter. Everything else goes to a TCP/IP stack in userspace
(`gvisor.dev/gvisor`, netstack): a connection of a client becomes a
connection of the hub to the internet, made from the hub's address. So a
server on the internet side sees the hub. There is no driver, and no rule
of Windows does the translation.

The playbook names forwarding on the adapter and a translation of
addresses (NAT) for the Windows hub. The owner decided on 2026-12-10, at
R6, to keep this relay and to add ping (R6-04).

- **Only TCP and UDP go to the stack.** It is set to take every packet,
  whoever it is for, and it answered an echo request of ICMPv6 for an
  address of the internet in the name of that address (found on a
  machine at R6: `ping 2606:4700:4700::1111` from a client had replies
  in 3 ms, from a hub without IPv6). A ping of IPv4 goes by the relay,
  and everything else is dropped (`TestTheStackAnswersInNoNameButItsOwn`).
- The lists of the hub decide, by the destination of the internet, as for
  every packet. What is refused is counted in `conns`.
- Not sent: loopback, link-local, multicast, broadcast, and the addresses
  of the hub itself.
- **Ping** (R6-04, `internal/forward/echo.go`). An echo request of IPv4
  from a client is sent on by the hub from a raw socket of ICMP, in the
  hub's own name and with an id of its own (0x8000 to 0xbfff). The
  answer is written for the client with its own id, from the address it
  pinged, with the checksums its machine checks. The lists are asked of
  the request when it leaves and of the answer when it comes, as of any
  packet. An answer from anywhere but the address that was pinged is
  not given on. At most 1024 pings at once, and one that is idle for 10
  seconds is forgotten. A ping of IPv6 does not cross a hub: Windows
  gives no raw socket for it. Where the system gives no socket at all,
  the ping is dropped, as before, and the log says it once.
- The internet is dialed when a client's connection is real (its handshake
  is complete), and only to the address the client asked for. A UDP flow
  takes answers from its one destination only.
- **No way to the IPv6 internet** (found on a machine after R6). The
  stack makes a client's connection before the internet is dialed for
  it. A hub without IPv6 so made a connection to an address of IPv6 and
  ended it when the dial failed. A program that got a connection does not
  take its address of IPv4: through the tunnel every site with an address
  of IPv6 failed (Google, Microsoft, Cloudflare, Wikipedia, Apple), while
  the same pages loaded on the hub's own line, and over IPv4 alone.
  Now the hub asks the system for the way to the IPv6 internet: a socket
  of UDP is connected to an address of it, which looks for a route and
  sends nothing. It is asked at most once in 30 seconds, and after a
  connection of IPv6 was not made the way is taken as lost for a minute,
  whether or not there is a route. Without a way, every packet of IPv6
  for the internet is answered "no route to destination" (ICMPv6, type 1,
  code 0, RFC 4443), from the address of the hub in the tunnel, with the
  start of the packet in it: the program of the client tries its address
  of IPv4 at once, as on a network without IPv6. The answer is the hub's
  own, and goes to the client without the lists. Without an address of
  IPv6 in the tunnel there is nothing to say it from, and the packet is
  only dropped. (`TestWithoutAWayToIPv6TheClientIsToldAtOnce`,
  `TestAWayToIPv6ThatFailedIsNotTriedForAMoment`.) The same is not made
  for a hub without IPv4: none was met.
- Limits: 4096 flows, 128 connections being made at once, a dial that
  ends after 20 seconds, a UDP flow that is idle for 2 minutes is dropped.
- The stack checks the checksums of what a client sends (the header of
  IPv4, TCP, UDP), as the stack of a system does with a packet from an
  adapter. The first version told it not to, because "WireGuard had
  checked": WireGuard checks its seal, and not what is in the packet.
  Found in the reading of the vendored code (section 10).
- The lists are on every machine. A client with the default "deny" and an
  empty allow list passes nothing, also in a full tunnel:
  `tuntap allow add 0.0.0.0/0` on the client too.
- A client does not reach another client of the same hub through it.
  That was so in M5 too: Windows does not forward between the clients
  of one adapter.

Dependencies (rule D1): `github.com/tailscale/wf` (BSD-3, no cgo, kept by
Tailscale) and `gvisor.dev/gvisor` (Apache-2.0, Go only, kept by Google),
with what gVisor needs (`go4.org/netipx`, `google/btree`, `x/time`, …).

## 8. What ran, and what did not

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

Found by R6 and fixed: the lock could be half on after a refused change,
and `up` and `kill-switch` said nothing (R6-01); everything of
`tuntap.exe` was permitted (R6-03); a full tunnel of two families had
one address (R6-02); a ping did not cross a hub (R6-04, the owner chose
ping). What ran after that is in section 9.

Did not run when this section was written: a packet capture outside the
machine (the leak test of the playbook); a server on the internet side
that logs the address it sees; a hub reached through a default route (the
route of one address: it is tested without Windows, not on a machine);
`uninstall` with rules that stayed; IPv6 (`::/0`); the button of the kill
switch in the window (the command was run from the terminal); throughput;
a machine that changes network after a crash with a route of one address
left in it. What ran after that is in section 9: the capture from outside,
`uninstall` with rules that stayed, IPv6 in the tunnel, and throughput.
Still not run: a server of our own on the internet side (two public
services answered instead); the button of the kill switch in the window; a
machine that changes network after a crash.

Known: the flows of a client that went away end by the timeouts of the
hub's stack, not at once. macOS and Linux have neither the adapter nor the
lock yet (M7, M9); the forwarder of the hub has nothing of Windows in it.

Found on a machine at R6, and fixed: the stack answered a ping of IPv6
in the name of the internet (section 7); a hub could not answer the
address of IPv6 of its client for want of a route (section 3).

Known, not built: after a crash with the kill switch on, a client whose
hub is named in `endpoint` (`hub.example.com:51820`) cannot look the
name up when the service starts again: the lock stops the name service.
So the tunnel does not come back by itself; `tuntap down` and `tuntap up`
bring it back. With the address of the hub in `endpoint` there is no
name to look up, and the tunnel comes back. A remembered last address
of the hub would close this.

## 9. The runs after R6

All on 2026-12-10, with the program of R6 as a service (`tuntap install`)
on every machine.

**Two pairs.** In the cloud: a hub on Windows 11 with a public address,
and a client on Windows 10 with one, two machines over the internet. At
the desk: a hub on Windows 10 (192.168.71.164) and the client on Windows
10 in a virtual machine on it (192.168.71.165). The cloud machines went
away with a power cut after their runs; the pair at the desk ran
everything again, with the last program.

**The cloud pair** ran first: the tests of Windows on both systems, the
test of the lock against the real firewall on both (25 rules with a
tunnel and 21 without: only the tunnel and the UDP of the program to the
hub pass, and everything is taken off at the end), `install` on the hub,
and the full tunnel of the client over the internet: names, HTTP and
HTTPS by the hub, a ping relayed, the public address of the hub as the
address the internet sees, the client not reached on its own address,
and nothing but the tunnel at its card. Neither of the two defects below
was seen there.

**The pair at the desk.** The first full tunnel here was started over
SSH: the lock cut that session, as it is made to do, and it took the
console of the virtual machine, through the keyboard of the hypervisor,
to get the machine back. From then on every run that locks the client
was started by a task, with a task that takes the tunnel down minutes
later made first; and a task as SYSTEM on the client asks the hub for
work through the tunnel every three seconds, so that the client can be
given commands while it is not reached by SSH.

- **R6-01, the lock.** In the log of the client `up` is now: "the
  network lock is on", "Creating adapter", "the network lock is on" (with
  the tunnel), "the adapter is up". With the tunnel the lock has one
  provider, one sublayer and 25 filters; without it 21; after `down`
  none. Under the lock, by the card: the gateway of the LAN, a route to
  8.8.8.8 added by hand through that gateway, a ping from the address of
  the card, and TCP to the hub's address on the network on 22, 3389, 445
  and 80 all fail ("General failure", or nothing), while in the tunnel
  `ping 8.8.8.8` and `ping fd00::1` are answered.
- **R6-02, two families.** `status` says `Address: 10.10.0.2`, `Also:
  fd00::2`, `Routes: 0.0.0.0/0, ::/0`; the adapter has both addresses and
  both routes. In the tunnel `ping 10.10.0.1` and `ping fd00::1` are
  answered in 1 ms, and TCP to the hub over IPv6 answers on 22 and 445.
  `tuntap peer add <key> 10.10.0.2,fd00::2` keeps both addresses; a peer
  address that no route of this machine reaches is refused. Names are
  looked up through the tunnel by 1.1.1.1: `www.google.com` gets its
  address of IPv6 and of IPv4. The internet over IPv6 is not reached
  from this hub: it has no way to it (section 7).
- **R6-03, the exception of the lock.** A capture of the packet monitor
  of Windows at the card of the client (`pktmon`, the network adapters,
  from before `up` to after a crash): after `up` the card sent 6728
  packets of the tunnel (UDP to 192.168.71.164:51820) and 89 of ARP in
  26 minutes, and nothing else. In the first 1.3 seconds of `up`, before
  the rules are in the system, four packets of Windows' own connections
  left. **From outside**, on the card of the hub, by the address of the
  client (the frames of the virtual machine go on the wire under the
  hardware address of the hub): in the 39 seconds of the full tunnel, with
  nine pages loaded through it, six frames of the client were on the wire,
  all in the first 1.7 seconds of `up`; after that none, until `down`. The
  tunnel itself is not on the wire there: it goes to the hub, which the
  virtual machine reaches without it.
- **R6-04, ping and the internet side.** In the full tunnel `ping 8.8.8.8`
  and `ping 1.1.1.1` are answered in 56 to 86 ms, while the gateway of the
  LAN and the hub's address on the network get "General failure": the
  answers cannot come by the card, they come by the relay of the hub. A
  ping of IPv6 to the internet is not answered (now "no route", section
  7). `https://checkip.amazonaws.com` from the client says
  `46.100.50.178`, the public address of the hub. Ten pages, on the hub's
  own line and through the tunnel: the same nine load (Google, Microsoft,
  Cloudflare, Wikipedia, Apple, Bing, GitHub, Amazon, Cloudflare again),
  and the tenth (`http://neverssl.com/`) times out at both.
- **R6-05, throughput.** Back to back on the pair at the desk, ten
  seconds a test (iperf 3.22), with the server on the hub: no tunnel (the
  network itself), the program of R5 as it was installed
  (`tuntap-server.exe` and `tuntap-cli.exe`, with the configs the machines
  had before M6), the program of R6 split like R5 (`10.10.0.0/24`,
  `fd00::/64`), and the program of R6 with all traffic and the kill
  switch on. What the receiver got, in Mbit/s:

  | Test | Direction | No tunnel | R5 | R6, split | R6, all traffic |
  | --- | --- | ---: | ---: | ---: | ---: |
  | TCP, 1 stream | client to hub | 404.50 | 101.72 | 111.51 | 113.66 |
  | TCP, 1 stream | hub to client | 1081.61 | 106.52 | 137.60 | 158.97 |
  | TCP, 4 streams | client to hub | 414.27 | 108.37 | 117.52 | 118.79 |
  | TCP, 4 streams | hub to client | 916.21 | 115.99 | 114.66 | 161.89 |
  | UDP, 100 offered | client to hub | 99.96 (0.32% lost) | 99.92 (0.19%) | 99.86 (0.80%) | 55.11 offered (0.03%) |
  | UDP, 100 offered | hub to client | 99.99 (0.30%) | 99.99 (3.33%) | 99.99 (0.30%) | 100.00 (4.87%) |

  The limit in every tunnel is the client: a virtual machine with two
  processors and 2 GB, whose program of the tunnel used 6 to 12 seconds of
  processor time in 10 (R6), against the 400 to 1080 Mbit/s of the network
  itself. R6 is not slower than R5 on it: 111 against 102 with one stream
  to the hub, 138 against 107 from it. In the full tunnel one test of UDP
  was offered 55 Mbit/s: the sender could not make more with the processor
  it had. The JSON of both ends of the four rounds is kept (`out/r6/iperf/`
  on the machine of the review). There is one round of each. Rounds before
  these failed for reasons of the test and not of the program: rules that
  Windows made for iperf3 blocked it on the tunnel network (profile
  "Public"); the config the hub was switched with had no peer; and the
  peer was once given the key of the hub itself, which the program
  refuses.
- **R6-06, the program.**
  - `tuntap install` on both machines: the service `tuntap` (automatic,
    LocalSystem), the state folder protected, the program folder in the
    PATH of the machine, and `tuntap version` answers from `C:\` by the
    PATH.
  - A double-click (a task of the desktop session starts `tuntap.exe` as
    it is): the window opens with the state of the machine, the icon is
    in the hidden icons of the tray, and a click on it opens the window. A
    second start shows the window of the first and ends with code 0.
    `hidden` asks for no window (the task of the sign-in uses it). The
    window hides when another program takes the focus. Quitting the
    program of the desktop leaves the service running.
  - `tuntap sign-in on` makes the task (`InteractiveToken`, highest
    rights, `tuntap.exe hidden`); `off` takes it away.
  - A second `tuntap run` next to the service ends by itself ("another
    tuntap server is already running").
  - The service started by Windows: the client was restarted with the
    tunnel up and the kill switch on. It was not reached on the network,
    and over the tunnel `status` said `up`, the service `RUNNING`, the
    tunnel up as config.json said.
  - Crash, kill switch on: the server was killed; for about 6 seconds
    there was no process, and the 25 rules stayed the whole time; nothing
    answered from outside (18 probes); Windows started the service again
    (after 5 seconds), and the tunnel was back with the lock.
  - Crash, kill switch off: with the process the rules went (none after
    4 seconds) and the machine was reached by SSH again. Windows started
    the service after 6 seconds; the lock went on before the adapter; the
    first attempt failed because the adapter of the killed process was
    still there ("Cannot create a file when that file already exists"),
    and for the 2 seconds until the next attempt there was no lock; the
    second brought the tunnel up, 29 seconds after the kill.
  - `tuntap kill-switch on` after `tuntap down`: only saved (section 6);
    the machine stayed as it was. `up` then: lock on with 25 rules, not
    reached from outside.
  - An address denied on the hub (`tuntap deny add 1.1.1.1`): `conns`
    says `deny` for the connection of the client and the page does not
    load; with the rule gone it loads.
  - Uninstall with rules that stayed: `up`, `kill-switch on`, the server
    killed: 25 rules stayed. Seven seconds later `tuntap uninstall` (by
    then Windows had started the service again): 5.7 s, and after it no
    rule of the lock, no service, no adapter of Wintun, no task of the
    sign-in, and the program folder out of the PATH of the machine. The
    program folder and the state folder are kept, and the internet is
    used by the machine's own line again.
  - The test of the lock against the real firewall was not run again on
    this pair: it ran on both machines of the cloud pair (above), and the
    code of the lock did not change after that.
  - The tests of Windows: the whole suite on both machines with the
    program before the two changes below (19 packages with tests, all
    passed on each); with the last program, the two packages that
    changed (`engine`, `forward`) on the hub: both passed.

**Found by these runs and fixed.**

1. The adapter was made before the lock went on (section 5). The first
   capture at the card showed it: in the 1.7 seconds between the start of
   `up` and the first packet of the tunnel, 37 packets that were not the
   tunnel or ARP left the card (19 of TCP, 15 of IPv4 and IPv6 other, and
   3 of UDP: the name service twice and an NTP packet). The lock now goes
   on first, without the tunnel rule, and the second capture has four, in
   the first 1.3 seconds, before the rules are in the system.
2. Every site with an address of IPv6 failed through a hub without IPv6
   (section 7): the stack made the connection before it dialed the
   internet, and a program that got a connection does not try IPv4. The
   hub now answers "no route to destination".

**Did not run:** the internet over IPv6 through a hub that has it on the
pair at the desk; the button of the kill switch in the window; a machine
that changes network after a crash with a route of one address left in
it; a hub reached by a name (`hub.example.com`) after a crash with the
kill switch on; a hub without IPv4.

**How the tests of Windows must be run on this pair.** The client is a
virtual machine with two processors on the hub. While Defender of Windows
scans the test programs that were just copied, a package of tests that
ran beside another one missed its own deadlines (a wait of 30 ms in the
test of the CX manager, a process that did not end in 5 s). They run one
machine at a time, one package at a time, after Defender is finished,
and the first wait of that test is 200 ms.

**After the repeat of R6 (R6-R01, R6-R02), 2026-12-10.** On the hub
(Windows 10, over SSH) with the changed lock: the tests of
`internal/lock` passed (13). The opt-in test against the real firewall
ran as a task of its own with the dead man's switch armed, and the dead
man's switch did not fire: 25 rules of ours in both modes after the lock
went on twice, none after it went off, 7.2 s, and no task left. The
`engine`, `cli` and `api` tests passed there too. On the Mac, `go run
./tools/check` and the race suite passed. **Did not run:** the crash
runs of this section again with this program (a server killed while the
kill switch is turned), the external capture with the tunnel down and
the lock active, and the rest of the D3 review.

After the third review (R6-R01a, R6-R01b), the same day: the tests of
`internal/lock` passed on the hub (15). The opt-in test against the real
firewall was not run again: the paths it takes did not change.

## 10. The vendored code (rule D3)

M6 adds 426 files under `vendor/`. Most is gVisor: 356 files and 107,941
lines of Go, of which `pkg/tcpip` alone has 82,990. The rest is
`github.com/tailscale/wf` (3,632 lines), `github.com/google/btree`,
`go4.org/netipx` and `golang.org/x/time`.

**Proven (2026-12-10):** `vendor/` is byte for byte what `go mod vendor`
makes of the versions in `go.mod` and `go.sum`. A copy of the tree
without `vendor/` was given to `go mod vendor` with the network on, where
every download is checked against `go.sum`, and `diff -r` with `vendor/`
found nothing.

**What our code calls directly:** `github.com/tailscale/wf` (the lock),
and from gVisor `pkg/buffer`, `pkg/tcpip`, `pkg/tcpip/adapters/gonet`,
`pkg/tcpip/link/channel`, `pkg/tcpip/network/ipv4`,
`pkg/tcpip/network/ipv6`, `pkg/tcpip/stack`, `pkg/tcpip/transport/tcp`,
`pkg/tcpip/transport/udp` and `pkg/waiter` (the forwarder). Everything
else came with them and is compiled with the program; nothing of ours
calls it.

**Where the bytes of a client are read.** One path takes a packet of a
client into the vendored code:

    channel.Endpoint.InjectInbound
    stack.NIC.DeliverNetworkPacket
    header/parse: IPv4, IPv6, TCP, UDP
    network/ipv4, network/ipv6, network/internal/fragmentation
    transport/tcp (segment.go, forwarder.go), transport/udp (forwarder.go, protocol.go)

ICMP and the raw and packet transports are not in the stack.

**How it was read (2026-12-10).** By a reading agent, with the list of
files above; the M6 maintainer checked its report at the places it named
(`nic.go:904`, `header/parse/parse.go`, `header/ipv4.go:498`,
`header/tcp.go:707`, `header/udp.go:183`, the two places where a
reassembled datagram is bounded, and the limits of the reassembler). R6
and S6 say what that is worth; this is a map for their own reading, and
not a review in its place.

| Read from a packet | Bounded where |
|---|---|
| length of the header of IPv4 | `header.IPv4.IsValid`: at least 20, at most the total length, which is at most the packet |
| total length, both families | the data is cut to it; under the header is refused |
| options of IPv4 and of TCP | each length is checked against the end of the header (`ParseTCPOptions`) |
| extension headers of IPv6 | walked over at most 65,575 bytes |
| offsets and lengths of fragments | `fragmentation.Process` and the reassembler: no overlap, end at most 65,535; 4 MiB for all the reassembly of the stack, and a timeout by datagram |
| where TCP data starts | at least 20 and at most the packet (`TCPValid`) |
| length of UDP | at least 8 and at most what is there (`UDPValid`) |
| a SYN at the forwarder | only a SYN without an ACK; at most 128 connections being made |

No missing bounds check was found on the path: nothing a client sends
was found to reach a slice out of range, or an allocation of the size it
says.

Found by the reading, in our code, and fixed: the stack was told to skip
the checksums of what comes in (`TestAPacketWithAWrongChecksumIsDropped`
fails without the fix).

**Not read:** `transport/tcp/endpoint.go` beyond the first steps of a
segment, the processors of the options of the extension headers of IPv6,
`pkg/buffer/chunk.go`, and all that is not on the path (`pkg/state`,
`pkg/sync`, `pkg/cpuid`, `pkg/log`, ...).
