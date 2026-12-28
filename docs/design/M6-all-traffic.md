# M6, part 2 — All system traffic: design note

> **2026-12-13.** The tunnel between machines was taken out of tuntap with
> M-Fixing, part 6, and with it the hub that forwards for clients. The full
> tunnel, the network lock and the kill switch stay. The note is kept, and
> says what there was before (docs/design/M-Fixing.md, section 7).

- Date: 2026-12-10. Author: the M6 maintainer.
- Status: written with the code. The owner confirmed part 2 on 2026-12-10
  and said to go on without asking.
- What ran on the two Windows machines is in sections 8, 9 and 11.
- Changed on 2026-12-10, after the first runs: the lock (section 5), two
  addresses (section 3) and ping (section 7). Later the same day: every
  change of the rules of the lock is one change of the firewall, a
  transaction, and the kill switch is saved before the lock follows
  (section 5). What ran is at the end of section 9.
- Changed on 2026-12-11: a request of DHCP goes to its servers only
  (section 5); a client is not carried to another machine of the tunnel,
  a ping goes where TCP and UDP go, and the limits of the forwarder count
  what is open (section 7). What the runs of that day on the pair showed
  is at the end of section 9, with how the captures have to be taken
  there.
- Changed the same day, by the decisions of the owner: WSL, Docker and
  virtual machines on a client are not supported yet (accepted in
  writing; section 5); the lists of the hub are asked of both ends of a
  packet it forwards (section 7); the limits of the forwarder are by
  client, a connection of TCP has an idle time, its buffers are smaller
  and its data is not taken in fragments of IP (section 7).
- Changed on 2026-12-12, at the owner's request: the lock stands at three
  places and has twins for the start of Windows, the exception to the hub
  is for one account, and the state of the lock is read from the firewall
  (section 5); the rule of the tunnel goes with its adapter (section 11);
  under a lock that stays the hub is not looked for by name (section 8);
  the forwarder sends to no broadcast address, asks the addresses of the
  hub again, keeps a way to IPv6 that failed by address, and its flows of
  UDP begin with small buffers (section 7). What was shown on the
  machines, and what was not, is in section 11.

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

A route of a family needs an address of that family. In the first version
a client could have `0.0.0.0/0` and `::/0` with one address of IPv4: it
had a route to everything of IPv6 and no address to send such a packet
from. Such a file is now refused, and the error says which address to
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
  nothing can be sent to the peer: found on a machine on 2026-12-10, where
  a hub with `10.10.0.0/24` only took the ping of its client and could not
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
after Tailscale's `wf/firewall.go`. At three places, for IPv4 and for
IPv6 (`place`, `lock_windows.go`): where a connection is authorized (made
by a program of this machine, or received from another), where the
packets of a connection go by, and where Windows forwards a packet of
another machine. 52 rules with a tunnel, 44 without.

| Weight | Permitted                                            |
|--------|------------------------------------------------------|
| 15     | loopback; the interface of the tunnel; the UDP that `tuntap.exe` sends to the address and the port of the hub |
| 12     | DHCP (a request to 255.255.255.255), DHCPv6 (a request to ff02::1:2 or ff05::1:3), the neighbour discovery of IPv6 |
| 0      | nothing else: blocked                               |

A request of DHCP names where it goes, as in Tailscale and WireGuard:
until 2026-12-11 it had no address, and a program that took the port 68
could talk to the port 67 of any host around the tunnel. A lease is then
renewed by broadcast, at T2, and not at T1 by the address of its server.

The blocks are at the three places (2026-12-12). Where the packets go
by, a connection that a program made while the lock was off is cut when
the lock goes on, as one made after it is refused. Where Windows
forwards, there is no permit: a client forwards nothing, so Windows
forwards nothing while the lock is on.

What the rules do not stop is a virtual machine that is bridged: it goes
by the link layer, with its own address on the network, and the lock has
no rule there. So it does not go through the tunnel. WSL, Docker and
virtual machines on a client are not supported yet: the owner accepted
that in writing on 2026-12-11. Before 2026-12-12 the rules were only
where a program of this machine connects and takes a connection, and
Windows forwarded for others.

With the kill switch on, the rules that need no tunnel have a twin that is
in force from the first packet of Windows: the rules that stay are loaded
when the filtering engine starts, and a capture of a restart showed 19
seconds before that. A twin is in force until then. It is never one that
stays (the firewall refuses a rule that is both), and it is made only
under the provider and the sublayer of the kill switch, which stay. With
the tunnel there are 23 twins.

What comes in and is stopped is stopped without a word (2026-12-29).
Windows answers a packet of TCP that a block threw away with a reset, and
the reset goes by none of the three places. The Windows Firewall keeps it
back with a rule where packets are thrown away, which is there only while
its service runs. A restart of Windows 11 with the kill switch on was
captured at its card: from the start of the filtering engine until that
service was ready (1 to 6 seconds) resets went out to who knocked, and
with the Windows Firewall turned off they went out all the time. Nothing
that a program sent was among them. The lock has that rule itself now, for
both families, with a twin for the start of Windows. It leaves loopback
alone, where a program is told at once that a port is closed, and the
tunnel. A rule of this kind neither permits nor blocks: whatever takes the
lock off takes every kind of rule, for one that is left keeps the sublayer
and the lock on.

The exception for the program is the connection to the hub and nothing
else: the application `tuntap.exe`, UDP, to the address of the hub and to
the port it is reached at. The address is a number, because the endpoint
is found before the lock goes on: a name would be looked up by the name
service of the system, which the lock stops. Every change of the rules is
one change of the firewall, a transaction: a server that dies in it leaves
the rules as they were before it.

The exception is for the program as one account runs it (2026-12-12): both
rules that permit it have a condition on the user, the account that the
program has when it puts the lock on. A normal user can start `tuntap.exe`
without elevation and put code into it; the same program under another
account is let through nowhere, not to the hub.

The sublayer has the highest weight there is (65535), as WireGuard's. The
rules are read by provider, with the calls of the firewall itself, and the
twins are read too (`read_windows.go`): the library lists every rule of
the system and does not show a twin under a provider and a layer.
`Locker.State` says what the firewall has, of both modes, and `status`
says it.

The lock has two modes, each with a provider and a sublayer of its own:

| | kill switch off | kill switch on |
|---|---|---|
| session of WFP | dynamic: what it made goes when the process ends | persistent: it stays until it is taken off |
| provider | `55a4ecf6-2869-498b-9a48-38e42c6c214e` | `4bbf8fc4-4585-4cae-985e-200fdb3c9900` |
| sublayer | `5a5a5c22-eb08-4c13-8be5-70f97344f50f` | `cd4dd51d-1923-4686-b965-3b59e5ce3205` |

(`github.com/tailscale/wf` has no call for a transaction: the three
calls of the firewall are made on the handle of its session, see
below.)

- **A change in one mode** makes the rules that are new and takes off
  the ones that were, in one change.
- **A change of mode** (the kill switch turned on or off) makes the new
  set under its own provider in one change. An old set that stays goes
  in the same change; one that goes with its session goes when that
  session ends, after the change.
- **Refused half-way:** the change is not made. Nothing of it is in the
  system, the rules that were on still are, whole and alone, and the
  error says it.
- **What a server before this one left** goes in the change that makes
  the set asked for. The provider and the sublayer are made only where
  they are not.
- **What is on is read, not assumed.** A lock is on only when the firewall
  has a block for every family and way, all four. When a change failed,
  `Enable` and `Disable` read that; when it cannot be read, they say that
  it is not known. The engine keeps that for `status`: "the network lock
  is not off", or "the network lock is off, but taking its rules off went
  wrong". Also when `Enable` fails before it asks anything of the
  firewall: the options are not good, or the firewall cannot be opened.
  What this process has on is not what is on: a set of a server before
  this one can be.
- **A change that failed never ends the session of the set of this
  process**: a dynamic one would take its rules with it. When even the
  abandoning of the change is refused, what it changed stays with the
  session, outside the system, until the next change abandons it. A
  session counts as gone only when this process ended it: one whose rules
  cannot be read is kept, with its rules. The next change is made in it,
  or the teardown ends it; it is never left behind. Gone it is no longer
  the set of this process: its handle is released, what is on is read as
  it is, and the next request works from there. Gone means one of two
  things: this process closed it, or the firewall ended it and said so
  with `FWP_E_SESSION_ABORTED`. The library keeps its handle after that;
  the lock takes the word of the firewall and not the handle.
- **A session that will not end is kept.** After a change of mode is
  committed, the session of the rules of before has to end: a dynamic one
  takes its rules with it. When the firewall refuses to end it, `Enable`
  says both things: the rules asked for are on (a `lock.Behind`), and a
  session of the rules of before would not end. The session is not left
  behind: the next change or the teardown ends it. The kill switch change
  stands then, since the rules agree with config.json. The session is
  closed once, with the handle the lock keeps: the library forgets its
  handle after one try, closed or not, so its close cannot be asked again.
  (To close the same handle twice is not an error from the firewall: it is
  a crash of the process. The live test found that, on 2026-12-10.)
- **At the start of the server**, when config.json says the adapter
  stays down, the lock is off whatever the kill switch says (it keeps
  the lock only while the tunnel should be up): what a server that died
  in a change left is taken off then.

**Why a transaction.** At first a change was made one rule at a time,
ordered by what a server leaves that dies after any one call, and rules
were taken off again when a change was refused. That way could leave a
state that is no whole lock, or be wrong about it: a set half made, a
cleanup that was not retried, a teardown that ended its session before
taking off its rules, one block of four said to be a lock, and a server
killed among the four blocks. The firewall of Windows has a transaction,
in which a change is all or nothing, also for a process that dies in it:
the firewall drops what was not committed when the session ends. Every
change of the rules is in one now, and none of those states can be made.

The library has no call for a transaction and keeps the handle of its
session to itself. `internal/lock` makes the three calls itself
(`FwpmTransactionBegin0`, `FwpmTransactionCommit0`,
`FwpmTransactionAbort0` in `fwpuclnt.dll`), on that handle. The handle
is a field of the library's that it does not give out: it is found by
name with `reflect`, and if the library changes it is an error and not a
guess (`TestTheLibraryKeepsItsHandle`). This is the one place where our
code depends on what a vendored library keeps to itself.

What the tests say (`internal/lock`, on Windows). The stand-in for the
firewall has transactions as the firewall has: what a session changes
is not in the system until it is committed, and is not in the system
when the change is abandoned or when the process dies in it.

- A first set refused at its 1st, 3rd, 4th, 5th, 13th and last rule,
  with the kill switch off and on, is not in the system at all.
- The process dies after each one change of a first set, of each of
  four changes with the tunnel up (the kill switch turned on, turned
  off, a new tunnel under rules that stay, a new tunnel under rules
  that go with the process) and of a teardown. Before any other server
  runs, the firewall has a whole lock or none: never part of one, and
  never two.
- What a server of before this one could leave (the provider, the
  sublayer and 0 to 25 rules, made one by one) is replaced by one
  change, whatever the next server asks for.
- A teardown refused at each of the four blocks is not made: the set is
  whole and on, and the next try takes it off.
- When a change fails and the firewall does not drop what was made so
  far (a broken firewall, made in the stand-in), what `Enable` and
  `Disable` say is what the firewall has, read: on only where all four
  are blocked.

**The file comes first.** `tuntap kill-switch on` or `off` writes
config.json first: a restart goes by it. Then the lock follows. When the
lock cannot, config.json is put back to what it said and nothing is
changed, and the command says "the kill switch is not changed": the file,
the rules and `status` agree. When config.json cannot be put back either,
the file says one thing and the rules are another. `status` says so in
`lock_error` ("config.json says the kill switch is true, but the rules did
not follow ...") until the switch is set again and that is made whole. A
change of the rules that failed is not in the system: the rules are as
they were, and so is config.json. Outside full-tunnel mode the file is
written first too, and nothing is kept of a change that was not written.

**A server that dies while the kill switch is turned on.** config.json
says on already, and the change of the rules was not committed; the rules
that went with the server went with it. Until the server is back, no rule
is on while the file says on: the request got no answer, and the machine
is as without a lock. Windows starts the service again. The next server
finds on and up, and puts the lock on first, staying, without the tunnel,
and then with it
(`TestAfterAServerDiedTurningTheKillSwitchOnTheNextOneLocksFirst`).
Turning the switch off is the other way round: there the file says off,
and a set that stays may be on until the next server, which takes it off.

The tests are in `internal/engine/tunnel_test.go`, each with the tunnel
up: the file cannot be written, and the lock is not asked; the lock says
no, and the file goes back; the file cannot go back, and `status` says
it. And, for what the lock reads when a teardown fails: `status` says
that the lock is still on, or that it is off and rules may be left,
and not what it said before.

## 7. The hub

A forwarder (`internal/forward`) sits above the filter. It reads the
adapter, and gives what is for the hub itself to the adapter through the
filter. Everything else goes to a TCP/IP stack in userspace
(`gvisor.dev/gvisor`, netstack): a connection of a client becomes a
connection of the hub to the internet, made from the hub's address. So a
server on the internet side sees the hub. There is no driver, and no rule
of Windows does the translation.

The playbook names forwarding on the adapter and a translation of
addresses (NAT) for the Windows hub. The owner decided on 2026-12-10 to
keep this relay and to add ping.

- **Only TCP and UDP go to the stack.** It is set to take every packet,
  whoever it is for, and it answered an echo request of ICMPv6 for an
  address of the internet in the name of that address (found on a machine
  on 2026-12-10: `ping 2606:4700:4700::1111` from a client had replies in
  3 ms, from a hub without IPv6). A ping of IPv4 goes by the relay, and
  everything else is dropped (`TestTheStackAnswersInNoNameButItsOwn`).
- The lists of the hub decide for every packet it forwards, as for every
  packet: by where it goes when it goes to the internet, and by where it
  comes from when it comes back. And they are asked of the client too,
  since 2026-12-11: a packet whose client is in the deny list does not go
  on, whichever way, so `deny add` of the address of a client cuts it off
  from the hub and from the internet. Only a deny counts at that end: the
  default and the allow list say what may be reached, and a hub whose
  default is "deny" forwards for its clients as before. What is refused is
  counted in `conns`, once, as denied.
  (`TestADeniedClientIsForwardedNothing`, with the real filter, in
  `internal/forward`, and in `internal/filter`.) Since 2026-12-12 this is
  shown: on a hub `allow list`, `deny list`, `peer list`, `status` and the
  window say of each client whether the hub forwards for it and whether it
  is online (section 11).
- Not sent: loopback, link-local, multicast, broadcast, the addresses
  of the hub itself, and the networks of the tunnel (the routes of the
  hub). Until 2026-12-11 a client reached another client through the hub,
  which dialed it from its own socket, by the adapter: the other client
  took it for the hub. A ping goes where TCP and UDP go.
- Not sent by its name only (2026-12-12): the addresses of the hub outside
  the tunnel and the broadcast addresses of the networks of its adapters
  are asked for every 30 s, and again at most once a second while the
  asking fails. The last answer is not gone by until two minutes after it,
  and then nothing is sent to an address that may be the hub's own or a
  broadcast. A flow of UDP listens on a port of its own, never on the
  client's port, so it cannot hold a port that a service of the hub needs.
  Its two buffers begin at 8 KiB and double when a datagram does not fit,
  to 64 KiB: 200 flows that carry nothing take 4.1 MB, where they took 27
  MB. A way to the IPv6 internet that failed is kept by address (`lose6`):
  one address that is down over IPv6 is not the whole way. With two
  addresses lost at once the way is lost for every client for a minute, as
  before. (`TestAClientSendsToNoBroadcast`,
  `TestAFlowOfUDPTakesNoPortOfTheHub`,
  `TestTheAddressesOfTheHubAreAskedAgainWhenTheAskingFails`,
  `TestAWayToIPv6ThatFailedIsKeptByAddress`,
  `TestTheBuffersOfAFlowOfUDPAreSmallAtFirst`, and two more of the
  datagrams of a flow.)
- **Ping** (`internal/forward/echo.go`). An echo request of IPv4 from a
  client is sent on by the hub from a raw socket of ICMP, in the hub's own
  name and with an id of its own (0x8000 to 0xbfff). The answer is written
  for the client with its own id, from the address it pinged, with the
  checksums its machine checks. The lists are asked of the request when it
  leaves and of the answer when it comes, as of any packet. An answer from
  anywhere but the address that was pinged is not given on. At most 1024
  pings at once, 128 for one client, and one that is idle for 10 seconds
  is forgotten. A ping of IPv6 does not cross a hub: Windows gives no raw
  socket for it. Where the system gives no socket at all, the ping is
  dropped, as before, and the log says it once.
- The internet is dialed when a client's connection is real (its handshake
  is complete), and only to the address the client asked for. A UDP flow
  takes answers from its one destination only.
- **No way to the IPv6 internet** (found on a machine on 2026-12-10). The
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
  Since 2026-12-12 an address in a network of IPv6 that the machine of
  the hub is in itself needs no way to the internet, and goes on: the
  hub reaches it by its own interface. The networks are read from the
  interfaces that are up, with the addresses of the machine, at most
  once in 30 seconds; a network of the tunnel is not one of them, and
  the hub's own address there is not reached by this way, as before
  (`near6`; `TestAHubWithoutAWayToTheIPv6InternetCarriesToItsOwnNetwork`).
  The same holds, since the same day, for a network that the machine has
  a route to that is not the route to everything, behind a router of its
  network: the routes are read from the table of Windows
  (`netcfg.Routes6`), and given to the forwarder by the engine
  (`TestAHubWithoutAWayCarriesToANetworkBehindARouter`). On macOS and
  Linux they are not read yet (M7, M9).
- Limits: 4096 flows, 128 connections being made at once, a dial that ends
  after 20 seconds, a UDP flow that is idle for 2 minutes is dropped. A
  connection of TCP holds its place until it ends (until 2026-12-11 only
  while it was made, and what was refused kept its place). And by client,
  since 2026-12-11, by the decision of the owner: one client makes at most
  16 connections at once, holds 512 places and 128 pings. A SYN beyond is
  not answered, and not refused: the client sends it again when there is
  room. Before, 128 SYNs that were never acknowledged, from one client,
  held every place for the time a handshake may take.
- A connection of TCP that carries no data for 30 minutes is closed on
  both sides (`Options.TCPIdle`). Only data counts: a packet that says
  nothing, as one that asks whether the other is still there, does not
  keep it. Before, a connection of a client that went away never ended,
  and held its place. (`TestAConnectionOfTCPIsClosedWhenItIsIdle`.)
- The buffers of a connection in the stack are 128 KiB and grow to 1 MiB,
  to receive and to send, where the stack's own are 1 MiB and grow to 4.
  (`TestTheBuffersOfAConnectionAreSmall`.)
- Only UDP goes on in fragments of IP (`fragmentOf`). A segment of TCP is
  never one: the stack of the hub says how large it may be. Sent in
  pieces of a few bytes, with holes in what was sent, it cost the hub a
  packet for every piece, and TCP charged it by its bytes of data alone.
  (`TestOnlyUDPCrossesInFragments`.) Nothing of IPv6 went on in fragments
  before, and nothing does: the stack takes UDP only right after the
  header of IPv6.
- Not changed: one dial of IPv6 that fails takes the way to the IPv6
  internet as lost for every client for a minute (above). It is asked of
  the system again then.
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

Ran on 2026-12-10, on the two Windows 10 machines, with the build in
folders of its own and `tuntap run` in place of the service. The client is
a virtual machine; every run that locked it had a task scheduled first
that takes the tunnel down and the lock off three to five minutes later.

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

Four things were changed after these runs, the same day. Before, the lock
could be half on after a refused change, and `up` and `kill-switch` said
nothing; everything of `tuntap.exe` was permitted; a full tunnel of two
families had one address; and a ping did not cross a hub (the owner chose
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

Found on a machine on 2026-12-10, and fixed: the stack answered a ping of
IPv6 in the name of the internet (section 7); a hub could not answer the
address of IPv6 of its client for want of a route (section 3).

Built on 2026-12-12: with the kill switch on, after a crash or a restart
of Windows the lock is on and it stops the name service. A client whose
hub is named in `endpoint` (`hub.example.com:51820`) does not look the
name up then: the hub is the address that the engine kept, and when the
engine kept none, the address that the rules that stay permit
(`Locker.State`). So the tunnel comes back by itself at the start of the
server and after the transport stopped by itself. The address is as good
as the rules: `tuntap down` takes the lock off, and `tuntap up` looks the
name up again. With the kill switch off the name is always looked up, and
when the rules cannot be read, too. Until 2026-12-12 the tunnel did not
come back by itself under a lock that stays.

## 9. The runs of 2026-12-10 and 2026-12-11

On 2026-12-10 where no other date is given, with the program as a service
(`tuntap install`) on every machine.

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

- **The lock.** In the log of the client `up` is now: "the
  network lock is on", "Creating adapter", "the network lock is on" (with
  the tunnel), "the adapter is up". With the tunnel the lock has one
  provider, one sublayer and 25 filters; without it 21; after `down`
  none. Under the lock, by the card: the gateway of the LAN, a route to
  8.8.8.8 added by hand through that gateway, a ping from the address of
  the card, and TCP to the hub's address on the network on 22, 3389, 445
  and 80 all fail ("General failure", or nothing), while in the tunnel
  `ping 8.8.8.8` and `ping fd00::1` are answered.
- **Two families.** `status` says `Address: 10.10.0.2`, `Also:
  fd00::2`, `Routes: 0.0.0.0/0, ::/0`; the adapter has both addresses and
  both routes. In the tunnel `ping 10.10.0.1` and `ping fd00::1` are
  answered in 1 ms, and TCP to the hub over IPv6 answers on 22 and 445.
  `tuntap peer add <key> 10.10.0.2,fd00::2` keeps both addresses; a peer
  address that no route of this machine reaches is refused. Names are
  looked up through the tunnel by 1.1.1.1: `www.google.com` gets its
  address of IPv6 and of IPv4. The internet over IPv6 is not reached
  from this hub: it has no way to it (section 7).
- **The exception of the lock.** A capture of the packet monitor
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
- **Ping and the internet side.** In the full tunnel `ping 8.8.8.8`
  and `ping 1.1.1.1` are answered in 56 to 86 ms, while the gateway of the
  LAN and the hub's address on the network get "General failure": the
  answers cannot come by the card, they come by the relay of the hub. A
  ping of IPv6 to the internet is not answered (now "no route", section
  7). `https://checkip.amazonaws.com` from the client says
  `46.100.50.178`, the public address of the hub. Ten pages, on the hub's
  own line and through the tunnel: the same nine load (Google, Microsoft,
  Cloudflare, Wikipedia, Apple, Bing, GitHub, Amazon, Cloudflare again),
  and the tenth (`http://neverssl.com/`) times out at both.
- **Throughput.** Back to back on the pair at the desk, ten
  seconds a test (iperf 3.22), with the server on the hub: no tunnel (the
  network itself), the program of M5 as it was installed
  (`tuntap-server.exe` and `tuntap-cli.exe`, with the configs the machines
  had before M6), the program of M6 split like that of M5
  (`10.10.0.0/24`, `fd00::/64`), and the program of M6 with all traffic
  and the kill switch on. What the receiver got, in Mbit/s:

  | Test | Direction | No tunnel | M5 | M6, split | M6, all traffic |
  | --- | --- | ---: | ---: | ---: | ---: |
  | TCP, 1 stream | client to hub | 404.50 | 101.72 | 111.51 | 113.66 |
  | TCP, 1 stream | hub to client | 1081.61 | 106.52 | 137.60 | 158.97 |
  | TCP, 4 streams | client to hub | 414.27 | 108.37 | 117.52 | 118.79 |
  | TCP, 4 streams | hub to client | 916.21 | 115.99 | 114.66 | 161.89 |
  | UDP, 100 offered | client to hub | 99.96 (0.32% lost) | 99.92 (0.19%) | 99.86 (0.80%) | 55.11 offered (0.03%) |
  | UDP, 100 offered | hub to client | 99.99 (0.30%) | 99.99 (3.33%) | 99.99 (0.30%) | 100.00 (4.87%) |

  The limit in every tunnel is the client: a virtual machine with two
  processors and 2 GB, whose program of the tunnel used 6 to 12 seconds of
  processor time in 10 (M6), against the 400 to 1080 Mbit/s of the network
  itself. M6 is not slower than M5 on it: 111 against 102 with one stream
  to the hub, 138 against 107 from it. In the full tunnel one test of UDP
  was offered 55 Mbit/s: the sender could not make more with the processor
  it had. The JSON of both ends of the four rounds is kept on the build
  machine, and not in the repository. There is one round of each. Rounds
  before these failed for reasons of the test and not of the program:
  rules that Windows made for iperf3 blocked it on the tunnel network
  (profile "Public"); the config the hub was switched with had no peer;
  and the peer was once given the key of the hub itself, which the program
  refuses.
- **The program.**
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
  - `tuntap kill-switch on` after `tuntap down`: only saved (section 5);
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

**The lock on the hub, as it was changed (2026-12-10).** On the hub
(Windows 10, over SSH), with the changes of the lock made in an order and
the kill switch saved first: the tests of `internal/lock` passed (13). The
opt-in test against the real firewall ran as a task of its own with the
dead man's switch armed, and the dead man's switch did not fire: 25 rules
of ours in both modes after the lock went on twice, none after it went
off, 7.2 s, and no task left. The `engine`, `cli` and `api` tests passed
there too. On the Mac, `go run ./tools/check` and the race suite passed.
**Did not run:** the crash runs of this section again with this program (a
server killed while the kill switch is turned), the external capture with
the tunnel down and the lock active, and the rest of the reading of the
vendored code (section 10).

Then, the same day, with a failed change that takes its rules off before
its session ends, and with a lock that is on only when all four blocks
are: the tests of `internal/lock` passed on the hub (15). The opt-in test
against the real firewall was not run again: the paths it takes did not
change.

Then, the same day, with every change of the rules in a transaction: on
the hub, as a task of its own with the dead man's switch armed (it did not
fire), the whole package of `internal/lock` against the real firewall of
the hub (17, all passed). In `TestTheLockOnThisMachine`:

- A change that was abandoned left nothing: 0 rules, 0 sublayers, 0
  providers of ours.
- A process that died in the change of the lock, before rule 1, 2, 3, 4,
  10 and 25 of a set that stays (the first four are the blocks), left
  nothing each time: 0 rules, 0 sublayers, 0 providers.
- The lock on twice in each mode: 25 rules of ours; off: none. 10.5 s.

Then, the same day, the whole package again on the hub the same way (19,
all passed; 20.0 s):

- A process that died turning the kill switch on while a set that goes
  with the process was on, before rule 1, 2, 3, 4, 10 and 25 of the set
  that stays, left nothing each time: 0 rules, 0 sublayers, 0 providers.
  The change was not committed, and the rest went with the process. That
  is the interval of section 5: config.json would say on, and no rule
  is on until the server is back.
- A change of the set of this process that fails and cannot be
  abandoned: the session stays open and the set stays on; when the fault
  clears, the next request has one whole set. When the session is gone
  with the fault, what is on is read as it is, and the next request
  works from there.
- `Enable` with options that are not good, and with a firewall that
  cannot be opened, while a set of a server before is on: what is on is
  read, or said to be not known.

Then, the same day, the unit tests of `internal/lock` on the hub (18
passed): the session of the set of this process is open and its rules
cannot be read, with the kill switch off and on. The set is kept with its
session; a change after the fault is one whole set, also after a change
that was not abandoned; the teardown ends the session and leaves nothing,
after the fault and also while the rules cannot be read. The opt-in test
against the real firewall was not run again: the change is in a path it
does not take.

Then, the same day, the whole package again on the hub the same way (20,
all passed): the firewall ends the session of the set of this process and
says so, at the first call of a change and in the middle of one, with the
kill switch off and on. The handle is released, what is on is read as it
is (the rules of a set that stays are still there), and the same request
again makes one whole set. The values of the results of the firewall are
those the vendored `golang.org/x/sys/windows` names; `certutil -error` on
the hub gave the same for `FWP_E_TXN_ABORTED`.

Then, the same day, the whole package again on the hub the same way (21,
all passed): the kill switch is turned while the tunnel is up, the change
is committed, and the session of the rules of before will not end, from
off to on and from on to off. `Enable` says both; the same request again
ends the session, and so does the teardown, also when it will still not
end then. The first of these runs crashed in the live test: the lock
closed each session twice (once itself, once through the library) and the
second close of a handle is a crash of the process in the firewall of
Windows. The unit tests cannot see that; the live test can. It closes once
now.

Last, the error of a session of a reading that would not end: it was
dropped, and is said with the rest now. The test of it
(`TestTheSessionOfAReadingIsEndedToo`) and the other unit tests of the
lock ran on the hub on 2026-12-11 (22, all passed). The opt-in test
against the real firewall was not run again for it: the change is in a
path it does not take.

**More runs on the pair, on 2026-12-11.** What they showed:

- The leak test with the lock on, the kill switch on, the tunnel down
  and no process (the server killed): three runs, the last with IPv6
  asked on purpose and a capture without any filter. On the wire: 14
  frames of the client in six minutes, 10 ARP and 4 DHCP; inside, 36,
  with the neighbour discovery of IPv6. The same requests with the lock
  off: 542 frames on the wire.
- A server killed while `kill-switch on` is asked: config.json is written
  within 120 ms, and the change of the rules is committed between 200 ms
  and 800 ms after the command began. That is the interval of the
  paragraph "A server that dies while the kill switch is turned on", with
  numbers. Asked 3 s before the kill: with the kill switch on nothing left
  the client in 62 to 82 s without a tunnel, through the restart of the
  service and a second try at the adapter.
- After a crash the service is back after 60 s (Windows restarts it so
  from the third failure in a day), and the tunnel 2 s later, or 20 s
  later when the first try at the adapter fails because the adapter of
  the server before is still there (9 of 14 restarts). With the kill
  switch off, the lock is off for two seconds between the two tries.
- A restart of Windows with the kill switch on: the rules that stay are
  not on for at least the first 19 seconds. Since 2026-12-12 the twins are
  in force from the first packet; a restart was not captured again with
  them (section 11). It was captured later that day: of the 39 frames that
  the client put on the wire, none was of a kind that no rule permits.
- A packet that the client forwards went around the lock. Locked as after
  a crash with the kill switch on, the client sent 109 echo requests of
  the hub out to the internet in 80 s, and 102 were answered. With the
  tunnel up they go into the tunnel, and are dropped there. The owner
  accepted that in writing on 2026-12-11: WSL, Docker and virtual machines
  on a client are not supported yet (`BUILD.md`, the README). Since
  2026-12-12 the lock has a block where Windows forwards, and the same
  check, made again that day, has 80 echo requests coming in and none
  going out in the 80 s.
- The lists asked of both ends of a packet, and the limits by client with
  the idle time and the small buffers of TCP, were made on the same day,
  by the decision of the owner (section 7). Each of their tests fails
  without its change, on the Mac, and all pass there under the race
  detector. The test programs of the forwarder and the filter, made for
  Windows on the Mac, ran on the hub (Windows 10 19045.6466): 36 tests of
  the forwarder and those of the filter passed, and were taken off it
  after. These changes were not tried live on the pair that day. Section
  11 has what was tried live on 2026-12-12.

**How the captures were taken**, for the next one who runs there. The
client is a virtual machine bridged inside the hub, so there are three
places, and the packet monitor takes one or two of them at a time:

| Place | Component | What is seen | A frame of the client |
| --- | --- | --- | --- |
| The card of the hub | 15 on this hub | what the client puts on the wire; not what it sends to the hub itself | Tx, when the client is the sender |
| The filter of VirtualBox that bridges it | 35 | what the client sends to the hub itself | Rx |
| The card of the client, started by the task | `nics` | everything the client sends, also what the firewall then stops | Tx |

At the card of the hub, Tx is also what the hub sends down to the
client. So a frame is the client's only when the client is the sender:
its address as the source, its address in an ARP, or a request of DHCP.
A load on the client is needed: with an idle client the captures of the
crash test showed nothing, whatever the lock did. The waiter of a run
that locks the client needs many tries: SSH to a locked client fails,
and the tries go fast while it is open. The clock of the machines is
UTC + 3:30; the log of the service is in UTC.

**Did not run on 2026-12-10, and ran on 2026-12-11** (above): a crash of
the whole program in a change of the kill switch (the process that dies in
the runs of 2026-12-10 is the test of the lock), and the external capture
with the tunnel down and the lock active. The parts of gVisor on the path
that section 10 names as not read were read on 2026-12-11.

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

**How it was read (2026-12-10).** The files above were read, and the M6
maintainer read these places again (`nic.go:904`, `header/parse/parse.go`,
`header/ipv4.go:498`, `header/tcp.go:707`, `header/udp.go:183`, the two
places where a reassembled datagram is bounded, and the limits of the
reassembler). This is a map of the path, and not a reading of the whole of
the vendored code.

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

**Not read on 2026-12-10:** `transport/tcp/endpoint.go` beyond the first
steps of a segment, the processors of the options of the extension headers
of IPv6, `pkg/buffer/chunk.go`, and all that is not on the path
(`pkg/state`, `pkg/sync`, `pkg/cpuid`, `pkg/log`, ...).

## 11. What changed on 2026-12-12

The owner asked for everything that was open to be done. What changed in
the lock is in section 5, in the forwarder in section 7, and in the look
for the hub in section 8. The rest is here.

**The rule of the tunnel goes with its adapter.** The rule `tuntap tunnel`
of Windows Firewall is made when the adapter comes up, and it goes when
the adapter goes: at `tuntap down`, when the service stops, and at a start
of the server that finds the tunnel down. So no rule is left for an
adapter that is not there, and the next `up` makes it anew. A rule with
the name of ours that was there (one made by hand for every adapter, which
the reader before refused: its value for the adapters is empty; or two
with one name, where the firewall gives only the last one added) is taken
away before ours is made, and the firewall is asked each time whether one
is still there: its `Remove` says nothing for a name that is not there.
`uninstall` takes the rules of the firewall and those of the network lock
off before anything else goes, each although the other cannot, and
although the adapter cannot be taken away. An `install` that fails takes
the rule of the tunnel off again, unless a server of tuntap runs on the
machine.

**A full tunnel with no hub.** A client in full tunnel whose config has
no peer has no hub to be made to. `up` says so at once, and it is not
tried again. Before, it looked for the hub for five minutes and held the
one lock of operations meanwhile, so that `peer add` got no answer.

**What was shown on the two machines:** the live test of the lock; the
leak test with the program (13 frames left the locked client in six and a
half minutes, 9 of ARP and 4 of DHCP); what goes through the hub. **What
was not shown then:** a restart with the twins, a packet that the client
forwards under the new block, `TestInstallAndUninstall` on Windows, and
the hub by name under a lock that stays.

**Later the same day.** What was not shown was run on the pair, one check
at a time. `TestInstallAndUninstall` ran on the client. Its step for an
install that fails with no server running was made while the service ran,
so the test was wrong and not the program: it makes both cases with the
real service now, running and stopped. Plain HTTP goes through the hub:
seven pairs of a page and an address, asked from the client through the
tunnel and from the hub by its own line, gave the same at both, four of
them 200 with the same bytes (three sites) and three no answer.
`neverssl.com` does not answer on the hub's line either. The hub by name
is shown after a crash: with the hub given by a name of the internet and
the kill switch on, the server was killed twice, and Windows started it
again; the name was not to be had (asked: not found), and the tunnel was
up again 9 seconds after the kill, by the address in the rules. What the
server does when the rules of its lock are gone was to be shown by a
restart of the engine of the firewall. It cannot be restarted on the
client: Windows gives no right to stop it, and ending its process stopped
Windows (0xEF). The rules of the lock were taken off by another process
instead, twice, with the kill switch off: the server said "the firewall
has the network lock off while it should be on: putting it on again", and
the firewall had all 52 again at the next reading, about 2 seconds later.
The twins: a restart of the client with the kill switch on and the twins
was captured at the card of the hub. From the start of Windows to the lock
of the server (40 s) the client put 38 frames on the wire: neighbour
discovery, ARP, one request of DHCP and one of DHCPv6. No mDNS, no LLMNR,
no reset of TCP and no report of multicast listeners left it, and the SYNs
of the Mac got no answer. The client had no address of IPv4 until 1.4 s
before the engine of the firewall started, so it is IPv6 that shows the
twins in force in this capture. The lists asked of the client were tried
live: `tuntap deny add 10.10.0.2` on the hub stopped the client's pings of
the hub, its name service and its pages at once, with the verdict `deny`
in `conns`, and `deny remove` gave them back. Two limits of the forwarder
were tried live, to a listener on the Mac through the hub: of 600
connections that the client asked at once the first 502 were made and the
other 98 refused, and the client could open nothing more until they were
closed; and a connection that carried no data was closed by the hub after
1800 seconds. The block where Windows forwards was tried with the same
packets as on 2026-12-11: with no lock the client forwarded the hub's echo
requests (41 in, 41 out), and locked as after a crash it took 80 in and
let none out; none of the hub's 80 pings was answered, where 102 of 110
were on 2026-12-11. Still not shown after these checks: the internet over
IPv6 through a hub that has it (the hub at the desk has IPv6 switched off
on its card), WSL or a virtual machine on a client (not supported), and
the engine of the firewall itself restarted. Both machines were put back
as they were.

**IPv6 at the hub, switched on (the same day).** The card of the hub has
IPv6 again, in its own network only: a unique-local range and no default
route. So the hub has no way to the IPv6 internet, says so in its log,
and answers every packet of IPv6 of its client "no route to
destination": a page asked with no family came over IPv4 in 0.6 s, and a
program that asked over IPv6 alone waited out its time. The answer is
given for every address of IPv6, also for one of the hub's own network
that the hub itself reaches: section 7 says "for the internet", and the
program asks only whether the internet is reached (`noWay6`). It is left
so, for the owner to decide. The internet over IPv6 through a hub that
has it is still to be shown.

**A hub carries IPv6 to its own network (the same day).** The owner
decided that it should. The program asks one thing more before it
answers "no route": whether the address is in a network that the
machine of the hub is in itself (section 7). Tried on the pair, with the
hub still without a way to the IPv6 internet: through the hub the client
reached a listener on the Mac, the name service of the router and the
page of the router over IPv6, where each failed before; the internet
over IPv6 is answered "no route" as before, and a page asked with no
family comes over IPv4 in 0.6 s. A ping of IPv6 does not cross a hub. A
network that the hub reaches through a router without being in it, and
without a default route, is not covered. (It is, since later the same
day: below.)

**Two decisions of the owner (the same day).** The block where Windows
forwards is kept: while the lock is on, a client forwards nothing for
others, where the owner's acceptance of 2026-12-11 had said that this
would not be stopped. And the rule of the tunnel goes with its adapter.
Both were made by the maintainer on 2026-12-12 and left for the owner to
say; they are the owner's decisions now, and nothing of the program
changes for them. WSL, Docker and virtual machines on a client are still
not supported.

**What a hub does not send on is not in its table (the same day).** The
forwarder asked the lists about every packet of a client for the
internet, and then dropped what it does not send on. `conns` of the hub
showed the pings of IPv6 of a client as allowed, and they went nowhere.
The forwarder looks first now: only TCP, UDP and an echo request of IPv4
are asked of the lists (section 7), and the rest is in no entry.

**A hub carries IPv6 to a network behind a router (the same day).** The
forwarder takes as near also the networks that the machine has a route
to, other than the route to everything (section 7). Tried on the pair
with a route on the hub, by its router, to a network where nothing
answers: without the route the client was answered "no route"; with it
the connection of the client was made and the hub dialed, for the 20
seconds of a dial. That a packet comes to a machine behind a router is
not shown: the pair has none. In the same run the table of the hub had
no entry of ICMPv6 for the pings of IPv6 of the client.

**On a hub the lists show both things they say (the same day).** Since
2026-12-11 the lists of a hub say what its clients may reach and which
clients may use it, and nothing showed the second. Now the status has,
for every peer, `online` (a handshake in the last 3 minutes) and, on a
hub, `use`: for each address of the client, whether the hub forwards for
it and by which deny rule not, and whether it may reach the hub itself
and what decides. `filter.Rules.Why` and `DeniedBy` work it out from the
lists that the filter has, and a test holds them to what a packet gets.
On a hub `allow list` and `deny list` print the rules and under them
both things, with a table of the clients; `-json` is the rules alone, as
before. `peer list`, `status` and the Lists and Peers tabs of the window
show it too. Tried on the pair: online, denied by one address and by
both, let again, and offline 3 minutes after the last handshake.
