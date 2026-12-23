# M-Fixing: the adapter ends in a program, and CX decides: design note

- Date: 2026-12-13. Author: the maintainer.
- Status: written before the code, as the playbook asks. What ran since
  is in section 12.
- 2026-12-13, before part 1: sections 1, 2, 8, 9, 12 and 13 were read
  against the code by one who did not write the note, and before part 2
  section 3. What that changed is in section 14, and only that was
  changed. Sections 4 to 7 were not read against the code: they are for
  the parts after.
- 2026-12-13, part 6, before parts 3 to 5: the tunnel between machines is
  taken out (section 7). Sections 7 and 8 were read against the code
  before it was coded; section 14 says what that changed and what the
  runs said (12.3). Where the note says "today", it is the day it was
  written, with the tunnel.
- It follows the playbook, "M-Fixing". What the boss wrote, how it is
  read (F1 to F5), the six parts and the "done when" list are there, and
  are not said again here. This note says how each part is made.
- Four questions are open with the boss (section 11). The note is
  written on the reading of the playbook: a CX program is asked once for
  a connection, and it gets the connection and not the packet.
- Windows only, as everything until M7.

## 1. The way of a packet

Before M-Fixing:

    programs -> routes -> adapter <-> lists <-> WireGuard or SSH <-> another machine

A hub has one thing more, between the lists and the transport: a network
stack in the program (`internal/forward`). It takes what a client sends
to the internet, and sends it on by sockets of the hub.

After M-Fixing:

    programs -> routes -> adapter <-> lists <-> stack -> a socket of tuntap -> network card
                                                  |
                                                  +--> a CX program that processes the connection

The adapter and the lists are as they are. The stack is the one of the
hub, now on the machine itself. A connection that a program of the
machine makes through the adapter ends in the stack: the stack answers
in the name of the address that the program called, as it does on a hub
today. For each connection tuntap decides (section 4), and gives it its
other end.

So tuntap passes no packet on. It ends a connection and makes another.
What crosses is what crosses a hub today: TCP, UDP and a ping of IPv4.
A ping of IPv6 and every other protocol do not cross. Question 4 of
section 11 is about this.

## 2. Part 1: the adapter ends in the program

### 2.1 Until part 6: `"transport": "none"` (as it was between parts 1 and 6)

Changed on 2026-12-13, with part 6: the field is gone, and there is one
way only (section 7). What follows says what held from part 1 to part 6,
and what the engine kept: the stack behind the adapter in the place of a
transport, no key, and no port.

`config.json` had `"transport"`, with `wireguard` or `ssh`. It got a
third value, `none`: nothing is behind the adapter but the program. A
new installation has it. A file that says `wireguard` or `ssh` runs as
before until part 6, so that every part leaves a program that works and
tests that pass. With part 6 the field goes, and there is one way only.

With `none` no key is read and no port is opened. The role, the port
and the peers of the file are not used. `key`, `peer`, `cx remote`,
`cx open` and `cx close` answer that there is no tunnel between
machines.

The step to version 10: a file of version 9 or older that names no
`transport` is read as `wireguard`, as it was. It has to be said: a field
that is missing gets the value of a new installation, and that is `none`
from now on. The files of the two machines of the test pair are of that
kind (version 8, no `transport`).

`role` is not asked of anything with `none`: a default route in `routes`
is allowed whatever it says (a hub may not have one today), and the rule
of a hub's port in the firewall of Windows is not made.

For the engine this is what the transport was: the thing behind the
adapter that it starts at "up" and closes at "down", that it watches, and
that closes the adapter when the adapter can be read no more. So nothing
changes for `wireguard` and `ssh`.

### 2.2 The stack behind the adapter

`internal/forward` is a device between the lists and the transport
today: the transport writes to it what came from the clients, and reads
  from it what goes to them. It is made of two things, and they are taken
  apart. They stay in one type, with a word that says which way is used
  (the tests of the hub are kept as they are):

- The stack with its connections: how a connection of TCP is taken and
  joined, the flows of UDP, the relay of the pings, the limits. This
  stays as it is.
- What joins the stack to the packets. A second one is written for
  `none`: it reads the adapter through the lists, which is what the
  machine sends, and gives each packet to the stack; and it writes what
  the stack sends to the adapter, through the lists. One goroutine for
  each way. The engine starts them at "up" and ends them at "down"
  (rule C3).

  So the lists are asked once for each packet, there, as for a packet of
  a program of the machine: by where it goes when it goes out, and by
  where it comes from when it comes back. They are not asked again where
  the forwarder of a hub asks them (`Forwarded`), which would count each
  packet twice in `conns`.

What changes in the stack:

- The limits by client go. A hub had them so that no client takes what
  is for the others; here there is one source, the machine. The limits
  for all stay: 128 connections being made at once, 4096 open, 1024
  pings. With the limits by client, 16 and 512 and 128 pings, a machine
  with a browser would stand still.
- The checks of a hub stay where they make sense: nothing is sent on
  into the network of the adapter (but see section 5.3), nothing to a
  broadcast, and what is for the IPv6 internet is answered "no route"
  when the machine has no way there.
- The network of the adapter is not all of `routes`, as the networks of
  the tunnel are on a hub. Under capture the route to everything is one
  of `routes`, and then nothing would go on. With `none` the network of
  the adapter is what `routes` has next to the route to everything
  (`10.10.0.0/24`). One of those routes has the address of the machine,
  and one has its second address when it has one: a file that has none
  is refused, and the error says what to write. A DNS server of the file
  is not in the network of the adapter: nothing answers it there, and
  such a file is refused too.

The end of the stack ("down", the stop of the service). Every goroutine
of the stack is one that its Close waits for: the one that asks about a
connection of TCP, a flow of UDP or a ping is counted before it can run.
And Close waits for nobody outside, so that "down" takes no longer than
the stack itself:

- Nothing new begins once Close was asked. A connection, a flow or a
  ping that still comes is turned away.
- A question that waits for its answer ends with the stack. The engine
  takes it back from the program, notes nothing, and does not wait out
  the time limit.
- A handshake that the program does not answer is ended. The stack of
  gVisor would send its SYN-ACK again for about two minutes, and its own
  end does not see a handshake that begins at that moment. So the
  handshakes are counted, and Close ends their sockets until none is
  left, before it ends the stack.
- The reader of a flow of UDP ends with the flow, whether or not anybody
  takes what it has read.

### 2.3 The sockets of tuntap leave by the card

With the routes to everything in the adapter, a socket of tuntap that
connects to the internet would be sent into the adapter again, and come
back to the stack. Today that cannot happen: the stack is on the hub,
and the routes to everything are on the client.

Every socket that the stack opens to send something on is bound to the
interface of the way out, before it connects: on Windows with
`IP_UNICAST_IF` for IPv4 (the index of the interface, in the byte order
of the network) and `IPV6_UNICAST_IF` for IPv6. These are three sockets:
the one that dials for a connection of TCP, the one of a flow of UDP,
and the raw one of the pings. The stack takes all three from its
options already (`Dial`, `ListenPacket`, `ListenEcho`); the engine gives
it ones that bind. The binding is code of a platform package (rule C1),
in `internal/netcfg`, which reads the table of routes already.

A fourth use of a socket is not one of the three: the stack asks whether
the machine has a way to the IPv6 internet (`Way6`) by connecting a
socket of UDP to an address of it, which looks for a route and sends
nothing. Under capture that route is the adapter's, and it would say
yes. With `none` the table of routes is asked instead, with the routes
of the adapter passed over as for the rest.

`IPV6_UNICAST_IF` takes the index in the byte order of the machine, and
`IP_UNICAST_IF` in that of the network. The index is not the identifier
of the interface that the table of routes keeps today (the LUID of
Windows): the row of a route has both.

Which interface: the one of the route that carries the destination when
the routes of the adapter are passed over. `internal/netcfg` has that
choice (`wayOutside`), made today for the address of a hub. It is asked
for each connection, of a copy of the table that is read again when
Windows says that a route or an address changed: a machine that goes
from Wi-Fi to a cable is followed. (The vendored winipcfg has the three
callbacks: a route, an address, an interface. A callback only says that
the copy is old.)

The socket of the pings is one for all of them (`echo.go` opens it at
the first ping), so it is bound to the card of the default route when it
is opened: a machine with two cards does not ping by the other one until
"down" and "up". TCP and UDP are asked for each connection.

A socket to the loopback is not bound (section 5.1).

This is the first thing to show on a machine (section 12). On macOS it
is `IP_BOUND_IF`, on Linux `SO_BINDTODEVICE` or a mark, and on Android
`VpnService.protect`: M7, M9 and M8.

### 2.4 Capture

Capture is what `config.json` calls full-tunnel mode today: the routes
to everything are in `routes` (`0.0.0.0/0`, and `::/0` when the adapter
has an address of IPv6), next to the network of the adapter (section
2.2). The rest is as in M6: the metric of the adapter, the DNS servers
on it, the network lock, the kill switch. A name is looked up as before:
the query goes to a DNS server of the adapter, comes to the stack as a
flow of UDP, and tuntap sends it on.

Nothing is kept outside the capture by a route of one address, as the
hub is today: tuntap itself leaves by the card because its sockets are
bound to it (section 2.3).

- A command, `tuntap capture [on|off]`, writes the routes and applies
  them. Today they are changed in the file, with an editor.
- A new installation has capture off. Its lists have the default
  "deny" and no rule: with capture on, nothing would leave the machine.
  The adapter is up with its own network alone (`10.10.0.0/24`): the
  machine is `10.10.0.2`, and tuntap answers at `10.10.0.1` (section
  5.3).
- The local network. What a machine sends to a network that it is in
  itself goes by the card: the route of that network is longer than the
  route to everything. Under the lock of M6 it is stopped. For capture
  each such network gets a route into the adapter, with a smaller
  metric than the one of the card. Whether Windows follows it is to be
  shown (section 12). If it does not, the local network stays outside
  the capture, stopped by the lock, and the README says so.

When a change fails (2026-12-15). "capture on" and "capture off" change
the adapter that is up, and Windows can refuse a step of it. Then:

- The adapter gets back what it had: the address, the routes, the DNS
  servers and the metric of before, and `config.json` the routes of
  before. This way back has a time of its own, of 20 seconds. It does not
  end with the request, for a request that ended is one of the reasons
  why a change fails.
- A family that has an address on the adapter and no route is emptied of
  routes. Else the route to everything of IPv6 could stay behind on an
  adapter that is to have none.
- After a "capture on" that failed, the lock goes off again, when it was
  off before. After a "capture off" that failed, the capture is on as
  before, with the lock, and the routes of the local networks are watched
  again, also when the file could not be put back.
- When the way back fails too, a part of the capture may be on the
  adapter. Then the lock stays on, whatever it was before: a machine that
  sends nothing is better than one that sends around the adapter. The
  error says so, and what to do: "capture off" tries it again, and "down"
  takes the adapter and the lock away.
- When the routes go off and the lock does not follow, that is an error
  of "capture off", and `status` says what the firewall has.

The routes of the local networks. A route that was made is looked for on
the adapter at every change of the network of the machine, and made again
when something else took it away. A look that fails says nothing about the
route: it stays tuntap's. What cannot be made, looked for or taken off is
a warning of `status` and a line of the log. A route that could not be
taken off goes to the next watcher (at the next "capture on", or after a
"capture off" that failed), which takes it off, or keeps it when it is
wanted; with the adapter it is gone.

### 2.5 The lock

The lock permits the program for one way today: to the address and the
port of its hub. With `none` there is no hub. The permit then names the
program (its file) and its account, as the one for the hub does, and no
address: TCP, UDP and the ping of IPv4, on every interface but the
adapter. With the kill switch on and tuntap dead, nothing leaves, as in
M6: the permit is for a process that is not there.

The permit has no twin for the start of Windows. A twin stands where the
packets go by, and there a rule names no program: a twin of this permit,
which has no address, would let the packets of any program through until
the filtering engine started. The ping is an echo request on its way out
and an echo reply on its way back, and of IPv4 alone: Windows gives no
raw socket of ICMP for IPv6.

## 3. Part 2: a rule with a protocol and a port

A rule of the lists is an address or a network today. It may now be
followed by a protocol, and by a port:

    tuntap allow add 10.0.0.0/8
    tuntap allow add 10.0.0.0/8 tcp
    tuntap allow add 10.0.0.0/8 tcp 443
    tuntap deny add 0.0.0.0/0 udp 6881-6999

- The protocol is `tcp`, `udp` or `icmp`. A port is given only with
  `tcp` and `udp`: one port, or the first and the last of a row.
- A rule without a protocol is for every protocol and every port: it is
  the rule of today.
- The port is the one of the other end, as the address is: where a
  connection of the machine goes to.
- "Every address" is `0.0.0.0/0` for IPv4 and `::/0` for IPv6, which
  the lists take today. A rule for both families is two rules.
- Deny wins, as before: a connection that one rule of the deny list
  names is blocked, whatever the allow list says.
- In `config.json` a rule is its text, so a file of today is read as it
  is.
- A later fragment of a packet has no port, and a rule with a port does
  not name it. Nothing passes by that: a fragment goes nowhere but into
  a flow of UDP that the stack took, and TCP is not taken in fragments.

## 4. Part 3: a CX program decides

### 4.1 Where the decision is made

Once for a connection, where the stack takes it: for TCP before the
handshake is answered, for UDP at the first datagram of a flow, for a
ping at its first request.

With `none` the filter keeps two things for every packet, in both
directions: what cannot be parsed is dropped, and what the deny list
names is dropped. So a new rule of the deny list cuts a connection that
is open, at once. The allow list and the default are not asked for
every packet any more: they are asked once, with the connection. A
packet that belongs to no connection that the stack took goes nowhere.

The deny list is asked of every packet, in both directions, where it was
asked before: in the read and in the write of the filter. The allow list
and the default are asked once, where the stack takes the connection, by
the function that the engine gives the stack (section 9): there the
order of 4.2 is done. What no rule of the deny list names reaches the
stack, because with a stack behind the adapter the filter drops a packet
only when it cannot be parsed or when the deny list names it; the stack
asks about it.

When the lists change, every open connection is asked of them again. One
that the deny list names now is closed. One that the allow list had
accepted, and that no rule names any more, is closed too. One that a
program accepted stays, unless the deny list names it; the same holds
for one that the default accepted. The connections are not kept by the
stack: the engine keeps them, with what was answered and by whom, and
with the closing of the connection that the question carries. After the
new rules are in the filter, the engine walks that table and closes what
is to be closed. The stack says when a connection ended, and the engine
takes it out of the table.

A connection is known by the number of its question. One counter gives
the numbers of TCP, of UDP and of the pings, and the question and the end
of a connection have the same one. The end is said once for every
question, and after its answer, also for a connection that was closed
while it was asked about: else the engine would keep it until "down".

The lists can change at the moment of a decision, when the connection is
not in the table of the engine yet. So the lists are asked once more when
it is there: a rule of the deny list that came, or the rule of the allow
list that accepted it and went, closes it. And the lists are with the
engine before the stack takes its first packet.

### 4.2 The order

1. The deny list names the connection: it is blocked. Nobody is asked.
2. The allow list names it: it is accepted. Nobody is asked.
3. An instance that decides is running: it is asked, and what it
   answers in time is done.
4. In every other case the connection gets the default of the lists,
   which is "deny" as shipped: no instance decides, no answer came in
   time, the questions of the program are full, or the answer was one
   that the instance may not give.

The lists of the administrator stand over a program, and the allow list
is the way that does not go through CX. An administrator who wants a
program to be asked about everything leaves the allow list empty.

### 4.3 Who is asked

The instance that has the word `decide` in its `control`. An
administrator gives it, as every word of control. One such instance
runs at a time: the start of a second one is refused while the first
runs. Three words more say what else it may do: `forward`, `process`
(sections 5.1 and 5.2) and `ports` (section 5.3).

### 4.4 The lines

The question is a line on the input of the program:

    ask <number> <direction> <protocol> <source> <source port> <destination> <destination port>
    ask 17 out tcp 10.10.0.2 50123 93.184.216.34 443

The fields after the number are those of the event of a connection, in
the same order. The direction is always `out` in M-Fixing. The protocol
is `tcp`, `udp` or `icmp`, and a port is 0 for a ping. A question never
begins with `event`, `ok`, `refused` or `error`.

The answer is a line on its output:

    @tuntap answer 17 accept
    @tuntap answer 17 block
    @tuntap answer 17 forward 192.0.2.7 8443
    @tuntap answer 17 process 7007

- An answer does not go through the queue of the commands, which takes
  ten a second: a browser makes more connections than that. The manager
  takes a line that begins with `@tuntap answer ` out of the output and
  gives it to who waits for that number.
- Only an answer for a number that waits is taken, and once. So the
  answers of a program are bounded by the questions it was asked.
- An answer that is taken gets no line. One that is not taken is
  answered with `error answer <number> <why>` or
  `refused answer <number> <why>`: no question of that number waits,
  the instance has not the word, or the place is one that is refused.
  An answer for a number that no question waits for is counted, and the
  count is said in the log of the server at most once a second; the
  program gets its error line at most once a second, so that answers for
  numbers it was never asked fill neither its queue nor the log.
- The questions have a queue of their own to the input, of 64 lines.
  The answers to commands go first, then the questions, then the
  events. When the queue is full, a new connection gets the default at
  once.

### 4.5 The wait

- TCP: the stack calls its handler in a goroutine of its own for each
  new connection, and that one waits. The first packet is not answered
  meanwhile. The system of the machine sends it again, and the stack
  passes over the repeats of a connection that is being made. At most
  128 wait: the limit of connections being made.
- UDP: the handler runs where the stack takes packets in, and must not
  wait there. The first datagram is in the request of the forwarder of
  UDP; `CreateEndpoint` puts it in the receive queue of the endpoint of
  the flow, and the datagrams that come while the question waits land in
  the same queue. The flow keeps at most 8 of them itself; what comes
  beyond is dropped; the queue of the endpoint, of 32 KiB, holds what
  waits behind them. At most 64 flows wait.
- A ping: the first request is kept. The question is asked from a
  goroutine of the relay, so that the read of the adapter does not wait.
  At most 16 wait.
- The time limit is `cx.ask_ms` in `config.json`: 2000 when it is not
  given, and from 100 to 10000. After it the connection gets the
  default. The log of the server says at most once a second how many
  questions were not answered in time. The engine takes the question
  back from the manager then: an answer that comes later is one for a
  number that nobody waits for (4.4), and a program that never answers
  leaves nothing behind. The program is asked from the moment that its
  process is started: what comes before it reads waits for the limit too.
- A flow of UDP that is closed sends nothing more from that moment on,
  also not what it had kept: the close and the sending of a datagram are
  one step each. A read, a write or a close of a flow that fails by
  itself is a line of the log, with the two ends of the flow. The end of
  a flow that was closed is none.

So a program that is slow, stuck or dead holds a connection for the time
limit, and no memory beyond these counts.

### 4.6 What an answer does

- `accept`: what a hub does today. tuntap dials where the connection
  was going, from a socket bound to the card, and joins the two.
- `block`: a connection of TCP is reset, so that the program of the
  machine reads "refused" at once and does not wait. A flow of UDP and
  a ping are dropped without an answer.
- `forward` and `process`: section 5.

An answer is for that connection alone. A program that does not want to
be asked again about an address changes the lists, when it has the word
`lists`.

`conns` shows one entry for a connection: what was decided, and by whom
(the allow list, the deny list, the default, or the name of the
instance), and for `forward` and `process` where it went. The stack says
what was decided where it takes the connection, and the filter keeps one
entry for the connection and counts the packets of both directions into
it. A ping has one entry too, and its requests and its answers are
counted into it; it reads `echo request` from the decision on, for what
is decided of is always one. The entry is there from the decision on: the
first packet of the connection crossed before it, and is not counted. The
entry stays as the entry of every connection of the table does: it goes
when nothing was seen of the connection for the timeout of the table. So
a connection that was blocked is in the table for a while, and `conns`
says who closed it, and the kind `conns` of the events says `close` when
its entry went, as it said it before part 3.

A new connection that a rule of the deny list names has an entry too. The
filter drops its packets (4.1), and the stack does not see them, so the
filter makes the entry itself: `deny`, by the deny list, on the way out.

- It is one entry for the connection. Every packet that was dropped is
  counted in it, the first one too, and the SYNs that Windows sends again
  because nobody answers are the same entry.
- Nothing of it goes on, and no program is asked of it (4.2).
- The deny list is named in an entry also when the lists changed and
  closed a connection that was open. That stays the one entry: a packet
  that the filter drops after the rule came and before the engine closed
  the connection is counted into it, and the engine writes its own after
  that.

No entry has: a packet that the stack does not send on, as one to a
multicast group or a broadcast, a ping of IPv6 and every protocol but
TCP, UDP and the ping of IPv4, also when a rule of the deny list names
it; a packet that comes back from an address that the deny list names; a
later fragment, which has no port; and a packet that belongs to no
connection that the stack took.

**Many denied connections at once.** The table holds 4096 entries, and an
entry goes ten minutes after the last packet of it. When the table is
full, the entry that was not seen for the longest makes room, whoever
decided of it. So a program that tries connection after connection that
the deny list names, each from a port of its own, fills the table, and
pushes the entries out that are silent for longer than its last 4096
tries took. It was so already for the connections that the default or a
program blocks. A connection with traffic keeps its entry. An open one
that is silent can lose it. It stays open, the engine knows it as before,
and closes it when the lists say so; but `conns` does not show it, and its
packets are counted nowhere, until something is decided of it again. A
row of pings to one address is one entry, for a ping has no port.

**What a program with the events `conns` reads.** For a connection that
the deny list drops, once, up to a second after its first packet:

    event conn open deny out tcp 10.10.0.2 50000 203.0.113.5 80

and the same with `close` when the entry goes, ten minutes after the last
packet, or sooner when the table is full. The packets that follow the
first one are no events. For a connection that was open and that a rule
closes, two lines in one look: `close` with the word of the one who had
decided (`allow`, `default`, or the name of the instance), and `open` with `deny`,
for the word of the verdict is a part of the line. An open connection that
lost its entry in a full table reads `close` too. Who tries many denied
connections makes many lines: a program that reads too slowly loses some,
and reads how many (`event lost <n>`).

### 4.7 The connections of the program that decides

A CX process is a program of the machine. With capture on, a connection
that it makes comes to the stack as every other, and the program would
be asked about it while it waits in its own connect: nothing answers,
and the connection gets the default. The places that such a program
connects to belong on the allow list. The example says so.

## 5. Part 4: a CX program handles connections

### 5.1 `process <own port>`

The connection is joined to the port `<own port>` of the loopback
(`127.0.0.1`), TCP to TCP and UDP to UDP. The CX program listens there,
with the library `net` of CX, which its instance needs in `enable`. The
program is the end of the connection.

- tuntap looks whose port it is. Windows names the process of a
  listener, and it must be a process of the job of that instance. A
  port of another program is refused: without the check, a CX program
  could send a connection of the machine to any service of the machine,
  in the name of the service of tuntap.
- When it looks. Windows is asked each time: when the program answers
  `process` or opens a port (5.3), and when a connection comes to an open
  port; for each new flow of UDP, before its
  socket is made, and after that before the first datagram is sent; and
  for each connection of TCP, before the connect and after it. For the
  datagrams of a flow that is made, in both ways, a "yes" of Windows is
  good for at most 100 ms, counted from before Windows was asked. It is
  remembered for a process, a protocol and a port, so all flows to one
  port ask Windows once in that time, and two that ask at the same moment
  make one question. The clock of Windows goes in steps of up to 16 ms, so
  the "yes" is taken for 84 ms by that clock. A "no" and an error are
  never remembered, and end the flow at once. What is remembered goes with
  the process, and with the close of the port. What this leaves open is in
  section 13, "The residual race of UDP".
- A flow of UDP that the program answered with `process` ends when that
  process ends, is stopped or is started again. It is known by the
  process, which has a number of its own, and not by the name of the
  instance: the flows of the next process of the same instance go on. The
  engine does it, for it knows which flow was given to which process. A
  flow that is being made at that moment is with the engine first, and the
  port is looked at after that: a process that has ended has no port. A
  connection of TCP ends with the socket of the program.
- Which connection a program has. It accepts a connection that comes
  from tuntap, and nothing in it says which question it belongs to.
  When tuntap has connected, it says so on the input of the program:
  `process <number> <port>`, with the port that its own socket comes
  from. A program that must know finds the connection by that port, if
  the library of CX gives the port of the other end. That is to be
  looked at with the first example. A program that answers every
  connection alike needs none of it.

### 5.2 `forward <address> <port>`

tuntap dials that address and port in place of the one that the
connection was going to, from a socket bound to the card, or from one
that is not bound when the address is of the loopback. The protocol
stays. Refused are: an address in the network of the adapter (the
connection would come back to the stack), an address that the deny list
names, and the port 0.

### 5.3 Ports

    @tuntap port open tcp 8080 7007
    @tuntap port close tcp 8080
    @tuntap port list

- An open port answers at the address of tuntap: the first address of
  the network of the adapter, `10.10.0.1` on a new installation, and the
  first one of IPv6 when the adapter has that family. A program of the
  machine that connects there reaches the CX program at its own port
  (7007 above).
- The deny list is asked first. What it does not name is joined,
  without a question and without a rule of the allow list: the
  administrator gave the instance the word `ports`.
- The own port is checked as in section 5.1.
- An instance has at most 16 ports open. A port that another instance
  has open is refused. A port closes when the program asks for it, and
  when its process ends.
- Each opening of a port has a number of its own, and what belongs to it
  is known by that number, and not by the number of the port: the port is
  free for another instance the moment it is closed. With the opening the
  flows of UDP end that came by it, and no others. A connection that comes
  at the same moment is refused, because its opening is gone when the
  stack asks whose port it is.
- Two things are asked for every datagram that goes to the program or
  comes back from it. Whether the port is still open by that opening: the
  engine knows it, and it is never remembered, so a port that was closed
  stops the next datagram. And whether the port on the loopback is still
  the program's own: there a "yes" of the last 100 ms is good (5.1). What
  that leaves open, when a program closes its socket and does not say
  `port close`, is in section 13, "The residual race of UDP".
- These three are commands as those of control are: they go through
  the queue of the commands and are answered with `ok`, `refused` or
  `error`.

## 6. Part 5: the commands, the window, the documents

- `tuntap capture [on|off]` (section 2.4).
- `tuntap status` says whether the traffic of the machine is captured,
  and which instance decides. It names no peers.
- `tuntap conns` has what section 4.6 says.
- `tuntap cx list` says of an instance that it decides, and which ports
  it has open.
- The events are as they are. The kind `tunnel` keeps its name: it is
  the adapter that goes up and down. The kind `peers` went with part 6.
- The window has no tab of the peers. The tab of the traffic shows who
  decided, and the notes under a program show the new words, as they
  show the words of control today.
- Three examples in `examples/cx`, shipped with the build: one that
  decides by the port, one that processes a connection and answers it,
  and one that opens a port.
- The documents say what tuntap is (playbook, part 5).

## 7. Part 6: what is taken out

Changed on 2026-12-13, by the owner: part 6 comes before parts 3 to 5.
It depends on no open answer of the boss (section 11), and parts 3 to 5
use nothing of the tunnel. It was the last part, so that the parts
before it would leave nothing that uses the tunnel. That is true of
parts 1 and 2, which are coded.

- Packages: `internal/transport` with `wg` and `ssh`, `internal/remote`,
  `internal/key`, and of `internal/forward` the device between the
  lists and a transport.
- Commands: `key`, `peer`, `cx remote`, `cx open`, `cx close`. The word
  `peers` of control and the kind `peers` of the events.
- Of `config.json`: `role`, `port`, `transport`, `peers`, `remote` of
  an instance, and `cx.remote_port`. A file of an older version is read,
  and these are left out.
- `private.key` is not made any more. A file that is there is left
  where it is.
- From `vendor/`: the package `device` of wireguard-go with what only it
  needed (`ipc/uapi_*`, `ratelimiter`, `replay`, `tai64n`), and the
  package `ssh` of `golang.org/x/crypto`. Of that module nothing is
  imported any more, so the whole of it left `vendor/`, `go.mod` and
  `go.sum`.
- What the program still took from the two modules of the WireGuard
  project went on 2026-12-15, by the owner: `go list -deps
  ./cmd/tuntap` names no package with `wireguard` in its path for any
  target, and `tools/check` holds it. The modules are in `go.mod`,
  `go.sum` and `vendor/` no more. What the program needs of them is
  code of ours now, moved and not rewritten, with its licences:
  `internal/tun` (the library of the adapter, with `tuntest`, a helper
  of tests, and `rwcancel`, which its files for Linux use),
  `internal/ipc/namedpipe` (the pipe of the local API) and
  `internal/netcfg/winipcfg` (the addresses and the routes of Windows).
  None of them has the WireGuard protocol in it. From `conn`, which
  `tun` imported for Linux, nothing was taken: its one constant is ours.
  Each file, where it comes from and what changed in it, is in
  `third_party/MANIFEST.txt`; what cannot go is in `docs/BUILD.md`,
  "What is left of the WireGuard project".
- The commit before part 6, `6cd3733`, has the tag `with-tunnel`, so
  that the tunnel can be found again.
- What the coding decided, where section 7 left a choice:
  - `internal/forward` has one type, `Local`: the stack behind the
    adapter. The device that a transport read, the limits for one
    client, and `Forwarded` of the filter are gone. What was
    `Options.Tunnel` of the stack is `Options.Adapter`: the network of
    the adapter.
  - The engine has an interface of its own for what stands behind the
    adapter (`Stack`, `stack.go`), where the interface of a transport
    was. It is started at "up", watched, and closed at "down", and it is
    the one that closes the adapter.
  - The rule of a hub's port, which a program of before made, is taken
    away at install and at every start of the server, as it was taken
    away on a machine that was no hub: no port stays open with nothing
    behind it. Uninstall takes every rule of tuntap away, as before.
  - Of the lock, the permit to the hub and the hub in `State` are gone.
    What stays is the permit of the program to every address (section
    2.5).
  - Of `internal/netcfg`, what kept a hub outside a full tunnel
    (`Config.Outside`) and the check of the UDP port are gone. The
    choice of the network card for the sockets of the stack stays.
  - The events keep the kinds `tunnel` and `conns`, and the control the
    words `status`, `lists` and `tunnel`. The control `status` answers
    the state and the address.
  - The test of rule C2 names `internal/forward` in the place of
    `internal/transport`.

## 8. config.json

Each part that changes the file is a new version, with its step from
the one before (playbook, section 5.5).

Version 12, of part 6 (coded 2026-12-13). What a file of version 11 or
older says of the tunnel is left out before the file is read strictly:
`role`, `port`, `transport` and `peers`; `remote_port` of `cx`; `remote`
of an instance; and `peers` in the events and in the control of an
instance. Nothing of it is checked, as a peer that is not one is not.
The rest is read as strictly as before: a field that is not known is
refused. `Config.LeftOut` says what was left out, in words and without
what a peer was (`role ("hub")`, `peers (2)`, `"remote" of 1 CX
instance`), and the server says it once in its log: at its start, and
when a file that could not be read can be. The file is written as
version 12 at the next save. A file of version 12 that names one of the
fields is refused, as one that is not known.

A file of an older version that the program cannot use as it is, is
refused with the reason, as every file is. Two were the files of M6: one
with the hub as its DNS server, which is an address in the network of
the adapter now; and one with the route to everything alone, without the
network of the adapter. `private.key` is neither made nor read; a file
that is there stays where it is.

| Version | With | What is new |
| --- | --- | --- |
| 10 | part 1 | `"transport": "none"`, which a new installation had. A file of version 9 or older that named no `transport` was read as `wireguard` (section 2.1). With `none`, a route that is not to everything has the address of the machine (section 2.2) |
| 11 | part 2 | a rule of the lists with a protocol and a port |
| 12 | part 6 | the fields of section 7 are gone. A file of version 11 or older is read: what it says of the tunnel is left out, its lists and its CX instances are kept, and `Config.LeftOut` says what was left out, for the log (2.1) |
| 13 | part 3 | the word `decide` of the control of an instance, and `cx.ask_ms`. A file of version 12 or older is read as it is: it has neither, and an instance without the word decides nothing, and the time limit is 2 s |
| 14 | part 4 | the words `forward`, `process` and `ports` of an instance |

## 9. Rule C2

The rule stays as it is written. `internal/forward` does not import the
CX manager: it has an option, a function that is asked about a
connection and gives the answer, and the engine gives it one. The
engine asks the lists, and then the manager, which writes the question
to the program and waits for the line. The manager still imports the
standard library alone. The test of the rule gets `internal/forward` in
its list of the packet path.

What changes is one sentence of the design of M4 and of
`CX-and-the-tunnel.md`: "no packet waits for a CX program" becomes
"only the first packet of a connection waits, and for a bounded time".

## 10. What is not made

- A CX program that sees every packet, or that gets the packet itself:
  questions 1 and 4. What such a mode would take, so that it is not
  invented again: it would hook in the read of the filter, where every
  packet of the machine passes (`filter.Device.passOut`), and ask its
  question there, with the lines of section 4.4, one question and one
  answer per packet. The read of the filter is the way of the packets:
  every packet would wait up to the time limit, and the machine with it.
  A page in a browser crosses in some hundreds of packets; whatever
  number of questions a second a program answers (section 12, item 3),
  it is a fraction of that. What is not dropped for the wait is held in
  memory per packet, with no connection to bound it. This is not built.
- TAP: question 2.
- What comes to the machine from outside: question 5. It does not pass
  the adapter. The firewall of Windows can open and close a port for it
  with fixed rules, as the lock makes its rules. It cannot ask a program
  about each connection without a driver in the kernel, which this
  project has not.
- The program of the machine that made a connection is not told to the
  CX program. A packet does not say it. Windows can be asked by the
  port; that is for later, if it is wanted.
- More than one instance that decides.

## 11. Open with the boss

The numbers are those of the playbook. Question 3 is answered.

Decided by the owner on 2026-12-14, the boss not having answered; the
work does not wait for him, and the questions stay open with him:

- 1 and 4: a CX program is asked once for a connection, and it gets the
  connection, not the packet. That is the reading this note is written
  on; nothing changes.
- 2: TUN only, no TAP.
- 5: what comes to the machine from outside is not in M-Fixing.

| Question | If the answer is not the reading of this note |
| --- | --- |
| 1. Once for a connection, or every packet? | Sections 4.1 and 4.5 change: every packet would wait for a line of a program, and the way of the lines is too slow for that |
| 2. TUN alone, or TAP too? | A second kind of adapter is added, with another driver on Windows. Nothing here is undone |
| 4. The packet, or the connection? | Section 5.1 changes, and section 1: the stack would not end the connection |
| 5. What comes from outside too? | A part is added, with rules of the firewall (section 10). Nothing here is undone |

Parts 1, 2 and 6 are the same whatever the answers are.

## 12. To be shown first

Each of these carries a part. They are tried on the test pair before
the part is built on them.

1. A socket bound with `IP_UNICAST_IF` leaves by the card while the
   routes to everything are in the adapter, and under the lock with the
   permit of section 2.5. Part 1 stands on it. The three sockets are
   tried one by one: the one of TCP, the one of UDP and the raw one of
   the pings, for IPv4; and the one of TCP and the one of UDP for IPv6,
   with `IPV6_UNICAST_IF`, where the pair has a way.
2. A route of the local network into the adapter, with a smaller metric
   than the one of the card (section 2.4).
3. How many questions a second a CX program answers. CX is interpreted,
   and nobody has measured it. The time limit and the queue of 64 are
   guesses until then.
4. The stack lets the first datagram of a flow of UDP be kept after its
   handler returned (section 4.5).
5. The throughput through the stack on one machine, next to the number
   of M2.

### 12.1 What the runs on the pair showed (2026-12-13)

The pair at the desk (M6, section 9): a hub on Windows 10
(192.168.71.164, on Wi-Fi) and the client on Windows 10 in VirtualBox on
the hub (192.168.71.165), with two processors and 2 GB. On the client the
program of part 1, as a service; on the hub the program of before. Every
run that locks the client was started by a task, after a task that takes
the lock off some seconds later. That one fired once, in a run made to try
it, 62 seconds after it was armed; no other run needed it. Both machines
were put back as they were, and checked by hash.

**Items 1 and 2.** `TestTheBoundSocketsLeaveByTheCard` (package `lock`),
on the client, with the echo server of the test on the hub: 58 seconds,
passed.

1. With the route to everything in an adapter of the test, and the lock on
   with the permit that names no hub (section 2.5), a socket of TCP, one
   of UDP and the raw one of a ping, each bound with `IP_UNICAST_IF`,
   reach the internet by the card: a page of 1.1.1.1, a name from 1.1.1.1,
   and five pings of five answered. Not bound, they go into the adapter
   and are answered nothing. Bound, they reach the echo server on the
   network of the card as well. **Part 1 stands on it.** For IPv6 a socket
   of UDP bound with `IPV6_UNICAST_IF` reaches the link-local address of
   the hub, five of five; bound with the index in the other byte order,
   the socket is not opened ("An invalid argument was supplied"). A
   connection of TCP over IPv6, bound that way, was not tried.
2. A route of `192.168.71.0/24` in the adapter, with a smaller metric than
   the one of the card: what a program sends to the hub's address goes
   into the adapter (TCP, UDP, a ping), with the route to everything there
   and without it. A socket bound to the card still leaves by it.
   **Windows follows it.**

**`install` on a clean machine (10:57).** The program of before was taken
away with its state, and the program of part 1 installed: the service
`tuntap` (automatic, LocalSystem), the adapter up at `10.10.0.2` with
`10.10.0.0/24` alone, `config.json` of version 10 with
`"transport": "none"`, no `private.key`, no socket of TCP or UDP of the
program, and the rule "tuntap tunnel" alone. `status` says `Tunnel: none
(the adapter ends in this program)` and has no line of a key or a port;
`key` says that the machine has no key; `peer list` is empty.

**A file with `wireguard` (11:00).** The file of version 8 of the machine,
with its key, as it was, is read as WireGuard and not written at the
start. With the endpoint of the hub put right in it, `up` gives a
handshake in a second, `ping 10.10.0.1` four of four in 1 to 2 ms, and TCP
on port 22 of the hub. The file was then written as version 10 with
`"transport": "wireguard"`, and the file of before put back, byte for
byte. SSH was not run live.

**Capture, twice (11:21 and 11:37).** With the routes of the capture
(`0.0.0.0/0` and `10.10.0.0/24`) and the lock on, from `up` to `down`:

- A page in the browser: Edge, without a window, in the session of the
  console, loads `https://example.com/` (2378 characters, the title
  "Example Domain") in 26 and in 13 seconds.
- `curl` loads `https://example.com/` in 0.6 and 0.8 seconds, and
  `https://www.wikipedia.org/` (122 kB) in 2.0 and 0.9 seconds.
  `http://neverssl.com/` came in 2.0 seconds the first time and not in 20
  the second: the server took the request and answered nothing. (It timed
  out on the hub's own line on 2026-12-10 too.)
- A name is looked up by 1.1.1.1, the server of the adapter, and
  `ping 1.1.1.1` is answered four of four in 17 to 23 ms. A ping to an
  address of IPv6 gets "General failure": the machine has no way to IPv6.
- `conns`, under the lock, has 64 lines (70 after the tries below), each
  with the address of the machine in the adapter as its source and an
  address of the internet as its destination. For the page of `curl`:
  `allow out tcp 10.10.0.2:52970 104.20.23.154:443`, 10 packets, 837 B,
  and its answer, 14 packets, 5.9 kB.
- What other programs send by the card fails: `ping 192.168.71.1`
  ("General failure"), HTTP to the hub's address on its network
  (nothing), TCP to port 22 of a third machine (not made in 36 seconds), a
  name asked of the gateway (no answer), and 1042 datagrams of UDP to the
  hub's address (the server there got none).
- From outside, on the card of the hub, by the address of the client
  (`pktmon`, 143 and 150 seconds): from `up` to `down` the client sent
  only what the stack sent on. Names to 1.1.1.1; TCP from the sockets of
  the stack to the addresses of the pages and of the services of Windows;
  the QUIC of Edge, which the stack carries as UDP; four pings; and
  nothing to the gateway, to the network of the card or to the DNS servers
  of the line. In the 8 seconds before `up`, and from `down` on, the
  traffic of Windows itself is on the wire, as without tuntap.
- One packet of Windows did reach the network in that time, and not by
  the card. Asked for the name of the third machine, the name service of
  NetBIOS sent from `10.10.0.2:137`, the address of the adapter: it came
  into the adapter, and the stack sent it on. `conns` has the two lines,
  allowed by the default (section 14).

**The lock and the kill switch (12:21).** With the kill switch on, the
service set to "disabled" and the server killed: the adapter goes with the
process and the lock stays. In the 17 seconds of its death nothing left
the machine: `ping 1.1.1.1` and `ping 192.168.71.1` ("General failure"),
a page of 1.1.1.1 and HTTP to the hub's address (nothing), a name asked
of 1.1.1.1 (no answer in 10 seconds), and 1041 datagrams of UDP to the
hub's address, of which the server there got none. The capture outside
(58 seconds) has no packet of the client in that time. A command says
"The tuntap service is not running." The service started again with the
switch still on: the adapter and the lock were back in 8 seconds, and what
goes through the adapter worked again while the card stayed stopped.

**Throughput (item 5).** The tool is not iperf3: a small program of the
run (`mfixbw`: 10 seconds a test, 16 kB of TCP, datagrams of 1200 bytes),
between the client and the hub, the hub reached through the adapter by a
route of one address made by hand. What the receiver got, in Mbit/s. The
last column is the same pair with iperf (M6, section 9):

| Test | No adapter | Part 1 | Part 1, with the fix of 14 | M6, all traffic |
| --- | ---: | ---: | ---: | ---: |
| TCP, 1 stream, client to hub | 371.80 | 176.37 | 179.72 | 113.66 |
| TCP, 4 streams, client to hub | 367.91 | 197.84 | 200.97 | 118.79 |
| TCP, 1 stream, hub to client | 1000.78 | 184.70 | 182.94 | 158.97 |
| TCP, 4 streams, hub to client | 919.25 | two of four stood still | 197.53, and 205.51 once more | 161.89 |
| UDP, 100 offered, client to hub | 99.89 (0.16% lost) | 84.85 offered (6.6% lost) | 84.85 offered (7.6% lost) | 55.11 offered (0.03% lost) |

- **TCP.** The client has two processors, which it shares with the hub:
  that is the condition of M2, whose number is 114 to 140 Mbit/s over TCP.
  Part 1 is beyond it, with no tunnel in the way, and under the network
  itself by half or more.
- **The four streams that stood still** (first build) were a fault of
  part 1, in the queue from the stack to the adapter (section 14). A
  capture at the adapter of the client shows it: two segments sent, both
  acknowledged at once, then a wait of 0.4, 0.8, 1.6, 4, 6 and 13 seconds
  between the next two, while the socket of the stack to the hub closed
  its window. With the fix every stream ran to its end, four times out of
  four, twice.
- **UDP is not at the number of M2** (100 Mbit/s without loss). The
  sender could offer only 84 to 85 Mbit/s, and of what it offered 7.6 %
  did not arrive. Against a server with a read buffer of 4 MB instead of
  the one Windows gives: 83.92 offered, 4.8 % lost. A capture at the card
  of the client, in a third run, places about 2.5 % of the datagrams
  before the card: lost in the stack (section 14). The rest is lost at
  the receiver, which gets the datagrams in runs.

### 12.2 What the runs on the pair showed of part 2 (2026-12-13)

On the client, the program of part 2 as a service, with `none`, the
routes of the capture (`0.0.0.0/0` and `10.10.0.0/24`) and the lock on.
Four runs, each started by a task after the dead man's switch was armed;
it fired in none. The hub served a page over plain HTTP in the third and
in the fourth. Before the runs config.json was written as a file of
version 10 with no rule, and `up` wrote it as version 11.

**`deny add 0.0.0.0/0 tcp 80` (13:59 and 14:14).**

- Before the rule, plain HTTP and HTTPS load: with `curl`
  (`http://example.com/`, `http://neverssl.com/` and `http://1.1.1.1/` in
  0.2 to 0.5 seconds; `https://www.wikipedia.org/`, 122 kB, in 0.9), with
  .NET (`Invoke-WebRequest`), and in Edge.
- The command returned after 379 ms (308 in the second run), and the
  process of the server was the same. A request of `curl`, begun 141 ms
  after its return, got no connection in the second it waited; the next,
  1.3 seconds after, neither. **In a second, with no restart.**
- With the rule nothing of plain HTTP loads: `curl` to
  `http://example.com/`, `http://neverssl.com/`, `http://1.1.1.1/` and
  `http://172.66.147.243/` (by address), on both tries; .NET says "The
  operation has timed out" after 5.2 seconds. HTTPS loads to the same
  machines: `https://example.com/` in 0.4 seconds, Wikipedia in 0.7.
  `ping 1.1.1.1` is answered three of three: it is not tcp.
- `conns` has 25 lines `deny out tcp 10.10.0.2:<port> <address>:80`, of
  `curl`, of .NET and of Edge: the first packet of a connection is
  dropped, and nothing answers it.
- Edge, with its own settings, shows `http://example.com` (12 seconds).
  `conns` says why. Its packets to port 80 are dropped (`deny out tcp
  10.10.0.2:52217 104.20.23.154:80`, one packet), and next to them is
  `allow out tcp 10.10.0.2:52237 104.20.23.154:443`, 16 packets. **The
  browser goes to HTTPS by itself when plain HTTP is dropped.** Told not
  to, with
  `--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable`,
  it loaded the page in 26 seconds before the rule; with the rule it
  loaded nothing, and `https://example.com` in 11.
- `deny add ::/0 tcp 80` is a second rule. `allow add 0.0.0.0/0 tcp 80`
  changes nothing: plain HTTP stays blocked. **Deny wins.**
- The service stopped and started: another process (7580 for 1248), and
  `status`, `deny list` and `allow list` say the same lists. config.json
  is of version 11, with `"0.0.0.0/0 tcp 80"` and `"::/0 tcp 80"`. Plain
  HTTP is still blocked. **Still there after a restart.**
- Both taken away: `curl` loads `http://example.com/` again, begun as
  soon as the command returned and loaded in 289 ms.

**A page over plain HTTP only (14:40).** A site with plain HTTP alone
was needed, and the internet gave none that was steady:
`http://neverssl.com/` did not load in Edge with no rule (section 14). So
the hub served one page over plain HTTP, on ports 80 and 8079 to 8091,
and the client reached it through the adapter by a route of one address
made after `up`, as in the throughput of 12.1.

- Before the rule: `curl` loads it in 0.2 seconds, `ping` to the hub
  three of three in 4 ms, and Edge, with its own settings, loads it (207
  characters) in 27 seconds. The server of the hub has the three
  requests.
- `deny add 0.0.0.0/0 tcp 80` returned after 198 ms, and a request begun
  76 ms later got no connection. `curl` loads nothing, on both tries.
  Edge, with its own settings, loads nothing in 37 seconds: neither the
  page nor the page of an error. `https://example.com` loads. `conns` has
  8 lines denied to `192.168.71.164:80`, with 1 to 5 packets each. The
  server of the hub got no request in that minute and a half.
- `deny remove`: `curl` loads it again, begun at once and loaded in
  232 ms; Edge loads it in 23 seconds. **Plain HTTP is stopped for the
  browser too, on a site that has nothing else, and it comes back when
  the rule is taken away.**

**A row of ports, and `icmp` (14:43).**

- `deny add 192.168.71.164/32 tcp 8080-8090`: the page on 8080, on 8085
  and on 8090 does not load, and on 8079, on 8091 and on 80 it loads (0.1
  to 0.2 seconds). `conns` has a line denied for each of the three.
  Taken away, 8085 and 8090 load.
- `deny add 0.0.0.0/0 icmp`: `ping` to the hub and to 1.1.1.1 lose three
  of three, and `conns` has the two lines `deny out icmp echo request`.
  HTTPS and the page of the hub load. Taken away, `ping` to the hub is
  answered three of three in 1 ms.

**A port of UDP (14:01 and 14:18).** `deny add 0.0.0.0/0 udp 53`: the
first time `https://example.com` still loaded, because Windows had the
name in its cache. With the cache emptied, and `www.iana.org` looked up
for the first time: the name is looked up and the page loads in 1.1
seconds before the rule; with the rule `nslookup` says "DNS request timed
out" five times, `https://www.iana.org/` loads nothing, and `conns` has 7
lines denied to 1.1.1.1:53 and to 8.8.8.8:53. `https://104.20.23.154/`,
by address, reaches port 443 (curl 35: the certificate is for another
name). Taken away, the name is looked up and the page loads.

**The words of CX (14:01).** `cx run -control lists examples/control.cx
deny add 0.0.0.0/0 tcp 8080`: the program asks in three words, the
answer is "ok", the list has the rule, and the program ends with 0. The
same with `udp 6881-6999`, and with `deny remove`. `deny add 10.0.0.0/8
443` is refused with the error that says what a rule is, and the program
ends with 1. With `-control status` instead of `lists`, the word `deny`
is refused.

**What the third run said (14:32).** It was the run of the page of the
hub, with the hub in `routes` of config.json (`192.168.71.164/32`).
Windows sent the address of the hub into the adapter, and nothing went
on: there was no rule, and `curl`, `ping` and Edge to the hub all
failed; the server of the hub got no request. **A route of `routes` that
is not to everything is the network of the adapter** (2.4, section 14).
The fourth run made the route in Windows after `up`, and it went.

**What was not shown.** A rule with a port over a tunnel: the pair ran
`none` alone. The window. A hub of this build, with `status` by address
alone next to `conns`. A datagram in fragments, of IPv4 or of IPv6: no
program of the runs sent one; a test of package `forward` says what the
stack does with it. A connection of TCP over IPv6. A file of version 10
with a rule in it: the file of version 10 of the runs had no rule, and
the tests of package `state` are what show that its rules are read as
they are.

### 12.3 What the runs on the pair showed of part 6 (2026-12-13)

On the client alone (WINDOWS-10-VIRT, 192.168.71.165): the hub was not
touched, and it runs the program of before still. The program of part 6,
built from the working tree before its commit: SHA-256 `2e27af81…`,
28,091,904 bytes (the program of before: `38072ab4…`, 29,407,232). The
program of before was taken away with `uninstall`, and its state folder
was renamed to `tuntap.before6`, not copied: the key of the machine
stayed in it, and nothing read it. At the end the program of before was
put back with its state folder, and both machines were compared with
what was written down before. The hours are those of the clock of the
machines.

**The tests of Windows (18:33).** The 16 test programs of the packages
that have tests for Windows, each with `-test.cpu=1,2`, in the folder of
the run: 1399 pass, 38 skip, and 5 tests fail, each twice.

- Two want the source tree, as in parts 1 and 2:
  `TestRuleC2PacketPathAndCXManagerImportNothingFromEachOther` (it reads
  `internal/`) and `TestTheCXOfTheRepositoryIsTheVersionTheTestsName`
  (`third_party/cx`).
- Two of `ipc` want that no tuntap server runs (`TestDialWithoutServer`,
  `TestListenAndDial`), and the service of before ran. Run again while
  no server ran, between the two installs: 16 pass, none fails.
- One was a fault of the test, found only here:
  `TestTheRulesAreThereAtTheStartOfWindows` (package `lock`) wanted a
  twin at the start of Windows for every rule that needs no tunnel. The
  permit of the program needs none and has none (2.5), by design. The
  test is told so now, and the 16 of `lock` pass again on the machine
  (70 pass, 10 skip, none fails), with the test program built again.
  That test file is the only one of the code that changed after the
  program and the other test programs were built.

**`install` on a clean machine (18:37).** With no state folder, the
program of part 6 installed: the service `tuntap` (automatic,
LocalSystem), the adapter up at `10.10.0.2` with `10.10.0.0/24` alone,
`config.json` of version 12 (222 bytes), `tuntap.log`, and nothing else
in the folder: no `private.key`. **netstat: no listener of TCP and no
socket of UDP of the program** (the program of before had UDP
59991). One rule in the firewall: "tuntap tunnel". `status` says `State:
up`, `Adapter: tuntap`, `Address: 10.10.0.2`, `Routes: 10.10.0.0/24`,
`MTU: 1420`, `Filter: default deny`, `Allow: (none)`, `Deny: (none)`,
`Version: 0.0.0`; `-json` has no role, no key, no port and no peers.
`key` says `tuntap: "key" is not a command`, and `peer list` the same of
"peer"; `cx remote 10.10.0.1 list`, `cx open x any` and `cx close x` say
`"remote"`, `"open"` and `"close"` are no command of "cx"`. Each ends
with the code 2.

**A file of version 8, with a peer (18:43).** The file of the machine
itself, as it was, with `role`, `port`, `peers` (one peer, with its key
and its endpoint) and the rule `10.10.0.0/24`. At the start the log says
once:

    config.json is of a version with the tunnel between machines, which
    the program no longer has. What the file says of it was left out:
    role ("client"), port (51820), peers (1)

`transport` is not said, for the file does not name it: the log says what
the file said (section 14). The adapter came up at `10.10.0.2` with
`10.10.0.0/24`; the list has the
rule; `cx list` has none; netstat shows no port. **The rule is kept, and
no key is in the log.** `down` wrote the file as version 12, without the
four fields and with `"up": false`. `up` brought the adapter up again,
and the log says what was left out once in all, not again.

**A file of version 11 (18:44).** The last version with the tunnel, with
a rule of a port (part 2): `role`, `port`, `transport: "wireguard"`,
`peers`, `cx.remote_port`, and a CX instance with `"peers"` in its
events and in its control and with `"remote": ["any"]`. The log says
once: `role ("client"), port (51820), transport ("wireguard"), peers
(1), "remote_port" of "cx" (51821), "remote" of 1 CX instance, "peers"
in the events of 1 CX instance, "peers" in the control of 1 CX instance`.
The lists are as the file says them, with the protocol and the port:
allow `0.0.0.0/0 udp 53` and `10.20.0.0/16 tcp 443`, deny `0.0.0.0/0 tcp
80` and `10.30.0.5/32`. `cx list` has the instance `hello`, with `events
tunnel` and `control status`. `down` wrote version 12: the lists as they
were, and the instance with `events: ["tunnel"]` and `control:
["status"]`. **Kept: the lists and the CX instances, with the words that
stay.** A file of version 12 that names `"role"` is refused: `tuntap:
config.json: invalid config: json: unknown field "role"`, and `status`
says the same as its error.

**The echo pair on one machine (18:46).** The examples work together on
one machine: `cx add -enable net echo-server examples/echo-server.cx
10.10.0.2 7007`, `cx start echo-server`, and `cx run -enable net
examples/echo-client.cx 10.10.0.2 7007`. The server says `listening on
10.10.0.2 port 7007`; the client says `connected to 10.10.0.2 port 7007`
and `got back: hello through the tunnel`, and ends with the code 0; the
server says `a connection came in`, `sent back 24 bytes`, `a connection
was closed`. The connection stays on the machine: `conns` has no line
of it, and the lists are not asked of it. They were the default deny,
with no rule, and the connection went through all the same.

**`capture` once (18:47 to 18:48).** config.json of version 12 with the
routes of the capture (`0.0.0.0/0` and `10.10.0.0/24`), DNS `1.1.1.1`,
the default allow and no rule. The run was a task of Windows, as SYSTEM,
with the dead man's switch armed for 18:53: it did not fire, and the two
tasks were deleted.

- `up`: `Full tunnel: on`, `Lock: on`, `DNS: 1.1.1.1`. The adapter has
  `0.0.0.0/0`.
- With `curl`: `https://example.com/` loads (200, 577 bytes, in 0.57
  seconds) and `https://www.wikipedia.org/` (122 kB, in 0.79). The name
  is looked up (`172.66.147.243`), and `ping 1.1.1.1` is answered in 22
  to 23 ms.
- netstat, under the capture: **no listener of TCP**, and two sockets of
  UDP, bound to every address with a port that the system gave. Each is
  the socket that the stack makes for a flow of UDP of a program of the
  machine (here the two names looked up before): it sends on by the card
  (2.3), and keeps only what comes back from the address of the flow. A
  flow ends after two minutes without a packet (half a minute for the
  name service), and `down` ends the stack with its sockets. With the
  adapter up and nothing captured, the program had no socket at all.
- `conns` has 20 connections, all allowed by the default: the ping and
  its reply, the name service (`udp 10.10.0.2:<port> 1.1.1.1:53`), and
  TCP to port 443 (`185.15.59.224`, `104.20.23.154`,
  `98.66.133.185`).
- A ping to the gateway by its address lost two of two under the capture,
  and two of two after `down`, with the lock off. That gateway answers no
  ping, and neither does the one of the network the pair is in now. So
  the ping said nothing of the lock: a bad check, written here so that no
  run counts on it. In this run `status` says `Lock: on`, and the pages
  loaded through the sockets of the stack.
- `down`: `Lock: off`, the adapter is gone, and config.json has `"up":
  false`.

**The rule of a hub's port (18:51).** A rule named "tuntap" for UDP 51820,
inbound, was made by hand, as a program of before made it on a hub. The
service stopped and started: the rule is gone. It was made again, and
`install` ran over the service: gone again. No rule named tuntap is left.
The rule goes at that start too, where the adapter stays down, as
config.json says (section 14).

**The pair went down (18:53).** After that run the machines stopped
answering, and stayed so for hours. The client was left on the program of
part 6, with the state folder of before under the name `tuntap.before6`.
In the evening the pair was back, in another network (`192.168.1.141` and
`192.168.1.138`); the host keys are those that were written down for the
old addresses. At its start there the service of part 6 said `the network
lock is off` and `the adapter is down, as config.json says`. The network
of the client was whole, with that program installed and its adapter
down: a page loaded, and the default route was by the card.

**The restore (20:14 to 20:15).** With the program of part 6,
`uninstall`: the service and the adapter are gone, and no rule is in the
firewall. The state folder of part 6 is removed, and
`C:\ProgramData\tuntap.before6` has its name back: `config.json` is 472
bytes with the hash it had (`F1360F40B40B…`), and `private.key` is 65
bytes with its date of 12-07 (not read). The program of before
(`38072ab4…`) is put back, and its `install`: the service runs, the
adapter is up at `10.10.0.2` with `10.10.0.0/24`, the socket of UDP of
WireGuard is there (port 58670), and one rule is in the firewall
("tuntap tunnel"). Its `status`: the tunnel is up, the machine is a
client, and the peer `10.10.0.1` (`192.168.1.138:51820`) shook hands two
minutes before. **Online.**

**Compared with what was written down before (17:16).** On the client,
the same as before: the folder of the program, file for file (name,
size, date, hash); `config.json`; `private.key` (name, size and date);
the folder `cx`; one rule in the firewall; no task. What differs is what
a start changes: the process and its start time, the log (the lines of
the day), the index of the adapter (3 for 24) and the port of UDP of
WireGuard; and the network the pair is in now (`192.168.1.141`, the
gateway `192.168.1.1`, and addresses and routes of IPv6 on the card).
The hub was not touched by the runs. Its folders are as before, and it
was started again in the new network: at that start the adapter was not
made the first time ("Cannot create a file when that file already
exists") and was made the second. The folder of the runs,
`C:\tuntap-mfix`, was removed on both machines (20:20), and nothing of
the runs is left there: no process, no task, no file in Temp. The PATH
of the client names `C:\Program Files\tuntap` once.

**What was not shown.** The window of this build: no window was opened
on the pair, so the tab without "Peers" and the sheet "This machine…"
with the row of the kill switch are shown by the tests of the package
`desktop` alone. The kill switch with the lock on the machine. That
nothing else leaves by the card under the lock, as the capture of the
card showed in 12.1: not done again, and of the lock part 6 took the
permit to the hub out. A page in a browser. IPv6 under the capture: the
network of the pair has addresses of IPv6 now, and nothing was run with
them. A capture from another machine: the hub was not touched. A download
at speed, and a capture longer than a minute (12.1): the stack is that of
part 1, and part 6 changed in it only that the adapter is closed once
and that `write` no longer ends on a packet that is nil. The live tests
that are gated (`TestTheLockOnThisMachine`,
`TestTheBoundSocketsLeaveByTheCard`, `TestAddressOfAnotherAdapter`): they
ran in part 1 (12.1) and were not run again.

### 12.4 What the runs on the pair showed of part 3 (2026-12-14)

**Item 3, the number.** A program in CX that reads a question and writes
an answer (`ask <number> …` in, `@tuntap answer <number> accept` out), the
real cx of the repository (0.9.0-alpha2):

| Machine | Round trip | Pipelined |
| --- | ---: | ---: |
| the Mac of the build (arm64) | 16,212–16,930 a second (0.06 ms one) | 27,192–28,139 a second |
| the client (two processors, in VirtualBox) | 1,357–1,401 a second (0.7–0.9 ms one) | 1,710–1,731 a second |

The round trip is one question asked and its answer read; the pipelined
number is 20,000 questions written one after another. The time limit of
2 s is some thousands of round trips; the queue of 64 empties in tens of
milliseconds. **They are not wrong.**

**The decision under capture with the lock.** On the client, with the
program of part 3 as the service, `routes` of `0.0.0.0/0` and
`10.10.0.0/24`, the kill switch on (the lock on), and an instance that
decides by the port (`examples/decide.cx`, shipped with the build: a
ping, 53, 80 and 443 accepted, the rest blocked):

- A page of `https://example.com` loaded (200, in 4.7 s; again, warm, in
  0.8 s). A ping of 1.1.1.1 was answered. A connection on port 25 was
  not made: `curl` read "could not connect" (both addresses of the name,
  about 2 s each; the table shows the SYN repeats and the reset).
- `conns` says who decided: the connections of the page stand there as
  `decide`, the one that the allow list had as `allow`.
- The deny list stands over the accept of the program: with `deny add
  0.0.0.0/0 tcp 80`, `http://neverssl.com` timed out (the list drops,
  and nothing answers) and `https://example.com` was 200.
- The allow list without a question: a pinned rule
  (`104.20.23.154 tcp 443`) decided the connection, and the program was
  not asked (26 questions were asked in the run, and none of them was
  the pinned connection).
- The questions and the answers: 26 asked in the run, 0 not answered in
  time, the queue never full.

**The throughput with the program at full CPU** (the connection of the
test allowed by a rule of the lists, the hub as the other end over a
route of one address, ten seconds, writes of 16 KiB; the tool is a small
program of the run, and is not committed):

| Test | Mbit/s |
| --- | ---: |
| direct, no adapter | 376.65 |
| through the adapter, the decider at full CPU | 198.51 |
| through the adapter, no program that decides | 204.42 |
| through the adapter, the decider idle | 201.07, 156.57 |

The full CPU of the program costs about 3 % of the throughput of a
connection that is made. (The first start of the spinner next to the
decider was refused: "the instance `decide` decides already" — section
4.3, seen on the pair.)

**A connection that needs the program while it spins**: the name of the
page was not resolved — the flow of DNS got the default at the limit,
and `curl` gave up at its own wait.

**What did not run**: the page in a **browser** under capture. The run
was armed twice and failed twice of its own scheduling: the task of the
console hung on Edge (as SYSTEM Edge runs nothing), and the task of the
user ran without elevation, so it could not switch the capture on.
While the second was tried, the client was left with the capture config
and the lock on, and the unlock did not succeed from here: the console
keyboard does not type reliably (the layout of the machine is not US and
reads the scancodes otherwise), the boot race for the window before the
lock was lost repeatedly, and the guest control of VirtualBox answers
"the guest additions are not ready". The machine is safe (the lock keeps
everything in; that is its work), and it needs hands at its console:
`tuntap kill-switch off`, and the config and the program of before are in
`C:\ProgramData\tuntap-demo\mfix3-backup` on the machine (the outputs of
every run are in `C:\Users\windows10\mfix3\out`, and in `out/` here).

### 12.5 What the runs showed of part 4 (2026-12-14)

**The client did not answer on SSH.** Before coding, SSH to the client
(`192.168.1.141`) timed out from both the build machine
(`192.168.1.142`) and the hub (`192.168.1.138`); `ping` from the hub
also timed out, while the hub's ARP table still showed `192.168.1.141`
(`08-00-27-fc-51-1c`, dynamic) and `tuntap status` on the hub showed the
peer offline (last handshake two hours before). Likely cause:
`tuntap kill-switch off` at the console turns off persistence of the
lock, whereas while the service is still up with capture routes
(`0.0.0.0/0`), `tuntap down` (or stopping the service) is what removes
the active WFP lock. As instructed, neither the console, the keyboard,
nor VirtualBox guest control was tried, the hub was not modified, and
nothing of Step 2 ran on the pair. The client still needs to be
unlocked (`tuntap down` and `tuntap kill-switch off`) and restored from
`C:\ProgramData\tuntap-demo\mfix3-backup` before running Step 2.

**What ran on the build machine (macOS arm64, Go 1.27.5):**

- `tools/check`: `gofmt`, `go vet` (windows, darwin, linux, and windows
  production), `staticcheck` (windows, darwin, linux), and all package
  tests passed.
- `go test -cpu 1,2 -count=1 ./...`: all packages passed.
- `go test -race -count=1` on `filter`, `forward`, `cxmgr`, `engine`,
  `state`, `svc`, `api`, `cli` and `desktop`: all passed with zero
  races.
- Fuzzing (30 seconds each, zero crashes): `FuzzAnswerLinePart4`
  (69,928 executions), `FuzzPortCommand` (283,905 executions),
  `FuzzApplyProgramAnswer` (716,419 executions).
- Real CX (`v0.9.0-alpha2`, macOS binary via `TUNTAP_CX`): all tests in
  `internal/svc` passed, and the three new example programs
  (`examples/cx/process.cx`, `examples/cx/port.cx`,
  `examples/cx/forward.cx`) were run live against `cx`, with `port.cx`
  and `process.cx` serving real HTTP 200 responses over loopback TCP.
- Build and Windows cross-compilation: `go run ./tools/build -os
  windows -arch amd64` built `out/windows_amd64` with all 9 CX example
  programs in `cx/examples/`; the Windows-only tests in `internal/svc`
  (`cxport_windows.go`, `cxport_windows_test.go`) cross-compiled cleanly
  for `windows/amd64`, `windows/arm64` and `windows/386`.
- GitHub CI (run `49183822664` on `341dc3b`): all 9 jobs passed —
  `Check (ubuntu-latest)`, `Check (windows-latest)` (including
  `TestWindowsOwnPortVerification` against real Windows job objects and
  `GetExtendedTcpTable` / `GetExtendedUdpTable`, after fixing a double
  `tree.Wait()` in the test's `defer` found by run `49182247894`), and
  all 7 target builds (`windows/amd64`, `windows/arm64`, `windows/386`,
  `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`).
- `vendor/`, `go.mod`, `go.sum` and `tools/build` did not change.

**What did not run:** everything of Step 2 on the Windows pair (client
restore from `mfix3-backup`, live open ports / own-port refusal /
`process` / `forward` without capture, live unlock-task proof and
capture runs with `curl` and deny over `forward`, and the Windows-only
tests at `-test.cpu=1,2` on the client itself).

## 13. What the parts open, and to whom

- A CX program is code from others, and it is asked about every new
  connection that the lists do not name. It learns where the programs
  of the machine connect to, as the kind `conns` of the events tells it
  today.
- `forward` sends a connection of the machine to another place. A
  program with that word can put itself between a program of the
  machine and its server. It is the administrator who gives the word,
  for one instance.
- `forward` to the loopback (`127.0.0.1`, `::1`): unlike `process`, it
  has no check of the own port and connects from an unbound socket in
  the name of the service (`SYSTEM` on Windows). A program with
  `forward` can therefore send connections of the machine to any
  service listening on the loopback of the machine, and that service
  sees the service of tuntap as its caller. This stays by design, for
  forwarding to a local proxy or service is part of `forward`: it is
  gated behind its own administrator-granted word (separate from
  `process`), and the deny list stands over it both at connect time and
  when the lists change (`deny add 127.0.0.0/8` and `deny add ::1/128`
  close the loopback to `forward`).
- `process` and the ports: the check of the own port (section 5.1).
  Only a listener or UDP socket bound to `127.0.0.1` alone is taken
  (wildcard `0.0.0.0` is refused, preventing port shadowing and
  non-loopback exposure); every process bound to `127.0.0.1:<own port>`
  must belong to the instance's Windows job object; for TCP, the check
  runs both before the connect (listener table) and of the established
  connection after the connect (connections table, matching the
  loopback 4-tuple) before any byte is copied, closing the TOCTOU
  window if a port changes owner in between. For UDP, which has no
  established-connection row, ownership is checked at `port open` /
  decision time, before the backend socket is made, after it and before
  the first datagram is sent, and for every datagram after that in both
  ways, where an answer of Windows may be up to 100 ms old. Where a
  system cannot be asked (non-Windows until M7 and M9), the check fails
  closed and refuses.
- The residual race of UDP. A program that closes its socket of UDP and
  goes on, without `port close`, gives its port on the loopback free.
  Another program of the machine can take it. For up to 100 ms, the age
  that an answer of Windows may have (5.1), the datagrams of the flows
  that are made still go to that port: the other program reads what the
  programs of the machine send to the CX program, and what it answers in
  that time goes back to them as the answer of the CX program, from the
  address that they had asked. The next look at Windows ends the flow.
  The same holds for a program that ended, until tuntap has seen its end,
  and for at most 100 ms; from then on its flows and its ports are closed.
  It does not hold after `port close`, for a new flow, or for TCP. The
  other program has to run on the machine and to take that very port of
  the loopback in that moment; an account without rights can do it.
  Before the 100 ms there was the same race for the time between the
  look and the send of one datagram, and it is there still: Windows has
  nothing that binds a datagram to the process that reads it.
- Open ports (`ports`, section 5.3): reached by the programs of the
  machine alone, because tuntap opens no external listener (open ports
  answer only at tuntap's address inside the userspace stack behind the
  TUN adapter) and the CX listener binds `127.0.0.1` alone. Where
  somebody turns the forwarding of Windows on and the lock is off,
  another machine or a virtual one could come to them too. Bounded
  to 16 ports per instance; port numbers are unique across instances;
  `port list` and `port close` are scoped to the calling instance;
  ports close automatically when the process ends, stops or restarts,
  keyed by a per-process identifier so a late exit or command cannot
  affect a restarted process.
- The permit of the lock for the program has no address (section 2.5).
- The limits of what waits (section 4.5), and an answer for a number
  that the program was not asked. `process <number> <port>` goes
  through the bounded queue of questions (64) and is dropped without
  blocking if full.
- The deny list over every answer, over open ports, and over a
  `forward` (both by the original destination and by the forwarded
  destination, including when the lists change while a connection is
  open).
- Nothing is dialed to the network of the adapter (for both
  `accept` and `forward`), to broadcasts, multicast, link-local,
  unspecified, or the machine's own non-loopback addresses (failing
  closed when interface addresses cannot be read). Port 0, pings, zones
  and IPv4-in-IPv6 forms are refused for `forward` and `process`.

## 14. What the reading against the code changed (2026-12-13)

Before part 1 was coded, sections 1, 2, 8, 9, 12 and 13 were read
against the code. What the code said otherwise, or what part 1 lacked,
was changed here and nowhere else:

- 2.1, 8: a file of version 9 or older that names no `transport` is
  read as `wireguard`. `ParseConfig` gives a field that is missing the
  value of a new installation, and that value becomes `none`. Without
  the step, every file of today without the field would run with no
  transport.
- 2.1: `role` is not asked with `none` (the default route of a hub, the
  rule of a hub's port in the firewall).
- 2.1: for the engine the stack takes the place of the transport.
- 2.2: the lists are asked once, in the read and the write of the filter,
  and not again in `Forwarded`.
- 2.2: the limits by client go for the pings too.
- 2.2: the network of the adapter is defined for `none`, and a file
  without one is refused. On a hub it is `Tunnel`, which is `routes`; a
  client in a full tunnel has no stack; so no code of today had the case
  of a stack on a machine whose `routes` have the route to everything.
- 2.2: a DNS server in the network of the adapter is refused with `none`.
- 2.3: `Way6` is a fourth socket, and is asked of the table of routes.
- 2.3: the byte order of `IPV6_UNICAST_IF`, and the index against the
  LUID.
- 2.4: nothing is kept outside the capture by a route of one address.
- 2.5: the permit has no twin for the start of Windows; what a ping is
  in the rules.

Part 1 was coded after that, and run on the pair. What the coding and the
runs said, the same day:

- 2.2: the stack is asked of every packet of the machine before the lists
  are (`filter.Carrier`). What it does not send on crosses nothing: the
  lists are not asked, and `conns` has no line of it. Without this, a
  packet that goes nowhere (a broadcast, a name of the local network)
  stood in the table as allowed. What the stack answers itself (the "no
  route" of ICMPv6) is judged by the lists and counted nowhere: it is no
  connection.
- 2.1: the stack closes the adapter when the adapter can be read no more,
  as a transport does, and its `Done` is closed by `Close` too. So "up",
  "down", the watcher and the stop of the server end the same way for
  `none` as for a tunnel.
- 2.1: `install` makes no rule of a hub's port with `none`, and the words
  of the API that are for a hub alone are refused.
- 2.2, a fault of part 1 found by the runs: what the stack sends to the
  adapter went through the queue of 256 packets that was made for
  WireGuard, where what does not fit is lost. Behind the adapter of the
  machine itself that is a loss on the machine's own link: TCP of the
  stack asked again, one segment at a time and after a timer that doubled
  each time, and with four downloads at once one to two of them stood
  still for half a minute (12.1). There the sender waits for room now
  (`give`), and the stack is held back by what the adapter takes. A tunnel
  keeps the queue as it was.
- 2.2, for the owner to decide: UDP. The endpoint of a flow of UDP in the
  stack has a queue of 32 KiB, the stack's own, and one goroutine reads
  one datagram of it at a time. On the client of the pair about 2.5 % of
  the datagrams of a flow were lost in it at 70 to 85 Mbit/s offered. A
  larger queue is against the bound of what 4096 flows may hold;
  reading datagrams in batches is the other way. Not changed in part 1.
- 2.4: the network of the adapter is every route of `routes` that is not
  to everything. That is right while the local network is not in `routes`.
  When `capture` (part 5) puts it there, the network of the adapter has to
  become the one route that holds the address of the machine: with the
  local network in it, nothing to the local network would be sent on.
- 2.4: what a program sends to the network of its card goes by the card,
  as said, unless the program binds its socket to the address of the
  adapter. Then it comes into the adapter and the stack sends it on,
  under the lists: seen with the name service of NetBIOS of Windows
  (12.1). It is what the permit without an address means (section 13).

Before part 2 was coded, section 3 was read against the code, and 8
with it. What the code said otherwise, or what part 2 lacked:

- 3: a rule is one thing everywhere in the code, a network, and stays
  one thing: a network, a protocol and a row of ports, with one text.
  The text is what config.json, the API, the CLI and the words of CX
  carry, so only the text grows. Version 11 says that a file may hold
  the new text. A file of version 10 or older is read as it is.
- 3: the filter judges every packet, and it reads the protocol and the
  ports of each one already. So a rule with a port is asked of the port
  at the other end, as the address is: of the port a packet goes to
  when it leaves the machine, and of the port it comes from when it
  comes back. Both directions of a connection get one verdict, and a
  rule that changes applies to the next packet, also of a connection
  that is open. What a decision by connection adds is part 3.
- 3: `icmp` is the ICMP of IPv4 in a rule of a network of IPv4, and
  ICMPv6 in a rule of a network of IPv6. The code has two protocols
  there, and the connection table says "icmpv6"; a rule says `icmp` for
  both.
- 3, a later fragment. The filter knows its protocol, and that it has
  no port. So a rule with a protocol and no port names it, and a rule
  with a port names it never, not to deny it either: a later fragment
  gets what the rules without a port and the default say.
  - With `none` the last bullet of section 3 holds, and it is the stack
    that holds it, not the filter. The stack takes no fragment of TCP.
    A fragment of UDP it joins to the other fragments of its datagram
    (by source, destination, identification and protocol), and the
    datagram goes to its flow only when it is whole. Only the first
    fragment has the port, and the lists judged it by it. A later
    fragment that the lists let by completes nothing: the stack keeps it
    and drops it when its time is over. (Of IPv6: below, after the code.)
  - With a tunnel, until part 6 took it out, every packet went on by
    itself: a later fragment that a rule without a port or the default
    let by crossed the tunnel, with the first fragment of its datagram
    denied by its port. At the other end it completed nothing.
  - The allow list has the other side of it. A rule with a port does not
    carry a later fragment either: with the default deny, a datagram of
    UDP that comes in fragments to an address whose rule has a port is
    lost, with `none` and with a tunnel. A flow that needs such datagrams
    is allowed by a rule without a port. That is the cost of judging each
    packet. Part 3 asks the allow list and the default once, with the
    connection, and takes the cost away for `none`.
- 3, with `none`: the stack is asked of a packet before the lists (part
  1). A rule with a protocol lets through only what the stack carries:
  TCP, UDP and an echo request of IPv4.
- 3, a hub: `Forwarded` asks the lists of both ends of a packet, and now
  of the client's end as of the other end: by its address, its protocol
  and its port. What the lists make of a client by its address alone, in
  `status` and in the window, was said by the whole deny list. Of an
  address alone only a rule without a protocol can say something, so
  only those are asked there. A rule with a protocol or a port says
  something of a packet, and `conns` shows that.
- 3: the CLI and the words of CX take a rule as one argument or as
  three, as the playbook writes it: "10.0.0.0/8 tcp 443". The command
  line of the window gives its words to the CLI.
- The window reads a rule as an address or a network. A rule with a
  protocol or a port is shown as it is kept, and is copied, moved and
  taken out like any rule. Its sheet that adds a rule refuses one, and
  the check of an address does not see one: that is part 5. Part 2
  changes one sentence of the page, which said that ports and protocols
  are not matched.

Part 2 was coded after that, and run on the pair. What the coding and
the runs said, the same day:

- 3, IPv6: the stack carries no fragment of IPv6, the first one neither.
  It reads the next header of the fixed header, and a fragment header
  there is neither TCP nor UDP (`isTCPOrUDP`, package `forward`). So
  what was said above of a later fragment, and of the cost to the allow
  list, is of IPv4 alone. Older than part 2, and not changed.
- 3: a connection that a rule with a port denies is denied as one that a
  rule with an address denies: its first packet is dropped, and nothing
  answers. Each program waits for its own limit: `curl` for the second
  it is given, .NET for five, Edge for half a minute, and it shows
  nothing. No "unreachable" is sent, as before.
- 3, a browser: when its packets to port 80 are dropped, Edge goes to
  HTTPS by itself for a site that has HTTPS, and the page is shown. "A
  rule stops plain HTTP" says that, and no more. On a site over plain
  HTTP alone the page is not shown (12.2).
- 3, what a rule may be, as the code checks it. The port is 1 to 65535,
  and the first of a row is not after its last. `tcp`, `udp` and `icmp`
  are the words of a protocol, and `icmp` has no port. Every error says
  the rule and what is wrong in it. A row of one port is that port:
  `tcp 443-443` is `tcp 443`, and a list cannot have a rule twice. A
  rule has 80 characters at most.
- 2.4, seen in a run: a route of `routes` that is not to everything is
  the network of the adapter, and nothing to it is sent on (12.2). For
  `capture` in part 5 the route of the local network is made in Windows
  after `up`, as the fourth run did, and is not a route of `routes`.
- A site to try a rule on: none over plain HTTP alone was steady from
  the pair. `http://neverssl.com/` loaded in `curl` (in 0.3 seconds; in
  part 1 once not in 20), and never in Edge under capture, with a rule
  and without one. The page of the hub is what a run can count on.
- 2.1, found by the check at the end of part 2, and left: when the
  stack stops by itself, the transport is gone before the reason is
  kept (`takeDown` comes before `setResult` in `stoppedByItself`), and
  for that moment `status` says down with no error. A program would
  have to ask in that moment to see it. The test of it does, and fails
  about once in 300 runs (7 of 2000):
  `TestTheAdapterThatCanBeReadNoMoreIsTakenDownWithTheStack`. The
  reason can be kept first, or the test can wait for it.

Before part 6 was coded, section 7 was read against the code, and 8
with it. What the code said otherwise, or what part 6 lacked:

- 7: the package `conn` of wireguard-go stayed in `vendor/` with part 6,
  against the list of the playbook, for the package `tun` imported it in
  its files for Linux (`tun_linux.go`, `offload_linux.go`:
  `IdealBatchSize`), with `rwcancel`; since 2026-12-15 it is gone (7). Of
  wireguard-go what went with part 6 is
  `device`, and what only it needed: `ipc/uapi_*`, `ratelimiter`,
  `replay` and `tai64n`. Of `golang.org/x/crypto` nothing is imported
  any more, so the whole module left `vendor/`, `go.mod` and `go.sum`,
  and not `ssh` alone.
- 7: the tests of the filter took two constants from `wireguard/device`
  (the room that a transport leaves in front of a packet). They have
  their own numbers now, and nothing of ours imports `device`.
- 7: the button of the kill switch was at the end of the tab of the
  peers, in "This machine". The tab went, and the kill switch stays
  (M6). The sheet "This machine…" has the row and its button now, with
  the servers of DNS, under full-tunnel mode alone.
- 7: a rule of a hub's port, which a program of before made, is taken
  away at install, and at every start of the server: also at one where
  the adapter comes up. The first cut took it away at a start where the
  adapter stays down only, and on a machine that was a hub it stayed
  until the next start of that kind (found when the tests of the engine
  were carried over).
- 8: `LeftOut` says what a file said of the tunnel in words and in
  counts, as `role ("hub")`, `port (51820)`, `peers (2)` and `"remote"
  of 1 CX instance`, and never what a peer was (C5). The log says it
  once, at the start of the server, and once more when a file that could
  not be read at the start can be. A status, an "up" and a "down" do
  not say it again.
- 7, older than part 6: the stack closed the adapter twice when the
  adapter could be read no more, once when it stopped by itself and once
  in `Close`. The adapters of the system take the second; the adapters
  of the tests did not. It closes it once now, and `Close` gives what
  that gave.
- 2.1: the test that failed about once in 300 runs is fixed. The reason
  is kept before the adapter is taken away, so `status` never says down
  with no error in that moment.
- 7, the tests: 1025 became 790. Of the packages that went, all. Of the
  engine 156 became 131: those of a key, a peer, a port of a hub, a
  transport, a start from another machine and two machines over
  WireGuard went, the others say "stack" where they said "transport" and
  "adapter" where they said "tunnel". One is new, of the log and an old
  file. Of the filter and of `forward` the tests of a hub and of a
  client went. Of the lock, those of the exception for a hub. Of
  `netcfg`, those of the UDP port. Of the window, those of the peers. Of
  the API and the CLI, those of `key`, `peer`, `cx remote`, `cx open`
  and `cx close`. Two benchmarks of the path of a packet between two
  machines went with the path.



Before part 3 was coded, sections 4, 8, 9, 10 and 11 were read against
the code, and 12 with it (items 3 and 4). What the code said otherwise,
or what part 3 lacked:

- 4.1: the filter asks the deny list, the allow list and the default of
  every packet today: `filter.Device.passes` asks `ruleSet.verdict` of
  every packet it reads and of every one it writes, and the verdict asks
  both lists and the default. With part 3 the filter asks the deny list
  alone of every packet, in both directions, and passes what it does not
  name to the stack. The allow list and the default are asked of the
  connection, where the stack takes it, by the function the engine gives
  the stack (`Decide`, section 9); the order of 4.2 is done there. So
  the first packet of a connection that no rule names reaches the stack,
  because with a stack behind the adapter the filter drops only what it
  cannot parse and what the deny list names.
- 4.1: the stack keeps no list of who accepted a connection. The engine
  keeps it: it notes every connection it answered, with the answer, by
  whom, and the closing of the connection that the question carries.
  When the lists change, after the new rules are in the filter, the
  engine walks that table and closes what 4.1 closes. The stack says
  when a connection ended, and the engine takes it out.
- 4.6: the connection table is a table of packets today: an entry for
  every direction and every verdict that a packet got (`filter.table`
  keys an entry with the verdict and the direction in it). Part 3 wants
  one entry for a connection. The engine tells the filter what was
  decided, and by whom, where the stack takes the connection; the filter
  keeps one entry and counts the packets of both directions into it. The
  entry is there from the decision on: the first packet crossed before
  it, and is not counted. A packet that belongs to no connection that
  the stack took is counted nowhere, as before; a later fragment has no
  port, and is counted nowhere, where the table of packets counted it.
  The entry stays as the entry of every connection of the table does: it
  goes when nothing was seen of the connection for the timeout of the
  table. So a connection that was blocked is in the table for a while,
  and `conns` says who closed it, and the kind `conns` of the events
  says `close` when its entry went, as it did before part 3. The verdict
  of the entry is who decided: the allow list, the deny list, the
  default, or the name of the instance; what happens to the packets is
  said with it. An instance is never named `allow`, `deny` or `default`,
  so that `conns` says whom it names. The kind `conns` of the events
  keeps its fields and their order; the word of the verdict is the one
  that says who decided.
- 4.5: the handler of TCP runs in a goroutine of its own for each new
  connection already, and the repeats of a SYN of a connection that is
  being made are passed over, as the note says: the forwarder of TCP
  keeps the connections that are being made in a table, and answers a
  SYN beyond the 128th with nothing. The wait costs a place of the 128,
  and nothing else. The handler of UDP runs where the stack takes
  packets in: the forwarder of UDP calls the handler in the read, and
  nothing may wait there, as the note says. The first datagram is in the
  request of the forwarder; `CreateEndpoint` puts it in the receive
  queue of the endpoint, and the datagrams that come while the question
  waits land in the same queue; the flow keeps at most 8 itself, and the
  queue of the endpoint, of 32 KiB, holds what waits behind them. A ping
  is taken in the read too (`echoRequest`, from `toInternet`), so its
  question is asked from a goroutine of the relay: the read waits for
  nothing.
- 4.4: the answers of a program are taken out of its output before the
  words of control are looked at, and do not go through the ten of a
  second: they are answers, and not commands. The questions have a queue
  of their own to the input, of 64 lines, and it is read between the
  answers to commands and the events, as the note says. What does not
  fit there is not counted as lost events: that counter is the one of
  the events. An answer for a number that no question waits for is
  counted and said in the log at most once a second, and the program
  gets its error line at most once a second, so that answers for numbers
  it was never asked fill neither its queue nor the log (the bound was
  added to 4.4). When the process that decides ends, the questions that
  wait get their answer nothing at once, and the connections get the
  default.
- 4.3: the manager refuses the second instance that decides where every
  process is started: in `launch`, which a start by hand takes, a run
  takes, the autostart of the server takes, and the start again after an
  exit takes. The instance stays stopped, and says the reason.
- 9: as it is written, and nothing more to change. `internal/forward`
  imports the filter alone, and the manager imports the standard library
  alone; the test of the rule has had `internal/forward` in its list of
  the packet path since part 1. The engine carries the question: it asks
  the lists of the filter, and then the manager, which writes the
  question in the queue and waits for the line of the answer.
- 8: the table of the versions said version 13 with the four words of
  parts 3 and 4. Part 3 is version 13 with the word `decide` and
  `cx.ask_ms`; the words `forward`, `process` and `ports` come with
  part 4, as version 14.
- 4.3, a name: an instance that decides is never named `allow`, `deny`
  or `default`, so that what `conns` says of who decided cannot be read
  two ways.

Part 6 was run on the pair the same day (12.3). What the runs said:

- 7: "netstat shows no port of tuntap" is true of what listens, always,
  and of the sockets of the program when nothing is captured: it had
  none, with the adapter up. Under a capture it has a socket of UDP for
  each flow of UDP of the machine, bound to every address with a port
  that the system gave (never the port of the program). The stack
  has been made so since part 1.
- 8: the log says what the file said, and not what the program of before
  read into it. A file of version 8 that names no `transport` makes the
  log say `role`, `port` and `peers`, and not `transport`, although 2.1
  says that the program of before read `wireguard` there.
- 7: the test of the lock for the start of Windows wanted a twin for
  every rule that needs no tunnel. The permit of the program has none by
  design (2.5). The test is corrected; the rules were right.

Before part 4 was coded (2026-12-14), section 5 was read against the
code, with sections 2.2, 2.3, 4, 8, 9 and 13, and with CX `v0.9.0-alpha2`
(`sys/net`). No line of section 4.4 or of section 5.3 has to change.
What the code said otherwise, or what part 4 needed settled:

- 2.2, 5.1, 5.3 (the network of the adapter): before part 4, `Carried`,
  `toInternet` and `forbidden` rejected every address in
  `Options.Adapter`. Now:
  - The address of tuntap in each family that the adapter has is the
    first host address (`network + 1`) of the non-default route of
    `routes` that contains the machine's adapter address of that family
    (`10.10.0.1` in `10.10.0.0/24` on a new installation; `fd00::1` in
    `fd00::/64` for IPv6, since `network + 0` is the RFC 4291
    subnet-router anycast address). If the machine itself holds
    `network + 1` (as an upgraded hub config with `10.10.0.1` does),
    the address of tuntap is `network + 2` (`10.10.0.2`, `fd00::2`). If
    the prefix has no room for two distinct host addresses (longer than
    `/30` for IPv4 or longer than `/126` for IPv6), or no non-default
    route contains the machine's address, tuntap has no address in that
    family.
  - `Carried` and `toInternet` now carry TCP and UDP (and IPv4 UDP
    fragments) to addresses in `Options.Adapter`, except the machine's
    own adapter addresses (`Options.Local`), broadcasts (`.255` and
    directed broadcasts of IPv4 adapter prefixes), and pings (`icmp` in
    the adapter network is never carried). For IPv6 addresses inside
    `Options.Adapter`, `toInternet` does not check `noWay6` (no way to
    the IPv6 internet is needed to reach tuntap's open ports or ask a
    CX program).
  - At tuntap's address (`10.10.0.1`, `fd00::1`), only open ports
    answer (section 5.3): the deny list is asked first, and a matching
    open port is joined directly without asking the allow list or the
    decider. A connection to a port that is not open at tuntap's
    address is refused at once (TCP reset, UDP dropped), asks no
    question, and dials nothing.
  - A connection to any other address in the network of the adapter
    (such as `10.10.0.9` or `fd00::3`) is asked of the lists and of the
    program that decides (section 4.2), which matches the playbook's
    "done when" for `process` and lets both `process` and `forward` run
    without capture. If the decision is `process` or `forward`, it is
    carried out; if the decision is `accept` (from the allow list, the
    decider, or the default), `accept` has nowhere to go because
    `forbidden` still rejects `inAdapter(dst)`, so the stack
    refuses the connection (TCP reset, UDP dropped) without dialing.
- 5.1 (the check of the own port): platform code in `internal/svc`
  (rule C1: `cxport_windows.go`, `cxport_other.go`, pure matching logic
  in `cxport.go`; nothing new outside `vendor/`).
  - On Windows, `GetExtendedTcpTable` (`AF_INET`,
    `TCP_TABLE_OWNER_PID_LISTENER`) names the owning PID of each IPv4
    TCP listener, `GetExtendedTcpTable` (`AF_INET`,
    `TCP_TABLE_OWNER_PID_CONNECTIONS`) names the owning PID of each
    established IPv4 TCP connection, and `GetExtendedUdpTable`
    (`AF_INET`, `UDP_TABLE_OWNER_PID`) names the owning PID of each
    IPv4 UDP socket.
  - A listener or UDP socket is taken only when bound to `127.0.0.1`
    alone: a wildcard listener on `0.0.0.0` (every address) is refused,
    because another process can bind `127.0.0.1:<port>` specifically
    and shadow it, and because `0.0.0.0` exposes the port beyond the
    loopback. Every row matching `127.0.0.1:<own port>` must be owned
    by a PID in the instance's Windows job object (at least one row,
    and no row owned by any process outside the job).
  - PID-to-job matching queries `cxTree.job` with
    `windows.QueryInformationJobObject(..., JobObjectBasicProcessIdList)`
    while holding `cxTree.mu`, so the job handle cannot be closed
    concurrently and no `OpenProcess` is needed.
  - Timing: checked before the connect (for `process` and `port open`,
    and before connecting to an open port), AND of the connection that
    was made after `Dial` succeeds and before any byte is copied: for
    TCP, `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_CONNECTIONS)` looks
    up the peer row `(local=127.0.0.1:<own port>,
    remote=127.0.0.1:<tuntap local port>)` and checks that its owning
    PID is in the instance's job (closing the TOCTOU window if the port
    changed owner between check and connect); for UDP, which has no
    connection row, ownership of `127.0.0.1:<own port>` is re-checked
    after opening the backend socket right before sending.
  - On non-Windows systems (where the check is not built yet, M7 and
    M9), the check fails closed and returns unsupported, so `process`
    and `port open` are refused.
- 5.1 (`process <number> <port>` on the input of the program): reading
  CX `v0.9.0-alpha2` (`t1-cx-library-networkbatch`, `docs/Networking.md`)
  shows that `sys/net` exposes 15 operations (`net.Update` through
  `net.UDPPeerResolve`):
  - For TCP, `sys/net` gives a program nothing of the remote address or
    remote port of an accepted handle (`net.TriggerAccepted` returns
    only the new handle). So with CX `v0.9.0-alpha2` the `<port>` in
    `process <number> <port>` cannot be matched against a TCP handle;
    the line still confirms that tuntap connected and remains ready for
    any program or future `sys/net` that reads peer ports.
  - For UDP, `net.UDPReadFrom` returns an integer `peer` ID assigned to
    the sender's `(ip, port)`, and `net.UDPPeerResolve("127.0.0.1",
    port)` returns that same `peer` ID, so `process <number> <port>`
    does let a UDP CX program match datagrams back to question
    `<number>`.
  - `<number>` is the question number from `ask <number> ...` (no line
    is sent for open-port connections, which have no question). The
    line goes through the `questions` queue (capacity 64, between
    command answers and events, not counted as a lost event). If that
    queue is full (or the process has ended), the line is dropped
    without blocking and logged at most once a second; the connection
    itself is not stalled.
- 5.2 (`forward`):
  - Refused: bad syntax or non-numeric port, port 0, address with a
    zone, IPv4-in-IPv6 (`::ffff:...`), an address in the network of the
    adapter (`inAdapter`), an address/protocol/port named by the deny
    list (`flt.Verdicts(targetAddr, q.Proto, targetPort)`), and
    everything `forbidden` refuses except loopback: unspecified,
    multicast, link-local, broadcasts (including directed broadcasts of
    the machine's interfaces and adapter networks), and the machine's
    own non-loopback addresses (failing closed if interface addresses
    cannot be read). Note that `ownAddresses()` returns loopback
    addresses from `lo`, so `forbiddenForward` explicitly permits
    loopback (`127.0.0.0/8` except `.255`, and `::1`) before checking
    `own`.
  - Loopback: `forward` to loopback uses an unbound socket
    (`Bound.Control` skips interface binding when `dst.IsLoopback()`)
    in the name of the service, with no own-port check. What that opens
    and why it stays (gated behind its own word `forward`, with the
    deny list over it) is in section 13.
  - Ping: both `forward` and `process` of a ping (`icmp`) are refused
    (a ping has no port and `echo.go` relays ICMPv4 alone); the program
    gets `refused answer <number> ...` and the ping gets the default.
  - Address family: the family may change on both `process` (IPv6 to
    `127.0.0.1`) and `forward` (IPv4 to IPv6 or IPv6 to IPv4), because
    the stack terminates one connection and opens a separate OS socket
    for the other end. `lose6` is not called for loopback `::1` dials.
- 4.1 (`reask` on list changes for forwarded connections): `filter.Device`
  sees only packets on the adapter (the original destination). So
  `engine.live` also records the forwarded target `(fwdDst, fwdPort)`,
  and `Engine.reask()` asks `flt.Verdicts` of BOTH the original
  destination and the forwarded target: if a new deny rule names the
  forwarded address/protocol/port, the open forwarded connection is
  closed immediately.
- 5.3 (ports):
  - Open ports are kept on the `Engine` (not inside `forward.Local`, so
    they survive adapter `down`/`up` while the CX process keeps
    running), protected by `portsMu` and keyed by `(proto, port)` with
    value `{id, instance, procID, ownPort}`, where `id` is the number of
    this opening of the port (5.3).
  - Each launched process gets a monotonic `procID` from `cxmgr`;
    `cxmgr.Options.OnEnd(name, procID)` runs in `ended()` after
    clearing `inst.proc` and releasing `m.mu`, and before
    `close(proc.done)`. Thus ports close immediately when a process
    exits, stops (`cx stop`), or restarts (`cx restart`), and a
    concurrent late `port open` cannot survive `OnEnd` nor can a late
    exit remove a restarted process's ports.
  - `port open` refuses (with `refused`): missing `ports` word, own
    port not owned by the instance (or unsupported OS), already at 16
    open ports for this instance, or `(proto, port)` already open. It
    returns `error` for invalid protocol/ports. `port close` closes
    only a port owned by the calling instance (and returns `error`
    otherwise, leaking nothing about other instances). `port list`
    returns `ok <count> <proto>:<port>-><ownPort> ...` for the calling
    instance alone.
  - `conns` records open-port connections with `Verdict: allow`, `By`
    equal to the instance name, and `To` equal to
    `127.0.0.1:<ownPort>` (and `conns` also records `To` for `process`
    and `forward` connections). When a deny rule blocks an open port,
    the filter drops its packets (and `reask` closes any already-open
    connection to it); a closed port at tuntap's address is refused at
    once without adding a `conns` entry or asking the decider.
  - Reachability: open ports are reached by programs of this machine
    alone because tuntap listens on no network card (only inside the
    userspace stack behind the TUN adapter), the CX listener binds
    `127.0.0.1` alone, and Windows does not forward packets by default
    (and blocks forwarding under the WFP lock).
- 4.3, 8 (the words and version 14):
  - Control words are `status`, `lists`, `tunnel`, `decide`, `forward`,
    `process` and `ports` (`config.json` version 14; version 13 and
    older are read as they are).
  - `forward` and `process` without `decide` are **refused** when an
    instance is validated (`config.json`, `cx add`, `cx run`), so a
    misconfigured instance does not silently ignore them. `ports` needs
    no `decide`, and multiple instances may hold `ports` at once.
  - Because an instance with `ports` appears in `By` of `conns` (like
    one with `decide`), an instance with `ports` also cannot be named
    `allow`, `deny` or `default`.
  - When a deciding instance answers `forward` without the word
    `forward`, or `process` without the word `process`, `cxmgr` sends
    `refused answer <number> ...` and the connection gets the default
    of the lists, as in part 3. When the engine refuses a `forward` or
    `process` answer (bad syntax, refused destination, deny list,
    unowned port), the manager sends `error answer <number> ...` or
    `refused answer <number> ...` and the connection gets the default.
- 9 (rule C2): unchanged. `internal/cxmgr` still imports only the
  standard library (`Tree` gains an optional `PortChecker` interface
  checked by type assertion, using built-in types alone),
  `internal/forward` imports only `internal/filter` (receiving
  `TuntapAddrs`, `OpenPort`, `CheckPeer`, and `OnProcess` via
  `Options`), and `internal/svc` implements the Windows port-owner
  check on `cxTree` (rule C1).
- Examples (shipped with the build via `examples/cx` -> `cx/examples`):
  - `examples/cx/process.cx`: listens on `127.0.0.1:<port>`, answers
    `ask` lines with `process <port>`, accepts and answers the
    connection (e.g. a plain HTTP/text reply), and handles `process`
    lines cleanly.
  - `examples/cx/port.cx`: listens on `127.0.0.1:<own port>`, opens a
    port on tuntap with `@tuntap port open tcp <port> <own port>`,
    waits for `ok`, and answers every connection that comes in.
  - `examples/cx/forward.cx`: a small example of its own (keeping
    `decide.cx` simple for accept/block by port), taking `<address>
    <port>` as arguments and answering every TCP/UDP `ask` with
    `@tuntap answer <number> forward <address> <port>`.

Before part 5 was coded (2026-12-14), section 6 was read against the
code, with 2.4, 2.5 and 8. What the code said otherwise, or what part 5
needed settled:

- 2.4, the command and its three forms. `capture on` puts the routes to
  everything into `routes` of config.json and saves them: `0.0.0.0/0`,
  and `::/0` when the adapter has an address of that family
  (`Config.HasFamily`). What the file had besides stays: the network of
  the adapter stays in `routes` (a file with the route to everything
  alone is refused, as since part 1), and a route of a network that an
  administrator wrote by hand stays as it is — it is the network of the
  adapter, and nothing to it is sent on (12.2). The routes of the local
  networks are never in `routes`: they are made in Windows, after the
  adapter is up (below). While the adapter is down, `capture on` writes
  the file alone, and `up` puts the routes on, with the lock, as it does
  today; the answer says that this waits for `up`. While the adapter is
  up, `capture on` applies at once, in this order: the routes are saved,
  the lock goes on (with the rule of the adapter, as `up` makes it, so
  that the packets of the machine do not go by the card while the routes
  are still the old ones), then the address, the routes, the DNS servers
  and the metric of the adapter are set again from the file
  (`netcfg.Configurer.Apply` on the adapter that is up, which replaces
  the routes of the family), and then the routes of the local networks
  are made. The adapter is not taken down and up: what was made through
  it goes on. `capture off` takes the routes to everything out of the
  file; while the adapter is up, the routes are applied first and the
  lock goes off after them (nothing goes around the adapter while the
  route to everything is still on it), and the routes of the local
  networks go with the routes that replace them. Neither form changes
  the kill switch: it says what happens when the adapter goes down by
  itself, and capture says nothing of it. `capture` alone says whether
  the traffic of the machine is captured, as `kill-switch` alone says
  whether the kill switch is on.
- 2.4, what `capture on` says before it cuts. The answer of the command
  says, in plain words, that nothing comes into the machine from
  outside while the capture is on, so that a session from another
  machine ends there (and the answer of this very command may not reach
  it); and, when the lists let nothing out (the default is "deny", the
  allow list has no rule, and no instance decides), that nothing leaves
  the machine. It does no more than say it: no consent is asked, no
  timer is armed, and the kill switch is not turned on. What the answer
  says is what the lock does, as it does it at every `up` (2.5): the
  blocks of the lock are in both directions, and what comes in from
  outside stops with them.
- 2.4, `dns`. Neither form changes a DNS server. The servers of the
  adapter are those of the file, and under capture, with none there, the
  defaults (`Config.Servers`); they go on the adapter when the routes
  are applied, and go off with capture off, as `setDNS` has it.
  (Changed on 2026-12-23: the defaults go, and the servers of the file
  stay. One that only the route to everything reached gets a route of its
  own at `capture off`, and loses it at `capture on`:
  `docs/design/M7-macos.md`, 4.1.)
- 2.4, the routes of the local networks. They are made for capture,
  while the adapter is up: one for each network that the machine is in
  by a card that is up, read from the addresses of the machine of that
  family (`GetUnicastIPAddressTable`); not the adapter, not the
  loopback, not a link-local one. Of IPv6 they are made only when `::/0`
  is in `routes`, for without it nothing of IPv6 comes to the adapter.
  The route is made with the metric 0, and under capture the adapter
  itself has the metric 1 (M6, the preferred metric): its way is smaller
  than the way of a card, whose metric is larger. Windows follows it
  (12.1, item 2). Which of them are on the adapter is kept
  while it is up, so that exactly those are taken off — at `down` (the
  routes of the adapter are flushed, and they go with them), at
  `capture off`, and when the machine goes to another network: the
  callbacks of Windows say that the table changed (as `netcfg.Bound`
  asks them), and what is on the adapter is made the same again — a
  network that is gone is taken off, one that is new is made. A route
  that cannot be made keeps the capture as it is: the lock stops the
  local network, and `status` says it as a warning, as a firewall rule
  that cannot be made is said today.
- 6, the words. What a person reads says "capture": `status` prints
  `Capture: on/off` in the place of `Full tunnel: on/off`, and the
  sentences of `kill-switch` name the capture where they named
  full-tunnel mode; the window says it in the places where it said
  full-tunnel mode; the documents follow (Step 4). Of the API, one name
  changes: `Status.FullTunnel` becomes `Status.Capture`, and its field
  of JSON `full_tunnel` becomes `capture`. Nothing else changes name:
  `kill_switch`, `lock`, `dns` and the kinds `tunnel` and `conns` of the
  events keep theirs, and the control word `tunnel` of a CX instance
  keeps its, as section 6 says.
- 6, `status` says which instance decides. `Status` gets `Decider`
  (`decider`), the name of the instance that decides, and "" when none
  does: the manager knows the one (`theDecider`), as it knows whether
  there is one (`AnswerIsDecide`). The traffic of the machine is
  captured when the routes have a route to everything, as
  `Status.FullTunnel` said; while the adapter is down the field says
  what `up` will do, as it did.
- 6, `cx list`. `CXStatus` gets two fields. `Ports` (`ports`) is the
  open ports of the instance, as the texts that `@tuntap port list`
  names them (`tcp:8080->7007`), a list also when it is empty. They are
  the ports of the process that runs: they go when it ends
  (`OnEnd`), so the entries that the engine has for the instance are its.
  `Decides` (`decides`) says that the instance decides now: it has the
  word `decide`, and its process runs. Nothing in the window or in the
  CLI opens or closes a port: a program does that.
- 6, the window. The tab of the traffic shows who decided (`by`) and,
  for a connection that was forwarded, processed, or that came to an
  open port, where it went (`to`). The notes under a program name the
  words `decide`, `forward`, `process` and `ports` as they name `status`
  and `lists` today, and show the open ports. The sheet that adds a rule
  takes a protocol and a port after the network (left open in part 2),
  and the check of an address reads a rule with them. The sheet "This
  machine" has the row of the capture, with a button that turns it, as
  the kill switch has; the box that asks before a change asks for it, as
  for every change of the window.
- 8: part 5 adds no field to config.json: the routes say the capture, as
  they did, and the words of the control of an instance are complete
  since version 14. The version stays 14.

The documents of part 5 are README.md, docs/TUTORIAL.md, docs/USING.md,
docs/BUILD.md and docs/README.md, and the proposal a version 3
(playbook, part 5); docs/HISTORY.md tells the milestones, and says
nothing of the parts. Pictures: the ones of the window are to be taken
again with the build of part 5, on the hub, without capture, and the
hub put back after (steps.txt, M6): the tab of the traffic with who
decided and where a connection went, the notes under a program with
the new words and its ports, the sheet of a rule with a protocol and a
port, and the sheet "This machine" with the row of the capture. None
was taken in the runs of part 5 (12.6): the hub has a console session,
but a window cannot be started in it from the SSH session, and the
guest control of VirtualBox is for the client, not the hub. Which
pictures are missing is in docs/steps.txt. They were taken on
2026-12-16, at the end of M-Fixing: on the client, without capture, in
the session of its desktop, and docs/USING.md shows them. The window
while the capture is on is in no picture.

Part 5 was coded after that, and run on the pair (12.6). What the
coding changed, or what it needed settled:

- 2.4: `capture on` completes the networks of the adapter. On a
  machine with an address of IPv6 and no network of that family in
  `routes`, the file with `::/0` would be refused
  (validateAdapterNetworks), so the network that is usual for the
  family is added (`fd00::/64`, as the error of such a file says it),
  and the same for the address of IPv4. What an administrator wrote
  beside them stays.
- 2.4: the routes of the local networks are made with the metric 0,
  and under capture the adapter itself has the metric 1 (M6, the
  preferred metric): the way of the adapter is smaller than the way of
  a card, whose metric is larger. Shown on the pair (12.6, run 2).
- 2.4: the capture applies on the adapter that is up — the lock on
  first, then the address, the routes, the DNS servers and the metric
  of the file on the adapter that is up, then the routes of the local
  networks — and the adapter is not taken down and up. `capture off`
  applies the routes first and takes the lock off after them,
  whatever the kill switch says: the administrator asked, as at
  `tuntap down`.
- 6: `cx list` says "decides of the connections the lists do not
  name" and the ports of the instance in its text, under the
  instance, as `cxDetails` says the words of the control; `-json` has
  the fields `decides` and `ports` (a list, also when it is empty).
- The refusal of a connection of TCP that is being made is a reset
  with the sequence of the SYN (the commit before this part): the
  reset of `Complete(true)` carries the sequence 0, and the stack of
  Windows does not take it (12.6). It is the refusal of part 3, read
  against the machine.

### 12.6 What the runs showed of part 5 (2026-12-14)

The client (WINDOWS-10-VIRT) was restored from
`C:\ProgramData\tuntap-demo\mfix3-backup` before the runs (12.5) and
the build of part 5 was installed as the service, with the network of
the adapter alone in `routes`, the default deny and no rule, the kill
switch off, and the adapter up. The client's clock runs about half an
hour behind the build machine's; the tasks of the runs fired at the
clock of the client, and every run waited for the machine to answer on
SSH again before the next one was armed.

**The task that unlocks.** A task as SYSTEM, with two triggers — a set
minute and the start of Windows — runs `tuntap down` and then the stop
of the service. It was shown to work by itself once: `capture on`,
nothing else, the machine stopped answering on SSH (the lock lets
nothing in from outside, as the answer of the command says), the task
ran at its set minute (Last Result 0), and the machine answered again.
The answer of `capture on` was in the file of the run, word for word.

**Run 1, capture on and off.** `allow add 0.0.0.0/0` first, then
`capture on`: the answer says that the traffic is captured, that
nothing comes in from outside, and that what the lists let through
leaves by the card. `status` says `Capture: on`, `Kill switch: off`,
`Lock: on`, `DNS: 1.1.1.1, 8.8.8.8`, and `Routes:` the route to
everything next to the network of the adapter. `curl
https://example.com/` came 200 with 577 bytes in 0.7 s, and `conns`
has the connections of the page, decided by the allow list, the names
looked up through the adapter. `capture off`: the routes to everything
are off, `status` says `Capture: off`, and `route print` has no
default route left. A first attempt without the allow rule let nothing
out: the answer said so, and `conns` shows the flows of DNS denied by
the default — as the answer says, and as the playbook has it.

**Run 2, the local network.** `allow add 192.168.1.0/24`, `capture
on`: the page of the hub, `192.168.1.138:8099` — inside the network
that the machine is in by its card — loaded through the adapter: 200,
21 bytes, in 0.09 s, and `conns` has
`allow allow 10.10.0.2:63904 -> 192.168.1.138:8099`, the source the
address of the adapter. `deny add 192.168.1.138/32 tcp 8099`: the same
page then timed out — dropped, nothing answers; **deny wins**.
`deny remove`, `capture off`, and `route print` has neither a default
route nor a route of the local network left. **Windows follows the
route of the local network into the adapter** (12.1, item 2), and
exactly the routes that capture made are gone with it.

**Run 3, part 4 under capture.** forward: a connection of the machine
to `93.184.216.34:80` came out at `192.168.1.138:8099` — the page of
the hub came back (200, 21 bytes), the hub saw it come from
`192.168.1.141` (the card), and `conns` says
`allow forward 10.10.0.2:60794 -> 93.184.216.34:80 to
192.168.1.138:8099`. process: a connection to the same address was
answered by the program of the instance (200), and `conns` says
`allow process ... to 127.0.0.1:60810`. A forward to a place that the
deny list names is refused —
`refused answer 1 the deny list names 192.168.1.138:8099` — and the
connection gets the default: `curl` read "could not connect", and
`conns` says `deny deny ... to 192.168.1.138:8099`.

**Run 4, cx list and status.** Under the capture, with an instance
that decides (`examples/decide.cx`) and one that opens a port
(`examples/port.cx`): `cx list` says under the instances
"decides of the connections the lists do not name" and
"ports tcp:8080->62985"; `-json` has `decides` and `ports`. `status`
says `Capture: on` and `Decides: decider`. A page of the internet
loaded through the decider (200; it accepts 80 and 443), the open port
answered at `10.10.0.1:8080` ("hello from cx port", 200), and after
`cx stop opener` a new connection was refused at once.

**The refusal of a closed port.** The reset of part 4 (14) was read
with a capture of packets on the adapter (`pktmon`): the reset of the
sequence 0 that `Complete(true)` sent arrived at the stack of Windows
under a millisecond after every SYN, and the stack of Windows still
read its SYN as not answered — five SYNs half a second apart, and
"refused" at about 2.1 s. The same with the firewall of Windows off.
The reset that the fix sends, with the sequence of the SYN, arrives as
fast; the client's stack takes it at its own pace. (The same two
seconds were in the run of part 3, 12.4, and were read as the budget
of the retries of Windows there.)

**The tests of Windows, at `-test.cpu=1,2`, one package after
another:** api, cli, cxmgr (all but the rule C2 of the source tree),
device, engine (the one of the order of the decision failed under the
fresh copy and passed alone; the reason is in 12.7), filter, forward, ipc (with the service stopped),
lock, netcfg, program, server, sign, state, svc (all but the version
of cx of the source tree), desktop. tools-build and tools-check want
the source tree, as in parts 1 to 3.

**What did not run:** the page in a browser under capture, the leak
test with a capture of packets outside the machine, and the kill
switch with the server killed. They ran on 2026-12-15 (12.7). IPv6 under capture (the
pair has no way to the IPv6 internet). The window on the pair, and the
pictures of the window (12.5): no picture was taken. A hub of this
build: the hub ran its program of before, and only the rule of the
firewall of the page server of the runs and the page server itself
were on it, and were taken off after.

**At the end both machines are as they were before part 3, by hash**
(the demo program `38072ab4…`, `config.json` `F1360F40`, and the key
of 12-07 on the client), and every task, rule, route and folder of the
runs is gone on both.

What the runs on the pair showed is in 12.1, of part 2 in 12.2, of part 6
in 12.3, of part 3 in 12.4, of part 4 in 12.5, of part 5 in 12.6, and of
what was fixed after it in 12.7.

### 12.7 What the runs showed of the fixes (2026-12-15)

**The test of the order of the decision.** It had failed once in part 5
and passed alone. It was run on the client over and over at
`-test.cpu=1,2`: 6 of 52 runs failed, in two ways. "The log says nothing
of the refused answer": the question had run out of its 2000 ms before the
program of the test answered it. "The queue of the questions took one
more": the pipe to the program was taken for full, and then the program
read what was in it, once, as it started. Both are one thing: a process
that was started does not read yet, on the client sometimes for seconds,
and the test did not wait for it. It waits for the first answer of the
program now.

Of tuntap it says what 4.5 has: the instance that decides is asked from
the moment that its process is started, and while it does not answer yet,
a connection waits for the time limit and gets the default.

**What the check of the owner of a port costs.** The owner is asked for
every datagram, on its way to the program and back (5.3). Asking Windows
takes about 0.21 ms on the client (a Core i5-4200U, two processors), and
about 5.6 ms when the machine has 1000 more sockets of UDP open, for
Windows gives the whole table each time
(`BenchmarkOwnsListener` in `internal/svc`). So an open port of UDP, or a
flow that a program processes, carries at most some 4700 datagrams a
second one way, and on a machine with very many sockets about 180. For
questions of DNS that is enough; for a stream it is not. (Later on that
day an answer of Windows was made good for 100 ms, 5.1. What a datagram
takes since then is in 12.8.)

**The runs on the pair.** The program was built from the ZIP file of the
commit 9ab38b1, for windows/amd64: `tuntap.exe` has the SHA-256
`a156f86455448b49aeaec3b730b30a35392c7941b8fc4ae2739cdc148642e9c1`.
Everything ran on the client, a virtual machine on the hub with Windows
10 (build 19045), in the network 192.168.71.0/24: the client is
192.168.71.165, the hub 192.168.71.164. The capture was never on on the
hub. The times are those of the client on 2026-12-15; its clock was
1.57 s ahead of the one of the hub.

The packets were captured on the hub with pktmon, at two places: at its
Wi-Fi card, which carries what the client sends to the network, and at
its IP stack, for what the client sends to the hub itself does not go
over the card. Before and after each run the client sent 15 marked
datagrams past tuntap, to the hub, to the gateway and to 1.1.1.1, and
the capture had to show all of them: 30 of 30 in both runs below. So
what is not in the capture was not sent.

- **The task that unlocks**, as SYSTEM, for a set minute and for the
  start of Windows. It was shown to work by itself with the kill switch
  off (the client did not answer on SSH from 13:29:37 to 13:32:19) and
  with it on (13:33:07 to 13:35:53), before any other run. It was armed
  for every run under capture, and after each of them the machine
  answered on SSH before the next one began.
- **A page in a browser under capture** (13:39:21 to 13:40:05). Edge was
  started by a task of the user in the session of the user, and opened
  https://example.com/. The title of its window was "Example Domain", and
  its log has the answer 200. `conns` had three connections to
  172.66.147.243:443, `allow`, from 10.10.0.2, ports 54929, 54938 and
  54959. The capture on the hub has the same three, from 192.168.71.165,
  ports 54941, 54946 and 54960, each with the name example.com in its
  first packet with data, and with the bytes that `conns` counted. In the
  picture of the window the body of the page is white; it is the same
  with the capture off, so it is the screen of the virtual machine. A
  second Edge without a window drew the whole page under capture.
- **The leak test** (13:52:54 to 13:53:52, with the lock on). In the 58.0
  seconds from "capture on" to "capture off" the hub saw 382 packets of
  the client: 380 of TCP, UDP and ping, every one to an address and a
  port that `conns` has with `allow`, and 2 requests of ARP. In that time
  pages were loaded, also by Edge, and these tried to leave around the
  adapter, from the address of the card: two connections, three rows of
  pings, 300 marked datagrams, a ping and a question of DNS by a route of
  their own to 8.8.4.4, and pings of IPv6 to the hub and to every machine
  of the link. None of them is in the capture.
- **The kill switch** (13:54:22 to 13:55:33). The server was killed with
  the switch on at 13:54:29.9, and was kept from starting. In the 36.4
  seconds until it was started again the hub saw one packet of TCP, a
  reset of 40 bytes 0.1 s after the kill, with which Windows ended a
  connection that the dead program had open, and two requests of ARP.
  Nothing is in it of the pages, the pings and the 360 marked datagrams
  that were tried. After the start the adapter needed 21 s, and until
  then nothing left but ARP: the first try to make it failed, for the
  adapter of the dead program was still there ("Cannot create a file when
  that file already exists"), and the next one, a second later, made it.
  Then a page loaded again.
- **The program that decides is put aside** (13:57:20 to 13:58:38, under
  capture, with no rule that names the hub). `decide.cx` accepted a
  connection to a server on the hub, 192.168.71.164:443, which sends back
  every line. The client sent a line every 200 ms. The program was
  stopped at 13:57:29, and an endless loop was started in its place at
  13:57:34, which used one processor. The connection went on: 298 lines
  went there and back in 67 s, the slowest in 104 ms, and the hub has
  them on one connection. While no program ran, a new connection got the
  default, "deny", in 0.5 to 10 ms. While the endless loop was asked, 20
  tries of new connections got it after 2001 to 2070 ms, 2006 ms on
  average, with `cx.ask_ms` at 2000. Windows tries four times, so the
  program of the machine read "refused" after 9.5 s.
- **A `config.json` of version 9**, written by the program of the commit
  f30e26f, the last one of that version. The first began as the file that
  the client had: the role client, one peer, three rules in the allow
  list, one in the deny list, and a CX instance that starts with the
  server. The second began as the file of the hub: the role hub, three
  peers, two rules and one, and two CX instances. The log said once, at
  the first start, what was left out: "role ("hub"), port (51820),
  transport ("wireguard"), peers (3), "remote" of 2 CX instances". The
  lists and the instances were there, the one with autostart ran, and the
  file that was saved is of version 14, with the lists and the instances
  and nothing of the rest. The next start said nothing of it.
- **The tutorial**, from its first command to its last, on the client
  with tuntap taken off before: install, the lists, the capture, the kill
  switch, the window, each of the CX programs, uninstall. Every command
  did what the tutorial says. What was corrected in it: what `conns`
  shows of a connection that the deny list names, the "(run)" in the list
  of the instances, the two seconds until a program reads "refused", and
  the programs of `cx run` that stay in the list until they are removed.
- **The test of the order of the decision**, as it is now: 458 runs on
  the client, 200 at one processor and 258 at two, and none failed.

**What did not run:** IPv6 to the internet under capture, for the pair
has no way to it; Windows 11; a picture of the page in the window of the
browser, which needs a screen that is not the one of this virtual
machine.

### 12.8 What the runs showed of the deny list in `conns`, and of the owner of a port (2026-12-15)

The program was built from the ZIP file of the commit c654b4a, with the
network denied, for windows/amd64: `tuntap.exe` has the SHA-256
`4f19858455659d06293c93d0a9c32b3b15917bdd1f91945f7ab6a5ca012f51bc`.
Everything ran on the client of 12.7 (Windows 10, build 19045, two
processors), and the times are those of the client. The capture was never
on on the hub, and the kill switch was never on.

**The tests**, at `-test.cpu=1,2`: filter, state, cli, desktop, svc,
forward and engine, none failed. Those of svc ran with the `cx.exe` of the
program. Twelve of svc and two of desktop left themselves out: most of
them install something on the machine or need the session of a user.

**What the owner of a port costs for a datagram now**
(`BenchmarkOwnsListener` in `internal/svc` and
`BenchmarkWhosePortForADatagram` in `internal/engine`; three runs each, of
3 s):

| | As the machine is | With 1000 more sockets of UDP |
| --- | --- | --- |
| One question to Windows, 12.7 | 0.21 ms | 5.5 to 5.9 ms |
| One question to Windows, this run | 0.26 to 0.31 ms | 6.5 to 6.7 ms |
| A datagram, when Windows is asked for each | 0.25 to 0.28 ms | 6.5 to 8.0 ms |
| A datagram, the way it takes now | 0.0011 ms | 0.0012 to 0.0013 ms |

The last row is of datagrams that come one right after the other, and the
questions that fall into that time are in it: one in 84 ms. So for
datagrams a port is asked of at most 12 times in a second, however many of
them and however many flows go there. What a new flow asks comes to that.
A flow with fewer datagrams than 12 in a second asks for each, as before.

**Under capture.** The task that unlocks, as SYSTEM, for a set minute and
for the start of Windows, was shown to work by itself first: the capture
was on from 16:12:17, the client did not answer on SSH, the task began at
16:15:01, and the client answered at 16:15:06. Its second trigger, the
start of Windows, was not shown.

- **A page over `http://`** (16:15:53 to 16:16:02), with the rule
  `0.0.0.0/0 tcp 80` in the deny list and `0.0.0.0/0` in the allow list.
  `curl http://example.com/` got nothing in 8 s; `https://example.com/`
  answered 200 in 0.4 s. `conns` printed:

      Verdict  Dir  Protocol  Source           Destination        First seen  Last seen  Packets  Bytes
      allow    out  tcp       10.10.0.2:50902  104.20.23.154:443  1s ago      0s ago     24       6.7 kB
      deny     out  tcp       10.10.0.2:50899  172.66.147.243:80  5s ago      2s ago     3        156 B
      deny     out  tcp       10.10.0.2:50898  104.20.23.154:80   9s ago      6s ago     3        156 B

  Two connections, for curl tried both addresses of the name, and three
  SYNs in each. With the rule out, the page answered 200.
- **The pings** (16:16:03 to 16:16:40). Each is one entry, and each reads
  `icmp echo request`: one to 203.0.113.5, which a rule of the deny list
  names, `deny`, 3 packets of 3 sent; one to 1.1.1.1, `allow`; one to
  8.8.8.8 that a new rule of the deny list closed after four answers, and
  one to 9.9.9.9 that was closed after four answers because the rule of
  the allow list was taken out, both `deny` from then on, with the six
  requests that got no answer counted too; and one to 1.0.0.1 with no
  rule, `deny (default)`.
- **A program that decides** (16:16:40 to 16:17:09), with no rule in the
  allow list that names the internet. `decide.cx` was asked six times
  before the rule `0.0.0.0/0 tcp 80` came into the deny list, and once
  after it, for the page over `https://`; the page over `http://` in
  between has its entries with `deny`. The same program, changed for the
  run so that it writes every question down, has no question with the
  port 80 in its log while the rule was there, and has one as soon as the
  rule was out.

**Flows of UDP to a CX program** (16:22:23 to 16:23:14, without capture).
CX has sockets of UDP (`net.UDPListen`), and two programs were written for
the run; they are not shipped. One opened the port 8081 of UDP, the other
decided and answered `process`. A program of the client sent 3000
datagrams to each and waited for each answer: all 3000 came back right
from both. tuntap had one socket on 127.0.0.1 for the flow, and none right
after `cx stop`, before anything was sent again. Another program then took
the port on the loopback that the CX program had had, and the same socket
of the client sent 20 datagrams more: none came to it.

**What did not run:** the leak test, the kill switch and the other runs of
12.7, for the lock, the routes and the sockets of the stack did not
change; Windows 11.
