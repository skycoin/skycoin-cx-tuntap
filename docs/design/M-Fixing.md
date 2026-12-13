# M-Fixing: the adapter ends in a program, and CX decides: design note

- Date: 2026-12-13. Author: the maintainer.
- Status: written before the code, as the playbook asks, and not
  reviewed yet. Nothing of it was run.
- 2026-12-13, before part 1: sections 1, 2, 8, 9, 12 and 13 were read
  against the code by one who did not write the note, and before part 2
  section 3. What that changed is in section 14, and only that was
  changed. Sections 4 to 7 were not read against the code: they are for
  the parts after.
- It follows the playbook, "M-Fixing". What the boss wrote, how it is
  read (F1 to F5), the six parts and the "done when" list are there, and
  are not said again here. This note says how each part is made.
- Four questions are open with the boss (section 11). The note is
  written on the reading of the playbook: a CX program is asked once for
  a connection, and it gets the connection and not the packet.
- Windows only, as everything until M7.

## 1. The way of a packet

Today:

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

### 2.1 Until part 6: `"transport": "none"`

`config.json` has `"transport"`, with `wireguard` or `ssh`. It gets a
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

When the lists change, every open connection is asked of them again. One
that the deny list names now is closed. One that the allow list had
accepted, and that no rule names any more, is closed too. One that a
program accepted stays, unless the deny list names it.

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
  wait there. The flow is noted as waiting, and its first datagrams are
  kept, 8 at the most; what comes beyond is dropped. At most 64 flows
  wait.
- A ping: the first request is kept. At most 16 wait.
- The time limit is `cx.ask_ms` in `config.json`: 2000 when it is not
  given, and from 100 to 10000. After it the connection gets the
  default. The log of the server says at most once a second how many
  questions were not answered in time.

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
instance), and for `forward` and `process` where it went.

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
  the adapter that goes up and down. The kind `peers` goes with part 6.
- The window has no tab of the peers. The tab of the traffic shows who
  decided, and the notes under a program show the new words, as they
  show the words of control today.
- Three examples in `examples/cx`, shipped with the build: one that
  decides by the port, one that processes a connection and answers it,
  and one that opens a port.
- The documents say what tuntap is (playbook, part 5).

## 7. Part 6: what is taken out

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
- From `vendor/`: the packages `device` and `conn` of wireguard-go, and
  the package `ssh` of `golang.org/x/crypto`, with what only they
  needed.
- Kept, as the playbook says: the packages `tun` and `ipc/namedpipe` of
  wireguard-go and `winipcfg`. None of them has the WireGuard protocol
  in it.
- The commit before part 6 gets a tag.

## 8. config.json

Each part that changes the file is a new version, with its step from
the one before (playbook, section 5.5).

| Version | With | What is new |
| --- | --- | --- |
| 10 | part 1 | `"transport": "none"`, which a new installation has. A file of version 9 or older that names no `transport` is read as `wireguard` (section 2.1). With `none`, a route that is not to everything has the address of the machine (section 2.2) |
| 11 | part 2 | a rule of the lists with a protocol and a port |
| 12 | parts 3 and 4 | the words `decide`, `forward`, `process` and `ports` of an instance, and `cx.ask_ms` |
| 13 | part 6 | the fields of section 7 are gone |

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
  questions 1 and 4.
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

| Question | If the answer is not the reading of this note |
| --- | --- |
| 1. Once for a connection, or every packet? | Sections 4.1 and 4.5 change: every packet would wait for a line of a program, and the way of the lines is too slow for that |
| 2. TUN alone, or TAP too? | A second kind of adapter is added, with another driver on Windows. Nothing here is undone |
| 4. The packet, or the connection? | Section 5.1 changes, and section 1: the stack would not end the connection |
| 5. What comes from outside too? | A part is added, with rules of the firewall (section 10). Nothing here is undone |

Parts 1 and 2 are the same whatever the answers are.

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
  out on the hub's own line in R6 too.)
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

| Test | No adapter | Part 1 | Part 1, with the fix of 14 | R6, all traffic |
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

## 13. For the security review

- A CX program is code from others, and it is asked about every new
  connection that the lists do not name. It learns where the programs
  of the machine connect to, as the kind `conns` of the events tells it
  today.
- `forward` sends a connection of the machine to another place. A
  program with that word can put itself between a program of the
  machine and its server. It is the administrator who gives the word,
  for one instance.
- `process` and the ports: the check of the own port (section 5.1).
- The permit of the lock for the program has no address (section 2.5).
- The limits of what waits (section 4.5), and an answer for a number
  that the program was not asked.
- The deny list over every answer, and over a `forward`.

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
  larger queue is against the bound of S6-07 (what 4096 flows hold);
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
  - With a tunnel, until part 6, every packet goes on by itself. A later
    fragment that a rule without a port or the default lets by crosses
    the tunnel, with the first fragment of its datagram denied by its
    port. At the other end it completes nothing.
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

What the runs on the pair showed is in 12.1, and of part 2 in 12.2.
