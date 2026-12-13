# CX and the tunnel: design note

> **2026-12-13.** The tunnel between machines was taken out of tuntap with
> M-Fixing, part 6, and with it the parts of this note that needed it. The
> note is kept as it was written (docs/design/M-Fixing.md, section 7).

- Date: 2026-12-12. Author: the M6 maintainer.
- Status: written before the code, at the owner's request of the same
  day ("start implementing 1 to 4 and remote. One by one."). The boss has
  not answered question 7 of the proposal (which of the four uses of CX
  he needs); the owner asked for all four, and for one more that the
  proposal does not have. Each part is one change, and what was shown of
  it is written under it here, with its date.
- Windows only, as everything of CX until M7 and M9. Nothing here is
  different code on another system, but nothing here ran on one.

## 1. What it is about

The proposal (section 10) asks how a CX program should use the tunnel,
and gives four uses:

1. Supervised only, with no link to the network.
2. Its own network traffic goes through the tunnel.
3. It receives events from the server.
4. It controls tuntap, as the CLI does.

M4 built the first. This note is for the other three, and for a fifth
thing that the owner asked for:

5. A machine asks another machine of the tunnel to start a CX program
   there: the client asks the hub.

One thing stays out, as the boss wrote in his first message: "main path
doesn't goes through cx". No packet waits for a CX program, in none of
the five. A CX program that decides who may pass does it with 3 and 4
together: it is told of a connection, and it changes the lists. The
filter does the work, and the change holds from the next packets on.

> 2026-12-14, M-Fixing, part 3: only the first packet of a connection
> waits for a CX program, and for a bounded time
> (docs/design/M-Fixing.md, sections 4 and 9). What is above was true
> when it was written, and is the rule for the events and the control
> still.

Rule C2 stays as it is: `internal/cxmgr` and the packet path
(`internal/device`, `internal/filter`, `internal/transport`) import
nothing from each other, and the test of the rule is not changed.

Everything new is off until an administrator switches it on for one
instance, in `config.json` or with `cx add`. An instance without the
new settings runs as it did in M4.

## 2. Use 1: supervised only

Built in M4 (`docs/design/M4-cx-manager.md`). The server starts, stops,
restarts and logs a program. The program gets no packet and no event, and
its input is empty. Nothing to do.

## 3. Use 2: the program's own traffic

A CX program opens sockets with the library `net` of CX (`sys/net`),
when its instance has `net` in `enable`. Its process is a process of the
machine as any other, so Windows sends what it sends where the routes
say: to an address of the tunnel through the adapter, and with a full
tunnel everything through the hub. The lists decide what passes, as for
every program.

So this part is a proof and not new code in the server: two programs in
CX, one that listens and one that connects, run by the service under the
account of CX (S4-01), first on one machine and then on two, through the
tunnel. What the proof finds is fixed with it.

What is not made: a setting that keeps a program to the tunnel only. It
would be a rule of the firewall for each process. It is not asked for.

**What was shown (2026-12-12).** The two programs are
`examples/cx/echo-server.cx` and `echo-client.cx`; the build puts them,
with `hello.cx`, in the folder `cx/examples` next to the program, so that
`tuntap cx run examples/hello.cx` works after an install.

- The tests `TestTwoCXProgramsTalkOverTheNetwork` and
  `TestACXProgramOpensNoSocketWithoutTheLibrary` (`internal/svc`) run
  the two with the real cx and the manager. They passed on the Mac, and
  on the hub (Windows 10, 19045) as an administrator and as SYSTEM,
  where the process is `LOCAL SERVICE` with the token of S4-01: that
  account listens and connects. Without `net` in `enable` cx ends with
  12 and nothing listens.
- On the pair, with the service of this build on both machines and a
  split tunnel: the server ran on the hub at `10.10.0.1:7007` (`cx.exe`
  of `NT AUTHORITY\LOCAL SERVICE`), the client on the client. Its log:
  "connected to 10.10.0.1 port 7007", "got back: hello through the
  tunnel", code 0. `conns` on the hub had the connection, allowed, in
  and out.
- With `deny add 10.10.0.2` on the hub the client ended with the code 4,
  "nothing came back in 10 seconds", and `conns` on the hub had its
  packets with `deny`.
- The other way round, the server on the client at `10.10.0.2:7008` and
  the client on the hub: the same lines, code 0.

One thing was found and is in the example: a program that ends without
closing its connection leaves the other side with a connection that
broke, on Windows, where macOS says that it was closed. The client
closes its connection now, and lets one more update of `net` send that.

Not run: a CX program under a full tunnel with the network lock on. The
rule of the lock that permits the tunnel names no program and no user
(`internal/lock`, "on the tunnel"), so it holds for the process of a CX
instance as for every other; that is read, not shown.

## 4. Use 3: events

**The setting.** An instance has `events`, a list of the kinds it is
told of. None is the default.

| Kind | The lines |
| --- | --- |
| `tunnel` | `event tunnel up`, `event tunnel down` |
| `peers` | `event peer online <address>`, `event peer offline <address>` |
| `conns` | `event conn open <verdict> <direction> <protocol> <source> <source port> <destination> <destination port>`, and the same with `close` |

**How a program gets them.** As lines on its standard input, which the
server holds already. A CX program reads a line with `os.InputLineRead`.
A line is plain text, its words with one space between them, and no
longer than 512 bytes. The address of a peer is its address in the
tunnel. A port is 0 where the protocol has none.

When a process starts, the first lines say how things are: the tunnel,
and each peer that is online. After that a line comes for each change. A
connection is told when it is first seen and when it leaves the table;
those that were there before the process started are not told.

**Where they come from.** Not from the packet path. One goroutine of the
engine looks once a second at what `status` and `conns` read (the state
of the adapter, the handshakes of the peers, the connection table) and
sends what is different from the second before. It only runs while a
running instance wants events. So an event comes up to a second after
the fact, and a connection that came and went within one second, and
left the table, may not be told at all. The table keeps a connection for
minutes, so that is rare.

**A slow program.** Each process has a queue of 256 lines and one
goroutine that writes them. The server never waits for a program: when
the queue is full, the event is dropped and counted, and the next line
that fits is `event lost <n>`. No copy of a packet is ever sent: an
event names addresses and ports, as `conns` does, and no content.

**As built (2026-12-12).** `events` is a field of an instance
(`config.json` version 6), `-events tunnel,peers,conns` of `cx add` and
`cx run` sets it, and `cx list` shows it. The lines are made in
`internal/engine/cxevents.go` and given to the processes by
`internal/cxmgr/events.go`. Three things are more exact than what is
said above:

- The goroutine of the engine is there from the start of the server to
  its end. Each second it asks the manager which kinds a running process
  is told of. While there is none, it looks at nothing, and it forgets
  what it saw.
- A process reads how things are at the first look after its start, so
  up to a second after it. Only the kinds that were asked for are looked
  at: the handshakes are not read for a program that names `tunnel`
  alone.
- The close of a connection is told also when the connection was there
  before the program started, so a program can read a `close` without
  the `open`. Two entries of the table that read the same, as two types
  of ICMP between two addresses, are one connection for a program. When
  the tunnel goes down the table goes with it, and each connection is
  told as closed.

**What was shown (2026-12-12).**

- The tests of the manager run real processes that read a real pipe
  (`internal/cxmgr/events_test.go`): a process reads the lines of its
  kinds and no other; one that names no kind has no queue; a program
  that never reads keeps nobody waiting, 200,000 lines to it take less
  than a second, and its stop is a stop like every other; one that reads
  late reads `event lost <n>` exactly where lines are missing. The tests
  of the engine hold the lines against the adapter, the handshakes and
  the connection table (`internal/engine/cxevents_test.go`).
- With the real cx (`internal/svc/cxevents_test.go`), on the Mac and on
  the hub as SYSTEM, where the process is `LOCAL SERVICE` with the token
  of S4-01: `events.cx` reads each line as it comes, and the end of the
  input at the stop. A program that never reads was stopped in the five
  seconds of every stop: on Windows the goroutine that writes to it
  waits in its write, and the close of the pipe ends that.
- On the pair, under the service: `watch` on the hub read `event tunnel
  up` and `event peer online 10.10.0.2` at its start; after a ping from
  the client `event conn open allow in icmp 10.10.0.2 0 10.10.0.1 0` and
  the same `out`; after `tuntap down` on the hub `event tunnel down`,
  `event peer offline 10.10.0.2` and a `close` for each connection;
  after `up` again `event tunnel up` and, when the client was back,
  `event peer online 10.10.0.2`. A run on the client with `-events
  tunnel` read `up`, `down`, `up` and nothing else. At the stop each
  program printed that its input ended.

Not waited for on the pair: a peer that goes offline because its
handshake is three minutes old. It is the rule of `status`, and a test
holds it.

## 5. Use 4: control

**The setting.** An instance has `control`, a list of what it may ask.
None is the default.

| Word | What the program may ask |
| --- | --- |
| `status` | `status`, `peer list`, `allow list`, `deny list` |
| `lists` | `allow add <rule>`, `allow remove <rule>`, `deny add <rule>`, `deny remove <rule>` |
| `peers` | `peer add <public key> <address> [endpoint]`, `peer remove <public key>` |
| `tunnel` | `up`, `down` |

Nothing else can be asked: not the kill switch, not another CX instance,
not a file.

**Until two findings of the security review are fixed (section 9,
2026-12-13), `tunnel` and `peers` are not to be given to a program on a
client that is in, or can be put in, a full tunnel.** As built today, the
`down` of a program takes the network lock off although the kill switch
is on (CXT-06), and with `peers` a program changes the hub (CXT-08).

*(2026-12-13, later: both are fixed, and the warning above is of the
program before the fixes. As built now:*

- *The `down` of a program is not the `down` of an administrator. In a
  full tunnel with the kill switch on, the adapter goes down and the
  lock stays, as when the service dies: nothing leaves the machine until
  the tunnel is up again. `config.json` still says that the tunnel is to
  be up. The answer says that the lock stays. Without the kill switch
  there is no lock to keep, and it is as `tuntap down`.*
- *`peer add` and `peer remove` are for a program of a hub alone. On a
  client they are `refused`, with the adapter up or down: the one peer
  of a client is its hub.*
- *So "not the kill switch" is true now of what the words do, and not
  only of the commands. Section 9 has the rest.)*

**How a program asks.** It prints a line that begins with `@tuntap ` on
its standard output, as `@tuntap deny add 10.10.0.9`. The server reads
the output of every process already. The line goes to the log of the
instance as every line does, so `cx logs` shows what the program asked.
For an instance without `control` it is a line of output and no more.

**The answer** is one line on the standard input of the program:

- `ok`, or `ok` and what was asked for, as the rules of a list;
- `refused` and the reason: the instance may not ask this;
- `error` and the reason: it is no command, or the command failed.

Answers and events share the input. An answer never begins with
`event`.

**The limits.** A command is one line of at most 1024 bytes. A process
may ask 10 times a second, and 20 at once; more is refused. The commands
of a process are done one after another, by one goroutine of the
manager, and at most 16 wait. Every command is in the log of the server,
with the name of the instance and what came of it.

**What it does not open.** The local API stays closed to the process
(S4-01): it has no handle of the pipe and cannot open one. The words
are checked by the server, in the process of the server. A program
cannot give itself a word: `config.json` is closed to it.

**As built (2026-12-12).** The field is `control` of an instance
(`config.json` version 7), `-control status,lists` of `cx add` and `cx
run` sets it, and `cx list` shows it. The lines of the output are read
in `internal/cxmgr/control.go`, and the commands are done in
`internal/engine/cxcontrol.go`, by the functions that the local API
calls for the same words. These things are more exact than what is said
above:

- A command is a whole line of the standard output that begins with
  `@tuntap ` at its first byte. A line of the standard error is never
  one. Every byte goes to the log of the instance as before.
- The answers are: `ok state=<up or down> role=<hub or client>
  address=<address> peers=<count> online=<count>` for `status`; `ok
  <count> <rule> <rule> …` for a list; `ok <count> <public
  key>,<address>,<online or offline> …` for `peer list`; `ok` alone for
  what changes something. An answer is at most 4096 bytes. A list that
  is longer is cut after a whole item, and the count is that of all.
- A command has 30 seconds. An error of more than one line is said in
  one, and a control character in it is a space.
- Answers have a queue of their own to the input of the program, and go
  before the events that wait. A full queue loses lines as that of the
  events does, and the program reads `event lost <n>`.
- What is over the limits is answered at once (`refused more than 10
  commands a second`, `refused 16 commands wait already`), and not after
  the commands that wait. So the answers come in the order of the
  commands only for a program that asks one, reads the answer, and asks
  the next. The log of the server says that commands were refused for
  the limits once a second, and not for each.
- A command that is too long, or that has a character in it that is no
  plain text, is answered with `error` and is not looked at.
- What the engine answers is checked by the manager before it is
  written to the program: one line, at most 4096 bytes, that begins
  with `ok`, `refused` or `error`. So nothing that a command says can be
  read as an event.

**The stop of a program that reads its input (2026-12-12).** A stop
closes the input and then asks the process to end. On macOS and Linux
the asking is SIGTERM, and a CX program cannot catch it: it ended before
it read that its input was over. A program that is told events, or that
may ask, now gets half a second to end by itself after the close, and
is asked then. The half second is part of the five seconds of a stop,
and a program that reads no input is asked at once, as before. On
Windows nothing changes: the close of the input was all a process is
told there.

One fault was found by this and is fixed. On macOS a stop could fail
with "operation not permitted": the program had ended at the same
moment, by the end of its input, and macOS says that of a process group
in which every process ended and none was waited for yet. The stop now
waits for the wait in that case, and it is no error
(`internal/svc/cxproc_other.go`). The test is in
`internal/svc/cxstop_test.go`; it failed in one run of three before.

**What was shown (2026-12-12).**

- The manager (`internal/cxmgr/control_test.go`): the lines of the
  output are found however the output is cut into writes, and the log
  gets every byte; the limits hold; with real processes a command comes
  to the one who does it with the name of the instance and its words,
  the answer is read by the process, and an instance without `control`
  is never asked. An answer that is no line is not given on.
- The engine (`internal/engine/cxcontrol_test.go`): each of the twelve
  commands does what the CLI does; each is refused without its word,
  whatever other words the instance has, and nothing changes then, in
  the tunnel or in `config.json`; what is no command, and a wrong count
  of words, is an error of one line.
- With the real cx (`internal/svc/cxcontrol_test.go`), on the Mac and
  on the hub as SYSTEM: `control.cx` prints its line, reads the answer,
  and ends with the code 0 or 1 by it.
- On the pair, under the service. On the hub, `cx run -control status
  examples/control.cx status` read `ok state=up role=hub
  address=10.10.0.1 peers=1 online=1`, and `peer list` and `allow list`
  their lists. With `-control status` the command `deny add 10.10.0.2`
  was `refused`, with `-control status,lists` the command `down` was,
  and `kill-switch off` was an `error` with all four words; the deny
  list stayed empty and the tunnel up. Without `-control` the line was
  printed and nothing came back. With `-control lists` the program put
  `10.10.0.2` on the deny list: `config.json` had the rule, and two
  pings of the client to the hub timed out. The program took the rule
  away, and the ping was answered again. With `-control peers` a peer
  was added, `peer list` named it as offline, and it was removed. An
  instance saved with `-control status,lists` had `"control":
  ["status","lists"]` in `config.json`, now version 7; `-control
  status,cx` was refused by `cx add`. On the client, `-control tunnel`
  took the tunnel down and up again, and `status` said `state=up
  role=client` after it. The log of the server on the hub has a line
  for each command, as `cx control: asked "deny add 10.10.0.2": ok`.

Not run: a program that asks faster than the limits, under the real cx.
The tests of the manager hold the limits.

## 6. The remote start

**The setting.** An instance has `remote`, a list of addresses in the
tunnel. A peer with one of these addresses may start, stop and restart
the instance, and read its state and its log. None is the default. A
run of `cx run` is never open to another machine: only an instance that
the administrator of this machine saved.

*(2026-12-12, as built: the word `any` in place of the addresses opens
an instance to every peer of this machine, and `cx open` and `cx close`
change the list afterwards. See "As built" below.)*

**The listener.** While the tunnel is up and at least one instance has
`remote`, the server listens on TCP, on the address of this machine in
the tunnel and on no other, at the port `cx.remote_port` of
`config.json` (51821 when it is not given). It is the first port besides
the UDP port of a hub that the program opens. The rule of the tunnel in
Windows Firewall lets it in on the adapter only, and the lists of the
filter say which peer reaches it.

**Who asks.** The administrator of the other machine types
`tuntap cx remote <address> list|start|stop|restart|logs [name]`. His
CLI asks his own server over the local socket, as every command does,
and his server asks this machine through the tunnel.

**The proof.** That a request comes from an address of the tunnel says
which machine sent it, and no more: every program on that machine can
open a connection through the tunnel. So the request must come from the
server of that machine, which alone has its private key.

1. The asker sends its public key. The answer is a number that is used
   once (32 random bytes), kept for 30 seconds. *(As built: the number
   lives as long as the connection, at most ten seconds, and both sides
   give one. See below.)*
2. The asker sends the command with a proof: HMAC-SHA256 over the
   number, the command, the name and the count of lines. The key of the
   HMAC is made from the secret that the two machines share by their
   keys of WireGuard (X25519 of the own private key and the other's
   public key), with HKDF-SHA256 and the two public keys, under a label
   of this use.

The machine that is asked checks, in this order: the connection comes
from the address of a peer of `config.json`; the public key is that
peer's; the number is one it gave to this address and is not used; the
proof; the instance is a saved one and names the address in `remote`.
What is refused is refused with one answer, whatever the reason, so that
a peer does not learn which instances there are.

**The limits.** A request is at most 4 KiB, an answer of `logs` at most
200 lines. Eight connections at once, ten seconds for each, 64 numbers
alive at once and 4 for one address. *(As built: no table of numbers;
eight connections at once and two of one address.)* No `.cx` file is
sent: a peer runs
what the administrator of this machine put in his folder and saved as an
instance, with the arguments he gave it. Every request is in the log of
the server, with the address it came from.

**As built (2026-12-12).** The protocol is the package
`internal/remote`, and what the server does with it is
`internal/engine/cxremote.go`. `config.json` is version 8 with it.

*Who may ask is managed on the machine that is asked.*

- A new instance is open to nobody. This is the default on a hub and on
  a client: no client starts a program of the hub until the
  administrator of the hub says so, for that instance.
- `tuntap cx add -remote 10.10.0.2,10.10.0.3 <name> <file.cx>` opens
  the instance to these peers when it is made.
- `tuntap cx open <name> <address> [address ...]` opens a saved instance
  to more peers. `tuntap cx close <name> <address> [address ...]` takes
  it away from them, and `tuntap cx close <name>` from everybody.
- `any` in place of the addresses is every peer of this machine: on a
  hub, every client it has, also one that is added later. It is one
  word for the administrator who wants that, and it is not the
  default. `any` means every peer, and not every machine: the proof
  below is asked of each.
- `tuntap cx list` says who an instance is open to. A change is saved
  in `config.json` and holds from the next request on; the process of
  the instance is not touched by it.
- A list has at most 16 addresses. An address is one address of a peer
  in the tunnel, of either family; a network is refused, so that
  nobody opens an instance to more than he reads.

*The protocol.* Lines of JSON on one connection:

    asker  {"tuntap":"cx-remote/1","key":"<public key>","number":"<32 bytes>"}
    asked  {"number":"<32 bytes>"}
    asker  {"command":"start","name":"worker","lines":0,"proof":"<32 bytes>"}
    asked  {"instances":[...],"lines":[...]}   or   {"error":"..."}
    asked  {"proof":"<32 bytes>"}

and `{"refused":true}` in place of any line of the machine that is
asked. It differs from the design above in four things:

- The number belongs to the connection. A connection has ten seconds
  to ask, and its number is gone with it. So no number is kept for 30
  seconds, and there is no table of numbers to fill.
- Both machines give a number, and each proof is over both.
- The answer has a proof too, over both numbers and the answer. Without
  it a program of the other machine that listens at the port, when its
  server does not, could answer for the server: "it is running". The
  asker takes no answer without the proof. A refusal has none, and a
  refusal says nothing.
- The key of the proof has a direction: the public key of the asker
  goes into it first. The key of "A asks B" is not the key of "B asks
  A".

*The limits.* Eight connections at once and two of one address; one
more is closed without a line. A request is at most 4 KiB. The asker
waits 30 seconds for the answer, since a stop takes up to five. `logs`
gives the last 50 lines, and at most 200 with `-lines`; an answer is at
most 256 KiB, and a log that is longer loses its oldest lines.

*Requests one after another (2026-12-12, after the first check of the
CI on Ubuntu).* The machine that is asked counts a connection until the
goroutine of the connection ended, which is a moment after the answer
was sent. A machine that asked again at once could find its two places
still taken, and the request was closed without a line. A test of the
engine did so on the runner of the CI: with one processor every time,
with two about one time in ten, and on the two Windows machines never,
as a request through the tunnel takes longer than that moment. Now the
asker returns only after the other machine closed the connection, and
that machine frees the place before it closes: a request of a row is
never counted with the one before it. The asker waits two seconds at
most for the close, as it has its answer already. The limits are as
they were. The test is
`TestRequestsOfOneMachineOneAfterAnotherAreAllTaken`; without the wait
it fails every time.

*What is refused.* One answer, whatever the reason: the address is of
no peer; the key is not that peer's; the proof is wrong; there is no
instance of the name; it is a run; it is not open to this peer. `list`
is refused the same way for a peer that nothing is open to. The log of
the server says the reason, at most once a second, with a count of the
ones it did not say.

*What a peer is told.* Of an instance: its name, its state, when it
started and ended, its exit code, and whether something is wrong with
it. Never its file, its arguments, its libraries, its words of
`control`, or the text of an error, which can name files of this
machine. When a command that the peer may ask fails, it is told that
the instance "runs already", or that the log of the server of this
machine says why.

*Who can be asked.* A peer of the machine that asks: a client asks its
hub, and a hub its clients. A client cannot ask another client, since
it has no key of it; asking through the hub is not built.

*The listener.* On each address of the machine in the tunnel, so on
two for a machine with addresses of both families. The server looks
once a second: it listens while the tunnel is up and a saved instance
is open to somebody, and closes the port when not. An address that
Windows does not have yet is tried again, and the log says so once.

*The private key.* It is read for each request and cleared after it,
as for the tunnel. The server keeps no copy for this use.

*The window.* `cx open`, `cx close` and `cx remote` are commands that
change something, so the window asks before it runs one, as for every
such command.

**What was shown (2026-12-12).**

- The protocol (`internal/remote/remote_test.go`): a request and its
  answer over pipes and over TCP; every kind of refusal gives the same
  bytes; a request that is sent a second time is refused; the key of
  one direction is good for no other; a change of any field of the
  request, or of the answer, breaks the proof; the limits of the
  connections hold; many refusals are few lines of the log; `Close`
  waits for what is being done. With the race detector too.
- The list of an instance (`internal/cxmgr/remote_test.go`, and the
  tests of `internal/state`): what a list may name; `any`; opening and
  closing; the change while the process runs, which is not touched; a
  run that names peers is refused; a file of version 7 is read with
  every instance open to nobody.
- The engine (`internal/engine/cxremote_test.go`), with a hub and two
  clients, each a server of its own, and the tunnel between them in
  memory: list, start, log, restart and stop from the client; the
  refusal for an instance that is not open, for one that is not there
  and for a run, all with one sentence, and nothing started; open to
  one client, to both, to one again, to `any`, to nobody, with
  `config.json` following; a machine that is no peer, and one with the
  address of a peer and another key, are refused under `any`; the port
  is open only while the tunnel is up and an instance is open; another
  program at the port of the hub cannot answer for it.
- On the hub as SYSTEM: the tests of the protocol, with TCP of
  Windows, and of the list.
- On the pair, under the service. On the hub `cx add -enable net
  -remote 10.10.0.2 echo-server examples/echo-server.cx 10.10.0.1
  7007`, and `hello` with no `-remote`. The hub then listened at
  `10.10.0.1:51821` and `[fd00::1]:51821`, and at nothing before. On
  the client `cx remote 10.10.0.1 list` named `echo-server` and not
  `hello`; `start echo-server` said `running`; a program of the client
  (`echo-client.cx`) connected to it through the tunnel and read `got
  back: hello through the tunnel`; `logs echo-server` gave the four
  lines of the hub's program; `restart` and `stop` did that. A second
  `start` said `10.10.0.1 says: the instance "echo-server" runs
  already`. `start hello`, `logs hello` and `stop nobody` gave the one
  refusal. The port answered at `10.10.0.1` and not at `192.168.1.138`,
  the address of the hub in the network.
- The management, on the pair. After `cx close echo-server` on the hub
  nothing listened, and the client was told that the hub cannot be
  reached at the port. After `cx open hello any` the client listed and
  started `hello` and read `Hello World!` from its log, and
  `echo-server` was refused. After `cx open hello 10.10.0.2 10.10.0.3`
  and `cx close hello 10.10.0.2` the client was refused, list and
  start. After `cx open hello 10.10.0.2` and a restart of the service
  of the hub, the hub listened again and `cx list` said `open to
  10.10.0.3, 10.10.0.2`: the list is in `config.json`, now version 8.
- With `10.10.0.2` on the deny list of the hub the client reached
  nothing of it, the port neither; without it, again. With the tunnel
  of the client down `cx remote` said so and sent nothing. `cx remote
  10.10.0.3 list` on the client said that no peer has the address.
- The other way: the client saved `hello` with `-remote 10.10.0.1`,
  listened at `10.10.0.2:51821`, and the hub listed and started it and
  read its log.
- The log of each server has a line for each request, as `cx remote:
  10.10.0.2 asked to start "echo-server": it is running` and `cx
  remote: 10.10.0.2 is refused: it asked to start "hello", and no saved
  instance of that name is open to it`.

Seen on the way, and not of this change: after the restart of the
service of the hub, the client reached the hub again after about 25
seconds (its ping timed out too), and the two requests in that time
said that the hub cannot be reached.

Not run: two clients on real machines (the pair has one; the test of
the engine has two); a request to the address of IPv6 of the hub (the
allow list of the pair has the network of IPv4 only); the limits of the
connections against the real service; the commands through the window.

## 7. config.json

Each part adds one field to an instance, and the remote start one to
`cx`. A file of an older version has none of them and is read with
none. As the playbook says (section 5.5), each change of the file is a
new version with its step: 6 with `events`, 7 with `control`, 8 with
`remote` and `cx.remote_port`.

*(2026-12-12: all three are built, and the file is version 8.)*

## 8. For the security review

- A program with `control` changes the lists or the peers of the
  machine. It is the administrator who gives it the word, for one
  instance. The program is still code from others.
- The remote start lets another machine start a program here. What it
  can start is fixed by the administrator of this machine.
- The proof of the remote start uses the keys of WireGuard for a second
  purpose. The label and the two public keys go into the key of the
  HMAC, so that it is good for nothing else.
- Events tell a program who talks to whom, as `conns` tells an
  administrator. The kind `conns` is the one to give with care.
- macOS and Linux: not run. The account of CX there is M7 and M9.

Added with the remote start (2026-12-12):

- The port of the remote start is the first TCP port that the server
  opens. It is open only at the addresses of the tunnel, and only while
  an instance is open to somebody. What it reads before the proof is
  two lines of at most 4 KiB, from at most eight connections.
- `any` opens an instance to every peer, also one that is added later.
  It is given by the administrator, for one instance, and it is not the
  default.
- A peer that may start an instance starts it as often as it likes.
  What runs then is the file and the arguments that the administrator
  of this machine saved, with the rights he gave it: with `control`
  too, when the instance has it.
- A CX program cannot ask for the remote start, or change who an
  instance is open to: `control` has no word for it.
- The answer is proved as the request is. A refusal is not, so a
  program at the port can make the asker read "refused", and no more.

## 9. The two machines after the runs (2026-12-12)

The runs of sections 3 to 6 were made on the Windows pair (the hub
192.168.1.138 and the client 192.168.1.141), with the build of each
commit installed as the service. Before the first run the three folders
of tuntap on each machine were copied, and their files (SHA-256 and
size), their rights, the services, the tasks, the PATH, the networks,
the adapters and the routes were written down.

After the last run each machine was put back from the copy, and
compared with what was written down: on each, 11 of 11 files and 13 of
13 rights are the same, the PATH and the networks too, the service
`tuntap` and its adapter are gone, no rule of tuntap is in the firewall
of Windows, and nothing listens at the port 51821. The folder of the
runs (`C:\ProgramData\tuntap-s6b`) and its four tasks on the hub are
removed. No run of this note locked the client: its tunnel was a split
one with the kill switch off, so no dead man's switch was armed.

**2026-12-12, later: the build is installed on both machines for the
demo.** At the owner's request the machines are not as they were any
more. The program built from the commit 8a4f273 (a clean checkout:
`vcs.modified=false`; SHA-256 of `tuntap.exe` begins `38072ab419fdffd4`)
is copied to `C:\Program Files\tuntap` on the hub and on the client,
and `tuntap install` was run on each. The `config.json` that each
machine had, of version 1, was kept: the hub at 10.10.0.1 with the
client as its peer, the client at 10.10.0.2 with the hub at
192.168.1.138:51820, a split tunnel, the kill switch off. One thing was
added on each, with `tuntap allow add 10.10.0.0/24`: a file of version
1 has an empty allow list, and nothing passes then. Both files are
version 8 now. The service runs and starts with Windows, the client
made its handshake, and each machine answers the ping of the other
through the tunnel. No CX instance is saved.

The three older programs of 2026-12-07 (`tuntap-cli.exe`,
`tuntap-gui.exe`, `tuntap-server.exe`) are still in the folder and are
not used. Before the install the three folders of tuntap were copied to
`C:\ProgramData\tuntap-demo\backup` on each machine, with what was
there written down in `out\before.txt`; `jobs\restore.ps1` in that
folder puts a machine back and compares.

**2026-12-13: the security review of these parts is done, on the code
and on the two machines.** A second reader went through events, control
and the start from another machine from a manual written for it, on
2026-12-12, and through the
18 fixes of S4, S5 and S6 that nobody had read again: every finding is
closed by reading, and the tests pass. Then, on 2026-12-12 and 13, the
eleven checks by hand were made on the Windows pair, with a build of the
commit read. **It fails on
two high findings**, both found in a full tunnel with the kill switch
on, and both in the control of section 5:

- **CXT-06.** With the word `tunnel`, a program asks `down`, and the
  network lock goes although the kill switch is on. Everything then
  leaves by the card. The `down` of the control is the `down` of an
  administrator (`internal/engine/cxcontrol.go:94`), and for an
  administrator the lock goes: he asked to leave the tunnel.
- **CXT-08.** With `tunnel` and `peers`, a program takes the place of
  the hub: it asks `down`, `peer remove`, `peer add` with a key and an
  endpoint of its own, and `up`. The rule that refuses another endpoint
  while the adapter is up in a full tunnel
  (`internal/engine/peers.go:219`) is not asked while the adapter is
  down. From then on the only way out of the client is a tunnel to the
  endpoint of the program.

Both are to be fixed before the release. Until they are, a client that
is in, or can be put in, a full tunnel should have no CX instance with
the word `tunnel`, and none with `peers`. Section 5 says "Nothing else
can be asked: not the kill switch": that is true of the commands, and
not of what the word `tunnel` does today; section 5 changes with the
fix. Six low findings are open. One was found in the run, CXT-07: a
program of any account that holds `config.json` open to read makes a
change that is saved fail, and nothing is left apart.

The two decisions of the manual are in the record. One word of an
administrator is enough for `conns`. And it is right that a program with
a word is not asked each time, because the administrator says yes to
the command that gives the word; but the window should show that an
instance has a word, and today it shows nothing of the words of
control, of the kinds of events, nor of the peers that may start the
instance (CXT-01). That matters more now: the two words that go around
the lock are given where the window says nothing of them.

What else the run showed: under the lock, a CX program with `net`
reaches its hub in the tunnel and nothing by the card; the other ten
checks of part B hold. The tests of the lock ran on the client (33
pass). Both machines were put back as they were, by SHA-256, and
nothing of the run is left on them.

**2026-12-13, later: the findings of that review are fixed.** All eight:
the two high ones and the six low ones. The reviewer has not read the
fixes, and the program with them was not run on the pair as the
installed service; the tests that need Windows ran on the client. The
record of the review has the same list, with what differs from what
it proposed.

| Finding | Made | Test |
| --- | --- | --- |
| CXT-06 (high) | The `down` of the control leaves the lock on while the kill switch is on, and leaves `Up` in `config.json` as it is: it is the tunnel going down, not the machine leaving it. The answer and the log say so, and the log names the instance that asked | `TestAProgramWithTheWordTunnelKeepsTheLock`, `TestTheDownOfAProgramIsADownWithoutTheKillSwitch` |
| CXT-08 (high) | The control refuses `peer add` and `peer remove` on a machine that is no hub, with the adapter up or down. When the role cannot be read, it refuses too | `TestAProgramCannotChangeTheHubOfAClient` |
| CXT-01 | The bridge gives the page `control`, `events` and `remote` of an instance. The window prints them under the log of the program, and the box of `cx start` and `cx restart` says them before the yes | `TestThePageIsToldWhatAnInstanceMayAsk`, `TestTheBoxOfAStartSaysWhenTheServiceDoesNotAnswer`, `TestTheNotesUnderAProgramSayWhatItMayAsk` |
| CXT-02 | The goroutine of the commands looks first whether the instance was stopped, in every turn, and again after it took a command | `TestACommandThatWaitsIsNotDoneAfterTheStop` (it fails without the fix) |
| CXT-03 | A program reads the reason of a failure only when the fault is in what it asked (the answers 400, 404 and 409 of the API). Everything else is one fixed sentence, and the reason goes to the log of the server | `TestNoAnswerOfTheControlNamesAFile` |
| CXT-04 | The help and BUILD.md say of `any`: "also one that is added later" | none |
| CXT-05 | One making for every key of the secret of a pair (`internal/key`, `Derive`): one salt, the use in the info. The proof of a start from another machine is made so, and the keys of the tunnel over SSH. The secret is cleared after use. **Both machines need the same build for `cx remote` from here on** | the vectors in `internal/key`, `internal/remote` and `internal/transport/ssh` |
| CXT-07 | A rename that is refused because a program holds `config.json` open is tried again five times in 0.8 s; then it is the error as before, and the old file is whole | `TestAChangeIsSavedWhenAReaderIsThereForAMoment`, `TestAReaderThatStaysFailsTheChangeAndLeavesTheFileWhole`, and on Windows with a real reader `TestAChangeIsSavedWhileAProgramReadsTheFile` |

What the record proposed and was not made: that `cx add` and `cx run`
refuse `tunnel` and `peers` for one instance (the second half of the fix
of CXT-08, with the test `TestAnInstanceHasNotTunnelAndPeers`). The
record gives it as the measure "until then", until the control itself
refuses; the control refuses now, on every client. On a hub a program
may have both words: a hub has no hub to lose.

