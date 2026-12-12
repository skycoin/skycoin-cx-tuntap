# CX and the tunnel: design note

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
   once (32 random bytes), kept for 30 seconds.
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
alive at once and 4 for one address. No `.cx` file is sent: a peer runs
what the administrator of this machine put in his folder and saved as an
instance, with the arguments he gave it. Every request is in the log of
the server, with the address it came from.

## 7. config.json

Each part adds one field to an instance, and the remote start one to
`cx`. A file of an older version has none of them and is read with
none. As the playbook says (section 5.5), each change of the file is a
new version with its step: 6 with `events`, 7 with `control`, 8 with
`remote` and `cx.remote_port`.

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
