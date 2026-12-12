# The tunnel over SSH: the second transport

Written 2026-12-12, with the code. It is not security-reviewed yet
(section 9).

## 1. What it is, and when to use it

tuntap moves the packets of its adapter between the machines through a
*transport*. The first is WireGuard, which sends UDP. Some networks let
no UDP pass: a hotel, an office, a mobile line with a strict firewall. On
such a network the tunnel of WireGuard never comes up.

The second transport carries the same packets inside an SSH connection,
which is a connection of TCP. It is Option D of the design proposal
(section 6), with Go's own SSH library and no program from outside.

**Use WireGuard when you can, and SSH when UDP does not pass.** A tunnel
over TCP stalls on a line that loses packets: the outer connection sends
a lost packet again, and everything behind it waits. WireGuard does not
have that.

Nothing else of tuntap changes with the transport: the adapter, the
lists, the full tunnel, the kill switch, the hub that forwards, the CX
programs, the window and the commands are the same.

## 2. How to switch it on

In `config.json`, on **both** machines of a pair, which for a hub means
on the hub and on every one of its clients:

    "transport": "ssh",

Then `tuntap down` and `tuntap up` on each. A file without the line has
`"transport": "wireguard"`, and so has every file of a version before 9.

- `port` is then a **TCP** port of the hub, and the endpoint of a client
  names it: `203.0.113.7:51820`. The number can stay the same.
- A router before the hub must send that TCP port to the hub.
- The hub's rule in Windows Firewall is made for TCP by the service, in
  the place of the one for UDP.
- A machine on SSH and a machine on WireGuard do not hear each other:
  one speaks TCP, the other UDP. `tuntap status` then shows the peer as
  not online.

`tuntap status` says which one a machine uses:

    Tunnel:   over SSH (TCP)
    TCP port: 51820

A client shows `TCP port: (none)`: it listens nowhere, it dials its hub.
With WireGuard the status is as it always was (`UDP port: ...`), and has
no line `Tunnel:`. In the JSON of the status (`tuntap status -json`, the
local API) `transport` is `"wireguard"` or `"ssh"`, and `tcp_port` is
there for a hub on SSH; `udp_port` is 0 on SSH.

## 3. Who dials

A peer that has an endpoint in `config.json` is dialed, at that
endpoint. A machine with a port listens on it and takes the connection
of any of its peers. So a client dials its hub, and a hub waits for its
clients, as with WireGuard. A hub leaves the endpoint of a client out,
as the manual says: with one it would dial the client, where nothing
listens.

When a connection ends, the machine that dialed dials again: after 1
second the first time, then after twice as long each time, 30 seconds at
most, and each wait up to a quarter longer by chance, so that the
clients of a hub that came back do not all arrive in the same moment. A
dial that works starts the count again. So after a short break a client
is back in a second or two, and after a long one it can take up to about
40 seconds from the moment the hub listens again. A dial has 10 seconds.

A peer has one connection. When a second one of the same peer comes in
(the client's line changed, and the old connection is still open), the
newer one stays and the older is closed.

## 4. The keys

**A peer is its public key, as with WireGuard. `config.json` has nothing
new for SSH: no host keys, no user names, no `known_hosts`.**

The two machines of a pair can compute one secret that nobody else can:
X25519 of the private key of the one with the public key of the other.
WireGuard uses the same secret in its own way. From it both machines
make, with HKDF-SHA256, three keys for the pair. The salt is `tuntap ssh
transport v1`; the info is the name of the key, a zero byte, the public
key of the machine that listens and the public key of the machine that
dials:

| Key | Kind | What it is for |
|-----|------|----------------|
| host key | Ed25519 | The machine that listens shows it. The machine that dials takes this key and no other |
| user key | Ed25519 | The machine that dials signs with it. The machine that listens takes this key and no other |
| hint key | 32 bytes | See below |

So each side proves to the other that it has the private key of its
machine, with the plain means of SSH: a host key and public-key
authentication. Everything after that is SSH as the library does it. The
key exchange is `mlkem768x25519-sha256` (or `curve25519-sha256`), with
keys that are fresh for each connection, so a private key that leaks
later does not open what was recorded before. The ciphers are
`chacha20-poly1305` and `aes256-gcm`. The user name is `tuntap`; no
password is ever taken.

A public key that would give every machine the same secret (a point of
low order) is refused when the peers are set.

**The hint.** A hub has many peers, and must show the host key of the
right pair before it knows who is there. The machine that dials says it
in the first line it sends, the SSH version line, which has room for a
comment:

    SSH-2.0-tuntap 3f0c…(32 hex digits)…9a41…(32 hex digits)

The first half is a random number, new for each connection. The second
half is the HMAC-SHA256 of it under the hint key of the pair, cut to 16
bytes. Only the two machines can make it or say whose it is. The hub
tries its peers and finds the one. A line with no hint, or with the hint
of no peer, gets a host key that is made for that moment and no key is
taken from it: a machine that is no peer cannot tell from the answer
whether a hint was the one of a peer.

What a machine on the way sees: that the connection is SSH, that the
program is tuntap, and the hint, which is different every time and names
nobody. It does not see the public key of either machine.

A hint can be sent again by who recorded it. The hub then shows the host
key of that pair, and takes no key from the sender: it has no user key.
So who recorded a connection can learn later that the hub still has that
peer, and nothing more. The hub keeps no list of the hints it has seen.

## 5. The packets

The machine that dials opens one channel, `packets@tuntap`. Each packet
of the adapter goes into it with its length before it, in two bytes. The
server gives a connection nothing else: no shell, no command, no
forwarding, and a second channel is refused.

- A packet of the adapter goes to the peer whose networks have its
  destination, the longest network first. A packet of a peer is given to
  the adapter only when its source is in the networks of that peer. That
  is the "allowed IPs" of WireGuard, done here by the transport. The
  lists of tuntap (the filter) stand before the adapter as always.
- Each peer has a queue of 256 packets. A packet for a peer that is not
  connected, or whose queue is full, is dropped: one slow client does
  not hold the others, and the programs above see a lost packet, as on
  any network.
- Packets that wait go out together in one write.

## 6. Who is there

Each machine asks the other inside the connection whether it is there
(`there@tuntap`), every 25 seconds, and the other answers. A connection
that gives no answer in 10 seconds is closed, and dialed again: a
connection of TCP can be dead for minutes before the system says so.

"The last handshake" of a peer in `tuntap status` is the end of the SSH
handshake, or the last time since that the peer asked or answered. A
peer is "online" by the same rule as with WireGuard: heard in the last 3
minutes. So the status still says "online" for up to 3 minutes after a
connection ended; the log says at once that it ended.

## 7. What a hub does with machines that are no peers

A TCP port that the internet reaches is tried by many machines. The hub:

- gives a connection 10 seconds for the whole handshake;
- has at most 32 connections in their handshake at once, and at most 4
  from one address: one more is closed at once;
- lets a connection try 3 keys;
- says in the log once a minute, at most, how many were refused.

## 8. What follows in the rest of the program

- **`config.json`** is version 9, with `transport`. A file of an older
  version is read as WireGuard and is written as version 9 at the next
  save.
- **The firewall rule of a hub** (`tuntap`, inbound) is for the TCP port
  with SSH and for the UDP port with WireGuard. There is one rule: one
  goes in the place of the other when the transport is changed.
- **The network lock** of a full tunnel lets `tuntap.exe` itself reach
  the hub, and nothing else. With SSH that exception is for TCP to the
  address and the port of the hub, and not for UDP. It names the program
  and its account as before, so another program on the client cannot use
  it.
- **The routes** of a full tunnel keep the hub outside the tunnel, as
  before: that part never knew the protocol.
- **The status**, the window ("This machine") and the API name the
  transport and the TCP port.

## 9. What it does not do, and what is open

- **No security review yet.** The WireGuard transport is a library that
  many people read. This one is ours: the making of the keys, the hint
  and the framing are new, and nobody but the author has read them. Use
  it knowing that. The review is the next step for it (README).
- **A line that loses packets** makes it stall (section 1). It was not
  measured on such a line.
- **It does not hide.** The first line says `SSH-2.0-tuntap`, and the
  server gives no shell: who looks sees that it is no ordinary SSH
  server.
- **Whether a program of another account can take the TCP port** of a
  hub that is up was not tried. For the UDP port of WireGuard the
  program asks Windows for the port exclusively; the listener here is an
  ordinary one of Go. Such a program could not answer as the hub: it has
  no key of a pair.
- **It does not find a way through NAT.** One of the two machines must
  be reached at an address and a TCP port, as the hub is. That is as
  with WireGuard here.
- **The secret of a pair is the same for both transports.** The keys
  made from it here are apart from what WireGuard makes (another hash,
  another salt), and the private key of the machine is the one secret of
  both: who has it has the machine, with either transport.
- **One connection per peer**, and all packets of a peer wait behind one
  another in it.

## 10. The vendored code (rule D3)

No new module: `golang.org/x/crypto v0.59.0` was in `go.mod` already,
for wireguard-go, and is a direct dependency now. Three of its packages
are new under `vendor/` (33 files, 14,756 lines of Go): `ssh`, with
`ssh/internal/bcrypt_pbkdf`, and `blowfish` and `cryptobyte`, which it
imports. `go mod vendor` made them from the versions that `go.sum`
names, and changed no file that was there. BSD-3, no cgo, maintained by
the Go authors.

**Proven (2026-12-12):** `vendor/` is byte for byte what `go mod vendor`
makes of `go.mod` and `go.sum`. The modules were downloaded once into
an empty module cache, where every download is checked against
`go.sum`; `go mod vendor -o` wrote the tree to another folder, with the
network off, and `diff -r` with `vendor/` found nothing.

What our code calls: `ssh.NewServerConn`, `ssh.NewClientConn`,
`ssh.NewSignerFromKey`, `ssh.FixedHostKey`, the channel and the requests
of a connection, and the names of the algorithms. The library is given
only Ed25519 keys and the two key exchanges and two ciphers of section
4; its code for passwords, certificates, agents, key files, RSA and
DSA is compiled and not used.

## 11. What ran

**On the build machine (macOS), 2026-12-12.** The tests of the package
(`internal/transport/ssh`): two machines carry packets both ways; a hub
gives each client its own packets; a machine that is no peer is not
connected; a client takes only the host key of its pair; an SSH client
gets no shell; the client dials again after the hub came back; a peer
that did not change keeps its connection; a peer that does not answer is
cut off; a peer that takes nothing holds nobody; both machines make the
same keys of their pair. 15 rounds at 1, 2 and 4 processors, and 5
rounds under the race detector. Two engines with the real transport talk
over SSH (`internal/engine`). `go run ./tools/check` passes.

**On Windows 10, 2026-12-12**, the pair at the desk: a hub, and a client
in a virtual machine on it. The test programs were built on the Mac and
run on the client: all tests of the lock; the firewall rule of a hub for
a TCP port against the real firewall (`TestFirewallRuleOfAHubOnSSH`:
made, changed to UDP and back, one rule and never two, taken away); the
tests of the transport; the tests of the engine for SSH. All pass.

Then the program itself, as the installed service on both machines:

| What | Seen |
|------|------|
| The new program with the old `config.json` (version 8, no `transport`) | WireGuard as before: both online, ping both ways |
| `"transport": "ssh"` on both, `tuntap down`, `tuntap up` | Hub: `Tunnel: over SSH (TCP)`, `TCP port: 51820`; it listens on TCP 51820 for IPv4 and IPv6, and on no UDP port; the rule `tuntap` in Windows Firewall is TCP 51820. Client: connected 1 second after its `up` |
| Ping, both ways | 2 to 10 ms. 1392 bytes with "do not fragment" pass, 1393 do not: the MTU of 1420, as with WireGuard |
| 64 MB each way through the tunnel, the receiver measures | WireGuard, 2 rounds: 81 and 101 Mbit/s to the hub, 119 and 154 from it. SSH, 3 rounds: 164 to 179 to the hub, 222 to 229 from it. The counters of both machines say 200.9 MB each way after the three rounds |
| An SSH client of a third machine asks the port | It is shown a host key and gets `Permission denied (publickey)`. The log of the hub says that a machine that is no peer was refused |
| The service of the hub is restarted | The client is connected again 2 seconds later, by itself |
| Full tunnel with the kill switch on the client (`0.0.0.0/0`) | `Full tunnel: on`, `Kill switch: on`, `Lock: on`; the client dials its hub under the lock and is connected. In the tunnel: the hub, `8.8.8.8`, a name, a page over HTTPS. By the card: the gateway of the LAN gets "General failure"; TCP to the hub on port 22 is refused by the system; TCP to the hub on port 51820 from PowerShell is refused too: the exception is for `tuntap.exe` alone |
| The rules of the lock, read from the firewall (`netsh wfp show state`) | The six rules "of the program to the hub" permit protocol 6 (TCP) to the remote port 51820; the two where a connection is made name the program |
| The kill switch: `tuntap down` on the hub for 33 seconds | On the client nothing is answered in the tunnel, the gateway by the card stays "General failure", the lock stays on. 2 seconds after `tuntap up` on the hub the client is connected again by itself, under the lock |
| `tuntap down` on the client | The lock is off, the LAN answers, no rule of the lock is left |

The throughput is of this pair: one machine is a virtual machine on the
other, and the line between them loses nothing. It says that SSH is not
the slower one where the line is good, and nothing about a line that is
not. There is one run of each round; `iperf` was not on the machines,
and a small sender and receiver in PowerShell stood in for it.

Every run that locked the client was started by a task as SYSTEM, with
a task that takes the tunnel down made first (design note M6, section
9). At the end both machines were put back: the program and
`config.json` they had before, by SHA-256, WireGuard up, both online.

After the run two wordings were changed, and the program was not put on
the pair again for them: the line of the log for machines that are no
peers, and where the form "Add a peer" of the window reads the
transport from. The tests ran again after both.

**Not run:** two machines over the internet; a line that loses packets;
more than one client on a hub on real machines (the tests have two); a
full tunnel of IPv6 over SSH; days of use. macOS and Linux build and
pass the tests; no service runs there yet (M7).
