# The tunnel over SSH: the second transport

> **2026-12-13.** The tunnel between machines was taken out of tuntap with
> M-Fixing, part 6, and with it the transport over SSH that this note
> describes. The note is kept as it was written (docs/design/M-Fixing.md,
> section 7).

Written 2026-12-12, with the code. Its security review was made on
2026-12-12 and 13 (section 9).

**The findings of that review were fixed on 2026-12-13, and section 12
says what was changed.** Where a section below says something else than
section 12 about the keys, about a machine that is no peer, or about who
is online, section 12 is how the program is now; each such place has a
note. Sections 1 to 11 are kept as they were written, for the record of
the review.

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
- *(2026-12-13.)* Both machines need a program built from the change of
  2026-12-13 or later, or both an older one: the keys of a connection
  are made in another way since then (section 12), and an old and a new
  machine do not connect. The log of the client then says that the
  connection ended, or that the host key is not the peer's.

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

*(2026-12-13: this section is how the keys were made until the fixes of
the review. That a peer is its public key and that `config.json` has
nothing new still holds. The host key, the hint, the salt and the cipher
are as section 12.1 says now.)*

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

*(2026-12-12, later, while the manual for the review was written: it
sees one thing more. SSH sends the host key before the connection is
encrypted, and the host key of a pair is the same in every connection
of that pair. So a machine on the way can tell that the same client
connects again, also from another network. It cannot say which machine
that is: the host key is not the public key of a machine, and is made of
a secret that it does not have. WireGuard does not show that much.
Manual, P2.)*

A hint can be sent again by who recorded it. The hub then shows the host
key of that pair, and takes no key from the sender: it has no user key.
So who recorded a connection can learn later that the hub still has that
peer, and nothing more. The hub keeps no list of the hints it has seen.

*(2026-12-12, later, measured with a test: each such try also writes one
line in the log of the hub, "the handshake with the peer ... failed",
and nothing holds their number. 50 tries gave 50 lines; tries without a
hint are held to one line a minute. The log is two files of 1 MiB.
Manual, P1.)*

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

*(2026-12-13: no longer. A peer whose connection has ended is not
online, from that moment; section 12.4.)*

## 7. What a hub does with machines that are no peers

A TCP port that the internet reaches is tried by many machines. The hub:

- gives a connection 10 seconds for the whole handshake;
- has at most 32 connections in their handshake at once, and at most 4
  from one address: one more is closed at once;
- lets a connection try 3 keys;
- says in the log once a minute, at most, how many were refused.

*(2026-12-13: more than that now, and the places are counted by network
and not by address; section 12.2.)*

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

- **The security review is done: 2026-12-13.** The code was read on
  2026-12-12, and the checks by hand of the manual were made on the
  pair on 2026-12-12 and 13. The WireGuard transport is a library that
  many people read. This one is ours: the making of the keys, the hint
  and the framing are new. A second reader has read them now, with the
  library where a machine that is no peer reaches it, and found no high
  fault. Two medium ones are open. SSH-01: a machine that is no peer
  leaves two goroutines and about 16 KB in a hub for good with every
  failed handshake, and nothing bounds the number of them. On the real
  hub, on 2026-12-12: 35 to 43 KB for each failed handshake that comes
  to its end, 14 MB after 1,000 tries, and nothing given back but by a
  restart of the service. SSH-02: who has the private key of a client
  can stand in for its hub (P3, below). **The record passes.** Every
  check of A5 holds, and nothing goes around the lock: under it, in 215
  s with the tunnel up, in 27 s without a process and in 120 s without
  the service, the client put on its card only the tunnel (TCP to the
  hub), ARP, DHCP and the discovery of neighbours. Both machines were
  put back as they were, by SHA-256.
- **A line that loses packets** makes it stall (section 1). It was not
  measured on such a line.
- **It does not hide.** The first line says `SSH-2.0-tuntap`, and the
  server gives no shell: who looks sees that it is no ordinary SSH
  server.
- **Whether a program of another account can take the TCP port** of a
  hub that is up: no. Tried on Windows on 2026-12-12: a listener of an
  account that is no administrator, with `ExclusiveAddressUse = $false`,
  did not start on the port of the hub. That a program that binds the
  port first keeps the hub from listening while it runs is by reading
  only, and `SO_EXCLUSIVEADDRUSE` on the listener is proposed (S-SSH,
  SSH-07). For the UDP port of WireGuard the program asks Windows for
  the port exclusively; the listener here is an ordinary one of Go. Such
  a program could not answer as the hub: it has no key of a pair.
- **It does not find a way through NAT.** One of the two machines must
  be reached at an address and a TCP port, as the hub is. That is as
  with WireGuard here.
- **The secret of a pair is the same for both transports.** The keys
  made from it here are apart from what WireGuard makes (another hash,
  another salt), and the private key of the machine is the one secret of
  both: who has it has the machine, with either transport.
- **One connection per peer**, and all packets of a peer wait behind one
  another in it.

Added on 2026-12-12, later, with the manual for the review:

- **Who has the private key of a client can stand in for its hub.**
  Both machines of a pair can make both SSH keys of the pair. So the key
  of one machine is enough to show the other the host key it expects.
  With WireGuard a stolen client key does not let the thief be the hub.
  He must still get the connection of the client. Tried on 2026-12-12:
  the client took the thief for its hub, and a packet of the client
  came to the thief. Medium (S-SSH, SSH-02): fixed before the release,
  or accepted by the owner in writing. The fix proposed: a host key of
  the hub that is not made of the secret of the pair, and that the
  client has in its config.
- **One machine with IPv6 may hold every place of the handshake:** the 4
  places of one address are counted by the whole address. Tried on
  2026-12-12: eight addresses hold all 32, and no client connects anew
  while they are held. Low (S-SSH, SSH-06).
- **The parsers of this package are fuzzed** since the review:
  `FuzzReadHint`, `FuzzEnds` and `FuzzWhole`, in `fuzz_test.go`, an
  hour each on 2026-12-12; nothing found (S-SSH, A6).
- **What else the review found** (S-SSH). The host key of a pair goes in
  clear and is the same in every connection of the pair, so a machine
  on the way can link the connections of one client, also from another
  network (P2, low). Section 4 says that the hint "names nobody": that
  is true of the hint and not of the connection. It goes away with the
  fix of SSH-02. A hint that a machine recorded is shown the host key of
  the pair every time, and makes one line in the log of the hub for
  each try, with no limit (P1, low). A machine that is no peer can put a
  line of 286 KB in that log (low). A try of a machine that is no peer
  costs about a millisecond of processor time on the build machine, with
  both ends in one process (P5, measured). The port offers
  `curve25519-sha256@libssh.org` beside `curve25519-sha256`, which the
  library adds, and the list of MACs of the library, which is never
  negotiated with our two ciphers: the list that A5-1 of the manual
  expects should say so. Four known faults of the standard library of Go
  1.27.4 are fixed in Go 1.27.5, and none is reached from outside the
  machine.

Added on 2026-12-13, with the run on the pair (S-SSH, "Attacks tried"):

- **The tunnel is one connection of TCP, and a renew of the lease ends
  it.** `ipconfig /renew` on the client cut the tunnel for 1 to 13
  seconds: Windows aborts the connection when the address is set again,
  and the service dials again. Under the lock nothing left the card
  meanwhile. With WireGuard the tunnel is UDP and stayed. The renewal by
  itself at half of the lease was not tried (SSH-11, low).
- **`status` says for up to three minutes that a peer is online** after
  its connection ended: online is "heard in the last three minutes",
  and the transport knows the end at once but does not say it (SSH-10,
  low). Seen when the hub was down for a minute: "Online: yes, handshake
  46 s ago", and a ping through the tunnel lost.
- **The tests of the lock ran on the client** (Windows 10), built for
  Windows from the commit read: 33 pass, 4 skip.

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

*(2026-12-13: `ssh.FixedHostKey` is not called any more: the client
compares the host key itself, to say in its own words when it is not the
peer's. The library is given one cipher. It is still unchanged, and no
module is new; section 12.)*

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

## 12. After the security review: what was changed (2026-12-13)

The review passed with two medium findings and
nine low ones. All but one are fixed here, on 2026-12-13; the one that
is not is the version of Go (12.6). **The reviewer has not read these
fixes.** The making of the host key (12.1) is new, and is not the fix
that the record proposes: it needs a reader before the release.

### 12.1 The keys, as they are now

A peer is still its public key, and `config.json` still has nothing for
SSH.

Every key that tuntap makes of the secret of a pair is made in one way
now (`internal/key`, `Derive`): HKDF-SHA256 with the salt `tuntap pair
secret 1`, and as info the name of the use, a zero byte, and what the
key is bound to. The proof of a start of a CX instance from another
machine is made so too (CXT-05). Here the info ends with the public key
of the machine that listens and the public key of the machine that
dials:

| Key | Use | What it is for |
|-----|-----|----------------|
| user key (Ed25519) | `ssh transport 2: user key` | The machine that dials signs with it. The machine that listens takes this key and no other |
| hint key (32 bytes) | `ssh transport 2: hint` | The MAC of the hint |
| host base (32 bytes) | `ssh transport 2: host key` | One half of what the host key of a connection is made of. By itself it is no key |

**The host key is of one connection, and only the hub can show it.**
The machine that dials makes a fresh key of X25519 for each connection
and sends its public half in the hint. The host key (Ed25519) is made
with the use `ssh transport 2: host key of a connection` of two secrets,
one after the other: X25519 of that fresh key and the key of the machine
that listens, and the host base of the pair. The info has both public
keys and the fresh public key.

- The machine that dials computes the first secret with the fresh
  private key, which it made a moment before and gives to nobody.
- The machine that listens computes it with its own private key.
- Nobody else can. Who has the private key of a **client** has every key
  of the table, and so is that client, as with WireGuard. He does not
  have the fresh private key of a connection of the real client, nor the
  private key of the hub. So he cannot show the host key that the client
  waits for, and the client ends the connection: "the machine there
  showed a host key that is not the peer's". That closes SSH-02. Who has
  the private key of a **hub** is that hub, with either transport.
- The host key is another one in every connection. SSH sends it before
  the connection is encrypted, as before, and it says nothing now: a
  machine on the way cannot tell two connections of one client as one
  (SSH-04).

The record proposed another fix for SSH-02: a host key of the hub of
its own, written into the `config.json` of every client. That one needs
no reading of new code, and it needs a second key to be carried to every
client by hand. The fix made here keeps "a peer is its public key". It
uses nothing but X25519, HKDF-SHA256 and Ed25519 of Go's library, as the
keys of section 4 did, but **how they are put together is ours, and
nobody but the author has read it**. The owner can still choose the
other fix.

*(2026-12-13, later: the owner chose. The host key stays as it is made
here, and the key of the hub in the config of every client is not made.
That nobody but the author has read it is still so.)*

**The hint** is now the fresh public key and its MAC:

    SSH-2.0-tuntap 5c1e…(64 hex digits, the fresh key)…77b0…(32 hex digits)

The MAC is HMAC-SHA256 of the fresh public key under the hint key, cut
to 16 bytes. A fresh key with which every machine would have the same
secret (a point of low order) is refused, as such a public key of a peer
is.

**The cipher is AES-256-GCM, and no other.** ChaCha20-Poly1305 is not
offered any more. The reason is the gate of 12.2: it counts packets, so
it must see where a packet ends, and AES-GCM leaves the length of a
packet in clear where ChaCha20-Poly1305 encrypts it. What that costs: a
processor without instructions for AES computes AES slowly, and Go's
code for such a processor is not written to take the same time for
every key. Every 64-bit processor of a PC of the last ten years has the
instructions. The keys of a connection are made new after 1 GiB each
way, as before: the transport names that number, because the library
left to itself waits 64 GiB with AES-GCM.

What the port of a hub offers (SSH-09; A5-1 of the manual expected a
shorter list), read from the port by a test, name for name:

| What | The names |
|------|-----------|
| key exchanges | `mlkem768x25519-sha256`, `curve25519-sha256`, `curve25519-sha256@libssh.org`, `kex-strict-s-v00@openssh.com` |
| host key | `ssh-ed25519` |
| cipher, both ways | `aes256-gcm@openssh.com` |
| MAC, both ways | `hmac-sha2-256-etm@openssh.com` |
| compression | `none` |

The third key exchange is the second under its older name, and the
library adds it. The fourth is no exchange: it says that the hub keeps
to the strict order of the packets of an exchange (the answer to the
attack called Terrapin), and the library adds it too. The MAC is sent
because SSH has a place for it, and is never used, because AES-GCM has
its own; before this change the library sent all it has there, with
HMAC-SHA1 among them, and now one is named. The port offers all of this
only to a machine with the hint of a peer.

Test vectors for all of it are in the tests (`internal/key`,
`internal/transport/ssh`, `internal/remote`), for the two machines of
RFC 7748. They were made without Go: X25519 as the RFC writes it and
HKDF as RFC 5869 writes it, from the HMAC and SHA-256 of Python alone.

### 12.2 A machine that is no peer

- **A first line with the hint of no peer ends the connection there.**
  The hub sends not one byte: no version line, no key exchange, no host
  key made for the moment. Nothing of the SSH library is reached by such
  a machine, and it costs the hub no exchange. A scanner sees a port
  that is open and says nothing. (Before: section 4, "a host key that is
  made for that moment".)
- **A hint that was seen on the way can be sent again.** It is a fresh
  key and its MAC, and the hub cannot tell that it came before. Such a
  machine gets a key exchange, sees a host key that it saw already, and
  is refused: it has no user key. That is held to a number: when 10
  handshakes with the hint of one peer have failed from one network in a
  minute, one more is closed at its first line until the minute is over.
  A handshake counts from its beginning, as one that failed until it has
  ended well, so the number holds also when many begin in one moment.
  The hub keeps this count for 1,024 peers and networks; who comes from
  more networks than that shares one count with all the rest.
  A client that is not let in dials at most 7 times in a minute, so it
  does not reach the number by itself. A machine on the network of a
  client that sends a recorded hint of that client ten times a minute
  can so keep the client out; it could not before. That is the price of
  the limit that the record asks for (SSH-03), and it is small: who
  stands there can cut the client's line anyway.
- **The gate (SSH-01).** The library reads a connection in a goroutine
  of its own and puts each packet after the key exchange on a queue of
  16. When a handshake gave up with more packets than that on the way,
  the reader stayed in the hub for good, with a second goroutine and the
  memory of the connection: 35 to 43 KB on the real hub, with every try
  of a machine with no key. Now the library reads through a gate
  (`gate.go`) while a handshake is made. The gate hands it at most 12
  packets after the key exchange, where a handshake of this program has
  5, and ends the connection at one more. So the queue is never full,
  and the reader ends with the connection. The gate also ends a packet
  that is longer than any of a handshake: 16 KiB before the key
  exchange has ended, 4 KiB after. The library is not changed.
- **The places** of the handshakes are 32 in all and 4 of one network:
  an address of IPv4, a /64 of IPv6 (SSH-06). Eight addresses of one
  /64 held all 32 before.
- **The log** has one line a minute of the machines that are no peers,
  and one a minute of the failed handshakes with the hint of one peer
  from one network, and of those 20 lines a minute in all, from however
  many networks they come; the twentieth says that no more are said in
  that minute. What it says of the reason is a short text of this
  program for each kind of failure, and at most 200 bytes of an error
  of no kind, with every character that is not plain to read as its
  number: nothing that the other machine sent is in the line as it
  came. The log of a client is held so too: the machine at the endpoint
  of its hub may be another one. And the log of the server takes no
  line longer than 4,096 bytes from anywhere (SSH-05).

### 12.3 The port of a hub on Windows

The listener sets `SO_EXCLUSIVEADDRUSE` before it takes the port
(SSH-07). By the table of Microsoft no second program takes the port
then, whatever it sets and whatever its account. When another program
has the port first, the hub says so at its start ("cannot listen on the
TCP port ...") and does not listen next to it.

Tried on Windows 10 on 2026-12-13, with the test
`TestThePortOfTheListenerIsItsOwn`, in a test program and with one
account: a second socket with `SO_REUSEADDR` did not get the port of the
listener, and with the port taken first the transport said so and did
not start. On that Windows the second socket was refused without the
option too, so the run does not tell the two apart there; the option is
what Microsoft gives its word for. With a program of another account,
and with the installed hub, it was not tried.

### 12.4 Who is online

The transport knows at once that a connection has ended, and says it
now. `tuntap status` shows a peer as not online from that moment,
whenever it was last heard, and a CX program with the events of the
peers reads `event peer offline` then (SSH-10). "The last handshake"
still says when the peer was last heard. With WireGuard nothing changes:
there the last handshake is all that is known.

### 12.5 A renew of the lease (SSH-11)

The tunnel over SSH is one connection of TCP. When Windows sets the
address of the card again (`ipconfig /renew`), it ends that connection,
and the client dials again: 1 to 13 seconds without a tunnel on the
pair. Under the lock nothing leaves the card meanwhile. `status` says
"not online" in those seconds now (12.4). The renewal that Windows makes
by itself at half of the lease was not tried.

*(2026-12-13, later: SSH-08 is done. The owner installed Go 1.27.5, the
`toolchain` line of `go.mod` is `go1.27.5`, and the whole project builds
and passes its tests and checks on it, with the network off. The four
faults of the standard library are no longer in the build. So it is off
the list below.)*

### 12.6 What is open

- **The report to the authors of the library.** The fault behind SSH-01
  is in `golang.org/x/crypto/ssh` (a reader that cannot end when the
  handshake has ended). The record asks that it be reported with its
  test. It is not sent as this is written (2026-12-13): the owner has
  asked that it be sent after this work is pushed. The gate of 12.2
  keeps the fault away from this program whatever the library does.
- **A second reader** for 12.1 and for `gate.go`.
- **A run on the pair** of the program with these changes. The tests
  that need Windows ran on the client (below). The program itself, as
  the installed service, with a hub and a client, was not run again:
  the pictures and the table of section 11 are of the program before
  the fixes.
- New keys in a connection of AES-256-GCM are shown by a test with a
  small number (`TestTheTunnelLivesThroughNewKeys`: 9 key exchanges, and
  every packet as it was sent). 3 GB each way on the pair, as P7 of the
  manual had it with ChaCha20-Poly1305, were not sent again.

### 12.7 What ran (2026-12-13)

On the build machine, with Go 1.27.5: every test of the project, at 1
and 2 processors, and the changed packages under the race detector;
`go run ./tools/check` passes. The tests that the record names are in
the tree:

| Finding | Test |
|---------|------|
| SSH-01 | `TestAFailedHandshakeLeavesNothingBehind` (the test of the appendix of the record; its machine has the hint of a peer now, or it would not come past its first line). With the gate off for one run it fails as in the record: "20 of 20 failed handshakes left a reader behind". With the gate: none. Also `TestTheGateHandsOnFewPacketsAfterTheKeys`, `FuzzGate` |
| SSH-02, SSH-04 | `TestAStolenClientKeyIsNotTheHub`: the thief with the private key of the client is not taken for its hub, and the log of the client says that the host key is not the peer's; the same machine with the private key of the hub is the hub. `TestTheHostKeyOfAConnectionIsOfTheMachineThatListens`, `TestTheKeysOfAPairAreTheOnesOfTheVectors` |
| SSH-03 | `TestAHintThatIsSentAgainGetsFewKeyExchangesAndOneLine`: of 100 tries with a recorded hint, 10 get a key exchange, and the log has one line. `TestTheNumberOfFailedHandshakesIsHeldAlsoWhenManyBeginAtOnce`, `TestTheRecordsOfFailedHandshakesAreHeldToANumber` |
| SSH-05 | `TestAStrangerMakesTheLogSayOneShortLine`, `TestTheLogSaysAShortTextOfThisProgram`, and `TestALineOfTheServerIsNotLongerThanALine` in `internal/state` |
| SSH-06 | `TestThePlacesAreCountedByNetwork` |
| SSH-07 | `TestThePortOfTheListenerIsItsOwn` (Windows) |
| SSH-09 | `TestThePortOffersWhatTheDesignNoteSays`: the table of 12.1, read from the port |
| SSH-10 | `TestAPeerWhoseConnectionEndedIsNotOnline` in `internal/engine`, `TestStatusSaysAtOnceThatAConnectionEnded` |

The fuzz tests: `FuzzGate` is new, for the gate, and `FuzzReadHint` was
changed for the new hint. The four fuzz tests of the package ran on 2026-12-13
and found nothing: `FuzzGate` 12 minutes (45.7 million inputs),
`FuzzReadHint` 6 minutes (26.5 million), `FuzzEnds` and `FuzzWhole` 3
minutes each (16.1 and 15.0 million).

On Windows 10 (the client of the pair), with test programs built on the
Mac: the package of the transport at 1 and 2 processors, 25 rounds; and
once each the packages of the engine, `internal/state`, `internal/key`,
`internal/remote`, and `internal/cxmgr` without its one test that reads
the source tree. All pass. Nothing of the installed program was touched,
and the test programs were removed. The first run there found a fault
of the fix of SSH-03 that the build machine had not shown in 600 runs
(an eleventh key exchange before the tenth was counted); it is fixed.

