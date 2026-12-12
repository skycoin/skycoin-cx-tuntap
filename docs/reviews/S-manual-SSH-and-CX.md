# Manual for the security review of the tunnel over SSH, and of what no review has read

Written on 2026-12-12 by the author of the code, for the person who
reviews it. It is not a review and it decides nothing. It says what to
read, what to try by hand, what must be seen, and how to write it down.

The rules are those of the playbook, section 8: what we protect and from
whom (8.1), the checklist (8.2), how deep and how it is recorded (8.3).
This manual adds what those sections do not have yet, because the parts
below were built after the last security review (S6).

**If possible, the reviewer is not the person who wrote the code**
(playbook, 8.3). The author's own doubts are in section 2, so that the
reviewer starts where the author is least sure.

*(2026-12-13: the review was made from this manual, and its findings
were fixed the same day. The manual is of the program before the fixes,
and is kept as the reviewer had it. Where the program is different now,
a note of that date says so: A5-1, A5-2, A5-8 and the appendix. The
line numbers of part A are those of the commit that was read. The two
records say what was changed: `S-SSH.md` and `S-CX-tunnel.md`, each in
its last part.)*

Contents:

1. What is reviewed
2. What the author already doubts
3. What you need, and the rules of a run
4. Part A: the tunnel over SSH
5. Part B: the CX parts that no review has read
6. Part C: fixes that nobody read a second time
7. The record and the decision
8. Appendix: the test of a hint that is sent again

The addresses in this manual are examples: the hub is `203.0.113.7` on
the network and `10.10.0.1` in the tunnel, the client is `10.10.0.2`,
the port is `51820`.

## 1. What is reviewed

S6 read the code of commit `2534302`. Everything after it is listed
here (`git log 2534302..HEAD`).

| Part | Commits | Size | Reviewed so far |
|------|---------|------|-----------------|
| A. The transport on SSH | `dd0efb2` | 1,542 lines in `internal/transport/ssh`, and 1,055 lines of tests | No |
| A. The rest of the program follows the transport | `be15594` | 24 files, 838 lines added | No |
| A. The SSH library (vendored) | `dd0efb2` | 33 files, 14,756 lines under `vendor/golang.org/x/crypto` | Not read by us (rule D3) |
| B. A CX program talks through the tunnel | `b029da5` | 12 files, 684 lines added | No |
| B. A CX program is told the events | `d7907a0` | 26 files, 1,588 lines added | No |
| B. A CX program asks the server (control) | `8881508` | 34 files, 2,085 lines added | No |
| B. The start from another machine | `e126a3d`, `0d048c5` | 37 files, 4,521 lines added | No |
| C. Fixes of older findings, and four changes of the window | 18 commits, section 6 | small each | By the author only |

The depth is **full** for A and for B (playbook, 8.3): A opens a port to
the internet and has cryptography of our own; B gives a CX program, and
another machine, a way to change the tunnel and to start programs.

This manual is for the security review (S). The code review (R) of the
same parts is open too, and is not this manual.

## 2. What the author already doubts

These are not findings. They are where the author expects one. The
reviewer confirms or drops each, and rates it.

| No. | What | How it is known |
|-----|------|-----------------|
| P1 | A hint that is sent again by a machine that is no peer gets the real host key of the pair every time, and the hub writes one line in its log every time, with no limit. The log is two files of 1 MiB, so such a machine can push every older line out of it | Measured with the test of section 8: 50 tries, 50 times the key of the pair, 50 lines. Without a hint: 52 tries, 1 line |
| P2 | The host key of a pair is sent before the connection is encrypted (it is so in every SSH). It is the same in every connection of that pair. So a machine on the way can tell that the same client connects again, also from another network. The design note, section 4, says the hint "names nobody": that is true of the hint and not of the connection. WireGuard hides which client it is | Read in the library: `vendor/golang.org/x/crypto/ssh/kex.go`, the reply of the key exchange |
| P3 | Both machines of a pair can make both keys of the pair. So who has the private key of a **client** can show that client the host key of its hub. With WireGuard a stolen client key does not let the thief be the hub. He must still get the client's connection (be on the way, or change the name of the hub) | By reasoning from `keys.go`, lines 50 to 91. Not tried |
| P4 | The 4 places of one address in the handshake are counted by the whole address. One machine with IPv6 has very many addresses, and can hold all 32 places. Then no client connects anew while it lasts. Connections that are there stay | Read in `listen.go`, lines 57 to 71. Not tried |
| P5 | A machine that is no peer costs the hub a whole key exchange each time. WireGuard does not answer a machine that does not know the hub's public key | About 2 ms a try on the build machine, both ends on it. Not measured on a hub |
| P6 | The parsers that are new (`readHint`, `whole`, `ends`) have tests and no fuzz test. A full review runs fuzz tests for an hour | `grep -rl '^func Fuzz' internal` names the filter only |
| P7 | The session keys of a connection are made anew after 1 GB. The live run moved 200.9 MB, so that never happened on the machines. With the threshold at 256 bytes the tests of the package and `TestTwoEnginesTalkOverSSH` pass | The author's run of 2026-12-12, on the build machine |
| P8 | Whether a program of another account can take the TCP port of a hub that is up | Design note, section 9. Not tried |
| P9 | The checklist says "No cryptography of our own. wireguard-go is used unchanged." With SSH that is no longer so: the making of the keys and the hint are ours | Playbook, 8.2, "Transport and keys" |

## 3. What you need, and the rules of a run

**Machines.**

- The hub and the client (Windows 10 or 11), with this build installed.
- A third machine that is no peer, with an OpenSSH client. Any system.
- The build machine: the repository ZIP and Go 1.27.4, no internet.
- One machine with internet, once, for `govulncheck`.

**The build and the tests** (every command of this manual that begins
with `go` needs these):

    export GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off
    go run ./tools/check
    go run ./tools/build -os windows -arch amd64

**Rules of a run on the machines.** They are from the design note of M6
(`docs/design/M6-all-traffic.md`, section 9), and each was learned the
hard way.

1. Before any run that locks the client (a full tunnel, the kill
   switch), make the task that ends it. On the client, as administrator,
   put two lines in `C:\tuntap-review\rescue.cmd`:

       "C:\Program Files\tuntap\tuntap.exe" kill-switch off
       "C:\Program Files\tuntap\tuntap.exe" down

   and make the task, with a time 15 minutes from now:

       schtasks /Create /TN tuntap-rescue /RU SYSTEM /SC ONCE /ST 14:30 /F /TR C:\tuntap-review\rescue.cmd

   Try it once before you rely on it, with the tunnel up and no lock:
   `schtasks /Run /TN tuntap-rescue`, and see that the tunnel is down.
2. Start a run that locks the client from a task as SYSTEM, or at the
   console of the machine. A session over the network is cut by the
   lock, as it is made to do.
3. Never stop or restart the service "Base Filtering Engine". On the
   client it ended in a stop error.
4. Write down the SHA-256 of `tuntap.exe` and of `config.json` on both
   machines before the first run. Put both back at the end, and write in
   the record that the hashes are the same. Delete the task and the
   folder of step 1.
5. Never write a private key in the record, and do not print one. A hash
   is enough.

**To switch a pair to SSH:** in `%ProgramData%\tuntap\config.json` on
both machines put `"transport": "ssh"`, then `tuntap down` and
`tuntap up` (design note, section 2).

## 4. Part A: the tunnel over SSH

### A1. Read first

1. `docs/design/SSH-transport.md`, all of it.
2. `internal/transport/ssh/doc.go`.
3. Playbook, sections 8.1 and 8.2.

### A2. The cryptography of our own

Read `internal/transport/ssh/keys.go` (140 lines) with these questions.
For each, write "holds", or a finding.

| No. | Question | Where | It holds when |
|-----|----------|-------|---------------|
| A2-1 | Is the secret of a pair used for three things that cannot be mixed up? | WireGuard (its own hash); `internal/remote/proof.go`, lines 16 and 53 (no salt, label `tuntap cx remote 1`); `keys.go`, lines 25 and 68 to 71 (salt `tuntap ssh transport v1`) | The three have another salt or another hash. No key of one use is ever given to another |
| A2-2 | Can the info of two keys be the same bytes? | `keys.go`, line 69 | The name ends with a zero byte, and the two public keys are 32 bytes each: no two are alike. The two directions of a pair have other keys (`peer.go`, lines 45 to 50) |
| A2-3 | Is a public key refused that gives everybody the same secret? | `keys.go`, lines 60 to 66; `TestAPublicKeyThatGivesEverybodyTheSameSecretIsRefused` | The test passes, and `SetPeers` gives the error |
| A2-4 | Is an Ed25519 key that is made of 32 bytes of HKDF as good as a random one? | `keys.go`, lines 72 to 79 | Your judgement, with a source |
| A2-5 | What can who has the private key of one machine do to the other machine of the pair? | P3 | Write what he can do with a client's key, and with a hub's key, next to what he can do with WireGuard. Then rate the difference |
| A2-6 | What does a hint give away, and what does it choose? | `keys.go`, lines 93 to 129; `listen.go`, lines 185 to 198 | It chooses the host key and nothing else: the key that is taken is still that of the pair alone (`listen.go`, lines 210 to 218). P1 says what it gives away |
| A2-7 | What does a machine on the way see? | P2 | Capture one connection (A5-6) and write every field that is not encrypted |
| A2-8 | Does a private key that leaks later open what was recorded before? | `link.go`, lines 27 to 32 | Both key exchanges make new keys for each connection. A2-5 is another question |
| A2-9 | Are the secrets cleared, and how long do the keys of a pair live in memory? | `keys.go`, lines 67 and 77; `ssh.go`, lines 217 to 220 and 329 to 335 | Write what is cleared and what is left to the garbage collector |

### A3. The code, file by file

| No. | File and lines | Check |
|-----|----------------|-------|
| A3-1 | `listen.go`, 105 to 148 | One time limit holds for the whole handshake, from the first byte to the channel. Nothing can make it longer |
| A3-2 | `listen.go`, 153 to 166 | The first line is read to 255 bytes and no further. What is read is given to the library again, unchanged (168 to 182) |
| A3-3 | `listen.go`, 204 to 231 | Only a public key is taken: no password, no "none". Only Ed25519. Three tries. For a hint of no peer no key is ever taken. The peer of a connection is the peer of its hint, and nothing that the callback keeps |
| A3-4 | `listen.go`, 57 to 81 | Every way out of the handshake gives the place back (`settled`). P4 |
| A3-5 | `listen.go`, 236 to 255 | What a machine that is no peer can make the log say, how often, and how long one line can be. The library puts the text of the other machine in quotes (`messages.go`, line 46; `common.go`, line 434): check that no error of ours prints it without |
| A3-6 | `dial.go`, 120 to 129 | The client takes the host key of the pair and no other (`FixedHostKey`), and only Ed25519 |
| A3-7 | `link.go`, 39 to 94 | A connection has one channel. Every other channel is refused, every request on the channel is thrown away, every request on the connection but `there@tuntap` is answered "no". No shell, no command, no forwarding |
| A3-8 | `link.go`, 98 to 123; `peer.go`, 208 to 251 | A packet of a peer is written to the adapter only when its source is in the networks of that peer. A length of 0, a packet that says it is longer than what came, and what is no IPv4 or IPv6 are dropped. No read goes outside the buffer |
| A3-9 | `ssh.go`, 445 to 462; `link.go`, 127 to 152 | A peer that takes nothing loses its own packets after 256, and holds no other peer. Count the memory one such peer can hold |
| A3-10 | `link.go`, 158 to 193 | A connection that does not answer in 10 seconds is closed. No goroutine is left |
| A3-11 | `peer.go`, 79 to 129; `ssh.go`, 265 to 282 | A peer that is removed loses its connection at once, and a handshake of it that is still running ends without a connection. A peer has one connection, the newest |
| A3-12 | `ssh.go`, 62 to 64 | The port listens on every address of the machine, as the UDP port of WireGuard does. P8 |
| A3-13 | `internal/engine/engine.go`, about 937 to 1030 | The transport is given the same adapter as WireGuard is: every packet passes the filter, and on a hub the forwarder. No way around the lists is new |

### A4. The rest of the program (`git show be15594`)

| No. | Where | Check |
|-----|-------|-------|
| A4-1 | `internal/state/config.go` | `transport` is `wireguard` or `ssh` and nothing else. A file without it is WireGuard. No command, no call of the API and no word of a CX control changes it: only the file does |
| A4-2 | `internal/engine/engine.go` | A tunnel is never on both transports, and never falls back from one to the other by itself |
| A4-3 | `internal/svc/firewall_windows.go` | A hub has one rule, for the protocol of its transport. A change of the transport leaves no rule of the other. `uninstall` takes it away |
| A4-4 | `internal/lock/lock_windows.go`, `internal/engine/tunnel.go` | With SSH the lock lets `tuntap.exe` reach the address and the port of the hub over TCP, and not over UDP. Nothing else of the lock changes |
| A4-5 | `internal/api/api.go`, `internal/cli/cli.go`, `internal/desktop/bridge.go`, `assets/app.js` | The status has the transport and the port, and no key. What the page shows is escaped |

### A5. By hand, on the machines

Switch the pair to SSH first. From the third machine unless it says
otherwise. Write down what was seen for each.

**A5-1. What the port offers.**

    ssh -vvv -p 51820 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null tuntap@203.0.113.7

(On Windows the file is `NUL`.) It must show:

- the remote software is `tuntap`;
- key exchanges: `mlkem768x25519-sha256`, `curve25519-sha256`,
  `kex-strict-s-v00@openssh.com`, and at most a name that begins with
  `ext-info`. No other;
- host key algorithms: `ssh-ed25519` alone;
- ciphers: `chacha20-poly1305@openssh.com` and
  `aes256-gcm@openssh.com` alone;
- at the end `Permission denied (publickey)`. No prompt for a password.

*(2026-12-13: after the fixes this command shows nothing of it. `ssh`
sends no hint of a peer, and the hub closes such a connection after its
first line, with no answer. What the port offers to a machine with the
hint of a peer is in the design note, section 12.1, and the test
`TestThePortOffersWhatTheDesignNoteSays` reads it from the port: the
cipher is `aes256-gcm@openssh.com` alone, and
`curve25519-sha256@libssh.org` is in the key exchanges, as the review
found (SSH-09).)*

**A5-2. A machine that is no peer learns no key.** Run twice:

    ssh-keyscan -p 51820 -t ed25519 203.0.113.7

The two keys must be different.

*(2026-12-13: after the fixes it must show no key at all, both times:
the hub answers nothing to a machine that is no peer.)*

**A5-3. A connection that says nothing.** Open a connection and send
nothing (`nc 203.0.113.7 51820`). The hub sends nothing, and closes it
after 10 seconds. Then send a line of 300 letters without an end: closed
at once.

**A5-4. The places.** In PowerShell, six connections that say nothing:

    $c = 1..6 | % { [Net.Sockets.TcpClient]::new('203.0.113.7', 51820) }
    $c | % { $_.Client.Poll(1000000, [Net.Sockets.SelectMode]::SelectRead) }

Run the second line at once after the first: after 10 seconds all six
are closed. The first four say `False` (they wait), the last two `True`
(closed at once). While the four wait, on the client `tuntap down` and `tuntap up`:
the client is connected as fast as without them. Then P4: if the third
machine has IPv6 to the hub, hold 32 places from 8 of its addresses, and
see whether the client connects.

**A5-5. Many tries.** 1,000 times A5-2 in a loop. On the hub:

- `tuntap logs` has one line a minute for them, with the count;
- the processor time of `tuntap.exe` while it runs (P5);
- the client stays connected, and a ping through the tunnel answers.

**A5-6. What is seen on the way (P2).** Capture on the hub while the
client connects twice (`tuntap down`, `tuntap up`, twice), as S6 did;
one way is:

    pktmon filter remove
    pktmon filter add -t TCP -p 51820
    pktmon start --capture --pkt-size 0 --file-name C:\tuntap-review\ssh.etl
    pktmon stop
    pktmon etl2pcap C:\tuntap-review\ssh.etl --out C:\tuntap-review\ssh.pcapng

Open the file in Wireshark on another machine. Write down: the first
line of the client (with its hint), and the host key in the reply of the
key exchange. The two hints differ. Are the two host keys the same? Does
anything show the public key of a machine? Nothing may.

**A5-7. A hint that is sent again (P1).** Take the first line of the
client from A5-6 and send it 100 times from the third machine:

    for i in $(seq 100); do printf 'SSH-2.0-tuntap <the 64 hex digits>\r\n' | nc -w 1 203.0.113.7 51820 >/dev/null; done

On the hub count the lines "the handshake with the peer" in
`tuntap logs`. Section 8 has the same as a test, with the host key.

**A5-8. A peer that is removed.** With the client connected, on the hub
`tuntap peer remove <public key of the client>`. The log of the hub says
at once that the connection ended. The client is not connected again:
its log says "host key mismatch". A ping through the tunnel does not
answer. Add the peer again: connected by itself.

*(2026-12-13: after the fixes the log of the client says "the
connection ended": the hub closes the connection of a machine that is
no peer of it and shows no key. And `tuntap status` on the client says
"not online" at once, where it said "online" for three minutes
(SSH-10).)*

**A5-9. New keys after 1 GB (P7).** Send 3 GB through the tunnel in one
connection, each way. The log of neither machine says that the
connection ended, and the counters of `tuntap status` have the 3 GB.

**A5-10. The lock with SSH.** Rules 1 and 2 of section 3 first. Client:
full tunnel (`0.0.0.0/0`, and `::/0` when the hub has IPv6), kill switch
on. Do every check of S6 for the lock again
(`docs/reviews/S6.md`, "The run on the two Windows machines"), with a
capture on the hub. What must be different from WireGuard, and nothing
else:

- the only packets of the client that are not in the tunnel go to TCP
  `51820` of the hub. No UDP to the hub, no DNS, no IPv6;
- from PowerShell on the client, TCP to `203.0.113.7:51820` is refused:
  the exception is for `tuntap.exe`;
- a CX program on the client (`tuntap cx run -enable net ...`) reaches
  nothing outside the tunnel;
- kill the service on the client (`taskkill /F /IM tuntap.exe`, from the
  task): the lock stays, nothing leaves;
- `tuntap down` on the hub for a minute: nothing leaves the client, and
  it is connected again by itself after `tuntap up`.

**A5-11. The port and another account (P8).** On the hub, as a user that
is no administrator, with the tunnel up:

    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse('203.0.113.7'), 51820)
    $l.ExclusiveAddressUse = $false
    $l.Start()

It must fail. If it starts: connect the client anew, and write down who
gets the connection.

**A5-12. One rule, and none left.** On the hub:

    Get-NetFirewallRule -DisplayName tuntap | Get-NetFirewallPortFilter

TCP 51820 with SSH. Switch to WireGuard: UDP 51820, and still one rule.
After `tuntap uninstall`: none.

**A5-13. A pair on two transports.** Hub on SSH, client on WireGuard,
and the other way round. Neither is connected, nothing passes, and no
machine changes its transport by itself.

**A5-14. No key in what the program says.** On both machines, without
printing the key:

    $k = (Get-Content "$env:ProgramData\tuntap\private.key" -Raw).Trim()
    Select-String -Path "$env:ProgramData\tuntap\*.log*" -SimpleMatch $k
    (tuntap status -json | Out-String).Contains($k)

No match, and `False`. Read the log of A5-1 to A5-9 once with your eyes:
it names a peer by the first 8 characters of its public key, and prints
no packet.

### A6. Tests to run, and to add

    go test ./internal/transport/ssh ./internal/engine ./internal/state ./internal/lock ./internal/svc -count=1 -cpu 1,2
    CGO_ENABLED=1 go test -race ./internal/transport/ssh ./internal/engine -count=1

Add a fuzz test for `readHint`, `whole` and `ends`, and run each for an
hour (P6). There is none yet; when one is named `FuzzWhole`:

    go test ./internal/transport/ssh -fuzz FuzzWhole -fuzztime 1h

### A7. The library (rule D3)

1. `vendor/` is what `go mod vendor` makes: do the proof of the design
   note, section 10, again.
2. Read what we call, and what a machine that is no peer reaches before
   it has shown a key: in `vendor/golang.org/x/crypto/ssh` the files
   `transport.go`, `handshake.go`, `kex.go`, `mlkem.go`, `cipher.go`,
   `server.go` (to the end of the authentication), `mux.go`,
   `channel.go`, `messages.go`.
3. On the machine with internet: `govulncheck ./...`. Every finding in
   code that we call is fixed or explained.
4. Three known faults of this library, to check by name against
   `v0.59.0`: CVE-2023-48795 (the "Terrapin" attack; "strict" key
   exchange is the answer, see A5-1), CVE-2024-45337 (a server that
   trusts what its key callback remembered; see A3-3), CVE-2025-22869
   (a key exchange that is never finished holds memory; see A3-1).

### A8. The checklist of the playbook

Propose these lines for section 8.2, and say what happens to P9:

    Transport on SSH
      [ ] Only the key of the pair is taken. No password, no shell, no
          command, no forwarding.
      [ ] A machine that is no peer learns no key of a pair, and holds
          no place for longer than the handshake.
      [ ] The keys of a pair are apart from every other use of the keys
          of the machines.
      [ ] The lock lets the program reach its hub over TCP, and nothing
          else.
      [ ] The parsers of the transport were fuzzed.

## 5. Part B: the CX parts that no review has read

Read first: `docs/design/CX-and-the-tunnel.md`, all of it; its section 8
is written for this review. Then S4 (`docs/reviews/S4.md`), because a CX
program is code from others, and everything here gives it more.

### B1. A CX program talks through the tunnel (`b029da5`)

| No. | Check |
|-----|-------|
| B1-1 | A program without `net` in `enable` opens no socket (`TestACXProgramOpensNoSocketWithoutTheLibrary`) |
| B1-2 | By hand: client in a full tunnel with the kill switch (rules of section 3). A CX program with `net` reaches the hub in the tunnel, and nothing by the card. The design note says this was read and not shown |
| B1-3 | The lists hold for a CX program as for every program: with `tuntap deny add 10.10.0.2` on the hub the example client gets nothing |

### B2. Events (`d7907a0`): `internal/engine/cxevents.go`, `internal/cxmgr/events.go`

| No. | Check |
|-----|-------|
| B2-1 | A line has addresses and ports, as `conns` has, and never a byte of a packet |
| B2-2 | A program reads the kinds of its instance and no other. None is the default. Only an administrator sets them |
| B2-3 | A program that never reads slows nothing: its queue is 256 lines of 512 bytes, the rest is dropped and counted |
| B2-4 | By hand: `tuntap cx run -events tunnel examples/events.cx`, then a ping from the client. The program reads `tunnel` lines and no `conn` line |
| B2-5 | Decide: `conns` tells a program of the account of CX who talks to whom on this machine. Is one word of an administrator enough for that? |

### B3. Control (`8881508`): `internal/engine/cxcontrol.go`, `internal/cxmgr/control.go`

| No. | Check |
|-----|-------|
| B3-1 | The table of `cxcontrol.go`, lines 44 to 98, is everything that can be asked. Not the kill switch, not a CX instance, not who an instance is open to, not a file, not the transport |
| B3-2 | The word is checked in the server (line 113). A program cannot give itself one |
| B3-3 | A line is 1,024 bytes at most and an answer 4,096, one line, without control characters (lines 165 to 182) |
| B3-4 | By hand: `tuntap cx run -control status examples/control.cx deny add 10.10.0.9` is answered `refused`. With `kill-switch off` in place of `deny add 10.10.0.9`: `error`, it is no command |
| B3-5 | By hand, with `-control tunnel`, on a client in a full tunnel: the program asks `down`. With the kill switch on, the lock stays and nothing leaves. With it off, the machine is out of the tunnel: write that down as what the word gives |
| B3-6 | By hand, with `-control peers`, on a client in a full tunnel with the kill switch: the program asks `peer add` with a key of yours, an address and an endpoint of yours. Read the rules of the lock (`netsh wfp show state`) before and after. No new address may be reached outside the tunnel, and the traffic of the machine may not go to the new peer |
| B3-7 | By hand, with `-control lists`: the program asks `allow add` and `allow remove` 10,000 times in a loop. `tuntap status` still answers, and `config.json` is whole after it |
| B3-8 | The page of the window asks the administrator before a change (S5-17). A program with a word is not asked. Decide whether that is right, and whether the window should show that an instance has a word |
| B3-9 | Every line that begins with `@tuntap` is in the log of the instance, so that an administrator can read what was asked |

### B4. The start from another machine (`e126a3d`, `0d048c5`): `internal/remote`, `internal/engine/cxremote.go`

| No. | Check |
|-----|-------|
| B4-1 | The key of the proof: `internal/remote/proof.go`. The same questions as A2-1 to A2-3. The proof is over both numbers and every field of the request, each with its length |
| B4-2 | `server.go`, lines 152 to 253: the address must be that of a peer, and the key that of this peer, before anything else. Then the number, the request, the proof, and only then the command. What is read before the proof is two lines of 4 KiB |
| B4-3 | A request cannot be sent a second time (`TestARequestCannotBeSentASecondTime`). An answer is taken only with the proof of the machine. A refusal has no proof: write what a program at the port can make the asker believe |
| B4-4 | The limits: 8 connections, 2 of one address, 10 seconds (`wire.go`, lines 38 to 54). After `0d048c5` the place is given back before the connection is closed (`server.go`, lines 129 to 139): check that no connection is uncounted while it is open |
| B4-5 | What is started is the file and the arguments that the administrator of this machine saved, with the rights he gave it, also `control`. The file is looked at once more before the start (S4-10): is that so for a start from another machine too? |
| B4-6 | By hand, on the hub: `netstat -ano | findstr 51821`. The port listens at the addresses of the hub in the tunnel (`10.10.0.1`, and its IPv6 address there when it has one) and at no other, only while the tunnel is up and an instance is open. After `tuntap cx close worker`: nothing |
| B4-7 | By hand, from the third machine and from the network of the hub: TCP to `203.0.113.7:51821` is not answered |
| B4-8 | By hand, from a client that the instance is not open to: `tuntap cx remote 10.10.0.1 start worker` is refused, and the log of the hub has one line |
| B4-9 | By hand, from the client that it is open to, as a program without the key. Connect to `10.10.0.1:51821` and send one line, with a new line at its end: `{"tuntap":"cx-remote/1","key":"<public key of the client>","number":"<64 hex digits>"}`. A number comes back. Send `{"command":"start","name":"worker","lines":0,"proof":"<64 zeros>"}`. The answer is `{"refused":true}`, the instance does not run, and the log of the hub says that the proof does not hold |
| B4-10 | By hand: remove the client on the hub (`tuntap peer remove`). Its next request is refused. With `any`: a peer that is added later may start the instance. Is that written where an administrator reads it? |
| B4-11 | By hand, with the pair on SSH: the start from another machine works as on WireGuard (TCP inside the tunnel over TCP). Not run before |

## 6. Part C: fixes that nobody read a second time

Each of these was made by the author after S6 read the code. Each has a
test, and many have a run on the pair, written in the record of its
finding. No second reader saw them. For each: read the change
(`git show <commit>`), run its test, and say whether the finding is
closed.

| Commits | What | Its record |
|---------|------|------------|
| `ebbe3a2` | The fixes that S6 made itself, in the change of its record: S6-01 (high), and what the record names with it, in the engine, the forwarder and the lock | `S6.md`, the table of the findings |
| `1e2826c` | S6-05 and S6-07: the lists at both ends of a hub, limits by client, an idle time for TCP | `S6.md` |
| `f3b857c`, `d5dc0c5` | S6-10 to S6-17, `lose6`, S4-11, S4-12 | `S6.md`, "The close of 2026-12-12" |
| `675e572`, `9afc233`, `13ab05b` | IPv6 through a hub without a way to the IPv6 internet; what a hub does not send on is not asked of the lists | `S6.md`, "After the close" |
| `6696d91` | On a hub the lists show what the clients may reach | `S6.md`, its last section |
| `833d552`, `2c5a490`, `8e4d6dc` | S5-14, S5-16, S5-17: a change that the page asks for waits for the yes of the administrator | `S5.md` |
| `6503180`, `23d8beb` | S4-10, S4-01: a CX process on Windows does not run as the service | `S4.md` |
| `c094b81` | R2-07: the check of the UDP port of a hub | `R2.md` |
| `8077357`, `9c09a31`, `e9f9f41`, `bbe9109` | Four small changes of the window and of `help`. Not run on Windows | `docs/steps.txt` |

The other 21 commits after `2534302` are records, documents and runs:
they change no file outside `docs/` and `README.md`. Check that with
`git show --stat` of each.

## 7. The record and the decision

Two records, in the form of the playbook, 8.3:
`docs/reviews/S-SSH.md` for part A, and `docs/reviews/S-CX-tunnel.md`
for parts B and C. The owner may give them other names.

Each has:

- the date, the commit that was read, the reviewer, the depth (full);
- the areas that were checked: every number of this manual, with
  "holds", "finding", or "not done, and why";
- the attacks that were tried, with what was seen;
- the findings: `SSH-01`, `SSH-02`, ... and `CXT-01`, ... Each with a
  description, the files, the fix, and the test that proves the fix;
- P1 to P9 of section 2, each confirmed or dropped;
- how the machines were put back, with the hashes;
- the decision: **pass** or **fail**.

The ratings (playbook, 8.3):

- **high**: an attacker gets administrator rights, a key, or traffic
  around the filter or the lock. It blocks the gate;
- **medium**: a weakness that needs another fault to be used. It is
  fixed before the release, or the owner accepts it in writing;
- **low**: everything else.

A record passes when no high finding is open.

After the records: the line in `README.md` under "Still to come", the
note in `docs/steps.txt`, and section 9 of the two design notes say that
the review is done, with its date.

## 8. Appendix: the test of a hint that is sent again

Put this in `internal/transport/ssh/zz_review_test.go`, run it, and
delete it. It ran on 2026-12-12 on the build machine: the host key of
the pair 50 times of 50, 50 lines in the log; without a hint 1 line for
52 tries.

*(2026-12-13: this test is of the code before the fixes and does not
build with the code of today: a pair has no host key of its own any
more. What it measured is held now by a test that stays in the tree,
`TestAHintThatIsSentAgainGetsFewKeyExchangesAndOneLine`.)*

    go test ./internal/transport/ssh -run TestReviewAHintThatIsSentAgain -count=1 -v

```go
package ssh

import (
	"bytes"
	"net"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// A machine that is no peer sends the hint of a pair again, with a key
// of nobody, 50 times. The test prints which host key it was shown, and
// how many lines the log of the hub got for it.
func TestReviewAHintThatIsSentAgain(t *testing.T) {
	hub, client := pair(t)
	keys, err := derive(client.private.Bytes(), hub.public(), hub.public(), client.public())
	if err != nil {
		t.Fatal(err)
	}
	// One hint, as a machine on the way reads it in the first line of a
	// connection of the client.
	hint, err := newHint(keys.hint)
	if err != nil {
		t.Fatal(err)
	}
	shown := func(clientVersion string) []byte {
		nobody, err := decoyHost()
		if err != nil {
			t.Fatal(err)
		}
		var host []byte
		conf := &gossh.ClientConfig{User: user, Timeout: 5 * time.Second,
			Auth:          []gossh.AuthMethod{gossh.PublicKeys(nobody)},
			ClientVersion: clientVersion,
			HostKeyCallback: func(_ string, _ net.Addr, k gossh.PublicKey) error {
				host = k.Marshal()
				return nil
			}}
		if c, err := gossh.Dial("tcp", hub.endpoint(), conf); err == nil {
			c.Close()
			t.Fatal("a machine with a key of nobody is connected")
		}
		return host
	}

	const times = 50
	real := keys.host.PublicKey().Marshal()
	same := 0
	for range times {
		if bytes.Equal(shown(version+" "+hint), real) {
			same++
		}
	}
	lines := func(of string) int { return strings.Count(hub.log.String(), of) }
	eventually(t, "the log of the hub has not every line", func() bool {
		return lines("the handshake with the peer") == times
	})
	t.Logf("the same hint sent %d times: the host key of the pair was shown %d times; "+
		"the log of the hub has %d lines that name the peer",
		times, same, lines("the handshake with the peer"))

	// Without a hint: a host key of the moment each time, and the log is
	// held to one line a minute.
	first, second := shown("SSH-2.0-OpenSSH_9.9"), shown("SSH-2.0-OpenSSH_9.9")
	for range times {
		shown("SSH-2.0-OpenSSH_9.9")
	}
	t.Logf("without a hint: two host keys the same: %v; the same as the pair's: %v; "+
		"lines of the log for %d tries: %d",
		bytes.Equal(first, second), bytes.Equal(first, real), times+2,
		lines("no peers of this machine"))
}
```
