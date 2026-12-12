# S-SSH — Security review of the tunnel over SSH (full)

> **This record passes.** The reading and the tests are of 2026-12-12,
> and the checks by hand were made on the pair on 2026-12-12 and 13, with
> a build of the commit read: every one of them holds, and the lock lets
> nothing around it. No high finding is open. Two medium findings are
> open, SSH-01 and SSH-02: the first was shown on a real hub, where a
> stranger leaves 35 to 43 KB in it with each failed handshake, for good.
> Nine low ones are open. The gate is blocked by the other record of this
> review, S-CX-tunnel (CXT-06 and CXT-08): two words of the control of CX
> go around the lock that this record found whole.

- Date: 2026-12-12 for the reading and the tests; 2026-12-13 for the run
  on the pair.
- Code read: `ee6f7e9685ca3c99e32c1dcabc840216ee28974e`
  (`m6-one-program`). The transport on SSH is `dd0efb2`, and the rest
  of the program follows it in `be15594`; both are ancestors of the
  commit read. In the working tree two documents were changed and not
  committed (`docs/README.md`, `docs/design/SSH-transport.md`); no code.
  The run on the pair was made with the build of the clean copy below.
- Reviewer: ZCode (model GLM-5.4), a coding agent, at the request of the
  owner, from the manual `docs/reviews/S-manual-SSH-and-CX.md`. It wrote
  none of the code. There was no second reader for this part: every line
  below is the reviewer's own reading or the reviewer's own run.
- Depth: full (playbook, 8.3). Areas: A2 to A8 of the manual, and the
  checklist of the playbook, 8.2.
- Decision: **pass**. No high finding is open.

## Findings

| ID | Severity | Finding | Fix, and the test that proves it |
| --- | --- | --- | --- |
| SSH-01 | Medium | A machine that is no peer leaves two goroutines and about 16 KB of heap in a hub for good, with every failed handshake, and no key. It needs a finished key exchange and then more packets than the library keeps waiting: the library's reader of the connection stays on a queue of 16 that nobody reads after the handshake has failed, and its loop of key exchange waits for that reader. `NewServerConn` closes only the socket (`vendor/golang.org/x/crypto/ssh/server.go`). Nothing in the hub bounds the number of failed handshakes. Shown 20 times of 20, three runs: the appendix. A stranger who ends the key exchange and fails to show a key three times, and writes 40 packets at once after `NEWKEYS`, costs the hub about 1 ms and leaves 16 KB that never comes back. In 65,000 tries (minutes, from one line: 32 handshakes at a time) the hub holds 1 GB more; then its service dies, and with the kill switch on every client stays locked. Rated medium as S6-02 was: a stranger stops the hub, but gets nothing. **On the real hub** (2026-12-12): 1,000 tries in 4.2 s, 8 at once, of which 412 came to the end, and the service held 71,012 KB of private memory before and 85,052 KB after, and still 35 s later; 2,000 tries more, 120,652 KB. So 35 to 43 KB for each failed handshake, and about 3.4 ms of processor. It went back to 68,564 KB only after a restart of the service. The client stayed connected. | **Open.** Two things, and both are needed. (1) In the library, upstream: the reader must be able to end when the handshake has ended (a `select` on a channel that is closed when `NewServerConn` returns); report it with the test of the appendix. Until it is in a version that we vendor: the `net.Conn` that `greet` gives to `NewServerConn` (`internal/transport/ssh/listen.go:122`) hands out a packet of the other machine after `NEWKEYS` only while the hub has written an answer to the one before, so that never more than two wait when the handshake gives up. (2) A line with the hint of no peer is closed after the line, without any key exchange: a stranger then holds no place (P4), costs no exchange (P5) and cannot reach this at all. Only a peer, or a machine that sends a recorded hint again, still can; (1) is for them. Test: `TestAFailedHandshakeLeavesNothingBehind` (the appendix): it fails today with "20 of 20" and must pass. |
| SSH-02 | Medium | P3, confirmed by a run. Who holds the private key of a **client** can be the hub of that client: both keys of a pair are made of the secret that both machines know (`keys.go:50`), so the client's key makes the host key of the pair, which is the only one the client takes (`dial.go:124`). With WireGuard a stolen client key makes the thief that client, and nothing more. Here, if he also gets the client's connection (he is on the way, or he changes where the name of the hub leads), the client takes him for its hub: he reads and changes everything the client sends into the tunnel, which is all of its traffic in a full tunnel. Shown: "the client took the thief for its hub, and a packet of the client came to the thief". With the private key of a **hub** there is no difference: in both he is the hub of every client that he can make connect to him. | **Open**: fixed before the release, or accepted in writing by the owner. It needs another fault (the key must leak, and the connection must be diverted), so it is medium. Fix: a host key of the hub that is not made of the secret of the pair, and that the client has in its config, as SSH usually pins a host. Then a client's key no longer makes a host key, and the host key in clear no longer tells which client connects (P2 goes with it). Test: `TestAStolenClientKeyIsNotTheHub`: the thief with the client's key is refused, and the log of the client says that the host key is not the hub's. |
| SSH-03 | Low | P1, confirmed. A hint that a machine on the way recorded is sent again by any machine: it is shown the host key of the pair every time (50 of 50; 98 of 100 over a socket), and the hub writes one line for it every time, with no limit (50 lines for 50 tries; without a hint 1 line for 52). Eight such lines push the rest of the log out (two files of 1 MiB). The hint is a bearer: whoever holds it is treated as the pair until a key is shown. | **Open.** For a peer, count the failed handshakes per address as strangers are counted, and say them once a minute; and show the host key of a pair at most a few times a minute to one address, the decoy key after that. Test: 100 tries with a recorded hint make at most one line and the pair's key is shown at most 10 times. |
| SSH-04 | Low | P2, confirmed by a capture on the loopback. The host key of a pair goes in clear in the reply of the key exchange, as in every SSH, and it is the same in every connection of that pair. A machine on the way links the connections of one client, also from another network. The hints differ (two shown), and neither public key of the machines is on the way. The design note, section 4, says that the hint "names nobody": true of the hint, not of the connection. WireGuard does not show this. | **Open**, with SSH-02: the fix of SSH-02 takes it away. Until then the design note should say it. Test: none to run; the capture of A5-6 is the proof. |
| SSH-05 | Low | A3-5. A machine that is no peer chooses the text of a line in the log of the hub. An offer of algorithms with 242,000 bytes of names comes into the log as one line of 286,313 bytes; a message of disconnect of 240,000 bytes came as a line of 240,235 bytes once, and as one of 204 bytes the next time (the connection was reset before the hub read it). The text is quoted, so no line can be forged and no control character gets through. Without a hint it is at most one line a minute; with a recorded hint one line per try (SSH-03). | **Open.** In `refused` (`listen.go:236`), say a short fixed text per kind of error (no algorithm in common, a disconnect with its number, a wrong packet, the end of the connection), and at most 200 bytes of the error otherwise. And `state.Log` should refuse to write a line longer than `MaxLogLine`. Test: `TestAStrangerMakesTheLogSayOneShortLine`: the two packets of the probe give lines of at most 300 bytes. |
| SSH-06 | Low | P4, confirmed. The four places of one address are counted by the whole address (`listen.go:57`). Eight addresses of IPv6 hold all 32; the thirty-third connection is closed at once, and while they are held no client connects anew. Connections that are there stay. | **Open.** Count by network (/64 for IPv6, /32 for IPv4); with the second fix of SSH-01 a line without the hint of a peer takes no place at all. Test: `TestThePlacesAreCountedByNetwork`: eight addresses of one /64 hold four places. |
| SSH-07 | Low | P8, confirmed in its first half. Go's listener on Windows sets no option (`setDefaultListenerSockopts` in `net/sockopt_windows.go`). By the table of Microsoft ("Using SO_REUSEADDR and SO_EXCLUSIVEADDRUSE") a program of another account that binds the port with `SO_REUSEADDR` while the hub holds it gets `WSAEACCES`: the port cannot be taken from a hub that is up. **Shown on the hub (A5-11)**: as an account that is no administrator, a listener with `ExclusiveAddressUse = $false` did not start on 192.168.1.138:51820 nor on 0.0.0.0:51820. A program that binds the port first keeps the hub from listening while it runs; any account may bind a port above 1024: by reading, not tried. | **Open.** Set `SO_EXCLUSIVEADDRUSE` on the listener (`net.ListenConfig`, `Control`), so that whoever is first keeps the port, and the hub's own start fails with a clear line. Test: the converse of A5-11 on the hub: the port is bound by a program of another account before the hub starts, and the hub says so. |
| SSH-08 | Low | A7.3. The standard library of Go 1.27.4 has four known faults in code that the program calls: GO-2026-7052, GO-2026-7051, GO-2026-7049 (`net/http`, reached only from `internal/api/client.go` and `server.go`) and GO-2026-7038 (`encoding/json`, reached from `state.ParseConfig`). All four are fixed in Go 1.27.5. Nothing in `golang.org/x/crypto v0.59.0` and nothing in any module that we require. | **Open.** Go 1.27.5, in `go.mod` and on the build machine. Explained, so not medium: the API speaks HTTP over a socket of this machine, without TLS and without a proxy, so no HTTP/2 and no proxy of the three faults is reached; and `config.json` is written by an administrator. Test: `govulncheck ./...` says nothing. |
| SSH-09 | Low | A5-1. The port offers two names more than the design note says: `curve25519-sha256@libssh.org`, which the library adds beside `curve25519-sha256` (`common.go:579`), and the list of MACs of the library, which is never negotiated with our two ciphers (`common.go:586`, `common.go:467`). The same algorithm, and nothing that is used. Seen again on the hub. | **A correction of the manual and the design note.** The list that A5-1 expects should have them. |
| SSH-10 | Low | A5-8, seen besides. `status` says for up to three minutes that a peer is online after its connection ended: online is "heard within `api.OnlineFor`", and the transport on SSH, which knows the end at once, does not clear `heard` when its connection ends (`internal/transport/ssh/peer.go:110`, `136`; `internal/engine/peers.go:339`). Seen on the pair three times: after `peer remove` on the hub, for the whole minute in which the hub was down, and for the 8 to 13 seconds of a renew of the lease: the client said "Online: yes", with "Handshake: 46 s ago", while a ping through the tunnel was lost. | **Open.** When the link of a peer ends, the engine is told, and `status` says offline. Test: `TestAPeerWhoseConnectionEndedIsNotOnline`: the link closed, and `peerStatus` says offline at once. |
| SSH-11 | Low, a remark | Seen in the runs that lock the client. A renew of the lease by hand (`ipconfig /renew`) ends the tunnel over SSH for 1 to 13 seconds: the address is set again, and Windows aborts the connection of TCP ("An established connection was aborted by the software in your host machine"); the service dials again and says so in its log. Under the lock nothing left the card meanwhile (the capture inside the client). With WireGuard the tunnel is UDP and stayed, as S6 saw. Not tried: the renewal by itself at half the lease, which is what happens to a user. | **Open, no hurry.** A line in the design note: a tunnel over TCP does not survive a renew of the lease. And with SSH-10, `status` would say during those seconds that the tunnel is down. Test: none on the build machine; on the pair, `ipconfig /renew` and count the seconds without a tunnel. |

No high finding is open. The two medium ones are open: they are fixed
before the release or the owner accepts them in writing (playbook, 8.3).
The nine low ones are for the list of 8.3.

## Areas checked

"Holds" is by reading and by the tests of the package, which all pass
(`go test ./internal/transport/ssh -count=1 -cpu 1,2`, and with
`-race`). What was run by hand, on the loopback and then on the pair, is
in "Attacks tried"; the checks by hand of the manual are under A5.

### A2. The cryptography of our own (`keys.go`)

| No. | Result | What was seen |
| --- | --- | --- |
| A2-1 | Holds | Three uses of the secret of a pair, with another construction: WireGuard hashes it with BLAKE2s in a chain of keys; `internal/remote/proof.go` takes HKDF-SHA256 with no salt and the info `tuntap cx remote 1`; `keys.go` takes HKDF-SHA256 with the salt `tuntap ssh transport v1` and the name of the key in the info. The two uses of HKDF have another key of the HMAC (another salt) and another info, and the two infos begin with words that are not one a prefix of the other. No key of one use reaches a function of another: `keys.hint` goes to `newHint` and `hintIsOf` alone, and the proof key is made where it is used. A remark is in S-CX-tunnel (CXT-05): one salt for all the uses would be cleaner. |
| A2-2 | Holds | The info is the name, a zero byte, and the two public keys of 32 bytes. The zero byte ends the name, so no two names make the same bytes; the two directions of a pair swap listener and dialer (`peer.go:45`). |
| A2-3 | Holds | `curve.NewPublicKey` and `own.ECDH` refuse a public key that gives everybody the same secret (Go's X25519 refuses the all-zero result). `TestAPublicKeyThatGivesEverybodyTheSameSecretIsRefused` passes, and `SetPeers` gives the error of `derive`. |
| A2-4 | Holds | The seed of the Ed25519 key is 32 bytes of HKDF-SHA256: extract with HMAC, then expand with the name in the info (RFC 5869). The input is the shared secret of X25519, which has much entropy and is not uniform; the extraction is there for that case. The output cannot be told from random unless HMAC-SHA256 can (RFC 5869; Krawczyk, "Cryptographic Extraction and Key Derivation: The HKDF Scheme", 2010). Ed25519 takes any 32 bytes as a seed and hashes them itself (RFC 8032, 5.1.5). The three keys have three infos, so they are independent. |
| A2-5 | Finding | SSH-02. |
| A2-6 | Holds, with SSH-03 | A hint is 16 random bytes and the first 16 bytes of HMAC-SHA256 of them under the key of the hint, in hex, in the version line. It chooses the host key that is shown (`peerOf`, `listen.go:185`) and nothing else: the key that is taken is compared with that of the pair alone (`listen.go:210`), and for no peer no key is taken. It gives away: that the line is ours; nothing that links two connections (new each time); to the hub, which pair the connection says it is of, before anything is proved; and to whoever recorded it, the host key of the pair (SSH-03). |
| A2-7 | Finding | SSH-04. Every field that is not encrypted, in a connection: the version line of the client with its hint, and that of the hub (`SSH-2.0-tuntap`); the two offers of algorithms, with their 16 bytes of a cookie; the public value of the client (1184 and 32 bytes with the hybrid exchange); the reply of the hub: **the host key of the pair in clear**, the public value of the hub, and the signature; `NEWKEYS`. Then everything is encrypted: 3 packets each way in clear, then 2,397 and 2,176 bytes encrypted. |
| A2-8 | Holds | Both exchanges make new keys for each connection with values of the moment (`kex.go`, `mlkem.go`: a new pair for each exchange), and the session keys are made of the exchange. A private key that leaks later decrypts nothing that was recorded. What it does open: the host key in clear and the hints of the recording can now be checked against the keys of the pair, so the thief learns which connections were that pair's. |
| A2-9 | Holds, with a remark | Cleared: the shared secret of `derive` (`keys.go:67`), the seed of each key (`keys.go:77`), the copy of the private key that `SetPeers` works with (`ssh.go:217`), and the copy in the options, when the transport closes (`ssh.go:321`, `329`). Left to the garbage collector: the private key inside the library's signer of the host key and of the user key (64 bytes each), the key of the hint (32 bytes), and everything a connection made. They live as long as the peer is in the table, and are dropped at close (`ssh.go:332`), not zeroed. Remark: with SSH-01 a failed handshake keeps the signer of the host key of the pair in a hub for the life of the process. |

### A3. The code, file by file

| No. | Result | What was seen |
| --- | --- | --- |
| A3-1 | Holds | `greet` sets the limit on the socket before the first byte and takes it off only when the channel is accepted (`listen.go:107`, `143`). The library reads the same socket, through `replayed`, which sets no limit of its own. Nothing makes it longer. Shown: a connection that says nothing is closed after 10.00 s. |
| A3-2 | Holds | `readLine` reads one byte at a time and stops at 255 (`listen.go:153`). The line is given to the library unchanged. |
| A3-3 | Holds | By a run: with the hint of a peer and keys of nobody, the pair's host key is shown, three keys of nobody are refused, then the hub disconnects ("too many authentication failures"). Without a hint, three different host keys of the moment, and the user key of the pair is not taken. The callback keeps nothing: it compares with the key of the peer of the hint, or refuses (`listen.go:210`). The library of v0.59.0 keeps one answer of the callback, for the key of the last try alone (A7.4). |
| A3-4 | Holds, with SSH-06 | `serve` gives the place back on every way out, right after `greet` (`listen.go:87`). P4 is SSH-06. |
| A3-5 | Finding | SSH-05. No error of ours prints the text of the other machine without quotes. |
| A3-6 | Holds | `FixedHostKey` with the key of the pair, and `HostKeyAlgorithms` with Ed25519 alone (`dial.go:124`). |
| A3-7 | Holds | One channel, of the type `packets@tuntap`; every other is refused; requests on the channel are thrown away; on the connection only `there@tuntap` is answered, with yes or no (`link.go:39`). No session, no command, no forwarding: the hub never calls `OpenChannel` for a peer that dialed. |
| A3-8 | Holds | A packet goes to the adapter only when its source is in the networks of the peer (`link.go:113`), and only as long as its header says (`whole`). A length of 0 and what is no IPv4 or IPv6 are dropped. Fuzzed for an hour (`FuzzEnds`, `FuzzWhole`). |
| A3-9 | Holds | A peer that takes nothing: at most 256 packets wait (`queue`), each a copy of at most the MTU plus 2 bytes, so about 400 KB with an MTU of 1500; a writer of 32 KB; then the goroutine waits on the window of the channel, which the peer's library keeps at 2 MiB. Every peer has its own queue and its own goroutines, and no lock is held across a peer. The keep-alive ends it when the peer does not answer (A3-10); a peer that answers and does not read keeps its queue full and its packets are dropped, and that is bounded. |
| A3-10 | Holds | `ask` closes a connection that does not answer in 10 seconds, and waits until the goroutine of the request has ended (`link.go:158`); `run` waits for every goroutine it started. |
| A3-11 | Holds | A peer that is removed loses its connection and its handshake: `attach` refuses when the peer is gone and the link is closed (`link.go:47`). A peer has one connection, the newest. |
| A3-12 | Holds | `listenTCP` listens on every address (`ssh.go:62`), as the UDP port of WireGuard does. P8 is SSH-07. |
| A3-13 | Holds | By reading of `engine.go:948` to `1069`: the transport is given `flt`, as WireGuard is, and on a hub the forwarder above it (`toWireGuard`). The routes of the lock are from the config, not from the transport. |

### A4. The rest of the program (`be15594`)

| No. | Result | What was seen |
| --- | --- | --- |
| A4-1 | Holds | `Validate` takes `wireguard`, `ssh` and nothing else (`config.go`); `normalize` writes `wireguard` for a file without it. No command and no call of the API writes the field: `grep` finds it read in `OverSSH` alone, and written in `normalize`. |
| A4-2 | Holds | One transport is made for a tunnel, by `cfg.OverSSH()` (`engine.go:948`); nothing falls back. A change of the transport takes effect at `down` and `up`: `up` alone says that the adapter is up with the transport it was given (`engine.go:853`). |
| A4-3 | Holds by reading and by the run (A5-12) | `AllowHubTCP` makes the one rule for TCP; `ensureRule` removes every rule named `tuntap` before it adds; `RemoveRules` at uninstall. On the hub: one rule with SSH (TCP 51820), one with WireGuard (UDP 51820), and none after `tuntap uninstall`. |
| A4-4 | Holds by reading and by the run (A5-10) | One rule of the lock reaches the hub, with the protocol of the transport (`lock_windows.go:1099`); the other rules of UDP are DHCP and the discovery of neighbours alone. Seen on the card of the client and on the wire: under the lock only TCP to the hub on 51820, ARP, DHCP and the discovery of neighbours. |
| A4-5 | Holds | `transport` and `tcp_port` in the status, no key. The page writes the port through `esc`, and its literals are fixed (`app.js:1229`, `1295`). |

### A5. By hand, on the machines

Made on the pair on 2026-12-12 and 13: the hub DESKTOP-67V0VA0
(Windows 10 19045) and its client WINDOWS-10-VIRT, with the pair on SSH,
and the Mac of the review as the machine that is no peer.

| No. | Result | What was seen |
| --- | --- | --- |
| A5-1 | Holds, with SSH-09 | With OpenSSH 10.5, on the hub: the remote software is `tuntap`; the exchange `mlkem768x25519-sha256`; `ssh-ed25519` alone; `chacha20-poly1305@openssh.com` and `aes256-gcm@openssh.com`; `Permission denied (publickey)`; no prompt for a password. And two names more than the manual expects: SSH-09. |
| A5-2 | Holds | `ssh-keyscan` got nothing, twice: it waits for the version line of the hub, and the hub waits for that of the client, and closes after 10 seconds. With `ssh -vv` twice, two different host keys of the moment. |
| A5-3 | Holds | A connection that says nothing: the hub sent nothing and closed it after 10.03 s. A line of 300 letters without an end: reset after 0.023 s. |
| A5-4 | Holds, with SSH-06 | Six connections that say nothing, from the Mac: four wait, two are closed at once, and all are closed 9 s later. The client connects as fast with four places taken (2.3 to 2.4 s) as without (2.2 to 2.6 s). |
| A5-5 | Holds, on the hub | 1,000 tries of `ssh-keyscan` in 101 s: 920 closed at once for lack of a place, 80 waited. Two lines in the log of the hub ("64 since …", "48 since …"). The service of the hub used 0.56 s of processor for them. The client stayed on its connection, and pings through the tunnel lost nothing. The count leaves out the connections that were closed for lack of a place: a remark. |
| A5-6 | Holds, with `pktmon` | The capture on the hub at its card (68 frames): the two first lines differ (the hints are 64 hex characters); the host key in the reply is the same in both connections, and it is the pair's; 3 packets in clear each way; neither public key of the machines is on the way. As under A2-7. |
| A5-7 | Holds | The first line of the client, sent again 100 times from the Mac in 2.8 s: 100 lines in the log of the hub that name the peer (SSH-03). |
| A5-8 | Holds, with SSH-10 | `peer remove` on the hub: its log says at once "the connection of the peer … ended"; the client says "host key mismatch. It is dialed again"; a ping through the tunnel is lost. `peer add`: "is connected" 2 s later. `status` said online all the while: SSH-10. |
| A5-9 | Holds (P7) | 3 GB each way in one connection, through the tunnel on SSH (an HTTP listener on the hub in the tunnel, `curl` on the client): hub to client 3,221,225,472 bytes in 141.3 s (22.8 MB/s), client to hub the same in 133.9 s (24.1 MB/s); both HTTP 200. Neither service wrote a line: no end of a connection. The counters have 3.1 GB each way on both machines. Each way crossed two thresholds of 1 GB in one connection. |
| A5-10 | **Holds** | Every check of S6 again, on the client in a full tunnel with the kill switch on, with a capture inside the client at its card and one on the wire at the card of the hub (408 s). Nothing goes around the lock: below, "Attacks tried". |
| A5-11 | Holds, with SSH-07 | On the hub, as an account that is no administrator: a listener with `ExclusiveAddressUse = $false` did not start on 192.168.1.138:51820 nor on 0.0.0.0:51820 ("An attempt was made to access a socket in a way forbidden by its access permissions"). The address of the manual, 203.0.113.7, is not one of the hub; its own address is the harder try. |
| A5-12 | Holds | On the hub: with SSH, one rule of the firewall named `tuntap`, TCP 51820; with WireGuard, one, UDP 51820; never both. After `tuntap uninstall`: no rule, and no provider, sublayer or filter of tuntap in the state of the firewall (`netsh wfp show state`: 8,416 items, none with "tuntap"), no service, nothing in the PATH, no task, no process, and the adapter of the service gone. |
| A5-13 | Holds | Hub on SSH and client on WireGuard, then the other way round: neither is connected, nothing passes, and no machine changes its transport by itself. A client on SSH shows "TCP port: (none)". |
| A5-14 | Holds | On both machines, at the start and at the end of the run: the private key is in no file of the logs of the service and of cx, and not in `status -json`: 0 lines. The logs name a peer by the first 8 characters of its public key, and print no packet. One line of the engine prints the whole public key of a peer that is removed: public, and no fault. |

### A6. Tests, and the fuzz tests

- `go test ./internal/transport/ssh ./internal/engine ./internal/state
  ./internal/lock ./internal/svc -count=1 -cpu 1,2`: passes (the
  transport 5.7 s, the engine 26.9 s; `internal/lock` has no test file on
  macOS).
- `CGO_ENABLED=1 go test -race ./internal/transport/ssh
  ./internal/engine -count=1`: passes.
- **Added** (P6): `internal/transport/ssh/fuzz_test.go`, with
  `FuzzReadHint`, `FuzzEnds` and `FuzzWhole`. Each checks what the parser
  says against what is read again from the bytes by the test, and that
  nothing panics and nothing is read outside the packet. Without `-fuzz`
  the seeds run in `tools/check`.
- **On the client of the pair** (Windows 10 19045), with the tests of
  `internal/lock` built for Windows from the commit read: 33 pass and 4
  skip. The four are the three helpers and `TestTheLockOnThisMachine`,
  which stops the network of its machine and runs only with
  `TUNTAP_LOCK_TEST`; it was not run, and the lock was shown by hand
  instead (A5-10).
- `go run ./tools/check`: passes on the commit read, before anything was
  changed, and with the fuzz file (the last run of this review).

### A7. The library (rule D3)

1. **The proof of the vendor tree holds.** A copy of the repository
   without `vendor/`; the modules it needs downloaded into an empty
   cache, where every download is checked against `go.sum` (nothing was
   added to `go.sum` and `go.mod`); then `go mod vendor -o` with
   `GOPROXY=off`; then `diff -r` with `vendor/`: nothing. 2,687 files,
   24 modules, byte for byte. And the 79 files of
   `golang.org/x/crypto` are alike to the module `v0.59.0` from the
   proxy.
2. **Read:** `transport.go`, `handshake.go`, `kex.go`, `mlkem.go`,
   `cipher.go`, `server.go` to the end of the authentication, `mux.go`,
   `channel.go`, `messages.go`, and the parts of `common.go` that
   negotiate. What a stranger reaches: the version line, the offer, the
   exchange, and the three tries. What we call after a peer is taken: one
   channel, its data, and one request. Nothing else of the library runs
   for us: no password, no certificate, no agent, no key file, no shell.
   Found there: SSH-01, and two remarks with no finding. (a) A peer can
   keep 2 MiB of data of the stream of errors in the hub's memory, which
   nobody reads: bounded, and the peer's own. (b) `Reject` removes the
   channel without closing it, as its comment says; no goroutine holds a
   refused channel.
3. **govulncheck** v1.11.0, with the database of 2026-12-11 21:51 UTC,
   on Go 1.27.4: SSH-08. The exit code was 3, "vulnerabilities found";
   the four are explained there.
4. **The three known faults, by name, against v0.59.0.**
   - CVE-2023-48795 (Terrapin): holds. Both ends offer the strict
     exchange (`kex-strict-c-v00@openssh.com`, `kex-strict-s-v00@openssh.com`,
     `handshake.go:544`, `557`), and strict mode is on when the other end
     names it (`handshake.go:684`). In strict mode, in the first exchange,
     no packet of ignore or debug is skipped (`handshake.go:249`), and the
     numbers of the packets start anew after an exchange
     (`transport.go:154`, `205`). With ChaCha20-Poly1305 the length of a
     packet is encrypted with a key of its own and is under the MAC
     (`cipher.go:752`, `784`).
   - CVE-2024-45337: holds. The library keeps one answer of the callback,
     for the last key seen (`server.go:302`), and our callback gives no
     permissions and an error for every key but that of the pair. A key
     that was only asked about is not taken later without the callback:
     shown by the run of A3-3.
   - CVE-2025-22869: holds. That fault needs a client that finishes the
     exchange slowly or not at all, on a server with a file transfer; the
     fix is in v0.59.0, and our limit ends every handshake in 10 seconds
     (A3-1), with 32 places in all.

## Attacks tried

All on the build machine, on 127.0.0.1, with the rig of the tests of the
package. The tests of the probes are not kept: they printed what was
seen. The one of SSH-01 is in the appendix.

| Attack | What was seen |
| --- | --- |
| The test of section 8 of the manual: a hint of the pair, sent again 50 times by a machine with a key of nobody | The host key of the pair 50 times of 50, and 50 lines in the log of the hub. Without a hint: 1 line for 52 tries, and host keys of the moment. Over a socket, 98 lines for 98 tries. |
| A machine with a key of nobody and the hint of a peer | The pair's host key is shown; three keys of nobody refused, then a disconnect. The log names the peer and the address, once per try. |
| A stranger before the key exchange: an offer with 242,000 bytes of names; a disconnect of 240,000 bytes with a forged line inside | One line of 286,313 bytes in the log of the hub; the forged line is quoted and makes no line of its own (SSH-05). |
| A stranger that fails and closes; that writes 40 small packets one by one; that writes them at once; that writes 17 packets of 100,000 and of 250,000 bytes | Left behind: 0 of 20; 12 to 20 of 20; 20 of 20; 0 of 10; 0 of 10. Two goroutines and about 16 KB for each (SSH-01). |
| A hub that is no hub: the client dials a machine with a key of nobody, which answers and writes 40 packets at once | Nothing left in the client, in about 65 tries with 1, 2 and 4 processors: the client refuses inside the key exchange, and the reader of the library ends by itself there. |
| Eight addresses that each hold four places | All 32 held; the thirty-third closed at once; the client not connected while they were held, connected when they were given back (SSH-06). |
| A thief with the private key of the client, between the client and the hub | The client took the thief for its hub; a packet of the client came to the thief (SSH-02). |
| 200 tries of a machine that is no peer, without a hint and with one | 0.97 ms and 0.96 ms of processor time for each try, with both ends in one process and the exchange `curve25519-sha256`; 200 tries in 196 and in 190 ms (P5). |
| A recording proxy between a pair, two connections | Under A2-7 (P2). |
| The parsers, fuzzed | Below. |

And on the pair, on 2026-12-12 and 13. The Mac of the review is the
machine that is no peer. "Locked" is the client in a full tunnel
(`0.0.0.0/0`; the hub has no IPv6 in the tunnel) with the kill switch on.

| Attack | What was seen |
| --- | --- |
| A stranger that ends the key exchange and fails, on the real hub (SSH-01) | Under SSH-01: 14 MB after 1,000 tries, 35.6 MB after 2,000 more, and back only after a restart of the service. The log of the hub: one line a minute; the longest line, 328 bytes. |
| A recorded first line of the client, sent again 100 times from the Mac | 100 lines in the log of the hub that name the peer (A5-7). |
| Eight addresses of IPv6 of the client's card, four places each (P4, SSH-06) | All 32 places held. The connection of the client stayed (pings 1 to 5 ms). After `down` and `up` the client was not connected 12 s later; it was connected 5 s after the places were given back. |
| A stranger on the network while the client is locked | From the Mac: TCP to the client on ports 22, 135, 139, 445, 3389, 51821, 51820 and 8000 had no answer, and SSH timed out. |
| Every probe by the card, under the lock (A5-10) | 42 probes in 215 s with the tunnel up, 27 s without a process and 120 s without the service: TCP to the hub on 22, 51820, 51830 and 7008 refused 10013 in 16 to 94 ms (WSAEACCES: the exception is for `tuntap.exe`); over IPv6 refused 10013; a name: no answer; UDP to the router: nothing; ping of the router: general failure; ping 8.8.8.8: lost; HTTP by the card: 000. The tunnel answered: ping 10.10.0.1 in 1 to 3 ms, HTTP in the tunnel 200. |
| What the client put on its card under the lock, by the capture | With the tunnel up (215 s): TCP to 192.168.1.138:51820 285 frames, ARP 17, DHCP 4, the discovery of neighbours 4, and nothing else. Without a process (27 s): 14 frames of the tunnel (the reset) and 2 of the discovery of neighbours. Without the service (120 s): 6 of the discovery of neighbours. No UDP to the hub, no DNS, no IPv6 but the discovery of neighbours. |
| The same, on the wire at the card of the hub | Under the lock: ARP 8, neighbour discovery 3, DHCP 1. In the 6 seconds before, with nothing locked: 120 frames of TCP, DNS, name services and the rest. |
| A connection made before the lock goes on (S6-17) | "An existing connection was forcibly closed by the remote host". |
| The service of the client killed (`taskkill /F /IM tuntap.exe`), from a task | The lock stayed. The tunnel was up again by itself 27.8 s later (the first try at the adapter failed, as in S6, and the second came 2 s later), the kill switch still on. |
| The service stopped and started again | 120 s with nothing; up 5.2 s after `sc start`, the lock on before the adapter. |
| `tuntap down` on the hub for a minute | Nothing left the client. It was connected again by itself 15 s after `tuntap up`. |
| `ipconfig /renew` on the client, under the lock (S6-03) | The lease came again in 4.4 s, by broadcast; the tunnel over TCP was cut for 13 s; nothing left the card meanwhile (SSH-11). |
| A CX program on the client, under the lock | It reached the hub in the tunnel and nothing by the card: S-CX-tunnel, B1-2. |
| The tests of `internal/lock` on the client | 33 pass, 4 skip. |

## Fuzzing

`go test ./internal/transport/ssh -run '^$' -fuzz <name> -fuzztime 1h`,
three at once, two workers each, on the commit read:

| Test | Runs in the hour | Found |
| --- | --- | --- |
| `FuzzReadHint` | 61,435,821 | nothing |
| `FuzzEnds` | 63,282,223 | nothing |
| `FuzzWhole` | 63,373,372 | nothing |

No panic, no failure, and nothing written to `testdata/`: the source of
fuzzing found no input that the seeds do not already cover. The seeds
are a ping of IPv4 and a packet of IPv6, each cut at every byte, each
with bytes after its end, headers whose length does not fit, other
versions, lines of every shape for the hint, and nothing.

## The author's doubts, P1 to P9

| No. | Confirmed or dropped | Rating | Where |
| --- | --- | --- | --- |
| P1 | Confirmed, by the run | Low | SSH-03 |
| P2 | Confirmed, by a capture | Low | SSH-04 |
| P3 | Confirmed, by a run (the author had only reasoned) | Medium | SSH-02 |
| P4 | Confirmed, by runs on the loopback and on the pair | Low | SSH-06 |
| P5 | Measured twice. On the build machine, with both ends in one process: about 1 ms a try. On the real hub: 0.56 s of processor for 1,000 tries of `ssh-keyscan`, and 3.4 ms for each try that comes to the end of a failed handshake (A5-5, SSH-01) | Low, with SSH-01 | The second fix of SSH-01 takes it away for strangers |
| P6 | Done: the three fuzz tests are added and ran an hour each | none | A6 |
| P7 | Shown (A5-9): 3 GB each way in one connection, no end of a connection in either log, the counters have the 3 GB. With ChaCha20-Poly1305, which every pair of ours takes (both ends list it first, and of the names that both have, the first of the machine that dials is chosen: `common.go`, `findCommon`), the keys are made anew after 1 GB (`common.go:447`): each way crossed two thresholds in one connection. With AES-256-GCM the library's interval is 64 GB, by RFC 4344 | none | A5-9 |
| P8 | Confirmed in its first half, by the run (A5-11): the port cannot be taken from a hub that is up. The second half, a program that is first keeps the hub from listening, is by reading | Low | SSH-07 |
| P9 | Confirmed: the line of the checklist is no longer true as it stands | none | Below |

## The checklist of the playbook (A8)

Proposed for section 8.2, under "Transport on SSH". The five lines of
the manual, with two words changed in one, and four more:

    Transport on SSH
      [ ] Only the key of the pair is taken. No password, no shell, no
          command, no forwarding.
      [ ] A machine that is no peer learns no key of a pair, and holds
          no place and no memory for longer than the handshake.
      [ ] The keys of a pair are apart from every other use of the keys
          of the machines.
      [ ] The lock lets the program reach its hub over TCP, and nothing
          else.
      [ ] The parsers of the transport were fuzzed, and their fuzz tests
          are in the tree.
      [ ] A failed handshake leaves nothing behind in a machine that
          listens (SSH-01).
      [ ] The library was read where a machine that is no peer reaches
          it, and its known faults were checked by name (A7).
      [ ] The log of the hub says of a machine that is no peer one short
          line a minute, and nobody outside can make a line long (SSH-05).
      [ ] The status of the port says what it offers, and the list in the
          design note is that of the run (SSH-09).

**P9.** The line "No cryptography of our own. wireguard-go is used
unchanged." is no longer true as it stands, and it is replaced by:

    No cipher, hash or key exchange of our own. What is ours is the
    making of the keys and of the hint of a pair: X25519, HKDF-SHA256,
    HMAC-SHA256 and Ed25519, each of Go's library, read line by line in
    the security review, and the two parsers of the transport are
    fuzzed. wireguard-go and golang.org/x/crypto/ssh are used unchanged
    (vendor proven, rule D3).

## The run on the two Windows machines, and the hashes

The machines are the pair of the author: the hub DESKTOP-67V0VA0
(Windows 10 19045, 192.168.1.138) and its client WINDOWS-10-VIRT (a
machine of VirtualBox on the hub, 192.168.1.141). They were reached over
SSH with the account that the owner gave, on 2026-12-12 and 13. The Mac
of the review (192.168.1.142) stood for a machine that is no peer.

- **The build.** `tuntap.exe` of a clean copy of the commit read was put
  in place of the program on both machines for the time of the run, and
  the two configs had `"transport": "ssh"`. The hashes of the three
  builds of the build machine:

  | Built from | SHA-256 of `tuntap.exe` |
  | --- | --- |
  | the working tree of the review (the commit read, two documents changed) | `20c52b4fc3067e94645eb8c8b59f2335b44c699a5c65531aace7d992efada1d3` |
  | the same commit, in a clean copy (the one on the pair) | `ec24bc19c7a2671e3f890dc9db1c7ec164d71de1a775861b33645dc5b44018d0` |
  | what was in the folder `out/windows_amd64` before the review | `f4d7dc30a812680b817383a2ae151129aa491c287a48a7425a91649ba0fce454` |

  Two builds of one tree are alike (made twice). The first two differ
  because the build writes into the program whether the tree was
  modified (`vcs.modified`). The third is a build of neither: it is not a
  build of the commit read, clean or not. **A hash of `tuntap.exe` says
  which code it is only for a build of a clean tree, and whoever installs
  from `out/` should build again.** The folder now has the build of the
  working tree.
- **Rule 1**, the task that ends a lock: before each of the five runs
  that lock the client (the fourth was started twice), the task
  `tuntap-rescue` was made (SYSTEM, once, 15 minutes ahead), and tried
  once before the first, with the tunnel up and nothing locked: it took
  the tunnel down. It was deleted after each run. After the first run it
  stayed by a fault of the driver of the review, and fired at its time,
  seven minutes after the run had ended: it took the tunnel down, as it
  is made to do; `tuntap up` brought it back.
- **Rule 2**: every run that locks was a task of SYSTEM.
- **Rule 3**: the service "Base Filtering Engine" was not touched.
- **Rule 5**: no private key was printed or written.
- **Rule 4.** The SHA-256 of the two files were written down before the
  first run. At the end, the service was stopped, the two folders
  (`C:\Program Files\tuntap` and `C:\ProgramData\tuntap`) were put back
  from copies made before the first run, the hashes were read again, and
  the service was started (installed again on the hub, where
  `tuntap uninstall` was tried for A5-12). Every file of the two folders
  was the same as its copy, and the pair was up again on WireGuard, with
  pings both ways through the tunnel.

| Machine | File | Before the first run | After the put-back |
| --- | --- | --- | --- |
| Hub | `tuntap.exe` | `38072ab419fdffd4e36ca6ec617451553b91fd2a74ccb2f6b686bc5d4b9678b9` | the same |
| Hub | `config.json` | `d1b8ebabac4d7cf8420f61bdc4751ff22ead875086bb071ca07cf6ad97478d26` | the same |
| Client | `tuntap.exe` | `38072ab419fdffd4e36ca6ec617451553b91fd2a74ccb2f6b686bc5d4b9678b9` | the same |
| Client | `config.json` | `f1360f40b40b3dc2bc9cbf2254968bded242095e2797070f479ecdd0a933ad15` | the same |

**The hashes are the same.** `cx.exe` and `wintun.dll` are the same too,
and `private.key` was compared by its hash only.

What was left on the machines: nothing of the run. The tasks
(`tuntap-rescue`, `tuntap-run`), the folder of the run on each machine,
the scripts in the home of the account, the build of the review, its
test binary, and one rule of the firewall of the hub that the review
added for its listeners were deleted. The service is running on both
machines, as it was, and starts after a reboot.

## What was not done

- **The converse of A5-11 (SSH-07):** the port bound by a program of
  another account before the hub starts. It is by the reading of the
  table of Microsoft.
- `TestTheLockOnThisMachine`, the test of the lock on a real firewall
  that the author runs from a task: it stops the network of its machine
  for some minutes. The lock was shown by hand instead (A5-10).
- The tests of `internal/svc`, `internal/desktop`, `internal/state` and
  `internal/ipc` that need Windows. They are compiled and vetted for
  Windows by `tools/check`.
- `::/0`: the hub has no IPv6 in the tunnel, so the full tunnel was
  `0.0.0.0/0` alone. By IPv6 under the lock, what was seen is that
  nothing left by the card (TCP over IPv6 refused 10013, HTTP over IPv6
  000), not that a route of IPv6 was carried.
- The renewal of the lease by itself at half of it (SSH-11).

## For the owner

Two decisions, and both are medium:

1. **SSH-01** is fixed before the release. It is a stranger, with no key,
   who stops every client of a hub in minutes; on the real hub each of
   his failed handshakes costs 35 to 43 KB, for good. The fix in the
   library is for upstream; the two fixes in our code are small.
2. **SSH-02**: a host key of the hub of its own (a change of the design
   and of the config of a client), or acceptance in writing that a stolen
   client key lets the thief be the hub of that client, which WireGuard
   does not.

This record does not block the gate. The other record of this review
does: S-CX-tunnel, CXT-06 and CXT-08. What goes around the lock there
comes from the control of CX, not from the transport on SSH.

## Limits of this review

- The window of the program was not seen: the reviewer had no screen on
  the machines.
- The Windows tests of the packages ran for `internal/lock` alone, and
  four of them skip.
- The first probes were made on the loopback of one machine, with both
  ends in one process: no real network, no latency, no loss. The pair
  is one machine and its own virtual machine, so the latencies say
  little of the internet.
- The library was read where our code and a stranger reach it, not line
  by line: 14,756 lines, of which the code for passwords, certificates,
  agents, key files, RSA, DSA and the Diffie-Hellman groups is compiled
  for us and never runs, because `algorithms()` names two exchanges,
  two ciphers and Ed25519 alone.
- No second reader for this part.

## Decision

**Pass.** Every check of the manual was made, on the machines where it
needs them, and no high finding is open. SSH-01 and SSH-02 are medium
and open: fixed before the release, or accepted in writing by the owner.
The nine low ones are for the list of 8.3.

## Appendix: the test of SSH-01

Put this in `internal/transport/ssh/` as `zz_ssh01_test.go` and run it:

    go test ./internal/transport/ssh -run TestAFailedHandshakeLeavesNothingBehind -count=1 -v

It fails today: "20 of 20 failed handshakes left a reader behind in the
hub", three runs of three. It passes when the fix is in. It prints no
key and needs none. When the fix is made, the file should stay in the
package, without the `zz`.

```go
package ssh

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A machine that is no peer speaks to the hub by hand, as OpenSSH would:
// one key exchange (curve25519-sha256, a host key it does not look at,
// AES-256-GCM), and then, without waiting for an answer, a number of
// packets at once. No key of any pair is needed.
func stranger(t *testing.T, at string, after int) {
	t.Helper()
	c, err := net.DialTimeout("tcp", at, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := bufio.NewReader(c)
	str := func(b []byte) []byte {
		out := make([]byte, 4+len(b))
		binary.BigEndian.PutUint32(out, uint32(len(b)))
		copy(out[4:], b)
		return out
	}
	take := func(p []byte) (value, rest []byte) {
		n := binary.BigEndian.Uint32(p)
		return p[4 : 4+n], p[4+n:]
	}
	plain := func(payload []byte) []byte { // a packet that is not encrypted
		padding := 8 - (5+len(payload))%8
		if padding < 4 {
			padding += 8
		}
		p := make([]byte, 5+len(payload)+padding)
		binary.BigEndian.PutUint32(p, uint32(1+len(payload)+padding))
		p[4] = byte(padding)
		copy(p[5:], payload)
		return p
	}
	next := func() []byte {
		var head [4]byte
		if _, err := io.ReadFull(r, head[:]); err != nil {
			t.Fatalf("the hub sent no more packets: %v", err)
		}
		p := make([]byte, binary.BigEndian.Uint32(head[:]))
		if _, err := io.ReadFull(r, p); err != nil {
			t.Fatal(err)
		}
		return p[1 : len(p)-int(p[0])]
	}
	const line = "SSH-2.0-OpenSSH_10.0"
	if _, err := io.WriteString(c, line+"\r\n"); err != nil {
		t.Fatal(err)
	}
	theirs, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	offered := next()
	offer := append([]byte{20}, make([]byte, 16)...)
	for _, list := range []string{"curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com",
		"aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
		offer = append(offer, str([]byte(list))...)
	}
	offer = binary.BigEndian.AppendUint32(append(offer, 0), 0)
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mine := eph.PublicKey().Bytes()
	if _, err := c.Write(plain(offer)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(plain(append([]byte{30}, str(mine)...))); err != nil {
		t.Fatal(err)
	}
	hostKey, rest := take(next()[1:])
	their, _ := take(rest)
	theirKey, err := ecdh.X25519().NewPublicKey(their)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := eph.ECDH(theirKey)
	if err != nil {
		t.Fatal(err)
	}
	k := new(big.Int).SetBytes(secret).Bytes()
	if k[0]&0x80 != 0 {
		k = append([]byte{0}, k...)
	}
	k = str(k) // as SSH writes a number
	h := sha256.New()
	for _, part := range [][]byte{[]byte(line), bytes.TrimRight(theirs, "\r\n"), offer, offered,
		hostKey, mine, their} {
		h.Write(str(part))
	}
	h.Write(k)
	session := h.Sum(nil)
	material := func(tag byte, n int) []byte {
		d := sha256.Sum256(append(append(append(append([]byte{}, k...), session...), tag), session...))
		return d[:n]
	}
	block, err := aes.NewCipher(material('C', 32))
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	iv := material('A', 12)
	var burst bytes.Buffer
	send := func(payload []byte) {
		padding := 16 - (1+len(payload))%16
		if padding < 4 {
			padding += 16
		}
		length := len(payload) + padding + 1
		p := make([]byte, 4+length)
		binary.BigEndian.PutUint32(p, uint32(length))
		p[4] = byte(padding)
		copy(p[5:], payload)
		burst.Write(p[:4])
		burst.Write(gcm.Seal(nil, iv, p[4:], p[:4]))
		for i := len(iv) - 1; i >= len(iv)-4; i-- {
			if iv[i]++; iv[i] != 0 {
				break
			}
		}
	}
	none := append([]byte{50}, str([]byte(user))...)
	none = append(none, str([]byte("ssh-connection"))...)
	none = append(none, str([]byte("none"))...)
	if next()[0] != 21 { // the NEWKEYS of the hub
		t.Fatal("the hub sent no NEWKEYS")
	}
	if _, err := c.Write(plain([]byte{21})); err != nil { // ours, alone
		t.Fatal(err)
	}
	// Written at once, after the hub has read our NEWKEYS and changed its
	// cipher: a few packets while it still reads without a cipher would
	// be an error of the wire, and end the connection without a trace.
	send(append([]byte{5}, str([]byte("ssh-userauth"))...))
	for range after {
		send(none)
	}
	if _, err := c.Write(burst.Bytes()); err != nil {
		t.Log(err) // the hub may have closed the connection: that is the point
	}
}

// TestAFailedHandshakeLeavesNothingBehind (SSH-01 of the security review of
// 2026-12-12): a machine that is no peer ends the key exchange with the hub,
// fails to show a key three times, and writes more packets at once. The
// library's reader of that connection may not stay in the hub for good.
func TestAFailedHandshakeLeavesNothingBehind(t *testing.T) {
	hub := newNode(t, anyPort)
	left := func() (readers int) {
		out := make([]byte, 1<<20)
		for {
			n := runtime.Stack(out, true)
			if n < len(out) {
				return strings.Count(string(out[:n]), "x/crypto/ssh.(*handshakeTransport).readLoop")
			}
			out = make([]byte, 2*len(out))
		}
	}
	time.Sleep(1500 * time.Millisecond)
	before := left()
	const tries = 20
	for range tries {
		stranger(t, hub.endpoint(), 40)
	}
	time.Sleep(1500 * time.Millisecond)
	after := left()
	t.Logf("%d tries: readers of the library in the hub before %d, after %d", tries, before, after)
	if after > before {
		t.Errorf("%d of %d failed handshakes left a reader behind in the hub", after-before, tries)
	}
}
```

## After the review: the findings are fixed (2026-12-13)

**Written by the author of the code, not by the reviewer.** Nothing
above was changed: the table of the findings, the decision and the
appendix are as the reviewer wrote them, and "Open" there is how it was
on the day of the review. This part says what was made of each finding.
**The reviewer has not read these fixes.** Whether a finding is closed
is for the reviewer or the owner to say, not for this part.

The owner asked for it in writing on 2026-12-13 ("after fix and do what
it wants, commit all things too").

### What was made

| Finding | Made | As the record proposed? | Test |
| --- | --- | --- | --- |
| SSH-01 | Both halves. (2) A first line with the hint of no peer ends the connection there: the hub sends nothing, makes no key exchange and no host key for the moment. (1) While a handshake is made, the library reads the connection through a gate (`internal/transport/ssh/gate.go`) that hands it at most 12 packets after the key exchange; the queue of the library holds 16, so its reader never waits there and ends with the connection. The gate also ends a packet longer than any of a handshake | (2) yes. **(1) in another way**: the record proposed to hand on a packet only when the hub has answered the one before; the gate counts instead, which needs no knowledge of what the library has written. **It has a price**: the gate must see where a packet ends, so the cipher is AES-256-GCM alone, and ChaCha20-Poly1305, which encrypts the length, is not offered any more. **The report to the authors of the library was not sent**: it is a message to people outside the project, and the owner's to send (later the same day the owner asked for it, after the push; "three decisions of the owner", below) | `TestAFailedHandshakeLeavesNothingBehind`, the test of the appendix. Its machine sends the hint of a peer now (20 peers, one try each), or it would not come past its first line. With the gate taken out by hand for one run it failed as in the appendix, "20 of 20"; with the gate: 0. `TestTheGateHandsOnFewPacketsAfterTheKeys`, `FuzzGate` |
| SSH-02 | The host key is of one connection, and only the machine with the private key of the hub can make it. The client sends a fresh public key of X25519 in its hint; the host key is made of X25519(fresh key, key of the hub) and of the secret of the pair. Who has the private key of a client has neither the fresh private key nor the key of the hub | **No, and this is the thing to read.** The record proposed a host key of the hub of its own, in the config of every client. That is plain SSH and needs no new reading; it needs a second key carried to every client by hand, and `config.json` would have something for SSH. What was made keeps "a peer is its public key". It is made of X25519, HKDF-SHA256 and Ed25519 of Go's library and of nothing else, but how they are put together is new, and ours. The owner can still choose the fix of the record (later the same day the owner chose: this one stays; "three decisions of the owner", below) | `TestAStolenClientKeyIsNotTheHub`: the thief with the private key of the client is not taken for the hub, no packet of the client comes to him, and the log of the client says "the machine there showed a host key that is not the peer's". The same machine with the private key of the hub is taken: the test can fail. `TestTheHostKeyOfAConnectionIsOfTheMachineThatListens`, and vectors |
| SSH-03 | The failed handshakes with the hint of one peer from one network are counted: after 10 in a minute, one more is closed at its first line, with no key exchange. A handshake counts from its beginning. The log has one line a minute for a peer and a network, and 20 lines a minute of failed handshakes in all. The count is kept for 1,024 peers and networks, and the rest share one | Nearly. There is no decoy key any more (SSH-01), so "closed" stands where the record says "the decoy key". As with the proposal, a machine on the network of a client that sends its recorded hint again and again keeps that client out while it does. More than proposed: the 20 lines in all, because a machine with a recorded hint and many networks to come from would have had a line for each network | `TestAHintThatIsSentAgainGetsFewKeyExchangesAndOneLine`: 100 tries, 10 key exchanges, one line. `TestTheNumberOfFailedHandshakesIsHeldAlsoWhenManyBeginAtOnce`, `TestTheRecordsOfFailedHandshakesAreHeldToANumber` |
| SSH-04 | Gone with the fix of SSH-02: the host key is another one in every connection | Yes | `TestTheHostKeyOfAConnectionIsOfTheMachineThatListens` (two connections of one pair, two host keys). No capture was made again |
| SSH-05 | A short text of this program for each kind of failure; at most 200 bytes of an error of no kind, with nothing in it that is not plain to read. The log of the client is held so too. `state.Log` cuts a line of the server at `MaxLogLine` (4,096 bytes) and says how long it was | Yes. The record says "refuse to write"; the line is cut, so that what it began with is still read | `TestAStrangerMakesTheLogSayOneShortLine`, `TestTheLogSaysAShortTextOfThisProgram`, `TestALineOfTheServerIsNotLongerThanALine` |
| SSH-06 | The places are counted by network: /32 of IPv4, /64 of IPv6 | Yes | `TestThePlacesAreCountedByNetwork` |
| SSH-07 | `SO_EXCLUSIVEADDRUSE` on the listener, through `net.ListenConfig` | Yes. **The test is not the one of the record**: it ran in a test program on the client of the pair, with one account. Not tried: a program of another account, and the installed hub | `TestThePortOfTheListenerIsItsOwn` (Windows). On that Windows 10 a second socket with `SO_REUSEADDR` was refused without the option too, so the run does not tell the two apart |
| SSH-08 | Go 1.27.5. The `toolchain` line of `go.mod` is `go1.27.5`; the project builds and passes its tests and checks on it, with the network off | Yes (later the same day: the owner installed Go 1.27.5. This row said "Not made", that the project was held to 1.27.4; it is not any more) | `go run ./tools/check` and the whole suite on Go 1.27.5 |
| SSH-09 | The design note has the list that the port offers (section 12.1), read from the port by a test. One thing more than asked: the offer names one MAC, where the library sent all it has, with HMAC-SHA1 among them. No MAC is ever used with AES-GCM | Yes, and that one thing more | `TestThePortOffersWhatTheDesignNoteSays` |
| SSH-10 | The transport says that a connection has ended (`transport.PeerStatus.Ended`), and the engine says "not online" then, whenever the peer was last heard | Yes | `TestAPeerWhoseConnectionEndedIsNotOnline` (`internal/engine`), `TestStatusSaysAtOnceThatAConnectionEnded` |
| SSH-11 | The line in the design note (section 12.5) | Yes | none |

**The checklist (A8) and P9** are in the playbook, section 8.2, with a
date. Two lines were added to the nine, for what the fixes made: that
only the hub can show the host key, and that both machines have a build
of the same making of the keys. The text of P9 says "read line by line
in a security review" where the record says "in the security review":
the making of the host key is newer than the review, and the playbook
says so there.

### How the keys are made now

Section 12.1 of the design note (`docs/design/SSH-transport.md`) has it
in full, and `internal/key/pair.go`, `internal/transport/ssh/keys.go`
are the code: 270 lines with their comments, and the gate 200 more. In
short:

- One making for every key of the secret of a pair: HKDF-SHA256, the
  salt `tuntap pair secret 1`, and as info the use, a zero byte and what
  the key is bound to. The proof of the start of a CX instance from
  another machine is made so too (CXT-05 of the other record).
- Of the pair: the user key, the key of the hint, and a "host base".
- The hint is a fresh public key of X25519 and its MAC under the key of
  the hint.
- The host key of a connection is Ed25519 of HKDF over X25519(fresh,
  hub) and the host base, bound to both public keys and the fresh one.

What a reader should ask of it, as the author sees it:

1. Is it enough that the client compares the host key it computed with
   the one that signed the exchange? The signature is over the hash of
   the exchange, as in every SSH, and the key that signs can be made
   only with the private key of the hub or the fresh private key.
2. The fresh key is used for one X25519 and thrown away. The private key
   of the hub is used in X25519 with a point that anybody with the hint
   key of a pair chose. Points of low order are refused; is anything
   else to refuse?
3. A hint can be sent again (SSH-03). The hub then signs a new exchange
   with the same host key as in the recorded connection. Nothing is
   learned by that which the first connection did not show; is that so?
4. The gate parses the first packets of a connection before the library
   does. It is fuzzed, and it is new code where a machine with a
   recorded hint reaches it.

### What ran

On the build machine (macOS), 2026-12-13, with Go 1.27.5 (SSH-08): every
test of the project at 1 and 2 processors; the packages that were
changed under the race detector; `go run ./tools/check`. `FuzzGate` is
new, for the gate, and
`FuzzReadHint` was changed for the new hint. The four fuzz tests of the package ran on 2026-12-13
and found nothing: `FuzzGate` 12 minutes (45.7 million inputs),
`FuzzReadHint` 6 minutes (26.5 million), `FuzzEnds` and `FuzzWhole` 3
minutes each (16.1 and 15.0 million).

On the client of the pair (Windows 10), 2026-12-13, with test programs
built on the Mac for Windows: the package of the transport at 1 and 2
processors, 25 rounds, all pass; and once each, at 1 and 2 processors,
the packages of the engine, `internal/state`, `internal/key`,
`internal/remote`, and `internal/cxmgr` without its one test that reads
the source tree. All pass. The installed program was not
touched, and the test programs were removed.

**What that run found.** The first time the package of the transport
ran there at 2 processors, it failed in 8 rounds of 14, in two tests.
One was a fault of the fix of SSH-03: the count of failed handshakes was
made when a handshake ended, and asked when the next began, so an
eleventh came through before the tenth was counted ("a recorded hint got
11 key exchanges in 100 tries, want 10"). On the build machine it had
not shown in 600 runs. A handshake counts from its beginning now. The
other was a test that looked at the log of a machine a moment too
early; the test waits now.

### What is open

1. **A second reader** for the making of the host key and for the gate.
   Until then the fix of SSH-02 is the author's word.
2. **A run on the pair.** The program with the fixes was not installed
   on the hub and the client, and no check of A5 was made again by hand.
   The table of A5 above is of the program before the fixes. What
   changes in it is known from the tests alone: A5-1 has another list
   (section 12.1 of the design note); in A5-2 `ssh-keyscan` gets no key
   at all, because the hub answers nothing; in A5-8 the log of the
   client says "the connection ended" where it said "host key mismatch".
3. **The report to the authors of the library** (SSH-01, the first
   half): not sent yet (the decisions of the owner, below).
4. **The hub and its clients need the same build** from here on, for the
   tunnel over SSH and for `cx remote`: an old and a new machine do not
   connect over SSH. Over WireGuard they do.
5. AES-256-GCM is the one cipher. On a processor without instructions
   for AES it is slow, and Go's code for such a processor is not written
   to take the same time for every key. New keys are made after 1 GiB
   each way, as P7 saw it: the transport names the number now, because
   the library left to itself waits 64 GiB with AES-GCM. With the new
   cipher that is shown by a test with a small number
   (`TestTheTunnelLivesThroughNewKeys`), and 3 GB each way on the pair
   (A5-9) were not sent again.

### Later the same day: three decisions of the owner (2026-12-13)

In writing, after the list above was read:

1. **SSH-02: the host key stays as it was made** ("keep your
   host-key"). The fix of the record, a key of the hub in the config of
   every client, is not made. A second reader for the making is still
   open (1, above).
2. **SSH-08: Go 1.27.5.** The owner installed it and asked that
   everything be tested on it. The `toolchain` line of `go.mod` is
   `go1.27.5`. On it, with the network off: `go run ./tools/check`,
   every test at 1 and 2 processors, and every package under the race
   detector. All pass. govulncheck v1.11.0, built with Go 1.27.5, with
   the database that the review had (2026-12-11 21:51 UTC), on the
   source for windows/amd64 (also with the tag `production`),
   windows/arm64, windows/386, darwin/arm64, darwin/amd64 and
   linux/amd64: the exit code is 0 each time, with no vulnerability in
   code that the program calls and none in a package that it imports.
   The four of SSH-08 are gone from the standard library. Two of the
   four numbers, GO-2026-7052 and GO-2026-7051, are still named for a
   module that is required, `golang.org/x/net` v0.63.0 (fixed in
   v0.64.0): they are in packages of it that the program does not
   import, and `vendor/` was not changed for them. Not run again on Go
   1.27.5: the fuzz tests, and the test programs on the client of the
   pair, which were built with Go 1.27.4 before this. The documents
   that say which Go to install say 1.27.5; what a record says of a run
   of an earlier day with Go 1.27.4 is left as it is.
3. **The report to the authors of the library is not sent yet.** The
   owner has asked that it be sent after this work is pushed, with a
   fix proposed to the library. As this is written, nothing was sent to
   anybody.
