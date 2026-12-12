# S-CX-tunnel — Security review of the CX parts, and of the fixes that nobody read again (full)

> **This record fails on two findings.** The eleven checks by hand of part
> B were made on the pair on 2026-12-12 and 13, and two of them found a way
> around the kill switch. **CXT-06**: a CX program with the word `tunnel`
> asks `down`, and the network lock goes although the kill switch is on;
> everything leaves by the card. **CXT-08**: a program with `tunnel` and
> `peers` takes the place of the hub: it asks `down`, `peer remove`, `peer
> add` with a key and an endpoint of its own, and `up`; from then on the
> only way out of the client is a tunnel to the endpoint of the program.
> Both are high, and they block the gate. Everything else in part B holds,
> by the run or by reading. Six low findings are open.

- Date: 2026-12-12 for the reading; 2026-12-13 for the run on the pair.
- Code read: `ee6f7e9685ca3c99e32c1dcabc840216ee28974e`
  (`m6-one-program`). Part B is `b029da5`, `d7907a0`, `8881508`,
  `e126a3d` and `0d048c5`. Part C is the 18 commits of section 6 of the
  manual, from `ebbe3a2` to `bbe9109`. The run on the pair was made
  with a build of the commit read, from a clean clone: the SHA-256 of
  its `tuntap.exe` was `ec24bc19c7a2671e3f890dc9db1c7ec164d71de1a775861b33645dc5b44018d0`.
- Reviewer: ZCode (model GLM-5.4), a coding agent, at the request of the
  owner, from the manual `docs/reviews/S-manual-SSH-and-CX.md`. It wrote
  none of the code. Two second readers from fresh contexts (agents) read
  part B and part C each, and wrote temporary tests, which are not in the
  tree. Where this record relies on a second reader and not on the lead's
  own reading or run, it says so. The run on the pair is the lead's own.
- Depth: full (playbook, 8.3). Areas: B1 to B4 and part C of the manual,
  and the areas of S4 and S5 that they touch.
- Decision: **fail**, on CXT-06 and CXT-08.

## Findings

The two high ones are first.

| ID | Severity | Finding | Fix, and the test that proves it |
| --- | --- | --- | --- |
| CXT-06 | **High** | B3-5. With the word `tunnel` a CX program asks `down`, and it is the `down` of an administrator: `internal/engine/cxcontrol.go:94` calls `e.Down`, which calls `takeDown(true)`, and "leaving" means that the lock goes whatever the kill switch says (`internal/engine/engine.go:1167`). Shown on the client, in a full tunnel with the kill switch on, twice. `@tuntap down` was answered `ok`; the log of the service has "down: asked through the API" and, two seconds later, "the network lock is off", seven seconds after "the network lock is on, and stays when the tunnel goes down"; `tuntap kill-switch` still said that it is on, and `status` said down. Then everything left by the card: TCP to four ports of the hub and over IPv6 connected in 37 to 94 ms, a name was answered, UDP to the router was answered, ping 8.8.8.8 was answered, HTTP by the card was 200 over IPv4 and over IPv6. On the wire, in those 22 seconds: 159 frames of the client (TCP 78, the name service of Windows 27, DNS 27, ICMP 12, mDNS 12, ARP 2); in the 7.5 seconds before, none. The manual's B3-5 and the design note (section 5) mean the other thing: the word gives the tunnel, and the lock "cannot be asked". The log of the service says "down: asked through the API", as for an administrator: nothing says that a program asked. | **Open. Blocks the gate.** The `down` of the control must do what a crash does when the kill switch is on: the tunnel goes, the rules stay, until the tunnel is up again or an administrator turns the kill switch off. The answer of the control and a line of the log say that a CX program asked, with the name of its instance. Until it is fixed, `-control tunnel` is not to be given to a program on a client that is in, or can be put in, a full tunnel; BUILD.md and the design note should say so. Test: `TestAProgramWithTheWordTunnelKeepsTheLock`: a client in a full tunnel with the kill switch on, `down` through the control, and the rules are still there. On the pair: the probes by the card are refused with 10013 after the `down` of a program. |
| CXT-08 | **High** | B3-6. With the two words `tunnel` and `peers`, a CX program takes the place of the hub of a client in a full tunnel. A peer with another endpoint is refused only while the adapter is up in a full tunnel (`errHubMoved`, `internal/engine/peers.go:219` to `222`), and that is asked only when the transport is live (`changePeers`, `:211` to `228`); the word `tunnel` takes the adapter down. Nothing in the control (`cxcontrol.go:77` to `97`) looks at the role, at the full tunnel or at the kill switch. Shown on the client, with the kill switch on and the lock on: `down` → `ok`; `peer remove <hub>` → `ok`; `peer add <key of the test> 10.10.0.9 192.168.1.142:51820` → `ok`; `up` → `ok`. Then `status`: one peer, with the key and the endpoint of the program; full tunnel on, kill switch on, lock on. The service of the client dialled the listener of the test on the Mac four times in 20 seconds, with its version line (`SSH-2.0-tunt…`). On the wire in those 22 seconds the client sent nothing else: 18 frames of TCP to 192.168.1.142:51820, an ARP, a reply of a neighbour; nothing to the hub. So the traffic of the machine goes to the new peer, with the lock kept for it: that is what B3-6 says may not be, and the lists are the hub's, so a hub of the attacker forwards what it wants. With `peers` alone a program can take the hub out of `config.json` for good (shown): at the next start of the service the client has no hub, and with the kill switch on it stays locked. Not shown: a hub of the test that answers with the key of the program, and a packet carried to it; the listener answered nothing. | **Open. Blocks the gate.** (1) The control refuses `peer add` and `peer remove` on a client, with the adapter up or down: a client has one peer, the hub, and in a full tunnel it is where everything goes; the administrator sets it. The word `peers` stays for a hub, whose peers are clients. (2) Until then, `cx add` and `cx run` refuse `tunnel` and `peers` for one instance, and refuse `peers` on a client that has a full tunnel. And the window shows the words (CXT-01). Test: `TestAProgramCannotChangeTheHubOfAClient`: `peer remove` and `peer add` through the control are `refused` on a client, with the adapter up and with it down, and `config.json` is the same; `TestAnInstanceHasNotTunnelAndPeers`. |
| CXT-01 | Low | B3-8. The window shows nothing of the standing permissions of an instance. The bridge does not give the page the words of control, the kinds of events, nor to which peers the instance is open (`internal/desktop/bridge.go:860`, the struct `cx` has no such field), and the page prints only the libraries (`internal/desktop/assets/app.js:1338`). `tuntap cx list` prints all four (`internal/cli/cx.go:462`). So an administrator who starts an instance from the window does not see that it may ask `tunnel down`, or that a peer may start it from another machine. | **Open.** Give the page `control`, `events` and `remote` of an instance, and print them under the program as `cx list` does. And the box that asks yes to `cx start` says what the instance may ask. Test: `TestThePageIsToldWhatAnInstanceMayAsk` (the bridge) and one of the assets (the three notes). |
| CXT-02 | Low | In `internal/cxmgr/control.go:168` the goroutine of the commands chooses at random between "the process is told nothing more" and the next command, when both are there. A command that waits can still be done after the instance was stopped. It is a command that the instance had the word for, so nothing new is reached. | **Open.** Look at `a.in.done` first, in every turn. Test: `TestACommandThatWaitsIsNotDoneAfterTheStop`: a command in the queue, `done` closed, and the control of the engine is not called. |
| CXT-03 | Low | In `internal/engine/cxcontrol.go:136` the whole text of the error of a command goes to the program. The errors of the engine can name a file of this machine, as the path of `config.json`: seen in the run, "writing config.json: rename …config.json.tmp …config.json: Access is denied". The start from another machine says fixed sentences instead (`internal/engine/cxremote.go:319`). | **Open.** A fixed sentence per kind of failure, as the remote start does. Test: `TestNoAnswerOfTheControlNamesAFile`: make the engine return an error with a path, and the answer has none. |
| CXT-04 | Low | B4-10. With `any`, an instance is open to every peer, also one that is added later. Only the design note says so (`docs/design/CX-and-the-tunnel.md:392`). The help says "every peer" (`internal/cli/cli.go:1151`, `internal/cli/cx.go:158`) and so does BUILD.md (`:702`). | **Open.** Four words in the help and in BUILD.md: "also one that is added later". No test. |
| CXT-05 | Low, a remark | B4-1. The key of the proof of the remote start is HKDF-SHA256 of the secret of the pair with no salt and the info `tuntap cx remote 1` (`internal/remote/proof.go:53`); the keys of the SSH transport use a salt with the same secret (`internal/transport/ssh/keys.go:70`). The two have another info, and no way is known to get one key from the other. And the secret of `proofKey` is not cleared when `hkdf.Key` fails, which is the path of an error only. | **Open, no hurry.** One salt for every use of the secret of a pair, with the use in the info; `defer clear(secret)`. Test: the tests of `derive` and of `proofKey` with vectors. |
| CXT-07 | Low | B3-7. A program of any account that holds `config.json` open to read makes every change that is saved fail: the rename of `config.json.tmp` gets "Access is denied". Seen first in the long run of B3-7: 10,000 asks at five a second, four errors "saving the lists: … Access is denied". Then in a try that was made on purpose, with a handle that reads the file and shares reading alone: `allow add` and `deny add` both answered the error, the two lists were unchanged (the filter got its old lists back, `setLists`, `internal/engine/lists.go:169`), `status` answered, and the file was whole; after the handle was closed, `ok`. Every setter of the store writes so (`internal/state/state.go:125` to `187`): with such a reader, `kill-switch on` says "the kill switch is not changed", and it is not changed. Nothing was left apart. | **Open.** Wait for the rename a few times, a reader being usually gone in a moment; then the error, as now. Test: `TestAChangeIsSavedWhenAReaderIsThereForAMoment`: a handle as the try's, a change, and it is saved. |

Two high findings are open, CXT-06 and CXT-08. No medium one. The six
low ones are for the list of 8.3.

## Part B, areas checked

The tests of `internal/cxmgr`, `internal/remote`, `internal/svc`,
`internal/desktop` and `internal/engine` pass on the build machine
(macOS), with `-cpu 1,2` and with `-race`. The run on the pair is of
2026-12-12 and 13, on the hub and the client of the author, with the
pair on SSH.

### B1. A CX program talks through the tunnel (`b029da5`)

| No. | Result | What was seen |
| --- | --- | --- |
| B1-1 | Holds on macOS; the test of Windows not run | `TestACXProgramOpensNoSocketWithoutTheLibrary` passes in `internal/svc` on macOS. The tests of `internal/svc` that need Windows were compiled and vetted, and not run. By the run: every CX process of this review was started under the service, on both machines. |
| B1-2 | **Holds by the run** | A client in a full tunnel with the kill switch on (lock1). The example client with `net`, to 10.10.0.1:7007 in the tunnel: "connected … got back: hello through the tunnel", code 0. To 192.168.1.138:7008 by the card: "error 1", code 1, in 0.3 s; the echo of the hub got nothing. The capture inside the client, at its card, for the 215 s under the lock: TCP to 192.168.1.138:51820 (the tunnel), ARP, DHCP, the discovery of neighbours, and nothing else. |
| B1-3 | **Holds by the run** | On the client, with `net`: `tuntap cx run examples/echo-client.cx 10.10.0.1 7007`: "hello through the tunnel", code 0. With `tuntap deny add 10.10.0.2` on the hub: "nothing came back in 10 seconds", code 4. So the packets of a CX program go through the filter and the lists of the hub, as every packet does. |

### B2. Events (`d7907a0`)

| No. | Result | What was seen |
| --- | --- | --- |
| B2-1 | Holds | A line is made of the verdict, the direction, the protocol, and the two ends with their ports (`connWords`, `internal/engine/cxevents.go:130`), from the picture that the engine takes of the table of the filter. No byte of a packet is ever in it. |
| B2-2 | Holds | A process gets the kinds of its instance and no other: `Manager.Events` (`internal/cxmgr/events.go:206`) tells each process only the lines of the kinds that its instance names. None is the default. The kinds are set by `cx add` and `cx run`, which go through the API, which only an administrator reaches. |
| B2-3 | Holds | At most 256 lines of 512 bytes wait for a process (`MaxLine`). What comes after is dropped and counted, and the count is put in front of the next line that it reads. |
| B2-4 | **Holds by the run** | On the client: `tuntap cx run -events tunnel examples/events.cx` printed "1: event tunnel up"; four pings of the hub gave no line `conn`; `tuntap down` by hand gave "2: event tunnel down" and `up` "3: event tunnel up". The instance is not stopped by `tuntap down`. |
| B2-5 | Decision | Below. |

### B3. Control (`8881508`)

| No. | Result | What was seen |
| --- | --- | --- |
| B3-1 | Holds | The table `controlCommands` (`internal/engine/cxcontrol.go:44`) has twelve commands and nothing calls another: `status`, `peer list`, `allow list` and `deny list` (the word `status`); `allow add`, `allow remove`, `deny add` and `deny remove` (`lists`); `peer add` and `peer remove` (`peers`); `up` and `down` (`tunnel`). No kill switch, no CX instance, no file, no transport. A line that begins with no command of the table is answered "error" with the list of the commands. Seen in the run, for `kill-switch off`. |
| B3-2 | Holds | The word is checked in the engine, in the server (`cxcontrol.go:113`), against the words that the config of the instance gives. The program sends text alone: it cannot change them. Seen twice: `deny add` with the word `status` only, and `peer add` with the word `tunnel` only, both "refused". |
| B3-3 | Holds | A command is 1,024 bytes at most and an answer 4,096; the answer is one line, quoted, with no control character (`answerLine`, `cxcontrol.go:165`); and the manager refuses to give on an answer that is not a plain line (`validAnswer`). Also 10 commands a second, 20 at once and 16 that wait for a process; what is more is refused, and said once a second in the log. Seen in the run: 9,919 of 10,000 asks refused for the limit. |
| B3-4 | **Holds by the run** | On the client, with `-control status`: `deny add 10.10.0.9` was answered "refused the instance may not ask "deny add": its control has not the word lists"; `kill-switch off` was answered "error "kill-switch off" is no command that a program may ask", with the twelve. The kill switch was off before and after. With the word, `status` was answered "ok state=up …". |
| B3-5 | **Finding, high**: CXT-06 | The lock does not stay when a program asks `down`. Also seen: with the kill switch off and the tunnel up, `down` was answered `ok` and the machine was open at once, as it is for an administrator. |
| B3-6 | Holds as the manual words it; **finding, high**, with the word `tunnel`: CXT-08 | With `-control peers`, the kill switch on and the lock on. `peer add <key> 10.10.0.9 192.168.1.138:51830` with the hub there: "error a client has one peer, the hub, and this one has one at 10.10.0.1. Remove it first". The program takes the hub away (`ok`): then it reaches nothing at all. `peer add` with the endpoint 192.168.1.138:51830 and then 192.168.1.142:51820 (a listener on the Mac): both "error the adapter is up in full-tunnel mode, and the way to another hub is made when the adapter comes up". The rules of the lock (`netsh wfp show state`) before and after the asks: 13 items of tuntap in both, the same. Three probes in each state: TCP by the card refused 10013, no name, nothing by UDP, HTTP 000 everywhere; nothing came to the spy of the hub or to the listener on the Mac. With the word `tunnel` too, the program changes the hub: CXT-08. |
| B3-7 | **Holds by the run**, with CXT-07 | On the client, with `-control lists`. Fast: 10,000 asks in 6.8 s: 55 `ok`, 9,919 refused for the limit, 26 errors "already"; `status` answered during and after; `config.json` whole. At five a second, 21 minutes: 10,000 asks, 9,996 `ok`, 4 errors (CXT-07); 104 looks meanwhile: `status` answered each time and the file was whole each time; its hash at the end was the one of the start. |
| B3-8 | Decision, and findings | Below; CXT-01, CXT-06, CXT-08. |
| B3-9 | Holds; seen in the run | Every command is in the log of the instance with the start of its answer (`internal/cxmgr/control.go:180`), as `@tuntap down / answer: ok` in `cx logs`; what was refused for the limits is counted there. The log of the service says it once a second. For `down` it says "down: asked through the API", which is what it says for an administrator (CXT-06). What was refused in the last second before a process ends is not said: a remark. |

### B4. The start from another machine (`e126a3d`, `0d048c5`)

| No. | Result | What was seen |
| --- | --- | --- |
| B4-1 | Holds, with CXT-05 | The key of the proof is made as the keys of the SSH transport are: X25519 of the two keys of the pair, which refuses a public key that gives everybody the same secret, and HKDF-SHA256 with the two keys of the machines in the info, each in its place (the one that asks, the one that is asked). The proof is HMAC-SHA256 of the key over both numbers of 32 bytes and every field of the request, each with its length. |
| B4-2 | Holds | `admit` (`internal/remote/server.go:89`) looks for the address of the connection among the peers of the config and takes the key of that peer, before anything is read. Then `serve` reads two lines of 4 KiB at most: the first has the key of the asker and its number, the second the request and the proof. Only then is the command done. |
| B4-3 | Holds | `TestARequestCannotBeSentASecondTime` passes. An answer is taken only with a proof over both numbers. A refusal has no proof, and says one thing (`{"refused":true}`): a program that has taken the port on the machine that is asked can make every asker believe that it was refused, and nothing more: it can give no answer, no log and no start, because it has no key. It must be a program of that machine, bound to an address of the tunnel, before the server is. |
| B4-4 | Holds | 8 connections, 2 of one address, 10 seconds for the request (`internal/remote/wire.go:47`). The place is given back before the connection is closed, in the function that ends `handle` (`server.go:129`). After `serve` has returned nothing reads from that connection, so the moment when it is open and counts for nothing cannot be used. A peer can hold no more than its two places: a peer sends from the addresses of its networks alone, which the transport checks. |
| B4-5 | Holds | The request names an instance. The machine that is asked starts what its own `config.json` has, with the rights that its own administrator gave, by the way that `cx start` goes. The file is looked at once more before `cx` starts, and that is in the manager, so it holds for a start from another machine as for one from the window (`same`, `internal/cxmgr/instance.go:309`, called from the one `start` that every start goes by, `:214`). |
| B4-6 | **Holds by the run** | On the hub: the port of the remote start listens on 10.10.0.1:51821 alone (the hub has no address of IPv6 in the tunnel), while the tunnel is up and an instance is open to somebody, also one that is stopped. After `tuntap cx close` (nobody open): "no longer listening on 10.10.0.1:51821". |
| B4-7 | **Holds by the run** | From the Mac, the third machine: TCP to 192.168.1.138:51821 and to 192.168.1.141:51821 had no answer (time out). |
| B4-8 | **Holds by the run** | An instance open to 10.10.0.9 alone: from the client, "10.10.0.1 refused. …", and one line in the log of the hub for a request. With nobody open: "cannot be reached at the port 51821: … i/o timeout". |
| B4-9 | Holds by a run on the loopback, and **by hand from the client** | A line of hello came back with a number; a proof of zeros was answered `{"refused":true}`; the instance did not run; the log of the hub said "10.10.0.2 is refused: the proof of its request does not hold". On the client it was sent from PowerShell, with no key of the proof, over the tunnel on SSH. |
| B4-10 | Holds by runs | The peer removed on the machine that is asked: refused before any number (loopback); on the pair, from the client, "cannot be reached at the port 51821 … i/o timeout". The peer added again: the list works ("open to this machine: 1"). `any`: a peer that is added later may start the instance, and it is written in the design note alone: CXT-04. |
| B4-11 | **Holds by the run** | With the pair on SSH: from the client, `tuntap cx remote 10.10.0.1 list`, `start` and `stop` of `echo-server` work, as on WireGuard. |

## The two decisions of the manual

**B2-5. Is one word of an administrator enough for `conns`?** Yes.

- `conns` says who talks to whom on this machine: addresses, ports and
  the verdict. No byte of a packet.
- It is off by default, and an administrator gives it to one instance,
  as the design note says.
- `net` is given the same way, and it is worth more: who has `net` makes
  its own connections. On Windows a process of any account can also read
  the table of the connections of the machine by the API of the system
  ("IP Helper"), unless its token is cut to prevent it, which ours is not
  made for. So `conns` gives the program little that it could not get
  with `net`.
- Every line that it is told ends in nothing: the lines are written to
  its standard output. They are not in the log; the commands are.

The condition is CXT-01: the administrator must see, in the window, that
an instance has the word. Today the window shows it nowhere.

**B3-8. A program with a word is not asked each time. Is that right, and
should the window show that an instance has a word?**

- It is right, and asking each time would not have stopped what was
  found. The word is a standing permission, and the administrator says
  yes to it where it is given: in a terminal, or in the window, where
  the box shows the whole command, `tuntap cx add ... -control
  tunnel ...`, before it is made (`changes`, `internal/desktop/bridge.go:507`:
  a `cx` that is not `list`, `files` or `logs` is a change). To ask the
  administrator again for every `status` of the program would make the
  word useless.
- But two of the words give more than a program should have on a client
  in a full tunnel. `tunnel` gives the lock (CXT-06), and with `peers` it
  gives the hub (CXT-08). A yes to the word is then a yes to everything
  that the kill switch is there to prevent, and the administrator is not
  told that. The fault is in what the words give, not in the one yes: it
  is CXT-06 and CXT-08 that are to be fixed.
- The window should show the words, and it does not: CXT-01. The page of
  the window asks the administrator before a change of the page (S5-17),
  and the same page gives the words; so the page must also say what it
  gave. A start from the window should say in the box what the instance
  may ask, because that is the moment when the standing permissions begin
  to be used.

## Part C, the fixes that nobody read again

For each commit: what the lead read and ran. "Read" is the lead's own
reading of the change. "Second reader" is the reading of the second
reader of part C, which the lead did not repeat line by line. The tests
were run by name on the build machine (macOS): 72 of them, in
`internal/forward` (28), `internal/engine` (17), `internal/desktop`
(19), `internal/filter` (2), `internal/cli` (3), and one each in
`internal/svc`, `internal/cxmgr` and `internal/remote`. All pass. One
test of `internal/svc` that needs Windows is skipped there. The tests
that need Windows are compiled and vetted for Windows by `tools/check`.
Of them, the tests of `internal/lock` ran on the client of the pair
(Windows 10): 33 pass and 4 skip (the three helpers and the one that
stops the network of its machine, which runs only with
`TUNTAP_LOCK_TEST`). The others were not run.

| Commits | What | Read, run | Closed? |
| --- | --- | --- | --- |
| `ebbe3a2` | S6-01 (high), and S6-02, S6-03, S6-06, S6-08, S6-09 | **Read by the lead.** The forwarder gets the networks of the tunnel (`Options.Tunnel`) and sends nothing there, by TCP, UDP or ping, of either family: `toInternet` (`forward.go:620`), `forbidden` (`:749`), and `forbidden` is asked at the three places where a client's packet goes on (`:1261`, `:1378`, `echo.go:117`). A hub cannot be given a default route (`config.go:276`). Tests: `TestAClientIsNotCarriedToAnotherClient`, `TestNoICMPMessageCrashesTheHub`, `TestAnOpenConnectionHoldsItsPlace`, `TestAPingIsNotSentWhereTCPIsNot`, `TestTheTwoWaysOfAUDPFlowDoNotShareABuffer`: pass. `TestARequestOfDHCPGoesToItsServersOnly` is of the lock: it ran on the client. By the run (lock1 and lock3): DHCP passes under the lock by broadcast alone, and a program bound to the card on port 68 put one datagram on the card, to the broadcast. | **Closed.** S6-01, S6-02, S6-03, S6-06, S6-08, S6-09. |
| `1e2826c` | S6-05, S6-07 | **Read by the lead** (the lists at both ends), and the tests ran: a packet that is sent on is asked of the lists at both of its ends (`filter.Device.Forwarded`, `internal/filter/device.go:158`, called at `forward.go:647` and `:665`), and a client that the deny list names is forwarded nothing. The limits by client and the idle time of TCP: second reader; `TestADeniedClientIsForwardedNothing` (in `internal/filter` and in `internal/forward`), `TestOneClientCannotHoldEveryConnectionBeingMade`, `TestOneClientCannotHoldEveryFlow`, `TestOneClientCannotHoldEveryPing`, `TestAConnectionOfTCPIsClosedWhenItIsIdle`: pass. By the run (B1-3): with `deny add 10.10.0.2` on the hub, the client's program got nothing. | **Closed.** |
| `f3b857c`, `d5dc0c5` | S6-10 to S6-17, `lose6`, S4-11, S4-12 | **Second reader** for the lock of Windows. The lead read at the commit read the rule that matters here and in S-SSH: the exception to the hub, which has a condition on the application and on the user, and takes TCP when the transport is SSH (`lock_windows.go:1098`). Tests of the engine and of the forwarder pass (`TestTheRuleOfTheTunnel…`, `TestTheTunnelComesBackByTheHubInTheRules`, `TestAClientSendsToNoBroadcast`, `TestTheAddressesOfTheHubAreAskedAgain…`, and the rest of the list above). The tests of the lock ran on the client: 33 pass; the one on the real firewall (`TestTheLockOnThisMachine`) was not run by the reviewer. Instead the lock was shown by hand, with captures inside the client and on the wire, in five runs (below, "Attacks tried"): under the lock nothing left the client by the card in 215 s with the tunnel up, in 27 s without a process and in 120 s without the service; a connection made before the lock was cut; the exception to the hub is for `tuntap.exe` alone (TCP to the port of the hub from PowerShell: refused 10013). | **Closed by reading, by the run of the author (S6) and by the run of the reviewer.** The lock itself holds; what goes around it comes from the control of CX (CXT-06). |
| `675e572`, `9afc233`, `13ab05b` | IPv6 through a hub without a way to the IPv6 internet; what a hub does not send on is not asked of the lists | **Second reader.** Tests pass: `TestAHubWithoutAWayToTheIPv6InternetCarriesToItsOwnNetwork`, `TestWhatTheHubDoesNotSendOnIsNotAskedOfTheLists`, `TestAHubWithoutAWayCarriesToANetworkBehindARouter`, and the rest. | **Closed.** |
| `6696d91` | On a hub the lists show what the clients may reach | **Second reader.** It changes what is shown, and no rule. Tests pass. | **Closed.** |
| `833d552` | S5-14 | **Read by the lead.** A task is recognised by the command of its one action, read as the XML that it is (`taskCommand`, `internal/svc/desktop.go`): a task with more than one action, or with an action that is no program, is not ours and is not written over. `TestATaskStartsWhatItsOneActionStartsAndNothingElse`: pass. | **Closed.** |
| `2c5a490` | S5-16 | **Read by the lead.** A call of the page has a longest size (`maxCallBytes`), a command 64 KiB, a copy 512 KiB, and four logs that are looked at. `TestTheBridgeKeepsWhatThePageAsksSmall`: pass. | **Closed.** |
| `8e4d6dc` | S5-17 | **Read by the lead.** A command of the page that can change anything waits for the yes of the administrator in a box of the program (`consent.go`), and the reading commands alone are named (`changes`, `bridge.go:507`): every command that is not known to read is asked about. What is no command is not asked about (`cli.Parse`). A yes that comes in under a second is not taken; after a no the window asks for nothing for a while. Tests: the nine of `consent_test.go` and `TestAChangeFromThePageWaitsForTheAdministrator`: pass. The box on Windows itself (`consent_windows_test.go`): not run. | **Closed** by reading; the box is not shown here. |
| `6503180` | S4-10 | **Read by the lead.** The program is looked at once more by its path, through every link, immediately before `cx` is started, and must be the file that the manager took (`same`, `internal/cxmgr/instance.go:309`). What is changed after that look is still followed: the comment says so, and it needs a write in the folder of the CX programs. `TestAProgramThatIsChangedWhileItIsStartedIsNotRun`: pass. | **Closed** as S4 rated it (low). The last window is written in the code. |
| `23d8beb` | S4-01 (medium) | **Read by the lead.** A process of an instance does not get the token of the server. Under the service (SYSTEM) it gets one made of a logon of LOCAL SERVICE: without privileges, SYSTEM and Administrators for refusing only, restricted to the SID of the instance and to Everyone, Users and RESTRICTED, of low integrity, and with a list of who reaches what it makes (`internal/svc/cxtoken_windows.go:109`). Before a process gets it, it is asked back: not SYSTEM, restricted, low (`checkCXToken`, `:310`). When the server is not SYSTEM, the token is made from that of the server, with the same restrictions. All the tests of it need Windows: **not run**; compiled and vetted. By the run: every CX process of this review on the client and on the hub was started under the service, so the token was made and asked back each time; and none of them could change what only an administrator may (B3-2, B3-4). | **Closed by reading.** The run is the author's (S4, the record of 23d8beb). |
| `c094b81` | R2-07 | **Read by the lead.** The check of the UDP port of a hub moved from the transport of WireGuard to `internal/netcfg`; on macOS and Linux there is nothing to ask, and the bind fails by itself. On Windows the test needs Windows: not run. | **Closed.** |
| `8077357`, `9c09a31`, `e9f9f41`, `bbe9109` | Four small changes of the window and of `help` | **Read by the lead.** `help` says once that every command needs administrator rights; the page proposes a name that the service takes; the notes under the programs say what a CX process may do; a line that is no command is not asked about. Tests pass. | **Nothing to close**: R-findings and words. |

### The other 21 commits

`git log 2534302..HEAD` has 46 commits. By `git show --name-only` of
each, run by a script: 25 change a file outside `docs/` and `README.md`
(the 18 above and the 7 of parts A and B: `dd0efb2`, `be15594`,
`b029da5`, `d7907a0`, `8881508`, `e126a3d`, `0d048c5`), and 21 change
none: `ee6f7e9`, `aec11da`, `6220d04`, `b504ec0`, `07e3604`,
`8a4f273`, `0f46a93`, `b527bde`, `ed91fcf`, `2cc9bb2`, `9b92a95`,
`69f3a54`, `37344e9`, `7addddf`, `012f796`, `fd34374`, `e33269a`,
`ecfbd91`, `bc0b7ad`, `65fea0b`, `9c0ad6c`. **Holds.**

## Attacks tried

All on the build machine, on the loopback:

| Attack | What was seen |
| --- | --- |
| A peer that is open to the instance, as a program without the key: a line of hello, then a proof of zeros (B4-9) | A number came back; the proof was answered `{"refused":true}`; nothing reached the host; the log of the machine that is asked says that the proof does not hold. |
| The same after the peer was removed (B4-10) | Refused before any number. |
| The second reader: 17 temporary tests of parts B2 to B4 | All passed, by its report. The lead kept none of them, and repeats none of their claims above without its own reading or run. |
| The tests of the packages, with `-cpu 1,2` and with `-race` | Pass. |

And on the pair (2026-12-12 and 13). "Locked" is a client in a full
tunnel with the kill switch on. Each probe is: TCP to four ports of the
hub by its address of the network and one over IPv6, a name by the
resolver of Windows, the same by UDP to the router, pings of the router,
of 8.8.8.8 and of the hub in the tunnel, and HTTP by the card over IPv4
and over IPv6 and in the tunnel. A capture was made inside the client at
its card, and on the hub at its card on the wire.

| Attack | What was seen |
| --- | --- |
| The CX example client with `net`, under the lock (B1-2) | In the tunnel: the echo of the hub answered. By the card: "error 1" in 0.3 s, and the hub got nothing. |
| A stranger on the network while the client is locked | From the Mac: TCP to the client on ports 22, 135, 139, 445, 3389, 51821, 51820 and 8000 had no answer. |
| A program that holds a connection to the hub before the lock goes on (S6-17) | It was cut: "An existing connection was forcibly closed by the remote host". |
| A program bound to the card of the client on port 68, sending to port 67 of four addresses under the lock (S6-03) | The four sends returned; one datagram was on the card, to the broadcast. |
| `ipconfig /renew` under the lock (S6-03) | The lease came again in 0.9 to 4.4 s, by broadcast. |
| The service of the client killed under the lock | The lock stayed: 27 s without a process, nothing on the card but the reset of the connection of the tunnel and two frames of the discovery of neighbours. Up again by itself 27.8 s later. |
| The service of the client stopped for two minutes under the lock | 31 probes: TCP refused 10013 at once, no name, nothing by UDP, HTTP 000. On the card: six frames of the discovery of neighbours, and nothing else. |
| The hub down for a minute | Nothing left the client; it was connected again by itself 15 s after the hub was up. |
| A program with `-control status` asking `deny add` and `kill-switch off` (B3-4) | "refused" and "error"; the kill switch not changed. |
| A program with `-control tunnel` asking `down`, locked (B3-5) | **CXT-06.** The lock went and everything left by the card. |
| A program with `-control peers` asking `peer add`, locked (B3-6) | Refused with the hub there; the hub taken away, refused for any endpoint but the hub's own; nothing reached the client's new peer, for there was none. |
| A program with `-control tunnel` only asking `peer add` | "refused … its control has not the word peers". |
| A program with `-control tunnel,peers` asking `down`, `peer remove`, `peer add`, `up`, locked | **CXT-08.** The tunnel of the client went to the endpoint of the program, and nothing else left. |
| A program with `-control lists`: 10,000 asks, fast and at five a second (B3-7) | `status` answered each time; `config.json` whole each time; four saves failed while a reader had the file open: CXT-07. |
| A reader of `config.json` during a change | Every kind of change fails with "Access is denied", and nothing is left apart. |
| The remote start from a client that is not open to the instance; with no key; after the peer was removed; from the third machine (B4-7 to B4-10) | Refused with one line in the log; `{"refused":true}`; time out; no answer. |
| The tests of `internal/lock` on the client | 33 pass, 4 skip. |

## The run on the two Windows machines, and the hashes

The machines are the pair of the author: the hub DESKTOP-67V0VA0
(Windows 10 19045, 192.168.1.138) and its client WINDOWS-10-VIRT (a
machine of VirtualBox on the hub, 192.168.1.141). They were reached over
SSH with the account that the owner gave. The Mac of the review
(192.168.1.142) stood for a stranger on the network, and, in CXT-08, for
the endpoint of a program.

- **The build.** `tuntap.exe` of a clean clone at the commit read was
  put in place of the program on both machines for the time of the run,
  and the two configs had `"transport": "ssh"`.
- **Rule 1**, the task that ends a lock: before each of the five runs
  that lock the client (the fourth was started twice), the task
  `tuntap-rescue` was made (SYSTEM, once,
  15 minutes ahead), and tried once before the first, with the tunnel up
  and nothing locked: it took the tunnel down. It was deleted after each
  run. After the first run it stayed by a fault of the driver of the
  review, and fired at its time, seven minutes after the run had ended:
  it took the tunnel down, as it is made to do; `tuntap up` brought it
  back.
- **Rule 2**: every run that locks was a task of SYSTEM.
- **Rule 3**: the service "Base Filtering Engine" was not touched.
- **Rule 5**: no private key was printed or written; the key of the test
  of CXT-08 is a public key made for the test.
- **Rule 4.** The SHA-256 of the two files were written down before the
  first run. At the end, the service was stopped, the two folders
  (`C:\Program Files\tuntap` and `C:\ProgramData\tuntap`) were put back
  from copies made before the first run, the hashes were read again, and
  the service was started (installed again on the hub, where
  `tuntap uninstall` was tried). Every file of the two folders was the
  same as its copy, and the pair was up again on WireGuard.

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
the scripts in the home of the account, the build of the review, and one
rule of the firewall of the hub that the review added for its listeners
were deleted. The one rule of the firewall named `tuntap` is the build's
own again (UDP 51820). A device of Wintun that is on the hub since
2023-12-20 is not of this run, and was left.

`TUNTAP_LOCK_TEST` was not set, so `TestTheLockOnThisMachine` did not
run; nothing on the machines was stopped but by the five runs above.

## What was not done

- **CXT-01, by eye.** The window was not opened: the reviewer had no
  screen on the machines. The finding stands by the reading of
  `bridge.go` and `app.js`.
- `TestTheLockOnThisMachine`, the test of the lock on a real firewall:
  the lock was shown by hand in the five runs instead.
- The tests of `internal/svc`, `internal/desktop`, `internal/state` and
  `internal/ipc` that need Windows.
- A hub of the test answering with the key of a program (CXT-08): what
  is shown is that the tunnel of the client went to the endpoint of the
  program.
- The start from another machine from another network than this one.

## For the owner

Two findings block the gate, and they are to be fixed before the
release:

1. **CXT-06.** The `down` of a CX program must not take the lock off
   while the kill switch is on.
2. **CXT-08.** A CX program must not be able to change the hub of a
   client.

Until both are fixed, a client that is in, or can be put in, a full
tunnel should have no CX instance with the word `tunnel`, and none with
`peers`. BUILD.md and the design note (section 5) should say so. CXT-01
matters more now: the window gives the words and does not say that it
gave them.

The six low findings are for the list of 8.3 ("keep a list and fix it
when working in that area").

## Limits of this review

- The window was not seen (CXT-01).
- `TestTheLockOnThisMachine` and the tests of the token of a CX process
  and of the box of the consent were not run on Windows; the lock was
  shown by hand.
- In CXT-08 no packet was carried to a hub of the test: the listener
  answered nothing.
- The second readers' tests were temporary, and are not in the tree.
- The reading of `f3b857c` (488 lines of the lock of Windows) is the
  second reader's; the lead read the rule of the hub alone.
- One run of the five was waited for badly: the driver of the review
  took an old log for the new one, and deleted the task that ends a lock
  while the run was still going (lock3b). The run ended by itself, 75 s
  after its start, and the client was unlocked by the script of the run.

## Decision

**Fail**, on CXT-06 and CXT-08. Both are high: traffic goes around the
lock, and to a hub that a program chose. They block the gate. The rest
of part B holds, by the run or by reading; part C is closed. The record
passes when both are fixed and their tests are in the tree.

## After the review: the findings are fixed (2026-12-13)

**Written by the author of the code, not by the reviewer.** Nothing
above was changed: the findings, the decision ("Fail") and the limits
are as the reviewer wrote them, and "Open" there is how it was on the
day of the review. This part says what was made of each finding. **The
reviewer has not read these fixes**, and the decision is the reviewer's
or the owner's to change, not this part's.

The owner asked for it in writing on 2026-12-13 ("after fix and do what
it wants, commit all things too").

### What was made

| Finding | Made | As the record proposed? | Test |
| --- | --- | --- | --- |
| CXT-06 (high) | The `down` of the control is not the `down` of an administrator any more (`internal/engine/engine.go`, `down`; `cxcontrol.go`). With the lock on and the kill switch on, the adapter goes down and the rules stay, as when the service dies. `config.json` keeps "the tunnel is to be up", so it is up again after a start of the machine; an administrator's `tuntap down` is the one way out of the tunnel. The answer to the program says that the lock stays, and the log has two lines: that the CX program of the instance asked, by its name, and that the lock stays. Without the kill switch, or with no lock on, it is as `tuntap down` | Yes | `TestAProgramWithTheWordTunnelKeepsTheLock`: a client in a full tunnel with the kill switch on, `down` through the control: the lock was not taken off, the answer says that it stays, `config.json` says `Up`; then the `down` of an administrator takes it off. `TestTheDownOfAProgramIsADownWithoutTheKillSwitch` |
| CXT-08 (high) | The first half: the control refuses `peer add` and `peer remove` on a machine that is no hub, with the adapter up or down, and also when the role cannot be read. The word `peers` stays for a hub | **The first half yes. The second half was not made**: that `cx add` and `cx run` refuse `tunnel` and `peers` for one instance, with the test `TestAnInstanceHasNotTunnelAndPeers`. The record gives it as the measure "until then"; the control refuses now on every client, whatever its words. On a hub a program may have both: a hub has no hub to lose. If the reviewer wants it besides, it is a few lines in `state` | `TestAProgramCannotChangeTheHubOfAClient`: `peer remove` and `peer add` through the control are `refused` on a client, with the adapter up and with it down, in a full tunnel and in a split one, and `config.json` is the same; after the `up` of the program the tunnel is the one to the hub. On a hub they are done as before (`TestAProgramAsksWhatTheCLIAsks`) |
| CXT-01 | The bridge gives the page `control`, `events` and `remote` of an instance. The window prints them under the log of a program, as three notes. The box that asks yes to `cx start` and `cx restart` says what the instance may ask, which events it is told and who may start it from another machine; when the service does not say, the box says that it does not know | Yes. **Not seen with the eye**: the window was not opened after the change | `TestThePageIsToldWhatAnInstanceMayAsk`, `TestTheBoxOfAStartSaysWhenTheServiceDoesNotAnswer` (the bridge), `TestTheNotesUnderAProgramSayWhatItMayAsk` (the assets) |
| CXT-02 | `serve` looks at `a.in.done` first, in every turn, and once more after it took a command | Yes | `TestACommandThatWaitsIsNotDoneAfterTheStop`. Without the fix it fails |
| CXT-03 | A program reads the reason only of what the engine refuses for what was asked: the answers 400, 404 and 409 of the API, which are made of what the program sent. Every other failure is "the server could not do it; the log of the server says why", and the log has the reason | Nearly: one fixed sentence for every failure of the machine, not one per kind | `TestNoAnswerOfTheControlNamesAFile` |
| CXT-04 | "also one that is added later", in the help of `cx open` and `cx add` and in BUILD.md | Yes | none |
| CXT-05 | One making for every key of the secret of a pair, in `internal/key` (`Secret`, `Derive`): the salt `tuntap pair secret 1`, the use in the info. The proof of the remote start has the use `cx remote 2: proof`; the secret is cleared after use. **The key of the proof is another one now: both machines need the same build for `cx remote`** | Yes | Vectors made without Go, for the machines of RFC 7748: `internal/key/pair_test.go`, `TestTheKeyOfTheProofIsTheOneOfTheVector` (`internal/remote`), `TestTheKeysOfAPairAreTheOnesOfTheVectors` (`internal/transport/ssh`) |
| CXT-07 | The rename of a save is tried again when it is refused as it is for a file that is held open: five times, in 0.8 s in all. Then the error, as before, and the old file is whole | Yes | `TestAChangeIsSavedWhenAReaderIsThereForAMoment`, `TestAReaderThatStaysFailsTheChangeAndLeavesTheFileWhole`, and with a real reader on Windows `TestAChangeIsSavedWhileAProgramReadsTheFile` |

The log names who asked for a change from here on: "asked through the
API", which only an administrator reaches, or "asked by the CX program
of the instance ...". The
documents that said "do not give `tunnel` or `peers` to a program on a
client in a full tunnel" say now what the two words do (BUILD.md, "A
program that asks the server"; the design note, sections 5 and 9).

### What ran

On the build machine (macOS), 2026-12-13, with Go 1.27.5: every test of
the project at 1 and 2 processors, the packages that were changed under
the race detector, and `go run ./tools/check`, which also builds and
vets for Windows.

On the client of the pair (Windows 10), 2026-12-13, with test programs
built on the Mac for Windows, at 1 and 2 processors: the packages of
the engine, `internal/state`, `internal/key`, `internal/remote`, and
`internal/cxmgr` without its one test that reads the source tree. All
pass. The installed program was not touched, and the test programs were
removed.

### What is open

1. **The reviewer has not read the fixes**, and the two that were high
   are among them.
2. **Nothing was run on the pair with the installed program.** The
   record asks for one thing there: after the `down` of a program, the
   probes by the card are refused with 10013. That run locks the client,
   and it was not made. What stands for it is the test of the engine,
   with the lock of the tests.
3. **The window was not seen** with the notes and the new box (CXT-01).
   The tests of the box of the consent that need Windows
   (`internal/desktop`) were built and vetted for Windows, and not run.
4. `TestAnInstanceHasNotTunnelAndPeers` is not in the tree (above).

