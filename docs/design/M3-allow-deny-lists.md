# M3 — Allow / deny lists: design note

- Date: 2026-12-08. Author: the M3 maintainer.
- Status: written before the code of M3, but reviewed after it, in R3
  (R3-03): not in the order in which the playbook asks (section 7,
  "Design note"). The design stands as reviewed, with the sign-off of
  the owner when M3 was closed. What R3 and S3 changed is in the text,
  with the number of the finding.

## 1. Where the filter sits

    adapter  <->  filter  <->  transport  <->  peers

The filter wraps the adapter and is a `tun.Device` itself (playbook,
5.1). The engine makes the adapter, sets its address and routes on it,
puts the filter around it, and gives the filter to the transport. The
transport never gets the adapter itself: no packet reaches it that did
not pass the lists. Read (a packet leaving) and Write (a packet
arriving) both pass them.

## 2. The rule order

The first line that applies is the verdict:

1. Not IP, or a header that cannot be parsed: drop, whatever the lists
   say.
2. The remote address is in the deny list: drop.
3. The remote address is in the allow list: pass.
4. Otherwise the default, a setting in config.json: "deny" or "allow",
   shipped as "deny".

Deny wins over allow. The deny list makes exceptions inside an allowed
range.

## 3. The address that is matched

The remote one: the destination of a packet that leaves, the source of
a packet that arrives. Ports and protocols are never matched. An IPv4
rule matches IPv4 packets only, an IPv6 rule IPv6 packets. In a packet,
an address in the IPv6 form of an IPv4 one (`::ffff:10.0.0.1`) is read
as the IPv4 address, so the rule `10.0.0.1` covers it. In a rule, that
form is refused and the message gives the IPv4 spelling: a rule is
written in one way only (R3-02).

## 4. A rule

An address (`10.10.0.1`: one machine) or a network (`10.10.0.0/24`).
Bits after the network (`10.10.0.9/24`) are refused and not cut off:
the rule would be wider than what was typed. `0.0.0.0/0` and `::/0`
are a whole family. A list holds a rule once. The same rule may be in
both lists, and is denied then. A list holds at most 1024 rules, so the
work per packet is bounded.

## 5. The parser

IPv4 and IPv6, with TCP, UDP, ICMP and ICMPv6. It reads only inside the
packet. A fuzz test covers it.

- IPv4: the header is whole, and the total length is within what came.
- IPv6: the extension headers are walked up to the transport header,
  each within the packet. A chain that does not fit cannot be parsed.
- A fragment that is not the first has the addresses and no transport
  header. It gets the verdict of the first one, and its entry has no
  ports. A first fragment without a whole transport header is dropped
  (RFC 1858).
- ESP cannot be looked into. The verdict is by the address all the
  same.

## 6. The connection table

- An entry is one way of a connection: the direction with the
  protocol, source, destination and ports (for ICMP the type and the
  code). The other way is an entry of its own, whatever its addresses,
  so each entry has one verdict (R3-01).
- Each says first seen, last seen, packets, bytes and the verdict.
- At most 4096 entries. When the table is full, the entry not seen for
  the longest goes. An entry that nothing was seen of for 10 minutes
  expires.
- The table is cleaned when a packet comes or "conns" asks, at most
  once a minute. It has no goroutine of its own (rule C3).
- A packet that is not IP gets no entry. The table starts empty at
  every "up". It holds addresses, ports and counts, never a packet's
  contents, and nothing of it goes into the log.

## 7. The lists in config.json, and a change

    "filter": { "default": "deny", "allow": ["10.10.0.0/24"], "deny": [] }

config.json has version 2. A file of version 1 is read with empty lists
and "deny", and is written as version 2 at the next save. So a tunnel
that is upgraded passes nothing until an administrator allows
something.

The CLI commands give the change to the filter at once and then save
it. The whole rule set is swapped in one step, so no packet sees half
of a change. When the save fails, the filter gets back what it had.

The filter and the file are told apart (S3-01). The default is changed
by hand in config.json, like the address, and so may be a list: a hand
edit applies at the next "up", and a change through the CLI does not
apply it. The rule goes to the lists the filter has, which keep the
default they were made with, and to the lists of the file, each as it
is. "status" says what the filter has. So the two can differ until
"up".

When the lists cannot be read, nothing passes: from down, the adapter
does not come up, and while it is up it keeps the lists it has. Either
way "status" says why. A filter without a rule set passes nothing.

## 8. The API

    GET     /v1/allow                  the rules, as a list of texts
    POST    /v1/allow                  body {"rule": "10.10.0.0/24"}
    DELETE  /v1/allow/10.10.0.0%2F24   the rule in the path
    GET     /v1/conns                  the table, newest first
    (the same three for /v1/deny)

POST and DELETE answer with the status that follows, as the paths of
the peers do. "status" says the default and both lists. A rule that is
there already is 409, one that is not there is 404, and what is no
rule is 400. The CLI has `allow` and `deny` with `list`, `add` and
`remove`, and `conns`, in the form the proposal gives (section 7).

## 9. What was left to the reviewer

- The three numbers: 1024 rules in a list, 4096 entries, 10 minutes.
- The step of config.json to version 2.
- That the table is empty after every "up".

R3 found all three right for this tunnel, and the owner signed them
off when M3 was closed. They stay as they are.

## 10. The tunnel adapter and Windows Firewall (R2-02)

Windows Firewall lets nothing come in on the adapter `tuntap` that has
no rule, as on any other network of the machine. Without a rule an
allowed address is not reachable. Of the three ways in the record of R2,
this is the first: the program makes one inbound rule for the interface
`tuntap`, named `tuntap tunnel`, when the adapter comes up, and
`uninstall` takes it away. By then the filter stands before the
adapter: what comes in there has passed WireGuard and the lists, so
Windows Firewall is the second gate and not the only one.

The rule is for that adapter only, and for every protocol: on another
network of the machine the firewall stays as it is, and no filter of
tuntap stands there. A block rule of the administrator wins over it.
When the rule cannot be made, the adapter is up all the same and
"status" carries a warning, as for the rule of a hub. The firewall has
to know the adapter when the rule is made, and it does as soon as the
adapter is made: the rule was made right after the adapter on two
machines with Windows 10 and on a runner, eight times out of eight
(docs/reviews/R2.md, "Follow-up by the M3 maintainer: R2-02").

**On a hub the lists are shown as what they say there (2026-12-12).**
Since M6 a hub forwards for its clients, and since S6-05 its lists say
two things: what the clients may reach through it, and which clients may
use it (a client that the deny list names is forwarded nothing). `allow
list` and `deny list` print the rules as on every machine and, on a hub,
both things under them, with each client and whether it is online now.
With `-json` they print the rules alone, as before. The words of what is
shown come from the lists that the filter has (`Rules.Why` and
`Rules.DeniedBy`), and a test holds them to what a packet gets. It is in
`docs/design/M6-all-traffic.md`, sections 7 and 11.
