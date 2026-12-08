The run by hand of the rule of the tunnel (R2-02), on two machines with Windows 10
================================================================================

Temporary. This folder goes out of the branch before M3 is merged, as
the folder of R2 did (S2-01) and as the workflow of the evidence of M3
does (S1-02). What it showed is in docs/reviews/R2.md ("Follow-up by
the M3 maintainer: R2-02") and, in short, in docs/reviews/R3.md.

It ran on 2026-12-08, and the commands went over SSH from a Mac. The
machines are those of the second run of R2 and of R3: a laptop with
Windows 10 (the hub, 10.10.0.1) and a machine with Windows 10 in
VirtualBox on it (the client, 10.10.0.2), both build 19045. The program
was the build of 62876d2 for windows/amd64, made on the Mac; the test
program was made from the same tree, with one test asking for
wintun.dll itself (8d58e82). No rule of the firewall was made by hand,
except to switch the rule of the tunnel off and to take a probe rule
away.

The machines were as the reviewer of R3 left them: the original program
of M2 and its state folder, no service, no rule of tuntap, no adapter
of tuntap. The run moved the original program aside, copied config.json
and the log (the private key was not read, and stayed where it was),
and put all of it back at the end. The survey before the run and the
one after it are the same except for the time and for the line that
says whether this folder is there (00-survey-*.log,
61-survey-after-*.log). The folder of the run is gone from both.

tm.sh       What ran on the Mac: a command, a PowerShell script, or
            files on the laptop (host) or on its machine in VirtualBox
            (vm). Both took the key of the runs of R2.
scripts/    The step scripts, as they ran, with what was wrong in two
            of them (below). lib.ps1 is what they share, and is put on
            a machine as a file. A name ending in .tpl.ps1 is the
            template of the two scripts made from it, one for each
            machine.
evidence/   What each script printed, under the name of the script and
            of the machine. A line that matters begins with RESULT.

The steps, in their order:

  00  the survey before anything was done
  01  a probe: which property of the cmdlets of the firewall names the
      adapters of a rule (InterfaceAlias; there is no property named
      Interfaces). A rule named tm-probe was made for it and taken away.
  10  the original program moved aside; config.json and the log copied;
      the new program placed
  11  the tests by hand, in the test program made on the Mac. The first
      try named the arguments of the test program in a way PowerShell
      cuts in two; the second passed, on both machines.
  20  install, on both: the adapter comes up when the service starts
  30  the handshake: the client sends three pings
  31  5 pings and conns, on a machine. The same script ran more than
      once: 31-deny-client seven times and 31-deny-hub twice, in
      different steps. Each file holds the last run only. The steps:
      nothing allowed (5 lost each way); the client alone allows the
      network (5 lost); both allow it (32-allow-both-client.log: 0
      lost); the rule of the tunnel switched off by hand on the hub (5
      lost); after down and up on the hub (5 sent, 2 lost); the hub
      denies the address of the client (5 lost each way); with the
      deny rule out (0 lost each way); and once more at the end (0
      lost each way), which is what the files hold.
  32  allow add 10.10.0.0/24, on the client and then on the hub
  33  the rule of the tunnel switched off by hand on the hub, then down
      and up on the hub: the rule is made anew, and on
  34  deny add 10.10.0.2 on the hub, then deny remove
  35  one ping at a time for 70 seconds, on one machine, while the
      service on the other is restarted (36). Each direction once.
  40  the hub made a client by hand, the first try: the peer of a
      client needs an endpoint, so the adapter stayed down. The rule of
      the hub was taken away at that start (41 says what the firewall
      had). 42 is the step again, with an endpoint.
  50  uninstall, on both
  60  the original program and the two files back
  61  the survey after

What is left out of every file on purpose: the addresses of the two
machines and of the other networks at home, the names of the user
accounts, the names of the laptop and of its machine in VirtualBox, the
link-local addresses of the adapters, the names of the network cards,
the time zone of the machines, the public keys of the two machines and
the name of the key of the runs. A word in angle brackets stands where
each was. So the scripts do not run as they are.

Four things to know when reading:

- The time in a line is that of the clock of the machine, and the two
  clocks are not compared with each other. The times of a gap are of
  the machine that measured it.
- While the adapter of a machine is down, PowerShell names the adapter
  of the rule of the tunnel by its GUID, and not by its name.
- The pings that Windows sends on its own, to addresses of multicast,
  are in the table of the connections as "deny out": the lists drop
  them, as they drop everything that is not allowed.
- The log of tuntap is in UTC and the lines of the scripts are in the
  time of the machine; the machine is hours ahead of UTC.
