The runs by hand of R2, on machines with Windows
================================================

Temporary. This folder goes out of the branch before M2 is merged, as
the workflow of the evidence of M2 did (S1-02). What was found is in
docs/reviews/R2.md.

Both ran on 2026-12-07, and the commands went over SSH from a Mac.

- The first run: the "done when" list of M2 on one machine with
  Windows 11 (the hub) and one with Windows 10 (the client), both in a
  cloud, on a path that loses packets.
- The second run, in the evening: the same list again on a laptop with
  Windows 10 (the hub) and a machine with Windows 10 in VirtualBox on
  it (the client), on a path that loses nothing. It is there for the
  throughput.

drivers/    What ran on the Mac (.sh), and what it uploaded one script
            at a time (.ps1, .tpl) to a machine.
            First run: as C:\ProgramData\r2\run.ps1. r2ps.sh <machine>
            <script> does the upload and the run; copy1.sh copies a
            file of scripts/ to a machine.
            Second run: under a name of each script, as
            C:\ProgramData\r2\run-<name>.ps1. lssh.sh, lps.sh and
            lcopy.sh are the helpers; vm-address holds the address of
            the client, which changed with its restart. run2.sh drives
            the measurement of row 4 ("wait path p2 p3 p4", then
            "p5 p6 latency"); run2-end.sh takes the program and the
            files off the machines. What they printed is in evidence/
            (63-run2-*.log, 64-run2-end.log).
scripts/    What lay in C:\ProgramData\r2\scripts on a machine, and is
            called by name from the drivers. ltests.tpl is the list of
            the tests of iperf3 of the second run.
tools/      wfplook.py reads the state of the Windows Filtering
            Platform that "netsh wfp show state" writes.
            psbalance.py checks that a PowerShell file is balanced,
            for want of PowerShell on the Mac.
            mktests.py makes a script of tests out of ltests.tpl
            (liperf-*.ps1, ludpfine-*.ps1).
            passtable.py and snapdiff.py make the tables of row 4 of
            the second run out of the evidence. passtable.py evidence
            63-p2 vm prints one test per line.
evidence/   What the scripts printed, under the names of the run. A
            line that matters begins with RESULT. The files are
            numbered in the order of each run: 00 to 49 is the first,
            50 to 64 the second. A file of the second run that ends in
            .out is what the watcher of the processor time wrote, one
            line every 2 seconds: the time, the seconds of processor
            time of tuntap-server and of iperf3, and how busy the
            processor was. evidence/LEFT-OUT.txt says which files are
            not here, and why.

What is left out of every file on purpose: the public and the private
addresses of the two machines of the cloud and of the Mac, the name of
the cloud and of its network, the time zone of the machines, the names
of the laptop and of its machine in VirtualBox, the names of the
networks at home, and the addresses of the network cards. A word in
angle brackets stands where each was, as in "Endpoint:
<hub-public>:51820". So the drivers do not run as they are.

Six things to know when reading:

- The time in the first line of an evidence file is that of the
  machine. In the first run every time is UTC. In the second the times
  are those of the clock of the laptop, not UTC; where a line says UTC,
  it is UTC. The log of tuntap is in UTC in both.
- fwlog-read.ps1 says in its first line "the times in the log are
  UTC". That is wrong: the log of Windows Firewall is in the time of
  the machine, as its own header says (#Time Format: Local).
- The scripts are as they ran, with what was wrong in them: 26-fw-off-*
  asked a listener that a connection of the hub to itself had used up,
  and says nothing (36-fw-off2-* is the test that counts); the first
  pass of row 5 (13-row5-first-pass-*) said "none" while it could not
  read the log.
- The scripts of the second run are as they ran too, and one was made
  again: the two of the finer search of UDP (ludpfine-*.ps1) had a
  comma after their last test the first time, which PowerShell 5.1
  refuses ("Missing expression after ','"). They ran nothing
  (63-p5-from-vm-first-try.txt, 63-run2-b-first-try.log). The two
  passes ran again from the start (63-run2-c.log).
- In the second run, the client had one processor until 22:40 and two
  from 22:42 on. The pass of row 4 with one is 62-p1-*; those with two
  are 63-p*. The client changed its address on the network with its
  restart: .139 before, .140 after.
- The client of the second run is a machine on the hub, and both take
  their processor time from the same two cores. The numbers of row 4
  are those of that laptop.
