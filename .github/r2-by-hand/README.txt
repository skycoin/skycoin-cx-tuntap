The run by hand of R2, on two machines with Windows
===================================================

Temporary. This folder goes out of the branch before M2 is merged, as
the workflow of the evidence of M2 did (S1-02). What was found is in
docs/reviews/R2.md.

2026-12-07. The "done when" list of M2 ran on one machine with Windows
11 (the hub) and one with Windows 10 (the client), both in a cloud. The
commands went over SSH from a Mac.

drivers/    What ran on the Mac (.sh), and what it uploaded one script
            at a time, as C:\ProgramData\r2\run.ps1 (.ps1, .tpl).
            r2ps.sh <machine> <script> does the upload and the run;
            copy1.sh copies a file of scripts/ to a machine.
scripts/    What lay in C:\ProgramData\r2\scripts on a machine, and is
            called by name from the drivers.
tools/      wfplook.py reads the state of the Windows Filtering
            Platform that "netsh wfp show state" writes.
evidence/   What the scripts printed, under the names of the run. A
            line that matters begins with RESULT. The files are
            numbered in the order of the run. evidence/LEFT-OUT.txt
            says which files of the run are not here, and why.

What is left out of every file on purpose: the public and the private
addresses of the two machines and of the Mac, the name of the cloud and
of its network, the time zone of the machines. A word in angle
brackets stands where each was, as in "Endpoint: <hub-public>:51820".
So the drivers do not run as they are: the addresses are gone.

Three things to know when reading:

- The time in the first line of an evidence file is that of the
  machine. A line that says UTC has both. The log of tuntap is in UTC.
- fwlog-read.ps1 says in its first line "the times in the log are
  UTC". That is wrong: the log of Windows Firewall is in the time of
  the machine, as its own header says (#Time Format: Local).
- The scripts are as they ran, with what was wrong in them: 26-fw-off-*
  asked a listener that a connection of the hub to itself had used up,
  and says nothing (36-fw-off2-* is the test that counts); the first
  pass of row 5 (13-row5-first-pass-*) said "none" while it could not
  read the log.
