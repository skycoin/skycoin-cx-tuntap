# R1 by hand: what is here, and how it is run

TEMPORARY, like windows-acceptance.ps1 and windows-acceptance.yml next
to this folder: all of it goes away when M1 is closed. Nothing here is
part of the program.

This is the run of the acceptance of R1 (docs/reviews/R1.md) by hand on a
real machine with Windows 10 or Windows 11, in one command. r1-run.ps1
runs every step, writes a transcript of each (who ran what, every line
the step wrote, and its exit code), and stops at the first step that
fails. A clone of the branch, and one prompt, are enough.

## The machine

  Windows 10 or Windows 11, 64-bit, with nothing of tuntap on it (a new
  instance of the cloud). The first step writes down that it is so.

  Signed in over RDP as an administrator. The run starts itself with the
  high token of an administrator; when UAC asks, the answer is Yes.

  Git, and Go (the 1.27 that go.mod names), to clone and to build.
  The repository may be anywhere; a path without spaces in it is the
  safer choice.

  Nothing else has to be on it. get-tools.ps1 puts PowerShell 7.7.0 into
  C:\r1-tools, and checks it before a byte of it runs: the SHA-256 of
  the ZIP, and the signature of pwsh.exe (valid, Microsoft Corporation).
  Nothing is installed, and no PATH is changed.

## One command

From the folder of the repository, in any shell:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/r1-by-hand/r1-run.ps1 -Phase before -Reboot

(In Git Bash, put MSYS_NO_PATHCONV=1 in front of it.) It returns at
once: the run itself goes on in a hidden process with the high token.

  The log of the run:   C:\r1-evidence\r1-run-before.log
                         a line when a step begins, and one when it ends
                         (its exit code, the seconds it took)
  Over:                 C:\r1-evidence\DONE-before.txt
  Stopped at a step:    C:\r1-evidence\FAILED.txt (which one, and how to
                         go on from there)

The before phase takes about an hour. Do nothing else on the machine
while it runs.

With -Reboot, the machine restarts by itself at the end: that is row 5.
Sign in over RDP about a minute after it begins to boot again, and then
leave the machine alone. The watch runs 16 minutes from the start of
Windows, before anybody signs in: the task r1-watch starts r1-watch.ps1
as SYSTEM, and the watch takes its own task away when it is over.

Then, from the folder of the repository again:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .github/r1-by-hand/r1-run.ps1 -Phase after

It waits for the end of the watch (40 minutes at the most), reads what
the watch wrote, puts the audit policy back, and writes down the state.
That takes a few minutes more; over is DONE-after.txt.

## What is written, and what is not

Everything goes to C:\r1-evidence, and nothing into the repository.
Nothing of it is committed: what the record of R1 needs (the hashes, the
exit codes, the seconds, what was seen) is put into docs/reviews/R1.md
by hand.

    C:\r1-evidence\
      r1-run-before.log, r1-run-after.log   the run, step by step
      SUMMARY-before.txt, SUMMARY-after.txt  every step: exit code, seconds, transcript
      DONE-before.txt, DONE-after.txt, FAILED.txt
      get-tools.txt                         what get-tools.ps1 said
      step-logs\                            the description of each step, and what
                                            r1-step.ps1 itself wrote outside a transcript
      pre-reboot\                           the transcripts of the steps, one file each:
         00-provenance.txt        the header of that step (who ran what, with which
                                 environment), and its exit code
         00-machine-before.txt   what it wrote, block by block: the machine, how it
                                 came to be, and that nothing of tuntap is on it;
                                 the backup of the audit policy is in C:\r1-evidence
                                 (auditpolicy-before.csv)
         01-parse.txt            every script parses; their SHA-256
         02-self-check.txt       the acceptance script checks itself
         03-build.txt            go run ./tools/build -os windows -arch amd64
         03-build-hashes.txt     what was built, from which commit
         04-tools-check.txt      go run ./tools/check
         05-unit-tests.txt       the Windows-only unit tests
         06-machine.txt          the machine, as the acceptance script sees it
         07-files.txt, 07-files-hashes.txt
                                 the program files in Program Files, against what
                                 was built; who may change them
         10-install.txt          row 1
         11-state-after-install.txt
         20-startup-failure.txt  R1-07
         21-linger-watch.txt, 21-linger.txt, watch-linger\
                                 how long an entry of tuntap stays in the list of
                                 network interfaces after a stop by the book, with
                                 the watch of Windows next to it
         22-linger-cycles.txt    ten stops and starts, each looked at from four places
         23-linger-crash.txt     a crash, and uninstall: who keeps an entry
         30-down-up.txt          row 2
         31-kill-restart.txt     row 3
         32-reinstall.txt        R1-04
         33-address-conflict.txt R1-03
         34-standard-user.txt    row 4
         40-r1-08-controlled.txt R1-08: a stop during the wait for the adapter
         41-r1-08-inflight.txt   R1-08: a stop inside the call that brings it up
         50-uninstall.txt        row 6
         51-service-test.txt     the opt-in test of the real service
         52-cleanup.txt          the log of the server, and cleaning up
         60-install-again.txt    installed again, for the reboot
         70-state-before-reboot.txt
         71-watch-system-test.txt, watch-system-test\
                                 the watch tried as SYSTEM for one minute
         72-events-test.txt, watch-events-test.log
                                 the lines of the events script, tried
         73-audit-on.txt         on: every program that starts and ends (4688, 4689),
                                 and every write in the key of the service (4663)
         74-task-register.txt    the task r1-watch
      post-reboot\               what the watch wrote after the reboot: watch.log,
                                 watch-events.log, watch-detail.log, the logs of
                                 Windows since the boot, RESULT.txt, DONE.txt;
                                 then 01-restore.txt and 02-state-after-the-reboot.txt
      post-reboot-analysis.txt   what the watch wrote, in a short form

## To go on where a run stopped

FAILED.txt names the step. When what stopped it is seen to (a step of
the acceptance script that needs a change, say), the run goes on from
that step, in the same folder:

    r1-run.ps1 -Phase before -From <step> [-Reboot]

The names of the steps are those of the transcripts (provenance, parse,
self-check, build, build-hashes, tools-check, unit-tests, machine, files,
files-hashes, install, state-after-install, startup-failure, linger,
linger-cycles, linger-crash, down-up, kill-restart, reinstall,
address-conflict, standard-user, r1-08-controlled, r1-08-inflight,
uninstall, service-test, cleanup, install-again, state-before-reboot,
watch-system-test, events-test, audit-on, task-register). What was
written before is kept; the log goes on.

## Other places

  -Evidence <folder>   the transcripts (C:\r1-evidence)
  -Tools <folder>      PowerShell 7 (C:\r1-tools)
  R1_EVIDENCE, R1_TOOLS   the same, as environment variables, for the scripts by hand
  -Until <step>        stop after that step, as over: to try the run, or to split it
  -Wait                (not elevated) wait for the end, and show the log
  -StepMinutes <n>     how long one step may take, 25; a longer one is ended
  -WaitMinutes <n>     after the reboot: how long to wait for the watch, 40

## One step by hand

  r1-run.ps1 has -From. For one command by hand, with the same
  transcript, r1.sh is for bash and r1-launch.ps1 for any PowerShell:

    source .github/r1-by-hand/r1.sh
    r1_step  <out-file> <step of the acceptance script>
    r1_script <name> <out-file> <script.ps1> [argument ...]
    r1_run   <name> <out-file> <exe> [argument ...]
    r1_parse <script.ps1>...

  r1-state.ps1 writes down everything the machine has of tuntap at the
  moment, and changes nothing:

    r1_script "the state" C:/r1-evidence/state.txt .github/r1-by-hand/r1-state.ps1 -Title now

## The scripts

  r1-run.ps1            the run, phase by phase (Windows PowerShell 5.1)
  get-tools.ps1         PowerShell 7.7.0, checked (5.1)
  r1-step.ps1           one command, with a transcript (7)
  r1-provenance.ps1     the machine, and that nothing of tuntap is on it (7)
  r1-parse-all.ps1      every script parses (7); parse-one.ps1 (5.1 and 7)
  r1-build-hashes.ps1, r1-files-hashes.ps1 (7)
  r1-state.ps1          the state of tuntap on the machine (7)
  r1-linger.ps1, r1-linger-cycles.ps1, r1-linger-crash.ps1,
  r1-dotnet-list.ps1    the entry that stays listed after a stop (7)
  r1-08-controlled.ps1, r1-08-inflight.ps1
                        the part of R1-08 after a boot, made to happen (7)
  r1-audit-on.ps1, r1-restore.ps1
                        the process log and the registry audit of Windows,
                        on for the reboot, and back afterwards (7)
  r1-task-register.ps1  the task that starts the watch at a start of Windows (7)
  r1-watch.ps1          the watch after the reboot, as SYSTEM (5.1), with
  r1-watch-events.ps1, r1-watch-detail.ps1 (5.1)
  r1-events-test.ps1    tries the events script before the reboot (7)
  post-analyze.ps1      what the watch wrote, in a short form (7)
  r1-launch.ps1, r1.sh  one command by hand (any PowerShell; bash)

The names in parentheses are the PowerShell each one runs under.
