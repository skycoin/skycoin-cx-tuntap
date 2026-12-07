#!/bin/sh
# run2-end.sh: the end of the second run by hand: the last status, uninstall on both, the rules of a moment,
# and the files of the test. lps.sh is of no use after the last step: C:\ProgramData\r2 is gone.
cd /tmp/r2
E=evidence
say() { echo "=== $* at $(date +%H:%M:%S)"; }
show() { echo "--- $(basename "$1")"; tr -d '\r' < "$1" | grep -v '^\s*$' | cut -c1-220; }
say "the facts of both machines at the end"
for m in host vm; do ./lps.sh $m lfacts.ps1 > $E/64-laptop-facts-at-the-end-$m.txt 2>&1; done
say "the last status of the tunnel"
for m in host vm; do ./lps.sh $m mini-status.ps1 > $E/64-last-status-$m.txt 2>&1; show $E/64-last-status-$m.txt; done
say "the whole log of the server on both"
for m in host vm; do ./lps.sh $m llog-all.ps1 > $E/64-log-of-the-server-$m.txt 2>&1; tr -d '\r' < $E/64-log-of-the-server-$m.txt | grep -E "^RESULT"; done
say "row 5 once more, after the restart of the client and the passes"
for m in host vm; do ./lps.sh $m scripts/row5.ps1 > $E/64-row5-at-the-end-$m.txt 2>&1; tr -d '\r' < $E/64-row5-at-the-end-$m.txt | grep -E "^RESULT: the private key"; done
say "uninstall on both"
for m in host vm; do ./lps.sh $m scripts/uninstall.ps1 > $E/64-uninstall-$m.txt 2>&1; show $E/64-uninstall-$m.txt; done
say "the rules of a moment go"
for m in host vm; do ./lps.sh $m scripts/rules-remove.ps1 > $E/64-rules-removed-$m.txt 2>&1; show $E/64-rules-removed-$m.txt; done
say "the files of the test go"
for m in host vm; do ./lps.sh $m lcleanup.ps1 > $E/64-cleanup-$m.txt 2>&1; show $E/64-cleanup-$m.txt; done
say "the folder of the test, looked at from outside a moment later"
for m in host vm; do
    ./lssh.sh $m 'if exist C:\ProgramData\r2 (echo STILL THERE & dir /b C:\ProgramData\r2) else (echo GONE)' 2>&1 | tr -d '\r' > $E/64-after-cleanup-$m.txt
    echo "--- $m: $(tr '\n' ' ' < $E/64-after-cleanup-$m.txt)"
done
say "the end of the run is done"
