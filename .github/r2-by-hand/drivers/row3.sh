#!/bin/sh
# Row 3: a wrong key on each side, with the right key before and after.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
run() { ./r2ps.sh "$1" "scripts/$2" > "evidence/$3" 2>&1; }
run $client row1-client-pings-hub.ps1 46-row3-a0-control-client-pings.txt
run $client row3-client-wrong.ps1 46-row3-a1-the-client-has-a-wrong-key.txt
run $hub hub-status.ps1 46-row3-a2-the-hub-meanwhile.txt
run $client row3-client-right.ps1 46-row3-a3-the-client-has-the-right-key-again.txt
run $hub hub-status.ps1 46-row3-a4-the-hub-after.txt
run $client client-status.ps1 46-row3-b0-control-the-client.txt
run $hub row3-hub-wrong.ps1 46-row3-b1-the-hub-has-a-wrong-key.txt
run $client client-status.ps1 46-row3-b2-the-client-meanwhile.txt
run $hub row3-hub-right.ps1 46-row3-b3-the-hub-has-the-right-key-again.txt
run $client client-status.ps1 46-row3-b4-the-client-after.txt
grep -h "" evidence/46-row3-*.txt | grep -v "^\s*$" | cut -c1-170
