#!/bin/sh
# The processor time of tuntap-server on both machines during a transfer of 200 MB through the tunnel, and outside it.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub scripts/pub-rules-on-hub.ps1 > /dev/null 2>&1
./r2ps.sh $hub scripts/row1-hub-receives-wmi.ps1 > evidence/44-cpu-a-hub-receives.txt 2>&1
./r2ps.sh $hub scripts/snap-before.ps1 > evidence/44-cpu-b-hub-before.txt 2>&1
./r2ps.sh $client cpuduring-client.ps1 > evidence/44-cpu-c-client-sends.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-collects-wmi.ps1 > evidence/44-cpu-d-hub-got.txt 2>&1
./r2ps.sh $hub scripts/pub-rules-remove.ps1 > evidence/44-cpu-e-rules-off-hub.txt 2>&1
grep -h "cpu \|--- \(before\|after\)\|RESULT: received\|connected" evidence/44-cpu-*.txt | cut -c1-200
