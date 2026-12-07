#!/bin/sh
# Row 1: ping and a file transfer in both directions. The receivers are started by WMI.
# Usage: row1.sh <tag>     Output: evidence/38-row1-<tag>-<step>.txt
cd /tmp/r2
tag="$1"
hub=<hub-public>
client=<client-public>
run() { ./r2ps.sh "$1" "scripts/$2" > "evidence/$3" 2>&1; }
run $client row1-client-pings-hub.ps1 "38-row1-$tag-a-client-pings-hub.txt"
run $hub hub-status.ps1 "38-row1-$tag-a-the-hub-after.txt"
run $hub row1-hub-pings-client.ps1 "38-row1-$tag-b-hub-pings-client.txt"
run $client client-status.ps1 "38-row1-$tag-b-the-client-after.txt"
run $hub row1-hub-receives-wmi.ps1 "38-row1-$tag-c-the-hub-receives.txt"
run $client row1-client-sends.ps1 "38-row1-$tag-c-the-client-sends.txt"
run $hub row1-hub-collects-wmi.ps1 "38-row1-$tag-c-what-the-hub-got.txt"
run $client row1-client-receives-wmi.ps1 "38-row1-$tag-d-the-client-receives.txt"
run $hub row1-hub-sends.ps1 "38-row1-$tag-d-the-hub-sends.txt"
run $client row1-client-collects-wmi.ps1 "38-row1-$tag-d-what-the-client-got.txt"
cat evidence/38-row1-$tag-*.txt | cut -c1-200
