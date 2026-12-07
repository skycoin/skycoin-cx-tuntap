#!/bin/sh
# The path between the two machines outside the tunnel: 100 pings each way, and a file of 200 MB each way on port 5900.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
run() { ./r2ps.sh "$1" "scripts/$2" > "evidence/$3" 2>&1; }
run $hub pub-rules-on-hub.ps1 43-public-0-rules-on-hub.txt
run $client pub-rules-on-client.ps1 43-public-0-rules-on-client.txt
run $client ping100-client-public.ps1 43-public-a-ping-client-to-hub.txt &
run $hub ping100-hub-public.ps1 43-public-b-ping-hub-to-client.txt &
wait
run $hub pub-recv-hub.ps1 43-public-c-hub-receives.txt
run $client pub-send-client.ps1 43-public-d-client-sends.txt
run $hub row1-hub-collects-wmi.ps1 43-public-e-hub-got.txt
run $client pub-recv-client.ps1 43-public-f-client-receives.txt
run $hub pub-send-hub.ps1 43-public-g-hub-sends.txt
run $client row1-client-collects-wmi.ps1 43-public-h-client-got.txt
run $hub pub-rules-remove.ps1 43-public-z-rules-off-hub.txt
run $client pub-rules-remove.ps1 43-public-z-rules-off-client.txt
grep -h "" evidence/43-public-*.txt | grep -v "^At C:\|^+ \|FullyQualified\|CategoryInfo\|^\s*$" | cut -c1-220
