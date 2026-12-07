#!/bin/sh
# The UDP test from both sides at once, on both machines in parallel. Output: evidence/14-udp-both-sides-<name>.txt
cd /tmp/r2
./r2ps.sh <hub-public> hp-hub.ps1 > evidence/14-udp-both-sides-hub.txt 2>&1 &
./r2ps.sh <client-public> hp-client.ps1 > evidence/14-udp-both-sides-client.txt 2>&1 &
wait
cut -c1-200 evidence/14-udp-both-sides-hub.txt evidence/14-udp-both-sides-client.txt
