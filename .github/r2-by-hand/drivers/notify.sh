#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub notify-off.ps1 > evidence/35-notify-a-off.txt 2>&1
./r2ps.sh $hub compartment-hub.ps1 > evidence/35-notify-b-probes.txt 2>&1 &
h=$!
sleep 16
./r2ps.sh $client token-client.ps1 > evidence/35-notify-c-client.txt 2>&1
./r2ps.sh $hub notify-on.ps1 > evidence/35-notify-d-on.txt 2>&1
wait $h
./r2ps.sh $hub compartment-hub-read.ps1 > evidence/35-notify-e-read.txt 2>&1
cut -c1-200 evidence/35-notify-a-off.txt evidence/35-notify-b-probes.txt evidence/35-notify-c-client.txt evidence/35-notify-d-on.txt
grep -E "RESULT|connected on" evidence/35-notify-e-read.txt
