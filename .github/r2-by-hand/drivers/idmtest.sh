#!/bin/sh
# TCP through the tunnel with the IDM driver stopped on the hub.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub idm-stop.ps1 > evidence/22-idm-a-stopped-on-the-hub.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-receives.ps1 > evidence/22-idm-b-receiver-on-hub.txt 2>&1
./r2ps.sh $client tcptry-to-listener-client.ps1 > evidence/22-idm-c-client-tries.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-collects.ps1 > evidence/22-idm-d-the-hub-got.txt 2>&1
./r2ps.sh $hub idm-start.ps1 > evidence/22-idm-e-started-again.txt 2>&1
cut -c1-260 evidence/22-idm-a-*.txt evidence/22-idm-b-*.txt evidence/22-idm-c-*.txt evidence/22-idm-d-*.txt evidence/22-idm-e-*.txt
