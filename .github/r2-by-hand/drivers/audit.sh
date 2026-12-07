#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub audit-hub-start.ps1 > evidence/33-audit-a-hub-start.txt 2>&1
./r2ps.sh $client token-client.ps1 > evidence/33-audit-b-client.txt 2>&1
./r2ps.sh $hub audit-hub-read.ps1 > evidence/33-audit-c-hub-read.txt 2>&1
cut -c1-330 evidence/33-audit-a-hub-start.txt evidence/33-audit-b-client.txt evidence/33-audit-c-hub-read.txt
