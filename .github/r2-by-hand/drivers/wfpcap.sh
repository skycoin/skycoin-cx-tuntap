#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub hub-listeners.ps1 > evidence/29-wfpcap-a-listeners-hub.txt 2>&1
./r2ps.sh $hub wfpcap-start.ps1 > evidence/29-wfpcap-b-start-hub.txt 2>&1
./r2ps.sh $client tcpvar1-client.ps1 > evidence/29-wfpcap-c-client.txt 2>&1
./r2ps.sh $hub wfpcap-stop.ps1 > evidence/29-wfpcap-d-stop-hub.txt 2>&1
./r2ps.sh $hub tcpvar1-collect-hub.ps1 > evidence/29-wfpcap-e-hub-got.txt 2>&1
cut -c1-200 evidence/29-wfpcap-b-start-hub.txt evidence/29-wfpcap-d-stop-hub.txt evidence/29-wfpcap-e-hub-got.txt
