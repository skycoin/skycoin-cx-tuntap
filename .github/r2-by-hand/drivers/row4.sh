#!/bin/sh
# Row 4: the throughput with iperf3, both ways. The servers are started by WMI.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub scripts/iperf-server-hub-wmi.ps1 > evidence/39-row4-a-server-on-hub.txt 2>&1
./r2ps.sh $client scripts/iperf-client-on-client.ps1 > evidence/39-row4-b-client-to-hub.txt 2>&1
./r2ps.sh $hub scripts/iperf-stop.ps1 > evidence/39-row4-c-the-server-on-hub.txt 2>&1
./r2ps.sh $client scripts/iperf-server-client-wmi.ps1 > evidence/39-row4-d-server-on-client.txt 2>&1
./r2ps.sh $hub scripts/iperf-client-on-hub.ps1 > evidence/39-row4-e-hub-to-client.txt 2>&1
./r2ps.sh $client scripts/iperf-stop.ps1 > evidence/39-row4-f-the-server-on-client.txt 2>&1
cut -c1-200 evidence/39-row4-*.txt
