#!/bin/sh
# The packet monitor on the hub while the client tries TCP and UDP, with every rule and listener in place.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub tcpvar1-hub.ps1 > evidence/23-tcpvar2-a-hub.txt 2>&1
./r2ps.sh $hub pktmon-start.ps1 > evidence/23-tcpvar2-b-pktmon-on.txt 2>&1
./r2ps.sh $client tcpvar1-client.ps1 > evidence/23-tcpvar2-c-client.txt 2>&1
./r2ps.sh $hub pktmon-stop.ps1 > evidence/23-tcpvar2-d-pktmon-hub-saw.txt 2>&1
./r2ps.sh $hub tcpvar1-collect-hub.ps1 > evidence/23-tcpvar2-e-hub-got.txt 2>&1
cut -c1-200 evidence/23-tcpvar2-a-hub.txt evidence/23-tcpvar2-c-client.txt evidence/23-tcpvar2-e-hub-got.txt
echo "##### the packets of the tunnel the monitor saw"
grep -E "10\.10\.0\.|Drop Counters: Component .*Packets In [1-9]|Direction Tx" evidence/23-tcpvar2-d-pktmon-hub-saw.txt | cut -c1-300 | head -60
