#!/bin/sh
# The packet monitor on the receiving machine while the other tries TCP through the tunnel.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub pktmon-start.ps1 > evidence/18-pktmon-hub-on.txt 2>&1
./r2ps.sh $client tcptry-client.ps1 > evidence/18-pktmon-client-tries.txt 2>&1
./r2ps.sh $hub pktmon-stop.ps1 > evidence/18-pktmon-hub-saw.txt 2>&1
cut -c1-230 evidence/18-pktmon-hub-on.txt evidence/18-pktmon-client-tries.txt evidence/18-pktmon-hub-saw.txt
