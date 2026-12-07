#!/bin/sh
# The same TCP test with a receiver, and the packet monitor on the hub: where does the packet die?
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub pktmon-start.ps1 > evidence/19-tcpdrop-f-pktmon-on-hub.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-receives.ps1 > evidence/19-tcpdrop-g-receiver-on-hub.txt 2>&1
./r2ps.sh $client tcptry-to-listener-client.ps1 > evidence/19-tcpdrop-h-client-tries.txt 2>&1
./r2ps.sh $hub pktmon-stop.ps1 > evidence/19-tcpdrop-i-pktmon-hub-saw.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-collects.ps1 > evidence/19-tcpdrop-j-the-hub-got.txt 2>&1
for f in evidence/19-tcpdrop-g-*.txt evidence/19-tcpdrop-h-*.txt evidence/19-tcpdrop-j-*.txt; do echo "##### $f"; cut -c1-200 "$f"; done
echo "##### the drops the monitor saw"
grep -E "Drop: |DropReason|Drop Counters: Component .*Packets In [1-9]" evidence/19-tcpdrop-i-pktmon-hub-saw.txt | cut -c1-330 | head -40
