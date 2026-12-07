#!/bin/sh
# The TCP packet of the tunnel with a receiver listening: does the log of Windows Firewall name it?
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub fwlog-on.ps1 > evidence/19-tcpdrop-a-log-on-hub.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-receives.ps1 > evidence/19-tcpdrop-b-receiver-on-hub.txt 2>&1
./r2ps.sh $client tcptry-to-listener-client.ps1 > evidence/19-tcpdrop-c-client-tries.txt 2>&1
./r2ps.sh $hub fwlog-read.ps1 > evidence/19-tcpdrop-d-log-hub.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-collects.ps1 > evidence/19-tcpdrop-e-the-hub-got.txt 2>&1
for f in evidence/19-tcpdrop-*.txt; do echo "##### $f"; grep -v "^Set-NetFirewallRule\|^At C:\|^+ \|FullyQualifiedErrorId" "$f" | cut -c1-230; done
