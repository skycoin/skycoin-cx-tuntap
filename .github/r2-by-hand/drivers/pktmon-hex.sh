#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub tcpvar1-hub.ps1 > evidence/25-hex-a-hub.txt 2>&1
./r2ps.sh $hub pktmon-start.ps1 > evidence/25-hex-b-pktmon-on.txt 2>&1
./r2ps.sh $client tcptry-to-listener-client.ps1 > evidence/25-hex-c-client-tries.txt 2>&1
./r2ps.sh $hub pktmon-hex.ps1 > evidence/25-hex-d-bytes-on-hub.txt 2>&1
cmd /c 2>/dev/null; true
ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=25 "administrator@$hub" 'cmd /c "pktmon stop & pktmon filter remove"' 2>&1 | tail -3
cut -c1-170 evidence/25-hex-d-bytes-on-hub.txt | head -90
