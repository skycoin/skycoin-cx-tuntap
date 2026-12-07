#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub tcpvar1-hub.ps1 > evidence/27-hex-a-hub.txt 2>&1
./r2ps.sh $hub pktmon-start.ps1 > evidence/27-hex-b-pktmon-on.txt 2>&1
./r2ps.sh $client tcpvar1-client.ps1 > evidence/27-hex-c-client.txt 2>&1
ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=25 "administrator@$hub" 'cmd /c "pktmon stop & pktmon filter remove"' > evidence/27-hex-d-stop.txt 2>&1
./r2ps.sh $hub pktmon-hex3.ps1 > evidence/27-hex-e-bytes-on-hub.txt 2>&1
cut -c1-175 evidence/27-hex-e-bytes-on-hub.txt | head -60
