#!/bin/sh
# The firewall of the hub off for a moment, guarded by the security group of the cloud; the client tries TCP and UDP.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub tcpvar1-hub.ps1 > evidence/26-fw-off-a-listeners-hub.txt 2>&1
./r2ps.sh $hub fw-off.ps1 > evidence/26-fw-off-b-firewall-hub.txt 2>&1 &
off=$!
sleep 6
./r2ps.sh $client tcpvar1-client.ps1 > evidence/26-fw-off-c-client.txt 2>&1
ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=25 "administrator@$hub" 'cmd /c "echo done> C:\ProgramData\r2\fw-done"' 2>/dev/null
wait $off
./r2ps.sh $hub tcpvar1-collect-hub.ps1 > evidence/26-fw-off-d-hub-got.txt 2>&1
cut -c1-250 evidence/26-fw-off-b-firewall-hub.txt evidence/26-fw-off-c-client.txt evidence/26-fw-off-d-hub-got.txt
