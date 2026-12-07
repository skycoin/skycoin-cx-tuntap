#!/bin/sh
# The firewall of the hub off for a moment (guarded by the security group of the cloud), with a live listener of each kind.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub compartment-hub.ps1 > evidence/36-fw-off2-a-probes.txt 2>&1
./r2ps.sh $hub fw-off.ps1 > evidence/36-fw-off2-b-firewall.txt 2>&1 &
h=$!
sleep 7
./r2ps.sh $client token-client.ps1 > evidence/36-fw-off2-c-client.txt 2>&1
ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=25 "administrator@$hub" 'cmd /c "echo done> C:\ProgramData\r2\fw-done"' 2>/dev/null
wait $h
./r2ps.sh $hub compartment-hub-read.ps1 > evidence/36-fw-off2-d-read.txt 2>&1
cut -c1-200 evidence/36-fw-off2-b-firewall.txt evidence/36-fw-off2-c-client.txt
grep -E "RESULT|connected on" evidence/36-fw-off2-d-read.txt | grep -v netio
