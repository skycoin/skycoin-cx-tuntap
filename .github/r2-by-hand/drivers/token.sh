#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub token-hub.ps1 > evidence/32-token-a-hub.txt 2>&1 &
h=$!
sleep 14
./r2ps.sh $client token-client.ps1 > evidence/32-token-b-client.txt 2>&1
wait $h
ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=25 "administrator@$hub" 'cmd /c "type C:\ProgramData\r2\token-wmi.txt"' > evidence/32-token-c-wmi.txt 2>&1
ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=25 "administrator@$hub" 'cmd /c "type C:\ProgramData\r2\token-ssh.txt"' > evidence/32-token-d-ssh.txt 2>&1
cut -c1-200 evidence/32-token-a-hub.txt evidence/32-token-b-client.txt
echo "##### the lines that differ between the probe of the SSH session (<) and the probe of WMI (>)"
grep -v "^\s*$" evidence/32-token-d-ssh.txt | sed 's/[[:space:]]*$//' > /tmp/r2/token-ssh-n.txt
grep -v "^\s*$" evidence/32-token-c-wmi.txt | sed 's/[[:space:]]*$//' > /tmp/r2/token-wmi-n.txt
diff /tmp/r2/token-ssh-n.txt /tmp/r2/token-wmi-n.txt | cut -c1-230
