#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub nic-hub-a.ps1 > evidence/37-nic-a-ssh-listener.txt 2>&1
./r2ps.sh $client nic-client.ps1 > evidence/37-nic-b-client-tries.txt 2>&1
./r2ps.sh $hub nic-hub-b.ps1 > evidence/37-nic-c-wmi-listener.txt 2>&1
./r2ps.sh $client nic-client.ps1 >> evidence/37-nic-b-client-tries.txt 2>&1
./r2ps.sh $hub nic-hub-c.ps1 > evidence/37-nic-d-end.txt 2>&1
cut -c1-220 evidence/37-nic-a-ssh-listener.txt evidence/37-nic-b-client-tries.txt evidence/37-nic-c-wmi-listener.txt evidence/37-nic-d-end.txt
