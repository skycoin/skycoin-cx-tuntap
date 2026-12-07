#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub scripts/udp-loss-hub-before.ps1 > evidence/41-udp-loss-a-hub-before.txt 2>&1
./r2ps.sh $client scripts/udp-loss-client.ps1 > evidence/41-udp-loss-b-client.txt 2>&1
./r2ps.sh $hub scripts/udp-loss-hub-after.ps1 > evidence/41-udp-loss-c-hub-after.txt 2>&1
./r2ps.sh $client scripts/ping100-client.ps1 > evidence/42-ping100-client.txt 2>&1 &
./r2ps.sh $hub scripts/ping100-hub.ps1 > evidence/42-ping100-hub.txt 2>&1 &
wait
grep -h "wireguard\|udp \|RESULT\|=== \|Mbits" evidence/41-udp-loss-b-client.txt evidence/41-udp-loss-a-hub-before.txt evidence/41-udp-loss-c-hub-after.txt | cut -c1-200
echo "##### 100 pings each way"
cut -c1-160 evidence/42-ping100-*.txt
