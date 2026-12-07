#!/bin/sh
# Row 1 with the log of Windows Firewall on, on both machines. Usage: row1log.sh <tag>
cd /tmp/r2
tag="$1"
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub fwlog-on.ps1 > evidence/38-row1-$tag-0-log-on-hub.txt 2>&1
./r2ps.sh $client fwlog-on.ps1 > evidence/38-row1-$tag-0-log-on-client.txt 2>&1
./row1.sh $tag > /dev/null 2>&1
./r2ps.sh $hub fwlog-read.ps1 > evidence/38-row1-$tag-z-log-hub.txt 2>&1
./r2ps.sh $client fwlog-read.ps1 > evidence/38-row1-$tag-z-log-client.txt 2>&1
