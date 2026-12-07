#!/bin/sh
# Ping both ways after a restart. Usage: restart-ping.sh <who restarted>
cd /tmp/r2
who="$1"
./r2ps.sh <client-public> scripts/row1-client-pings-hub.ps1 > evidence/45-restart-$who-5-ping-client-to-hub.txt 2>&1
./r2ps.sh <hub-public> scripts/hub-status.ps1 > evidence/45-restart-$who-5-the-hub-after.txt 2>&1
./r2ps.sh <hub-public> scripts/row1-hub-pings-client.ps1 > evidence/45-restart-$who-6-ping-hub-to-client.txt 2>&1
./r2ps.sh <client-public> scripts/client-status.ps1 > evidence/45-restart-$who-6-the-client-after.txt 2>&1
grep -h "^===\|^RESULT\|Packets\|Minimum\|^Peer\|Endpoint\|Handshake" evidence/45-restart-$who-5-ping-*.txt evidence/45-restart-$who-6-ping-*.txt | cut -c1-200
