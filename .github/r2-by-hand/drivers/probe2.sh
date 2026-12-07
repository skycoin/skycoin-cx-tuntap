#!/bin/sh
# Is UDP 51820 of the hub open from outside? A ping through the tunnel from the client, then the status of both.
./r2ps.sh <client-public> probe.ps1 2>&1 | cut -c1-120
./r2ps.sh <hub-public> probe.ps1 2>&1 | cut -c1-120 | grep -E "Handshake|Endpoint|Received"
