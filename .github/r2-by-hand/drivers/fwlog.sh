#!/bin/sh
# The proof of R2-02: the log of Windows Firewall names the packets of the tunnel that it blocks.
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub fwlog-on.ps1 > evidence/17-fwlog-on-hub.txt 2>&1
./r2ps.sh $client fwlog-on.ps1 > evidence/17-fwlog-on-client.txt 2>&1
./r2ps.sh $client fw-client.ps1 > evidence/17-fwlog-client-sends.txt 2>&1
./r2ps.sh $hub fw-hub.ps1 > evidence/17-fwlog-hub-sends.txt 2>&1
./r2ps.sh $hub fwlog-read.ps1 > evidence/17-fwlog-read-hub.txt 2>&1
./r2ps.sh $client fwlog-read.ps1 > evidence/17-fwlog-read-client.txt 2>&1
cut -c1-260 evidence/17-fwlog-on-hub.txt evidence/17-fwlog-on-client.txt evidence/17-fwlog-client-sends.txt evidence/17-fwlog-hub-sends.txt evidence/17-fwlog-read-hub.txt evidence/17-fwlog-read-client.txt
