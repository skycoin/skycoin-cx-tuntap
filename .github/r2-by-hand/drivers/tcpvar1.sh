#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub tcpvar1-hub.ps1 > evidence/23-tcpvar1-a-hub.txt 2>&1
./r2ps.sh $client tcpvar1-client.ps1 > evidence/23-tcpvar1-b-client.txt 2>&1
./r2ps.sh $hub tcpvar1-collect-hub.ps1 > evidence/23-tcpvar1-c-hub.txt 2>&1
cut -c1-260 evidence/23-tcpvar1-a-hub.txt evidence/23-tcpvar1-b-client.txt evidence/23-tcpvar1-c-hub.txt
