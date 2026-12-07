#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub compartment-hub.ps1 > evidence/34-compartment-a-hub.txt 2>&1 &
h=$!
sleep 18
./r2ps.sh $client token-client.ps1 > evidence/34-compartment-b-client.txt 2>&1
wait $h
./r2ps.sh $hub compartment-hub-read.ps1 > evidence/34-compartment-c-hub-read.txt 2>&1
cut -c1-220 evidence/34-compartment-a-hub.txt evidence/34-compartment-b-client.txt evidence/34-compartment-c-hub-read.txt
