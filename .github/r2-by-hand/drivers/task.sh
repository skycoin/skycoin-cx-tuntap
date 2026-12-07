#!/bin/sh
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub task-listeners-hub.ps1 > evidence/31-task-a-listeners-hub.txt 2>&1
./r2ps.sh $client task-try-client.ps1 > evidence/31-task-b-client.txt 2>&1
./r2ps.sh $hub task-read-hub.ps1 > evidence/31-task-c-hub-got.txt 2>&1
cut -c1-300 evidence/31-task-a-listeners-hub.txt evidence/31-task-b-client.txt evidence/31-task-c-hub-got.txt
