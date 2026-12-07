#!/bin/sh
# The throughput with a plain TCP stream: a file of 200 MB, both ways. Usage: row4b.sh <size-tag>
cd /tmp/r2
hub=<hub-public>
client=<client-public>
./r2ps.sh $hub scripts/row1-hub-receives-wmi.ps1 > evidence/40-file-200mb-a-hub-receives.txt 2>&1
./r2ps.sh $client scripts/row1-client-sends-200mb.ps1 > evidence/40-file-200mb-b-client-sends.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-collects-wmi.ps1 > evidence/40-file-200mb-c-hub-got.txt 2>&1
./r2ps.sh $client scripts/row1-client-receives-wmi.ps1 > evidence/40-file-200mb-d-client-receives.txt 2>&1
./r2ps.sh $hub scripts/row1-hub-sends-200mb.ps1 > evidence/40-file-200mb-e-hub-sends.txt 2>&1
./r2ps.sh $client scripts/row1-client-collects-wmi.ps1 > evidence/40-file-200mb-f-client-got.txt 2>&1
cut -c1-230 evidence/40-file-200mb-*.txt
