#!/bin/sh
# Only the second transfer of row 1: the client receives, the hub sends. Usage: row1d.sh <tag>
cd /tmp/r2
tag="$1"
./r2ps.sh <client-public> scripts/row1-client-receives-wmi.ps1 > "evidence/38-row1-$tag-d-the-client-receives.txt" 2>&1
./r2ps.sh <hub-public> scripts/row1-hub-sends.ps1 > "evidence/38-row1-$tag-d-the-hub-sends.txt" 2>&1
./r2ps.sh <client-public> scripts/row1-client-collects-wmi.ps1 > "evidence/38-row1-$tag-d-what-the-client-got.txt" 2>&1
cat evidence/38-row1-$tag-d-*.txt | cut -c1-220
