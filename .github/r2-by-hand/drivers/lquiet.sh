#!/bin/sh
# lquiet.sh: waits until the VirtualBox machine is quiet, its processor under 25 percent twice in a row. At most about 9 minutes.
cd /tmp/r2
quiet=0
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
  out=$(./lps.sh vm lcpu.ps1 2>&1 | tr -d '\r' | grep '^CPU')
  echo "$out"
  pct=$(echo "$out" | sed -E 's/^CPU ([0-9]+) percent.*/\1/')
  if [ -n "$pct" ] && [ "$pct" -lt 25 ] 2>/dev/null; then quiet=$((quiet + 1)); else quiet=0; fi
  if [ $quiet -ge 2 ]; then echo "QUIET at $(date +%H:%M:%S)"; exit 0; fi
  perl -e 'alarm shift; exec @ARGV' 40 sleep 40
done
echo "NOT QUIET at $(date +%H:%M:%S)"; exit 1
