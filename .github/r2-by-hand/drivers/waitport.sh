#!/bin/sh
# Waits until the tunnel is made: a "Handshake:" that is not "(none)" on either machine.
# Probes about every 75 seconds, at most 120 times. Its last output is in wait-last.txt.
cd /tmp/r2
n=0
until [ $n -ge 120 ]; do
    n=$((n + 1))
    ./probe2.sh > wait-last.txt 2>&1
    if grep -E "Handshake:" wait-last.txt | grep -v "(none)" | grep -q .; then
        echo "the tunnel is made, at probe $n ($(date +%H:%M:%S))"
        cat wait-last.txt
        exit 0
    fi
    echo "probe $n at $(date +%H:%M:%S): no handshake yet"
    perl -e 'alarm shift; exec @ARGV' 60 sleep 50
done
echo "no handshake after $n probes"
exit 1
