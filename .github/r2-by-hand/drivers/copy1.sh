#!/bin/sh
# Copies files to C:\ProgramData\r2\scripts on both machines. Usage: copy1.sh file...
key="$HOME/.ssh/tuntap_r2"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=25"
for ip in <hub-public> <client-public>; do
    for f in "$@"; do scp $opts "$f" "administrator@$ip:C:/ProgramData/r2/scripts/" || echo "FAILED: $f to $ip"; done
done
echo "copied: $*"
