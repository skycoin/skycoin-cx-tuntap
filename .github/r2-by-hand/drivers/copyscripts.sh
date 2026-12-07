#!/bin/sh
# Copies the scripts to C:\ProgramData\r2\scripts on both machines and names the hash of row5.ps1 there.
key="$HOME/.ssh/tuntap_r2"
opts="-i $key -o BatchMode=yes -o ConnectTimeout=25"
for ip in <hub-public> <client-public>; do
    echo "=== $ip"
    ssh $opts "administrator@$ip" 'powershell -NoProfile -Command "New-Item -ItemType Directory -Force C:\ProgramData\r2\scripts | Out-Null"' || continue
    scp $opts scripts/*.ps1 "administrator@$ip:C:/ProgramData/r2/scripts/" || continue
    ssh $opts "administrator@$ip" 'powershell -NoProfile -Command "(Get-ChildItem C:\ProgramData\r2\scripts\*.ps1).Count; (Get-FileHash C:\ProgramData\r2\scripts\row5.ps1).Hash.ToLower()"'
done
echo "on the Mac: row5.ps1 is $(shasum -a 256 scripts/row5.ps1 | cut -c1-64), $(ls scripts/*.ps1 | wc -l | tr -d ' ') files"
