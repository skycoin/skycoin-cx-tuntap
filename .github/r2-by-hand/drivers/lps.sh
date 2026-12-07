#!/bin/sh
# lps.sh <host|vm> <script.ps1>: a PowerShell script on the laptop or on its VirtualBox machine.
# The script goes to C:\ProgramData\r2 on the machine first, under a name of its own, and runs from there.
set -e
here="$(dirname "$0")"
case "$1" in
  host) t="Windows10@192.168.1.138"; alias="" ;;
  vm)   t="windows10@$(cat "$here/vm-address")"; alias="-o HostKeyAlias=192.168.1.139" ;;
  *) echo "usage: lps.sh host|vm <script.ps1>"; exit 2 ;;
esac
script="$2"
# The name on the machine comes from the name of the script, so that two scripts never take each other's file.
name=$(basename "$script" .ps1 | tr -c 'A-Za-z0-9_-' '_')
opts="-i $HOME/.ssh/tuntap_r2 $alias -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=25 -o ServerAliveInterval=15"
recv='$i=[Console]::OpenStandardInput(); [IO.Directory]::CreateDirectory("C:\ProgramData\r2") | Out-Null; $f=[IO.File]::Create("C:\ProgramData\r2\run-'"$name"'.ps1"); $i.CopyTo($f); $f.Close()'
recv64=$(printf '%s' "$recv" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
# Each step ends by itself after a time, so that a connection that hangs does not hang the run with it.
perl -e 'alarm shift; exec @ARGV' 120 ssh $opts "$t" "powershell -NoProfile -NonInteractive -EncodedCommand $recv64" < "$script"
perl -e 'alarm shift; exec @ARGV' 900 ssh $opts "$t" "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\r2\run-$name.ps1"
