#!/bin/sh
# tm.sh ssh|ps|copy host|vm ...: a command, a PowerShell script, or files on the laptop (host) or its VirtualBox machine (vm).
# Outside the repository on purpose: the machines are not named in it (S2-01).
here="$(cd "$(dirname "$0")" && pwd)"
case "$2" in
  host) t="<user-of-the-hub>@<address-of-a-network-at-home>"; alias="" ;;
  vm)   t="<user-of-the-client>@<address-of-a-network-at-home>"; alias="-o HostKeyAlias=<address-the-client-had-before>" ;;
  *) echo "usage: tm.sh ssh|ps|copy host|vm ..."; exit 2 ;;
esac
opts="-i $HOME/.ssh/<key-of-the-runs> $alias -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=25 -o ServerAliveInterval=15"
case "$1" in
  ssh) shift 2; perl -e 'alarm shift; exec @ARGV' 900 ssh $opts "$t" "$@" ;;
  ps)
    script="$3"
    name=$(basename "$script" .ps1 | tr -c 'A-Za-z0-9_-' '_')
    recv='$i=[Console]::OpenStandardInput(); [IO.Directory]::CreateDirectory("C:\ProgramData\tm") | Out-Null; $f=[IO.File]::Create("C:\ProgramData\tm\run-'"$name"'.ps1"); $i.CopyTo($f); $f.Close()'
    recv64=$(printf '%s' "$recv" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
    perl -e 'alarm shift; exec @ARGV' 120 ssh $opts "$t" "powershell -NoProfile -NonInteractive -EncodedCommand $recv64" < "$script" || exit 1
    perl -e 'alarm shift; exec @ARGV' 1500 ssh $opts "$t" "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\tm\run-$name.ps1" ;;
  copy) d="$3"; shift 3; for f in "$@"; do scp $opts "$f" "$t:C:/ProgramData/tm/$d/" || echo "FAILED: $f"; done; echo "copied to $d: $*" ;;
  get)  d="$3"; shift 3; for f in "$@"; do scp $opts "$t:C:/ProgramData/tm/$f" "$d/" || echo "FAILED: $f"; done; echo "copied from the machine to $d: $*" ;;
  *) echo "usage: tm.sh ssh|ps|copy|get host|vm ..."; exit 2 ;;
esac
