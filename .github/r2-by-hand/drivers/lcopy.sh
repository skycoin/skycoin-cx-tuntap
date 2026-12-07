#!/bin/sh
# lcopy.sh <host|vm> <folder on the machine> file...: copies files to a folder of the laptop or of its VirtualBox machine.
here="$(dirname "$0")"
case "$1" in
  host) t="Windows10@192.168.1.138"; alias="" ;;
  vm)   t="windows10@$(cat "$here/vm-address")"; alias="-o HostKeyAlias=192.168.1.139" ;;
  *) echo "usage: lcopy.sh host|vm <folder> file..."; exit 2 ;;
esac
dir="$2"; shift 2
opts="-i $HOME/.ssh/tuntap_r2 $alias -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=25"
for f in "$@"; do scp $opts "$f" "$t:C:/ProgramData/r2/$dir/" || echo "FAILED: $f"; done
echo "copied to $1: $*"
