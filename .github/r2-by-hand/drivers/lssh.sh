#!/bin/sh
# lssh.sh <host|vm> <command>: a command on the laptop (host) or on its VirtualBox machine (vm).
# Both take the key of R2 only. The address of the vm is in vm-address (it changes with a restart);
# its host key is checked against the line stored for its first address.
case "$1" in
  host) t="Windows10@192.168.1.138"; alias="" ;;
  vm)   t="windows10@$(cat "$(dirname "$0")/vm-address")"; alias="-o HostKeyAlias=192.168.1.139" ;;
  *) echo "usage: lssh.sh host|vm <command>"; exit 2 ;;
esac
exec ssh -i "$HOME/.ssh/tuntap_r2" $alias -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=25 "$t" "$2"
