#!/bin/sh
# Runs a command on a machine. Usage: sshx.sh <ip> <command>
exec ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=25 "administrator@$1" "$2"
