#!/bin/sh
# r2ps.sh <ip> <script.ps1> : runs a PowerShell script on a Windows machine, over SSH with the key of R2.
# The script goes to C:\ProgramData\r2 on the machine first, and runs from there.
set -e
ip="$1"; script="$2"
key="$HOME/.ssh/tuntap_r2"
ssh_opts="-i $key -o BatchMode=yes -o ConnectTimeout=25 -o ServerAliveInterval=15"
recv='$i=[Console]::OpenStandardInput(); [IO.Directory]::CreateDirectory("C:\ProgramData\r2") | Out-Null; $f=[IO.File]::Create("C:\ProgramData\r2\run.ps1"); $i.CopyTo($f); $f.Close()'
recv64=$(printf '%s' "$recv" | iconv -f UTF-8 -t UTF-16LE | base64 | tr -d '\n')
# Each step ends by itself after a time, so that a connection that hangs does not hang the test with it.
timeout_ssh() { perl -e 'alarm shift; exec @ARGV' "$@"; }
timeout_ssh 90 ssh $ssh_opts "administrator@$ip" "powershell -NoProfile -NonInteractive -EncodedCommand $recv64" < "$script"
timeout_ssh 900 ssh $ssh_opts "administrator@$ip" "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\ProgramData\r2\run.ps1"
