#!/bin/sh
# Row 2: one machine restarts, and nothing is sent through the tunnel for a minute. Usage: restart.sh <hub|client>
cd /tmp/r2
who="$1"
case "$who" in
  hub) ip=<hub-public>; other=<client-public>; othername=client ;;
  client) ip=<client-public>; other=<hub-public>; othername=hub ;;
  *) echo "usage: restart.sh hub|client"; exit 2 ;;
esac
./r2ps.sh $other mini-status.ps1 > evidence/45-restart-$who-0-the-$othername-before.txt 2>&1
./r2ps.sh $ip mini-status.ps1 > evidence/45-restart-$who-0-the-$who-before.txt 2>&1
t0=$(date +%s)
echo "T0 $(date -u +%H:%M:%S) UTC: the restart of the $who is asked"
./sshx.sh $ip 'shutdown /r /t 0 /f /d p:4:1' 2>&1 | tr -d '\r' | sed 's/^/  shutdown says: /'
# the machine has to go down first
n=0
until ! ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=4 "administrator@$ip" 'cmd /c echo up' >/dev/null 2>&1; do
  n=$((n + 1)); [ $n -ge 6 ] && break
  perl -e 'alarm shift; exec @ARGV' 1 sleep 3
done
echo "T-down +$(( $(date +%s) - t0 )) s: the $who does not answer any more"
n=0
until ssh -i "$HOME/.ssh/tuntap_r2" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no "administrator@$ip" 'cmd /c echo back' >/dev/null 2>&1; do
  n=$((n + 1))
  if [ $n -ge 120 ]; then echo "the $who did not come back in 10 minutes"; exit 1; fi
  perl -e 'alarm shift; exec @ARGV' 1 sleep 5
done
t1=$(( $(date +%s) - t0 ))
echo "T-ssh +$t1 s: the $who answers SSH again ($(date -u +%H:%M:%S) UTC)"
./r2ps.sh $other mini-status.ps1 > evidence/45-restart-$who-1-the-$othername-at-ssh.txt 2>&1
./r2ps.sh $ip mini-status.ps1 > evidence/45-restart-$who-2-the-$who-at-ssh.txt 2>&1
i=0
while [ $i -le 5 ]; do
  perl -e 'alarm shift; exec @ARGV' 1 sleep 10
  i=$((i + 1))
  ./r2ps.sh $other mini-status.ps1 > "evidence/45-restart-$who-3-look-$i-the-$othername.txt" 2>&1
  ./r2ps.sh $ip mini-status.ps1 > "evidence/45-restart-$who-3-look-$i-the-$who.txt" 2>&1
done
echo "T-end $(( $(date +%s) - t0 )) s: a minute of looking without traffic is over"
./r2ps.sh $other boot-log.ps1 > "evidence/45-restart-$who-4-the-$othername-log.txt" 2>&1
./r2ps.sh $ip boot-log.ps1 > "evidence/45-restart-$who-4-the-$who-log.txt" 2>&1
cat evidence/45-restart-$who-0-*.txt evidence/45-restart-$who-1-*.txt evidence/45-restart-$who-2-*.txt | grep -v "^\s*$" | cut -c1-330
echo "--- the minute of looking (the times are UTC)"
grep -h "UTC" evidence/45-restart-$who-3-look-*.txt | sed -E 's/ ; (Sent|Received): [^;]*//g' | cut -c1-300
echo "--- the log of the $who since its boot"
cut -c1-200 "evidence/45-restart-$who-4-the-$who-log.txt"
