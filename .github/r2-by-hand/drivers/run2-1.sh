#!/bin/sh
# run2-1.sh: the first part of the measurement of row 4 with two processors on the virtual machine.
# The output of the watcher of pass 1 is fetched first (it was not fetched before). Then the path outside
# the tunnel is checked with a rule for ping, and the tunnel is measured with the server on the hub.
cd /tmp/r2
E=evidence
say() { echo "=== $* at $(date +%H:%M:%S)"; }

say "the output of the watcher of pass 1"
for m in host vm; do
    ./lssh.sh $m 'type C:\ProgramData\r2\cpu-watch.out' 2>/dev/null | tr -d '\r' > $E/62-p1-cpu-watch-$m.out
    echo "$m: $(wc -l < $E/62-p1-cpu-watch-$m.out | tr -d ' ') lines; first: $(head -1 $E/62-p1-cpu-watch-$m.out); last: $(tail -1 $E/62-p1-cpu-watch-$m.out)"
done

say "waiting for the two ping runs that are going, at most 10 minutes"
waited=0
while pgrep -f 'run-ping100-outside' > /dev/null && [ $waited -lt 60 ]; do sleep 10; waited=$((waited + 1)); done
mv $E/63-ping100-outside-host-to-vm.txt $E/63-ping100-outside-without-a-rule-host-to-vm.txt
mv $E/63-ping100-outside-vm-to-host.txt $E/63-ping100-outside-without-a-rule-vm-to-host.txt
for f in $E/63-ping100-outside-without-a-rule-host-to-vm.txt $E/63-ping100-outside-without-a-rule-vm-to-host.txt; do
    echo "--- $(basename $f)"; tr -d '\r' < $f | grep -v '^\s*$'
done

say "the rule for ping from anywhere, on both"
./lps.sh host lping-any.ps1 > $E/63-ping-rule-host.txt 2>&1
./lps.sh vm lping-any.ps1 > $E/63-ping-rule-vm.txt 2>&1
./lps.sh host scripts/ping100-outside-host-2cpu.ps1 > $E/63-ping100-outside-with-a-rule-host-to-vm.txt 2>&1 &
./lps.sh vm scripts/ping100-outside-vm.ps1 > $E/63-ping100-outside-with-a-rule-vm-to-host.txt 2>&1 &
wait
for f in $E/63-ping100-outside-with-a-rule-host-to-vm.txt $E/63-ping100-outside-with-a-rule-vm-to-host.txt; do
    echo "--- $(basename $f)"; tr -d '\r' < $f | grep -v '^\s*$'
done

say "pass p2: the tunnel, the server on the hub, the client on the virtual machine"
for m in host vm; do ./lps.sh $m lcpuwatch-start.ps1 > $E/63-p2-cpuwatch-start-$m.txt 2>&1; done
for m in host vm; do ./lps.sh $m scripts/snap-before.ps1 > $E/63-p2-before-$m.txt 2>&1; done
./lps.sh host scripts/iperf-server-hub-wmi.ps1 > $E/63-p2-server-on-hub.txt 2>&1
./lps.sh vm scripts/liperf-vm-to-hub-tunnel.ps1 > $E/63-p2-from-the-vm.txt 2>&1
./lps.sh host scripts/iperf-stop.ps1 > $E/63-p2-the-server-on-hub.txt 2>&1
for m in host vm; do ./lps.sh $m scripts/snap-after.ps1 > $E/63-p2-after-$m.txt 2>&1; done
for m in host vm; do ./lps.sh $m lcpuwatch-stop.ps1 > $E/63-p2-cpuwatch-stop-$m.txt 2>&1; done
for m in host vm; do ./lssh.sh $m 'type C:\ProgramData\r2\cpu-watch.out' 2>/dev/null | tr -d '\r' > $E/63-p2-cpu-watch-$m.out; done
say "pass p2 is done"
echo "--- the tests"
tr -d '\r' < $E/63-p2-from-the-vm.txt | grep -v '^\s*$' | cut -c1-200
