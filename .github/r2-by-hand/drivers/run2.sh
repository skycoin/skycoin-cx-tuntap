#!/bin/sh
# run2.sh <steps...>: the measurement of row 4 with two processors on the virtual machine.
#   wait  : waits until both machines are quiet, at most about 18 minutes
#   path  : the rule for ping from anywhere on both, then 100 pings each way outside the tunnel
#   p2    : the tunnel, the server on the hub, the client on the virtual machine
#   p3    : the tunnel, the server on the client, the client on the laptop
#   p4    : outside the tunnel, the server on the address of the laptop on its network
#   p5    : the tunnel, the server on the hub: UDP at 150, 200, 250, 400 and 500 Mbit/s
#   p6    : outside the tunnel: the same rates
#   latency : from the laptop, 20 pings outside the tunnel and 20 in it, twice
# Each pass writes the output of the watcher of the processor time of both machines (63-<pass>-cpu-watch-*.out).
cd /tmp/r2
E=evidence
say() { echo "=== $* at $(date +%H:%M:%S)"; }
cpu() { ./lps.sh "$1" lcpu.ps1 2>&1 | tr -d '\r' | grep '^CPU' | sed -E 's/^CPU ([0-9]+) percent at ([0-9:]+); (busy: .*)$/\1 at \2 (\3)/'; }
show() { echo "--- $(basename "$1")"; tr -d '\r' < "$1" | grep -v '^\s*$' | cut -c1-210; }
# pass <name> <server machine> <server script> <client machine> <client script>
pass() {
    n="$1"; sm="$2"; ss="$3"; cm="$4"; cs="$5"
    say "pass $n: the server on the $sm, the client on the $cm"
    for m in host vm; do ./lps.sh $m lcpuwatch-start.ps1 > $E/63-$n-cpuwatch-start-$m.txt 2>&1; done
    for m in host vm; do ./lps.sh $m scripts/snap-before.ps1 > $E/63-$n-before-$m.txt 2>&1; done
    ./lps.sh $sm scripts/$ss > $E/63-$n-server-on-$sm.txt 2>&1
    show $E/63-$n-server-on-$sm.txt | grep -E '===|RESULT|failed|error' | head -8
    ./lps.sh $cm scripts/$cs > $E/63-$n-from-$cm.txt 2>&1
    ./lps.sh $sm scripts/iperf-stop.ps1 > $E/63-$n-the-server-on-$sm.txt 2>&1
    for m in host vm; do ./lps.sh $m scripts/snap-after.ps1 > $E/63-$n-after-$m.txt 2>&1; done
    for m in host vm; do ./lps.sh $m lcpuwatch-stop.ps1 > $E/63-$n-cpuwatch-stop-$m.txt 2>&1; done
    for m in host vm; do ./lssh.sh $m 'type C:\ProgramData\r2\cpu-watch.out' 2>/dev/null | tr -d '\r' > $E/63-$n-cpu-watch-$m.out; done
    say "pass $n is done"
    tr -d '\r' < $E/63-$n-from-$cm.txt | grep -E '^===|^RESULT|Mbit/s' | cut -c1-190
}

say "the two ping runs without a rule end"
waited=0
while pgrep -f 'run-ping100-outside' > /dev/null && [ $waited -lt 30 ]; do sleep 10; waited=$((waited + 1)); done
[ -f $E/63-ping100-outside-host-to-vm.txt ] && mv $E/63-ping100-outside-host-to-vm.txt $E/63-ping100-outside-without-a-rule-host-to-vm.txt
[ -f $E/63-ping100-outside-vm-to-host.txt ] && mv $E/63-ping100-outside-vm-to-host.txt $E/63-ping100-outside-without-a-rule-vm-to-host.txt
for f in $E/63-ping100-outside-without-a-rule-host-to-vm.txt $E/63-ping100-outside-without-a-rule-vm-to-host.txt; do [ -f "$f" ] && show "$f"; done

for step in "$@"; do
    case "$step" in
    wait)
        say "waiting for quiet on both machines: under 25 percent twice in a row (the laptop with its machine in VirtualBox has about 20 when nothing runs), at most 18 minutes"
        quiet=0
        for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do
            h=$(cpu host); v=$(cpu vm)
            hp=$(echo "$h" | sed -E 's/^([0-9]+) .*/\1/'); vp=$(echo "$v" | sed -E 's/^([0-9]+) .*/\1/')
            echo "$i: the laptop: $h; the virtual machine: $v"
            if [ -n "$hp" ] && [ "$hp" -lt 25 ] 2>/dev/null && [ -n "$vp" ] && [ "$vp" -lt 25 ] 2>/dev/null; then quiet=$((quiet + 1)); else quiet=0; fi
            [ $quiet -ge 2 ] && break
            sleep 20
        done
        if [ $quiet -ge 2 ]; then say "both machines are quiet"; else say "NOT quiet after 30 tries: the measurement starts anyway, and the watcher writes the load"; fi
        ;;
    path)
        say "the rule for ping from anywhere, on both"
        ./lps.sh host lping-any.ps1 > $E/63-ping-rule-host.txt 2>&1
        ./lps.sh vm lping-any.ps1 > $E/63-ping-rule-vm.txt 2>&1
        say "100 pings each way outside the tunnel"
        ./lps.sh host scripts/ping100-outside-host-2cpu.ps1 > $E/63-ping100-outside-with-a-rule-host-to-vm.txt 2>&1 &
        ./lps.sh vm scripts/ping100-outside-vm.ps1 > $E/63-ping100-outside-with-a-rule-vm-to-host.txt 2>&1 &
        wait
        for f in $E/63-ping100-outside-with-a-rule-host-to-vm.txt $E/63-ping100-outside-with-a-rule-vm-to-host.txt; do show "$f"; done
        ;;
    p2) pass p2 host iperf-server-hub-wmi.ps1 vm liperf-vm-to-hub-tunnel.ps1 ;;
    p3) pass p3 vm iperf-server-client-wmi.ps1 host liperf-host-to-vm-tunnel.ps1 ;;
    p4)
        say "the rules for TCP and UDP 5201 on every interface, on the laptop"
        ./lps.sh host lrule-5201-anywhere.ps1 > $E/63-rules-5201-host.txt 2>&1
        pass p4 host iperf-server-outside-hub-wmi.ps1 vm liperf-vm-to-hub-outside.ps1 ;;
    p5) pass p5 host iperf-server-hub-wmi.ps1 vm ludpfine-vm-to-hub-tunnel.ps1 ;;
    p6) pass p6 host iperf-server-outside-hub-wmi.ps1 vm ludpfine-vm-to-hub-outside.ps1 ;;
    latency)
        say "the latency from the laptop"
        ./lps.sh host llatency-host-2cpu.ps1 > $E/63-latency-from-the-host.txt 2>&1
        show $E/63-latency-from-the-host.txt
        ;;
    *) echo "unknown step: $step"; exit 2 ;;
    esac
done
say "the run is over"
