# One snapshot of the counters that tell where packets are lost and what the program costs.
# Usage: powershell -File stats-now.ps1 -Label before
param([string]$Label = "now")
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
"--- $Label on $env:COMPUTERNAME at $(Get-Date -Format 'HH:mm:ss.fff'), UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff'))"
try {
    $j = ((& $cli status -json) -join "`n") | ConvertFrom-Json
    foreach ($p in $j.peers) { "wireguard to $($p.address): tx_bytes $($p.tx_bytes), rx_bytes $($p.rx_bytes), last handshake $($p.last_handshake)" }
} catch { "wireguard: the status as JSON could not be read: $($_.Exception.Message)" }
foreach ($name in 'tuntap-server', 'iperf3') {
    foreach ($p in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
        $cpu = ""; $life = ""
        try { $cpu = [math]::Round($p.TotalProcessorTime.TotalSeconds, 2) } catch { $cpu = "?" }
        try { $life = [math]::Round(((Get-Date) - $p.StartTime).TotalSeconds, 0) } catch { $life = "?" }
        "cpu $name pid $($p.Id): $cpu seconds of processor time over $life seconds of life; threads $(@($p.Threads).Count); memory $([math]::Round($p.WorkingSet64 / 1MB)) MB"
    }
}
$tcp = (cmd /c "netstat -s -p tcp 2>&1") -join "`n"
($tcp -split "`n" | Where-Object { $_ -match '^\s*(Segments Received\s+=|Segments Sent\s+=|Segments Retransmitted|Segments Received with Errors|Bad Segments Received|Resets Received|Resets Sent|Connections Established|Failures)' }) | ForEach-Object { "tcp $($_.Trim())" }
$udp = (cmd /c "netstat -s -p udp 2>&1") -join "`n"
($udp -split "`n" | Where-Object { $_.Trim() -ne '' }) | ForEach-Object { "udp $($_.Trim())" }
$ip = (cmd /c "netstat -s -p ip 2>&1") -join "`n"
($ip -split "`n" | Where-Object { $_ -match '^\s*(Packets Received\s+=|Received Header Errors|Received Address Errors|Received Packets Discarded|Received Packets Delivered|Reassembly|Output Packet Requests|Output Packet Discards|Output Packets No Route|Datagrams Successfully Fragmented|Datagrams Failing Fragmentation)' }) | ForEach-Object { "ip $($_.Trim())" }
Get-NetAdapterStatistics | ForEach-Object { "nic $($_.Name): received $($_.ReceivedUnicastPackets) packets ($($_.ReceivedBytes) bytes), sent $($_.SentUnicastPackets) ($($_.SentBytes) bytes); errors in $($_.ReceivedPacketErrors), out $($_.OutboundPacketErrors); discarded in $($_.ReceivedDiscardedPackets), out $($_.OutboundDiscardedPackets)" }
"RESULT: the snapshot $Label is taken on $env:COMPUTERNAME"
