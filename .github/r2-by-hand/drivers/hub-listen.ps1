[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
Say "two UDP listeners on the hub: one shares port 51820 with WireGuard, one is on 51821 with a rule of a moment ($(Get-Date -Format 'HH:mm:ss'))"
New-NetFirewallRule -DisplayName 'r2 test: udp 51821' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51821 | Out-Null
$a = New-Object System.Net.Sockets.UdpClient(51820)
$b = New-Object System.Net.Sockets.UdpClient(51821)
$a.Client.ReceiveTimeout = 1000
$b.Client.ReceiveTimeout = 1000
$got = @{ 51820 = @(); 51821 = @() }
$deadline = (Get-Date).AddSeconds(40)
while ((Get-Date) -lt $deadline) {
    foreach ($p in @(@($a, 51820), @($b, 51821))) {
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        while ($true) {
            try { $bytes = $p[0].Receive([ref]$ep) } catch { break }
            $got[$p[1]] += "$($bytes.Length) bytes from $($ep.Address):$($ep.Port) at $(Get-Date -Format 'HH:mm:ss.fff'), says '$([Text.Encoding]::ASCII.GetString($bytes))'"
        }
    }
}
$a.Close(); $b.Close()
foreach ($port in 51820, 51821) { "RESULT: on UDP $port came $($got[$port].Count) datagrams"; $got[$port] | Select-Object -First 12 | ForEach-Object { "  $_" } }
Remove-NetFirewallRule -DisplayName 'r2 test: udp 51821'
"the rule of a moment is gone: $(@(Get-NetFirewallRule -DisplayName 'r2 test: udp 51821' -ErrorAction SilentlyContinue).Count) left"
