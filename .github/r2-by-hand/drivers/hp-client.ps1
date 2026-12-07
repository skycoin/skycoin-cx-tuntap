[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$name = "the client"
$peer = "<hub-public>"
"=== UDP from both sides at once, outside WireGuard: this is $name on $env:COMPUTERNAME, peer $peer ($(Get-Date -Format 'HH:mm:ss'))"
"=== phase 1, 0 to 12 seconds: only the client sends. Phase 2, 12 to 30 seconds: both send. One datagram every 700 ms."
New-NetFirewallRule -DisplayName 'r2 test: udp 51821' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51821 | Out-Null
$u = New-Object System.Net.Sockets.UdpClient(51821)
$u.Client.ReceiveTimeout = 300
$got = New-Object System.Collections.ArrayList
$sent = 0
$watch = [Diagnostics.Stopwatch]::StartNew()
while ($watch.Elapsed.TotalSeconds -lt 30) {
    $t = $watch.Elapsed.TotalSeconds
    $sending = ($name -eq "the client") -or ($t -ge 12)
    if ($sending) {
        $bytes = [Text.Encoding]::ASCII.GetBytes("from $name at $([int]$t) s")
        [void]$u.Send($bytes, $bytes.Length, $peer, 51821)
        $sent++
    }
    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    try {
        $data = $u.Receive([ref]$ep)
        $text = [Text.Encoding]::ASCII.GetString($data)
        [void]$got.Add("at $([math]::Round($watch.Elapsed.TotalSeconds, 1)) s from $($ep.Address):$($ep.Port): $text")
    } catch { }
}
$u.Close()
"RESULT: $name sent $sent datagrams and $($got.Count) came in"
$got | Select-Object -First 6
"RESULT: the last that came in: $(if ($got.Count) { $got[$got.Count - 1] } else { 'none' })"
Remove-NetFirewallRule -DisplayName 'r2 test: udp 51821'
"the rule of a moment is gone: $(@(Get-NetFirewallRule -DisplayName 'r2 test: udp 51821' -ErrorAction SilentlyContinue)).Count left"
