[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== a UDP listener on the client, on 51821 with a rule of a moment ($(Get-Date -Format 'HH:mm:ss'))"
New-NetFirewallRule -DisplayName 'r2 test: udp 51821' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51821 | Out-Null
$b = New-Object System.Net.Sockets.UdpClient(51821)
$b.Client.ReceiveTimeout = 1000
$got = @()
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    while ($true) {
        try { $bytes = $b.Receive([ref]$ep) } catch { break }
        $got += "$($bytes.Length) bytes from $($ep.Address):$($ep.Port) at $(Get-Date -Format 'HH:mm:ss.fff')"
    }
}
$b.Close()
"RESULT: on UDP 51821 came $($got.Count) datagrams"
$got | Select-Object -First 8
Remove-NetFirewallRule -DisplayName 'r2 test: udp 51821'
