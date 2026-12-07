[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the client sends to the hub outside WireGuard, then pings through the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
$u = New-Object System.Net.Sockets.UdpClient
$bytes = [Text.Encoding]::ASCII.GetBytes("r2 from the client")
for ($i = 0; $i -lt 5; $i++) {
    [void]$u.Send($bytes, $bytes.Length, "<hub-public>", 51821)
    [void]$u.Send($bytes, $bytes.Length, "<hub-public>", 51820)
    "sent to 51821 and 51820 from port $($u.Client.LocalEndPoint.ToString().Split(':')[-1]) at $(Get-Date -Format 'HH:mm:ss.fff')"
    Start-Sleep -Milliseconds 700
}
$u.Close()
ping.exe -n 4 10.10.0.1
"RESULT: ping gave exit code $LASTEXITCODE"
"=== the route the packets of the client to the hub take"
Find-NetRoute -RemoteIPAddress <hub-public> | ForEach-Object { "  $($_.InterfaceAlias) $($_.IPAddress) via $($_.NextHop)" }
"=== a ping to the public address of the hub"
ping.exe -n 3 -w 2000 <hub-public>
"RESULT: ping of the public address gave exit code $LASTEXITCODE"
