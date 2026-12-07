[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the hub sends to the client outside WireGuard ($(Get-Date -Format 'HH:mm:ss'))"
Start-Sleep -Seconds 6
$u = New-Object System.Net.Sockets.UdpClient
$bytes = [Text.Encoding]::ASCII.GetBytes("r2 from the hub")
for ($i = 0; $i -lt 5; $i++) { [void]$u.Send($bytes, $bytes.Length, "<client-public>", 51821); "sent at $(Get-Date -Format 'HH:mm:ss.fff')"; Start-Sleep -Milliseconds 700 }
$u.Close()
