[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== a UDP packet from $env:COMPUTERNAME to the public address of the hub, port 51820, and a ping through the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
$u = New-Object System.Net.Sockets.UdpClient
$bytes = [Text.Encoding]::ASCII.GetBytes("r2 probe")
[void]$u.Send($bytes, $bytes.Length, "<hub-public>", 51820)
$u.Close()
"sent 1 datagram"
$s = (& "C:\Program Files\tuntap\tuntap-cli.exe" status) -join "`n"
($s -split "`n" | Select-String -Pattern 'State|Handshake|Endpoint|Received|Sent|Key|UDP port|Error') | ForEach-Object { $_.Line }
