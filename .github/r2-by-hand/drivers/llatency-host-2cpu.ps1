# From the hub: 20 pings to the client outside the tunnel, then 20 through it, while nothing runs on the client.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== from the hub ($env:COMPUTERNAME), to the client on its network address, outside the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
ping.exe -n 20 -w 2000 192.168.1.140 | Select-String -Pattern 'Lost|Minimum|Packets|time[=<]'
""
"=== from the hub, to the client in the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
ping.exe -n 20 -w 2000 10.10.0.2 | Select-String -Pattern 'Lost|Minimum|Packets|time[=<]'
""
"=== once more outside the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
ping.exe -n 20 -w 2000 192.168.1.140 | Select-String -Pattern 'Lost|Minimum|Packets|time[=<]'
""
"=== once more through the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
ping.exe -n 20 -w 2000 10.10.0.2 | Select-String -Pattern 'Lost|Minimum|Packets|time[=<]'
