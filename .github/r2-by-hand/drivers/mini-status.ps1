[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$s = (& $cli status) -join "`n"
"UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')) on $env:COMPUTERNAME : $((($s -split "`n") | Where-Object { $_ -match '^(State|Error|UDP port):|Peer |^  (Endpoint|Handshake|Sent|Received)' } | ForEach-Object { ($_ -replace '\s+', ' ').Trim() }) -join ' ; ')"
"service: $((Get-CimInstance Win32_Service -Filter "Name='tuntap'" | ForEach-Object { "$($_.State), start $($_.StartMode)" })) ; adapter: $(@(Get-NetAdapter -Name tuntap -ErrorAction SilentlyContinue | ForEach-Object { $_.Status }) -join ',') ; booted at $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('HH:mm:ss')) (UTC $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('HH:mm:ss')))"
