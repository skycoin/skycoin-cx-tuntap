# 32-allow.ps1 (@WHO@): the tunnel network is allowed, and nothing else is done. 5 pings to @OTHER@, and what conns says.
. C:\ProgramData\tm\lib.ps1
Say "@WHO@: allow add 10.10.0.0/24"
Run-Cli allow add 10.10.0.0/24 | Out-Null
Run-Cli allow list | Out-Null
Ping-Other '@WHO@' '@OTHER@' 5
Run-Cli conns | Out-Null
Say "the filter in config.json"
(Get-Content C:\ProgramData\tuntap\config.json -Raw | ConvertFrom-Json).filter | ConvertTo-Json -Depth 4 | ForEach-Object { Write-Host "  $_" }
Show-Rules 'the @WHO@, no rule made by hand'
