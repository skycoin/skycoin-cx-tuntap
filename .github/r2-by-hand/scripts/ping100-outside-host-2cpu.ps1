[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== 100 pings from $env:COMPUTERNAME to 192.168.1.140 outside the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
ping.exe -n 100 192.168.1.140 | Select-String -Pattern 'Lost|Minimum|Packets'
"RESULT: exit code $LASTEXITCODE"
