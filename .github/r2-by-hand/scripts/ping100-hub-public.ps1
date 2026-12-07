[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== 100 pings from $env:COMPUTERNAME to <client-public> on the public address, outside the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
ping.exe -n 100 -w 1000 <client-public> | Select-String -Pattern 'Lost|Minimum|Packets'
"RESULT: exit code $LASTEXITCODE"
