[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== 100 pings from $env:COMPUTERNAME to 10.10.0.1 through the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
ping.exe -n 100 10.10.0.1 | Select-String -Pattern 'Lost|Minimum|Packets'
"RESULT: exit code $LASTEXITCODE"
