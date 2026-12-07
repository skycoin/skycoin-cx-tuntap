[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== a file of 200 MB goes from the client to the hub through the tunnel, with the processor time of the program on both sides ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\stats-now.ps1 -Label "before the transfer"
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\row1-client-sends-200mb.ps1
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\stats-now.ps1 -Label "after the transfer"
