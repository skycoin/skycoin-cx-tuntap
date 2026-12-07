[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\iperf-server-hub-wmi.ps1
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\stats-now.ps1 -Label "before"
