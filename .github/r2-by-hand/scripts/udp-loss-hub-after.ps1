[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\stats-now.ps1 -Label "after both tests"
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\iperf-stop.ps1
