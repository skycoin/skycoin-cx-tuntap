# Ends the watcher of the processor time on this machine, and tells what it wrote.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$out = 'C:\ProgramData\r2\cpu-watch.out'
New-Item -ItemType File -Path 'C:\ProgramData\r2\cpu-stop' -Force | Out-Null
$watch = [Diagnostics.Stopwatch]::StartNew()
while ($watch.Elapsed.TotalSeconds -lt 20 -and @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*cpuloop.ps1*' }).Count -gt 0) { Start-Sleep -Milliseconds 500 }
"=== the watcher of the processor time ended ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"RESULT: the watcher is gone after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds; lines: $(@(Get-Content $out -ErrorAction SilentlyContinue).Count); first: $((Get-Content $out | Select-Object -First 1)); last: $((Get-Content $out | Select-Object -Last 1))"
