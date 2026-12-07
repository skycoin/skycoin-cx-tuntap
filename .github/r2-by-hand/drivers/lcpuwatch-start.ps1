# Starts the watcher of the processor time on this machine by WMI. cpuloop.ps1 is in C:\ProgramData\r2.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$out = 'C:\ProgramData\r2\cpu-watch.out'
Remove-Item $out, 'C:\ProgramData\r2\cpu-stop' -ErrorAction SilentlyContinue
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\cpuloop.ps1'; CurrentDirectory = 'C:\ProgramData\r2' }
"=== the watcher of the processor time ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"RESULT: WMI made the watcher: return value $($r.ReturnValue), pid $($r.ProcessId)"
Start-Sleep -Seconds 7
"RESULT: lines after 7 seconds: $(@(Get-Content $out -ErrorAction SilentlyContinue).Count)"
Get-Content $out -ErrorAction SilentlyContinue | Select-Object -Last 2
