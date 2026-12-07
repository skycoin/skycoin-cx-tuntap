# After the restart of the client: when the service of this machine started and what the log says at its end.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== $env:COMPUTERNAME at $(Get-Date -Format 'HH:mm:ss'), UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))"
"booted at $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('HH:mm:ss'))"
foreach ($p in @(Get-Process -Name tuntap-server -ErrorAction SilentlyContinue)) { "tuntap-server is process $($p.Id), started at $(try { $p.StartTime.ToString('HH:mm:ss') } catch { '?' })" }
"--- the last 40 lines of the log"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 40 | ForEach-Object { if ($_.Length -gt 230) { $_.Substring(0, 230) } else { $_ } }
