[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
Say "what the test leaves on $env:COMPUTERNAME is put back ($(Get-Date -Format 'HH:mm:ss'))"
$cfg = "C:\ProgramData\ssh\sshd_config"
"sshd_config before: $((Get-Content $cfg | Where-Object { $_ -match '^\s*(SyslogFacility|LogLevel)\b' }) -join ' | ')"
$out = @(foreach ($l in (Get-Content $cfg)) { if ($l -match '^\s*SyslogFacility\s+') { 'SyslogFacility AUTH' } elseif ($l -match '^\s*LogLevel\s+') { 'LogLevel INFO' } else { $l } })
$tmp = "C:\ProgramData\ssh\sshd_config.r2-check"
[IO.File]::WriteAllLines($tmp, $out, (New-Object Text.UTF8Encoding($false)))
$check = (cmd /c "`"$env:ProgramFiles\OpenSSH\sshd.exe`" -t -f `"$tmp`" 2>&1") -join ' | '
"the check of the new file: exit code $LASTEXITCODE $check"
if ($LASTEXITCODE -eq 0) {
    Copy-Item $cfg "$cfg.before-r2" -Force
    [IO.File]::WriteAllLines($cfg, $out, (New-Object Text.UTF8Encoding($false)))
    "RESULT: sshd_config is written in place: $((Get-Content $cfg | Where-Object { $_ -match '^\s*(SyslogFacility|LogLevel)\b' }) -join ' | ')"
} else { "RESULT: the new file is not valid, nothing changed" }
Remove-Item $tmp -ErrorAction SilentlyContinue
Say "the folder of the logs of sshd: who may write there"
icacls.exe "C:\ProgramData\ssh\logs" 2>&1 | ForEach-Object { "  $_".TrimEnd() }
cmd /c 'icacls "C:\ProgramData\ssh\logs" /remove:g Everyone 2>&1' | ForEach-Object { "  $_".TrimEnd() }
"after:"
icacls.exe "C:\ProgramData\ssh\logs" 2>&1 | ForEach-Object { "  $_".TrimEnd() }
Say "the files of the test that are big or are not needed go"
$big = @(Get-ChildItem "C:\ProgramData\r2\to-send-*.bin", "C:\ProgramData\r2\received.bin", "C:\ProgramData\r2\wfpstate.xml", "C:\ProgramData\r2\cap*.txt", "C:\ProgramData\r2\cap*.etl", "C:\ProgramData\r2\wfpcapture.*", "C:\ProgramData\r2\token-*.txt", "C:\ProgramData\r2\comp-*.txt", "C:\ProgramData\r2\recv-*.out", "C:\ProgramData\r2\*.pid", "C:\ProgramData\r2\audit-start.txt", "C:\ProgramData\r2\fw-done", "C:\ProgramData\r2\wait*" -ErrorAction SilentlyContinue)
$bytes = ($big | Measure-Object Length -Sum).Sum
$big | Remove-Item -Force -ErrorAction SilentlyContinue
"RESULT: $($big.Count) files of $([math]::Round($bytes / 1MB)) MB are gone"
$fwlog = "C:\Windows\system32\LogFiles\Firewall\pfirewall.log"
if (Test-Path $fwlog) { Remove-Item $fwlog -Force -ErrorAction Continue; "RESULT: the log of Windows Firewall is gone: $(-not (Test-Path $fwlog))" } else { "RESULT: there is no log of Windows Firewall" }
"the audit of blocked packets: $((cmd /c 'auditpol /get /subcategory:"Filtering Platform Packet Drop" 2>&1' | Where-Object { $_ -match 'Filtering' }) -replace '\s+', ' ')"
"the log of Windows Firewall: $((Get-NetFirewallProfile -Profile Public).LogBlocked)"
"rules named r2: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count); rules named tuntap: $(@(Get-NetFirewallRule -DisplayName 'tuntap' -ErrorAction SilentlyContinue).Count)"
"tasks named r2: $(@(Get-ScheduledTask -TaskName 'r2*' -ErrorAction SilentlyContinue).Count)"
"processes of the test that run: $(@(Get-Process iperf3, tuntap-server -ErrorAction SilentlyContinue).Count)"
Say "what stays in C:\ProgramData\r2"
Get-ChildItem "C:\ProgramData\r2" | ForEach-Object { "  $($_.Name)$(if ($_.PSIsContainer) { '\' })" } | Select-Object -First 40
"size: $([math]::Round(((Get-ChildItem 'C:\ProgramData\r2' -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB)) MB; free on C: $([math]::Round((Get-PSDrive C).Free / 1GB)) GB"
"RESULT: tuntap: service $(@(Get-Service tuntap -ErrorAction SilentlyContinue).Count), state folder $(Test-Path 'C:\ProgramData\tuntap'), program folder $(Test-Path 'C:\Program Files\tuntap')"
