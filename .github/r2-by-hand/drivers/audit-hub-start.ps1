[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== on the hub: Windows is told to write an event for every packet that the Filtering Platform blocks ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"before: $((cmd /c 'auditpol /get /subcategory:"Filtering Platform Packet Drop" 2>&1') -join ' | ')"
cmd /c 'auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable 2>&1'
"now: $((cmd /c 'auditpol /get /subcategory:"Filtering Platform Packet Drop" 2>&1') -join ' | ')"
Remove-Item C:\ProgramData\r2\token-*.txt -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*token-probe.ps1*' -or $_.CommandLine -like '*task-listener.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\token-probe.ps1 -Out C:\ProgramData\r2\token-wmi.txt -P1 5298 -P2 5299'; CurrentDirectory = 'C:\ProgramData\r2' }
"WMI made the probe: return value $($r.ReturnValue), pid $($r.ProcessId)"
$p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\token-probe.ps1 -Out C:\ProgramData\r2\token-ssh.txt -P1 5296 -P2 5297" -WindowStyle Hidden -PassThru
"the SSH session made the probe: pid $($p.Id)"
Start-Sleep -Seconds 6
"RESULT: listeners: $(@(Get-NetTCPConnection -State Listen -LocalPort 5296, 5297, 5298, 5299 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" }) -join ' | ')"
"UTC $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))"
(Get-Date).ToString('yyyy-MM-dd HH:mm:ss') | Set-Content C:\ProgramData\r2\audit-start.txt -Encoding ASCII
