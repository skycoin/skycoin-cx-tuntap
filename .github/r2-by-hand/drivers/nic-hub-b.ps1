[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== on the hub: now a listener that WMI starts on 0.0.0.0:5900 ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"--- what the listener of the SSH session got"
Get-Content C:\ProgramData\r2\recv-5900-ssh.out -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*task-listener.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\task-listener.ps1 -Port 5900 -Out C:\ProgramData\r2\recv-5900-wmi.out'; CurrentDirectory = 'C:\ProgramData\r2' }
"WMI made the listener: return value $($r.ReturnValue), pid $($r.ProcessId)"
Start-Sleep -Seconds 4
"RESULT: the listener of WMI is there: $(@(Get-NetTCPConnection -State Listen -LocalPort 5900 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" }) -join ', ')"
