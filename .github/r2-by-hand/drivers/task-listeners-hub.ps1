[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== on the hub: four receivers: the scheduler as SYSTEM (5201), the SSH session as administrator (5203), WMI as administrator (5204), the scheduler as NETWORK SERVICE (5205) ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
$listener = @'
param([int]$Port, [string]$Out)
$listen = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $Port)
$listen.Start()
"listening on 0.0.0.0:$Port since $(Get-Date -Format 'HH:mm:ss.fff') as $(whoami), pid $pid, session $((Get-Process -Id $pid).SessionId), integrity $((whoami /groups | Select-String 'Mandatory Level') -replace '\s+', ' ')" | Set-Content $Out -Encoding ASCII
$c = $listen.AcceptTcpClient()
"connected: $($c.Client.RemoteEndPoint) at $(Get-Date -Format 'HH:mm:ss.fff')" | Add-Content $Out -Encoding ASCII
$buf = New-Object byte[] 65536
$s = $c.GetStream()
$total = 0
while (($n = $s.Read($buf, 0, $buf.Length)) -gt 0) { $total += $n }
"RESULT: received $total bytes" | Add-Content $Out -Encoding ASCII
$c.Close(); $listen.Stop()
'@
$listener | Set-Content C:\ProgramData\r2\task-listener.ps1 -Encoding ASCII
Remove-Item C:\ProgramData\r2\recv-*.out -ErrorAction SilentlyContinue
foreach ($t in 'r2recv-system', 'r2recv-ns') { Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue }
$act1 = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\task-listener.ps1 -Port 5201 -Out C:\ProgramData\r2\recv-system.out"
$pr1 = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName "r2recv-system" -Action $act1 -Principal $pr1 -Force | Out-Null
$act2 = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\task-listener.ps1 -Port 5205 -Out C:\ProgramData\r2\recv-networkservice.out"
$pr2 = New-ScheduledTaskPrincipal -UserId "NETWORK SERVICE" -LogonType ServiceAccount
try { Register-ScheduledTask -TaskName "r2recv-ns" -Action $act2 -Principal $pr2 -Force -ErrorAction Stop | Out-Null } catch { "the task of NETWORK SERVICE was not made: $($_.Exception.Message)" }
Start-ScheduledTask -TaskName "r2recv-system"
Start-ScheduledTask -TaskName "r2recv-ns" -ErrorAction SilentlyContinue
"--- a receiver of the administrator account that WMI starts (port 5204)"
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\task-listener.ps1 -Port 5204 -Out C:\ProgramData\r2\recv-wmi.out'; CurrentDirectory = 'C:\ProgramData\r2' }
"WMI made the process: return value $($r.ReturnValue), pid $($r.ProcessId)"
$p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\task-listener.ps1 -Port 5203 -Out C:\ProgramData\r2\recv-ssh.out" -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 4
"RESULT: listeners: $(@(Get-NetTCPConnection -State Listen -LocalPort 5201, 5203, 5204, 5205 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" }) -join ' | ')"
Get-ChildItem C:\ProgramData\r2\recv-*.out | ForEach-Object { "--- $($_.Name)"; Get-Content $_.FullName }
"(the task r2recv-system: $((Get-ScheduledTask -TaskName 'r2recv-system').State))"
