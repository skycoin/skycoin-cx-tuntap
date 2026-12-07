[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== iperf3 listens on 192.168.1.138:5201, the address of the laptop on its network, outside the tunnel; WMI starts it ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
Get-Process iperf3 -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force }
Remove-Item C:\ProgramData\r2\iperf-server.out -ErrorAction SilentlyContinue
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'cmd.exe /c C:\ProgramData\r2\iperf3\iperf3.exe -s -B 192.168.1.138 -p 5201 --forceflush > C:\ProgramData\r2\iperf-server.out 2>&1'; CurrentDirectory = 'C:\ProgramData\r2\iperf3' }
"RESULT: WMI made the server: return value $($r.ReturnValue), pid $($r.ProcessId)"
Start-Sleep -Seconds 3
Get-Process iperf3 -ErrorAction SilentlyContinue | ForEach-Object { "RESULT: iperf3 is process $($_.Id), started by $((Get-CimInstance Win32_Process -Filter "ProcessId=$($_.Id)").ParentProcessId)" }
Get-NetTCPConnection -LocalPort 5201 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "RESULT: it listens (TCP) on $($_.LocalAddress):$($_.LocalPort)" }
Get-NetUDPEndpoint -LocalPort 5201 -ErrorAction SilentlyContinue | ForEach-Object { "RESULT: it listens (UDP) on $($_.LocalAddress):$($_.LocalPort)" }
