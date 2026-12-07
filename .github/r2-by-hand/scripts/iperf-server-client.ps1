[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$iperf = "C:\ProgramData\r2\iperf3\iperf3.exe"
$old = "C:\ProgramData\r2\iperf-server.pid"
if (Test-Path $old) { $id = Get-Content $old; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Remove-Item $old }
"=== iperf3 listens on 10.10.0.2:5201, the address of this machine in the tunnel ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
$p = Start-Process $iperf -ArgumentList "-s -B 10.10.0.2 -p 5201" -RedirectStandardOutput "C:\ProgramData\r2\iperf-server.out" -RedirectStandardError "C:\ProgramData\r2\iperf-server.err" -PassThru -WindowStyle Hidden
$p.Id | Set-Content $old
Start-Sleep -Seconds 2
"RESULT: iperf3 server is process $($p.Id), running: $(-not $p.HasExited)"
Get-NetTCPConnection -LocalPort 5201 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "RESULT: it listens on $($_.LocalAddress):$($_.LocalPort)" }
