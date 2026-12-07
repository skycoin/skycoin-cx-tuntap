[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== a receiver of files listens on 10.10.0.2:5201 for the next connection ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
$old = "C:\ProgramData\r2\xfer-receiver.pid"
if (Test-Path $old) { $id = Get-Content $old; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Remove-Item $old }
Remove-Item "C:\ProgramData\r2\received.bin", "C:\ProgramData\r2\xfer-receiver.out", "C:\ProgramData\r2\xfer-receiver.err" -ErrorAction SilentlyContinue
$p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\xfer.ps1 -Listen -Address 10.10.0.2 -File C:\ProgramData\r2\received.bin" -RedirectStandardOutput "C:\ProgramData\r2\xfer-receiver.out" -RedirectStandardError "C:\ProgramData\r2\xfer-receiver.err" -PassThru -WindowStyle Hidden
$p.Id | Set-Content $old
Start-Sleep -Seconds 2
"RESULT: the receiver is process $($p.Id); it listens: $(@(Get-NetTCPConnection -LocalPort 5201 -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -eq '10.10.0.2' }).Count)"
