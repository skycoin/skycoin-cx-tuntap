[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== on the hub: a listener of the SSH session on 0.0.0.0:5900, on the way of the normal network card ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"RESULT: a listener on 5900 before: $(@(Get-NetTCPConnection -State Listen -LocalPort 5900 -ErrorAction SilentlyContinue).Count)"
Get-NetFirewallRule -DisplayName 'r2: TCP 5900 from the client' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'r2: TCP 5900 from the client' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5900 -RemoteAddress <client-public> | Out-Null
"RESULT: the rule is there: $(@(Get-NetFirewallRule -DisplayName 'r2: TCP 5900 from the client').Count)"
Remove-Item C:\ProgramData\r2\recv-5900-*.out -ErrorAction SilentlyContinue
$p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\task-listener.ps1 -Port 5900 -Out C:\ProgramData\r2\recv-5900-ssh.out" -WindowStyle Hidden -PassThru
Start-Sleep -Seconds 4
"RESULT: the listener of the SSH session (pid $($p.Id)) is there: $(@(Get-NetTCPConnection -State Listen -LocalPort 5900 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" }) -join ', ')"
Get-Content C:\ProgramData\r2\recv-5900-ssh.out -ErrorAction SilentlyContinue
