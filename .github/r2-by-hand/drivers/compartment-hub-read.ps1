[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== what the two probes say ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
foreach ($f in 'comp-ssh.txt', 'comp-wmi.txt') { "--- $f"; Get-Content "C:\ProgramData\r2\$f" -ErrorAction SilentlyContinue }
"RESULT: listeners left: $(@(Get-NetTCPConnection -State Listen -LocalPort 5296, 5298 -ErrorAction SilentlyContinue).Count)"
