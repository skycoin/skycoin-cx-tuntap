[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== what listens on $env:COMPUTERNAME, and what the security group of the cloud lets in (22, 3389, 5900, ICMP, UDP 51820)"
Get-NetTCPConnection -State Listen | Sort-Object LocalPort | ForEach-Object { "  TCP $($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess) $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)" }
"RESULT: a listener on TCP 5900: $(@(Get-NetTCPConnection -State Listen -LocalPort 5900 -ErrorAction SilentlyContinue).Count)"
"RESULT: a listener on TCP 3389: $(@(Get-NetTCPConnection -State Listen -LocalPort 3389 -ErrorAction SilentlyContinue).Count); on TCP 22: $(@(Get-NetTCPConnection -State Listen -LocalPort 22 -ErrorAction SilentlyContinue).Count)"
Get-NetUDPEndpoint | Where-Object { $_.LocalPort -in 22, 3389, 5900, 51820 } | ForEach-Object { "  UDP $($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" }
