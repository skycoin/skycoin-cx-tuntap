[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== rules of a moment on the network card of $env:COMPUTERNAME, for the path outside the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
Get-NetFirewallRule -DisplayName 'r2: * on the network card' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'r2: TCP 5900 from the client on the network card' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5900 -RemoteAddress <client-public> | Out-Null
New-NetFirewallRule -DisplayName 'r2: echo from the client on the network card' -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -RemoteAddress <client-public> | Out-Null
Get-NetFirewallRule -DisplayName 'r2: * on the network card' | ForEach-Object { $p = $_ | Get-NetFirewallPortFilter; "RESULT: $($_.DisplayName): $($_.Action), $($p.Protocol) $($p.LocalPort -join ',')$($p.IcmpType -join ',')" }
