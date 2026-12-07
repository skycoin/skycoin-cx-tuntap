[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the notification of the firewall goes back on ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
Set-NetFirewallProfile -Profile Domain, Private, Public -NotifyOnListen True
"now: $((Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { "$($_.Name)=$($_.NotifyOnListen)" }) -join ', ')"
