[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== on the hub: the notification of the firewall ('ask me when a new program listens') goes off for a moment ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"before: $((Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { "$($_.Name)=$($_.NotifyOnListen)" }) -join ', ')"
Set-NetFirewallProfile -Profile Domain, Private, Public -NotifyOnListen False
"now: $((Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { "$($_.Name)=$($_.NotifyOnListen)" }) -join ', ')"
