[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the rules for the public address go away ($env:COMPUTERNAME)"
Get-NetFirewallRule -DisplayName 'r2: * on the network card' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
"RESULT: rules of a moment left: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName }) -join ' | ')"
