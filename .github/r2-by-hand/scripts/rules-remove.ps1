[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the rules of a moment go away ($env:COMPUTERNAME)"
Get-NetFirewallRule -DisplayName "r2: *" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
"RESULT: rules of a moment left: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
