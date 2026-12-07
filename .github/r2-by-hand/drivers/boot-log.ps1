[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
# The times of the log of tuntap-server are UTC, without a zone, in a form that sorts as text.
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
"=== the log of tuntap-server since the boot of $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'); the times are UTC)"
"RESULT: the machine booted at $($boot.ToString('yyyy-MM-dd HH:mm:ss')) UTC"
$since = @(Get-Content "$env:ProgramData\tuntap\tuntap.log" | Where-Object { $_.Length -ge 19 -and $_.Substring(0, 19) -ge $boot.AddSeconds(-5).ToString('yyyy/MM/dd HH:mm:ss') })
$since | Select-Object -First 30
"RESULT: the lines of the log since the boot: $($since.Count)"
"--- the service"
Get-CimInstance Win32_Service -Filter "Name='tuntap'" | ForEach-Object { "service: $($_.State), start=$($_.StartMode), delayed=$($_.DelayedAutoStart), account=$($_.StartName)" }
"--- the rule of the program in Windows Firewall"
Get-NetFirewallRule -DisplayName 'tuntap' -ErrorAction SilentlyContinue | ForEach-Object { $p = $_ | Get-NetFirewallPortFilter; "rule 'tuntap': $($_.Enabled), $($_.Direction), $($_.Action), $($p.Protocol) $($p.LocalPort -join ','), profile $($_.Profile)" }
"--- the adapter and its address"
Get-NetAdapter -Name tuntap -ErrorAction SilentlyContinue | ForEach-Object { "adapter: $($_.Status), index $($_.ifIndex)" }
Get-NetIPAddress -InterfaceAlias tuntap -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "address: $($_.IPAddress) ($($_.AddressState))" }
Get-NetConnectionProfile -InterfaceAlias tuntap -ErrorAction SilentlyContinue | ForEach-Object { "profile of the tunnel adapter: $($_.NetworkCategory)" }
