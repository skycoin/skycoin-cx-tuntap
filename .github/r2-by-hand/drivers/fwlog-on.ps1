[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the log of Windows Firewall is turned on, for the packets it blocks ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
Get-NetFirewallProfile | ForEach-Object { "before: $($_.Name): LogBlocked=$($_.LogBlocked) LogDropped=$($_.LogDropped) LogAllowed=$($_.LogAllowed) max=$($_.LogMaxSizeKilobytes) KB" }
foreach ($p in 'Domain', 'Private', 'Public') {
    try { Set-NetFirewallProfile -Profile $p -LogBlocked True -LogMaxSizeKilobytes 8192 -ErrorAction Stop } catch { "Set-NetFirewallProfile LogBlocked failed on ${p}: $($_.Exception.Message)"; Set-NetFirewallProfile -Profile $p -LogDropped $true -LogMaxSizeKilobytes 8192 }
}
Get-NetFirewallProfile | ForEach-Object { "now: $($_.Name): LogBlocked=$($_.LogBlocked) LogDropped=$($_.LogDropped) file=$($_.LogFileName)" }
$path = [Environment]::ExpandEnvironmentVariables((Get-NetFirewallProfile -Profile Public).LogFileName)
"RESULT: the file is $path; it is there before: $(Test-Path $path); UTC now is $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'))"
"profile of the tunnel adapter: $((Get-NetConnectionProfile -InterfaceAlias tuntap -ErrorAction SilentlyContinue).NetworkCategory)"
"the rules that are on for inbound echo requests (ICMP): $(@(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*Echo Request*' } | ForEach-Object { $_.DisplayName }) -join ' | ')"
Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*Echo Request*' } | ForEach-Object { "  $($_.DisplayName): profile $($_.Profile), action $($_.Action)" }
