[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the facts of Windows Firewall on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
"--- the profiles that are in force (ActiveStore)"
Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { "  $($_.Name): Enabled=$($_.Enabled) DefaultInbound=$($_.DefaultInboundAction) DefaultOutbound=$($_.DefaultOutboundAction) AllowInboundRules=$($_.AllowInboundRules) AllowLocalFirewallRules=$($_.AllowLocalFirewallRules) NotifyOnListen=$($_.NotifyOnListen) DisableStealthMode... $($_.DisableStealthModeForIPsec)" }
"--- the profiles in the local store"
Get-NetFirewallProfile | ForEach-Object { "  $($_.Name): Enabled=$($_.Enabled) DefaultInbound=$($_.DefaultInboundAction) AllowInboundRules=$($_.AllowInboundRules)" }
"--- the networks and their category"
Get-NetConnectionProfile | ForEach-Object { "  $($_.InterfaceAlias) | $($_.NetworkCategory) | $($_.Name) | index $($_.InterfaceIndex)" }
"--- the rules that are on and block inbound"
$blocks = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue)
"RESULT: $($blocks.Count) rules block inbound and are on"
$blocks | ForEach-Object { "  $($_.DisplayName) | group $($_.Group) | profile $($_.Profile) | policy $($_.PolicyStoreSourceType) | from $($_.PolicyStoreSource)" }
"--- the rules that are on and allow inbound, by their group"
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Group-Object Group | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object { "  $($_.Count) x '$($_.Name)'" }
"--- the services and drivers that could filter"
Get-Service | Where-Object { $_.Name -match 'BFE|mpssvc|SharedAccess|MpsSvc|WinDefend|wdfilter|EKS|kaspersky|avp|Symantec|McAfee|eset|Sophos|Trend|Bitdefender|CrowdStrike|CSFalcon|Qualys|Tenable|Rapid7|nltest|Cylance|SentinelOne' } | ForEach-Object { "  service $($_.Name): $($_.Status) $($_.DisplayName)" }
Get-CimInstance Win32_SystemDriver | Where-Object { $_.State -eq "Running" -and $_.Name -match 'wfp|fwpm|mps|ndis|callout|lwf|wdfilter|WdNis|kl|av|sym|efs|SRTSP|Sophos|CSFalcon|cbk|kav' } | ForEach-Object { "  driver $($_.Name): $($_.State) $($_.PathName)" }
"--- filter drivers that are loaded (fltmc)"
cmd /c "fltmc 2>&1"
"--- the interface of the tunnel"
Get-NetAdapter -Name tuntap | ForEach-Object { "  adapter index $($_.ifIndex), interface description $($_.InterfaceDescription), status $($_.Status), virtual $($_.Virtual)" }
Get-NetIPInterface -InterfaceAlias tuntap -ErrorAction SilentlyContinue | ForEach-Object { "  IP interface: $($_.AddressFamily) forwarding $($_.Forwarding) weakhostsend $($_.WeakHostSend) weakhostreceive $($_.WeakHostReceive) baseline $($_.BaseLayer)" }
