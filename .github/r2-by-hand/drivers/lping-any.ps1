# A rule of a moment: Windows Firewall answers echo requests from anywhere, on every kind of network.
# It is for the check of the path between the laptop and its VirtualBox machine, outside the tunnel. It goes again at the end.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$name = "r2: ping from anywhere"
if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -Profile Any | Out-Null
}
$r = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
"=== the rule for ping, of a moment ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"RESULT: the rule is there: $($r.Enabled), $($r.Direction), $($r.Action), profile $($r.Profile)"
