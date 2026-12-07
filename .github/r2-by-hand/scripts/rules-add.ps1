# Two rules of a moment for the tests of R2: what Windows Firewall lets in on
# the tunnel adapter. By default it lets no ping and no TCP in there (R2-02).
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
Say "rules of a moment on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
New-NetFirewallRule -DisplayName "r2: ping on the tunnel" -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -InterfaceAlias tuntap | Out-Null
New-NetFirewallRule -DisplayName "r2: TCP 5201 on the tunnel" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5201 -InterfaceAlias tuntap | Out-Null
New-NetFirewallRule -DisplayName "r2: UDP 5201 on the tunnel" -Direction Inbound -Action Allow -Protocol UDP -LocalPort 5201 -InterfaceAlias tuntap | Out-Null
Get-NetFirewallRule -DisplayName "r2: *" | ForEach-Object {
    $p = $_ | Get-NetFirewallPortFilter
    "RESULT: $($_.DisplayName): $($_.Enabled), $($_.Direction), $($_.Action), $($p.Protocol) $($p.LocalPort -join ',') $($p.IcmpType -join ','), profile $($_.Profile)"
    $_ | Get-NetFirewallInterfaceFilter | ForEach-Object { "  on interface: $($_.InterfaceAlias)" }
}
