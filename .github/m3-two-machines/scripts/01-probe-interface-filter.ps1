# 01-probe-interface-filter.ps1: what the cmdlets say of a rule that they made for one adapter.
# A rule named tm-probe is made, shown with every property of its interface filter, and taken away.
$ErrorActionPreference = 'Stop'
$up = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
"the adapter that is up: [$($up.Name)]  [$($up.InterfaceDescription)]"
Remove-NetFirewallRule -DisplayName 'tm-probe' -ErrorAction SilentlyContinue
try {
    New-NetFirewallRule -DisplayName 'tm-probe' -Direction Inbound -Action Allow -InterfaceAlias $up.Name | Out-Null
    $rule = Get-NetFirewallRule -DisplayName 'tm-probe'
    "netsh says of the rule the cmdlets made:"
    netsh advfirewall firewall show rule name="tm-probe" | Out-String
    $f = $rule | Get-NetFirewallInterfaceFilter
    "the type of the object: $($f.GetType().FullName)"
    "every property of its interface filter:"
    $f | Format-List * | Out-String
    "RESULT PROBE: InterfaceAlias [$($f.InterfaceAlias -join ', ')]; Interfaces [$($f.Interfaces -join ', ')]; InterfaceType [$($f.InterfaceType -join ', ')]"
    "--- a rule made with netsh, for the same adapter"
    netsh advfirewall firewall add rule name="tm-probe-netsh" dir=in action=allow interface=$($up.Name) | Out-Host
    $g = Get-NetFirewallRule -DisplayName 'tm-probe-netsh' | Get-NetFirewallInterfaceFilter
    "RESULT PROBE (netsh): InterfaceAlias [$($g.InterfaceAlias -join ', ')]; Interfaces [$($g.Interfaces -join ', ')]"
    netsh advfirewall firewall show rule name="tm-probe-netsh" | Out-String
} finally {
    Remove-NetFirewallRule -DisplayName 'tm-probe' -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName 'tm-probe-netsh' -ErrorAction SilentlyContinue
    "left: $(@(Get-NetFirewallRule -DisplayName 'tm-probe*' -ErrorAction SilentlyContinue).Count) rules named tm-probe"
}
