# 00-survey.ps1: what is on the machine before anything is done. Reads only.
$ErrorActionPreference = 'Continue'
"=== the machine"
"$env:COMPUTERNAME  $([Environment]::OSVersion.VersionString)  admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
"time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz')"
"=== the service"
$s = Get-Service tuntap -ErrorAction SilentlyContinue
if ($s) { "tuntap: $($s.Status)  $($s.StartType)"; (Get-CimInstance Win32_Service -Filter "Name='tuntap'").PathName } else { "no service named tuntap" }
"=== the program folder"
if (Test-Path 'C:\Program Files\tuntap') { Get-ChildItem 'C:\Program Files\tuntap' | ForEach-Object { "  {0,-22} {1,10}  {2:yyyy-MM-dd HH:mm}  sha256 {3}" -f $_.Name, $_.Length, $_.LastWriteTime, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,12) } } else { "no folder C:\Program Files\tuntap" }
"=== the state folder (the private key is not read)"
if (Test-Path 'C:\ProgramData\tuntap') { Get-ChildItem 'C:\ProgramData\tuntap' | ForEach-Object { "  {0,-22} {1,10}  {2:yyyy-MM-dd HH:mm}" -f $_.Name, $_.Length, $_.LastWriteTime } } else { "no folder C:\ProgramData\tuntap" }
$config = 'C:\ProgramData\tuntap\config.json'
if (Test-Path $config) { "--- config.json"; Get-Content $config }
"=== firewall rules of tuntap"
$r = @(Get-NetFirewallRule -DisplayName 'tuntap*' -ErrorAction SilentlyContinue)
if ($r.Count -eq 0) { "none" }
foreach ($x in $r) {
  $i = $x | Get-NetFirewallInterfaceFilter
  $p = $x | Get-NetFirewallPortFilter
  "  {0,-14} {1,-8} {2,-8} {3,-6} {4,-14} {5,-6} {6,-12} alias [{7}] interfaces [{8}] types [{9}]" -f $x.DisplayName, $x.Enabled, $x.Direction, $x.Action, $x.Profile, $p.Protocol, $p.LocalPort, ($i.InterfaceAlias -join ', '), ($i.Interfaces -join ', '), ($i.InterfaceType -join ', ')
}
"=== the interfaces of the first rule, every property"
if ($r.Count -gt 0) { $r[0] | Get-NetFirewallInterfaceFilter | Format-List * | Out-String }
"=== profiles of the firewall"
Get-NetFirewallProfile | ForEach-Object { "  {0,-8} on {1,-6} inbound {2,-12} outbound {3}" -f $_.Name, $_.Enabled, $_.DefaultInboundAction, $_.DefaultOutboundAction }
"=== adapters"
Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'Wintun|Tuntap' -or $_.Name -eq 'tuntap' } | ForEach-Object { "  {0,-10} {1,-30} {2}" -f $_.Name, $_.InterfaceDescription, $_.Status }
"  (every adapter that is up:)"; Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { "  {0,-22} {1,-45} {2}" -f $_.Name, $_.InterfaceDescription, $_.Status }
"=== a route of the tunnel"
$rt = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '10.10.0.*' })
if ($rt.Count -eq 0) { "none" } else { $rt | ForEach-Object { "  {0} via {1} if {2}" -f $_.DestinationPrefix, $_.NextHop, $_.InterfaceAlias } }
"=== what earlier runs left"
foreach ($d in 'C:\ProgramData\r2','C:\ProgramData\r3','C:\ProgramData\tm','C:\ProgramData\tuntap\r3') { if (Test-Path $d) { "  $d : $((Get-ChildItem $d -Recurse -File | Measure-Object).Count) files" } }
"=== tools on the machine"
foreach ($t in 'go','iperf3','ssh') { $c = Get-Command $t -ErrorAction SilentlyContinue; if ($c) { "  $t : $($c.Source)" } else { "  $t : none" } }
"=== addresses"
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254*' } | ForEach-Object { "  {0,-22} {1}" -f $_.InterfaceAlias, $_.IPAddress }
"=== the end"
