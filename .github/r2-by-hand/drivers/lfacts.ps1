# The facts of a machine of the laptop run of R2, before anything is installed.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== Windows"
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"Caption:       $($os.Caption)"
"Version:       $($os.Version), build $($os.BuildNumber), UBR $($cv.UBR)"
"DisplayVersion: $($cv.DisplayVersion)"
"Installed:     $($os.InstallDate)"
"Last boot:     $($os.LastBootUpTime)"
"Now:           $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
"PowerShell:    $($PSVersionTable.PSVersion)"
"=== The machine"
$cs = Get-CimInstance Win32_ComputerSystem
"Manufacturer:  $($cs.Manufacturer)"
"Model:         $($cs.Model)"
"Hypervisor:    present = $($cs.HypervisorPresent)"
"Memory:        $([math]::Round($cs.TotalPhysicalMemory / 1GB, 1)) GB, $([math]::Round($os.FreePhysicalMemory / 1MB, 1)) GB free"
Get-CimInstance Win32_Processor | ForEach-Object { "Processor:     $($_.Name.Trim()), $($_.NumberOfCores) cores, $($_.NumberOfLogicalProcessors) logical processors, $($_.MaxClockSpeed) MHz" }
Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" | ForEach-Object { "Disk C:        $([math]::Round($_.Size / 1GB, 1)) GB, $([math]::Round($_.FreeSpace / 1GB, 1)) GB free" }
$b = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue
if ($b) { "Battery:       status $($b.BatteryStatus), $($b.EstimatedChargeRemaining) percent" }
"=== The network"
Get-NetAdapter | Sort-Object ifIndex | ForEach-Object { "Adapter: $($_.Name) | $($_.InterfaceDescription) | $($_.Status) | $($_.LinkSpeed) | index $($_.ifIndex)" }
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | ForEach-Object { "IPv4:          $($_.IPAddress)/$($_.PrefixLength) on $($_.InterfaceAlias)" }
Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { "Gateway:       $($_.NextHop) on $($_.InterfaceAlias), metric $($_.RouteMetric)" }
Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses } | ForEach-Object { "DNS:           $($_.ServerAddresses -join ', ') on $($_.InterfaceAlias)" }
Get-NetConnectionProfile | ForEach-Object { "Profile:       $($_.InterfaceAlias): $($_.NetworkCategory), $($_.Name)" }
"=== Windows Firewall"
Get-NetFirewallProfile | ForEach-Object { "Profile $($_.Name): enabled=$($_.Enabled), inbound $($_.DefaultInboundAction), outbound $($_.DefaultOutboundAction)" }
"Rules named tuntap: $(@(Get-NetFirewallRule -DisplayName 'tuntap' -ErrorAction SilentlyContinue).Count)"
"=== Defender"
"Service WinDefend: $((Get-Service WinDefend -ErrorAction SilentlyContinue).Status)"
"=== VirtualBox on this machine"
$vbm = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
if (Test-Path $vbm) {
    "VBoxManage: $(& $vbm --version)"
    & $vbm list vms | ForEach-Object { "vm: $($_.Trim())" }
    & $vbm list vms | ForEach-Object {
        $n = ($_ -replace '^"(.*)".*$', '$1')
        & $vbm showvminfo $n --machinable 2>$null | Select-String '^(name|ostype|memory|cpus|firmware|VMState|nic[1-8]|nictype[1-8]|bridgeadapter[1-8]|hostonlyadapter[1-8]|natnet[1-8]|nat-network[1-8]|cableconnected[1-8]|Forwarding[0-9]+)=' | ForEach-Object { "  $($_.Line)" }
    }
}
"=== What is installed of tuntap"
"Service tuntap: $(@(Get-Service tuntap -ErrorAction SilentlyContinue).Count), folder: $(Test-Path 'C:\Program Files\tuntap'), state folder: $(Test-Path (Join-Path $env:ProgramData 'tuntap'))"
"Wintun drivers in the store: $(@(pnputil.exe /enum-drivers | Select-String 'wintun.inf').Count)"
"=== Who is here"
"$(whoami)"
"Is administrator: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
