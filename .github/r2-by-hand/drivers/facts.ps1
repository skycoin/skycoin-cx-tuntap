[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Say($what) { ""; "=== $what" }
$ErrorActionPreference = "Continue"

Say "Windows"
$os = Get-CimInstance Win32_OperatingSystem
"Caption:       $($os.Caption)"
"Version:       $($os.Version), build $($os.BuildNumber), UBR $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
"DisplayVersion: $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').DisplayVersion)"
"Edition:       $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID)"
"Installed:     $($os.InstallDate)"
"Last boot:     $($os.LastBootUpTime)"
"Now:           $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), zone $((Get-TimeZone).Id)"
"Culture:       $((Get-Culture).Name), UI $((Get-UICulture).Name)"
"Language of the system: $((Get-WinSystemLocale).Name)"
"PowerShell:    $($PSVersionTable.PSVersion)"

Say "The machine"
$cs = Get-CimInstance Win32_ComputerSystem
"Manufacturer:  $($cs.Manufacturer)"
"Model:         $($cs.Model)"
"Hypervisor:    present = $($cs.HypervisorPresent)"
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
"Processor:     $($cpu.Name.Trim()), $($cpu.NumberOfCores) cores, $($cpu.NumberOfLogicalProcessors) threads, $($cpu.MaxClockSpeed) MHz"
"Memory:        $([math]::Round($cs.TotalPhysicalMemory / 1GB, 1)) GB, $([math]::Round($os.FreePhysicalMemory / 1MB, 1)) GB free"
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object { "Disk $($_.DeviceID)        $([math]::Round($_.Size / 1GB, 1)) GB, $([math]::Round($_.FreeSpace / 1GB, 1)) GB free" }
"Bios:          $((Get-CimInstance Win32_BIOS).SMBIOSBIOSVersion), $((Get-CimInstance Win32_BIOS).ReleaseDate)"

Say "The network"
Get-NetAdapter | Sort-Object ifIndex | ForEach-Object { "Adapter:       $($_.Name) | $($_.InterfaceDescription) | $($_.Status) | $($_.LinkSpeed) | index $($_.ifIndex) | MAC $($_.MacAddress)" }
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | ForEach-Object { "IPv4:          $($_.IPAddress)/$($_.PrefixLength) on $($_.InterfaceAlias)" }
Get-NetIPAddress -AddressFamily IPv6 | Where-Object { $_.IPAddress -notlike 'fe80*' } | ForEach-Object { "IPv6:          $($_.IPAddress)/$($_.PrefixLength) on $($_.InterfaceAlias)" }
Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { "Gateway:       $($_.NextHop) on $($_.InterfaceAlias), metric $($_.RouteMetric)" }
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { "DNS:           $($_.ServerAddresses -join ', ') on $($_.InterfaceAlias)" }
Get-NetConnectionProfile | ForEach-Object { "Profile:       $($_.InterfaceAlias): $($_.NetworkCategory), $($_.Name)" }

Say "Windows Firewall"
Get-NetFirewallProfile | ForEach-Object { "Profile $($_.Name): enabled=$($_.Enabled), inbound $($_.DefaultInboundAction), outbound $($_.DefaultOutboundAction)" }
"Rules named tuntap: $(@(Get-NetFirewallRule -DisplayName 'tuntap*' -ErrorAction SilentlyContinue).Count)"
"Rules for sshd:"
Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*ssh*' } | ForEach-Object { "  $($_.DisplayName) | $($_.Enabled) | $($_.Direction) | $($_.Action) | $($_.Profile)" }

Say "Accounts and rights"
whoami /user | Out-String
Get-LocalUser | ForEach-Object { "User $($_.Name): enabled=$($_.Enabled), last logon $($_.LastLogon)" }
try { "In Administrators: $((Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | ForEach-Object { $_.Name }) -join ', ')" } catch { "In Administrators: not learned: $($_.Exception.Message)" }
$pol = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
"EnableLUA=$($pol.EnableLUA), ConsentPromptBehaviorAdmin=$($pol.ConsentPromptBehaviorAdmin), FilterAdministratorToken=$($pol.FilterAdministratorToken)"
"LocalAccountTokenFilterPolicy=$($pol.LocalAccountTokenFilterPolicy)"
try { $d = Get-MpComputerStatus -ErrorAction Stop; "Defender: service=$($d.AMServiceEnabled), antivirus=$($d.AntivirusEnabled), real time=$($d.RealTimeProtectionEnabled)" } catch { "Defender: its command failed: $($_.Exception.Message)" }

Say "OpenSSH"
$v = (& 'C:\Program Files\OpenSSH\ssh.exe' -V 2>&1) -join ' '
"OpenSSH: $v"
"Clock:         $(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss.fff') UTC by the clock of the machine"
(Get-CimInstance Win32_Service -Filter "Name='sshd'") | ForEach-Object { "sshd: $($_.State), start=$($_.StartMode), path=$($_.PathName), account=$($_.StartName)" }
"Files in C:\Windows\System32\OpenSSH: $((Get-ChildItem "$env:SystemRoot\System32\OpenSSH" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) -join ', ')"
"libcrypto.dll on the path of the machine: $((where.exe libcrypto.dll 2>$null) -join ' | ')"
"libcrypto.dll in System32: $(Test-Path "$env:SystemRoot\System32\libcrypto.dll")"
"Machine PATH: $([Environment]::GetEnvironmentVariable('Path', 'Machine'))"

Say "The Internet from the machine"
foreach ($url in 'https://github.com', 'https://iperf.fr', 'https://go.dev', 'https://api.ipify.org') {
    try {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-WebRequest -UseBasicParsing -Method Get -Uri $url -TimeoutSec 15 -ErrorAction Stop
        "$url : $($r.StatusCode) after $([int]$watch.Elapsed.TotalMilliseconds) ms"
    } catch { "$url : failed after $([int]$watch.Elapsed.TotalMilliseconds) ms: $($_.Exception.Message)" }
}
try { "Public address of the machine: $((Invoke-WebRequest -UseBasicParsing -Uri 'https://api.ipify.org' -TimeoutSec 15).Content)" } catch { "Public address: not learned: $($_.Exception.Message)" }

Say "What is installed of tuntap"
"Service tuntap: $(@(Get-Service tuntap -ErrorAction SilentlyContinue).Count), folder: $(Test-Path 'C:\Program Files\tuntap'), state folder: $(Test-Path "$env:ProgramData\tuntap")"
"Adapters: $((Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -like '*Wintun*' } | Measure-Object).Count) of Wintun"
"Snapshot or not cannot be seen from in here."
