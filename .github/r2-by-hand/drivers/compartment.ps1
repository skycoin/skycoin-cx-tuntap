[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the network compartments on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
"--- netsh"
cmd /c "netsh int ipv4 show compartments 2>&1"
"--- Get-NetCompartment"
Get-NetCompartment | ForEach-Object { "  compartment $($_.CompartmentId), description '$($_.CompartmentDescription)', guid $($_.CompartmentGuid)" }
"--- the addresses with their compartment, as the cmdlet sees them"
Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { "  $($_.IPAddress) on $($_.InterfaceAlias), compartment $($_.CompartmentId), state $($_.AddressState), prefix origin $($_.PrefixOrigin)" }
"--- what a program of this session sees of the network (the view of the compartment of this process)"
[System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { "  $($_.Name) | $($_.Description) | $($_.NetworkInterfaceType) | $($_.OperationalStatus)"; $_.GetIPProperties().UnicastAddresses | ForEach-Object { "      $($_.Address)" } }
"--- this process"
"  pid $pid, session $((Get-Process -Id $pid).SessionId), user $([Security.Principal.WindowsIdentity]::GetCurrent().Name), integrity $((whoami /groups | Select-String 'Mandatory Level') -replace '\s+', ' ')"
"  parent chain"
$p = Get-CimInstance Win32_Process -Filter "ProcessId=$pid"
for ($i = 0; $i -lt 5 -and $p; $i++) { "      $($_)"; "      $($p.Name) ($($p.ProcessId)) started by $($p.ParentProcessId): $($p.CommandLine)"; $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ParentProcessId)" -ErrorAction SilentlyContinue }
