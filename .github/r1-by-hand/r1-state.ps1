# r1-state.ps1 : everything that says what the machine has of tuntap, at
# the moment it runs. Read-only. For the record of R1: the state after a
# step, before and after the reboot.
#   r1-state.ps1 -Title <text> [-WithLog]
param(
    [string]$Title = 'the state of tuntap on this machine',
    # With the whole log of the server.
    [switch]$WithLog
)
$ErrorActionPreference = 'Continue'
$Program = 'C:\Program Files\tuntap'
$Cli = Join-Path $Program 'tuntap-cli.exe'
$State = 'C:\ProgramData\tuntap'
function Block([string]$Name, [scriptblock]$Body) {
    ''
    "--- $Name"
    try { & $Body 2>&1 | ForEach-Object { "{0}" -f $_ } } catch { "   it could not be read: $($_.Exception.Message)" }
}
"=== $Title"
"time:      $([DateTime]::UtcNow.ToString('o')) (UTC); up $([Math]::Round([Environment]::TickCount / 1000.0)) seconds"
"last boot: $((Get-CimInstance Win32_OperatingSystem).LastBootUpTime)"

Block 'the service' {
    $s = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($s) { $s | Format-List Name, DisplayName, Status, StartType | Out-String } else { 'no service named tuntap' }
    Get-CimInstance Win32_Service -Filter "Name='tuntap'" | Format-List Name, State, ProcessId, StartMode, ExitCode, PathName, StartName, DelayedAutoStart | Out-String
    & sc.exe qc tuntap
    & sc.exe qfailure tuntap
    & sc.exe sdshow tuntap
}
Block 'the process of the server' {
    $p = @(Get-Process -Name 'tuntap-server' -ErrorAction SilentlyContinue)
    "count: $($p.Count)"
    $p | Format-List Id, StartTime, Path | Out-String
}
Block 'the adapter' {
    Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' -or $_.InterfaceDescription -like '*Wintun*' } |
        Format-Table Name, InterfaceDescription, Status, ifIndex, MacAddress -AutoSize | Out-String
    'the list of network interfaces:'
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' } |
        ForEach-Object {
            '  {0}  {1}  {2}  addresses: {3}' -f $_.Name, $_.Description, $_.OperationalStatus, (@($_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() }) -join ', ')
        }
    'the device:'
    Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' -or $_.FriendlyName -like '*Tuntap*' } |
        Format-Table Status, Present, Class, FriendlyName, InstanceId -AutoSize | Out-String -Width 200
    'the addresses:'
    Get-NetIPAddress | Where-Object { $_.InterfaceAlias -like 'tuntap*' } | Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressState, PrefixOrigin -AutoSize | Out-String
    'the routes:'
    Get-NetRoute | Where-Object { $_.InterfaceAlias -like 'tuntap*' } | Format-Table InterfaceAlias, DestinationPrefix, NextHop, RouteMetric -AutoSize | Out-String
    'the driver in the store:'
    & pnputil.exe /enum-drivers | Select-String -Pattern 'wintun' -Context 1, 4 | ForEach-Object { "$_" }
}
Block 'the state folder' {
    Get-ChildItem -LiteralPath $State -Force | ForEach-Object { '{0,-24} {1,8} bytes   written {2}' -f $_.Name, $_.Length, $_.LastWriteTime }
    'config.json:'
    Get-Content -LiteralPath (Join-Path $State 'config.json')
    'who may read it:'
    & icacls.exe $State
}
Block 'the program folder' {
    Get-ChildItem -LiteralPath $Program -File | Sort-Object Name | ForEach-Object { '{0,-18} {1,10} bytes   SHA-256 {2}' -f $_.Name, $_.Length, (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    'who may change it:'
    & icacls.exe $Program
}
Block 'the CLI' {
    & $Cli status
    "exit code of the CLI: $LASTEXITCODE"
}
Block 'the events of tuntap in the application log' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'tuntap' } -MaxEvents 10 -ErrorAction Stop |
        ForEach-Object { '{0}  {1}' -f $_.TimeCreated, ($_.Message -replace '\s+', ' ') }
}
if ($WithLog) {
    Block 'the log of the server' {
        Get-ChildItem -LiteralPath $State -Filter 'tuntap.log*' | Sort-Object Name | ForEach-Object {
            '--- ' + $_.Name
            Get-Content -LiteralPath $_.FullName
        }
    }
}
"=== end"
