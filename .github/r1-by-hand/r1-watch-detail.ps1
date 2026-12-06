# r1-watch-detail.ps1 : runs from r1-watch.ps1 after the reboot. Every ten
# seconds it writes down what Windows itself has of the adapter: the
# device, what the cmdlet for adapters lists, the addresses and the routes,
# and the entry in the list of network interfaces. These looks take a
# second or more each, so they are apart from the fast poll of r1-watch.ps1.
# A look that fails is said, and is not taken for "nothing is there".
# Windows PowerShell 5.1, as SYSTEM.
#
#   r1-watch-detail.ps1 -Out <file> -Parent <process id of r1-watch.ps1>
# It ends when its parent is gone.
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [Parameter(Mandatory = $true)][int]$Parent
)
$ErrorActionPreference = 'Continue'
$writer = [IO.StreamWriter]::new($Out, $true, [Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true
function Say([string]$Text) { $script:writer.WriteLine(('{0} (UTC)  {1}' -f [DateTime]::UtcNow.ToString('o'), $Text)) }
function Look([string]$What, [scriptblock]$Body) {
    try {
        $lines = @(& $Body)
        if ($lines.Count -eq 0) { Say ('{0}: nothing' -f $What); return }
        foreach ($line in $lines) { Say ('{0}: {1}' -f $What, $line) }
    }
    catch {
        Say ('{0}: the look failed: {1}' -f $What, $_.Exception.Message)
    }
}
Say ('what Windows has of the adapter, every ten seconds; parent {0}' -f $Parent)
while ($true) {
    if (-not (Get-Process -Id $Parent -ErrorAction SilentlyContinue)) {
        Say 'the parent is gone; this ends'
        break
    }
    Look 'device' {
        Get-PnpDevice -ErrorAction Stop |
            Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' -or $_.FriendlyName -like '*Tuntap*' } |
            ForEach-Object { '{0}  present={1}  {2}  {3}' -f $_.Status, $_.Present, $_.FriendlyName, $_.InstanceId }
    }
    Look 'Get-NetAdapter' {
        Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' -or $_.InterfaceDescription -like '*Wintun*' } |
            ForEach-Object { '{0}  {1}  {2}  ifIndex {3}' -f $_.Name, $_.InterfaceDescription, $_.Status, $_.ifIndex }
    }
    Look 'address' {
        Get-NetIPAddress -ErrorAction Stop |
            Where-Object { $_.InterfaceAlias -like 'tuntap*' } |
            ForEach-Object { '{0}  {1}/{2}  {3}' -f $_.InterfaceAlias, $_.IPAddress, $_.PrefixLength, $_.AddressState }
    }
    Look 'route' {
        Get-NetRoute -ErrorAction Stop |
            Where-Object { $_.InterfaceAlias -like 'tuntap*' } |
            ForEach-Object { '{0}  {1}  next {2}  metric {3}' -f $_.InterfaceAlias, $_.DestinationPrefix, $_.NextHop, $_.RouteMetric }
    }
    Look 'driver' {
        pnputil.exe /enum-drivers |
            Select-String -Pattern 'wintun' -Context 1, 4 |
            ForEach-Object { $_.ToString() }
    }
    Start-Sleep -Seconds 10
}
Say 'end'
$writer.Dispose()
