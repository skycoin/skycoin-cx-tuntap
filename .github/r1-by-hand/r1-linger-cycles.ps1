# r1-linger-cycles.ps1 : catches, if it comes again, an entry of tuntap
# that stays in the list of network interfaces after the service was
# stopped by the book (seen once today, step startup-failure: 30 seconds
# after the stop; 86 seconds later nothing was listed; not seen at a
# second stop). The service is stopped and started again, cycle after
# cycle, and every stop is looked at from four places at once:
#
#   this process   PowerShell 7, which saw the adapter before the stop
#   a new 7        a new PowerShell 7 for every look
#   a new 5.1      a new Windows PowerShell 5.1 for every look
#   the cmdlets    Get-NetAdapter -IncludeHidden and Get-PnpDevice
#
# If an entry stays for one of them and not for the others, it says who
# keeps it. When something is still listed five seconds after the stop,
# Windows is asked what it is (netsh, Get-NetIPInterface, the device).
#
# The service is running again at the end.
$ErrorActionPreference = 'Continue'
$Probe = Join-Path $PSScriptRoot 'r1-dotnet-list.ps1'
$Tools = if ($env:R1_TOOLS) { $env:R1_TOOLS } else { 'C:\r1-tools' }
$Pwsh7 = Join-Path $Tools 'PowerShell-7.7.0\pwsh.exe'
$Pwsh51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Cycles = 10
$Long = 45
function Now { return [DateTime]::UtcNow.ToString('HH:mm:ss.fff') }
function Say([string]$Text) { Write-Output ('{0}  {1}' -f (Now), $Text) }
function Here-Text {
    $a = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
    $text = 'count={0}' -f $a.Count
    if ($a.Count -gt 0) { $text += ' [' + ((@($a | ForEach-Object { '{0}/{1}' -f $_.Name, $_.OperationalStatus })) -join ',') + ']' }
    return $text
}
function Fresh7 { return (& $Pwsh7 -NoProfile -File $Probe | ForEach-Object { "$_" }) }
function Fresh51 { return (& $Pwsh51 -NoProfile -ExecutionPolicy Bypass -File $Probe | ForEach-Object { "$_" }) }
function Cmdlets {
    $n = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' -or $_.InterfaceDescription -like '*Wintun*' }).Count
    $d = @(Get-PnpDevice | Where-Object { $_.Present -and ($_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*') }).Count
    return ('Get-NetAdapter {0}, device present {1}' -f $n, $d)
}
# A look is one line when nothing is listed, and one more for every entry
# (r1-dotnet-list.ps1): the count is in the first. A -match of an array
# sets no $Matches, so a look of an adapter that is up was read as none.
function Count($Text) { $first = @($Text)[0]; if ($first -match 'count=(\d+)') { return [int]$Matches[1] } else { return -1 } }
function Service {
    $s = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($s) { return "$($s.Status)" }
    return 'no service'
}
# What Windows says of an entry that is still there.
function WhatIsIt {
    '        netsh interface ipv4 show interfaces:'
    & netsh.exe interface ipv4 show interfaces | Where-Object { $_ -match 'tuntap|Idx|Mtu' } | ForEach-Object { '            ' + $_ }
    '        Get-NetIPInterface:'
    Get-NetIPInterface -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like 'tuntap*' } | ForEach-Object { '            {0} {1} {2} idx {3}' -f $_.InterfaceAlias, $_.AddressFamily, $_.ConnectionState, $_.InterfaceIndex }
    '        Get-NetIPAddress:'
    Get-NetIPAddress -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like 'tuntap*' } | ForEach-Object { '            {0} {1}/{2}' -f $_.InterfaceAlias, $_.IPAddress, $_.PrefixLength }
    '        the device (also one that is not present):'
    Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' } | ForEach-Object { '            {0}  present={1}  {2}' -f $_.Status, $_.Present, $_.InstanceId }
    '        the process of the server:'
    '            ' + @(Get-Process -Name 'tuntap-server' -ErrorAction SilentlyContinue).Count
}
function Wait-Up {
    $deadline = (Get-Date).AddSeconds(90)
    while ((Count (Fresh51)) -ne 1) {
        if ((Get-Date) -gt $deadline) { throw 'the adapter did not come up in 90 seconds' }
        Start-Sleep -Milliseconds 500
    }
}

Say ('=== {0} cycles of a stop by the book; every stop is looked at from four places' -f $Cycles)
$caught = 0
for ($cycle = 1; $cycle -le $Cycles; $cycle++) {
    if ((Service) -ne 'Running' -or (Count (Fresh51)) -ne 1) {
        if ((Service) -ne 'Running') { Start-Service -Name tuntap }
        Wait-Up
    }
    $t0 = Get-Date
    Say ('--- cycle {0}: the service is {1}; this process sees {2}; a new 5.1 sees {3}' -f $cycle, (Service), (Here-Text), (Fresh51))
    Start-Sleep -Seconds 10
    $stop = Get-Date
    Stop-Service -Name tuntap
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $zero = @{ here = -1.0; f7 = -1.0; f51 = -1.0; cmd = -1.0 }
    $last = ''
    $detail = $false
    while ($clock.Elapsed.TotalSeconds -lt $Long) {
        $h = Here-Text
        $f7 = Fresh7
        $f51 = Fresh51
        $cmd = Cmdlets
        $now = $clock.Elapsed.TotalSeconds
        $text = 'this process {0} | a new 7 {1} | a new 5.1 {2} | {3}' -f (($h -split '  ')[0]), (($f7 -split '  ')[0]), (($f51 -split '  ')[0]), $cmd
        if ($text -ne $last) {
            Say ('    {0,5:0.0} s after the stop: {1}' -f $now, $text)
            $last = $text
        }
        if ($zero.here -lt 0 -and (Count $h) -eq 0) { $zero.here = $now }
        if ($zero.f7 -lt 0 -and (Count $f7) -eq 0) { $zero.f7 = $now }
        if ($zero.f51 -lt 0 -and (Count $f51) -eq 0) { $zero.f51 = $now }
        if ($zero.cmd -lt 0 -and $cmd -match 'Get-NetAdapter 0, device present 0') { $zero.cmd = $now }
        if (-not $detail -and $now -ge 5 -and (($zero.here -lt 0) -or ($zero.f7 -lt 0) -or ($zero.f51 -lt 0))) {
            $detail = $true
            Say ('    {0,5:0.0} s after the stop: something is still listed. What Windows says it is:' -f $now)
            WhatIsIt
        }
        if ($zero.here -ge 0 -and $zero.f7 -ge 0 -and $zero.f51 -ge 0 -and $zero.cmd -ge 0) { break }
        Start-Sleep -Milliseconds 300
    }
    $stuck = @($zero.Keys | Where-Object { $zero[$_] -lt 0 })
    if ($stuck.Count -eq 0) {
        Say ('    cycle {0}: everything gone. This process after {1:0.0} s, a new 7 after {2:0.0} s, a new 5.1 after {3:0.0} s, the cmdlets after {4:0.0} s' -f $cycle, $zero.here, $zero.f7, $zero.f51, $zero.cmd)
    }
    else {
        $caught++
        Say ('    cycle {0}: STILL LISTED after {1} s by: {2}' -f $cycle, $Long, ($stuck -join ', '))
    }
    Start-Sleep -Seconds 4
}
Say ('=== {0} of {1} cycles kept something listed for {2} seconds' -f $caught, $Cycles, $Long)
Start-Service -Name tuntap
Wait-Up
Say ('the service is {0} again' -f (Service))
Say '=== end'
