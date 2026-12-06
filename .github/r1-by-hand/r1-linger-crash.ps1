# r1-linger-crash.ps1 : is an entry of tuntap that stays in the list of
# network interfaces for minutes really there? The record of R1 knows it
# after a crash and uninstall (a runner in three of seventeen runs, for
# 240 seconds; a Windows 11 machine by hand twice), and today after a
# stop by the book (30 seconds, step startup-failure). What was not
# known: "whether the entry goes away by itself, nor whether it is an
# adapter or only a name that Windows keeps".
#
# The same as the second part of the step "uninstall" of the acceptance
# script: the server is killed with its restart switched off, twenty
# seconds are watched, then uninstall. From then on, for five minutes at
# most, three processes look at the same moment, and every look is
# stamped with the time it looked:
#
#   this process   PowerShell 7, which saw the adapter before
#   a new 7        a new PowerShell 7 for every look
#   a new 5.1      a new Windows PowerShell 5.1 for every look (.NET
#                  Framework: it asks Windows without all interfaces)
# and next to them what Windows itself has: Get-NetAdapter, the device,
# and (while something is listed) netsh and Get-NetIPInterface.
#
# If an entry stays for one process and not for the others at the same
# moment, it is that process's. If all see it, Windows has it.
#
# The service is installed and running again at the end.
$ErrorActionPreference = 'Continue'
$Probe = Join-Path $PSScriptRoot 'r1-dotnet-list.ps1'
# The places of the run: R1_TOOLS and R1_EVIDENCE in the environment
# (r1-step.ps1 sets them), or C:\r1-tools and C:\r1-evidence.
$Tools = if ($env:R1_TOOLS) { $env:R1_TOOLS } else { 'C:\r1-tools' }
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$Pwsh7 = Join-Path $Tools 'PowerShell-7.7.0\pwsh.exe'
$Pwsh51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Server = 'C:\Program Files\tuntap\tuntap-server.exe'
$Cli = 'C:\Program Files\tuntap\tuntap-cli.exe'
$Tmp = Join-Path $Evidence 'tmp'
function Now { return [DateTime]::UtcNow.ToString('HH:mm:ss.fff') }
function Say([string]$Text) { Write-Host ('{0}  {1}' -f (Now), $Text) }
function Service {
    $s = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($s) { return "$($s.Status)" }
    return 'no service'
}
function Count($Text) { if ($Text -match 'count=(\d+)') { return [int]$Matches[1] } else { return -1 } }
function Short($Text) {
    $lines = @("$Text" -split '\r?\n' | Where-Object { $_.Trim() -ne '' })
    if ($lines.Count -eq 0) { return 'nothing came' }
    $first = ($lines[0] -replace ' \(UTC\)', '') -replace 'PowerShell ', 'PS '
    $extra = @($lines | Select-Object -Skip 1 | ForEach-Object { ($_ -replace '\s+', ' ').Trim() -replace 'description=\S+\s+', '' -replace 'addresses=\[[^\]]*\]', '' })
    return ($first + $(if ($extra.Count) { ' | ' + ($extra -join ' | ') } else { '' }))
}
# One look from three processes at the same moment.
function Sample([string]$What) {
    $f7 = Join-Path $Tmp ('probe-' + [guid]::NewGuid().ToString('N') + '.txt')
    $f51 = Join-Path $Tmp ('probe-' + [guid]::NewGuid().ToString('N') + '.txt')
    # Start-Process does not quote an element with a space in it (the
    # repository may be under such a folder): the paths are quoted here.
    $p7 = Start-Process -FilePath $Pwsh7 -ArgumentList @('-NoProfile', '-File', "`"$Probe`"") -RedirectStandardOutput $f7 -PassThru -WindowStyle Hidden
    $p51 = Start-Process -FilePath $Pwsh51 -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$Probe`"") -RedirectStandardOutput $f51 -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 400
    $stamp = Now
    $a = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
    $here = 'look at {0} (UTC): count={1}' -f $stamp, $a.Count
    if ($a.Count -gt 0) { $here += ' [' + ((@($a | ForEach-Object { '{0}/{1}' -f $_.Name, $_.OperationalStatus })) -join ',') + ']' }
    $null = $p7.WaitForExit(8000)
    $null = $p51.WaitForExit(8000)
    $t7 = ''; $t51 = ''
    if (Test-Path -LiteralPath $f7) { $t7 = Get-Content -LiteralPath $f7 -Raw }
    if (Test-Path -LiteralPath $f51) { $t51 = Get-Content -LiteralPath $f51 -Raw }
    Remove-Item -LiteralPath $f7, $f51 -ErrorAction SilentlyContinue
    $n = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' -or $_.InterfaceDescription -like '*Wintun*' }).Count
    $d = @(Get-PnpDevice | Where-Object { $_.Present -and ($_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*') }).Count
    Say ('{0}' -f $What)
    Say ('      this process (7): {0}' -f $here)
    Say ('      a new 7:          {0}' -f (Short $t7))
    Say ('      a new 5.1:        {0}' -f (Short $t51))
    Say ('      Windows:          Get-NetAdapter {0}, device present {1}' -f $n, $d)
    return @{ here = $a.Count; f7 = (Count $t7); f51 = (Count $t51); n = $n; d = $d }
}
function WhatIsIt {
    Say '      what Windows says of it:'
    & netsh.exe interface ipv4 show interfaces | Where-Object { $_ -match 'tuntap|Idx|Mtu' } | ForEach-Object { Say ('          netsh: ' + $_.Trim()) }
    Get-NetIPInterface -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -like 'tuntap*' } | ForEach-Object { Say ('          Get-NetIPInterface: {0} {1} {2} idx {3}' -f $_.InterfaceAlias, $_.AddressFamily, $_.ConnectionState, $_.InterfaceIndex) }
    Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' } | ForEach-Object { Say ('          device: {0}  present={1}  {2}' -f $_.Status, $_.Present, $_.InstanceId) }
    Say ('          tuntap-server processes: {0}' -f @(Get-Process -Name 'tuntap-server' -ErrorAction SilentlyContinue).Count)
}
function Watch([string]$Phase, [int]$Seconds, [int]$Every) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $quiet = 0
    $next = 0
    $nextDetail = -1
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        if ($clock.Elapsed.TotalSeconds -ge $next) {
            $next = $clock.Elapsed.TotalSeconds + $Every
            $s = Sample ('  [{0}, {1:0.0} s after it began]' -f $Phase, $clock.Elapsed.TotalSeconds)
            if ($s.here -eq 0 -and $s.f7 -eq 0 -and $s.f51 -eq 0 -and $s.n -eq 0 -and $s.d -eq 0) { $quiet++ } else { $quiet = 0 }
            if ($quiet -ge 5) { Say ('  [{0}: nothing listed by any of them for five looks in a row]' -f $Phase); break }
            if (($s.here -gt 0 -or $s.f7 -gt 0 -or $s.f51 -gt 0) -and $clock.Elapsed.TotalSeconds -ge $nextDetail) {
                $nextDetail = $clock.Elapsed.TotalSeconds + 15
                WhatIsIt
            }
        }
        Start-Sleep -Milliseconds 150
    }
}
function Wait-Up {
    $deadline = (Get-Date).AddSeconds(120)
    while ($true) {
        $a = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -eq 'tuntap' })
        $has = @($a | ForEach-Object { $_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() } }) -contains '10.10.0.2'
        if ($a.Count -eq 1 -and $has) { return }
        if ((Get-Date) -gt $deadline) { throw 'the adapter did not come up with its address in 120 seconds' }
        Start-Sleep -Milliseconds 400
    }
}

Say '=== A crash, twenty seconds, and uninstall: who keeps an entry of tuntap?'
if ((Service) -ne 'Running') { Say ('the service was {0}; it is installed again first' -f (Service)); & $Server install | ForEach-Object { Say ('    ' + $_) } }
Wait-Up
Say ('the service is {0}; the adapter has its address; this process saw it' -f (Service))
Start-Sleep -Seconds 3

$said = (& sc.exe failure tuntap reset= 0 'actions=""' 2>&1 | ForEach-Object { "$_" }) -join ' '
Say ('sc.exe failure, so that Windows does not start the service again: {0} (exit code {1})' -f $said, $LASTEXITCODE)
$p = @(Get-Process -Name 'tuntap-server')
Say ('the process of the service is {0}; it is ended now' -f (($p | ForEach-Object Id) -join ','))
$p | Stop-Process -Force
Watch 'after the kill' 20 2

$out = & $Server uninstall 2>&1 | ForEach-Object { "$_" }
Say ('uninstall (exit code {0}): {1}' -f $LASTEXITCODE, ($out -join ' / '))
Watch 'after uninstall' 300 2

Say ''
Say '=== installed again'
$out = & $Server install 2>&1 | ForEach-Object { "$_" }
Say ('install (exit code {0}): {1}' -f $LASTEXITCODE, (($out | Select-Object -First 1) -join ' / '))
Wait-Up
Say ('the service is {0}; the adapter has its address again' -f (Service))
& sc.exe qfailure tuntap | ForEach-Object { Say ('    ' + $_.Trim()) }
Say '=== end'
