# r1-watch.ps1 : runs after the reboot of the R1 check, from a start of
# Windows (the task "r1-watch"), as SYSTEM, before anybody signs in. It
# is the look that the record of R1 asks for after the first reboot of a
# Windows 11 machine (R1-10): "watch the service for fifteen minutes after
# the reboot, with nothing done to the machine".
#
# Every half second it writes down the service, the process of the server,
# the adapter and config.json, and every line the server writes to its
# log. Two more looks run next to it: r1-watch-events.ps1 (when Windows
# makes, changes or takes away the service and the process) and
# r1-watch-detail.ps1 (what Windows itself has of the adapter).
#
# At the end it writes down what the logs of Windows say since the boot:
# which programs were started, with their command line (Security 4688),
# which ended (4689), who signed in from where, what the task planner
# started, and what the system and the application log hold. It changes
# nothing, and takes its own task away at the end.
#
#   r1-watch.ps1 [-Out <folder>] [-Minutes <n>]
# Windows PowerShell 5.1.
param(
    # R1_EVIDENCE in the environment, or C:\r1-evidence. The task that
    # starts this script gives the folder (r1-task-register.ps1).
    [string]$OutDir = $(if ($env:R1_EVIDENCE) { Join-Path $env:R1_EVIDENCE 'post-reboot' } else { 'C:\r1-evidence\post-reboot' }),
    [int]$Minutes = 16
)
$ErrorActionPreference = 'Continue'
$scripts = Split-Path -Parent $PSCommandPath
$Program = 'C:\Program Files\tuntap'
$Server = Join-Path $Program 'tuntap-server.exe'
$Cli = Join-Path $Program 'tuntap-cli.exe'
$State = 'C:\ProgramData\tuntap'
$Log = Join-Path $State 'tuntap.log'
$Config = Join-Path $State 'config.json'
$ServiceKey = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\tuntap'
$Address = '10.10.0.2'
$TaskName = 'r1-watch'

if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$watchFile = Join-Path $OutDir 'watch.log'
$writer = [IO.StreamWriter]::new($watchFile, $true, [Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true
function Now { return [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss.fff') }
function Up { return [Math]::Round([Environment]::TickCount / 1000.0, 1) }
function Say([string]$Text) { $script:writer.WriteLine(('{0} (UTC)  up {1,7} s  {2}' -f (Now), (Up), $Text)) }

function Look {
    $r = @{}
    try { $r.key = [bool](Test-Path -LiteralPath $ServiceKey) } catch { $r.key = 'UNKNOWN' }
    $r.service = 'UNKNOWN'; $r.pid = ''; $r.start = ''; $r.exit = ''; $r.path = ''
    try {
        $svc = Get-CimInstance Win32_Service -Filter "Name='tuntap'" -ErrorAction Stop
        if ($null -eq $svc) { $r.service = 'none' }
        else {
            $r.service = "$($svc.State)"; $r.pid = "$($svc.ProcessId)"; $r.start = "$($svc.StartMode)"
            $r.exit = "$($svc.ExitCode)"; $r.path = "$($svc.PathName)"
        }
    }
    catch { $r.service = 'UNKNOWN: ' + $_.Exception.Message }
    $p = @(Get-Process -Name 'tuntap-server' -ErrorAction SilentlyContinue)
    $r.processes = $p.Count
    $r.processIds = @($p | ForEach-Object { "$($_.Id)" })
    try {
        $a = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
        $r.adapters = $a.Count
        $r.names = @($a | ForEach-Object { '{0}/{1}' -f $_.Name, $_.OperationalStatus })
        $r.addresses = @($a | ForEach-Object { $_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() } })
    }
    catch { $r.adapters = 'UNKNOWN'; $r.names = @($_.Exception.Message); $r.addresses = @() }
    try {
        $c = Get-Content -LiteralPath $Config -Raw -ErrorAction Stop | ConvertFrom-Json
        $r.up = "$($c.up)"
    }
    catch { $r.up = 'UNKNOWN' }
    $r.hasAddress = (@($r.addresses) -contains $Address)
    return $r
}
function Line($r) {
    return ('key={0} | service={1} pid={2} start={3} exit={4} path={5} | processes={6} ({7}) | adapters={8} ({9}) addresses=[{10}] has {11}={12} | config up={13}' -f `
        $r.key, $r.service, $r.pid, $r.start, $r.exit, $r.path, $r.processes, ($r.processIds -join ','), `
        $r.adapters, ($r.names -join '; '), (@($r.addresses) -join ' '), $Address, $r.hasAddress, $r.up)
}
$script:LogOffset = 0
# Only what the server writes from now on. The whole log is written at the
# end (tuntap-log.txt).
try { if (Test-Path -LiteralPath $Log) { $script:LogOffset = (Get-Item -LiteralPath $Log).Length } } catch { }
function Tail-Log {
    if (-not (Test-Path -LiteralPath $Log)) { return }
    $stream = $null
    try {
        $stream = [IO.FileStream]::new($Log, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        if ($stream.Length -lt $script:LogOffset) { $script:LogOffset = 0 }
        if ($stream.Length -gt $script:LogOffset) {
            $null = $stream.Seek($script:LogOffset, [IO.SeekOrigin]::Begin)
            $reader = [IO.StreamReader]::new($stream)
            $text = $reader.ReadToEnd()
            $script:LogOffset = $stream.Position
            foreach ($l in ($text -split "`n")) {
                if ($l.Trim() -ne '') { Say ('LOG OF THE SERVER  ' + $l.TrimEnd()) }
            }
        }
    }
    catch { Say ('the log of the server could not be read: ' + $_.Exception.Message) }
    finally { if ($stream) { $stream.Dispose() } }
}

Say ('=== the watch begins, as {0}, Windows PowerShell {1}' -f [Security.Principal.WindowsIdentity]::GetCurrent().Name, $PSVersionTable.PSVersion)
$boot = $null
try { $boot = ((Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime).ToUniversalTime() } catch { Say ('the time of the boot could not be read: ' + $_.Exception.Message) }
if ($boot) { Say ('the boot was at {0} (UTC); the watch runs {1} minutes, till {2} (UTC)' -f $boot.ToString('o'), $Minutes, (Get-Date).ToUniversalTime().AddMinutes($Minutes).ToString('o')) }

# The two looks that run next to this one.
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$children = @()
foreach ($name in 'r1-watch-events.ps1', 'r1-watch-detail.ps1') {
    $outName = 'watch-' + $name.Replace('r1-watch-', '').Replace('.ps1', '') + '.log'
    # The paths are quoted here: Start-Process does not quote an element
    # with a space in it, and the repository may be under such a folder.
    $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', ('"{0}"' -f (Join-Path $scripts $name)), '-Out', ('"{0}"' -f (Join-Path $OutDir $outName)), '-Parent', "$PID")
    try {
        $child = Start-Process -FilePath $ps -WindowStyle Hidden -PassThru -ArgumentList $arguments
        $children += $child
        Say ('{0} started as process {1}' -f $name, $child.Id)
    }
    catch { Say ('{0} could not be started: {1}' -f $name, $_.Exception.Message) }
}

$script:Transitions = [Collections.Generic.List[object]]::new()
$script:AddressSeen = $false
$script:Anomalies = [Collections.Generic.List[string]]::new()
$script:LastAnomaly = ''
function Remember($r, [string]$Line) {
    $script:Transitions.Add([pscustomobject]@{ at = (Now); up = (Up); line = $Line })
    if ($r.hasAddress) { $script:AddressSeen = $true }
    if ($script:AddressSeen) {
        $wrong = @()
        if ($r.service -ne 'Running') { $wrong += ('service ' + $r.service) }
        if (-not $r.hasAddress) { $wrong += 'no adapter with the address' }
        if ($r.processes -ne 1) { $wrong += ('processes ' + $r.processes) }
        if ($wrong.Count -gt 0) {
            $text = $wrong -join ' and '
            if ($text -ne $script:LastAnomaly) { $script:Anomalies.Add(('{0} (UTC), up {1} s: {2}' -f (Now), (Up), $text)) }
            $script:LastAnomaly = $text
            Say ('NOT AS IT MUST BE: ' + $text)
        }
        else { $script:LastAnomaly = '' }
    }
}

$first = Look
$last = Line $first
Say $last
Remember $first $last
Tail-Log
$start = Get-Date
$until = $start.AddMinutes($Minutes)
$lastBeat = Get-Date
while ((Get-Date) -lt $until) {
    Start-Sleep -Milliseconds 400
    $r = Look
    $line = Line $r
    $now = Get-Date
    if ($line -ne $last) {
        Say $line
        Remember $r $line
        $last = $line
        $lastBeat = $now
    }
    elseif (($now - $lastBeat).TotalSeconds -ge 30) {
        Say $line
        $lastBeat = $now
    }
    Tail-Log
}
Say ('=== the watch is over, {0} minutes after it began; nothing was changed' -f [Math]::Round(((Get-Date) - $start).TotalMinutes, 1))

# ---------------------------------------------------------------------
# What the logs of Windows say since the boot.
$bootLocal = (Get-Date).AddDays(-2)
if ($boot) { $bootLocal = $boot.ToLocalTime() }
function Dump([string]$Name, [scriptblock]$Body) {
    Say ('writing ' + $Name)
    $file = Join-Path $OutDir $Name
    try {
        # No line longer than 1500 letters: the log of PowerShell holds
        # whole scripts in one event.
        # The first line says which time the lines are in: Windows gives
        # the local time of the machine, and watch.log says UTC.
        $head = 'the times in this file are the local time of the machine ({0}, UTC{1}), unless a line says (UTC); watch.log says UTC' -f `
            [TimeZoneInfo]::Local.Id, [TimeZoneInfo]::Local.BaseUtcOffset
        $lines = @(@($head) + @(& $Body | ForEach-Object {
            $text = "{0}" -f $_
            if ($text.Length -gt 1500) { $text.Substring(0, 1500) + ' ...[cut here]' } else { $text }
        }))
        $lines | Set-Content -LiteralPath $file -Encoding UTF8
        Say ('   {0} lines' -f $lines.Count)
    }
    catch {
        ('it failed: ' + $_.Exception.Message) | Set-Content -LiteralPath $file -Encoding UTF8
        Say ('   it failed: ' + $_.Exception.Message)
    }
}
function Number($Value) {
    $s = "$Value"
    if ($s -like '0x*') { try { return [Convert]::ToInt64($s.Substring(2), 16) } catch { return $s } }
    return $s
}
function Field($Properties, [int]$Index) {
    if ($Properties.Count -gt $Index) { return "$($Properties[$Index].Value)" }
    return ''
}

Dump 'security-process.txt' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688, 4689; StartTime = $bootLocal } -ErrorAction Stop |
        Sort-Object TimeCreated | ForEach-Object {
            $p = $_.Properties
            if ($_.Id -eq 4688) {
                '{0}  STARTED  pid {1}  as {2}\{3}  parent {4} ({5})  {6}  {7}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), (Number (Field $p 4)), (Field $p 2), (Field $p 1), (Number (Field $p 7)), (Field $p 13), (Field $p 5), (Field $p 8)
            }
            else {
                '{0}  ENDED    pid {1}  as {2}\{3}  {4}  exit code {5}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), (Number (Field $p 5)), (Field $p 2), (Field $p 1), (Field $p 6), (Field $p 4)
            }
        }
}
Dump 'security-registry.txt' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4656, 4660, 4663, 4670; StartTime = $bootLocal } -ErrorAction Stop |
        Where-Object { $_.Message -match 'tuntap' } | Sort-Object TimeCreated |
        ForEach-Object { '{0}  {1}  {2}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.Id, ($_.Message -replace '\s+', ' ') }
}
Dump 'logons.txt' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4634, 4647, 4648, 4778, 4779, 4800, 4801, 1102; StartTime = $bootLocal } -ErrorAction Stop |
        Sort-Object TimeCreated | ForEach-Object {
            $p = $_.Properties
            $one = ('{0}  {1}  {2}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.Id, ($_.Message -split "`n" | Select-Object -First 1))
            if ($_.Id -eq 4624) { $one += ('  | type {0}, {1}\{2}, from {3}, by {4} (pid {5})' -f (Field $p 8), (Field $p 6), (Field $p 5), (Field $p 17), (Field $p 16), (Number (Field $p 15))) }
            $one
        }
}
Dump 'system.txt' {
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $bootLocal } -ErrorAction Stop | Sort-Object TimeCreated |
        Where-Object { $_.Level -le 3 -or $_.Id -in 1, 12, 13, 16, 27, 41, 104, 107, 109, 1074, 6005, 6006, 6008, 6009, 6013, 7036, 7040, 7045, 7046 } |
        ForEach-Object { '{0}  {1} {2}  {3}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.ProviderName, $_.Id, ($_.Message -replace '\s+', ' ') }
}
Dump 'application.txt' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $bootLocal } -ErrorAction Stop | Sort-Object TimeCreated |
        ForEach-Object { '{0}  {1} {2}  {3}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.ProviderName, $_.Id, ($_.Message -replace '\s+', ' ') }
}
Dump 'tasks.txt' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; StartTime = $bootLocal } -ErrorAction Stop | Sort-Object TimeCreated |
        Where-Object { $_.Id -in 20, 100, 101, 102, 103, 107, 108, 109, 129, 200, 201, 202, 203 -or $_.Level -le 3 } |
        ForEach-Object { '{0}  {1}  {2}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.Id, ($_.Message -replace '\s+', ' ') }
}
Dump 'powershell.txt' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; StartTime = $bootLocal } -ErrorAction Stop | Sort-Object TimeCreated |
        Where-Object { $_.Id -in 400, 403, 600, 800, 4103, 4104 } |
        ForEach-Object { '{0}  {1}  {2}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.Id, ($_.Message -replace '\s+', ' ') }
}
Dump 'powershell-7.txt' {
    # PowerShell 7 writes here only when a PowerShell 7 is installed on
    # the machine; the portable one of the folder of the tools is not.
    if (-not (Get-WinEvent -ListLog 'PowerShellCore/Operational' -ErrorAction SilentlyContinue)) { 'there is no log PowerShellCore/Operational on this machine'; return }
    Get-WinEvent -FilterHashtable @{ LogName = 'PowerShellCore/Operational'; StartTime = $bootLocal } -ErrorAction Stop | Sort-Object TimeCreated |
        Where-Object { $_.Id -in 400, 403, 4103, 4104 } |
        ForEach-Object { '{0}  {1}  {2}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.Id, ($_.Message -replace '\s+', ' ') }
}
Dump 'tuntap-log.txt' {
    foreach ($f in (Get-ChildItem -LiteralPath $State -Filter 'tuntap.log*' -ErrorAction Stop | Sort-Object Name)) {
        '--- ' + $f.FullName + ' (' + $f.Length + ' bytes, written ' + $f.LastWriteTime + ')'
        Get-Content -LiteralPath $f.FullName
    }
}
Dump 'config.json.txt' {
    'written: ' + (Get-Item -LiteralPath $Config).LastWriteTime
    Get-Content -LiteralPath $Config
}
Dump 'state-at-end.txt' {
    '--- the service as sc.exe sees it'
    & sc.exe query tuntap 2>&1
    & sc.exe qc tuntap 2>&1
    & sc.exe qfailure tuntap 2>&1
    & sc.exe sdshow tuntap 2>&1
    '--- the service as the cmdlets see it'
    Get-Service -Name tuntap -ErrorAction Continue | Format-List Name, Status, StartType | Out-String
    Get-CimInstance Win32_Service -Filter "Name='tuntap'" | Format-List Name, State, ProcessId, StartMode, ExitCode, PathName, StartName | Out-String
    '--- the processes'
    Get-Process -Name tuntap-server -ErrorAction SilentlyContinue | Format-List Id, StartTime, Path | Out-String
    '--- the registry key of the service'
    Test-Path -LiteralPath $ServiceKey
    & reg.exe query 'HKLM\SYSTEM\CurrentControlSet\Services\tuntap' 2>&1
    '--- Get-NetAdapter -IncludeHidden'
    Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' -or $_.InterfaceDescription -like '*Wintun*' } | Format-Table Name, InterfaceDescription, Status, ifIndex -AutoSize | Out-String
    '--- the list of network interfaces'
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Select-Object Name, Description, OperationalStatus | Format-Table -AutoSize | Out-String
    '--- the device'
    Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' -or $_.FriendlyName -like '*Tuntap*' } | Format-Table Status, Present, Class, FriendlyName, InstanceId -AutoSize | Out-String -Width 200
    '--- the addresses and the routes of tuntap'
    Get-NetIPAddress | Where-Object { $_.InterfaceAlias -like 'tuntap*' } | Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressState -AutoSize | Out-String
    Get-NetRoute | Where-Object { $_.InterfaceAlias -like 'tuntap*' } | Format-Table InterfaceAlias, DestinationPrefix, NextHop, RouteMetric -AutoSize | Out-String
    '--- the driver'
    & pnputil.exe /enum-drivers | Select-String -Pattern 'wintun' -Context 1, 4 | ForEach-Object { "$_" }
    '--- the program files, and their hashes'
    Get-ChildItem -LiteralPath $Program -File | Sort-Object Name | ForEach-Object { '{0,-18} {1,10} bytes   SHA-256 {2}' -f $_.Name, $_.Length, (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
    '--- tuntap-cli status (as SYSTEM)'
    & $Cli status 2>&1
    'exit code: ' + $LASTEXITCODE
    & $Cli status -json 2>&1
    'exit code: ' + $LASTEXITCODE
}

# ---------------------------------------------------------------
# The result, from what the watch saw.
# Names in PowerShell do not differ in case, so these are not called
# $running and $address: that would write over $Address.
$firstRunning = $script:Transitions | Where-Object { $_.line -match 'service=Running' } | Select-Object -First 1
$firstAddress = $script:Transitions | Where-Object { $_.line -match 'has 10\.10\.0\.2=True' } | Select-Object -First 1
Dump 'RESULT.txt' {
    'R1, row 5 and R1-10: what the watch saw after the reboot'
    ('machine: {0}; watch from a start of Windows, as {1}' -f $env:COMPUTERNAME, [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    if ($boot) { ('the boot was at {0} (UTC)' -f $boot.ToString('o')) }
    ('the watch ran {0} minutes, till {1} (UTC)' -f $Minutes, (Get-Date).ToUniversalTime().ToString('o'))
    ''
    if ($firstRunning) { ('the service was first seen Running {0} seconds after the boot, at {1} (UTC)' -f $firstRunning.up, $firstRunning.at) } else { 'the service was never seen Running' }
    if ($firstAddress) { ('an adapter with {0} was first seen {1} seconds after the boot, at {2} (UTC)' -f $Address, $firstAddress.up, $firstAddress.at) } else { ('no adapter with {0} was ever seen' -f $Address) }
    ('after that, the watch saw {0} moment(s) where it was not as it must be (first to last below, if any)' -f $script:Anomalies.Count)
    if ($script:Anomalies.Count -gt 0) { '   ' + $script:Anomalies[0]; if ($script:Anomalies.Count -gt 1) { '   ' + $script:Anomalies[$script:Anomalies.Count - 1] } }
    ('the last look: ' + $last)
    ''
    'every change the watch saw, oldest first:'
    foreach ($t in $script:Transitions) { ('  {0} (UTC), up {1} s' -f $t.at, $t.up); ('      ' + $t.line) }
}

foreach ($child in $children) {
    try { if (-not $child.HasExited) { Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue } } catch { }
}

# The task took itself away: this watch runs once.
try {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        Say ('the task {0} is taken away' -f $TaskName)
    }
}
catch { Say ('the task {0} could not be taken away: {1}' -f $TaskName, $_.Exception.Message) }
Say '=== end of the watch'
$writer.Dispose()
'DONE ' + (Get-Date).ToUniversalTime().ToString('o') | Set-Content -LiteralPath (Join-Path $OutDir 'DONE.txt') -Encoding ASCII
