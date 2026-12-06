# r1-08-inflight.ps1 : the part of R1-08 that comes after a boot, inside the
# call itself. r1-08-controlled.ps1 stopped the service, and asked "down",
# while the server waited between two tries. Here they come while the server
# is inside the call that makes the adapter (WintunCreateAdapter): the
# moment the log of the server says "Creating adapter" (the message of
# Wintun, written when it is asked to make the adapter), the command is
# given.
#
#   1. "down" inside the call, with the address free (as after a boot)
#   2. a stop inside the call, with the address free
#   3. a stop inside the call, with the address taken on the loopback
#      interface (so that setting the address would fail)
#   4. "down" inside the call, with the address taken
#
# In every case the command must end at once or as soon as the call is over
# (a call into the adapter cannot be ended from outside, R1-06), and no
# adapter may be left.
#
# How the moment is hit. On this machine the call takes well under a second.
# So the service is started with ServiceController.Start (it returns at once;
# Start-Service waits until the service says that it runs), the log is read
# every few milliseconds, and the command is given with what is made ready
# before the start: the ServiceController for the stop, a ProcessStartInfo
# for "down". While a case runs, a second thread of this process looks at
# the list of interfaces every few tens of milliseconds and writes down what
# it has for tuntap, with the time of every look. So the transcript shows
# whether the adapter was there after the command was given already.
#
# The address is taken on the loopback interface, for this session only; the
# adapter of the machine that carries its network is not touched. The
# service runs with its adapter up at the end.
$ErrorActionPreference = 'Stop'
$Cli = 'C:\Program Files\tuntap\tuntap-cli.exe'
$Log = 'C:\ProgramData\tuntap\tuntap.log'
$Config = 'C:\ProgramData\tuntap\config.json'
$Address = '10.10.0.2'

function Now { return [DateTime]::UtcNow.ToString('HH:mm:ss.fff') }
function Say([string]$Text) { Write-Output ('{0}  {1}' -f (Now), $Text) }
function Service {
    $s = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($s) { return "$($s.Status)" }
    return 'no service'
}
function Adapters {
    return @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
}
# The acceptance script says the same since today: an entry of the list is an
# adapter only when it has an address. The record of a device that is gone
# can stay in the list for a while, without an address.
# The addresses of entries. An empty list comes here as nothing, and
# PowerShell gives nothing to ForEach-Object as one thing: the first run of
# this script died on that (18-r1-08-inflight.txt). So nothing is no entry.
# Anything else that is odd is skipped and written down in $script:OddEntries.
function With-AnAddress($Entry) { return (Addresses-Of @($Entry)).Count -gt 0 }
function Addresses-Of($Entries) {
    $found = @()
    foreach ($entry in @($Entries | Where-Object { $null -ne $_ })) {
        try {
            $properties = $entry.GetIPProperties()
            if ($null -eq $properties) { $script:OddEntries += 'an entry whose properties are nothing'; continue }
            foreach ($one in @($properties.UnicastAddresses)) {
                if ($null -eq $one.Address) { $script:OddEntries += 'an address that is nothing' }
                else { $found += $one.Address.ToString() }
            }
        }
        catch { $script:OddEntries += ('an entry that cannot be asked for its addresses: {0}' -f $_.Exception.Message) }
    }
    return ,$found
}
function Describe-Entries {
    $all = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
    $nothing = @($all | Where-Object { $null -eq $_ }).Count
    $a = @($all | Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Tuntap*' })
    $parts = @()
    foreach ($entry in $a) {
        $properties = $entry.GetIPProperties()
        if ($null -eq $properties) { $parts += 'properties=nothing'; continue }
        $addresses = @()
        foreach ($one in @($properties.UnicastAddresses)) {
            if ($null -eq $one.Address) { $addresses += 'address=nothing' } else { $addresses += $one.Address.ToString() }
        }
        $parts += ('status={0} unicast={1} [{2}]' -f $entry.OperationalStatus, @($properties.UnicastAddresses).Count, ($addresses -join ' '))
    }
    return ('{0} entries in all, {1} of them nothing; tuntap {2}: {3}' -f $all.Count, $nothing, $a.Count, ($parts -join ' | '))
}
function Devices-Present {
    return @(Get-PnpDevice | Where-Object {
        $_.Present -and ($_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*') }).Count
}
function Config-Up { return ((Get-Content -LiteralPath $Config -Raw | ConvertFrom-Json).up) }
function State-Line([string]$Label) {
    $a = Adapters
    $p = @(Get-Process -Name 'tuntap-server' -ErrorAction SilentlyContinue)
    $addresses = Addresses-Of $a
    $names = @($a | ForEach-Object { '{0}/{1}' -f $_.Name, $_.OperationalStatus }) -join '; '
    $withAddress = @($a | Where-Object { With-AnAddress $_ }).Count
    $addressText = 'no address'
    if ($addresses.Count -gt 0) { $addressText = 'addresses ' + ($addresses -join ' ') }
    $line = '{0}: service {1}; {2} tuntap-server process(es) ({3}); {4} entry/entries of the list ({5}), {6} with an address; {7}' -f `
        $Label, (Service), $p.Count, ((@($p | ForEach-Object Id)) -join ','), $a.Count, $names, $withAddress, $addressText
    Say $line
}
function Log-Length { return (Get-Item -LiteralPath $Log).Length }
function Log-From([long]$Offset) {
    $text = ''
    if ((Test-Path -LiteralPath $Log) -and (Log-Length) -gt $Offset) {
        $stream = [IO.FileStream]::new($Log, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $null = $stream.Seek($Offset, [IO.SeekOrigin]::Begin)
            $reader = [IO.StreamReader]::new($stream)
            $text = $reader.ReadToEnd()
            $reader.Dispose()
        }
        finally { $stream.Dispose() }
    }
    return $text
}
function Show-Log([long]$Offset) {
    Say 'the log of the server, from the start of the case:'
    @((Log-From $Offset) -split '\r?\n') | Where-Object { $_ -ne '' } | ForEach-Object { '    ' + $_ }
}
function Run([string]$Exe, [string[]]$Arguments) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $out = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $clock.Stop()
    Say ('> {0} {1}   (exit code {2}; it took {3:0.00} seconds)' -f $Exe, ($Arguments -join ' '), $code, $clock.Elapsed.TotalSeconds)
    $out | ForEach-Object { '      ' + $_ }
}
function Wait-Service([string]$State) {
    $deadline = (Get-Date).AddSeconds(60)
    while ((Service) -ne $State) {
        if ((Get-Date) -gt $deadline) { throw ('the service did not become {0}, in 60 seconds: {1}' -f $State, (Service)) }
        Start-Sleep -Milliseconds 50
    }
}
function Start-TheService {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Service -Name tuntap
    $returned = $clock.Elapsed.TotalSeconds
    Wait-Service 'Running'
    $clock.Stop()
    Say ('> Start-Service tuntap   (returned after {0:0.00} s; Running {1:0.00} s after it was given)' -f $returned, $clock.Elapsed.TotalSeconds)
}
function Stop-TheService([string]$When) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Stop-Service -Name tuntap
    $returned = $clock.Elapsed.TotalSeconds
    Wait-Service 'Stopped'
    $clock.Stop()
    Say ('> Stop-Service tuntap   ({0}: returned after {1:0.00} s; Stopped {2:0.00} s after it was given)' -f $When, $returned, $clock.Elapsed.TotalSeconds)
}
function Has-TheAddress {
    $a = Adapters
    $up = @($a | Where-Object { $_.OperationalStatus -eq 'Up' -and (With-AnAddress $_) })
    return ($up.Count -eq 1 -and ((Addresses-Of $a) -contains $Address))
}
function Bring-Up {
    if (-not (Has-TheAddress)) { Run $Cli @('up') }
    $deadline = (Get-Date).AddSeconds(60)
    while (-not (Has-TheAddress)) {
        if ((Get-Date) -gt $deadline) { throw 'the adapter did not come up with its address' }
        Start-Sleep -Milliseconds 200
    }
}
# The service stopped by the book, with config.json saying up: the state
# from which a boot, or a start, brings the adapter up.
function Prepare-Stopped {
    if ((Service) -ne 'Running') { Start-TheService }
    Bring-Up
    Stop-TheService 'by the book, to begin a case'
    State-Line 'the service is stopped by the book; config.json keeps up'
    if (-not (Config-Up)) { throw 'config.json does not say up; a start would not bring the adapter up' }
}
function Loopback-State {
    $a = @(Get-NetIPAddress -InterfaceIndex 1 | Sort-Object IPAddress |
        ForEach-Object { 'address {0}/{1} {2} {3}' -f $_.IPAddress, $_.PrefixLength, $_.AddressState, $_.PrefixOrigin })
    $r = @(Get-NetRoute -InterfaceIndex 1 | Sort-Object DestinationPrefix |
        ForEach-Object { 'route {0} metric {1}' -f $_.DestinationPrefix, $_.RouteMetric })
    return @($a + $r)
}
function Take-TheAddress {
    New-NetIPAddress -InterfaceIndex 1 -IPAddress $Address -PrefixLength 32 -PolicyStore ActiveStore | Out-Null
    Say ('the address {0}/32 is on the loopback interface now, for this session only' -f $Address)
}
function TakeTheAddressOff {
    Get-NetIPAddress -InterfaceIndex 1 -IPAddress $Address -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Say ('the address {0} is taken off the loopback interface' -f $Address)
}

# The code of the second thread: it looks as long as $done is not set, and
# gives back its lines.
$TimelineCode = @'
$ErrorActionPreference = 'Stop'
$done = $args[0]
$list = [System.Collections.ArrayList]::new()
while (-not $done.IsSet) {
    $stamp = [DateTime]::UtcNow.ToString('HH:mm:ss.fff')
    try {
        $a = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
            Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
        $status = (@($a | ForEach-Object { '{0}' -f $_.OperationalStatus }) -join ',')
        $ips = (@($a | ForEach-Object { $_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() } }) -join ',')
        $with = @($a | Where-Object { @($_.GetIPProperties().UnicastAddresses).Count -gt 0 }).Count
        $line = '{0}  entry={1} status={2} addresses={3} withaddress={4}' -f $stamp, $a.Count, $status, $ips, $with
    }
    catch { $line = '{0}  the look failed: {1}' -f $stamp, $_.Exception.Message }
    $null = $list.Add($line)
    Start-Sleep -Milliseconds 40
}
,$list
'@
function Start-Timeline {
    $rs = [runspacefactory]::CreateRunspace()
    $rs.Open()
    $worker = [powershell]::Create()
    $worker.Runspace = $rs
    $done = [System.Threading.ManualResetEventSlim]::new($false)
    $null = $worker.AddScript($TimelineCode).AddArgument($done)
    $handle = $worker.BeginInvoke()
    return @{ worker = $worker; rs = $rs; done = $done; handle = $handle }
}
function Stop-Timeline($t) {
    try { $t.done.Set() } catch { }
    $lines = @()
    try {
        $result = $t.worker.EndInvoke($t.handle)
        foreach ($item in $result) {
            if ($item -is [string]) { $lines += "$item" }
            else { foreach ($inner in $item) { $lines += "$inner" } }
        }
    }
    catch { $script:TimelineErrors += ('the lines of the second thread could not be read: {0}' -f $_.Exception.Message) }
    try {
        foreach ($one in $t.worker.Streams.Error) { $script:TimelineErrors += ('the second thread wrote: {0}' -f "$one") }
    }
    catch { }
    try { $t.worker.Dispose() } catch { }
    try { $t.rs.Dispose() } catch { }
    return ,$lines
}
# The lines of the timeline; the looks that say the same as the look before
# are left out.
function Show-Timeline([string[]]$Lines) {
    if ($Lines.Count -eq 0) { Say 'the timeline has no line'; return }
    $same = 0
    $previous = $null
    for ($i = 0; $i -lt $Lines.Count; $i++) {
        $line = $Lines[$i]
        $cut = $line.IndexOf('  ')
        if ($cut -lt 0) { $state = $line } else { $state = $line.Substring($cut + 2) }
        if (($state -ne $previous) -or ($i -eq $Lines.Count - 1)) {
            if ($same -gt 0) { Say ('        ... {0} look(s) more that say the same' -f $same); $same = 0 }
            Say ('        ' + $line)
            $previous = $state
        }
        else { $same++ }
    }
    Say ('      {0} looks in all, every one stamped when it was made' -f $Lines.Count)
}
# Seconds between the moment the command was given and the first look after
# it that shows an entry with an address; nothing when no look after it
# does. The record of a device that is not present is an entry too, without
# an address; it is not the adapter.
function First-Seen-After([string[]]$Lines, [DateTime]$Given) {
    foreach ($line in $Lines) {
        if ($line -notmatch '^(\d\d:\d\d:\d\d\.\d\d\d)  .* withaddress=(\d+)$') { continue }
        $at = [TimeSpan]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
        if ($at -gt $Given.TimeOfDay -and [int]$Matches[2] -gt 0) { return ($at - $Given.TimeOfDay).TotalSeconds }
    }
    return $null
}
# Whether a look between two moments shows an entry with an address.
function Listed-Between([string[]]$Lines, [DateTime]$From, [DateTime]$To) {
    foreach ($line in $Lines) {
        if ($line -notmatch '^(\d\d:\d\d:\d\d\.\d\d\d)  .* withaddress=(\d+)$') { continue }
        $at = [TimeSpan]::Parse($Matches[1], [Globalization.CultureInfo]::InvariantCulture)
        if ($at -ge $From.TimeOfDay -and $at -le $To.TimeOfDay -and [int]$Matches[2] -gt 0) { return $true }
    }
    return $false
}

# Starts the service and gives the command the moment the log of the server
# says "Creating adapter". What was measured is left in $script:Last.
function Start-And-Hit([string]$Case, [string]$Title, [ValidateSet('down', 'stop')][string]$Command) {
    Say ''
    Say ('--- {0}: {1}' -f $Case, $Title)
    $offset = Log-Length
    # Made ready before the start, so that the command itself takes no time
    # to get ready.
    $controller = Get-Service -Name tuntap
    $startInfo = $null
    if ($Command -eq 'down') {
        $startInfo = [Diagnostics.ProcessStartInfo]::new($Cli, 'down')
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
    }
    $m = @{ case = $Case; command = $Command; exitCode = $null }
    $script:TimelineErrors = @()
    $script:OddEntries = @()
    $t = Start-Timeline
    $failure = $null
    try {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $controller.Refresh()
        $controller.Start()
        $startedAt = [DateTime]::UtcNow
        $seen = $false
        while ($clock.Elapsed.TotalSeconds -lt 60) {
            if ((Log-From $offset) -match 'Creating adapter') { $seen = $true; break }
            Start-Sleep -Milliseconds 5
        }
        if (-not $seen) { throw 'the log did not say "Creating adapter" in 60 seconds' }
        $seenAt = [DateTime]::UtcNow
        $seenAfter = $clock.Elapsed.TotalSeconds
        $process = $null
        if ($Command -eq 'stop') { $controller.Stop(); $what = 'the stop' }
        else { $process = [Diagnostics.Process]::Start($startInfo); $what = '"down"' }
        $givenAt = [DateTime]::UtcNow
        $givenAfter = $clock.Elapsed.TotalSeconds
        $text = ''
        if ($Command -eq 'stop') { $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60)) }
        else {
            if (-not $process.WaitForExit(60000)) { $process.Kill(); throw '"down" did not end in 60 seconds' }
            $text = $process.StandardOutput.ReadToEnd() + $process.StandardError.ReadToEnd()
            $m.exitCode = $process.ExitCode
            $process.Dispose()
        }
        $endedAt = [DateTime]::UtcNow
        $endedAfter = $clock.Elapsed.TotalSeconds
        $clock.Stop()

        $m.seenAfter = $seenAfter
        $m.givenAfterSeen = $givenAfter - $seenAfter
        $m.commandSeconds = $endedAfter - $givenAfter
        $m.endedAfterSeen = $endedAfter - $seenAfter
        Say ('the service is started at {0} (ServiceController.Start, which returns at once)' -f ($startedAt.ToString('HH:mm:ss.fff')))
        Say ('{0}: the log says "Creating adapter", seen {1:0.000} s after the start' -f ($seenAt.ToString('HH:mm:ss.fff')), $seenAfter)
        Say ('{0}: {1} is given, {2:0.000} s after that' -f ($givenAt.ToString('HH:mm:ss.fff')), $what, $m.givenAfterSeen)
        Say ('{0}: {1} is over: it took {2:0.000} s, and ended {3:0.000} s after "Creating adapter" was seen' -f ($endedAt.ToString('HH:mm:ss.fff')), $what, $m.commandSeconds, $m.endedAfterSeen)

        $a = Adapters
        $m.withAddressAtOnce = @($a | Where-Object { With-AnAddress $_ }).Count
        $m.namesAtOnce = (@($a | ForEach-Object { '{0}/{1}' -f $_.Name, $_.OperationalStatus }) -join '; ')
        State-Line 'at once after the command'
        # The first looks after that, one by one: what the entries are.
        for ($look = 0; $look -lt 8; $look++) { Say ('      ' + (Describe-Entries)) }
        Start-Sleep -Seconds 5
        $a = Adapters
        $m.withAddressLater = @($a | Where-Object { With-AnAddress $_ }).Count
        State-Line 'five seconds after the command'
        $m.presentLater = Devices-Present
        Say ('devices of the adapter that are present, five seconds after the command: {0}' -f $m.presentLater)
        $m.serviceAfter = Service
        $m.upAfter = Config-Up
        Say ('config.json: up={0}' -f $m.upAfter)
    }
    catch { $failure = $_ }
    $lines = Stop-Timeline $t
    Say 'what the list of interfaces had for tuntap, looked at by a second thread (UTC):'
    Show-Timeline $lines
    foreach ($one in $script:TimelineErrors) { Say ('      ' + $one) }
    foreach ($one in $script:OddEntries) { Say ('      odd, and skipped: ' + $one) }
    Show-Log $offset
    if ($Command -eq 'down') { foreach ($oneLine in @($text -split '\r?\n' | Where-Object { $_ -ne '' })) { Say ('      ' + $oneLine) } }
    if ($failure) { throw $failure }
    # From the timeline: was the call still going on when the command came?
    # No look shows an entry with an address until after the command was
    # given, and a look shows the adapter then: so Wintun was still making it
    # when the command came.
    $m.listedBeforeGiven = Listed-Between $lines $startedAt $givenAt
    $m.firstSeenAfter = First-Seen-After $lines $givenAt
    $m.inside = $null
    if ($m.listedBeforeGiven) { $m.inside = $false }
    elseif ($null -ne $m.firstSeenAfter) { $m.inside = $true }
    if ($m.inside -eq $false) { $m.how = 'the list showed the adapter already when the command was given, so this case does not show the command inside the call' }
    elseif ($m.inside -eq $true) { $m.how = ('the list showed the adapter for the first time {0:0.000} s after the command was given, so the call was still going on' -f $m.firstSeenAfter) }
    else { $m.how = 'no look after the command showed the adapter, so it is not known whether the call was still going on' }
    Say ('was the call still going on when the command came? {0}' -f $m.how)
    $script:Last = $m
}
# Says whether the case went as it must, from what was measured.
function Verdict([string]$Case, [string]$Command) {
    $m = $script:Last
    if ($m.inside -eq $true) { $script:InsideCount++ }
    $bad = @()
    if ($m.commandSeconds -ge 30) { $bad += ('the command took {0:0.000} s, not under 30 s' -f $m.commandSeconds) }
    if ($m.withAddressAtOnce -ne 0) { $bad += ('an adapter with an address is there right after the command ({0})' -f $m.namesAtOnce) }
    if ($m.withAddressLater -ne 0 -or $m.presentLater -ne 0) {
        $bad += ('five seconds later: {0} entry/entries with an address, {1} device(s) present' -f $m.withAddressLater, $m.presentLater)
    }
    if ($Command -eq 'stop') {
        if ($m.serviceAfter -ne 'Stopped') { $bad += ('the service is {0}, not Stopped' -f $m.serviceAfter) }
        if (-not $m.upAfter) { $bad += 'config.json does not say up any more' }
    }
    else {
        if ($m.serviceAfter -ne 'Running') { $bad += ('the service is {0}, not Running' -f $m.serviceAfter) }
        if ($m.upAfter) { $bad += 'config.json still says up' }
        if ($m.exitCode -ne 0) { $bad += ('"down" ended with exit code {0}' -f $m.exitCode) }
    }
    if ($bad.Count -eq 0) {
        return ('VERDICT case {0}: as it must be. {1} was given {2:0.000} s after the log said "Creating adapter", and took {3:0.000} s; {4}; no adapter is left; the service is {5}; config.json says up={6}.' -f `
            $Case, $Command, $m.givenAfterSeen, $m.commandSeconds, $m.how, $m.serviceAfter, $m.upAfter)
    }
    $script:AllOk = $false
    return ('VERDICT case {0}: NOT as it must be: {1}' -f $Case, ($bad -join '; '))
}

Say '=== R1-08, inside the call that makes the adapter'
State-Line 'before'
$loopbackBefore = Loopback-State
$script:AllOk = $true
$script:InsideCount = 0

Prepare-Stopped
Start-And-Hit '1' 'the address is free; "down" comes the moment the log says "Creating adapter"' 'down'
Say (Verdict '1' 'down')
Prepare-Stopped
Start-And-Hit '2' 'the address is free; a stop comes the moment the log says "Creating adapter"' 'stop'
Say (Verdict '2' 'stop')

$held = $false
try {
    Prepare-Stopped
    Take-TheAddress
    $held = $true
    Start-And-Hit '3' 'the address is taken on the loopback interface; a stop comes the moment the log says "Creating adapter"' 'stop'
    Say (Verdict '3' 'stop')
    if ((Service) -ne 'Stopped') { throw 'after a stop the service must be stopped' }
    # The service is stopped, as after a case 2: Windows starts it, as at a boot.
    Start-And-Hit '4' 'the address is still taken; the service is started, and "down" comes the moment the log says "Creating adapter"' 'down'
    Say (Verdict '4' 'down')
}
finally {
    if ($held) { TakeTheAddressOff }
}

Say ''
Say ('the four cases are as they must be: {0}; the command came inside the call in {1} of them' -f $script:AllOk, $script:InsideCount)
Say '--- the address is free again: up'
$loopbackAfter = Loopback-State
$difference = @(Compare-Object $loopbackBefore $loopbackAfter)
Say ('the loopback interface is as it was before: {0} ({1} lines of difference)' -f ($difference.Count -eq 0), $difference.Count)
if ((Service) -ne 'Running') { Start-TheService }
Bring-Up
State-Line 'after up'
if (-not (Has-TheAddress)) { throw 'after up there must be one adapter with its address' }
Say '=== end'
if (-not $script:AllOk) { throw 'a case is not as it must be' }
