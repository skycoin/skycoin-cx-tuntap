# r1-watch-events.ps1 : runs from r1-watch.ps1 after the reboot. Writes
# down when Windows makes, changes or takes away the service "tuntap" and
# the process "tuntap-server.exe", with the time Windows gives for it
# (WMI events, asked every second). Windows PowerShell 5.1, as SYSTEM.
#
#   r1-watch-events.ps1 -Out <file> -Parent <process id of r1-watch.ps1>
# It ends when its parent is gone.
#
# The process changes all the time (its times of the processor, its
# memory), so a change of the process is not written: only when it is
# made and when it is gone. A change of the service is written.
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [Parameter(Mandatory = $true)][int]$Parent
)
$ErrorActionPreference = 'Continue'
$writer = [IO.StreamWriter]::new($Out, $true, [Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true
function Say([string]$Text) { $script:writer.WriteLine(('{0} (UTC)  {1}' -f [DateTime]::UtcNow.ToString('o'), $Text)) }

function Text($Value) { if ($null -eq $Value) { return '' } else { return "$Value" } }
function When($Value) {
    # The time Windows gives is local time, with the offset of the zone.
    try { return ([System.Management.ManagementDateTimeConverter]::ToDateTime("$Value")).ToUniversalTime().ToString('HH:mm:ss.fff') + ' UTC' }
    catch { return (Text $Value) }
}
function Describe($Instance, [string]$Kind) {
    if ($null -eq $Instance) { return $Kind + ': none' }
    try {
        if ($Kind -eq 'service') {
            return ('service: State={0} ProcessId={1} StartMode={2} ExitCode={3} StartName={4} PathName={5}' -f `
                (Text $Instance.State), (Text $Instance.ProcessId), (Text $Instance.StartMode), (Text $Instance.ExitCode), (Text $Instance.StartName), (Text $Instance.PathName))
        }
        return ('process: ProcessId={0} ParentProcessId={1} SessionId={2} Created={3} ExecutablePath={4} CommandLine={5}' -f `
            (Text $Instance.ProcessId), (Text $Instance.ParentProcessId), (Text $Instance.SessionId), (When $Instance.CreationDate), (Text $Instance.ExecutablePath), (Text $Instance.CommandLine))
    }
    catch { return ($Kind + ': not read: {0}' -f $_.Exception.Message) }
}

Say ('watch for events of the service and of the process; parent {0}' -f $Parent)
$watchers = @()
$names = @('service', 'process')
try {
    $watchers += [System.Management.ManagementEventWatcher]::new(
        "SELECT * FROM __InstanceOperationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Service' AND TargetInstance.Name = 'tuntap'")
    $watchers += [System.Management.ManagementEventWatcher]::new(
        "SELECT * FROM __InstanceOperationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'tuntap-server.exe'")
    foreach ($w in $watchers) { $w.Options.Timeout = [TimeSpan]::FromSeconds(2); $w.Start() }
    Say 'both watches are on'
}
catch {
    Say ('a watch could not be switched on: {0}' -f $_.Exception.Message)
}

$which = 0
# Windows gives no earlier state with an event that says that something is
# gone. So what was made last is kept, and said then.
$lastMade = @{ service = '(nothing was made since the watch began)'; process = '(nothing was made since the watch began)' }
# What is there when the watch begins is kept the same way: the service may
# have started before the task planner ran this watch.
$stamp = [DateTime]::UtcNow.ToString('HH:mm:ss.fff') + ' UTC'
try {
    foreach ($one in @(Get-WmiObject -Query "SELECT * FROM Win32_Process WHERE Name='tuntap-server.exe'" -ErrorAction Stop)) {
        $lastMade['process'] = (Describe $one 'process') + '  (there when the watch began, at ' + $stamp + ')'
    }
    foreach ($one in @(Get-WmiObject -Query "SELECT * FROM Win32_Service WHERE Name='tuntap'" -ErrorAction Stop)) {
        $lastMade['service'] = (Describe $one 'service') + '  (there when the watch began, at ' + $stamp + ')'
    }
    Say ('there when the watch began, {0}: {1}' -f $stamp, $lastMade['process'])
    Say ('there when the watch began, {0}: {1}' -f $stamp, $lastMade['service'])
}
catch { Say ('what is there now could not be read: {0}' -f $_.Exception.Message) }
while ($true) {
    if (-not (Get-Process -Id $Parent -ErrorAction SilentlyContinue)) {
        Say 'the parent is gone; this ends'
        break
    }
    if ($watchers.Count -eq 0) { Start-Sleep -Seconds 5; continue }
    $w = $watchers[$which]
    $kind = $names[$which]
    $which = ($which + 1) % $watchers.Count
    try {
        $e = $w.WaitForNextEvent()
        $name = ''
        try { $name = $e.ClassPath.ClassName } catch { }
        if ($name -eq '__InstanceCreationEvent') {
            $text = Describe $e.TargetInstance $kind
            $lastMade[$kind] = $text + '  (made at ' + [DateTime]::UtcNow.ToString('HH:mm:ss.fff') + ' UTC)'
            Say ('MADE  {0}' -f $text)
        }
        elseif ($name -eq '__InstanceDeletionEvent') {
            if ($null -eq $e.PreviousInstance) { Say ('GONE  the {0} is gone; {1}' -f $kind, $lastMade[$kind]) }
            else { Say ('GONE  it was {0}' -f (Describe $e.PreviousInstance $kind)) }
        }
        elseif ($name -eq '__InstanceModificationEvent') {
            if ($kind -eq 'service') { Say ('CHANGED  was {0}  and is {1}' -f (Describe $e.PreviousInstance $kind), (Describe $e.TargetInstance $kind)) }
        }
        else {
            Say ('other event {0}: {1}' -f $name, ($e | Out-String))
        }
    }
    catch [System.Management.ManagementException] {
        # The time of the wait is over: that is how the loop looks whether
        # its parent is still there.
    }
    catch {
        Say ('a watch said an error: {0}' -f $_.Exception.Message)
        Start-Sleep -Seconds 2
    }
}
foreach ($w in $watchers) { try { $w.Stop(); $w.Dispose() } catch { } }
Say 'end'
$writer.Dispose()
