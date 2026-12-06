# r1-run.ps1 : the acceptance of R1 by hand on this machine, in one
# command. It starts itself with the high token of an administrator (the
# account must be an administrator; UAC asks, or does not), gets the
# tools (get-tools.ps1), and then runs every step through r1-step.ps1:
# each with a transcript in the folder of the evidence (a header that
# says who ran what, every line the step wrote, and its exit code), and
# lines in the log of the run. A step that fails stops the run, and
# FAILED.txt names it. Nothing is written into the repository.
#
#   r1-run.ps1 -Phase before [-Reboot]    the rows and the measurements,
#                                         on a machine that has nothing of
#                                         tuntap on it. With -Reboot, the
#                                         machine is restarted at the end
#                                         (row 5): the watch of 16 minutes
#                                         runs from the start of Windows,
#                                         before anybody signs in.
#   r1-run.ps1 -Phase after               after the reboot: waits for the
#                                         end of the watch, reads what it
#                                         wrote, puts the audit policy
#                                         back, and writes down the state.
#
#   -Evidence <folder>   the transcripts; R1_EVIDENCE in the environment, or C:\r1-evidence
#   -Tools <folder>      PowerShell 7 and Go; R1_TOOLS in the environment, or C:\r1-tools
#   -From <step>         go on where a run stopped: begin with that step
#                        (the names are in this file, and in the log)
#   -Until <step>        stop after that step, as over (to try the run, or
#                        to split it); -From goes on after it
#   -Wait                not elevated: wait for the end, and show the log
#   -StepMinutes <n>     how long one step may take (25); a longer one is ended
#   -WaitMinutes <n>     after the reboot: how long to wait for the end of the watch (40)
#
# The run is over when DONE-before.txt or DONE-after.txt is there, and it
# stopped when FAILED.txt is there; all three in the folder of the
# evidence. The log of the run is r1-run-<phase>.log there, and the
# summary of the steps SUMMARY-<phase>.txt.
#
# The before phase takes about an hour, the watch after the reboot 16
# minutes, the after phase a few minutes.
#
# Row 5 is the real reboot here. The step "reboot-not-possible" of the
# acceptance script is for a runner, and is not run.
#
# Windows PowerShell 5.1 (PowerShell 7 is got first, and runs the steps).
param(
    [Parameter(Mandatory = $true)][ValidateSet('before', 'after')][string]$Phase,
    [switch]$Reboot,
    [string]$Evidence = $(if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }),
    [string]$Tools = $(if ($env:R1_TOOLS) { $env:R1_TOOLS } else { 'C:\r1-tools' }),
    [string]$From = '',
    [string]$Until = '',
    [switch]$Wait,
    [int]$StepMinutes = 25,
    [int]$WaitMinutes = 40,
    # Given by the start that is not elevated to the start with the high token.
    [switch]$Elevated
)
$ErrorActionPreference = 'Continue'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$logName = "r1-run-$Phase.log"

if (-not $Elevated -and -not $admin) {
    # ---------------------------------------------------------- not elevated
    # The places must be said absolute: the process with the high token
    # starts in C:\Windows\System32.
    $Evidence = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Evidence)
    $Tools = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Tools)
    $me = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PSCommandPath)
    if ($Phase -eq 'before' -and -not $From -and (Test-Path -LiteralPath (Join-Path $Evidence $logName))) {
        "$Evidence has a run already ($logName is there): go on there with -From <step>, or give another folder with -Evidence."
        exit 2
    }
    # Start-Process does not quote an element with a space in it: the
    # paths are quoted here.
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$me`"", '-Phase', $Phase,
        '-Evidence', "`"$Evidence`"", '-Tools', "`"$Tools`"", '-Elevated',
        '-StepMinutes', "$StepMinutes", '-WaitMinutes', "$WaitMinutes")
    if ($Reboot) { $arguments += '-Reboot' }
    if ($From) { $arguments += @('-From', $From) }
    if ($Until) { $arguments += @('-Until', $Until) }
    $start = @{ FilePath = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
        ArgumentList = $arguments; Verb = 'RunAs'; PassThru = $true; WindowStyle = 'Hidden' }
    if ($Wait) { $start.Wait = $true }
    "R1 by hand, phase $Phase, as $env:USERDOMAIN\$env:USERNAME; the evidence goes to $Evidence"
    try { $proc = Start-Process @start }
    catch {
        "the run could not be started with the high token of an administrator: $($_.Exception.Message)"
        exit 3
    }
    if ($Wait) {
        if (Test-Path -LiteralPath (Join-Path $Evidence $logName)) { Get-Content -LiteralPath (Join-Path $Evidence $logName) }
        "exit code of the run: $($proc.ExitCode)"
        exit $proc.ExitCode
    }
    "it runs now with the high token of an administrator (process $($proc.Id)); nothing more is shown here."
    "the log of the run: $(Join-Path $Evidence $logName)"
    "over: DONE-$Phase.txt   stopped: FAILED.txt   (both in $Evidence)"
    exit 0
}

# ------------------------------------------------------------- elevated
if (-not $admin) {
    "this is not running with the high token of an administrator (the parameter -Elevated is for the start of the run itself)"
    exit 4
}
$here = $PSScriptRoot
$repo = (Resolve-Path -LiteralPath (Join-Path $here '..\..')).Path
$acc = Join-Path $repo '.github\windows-acceptance.ps1'
$stepPs1 = Join-Path $here 'r1-step.ps1'
$pre = Join-Path $Evidence 'pre-reboot'
$post = Join-Path $Evidence 'post-reboot'
$stepLogs = Join-Path $Evidence 'step-logs'
$log = Join-Path $Evidence $logName
$script:pwsh = $null
$script:results = [Collections.Generic.List[object]]::new()
$script:stoppedEarly = $false

function Need-Dir([string]$Path) { if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null } }
Need-Dir $Evidence
Need-Dir $pre
Need-Dir $stepLogs
$script:writer = [IO.StreamWriter]::new($log, $true, [Text.UTF8Encoding]::new($false))
$script:writer.AutoFlush = $true

function Note([string]$Text) {
    $line = '{0} (UTC)  {1}' -f [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss'), $Text
    $script:writer.WriteLine($line)
    # For a run from a PowerShell window with the high token: the hidden
    # start shows nothing of it.
    Write-Host $line
}
function In-Quotes([string]$Text) { return '"' + $Text + '"' }
function Script-Arguments([string]$Name, [string]$Rest = '') {
    $a = '-NoProfile -ExecutionPolicy Bypass -File ' + (In-Quotes (Join-Path $here $Name))
    if ($Rest) { $a += ' ' + $Rest }
    return $a
}
function Acceptance-Arguments([string]$StepName) { return '-NoProfile -ExecutionPolicy Bypass -File ' + (In-Quotes $acc) + ' -Step ' + $StepName }
# The two kinds of a step of the plan: -File is under pre-reboot unless
# it is absolute.
function Of-Script([string]$Key, [string]$File, [string]$Name, [string]$ScriptName, [string]$Rest = '') {
    return @{ kind = 'step'; key = $Key; file = $File; name = $Name; exe = $script:pwsh; arguments = (Script-Arguments $ScriptName $Rest) }
}
function Of-Acceptance([string]$Key, [string]$File, [string]$Name, [string]$StepName) {
    return @{ kind = 'step'; key = $Key; file = $File; name = $Name; exe = $script:pwsh; arguments = (Acceptance-Arguments $StepName) }
}

function Write-Summary([string]$How) {
    $lines = @("R1 by hand on $env:COMPUTERNAME, phase $Phase, $How, $([DateTime]::UtcNow.ToString('o')) (UTC)")
    $lines += 'exit code   seconds   step                  transcript'
    foreach ($r in $script:results) { $lines += ('{0,-10} {1,8}   {2,-20}   {3}' -f $r.code, $r.seconds, $r.key, $r.file) }
    $lines | Set-Content -LiteralPath (Join-Path $Evidence "SUMMARY-$Phase.txt") -Encoding UTF8
}
function Stop-Run([string]$Key, [int]$Code) {
    $text = 'the run ({0}) stopped at {1}, exit code {2}, {3} (UTC). The transcript of the step is in the folder of the evidence, and the steps before it in the log and in SUMMARY-{0}.txt. To go on from there: -Phase {0} -From {1}' -f $Phase, $Key, $Code, [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss')
    Write-Summary 'stopped'
    $text | Set-Content -LiteralPath (Join-Path $Evidence 'FAILED.txt') -Encoding UTF8
    Note ('STOPPED at {0}: exit code {1}' -f $Key, $Code)
    Note '=== end of the run (stopped)'
    $script:writer.Dispose()
    exit 1
}

# Starts one step (r1-step.ps1 under PowerShell 7) and does not wait.
function Start-Step([string]$Key, [string]$File, [string]$Name, [string]$Exe, [string]$Arguments) {
    $out = $File
    if (-not [IO.Path]::IsPathRooted($out)) { $out = Join-Path $pre $out }
    Need-Dir (Split-Path -Parent $out)
    $specPath = Join-Path $stepLogs "step-$Key.json"
    $spec = [pscustomobject][ordered]@{ name = $Name; out = $out; exe = $Exe; arguments = $Arguments; folder = $repo; noBuildEnvironment = $false }
    ($spec | ConvertTo-Json) | Set-Content -LiteralPath $specPath -Encoding UTF8
    Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
    Note ('{0}: {1}' -f $Key, $Name)
    Note ('    {0} {1}' -f $Exe, $Arguments)
    $proc = Start-Process -FilePath $script:pwsh -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (In-Quotes $stepPs1),
        '-SpecPath', (In-Quotes $specPath), '-Evidence', (In-Quotes $Evidence), '-Tools', (In-Quotes $Tools)) -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $stepLogs "$Key.out.txt") -RedirectStandardError (Join-Path $stepLogs "$Key.err.txt")
    # The handle is taken hold of here: without -Wait, Windows PowerShell
    # 5.1 gives no exit code of a process once it has ended (seen: empty).
    $null = $proc.Handle
    return @{ key = $Key; file = $File; proc = $proc; began = (Get-Date); out = $out }
}
# Waits for a step; a step that takes longer than Minutes is ended, with
# what it started.
function Wait-Step($Run, [int]$Minutes) {
    if (-not $Run.proc.WaitForExit($Minutes * 60 * 1000)) {
        & (Join-Path $env:SystemRoot 'System32\taskkill.exe') /F /T /PID $Run.proc.Id 2>&1 | Out-Null
        $seconds = [int]((Get-Date) - $Run.began).TotalSeconds
        Note ('{0}: it did not end in {1} minutes, and is ended with what it started' -f $Run.key, $Minutes)
        $script:results.Add([pscustomobject]@{ key = $Run.key; file = $Run.file; code = 'ended'; seconds = $seconds })
        return 99
    }
    $Run.proc.WaitForExit()
    $code = $Run.proc.ExitCode
    $seconds = [int]((Get-Date) - $Run.began).TotalSeconds
    $end = ''
    if (Test-Path -LiteralPath $Run.out) { $end = @(Get-Content -LiteralPath $Run.out | Where-Object { $_ -like '=== end*' } | Select-Object -Last 1) -join ' ' }
    Note ('{0}: exit code {1}; {2} seconds' -f $Run.key, $code, $seconds)
    if ($end) { Note ('    {0}' -f $end) }
    $err = Join-Path $stepLogs "$($Run.key).err.txt"
    if ((Test-Path -LiteralPath $err) -and (Get-Item -LiteralPath $err).Length -gt 0) {
        Note '    what the step wrote to its error output, outside its transcript:'
        Get-Content -LiteralPath $err | ForEach-Object { Note ('      ' + $_) }
    }
    $script:results.Add([pscustomobject]@{ key = $Run.key; file = $Run.file; code = $code; seconds = $seconds })
    return $code
}
function Wait-File($Item) {
    $t = Get-Date
    $deadline = $t.AddMinutes($Item.minutes)
    Note ('{0}: waiting for {1}, till {2} (UTC) at the latest' -f $Item.key, $Item.file, $deadline.ToUniversalTime().ToString('HH:mm:ss'))
    while (-not (Test-Path -LiteralPath $Item.file)) {
        if ((Get-Date) -gt $deadline) {
            $seconds = [int]((Get-Date) - $t).TotalSeconds
            Note ('{0}: {1} did not come in {2} minutes' -f $Item.key, $Item.file, $Item.minutes)
            $script:results.Add([pscustomobject]@{ key = $Item.key; file = $Item.file; code = 'not come'; seconds = $seconds })
            return 98
        }
        Start-Sleep -Seconds 10
    }
    $seconds = [int]((Get-Date) - $t).TotalSeconds
    Note ('{0}: {1} is there, after {2} seconds' -f $Item.key, $Item.file, $seconds)
    $script:results.Add([pscustomobject]@{ key = $Item.key; file = $Item.file; code = 0; seconds = $seconds })
    return 0
}
function Run-Plan([object[]]$Plan) {
    $begun = (-not $From)
    foreach ($item in $Plan) {
        if (-not $begun) {
            if ($item.key -ne $From) { continue }
            $begun = $true
            Note ('going on from {0}' -f $From)
        }
        $code = 0
        switch ($item.kind) {
            'step' { $code = Wait-Step (Start-Step $item.key $item.file $item.name $item.exe $item.arguments) $StepMinutes }
            'pair' {
                # Two next to each other: the first is started and not
                # waited for, the second is. The first writes a file that
                # the second waits for at its beginning, so what is there
                # of an earlier run is taken away first.
                if (Test-Path -LiteralPath $item.clear) { Remove-Item -LiteralPath $item.clear -Recurse -Force }
                $first = Start-Step ($item.key + '-watch') $item.first.file $item.first.name $script:pwsh $item.first.arguments
                Start-Sleep -Seconds 2
                $code = Wait-Step (Start-Step $item.key $item.second.file $item.second.name $script:pwsh $item.second.arguments) $StepMinutes
                $code2 = Wait-Step $first 15
                if ($code -eq 0) { $code = $code2 }
            }
            'wait' { $code = Wait-File $item }
            default { Note "nothing is known for a step of the kind $($item.kind)"; $code = 1 }
        }
        if ($code -ne 0) { Stop-Run $item.key $code }
        if ($Until -and $item.key -eq $Until) { $script:stoppedEarly = $true; Note ('stopped after {0}, as asked (-Until)' -f $Until); return }
    }
    if (-not $begun) {
        $keys = @($Plan | ForEach-Object { $_.key })
        Note ('-From {0} names no step of this phase. The steps are: {1}' -f $From, ($keys -join ', '))
        Write-Summary 'stopped'
        "the run ({0}) did not begin: -From {1} names no step of this phase. The steps are: {2}" -f $Phase, $From, ($keys -join ', ') | Set-Content -LiteralPath (Join-Path $Evidence 'FAILED.txt') -Encoding UTF8
        $script:writer.Dispose()
        exit 2
    }
}
function Get-TheTools {
    $out = Join-Path $Evidence 'get-tools.txt'
    $t = Get-Date
    $get = Join-Path $here 'get-tools.ps1'
    $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $ps51 -NoProfile -ExecutionPolicy Bypass -File $get -Tools $Tools *> $out
    $code = $LASTEXITCODE
    if (Test-Path -LiteralPath $out) { Get-Content -LiteralPath $out | ForEach-Object { Note ('    tools | ' + $_) } }
    $seconds = [int]((Get-Date) - $t).TotalSeconds
    Note ('get-tools: exit code {0}; {1} seconds' -f $code, $seconds)
    $script:results.Add([pscustomobject]@{ key = 'get-tools'; file = 'get-tools.txt'; code = $code; seconds = $seconds })
    $script:pwsh = Join-Path $Tools 'PowerShell-7.7.0\pwsh.exe'
    if ($code -ne 0) { Stop-Run 'get-tools' $code }
    if (-not (Test-Path -LiteralPath $script:pwsh)) { Note "there is no $($script:pwsh)"; Stop-Run 'get-tools' 1 }
}
function Finish([string]$What) {
    Write-Summary 'over'
    "DONE $([DateTime]::UtcNow.ToString('o')) (UTC). $What" | Set-Content -LiteralPath (Join-Path $Evidence "DONE-$Phase.txt") -Encoding UTF8
    Note ('=== end of the run, over: {0}' -f $What)
    Note ('the summary: {0}' -f (Join-Path $Evidence "SUMMARY-$Phase.txt"))
}

Remove-Item -LiteralPath (Join-Path $Evidence 'FAILED.txt'), (Join-Path $Evidence "DONE-$Phase.txt") -Force -ErrorAction SilentlyContinue
Push-Location $repo
$head = "$(& git rev-parse HEAD 2>&1)"
$branch = "$(& git rev-parse --abbrev-ref HEAD 2>&1)"
$dirty = @(& git status --porcelain 2>&1).Count
Pop-Location
$os = Get-CimInstance Win32_OperatingSystem
Note ('=== R1 by hand, phase {0}, on {1} ({2}, build {3}); as {4}' -f $Phase, $env:COMPUTERNAME, $os.Caption, (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber, [Security.Principal.WindowsIdentity]::GetCurrent().Name)
Note ('the repository: {0}, branch {1}, HEAD {2}, changed files in the working tree: {3}' -f $repo, $branch, $head, $dirty)
Note ('the evidence: {0}; the tools: {1}' -f $Evidence, $Tools)
Get-TheTools

if ($Phase -eq 'before') {
    $plan = @(
        # The provenance writes its own file, line by line (it is not the
        # transcript of the step, which r1-step.ps1 has open).
        (Of-Script 'provenance' '00-provenance.txt' 'the machine, how it came to be, and that nothing of tuntap is on it' 'r1-provenance.ps1' ('-Out ' + (In-Quotes (Join-Path $pre '00-machine-before.txt')))),
        (Of-Script 'parse' '01-parse.txt' 'every script parses, under 7 and under 5.1; their hashes' 'r1-parse-all.ps1'),
        (Of-Acceptance 'self-check' '02-self-check.txt' 'the acceptance script checks itself' 'self-check'),
        @{ kind = 'step'; key = 'build'; file = '03-build.txt'; name = 'the build for windows/amd64'; exe = 'go'; arguments = 'run ./tools/build -os windows -arch amd64' },
        (Of-Script 'build-hashes' '03-build-hashes.txt' 'what was built, from which commit, and with which build settings' 'r1-build-hashes.ps1'),
        @{ kind = 'step'; key = 'tools-check'; file = '04-tools-check.txt'; name = 'the checks of the repository (tools/check)'; exe = 'go'; arguments = 'run ./tools/check' },
        (Of-Acceptance 'unit-tests' '05-unit-tests.txt' 'the Windows-only unit tests' 'unit-tests'),
        (Of-Acceptance 'machine' '06-machine.txt' 'the machine' 'machine'),
        (Of-Acceptance 'files' '07-files.txt' 'the program files go to Program Files' 'files'),
        (Of-Script 'files-hashes' '07-files-hashes.txt' 'what is installed, against what was built; who may change it' 'r1-files-hashes.ps1'),
        (Of-Acceptance 'install' '10-install.txt' 'row 1, install' 'install'),
        (Of-Script 'state-after-install' '11-state-after-install.txt' 'the state after the install (row 1)' 'r1-state.ps1' ('-Title ' + (In-Quotes 'the state after the install (row 1)') + ' -WithLog')),
        (Of-Acceptance 'startup-failure' '20-startup-failure.txt' 'R1-07, a server that fails before it is ready' 'startup-failure'),
        @{ kind = 'pair'; key = 'linger'; clear = (Join-Path $pre 'watch-linger')
            first = @{ file = '21-linger-watch.txt'; name = 'the watch next to the measurement of the linger (6 minutes)'; arguments = (Script-Arguments 'r1-watch.ps1' ('-Out ' + (In-Quotes (Join-Path $pre 'watch-linger')) + ' -Minutes 6')) }
            second = @{ file = '21-linger.txt'; name = 'how long the entry of tuntap stays in the list after a stop by the book'; arguments = (Script-Arguments 'r1-linger.ps1') } },
        (Of-Script 'linger-cycles' '22-linger-cycles.txt' 'ten stops and starts: every stop looked at from four places at once' 'r1-linger-cycles.ps1'),
        (Of-Script 'linger-crash' '23-linger-crash.txt' 'a crash, twenty seconds, and uninstall: who keeps an entry of tuntap' 'r1-linger-crash.ps1'),
        (Of-Acceptance 'down-up' '30-down-up.txt' 'row 2, down and up' 'down-up'),
        (Of-Acceptance 'kill-restart' '31-kill-restart.txt' 'row 3, the process of the service is killed' 'kill-restart'),
        (Of-Acceptance 'reinstall' '32-reinstall.txt' 'R1-04, install again over a running service' 'reinstall'),
        (Of-Acceptance 'address-conflict' '33-address-conflict.txt' 'R1-03, another adapter has the address' 'address-conflict'),
        (Of-Acceptance 'standard-user' '34-standard-user.txt' 'row 4, a standard user' 'standard-user'),
        (Of-Script 'r1-08-controlled' '40-r1-08-controlled.txt' 'R1-08: a stop during the wait for the adapter' 'r1-08-controlled.ps1'),
        (Of-Script 'r1-08-inflight' '41-r1-08-inflight.txt' 'R1-08: a stop inside the call that brings the adapter up' 'r1-08-inflight.ps1'),
        (Of-Acceptance 'uninstall' '50-uninstall.txt' 'row 6, uninstall' 'uninstall'),
        (Of-Acceptance 'service-test' '51-service-test.txt' 'the opt-in test of the real service' 'service-test'),
        (Of-Acceptance 'cleanup' '52-cleanup.txt' 'the log of the server, and cleaning up' 'cleanup'),
        (Of-Acceptance 'install-again' '60-install-again.txt' 'installed again, for the reboot of row 5' 'install'),
        (Of-Script 'state-before-reboot' '70-state-before-reboot.txt' 'the state before the reboot' 'r1-state.ps1' '-Title before-the-reboot -WithLog'),
        (Of-Script 'watch-system-test' '71-watch-system-test.txt' 'the watch tried as SYSTEM for one minute' 'r1-task-register.ps1' '-Test'),
        (Of-Script 'events-test' '72-events-test.txt' 'the lines of the events script, tried' 'r1-events-test.ps1'),
        (Of-Script 'audit-on' '73-audit-on.txt' 'on: Windows writes down every program that starts and ends, and every write in the key of the service' 'r1-audit-on.ps1'),
        (Of-Script 'task-register' '74-task-register.txt' 'the task that starts the watch at the next start of Windows' 'r1-task-register.ps1')
    )
    Run-Plan $plan
    if ($script:stoppedEarly) { Finish ('stopped after {0}, as asked. The reboot is not made; the steps after it are not run: -From <step> runs them.' -f $Until); $script:writer.Dispose(); exit 0 }
    if ($Reboot) {
        # What the watch wrote after an earlier start of Windows is not
        # put away silently: it is named to this boot.
        if (Test-Path -LiteralPath $post) {
            $oldName = 'post-reboot-before-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
            Rename-Item -LiteralPath $post -NewName $oldName
            Note ('the folder of the watch of an earlier boot is now {0}' -f (Join-Path $Evidence $oldName))
        }
        Finish 'the machine is restarted now (row 5). Sign in over RDP about a minute after it begins to boot again, as on Windows 11, and leave the machine alone: the watch runs 16 minutes from the start of Windows. Then: r1-run.ps1 -Phase after'
        $shutdown = Join-Path $env:SystemRoot 'System32\shutdown.exe'
        & $shutdown /r /t 8 /f /d p:4:1 /c R1_of_tuntap_reboot_of_row_5
        Note ('shutdown.exe /r: exit code {0}; the machine restarts 8 seconds after the call' -f $LASTEXITCODE)
    }
    else {
        Finish 'the reboot is not made. The task r1-watch starts the watch at the next start of Windows: restart the machine by hand when it is to be made (it is row 5), sign in over RDP about a minute after it begins to boot, and leave the machine alone for 16 minutes. Then: r1-run.ps1 -Phase after'
    }
}
else {
    Need-Dir $post
    $done = Join-Path $post 'DONE.txt'
    if (Test-Path -LiteralPath $done) {
        # The end of the watch of an earlier boot is not the end of this one.
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        if ((Get-Item -LiteralPath $done).LastWriteTime -lt $boot) {
            Rename-Item -LiteralPath $done -NewName ('DONE-of-an-earlier-boot-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
            Note ('a DONE.txt of an earlier boot (before {0}, local time) is put aside' -f $boot)
        }
    }
    $plan = @(
        @{ kind = 'wait'; key = 'watch'; file = $done; minutes = $WaitMinutes },
        (Of-Script 'post-analyze' (Join-Path $Evidence 'post-reboot-analysis.txt') 'what the watch wrote after the reboot, in a short form' 'post-analyze.ps1'),
        (Of-Script 'restore' (Join-Path $post '01-restore.txt') 'the audit policy, the size of the Security log and the task, put back' 'r1-restore.ps1'),
        (Of-Script 'state-after-reboot' (Join-Path $post '02-state-after-the-reboot.txt') 'the state after the reboot (row 5)' 'r1-state.ps1' '-Title after-the-reboot -WithLog')
    )
    Run-Plan $plan
    if (-not $script:stoppedEarly) {
        $result = Join-Path $post 'RESULT.txt'
        if (Test-Path -LiteralPath $result) {
            Note 'what the watch says of the reboot (RESULT.txt):'
            Get-Content -LiteralPath $result | ForEach-Object { Note ('    ' + $_) }
        }
    }
    Finish $(if ($script:stoppedEarly) { 'stopped after {0}, as asked.' -f $Until } else { 'the transcripts are read; what the record of R1 is to say is written by hand from them' })
}
$script:writer.Dispose()
exit 0
