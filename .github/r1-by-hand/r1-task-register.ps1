# r1-task-register.ps1 : makes the task that starts r1-watch.ps1 at the
# next start of Windows, as SYSTEM, whether anybody signs in or not. The
# watch takes the task away itself when it is over.
#
#   r1-task-register.ps1 -Test        a task "r1-watch-test" that runs
#                                    the watch for one minute, to try it
#                                    as SYSTEM. It is taken away here.
#   r1-task-register.ps1              the task "r1-watch" for the reboot.
#
# The folder of the evidence is R1_EVIDENCE in the environment (r1-step.ps1
# sets it), or C:\r1-evidence.
param([switch]$Test)
$ErrorActionPreference = 'Stop'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$scripts = $PSScriptRoot
$watch = Join-Path $scripts 'r1-watch.ps1'
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$testOut = Join-Path $Evidence 'pre-reboot\watch-system-test'
$name = 'r1-watch'
$argument = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $watch + '"'
$description = 'R1 of tuntap: watches the service tuntap and its adapter for 16 minutes after a start of Windows, and writes down what the logs of Windows say. Temporary: the watch takes this task away when it is over.'
if ($Test) {
    $name = 'r1-watch-test'
    # A DONE.txt of an earlier test would end the wait below at once.
    if (Test-Path -LiteralPath $testOut) { Remove-Item -LiteralPath $testOut -Recurse -Force }
    $argument += ' -Out "' + $testOut + '" -Minutes 1'
    $description = 'tries the watch of R1 as SYSTEM for one minute'
}

# Not by a delay: the start trigger has none, so the watch begins as soon
# as the task planner runs after the boot.
$action = New-ScheduledTaskAction -Execute $ps -Argument $argument
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 60) -MultipleInstances IgnoreNew
if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $name -Confirm:$false }
$null = Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description $description
"the task $name is made"
foreach ($file in 'r1-watch.ps1', 'r1-watch-events.ps1', 'r1-watch-detail.ps1') {
    $path = Join-Path $scripts $file
    '{0,-24} SHA-256 {1}' -f $file, (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}
''
Export-ScheduledTask -TaskName $name

if ($Test) {
    ''
    '--- the task is started by hand now, as the task planner would at a boot'
    $t = Get-Date
    Start-ScheduledTask -TaskName $name
    $done = Join-Path $testOut 'DONE.txt'
    while (-not (Test-Path -LiteralPath $done) -and ((Get-Date) - $t).TotalSeconds -lt 300) { Start-Sleep -Seconds 2 }
    "DONE.txt came after $([int]((Get-Date) - $t).TotalSeconds) seconds: $(Test-Path -LiteralPath $done)"
    $info = Get-ScheduledTaskInfo -TaskName $name
    "last run $($info.LastRunTime), result $($info.LastTaskResult)"
    Get-Content -LiteralPath (Join-Path $testOut 'RESULT.txt') -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
    "the task $name is taken away: $(-not [bool](Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue))"
}
