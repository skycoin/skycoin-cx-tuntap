# r1-events-test.ps1 : tries the lines that r1-watch-events.ps1 writes
# when the service and its process are made, changed and taken away. The
# service is stopped and started once, by the book, while the events script
# runs next to it (Windows PowerShell 5.1, as after the reboot; only not as
# SYSTEM here). A process that only sleeps stands in for the parent.
$ErrorActionPreference = 'Continue'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script = Join-Path $PSScriptRoot 'r1-watch-events.ps1'
# R1_EVIDENCE in the environment (r1-step.ps1 sets it), or C:\r1-evidence.
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$out = Join-Path $Evidence 'pre-reboot\watch-events-test.log'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
function Say([string]$Text) { Write-Output ('{0}  {1}' -f [DateTime]::UtcNow.ToString('HH:mm:ss.fff'), $Text) }

$dummy = Start-Process -FilePath (Join-Path $PSHOME 'pwsh.exe') -ArgumentList @('-NoProfile', '-Command', 'Start-Sleep -Seconds 45') -PassThru -WindowStyle Hidden
Say ('the process that stands in for the parent is {0}' -f $dummy.Id)
# The paths are quoted here: Start-Process does not quote an element with
# a space in it, and the repository may be under such a folder.
$events = Start-Process -FilePath $ps -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$script`"", '-Out', "`"$out`"", '-Parent', "$($dummy.Id)") -PassThru -WindowStyle Hidden
Say ('the events script is process {0}' -f $events.Id)
Start-Sleep -Seconds 4
Say 'Stop-Service tuntap'
Stop-Service -Name tuntap
Say ('the service is {0}' -f (Get-Service -Name tuntap).Status)
Start-Sleep -Seconds 4
Say 'Start-Service tuntap'
Start-Service -Name tuntap
Say ('the service is {0}' -f (Get-Service -Name tuntap).Status)
Start-Sleep -Seconds 8
if (-not $dummy.HasExited) { Stop-Process -Id $dummy.Id -Force }
$null = $events.WaitForExit(20000)
Say ('the events script ended: {0}' -f $events.HasExited)
Say '--- what the events script wrote:'
if (Test-Path -LiteralPath $out) { Get-Content -LiteralPath $out | ForEach-Object { '    ' + $_ } }
else { '    nothing: the file was not made' }
Say '=== end'
