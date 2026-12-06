# r1-launch.ps1 : starts r1-step.ps1 with the high token of an
# administrator (UAC elevates an administrator, with a prompt or without
# one), waits for it, and shows what it wrote. Runs not elevated, under
# any PowerShell. The step is described in a JSON file: name, out, exe,
# arguments, folder, noBuildEnvironment. It is the file the environment
# variable R1_STEP names, or step.json in the folder of the evidence. So
# nothing has to be quoted on a command line, where a word that begins
# with - is the name of a parameter.
#
# r1-run.ps1 does not need this one: it is elevated already, and starts
# r1-step.ps1 itself. This one is for one step by hand (r1.sh uses it).
$ErrorActionPreference = 'Continue'
$step = Join-Path $PSScriptRoot 'r1-step.ps1'
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$Tools = if ($env:R1_TOOLS) { $env:R1_TOOLS } else { 'C:\r1-tools' }
$specFile = Join-Path $Evidence 'step.json'
if ($env:R1_STEP) { $specFile = $env:R1_STEP }
$pwsh = Join-Path $Tools 'PowerShell-7.7.0\pwsh.exe'
try {
    $spec = Get-Content -LiteralPath $specFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
}
catch {
    "launch: $specFile could not be read: $($_.Exception.Message)"
    exit 4
}
$Name = [string]$spec.name
$Out = [string]$spec.out
# The folder of the transcript is made here: the elevated process starts
# in C:\Windows\System32.
$outDir = Split-Path -Parent $Out
if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
Remove-Item -LiteralPath $Out -ErrorAction SilentlyContinue

try {
    # Start-Process does not quote an element with a space in it: the
    # paths are quoted here.
    $p = Start-Process -FilePath $pwsh -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$step`"", '-SpecPath', "`"$specFile`"", '-Evidence', "`"$Evidence`"", '-Tools', "`"$Tools`"") -Verb RunAs -Wait -PassThru -WindowStyle Hidden
    "launch: $Name gave exit code $($p.ExitCode)"
}
catch {
    "launch: $Name could not be started: $($_.Exception.Message)"
    exit 3
}
if (Test-Path -LiteralPath $Out) { Get-Content -LiteralPath $Out }
else { '(nothing was written)' }
