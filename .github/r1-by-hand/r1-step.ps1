# r1-step.ps1 : runs one command with the high token of an administrator
# and writes what it said, line by line, to the file the step names: a
# header that says who ran what, where and with which environment; every
# line the command wrote to its output and to its error output; and the
# exit code. Runs under the PowerShell 7 of the folder of the tools.
#
# The step is described in the JSON file -SpecPath (written by r1-run.ps1
# or by r1.sh): name, out, exe, arguments, folder, noBuildEnvironment. So
# nothing has to be quoted on a command line, where a word that begins
# with - is a name of a parameter (seen: "Missing an argument for
# parameter 'Arguments'").
#
# The places of the run are -Evidence (the transcripts) and -Tools (the
# PowerShell 7 and the Go of get-tools.ps1); without them, what the
# environment variables R1_EVIDENCE and R1_TOOLS say, or C:\r1-evidence
# and C:\r1-tools. The command gets both as environment variables.
param(
    [Parameter(Mandatory = $true)][string]$SpecPath,
    [string]$Evidence = $(if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }),
    [string]$Tools = $(if ($env:R1_TOOLS) { $env:R1_TOOLS } else { 'C:\r1-tools' })
)
# What comes before the command must go right: an error there ends the
# step with exit code 1, and not with a transcript that is not there.
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
# The name is not $Spec: names in PowerShell do not differ in case, and
# the type [string] of a parameter would change the object into text.
$spec = Get-Content -LiteralPath $SpecPath -Raw | ConvertFrom-Json
$Name = [string]$spec.name
$Out = [string]$spec.out
$Exe = [string]$spec.exe
$Arguments = [string]$spec.arguments
$Folder = [string]$spec.folder
$NoBuildEnvironment = [bool]$spec.noBuildEnvironment
if ($Name -eq '' -or $Out -eq '' -or $Exe -eq '') { throw "the step is not said in $SpecPath" }

# PowerShell 7 must not send anything of itself: no usage data, and no
# look for a new version, which starts a process and goes to the network.
$env:POWERSHELL_TELEMETRY_OPTOUT = '1'
$env:POWERSHELL_UPDATECHECK = 'off'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:R1_EVIDENCE = $Evidence
$env:R1_TOOLS = $Tools
if (-not $NoBuildEnvironment) {
    # The build environment of BUILD.md, rule B3. tools/build and
    # tools/check set it for what they start; the outer go, and the go
    # test of the acceptance script, need it in the shell first.
    $env:GOFLAGS = '-mod=vendor'
    $env:GOPROXY = 'off'
    $env:GOTOOLCHAIN = 'local'
    $env:CGO_ENABLED = '0'
    $env:GOWORK = 'off'
    # The Go that is installed on the machine comes first, then Git,
    # where its installer puts it, for when the PATH of the process with
    # the high token does not name it (r1-build-hashes.ps1).
    $goFirst = @()
    $dir = Join-Path $env:ProgramFiles 'Go\bin'
    if (Test-Path -LiteralPath (Join-Path $dir 'go.exe')) { $goFirst += $dir }
    $gitCmd = Join-Path $env:ProgramFiles 'Git\cmd'
    if (-not (Get-Command git -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $gitCmd 'git.exe'))) { $goFirst += $gitCmd }
    $env:PATH = ($goFirst -join ';') + $(if ($goFirst.Count) { ';' } else { '' }) + $env:PATH
    # What the acceptance script writes to by hand (its header).
    $env:GITHUB_STEP_SUMMARY = Join-Path $Evidence 'tuntap-summary.txt'
    $env:RUNNER_TEMP = Join-Path $Evidence 'tmp'
    if (-not (Test-Path -LiteralPath $env:RUNNER_TEMP)) { New-Item -ItemType Directory -Path $env:RUNNER_TEMP -Force | Out-Null }
}

$dir = Split-Path -Parent $Out
if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$writer = [IO.StreamWriter]::new($Out, $false, [Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true
function Say([string]$Text) { $script:writer.WriteLine($Text) }

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$clock = [Diagnostics.Stopwatch]::StartNew()
Say "=== $Name"
Say "start:     $([DateTime]::UtcNow.ToString('o')) (UTC), $([DateTime]::Now.ToString('o')) (local)"
Say "who:       $([Security.Principal.WindowsIdentity]::GetCurrent().Name); elevated: $elevated"
Say "shell:     PowerShell $($PSVersionTable.PSVersion), $((Get-Process -Id $PID).Path)"
Say "command:   $Exe $Arguments"
Say "folder:    $Folder"
if (-not $NoBuildEnvironment) {
    Say 'go env:    GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0 GOWORK=off'
    Say "go:        $((& go version) 2>&1)"
    Say "summary:   $env:GITHUB_STEP_SUMMARY"
    Say "temp:      $env:RUNNER_TEMP"
}
Say ''

# The command's errors are written in the transcript, and are its.
$ErrorActionPreference = 'Continue'
$split = @([regex]::Matches($Arguments, '"[^"]*"|\S+') | ForEach-Object { $_.Value.Trim('"') })
Push-Location -LiteralPath $Folder
& $Exe @split 2>&1 | ForEach-Object {
    if ($_ -is [System.Management.Automation.ErrorRecord]) { Say ($_.ToString()) }
    else { Say $_ }
}
$code = $LASTEXITCODE
Pop-Location

Say ''
Say "=== end ${Name}: exit code $code; $([int]$clock.Elapsed.TotalSeconds) seconds; at $([DateTime]::UtcNow.ToString('o')) (UTC)"
$writer.Dispose()
exit $code
