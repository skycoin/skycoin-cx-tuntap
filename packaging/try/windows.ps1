# Tries the setup programs of Windows, as an administrator:
#
#	packaging/try/windows.ps1 <a setup of an older version> <the setup>
#
# It installs the first, the second over it, and takes it away, and looks each
# time at what is there. It changes the machine: run it on one that is thrown away
# after it.
param([Parameter(Mandatory)][string]$Old, [Parameter(Mandatory)][string]$New)
$ErrorActionPreference = 'Stop'
$folder = Join-Path $env:ProgramFiles 'tuntap'
$tuntap = Join-Path $folder 'tuntap.exe'
$known = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6E0B6E2C-4B0D-4C1E-9A55-7D1F2B9C3A48}_is1'

# Run runs a setup program that asks nobody, and shows its log when it fails.
function Run([string]$File) {
    $log = Join-Path $env:TEMP ('tuntap-' + [guid]::NewGuid() + '.log')
    $p = Start-Process -FilePath $File -Wait -PassThru -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`""
    if ($p.ExitCode -ne 0) {
        Get-Content $log | Write-Host
        throw "$File ended with the code $($p.ExitCode)"
    }
}

# Tuntap runs a command, and gives what it printed.
function Tuntap {
    $said = & $tuntap @args 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "tuntap $args ended with the code ${LASTEXITCODE}: $said" }
    $said
}

# Up waits until the adapter is up. The first one on a machine puts the driver in.
function Up {
    foreach ($i in 1..90) {
        $status = Tuntap status -json | ConvertFrom-Json
        if ($status.state -eq 'up') { return }
        Start-Sleep 1
    }
    throw "the adapter is not up: $(Tuntap status)"
}

# Settings gives tuntap one of each thing that an update has to keep. The kill switch
# is on without the capture, which would cut the machine off from who runs this.
$own = Join-Path $folder 'cx\own.cx'
$example = Join-Path $folder 'cx\examples\decide.cx'
function Settings {
    Tuntap allow add 10.10.0.77 | Write-Host
    Tuntap deny add 10.10.0.78 tcp 80 | Write-Host
    Tuntap kill-switch on | Write-Host
    Copy-Item $example $own
    Tuntap cx add -autostart -restart on-failure -memory 384MiB -control decide own own.cx | Write-Host
    Tuntap cx start own | Write-Host
    Decides
}

# Decides waits until the CX program decides.
function Decides {
    foreach ($i in 1..30) {
        if ((Tuntap status -json | ConvertFrom-Json).decider -eq 'own') { return }
        Start-Sleep 1
    }
    throw "the CX program does not decide: $(Tuntap cx list) $(Tuntap cx logs own)"
}

# Kept says whether the update kept them.
function Kept {
    $status = Tuntap status -json | ConvertFrom-Json
    if ($status.filter.allow -notcontains '10.10.0.77/32') { throw 'the allow list was not kept' }
    if ($status.filter.deny -notcontains '10.10.0.78/32 tcp 80') { throw 'the deny list was not kept' }
    if (-not $status.kill_switch) { throw 'the kill switch was not kept' }
    if ((Get-FileHash $own).Hash -ne (Get-FileHash $example).Hash) { throw 'the .cx file of the user was not kept' }
    Decides
    $cx = Tuntap cx list -json | ConvertFrom-Json | Where-Object name -eq 'own'
    if (-not $cx.autostart -or $cx.restart -ne 'on-failure' -or $cx.memory -ne 384MB) {
        throw 'the settings of the CX program were not kept'
    }
}

function ServicePID { (Get-CimInstance Win32_Service -Filter "Name='tuntap'").ProcessId }

Write-Host '--- the older version'
Run (Resolve-Path $Old)
Tuntap version | Write-Host
$before = (Get-ItemProperty $known).DisplayVersion
Up
Settings
$first = ServicePID

Write-Host '--- the setup over it'
Run (Resolve-Path $New)
if ((Get-ItemProperty $known).DisplayVersion -eq $before) { throw "the version is $before still" }
Up
if ((ServicePID) -eq $first) { throw 'the service was not started anew' }
Kept
Tuntap cx run examples/hello.cx | Write-Host
Tuntap status | Write-Host

Write-Host '--- taken away'
Run (Join-Path $folder 'unins000.exe')
if (Get-Service tuntap -ErrorAction SilentlyContinue) { throw 'the service is there still' }
if (Test-Path $tuntap) { throw 'the program is there still' }
if (Test-Path $known) { throw 'Windows lists the program still' }
if ([Environment]::GetEnvironmentVariable('Path', 'Machine') -like "*$folder*") { throw 'the PATH names the folder still' }
if ((Get-Content (Join-Path $env:ProgramData 'tuntap\config.json') -Raw) -notmatch '10\.10\.0\.77') { throw 'the state was not kept' }
Write-Host '--- all as wanted'
