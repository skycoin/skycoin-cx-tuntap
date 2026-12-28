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

function ServicePID { (Get-CimInstance Win32_Service -Filter "Name='tuntap'").ProcessId }

Write-Host '--- the older version'
Run (Resolve-Path $Old)
Tuntap version | Write-Host
$before = (Get-ItemProperty $known).DisplayVersion
Up
Tuntap allow add 10.10.0.77 | Write-Host
$first = ServicePID

Write-Host '--- the setup over it'
Run (Resolve-Path $New)
if ((Get-ItemProperty $known).DisplayVersion -eq $before) { throw "the version is $before still" }
Up
if ((ServicePID) -eq $first) { throw 'the service was not started anew' }
if ((Tuntap allow list) -notmatch '10\.10\.0\.77') { throw 'the lists were not kept' }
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
