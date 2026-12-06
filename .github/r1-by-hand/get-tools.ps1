# get-tools.ps1 : puts PowerShell 7.7.0, portable, into the folder of the
# tools, and nothing else on the machine. (Go is the one that is on the
# machine.) It comes from the release of Microsoft on GitHub.
#
# The ZIP is checked by the SHA-256 that GitHub publishes for the asset
# (the digest in the answer of its API), before a byte of it is unpacked;
# pwsh.exe then by its signature: valid, and of Microsoft Corporation. A
# ZIP that is there already is checked again, and is got again when it is
# not as it must be.
#
# Nothing is installed: no entry in "Software", no PATH changed, no
# service. The folder goes away with a delete.
#
# Runs under Windows PowerShell 5.1 (PowerShell 7 is what it gets).
# C:\r1-tools can only be made by an administrator; r1-run.ps1 runs this
# elevated. By hand:
#   get-tools.ps1 [-Tools <folder>] [-Again]
#     R1_TOOLS in the environment, or C:\r1-tools. With -Again, it is
#     got and unpacked again, even when it is there: to try this script.
param(
    [string]$Tools = $(if ($env:R1_TOOLS) { $env:R1_TOOLS } else { 'C:\r1-tools' }),
    [switch]$Again
)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
# PowerShell 7 must not send anything of itself, nor look for a new version.
$env:POWERSHELL_TELEMETRY_OPTOUT = '1'
$env:POWERSHELL_UPDATECHECK = 'off'

function Say([string]$Text) { Write-Output ('{0}  {1}' -f [DateTime]::UtcNow.ToString('HH:mm:ss.fff'), $Text) }
function Fail([string]$Text) { Say ('FAILED: ' + $Text); exit 1 }

# What is got, as read on 2026-12-06.
$PwshVersion = '7.7.0'
$PwshUrl = "https://github.com/PowerShell/PowerShell/releases/download/v$PwshVersion/PowerShell-$PwshVersion-win-x64.zip"
$PwshLength = 115330228
$PwshSha256 = '7c74e03b20a75b59715847439d046a6214b1863ee79b187872980f139bb4a05f'

function Hash-Is([string]$Path, [long]$Length, [string]$Sha256) {
    $file = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $file -or $file.Length -ne $Length) { return $false }
    return ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $Sha256)
}

# Gets the file to Path, over a temporary name, and names it Path only
# when its size and its SHA-256 are the ones said.
function Get-File([string]$Url, [string]$Path, [long]$Length, [string]$Sha256) {
    if (Test-Path -LiteralPath $Path) {
        if (Hash-Is $Path $Length $Sha256) { Say "there already, and as it must be: $Path"; return }
        Say "there already, but not as it must be; it is got again: $Path"
        Remove-Item -LiteralPath $Path -Force
    }
    $part = "$Path.part"
    Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
    Say "getting $Url"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if (Test-Path -LiteralPath $curl) {
        & $curl --fail --location --silent --show-error --retry 3 --connect-timeout 20 --output $part $Url
        if ($LASTEXITCODE -ne 0) { Fail "the file could not be got from ${Url}: curl.exe said exit code $LASTEXITCODE" }
    }
    else {
        try { Invoke-WebRequest -Uri $Url -OutFile $part -UseBasicParsing -ErrorAction Stop }
        catch { Fail "the file could not be got from ${Url}: $($_.Exception.Message)" }
    }
    $got = Get-Item -LiteralPath $part -ErrorAction SilentlyContinue
    if (-not $got) { Fail "nothing came from $Url" }
    $hash = (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash.ToLowerInvariant()
    Say ('got {0} bytes in {1} seconds; SHA-256 {2}' -f $got.Length, [int]$clock.Elapsed.TotalSeconds, $hash)
    if ($got.Length -ne $Length) { Remove-Item -LiteralPath $part -Force; Fail "the file has $($got.Length) bytes, and must have $Length" }
    if ($hash -ne $Sha256) { Remove-Item -LiteralPath $part -Force; Fail "the SHA-256 of the file is not $Sha256, so it is not kept" }
    Move-Item -LiteralPath $part -Destination $Path -Force
    Say "it is as it must be: $Path"
}

# Unpacks the ZIP into a folder that is new (or made new): nothing of an
# earlier attempt is mixed with it.
function Unpack([string]$Zip, [string]$To) {
    if (Test-Path -LiteralPath $To) { Remove-Item -LiteralPath $To -Recurse -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $clock = [Diagnostics.Stopwatch]::StartNew()
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $To)
    Say ('unpacked into {0} ({1} files, {2} seconds)' -f $To, @(Get-ChildItem -LiteralPath $To -Recurse -File).Count, [int]$clock.Elapsed.TotalSeconds)
}

# pwsh.exe is run only when its signature says so.
function Test-Pwsh([string]$Exe) {
    if (-not (Test-Path -LiteralPath $Exe)) { return $false }
    $sig = Get-AuthenticodeSignature -LiteralPath $Exe
    if ($sig.Status -ne 'Valid') { Say "the signature of pwsh.exe is not valid: $($sig.Status) $($sig.StatusMessage)"; return $false }
    if ($sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { Say "pwsh.exe is not signed by Microsoft Corporation: $($sig.SignerCertificate.Subject)"; return $false }
    $said = "$(& $Exe -NoProfile -Command '$PSVersionTable.PSVersion.ToString()' 2>&1 | Select-Object -First 1)"
    return ($said -eq $PwshVersion)
}

Say "=== the tools, into $Tools (by $([Security.Principal.WindowsIdentity]::GetCurrent().Name), Windows PowerShell $($PSVersionTable.PSVersion))"
if (-not [Environment]::Is64BitOperatingSystem) { Fail 'this Windows is not 64-bit; the acceptance is for 64-bit Windows 10 and Windows 11' }
if (-not [Environment]::Is64BitProcess) { Fail 'this PowerShell is 32-bit; PowerShell 7 is got for 64-bit' }
foreach ($d in $Tools, (Join-Path $Tools 'downloads')) {
    if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}
# The download is kept apart from everything that runs.
$downloads = Join-Path $Tools 'downloads'

$PwshDir = Join-Path $Tools "PowerShell-$PwshVersion"
$PwshExe = Join-Path $PwshDir 'pwsh.exe'
if ((-not $Again) -and (Test-Pwsh $PwshExe)) { Say "PowerShell $PwshVersion is there: $PwshExe" }
else {
    $zip = Join-Path $downloads "PowerShell-$PwshVersion-win-x64.zip"
    Get-File $PwshUrl $zip $PwshLength $PwshSha256
    Unpack $zip $PwshDir
    if (-not (Test-Pwsh $PwshExe)) { Fail "pwsh.exe in $PwshDir is not PowerShell $PwshVersion with a valid signature of Microsoft" }
    $sig = Get-AuthenticodeSignature -LiteralPath $PwshExe
    Say ('signature:  {0}; {1}' -f $sig.Status, $sig.SignerCertificate.Subject)
    Say "PowerShell $PwshVersion is put there: $PwshExe"
}
Say '=== end'
exit 0
