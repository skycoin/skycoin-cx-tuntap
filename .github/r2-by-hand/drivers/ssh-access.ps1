& {
# OpenSSH Server on this machine, and one key that may log in.
# Run it in PowerShell as administrator, on the laptop and on the
# VirtualBox machine. It can be run again at any time.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
$key = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINcJ8LRWKmTTCX+iu5fi5Zgd8H1mmEe9dn19auHsmJOw r2 of tuntap, a key for the test machines only'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Start PowerShell with "Run as administrator" and run this again.' }

# 1. OpenSSH Server, unless the machine has it
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    Write-Host 'Downloading OpenSSH Server 10.4 from GitHub...'
    $work = Join-Path $env:TEMP 'tuntap-openssh'
    if (Test-Path $work) { Remove-Item $work -Recurse -Force }
    New-Item -ItemType Directory -Path $work | Out-Null
    $zip = Join-Path $work 'OpenSSH-Win64.zip'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64.zip' -OutFile $zip
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne 'b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957') { throw 'The zip is not the one this script was made for.' }
    Expand-Archive $zip -DestinationPath $work
    $dest = Join-Path $env:ProgramFiles 'OpenSSH'
    if (Test-Path $dest) { throw "$dest is there already. Send me this line." }
    Copy-Item (Join-Path $work 'OpenSSH-Win64') -Destination $dest -Recurse
    Remove-Item $work -Recurse -Force
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dest 'install-sshd.ps1')
    if ($LASTEXITCODE -ne 0) { throw "install-sshd.ps1 ended with exit code $LASTEXITCODE" }
}

# 2. The port in Windows Firewall, for every kind of network
$rule = 'OpenSSH Server (sshd), any network'
try {
    if (-not (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -Profile Any | Out-Null
    }
} catch { Write-Warning "No rule was made in Windows Firewall: $_" }

# 3. The service starts by itself, and it starts now
Set-Service sshd -StartupType Automatic
Start-Service sshd

# 4. The key: an administrator may log in with it
$sshData = Join-Path $env:ProgramData 'ssh'
for ($i = 0; $i -lt 60 -and -not (Test-Path $sshData); $i++) { Start-Sleep -Milliseconds 500 }
if (-not (Test-Path $sshData)) { throw "$sshData is not there. Send me this line." }
$ak = Join-Path $sshData 'administrators_authorized_keys'
if (-not ((Test-Path $ak) -and (Select-String -Path $ak -SimpleMatch $key -Quiet))) { [IO.File]::AppendAllText($ak, $key + "`n") }
icacls.exe $ak /inheritance:r /grant '*S-1-5-32-544:F' /grant '*S-1-5-18:F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls ended with exit code $LASTEXITCODE" }

# 5. What to send
Write-Host ''
Write-Host "RESULT user name: $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
Write-Host "RESULT service sshd: $((Get-Service sshd).Status), start type $((Get-CimInstance Win32_Service -Filter "Name='sshd'").StartMode)"
Write-Host "RESULT listening on TCP 22: $(@(Get-NetTCPConnection -State Listen -LocalPort 22 -ErrorAction SilentlyContinue).Count -gt 0)"
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | ForEach-Object { Write-Host "RESULT address $($_.IPAddress) on $($_.InterfaceAlias)" }
Write-Host 'Send me the lines that start with RESULT.'
}
