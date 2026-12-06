# TEMPORARY, for the gate R1 of M1: the acceptance checks of
# docs/reviews/R1.md on a Windows runner of GitHub.
#
# The workflow windows-acceptance.yml runs one step at a time:
#
#     ./.github/windows-acceptance.ps1 -Step <name>
#
# A hosted runner is Windows Server, and it cannot reboot and go on with
# its job. The row "reboot" of R1 needs a machine that stays.
#
# By hand, on any Windows machine, in PowerShell 7 that was started with
# "Run as administrator":
#
#     $env:GITHUB_STEP_SUMMARY = "$HOME\Desktop\tuntap-summary.txt"
#     $env:RUNNER_TEMP = $env:TEMP
#     .\.github\windows-acceptance.ps1 -Step <name>
#
# A step runs in the root of the repository, from wherever it is started.
#
# The step "self-check" runs the script against made-up answers from
# Windows: it must fail where it must, also when a look at Windows fails,
# and its cleanup must leave the other adapters as they were.
#
# Remove this file and the workflow when M1 is closed.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('self-check', 'machine', 'files', 'install',
        'startup-failure', 'down-up', 'kill-restart', 'reinstall',
        'address-conflict', 'standard-user', 'reboot-not-possible',
        'uninstall', 'service-test', 'unit-tests', 'cleanup')]
    [string]$Step,
    # For the script itself. A step runs in a process of its own, and
    # this says that this is that process.
    [switch]$Inner
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version Latest

$Program = Join-Path $env:ProgramFiles 'tuntap'
$Server = Join-Path $Program 'tuntap-server.exe'
$Cli = Join-Path $Program 'tuntap-cli.exe'
$Address = '10.10.0.2'
$StandardUser = 'tuntap-standard'
# The root of the repository: the folder above this script. A step runs
# there, so that "out\windows_amd64" and "./internal/..." are found.
$RepoRoot = Split-Path -Parent $PSScriptRoot

# Waits until Test gives $true, at most Seconds. Then it gives up.
function Wait-Until([scriptblock]$Test, [string]$What, [int]$Seconds = 60) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Test)) {
        if ((Get-Date) -gt $deadline) {
            throw "Gave up after $Seconds seconds waiting for $What."
        }
        Start-Sleep -Seconds 1
    }
    Write-Host "OK: $What"
}

# The adapters that tuntap made, by name or by what Windows calls them.
#
# They are read through .NET, and not through the CIM cmdlets: on the
# runner one of those did not return, once, right after uninstall.
#
# An entry of that list is an adapter here only when it has an address.
# Since .NET 9 the list asks Windows for every NDIS interface, so it has
# more than adapters: the filter modules of Windows, and the record of a
# device that is not present. After a crash Windows keeps the record of
# the adapter for minutes. The list has "tuntap" then, in the state
# Unknown and without an address, while Get-NetAdapter, netsh, Windows
# PowerShell 5.1 and the cmdlet for devices have nothing. A new
# PowerShell 7 saw the entry too, so it is not one process keeping what
# it saw first. Seen on a Windows 11 machine on 2026-12-06, for five
# minutes after uninstall, the whole time that was watched
# (docs/reviews/R1.md, "What stays listed"), and before that on the
# runner: 240 seconds. Such an entry is no adapter: it has no address,
# and no packet can go through it.
function Get-TuntapAdapters {
    Get-ListedTuntap | Where-Object { Test-HasAnAddress $_ }
}

# Every entry of the list of network interfaces that is named tuntap, or
# that Windows calls a Wintun or a Tuntap adapter: with an address and
# without.
function Get-ListedTuntap {
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object {
            $_.Name -eq 'tuntap' -or
            $_.Description -like '*Wintun*' -or
            $_.Description -like '*Tuntap*'
        }
}

# Says whether an entry of the list of network interfaces has an
# address. What cannot be asked is taken for having one, so that no
# entry that may be an adapter is left out.
function Test-HasAnAddress($Entry) {
    try {
        return @($Entry.GetIPProperties().UnicastAddresses).Count -gt 0
    }
    catch {
        return $true
    }
}

# The addresses of one adapter, IPv4 and IPv6.
function Get-Addresses($Adapter) {
    return @($Adapter.GetIPProperties().UnicastAddresses |
        ForEach-Object { $_.Address.ToString() })
}

# Says whether exactly one adapter "tuntap" is there, with its address.
function Test-TuntapIsUp {
    $adapters = @(Get-TuntapAdapters)
    if ($adapters.Count -ne 1) {
        return $false
    }
    return (Get-Addresses $adapters[0]) -contains $Address
}

# Says whether the service exists and has the state.
# The service of tuntap as Windows has it, or nothing when there is none.
#
# Get-Service with a name says "not found" and any other error alike, and
# both silently. So every service is asked for, and an error is an error:
# nothing is concluded from a look that did not happen.
function Get-TuntapService {
    $services = @(Get-Service -ErrorAction Stop) | Where-Object { $_.Name -eq 'tuntap' }
    if ($services) { return $services[0] }
    return $null
}

function Test-Service([string]$State) {
    $service = Get-TuntapService
    return ($null -ne $service -and $service.Status -eq $State)
}

function Show-Adapter {
    Get-TuntapAdapters |
        Format-Table Name, Description, OperationalStatus, Id -AutoSize |
        Out-String | ForEach-Object { Write-Host $_ }
    foreach ($adapter in Get-TuntapAdapters) {
        foreach ($address in (Get-Addresses $adapter)) {
            Write-Host "  address of $($adapter.Name): $address"
        }
    }
    Get-NetRoute -InterfaceAlias 'tuntap' -ErrorAction SilentlyContinue |
        Format-Table DestinationPrefix, NextHop, RouteMetric -AutoSize |
        Out-String | ForEach-Object { Write-Host $_ }
    Show-Pnp
}

# What Windows itself has of the adapter: its device, and what the cmdlet
# of Windows for adapters lists. A device that is not present is listed
# here too, as a record that Windows keeps.
#
# So this says whether something that the list of network interfaces still
# shows is an adapter, or only what Windows keeps of one that is gone. On
# a Windows 11 machine, and once on the runner, the list had "tuntap" for
# more than a minute after uninstall, following a crash.
function Show-Pnp {
    # Where Windows has no cmdlet for this, there is nothing to show.
    if (-not (Get-Command Get-PnpDevice -ErrorAction SilentlyContinue)) {
        return
    }
    # A look that fails is said, and is no error: this only shows. What is
    # there is decided by Assert-NoAdapterIsThere, which says why it could
    # not decide. So a look that fails here does not end the step before
    # that check ran (seen in the first run of the self-check).
    try {
        Get-PnpDevice -ErrorAction Stop |
            Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' } |
            Format-Table Status, Present, Class, FriendlyName, InstanceId -AutoSize |
            Out-String -Width 200 | ForEach-Object { Write-Host $_ }
    }
    catch {
        Write-Host "The devices could not be listed: $($_.Exception.Message)"
    }
    try {
        Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' } |
            Format-Table Name, InterfaceDescription, Status, ifIndex -AutoSize |
            Out-String -Width 200 | ForEach-Object { Write-Host $_ }
    }
    catch {
        Write-Host "The adapters could not be listed: $($_.Exception.Message)"
    }
}

# Runs the program and returns its exit code. What it prints goes to the
# log, and so does the exit code.
function Invoke-Program {
    param([string]$Path, [string[]]$Arguments = @())
    Write-Host "> $Path $($Arguments -join ' ')"
    & $Path @Arguments | ForEach-Object { Write-Host "  $_" }
    $code = $LASTEXITCODE
    Write-Host "  exit code: $code"
    return $code
}

# The standard streams of this process stay here: the child process of a
# step does not get them. The runner waits with the end of a step until
# every process that has them is gone. And a process that sits in a call
# of Windows that never returns cannot be ended, not with a time limit.
function Protect-Streams {
    if (-not $IsWindows) {
        return
    }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TuntapStreams
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int which);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);
    public static void Keep(int which)
    {
        SetHandleInformation(GetStdHandle(which), 1, 0);
    }
}
'@
    foreach ($which in -10, -11, -12) {
        [TuntapStreams]::Keep($which)
    }
}

# Runs a program and waits for it, but no longer than Seconds: then it is
# ended, with anything it started, and the step fails. What it prints goes
# to the log as it says it, so that it is there when it never ends. It
# returns the exit code and what was printed.
function Invoke-Bounded {
    param([string]$Path, [string[]]$Arguments = @(), [int]$Seconds = 90,
        [string]$WorkingDirectory = '')
    Write-Host "> $Path $($Arguments -join ' ')  (no longer than $Seconds seconds)"
    if ($WorkingDirectory -eq '') {
        $WorkingDirectory = (Get-Location).ProviderPath
    }
    # The folder is always given. Without it the program gets the working
    # directory of this process, and that is not the same as the folder
    # of PowerShell: a window that was started with "Run as administrator"
    # begins in C:\Windows\System32, and "cd" does not change that.
    $start = [Diagnostics.ProcessStartInfo]::new($Path)
    $start.UseShellExecute = $false
    $start.WorkingDirectory = $WorkingDirectory
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    $null = $process.Start()
    $process.StandardInput.Close()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $out = $process.StandardOutput.ReadLineAsync()
    $err = $process.StandardError.ReadLineAsync()
    $outOpen = $true
    $errOpen = $true
    $outText = [Text.StringBuilder]::new()
    $errText = [Text.StringBuilder]::new()
    $ended = $false
    $killed = $false
    $till = $Seconds
    while ($true) {
        if ($outOpen -and $out.IsCompleted) {
            if (-not $out.IsCompletedSuccessfully -or $null -eq $out.Result) {
                $outOpen = $false
            }
            else {
                Write-Host "  $($out.Result)"
                $null = $outText.AppendLine($out.Result)
                $out = $process.StandardOutput.ReadLineAsync()
            }
        }
        if ($errOpen -and $err.IsCompleted) {
            if (-not $err.IsCompletedSuccessfully -or $null -eq $err.Result) {
                $errOpen = $false
            }
            else {
                Write-Host "  [error output] $($err.Result)"
                $null = $errText.AppendLine($err.Result)
                $err = $process.StandardError.ReadLineAsync()
            }
        }
        if ($process.HasExited -and -not $outOpen -and -not $errOpen) {
            $ended = $true
            break
        }
        if ($clock.Elapsed.TotalSeconds -ge $till) {
            if ($till -gt $Seconds) {
                break
            }
            # The limit is past. The program is ended, and what it still
            # says is taken for ten seconds.
            $killed = $true
            try {
                $process.Kill($true)
            }
            catch {
                Write-Host "  ending it did not work: $($_.Exception.Message)"
            }
            $till = $Seconds + 10
        }
        Start-Sleep -Milliseconds 100
    }
    if ($killed) {
        throw "$Path did not end in $Seconds seconds. It is ended now; what it said is above."
    }
    if (-not $ended) {
        throw "$Path ended, but something it started kept its output open for ten seconds. What was said is above."
    }
    return [pscustomobject]@{ Code = $process.ExitCode; Out = "$outText"; Err = "$errText" }
}

# Says where a step is, with the time. So the log names the call that
# never returned, when there is one.
function Say([string]$Text) {
    Write-Host "[$([DateTime]::UtcNow.ToString('HH:mm:ss'))] $Text"
}

# Stops when this process has no administrator rights. Every step needs
# them on Windows. Without them, the steps failed one after the other,
# each with a reason of its own, and none said the true one.
function Assert-Elevated {
    if (-not $IsWindows) {
        return
    }
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This window is not running as administrator. Open PowerShell 7 with "Run as administrator", and run the steps again.'
    }
}

function Show-Files {
    param([string[]]$Paths)
    foreach ($path in $Paths) {
        Write-Host "--- $path ---"
        if (Test-Path -Path $path) {
            Get-Content -Path $path | ForEach-Object { Write-Host "  $_" }
        }
    }
}

# Makes sure that the service runs and that the adapter is up with its
# address. It does something only when a step before failed and left
# another state behind.
function Ensure-Up {
    if ((Test-Service 'Running') -and (Test-TuntapIsUp)) {
        return
    }
    Write-Host 'The service or the adapter was not as an earlier step should have left it. It is brought up again.'
    Invoke-Program $Server 'install' | Out-Null
    Invoke-Program $Cli 'up' | Out-Null
    Wait-Until { Test-Service 'Running' } 'the service to be running' 30
    Wait-Until { Test-TuntapIsUp } 'the adapter to be up with its address' 120
}

# A line of the summary of the job, which the pull request shows.
function Add-Summary([string]$Line) {
    Add-Content -Path $env:GITHUB_STEP_SUMMARY -Value $Line
    Write-Host "SUMMARY: $Line"
}

function Step-Machine {
    $os = Get-CimInstance Win32_OperatingSystem
    $version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    $services = ''
    if ($null -ne $guard) {
        # 2 is memory integrity (HVCI). It can keep a driver from loading.
        $services = $guard.SecurityServicesRunning -join ','
    }
    $lines = @(
        '# M1 acceptance on a Windows runner (temporary)',
        '',
        "Machine: $($os.Caption), version $($version.DisplayVersion), build $($version.CurrentBuildNumber).$($version.UBR), $($os.OSArchitecture).",
        "Runs as an elevated administrator: $elevated.",
        "Virtualization-based security services that run: '$services' (2 is memory integrity).",
        '',
        '| Check | Result |',
        '| --- | --- |'
    )
    $lines | ForEach-Object { Add-Summary $_ }
}

function Step-Files {
    $build = Join-Path $RepoRoot 'out\windows_amd64'
    if (-not (Test-Path -LiteralPath (Join-Path $build 'tuntap-server.exe'))) {
        throw "The build is not in out\windows_amd64. Build it first: go run ./tools/build -os windows -arch amd64"
    }
    New-Item -ItemType Directory -Path $Program -Force | Out-Null
    Copy-Item -Path (Join-Path $build '*') -Destination $Program -Force
    Get-ChildItem -Path $Program | ForEach-Object {
        Write-Host "  $($_.Name)  $($_.Length) bytes"
    }
}

function Step-Install {
    $code = Invoke-Program $Server 'install'
    if ($code -ne 0) {
        throw "install gave exit code $code."
    }
    Wait-Until { Test-Service 'Running' } 'the service to be running' 30
    Wait-Until { Test-TuntapIsUp } "one adapter tuntap with the address $Address" 120
    Show-Adapter
    $code = Invoke-Program $Cli 'status'
    if ($code -ne 0) {
        throw "status gave exit code $code."
    }
    Add-Summary '| 1. Install: the service runs, there is one adapter, and it has its address | PASS |'
}

function Step-StartupFailure {
    # R1-07. The service must be "running" only once the server is ready,
    # and install must not report success when it is not.
    Stop-Service -Name tuntap
    Wait-Until { Test-Service 'Stopped' } 'the service to be stopped' 60
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapter to be gone' 30

    # Something else holds the local socket of the server. The service
    # cannot get it, and fails before it is ready.
    $held = [System.IO.Pipes.NamedPipeServerStream]::new(
        'ProtectedPrefix\Administrators\tuntap',
        [System.IO.Pipes.PipeDirection]::InOut, 1)
    try {
        $out = Join-Path $env:RUNNER_TEMP 'startup-failure.out.txt'
        $err = Join-Path $env:RUNNER_TEMP 'startup-failure.err.txt'
        $process = Start-Process -FilePath $Server -ArgumentList 'install' -Wait -PassThru `
            -RedirectStandardOutput $out -RedirectStandardError $err
        Show-Files $out, $err
        if ($process.ExitCode -eq 0) {
            throw 'install reported success although the server could not get its local socket.'
        }
        if (-not (Select-String -Path $err -Pattern 'stopped again with exit code 1, before the server was ready' -Quiet)) {
            throw 'install did not say that the server failed before it was ready.'
        }
    }
    finally {
        $held.Dispose()
    }

    # The event log says why.
    $event = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'tuntap' } -MaxEvents 5 | Select-Object -First 1
    Write-Host "The last event of tuntap, at $($event.TimeCreated): $($event.Message)"
    if ($event.Message -notmatch 'ended with an error') {
        throw 'The event log does not say that the server ended with an error.'
    }

    # Windows starts the service again after a failure. The socket is
    # free now.
    Wait-Until { Test-Service 'Running' } 'Windows to start the service again' 150
    Wait-Until { Test-TuntapIsUp } 'the adapter to be back with its address' 150
    Add-Summary '| R1-07. A server that fails before it is ready is never running; install says so, and the event log says why | PASS |'
}

function Step-DownUp {
    $code = Invoke-Program $Cli 'down'
    if ($code -ne 0) {
        throw "down gave exit code $code."
    }
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapter to be gone' 30
    $code = Invoke-Program $Cli 'up'
    if ($code -ne 0) {
        throw "up gave exit code $code."
    }
    Wait-Until { Test-TuntapIsUp } 'the adapter to be back with its address' 120
    Add-Summary '| 2. down: the adapter is gone; up: it is back with its address | PASS |'
}

function Stop-TheServiceProcess {
    # Ends the process of the service, as a crash does.
    $processes = @(Get-Process -Name 'tuntap-server')
    if ($processes.Count -ne 1) {
        throw "$($processes.Count) tuntap-server processes run; want one."
    }
    Write-Host "The process of the service is $($processes[0].Id). It is ended now."
    $processes[0] | Stop-Process -Force
    return $processes[0].Id
}

function Step-KillRestart {
    Ensure-Up
    $before = Stop-TheServiceProcess
    Wait-Until { Test-Service 'Running' } 'Windows to start the service again' 150
    Wait-Until { Test-TuntapIsUp } 'the adapter to be back with its address' 150
    Show-Adapter
    $adapters = @(Get-TuntapAdapters)
    if ($adapters.Count -ne 1) {
        throw "$($adapters.Count) adapters are there; want exactly one."
    }
    $after = @(Get-Process -Name 'tuntap-server')
    if ($after.Count -ne 1 -or $after[0].Id -eq $before) {
        throw 'The service did not get a new process.'
    }
    $code = Invoke-Program $Cli 'status'
    if ($code -ne 0) {
        throw "status gave exit code $code after the restart."
    }
    Add-Summary '| 3. The process of the service is killed: Windows starts it again, and there is exactly one adapter, with its address | PASS |'
}

function Step-Reinstall {
    Ensure-Up
    # R1-04. install again over a running service brings its
    # configuration up to date.
    $code = Invoke-Program $Server 'install'
    if ($code -ne 0) {
        throw "install over a running service gave exit code $code."
    }
    Wait-Until { Test-Service 'Running' } 'the service to be running' 30
    $configuration = (sc.exe qc tuntap) -join [Environment]::NewLine
    Write-Host $configuration
    $wanted = '"' + $Server + '" service'
    if (-not $configuration.Contains($wanted)) {
        throw 'The service does not start the program where it must be. See sc.exe qc above.'
    }
    Add-Summary '| R1-04. install again over a running service: the configuration is up to date and the service runs | PASS |'
}

function Step-AddressConflict {
    # R1-03. Two Wintun adapters, made by a test of the repository
    # (internal/netcfg): the second asks for the address of the first.
    # So no adapter of the runner is touched. The first versions of this
    # step put the address on the adapter that carries the default route.
    # That turns DHCP off on it, and the runner lost its network.
    Say 'making sure that the service runs.'
    if (-not (Test-Service 'Running')) {
        Invoke-Program $Server 'install' | Out-Null
        Wait-Until { Test-Service 'Running' } 'the service to be running' 30
    }
    Say 'taking the adapter down, so that only the test has the address.'
    Invoke-Program $Cli 'down' | Out-Null
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapter to be gone' 30

    Say 'running TestAddressOfAnotherAdapter.'
    $env:TUNTAP_SERVICE_TEST = '1'
    $lines = @(& go test -count=1 -run TestAddressOfAnotherAdapter -v ./internal/netcfg 2>&1 |
        ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $lines |
        Where-Object { $_ -match '^(=== RUN|--- |ok |FAIL|panic)|_test\.go:\d+: ' } |
        ForEach-Object { Write-Host "  $_" }
    Say 'the test is over.'
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapters of the test to be gone' 30
    if ($code -ne 0) {
        throw "TestAddressOfAnotherAdapter gave exit code $code."
    }
    if (-not (Test-GoTestPassed $lines 'TestAddressOfAnotherAdapter')) {
        throw "TestAddressOfAnotherAdapter did not pass: go test ended well, but it did not write '--- PASS: TestAddressOfAnotherAdapter'. As a rule the test skipped then: it needs TUNTAP_SERVICE_TEST=1 and administrator rights."
    }

    Say 'up is asked again.'
    $code = Invoke-Program $Cli 'up'
    if ($code -ne 0) {
        throw "up gave exit code $code after the test."
    }
    Wait-Until { Test-TuntapIsUp } 'the adapter to be back with its address' 120
    $result = $lines | Where-Object { $_ -match 'RESULT: ' } | Select-Object -First 1
    $result = "$result" -replace '^.*RESULT: ', '' -replace '\|', '/'
    Add-Summary '| R1-03. Another adapter has the address: that adapter keeps its addresses, its routes and its MTU | PASS |'
    Add-Summary "| R1-03, what Windows did when the second adapter asked for the address: $result | NOTE |"
}

function Step-StandardUser {
    Ensure-Up
    # The user is made with net.exe, and not with New-LocalUser. That
    # cmdlet is in a module of Windows that cannot be used in PowerShell 7
    # as a rule: on a Windows 11 machine, with PowerShell 7.7, it failed
    # with "Could not load type
    # Microsoft.PowerShell.Telemetry.Internal.TelemetryAPI". On the runner
    # it worked. net.exe works everywhere.
    #
    # The password has 12 characters. net.exe asks "Do you want to continue
    # this operation?" for one of more than 14, and here nothing can answer
    # that (seen on the runner, where the step failed with exit code -1).
    $password = [guid]::NewGuid().ToString('N').Substring(0, 8) + 'aA1!'
    $secure = ConvertTo-SecureString -String $password -AsPlainText -Force
    $net = Join-Path $env:SystemRoot 'System32\net.exe'
    # What a run that was interrupted left is removed first.
    & $net user $StandardUser /delete 2>&1 | Out-Null
    # The password is not said.
    $said = @(& $net user $StandardUser $password /add /expires:never /passwordchg:no 2>&1 |
        ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        throw "net.exe user /add gave exit code ${code}: $($said -join ' ')"
    }
    try {
        $credential = [pscredential]::new("$env:COMPUTERNAME\$StandardUser", $secure)
        $out = Join-Path $env:RUNNER_TEMP 'standard.out.txt'
        $err = Join-Path $env:RUNNER_TEMP 'standard.err.txt'
        # The new process gets a folder that every account can read.
        # Without it, it gets the folder of this one. Where the repository
        # is in the folder of an administrator, a standard user cannot go
        # there, and the start fails with "The directory name is invalid"
        # (seen on a Windows 11 machine).
        $process = Start-Process -FilePath $Cli -ArgumentList 'status' -Credential $credential -LoadUserProfile `
            -WorkingDirectory $env:SystemRoot -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
        Show-Files $out, $err
        Write-Host "  exit code of the CLI as $StandardUser`: $($process.ExitCode)"
        if ($process.ExitCode -ne 1) {
            throw "As a standard user the CLI gave exit code $($process.ExitCode); want 1."
        }
        if (-not (Select-String -Path $err -Pattern 'Access is denied' -Quiet)) {
            throw 'The CLI did not say that access is denied.'
        }
    }
    finally {
        $said = @(& $net user $StandardUser /delete 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -ne 0) {
            Write-Host "The user $StandardUser was not removed: $($said -join ' '). Remove it by hand: net user $StandardUser /delete"
        }
    }
    Wait-Until { Test-Service 'Running' } 'the service to be still running' 10
    Add-Summary '| 4. A standard user gets access denied, and the service keeps running | PASS |'
}

function Step-RebootNotPossible {
    Write-Host 'NOT RUN: a hosted runner cannot reboot and go on with its job. This row needs a machine that stays.'
    Add-Summary '| 5. Reboot with up saved | NOT RUN: a hosted runner cannot reboot |'
}

# Says that Windows has no adapter of tuntap: no device that is present,
# and none that the cmdlet of Windows for adapters lists.
#
# Windows is asked every time this runs, also when the list of network
# interfaces is empty. When Windows does not answer, the step fails:
# nothing passes on a look that did not happen.
function Assert-NoAdapterIsThere {
    try {
        $devices = @(Get-PnpDevice -ErrorAction Stop |
            Where-Object {
                ($_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*') -and $_.Present
            })
        $listed = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop |
            Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' })
    }
    catch {
        throw "Windows could not be asked what it has of the adapter: $($_.Exception.Message)"
    }
    if ($devices.Count -gt 0) {
        throw "A device of the adapter is present: $($devices[0].InstanceId)."
    }
    if ($listed.Count -gt 0) {
        throw "Get-NetAdapter lists an adapter: $($listed[0].Name)."
    }
}

# How long the script looks on when something stays listed after uninstall:
# three minutes. The self-check of the script sets it to nothing.
$script:LongLookSeconds = 180

# Says what the list of network interfaces has of tuntap without an
# address: the record of a device that is not present (see
# Get-TuntapAdapters). It is no adapter, and the log says it is there.
function Say-EntriesWithoutAddress {
    $kept = @(Get-ListedTuntap | Where-Object { -not (Test-HasAnAddress $_) })
    if ($kept.Count -gt 0) {
        $states = @($kept | ForEach-Object { "$($_.OperationalStatus)" } | Select-Object -Unique) -join ', '
        $text = 'The list of network interfaces has {0} entry/entries of tuntap without an address, in the state {1}: ' +
            'that is the record of a device that is not present, and no adapter.'
        Write-Host ($text -f $kept.Count, $states)
    }
}

# Says that uninstall left nothing: no service, no adapter as Windows counts
# it, and no entry in the list of network interfaces. When an entry is still
# listed a minute after uninstall, it looks on for LongLookSeconds and says
# whether the list empties.
#
# It fails in every branch when the service is there, when Windows has a
# device that is present, when Get-NetAdapter lists an adapter, and when
# Windows cannot be asked. That is so also when nothing is listed a second
# after uninstall.
#
# After a crash (AfterCrash), one thing may stay, and it is only reported:
# an entry of the list of network interfaces without an adapter behind it.
# The runner showed it in several runs, and a Windows 11 machine by hand:
# after a killed server, Windows has no device of the adapter that is
# present, and Get-NetAdapter lists nothing, but the list keeps "tuntap"
# for minutes. The reviewer accepted this as a disclosed change in how such
# an entry is classified, and asked for the checks above. It returns what
# stayed, when an entry stayed and was allowed to.
function Assert-NothingLeft([switch]$AfterCrash) {
    $service = Get-TuntapService
    if ($service) {
        throw "The service is still there, in state $($service.Status)."
    }
    if (@(Get-TuntapAdapters).Count -eq 0) {
        # Nothing is listed a second after uninstall. Windows is asked too:
        # the list of interfaces is not the only one that can be wrong.
        Write-Host 'OK: every adapter to be gone'
        Say-EntriesWithoutAddress
        Assert-NoAdapterIsThere
        Show-Pnp
        return
    }
    try {
        Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'every adapter to be gone' 60
    }
    catch {
        # What is still listed says whether an adapter stayed, or whether
        # Windows only keeps it in the list.
        Show-Adapter
        $looked = [Diagnostics.Stopwatch]::StartNew()
        $stayed = ''
        while ($true) {
            $count = @(Get-TuntapAdapters).Count
            $seconds = 60 + [int][Math]::Floor($looked.Elapsed.TotalSeconds)
            if ($count -eq 0) {
                Write-Host "Nothing is listed any more, $seconds seconds after uninstall ended."
                $stayed = "nothing listed any more $seconds seconds after uninstall ended"
                break
            }
            if ($looked.Elapsed.TotalSeconds -ge $script:LongLookSeconds) {
                Write-Host "Still listed $seconds seconds after uninstall ended: $count."
                $stayed = "still listed $seconds seconds after uninstall ended"
                break
            }
            Write-Host "  $seconds seconds after uninstall ended: $count still listed."
            Start-Sleep -Seconds 30
        }
        # Windows is asked before anything is decided: a device that is
        # present, an adapter that Get-NetAdapter lists, or a look that
        # failed ends the step with a failure.
        Assert-NoAdapterIsThere
        if (-not $AfterCrash) {
            throw
        }
        Write-Host 'Only an entry of the list of interfaces stays. It is reported, and not failed: see the comment at Assert-NothingLeft.'
        return "After a crash. The service is gone, and no adapter is there as Windows counts it: it has no device of the adapter that is present, and Get-NetAdapter lists nothing. But the list of network interfaces had tuntap after uninstall: $stayed"
    }
    # The list emptied by itself, within the minute.
    Assert-NoAdapterIsThere
    Show-Pnp
}

# Says whether go test wrote that the named test passed. A test that was
# skipped ends well too, and is no pass: the two opt-in tests skip when they
# lack the variable or the rights.
function Test-GoTestPassed([string[]]$Lines, [string]$Name) {
    $passed = @($Lines | Where-Object { $_ -match ('^--- PASS: ' + [regex]::Escape($Name) + '(\s|\()') })
    $skipped = @($Lines | Where-Object { $_ -match ('^--- SKIP: ' + [regex]::Escape($Name) + '(\s|\()') })
    return ($passed.Count -gt 0 -and $skipped.Count -eq 0)
}

function Step-Uninstall {
    Ensure-Up

    # As an administrator does it: the service runs, and the adapter is up.
    Say 'uninstall, while the service runs and the adapter is up.'
    $code = Invoke-Program $Server 'uninstall'
    if ($code -ne 0) {
        throw "uninstall gave exit code $code."
    }
    Say 'looking whether the service and the adapter are both gone.'
    Assert-NothingLeft
    Add-Summary '| 6. Uninstall while the service runs and the adapter is up: the service and the adapter are both gone | PASS |'

    # Once more, to see what uninstall finds after a crash: the server is
    # killed, and Windows does not start it again.
    Say 'installing again, to kill the server once.'
    $code = Invoke-Program $Server 'install'
    if ($code -ne 0) {
        throw "install gave exit code $code."
    }
    Wait-Until { Test-Service 'Running' } 'the service to be running' 30
    Wait-Until { Test-TuntapIsUp } 'the adapter to be up with its address' 120

    # For now Windows must not start the service again after it fails.
    # Then the process is killed, and what happens to its adapter is
    # watched. The exit code of sc.exe is looked at: when the setting did
    # not take, Windows would start the service again under this check.
    $said = (& sc.exe failure tuntap 'reset=' '0' 'actions=""' 2>&1 | ForEach-Object { "$_" }) -join ' '
    $code = $LASTEXITCODE
    Write-Host "sc.exe failure: $said (exit code $code)"
    if ($code -ne 0) {
        throw "sc.exe failure gave exit code $code."
    }
    $settings = (sc.exe qfailure tuntap) -join [Environment]::NewLine
    Write-Host $settings
    if ($settings -match 'RESTART') {
        throw 'Windows would still start the service again. See sc.exe qfailure above.'
    }

    $watch = [Diagnostics.Stopwatch]::StartNew()
    Stop-TheServiceProcess | Out-Null
    Wait-Until { Test-Service 'Stopped' } 'the service to be stopped' 60
    Say 'the server is killed. Its adapter is watched for 20 seconds.'

    # What happens to the adapter of a killed server?
    $seen = 0
    $gone = -1
    $count = -1
    while ($watch.Elapsed.TotalSeconds -lt 20) {
        $count = @(Get-TuntapAdapters).Count
        if ($count -gt $seen) {
            $seen = $count
        }
        if ($count -eq 0 -and $gone -lt 0) {
            $gone = [int][Math]::Floor($watch.Elapsed.TotalSeconds)
        }
        Write-Host "  $([int][Math]::Floor($watch.Elapsed.TotalSeconds)) seconds after the kill: $count adapter(s)."
        Start-Sleep -Seconds 1
    }
    if (-not (Test-Service 'Stopped')) {
        throw 'The service was started again although the restart was switched off.'
    }
    Show-Pnp

    Say 'uninstall, after the crash.'
    $code = Invoke-Program $Server 'uninstall'
    if ($code -ne 0) {
        throw "uninstall gave exit code $code after the kill."
    }
    Say 'uninstall ended. Looking whether the service and every adapter are gone.'
    $kept = Assert-NothingLeft -AfterCrash
    if ($kept) {
        Add-Summary "| 6. Uninstall, once more: $kept | NOTE |"
        return
    }
    if ($count -gt 0) {
        $how = "After a crash. The service is gone, and so is the adapter that the killed server left behind ($count after 20 seconds)."
    }
    elseif ($seen -gt 0) {
        $how = "After a crash. The service is gone and no adapter is left. Windows took the adapter of the killed server away by itself, $gone seconds after the kill, so uninstall had no adapter to remove."
    }
    else {
        $how = 'After a crash. The service is gone and no adapter is left. Windows took the adapter of the killed server away by itself before the first look, a second after the kill, so uninstall had no adapter to remove.'
    }
    Add-Summary "| 6. Uninstall, once more: $how | PASS |"
}

function Step-ServiceTest {
    # The opt-in test of the real service: it installs the service,
    # checks it, and removes it (internal/svc/svc_windows_test.go).
    $env:TUNTAP_SERVICE_TEST = '1'
    $lines = @(& go test -count=1 -run TestInstallAndUninstall -v ./internal/svc 2>&1 |
        ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $lines | ForEach-Object { Write-Host "  $_" }
    if ($code -ne 0) {
        throw "TestInstallAndUninstall gave exit code $code."
    }
    if (-not (Test-GoTestPassed $lines 'TestInstallAndUninstall')) {
        throw "TestInstallAndUninstall did not pass: go test ended well, but it did not write '--- PASS: TestInstallAndUninstall'. As a rule the test skipped then: it needs TUNTAP_SERVICE_TEST=1 and administrator rights."
    }
    $service = Get-TuntapService
    if ($service) {
        throw "The service is still there after the test, in state $($service.Status)."
    }
    # A start and a stop by the book came after the crash of row 6. This
    # says whether that cleared an entry that stayed in the list.
    Say 'looking at the list of interfaces after the test.'
    Show-Adapter
    Add-Summary "| TestInstallAndUninstall: the real service installed, installed again over other settings, and removed again while it runs, with its settings checked (R1-04); the list of network interfaces names tuntap $(@(Get-TuntapAdapters).Count) time(s) after it | PASS |"
}

function Step-UnitTests {
    # The Windows-only unit tests, with what passed and what was skipped.
    $packages = @('./internal/device/', './internal/ipc/', './internal/netcfg/', './internal/state/', './internal/svc/')
    $lines = @(& go test -count=1 -v @packages 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $lines |
        Where-Object { $_ -match '^(--- |ok |FAIL|panic)|_test\.go:\d+: ' } |
        ForEach-Object { Write-Host "  $_" }
    if ($code -ne 0) {
        # Why it failed is in the lines that were not printed: those of
        # go itself, as a rule.
        $lines |
            Where-Object { $_ -notmatch '^(=== RUN|--- PASS|\s+--- PASS)' } |
            Select-Object -Last 40 |
            ForEach-Object { Write-Host "  $_" }
        throw "go test gave exit code $code."
    }
    $passed = @($lines | Where-Object { $_ -match '^--- PASS' }).Count
    $skipped = @($lines | Where-Object { $_ -match '^--- SKIP' }).Count
    Add-Summary "| Windows-only unit tests: $passed passed, $skipped skipped. The skipped ones say why in the log of this step. | PASS |"
}

function Step-Cleanup {
    $log = Join-Path $env:ProgramData 'tuntap\tuntap.log'
    if (Test-Path -Path $log -PathType Leaf) {
        Write-Host "--- The last 150 lines of the log of the server ($log) ---"
        try {
            Get-Content -Path $log -Tail 150 -ErrorAction Stop | ForEach-Object { Write-Host "  $_" }
        }
        catch {
            Write-Host "  The log could not be read: $($_.Exception.Message)"
        }
    }
    # After uninstall the event source "tuntap" is gone, and looking for
    # its events is an error then. What cannot be read is said.
    Write-Host '--- The last events of tuntap in the event log ---'
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'tuntap' } -MaxEvents 20 -ErrorAction Stop |
            ForEach-Object { Write-Host "  $($_.TimeCreated)  $($_.Message)" }
    }
    catch {
        Write-Host "  The events could not be read: $($_.Exception.Message)"
    }

    Remove-Leftovers
    Say 'looking at the list of interfaces at the end.'
    Show-Adapter
}

# Takes away what the job may have left: a service of tuntap, whose
# uninstall takes the adapter of tuntap with it, and the standard user of
# the check of row 4.
#
# It touches no address and no route of any other adapter. An address can
# be on an adapter that is not ours (R1-03), and the script runs by hand on
# machines that are not thrown away. An earlier version took the address of
# the check off every adapter that had it.
#
# That is looked at every time (R1-12): what the other adapters have is
# written down before and after, and a difference fails the step.
function Remove-Leftovers {
    $before = @(Get-OtherState)
    $service = Get-TuntapService
    if ($null -ne $service) {
        Invoke-Program $Server 'uninstall' | Out-Null
    }
    Remove-StandardUser
    $after = @(Get-OtherState)
    $difference = @(Compare-Object -ReferenceObject $before -DifferenceObject $after |
        ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
    if ($difference.Count -gt 0) {
        throw "The cleanup changed an address or a route of another adapter: $($difference -join '; ')."
    }
    Add-Summary '| The cleanup left every address and every route of the other adapters as it was | PASS |'
}

# What the adapters that are not ours have, as lines of text: every IPv4
# address and every IPv4 route. When Windows cannot be asked, that is an
# error: nothing is compared with a list that was not made.
function Get-OtherState {
    try {
        $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.InterfaceAlias -notlike 'tuntap*' } |
            ForEach-Object { "address $($_.InterfaceAlias) $($_.IPAddress)" })
        $routes = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.InterfaceAlias -notlike 'tuntap*' } |
            ForEach-Object { "route $($_.InterfaceAlias) $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric)" })
    }
    catch {
        throw "Windows could not be asked what the other adapters have: $($_.Exception.Message)"
    }
    return @($addresses + $routes | Sort-Object)
}

function Remove-StandardUser {
    $net = Join-Path $env:SystemRoot 'System32\net.exe'
    & $net user $StandardUser /delete 2>&1 | Out-Null
}

# The script checks itself, with made-up answers from Windows. The cmdlets
# stand in as functions, in this step only.
#
# It must fail when an adapter is there as Windows counts it, also when the
# list of interfaces is empty a second after uninstall. It must fail when
# Windows cannot be asked. A test that was skipped must not count as a
# pass. And the cleanup must leave the other adapters as they were, also
# when one of them has the address of the check.
#
# A case that must fail passes only when the error says what it should:
# an error for another reason is no proof.
function Step-SelfCheck {
    Say "PowerShell $($PSVersionTable.PSVersion) on $([System.Environment]::OSVersion.VersionString)."
    $script:Cases = 0
    $script:CheckFailed = @()
    $script:LongLookSeconds = 0
    $script:Fake = @{}
    # The row of this step goes to the real summary. What the cases write
    # is thrown away: a made-up case must not put a line in the summary.
    $addSummary = ${function:Add-Summary}
    function Add-Summary { param($Line) }

    function Get-Service {
        param($Name, $ErrorAction)
        if ($script:Fake.ServiceFails) { throw 'made up: the look at the services failed' }
        if ($script:Fake.Service) { [pscustomobject]@{ Name = 'tuntap'; Status = 'Stopped' } }
    }
    # The list stands in here. Get-TuntapAdapters itself runs, with its
    # look for the address. The entry of Listed cannot be asked for its
    # address, so it is an adapter, as before this look was made.
    function Get-ListedTuntap {
        if ($script:Fake.Listed) {
            [pscustomobject]@{ Name = 'tuntap'; Description = 'Tuntap Tunnel'; OperationalStatus = 'Down'; Id = '{G}' }
        }
        if ($script:Fake.NoAddress) {
            New-EntryWithoutAddress
        }
    }
    # Entries of the list that can be asked for their address, as the real
    # ones can. The one without an address is what the list has after a
    # crash: the record of a device that is not present.
    function New-EntryWithoutAddress {
        $entry = [pscustomobject]@{ Name = 'tuntap'; Description = 'Tuntap Tunnel'; OperationalStatus = 'Unknown'; Id = '{G}' }
        $entry | Add-Member -MemberType ScriptMethod -Name GetIPProperties -Value {
            [pscustomobject]@{ UnicastAddresses = @() }
        } -PassThru
    }
    function New-EntryWithAddress {
        $entry = [pscustomobject]@{ Name = 'tuntap'; Description = 'Tuntap Tunnel'; OperationalStatus = 'Up'; Id = '{G}' }
        $entry | Add-Member -MemberType ScriptMethod -Name GetIPProperties -Value {
            [pscustomobject]@{ UnicastAddresses = @('10.10.0.2') }
        } -PassThru
    }
    function Get-Addresses { param($Adapter) return @() }
    function Get-NetRoute {
        param($InterfaceAlias, $AddressFamily, $ErrorAction)
        if ($script:Fake.StateFails) { throw 'made up: the look at the routes failed' }
    }
    function Get-PnpDevice {
        param($ErrorAction)
        if ($script:Fake.PnpFails) { throw 'made up: the look at the devices failed' }
        if ($script:Fake.Present) {
            [pscustomobject]@{ Status = 'OK'; Present = $true; Class = 'Net'; FriendlyName = 'Tuntap Tunnel'; InstanceId = 'SWD\WINTUN\{G}' }
        }
    }
    function Get-NetAdapter {
        param([switch]$IncludeHidden, $ErrorAction)
        if ($script:Fake.AdapterFails) { throw 'made up: the look at the adapters failed' }
        if ($script:Fake.NetLists) {
            [pscustomobject]@{ Name = 'tuntap'; InterfaceDescription = 'Tuntap Tunnel'; Status = 'Up'; ifIndex = 19 }
        }
    }
    function Get-NetIPAddress {
        param($IPAddress, $AddressFamily, $ErrorAction)
        if ($script:Fake.StateFails) { throw 'made up: the look at the addresses failed' }
        # Another adapter that has the address of the check.
        if (-not $script:Fake.Changed) {
            [pscustomobject]@{ InterfaceAlias = 'Ethernet'; IPAddress = '10.10.0.2' }
        }
    }
    function Remove-NetIPAddress {
        param($IPAddress, [switch]$Confirm, $ErrorAction)
        $script:Fake.Removed = $true
        $script:Fake.Changed = $true
    }
    function Wait-Until([scriptblock]$Test, [string]$What, [int]$Seconds = 60) {
        if (@(Get-TuntapAdapters).Count -eq 0) { return }
        throw "Gave up after $Seconds seconds waiting for $What."
    }
    function Start-Sleep { param($Seconds) }
    function Invoke-Program { param($Path, $Arguments) return 0 }
    function Remove-StandardUser {
        if ($script:Fake.Changes) { $script:Fake.Changed = $true }
    }

    # Runs one made-up case, with the made-up answers of Set. Without
    # FailsWith the case must go by without an error. With it, the case
    # must fail, and the error must say FailsWith.
    function Expect([string]$Name, [hashtable]$Set, [scriptblock]$Do, [string]$FailsWith = '') {
        $script:Cases++
        $script:Fake = @{ Service = $false; ServiceFails = $false; Listed = $false; NoAddress = $false
            Present = $false
            NetLists = $false; PnpFails = $false; AdapterFails = $false; Removed = $false
            Changed = $false; Changes = $false; StateFails = $false }
        foreach ($key in $Set.Keys) { $script:Fake[$key] = $Set[$key] }
        $why = ''
        $failed = $false
        try { $null = & $Do }
        catch { $failed = $true; $why = "$($_.Exception.Message)" }
        $wrong = ''
        if ($FailsWith) {
            if (-not $failed) { $wrong = 'it went by without an error' }
            elseif ($why -notmatch $FailsWith) { $wrong = "it failed with another error: '$why'" }
        }
        elseif ($failed) { $wrong = "it failed: '$why'" }
        if ($wrong) { $script:CheckFailed += "$Name ($wrong)" }
        $verdict = 'ok   '
        if ($wrong) { $verdict = 'WRONG' }
        $want = 'must go by'
        if ($FailsWith) { $want = 'must fail' }
        Write-Host "  $verdict ${want}: $Name"
        if ($failed) { Write-Host "          it said: $why" }
    }

    $none = @{}
    $device = 'A device of the adapter is present'
    $listed = 'Get-NetAdapter lists an adapter'
    $notAsked = 'could not be asked what it has of the adapter'
    $note = {
        $got = Assert-NothingLeft -AfterCrash
        if ("$got" -notlike 'After a crash.*') { throw "it returned '$got'." }
    }
    $keepsAddress = {
        Remove-Leftovers
        if ($script:Fake.Removed) { throw 'the cleanup took an address off another adapter.' }
    }
    $passed = {
        param($Lines)
        if (-not (Test-GoTestPassed $Lines 'TestX')) { throw 'Test-GoTestPassed says no.' }
    }
    $notPassed = {
        param($Lines)
        if (Test-GoTestPassed $Lines 'TestX') { throw 'Test-GoTestPassed says yes.' }
    }

    Say 'the check for what uninstall left, when nothing is listed a second after it'
    Expect 'nothing is there' $none { Assert-NothingLeft }
    Expect 'a device of the adapter is present' @{ Present = $true } { Assert-NothingLeft } $device
    Expect 'Get-NetAdapter lists the adapter' @{ NetLists = $true } { Assert-NothingLeft } $listed
    Expect 'the look at the devices failed' @{ PnpFails = $true } { Assert-NothingLeft } $notAsked
    Expect 'the look at the adapters failed' @{ AdapterFails = $true } { Assert-NothingLeft } $notAsked
    Expect 'the service is still there' @{ Service = $true } { Assert-NothingLeft } 'The service is still there'
    Expect 'the look at the services failed' @{ ServiceFails = $true } { Assert-NothingLeft } 'the look at the services failed'
    Expect 'Test-Service says no when the service is stopped' @{ Service = $true } { if (Test-Service 'Running') { throw 'it says running.' } }
    Expect 'Test-Service fails when the services cannot be asked' @{ ServiceFails = $true } { Test-Service 'Running' | Out-Null } 'the look at the services failed'
    Expect 'after a crash, a device is present' @{ Present = $true } { Assert-NothingLeft -AfterCrash } $device
    Expect 'after a crash, the look at the devices failed' @{ PnpFails = $true } { Assert-NothingLeft -AfterCrash } $notAsked
    Expect 'after a crash, the look at the adapters failed' @{ AdapterFails = $true } { Assert-NothingLeft -AfterCrash } $notAsked
    Say 'the check for what uninstall left, when an entry stays in the list'
    Expect 'an entry stays' @{ Listed = $true } { Assert-NothingLeft } 'Gave up after'
    Expect 'after a crash, an entry stays and no adapter is behind it' @{ Listed = $true } $note
    Expect 'after a crash, an entry stays and a device is present' @{ Listed = $true; Present = $true } { Assert-NothingLeft -AfterCrash } $device
    Expect 'after a crash, an entry stays and the look at the adapters failed' @{ Listed = $true; AdapterFails = $true } { Assert-NothingLeft -AfterCrash } $notAsked
    Say 'an entry of the list that has no address: the record of a device that is not present'
    Expect 'it is listed alone: no adapter is there' @{ NoAddress = $true } { Assert-NothingLeft }
    Expect 'it is listed alone, after a crash' @{ NoAddress = $true } { Assert-NothingLeft -AfterCrash }
    Expect 'it does not make the adapter up' @{ NoAddress = $true } { if (Test-TuntapIsUp) { throw 'it says up.' } }
    Expect 'it and a device that is present: that is an adapter' @{ NoAddress = $true; Present = $true } { Assert-NothingLeft } $device
    Expect 'an entry without an address is no adapter' $none {
        if (Test-HasAnAddress (New-EntryWithoutAddress)) { throw 'it says yes.' }
    }
    Expect 'an entry with an address is an adapter' $none {
        if (-not (Test-HasAnAddress (New-EntryWithAddress))) { throw 'it says no.' }
    }
    Expect 'an entry that cannot be asked for its address is an adapter' $none {
        if (-not (Test-HasAnAddress ([pscustomobject]@{ Name = 'tuntap' }))) { throw 'it says no.' }
    }
    Say 'what counts as a passed test'
    Expect "go test wrote '--- PASS: TestX'" $none { & $passed @('=== RUN   TestX', '--- PASS: TestX (0.10s)', 'PASS') }
    Expect "go test wrote '--- SKIP: TestX' only" $none { & $notPassed @('=== RUN   TestX', '    x_test.go:1: it runs only when set', '--- SKIP: TestX (0.00s)', 'PASS') }
    Expect "go test wrote '--- PASS: TestX' and '--- SKIP: TestX'" $none { & $notPassed @('--- PASS: TestX (0.10s)', '--- SKIP: TestX (0.00s)') }
    Expect 'go test wrote no line of TestX' $none { & $notPassed @('=== RUN   TestOther', '--- PASS: TestOther (0.01s)', 'PASS') }
    Say 'the cleanup'
    Expect 'another adapter has the address of the check' @{ Service = $true } $keepsAddress
    Expect 'the cleanup changed an address of another adapter' @{ Changes = $true } { Remove-Leftovers } 'The cleanup changed'
    Expect 'Windows could not be asked what the other adapters have' @{ StateFails = $true } { Remove-Leftovers } 'could not be asked what the other adapters have'

    if ($script:CheckFailed.Count -gt 0) {
        throw "The script is wrong in $($script:CheckFailed.Count) of $($script:Cases) made-up cases: $($script:CheckFailed -join '; ')."
    }
    & $addSummary "| Self-check of the script: $($script:Cases) made-up cases, all as they must be. The check for what uninstall left fails on a present device, on an adapter that Get-NetAdapter lists, and on a look that failed, also when nothing is listed; an entry of the list without an address is no adapter; a skipped test is no pass; the cleanup leaves the other adapters as they were | PASS |"
}

# How long a step may take at most, in seconds. A step that takes longer is
# ended and fails. So a call that never returns cannot take the whole job,
# with its log: GitHub ends a job that runs too long, and its log is lost.
$StepSeconds = @{
    'self-check' = 90
    'machine' = 45
    'files' = 45
    'unit-tests' = 180
    'install' = 180
    'startup-failure' = 240
    'down-up' = 150
    'kill-restart' = 240
    'reinstall' = 180
    'address-conflict' = 300
    'standard-user' = 150
    'reboot-not-possible' = 20
    'uninstall' = 480
    'service-test' = 240
    'cleanup' = 120
}

try {
    if ($Inner) {
        # This is the process of the step itself. It works in the root of
        # the repository, also when it is started by hand.
        Set-Location -LiteralPath $RepoRoot
        switch ($Step) {
            'self-check' { Step-SelfCheck }
            'machine' { Step-Machine }
            'files' { Step-Files }
            'install' { Step-Install }
            'startup-failure' { Step-StartupFailure }
            'down-up' { Step-DownUp }
            'kill-restart' { Step-KillRestart }
            'reinstall' { Step-Reinstall }
            'address-conflict' { Step-AddressConflict }
            'standard-user' { Step-StandardUser }
            'reboot-not-possible' { Step-RebootNotPossible }
            'uninstall' { Step-Uninstall }
            'service-test' { Step-ServiceTest }
            'unit-tests' { Step-UnitTests }
            'cleanup' { Step-Cleanup }
        }
    }
    else {
        if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot 'go.mod') -PathType Leaf)) {
            throw "This script is not in the folder .github of the repository: go.mod is not in $RepoRoot."
        }
        Assert-Elevated
        Protect-Streams
        # The step runs in a process of its own, in the root of the
        # repository, for as long as it may take.
        $run = Invoke-Bounded (Get-Process -Id $PID).Path @('-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-File', $PSCommandPath, '-Step', $Step, '-Inner') $StepSeconds[$Step] -WorkingDirectory $RepoRoot
        if ($run.Code -ne 0) {
            # The step said what went wrong: above, and in the summary.
            throw "The step $Step gave exit code $($run.Code). What it said is above."
        }
    }
}
catch {
    # A line in the summary of the job too, with what went wrong. One
    # line: a new line would end the row of the table. The step itself
    # writes its own line in its own process; this is for a step that
    # did not end in time.
    $message = "$($_.Exception.Message)" -replace '\|', '/' -replace '\s*[\r\n]+\s*', ' '
    if ($Inner -or $message -notmatch '^The step .* gave exit code') {
        Add-Summary "| $Step | FAIL: $message |"
    }
    throw
}
