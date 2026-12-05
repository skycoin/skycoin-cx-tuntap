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
# Remove this file and the workflow when M1 is closed.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('machine', 'files', 'install', 'startup-failure', 'down-up',
        'kill-restart', 'reinstall', 'address-conflict', 'standard-user',
        'reboot-not-possible', 'uninstall', 'service-test', 'unit-tests',
        'cleanup')]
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
function Get-TuntapAdapters {
    Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -eq 'tuntap' -or
        $_.InterfaceDescription -like '*Wintun*' -or
        $_.InterfaceDescription -like '*Tuntap*'
    }
}

# Says whether exactly one adapter "tuntap" is there, with its address.
function Test-TuntapIsUp {
    $adapters = @(Get-TuntapAdapters)
    if ($adapters.Count -ne 1) {
        return $false
    }
    $addresses = @(Get-NetIPAddress -InterfaceAlias 'tuntap' -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    return @($addresses | Where-Object { $_.IPAddress -eq $Address }).Count -eq 1
}

# Says whether the service exists and has the state.
function Test-Service([string]$State) {
    $service = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    return ($null -ne $service -and $service.Status -eq $State)
}

function Show-Adapter {
    Get-TuntapAdapters |
        Format-Table Name, InterfaceDescription, Status, ifIndex -AutoSize |
        Out-String | ForEach-Object { Write-Host $_ }
    Get-NetIPAddress -InterfaceAlias 'tuntap' -ErrorAction SilentlyContinue |
        Format-Table InterfaceAlias, IPAddress, PrefixLength -AutoSize |
        Out-String | ForEach-Object { Write-Host $_ }
    Get-NetRoute -InterfaceAlias 'tuntap' -ErrorAction SilentlyContinue |
        Format-Table DestinationPrefix, NextHop, RouteMetric -AutoSize |
        Out-String | ForEach-Object { Write-Host $_ }
}

# Runs the program and returns its exit code. What it prints goes to the
# log.
function Invoke-Program {
    param([string]$Path, [string[]]$Arguments = @())
    Write-Host "> $Path $($Arguments -join ' ')"
    & $Path @Arguments | ForEach-Object { Write-Host "  $_" }
    return $LASTEXITCODE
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
    param([string]$Path, [string[]]$Arguments = @(), [int]$Seconds = 90)
    Write-Host "> $Path $($Arguments -join ' ')  (no longer than $Seconds seconds)"
    $start = [Diagnostics.ProcessStartInfo]::new($Path)
    $start.UseShellExecute = $false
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
    New-Item -ItemType Directory -Path $Program -Force | Out-Null
    Copy-Item -Path 'out\windows_amd64\*' -Destination $Program -Force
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

# The adapter through which the machine reaches the rest of the world: the
# one that carries the default route. A socket that is only connected says
# which address the machine sends from; no packet goes out.
function Get-DefaultRouteAdapter {
    $socket = [System.Net.Sockets.Socket]::new(
        [System.Net.Sockets.AddressFamily]::InterNetwork,
        [System.Net.Sockets.SocketType]::Dgram,
        [System.Net.Sockets.ProtocolType]::Udp)
    try {
        $socket.Connect([System.Net.IPAddress]::Parse('1.1.1.1'), 53)
        $source = $socket.LocalEndPoint.Address
    }
    finally {
        $socket.Dispose()
    }
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        foreach ($entry in $nic.GetIPProperties().UnicastAddresses) {
            if ($entry.Address.Equals($source)) {
                return $nic
            }
        }
    }
    return $null
}

# The addresses of one adapter, each as "address/length".
function Get-AdapterAddresses([string]$Id) {
    $nic = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Id -eq $Id } | Select-Object -First 1
    if ($null -eq $nic) {
        return @()
    }
    return @($nic.GetIPProperties().UnicastAddresses |
        ForEach-Object { "$($_.Address)/$($_.PrefixLength)" })
}

function Step-AddressConflict {
    # R1-03. Another adapter has the address. The other adapter must keep
    # its configuration, whatever up does: refuse the address, or accept
    # it because Windows does not mind a duplicate.
    #
    # This step changes nothing through the CIM cmdlets of the network:
    # its first run sat on a call for half an hour, until GitHub ended
    # the job. netsh puts the address there, and .NET reads.
    Say 'making sure that the service runs and the adapter is up.'
    Ensure-Up
    Say 'taking the adapter down.'
    $code = Invoke-Program $Cli 'down'
    if ($code -ne 0) {
        throw "down gave exit code $code."
    }
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapter to be gone' 30

    Say 'looking for the adapter that carries the default route.'
    $adapter = Get-DefaultRouteAdapter
    if ($null -eq $adapter) {
        throw 'There is no adapter with a default route to put the address on.'
    }
    $id = $adapter.Id
    $index = $adapter.GetIPProperties().GetIPv4Properties().Index
    $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
    Write-Host "The address $Address goes on the adapter $($adapter.Name) (index $index) now."
    $before = @(Get-AdapterAddresses $id)
    Write-Host "Its addresses before: $($before -join ', ')"
    $put = $false
    try {
        Say "netsh puts the address on the adapter $($adapter.Name)."
        $added = Invoke-Bounded $netsh @('interface', 'ipv4', 'add', 'address',
            "name=$index", "addr=$Address", 'mask=255.255.255.255', 'store=active') 60
        # The addresses are read back before anything else is looked at, so
        # that the new one is taken off again even when netsh said something
        # odd.
        $now = @(Get-AdapterAddresses $id)
        $put = $now -contains "$Address/32"
        $taken = @($before | Where-Object { $now -notcontains $_ })
        if ($taken.Count -gt 0) {
            # netsh changed the adapter itself. The runner reaches its
            # server over it, so it gets its configuration from DHCP again
            # before this step fails.
            Invoke-Bounded $netsh @('interface', 'ipv4', 'set', 'address',
                "name=$index", 'source=dhcp') 60 | Out-Null
            Invoke-Bounded $netsh @('interface', 'ipv4', 'set', 'dnsservers',
                "name=$index", 'source=dhcp') 60 | Out-Null
            $put = $false
            throw "netsh took addresses off the adapter $($adapter.Name): $($taken -join ', '). It asks DHCP again now."
        }
        if ($added.Code -ne 0 -or -not $put) {
            throw "netsh could not put the address on $($adapter.Name) (exit code $($added.Code))."
        }

        Say 'up is asked through the CLI.'
        $up = Invoke-Bounded $Cli @('up') 120
        Say "up gave exit code $($up.Code)."
        if ($up.Code -eq 0) {
            # So Windows lets two adapters have one address.
            Write-Host 'up worked: Windows accepted the same address on two adapters.'
            foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                $hits = @($nic.GetIPProperties().UnicastAddresses |
                    Where-Object { $_.Address.ToString() -eq $Address })
                if ($hits.Count -gt 0) {
                    Write-Host "  $($nic.Name) has $Address/$($hits[0].PrefixLength)."
                }
            }
            $how = 'Windows accepted the address on both adapters, so up worked and said nothing'
        }
        elseif ($up.Err -match 'already in use') {
            $how = 'up refused the address and said that it is already in use'
        }
        else {
            throw "up failed for another reason than the address (exit code $($up.Code))."
        }
        # Said at once: when a later call never returns, this is still known.
        Add-Summary "| R1-03, what up did: $how | NOTE |"
        if ($up.Code -ne 0) {
            Say 'waiting for the adapter that could not get its address to be gone.'
            Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapter that could not get its address to be gone' 30
        }

        # What the row asks: the other adapter is as it was, and still has
        # the address.
        Say "reading the addresses of the adapter $($adapter.Name) again."
        $after = @(Get-AdapterAddresses $id)
        Write-Host "Its addresses after: $($after -join ', ')"
        if ($after -notcontains "$Address/32") {
            throw 'The address was taken off the other adapter.'
        }
        $lost = @($before | Where-Object { $_ -ne "$Address/32" -and $after -notcontains $_ })
        if ($lost.Count -gt 0) {
            throw "The other adapter lost addresses: $($lost -join ', ')."
        }
    }
    finally {
        if ($put) {
            try {
                Say "netsh takes the address off the adapter $($adapter.Name) again."
                $removed = Invoke-Bounded $netsh @('interface', 'ipv4', 'delete', 'address',
                    "name=$index", "addr=$Address", 'store=active') 60
                if ($removed.Code -ne 0) {
                    Write-Host "Taking the address off $($adapter.Name) again gave exit code $($removed.Code)."
                }
            }
            catch {
                Write-Host "Taking the address off $($adapter.Name) again did not work: $($_.Exception.Message)"
            }
        }
    }
    Say 'up is asked again, now that the conflict is gone.'
    $code = Invoke-Program $Cli 'up'
    if ($code -ne 0) {
        throw "up gave exit code $code after the conflict went away."
    }
    Say 'waiting for the adapter to be back with its address.'
    Wait-Until { Test-TuntapIsUp } 'the adapter to be back with its address' 120
    Add-Summary '| R1-03. Another adapter has the address: that adapter keeps its configuration, and up works again after | PASS |'
}

function Step-StandardUser {
    Ensure-Up
    $password = [guid]::NewGuid().ToString('N') + 'aA1!'
    $secure = ConvertTo-SecureString -String $password -AsPlainText -Force
    Remove-LocalUser -Name $StandardUser -ErrorAction SilentlyContinue
    New-LocalUser -Name $StandardUser -Password $secure -AccountNeverExpires -Description 'Temporary: the R1 acceptance check' | Out-Null
    try {
        $credential = [pscredential]::new("$env:COMPUTERNAME\$StandardUser", $secure)
        $out = Join-Path $env:RUNNER_TEMP 'standard.out.txt'
        $err = Join-Path $env:RUNNER_TEMP 'standard.err.txt'
        $process = Start-Process -FilePath $Cli -ArgumentList 'status' -Credential $credential -LoadUserProfile `
            -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
        Show-Files $out, $err
        if ($process.ExitCode -ne 1) {
            throw "As a standard user the CLI gave exit code $($process.ExitCode); want 1."
        }
        if (-not (Select-String -Path $err -Pattern 'Access is denied' -Quiet)) {
            throw 'The CLI did not say that access is denied.'
        }
    }
    finally {
        Remove-LocalUser -Name $StandardUser -ErrorAction SilentlyContinue
    }
    Wait-Until { Test-Service 'Running' } 'the service to be still running' 10
    Add-Summary '| 4. A standard user gets access denied, and the service keeps running | PASS |'
}

function Step-RebootNotPossible {
    Write-Host 'NOT RUN: a hosted runner cannot reboot and go on with its job. This row needs a machine that stays.'
    Add-Summary '| 5. Reboot with up saved | NOT RUN: a hosted runner cannot reboot |'
}

# Says that uninstall left nothing: no service, and no adapter.
function Assert-NothingLeft {
    $service = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        throw "The service is still there, in state $($service.Status)."
    }
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'every adapter to be gone' 60
}

function Step-Uninstall {
    Ensure-Up

    # As an administrator does it: the service runs, and the adapter is up.
    $code = Invoke-Program $Server 'uninstall'
    if ($code -ne 0) {
        throw "uninstall gave exit code $code."
    }
    Assert-NothingLeft
    Add-Summary '| 6. Uninstall while the service runs and the adapter is up: the service and the adapter are both gone | PASS |'

    # Once more, to see what uninstall finds after a crash: the server is
    # killed, and Windows does not start it again.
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
    Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' } |
        Format-Table Status, Class, FriendlyName, InstanceId -AutoSize |
        Out-String | ForEach-Object { Write-Host $_ }

    $code = Invoke-Program $Server 'uninstall'
    if ($code -ne 0) {
        throw "uninstall gave exit code $code after the kill."
    }
    Assert-NothingLeft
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
    & go test -count=1 -run TestInstallAndUninstall -v ./internal/svc | ForEach-Object { Write-Host "  $_" }
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        throw "TestInstallAndUninstall gave exit code $code."
    }
    $service = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        throw "The service is still there after the test, in state $($service.Status)."
    }
    Add-Summary '| TestInstallAndUninstall: the real service installed and removed again, with its settings checked | PASS |'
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
        Get-Content -Path $log -Tail 150 | ForEach-Object { Write-Host "  $_" }
    }
    Write-Host '--- The last events of tuntap in the event log ---'
    Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'tuntap' } -MaxEvents 20 -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "  $($_.TimeCreated)  $($_.Message)" }

    $service = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        Invoke-Program $Server 'uninstall' | Out-Null
    }
    Get-NetIPAddress -IPAddress $Address -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Remove-LocalUser -Name $StandardUser -ErrorAction SilentlyContinue
}

# How long a step may take at most, in seconds. A step that takes longer is
# ended and fails. So a call that never returns cannot take the whole job,
# with its log: GitHub ends a job that runs too long, and its log is lost.
$StepSeconds = @{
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
    'uninstall' = 330
    'service-test' = 240
    'cleanup' = 120
}

try {
    if ($Inner) {
        # This is the process of the step itself.
        switch ($Step) {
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
        Protect-Streams
        # The step runs in a process of its own, for as long as it may take.
        $run = Invoke-Bounded (Get-Process -Id $PID).Path @('-NoProfile', '-ExecutionPolicy', 'Bypass',
            '-File', $PSCommandPath, '-Step', $Step, '-Inner') $StepSeconds[$Step]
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
