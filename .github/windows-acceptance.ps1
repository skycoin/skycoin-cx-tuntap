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
    [string]$Step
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

function Step-AddressConflict {
    # R1-03. When another adapter has the address, up says so and that
    # adapter keeps the address.
    Ensure-Up
    $code = Invoke-Program $Cli 'down'
    if ($code -ne 0) {
        throw "down gave exit code $code."
    }
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapter to be gone' 30

    # The address goes on the adapter that carries the default route: a
    # real adapter of this machine, on which the tools of Windows work.
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -eq $route) {
        throw 'There is no adapter with a default route to put the address on.'
    }
    $other = $route.InterfaceAlias
    $index = $route.InterfaceIndex
    Write-Host "The address $Address goes on the adapter $other (index $index) now."
    $before = @(Get-NetIPAddress -InterfaceIndex $index -ErrorAction Stop |
        ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    Write-Host "Its addresses before: $($before -join ', ')"
    $put = $false
    try {
        try {
            New-NetIPAddress -InterfaceIndex $index -IPAddress $Address -PrefixLength 32 -ErrorAction Stop | Out-Null
            Write-Host 'New-NetIPAddress put it there.'
        }
        catch {
            Write-Host "New-NetIPAddress did not work ($($_.Exception.Message)). netsh is used."
            & netsh interface ipv4 add address "name=$index" "addr=$Address" mask=255.255.255.255 |
                ForEach-Object { Write-Host "  $_" }
            if ($LASTEXITCODE -ne 0) {
                throw "netsh could not put the address on $other (exit code $LASTEXITCODE)."
            }
        }
        $put = $null -ne (Get-NetIPAddress -InterfaceIndex $index -IPAddress $Address -ErrorAction SilentlyContinue)
        if (-not $put) {
            throw "The address is not on the adapter $other."
        }

        $out = Join-Path $env:RUNNER_TEMP 'conflict.out.txt'
        $err = Join-Path $env:RUNNER_TEMP 'conflict.err.txt'
        $process = Start-Process -FilePath $Cli -ArgumentList 'up' -Wait -PassThru `
            -RedirectStandardOutput $out -RedirectStandardError $err
        Show-Files $out, $err
        $said = Get-Content -Path $err -Raw
        if ($process.ExitCode -eq 0) {
            # So Windows lets two adapters have one address.
            Write-Host 'up worked: Windows accepted the same address on two adapters.'
            Get-NetIPAddress -IPAddress $Address -ErrorAction SilentlyContinue |
                Format-Table InterfaceAlias, IPAddress, PrefixLength, AddressState, DadState -AutoSize |
                Out-String | ForEach-Object { Write-Host $_ }
            $how = 'Windows accepted the address on both adapters, so up worked and said nothing'
        }
        elseif ($said -match 'already in use') {
            $how = 'up refused the address and said that it is already in use'
            Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'the adapter that could not get its address to be gone' 30
        }
        else {
            throw "up failed for another reason than the address (exit code $($process.ExitCode))."
        }

        # What the row asks: the other adapter is as it was, and still
        # has the address.
        $after = @(Get-NetIPAddress -InterfaceIndex $index -ErrorAction Stop |
            ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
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
            Remove-NetIPAddress -InterfaceIndex $index -IPAddress $Address -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
    $code = Invoke-Program $Cli 'up'
    if ($code -ne 0) {
        throw "up gave exit code $code after the conflict went away."
    }
    Wait-Until { Test-TuntapIsUp } 'the adapter to be back with its address' 120
    Add-Summary '| R1-03. Another adapter has the address: that adapter keeps its configuration, and up works again after | PASS |'
    Add-Summary "| R1-03, what up did: $how | NOTE |"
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

function Step-Uninstall {
    Ensure-Up

    # For now Windows must not start the service again after it fails.
    # Then the process is killed, and what happens to its adapter is
    # watched. The exit code is looked at: when the setting did not take,
    # Windows would start the service again under this check.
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
        throw "uninstall gave exit code $code."
    }
    $service = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($null -ne $service) {
        throw "The service is still there, in state $($service.Status)."
    }
    Wait-Until { @(Get-TuntapAdapters).Count -eq 0 } 'every adapter to be gone' 60
    if ($count -gt 0) {
        $how = "The service is gone, and so is the adapter that the killed server left behind ($count after 20 seconds)."
    }
    elseif ($seen -gt 0) {
        $how = "The service is gone and no adapter is left. Windows took the adapter of the killed server away by itself, $gone seconds after the kill. So uninstall had no leftover adapter to remove."
    }
    else {
        $how = 'The service is gone and no adapter is left. Windows took the adapter of the killed server away by itself before the first look, a second after the kill. So uninstall had no leftover adapter to remove.'
    }
    Add-Summary "| 6. Uninstall: $how | PASS |"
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
        Write-Host "--- The last 60 lines of the log of the server ($log) ---"
        Get-Content -Path $log -Tail 60 | ForEach-Object { Write-Host "  $_" }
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

try {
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
catch {
    # A line in the summary of the job too, with what went wrong. One
    # line: a new line would end the row of the table.
    $message = "$($_.Exception.Message)" -replace '\|', '/' -replace '\s*[\r\n]+\s*', ' '
    Add-Summary "| $Step | FAIL: $message |"
    throw
}
