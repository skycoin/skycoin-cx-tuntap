# r1-provenance.ps1 : what this machine is, how it came to be, and that
# nothing of tuntap is on it. Read-only. Runs elevated (the Security log
# and the audit policy need it).
#
# Every line is written as it is made, and every block says how long it
# took: when one does not return, the file says which.
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Continue'
# The places of the run (r1-step.ps1 sets them in the environment); the
# repository is two folders above this script (.github\r1-by-hand).
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$Repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$dir = Split-Path -Parent $Out
if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
$writer = [IO.StreamWriter]::new($Out, $false, [Text.UTF8Encoding]::new($false))
$writer.AutoFlush = $true

function Say([string]$Text = '') { $script:writer.WriteLine($Text) }

function Block([string]$Title, [scriptblock]$Body) {
    Say ''
    Say "--- $Title"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $before = $script:writer.BaseStream.Position
    try { & $Body 2>&1 | ForEach-Object { Say ("{0}" -f $_) } }
    catch { Say "  could not be read: $($_.Exception.Message)" }
    Say "    (${Title}: $([int]$clock.Elapsed.TotalSeconds) seconds)"
}

# A network call that may not return: it runs in a job that is ended
# after Seconds.
function Ask-Url([string]$Url, [int]$Seconds = 20) {
    $job = Start-Job -ArgumentList $Url -ScriptBlock {
        param($u)
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $r = Invoke-RestMethod -Uri $u -TimeoutSec 15 -UseBasicParsing
        $r
    }
    if (-not (Wait-Job $job -Timeout $Seconds)) {
        Stop-Job $job
        Remove-Job $job -Force
        return $null
    }
    $r = Receive-Job $job
    Remove-Job $job
    return $r
}

Say "R1 provenance and clean state, taken at $([DateTime]::UtcNow.ToString('o')) (UTC), $([DateTime]::Now.ToString('o')) (local)"
Say "by $([Security.Principal.WindowsIdentity]::GetCurrent().Name), PowerShell $($PSVersionTable.PSVersion)"

Block 'the machine' {
    $os = Get-CimInstance Win32_OperatingSystem
    $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $cs = Get-CimInstance Win32_ComputerSystem
    $guard = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
    "name:            $($env:COMPUTERNAME)"
    "system:          $($os.Caption), version $($v.DisplayVersion), build $($v.CurrentBuildNumber).$($v.UBR), $($os.OSArchitecture), edition $($v.EditionID)"
    "installed:       $($os.InstallDate)   last boot: $($os.LastBootUpTime)"
    "made by:         $($cs.Manufacturer) / $($cs.Model), hypervisor present: $($cs.HypervisorPresent)"
    "processor:       $((Get-CimInstance Win32_Processor).Name), $($cs.NumberOfLogicalProcessors) logical"
    "memory:          $([Math]::Round($cs.TotalPhysicalMemory / 1GB, 1)) GiB"
    "time zone:       $((Get-TimeZone).Id);  now: $(Get-Date -Format o)"
    "virtualization-based security services that run: '$($guard.SecurityServicesRunning -join ',')' (2 is memory integrity)"
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    "elevated:        $($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    "member of:       $(($id.Groups | ForEach-Object { try { $_.Translate([Security.Principal.NTAccount]).Value } catch { } } | Where-Object { $_ -match 'Administrators|Users' }) -join ', ')"
    "PowerShell:      $($PSVersionTable.PSVersion) ($($PSEdition))"
    # The Go that r1-step.ps1 puts first: the one that is installed,
    # then the one of the PATH.
    $goPath = $null
    $dir = Join-Path $env:ProgramFiles 'Go\bin\go.exe'
    if (Test-Path -LiteralPath $dir) { $goPath = $dir }
    if (-not $goPath) { $c = Get-Command go -ErrorAction SilentlyContinue; if ($c) { $goPath = $c.Source } }
    if ($goPath) { "Go:              $((& $goPath version) 2>&1)   ($goPath)" } else { 'Go:              none found' }
}

Block 'the network' {
    Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object {
        $ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).IPAddress -join ', '
        "adapter $($_.Name) ($($_.InterfaceDescription)): $ip"
    }
}

Block 'nothing of tuntap is on it' {
    "C:\Program Files\tuntap:            $(Test-Path 'C:\Program Files\tuntap')"
    "C:\ProgramData\tuntap:              $(Test-Path 'C:\ProgramData\tuntap')"
    "service tuntap (Get-Service):       $([bool](Get-Service tuntap -ErrorAction SilentlyContinue))"
    "HKLM\SYSTEM\CurrentControlSet\Services\tuntap: $(Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\tuntap')"
    "event source tuntap:                $(Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\tuntap')"
    $drivers = (& pnputil.exe /enum-drivers 2>&1 | Out-String)
    "wintun in the driver store:         $($drivers -match 'wintun')"
    $devices = (& pnputil.exe /enum-devices 2>&1 | Out-String)
    "wintun/tuntap among all devices:    $($devices -match 'wintun|tuntap')"
    $pnp = @(Get-PnpDevice | Where-Object { $_.InstanceId -like 'SWD\Wintun*' -or $_.FriendlyName -like '*tuntap*' -or $_.FriendlyName -like '*Wintun*' })
    "PnP devices of Wintun or tuntap:    $($pnp.Count)"
    $net = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like '*tuntap*' -or $_.InterfaceDescription -like '*Tuntap*' -or $_.InterfaceDescription -like '*Wintun*' })
    "adapters of Wintun or tuntap:       $($net.Count)"
    $all = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    $dotnet = @($all | Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
    "network interfaces of Wintun/tuntap: $($dotnet.Count)  (the list has $($all.Count) in all)"
    $setup = Select-String -Path "$env:SystemRoot\INF\setupapi.dev.log" -Pattern 'wintun' -SimpleMatch -ErrorAction SilentlyContinue
    "wintun in setupapi.dev.log:         $(@($setup).Count) lines"
    $files = @(Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)', 'C:\Windows\System32' -Filter 'wintun.dll' -ErrorAction SilentlyContinue)
    "wintun.dll in the program folders and System32: $($files.Count)"
}

Block 'how it came to be: profiles' {
    $profiles = Split-Path -Parent $env:USERPROFILE
    Get-ChildItem $profiles -Force -Directory | ForEach-Object { "{0,-20} made {1}   written {2}" -f $_.Name, $_.CreationTime, $_.LastWriteTime }
    Get-ChildItem $env:USERPROFILE -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -in 'Desktop', 'Documents', 'Downloads', 'tuntap', '.zcode' } |
        ForEach-Object { "  $($_.FullName): made $($_.CreationTime)" }
}

Block 'how it came to be: the event logs, their oldest and newest entry' {
    foreach ($log in 'System', 'Application', 'Security', 'Microsoft-Windows-TaskScheduler/Operational') {
        try {
            $info = Get-WinEvent -ListLog $log -ErrorAction Stop
            $oldest = Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop
            $newest = Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction Stop
            "$log  records=$($info.RecordCount), at most $($info.MaximumSizeInBytes) bytes, $($info.LogMode)"
            "     oldest $($oldest.TimeCreated) (id $($oldest.Id)), newest $($newest.TimeCreated) (id $($newest.Id))"
        }
        catch { "$log  could not be read: $($_.Exception.Message)" }
    }
}

Block 'how it came to be: the boots in the System log' {
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 12, 41, 107, 6005, 6006, 6009, 6013 } -ErrorAction Stop |
        Sort-Object TimeCreated | ForEach-Object {
            $text = ($_.Message -replace '\s+', ' ')
            if ($text.Length -gt 160) { $text = $text.Substring(0, 160) + '...' }
            "  $($_.TimeCreated)  $($_.ProviderName) $($_.Id): $text"
        }
}

Block 'how it came to be: services installed, changed or with another state, in the System log (7036, 7040, 7045), since yesterday' {
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7036, 7040, 7045; StartTime = (Get-Date).Date.AddDays(-1) } -ErrorAction Stop |
        Sort-Object TimeCreated | ForEach-Object { "  $($_.TimeCreated)  $($_.Id): $($_.Message -replace '\s+', ' ')" }
}

Block 'how it came to be: the task planner today (the tasks that started)' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 100, 129, 200, 201; StartTime = (Get-Date).Date } -ErrorAction Stop |
        Sort-Object TimeCreated | ForEach-Object {
            $text = ($_.Message -replace '\s+', ' ')
            if ($text.Length -gt 170) { $text = $text.Substring(0, 170) + '...' }
            "  $($_.TimeCreated)  $($_.Id): $text"
        }
}

Block 'how it came to be: Cloudbase-Init (the lines of this instance; no line with a password)' {
    $cb = Get-ChildItem 'C:\Program Files\Cloudbase Solutions\Cloudbase-Init\log' -File -ErrorAction SilentlyContinue
    $cb | ForEach-Object { "  $($_.Name)  $($_.Length) bytes  written $($_.LastWriteTime)" }
    $log = $cb | Where-Object Name -like 'cloudbase-init*' | Select-Object -First 1
    if ($log) {
        $today = Get-Date -Format 'yyyy-MM-dd'
        $lines = @(Select-String -Path $log.FullName -Pattern "^$today" | Where-Object { $_.Line -notmatch '(?i)password' })
        "  lines of today: $($lines.Count)"
        $lines | Select-Object -First 12 | ForEach-Object { $t = $_.Line; if ($t.Length -gt 190) { $t = $t.Substring(0, 190) + '...' }; "    $t" }
        '    ...'
        $lines | Select-Object -Last 14 | ForEach-Object { $t = $_.Line; if ($t.Length -gt 190) { $t = $t.Substring(0, 190) + '...' }; "    $t" }
    }
}

Block 'how it came to be: the metadata of the cloud (name and id of the instance only)' {
    $r = Ask-Url 'http://169.254.169.254/openstack/latest/meta_data.json' 20
    if ($null -eq $r) { '  the metadata service did not answer in time' }
    else {
        "instance name:   $($r.name)"
        "instance uuid:   $($r.uuid)"
        "hostname:        $($r.hostname)"
        "availability:    $($r.availability_zone)"
    }
}

Block 'updates and Defender' {
    Get-HotFix | Sort-Object InstalledOn | ForEach-Object { "  $($_.HotFixID)  $($_.Description)  $($_.InstalledOn)" }
    $u = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Detect' -ErrorAction SilentlyContinue
    "last search for updates: $($u.LastSuccessTime)"
    "Windows Update service: $((Get-Service wuauserv).Status)"
    $sig = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Windows Defender\Signature Updates' -ErrorAction SilentlyContinue
    "Defender: service $((Get-Service WinDefend).Status); signatures $($sig.AVSignatureVersion) of $($sig.AVSignatureLastApplied); engine $($sig.AMEngineVersion)"
    $d = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' -ErrorAction SilentlyContinue
    "Defender is switched off by policy: $([bool]$d.DisableAntiSpyware)"
}

Block 'what runs by itself at a sign-in: the task \GPU' {
    $t = Get-ScheduledTask -TaskPath '\' -TaskName 'GPU'
    $i = Get-ScheduledTaskInfo -TaskPath '\' -TaskName 'GPU'
    "task: $($t.TaskPath)$($t.TaskName), state $($t.State), runs as $($t.Principal.UserId), level $($t.Principal.RunLevel), trigger $($t.Triggers[0].CimClass.CimClassName)"
    "action: $($t.Actions[0].Execute)"
    "last run $($i.LastRunTime), result $($i.LastTaskResult)"
    foreach ($f in (Join-Path $env:SystemRoot 'GPU.bat'), (Join-Path $env:SystemRoot 'GPU-1.ps1'), (Join-Path $env:TEMP 'driver-installation.ps1')) {
        if (Test-Path -LiteralPath $f) {
            $h = (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash
            $x = Get-Item -LiteralPath $f
            "  $f  $($x.Length) bytes, written $($x.LastWriteTime), SHA-256 $h"
            Get-Content -LiteralPath $f | ForEach-Object { "      $_" }
        }
        else { "  $f  is not there" }
    }
}

Block 'the audit policy as it is now (to put back afterwards)' {
    & auditpol.exe /get /category:* 2>&1
    $v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue
    "ProcessCreationIncludeCmdLine_Enabled: $($v.ProcessCreationIncludeCmdLine_Enabled)"
    # The backup is not kept in the repository: it is of this machine.
    $backup = Join-Path $Evidence 'auditpolicy-before.csv'
    if (-not (Test-Path -LiteralPath $Evidence)) { New-Item -ItemType Directory -Path $Evidence -Force | Out-Null }
    & auditpol.exe /backup /file:"$backup" 2>&1
    "written: $backup"
}

Block 'the repository' {
    Set-Location -LiteralPath $Repo
    "branch: $((& git rev-parse --abbrev-ref HEAD) 2>&1)"
    "HEAD:   $((& git rev-parse HEAD) 2>&1)"
    "origin: $((& git config --get remote.origin.url) 2>&1)"
    $state = @(& git status --porcelain 2>&1)
    "clean:  $($state.Count -eq 0)"
}

Say ''
Say "end, $([DateTime]::UtcNow.ToString('o')) (UTC)"
$writer.Dispose()
