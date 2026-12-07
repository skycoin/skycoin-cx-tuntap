# What uses the processor of this machine: the processes, the service that a svchost holds, and what Windows Update does.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== $env:COMPUTERNAME at $(Get-Date -Format 'HH:mm:ss')"
$c = Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 2 -MaxSamples 2 -ErrorAction SilentlyContinue
"processor time: $((($c.CounterSamples | ForEach-Object { [math]::Round($_.CookedValue, 0) }) -join ', ')) percent"
$a = (Get-Counter '\Process(*)\% Processor Time' -SampleInterval 3 -MaxSamples 1 -ErrorAction SilentlyContinue).CounterSamples | Where-Object { $_.InstanceName -notin '_total', 'idle' -and $_.CookedValue -gt 3 } | Sort-Object CookedValue -Descending
"--- what uses more than 3 percent of the processor"
foreach ($x in $a) {
    $ids = @(Get-Process -Name $x.InstanceName -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -in $ids -and $_.State -eq 'Running' } | ForEach-Object { $_.Name })
    $p = Get-Process -Id ($ids | Select-Object -First 1) -ErrorAction SilentlyContinue
    $cpu = ''; try { $cpu = [math]::Round($p.TotalProcessorTime.TotalSeconds, 0) } catch { $cpu = '?' }
    "  $($x.InstanceName) ($($ids -join ',')): $([math]::Round($x.CookedValue, 0)) percent now, $cpu seconds since it started; services: $($svcs -join ', ')"
}
"--- Windows Update"
Get-Service wuauserv, BITS, UsoSvc, TrustedInstaller, dot3svc, WSearch -ErrorAction SilentlyContinue | ForEach-Object { "service $($_.Name): $($_.Status)" }
"processes named TiWorker, MoUsoCoreWorker, mscorsvw, MusToastHandler, SetupHost: $((Get-Process -Name TiWorker, MoUsoCoreWorker, mscorsvw, MusToastHandler, SetupHost -ErrorAction SilentlyContinue | ForEach-Object { "$($_.ProcessName) $($_.Id)" }) -join ', ')"
$q = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -ErrorAction SilentlyContinue)
"reboot of an update asked: $($q.Count -gt 0)"
$s = Get-Content 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\' -ErrorAction SilentlyContinue
"--- Defender"
$d = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($d) { "scan by Defender in course: $($d.QuickScanInProgress) or $($d.FullScanInProgress)" }
