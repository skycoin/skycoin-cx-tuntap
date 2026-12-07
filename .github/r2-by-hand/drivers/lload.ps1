# What the client is doing when nothing is asked of it: its processors, its memory, what uses them.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the client ($env:COMPUTERNAME) at $(Get-Date -Format 'HH:mm:ss')"
$c = Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 2 -MaxSamples 3 -ErrorAction SilentlyContinue
"processor time, three samples of 2 seconds: $((($c.CounterSamples | ForEach-Object { [math]::Round($_.CookedValue, 0) }) -join ', ')) percent"
$os = Get-CimInstance Win32_OperatingSystem
"memory: free $([math]::Round($os.FreePhysicalMemory / 1MB, 2)) GB of $([math]::Round($os.TotalVisibleMemorySize / 1MB, 1)) GB; commit $([math]::Round(($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1MB, 1)) GB of $([math]::Round($os.TotalVirtualMemorySize / 1MB, 1)) GB"
"page file: $((Get-CimInstance Win32_PageFileUsage | ForEach-Object { "$($_.Name): $($_.CurrentUsage) MB in use, $($_.PeakUsage) MB at the most" }) -join '; ')"
$p = Get-Process | Sort-Object CPU -Descending | Select-Object -First 8
"--- the eight processes with the most processor time since they started"
$p | ForEach-Object { "  $($_.ProcessName): $([math]::Round($_.CPU, 0)) seconds, $([math]::Round($_.WorkingSet64 / 1MB)) MB" }
$a = (Get-Counter '\Process(*)\% Processor Time' -SampleInterval 3 -MaxSamples 1 -ErrorAction SilentlyContinue).CounterSamples | Where-Object { $_.InstanceName -notin '_total', 'idle' } | Sort-Object CookedValue -Descending | Select-Object -First 6
"--- the six processes that used the most processor time in 3 seconds"
$a | ForEach-Object { "  $($_.InstanceName): $([math]::Round($_.CookedValue, 0)) percent of one processor" }
"--- the services that run and use memory"
Get-Process -Name 'MsMpEng', 'svchost' -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 4 | ForEach-Object { "  $($_.ProcessName) $($_.Id): $([math]::Round($_.WorkingSet64 / 1MB)) MB" }
