# What uses the processor of this machine right now.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== $env:COMPUTERNAME at $(Get-Date -Format 'HH:mm:ss')"
$c = Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 2 -MaxSamples 2 -ErrorAction SilentlyContinue
"processor time: $((($c.CounterSamples | ForEach-Object { [math]::Round($_.CookedValue, 0) }) -join ', ')) percent"
$a = (Get-Counter '\Process(*)\% Processor Time' -SampleInterval 3 -MaxSamples 1 -ErrorAction SilentlyContinue).CounterSamples | Where-Object { $_.InstanceName -notin '_total', 'idle' -and $_.CookedValue -gt 3 } | Sort-Object CookedValue -Descending
"--- what uses more than 3 percent of the processor"
foreach ($x in $a) {
    $p = Get-Process -Name $x.InstanceName -ErrorAction SilentlyContinue | Select-Object -First 1
    $w = Get-CimInstance Win32_Process -Filter "Name='$($x.InstanceName).exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
    "  $($x.InstanceName): $([math]::Round($x.CookedValue, 0)) percent; path $($w.ExecutablePath); started $($w.CreationDate)"
}
"--- Windows Update and the setup of Windows"
 Get-Service wuauserv, BITS, TrustedInstaller -ErrorAction SilentlyContinue | ForEach-Object { "service $($_.Name): $($_.Status)" }
"processes named setup, oobe, sysprep, TiWorker, MusToastHandler, MoUsoCoreWorker: $((Get-Process -Name setup, oobe, sysprep, TiWorker, MoUsoCoreWorker -ErrorAction SilentlyContinue | ForEach-Object { $_.ProcessName }) -join ', ')"
