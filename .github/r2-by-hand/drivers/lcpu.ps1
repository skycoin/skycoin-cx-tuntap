# How busy the processor of this machine is, and what makes it busy.
$c = (Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 3 -MaxSamples 1).CounterSamples[0].CookedValue
$b = (Get-Counter '\Process(*)\% Processor Time' -SampleInterval 2 -MaxSamples 1 -ErrorAction SilentlyContinue).CounterSamples | Where-Object { $_.InstanceName -notin '_total', 'idle' -and $_.CookedValue -gt 15 } | ForEach-Object { "$($_.InstanceName) $([math]::Round($_.CookedValue, 0))" }
"CPU $([math]::Round($c, 0)) percent at $(Get-Date -Format 'HH:mm:ss'); busy: $($b -join ', ')"
