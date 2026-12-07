[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$iperf = "C:\ProgramData\r2\iperf3\iperf3.exe"
"=== UDP at 100 Mbit/s with datagrams of 1200 bytes, both ways, with the counters on both sides ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\stats-now.ps1 -Label "before"
foreach ($t in @(@{ name = "client to hub"; args = "-c 10.10.0.1 -p 5201 -t 10 -u -b 100M -l 1200" }, @{ name = "hub to client"; args = "-c 10.10.0.1 -p 5201 -t 10 -u -b 100M -l 1200 -R" })) {
    ""
    "=== $($t.name): iperf3 $($t.args)"
    $out = cmd /c "`"$iperf`" $($t.args) --forceflush 2>&1"
    "RESULT: exit code $LASTEXITCODE"
    $out | Select-Object -Last 3
    & powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\stats-now.ps1 -Label "after $($t.name)"
}
