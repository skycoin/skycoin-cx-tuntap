[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$iperf = "C:\ProgramData\r2\iperf3\iperf3.exe"
"=== iperf3 from $env:COMPUTERNAME to 10.10.0.1 through the tunnel ($(Get-Date -Format 'HH:mm:ss'))"
"version: $((cmd /c "`"$iperf`" --version 2>&1" | Select-Object -First 1))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
$tests = @(
    @{ name = "from the client to the hub, TCP, one stream"; args = "-c 10.10.0.1 -p 5201 -t 20" },
    @{ name = "from the client to the hub, TCP, four streams"; args = "-c 10.10.0.1 -p 5201 -t 20 -P 4" },
    @{ name = "the other way, TCP, one stream"; args = "-c 10.10.0.1 -p 5201 -t 20 -R" },
    @{ name = "the other way, TCP, four streams"; args = "-c 10.10.0.1 -p 5201 -t 20 -R -P 4" },
    @{ name = "from the client to the hub, UDP at 100 Mbit/s, datagrams as iperf3 makes them by default"; args = "-c 10.10.0.1 -p 5201 -t 10 -u -b 100M" },
    @{ name = "the other way, UDP at 100 Mbit/s, datagrams as iperf3 makes them by default"; args = "-c 10.10.0.1 -p 5201 -t 10 -u -b 100M -R" },
    @{ name = "from the client to the hub, UDP at 100 Mbit/s, datagrams of 1200 bytes"; args = "-c 10.10.0.1 -p 5201 -t 10 -u -b 100M -l 1200" },
    @{ name = "the other way, UDP at 100 Mbit/s, datagrams of 1200 bytes"; args = "-c 10.10.0.1 -p 5201 -t 10 -u -b 100M -R -l 1200" }
)
foreach ($t in $tests) {
    ""
    "=== $($t.name): iperf3 $($t.args)"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $out = cmd /c "`"$iperf`" $($t.args) --forceflush 2>&1"
    $code = $LASTEXITCODE
    "RESULT: exit code $code after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
    $out | Select-Object -Last 3
}
