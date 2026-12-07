# iperf3 from this machine to 192.168.1.138, outside the tunnel, with the server on the laptop on its network address. Before and after each test: the processor time of tuntap-server here.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$iperf = "C:\ProgramData\r2\iperf3\iperf3.exe"
function CpuOf($name) {
    $t = 0.0
    foreach ($p in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) { try { $t = $p.TotalProcessorTime.TotalSeconds } catch { $t = 0.0 } }
    return $t
}
"=== iperf3 from $env:COMPUTERNAME to 192.168.1.138, outside the tunnel, with the server on the laptop on its network address ($(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
$tests = @(
    @{ name = "TCP, one stream, from this machine"; args = "-c 192.168.1.138 -p 5201 -t 20" },
    @{ name = "TCP, four streams, from this machine"; args = "-c 192.168.1.138 -p 5201 -t 20 -P 4" },
    @{ name = "TCP, one stream, to this machine"; args = "-c 192.168.1.138 -p 5201 -t 20 -R" },
    @{ name = "TCP, four streams, to this machine"; args = "-c 192.168.1.138 -p 5201 -t 20 -R -P 4" },
    @{ name = "UDP at 100 Mbit/s, datagrams of 1200 bytes, from this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 100M -l 1200" },
    @{ name = "UDP at 100 Mbit/s, datagrams of 1200 bytes, to this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 100M -R -l 1200" },
    @{ name = "UDP at 300 Mbit/s, datagrams of 1200 bytes, from this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 300M -l 1200" },
    @{ name = "UDP at 300 Mbit/s, datagrams of 1200 bytes, to this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 300M -R -l 1200" },
    @{ name = "UDP at 600 Mbit/s, datagrams of 1200 bytes, from this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 600M -l 1200" },
    @{ name = "UDP at 600 Mbit/s, datagrams of 1200 bytes, to this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 600M -R -l 1200" },
    @{ name = "UDP at 1000 Mbit/s, datagrams of 1200 bytes, from this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 1000M -l 1200" },
    @{ name = "UDP at 1000 Mbit/s, datagrams of 1200 bytes, to this machine"; args = "-c 192.168.1.138 -p 5201 -t 10 -u -b 1000M -R -l 1200" }
)
foreach ($t in $tests) {
    ""
    "=== $($t.name): iperf3 $($t.args), started at $(Get-Date -Format 'HH:mm:ss.fff')"
    $c0 = CpuOf 'tuntap-server'
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $out = cmd /c "`"$iperf`" $($t.args) --forceflush 2>&1"
    $code = $LASTEXITCODE
    $sec = $watch.Elapsed.TotalSeconds
    $c1 = CpuOf 'tuntap-server'
    "RESULT: exit code $code after $([math]::Round($sec, 1)) seconds, ended at $(Get-Date -Format 'HH:mm:ss.fff'); tuntap-server here used $([math]::Round($c1 - $c0, 2)) seconds of processor time"
    $out | Select-Object -Last 3
}
