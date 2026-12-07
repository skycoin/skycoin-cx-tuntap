[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
Say "the client (the VirtualBox machine) names the hub: its public key, 10.10.0.1, and where it is reached ($(Get-Date -Format 'HH:mm:ss'), machine $env:COMPUTERNAME)"
& $cli peer add f15e39d950f10ed5f430df4b786c31ba1859c3bae31935fa86999dcb58632c3e 10.10.0.1 192.168.1.138:51820
"RESULT: peer add gave exit code $LASTEXITCODE"
Say "the peers as the server has them"
& $cli peer list
Say "config.json has the peers"
Get-Content "$env:ProgramData\tuntap\config.json" | Select-String -Pattern 'public_key|address|endpoint'
if (0 -gt 0) {
    Say "ping 10.10.0.1, 0 times, started at $(Get-Date -Format 'HH:mm:ss.fff')"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    ping.exe -n 0 10.10.0.1
    "RESULT: ping gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
}
Say "status as text"
& $cli status
Say "status as JSON"
& $cli status -json
Say "the log of the server, the last 10 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 10
