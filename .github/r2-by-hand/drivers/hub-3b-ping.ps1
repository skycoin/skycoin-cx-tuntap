[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
Say "R2-03b: the hub tries to reach the client ($(Get-Date -Format 'HH:mm:ss'), machine $env:COMPUTERNAME)"

Say "the peers as the server has them"
& $cli peer list
Say "config.json has the peers"
Get-Content "$env:ProgramData\tuntap\config.json" | Select-String -Pattern 'public_key|address|endpoint'
if (10 -gt 0) {
    Say "ping 10.10.0.2, 10 times, started at $(Get-Date -Format 'HH:mm:ss.fff')"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    ping.exe -n 10 10.10.0.2
    "RESULT: ping gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
}
Say "status as text"
& $cli status
Say "status as JSON"
& $cli status -json
Say "the log of the server, the last 8 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 8
