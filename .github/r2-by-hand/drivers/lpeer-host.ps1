[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
Say "the hub (the laptop) takes the VirtualBox machine as its peer, with its public key and no endpoint ($(Get-Date -Format 'HH:mm:ss'), machine $env:COMPUTERNAME)"
& $cli peer add 5fd85e0b6d4408ab501fd4465355e972ea29b825b0216ae3624671f2ee5b5821 10.10.0.2
"RESULT: peer add gave exit code $LASTEXITCODE"
Say "the peers as the server has them"
& $cli peer list
Say "config.json has the peers"
Get-Content "$env:ProgramData\tuntap\config.json" | Select-String -Pattern 'public_key|address|endpoint'
if (0 -gt 0) {
    Say "ping 10.10.0.2, 0 times, started at $(Get-Date -Format 'HH:mm:ss.fff')"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    ping.exe -n 0 10.10.0.2
    "RESULT: ping gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
}
Say "status as text"
& $cli status
Say "status as JSON"
& $cli status -json
Say "the log of the server, the last 10 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 10
