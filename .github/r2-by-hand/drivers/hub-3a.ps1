[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
Say "R2-03a: the hub takes a peer with a WRONG key for the client ($(Get-Date -Format 'HH:mm:ss'), machine $env:COMPUTERNAME)"
& $cli peer add 46a9c7a5d5a3701b3cf192a7bf5e9bf39e029ce027f996c21f0fce66835ab18c 10.10.0.2
"RESULT: peer add (wrong key) gave exit code $LASTEXITCODE"
Say "the peers as the server has them"
& $cli peer list
Say "config.json has the peers"
Get-Content "$env:ProgramData\tuntap\config.json" | Select-String -Pattern 'public_key|address|endpoint'
if (0 -gt 0) {
    Say "ping , 0 times, started at $(Get-Date -Format 'HH:mm:ss.fff')"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    ping.exe -n 0 
    "RESULT: ping gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
}
Say "status as text"
& $cli status
Say "status as JSON"
& $cli status -json
Say "the log of the server, the last 6 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 6
