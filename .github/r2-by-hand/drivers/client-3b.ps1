[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
Say "R2-03b: the client names the hub with a WRONG key, and tries to reach it ($(Get-Date -Format 'HH:mm:ss'), machine $env:COMPUTERNAME)"
& $cli peer remove 02a465eeab70588986778fe100dbc8677de22d3d983cb1c9e4db4904a8c87c4b
"RESULT: peer remove (right key) gave exit code $LASTEXITCODE"
& $cli peer add 3a0f51d4099776abb6850c77cc26bcd5562df8e184d86d4fb907fdf5d8275a63 10.10.0.1 <hub-public>:51820
"RESULT: peer add (wrong key) gave exit code $LASTEXITCODE"
Say "the peers as the server has them"
& $cli peer list
Say "config.json has the peers"
Get-Content "$env:ProgramData\tuntap\config.json" | Select-String -Pattern 'public_key|address|endpoint'
if (20 -gt 0) {
    Say "ping 10.10.0.1, 20 times, started at $(Get-Date -Format 'HH:mm:ss.fff')"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    ping.exe -n 20 10.10.0.1
    "RESULT: ping gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
}
Say "status as text"
& $cli status
Say "status as JSON"
& $cli status -json
Say "the log of the server, the last 6 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 6
