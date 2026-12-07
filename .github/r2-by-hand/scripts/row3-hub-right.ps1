[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
function Status { ((& $cli status) | Where-Object { $_ -match '^(State|Role|Key|UDP port):|Peer |^  (Key|Endpoint|Handshake|Sent|Received)' }) | ForEach-Object { $_ } }
function Ping($n, $target) {
    Say "ping $target, $n times, started at $(Get-Date -Format 'HH:mm:ss.fff') (UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')))"
    ping.exe -n $n $target
    "RESULT: ping gave exit code $LASTEXITCODE"
}
Say "row 3: the hub names the client with its RIGHT key again ($(Get-Date -Format 'HH:mm:ss'), machine $env:COMPUTERNAME; UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')))"
& $cli peer remove 3a0f51d4099776abb6850c77cc26bcd5562df8e184d86d4fb907fdf5d8275a63
"RESULT: peer remove (the wrong key) gave exit code $LASTEXITCODE"
& $cli peer add daa9097fcce6194aef31c9f20f4dcfc8392941f4a0e805751b0bd3849d29f172 10.10.0.2
"RESULT: peer add (the right key of the client) gave exit code $LASTEXITCODE"

Say "status right after the change"
Status
Ping 10 10.10.0.2
Say "status after the pings"
Status
Say "the peers as the server has them"
& $cli peer list
Say "the log of the server, the last 6 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 6
