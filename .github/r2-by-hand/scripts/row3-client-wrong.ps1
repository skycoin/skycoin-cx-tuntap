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
Say "row 3: the client names the hub with a WRONG key ($(Get-Date -Format 'HH:mm:ss'), machine $env:COMPUTERNAME; UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')))"
& $cli peer remove 02a465eeab70588986778fe100dbc8677de22d3d983cb1c9e4db4904a8c87c4b
"RESULT: peer remove (the right key of the hub) gave exit code $LASTEXITCODE"
& $cli peer add 46a9c7a5d5a3701b3cf192a7bf5e9bf39e029ce027f996c21f0fce66835ab18c 10.10.0.1 <hub-public>:51820
"RESULT: peer add (a WRONG key for the hub) gave exit code $LASTEXITCODE"

Say "status right after the change"
Status
Ping 20 10.10.0.1
Say "status after the pings"
Status
Say "the peers as the server has them"
& $cli peer list
Say "the log of the server, the last 6 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 6
