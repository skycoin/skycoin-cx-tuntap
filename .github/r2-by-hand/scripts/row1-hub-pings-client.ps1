[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
"=== the hub pings the client through the tunnel ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
"ping 10.10.0.2, 6 times, started at $(Get-Date -Format 'HH:mm:ss.fff')"
$watch = [Diagnostics.Stopwatch]::StartNew()
ping.exe -n 6 10.10.0.2
"RESULT: ping gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
(& $cli status) | Select-String -Pattern '^State|^Role|^Error|^Peer |^  (Key|Endpoint|Handshake|Sent|Received)' | ForEach-Object { $_.Line }
