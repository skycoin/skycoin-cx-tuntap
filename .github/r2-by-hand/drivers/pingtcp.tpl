[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== @NAME@ pings @TARGET@ and tries a TCP connection to @TARGET@:5201 ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
"ping @TARGET@, 4 times, started at $(Get-Date -Format 'HH:mm:ss.fff') (UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')))"
ping.exe -n 4 @TARGET@
"RESULT: ping gave exit code $LASTEXITCODE"
$t = New-Object Net.Sockets.TcpClient
$watch = [Diagnostics.Stopwatch]::StartNew()
$why = ""
try { $iar = $t.BeginConnect("@TARGET@", 5201, $null, $null); if (-not $iar.AsyncWaitHandle.WaitOne(8000)) { $why = "no answer in 8 seconds" }; $t.EndConnect($iar) } catch { $why = $_.Exception.InnerException.Message }
"RESULT: TCP connect to @TARGET@:5201 (nothing listens there): $(if ($t.Connected) { 'connected' } else { "no connection: $why" }) after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds (UTC $((Get-Date).ToUniversalTime().ToString('HH:mm:ss')))"
$t.Close()
(& "C:\Program Files\tuntap\tuntap-cli.exe" status) | Select-String -Pattern '^Peer |^  (Handshake|Sent|Received)' | ForEach-Object { $_.Line }
