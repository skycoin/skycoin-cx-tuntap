[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the client tries a TCP connection to 10.10.0.1:5201, where a receiver of files listens ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
"before: $(((& "C:\Program Files\tuntap\tuntap-cli.exe" status) | Select-String -Pattern '^  (Sent|Received)' | ForEach-Object { $_.Line.Trim() }) -join '; ')"
$t = New-Object Net.Sockets.TcpClient
$watch = [Diagnostics.Stopwatch]::StartNew()
$why = ""
try { $iar = $t.BeginConnect("10.10.0.1", 5201, $null, $null); if (-not $iar.AsyncWaitHandle.WaitOne(25000)) { $why = "no answer in 25 seconds" }; $t.EndConnect($iar) } catch { $why = $_.Exception.InnerException.Message }
"RESULT: TCP connect to 10.10.0.1:5201: $(if ($t.Connected) { 'connected' } else { "no connection: $why" }) after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
$t.Close()
"after: $(((& "C:\Program Files\tuntap\tuntap-cli.exe" status) | Select-String -Pattern '^  (Sent|Received)' | ForEach-Object { $_.Line.Trim() }) -join '; ')"
