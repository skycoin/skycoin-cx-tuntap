[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the client connects to the hub on its public address, port 5900 ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
$t = New-Object Net.Sockets.TcpClient
$watch = [Diagnostics.Stopwatch]::StartNew()
$why = ""
try { $iar = $t.BeginConnect("<hub-public>", 5900, $null, $null); if (-not $iar.AsyncWaitHandle.WaitOne(8000)) { $why = "no answer in 8 seconds" }; $t.EndConnect($iar) } catch { $why = $_.Exception.InnerException.Message }
$connected = $t.Connected
if ($connected) { $b = New-Object byte[] 100; $s = $t.GetStream(); $s.Write($b, 0, 100); $t.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send) }
"RESULT: TCP <hub-public>:5900 : $(if ($connected) { 'CONNECTED' } else { "no connection: $(if ($why) { $why.Substring(0, [Math]::Min(60, $why.Length)) } else { 'not connected' })" }) after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
$t.Close()
