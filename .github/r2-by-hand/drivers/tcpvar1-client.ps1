[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the client tries TCP and UDP through the tunnel ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
$t = New-Object Net.Sockets.TcpClient
$watch = [Diagnostics.Stopwatch]::StartNew()
$why = ""
try { $iar = $t.BeginConnect("10.10.0.1", 5201, $null, $null); if (-not $iar.AsyncWaitHandle.WaitOne(15000)) { $why = "no answer in 15 seconds" }; $t.EndConnect($iar) } catch { $why = $_.Exception.InnerException.Message }
"RESULT: TCP connect to 10.10.0.1:5201 (a listener is on every address): $(if ($t.Connected) { 'connected' } else { "no connection: $why" }) after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
if ($t.Connected) { $s = $t.GetStream(); $b = [Text.Encoding]::ASCII.GetBytes("r2 over tcp"); $s.Write($b, 0, $b.Length); $t.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send) }
$t.Close()
"--- UDP: a datagram to 10.10.0.1:5201, and the answer"
$u = New-Object System.Net.Sockets.UdpClient
$u.Client.ReceiveTimeout = 6000
$b = [Text.Encoding]::ASCII.GetBytes("r2 over udp")
[void]$u.Send($b, $b.Length, "10.10.0.1", 5201)
"sent at $(Get-Date -Format 'HH:mm:ss.fff')"
$ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
try { $d = $u.Receive([ref]$ep); "RESULT: UDP: the answer came from $($ep.Address):$($ep.Port): '$([Text.Encoding]::ASCII.GetString($d))'" } catch { "RESULT: UDP: no answer: $($_.Exception.Message)" }
$u.Close()
