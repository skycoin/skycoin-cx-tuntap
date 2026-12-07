[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the client sends 1000 bytes through the tunnel to four receivers on the hub ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
foreach ($port in 5201, 5203, 5204, 5205) {
    $t = New-Object Net.Sockets.TcpClient
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $why = ""
    try { $iar = $t.BeginConnect("10.10.0.1", $port, $null, $null); if (-not $iar.AsyncWaitHandle.WaitOne(8000)) { $why = "no answer in 8 seconds" }; $t.EndConnect($iar) } catch { $why = $_.Exception.InnerException.Message }
    $connected = $t.Connected
    if ($connected) { $b = New-Object byte[] 1000; $s = $t.GetStream(); $s.Write($b, 0, 1000); $t.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send) }
    "RESULT: TCP 10.10.0.1:$port : $(if ($connected) { 'CONNECTED, 1000 bytes sent' } else { "no connection: $(if ($why) { $why.Substring(0, [Math]::Min(60, $why.Length)) } else { 'not connected' })" }) after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
    $t.Close()
}
