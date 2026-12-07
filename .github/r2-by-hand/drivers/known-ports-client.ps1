[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the client tries TCP connections through the tunnel to ports where Windows itself listens on 10.10.0.1 ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
foreach ($port in 139, 445, 5201, 135) {
    $t = New-Object Net.Sockets.TcpClient
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $why = ""
    try { $iar = $t.BeginConnect("10.10.0.1", $port, $null, $null); if (-not $iar.AsyncWaitHandle.WaitOne(8000)) { $why = "no answer in 8 seconds" }; $t.EndConnect($iar) } catch { $why = $_.Exception.InnerException.Message }
    "RESULT: TCP 10.10.0.1:$port : $(if ($t.Connected) { 'CONNECTED' } else { "no connection: $(if ($why) { $why.Substring(0, [Math]::Min(70, $why.Length)) } else { 'not connected' })" }) after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
    $t.Close()
}
"--- UDP: a datagram to 10.10.0.1:137, where Windows has a socket"
$u = New-Object System.Net.Sockets.UdpClient
$u.Client.ReceiveTimeout = 4000
$b = [byte[]](0x80 + (0..49 | ForEach-Object { 0 }))
$b[2] = 0x11; $b[3] = 0x01; $b[4] = 0x01; $b[5] = 0x00; $b[6] = 0x00; $b[7] = 0x00; $b[8] = 0x00; $b[9] = 0x00; $b[10] = 0x20; $b[11] = 0x43; $b[12] = 0x4b
for ($i = 13; $i -lt 45; $i++) { $b[$i] = 0x41 }
$b[45] = 0; $b[46] = 0; $b[47] = 0x20; $b[48] = 0; $b[49] = 0; $b[50] = 0
[void]$u.Send($b, $b.Length, "10.10.0.1", 137)
"sent a NetBIOS name query of $($b.Length) bytes at $(Get-Date -Format 'HH:mm:ss.fff')"
$ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
try { $d = $u.Receive([ref]$ep); "RESULT: UDP 10.10.0.1:137 : an answer of $($d.Length) bytes came" } catch { "RESULT: UDP 10.10.0.1:137 : no answer" }
$u.Close()
