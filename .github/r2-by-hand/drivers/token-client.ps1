[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the client connects through the tunnel to the two listeners of each probe on the hub ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
foreach ($port in 5298, 5299, 5296, 5297) {
    $t = New-Object Net.Sockets.TcpClient
    try { $iar = $t.BeginConnect("10.10.0.1", $port, $null, $null); [void]$iar.AsyncWaitHandle.WaitOne(6000); $t.EndConnect($iar) } catch { }
    "RESULT: TCP 10.10.0.1:$port : $(if ($t.Connected) { 'CONNECTED' } else { 'no connection' })"
    $t.Close()
}
