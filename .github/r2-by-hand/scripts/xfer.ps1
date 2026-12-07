# A file goes from one machine to the other over TCP, through the tunnel, and
# the receiver says the hash of what came. With -Listen the machine takes the
# file and saves it as -File; without, it sends -File to -Address:-Port.
# iperf3 measures a stream; this proves that a whole file arrives as it went.
param(
    [switch]$Listen,
    [string]$Address,
    [int]$Port = 5201,
    [string]$File
)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Stop"
function Hash($path) { (Get-FileHash $path -Algorithm SHA256).Hash.ToLower() }
$watch = [Diagnostics.Stopwatch]::StartNew()
if ($Listen) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse($Address), $Port)
    $listener.Start()
    "listening on ${Address}:${Port} at $(Get-Date -Format 'HH:mm:ss.fff')"
    $client = $listener.AcceptTcpClient()
    "connected: $($client.Client.RemoteEndPoint) at $(Get-Date -Format 'HH:mm:ss.fff')"
    $out = [IO.File]::Create($File)
    $client.GetStream().CopyTo($out)
    $out.Close()
    $client.Close()
    $listener.Stop()
    $size = (Get-Item $File).Length
    "RESULT: received $size bytes in $([math]::Round($watch.Elapsed.TotalSeconds, 2)) seconds, sha256 $(Hash $File)"
} else {
    $bytes = [IO.File]::ReadAllBytes($File)
    $client = [System.Net.Sockets.TcpClient]::new()
    $client.Connect($Address, $Port)
    "connected to ${Address}:${Port} at $(Get-Date -Format 'HH:mm:ss.fff')"
    $stream = $client.GetStream()
    $stream.Write($bytes, 0, $bytes.Length)
    $client.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
    $client.Close()
    "RESULT: sent $($bytes.Length) bytes in $([math]::Round($watch.Elapsed.TotalSeconds, 2)) seconds, sha256 $(Hash $File)"
}
