# A receiver of one file over TCP, started by WMI or by the Task Scheduler (not from an SSH
# session: a socket of a program of the SSH session is not reached from the network, R2).
# It listens on -Addr:-Port, saves what comes as -File, and writes what happened to -Out.
param([string]$Addr, [int]$Port, [string]$File, [string]$Out, [int]$Wait = 150)
$ErrorActionPreference = "Stop"
function Hash($path) { (Get-FileHash $path -Algorithm SHA256).Hash.ToLower() }
function Say($what) { $what | Add-Content $Out -Encoding ASCII }
$parent = Get-CimInstance Win32_Process -Filter "ProcessId=$((Get-CimInstance Win32_Process -Filter "ProcessId=$pid").ParentProcessId)"
"listening on ${Addr}:${Port} since $(Get-Date -Format 'HH:mm:ss.fff'), as $(whoami), pid $pid, started by $($parent.Name) ($($parent.ProcessId))" | Set-Content $Out -Encoding ASCII
$watch = [Diagnostics.Stopwatch]::StartNew()
$listen = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse($Addr), $Port)
try {
    $listen.Start()
    $pending = $listen.Pending()
    while (-not $pending -and $watch.Elapsed.TotalSeconds -lt $Wait) { Start-Sleep -Milliseconds 200; $pending = $listen.Pending() }
    if (-not $pending) { Say "RESULT: no connection came in $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"; exit 1 }
    $c = $listen.AcceptTcpClient()
    $t0 = $watch.Elapsed
    Say "connected: $($c.Client.RemoteEndPoint) at $(Get-Date -Format 'HH:mm:ss.fff')"
    $f = [IO.File]::Create($File)
    $c.GetStream().CopyTo($f)
    $f.Close()
    $c.Close()
    $listen.Stop()
    $t1 = $watch.Elapsed
    $sec = ($t1 - $t0).TotalSeconds
    $mbit = [math]::Round((Get-Item $File).Length * 8 / $sec / 1e6, 1)
    Say "RESULT: received $((Get-Item $File).Length) bytes in $([math]::Round($sec, 2)) seconds after the connection ($mbit Mbit/s), sha256 $(Hash $File)"
} catch {
    Say "RESULT: the receiver failed: $($_.Exception.Message)"
    exit 1
}
