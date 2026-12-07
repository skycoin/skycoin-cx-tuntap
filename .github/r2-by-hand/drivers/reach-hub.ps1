[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$other = "<client-public>"
$otherName = "the client (Windows 10)"
"=== what reaches $otherName at $other from $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
$t = New-Object Net.Sockets.TcpClient
$watch = [Diagnostics.Stopwatch]::StartNew()
try { $t.Connect($other, 22); "TCP 22 to $other : connected after $($watch.ElapsedMilliseconds) ms: $($t.Connected)" } catch { "TCP 22 to $other : failed after $($watch.ElapsedMilliseconds) ms: $($_.Exception.InnerException.Message)" }
if ($t.Connected) { $s = $t.GetStream(); $s.ReadTimeout = 5000; $buf = New-Object byte[] 64; try { $n = $s.Read($buf, 0, 64); "banner: $([Text.Encoding]::ASCII.GetString($buf, 0, $n).Trim())" } catch { "banner: none in 5 seconds" }; $t.Close() }
foreach ($port in 3389, 5985, 5986) {
    $t = New-Object Net.Sockets.TcpClient
    $watch.Restart()
    try { $iar = $t.BeginConnect($other, $port, $null, $null); $ok = $iar.AsyncWaitHandle.WaitOne(4000) -and $t.Connected } catch { $ok = $false }
    "TCP $port to $other : $(if ($ok) { 'connected' } else { 'no connection' }) after $($watch.ElapsedMilliseconds) ms"
    $t.Close()
}
"--- ping of the public address"
ping.exe -n 2 -w 2000 $other
"RESULT: ping gave exit code $LASTEXITCODE"
"--- a name looked up over UDP (the DNS of the machine)"
try { $r = Resolve-DnsName github.com -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 1; "UDP out works: github.com is $($r.IPAddress)" } catch { "UDP out: the lookup failed: $($_.Exception.Message)" }
