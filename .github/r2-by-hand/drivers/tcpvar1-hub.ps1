[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== on the hub: a listener on every address, a UDP answer, a broad rule, and a connection to its own address ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*udp-echo.ps1*' -or $_.CommandLine -like '*xfer.ps1*' } | ForEach-Object { "stops the old helper $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1
Get-NetFirewallRule -DisplayName 'r2: all from the tunnel network' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'r2: all from the tunnel network' -Direction Inbound -Action Allow -RemoteAddress 10.10.0.0/24 | Out-Null
"RESULT: broad rule added: $(@(Get-NetFirewallRule -DisplayName 'r2: all from the tunnel network').Count)"
$old = "C:\ProgramData\r2\xfer-receiver.pid"
if (Test-Path $old) { $id = Get-Content $old; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Remove-Item $old }
Remove-Item "C:\ProgramData\r2\received.bin", "C:\ProgramData\r2\xfer-receiver.out", "C:\ProgramData\r2\xfer-receiver.err", "C:\ProgramData\r2\udp-echo.out" -ErrorAction SilentlyContinue
$p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\xfer.ps1 -Listen -Address 0.0.0.0 -File C:\ProgramData\r2\received.bin" -RedirectStandardOutput "C:\ProgramData\r2\xfer-receiver.out" -RedirectStandardError "C:\ProgramData\r2\xfer-receiver.err" -PassThru -WindowStyle Hidden
$p.Id | Set-Content $old
@'
$u = New-Object System.Net.Sockets.UdpClient((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse("10.10.0.1"), 5201)))
"udp echo on 10.10.0.1:5201 at $(Get-Date -Format 'HH:mm:ss.fff')"
while ($true) {
    $ep = $null
    $d = $u.Receive([ref]$ep)
    "got $($d.Length) bytes from $($ep.Address):$($ep.Port) at $(Get-Date -Format 'HH:mm:ss.fff')"
    [void]$u.Send($d, $d.Length, $ep)
    "sent them back"
}
'@ | Set-Content C:\ProgramData\r2\udp-echo.ps1 -Encoding ASCII
$e = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\udp-echo.ps1" -RedirectStandardOutput "C:\ProgramData\r2\udp-echo.out" -RedirectStandardError "C:\ProgramData\r2\udp-echo.err" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 3
"RESULT: the TCP receiver is process $($p.Id); listeners on 5201: $(@(Get-NetTCPConnection -LocalPort 5201 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ', ')"
"RESULT: the UDP echo is process $($e.Id); listeners on UDP 5201: $(@(Get-NetUDPEndpoint -LocalPort 5201 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ', ')"
Get-Content C:\ProgramData\r2\udp-echo.out -ErrorAction SilentlyContinue
"--- the hub connects to its own 10.10.0.1:5201"
$t = New-Object Net.Sockets.TcpClient
try { $t.Connect("10.10.0.1", 5201); "RESULT: connected to itself: $($t.Connected)" } catch { "RESULT: no connection to itself: $($_.Exception.InnerException.Message)" }
$t.Close()
