[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== what the hub got ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"--- the TCP receiver"
Get-Content C:\ProgramData\r2\xfer-receiver.out -ErrorAction SilentlyContinue
$err = @(Get-Content C:\ProgramData\r2\xfer-receiver.err -ErrorAction SilentlyContinue)
if ($err.Count) { "stderr: $($err -join ' | ')" }
"--- the UDP echo"
Get-Content C:\ProgramData\r2\udp-echo.out -ErrorAction SilentlyContinue
"--- the rules of a moment"
Get-NetFirewallRule -DisplayName 'r2: *' | ForEach-Object { $p = $_ | Get-NetFirewallPortFilter; "  $($_.DisplayName): $($_.Action), $($p.Protocol) $($p.LocalPort -join ',')$($p.IcmpType -join ',')" }
