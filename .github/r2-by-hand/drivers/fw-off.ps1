[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$flag = "C:\ProgramData\r2\fw-done"
Remove-Item $flag -ErrorAction SilentlyContinue
"=== the firewall of $env:COMPUTERNAME goes off for at most 60 seconds ($(Get-Date -Format 'HH:mm:ss'))"
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled False
"RESULT: after the command: $((Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ', ')"
$watch = [Diagnostics.Stopwatch]::StartNew()
while (-not (Test-Path $flag) -and $watch.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Milliseconds 500 }
"the firewall was off for $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds; the flag came: $(Test-Path $flag)"
Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
"RESULT: the firewall is on again: $((Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ', ') ($(Get-Date -Format 'HH:mm:ss'))"
