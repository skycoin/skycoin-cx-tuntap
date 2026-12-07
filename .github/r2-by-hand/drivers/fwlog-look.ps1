[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the rest of what Windows Firewall wrote, between 15:58:30 and 16:00:00 ($env:COMPUTERNAME)"
$path = "C:\Windows\system32\LogFiles\Firewall\pfirewall.log"
"LogBlocked now: $((Get-NetFirewallProfile -Profile Public).LogBlocked)"
$lines = @(Get-Content $path | Where-Object { $_ -notlike '#*' })
"RESULT: the log has $($lines.Count) lines"
"--- the counts by action and protocol"
$lines | ForEach-Object { $f = -split $_; "$($f[2]) $($f[3])" } | Group-Object | Sort-Object Count -Descending | ForEach-Object { "  $($_.Count) x $($_.Name)" }
"--- the TCP lines, the first 8"
$lines | Where-Object { $_ -match ' TCP ' } | Select-Object -First 8 | ForEach-Object { "  $_" }
"--- the lines with port 5201"
$lines | Where-Object { $_ -match ' 5201 ' } | Select-Object -First 12 | ForEach-Object { "  $_" }
"RESULT: lines with port 5201: $(@($lines | Where-Object { $_ -match ' 5201 ' }).Count)"
"--- the lines with an address of the tunnel, all"
$lines | Where-Object { $_ -match '10\.10\.0\.' } | ForEach-Object { "  $_" }
"--- the first 6 lines of all, to see what else is dropped"
$lines | Select-Object -First 6 | ForEach-Object { "  $_" }
