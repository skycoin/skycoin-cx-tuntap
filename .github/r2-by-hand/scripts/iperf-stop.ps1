[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the iperf3 server ends ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
Get-Process iperf3 -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force; "stopped iperf3 process $($_.Id)" }
"--- what the server wrote"
Get-Content "C:\ProgramData\r2\iperf-server.out" -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\[\s*\d+\]\s+(SUM|\[\s*\d+\]).*(sender|receiver)|Accepted|warning|error' } | ForEach-Object { $_.Trim() }
"RESULT: iperf3 processes left: $(@(Get-Process iperf3 -ErrorAction SilentlyContinue).Count)"
