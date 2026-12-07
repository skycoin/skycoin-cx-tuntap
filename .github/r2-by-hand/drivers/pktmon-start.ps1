[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the packet monitor of Windows looks at the packets of the tunnel on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
cmd /c "pktmon stop 2>&1" | Out-Null
cmd /c "pktmon filter remove 2>&1"
cmd /c "pktmon filter add r2tunnel -i 10.10.0.0/24 2>&1"
Remove-Item C:\ProgramData\r2\cap.etl, C:\ProgramData\r2\cap.txt -ErrorAction SilentlyContinue
cmd /c "pktmon start --capture --type all --pkt-size 96 -f C:\ProgramData\r2\cap.etl 2>&1"
"RESULT: the monitor runs: $((cmd /c "pktmon status 2>&1") -join ' | ')"
