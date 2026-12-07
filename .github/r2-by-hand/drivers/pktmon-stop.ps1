[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== what the packet monitor saw on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
"after: $(((& "C:\Program Files\tuntap\tuntap-cli.exe" status) | Select-String -Pattern '^  (Sent|Received)' | ForEach-Object { $_.Line.Trim() }) -join '; ')"
cmd /c "pktmon stop 2>&1"
cmd /c "pktmon filter remove 2>&1"
cmd /c "pktmon etl2txt C:\ProgramData\r2\cap.etl --out C:\ProgramData\r2\cap.txt --brief 2>&1"
$lines = @(Get-Content C:\ProgramData\r2\cap.txt -ErrorAction SilentlyContinue)
"RESULT: the text has $($lines.Count) lines"
"--- the lines that are not raw bytes"
$lines | Where-Object { $_ -notmatch '^\s*[0-9A-F]{2}\s' -and $_.Trim() -ne '' } | Select-Object -First 150 | ForEach-Object { "  $_" }
Remove-Item C:\ProgramData\r2\cap.etl -ErrorAction SilentlyContinue
"RESULT: the monitor is off: $((cmd /c "pktmon status 2>&1") -join ' | ')"
