[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the bytes of the packets of the tunnel, as they came out of the tunnel adapter on $env:COMPUTERNAME"
cmd /c "pktmon etl2txt C:\ProgramData\r2\cap.etl --out C:\ProgramData\r2\cap-hex.txt 2>&1" | Out-Null
$lines = @(Get-Content C:\ProgramData\r2\cap-hex.txt -ErrorAction SilentlyContinue)
$idx = -1
for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match 'ip: 10\.10\.0\.2\.\d+ > 10\.10\.0\.1\.5201: tcp') { $idx = $i; break } }
"RESULT: the first TCP packet from the tunnel is at line $idx of $($lines.Count)"
if ($idx -ge 0) { $lines[($idx - 2)..($idx + 9)] | ForEach-Object { $_.Substring(0, [Math]::Min(190, $_.Length)) } }
$idx = -1
for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match 'DROP') { $idx = $i; break } }
"--- the first line with DROP, and what follows"
if ($idx -ge 0) { $lines[$idx..($idx + 4)] | ForEach-Object { $_.Substring(0, [Math]::Min(190, $_.Length)) } }
Remove-Item C:\ProgramData\r2\cap-hex.txt -ErrorAction SilentlyContinue
