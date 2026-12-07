[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the bytes of the packets of the tunnel, as they came out of the tunnel adapter on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
cmd /c "pktmon etl2txt C:\ProgramData\r2\cap.etl --out C:\ProgramData\r2\cap-hex.txt 2>&1" | Out-Null
$lines = @(Get-Content C:\ProgramData\r2\cap-hex.txt -ErrorAction SilentlyContinue)
"RESULT: the text has $($lines.Count) lines"
# Print every packet with its bytes: a header line, then its lines of bytes, until the next header line.
$out = New-Object System.Collections.ArrayList
$count = 0
$inHex = $false
foreach ($l in $lines) {
    if ($l -match 'PktGroupId') {
        if ($l -match 'ip: 10\.10\.0\.') { $inHex = $true; $count++; if ($count -le 6) { [void]$out.Add(($l -replace '^.*PktGroupId', 'PktGroupId')) } } else { $inHex = $false }
        continue
    }
    if ($inHex -and $count -le 6 -and $l -match '^\s*[0-9A-F]{2}(\s+[0-9A-F]{2})*') { [void]$out.Add($l) }
}
$out | ForEach-Object { $_.Substring(0, [Math]::Min(160, $_.Length)) }
Remove-Item C:\ProgramData\r2\cap-hex.txt -ErrorAction SilentlyContinue
