[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the bytes of the packets of the tunnel, as they came out of the tunnel adapter on $env:COMPUTERNAME"
cmd /c "pktmon etl2txt C:\ProgramData\r2\cap.etl --hex --out C:\ProgramData\r2\cap-hex.txt 2>&1" | Out-Null
$lines = @(Get-Content C:\ProgramData\r2\cap-hex.txt -ErrorAction SilentlyContinue)
"RESULT: the text has $($lines.Count) lines"
$shown = 0
for ($i = 0; $i -lt $lines.Count -and $shown -lt 2; $i++) {
    if ($lines[$i] -match 'Direction Rx , Type IP , Component 1,' -and $lines[$i + 1] -match 'ip: 10\.10\.0\.2\.\d+ > 10\.10\.0\.1\.5201') {
        $isTcp = $lines[$i + 1] -match ': tcp|Flags'
        if (($shown -eq 0 -and $isTcp) -or ($shown -eq 1 -and -not $isTcp)) {
            "--- packet at component 1 (the tunnel adapter), and the 8 lines after it"
            $j = $i
            while ($j -lt $lines.Count -and $j -lt $i + 9) { $l = $lines[$j] -replace '^\[[^\]]*\]\S*::\S+ \[Microsoft-Windows-PktMon\] ', '  '; $l.Substring(0, [Math]::Min(170, $l.Length)); $j++ }
            $shown++
        }
    }
}
Remove-Item C:\ProgramData\r2\cap-hex.txt -ErrorAction SilentlyContinue
