[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== what the receiver on 10.10.0.2:5201 got ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
# The receiver is left the time to write its last line: it goes by itself when the file is whole.
$watch = [Diagnostics.Stopwatch]::StartNew()
while ($watch.Elapsed.TotalSeconds -lt 90 -and @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*xferfile.ps1*' }).Count -gt 0) { Start-Sleep -Milliseconds 500 }
"the receiver went by itself: $($watch.Elapsed.TotalSeconds -lt 90), after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds of waiting"
Get-Content "C:\ProgramData\r2\xfer-receiver.out" -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*xferfile.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
if (Test-Path "C:\ProgramData\r2\received.bin") {
    "RESULT: the file that came has $((Get-Item 'C:\ProgramData\r2\received.bin').Length) bytes, sha256 $((Get-FileHash 'C:\ProgramData\r2\received.bin' -Algorithm SHA256).Hash.ToLower()), found again by this session"
    Remove-Item "C:\ProgramData\r2\received.bin"
} else { "RESULT: no file is there" }
