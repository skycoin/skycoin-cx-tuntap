[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== what the receiver on 10.10.0.2:5201 got ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
Get-Content "C:\ProgramData\r2\xfer-receiver.out" -ErrorAction SilentlyContinue
$err = @(Get-Content "C:\ProgramData\r2\xfer-receiver.err" -ErrorAction SilentlyContinue)
if ($err.Count -gt 0) { "--- the receiver said on stderr:"; $err }
$pidFile = "C:\ProgramData\r2\xfer-receiver.pid"
if (Test-Path $pidFile) { $id = Get-Content $pidFile; Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Remove-Item $pidFile }
if (Test-Path "C:\ProgramData\r2\received.bin") {
    "RESULT: the file that came has $((Get-Item 'C:\ProgramData\r2\received.bin').Length) bytes, sha256 $((Get-FileHash 'C:\ProgramData\r2\received.bin' -Algorithm SHA256).Hash.ToLower())"
    Remove-Item "C:\ProgramData\r2\received.bin"
} else { "RESULT: no file came" }
