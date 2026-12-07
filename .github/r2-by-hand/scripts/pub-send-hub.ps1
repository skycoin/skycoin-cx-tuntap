[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== this machine sends a file of 200 MB to <client-public>:5900, on the public address ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
$size = 200
$file = "C:\ProgramData\r2\to-send-$env:COMPUTERNAME-$size.bin"
if (-not (Test-Path $file)) {
    $b = New-Object byte[] ($size * 1MB)
    (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b)
    [IO.File]::WriteAllBytes($file, $b)
}
"the file: $((Get-Item $file).Length) bytes, sha256 $((Get-FileHash $file -Algorithm SHA256).Hash.ToLower())"
$watch = [Diagnostics.Stopwatch]::StartNew()
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\xfer.ps1 -Address "<client-public>" -Port 5900 -File $file
"RESULT: the sender gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
